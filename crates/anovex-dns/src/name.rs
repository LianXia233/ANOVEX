//! DNS domain names: parsing, validation and wire (de)compression.

use std::fmt;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum NameError {
    #[error("label exceeds 63 bytes")]
    LabelTooLong,
    #[error("name exceeds 253 bytes")]
    NameTooLong,
    #[error("empty label in the middle of the name")]
    EmptyLabel,
    #[error("name contains characters outside the DNS printable set")]
    InvalidCharacter,
    #[error("compression pointer loop detected")]
    CompressionLoop,
    #[error("compression pointer out of bounds")]
    Truncated,
    #[error("unexpected end of message while reading name")]
    UnexpectedEof,
}

/// A domain name, stored as lower-case labels without the trailing root label.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Name {
    labels: Vec<String>,
}

impl serde::Serialize for Name {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> serde::Deserialize<'de> for Name {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Name::parse(&s).map_err(serde::de::Error::custom)
    }
}

impl Name {
    pub fn root() -> Self {
        Self { labels: Vec::new() }
    }

    pub fn from_labels(labels: Vec<String>) -> Result<Self, NameError> {
        let mut total = 1usize;
        for label in &labels {
            if label.is_empty() {
                return Err(NameError::EmptyLabel);
            }
            if label.len() > 63 {
                return Err(NameError::LabelTooLong);
            }
            if !label.bytes().all(is_valid_label_byte) {
                return Err(NameError::InvalidCharacter);
            }
            total += label.len() + 1;
        }
        if total > 253 {
            return Err(NameError::NameTooLong);
        }
        Ok(Self {
            labels: labels.into_iter().map(|l| l.to_ascii_lowercase()).collect(),
        })
    }

    pub fn parse(input: &str) -> Result<Self, NameError> {
        let trimmed = input.trim().trim_end_matches('.');
        if trimmed.is_empty() {
            return Ok(Self::root());
        }
        // A trailing dot is the root label; a leading dot is invalid.
        let labels: Vec<String> = trimmed.split('.').map(|s| s.to_string()).collect();
        Self::from_labels(labels)
    }

    pub fn labels(&self) -> &[String] {
        &self.labels
    }

    pub fn is_root(&self) -> bool {
        self.labels.is_empty()
    }

    pub fn label_count(&self) -> usize {
        self.labels.len()
    }

    pub fn to_fqdn(&self) -> String {
        if self.is_root() {
            ".".to_string()
        } else {
            format!("{}.", self.labels.join("."))
        }
    }

    /// Checks whether `self` is `suffix` itself or a subdomain of it.
    pub fn is_subdomain_of(&self, suffix: &Name) -> bool {
        if suffix.labels.len() > self.labels.len() {
            return false;
        }
        let offset = self.labels.len() - suffix.labels.len();
        self.labels[offset..] == suffix.labels[..]
    }

    /// Returns the domain with the first label removed (used for CNAME chain walking).
    pub fn parent(&self) -> Option<Name> {
        if self.labels.is_empty() {
            return None;
        }
        Some(Name {
            labels: self.labels[1..].to_vec(),
        })
    }

    /// Serialised length in bytes including the terminating zero label.
    pub fn wire_len(&self) -> usize {
        self.labels.iter().map(|l| l.len() + 1).sum::<usize>() + 1
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        for label in &self.labels {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
    }

    /// Decodes a (possibly compressed) name. `pos` is advanced past the on-wire name.
    pub fn decode(buf: &[u8], pos: &mut usize) -> Result<Name, NameError> {
        let mut labels = Vec::new();
        let mut cursor = *pos;
        let mut jumped = false;
        let mut jumps = 0usize;
        // Running wire length (each label costs `len + 1`, plus the terminating root byte).
        // Checked while decoding so a compression chain can never allocate an unbounded number
        // of labels before the 253-byte limit is enforced.
        let mut wire_len = 1usize;

        loop {
            let len = *buf.get(cursor).ok_or(NameError::UnexpectedEof)? as usize;
            match len & 0xC0 {
                0x00 => {
                    cursor += 1;
                    if len == 0 {
                        if !jumped {
                            *pos = cursor;
                        }
                        break;
                    }
                    if len > 63 || labels.len() >= 128 {
                        return Err(NameError::NameTooLong);
                    }
                    wire_len += len + 1;
                    if wire_len > 253 {
                        return Err(NameError::NameTooLong);
                    }
                    let end = cursor + len;
                    let slice = buf.get(cursor..end).ok_or(NameError::UnexpectedEof)?;
                    let label = std::str::from_utf8(slice)
                        .map_err(|_| NameError::InvalidCharacter)?
                        .to_ascii_lowercase();
                    if !label.bytes().all(is_valid_label_byte) {
                        return Err(NameError::InvalidCharacter);
                    }
                    labels.push(label);
                    cursor = end;
                }
                0xC0 => {
                    let ptr_byte = *buf.get(cursor + 1).ok_or(NameError::UnexpectedEof)? as usize;
                    let target = ((len & 0x3F) << 8) | ptr_byte;
                    // RFC 1035 §4.1.4: a pointer must point strictly backwards. Allowing a
                    // forward pointer creates self-sustaining chains that re-read the same
                    // labels until the jump counter trips, amplifying a tiny packet into a
                    // huge allocation (remote OOM).
                    if target >= cursor {
                        return Err(NameError::Truncated);
                    }
                    if !jumped {
                        *pos = cursor + 2;
                        jumped = true;
                    }
                    jumps += 1;
                    if jumps > 64 {
                        return Err(NameError::CompressionLoop);
                    }
                    cursor = target;
                }
                _ => return Err(NameError::InvalidCharacter),
            }
        }

        Ok(Name { labels })
    }
}

fn is_valid_label_byte(b: u8) -> bool {
    // Wire-format labels may contain arbitrary octets in theory; we accept printable ASCII
    // plus underscore/dash, which covers all real-world names and keeps logs safe.
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'_'
                | b'.'
                | b'*'
                | b'@'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'+'
                | b'='
                | b'^'
                | b'`'
                | b'{'
                | b'}'
                | b'~'
        )
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_root() {
            return f.write_str(".");
        }
        f.write_str(&self.labels.join("."))
    }
}

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_display() {
        let n = Name::parse("Example.COM.").unwrap();
        assert_eq!(n.to_string(), "example.com");
        assert_eq!(n.label_count(), 2);
        assert!(n.is_subdomain_of(&Name::parse("com").unwrap()));
        assert!(n.is_subdomain_of(&n));
        assert!(!Name::parse("com").unwrap().is_subdomain_of(&n));
    }

    #[test]
    fn rejects_invalid() {
        assert!(Name::parse("a..b").is_err());
        assert!(Name::parse(&"a".repeat(64)).is_err());
        assert!(Name::parse("bad label with space").is_err());
    }

    #[test]
    fn encode_decode_roundtrip() {
        let n = Name::parse("sub.example.com").unwrap();
        let mut buf = Vec::new();
        n.encode(&mut buf);
        let mut pos = 0;
        let d = Name::decode(&buf, &mut pos).unwrap();
        assert_eq!(n, d);
        assert_eq!(pos, buf.len());
    }

    #[test]
    fn decode_compression_pointer() {
        // "example.com" at offset 0, then a pointer to it.
        let mut buf = Vec::new();
        Name::parse("example.com").unwrap().encode(&mut buf);
        let ptr_offset = buf.len();
        buf.push(0xC0);
        buf.push(0x00);
        // name "sub" + pointer
        let mut buf2 = Vec::new();
        buf2.push(3);
        buf2.extend_from_slice(b"sub");
        buf2.extend_from_slice(&buf);
        let mut pos = 0;
        let name = Name::decode(&buf2, &mut pos).unwrap();
        assert_eq!(name.to_string(), "sub.example.com");
        let mut pos2 = 0;
        assert_eq!(
            Name::decode(&buf2, &mut pos2).unwrap().to_string(),
            "sub.example.com"
        );
        // pointer at ptr_offset resolves to example.com
        let mut pos3 = ptr_offset;
        assert_eq!(
            Name::decode(&buf, &mut pos3).unwrap().to_string(),
            "example.com"
        );
    }

    #[test]
    fn reject_pointer_loop() {
        let buf = vec![0xC0, 0x00];
        let mut pos = 0;
        assert!(Name::decode(&buf, &mut pos).is_err());
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    #[test]
    fn forward_compression_pointer_is_rejected() {
        // Pointer at offset 0 pointing to offset 3 (itself + 3): forward references are invalid
        // and previously enabled small-packet allocation amplification.
        let buf = vec![0xC0, 0x03, 0x00, 0xC0, 0x00];
        let mut pos = 0;
        assert!(Name::decode(&buf, &mut pos).is_err());
    }

    #[test]
    fn overlong_label_chain_is_rejected_early() {
        let mut buf = Vec::new();
        // 200 one-byte labels: wire length > 253, must fail before building 200 Strings.
        for _ in 0..200 {
            buf.push(1);
            buf.push(b'a');
        }
        buf.push(0);
        let mut pos = 0;
        assert_eq!(Name::decode(&buf, &mut pos), Err(NameError::NameTooLong));
    }
}
