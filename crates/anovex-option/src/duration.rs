//! Human-friendly duration values, compatible with the reference project's `"5s"` style
//! and with plain integers (interpreted as seconds).

use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, PartialOrd, Ord)]
pub struct DurationValue(pub Duration);

impl DurationValue {
    pub const fn from_secs(secs: u64) -> Self {
        DurationValue(Duration::from_secs(secs))
    }

    pub const fn from_millis(ms: u64) -> Self {
        DurationValue(Duration::from_millis(ms))
    }

    pub fn get(self) -> Duration {
        self.0
    }

    pub fn as_secs(self) -> u64 {
        self.0.as_secs()
    }

    pub fn is_zero(self) -> bool {
        self.0.is_zero()
    }
}

impl From<Duration> for DurationValue {
    fn from(d: Duration) -> Self {
        DurationValue(d)
    }
}

impl From<DurationValue> for Duration {
    fn from(v: DurationValue) -> Self {
        v.0
    }
}

impl fmt::Display for DurationValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", format_duration(self.0))
    }
}

pub fn format_duration(d: Duration) -> String {
    let ms = d.as_millis();
    if ms == 0 {
        return "0s".to_string();
    }
    if ms.is_multiple_of(3_600_000) {
        format!("{}h", ms / 3_600_000)
    } else if ms.is_multiple_of(60_000) {
        format!("{}m", ms / 60_000)
    } else if ms.is_multiple_of(1000) {
        format!("{}s", ms / 1000)
    } else {
        format!("{ms}ms")
    }
}

/// Parses Go-style duration strings: `300ms`, `1.5s`, `5s`, `2m`, `1h30m`, `30` (seconds).
pub fn parse_duration(input: &str) -> Result<Duration, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("empty duration".into());
    }
    // Plain number -> seconds, matching the reference project's numeric form.
    if s.chars().all(|c| c.is_ascii_digit()) {
        let secs: u64 = s
            .parse()
            .map_err(|_| format!("invalid duration `{input}`"))?;
        return Ok(Duration::from_secs(secs));
    }
    let mut total = Duration::ZERO;
    let bytes = s.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        // number part
        let num_start = idx;
        while idx < bytes.len() && (bytes[idx].is_ascii_digit() || bytes[idx] == b'.') {
            idx += 1;
        }
        if idx == num_start {
            return Err(format!(
                "invalid duration `{input}`: expected number at offset {idx}"
            ));
        }
        let num: f64 = s[num_start..idx]
            .parse()
            .map_err(|_| format!("invalid duration `{input}`: bad number"))?;
        // unit part
        let unit_start = idx;
        while idx < bytes.len() && !bytes[idx].is_ascii_digit() && bytes[idx] != b'.' {
            idx += 1;
        }
        let unit = &s[unit_start..idx];
        let nanos_per_unit: f64 = match unit {
            "ns" => 1.0,
            "us" | "µs" => 1_000.0,
            "ms" => 1_000_000.0,
            "s" | "" => 1_000_000_000.0,
            "m" => 60.0 * 1_000_000_000.0,
            "h" => 3_600.0 * 1_000_000_000.0,
            "d" => 86_400.0 * 1_000_000_000.0,
            other => {
                return Err(format!(
                    "invalid duration `{input}`: unknown unit `{other}`"
                ))
            }
        };
        let nanos = num * nanos_per_unit;
        if !nanos.is_finite() || nanos < 0.0 {
            return Err(format!("invalid duration `{input}`: out of range"));
        }
        total += Duration::from_nanos(nanos as u64);
    }
    Ok(total)
}

impl<'de> Deserialize<'de> for DurationValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = DurationValue;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a duration string (\"5s\") or integer seconds")
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                parse_duration(v).map(DurationValue).map_err(E::custom)
            }

            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(DurationValue(Duration::from_secs(v)))
            }

            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                if v < 0 {
                    return Err(E::custom("duration must not be negative"));
                }
                Ok(DurationValue(Duration::from_secs(v as u64)))
            }

            fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
                if v < 0.0 || !v.is_finite() {
                    return Err(E::custom("duration must be a finite positive number"));
                }
                Ok(DurationValue(Duration::from_secs_f64(v)))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

impl Serialize for DurationValue {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&format_duration(self.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_simple() {
        assert_eq!(parse_duration("5s").unwrap(), Duration::from_secs(5));
        assert_eq!(parse_duration("300ms").unwrap(), Duration::from_millis(300));
        assert_eq!(parse_duration("2m").unwrap(), Duration::from_secs(120));
        assert_eq!(parse_duration("1.5s").unwrap(), Duration::from_millis(1500));
        assert_eq!(parse_duration("30").unwrap(), Duration::from_secs(30));
    }

    #[test]
    fn parse_compound() {
        assert_eq!(parse_duration("1h30m").unwrap(), Duration::from_secs(5400));
        assert_eq!(parse_duration("1m10s").unwrap(), Duration::from_secs(70));
    }

    #[test]
    fn reject_garbage() {
        assert!(parse_duration("abc").is_err());
        assert!(parse_duration("5x").is_err());
        assert!(parse_duration("").is_err());
    }

    #[test]
    fn format_roundtrip() {
        assert_eq!(format_duration(Duration::from_secs(5400)), "90m");
        assert_eq!(format_duration(Duration::from_millis(1500)), "1500ms");
    }

    #[test]
    fn serde_accepts_string_and_int() {
        #[derive(serde::Deserialize)]
        struct W {
            a: DurationValue,
            b: DurationValue,
        }
        let w: W = toml::from_str("a = \"5s\"\nb = 30\n").unwrap();
        assert_eq!(w.a.get(), Duration::from_secs(5));
        assert_eq!(w.b.get(), Duration::from_secs(30));
    }
}
