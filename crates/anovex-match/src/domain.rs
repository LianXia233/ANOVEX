//! Domain name matcher: exact, suffix, keyword and regex.

use std::collections::HashSet;

use regex::Regex;

#[derive(Debug, Clone)]
pub struct DomainMatcher {
    exact: HashSet<String>,
    suffix: HashSet<String>,
    keywords: Vec<String>,
    regexes: Vec<Regex>,
    empty: bool,
}

impl DomainMatcher {
    pub fn build(
        exact: &[String],
        suffix: &[String],
        keyword: &[String],
        regex: &[String],
    ) -> Result<Self, String> {
        let mut exact_set = HashSet::with_capacity(exact.len());
        for d in exact {
            let normalized = normalize(d)?;
            exact_set.insert(normalized);
        }
        let mut suffix_set = HashSet::with_capacity(suffix.len());
        for d in suffix {
            let normalized = normalize(d)?;
            suffix_set.insert(normalized);
        }
        let keywords: Vec<String> = keyword.iter().map(|k| k.to_ascii_lowercase()).collect();
        let mut regexes = Vec::with_capacity(regex.len());
        for pattern in regex {
            let re = Regex::new(pattern)
                .map_err(|e| format!("invalid domain regex `{pattern}`: {e}"))?;
            regexes.push(re);
        }
        let empty = exact_set.is_empty()
            && suffix_set.is_empty()
            && keywords.is_empty()
            && regexes.is_empty();
        Ok(Self {
            exact: exact_set,
            suffix: suffix_set,
            keywords,
            regexes,
            empty,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.empty
    }

    pub fn len(&self) -> usize {
        self.exact.len() + self.suffix.len() + self.keywords.len() + self.regexes.len()
    }

    /// `domain` must be lowercase without a trailing dot.
    pub fn matches(&self, domain: &str) -> bool {
        if self.empty || domain.is_empty() {
            return false;
        }
        if self.exact.contains(domain) {
            return true;
        }
        if !self.suffix.is_empty() && self.matches_suffix(domain) {
            return true;
        }
        if !self.keywords.is_empty() && self.keywords.iter().any(|k| domain.contains(k.as_str())) {
            return true;
        }
        self.regexes.iter().any(|re| re.is_match(domain))
    }

    fn matches_suffix(&self, domain: &str) -> bool {
        let bytes = domain.as_bytes();
        // Walk label boundaries from the left: check each suffix in turn.
        let mut start = 0usize;
        loop {
            let candidate = &domain[start..];
            if self.suffix.contains(candidate) {
                return true;
            }
            match bytes[start..].iter().position(|b| *b == b'.') {
                Some(offset) => {
                    start += offset + 1;
                    if start >= bytes.len() {
                        return false;
                    }
                }
                None => return false,
            }
        }
    }
}

fn normalize(input: &str) -> Result<String, String> {
    let trimmed = input.trim().trim_end_matches('.').trim_start_matches('.');
    if trimmed.is_empty() {
        return Err(format!("empty domain pattern `{input}`"));
    }
    if trimmed.contains(' ') {
        return Err(format!("domain pattern `{input}` contains whitespace"));
    }
    Ok(trimmed.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_and_suffix() {
        let m = DomainMatcher::build(
            &["exact.example.com".into()],
            &["example.org".into()],
            &[],
            &[],
        )
        .unwrap();
        assert!(m.matches("exact.example.com"));
        assert!(!m.matches("sub.exact.example.com"));
        assert!(m.matches("example.org"));
        assert!(m.matches("a.b.example.org"));
        assert!(!m.matches("notexample.org"));
        assert!(!m.matches("example.org.evil"));
    }

    #[test]
    fn dot_prefixed_suffix_normalized() {
        let m = DomainMatcher::build(&[], &[".Foo.COM.".into()], &[], &[]).unwrap();
        assert!(m.matches("foo.com"));
        assert!(m.matches("x.foo.com"));
        assert!(!m.matches("xfoo.com"));
    }

    #[test]
    fn keyword_and_regex() {
        let m = DomainMatcher::build(&[], &[], &["ads".into()], &[r"^track\d+\.".into()]).unwrap();
        assert!(m.matches("my-ads-server.net"));
        assert!(m.matches("track42.example.com"));
        assert!(!m.matches("example.com"));
    }
}
