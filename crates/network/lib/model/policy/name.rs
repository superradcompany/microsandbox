//! Validated DNS name type used in [`super::Destination`] rules.
//!
//! Rules stored on a [`NetworkPolicy`] identify hosts by string, and
//! user input reaches the policy through several paths (programmatic
//! construction, JSON deserialization, CLI-supplied JSON). Each path
//! used to re-apply the same ad-hoc canonicalization (lowercase, trim
//! trailing dot, strip leading dot for suffixes) and it was easy to
//! miss — struct-literal construction, in particular, bypassed every
//! entry point and silently produced rules that never matched.
//!
//! [`DomainName`] closes that gap. The inner field is private and the
//! only way to build one is via [`str::parse`] (or serde, which routes
//! through the same parser), so the canonical form is a type-level
//! invariant rather than a convention. Matching code then collapses
//! to byte equality on the pre-canonicalized string, or to a
//! label-by-label comparison when the name holds wildcards.
//!
//! Validation is delegated to `hickory_proto::rr::Name`, which accepts
//! the real-world DNS label grammar (RFC 2181 §11) rather than the
//! stricter "preferred name syntax" of RFC 1035 §2.3.1 / RFC 1123
//! §2.1. That lets `_service._tcp.example.com`, DKIM selectors, and
//! similarly underscore-bearing names through, matching what the
//! sandbox's DNS interceptor will actually resolve on the wire.
//!
//! [`NetworkPolicy`]: super::NetworkPolicy

use std::fmt;
use std::str::FromStr;

use hickory_proto::ProtoError;
use hickory_proto::rr::Name;
use serde::{Deserialize, Serialize};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Canonical DNS name used in network policy rules.
///
/// Strictly a hostname — port suffixes, userinfo, schemes, paths,
/// queries, and fragments are rejected at parse time so a rule can
/// never end up "matching" a name no DNS responder will ever return.
///
/// Constructed via `str::parse` or `TryFrom<String>`; both route through
/// the same validation and canonicalization. The inner form is
/// lowercased ASCII with no leading or trailing dots — the same form
/// the DNS interceptor stores on the resolved-hostname cache, which
/// lets match-time comparisons be byte-equal rather than
/// case-insensitive.
///
/// A label may hold wildcards: `?` stands for exactly one character and
/// `*` for zero or more. Neither stands for a dot, so a wildcard never
/// spans labels: `crl*.example.com` covers `crl1.example.com` but not
/// `crl.a.example.com`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DomainName(String);

/// Errors reported when a string cannot be turned into a [`DomainName`].
#[derive(Debug, Clone, thiserror::Error)]
pub enum DomainNameError {
    /// Input was empty (or contained only dots).
    #[error("domain name is empty")]
    Empty,

    /// Input failed the DNS label grammar check (bad length, control
    /// chars, invalid UTF-8 for an ASCII name, etc.).
    #[error("invalid domain name: {0}")]
    Invalid(#[from] ProtoError),

    /// Suffix pattern resolves to a single DNS label (e.g. `com`,
    /// `local`, `internal`), not counting labels made only of wildcards
    /// (`*.com`). A label-aware suffix matcher treats this as "match
    /// every subdomain under that TLD," which is almost never the
    /// operator's intent. Add at least one parent label (e.g.
    /// `corp.internal`, `myco.com`).
    #[error(
        "suffix `{raw}` would match every domain under a TLD; \
         add at least one parent label to scope it (e.g. `myco.com`)"
    )]
    SuffixTooBroad { raw: String },
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl DomainName {
    /// Borrow the canonical string form. The returned slice has no
    /// trailing dot and is lowercased ASCII.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns `true` if any label holds a `*` or `?` wildcard.
    pub fn has_wildcard(&self) -> bool {
        self.0.contains(is_wildcard)
    }

    /// Returns `true` if `hostname` is this name or fits its wildcards.
    ///
    /// `hostname` must be in the canonical form the DNS cache stores:
    /// lowercase, without a trailing dot.
    pub fn matches(&self, hostname: &str) -> bool {
        if !self.has_wildcard() {
            return hostname == self.0;
        }

        let mut labels = hostname.split('.');
        let labels_match = self.0.split('.').all(|pattern| {
            labels
                .next()
                .is_some_and(|label| label_matches(pattern, label))
        });

        labels_match && labels.next().is_none()
    }

    /// Returns `true` if `hostname` matches this name or is below a name
    /// that does.
    ///
    /// The match is label-aligned, so `evilexample.com` is not below
    /// `example.com`. Something must come before the dot, so the
    /// leading-dot hostname `.example.com` does not match either.
    pub fn matches_suffix(&self, hostname: &str) -> bool {
        let parent_dots = self.0.matches('.').count();

        // Split only at a dot: the SNI is guest input, and slicing it at a
        // computed offset would panic inside a multi-byte character.
        match hostname.rmatch_indices('.').nth(parent_dots) {
            Some((dot, _)) => dot > 0 && self.matches(&hostname[dot + 1..]),
            None => self.matches(hostname),
        }
    }

    /// Validate this name for use as a [`Destination::DomainSuffix`]
    /// target and return it unchanged on success.
    ///
    /// Returns [`DomainNameError::SuffixTooBroad`] when the name is a
    /// single DNS label (e.g. `com`, `local`, `internal`). The
    /// label-aware suffix matcher would otherwise treat such a name
    /// as "match every host under that TLD" which is almost certainly
    /// not what the operator meant. Use a multi-label suffix
    /// (`myco.com`, `corp.internal`) instead. Labels made only of
    /// wildcards don't count: `*.com` is as broad as `com`.
    ///
    /// Domains intended for exact-match rules are unaffected: use
    /// `Destination::Domain` for those.
    ///
    /// [`Destination::DomainSuffix`]: super::Destination::DomainSuffix
    pub fn try_into_suffix(self) -> Result<Self, DomainNameError> {
        let scoping_labels = self
            .0
            .split('.')
            .filter(|label| !label.chars().all(is_wildcard))
            .count();

        if scoping_labels > 1 {
            Ok(self)
        } else {
            Err(DomainNameError::SuffixTooBroad {
                raw: self.0.clone(),
            })
        }
    }
}

impl FromStr for DomainName {
    type Err = DomainNameError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        // Leading-dot acceptance is ergonomic for suffixes
        // (`.example.com`). Trailing-dot acceptance matches FQDN
        // inputs coming from DNS responses or hand-typed FQDNs.
        let trimmed = s.trim_start_matches('.').trim_end_matches('.');
        if trimmed.is_empty() {
            return Err(DomainNameError::Empty);
        }

        // hickory accepts `*` only as a whole label, so check the name with
        // a letter in place of each wildcard. Two forms are checked as they
        // are: an escaped character (`\*`) is a literal one, and a name
        // without letters (`10.0.0.1?`) is a mistyped address, which only a
        // CIDR rule can match.
        let is_literal = trimmed.contains('\\') || !trimmed.contains(char::is_alphabetic);
        let checked = if is_literal {
            trimmed.to_string()
        } else {
            trimmed.replace(is_wildcard, "a")
        };

        // Validate via hickory. We discard the parsed Name and keep
        // the lowercased ASCII string so matching is a plain `==`
        // against the cache entries.
        let _name: Name = checked.parse()?;
        Ok(Self(trimmed.to_ascii_lowercase()))
    }
}

impl TryFrom<String> for DomainName {
    type Error = DomainNameError;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl TryFrom<&str> for DomainName {
    type Error = DomainNameError;

    fn try_from(s: &str) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl From<DomainName> for String {
    fn from(name: DomainName) -> Self {
        name.0
    }
}

impl fmt::Display for DomainName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn is_wildcard(c: char) -> bool {
    matches!(c, '*' | '?')
}

/// Match one hostname label against one label of a name with wildcards.
fn label_matches(pattern: &str, label: &str) -> bool {
    let (pattern, label) = (pattern.as_bytes(), label.as_bytes());
    let (mut p, mut l) = (0, 0);

    // The last `*` seen: the position after it, and where the text it covers ends.
    let mut star: Option<(usize, usize)> = None;

    while l < label.len() {
        match pattern.get(p) {
            Some(b'*') => {
                p += 1;
                star = Some((p, l));
            }
            Some(&c) if c == b'?' || c == label[l] => {
                p += 1;
                l += 1;
            }
            // Mismatch: let the last `*` cover one more character and try again.
            _ => {
                let Some((after_star, covered)) = star else {
                    return false;
                };
                p = after_star;
                l = covered + 1;
                star = Some((after_star, l));
            }
        }
    }

    !label.is_empty() && pattern[p..].iter().all(|&c| c == b'*')
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_lowercase_name() {
        let name: DomainName = "pypi.org".parse().unwrap();
        assert_eq!(name.as_str(), "pypi.org");
    }

    #[test]
    fn canonicalizes_case_and_trailing_dot() {
        let name: DomainName = "PyPI.Org.".parse().unwrap();
        assert_eq!(name.as_str(), "pypi.org");
    }

    #[test]
    fn strips_leading_dot_for_suffix_ergonomics() {
        let name: DomainName = ".pythonhosted.org".parse().unwrap();
        assert_eq!(name.as_str(), "pythonhosted.org");
    }

    #[test]
    fn canonical_form_is_idempotent() {
        let once: DomainName = "Example.COM.".parse().unwrap();
        let twice: DomainName = once.as_str().parse().unwrap();
        assert_eq!(once, twice);
    }

    #[test]
    fn accepts_underscore_labels() {
        // SRV / DKIM / Kubernetes names rely on underscore labels
        // (RFC 2181 §11). Rejecting them would break real-world
        // policy inputs.
        let name: DomainName = "_http._tcp.example.com".parse().unwrap();
        assert_eq!(name.as_str(), "_http._tcp.example.com");
    }

    #[test]
    fn accepts_wildcards_inside_a_label() {
        for raw in [
            "lic0?.corp.example",
            "crl*.example.com",
            "ec2-*-api.example.com",
            "?*.example.com",
            "a.*.example.com",
        ] {
            let name: DomainName = raw.to_uppercase().parse().unwrap();
            assert_eq!(name.as_str(), raw);

            let json = serde_json::to_string(&name).unwrap();
            assert_eq!(serde_json::from_str::<DomainName>(&json).unwrap(), name);
        }
    }

    #[test]
    fn wildcards_do_not_loosen_the_name_grammar() {
        for bad in [
            // Rules match addresses by CIDR, so this would never match.
            "10.0.0.1?",
            "192.168.1*.1",
            // An escaped character is a literal one, not a wildcard.
            r"crl\*.example.com",
            "crl* .example.com",
            "crl*.example.com:443",
            "https://crl*.example.com",
            "crl*..example.com",
        ] {
            assert!(
                bad.parse::<DomainName>().is_err(),
                "expected `{bad}` to be rejected"
            );
        }
    }

    #[test]
    fn rejects_empty_input() {
        assert!(matches!(
            "".parse::<DomainName>(),
            Err(DomainNameError::Empty)
        ));
        assert!(matches!(
            "...".parse::<DomainName>(),
            Err(DomainNameError::Empty)
        ));
    }

    #[test]
    fn rejects_whitespace_in_labels() {
        assert!("foo bar.example".parse::<DomainName>().is_err());
    }

    #[test]
    fn serde_round_trip_preserves_canonical_form() {
        let name: DomainName = ".PyPI.Org.".parse().unwrap();
        let json = serde_json::to_string(&name).unwrap();
        assert_eq!(json, r#""pypi.org""#);
        let back: DomainName = serde_json::from_str(&json).unwrap();
        assert_eq!(back, name);
    }

    #[test]
    fn serde_deserialize_validates() {
        assert!(serde_json::from_str::<DomainName>(r#""foo bar.example""#).is_err());
        assert!(serde_json::from_str::<DomainName>(r#""""#).is_err());
    }

    #[test]
    fn try_into_suffix_accepts_multilabel_names() {
        let name: DomainName = "example.com".parse().unwrap();
        let suffix = name.try_into_suffix().unwrap();
        assert_eq!(suffix.as_str(), "example.com");

        let deep: DomainName = "api.staging.example.com".parse().unwrap();
        let suffix = deep.try_into_suffix().unwrap();
        assert_eq!(suffix.as_str(), "api.staging.example.com");
    }

    #[test]
    fn try_into_suffix_rejects_single_label_tlds() {
        for raw in ["com", "local", "internal", "intranet", "lan"] {
            let name: DomainName = raw.parse().unwrap();
            let err = name.try_into_suffix().unwrap_err();
            assert!(
                matches!(&err, DomainNameError::SuffixTooBroad { raw: r } if r == raw),
                "expected SuffixTooBroad for `{raw}`, got {err:?}"
            );
            let msg = err.to_string();
            assert!(
                msg.contains("match every domain"),
                "error message should explain blast radius, got: {msg}"
            );
        }
    }

    #[test]
    fn try_into_suffix_does_not_count_wildcard_only_labels() {
        for raw in ["*.com", "?*.com", "*.*.com", "crl*"] {
            let name: DomainName = raw.parse().unwrap();
            assert!(
                matches!(
                    name.try_into_suffix(),
                    Err(DomainNameError::SuffixTooBroad { .. })
                ),
                "expected `{raw}` to be too broad"
            );
        }

        for raw in ["crl*.com", "*.corp.internal"] {
            let name: DomainName = raw.parse().unwrap();
            assert_eq!(name.try_into_suffix().unwrap().as_str(), raw);
        }
    }

    #[test]
    fn rejects_url_decorations() {
        for bad in [
            "bar.example:443",       // host:port
            "user@example.com",      // userinfo@host
            "user:pass@example.com", // userinfo:pass@host
            "https://example.com",   // scheme://host
            "example.com/path",      // host/path
            "example.com?q=1",       // host?query
            "example.com#frag",      // host#fragment
        ] {
            assert!(
                bad.parse::<DomainName>().is_err(),
                "expected `{bad}` to be rejected"
            );
            let json = serde_json::to_string(bad).unwrap();
            assert!(
                serde_json::from_str::<DomainName>(&json).is_err(),
                "expected serde to reject `{bad}`"
            );
        }
    }
}
