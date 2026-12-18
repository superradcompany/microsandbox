//! Host name normalization shared by policy matching, DNS, SNI, and secret substitution.

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Strip the single trailing dot of a fully qualified host name.
///
/// One trailing dot is the FQDN form of a name. Every further dot would be an empty label, which
/// is not a valid host name, so those dots are left in place: the result then fails to match any
/// rule or certificate name instead of being treated as the same host.
pub(crate) fn strip_fqdn_dot(host: &str) -> &str {
    host.strip_suffix('.').unwrap_or(host)
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_exactly_one_trailing_dot() {
        assert_eq!(strip_fqdn_dot("example.com"), "example.com");
        assert_eq!(strip_fqdn_dot("example.com."), "example.com");
        assert_eq!(strip_fqdn_dot("example.com.."), "example.com.");
        assert_eq!(strip_fqdn_dot("example.com..."), "example.com..");
    }

    #[test]
    fn handles_degenerate_input() {
        assert_eq!(strip_fqdn_dot(""), "");
        assert_eq!(strip_fqdn_dot("."), "");
        assert_eq!(strip_fqdn_dot(".."), ".");
    }
}
