//! Naming rules for snapshot groups and members, shared by the local and cloud backends.

use super::SnapshotId;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Maximum byte length of a snapshot group, member alias, or selector name.
pub const MAX_SNAPSHOT_NAME_BYTES: usize = 128;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Validate a bare snapshot group, alias, or member selector identifier.
///
/// Enforces portable ASCII naming across Unix, Windows, CLI selectors, and cloud
/// HTTP routes: `1..=128` ASCII letters, digits, `-`, `_`, or `.`, starting with
/// an ASCII letter or digit, not ending with `.`, and not using reserved Windows
/// device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1` to `COM9`, `LPT1` to `LPT9`).
pub fn validate_snapshot_selector_name(name: &str, kind: &str) -> Result<(), String> {
    let first = name.as_bytes().first().copied();
    if name.len() > MAX_SNAPSHOT_NAME_BYTES
        || !first.is_some_and(|byte| byte.is_ascii_alphanumeric())
        || name.ends_with('.')
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
    {
        return Err(format!(
            "invalid {kind} '{name}': use 1 to {MAX_SNAPSHOT_NAME_BYTES} ASCII letters, digits, '-', '_' or '.', start with a letter or digit, and do not end with '.'"
        ));
    }

    // Reject device names even on Unix so selectors remain portable to Windows.
    let stem = name.split('.').next().unwrap_or(name).to_ascii_uppercase();
    if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && matches!(stem.as_bytes()[3], b'1'..=b'9'))
    {
        return Err(format!("invalid {kind} '{name}': reserved device name"));
    }

    Ok(())
}

/// Returns true when `value` has the canonical hyphenated UUID shape (`8-4-4-4-12` ASCII hex).
fn looks_like_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

/// Validate a snapshot group member's friendly name (alias).
///
/// Rejects stable `snap_<32-hex>` IDs so aliases can never shadow content-derived
/// checkpoint IDs. Local histories allow UUID-shaped names (for example when
/// higher-level orchestrators use sandbox UUIDs as local group identifiers); cloud
/// snapshot groups additionally reject UUIDs via [`validate_cloud_snapshot_member_name`].
pub fn validate_snapshot_member_name(name: &str) -> Result<(), String> {
    validate_snapshot_selector_name(name, "snapshot name")?;
    if SnapshotId::new(name).is_ok() {
        return Err("a snapshot's friendly name must not be a stable snapshot ID".into());
    }
    Ok(())
}

/// Validate a cloud snapshot group member's friendly name (alias).
///
/// Enforces [`validate_snapshot_member_name`] and additionally rejects UUID-shaped
/// names so aliases can never collide with cloud snapshot UUIDs.
pub fn validate_cloud_snapshot_member_name(name: &str) -> Result<(), String> {
    validate_snapshot_member_name(name)?;
    if looks_like_uuid(name) {
        return Err("a snapshot's friendly name must not be a UUID".into());
    }
    Ok(())
}

/// Validate a snapshot group name.
///
/// Rejects reserved digest prefixes (`sha256`, `sha512`) and stable `snap_<32-hex>`
/// checkpoint IDs so group names never collide with snapshot identifier namespaces.
/// Cloud snapshot groups additionally reject UUIDs via [`validate_cloud_snapshot_group_name`].
pub fn validate_snapshot_group_name(name: &str) -> Result<(), String> {
    validate_snapshot_selector_name(name, "group")?;
    if matches!(name, "sha256" | "sha512") || SnapshotId::new(name).is_ok() {
        return Err(format!(
            "invalid group name '{name}': reserved snapshot identifier namespace"
        ));
    }
    Ok(())
}

/// Validate a cloud snapshot group name.
///
/// Enforces [`validate_snapshot_group_name`] and additionally rejects UUID-shaped
/// names so cloud group names never collide with cloud group UUIDs.
pub fn validate_cloud_snapshot_group_name(name: &str) -> Result<(), String> {
    validate_snapshot_group_name(name)?;
    if looks_like_uuid(name) {
        return Err(format!(
            "invalid group name '{name}': UUID-shaped names are reserved for snapshot group IDs"
        ));
    }
    Ok(())
}

/// Parse a qualified `group:member` selector if both parts satisfy selector naming rules.
pub fn parse_snapshot_group_member(selector: &str) -> Option<(&str, &str)> {
    let (group, member) = selector.split_once(':')?;
    if validate_snapshot_group_name(group).is_ok()
        && validate_snapshot_selector_name(member, "snapshot selector").is_ok()
    {
        Some((group, member))
    } else {
        None
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_group_and_member_names() {
        for name in ["v1", "dev-env", "release_2026.01", "A0", "0-base"] {
            assert!(validate_snapshot_group_name(name).is_ok(), "{name}");
            assert!(validate_snapshot_member_name(name).is_ok(), "{name}");
        }
        let max_len = "a".repeat(MAX_SNAPSHOT_NAME_BYTES);
        assert!(validate_snapshot_group_name(&max_len).is_ok());
        assert!(validate_snapshot_member_name(&max_len).is_ok());
    }

    #[test]
    fn rejects_invalid_characters_lengths_and_device_names() {
        let too_long = "a".repeat(MAX_SNAPSHOT_NAME_BYTES + 1);
        for bad in [
            "",
            " ",
            "has space",
            "café",
            ".hidden",
            "-leading-dash",
            "_leading-underscore",
            "trailing.",
            "a/b",
            "a\\b",
            "a:b",
            "CON",
            "nul.txt",
            "com1",
            "LPT9.bak",
            too_long.as_str(),
        ] {
            assert!(validate_snapshot_group_name(bad).is_err(), "group: {bad}");
            assert!(validate_snapshot_member_name(bad).is_err(), "member: {bad}");
        }
    }

    #[test]
    fn rejects_reserved_snapshot_id_and_digest_namespaces() {
        let stable_id = format!("snap_{}", "a".repeat(32));
        assert!(validate_snapshot_group_name(&stable_id).is_err());
        assert!(validate_snapshot_member_name(&stable_id).is_err());
        assert!(validate_snapshot_selector_name(&stable_id, "checkpoint selector").is_ok());

        for reserved in ["sha256", "sha512"] {
            assert!(validate_snapshot_group_name(reserved).is_err());
            assert!(validate_snapshot_member_name(reserved).is_ok());
        }

        let uuid_name = "11111111-2222-3333-4444-555555555555";
        assert!(validate_snapshot_group_name(uuid_name).is_ok());
        assert!(validate_snapshot_member_name(uuid_name).is_ok());
        assert!(validate_cloud_snapshot_group_name(uuid_name).is_err());
        assert!(validate_cloud_snapshot_member_name(uuid_name).is_err());
        assert!(validate_snapshot_selector_name(uuid_name, "checkpoint selector").is_ok());
        assert_eq!(
            parse_snapshot_group_member(&format!("app:{uuid_name}")),
            Some(("app", uuid_name))
        );
        assert_eq!(
            parse_snapshot_group_member(&format!("{uuid_name}:v1")),
            Some((uuid_name, "v1"))
        );
    }
}
