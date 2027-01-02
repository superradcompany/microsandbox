//! Operator-owned secret-store configuration.

use microsandbox_types::ConfigPatch;
use serde::{Deserialize, Serialize};

use crate::secret_store::SecretStoreMode;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Host-owned secret-store settings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[derive(ConfigPatch)]
#[config_patch(serde)]
pub struct HostSecretsConfig {
    /// Default host secret-store backend (`keyring` or `file`).
    /// `None` uses the OS credential store (`keyring`) by default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub store: Option<SecretStoreMode>,
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::{config::GlobalConfig, secret_store::SecretStoreMode};

    #[test]
    fn secrets_store_defaults_to_none_and_parses_known_modes() {
        assert_eq!(GlobalConfig::default().secrets.store, None);

        for (raw, expected) in [
            (json!({}), None),
            (json!({"secrets": {}}), None),
            (json!({"secrets": {"store": null}}), None),
            (
                json!({"secrets": {"store": "keyring"}}),
                Some(SecretStoreMode::Keyring),
            ),
            (
                json!({"secrets": {"store": "file"}}),
                Some(SecretStoreMode::File),
            ),
        ] {
            let cfg: GlobalConfig = serde_json::from_value(raw).unwrap();
            assert_eq!(cfg.secrets.store, expected);
        }

        for invalid in [
            json!({"secrets": {"store": "plaintext"}}),
            json!({"secrets": {"store": "FILE"}}),
            json!({"secrets": {"store": ""}}),
            json!({"secrets": {"store": true}}),
        ] {
            assert!(
                serde_json::from_value::<GlobalConfig>(invalid.clone()).is_err(),
                "{invalid} should be rejected"
            );
        }
    }
}
