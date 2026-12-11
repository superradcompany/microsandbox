//! Operator-owned network configuration.

use microsandbox_types::ConfigPatch;
use serde::{Deserialize, Serialize};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Host-owned network settings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[derive(ConfigPatch)]
#[config_patch(serde)]
pub struct HostNetworkConfig {
    /// Host-owned TCP relay settings.
    #[config_patch(nested)]
    pub tcp: HostTcpConfig,
}

/// Host-owned TCP relay settings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[derive(ConfigPatch)]
#[config_patch(serde)]
pub struct HostTcpConfig {
    /// Enable Nagle batching on guest-facing TCP relays.
    /// `None` disables Nagle by default to avoid delayed-ACK stalls.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nagle: Option<bool>,
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use crate::config::GlobalConfig;

    #[test]
    fn tcp_nagle_defaults_to_none_and_parses_booleans() {
        assert_eq!(GlobalConfig::default().network.tcp.nagle, None);

        for (raw, expected) in [
            (serde_json::json!({}), None),
            (serde_json::json!({"network": {}}), None),
            (serde_json::json!({"network": {"tcp": {}}}), None),
            (
                serde_json::json!({"network": {"tcp": {"nagle": null}}}),
                None,
            ),
            (
                serde_json::json!({"network": {"tcp": {"nagle": true}}}),
                Some(true),
            ),
            (
                serde_json::json!({"network": {"tcp": {"nagle": false}}}),
                Some(false),
            ),
        ] {
            let cfg: GlobalConfig = serde_json::from_value(raw).unwrap();
            assert_eq!(cfg.network.tcp.nagle, expected);
        }

        assert!(
            serde_json::from_value::<GlobalConfig>(serde_json::json!({
                "network": {"tcp": {"nagle": "true"}}
            }))
            .is_err()
        );
    }
}
