//! Registry authentication contracts shared by local and cloud clients.

use std::fmt;

use serde::{Deserialize, Serialize};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Authentication credentials for OCI registry access.
#[derive(Clone, Default, Serialize, Deserialize)]
pub enum RegistryAuth {
    /// No authentication. Works for public registries.
    #[default]
    Anonymous,
    /// Username and password or token authentication.
    Basic {
        /// Registry username.
        username: String,
        /// Registry password or token.
        password: String,
    },
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl fmt::Debug for RegistryAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegistryAuth::Anonymous => f.write_str("Anonymous"),
            RegistryAuth::Basic { username, .. } => f
                .debug_struct("Basic")
                .field("username", username)
                .field("password", &"[redacted]")
                .finish(),
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_password_but_serialization_preserves_it() {
        let auth = RegistryAuth::Basic {
            username: "builder".into(),
            password: "sentinel-registry-password".into(),
        };

        let debug = format!("{auth:?}");
        assert!(debug.contains("builder"));
        assert!(!debug.contains("sentinel-registry-password"), "{debug}");

        let json = serde_json::to_string(&auth).unwrap();
        assert!(json.contains("sentinel-registry-password"));
        let decoded: RegistryAuth = serde_json::from_str(&json).unwrap();
        assert!(matches!(
            decoded,
            RegistryAuth::Basic { password, .. } if password == "sentinel-registry-password"
        ));
    }

    #[test]
    fn anonymous_debug_is_stable() {
        assert_eq!(format!("{:?}", RegistryAuth::Anonymous), "Anonymous");
    }
}
