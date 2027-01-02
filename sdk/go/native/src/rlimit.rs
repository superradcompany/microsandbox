//! Conversion from the Go SDK's lowercase rlimit wire shape into core types.

use microsandbox::sandbox::exec::{Rlimit, RlimitResource};

use super::FfiError;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Resource limit as sent by the Go SDK.
#[derive(serde::Deserialize)]
pub(crate) struct GoRlimit {
    /// Lowercase resource name, for example `nofile`.
    pub resource: String,
    /// Soft limit.
    pub soft: u64,
    /// Hard limit.
    pub hard: u64,
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl TryFrom<GoRlimit> for Rlimit {
    type Error = FfiError;

    fn try_from(limit: GoRlimit) -> Result<Self, Self::Error> {
        let resource = RlimitResource::try_from(limit.resource.as_str())
            .map_err(FfiError::invalid_argument)?;

        Ok(Self {
            resource,
            soft: limit.soft,
            hard: limit.hard,
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Decode the Go wire rlimit shape into core exec limits.
pub(crate) fn decode_go_rlimits(limits: Vec<GoRlimit>) -> Result<Vec<Rlimit>, FfiError> {
    limits.into_iter().map(Rlimit::try_from).collect()
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use microsandbox::sandbox::exec::{Rlimit, RlimitResource};

    use super::*;

    #[test]
    fn lowercase_resource_decodes_to_core_variant() {
        let limit: GoRlimit = serde_json::from_str(r#"{"resource":"nofile","soft":64,"hard":128}"#)
            .expect("decode GoRlimit");
        let core = Rlimit::try_from(limit).unwrap_or_else(|error| panic!("{}", error.message));
        assert_eq!(core.resource, RlimitResource::Nofile);
        assert_eq!(core.soft, 64);
        assert_eq!(core.hard, 128);
    }
}
