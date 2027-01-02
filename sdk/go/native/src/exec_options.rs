//! Decoding and application of the Go SDK's exec option wire shape.

use std::{collections::HashMap, time::Duration};

use base64::Engine;
use microsandbox::sandbox::exec::{ExecOptionsBuilder, Rlimit};

use crate::{FfiError, rlimit::GoRlimit};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Exec options as sent by the Go SDK.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExecOpts {
    pub(crate) args: Option<Vec<String>>,
    pub(crate) cwd: Option<String>,
    pub(crate) timeout_secs: Option<u64>,
    pub(crate) stdin_pipe: Option<bool>,
    pub(crate) tty: Option<bool>,
    pub(crate) user: Option<String>,
    pub(crate) stdin_b64: Option<String>,
    #[serde(default)]
    pub(crate) rlimits: Vec<GoRlimit>,
    #[serde(default)]
    pub(crate) env: HashMap<String, String>,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Apply the shared exec option fields and resource limits to a builder.
pub(crate) fn configure_exec_options(
    mut builder: ExecOptionsBuilder,
    opts: ExecOpts,
    stdin_bytes: Option<Vec<u8>>,
    rlimits: Vec<Rlimit>,
) -> ExecOptionsBuilder {
    if let Some(args) = opts.args {
        builder = builder.args(args);
    }
    if opts.stdin_pipe.unwrap_or(false) {
        builder = builder.stdin_pipe();
    }
    if let Some(bytes) = stdin_bytes {
        builder = builder.stdin_bytes(bytes);
    }
    if let Some(cwd) = opts.cwd {
        builder = builder.cwd(cwd);
    }
    if let Some(tty) = opts.tty {
        builder = builder.tty(tty);
    }
    if let Some(secs) = opts.timeout_secs {
        builder = builder.timeout(Duration::from_secs(secs));
    }
    if let Some(user) = opts.user {
        builder = builder.user(user);
    }
    builder = builder.envs(opts.env);
    builder = builder.rlimits(rlimits);
    builder
}

/// Decode fixed stdin bytes and reject a conflicting pipe request.
pub(crate) fn decode_exec_stdin(opts: &ExecOpts) -> Result<Option<Vec<u8>>, FfiError> {
    if opts.stdin_pipe == Some(true) && opts.stdin_b64.is_some() {
        return Err(FfiError::invalid_argument(
            "stdin pipe and fixed stdin bytes are mutually exclusive",
        ));
    }
    let Some(encoded) = &opts.stdin_b64 else {
        return Ok(None);
    };
    base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map(Some)
        .map_err(|error| FfiError::invalid_argument(format!("invalid stdin base64: {error}")))
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use microsandbox::sandbox::exec::{ExecOptionsBuilder, RlimitResource};

    use super::*;
    use crate::rlimit::decode_go_rlimits;

    #[test]
    fn exec_opts_parses_tty() {
        let opts: ExecOpts = serde_json::from_str(r#"{"tty":true}"#).unwrap();

        assert_eq!(opts.tty, Some(true));
    }

    #[test]
    fn exec_opts_decodes_fixed_stdin_bytes() {
        let opts: ExecOpts =
            serde_json::from_str(r#"{"stdin_b64":"aGVsbG8="}"#).expect("decode exec opts");
        let decoded = decode_exec_stdin(&opts).unwrap_or_else(|error| panic!("{}", error.message));
        assert_eq!(decoded, Some(b"hello".to_vec()));
    }

    #[test]
    fn exec_opts_rejects_pipe_and_fixed_stdin_bytes() {
        let opts: ExecOpts = serde_json::from_str(r#"{"stdin_pipe":true,"stdin_b64":"aGVsbG8="}"#)
            .expect("decode exec opts");
        assert!(decode_exec_stdin(&opts).is_err());
    }

    #[test]
    fn exec_opts_rejects_unknown_fields() {
        assert!(serde_json::from_str::<ExecOpts>(r#"{"unknown_option":true}"#).is_err());
    }

    #[test]
    fn exec_opts_decodes_lowercase_rlimits() {
        let opts: ExecOpts =
            serde_json::from_str(r#"{"rlimits":[{"resource":"nofile","soft":64,"hard":128}]}"#)
                .expect("decode exec opts");
        assert_eq!(opts.rlimits.len(), 1);
        assert_eq!(opts.rlimits[0].resource, "nofile");
    }

    #[test]
    fn configure_exec_options_applies_rlimits_in_order() {
        let mut opts: ExecOpts = serde_json::from_str(
            r#"{"rlimits":[{"resource":"nofile","soft":64,"hard":128},{"resource":"core","soft":0,"hard":0}]}"#,
        )
        .expect("decode exec opts");
        let rlimits = decode_go_rlimits(std::mem::take(&mut opts.rlimits))
            .unwrap_or_else(|error| panic!("{}", error.message));
        let built = configure_exec_options(ExecOptionsBuilder::default(), opts, None, rlimits)
            .build()
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(built.rlimits.len(), 2);
        assert_eq!(built.rlimits[0].resource, RlimitResource::Nofile);
        assert_eq!(built.rlimits[0].soft, 64);
        assert_eq!(built.rlimits[0].hard, 128);
        assert_eq!(built.rlimits[1].resource, RlimitResource::Core);
        assert_eq!(built.rlimits[1].soft, 0);
        assert_eq!(built.rlimits[1].hard, 0);
    }

    #[test]
    fn configure_exec_options_preserves_duplicate_rlimit_resources() {
        let mut opts: ExecOpts = serde_json::from_str(
            r#"{"rlimits":[{"resource":"nofile","soft":64,"hard":128},{"resource":"nofile","soft":32,"hard":64}]}"#,
        )
        .expect("decode exec opts");
        let rlimits = decode_go_rlimits(std::mem::take(&mut opts.rlimits))
            .unwrap_or_else(|error| panic!("{}", error.message));
        let built = configure_exec_options(ExecOptionsBuilder::default(), opts, None, rlimits)
            .build()
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(built.rlimits.len(), 2);
        assert_eq!(built.rlimits[0].resource, RlimitResource::Nofile);
        assert_eq!(built.rlimits[0].soft, 64);
        assert_eq!(built.rlimits[1].resource, RlimitResource::Nofile);
        assert_eq!(built.rlimits[1].soft, 32);
    }

    #[test]
    fn exec_opts_rejects_unknown_rlimit_resource() {
        let opts: ExecOpts =
            serde_json::from_str(r#"{"rlimits":[{"resource":"bogus","soft":1,"hard":2}]}"#)
                .expect("decode exec opts");
        assert!(decode_go_rlimits(opts.rlimits).is_err());
    }
}
