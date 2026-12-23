//! Sandbox command execution, shell execution, and native SSH exec operations.

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use microsandbox::sandbox::ExecOptionsBuilder;
use serde_json::{Value, json};

use crate::error::NativeBridgeError;
use crate::validation::parse_json;

use super::NativeBridgeClient;
use super::parse::extract_lenient_string_pairs;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl NativeBridgeClient {
    /// Execute a command (or the sandbox default entrypoint/CMD when `cmd` is `None`).
    pub(super) async fn exec_sandbox_inner(
        &self,
        name: &str,
        cmd: Option<&str>,
        options_json: Option<&str>,
    ) -> Result<String, NativeBridgeError> {
        let sandbox = self.resolve_sandbox(name).await?;
        let opts_val = match options_json.filter(|s| !s.trim().is_empty()) {
            Some(raw) => parse_json(raw)?,
            None => json!({}),
        };

        let apply_options = move |mut b: ExecOptionsBuilder| {
            if let Some(args) = opts_val.get("args").and_then(Value::as_array) {
                let strs: Vec<String> = args
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect();
                b = b.args(strs);
            }

            if let Some(cwd) = opts_val.get("cwd").and_then(Value::as_str) {
                b = b.cwd(cwd);
            }

            if let Some(user) = opts_val.get("user").and_then(Value::as_str) {
                b = b.user(user);
            }

            let envs = extract_lenient_string_pairs(&opts_val, "env");
            if !envs.is_empty() {
                b = b.envs(envs);
            }

            if let Some(timeout_ms) = opts_val.get("timeoutMs").and_then(Value::as_u64) {
                b = b.timeout(Duration::from_millis(timeout_ms));
            }

            if let Some(stdin_b64) = opts_val.get("stdinBase64").and_then(Value::as_str)
                && let Ok(bytes) = BASE64_STANDARD.decode(stdin_b64)
            {
                b = b.stdin_bytes(bytes);
            } else if let Some(stdin_text) = opts_val.get("stdinText").and_then(Value::as_str) {
                b = b.stdin_bytes(stdin_text.as_bytes().to_vec());
            } else if opts_val.get("stdinMode").and_then(Value::as_str) == Some("null") {
                b = b.stdin_null();
            }

            b
        };

        let output = match cmd {
            Some(program) => sandbox
                .exec_with(program, apply_options)
                .await
                .map_err(NativeBridgeError::from)?,
            None => sandbox
                .exec_default_with(apply_options)
                .await
                .map_err(NativeBridgeError::from)?,
        };

        let status = output.status();
        Ok(serialize_exec_output(
            status.code,
            status.success,
            output.stdout_bytes(),
            output.stderr_bytes(),
        ))
    }

    /// Execute a shell script inside a sandbox and return JSON `{ status, stdoutBase64, stderrBase64 }`.
    pub(super) async fn shell_sandbox_inner(
        &self,
        name: &str,
        script: &str,
    ) -> Result<String, NativeBridgeError> {
        let sandbox = self.resolve_sandbox(name).await?;
        let output = sandbox
            .shell(script)
            .await
            .map_err(NativeBridgeError::from)?;
        let status = output.status();
        Ok(serialize_exec_output(
            status.code,
            status.success,
            output.stdout_bytes(),
            output.stderr_bytes(),
        ))
    }

    /// Execute a command inside a sandbox over a native in-process SSH session.
    ///
    /// `inactivity_timeout_secs == Some(0)` disables the inactivity timeout.
    #[cfg(any(feature = "local", feature = "cloud"))]
    pub(super) async fn ssh_exec_inner(
        &self,
        name: &str,
        command: &str,
        inactivity_timeout_secs: Option<u64>,
    ) -> Result<String, NativeBridgeError> {
        let sandbox = self.resolve_sandbox(name).await?;
        let client = sandbox
            .ssh()
            .connect_with(|opts| match inactivity_timeout_secs {
                Some(0) => opts.disable_inactivity_timeout(),
                Some(secs) => opts.inactivity_timeout(Duration::from_secs(secs)),
                None => opts,
            })
            .await
            .map_err(NativeBridgeError::from)?;

        let output = client
            .exec(command)
            .await
            .map_err(NativeBridgeError::from)?;
        let _ = client.close().await;

        Ok(serialize_exec_output(
            output.status,
            output.status == 0,
            &output.stdout,
            &output.stderr,
        ))
    }

    /// Fallback when compiled without `local` or `cloud` features (mobile builds).
    #[cfg(not(any(feature = "local", feature = "cloud")))]
    pub(super) async fn ssh_exec_inner(
        &self,
        name: &str,
        _command: &str,
        _inactivity_timeout_secs: Option<u64>,
    ) -> Result<String, NativeBridgeError> {
        let _ = self.resolve_sandbox(name).await?;
        Err(NativeBridgeError::Unsupported {
            detail: "native SSH sessions require a desktop or cloud build".to_owned(),
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn serialize_exec_output(code: i32, success: bool, stdout: &[u8], stderr: &[u8]) -> String {
    json!({
        "status": {
            "code": code,
            "success": success,
        },
        "stdoutBase64": BASE64_STANDARD.encode(stdout),
        "stderrBase64": BASE64_STANDARD.encode(stderr),
    })
    .to_string()
}
