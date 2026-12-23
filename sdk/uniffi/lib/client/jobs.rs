//! Detached background job operations on [`NativeBridgeClient`].

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use microsandbox::JobId;
use microsandbox::jobs::{JobLogOptions, JobOutputSource};
use serde_json::{Value, json};

use crate::error::NativeBridgeError;
use crate::validation::parse_json;

use super::NativeBridgeClient;
use super::parse::extract_lenient_string_pairs;
use super::serialize::{job_source_wire, serialize_job_info};

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl NativeBridgeClient {
    pub(super) async fn start_job_inner(
        &self,
        sandbox_name: &str,
        cmd: &str,
        options_json: Option<&str>,
    ) -> Result<String, NativeBridgeError> {
        let sandbox = self.resolve_sandbox(sandbox_name).await?;
        let opts_val = match options_json.filter(|s| !s.trim().is_empty()) {
            Some(raw) => parse_json(raw)?,
            None => json!({}),
        };

        let job = sandbox
            .exec_detached_with(cmd, move |mut b| {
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
                }
                if opts_val.get("tty").and_then(Value::as_bool) == Some(true) {
                    b = b.tty(true);
                }
                b
            })
            .await?;

        let info = job.inspect().await?;
        Ok(serialize_job_info(&info).to_string())
    }

    pub(super) async fn list_jobs_inner(
        &self,
        sandbox_name: &str,
        include_all: bool,
        limit: u32,
        cursor: Option<&str>,
    ) -> Result<String, NativeBridgeError> {
        let sandbox = self.resolve_sandbox(sandbox_name).await?;
        let parsed_cursor = match cursor.filter(|s| !s.trim().is_empty()) {
            Some(raw) => Some(
                JobId::parse(raw)
                    .map_err(|msg| NativeBridgeError::InvalidConfig { detail: msg })?,
            ),
            None => None,
        };

        let page = sandbox
            .list_jobs_with(|mut b| {
                b = b.all(include_all).limit(limit.clamp(1, 100) as usize);
                if let Some(c) = parsed_cursor {
                    b = b.cursor(c);
                }
                b
            })
            .await?;

        let items: Vec<Value> = page.items.iter().map(serialize_job_info).collect();
        Ok(json!({
            "items": items,
            "nextCursor": page.next_cursor.map(|c| c.to_string()),
        })
        .to_string())
    }

    pub(super) async fn inspect_job_inner(
        &self,
        sandbox_name: &str,
        job_id: &str,
    ) -> Result<String, NativeBridgeError> {
        let sandbox = self.resolve_sandbox(sandbox_name).await?;
        let job = sandbox.get_job(job_id).await?;
        let info = job.inspect().await?;
        Ok(serialize_job_info(&info).to_string())
    }

    pub(super) async fn wait_job_inner(
        &self,
        sandbox_name: &str,
        job_id: &str,
    ) -> Result<String, NativeBridgeError> {
        let sandbox = self.resolve_sandbox(sandbox_name).await?;
        let job = sandbox.get_job(job_id).await?;
        let exit = job.wait().await?;
        Ok(json!({
            "code": exit.code,
            "success": exit.success,
            "timedOut": exit.timed_out,
        })
        .to_string())
    }

    pub(super) async fn signal_job_inner(
        &self,
        sandbox_name: &str,
        job_id: &str,
        signal: i32,
    ) -> Result<(), NativeBridgeError> {
        let sandbox = self.resolve_sandbox(sandbox_name).await?;
        let job = sandbox.get_job(job_id).await?;
        job.signal(signal).await?;
        Ok(())
    }

    pub(super) async fn kill_job_inner(
        &self,
        sandbox_name: &str,
        job_id: &str,
    ) -> Result<(), NativeBridgeError> {
        let sandbox = self.resolve_sandbox(sandbox_name).await?;
        let job = sandbox.get_job(job_id).await?;
        job.kill().await?;
        Ok(())
    }

    pub(super) async fn job_logs_inner(
        &self,
        sandbox_name: &str,
        job_id: &str,
        options_json: Option<&str>,
    ) -> Result<String, NativeBridgeError> {
        let sandbox = self.resolve_sandbox(sandbox_name).await?;
        let opts_val = match options_json.filter(|s| !s.trim().is_empty()) {
            Some(raw) => parse_json(raw)?,
            None => json!({}),
        };

        let mut opts = JobLogOptions::default();
        if let Some(tail) = opts_val.get("tail").and_then(Value::as_u64) {
            opts.tail = Some(tail as usize);
        }
        if let Some(since) = opts_val.get("since").and_then(Value::as_i64) {
            opts.since = Some(since);
        }
        if let Some(until) = opts_val.get("until").and_then(Value::as_i64) {
            opts.until = Some(until);
        }
        if let Some(cursor) = opts_val.get("fromCursor").and_then(Value::as_str) {
            opts.from_cursor = Some(cursor.to_owned());
        }
        if let Some(sources) = opts_val.get("sources").and_then(Value::as_array) {
            for item in sources {
                let Some(raw) = item.as_str() else {
                    return Err(NativeBridgeError::InvalidConfig {
                        detail: "job log 'sources' entries must be strings".to_owned(),
                    });
                };
                let src = match raw {
                    "stdout" => JobOutputSource::Stdout,
                    "stderr" => JobOutputSource::Stderr,
                    "output" => JobOutputSource::Output,
                    "stdin_error" => JobOutputSource::StdinError,
                    other => {
                        return Err(NativeBridgeError::InvalidConfig {
                            detail: format!(
                                "unknown job log source '{other}' (expected 'stdout', 'stderr', 'output', or 'stdin_error')"
                            ),
                        });
                    }
                };
                opts.sources.push(src);
            }
        }

        let job = sandbox.get_job(job_id).await?;
        let entries = job.logs(&opts).await?;
        let out: Vec<Value> = entries
            .into_iter()
            .map(|entry| {
                json!({
                    "timestamp": entry.timestamp,
                    "source": job_source_wire(entry.source),
                    "dataBase64": BASE64_STANDARD.encode(&entry.data),
                    "cursor": entry.cursor,
                })
            })
            .collect();
        Ok(Value::Array(out).to_string())
    }
}
