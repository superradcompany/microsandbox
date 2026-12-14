//! Bounded non-interactive guest command execution.

use std::time::Duration;

use anyhow::{Result, bail};
use microsandbox::Sandbox;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Maximum retained output from one non-interactive command.
const OUTPUT_LIMIT: usize = 256 * 1024;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Collect bounded command output and terminate the guest process on transport timeout or overflow.
pub(super) async fn console(sandbox: &Sandbox, command: &str) -> Result<String> {
    let shell = sandbox
        .config()
        .spec
        .runtime
        .shell
        .as_deref()
        .unwrap_or("/bin/sh");
    let mut exec = sandbox
        .exec_stream_with(shell, |e| {
            e.args(["-c", command])
                .cwd("/workspace")
                .stdin_null()
                .timeout(Duration::from_secs(60))
        })
        .await?;
    let control = exec.control();
    let collected = tokio::time::timeout(Duration::from_secs(70), async {
        let mut bytes = Vec::new();
        while let Some(event) = exec.recv().await {
            match event {
                microsandbox::ExecEvent::Stdout(data) | microsandbox::ExecEvent::Stderr(data) => {
                    let remaining = OUTPUT_LIMIT.saturating_sub(bytes.len());
                    bytes.extend_from_slice(&data[..remaining.min(data.len())]);
                    if data.len() > remaining {
                        control.kill().await?;
                        return Ok(format!(
                            "{}\nOutput limit reached; command stopped.",
                            String::from_utf8_lossy(&bytes)
                        ));
                    }
                }
                microsandbox::ExecEvent::Exited { code } => {
                    return Ok(format!("{}\nExit {code}", String::from_utf8_lossy(&bytes)));
                }
                microsandbox::ExecEvent::Failed(error) => {
                    bail!("Command could not start: {error:?}")
                }
                _ => {}
            }
        }
        bail!("Command connection closed before reporting an exit status")
    })
    .await;
    match collected {
        Ok(result) => result,
        Err(_) => {
            let _ = tokio::time::timeout(Duration::from_secs(5), control.kill()).await;
            bail!("Command timed out; refresh the sandbox before trying again.")
        }
    }
}
