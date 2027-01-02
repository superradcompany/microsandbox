//! Signal the runtime selected under the sandbox transition guard.

use std::path::Path;
use std::time::Duration;

use microsandbox_runtime::ipc::{
    SandboxSocketPaths, lifecycle_lock_path, try_acquire_lifecycle_guard,
};

use super::{LocalContext, process_exit::RuntimeExit, run_entity, sandbox_entity};
use crate::sandbox::{SandboxConfig, SandboxStatus};
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl LocalContext {
    /// Returns an exit observer only when the signal was delivered.
    pub(super) async fn signal_runtime(
        &self,
        model: &sandbox_entity::Model,
        run: Option<&run_entity::Model>,
        signal: libc::c_int,
    ) -> MicrosandboxResult<Option<RuntimeExit>> {
        let name = &model.name;
        let run_dir = self.config().run_dir();
        let lifecycle = lifecycle_lock_path(&run_dir, name);
        let pid = run.and_then(|run| run.pid);
        #[cfg(target_os = "linux")]
        let captured = RuntimeExit::capture_selected(
            self.db().await?.write(),
            model.id,
            name,
            run.map(|r| r.id),
            pid,
            &lifecycle,
        )
        .await;
        #[cfg(target_os = "macos")]
        let captured = RuntimeExit::capture(pid, &lifecycle);
        let observer = match captured {
            // A recycled PID may belong to another user. Authorize reconciliation
            // only through the independent ownership checks below.
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => None,
            result => result?,
        };
        if let Some(observer) = observer {
            if observer.send_signal(signal)? {
                return Ok(Some(observer));
            }
            // Darwin can observe a process already exiting after it closed its
            // identity descriptor. Wait only on that captured process.
            tokio::time::timeout(Duration::from_secs(5), async {
                while !observer.has_exited()? {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                Ok::<_, std::io::Error>(())
            })
            .await
            .map_err(|_| {
                MicrosandboxError::Runtime(format!("sandbox {name:?} runtime is still exiting"))
            })??;
        }

        // An absent identity descriptor alone does not prove the sandbox stopped.
        // Fence current and legacy runtimes before retiring this catalog generation.
        let uncertain = || {
            MicrosandboxError::Runtime(format!(
                "cannot prove runtime ownership for sandbox {name:?}"
            ))
        };
        let _owner = try_acquire_lifecycle_guard(&run_dir, name)?.ok_or_else(uncertain)?;
        let sandboxes = self.sandboxes_dir();
        if SandboxSocketPaths::in_sandboxes_dir(&run_dir, &sandboxes, name)
            .may_be_live()
            .await?
        {
            return Err(uncertain());
        }
        let config: SandboxConfig = serde_json::from_str(&model.config)?;
        let _disks = crate::runtime::owned_volumes::try_acquire_disk_guards(
            &sandboxes.join(name),
            &config.spec.mounts,
        )?
        .ok_or_else(uncertain)?;
        let pools = self.db().await?;
        let active = Self::load_active_run(pools.read(), model.id).await?;
        // Preserve last-active provenance while lifecycle ownership is still held,
        // before mark_sandbox_runtime_stale clears active_config.
        if let Some(active_run) = &active
            && let Err(error) = microsandbox_runtime::retention::seal_terminal(
                pools.write(),
                &sandboxes.join(name),
                model.id,
                active_run.id,
                None,
                microsandbox_runtime::retention::RetentionTerminalOrigin::ReconciledDeath,
            )
            .await
        {
            tracing::warn!(sandbox = %name, %error, "stale kill configuration evidence unavailable");
        }
        let (status, reason) = if signal == libc::SIGKILL {
            (
                SandboxStatus::Stopped,
                run_entity::TerminationReason::InternalError,
            )
        } else {
            Self::stale_runtime_terminal_state(model.status)
        };
        Self::mark_sandbox_runtime_stale(
            pools.write(),
            model.id,
            active.map(|run| run.id),
            status,
            reason,
        )
        .await?;
        Ok(None)
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

pub(super) fn capture_run_exit(
    run: Option<&run_entity::Model>,
    lifecycle: &Path,
) -> std::io::Result<Option<RuntimeExit>> {
    let pid = run.and_then(|run| run.pid);
    #[cfg(target_os = "linux")]
    {
        RuntimeExit::capture_for_run(pid, lifecycle, run.map(|run| run.id))
    }
    #[cfg(target_os = "macos")]
    {
        RuntimeExit::capture(pid, lifecycle)
    }
}
