//! Guest workload freeze/thaw and worker process pause/resume for `unkernel` sandboxes.

#[cfg(any(unix, windows))]
use std::io;
#[cfg(any(unix, windows))]
use std::sync::atomic::Ordering;
use std::time::Duration;

use microsandbox_protocol::control::{ControlError, JsonControlResponse, Pause, PauseState};
use microsandbox_protocol::core::{
    CoreError, WorkloadFailureDisposition, WorkloadFreeze, WorkloadFrozen, WorkloadThaw,
    WorkloadThawMode, WorkloadThawed,
};
use microsandbox_protocol::message::{Message, MessageType};
use microsandbox_protocol::restore_transport::FreezeResourceEvidence;
use tokio::time;
#[cfg(windows)]
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
#[cfg(windows)]
use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_SUSPEND_RESUME};

use super::handler::{GuestFreeze, UnkernelControlHandler, UnkernelOwnedVolumeSource};
use crate::backend::verify_snapshot_attempt_id;
use crate::runner::control::handler::{Reply, Response};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[cfg(windows)]
#[derive(Clone, Copy)]
enum ProcessSuspensionAction {
    Suspend,
    Resume,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl UnkernelControlHandler {
    pub(super) fn pause_response(paused: bool) -> Response {
        let state = PauseState {
            paused,
            recovery_required: false,
            capture_unavailable: None,
        };
        Response {
            json: JsonControlResponse {
                ok: true,
                ..Default::default()
            },
            framed: Reply::Pause(state),
        }
    }

    #[cfg(unix)]
    pub(super) fn signal_worker_stop(&self) -> Result<(), String> {
        let pid = self.worker_pid.load(Ordering::Acquire);
        if pid == 0 {
            return Err("wasm worker is not running".into());
        }
        // SAFETY: `pid` is our direct unkernel worker child process.
        let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGSTOP) };
        if rc != 0 {
            return Err(format!(
                "SIGSTOP wasm worker {pid} failed: {}",
                io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    #[cfg(windows)]
    pub(super) fn signal_worker_stop(&self) -> Result<(), String> {
        let pid = self.worker_pid.load(Ordering::Acquire);
        if pid == 0 {
            return Err("wasm worker is not running".into());
        }
        windows_suspend_process(pid)
    }

    #[cfg(not(any(unix, windows)))]
    pub(super) fn signal_worker_stop(&self) -> Result<(), String> {
        Err("wasm runtime: live VM pause is only supported on Unix and Windows hosts".into())
    }

    #[cfg(unix)]
    pub(super) fn signal_worker_cont(&self) -> Result<(), String> {
        let pid = self.worker_pid.load(Ordering::Acquire);
        if pid == 0 {
            return Err("wasm worker is not running".into());
        }
        // SAFETY: `pid` is our direct unkernel worker child process.
        let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGCONT) };
        if rc != 0 {
            return Err(format!(
                "SIGCONT wasm worker {pid} failed: {}",
                io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    #[cfg(windows)]
    pub(super) fn signal_worker_cont(&self) -> Result<(), String> {
        let pid = self.worker_pid.load(Ordering::Acquire);
        if pid == 0 {
            return Err("wasm worker is not running".into());
        }
        windows_resume_process(pid)
    }

    #[cfg(not(any(unix, windows)))]
    pub(super) fn signal_worker_cont(&self) -> Result<(), String> {
        Err("wasm runtime: live VM resume is only supported on Unix and Windows hosts".into())
    }

    pub(super) fn handle_pause(&self, request: Pause) -> Response {
        let required = request
            .guest_flush
            .unwrap_or_default()
            .requires_writeback(false);
        let mut paused = self.paused.lock().unwrap_or_else(|e| e.into_inner());
        let mut pause = || -> Result<(), String> {
            if let Some(freeze) = paused.as_ref() {
                return Self::verify_pause_coverage(freeze, required);
            }
            let attempt = format!("pause-{:032x}", rand::random::<u128>());
            let freeze = self.freeze_guest(&attempt, required, false)?;
            if let Err(err) = self.signal_worker_stop() {
                self.thaw_guest(&freeze)?;
                return Err(err);
            }
            *paused = Some(freeze);
            Ok(())
        };
        match pause() {
            Ok(()) => Self::pause_response(true),
            Err(err) => Response::error(ControlError::rejected("pause_failed", &err), err),
        }
    }

    pub(super) fn verify_pause_coverage(
        freeze: &GuestFreeze,
        required: bool,
    ) -> Result<(), String> {
        if required && !freeze.writeback {
            return Err(
                "required guest flush was not acknowledged at pause; resume and pause with required writeback"
                    .into(),
            );
        }
        Ok(())
    }

    pub(super) fn handle_resume(&self) -> Response {
        let mut paused = self.paused.lock().unwrap_or_else(|e| e.into_inner());
        let Some(freeze) = paused.as_ref() else {
            return Self::pause_response(false);
        };
        if let Err(err) = self
            .signal_worker_cont()
            .and_then(|()| self.thaw_guest(freeze))
        {
            let _ = self.signal_worker_stop();
            return Response::error(ControlError::rejected("resume_failed", &err), err);
        }
        *paused = None;
        Self::pause_response(false)
    }

    pub(super) fn handle_pause_state(&self) -> Response {
        Self::pause_response(
            self.paused
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_some(),
        )
    }

    pub(super) fn available_mount_tags(&self) -> impl Iterator<Item = &String> {
        self.branch_resources
            .iter()
            .filter(|resource| {
                resource
                    .binding
                    .get("unavailable")
                    .is_none_or(|value| value != "true")
            })
            .filter_map(|resource| resource.binding.get("guest_tag"))
            .chain(
                self.disk_authority
                    .iter()
                    .flat_map(|auth| &auth.owned_volumes)
                    .filter(|volume| {
                        matches!(volume.source, UnkernelOwnedVolumeSource::Directory { .. })
                    })
                    .map(|volume| &volume.mount_id),
            )
    }

    pub(super) fn freeze_guest(
        &self,
        attempt: &str,
        required: bool,
        disk_only: bool,
    ) -> Result<GuestFreeze, String> {
        verify_snapshot_attempt_id(attempt)?;
        if required
            && !disk_only
            && self
                .disk_authority
                .as_ref()
                .is_some_and(|auth| !auth.unavailable_disks.is_empty())
        {
            return Err("required guest flush cannot sync an unavailable external disk".into());
        }
        if required && self.has_unavailable_mount() {
            return Err("required guest flush cannot sync an unavailable external mount".into());
        }
        let Some(workload) = &self.workload_control else {
            if required {
                return Err("required guest flush has no workload control channel".into());
            }
            return Ok(GuestFreeze {
                attempt: attempt.into(),
                gate: None,
                synced: false,
                writeback: false,
                active_host_shares: None,
            });
        };
        let auth = self
            .disk_authority
            .as_ref()
            .ok_or("missing disk authority")?;
        let mut selectors: Vec<_> = self.available_mount_tags().cloned().collect();
        if required {
            selectors.push("path:/".to_string());
            for volume in &auth.owned_volumes {
                if matches!(volume.source, UnkernelOwnedVolumeSource::Disk { .. }) {
                    selectors.push(format!("path:{}", volume.mount.guest));
                }
            }
            // Disk-only capture excludes independent external disks; only flush them on full capture/pause.
            if !disk_only {
                for ext in &*auth
                    .external_disks
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                {
                    selectors.push(format!("path:{}", ext.guest_path));
                }
            }
        }
        let gate = workload.gate();
        let mut sent = false;
        // agentd bounds syncfs at 20 seconds. Leave time for the reply and for
        // a separate continuation request even if freeze timed out.
        let timeout = Duration::from_secs(30);
        let frozen = auth.tokio_handle.block_on(async {
            let host_input = time::timeout(timeout, workload.parked_position())
                .await
                .map_err(|_| "timed out parking guest input")??;
            let freeze = WorkloadFreeze {
                external_mount_tags: selectors.clone(),
                attempt_id: attempt.into(),
                host_input,
            };
            let message = Message::with_payload(MessageType::WorkloadFreeze, 0, &freeze)
                .map_err(|e| e.to_string())?;
            let rx = workload.enqueue_request(message, attempt)?;
            sent = true;
            let reply = time::timeout(timeout, rx)
                .await
                .map_err(|_| "guest freeze timed out")?
                .map_err(|_| "workload reply channel closed")??;
            if reply.t != MessageType::WorkloadFrozen {
                let core_error = reply.payload::<CoreError>().ok();
                let is_unavailable = core_error
                    .as_ref()
                    .and_then(|err| err.workload_failure.as_ref())
                    .is_some_and(|failure| {
                        failure.disposition == WorkloadFailureDisposition::Unavailable
                    });
                if is_unavailable {
                    sent = false;
                }
                let detail = core_error
                    .map(|err| err.message)
                    .unwrap_or_else(|| format!("unexpected reply {:?}", reply.t));
                return Err(format!("guest freeze rejected: {detail}"));
            }
            let frozen = reply
                .payload::<WorkloadFrozen>()
                .map_err(|e| e.to_string())?;
            let active_host_shares = reply
                .payload::<FreezeResourceEvidence>()
                .ok()
                .and_then(|evidence| evidence.active_host_shares)
                .filter(|_| workload.supports_p9_resume());
            if frozen.attempt_id != attempt {
                return Err("guest acknowledged a different freeze attempt".into());
            }
            workload.update_credit(frozen.input_credit)?;
            time::timeout(
                timeout,
                workload.wait_bulk_cut(frozen.guest_bulk_bytes_target),
            )
            .await
            .map_err(|_| "timed out draining guest bulk output")??;
            // This protocol version reports one all-or-nothing result for the entire selector set.
            if required && !frozen.external_mounts_synced {
                return Err(format!(
                    "required guest flush failed: guest did not sync every requested mount ({})",
                    selectors.join(", ")
                ));
            }
            Ok((
                frozen.external_mounts_synced && !selectors.is_empty(),
                active_host_shares,
            ))
        });
        let mut freeze = GuestFreeze {
            attempt: attempt.into(),
            gate: Some(gate),
            synced: false,
            writeback: required,
            active_host_shares: None,
        };
        match frozen {
            Ok((synced, active_host_shares)) => {
                freeze.synced = synced;
                freeze.active_host_shares = active_host_shares;
                Ok(freeze)
            }
            Err(err) => {
                if sent {
                    self.thaw_guest(&freeze)
                        .map_err(|cleanup| format!("{err}; {cleanup}"))?;
                } else if let Some(gate) = &freeze.gate {
                    gate.release();
                }
                Err(err)
            }
        }
    }

    pub(super) fn thaw_guest(&self, freeze: &GuestFreeze) -> Result<(), String> {
        let Some(gate) = &freeze.gate else {
            return Ok(());
        };
        let workload = self
            .workload_control
            .as_ref()
            .ok_or("missing workload control")?;
        let auth = self
            .disk_authority
            .as_ref()
            .ok_or("missing disk authority")?;
        let attempt = freeze.attempt.as_str();
        let timeout = Duration::from_secs(30);
        auth.tokio_handle.block_on(async {
            let thaw = WorkloadThaw {
                attempt_id: attempt.into(),
                mode: WorkloadThawMode::Continue,
            };
            let message = Message::with_payload(MessageType::WorkloadThaw, 0, &thaw)
                .map_err(|e| e.to_string())?;
            let reply = time::timeout(timeout, workload.request(message, attempt))
                .await
                .map_err(|_| "guest thaw timed out")??;
            if reply.t != MessageType::WorkloadThawed
                || reply
                    .payload::<WorkloadThawed>()
                    .map_err(|e| e.to_string())?
                    .attempt_id
                    != attempt
            {
                return Err("guest did not acknowledge workload thaw".to_string());
            }
            Ok::<_, String>(())
        })?;
        gate.release();
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

#[cfg(windows)]
fn windows_suspend_process(pid: u32) -> Result<(), String> {
    windows_control_process_suspension(pid, ProcessSuspensionAction::Suspend)
}

#[cfg(windows)]
fn windows_resume_process(pid: u32) -> Result<(), String> {
    windows_control_process_suspension(pid, ProcessSuspensionAction::Resume)
}

#[cfg(windows)]
fn windows_control_process_suspension(
    pid: u32,
    action: ProcessSuspensionAction,
) -> Result<(), String> {
    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtSuspendProcess(process_handle: HANDLE) -> i32;
        fn NtResumeProcess(process_handle: HANDLE) -> i32;
    }

    // SAFETY: `pid` is our direct unkernel worker child process; the returned handle is
    // checked for null and closed before returning.
    let handle = unsafe { OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid) };
    if handle.is_null() {
        return Err(format!(
            "OpenProcess(PROCESS_SUSPEND_RESUME, {pid}) failed: {}",
            io::Error::last_os_error()
        ));
    }

    // SAFETY: `handle` is a valid process handle opened with `PROCESS_SUSPEND_RESUME`.
    let status = unsafe {
        match action {
            ProcessSuspensionAction::Suspend => NtSuspendProcess(handle),
            ProcessSuspensionAction::Resume => NtResumeProcess(handle),
        }
    };
    // SAFETY: `handle` was returned by `OpenProcess` and is not used after this call.
    unsafe {
        CloseHandle(handle);
    }

    if status < 0 {
        let op = match action {
            ProcessSuspensionAction::Suspend => "NtSuspendProcess",
            ProcessSuspensionAction::Resume => "NtResumeProcess",
        };
        return Err(format!(
            "{op} wasm worker {pid} failed with NTSTATUS 0x{:08x}",
            status as u32
        ));
    }
    Ok(())
}
