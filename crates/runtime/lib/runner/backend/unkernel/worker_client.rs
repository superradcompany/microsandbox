//! Stateful IPC client for the running `unkernel` worker control socket or named pipe.

use std::collections::BTreeMap;
#[cfg(windows)]
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
#[cfg(unix)]
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use microsandbox_protocol::core::{
    CoreError, WorkloadFailureDisposition, WorkloadFreeze, WorkloadFrozen, WorkloadThaw,
    WorkloadThawMode, WorkloadThawed,
};
use microsandbox_protocol::message::{Message, MessageType};
use microsandbox_protocol::restore_transport::{ActiveHostShareRefs, FreezeResourceEvidence};
use serde_json::{Value, json};
use tokio::task;
use tokio::time;

use super::spec::UnkernelDiskSpec;
use crate::console::ConsoleSharedState;
use crate::runner::workload_control::InputGate;
use crate::{RuntimeError, RuntimeResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Maximum byte length of a guest workload freeze attempt identifier.
pub(crate) const MAX_SNAPSHOT_ATTEMPT_ID_BYTES: usize = 128;

const OP_SNAPSHOT: &str = "snapshot";
const OP_HOLD_SNAPSHOT: &str = "hold_snapshot";
const OP_FLUSH_DISKS: &str = "flush_disks";
const OP_STATE: &str = "state";
const OP_STAGE_DISK: &str = "stage_disk";
const OP_REBIND_DISK: &str = "rebind_disk";
const OP_RESIZE_PREFLIGHT: &str = "resize_preflight";
const OP_SET_CPUS: &str = "set_cpus";
const OP_SET_MEMORY: &str = "set_memory";
const OP_STOP: &str = "stop";

const HOLD_COMMIT: &str = "commit";
const HOLD_ABORT: &str = "abort";

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[cfg(unix)]
type WorkerStream = StdUnixStream;
#[cfg(windows)]
type WorkerStream = fs::File;

/// Stateful client owning the host endpoint for `unkernel` worker control IPC.
#[derive(Debug, Clone)]
pub(crate) struct WorkerControlClient {
    endpoint: PathBuf,
}

/// The stream owns the worker hold until its caller commits or aborts.
pub(crate) struct WorkerHold {
    stream: BufReader<WorkerStream>,
    pub(crate) reply: Value,
}

/// Live effective CPU and memory state reported by the running `unkernel` worker.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WorkerCapacityState {
    pub(crate) cpus: Option<u32>,
    pub(crate) memory_mib: Option<u64>,
}

/// Worker resize rejection carrying an optional observed post-attempt capacity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WorkerResizeError<T> {
    pub(crate) message: String,
    pub(crate) actual: Option<T>,
}

/// Releases an un-armed input gate if snapshot preparation fails before `WorkloadFreeze` is sent.
struct PreFreezeGate(Option<InputGate>);

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl WorkerHold {
    pub(crate) fn finish(mut self, commit: bool) -> Result<(), String> {
        let decision = if commit { HOLD_COMMIT } else { HOLD_ABORT };
        writeln!(self.stream.get_mut(), "{decision}")
            .map_err(|e| format!("release worker hold: {e}"))?;
        WorkerControlClient::read_reply(&mut self.stream).map_err(|e| e.to_string())?;
        Ok(())
    }
}

impl WorkerControlClient {
    /// Construct a client targeting the worker control socket or Windows named pipe.
    pub(crate) fn new(endpoint: impl Into<PathBuf>) -> Self {
        Self {
            endpoint: endpoint.into(),
        }
    }

    /// Send one newline-delimited JSON control request and require `ok: true`.
    pub(crate) fn send_request(&self, request: &Value) -> RuntimeResult<Value> {
        Ok(self.request_with_hold(request)?.reply)
    }

    /// Send a worker hold request and verify the worker confirmed `held: true`.
    pub(crate) fn hold(&self, request: &Value) -> Result<WorkerHold, String> {
        let hold = self.request_with_hold(request).map_err(|e| e.to_string())?;
        if hold.reply["held"] != true {
            return Err("wasm worker did not confirm hold; upgrade the worker".into());
        }
        Ok(hold)
    }

    /// Hold the worker while capturing an encoded memory snapshot to `staged_path`.
    pub(crate) fn hold_snapshot(
        &self,
        staged_path: &Path,
        active_host_shares: &Option<ActiveHostShareRefs>,
    ) -> Result<WorkerHold, String> {
        self.hold(&json!({
            "op": OP_HOLD_SNAPSHOT,
            "path": staged_path,
            "stop": false,
            "active_host_shares": active_host_shares,
        }))
    }

    /// Stage a replacement block device chain on `guest_name` while holding the worker.
    pub(crate) fn stage_disk(
        &self,
        guest_name: &str,
        spec: &UnkernelDiskSpec,
    ) -> Result<WorkerHold, String> {
        self.hold(&json!({
            "op": OP_STAGE_DISK,
            "guest_name": guest_name,
            "spec": spec,
        }))
    }

    /// Preflight online root-disk resize on `guest_name`.
    pub(crate) fn resize_preflight(&self, guest_name: &str) -> RuntimeResult<()> {
        let _ = self.send_request(&json!({
            "op": OP_RESIZE_PREFLIGHT,
            "guest_name": guest_name,
        }))?;
        Ok(())
    }

    /// Freeze the guest over `shared`, capture an encoded memory snapshot atomically
    /// at `output_path`, and thaw the guest unless `stop` stopped the worker.
    pub(crate) async fn snapshot(
        &self,
        shared: &ConsoleSharedState,
        attempt_id: &str,
        external_mount_tags: &[String],
        output_path: &Path,
        stop: bool,
    ) -> RuntimeResult<u64> {
        verify_snapshot_attempt_id(attempt_id).map_err(RuntimeError::Custom)?;

        let workload = &shared.workload_control;
        let (_capture_guard, gate) = workload
            .lock_exclusive_gate()
            .await
            .map_err(RuntimeError::Custom)?;

        let mut pre_freeze = PreFreezeGate(Some(gate));
        let timeout = Duration::from_secs(30);

        let rx = {
            let host_input = time::timeout(timeout, workload.parked_position())
                .await
                .map_err(|_| RuntimeError::Custom("timed out parking guest input".into()))?
                .map_err(RuntimeError::Custom)?;
            let freeze = WorkloadFreeze {
                external_mount_tags: external_mount_tags.to_vec(),
                attempt_id: attempt_id.to_owned(),
                host_input,
            };
            let message = Message::with_payload(MessageType::WorkloadFreeze, 0, &freeze)
                .map_err(|e| RuntimeError::Custom(e.to_string()))?;
            workload
                .enqueue_request(message, attempt_id)
                .map_err(RuntimeError::Custom)?
        };

        // WorkloadFreeze is now enqueued on the wire; from here onward an
        // un-thawed drop must fence ordinary guest input.
        let gate = pre_freeze.0.take().expect("pre-freeze gate held");
        let mut need_thaw = true;

        let freeze_result: Result<(bool, Option<ActiveHostShareRefs>), String> = async {
            let reply = time::timeout(timeout, rx)
                .await
                .map_err(|_| "guest freeze timed out".to_string())?
                .map_err(|_| "workload transport closed".to_string())??;
            if reply.t != MessageType::WorkloadFrozen {
                let core_error = reply.payload::<CoreError>().ok();
                let is_unavailable = core_error
                    .as_ref()
                    .and_then(|err| err.workload_failure.as_ref())
                    .is_some_and(|failure| {
                        failure.disposition == WorkloadFailureDisposition::Unavailable
                    });
                if is_unavailable {
                    need_thaw = false;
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
            if frozen.attempt_id != attempt_id {
                return Err("guest acknowledged a different freeze attempt".into());
            }
            workload.update_credit(frozen.input_credit)?;
            time::timeout(
                timeout,
                workload.wait_bulk_cut(frozen.guest_bulk_bytes_target),
            )
            .await
            .map_err(|_| "timed out draining guest bulk output".to_string())??;
            Ok((
                frozen.external_mounts_synced && !external_mount_tags.is_empty(),
                active_host_shares,
            ))
        }
        .await;

        let thaw_continue = || async {
            let thaw = WorkloadThaw {
                attempt_id: attempt_id.to_owned(),
                mode: WorkloadThawMode::Continue,
            };
            let message = Message::with_payload(MessageType::WorkloadThaw, 0, &thaw)
                .map_err(|e| e.to_string())?;
            let reply = time::timeout(timeout, workload.request(message, attempt_id))
                .await
                .map_err(|_| "guest thaw timed out".to_string())??;
            if reply.t != MessageType::WorkloadThawed
                || reply
                    .payload::<WorkloadThawed>()
                    .map_err(|e| e.to_string())?
                    .attempt_id
                    != attempt_id
            {
                return Err("guest did not acknowledge workload thaw".to_string());
            }
            gate.release();
            Ok::<(), String>(())
        };

        let (synced, active_host_shares) = match freeze_result {
            Ok(result) => result,
            Err(err) => {
                if need_thaw {
                    if let Err(cleanup) = thaw_continue().await {
                        return Err(RuntimeError::Custom(format!("{err}; {cleanup}")));
                    }
                } else {
                    gate.release();
                }
                return Err(RuntimeError::Custom(err));
            }
        };

        let capture_result: Result<u64, String> = async {
            if active_host_shares
                .as_ref()
                .is_some_and(|refs| refs.observation_failed)
            {
                return Err(
                    "cannot capture memory: guest failed to observe active 9P references; \
                     retry or restart the sandbox"
                        .into(),
                );
            }
            if active_host_shares.is_none() {
                return Err(
                    "cannot capture memory without guest 9P active-reference evidence; \
                     retry or restart the sandbox"
                        .into(),
                );
            }
            if !external_mount_tags.is_empty() && !synced {
                return Err(
                    "cannot capture memory: guest failed to sync mounted 9P filesystem(s)".into(),
                );
            }

            let client = self.clone();
            let request = json!({
                "op": OP_SNAPSHOT,
                "path": output_path,
                "stop": stop,
                "active_host_shares": active_host_shares,
            });
            task::spawn_blocking(move || {
                client.flush_disks()?;
                let value = client.send_request(&request)?;
                Ok::<u64, RuntimeError>(value.get("bytes").and_then(Value::as_u64).unwrap_or(0))
            })
            .await
            .map_err(|err| format!("join wasm snapshot task: {err}"))?
            .map_err(|err| err.to_string())
        }
        .await;

        match capture_result {
            Ok(bytes) => {
                if !stop {
                    thaw_continue().await.map_err(RuntimeError::Custom)?;
                }
                Ok(bytes)
            }
            Err(err) => {
                if let Err(cleanup) = thaw_continue().await {
                    return Err(RuntimeError::Custom(format!("{err}; {cleanup}")));
                }
                Err(RuntimeError::Custom(err))
            }
        }
    }

    /// Flush all attached block devices to durable host storage.
    pub(crate) fn flush_disks(&self) -> RuntimeResult<()> {
        let _ = self.flush_disks_with_state()?;
        Ok(())
    }

    /// Flush all attached block devices and return live capacities and effective worker state.
    pub(crate) fn flush_disks_with_state(
        &self,
    ) -> RuntimeResult<(BTreeMap<String, u64>, WorkerCapacityState)> {
        let value = self.send_request(&json!({ "op": OP_FLUSH_DISKS }))?;
        let mut sizes = BTreeMap::new();
        if let Some(map) = value.get("sizes").and_then(Value::as_object) {
            for (guest_name, size) in map {
                if let Some(bytes) = size.as_u64() {
                    sizes.insert(guest_name.clone(), bytes);
                }
            }
        }
        let state = parse_capacity_state(&value);
        Ok((sizes, state))
    }

    /// Query the running worker's current effective online vCPUs and memory in MiB.
    pub(crate) fn state(&self) -> RuntimeResult<WorkerCapacityState> {
        let value = self.send_request(&json!({ "op": OP_STATE }))?;
        Ok(parse_capacity_state(&value))
    }

    /// Atomically swap one attached block device (`guest_name`) onto `spec`.
    pub(crate) fn rebind_disk(
        &self,
        guest_name: &str,
        spec: &UnkernelDiskSpec,
    ) -> RuntimeResult<u64> {
        let value = self.send_request(&json!({
            "op": OP_REBIND_DISK,
            "guest_name": guest_name,
            "spec": spec,
        }))?;
        Ok(value.get("size").and_then(Value::as_u64).unwrap_or(0))
    }

    /// Live-resize the guest's online vCPU count (`1..=max_cpus`).
    pub(crate) fn set_cpus(&self, cpus: u32) -> RuntimeResult<u32> {
        self.set_cpus_checked(cpus)
            .map_err(|err| RuntimeError::Custom(err.message))
    }

    /// Live-resize online vCPUs, preserving the worker's reported actual count on rejection.
    pub(crate) fn set_cpus_checked(&self, cpus: u32) -> Result<u32, WorkerResizeError<u32>> {
        let value = self
            .send_raw(&json!({
                "op": OP_SET_CPUS,
                "cpus": cpus,
            }))
            .map_err(|err| WorkerResizeError {
                message: err.to_string(),
                actual: None,
            })?;
        let actual = value
            .get("cpus")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok());
        if value.get("ok").and_then(Value::as_bool) != Some(true) {
            let reason = value
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("unknown worker control failure");
            return Err(WorkerResizeError {
                message: format!("wasm worker control op failed: {reason}"),
                actual,
            });
        }
        Ok(actual.unwrap_or(cpus))
    }

    /// Live-resize the guest's effective RAM (`1..=max_memory_mib` MiB).
    pub(crate) fn set_memory(&self, memory_mib: u64) -> RuntimeResult<u64> {
        self.set_memory_checked(memory_mib)
            .map_err(|err| RuntimeError::Custom(err.message))
    }

    /// Live-resize effective RAM, preserving the worker's reported actual MiB on rejection.
    pub(crate) fn set_memory_checked(
        &self,
        memory_mib: u64,
    ) -> Result<u64, WorkerResizeError<u64>> {
        let value = self
            .send_raw(&json!({
                "op": OP_SET_MEMORY,
                "memory_mib": memory_mib,
            }))
            .map_err(|err| WorkerResizeError {
                message: err.to_string(),
                actual: None,
            })?;
        let actual = value.get("memory_mib").and_then(Value::as_u64);
        if value.get("ok").and_then(Value::as_bool) != Some(true) {
            let reason = value
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("unknown worker control failure");
            return Err(WorkerResizeError {
                message: format!("wasm worker control op failed: {reason}"),
                actual,
            });
        }
        Ok(actual.unwrap_or(memory_mib))
    }

    /// Ask the running worker to stop cleanly.
    pub(crate) fn stop(&self) -> RuntimeResult<()> {
        let _ = self.send_request(&json!({ "op": OP_STOP }))?;
        Ok(())
    }

    fn connect_and_send(&self, request: &Value) -> RuntimeResult<BufReader<WorkerStream>> {
        #[cfg(unix)]
        let mut stream = {
            let stream = WorkerStream::connect(&self.endpoint).map_err(|e| {
                RuntimeError::Custom(format!(
                    "connect wasm worker {}: {e}",
                    self.endpoint.display()
                ))
            })?;
            stream.set_read_timeout(Some(Duration::from_secs(60)))?;
            stream.set_write_timeout(Some(Duration::from_secs(10)))?;
            stream
        };
        #[cfg(windows)]
        let mut stream = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.endpoint)?;

        writeln!(stream, "{request}")
            .map_err(|e| RuntimeError::Custom(format!("write wasm worker request: {e}")))?;
        stream.flush()?;
        Ok(BufReader::new(stream))
    }

    fn request_with_hold(&self, request: &Value) -> RuntimeResult<WorkerHold> {
        let mut stream = self.connect_and_send(request)?;
        // On a timeout the stream drops here. EOF cancels a pending snapshot
        // commit and releases a hold even if its acknowledgement arrived late.
        let reply = Self::read_reply(&mut stream)?;
        Ok(WorkerHold { stream, reply })
    }

    fn send_raw(&self, request: &Value) -> RuntimeResult<Value> {
        let mut stream = self.connect_and_send(request)?;
        Self::read_reply_raw(&mut stream)
    }

    fn read_reply_raw(stream: &mut BufReader<WorkerStream>) -> RuntimeResult<Value> {
        let mut response_line = String::new();
        stream
            .read_line(&mut response_line)
            .map_err(|error| match error.kind() {
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => {
                    RuntimeError::Custom("timed out waiting for wasm worker response".into())
                }
                _ => RuntimeError::Custom(format!("read wasm worker response: {error}")),
            })?;
        serde_json::from_str(response_line.trim())
            .map_err(|err| RuntimeError::Custom(format!("decode wasm worker response: {err}")))
    }

    fn read_reply(stream: &mut BufReader<WorkerStream>) -> RuntimeResult<Value> {
        let value = Self::read_reply_raw(stream)?;
        if value.get("ok").and_then(Value::as_bool) != Some(true) {
            let reason = value
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("unknown worker control failure");
            return Err(RuntimeError::Custom(format!(
                "wasm worker control op failed: {reason}"
            )));
        }
        Ok(value)
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Drop for PreFreezeGate {
    fn drop(&mut self) {
        if let Some(gate) = self.0.take() {
            gate.release();
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Verify that a workload freeze attempt identifier matches the guest contract
/// (1–128 printable ASCII bytes without whitespace).
pub(crate) fn verify_snapshot_attempt_id(attempt_id: &str) -> Result<(), String> {
    if attempt_id.is_empty()
        || attempt_id.len() > MAX_SNAPSHOT_ATTEMPT_ID_BYTES
        || !attempt_id.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(
            "snapshot freeze attempt id must be 1-128 printable ASCII bytes without spaces".into(),
        );
    }

    Ok(())
}

fn parse_capacity_state(value: &Value) -> WorkerCapacityState {
    WorkerCapacityState {
        cpus: value
            .get("cpus")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok()),
        memory_mib: value.get("memory_mib").and_then(Value::as_u64),
    }
}
