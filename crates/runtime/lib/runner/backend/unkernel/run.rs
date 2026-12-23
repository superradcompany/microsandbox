//! Out-of-process `unkernel` sandbox lifecycle runner.

mod endpoints;
mod network;
mod storage;

use std::collections::BTreeMap;
#[cfg(unix)]
use std::collections::HashMap;
use std::convert::Infallible;
use std::fs::File;
#[cfg(unix)]
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
#[cfg(unix)]
use std::thread;
use std::time::{Duration, Instant};

use microsandbox_db::DbWriteConnection;
use microsandbox_db::entity::{run as run_entity, sandbox as sandbox_entity};
use microsandbox_image::checkpoint::{ResourceDescriptor, ResourceTreatment};
use microsandbox_image::snapshot::OwnedMountSnapshot;
use microsandbox_metrics::{MetricsSlotWriter, ReleaseMode};
#[cfg(feature = "net")]
use microsandbox_network::{
    network::{MetricsHandle, SmoltcpNetwork, TerminationHandle},
    secrets::handle::SecretsHandle,
};
use microsandbox_protocol::init_observation::InitObservation;
#[cfg(unix)]
use microsandbox_types::VsockSocketType;
use microsandbox_types::{ExternalMountWarning, OwnedVolumeStorage, VolumeMount};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, sea_query::Expr};
#[cfg(windows)]
use sha2::{Digest, Sha256};
#[cfg(unix)]
use tokio::net::UnixListener;
use tokio::runtime::Runtime;
#[cfg(unix)]
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{mpsc, watch};
use tokio::{task, time};

#[cfg(unix)]
use super::dgram_bridge::VsockDgramStreamBridge;
#[cfg(feature = "net")]
use super::net_bridge::NetFrameStreamBridge;
use super::restore::UnkernelRestore;
#[cfg(feature = "net")]
use super::spec::UnkernelNetSpec;
use super::spec::{UnkernelHostEndpoints, UnkernelLaunchPlan, UnkernelShareSpec};
use super::translate::UnkernelBackend;
use super::worker_client::WorkerControlClient;
use crate::checkpoint::{RuntimeOwnedAdditionalDisk, write_private_file};
#[cfg(windows)]
use crate::console::AgentConsolePipeBridge;
#[cfg(unix)]
use crate::console::AgentConsoleStreamBridge;
use crate::console::ConsoleSharedState;
use crate::cpu::CpuPlacementGuard;
use crate::exec_log::LogWriter;
use crate::heartbeat::{HeartbeatDecision, HeartbeatReader};
use crate::ipc::RuntimeSocketPaths;
use crate::metrics::{NetworkMetrics, UnkernelMetricsSamplerSpec, run_unkernel_metrics_sampler};
use crate::relay::{self, AgentRelay, RelayIdleState};
use crate::retention::{RetentionJournal, RetentionTerminalOrigin};
use crate::runner::control::{
    UnkernelCaptureAuthority, UnkernelControlConfig, UnkernelControlHandler, UnkernelDiskAuthority,
    UnkernelExternalDisk, UnkernelOwnedVolume, UnkernelOwnedVolumeSource,
    spawn_control_listener_with_handler,
};
use crate::runner::progress;
use crate::runner::storage_observation::{
    MountedFilesystemInventory, MountedFilesystemKind, managed_block_mounts,
};
#[cfg(feature = "net")]
use crate::runner::vm::add_secret_env;
use crate::runner::vm::{
    Config, DiskMountSpec, EXIT_REASON_AGENT_UNRESPONSIVE, EXIT_REASON_IDLE_TIMEOUT,
    EXIT_REASON_MAX_DURATION, EXIT_REASON_PARENT_EXIT, EXIT_REASON_SHUTDOWN_REQUESTED,
    EXIT_REASON_SIGNAL, EXIT_REASON_STARTUP_COMMAND_FAILED, encode_bootstrap_frame,
    oci_upper_host_path, request_guest_shutdown, request_guest_shutdown_async, termination_reason,
};
#[cfg(unix)]
use crate::runner::vm::{ParentWatchdogSignal, read_parent_watchdog_signal};
use crate::startup::StartupCommandExit;
use crate::startup_progress::{StartupPhase, StartupProgress, StartupProgressCallback};
use crate::writeback::WritebackPressureGuard;
use crate::{RuntimeError, RuntimeResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Worker startup failure reserved by `runner.mjs` for a stale open 9P file.
const UNKERNEL_P9_IDENTITY_ERROR: i32 = 78;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// All host-side state handed from [`crate::vm::enter`] into [`UnkernelRunner`].
pub(crate) struct UnkernelRunContext {
    pub(crate) config: Config,
    pub(crate) guest_dir: PathBuf,
    pub(crate) socket_paths: RuntimeSocketPaths,
    pub(crate) shared: Arc<ConsoleSharedState>,
    pub(crate) bulk_shared: Option<Arc<ConsoleSharedState>>,
    pub(crate) relay: AgentRelay,
    pub(crate) relay_idle: Arc<RelayIdleState>,
    pub(crate) shutdown_flush_timeout: Duration,
    pub(crate) exit_reason: Arc<AtomicU8>,
    pub(crate) tokio_rt: Runtime,
    pub(crate) db: DbWriteConnection,
    pub(crate) run_db_id: i32,
    pub(crate) startup_progress: StartupProgressCallback,
    pub(crate) cpu_guard: Arc<CpuPlacementGuard>,
    pub(crate) writeback_guard: Arc<WritebackPressureGuard>,
    pub(crate) retention: Arc<Mutex<RetentionJournal>>,
    pub(crate) exec_log_writer: Option<Arc<LogWriter>>,
    pub(crate) metrics_writer: Option<MetricsSlotWriter>,
}

/// Coordinates setup, execution, monitoring, and teardown for an out-of-process `unkernel` worker.
pub(crate) struct UnkernelRunner {
    ctx: UnkernelRunContext,
}

/// Host-side exit handle mirroring `msb_krun::ExitHandle` for an out-of-process `unkernel` worker.
#[derive(Clone)]
struct UnkernelExitHandle {
    #[cfg(unix)]
    worker_pid: libc::pid_t,
    #[cfg(windows)]
    worker_client: WorkerControlClient,
    triggered: Arc<AtomicBool>,
}

struct PreparedNetwork {
    #[cfg(feature = "net")]
    spec: Option<UnkernelNetSpec>,
    #[cfg(feature = "net")]
    _bridge: Option<NetFrameStreamBridge>,
    #[cfg(feature = "net")]
    termination_handle: Option<TerminationHandle>,
    #[cfg(feature = "net")]
    metrics_handle: Option<MetricsHandle>,
    #[cfg(feature = "net")]
    secrets_handle: Option<SecretsHandle>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl UnkernelExitHandle {
    #[cfg(unix)]
    fn new(worker_pid: libc::pid_t) -> Self {
        Self {
            worker_pid,
            triggered: Arc::new(AtomicBool::new(false)),
        }
    }

    #[cfg(windows)]
    fn new(worker_control_pipe: PathBuf) -> Self {
        Self {
            worker_client: WorkerControlClient::new(worker_control_pipe),
            triggered: Arc::new(AtomicBool::new(false)),
        }
    }

    fn trigger(&self) {
        if !self.triggered.swap(true, Ordering::SeqCst) {
            #[cfg(unix)]
            {
                // SAFETY: `worker_pid` is our direct child process and has not yet been reaped.
                // Send SIGCONT first so a paused worker can process SIGTERM cleanly.
                unsafe {
                    libc::kill(self.worker_pid, libc::SIGCONT);
                    libc::kill(self.worker_pid, libc::SIGTERM);
                }
            }
            #[cfg(windows)]
            {
                let _ = self.worker_client.stop();
            }
        }
    }

    fn was_triggered(&self) -> bool {
        self.triggered.load(Ordering::SeqCst)
    }
}

impl UnkernelRunner {
    /// Construct a runner from the prepared host context.
    pub(crate) fn new(ctx: UnkernelRunContext) -> Self {
        Self { ctx }
    }

    /// Run a sandbox using the out-of-process `unkernel` WebAssembly Linux backend,
    /// bridging its `AF_VSOCK` streams directly into [`AgentRelay`].
    pub(crate) fn run(mut self) -> RuntimeResult<Infallible> {
        let restore = UnkernelBackend::resolve_restore(&self.ctx.config)?;
        let worker_launcher =
            UnkernelBackend::resolve_worker_launcher(self.ctx.config.sandboxes_dir.parent())?;

        // Own staging across every fallible setup step, including network binding
        // and mount admission. Normal shutdown exits the process without unwinding.
        let staging = tempfile::Builder::new()
            .prefix("unkernel-")
            .tempdir_in(&self.ctx.config.run_dir)
            .map_err(|err| RuntimeError::Custom(format!("create wasm staging directory: {err}")))?;
        let staging_dir = staging.path();
        let restore_freeze = restore
            .as_ref()
            .and_then(|image| image.frozen_attempt.clone());
        let agentd_bin = UnkernelBackend::resolve_agentd_bin(staging_dir)?;

        #[cfg(unix)]
        let (control_sock, bulk_sock, worker_control_sock) = (
            staging_dir.join("control.sock"),
            self.ctx
                .bulk_shared
                .as_ref()
                .map(|_| staging_dir.join("bulk.sock")),
            staging_dir.join("worker-control.sock"),
        );
        #[cfg(windows)]
        let pipe_prefix = {
            let digest =
                hex::encode(&Sha256::digest(staging_dir.to_string_lossy().as_bytes())[..8]);
            format!(r"\\.\pipe\msb-unkernel-{}-{digest}", std::process::id())
        };
        #[cfg(windows)]
        let (control_sock, bulk_sock, worker_control_sock) = (
            PathBuf::from(format!("{pipe_prefix}-control")),
            self.ctx
                .bulk_shared
                .as_ref()
                .map(|_| PathBuf::from(format!("{pipe_prefix}-bulk"))),
            PathBuf::from(format!("{pipe_prefix}-worker-control")),
        );

        let prepared_net = self.setup_network(
            staging_dir,
            #[cfg(windows)]
            &pipe_prefix,
        )?;
        #[cfg(unix)]
        let (_dgram_bridge, dgram_bridge_sock) = self.setup_dgram_bridge(staging_dir)?;
        #[cfg(not(unix))]
        let dgram_bridge_sock: Option<PathBuf> = None;

        #[cfg(feature = "net")]
        let net_spec = prepared_net.spec.clone();
        #[cfg(not(feature = "net"))]
        let net_spec = None;

        let mut plan = UnkernelBackend::new().translate_admitted(
            &self.ctx.config,
            &UnkernelHostEndpoints {
                guest_dir: self.ctx.guest_dir.clone(),
                agentd_bin,
                control_sock: control_sock.clone(),
                bulk_sock: bulk_sock.clone(),
                net: net_spec,
                worker_control_sock: Some(worker_control_sock.clone()),
                restore_snapshot: None,
                kernel_log: Some(self.ctx.config.log_dir.join("kernel.log")),
                dgram_bridge_sock,
            },
            restore.as_ref(),
        )?;

        let worker_pid_atomic = Arc::new(AtomicU32::new(0));
        let restored_actual_cpus = restore.as_ref().and_then(|image| image.actual_cpus);
        let restored_actual_memory_mib = restore.as_ref().and_then(|image| image.actual_memory_mib);
        let initial_actual_memory_mib = restored_actual_memory_mib.unwrap_or(plan.spec.memory_mib);
        let shared_memory_limit_bytes = Arc::new(AtomicU64::new(
            u64::from(initial_actual_memory_mib).saturating_mul(1024 * 1024),
        ));
        let runtime_boot_id = self
            .ctx
            .retention
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record()
            .owner
            .runtime_boot_id
            .clone();
        let retention = Arc::clone(&self.ctx.retention);

        let capture_authority = self.build_capture_authority(&plan, Arc::clone(&retention));
        let disk_authority = self.build_disk_authority(&mut plan, restore.as_ref())?;

        worker_launcher.require_capabilities(&plan.spec)?;

        let branch_resources = self.build_branch_resources(&plan)?;
        let control_handler = self.start_control_listener(
            &plan,
            restored_actual_cpus,
            restored_actual_memory_mib,
            Arc::clone(&shared_memory_limit_bytes),
            runtime_boot_id,
            worker_control_sock.clone(),
            Arc::clone(&worker_pid_atomic),
            capture_authority,
            disk_authority,
            branch_resources,
            #[cfg(feature = "net")]
            prepared_net.secrets_handle.clone(),
        );

        if plan.spec.restore_snapshot.is_none() {
            let bootstrap_frame = encode_bootstrap_frame(&plan.bootstrap)?;
            relay::push_guest_frame_blocking(&self.ctx.shared, bootstrap_frame)?;
        }

        let _console_bridges = self.spawn_console_bridges(&control_sock, bulk_sock.as_deref())?;

        let spec_path = staging_dir.join("launch-spec.json");
        let spec_json = serde_json::to_vec_pretty(&plan.spec)
            .map_err(|err| RuntimeError::Custom(format!("serialize wasm launch spec: {err}")))?;
        write_private_file(&spec_path, &spec_json).map_err(|err| {
            RuntimeError::Custom(format!(
                "write wasm launch spec {}: {err}",
                spec_path.display()
            ))
        })?;

        (self.ctx.startup_progress)(StartupProgress::phase(StartupPhase::Activating));

        let mut worker_child = worker_launcher.spawn(&spec_path)?;
        let worker_pid = worker_child.id();
        worker_pid_atomic.store(worker_pid, Ordering::Release);
        #[cfg(unix)]
        let exit_handle = UnkernelExitHandle::new(worker_pid as libc::pid_t);
        #[cfg(windows)]
        let exit_handle = UnkernelExitHandle::new(worker_control_sock.clone());

        let unkernel_metrics_spec = match (
            self.ctx.config.metrics_sample_interval_ms,
            self.ctx.metrics_writer.clone(),
        ) {
            (Some(interval_ms), Some(writer)) => {
                #[cfg(feature = "net")]
                let network_metrics = prepared_net
                    .metrics_handle
                    .map(|handle| Box::new(handle) as Box<dyn NetworkMetrics>);
                #[cfg(not(feature = "net"))]
                let network_metrics: Option<Box<dyn NetworkMetrics>> = None;

                Some(UnkernelMetricsSamplerSpec {
                    writer,
                    sandbox_id: self.ctx.config.sandbox_id,
                    worker_pid,
                    interval_ms,
                    max_cpus: self.ctx.config.vm.max_cpus.max(self.ctx.config.vm.vcpus),
                    memory_limit_bytes: Arc::clone(&shared_memory_limit_bytes),
                    network_metrics,
                    upper_host_path: oci_upper_host_path(&self.ctx.config.vm),
                })
            }
            _ => None,
        };

        // Network secret-violation termination hook.
        #[cfg(feature = "net")]
        if let Some(network_termination_handle) = prepared_net.termination_handle {
            let net_exit = exit_handle.clone();
            let net_reason = Arc::clone(&self.ctx.exit_reason);
            network_termination_handle.set_hook(Arc::new(move || {
                tracing::warn!("secret violation requested wasm sandbox termination");
                net_reason.store(EXIT_REASON_SIGNAL, Ordering::SeqCst);
                net_exit.trigger();
            }));
        }

        // Attached-parent watchdog (Unix pipe fd).
        #[cfg(unix)]
        if let Some(parent_watchdog) = self.ctx.config.parent_watchdog.take() {
            let watch_shared = Arc::clone(&self.ctx.shared);
            let watch_reason = Arc::clone(&self.ctx.exit_reason);
            let watch_exit = exit_handle.clone();
            let watch_name = self.ctx.config.sandbox_name.clone();
            let shutdown_flush_timeout = self.ctx.shutdown_flush_timeout;
            let _ = thread::Builder::new()
                .name(format!("msb-parent-watch-{watch_name}"))
                .spawn(move || {
                    let mut file = File::from(parent_watchdog);
                    match read_parent_watchdog_signal(&mut file) {
                        Ok(ParentWatchdogSignal::ParentExited) => {
                            tracing::info!("creator process exited; stopping attached wasm sandbox");
                            watch_reason.store(EXIT_REASON_PARENT_EXIT, Ordering::SeqCst);
                            if request_guest_shutdown(&watch_shared).is_ok() {
                                thread::sleep(shutdown_flush_timeout);
                            }
                            watch_exit.trigger();
                        }
                        Ok(ParentWatchdogSignal::Detached) => {
                            tracing::debug!(
                                "attached-parent watchdog detached; leaving wasm sandbox running"
                            );
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "parent-watch read failed; stopping sandbox");
                            watch_reason.store(EXIT_REASON_SIGNAL, Ordering::SeqCst);
                            watch_exit.trigger();
                        }
                    }
                });
        }

        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let (drain_tx, mut drain_rx) = mpsc::channel(1);
        let relay_ready = Arc::new(AtomicBool::new(false));
        let relay_ready_flag = Arc::clone(&relay_ready);
        let relay_log_dir = self.ctx.config.log_dir.clone();
        let relay_exit = exit_handle.clone();
        let relay_reason = Arc::clone(&self.ctx.exit_reason);
        let relay_sandbox_name = self.ctx.config.sandbox_name.clone();
        let relay_retention = Arc::clone(&retention);
        let relay_retention_source = self.ctx.config.retention_source.clone();
        let relay_control_handler = Arc::clone(&control_handler);
        let relay_worker_client = WorkerControlClient::new(worker_control_sock);
        let relay = self.ctx.relay;
        self.ctx.tokio_rt.spawn(async move {
            let ready = task::spawn_blocking(move || {
                let mut relay = relay;
                relay.wait_ready()?;
                if let Some(attempt) = restore_freeze {
                    relay.thaw_reconnected_workload(&attempt)?;
                }
                if let Some(ready_json) = relay.captured_ready_json() {
                    relay_control_handler.set_captured_agent_ready(ready_json);
                }
                // Reconcile actual post-boot / post-restore worker capacity (e.g. when boot
                // ballooning settled above requested memory) before metrics and ready signaling.
                if let Ok(state) = relay_worker_client.state() {
                    relay_control_handler.sync_actual_capacity(state.cpus, state.memory_mib);
                }
                relay_ready_flag.store(true, Ordering::Release);
                let mut journal = relay_retention.lock().unwrap_or_else(|e| e.into_inner());
                if let Err(err) = journal.confirm_start(
                    relay_retention_source.map(|source| source.configuration),
                    Some(InitObservation::Builtin),
                ) {
                    tracing::warn!(%err, "failed to confirm wasm activation in retention journal");
                }
                drop(journal);
                Ok::<_, RuntimeError>(relay)
            })
            .await;

            match ready {
                Ok(Ok(relay)) => {
                    if let Some(spec) = unkernel_metrics_spec {
                        tracing::debug!(
                            sandbox = %relay_sandbox_name,
                            interval_ms = spec.interval_ms.get(),
                            worker_pid = spec.worker_pid,
                            "starting wasm metrics sampler after agent ready"
                        );
                        tokio::spawn(run_unkernel_metrics_sampler(spec));
                    }
                    if let Err(err) = relay.run(shutdown_rx, drain_tx).await {
                        tracing::error!(%err, "wasm agent relay error");
                        relay_reason.store(EXIT_REASON_AGENT_UNRESPONSIVE, Ordering::SeqCst);
                        relay_exit.trigger();
                    }
                }
                Ok(Err(err)) => {
                    tracing::error!(%err, "wasm agent failed to reach ready");
                    progress::publish_failure(&relay_log_dir, &err);
                    relay_reason.store(EXIT_REASON_AGENT_UNRESPONSIVE, Ordering::SeqCst);
                    relay_exit.trigger();
                }
                Err(err) => {
                    tracing::error!(%err, "wasm wait_ready task panicked");
                    progress::publish_failure(
                        &relay_log_dir,
                        &RuntimeError::Custom(format!("agent readiness task failed: {err}")),
                    );
                    relay_reason.store(EXIT_REASON_AGENT_UNRESPONSIVE, Ordering::SeqCst);
                    relay_exit.trigger();
                }
            }
        });

        // Record graceful shutdown intent from AgentRelay.
        {
            let shutdown_reason = Arc::clone(&self.ctx.exit_reason);
            self.ctx.tokio_rt.spawn(async move {
                if drain_rx.recv().await.is_some() {
                    shutdown_reason.store(EXIT_REASON_SHUTDOWN_REQUESTED, Ordering::SeqCst);
                    tracing::info!("graceful shutdown requested; waiting for wasm guest poweroff");
                }
            });
        }

        // Detached startup command.
        if let Some(startup_command) = self.ctx.config.startup_command.clone() {
            let startup_agent_sock_path = self.ctx.config.agent_sock_path.clone();
            let startup_shared = Arc::clone(&self.ctx.shared);
            let startup_exit = exit_handle.clone();
            let startup_reason = Arc::clone(&self.ctx.exit_reason);
            let shutdown_flush_timeout = self.ctx.shutdown_flush_timeout;
            self.ctx.tokio_rt.spawn(async move {
                tracing::info!(
                    cmd = %startup_command.cmd,
                    args = ?startup_command.args,
                    "starting wasm startup command"
                );
                match crate::startup::run_startup_command(&startup_agent_sock_path, startup_command)
                    .await
                {
                    Ok(StartupCommandExit::Exited(0)) => {
                        tracing::info!("startup command exited successfully");
                    }
                    Ok(StartupCommandExit::Exited(code)) => {
                        startup_reason.store(EXIT_REASON_STARTUP_COMMAND_FAILED, Ordering::SeqCst);
                        tracing::warn!(code, "startup command exited with non-zero status");
                    }
                    Ok(StartupCommandExit::Failed(failed)) => {
                        startup_reason.store(EXIT_REASON_STARTUP_COMMAND_FAILED, Ordering::SeqCst);
                        tracing::warn!(error = %failed.message, "startup command failed to spawn");
                    }
                    Err(err) => {
                        startup_reason.store(EXIT_REASON_STARTUP_COMMAND_FAILED, Ordering::SeqCst);
                        tracing::warn!(error = %err, "startup command failed");
                    }
                }

                if request_guest_shutdown_async(&startup_shared).await.is_ok() {
                    time::sleep(shutdown_flush_timeout).await;
                }
                startup_exit.trigger();
            });
        }

        // Idle timeout monitor using guest-written `/.msb/heartbeat.json`.
        if let Some(idle_secs) = self.ctx.config.idle_timeout_secs {
            let mut heartbeat_reader = HeartbeatReader::new(&self.ctx.guest_dir);
            let idle_timeout = Some(Duration::from_secs(idle_secs));
            let idle_exit = exit_handle.clone();
            let idle_reason = Arc::clone(&self.ctx.exit_reason);
            let idle_shared = Arc::clone(&self.ctx.shared);
            let relay_idle = Arc::clone(&self.ctx.relay_idle);
            let shutdown_flush_timeout = self.ctx.shutdown_flush_timeout;
            self.ctx.tokio_rt.spawn(async move {
                let mut interval = time::interval(Duration::from_secs(1));
                let mut last_attached_session = None;
                loop {
                    interval.tick().await;
                    let decision = heartbeat_reader.check(idle_timeout);
                    if relay_idle.has_attached_exec_sessions().await {
                        last_attached_session = Some(Instant::now());
                        continue;
                    }
                    if let HeartbeatDecision::Idle(_) = decision {
                        if let (Some(last), Some(timeout)) = (last_attached_session, idle_timeout)
                            && last.elapsed() < timeout
                        {
                            continue;
                        }
                        tracing::info!(idle_secs, "wasm sandbox idle, requesting guest shutdown");
                        idle_reason.store(EXIT_REASON_IDLE_TIMEOUT, Ordering::SeqCst);
                        if request_guest_shutdown_async(&idle_shared).await.is_ok() {
                            time::sleep(shutdown_flush_timeout).await;
                        }
                        idle_exit.trigger();
                        break;
                    }
                }
            });
        }

        // Max duration timer.
        if let Some(max_secs) = self.ctx.config.max_duration_secs {
            let max_exit = exit_handle.clone();
            let max_reason = Arc::clone(&self.ctx.exit_reason);
            let max_shared = Arc::clone(&self.ctx.shared);
            let shutdown_flush_timeout = self.ctx.shutdown_flush_timeout;
            self.ctx.tokio_rt.spawn(async move {
                time::sleep(Duration::from_secs(max_secs)).await;
                tracing::info!("wasm max duration {max_secs}s exceeded, triggering exit");
                max_reason.store(EXIT_REASON_MAX_DURATION, Ordering::SeqCst);
                if request_guest_shutdown_async(&max_shared).await.is_ok() {
                    time::sleep(shutdown_flush_timeout).await;
                }
                max_exit.trigger();
            });
        }

        // Forward host termination signals cleanly to the unkernel worker.
        let sig_exit = exit_handle.clone();
        let sig_reason = Arc::clone(&self.ctx.exit_reason);
        let signal_task = self.ctx.tokio_rt.spawn(async move {
            #[cfg(unix)]
            {
                let mut sigterm = signal(SignalKind::terminate()).ok();
                let mut sigint = signal(SignalKind::interrupt()).ok();

                tokio::select! {
                    _ = async {
                        if let Some(ref mut s) = sigterm {
                            s.recv().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {}
                    _ = async {
                        if let Some(ref mut s) = sigint {
                            s.recv().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {}
                }
            }
            #[cfg(windows)]
            {
                let _ = tokio::signal::ctrl_c().await;
            }

            sig_reason.store(EXIT_REASON_SIGNAL, Ordering::SeqCst);
            sig_exit.trigger();
        });

        let worker_result = worker_child.wait().map_err(|err| {
            RuntimeError::Custom(format!(
                "failed waiting for wasm worker ({worker_launcher}): {err}"
            ))
        });
        signal_task.abort();

        self.ctx.shared.close();
        if let Some(ref bulk) = self.ctx.bulk_shared {
            bulk.close();
        }
        let _ = crate::ipc::remove_socket_pair(&self.ctx.config.agent_sock_path);
        let _ = self.ctx.socket_paths.remove_artifacts();
        drop(staging);

        let retention_directory = self
            .ctx
            .config
            .runtime_dir
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| self.ctx.config.runtime_dir.clone());
        let retention_boot = retention
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record()
            .owner
            .runtime_boot_id
            .clone();

        let exit_code = match &worker_result {
            Ok(status) => status
                .code()
                .unwrap_or(if exit_handle.was_triggered() { 0 } else { 1 }),
            Err(_) => 1,
        };
        let startup_error = if relay_ready.load(Ordering::Acquire) {
            None
        } else {
            let error = match (plan.spec.restore_snapshot.is_some(), exit_code) {
                (true, UNKERNEL_P9_IDENTITY_ERROR) => RuntimeError::Custom(
                    "cannot restore open 9P file descriptor: file identity changed or missing"
                        .into(),
                ),
                _ => RuntimeError::Custom(format!(
                    "wasm worker exited before guest became ready (exit code {exit_code})"
                )),
            };
            progress::publish_failure(&self.ctx.config.log_dir, &error);
            Some(error)
        };
        let reason_tag = self.ctx.exit_reason.load(Ordering::SeqCst);
        let term_reason = termination_reason(reason_tag, exit_code, false);

        self.ctx.tokio_rt.block_on(async {
            let now = chrono::Utc::now().naive_utc();

            if let Err(error) = crate::retention::seal_terminal(
                &self.ctx.db,
                &retention_directory,
                self.ctx.config.sandbox_id,
                self.ctx.run_db_id,
                Some(&retention_boot),
                RetentionTerminalOrigin::RuntimeExit,
            )
            .await
            {
                tracing::warn!(%error, "wasm terminal configuration evidence unavailable");
            }

            if let Err(error) = self.ctx.writeback_guard.release(&self.ctx.db).await {
                tracing::warn!(%error, "release writeback pressure membership at wasm exit");
            }
            if let Err(error) = self.ctx.cpu_guard.release(&self.ctx.db).await {
                tracing::warn!(%error, "release CPU placement at wasm exit");
            }

            let _ = run_entity::Entity::update_many()
                .col_expr(
                    run_entity::Column::Status,
                    Expr::value(run_entity::RunStatus::Terminated),
                )
                .col_expr(
                    run_entity::Column::TerminationReason,
                    Expr::value(term_reason),
                )
                .col_expr(run_entity::Column::ExitCode, Expr::value(exit_code))
                .col_expr(run_entity::Column::TerminatedAt, Expr::value(now))
                .filter(run_entity::Column::Id.eq(self.ctx.run_db_id))
                .exec(&self.ctx.db)
                .await;

            if let Ok(update) = crate::maintenance::terminal_sandbox_update(&self.ctx.db).await {
                let _ = update
                    .col_expr(
                        sandbox_entity::Column::Status,
                        Expr::value(sandbox_entity::SandboxStatus::Stopped),
                    )
                    .col_expr(sandbox_entity::Column::UpdatedAt, Expr::value(now))
                    .filter(sandbox_entity::Column::Id.eq(self.ctx.config.sandbox_id))
                    .exec(&self.ctx.db)
                    .await;
            }

            let _ = crate::maintenance::cleanup_terminal_ephemeral_sandbox_owned(
                &self.ctx.db,
                &self.ctx.config.sandboxes_dir,
                &self.ctx.config.run_dir,
                self.ctx.config.sandbox_id,
            )
            .await;
        });

        if let Some(ref writer) = self.ctx.exec_log_writer {
            writer.write_system("--- sandbox stopped ---");
        }
        if let Some(ref writer) = self.ctx.metrics_writer {
            let _ = writer.clone().release(ReleaseMode::Stale);
        }

        // Do not block indefinitely on background wait_ready blocking tasks when the
        // unkernel worker has already terminated.
        self.ctx
            .tokio_rt
            .shutdown_timeout(Duration::from_millis(250));

        match worker_result {
            Ok(status) if status.success() || exit_handle.was_triggered() => {
                std::process::exit(0);
            }
            Ok(status) => Err(startup_error.unwrap_or_else(|| {
                RuntimeError::Custom(format!("wasm worker exited with status {status}"))
            })),
            Err(err) => Err(err),
        }
    }
}
