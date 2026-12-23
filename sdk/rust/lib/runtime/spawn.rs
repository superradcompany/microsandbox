//! Spawning the sandbox process.
//!
//! [`spawn_sandbox`] assembles CLI arguments from [`SandboxConfig`],
//! fork+execs `msb machine`, and reads the startup JSON to obtain the
//! sandbox process PID. The sandbox process runs the VMM and agent relay
//! internally.

#[cfg(windows)]
use std::fmt::Write as _;
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::fd::{FromRawFd, OwnedFd};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;
use std::{
    collections::{HashMap, HashSet},
    ffi::{OsStr, OsString},
    fs::File,
    io::{Seek, SeekFrom, Write as IoWrite},
    path::{Path, PathBuf},
    process::Stdio,
};

#[cfg(windows)]
use rand::Rng;
use serde::Deserialize;
use sha2::{Digest as Sha2Digest, Sha256};
#[cfg(windows)]
use tokio::net::windows::named_pipe::{NamedPipeServer, PipeMode, ServerOptions};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt},
    process::Command,
};
#[cfg(windows)]
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, GetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE,
    SetHandleInformation,
};
#[cfg(windows)]
use windows_sys::Win32::System::Console::{
    GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};
#[cfg(windows)]
use windows_sys::Win32::System::Threading::{
    CREATE_BREAKAWAY_FROM_JOB, CREATE_NEW_PROCESS_GROUP, DETACHED_PROCESS,
};

use microsandbox_image::{Digest, GlobalCache};
use microsandbox_metrics::{MetricsRegistry, ReserveSlot, SlotReservation};
#[cfg(feature = "net")]
use microsandbox_network::{ResolvedNetworkConfig, config::MultiTenantConfig};
use microsandbox_protocol::{
    bootstrap::{
        BootstrapBlockRoot, BootstrapBlockRootUpper, BootstrapDirMount, BootstrapDiskMount,
        BootstrapEnvVar, BootstrapFileMount, BootstrapHandoffInit, BootstrapMountFlags,
        BootstrapSecurityProfile, BootstrapTmpfsMount, GuestBootstrap,
    },
    exec::ExecRlimit,
};
use microsandbox_runtime::ipc::SandboxLifecycleGuard;
use microsandbox_runtime::launch::{
    FileMountConfig, LaunchConfig, Lifecycle, RuntimeSupervisionConfig,
};
use microsandbox_runtime::vm::{MetricsSlotHandoff, StartupCommand};
#[cfg(feature = "net")]
use microsandbox_types::DeploymentProfile;
use microsandbox_types::{CommandResolutionError, SandboxLogLevel, resolve_default_command};
#[cfg(unix)]
use microsandbox_utils::event_retention::{EventRetention, MAX_AGE_ENV, MAX_BYTES_ENV};
use microsandbox_utils::{DB_FILENAME, DB_SUBDIR};

use super::lifecycle::acquire_sandbox_lifecycle_guard;
#[cfg(feature = "net")]
use super::network_slot::NetworkSlot;
use super::protected_state::{self, StoragePreparation};
#[cfg(windows)]
use super::sockets::ensure_agent_pipe_unclaimed;
use super::sockets::remove_socket_artifacts_at;
use crate::context::local::creation::CreationStorage;
use crate::context::local::volume::ResolvedNamedVolume;
#[cfg(not(target_os = "linux"))]
use crate::error::{Operation, UnsupportedReason};
use crate::host_file::HostFilePolicy;
#[cfg(unix)]
use crate::host_file::{self, HostFileAccess, HostFileKind};
#[cfg(windows)]
use crate::runtime::handle::WindowsJob;
use crate::runtime::handle::{ProcessHandle, StartupProcess};
use crate::runtime::launch_contract;
use crate::sandbox::SecurityProfile;
#[cfg(feature = "net")]
use crate::secret_store::LocalSecretResolver;
use crate::{
    MicrosandboxError, MicrosandboxResult,
    config::{BlockWritebackConfig, RuntimeConfig},
    context::LocalContext,
    runtime::handle::MetricsReservationCleanup,
    sandbox::{
        DiskImageFormat, HostPermissions, MountOptions, RootfsSource, SandboxConfig,
        StatVirtualization, VolumeMount,
    },
    volume::VolumeKind,
};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

// Handle inheritance flags belong to the process, so overlapping SDK launches must share
// this short critical section. It ends immediately after CreateProcess, before readiness.
#[cfg(windows)]
static WINDOWS_SPAWN_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(windows)]
const STARTUP_PIPE_HASH_HEX_LEN: usize = 32;
/// Creation flags of a detached runtime, apart from leaving the launcher's job.
#[cfg(windows)]
const DETACHED_SPAWN_FLAGS: u32 = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP;
#[cfg(target_os = "linux")]
const AUTO_BLOCK_WRITEBACK_LIMIT_BYTES: u64 = 1536 * 1024 * 1024;
#[cfg(target_os = "linux")]
const AUTO_BLOCK_WRITEBACK_POOL_DIVISOR: u64 = 10;
#[cfg(target_os = "linux")]
const MIN_BLOCK_WRITEBACK_LIMIT_BYTES: u64 = 128 * 1024 * 1024;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// JSON structure read from the sandbox process stdout on startup.
#[derive(Debug, Deserialize)]
struct StartupInfo {
    pid: u32,
    #[serde(default)]
    startup_events: bool,
}

#[derive(Clone)]
struct MetricsReservation {
    shm_name: String,
    slot: u32,
    generation: u64,
    registry: Option<MetricsRegistry>,
}

#[cfg(unix)]
struct Pipe {
    read_fd: OwnedFd,
    write_fd: OwnedFd,
}

#[cfg(windows)]
struct StartupPipe {
    name: OsString,
    server: NamedPipeServer,
}

#[cfg(windows)]
#[derive(Debug)]
struct HandleInheritState {
    handle: HANDLE,
    flags: u32,
}

#[cfg(windows)]
#[derive(Debug)]
struct StdioInheritGuard {
    states: Vec<HandleInheritState>,
}

#[derive(Clone, Debug)]
struct DiskLockRequest {
    path: PathBuf,
    readonly: bool,
    label: String,
    volume_name: Option<String>,
}

/// Disk locks taken before a start, keyed by canonical disk path.
///
/// `flock` belongs to the open file, so the start must hand these same files to the
/// runtime: locking the disks again would conflict with the reservation itself.
#[derive(Debug, Default)]
pub(crate) struct DiskReservations {
    locks: HashMap<PathBuf, ReservedDisk>,
}

/// One reserved disk lock and the request it was taken for.
#[derive(Debug)]
struct ReservedDisk {
    /// The path the lock file was opened through.
    path: PathBuf,
    readonly: bool,
    lock: File,
}

/// How the sandbox process should behave relative to the creating process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SpawnMode {
    /// The creating process keeps the sandbox handle and agent bridge alive.
    Attached,

    /// The sandbox must survive after the creating process exits.
    Detached,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl LocalContext {
    /// Verify the recording capability before an existing sandbox's state changes.
    pub(crate) async fn validate_event_recording_before_start(
        &self,
        enabled: bool,
    ) -> MicrosandboxResult<()> {
        if !enabled {
            return Ok(());
        }
        #[cfg(feature = "embed-binaries")]
        let runtime = crate::setup::ensure_runtime(
            self.config(),
            crate::setup::InstallOptions {
                source: crate::setup::InstallSource::EmbeddedArchive,
                ..Default::default()
            },
        )
        .await?;
        #[cfg(not(feature = "embed-binaries"))]
        let runtime = crate::setup::resolve_runtime(self.config())?;
        launch_contract::validate_network_policy_events(&runtime.msb_path, enabled).await
    }

    /// Complete filesystem preparation while its storage owner is still held.
    pub(crate) async fn prepare_sandbox_launch(
        &self,
        config: &SandboxConfig,
        storage: &CreationStorage,
        preparation: StoragePreparation<'_>,
    ) -> MicrosandboxResult<()> {
        if storage.path() != self.sandboxes_dir().join(&config.spec.name) {
            return Err(MicrosandboxError::Runtime(
                "launch preparation has the wrong storage owner".into(),
            ));
        }

        // Unlike offline configuration validation, a start must select a real runtime before
        // layout admission. Preserve first-use installation for bundled SDKs.
        #[cfg(feature = "embed-binaries")]
        crate::setup::ensure_runtime(
            self.config(),
            crate::setup::InstallOptions {
                source: crate::setup::InstallSource::EmbeddedArchive,
                ..Default::default()
            },
        )
        .await?;
        #[cfg(not(feature = "embed-binaries"))]
        crate::setup::resolve_runtime(self.config())?;
        launch_contract::validate_runtime_config(config, self.config()).await?;
        protected_state::prepare_launch(self, config, storage, preparation).await?;
        let runtime_storage = storage.clone();
        let scripts = config.spec.runtime.scripts.clone();

        tokio::task::spawn_blocking(move || {
            let runtime_dir = runtime_storage.join("runtime");
            let guest_dir =
                microsandbox_runtime::checkpoint::layout::reset_guest_files(&runtime_dir)
                    .map_err(MicrosandboxError::Runtime)?;
            let scripts_dir = guest_dir.join("scripts");

            std::fs::create_dir_all(runtime_storage.join("logs"))?;
            std::fs::create_dir_all(&scripts_dir)?;
            for (name, content) in &scripts {
                // Prevent path traversal: only use the filename component.
                let safe_name = Path::new(name).file_name().ok_or_else(|| {
                    crate::MicrosandboxError::InvalidConfig(format!("invalid script name: {name}"))
                })?;
                let script_path = scripts_dir.join(safe_name);
                std::fs::write(&script_path, content)?;
                #[cfg(unix)]
                std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755))?;
                #[cfg(windows)]
                microsandbox_filesystem::PassthroughFs::set_path_virtual_permissions(
                    &guest_dir,
                    &script_path,
                    0,
                    0,
                    0o755,
                )?;
            }

            Ok::<_, MicrosandboxError>(())
        })
        .await
        .map_err(|error| {
            MicrosandboxError::Runtime(format!("runtime file preparation: {error}"))
        })??;

        prepare_oci_upper(config, storage).await?;
        #[cfg(target_os = "linux")]
        if matches!(
            crate::supervisor::current_effect_isolation(),
            crate::supervisor::SupervisorRuntimeIsolation::LinuxJailV1(_)
        ) {
            let storage = storage.clone();
            let config = config.clone();
            tokio::task::spawn_blocking(move || {
                super::jail_storage::prepare(&config, storage.path())
            })
            .await
            .map_err(|error| {
                MicrosandboxError::Runtime(format!("jail storage preparation: {error}"))
            })??;
        }
        Ok(())
    }

    /// Spawn the sandbox process for a sandbox.
    ///
    /// Returns a [`ProcessHandle`] and the path to the agent relay socket.
    ///
    /// The function:
    /// 1. Resolves the `msb` binary path
    /// 2. Creates sandbox directories (logs, runtime, scripts)
    /// 3. Builds CLI arguments from the config
    /// 4. Spawns the hidden `msb machine` process with `--agent-sock` for the relay
    /// 5. Reads startup JSON from stdout to get child PIDs
    pub async fn spawn_sandbox(
        &self,
        config: &SandboxConfig,
        sandbox_id: i32,
        mode: SpawnMode,
        lifecycle_guard: Option<SandboxLifecycleGuard>,
    ) -> MicrosandboxResult<(ProcessHandle, PathBuf)> {
        let effective = self.launch_network_event_recording(config);
        let mut overridden;
        let config = if effective == &config.network_event_recording {
            config
        } else {
            overridden = config.clone();
            overridden.network_event_recording = effective.clone();
            &overridden
        };
        let lifecycle_guard = match lifecycle_guard {
            Some(guard) => Some(guard),
            None => Some(
                acquire_sandbox_lifecycle_guard(
                    &self.config().run_dir(),
                    &config.spec.name,
                    std::time::Duration::from_secs(5),
                )
                .await?,
            ),
        };
        let storage = CreationStorage::acquire(self, &config.spec.name)?;
        self.prepare_sandbox_launch(config, &storage, StoragePreparation::Existing)
            .await?;
        self.launch_sandbox(
            config,
            sandbox_id,
            mode,
            lifecycle_guard,
            DiskReservations::default(),
        )
        .await
    }

    /// Launch after the caller has completed storage preparation. The disks in
    /// `disk_reservations` are attached with their reserved locks; reservations the
    /// configuration does not use are released.
    pub(crate) async fn launch_sandbox(
        &self,
        config: &SandboxConfig,
        sandbox_id: i32,
        mode: SpawnMode,
        lifecycle_guard: Option<SandboxLifecycleGuard>,
        disk_reservations: DiskReservations,
    ) -> MicrosandboxResult<(ProcessHandle, PathBuf)> {
        // Durable configuration stores only host-side source references. Resolve
        // them into the private runtime configuration before the sandbox process
        // is spawned.

        // Resolve the already-layered runtime paths as one compatible pair before launch.
        let global = self.config();
        #[cfg(feature = "embed-binaries")]
        let resolved_runtime = crate::setup::ensure_runtime(
            global,
            crate::setup::InstallOptions {
                source: crate::setup::InstallSource::EmbeddedArchive,
                ..Default::default()
            },
        )
        .await?;
        #[cfg(not(feature = "embed-binaries"))]
        let resolved_runtime = crate::setup::resolve_runtime(global)?;
        launch_contract::require_protected_guest_state(&resolved_runtime.msb_path).await?;
        let launch_contract = launch_contract::resolve(&resolved_runtime.msb_path).await?;
        let retention_supported = launch_contract.machine
            && launch_contract::supports_configuration_retention(&resolved_runtime.msb_path).await;
        let runtime_supervision =
            crate::supervisor::current_effect_lineage().map(|lineage| RuntimeSupervisionConfig {
                sandbox_lineage_id: lineage,
                runtime_boot_id: rand::random(),
            });
        let jailed = matches!(
            crate::supervisor::current_effect_isolation(),
            crate::supervisor::SupervisorRuntimeIsolation::LinuxJailV1(_),
        );
        // Confinement is an admitted ownership property, never an opportunistic optimization.
        // Every failure below propagates; the ordinary child launcher is not a fallback.
        if jailed && (runtime_supervision.is_none() || mode != SpawnMode::Detached) {
            return Err(MicrosandboxError::Runtime(
                "linux-jail-v1 requires detached supervisor ownership".into(),
            ));
        }
        #[cfg(not(target_os = "linux"))]
        if jailed {
            return Err(MicrosandboxError::Runtime(
                "linux-jail-v1 requires Linux".into(),
            ));
        }
        #[cfg(target_os = "linux")]
        let jail_policy = if jailed {
            Some(global.supervisor.jailer.as_ref().ok_or_else(|| {
                MicrosandboxError::Runtime(
                    "linux-jail-v1 host prerequisites are not configured".into(),
                )
            })?)
        } else {
            None
        };
        if runtime_supervision.is_some() {
            launch_contract::require_runtime_supervision(&resolved_runtime.msb_path).await?;
        }
        // A stopped sandbox may have been edited without a runtime installed, or
        // the selected executable may have changed since creation. Validate its
        // effective configuration here for both initial launch and later starts.
        launch_contract.validate_launch_intent(config)?;
        // Durable configuration stores only host-side source references. Resolve
        // them into the private runtime configuration before the sandbox process
        // is spawned.
        #[cfg(feature = "net")]
        let resolved_network = {
            let mut network = config.local_network_config()?;
            network.http =
                launch_contract::select_http_deny_response(&resolved_runtime.msb_path, config)
                    .await?;
            let store = self.secret_store()?;
            LocalSecretResolver::new(store)
                .resolve_network(network)
                .await?
        };
        #[cfg(feature = "net")]
        if jailed && resolved_network.config().enabled && resolved_network.config().tls.enabled {
            return Err(MicrosandboxError::InvalidConfig(
                "TLS interception is not yet supported under linux-jail-v1 because CA signing keys cannot enter the jail"
                    .into(),
            ));
        }
        launch_contract::validate_network_policy_events(
            &resolved_runtime.msb_path,
            config.records_network_policy_events(),
        )
        .await?;
        launch_contract::validate_exec_limits(&resolved_runtime.msb_path, config).await?;
        launch_contract::validate_guest_clock(&resolved_runtime.msb_path, config).await?;
        launch_contract::validate_fs_state_limit(&resolved_runtime.msb_path, global).await?;

        #[cfg(feature = "net")]
        launch_contract::validate_multi_tenant_config(&resolved_runtime.msb_path, config, global)
            .await?;

        launch_contract::validate_nested_virt(&resolved_runtime.msb_path, config, launch_contract)
            .await?;
        if config.checkpoint_restore.as_ref().is_some_and(|restore| {
            restore
                .external_mounts
                .iter()
                .any(|binding| binding.require_backing)
        }) {
            launch_contract::require_restore_backing(&resolved_runtime.msb_path).await?;
        }
        // Create already probed before replacing; a later start may use a different runtime.
        #[cfg(feature = "net")]
        launch_contract
            .require_network_capabilities(&resolved_runtime.msb_path, resolved_network.config())
            .await?;
        if launch_contract.patch < 9
            && !matches!(
                global.runtime.block_writeback,
                BlockWritebackConfig::Auto { pool_mib: None } | BlockWritebackConfig::Off {}
            )
        {
            return Err(MicrosandboxError::Runtime(
                "explicit block-writeback policy requires a newer runtime launch contract".into(),
            ));
        }
        let catalog_has_writeback =
            microsandbox_db::catalog::has_table(self.db().await?.read(), "writeback_allocation")
                .await?;
        if !catalog_has_writeback
            && !matches!(
                global.runtime.block_writeback,
                BlockWritebackConfig::Auto { pool_mib: None } | BlockWritebackConfig::Off {}
            )
        {
            return Err(MicrosandboxError::Runtime("explicit block-writeback policy requires a catalog with writeback allocation support; the historical catalog was left unchanged".into()));
        }
        let msb_path = resolved_runtime.msb_path;
        let libkrunfw_path = resolved_runtime.libkrunfw_path;
        // Historical selection uses the cached version contract, never a second process probe.
        if !launch_contract.machine
            && (config.checkpoint_restore.is_some()
                || !config.snapshot_upper_layers.is_empty()
                || !config.snapshot_root_layer_sources.is_empty())
        {
            return Err(MicrosandboxError::Runtime(
                "checkpoint restore, branch, or disk chains require a newer runtime launch contract"
                    .into(),
            ));
        }
        #[cfg(windows)]
        crate::setup::verify_windows_host_prerequisites()?;
        tracing::debug!(
            msb = %msb_path.display(),
            libkrunfw = %libkrunfw_path.display(),
            sandbox = %config.spec.name,
            cpus = config.spec.resources.cpus,
            memory_mib = config.spec.resources.memory_mib,
            mode = ?mode,
            "spawn_sandbox: resolved paths"
        );

        let sandbox_dir = global.sandboxes_dir().join(&config.spec.name);
        let log_dir = sandbox_dir.join("logs");
        let runtime_dir = sandbox_dir.join("runtime");
        // Own the namespace before relocating any host-only evidence or preparing boot files.
        // The caller's transition fence already established that the previous runtime exited.
        #[cfg(unix)]
        let lifecycle_guard = match lifecycle_guard {
            Some(guard) => guard,
            None => {
                acquire_sandbox_lifecycle_guard(
                    &global.run_dir(),
                    &config.spec.name,
                    std::time::Duration::from_secs(5),
                )
                .await?
            }
        };
        #[cfg(target_os = "linux")]
        if jailed {
            microsandbox_runtime::supervised_storage::prepare_supervised_storage(
                &runtime_dir,
                &runtime_supervision
                    .as_ref()
                    .expect("checked supervised jail")
                    .runtime_boot_id,
            )?;
        }
        #[cfg(any(unix, windows))]
        let runtime_state_files = runtime_supervision
            .as_ref()
            .map(|supervision| prepare_runtime_state_files(&runtime_dir, supervision))
            .transpose()?;
        #[cfg(target_os = "linux")]
        let mut log_recovery = runtime_supervision
            .as_ref()
            .map(|supervision| {
                microsandbox_runtime::handle_recovery::prepare(
                    &runtime_dir,
                    &supervision.runtime_boot_id,
                )
            })
            .transpose()?;
        #[cfg(target_os = "linux")]
        let log_spool = log_recovery
            .as_ref()
            .map(|prepared| prepared.producer.try_clone())
            .transpose()?;
        #[cfg(all(unix, not(target_os = "linux")))]
        let log_spool = runtime_supervision
            .as_ref()
            .map(|supervision| {
                let directory = microsandbox_runtime::runtime_capability::runtime_state_directory(
                    &runtime_dir,
                    &supervision.runtime_boot_id,
                    false,
                )
                .map_err(MicrosandboxError::Runtime)?;
                microsandbox_runtime::log_spool::prepare(
                    &directory.join(microsandbox_runtime::log_spool::LOG_SPOOL_FILE),
                    &supervision.runtime_boot_id,
                )
                .map_err(MicrosandboxError::from)
            })
            .transpose()?;
        let db_dir = global.home().join(DB_SUBDIR);
        let db_path = db_dir.join(DB_FILENAME);

        // Lifecycle callers prove any previous owner dead before reaching spawn.
        // With ownership now serialized, remove exact leftovers from that prior
        // generation so compatibility-link publication cannot be masked by them.
        remove_socket_artifacts_at(
            &global.run_dir(),
            &global.sandboxes_dir(),
            &config.spec.name,
        )?;

        // Compute the agent relay socket path from the backend being used for
        // this spawn, not from the ambient default backend.
        let agent_sock_path = self.launch_agent_socket_path(&config.spec.name, launch_contract)?;

        // The pipe name is derived from the sandbox NAME, so a leaked VM process
        // from an earlier run would keep serving it and silently receive the new
        // sandbox's agent traffic. Refuse to boot on top of a live server.
        #[cfg(windows)]
        ensure_agent_pipe_unclaimed(&agent_sock_path, &config.spec.name).await?;

        // Resolve file mounts separately so the runtime can attach a synthetic
        // one-entry filesystem instead of exporting the source's parent directory.
        let file_mounts = resolve_file_mounts(config)?;
        let named_volumes = self.resolve_named_volumes(config).await?;
        let owned_root = self.sandboxes_dir().join(&config.spec.name);
        super::owned_volumes::validate(&owned_root, &config.spec.mounts)?;
        let disk_locks = lock_disk_mounts_with_policy(
            config,
            &named_volumes,
            &owned_root,
            disk_reservations,
            &self.config().host_file_policy(),
        )?;
        let metrics_reservation = if config.effective_metrics_interval().is_some() {
            reserve_metrics_slot(self, config, sandbox_id)
        } else {
            None
        };
        #[cfg(unix)]
        let parent_watchdog = match mode {
            SpawnMode::Attached => match create_parent_watchdog_pipe() {
                Ok(pipe) => Some(pipe),
                Err(err) => {
                    release_metrics_reservation(config, metrics_reservation.as_ref());
                    return Err(err);
                }
            },
            SpawnMode::Detached => None,
        };

        #[cfg(windows)]
        let parent_watchdog: Option<()> = None;

        #[cfg(unix)]
        let startup_pipe = match mode {
            SpawnMode::Attached => None,
            SpawnMode::Detached => match create_startup_pipe() {
                Ok(pipe) => Some(pipe),
                Err(err) => {
                    release_metrics_reservation(config, metrics_reservation.as_ref());
                    return Err(err);
                }
            },
        };

        #[cfg(windows)]
        let startup_pipe = match mode {
            SpawnMode::Attached => None,
            SpawnMode::Detached => match create_startup_pipe(&config.spec.name, sandbox_id) {
                Ok(pipe) => Some(pipe),
                Err(err) => {
                    release_metrics_reservation(config, metrics_reservation.as_ref());
                    return Err(err);
                }
            },
        };

        #[cfg(windows)]
        let child_job = match mode {
            SpawnMode::Attached => match WindowsJob::new_kill_on_close() {
                Ok(job) => Some(job),
                Err(err) => {
                    release_metrics_reservation(config, metrics_reservation.as_ref());
                    return Err(crate::MicrosandboxError::Runtime(format!(
                        "failed to create Windows sandbox job: {err}"
                    )));
                }
            },
            SpawnMode::Detached => None,
        };

        #[cfg(windows)]
        let startup_pipe_name = startup_pipe.as_ref().map(|pipe| pipe.name.as_os_str());

        let (writeback_limit_bytes, writeback_pool_bytes) =
            match block_writeback_policy(&global.runtime) {
                Ok(policy) => policy,
                Err(err) => {
                    release_metrics_reservation(config, metrics_reservation.as_ref());
                    return Err(err);
                }
            };

        // #1390: lease from active sandboxes instead of deriving the slot from the
        // ever-increasing sandbox ID.
        #[cfg(feature = "net")]
        let lease = if !launch_contract.machine && launch_contract.patch < 16 {
            NetworkSlot::lease_legacy(self, sandbox_id).await
        } else {
            NetworkSlot::lease(self, sandbox_id).await
        };
        #[cfg(feature = "net")]
        let network_slot = match lease {
            Ok(slot) => slot,
            Err(err) => {
                release_metrics_reservation(config, metrics_reservation.as_ref());
                return Err(err);
            }
        };

        // Split the config: `visible` stays on argv, the typed `LaunchConfig` is
        // delivered over the config fd (keeps the network-config blob and
        // secret-bearing env off `ps` / `/proc/<pid>/cmdline` — see issue #997).
        let (mut visible, mut launch) = machine_cli_args(
            self,
            config,
            sandbox_id,
            #[cfg(feature = "net")]
            network_slot,
            #[cfg(feature = "net")]
            resolved_network,
            &db_path,
            global.database.connect_timeout_secs,
            &log_dir,
            &runtime_dir,
            &agent_sock_path,
            &libkrunfw_path,
            &file_mounts,
            &named_volumes,
            metrics_reservation.as_ref(),
            parent_watchdog
                .as_ref()
                .map(|_| microsandbox_runtime::vm::PARENT_WATCH_FD),
            #[cfg(unix)]
            startup_pipe
                .as_ref()
                .map(|_| microsandbox_runtime::vm::STARTUP_FD),
            #[cfg(unix)]
            None,
            #[cfg(windows)]
            None,
            #[cfg(windows)]
            startup_pipe_name,
        )?;
        tracing::debug!(
            per_disk_limit_bytes = ?writeback_limit_bytes,
            pool_bytes = ?writeback_pool_bytes,
            "resolved buffered writeback policy"
        );
        launch.block_writeback_limit_bytes = if catalog_has_writeback {
            writeback_limit_bytes
        } else {
            None
        };
        launch.block_writeback_pool_bytes = if catalog_has_writeback {
            writeback_pool_bytes
        } else {
            None
        };
        launch.runtime_supervision = runtime_supervision;
        launch.supervised_logs = cfg!(unix) && runtime_supervision.is_some();
        #[cfg(target_os = "linux")]
        {
            launch.sealed_log_recovery = log_recovery
                .as_ref()
                .map(|prepared| prepared.identity.clone());
        }
        #[cfg(target_os = "linux")]
        let requires_branch_fd = launch.checkpoint_restore.as_ref().is_some_and(|restore| {
            restore.memory_descriptor || (runtime_supervision.is_some() && restore.local_branch)
        });
        #[cfg(target_os = "linux")]
        let branch_memory_fd = config
            .branch_memory
            .as_ref()
            .filter(|_| requires_branch_fd)
            .map(|pin| pin.file().as_raw_fd());
        #[cfg(target_os = "linux")]
        if requires_branch_fd != branch_memory_fd.is_some() {
            release_metrics_reservation(config, metrics_reservation.as_ref());
            return Err(MicrosandboxError::Runtime(
                "branch restore is missing its owned memory descriptor".into(),
            ));
        }
        if !launch_contract.machine {
            visible[0] = OsString::from("sandbox");
        }
        // Only advertise private tracking to a runtime that passed protected-state admission.
        if retention_supported {
            launch.retention_source = Some(microsandbox_runtime::retention::RetentionSource {
                configuration: serde_json::to_value(config.clone_for_persistence())?,
            });
        }
        let launch_value = match launch_contract.encode_for_runtime(&msb_path, &launch).await {
            Ok(launch) => launch,
            Err(error) => {
                release_metrics_reservation(config, metrics_reservation.as_ref());
                return Err(error);
            }
        };
        #[cfg(target_os = "linux")]
        let (mut prepared_handoff, launch_bytes) = if let Some(recovery) = log_recovery.as_mut() {
            // The flat codec above still performs all existing policy/capability checks. Only
            // the explicit prepared entry receives the separated, host-authority-free payload.
            let (prepared, bytes) = match super::prepared::PreparedHandoff::prepare(
                self,
                config,
                sandbox_id,
                launch,
                recovery,
                lifecycle_guard.as_raw_fd(),
                jailed,
            )
            .await
            {
                Ok(prepared) => prepared,
                Err(error) => {
                    release_metrics_reservation(config, metrics_reservation.as_ref());
                    return Err(error);
                }
            };
            visible.push(OsString::from("--prepared-host"));
            (Some(prepared), bytes)
        } else {
            (None, serde_json::to_vec(&launch_value)?)
        };
        #[cfg(not(target_os = "linux"))]
        let launch_bytes = serde_json::to_vec(&launch_value)?;
        #[cfg(unix)]
        let config_file = match write_launch_config_fd(&launch_bytes) {
            Ok(file) => file,
            Err(err) => {
                release_metrics_reservation(config, metrics_reservation.as_ref());
                return Err(err);
            }
        };
        #[cfg(unix)]
        let config_raw_fd = config_file.as_raw_fd();
        #[cfg(unix)]
        {
            visible.push(OsString::from("--config-fd"));
            visible.push(OsString::from(
                microsandbox_runtime::vm::CONFIG_FD.to_string(),
            ));
            // Older runtimes retain the inherited descriptor without naming it.
            // Newer runtimes need the argument to adopt it instead of relocking.
            if launch_contract.lifecycle_lock_argument() {
                visible.push(OsString::from("--lifecycle-lock-fd"));
                visible.push(OsString::from(
                    microsandbox_runtime::vm::LIFECYCLE_LOCK_FD.to_string(),
                ));
            }
        }

        #[cfg(windows)]
        let _config_file = match write_launch_config_file(&launch_bytes, &runtime_dir) {
            Ok(file) => {
                visible.push(OsString::from("--config-file"));
                visible.push(file.path().as_os_str().to_os_string());
                file
            }
            Err(err) => {
                release_metrics_reservation(config, metrics_reservation.as_ref());
                return Err(err);
            }
        };

        // Build the command.
        // A detached runtime's Windows creation flags are set by `spawn_runtime_command`.
        let mut cmd = Command::new(&msb_path);
        #[cfg(target_os = "linux")]
        let jail_arguments = if jailed {
            visible
                .iter()
                .map(|arg| {
                    arg.to_str().map(str::to_owned).ok_or_else(|| {
                        MicrosandboxError::Runtime("jailed runtime argument is not UTF-8".into())
                    })
                })
                .chain(std::iter::once(Ok("--jailed-host".into())))
                .chain(
                    config
                        .storage_reader
                        .is_some()
                        .then(|| Ok("--require-storage-reader".into())),
                )
                .collect::<MicrosandboxResult<Vec<_>>>()?
        } else {
            Vec::new()
        };
        cmd.args(visible);
        #[cfg(unix)]
        if config.records_network_policy_events() {
            let retention = self.config_sources().event_retention();
            cmd.env(MAX_AGE_ENV, EventRetention::format_age(retention.max_age));
            cmd.env(MAX_BYTES_ENV, retention.max_bytes.to_string());
        }
        if config.storage_reader.is_some() {
            // An old executable rejects this argument during CLI parsing, before opening a disk,
            // even if an installation changes after the SDK's earlier capability probe.
            cmd.arg("--require-storage-reader");
        }

        // Agentd selection is process-wide for the VMM. Forward the explicit
        // path from the resolved backend config into the child environment.
        // Managed clears also remove inherited overrides. The child validates and eagerly
        // reads the selected payload before constructing any filesystem.
        cmd.env_remove("MSB_AGENTD_PATH");
        if config.storage_reader.is_none()
            && let Some(path) = &global.paths.agentd
        {
            cmd.env("MSB_AGENTD_PATH", path);
        }

        // Prevent the sandbox process from inheriting the parent's terminal on
        // stdin — the VMM's implicit console auto-detects terminals and sets raw
        // mode, which corrupts the parent's terminal output (\n without \r).
        cmd.stdin(Stdio::null());
        #[cfg(windows)]
        if launch_contract.machine && runtime_state_files.is_some() {
            cmd.arg("--runtime-state-stdin");
            cmd.stdin(Stdio::piped());
        } else if launch_contract.machine && !disk_locks.is_empty() {
            // A private startup pipe is not a terminal. Only modern runtimes adopt these
            // handles; historical runtimes retain the existing launcher-owned locks.
            cmd.arg("--disk-locks-stdin");
            cmd.stdin(Stdio::piped());
        }

        #[cfg(unix)]
        {
            let parent_watch_fd = parent_watchdog
                .as_ref()
                .map(|pipe| pipe.read_fd.as_raw_fd());
            let startup_write_fd = startup_pipe.as_ref().map(|pipe| pipe.write_fd.as_raw_fd());
            let lifecycle_lock_fd = lifecycle_guard.as_raw_fd();
            let log_spool_fd = log_spool.as_ref().map(AsRawFd::as_raw_fd);
            #[cfg(target_os = "linux")]
            let mut prepared_mappings: Vec<_> = prepared_handoff
                .as_ref()
                .map(|handoff| handoff.inherited_fds())
                .unwrap_or_default()
                .into_iter()
                .map(|(src, dst)| InheritedFdMapping::new(src, dst))
                .collect();
            #[cfg(target_os = "linux")]
            let prepared_file_limit = if prepared_handoff.is_some() {
                let mut limit = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
                    return Err(std::io::Error::last_os_error().into());
                }
                // Match the direct runner's ceiling, without changing the supervisor's limits.
                limit.rlim_cur = limit.rlim_cur.max(limit.rlim_max.min(1_048_576));
                Some(limit)
            } else {
                None
            };
            #[cfg(target_os = "linux")]
            let recovery_fds = log_recovery
                .as_ref()
                .map(|prepared| [prepared.listener.as_raw_fd(), prepared.reader.as_raw_fd()]);
            let runtime_state_fds = runtime_state_files.as_ref().map(|files| {
                [
                    files[0].as_raw_fd(),
                    files[1].as_raw_fd(),
                    files[2].as_raw_fd(),
                ]
            });
            // Parent descriptors remain CLOEXEC; only this child admits its own locks.
            let mut disk_lock_fds: Vec<i32> = disk_locks.iter().map(AsRawFd::as_raw_fd).collect();
            unsafe {
                cmd.pre_exec(move || {
                    #[cfg(target_os = "linux")]
                    if let Some(limit) = &prepared_file_limit
                        && libc::setrlimit(libc::RLIMIT_NOFILE, limit) != 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                    if startup_write_fd.is_some() {
                        detach_from_launcher_session()?;
                    }

                    let mut config_mapping =
                        InheritedFdMapping::new(config_raw_fd, microsandbox_runtime::vm::CONFIG_FD);
                    let mut parent_watch_mapping = parent_watch_fd.map(|fd| {
                        InheritedFdMapping::new(fd, microsandbox_runtime::vm::PARENT_WATCH_FD)
                    });
                    let mut startup_mapping = startup_write_fd.map(|fd| {
                        InheritedFdMapping::new(fd, microsandbox_runtime::vm::STARTUP_FD)
                    });
                    let mut lifecycle_mapping = InheritedFdMapping::new(
                        lifecycle_lock_fd,
                        microsandbox_runtime::vm::LIFECYCLE_LOCK_FD,
                    );
                    let mut log_mapping = log_spool_fd.map(|fd| {
                        InheritedFdMapping::new(fd, microsandbox_runtime::log_spool::LOG_SPOOL_FD)
                    });
                    #[cfg(target_os = "linux")]
                    let mut recovery_mappings = recovery_fds.map(|fds| {
                        [
                            InheritedFdMapping::new(
                                fds[0],
                                microsandbox_runtime::handle_recovery::LISTENER_FD,
                            ),
                            InheritedFdMapping::new(
                                fds[1],
                                microsandbox_runtime::handle_recovery::READER_FD,
                            ),
                        ]
                    });
                    let mut runtime_state_mappings = runtime_state_fds.map(|fds| {
                        [
                            InheritedFdMapping::new(
                                fds[0],
                                microsandbox_runtime::launch::RUNTIME_JOURNAL_FD,
                            ),
                            InheritedFdMapping::new(
                                fds[1],
                                microsandbox_runtime::launch::RUNTIME_PROJECTION_A_FD,
                            ),
                            InheritedFdMapping::new(
                                fds[2],
                                microsandbox_runtime::launch::RUNTIME_PROJECTION_B_FD,
                            ),
                        ]
                    });
                    #[cfg(target_os = "linux")]
                    let mut memory_mapping = branch_memory_fd.map(|fd| {
                        InheritedFdMapping::new(fd, microsandbox_runtime::vm::BRANCH_MEMORY_FD)
                    });

                    // Parent runtimes such as Vitest or Go tests can have enough
                    // open files that pipe/tempfile allocation lands on one of the
                    // fixed inherited fd numbers. Move those sources away before
                    // any dup2 call can overwrite a later source fd.
                    let mut next_spare_fd = microsandbox_runtime::launch::RUNTIME_PROJECTION_B_FD
                        .max(microsandbox_runtime::vm::LIFECYCLE_LOCK_FD)
                        + 1;
                    move_reserved_source_fd(&mut config_mapping, &mut next_spare_fd)?;
                    if let Some(mapping) = parent_watch_mapping.as_mut() {
                        move_reserved_source_fd(mapping, &mut next_spare_fd)?;
                    }
                    if let Some(mapping) = startup_mapping.as_mut() {
                        move_reserved_source_fd(mapping, &mut next_spare_fd)?;
                    }
                    move_reserved_source_fd(&mut lifecycle_mapping, &mut next_spare_fd)?;
                    #[cfg(target_os = "linux")]
                    for mapping in &mut prepared_mappings {
                        move_reserved_source_fd(mapping, &mut next_spare_fd)?;
                    }
                    if let Some(mapping) = log_mapping.as_mut() {
                        move_reserved_source_fd(mapping, &mut next_spare_fd)?;
                    }
                    #[cfg(target_os = "linux")]
                    if let Some(mappings) = recovery_mappings.as_mut() {
                        for mapping in mappings {
                            move_reserved_source_fd(mapping, &mut next_spare_fd)?;
                        }
                    }
                    if let Some(mappings) = runtime_state_mappings.as_mut() {
                        for mapping in mappings {
                            move_reserved_source_fd(mapping, &mut next_spare_fd)?;
                        }
                    }
                    #[cfg(target_os = "linux")]
                    if let Some(mapping) = memory_mapping.as_mut() {
                        move_reserved_source_fd(mapping, &mut next_spare_fd)?;
                    }
                    // Disk locks stay CLOEXEC in the parent. Only this child inherits its own
                    // locks, and their original numbers may be destinations of the mappings below.
                    inherit_disk_lock_fds(&mut disk_lock_fds, &mut next_spare_fd)?;

                    dup_inherited_fd(config_mapping.src, config_mapping.dst)?;
                    if let Some(mapping) = parent_watch_mapping {
                        dup_inherited_fd(mapping.src, mapping.dst)?;
                    }
                    if let Some(mapping) = startup_mapping {
                        dup_inherited_fd(mapping.src, mapping.dst)?;
                    }
                    dup_inherited_fd(lifecycle_mapping.src, lifecycle_mapping.dst)?;
                    #[cfg(target_os = "linux")]
                    for mapping in &prepared_mappings {
                        dup_inherited_fd(mapping.src, mapping.dst)?;
                    }
                    if let Some(mapping) = log_mapping {
                        dup_inherited_fd(mapping.src, mapping.dst)?;
                    }
                    #[cfg(target_os = "linux")]
                    if let Some(mappings) = recovery_mappings {
                        for mapping in mappings {
                            dup_inherited_fd(mapping.src, mapping.dst)?;
                        }
                    }
                    if let Some(mappings) = runtime_state_mappings {
                        for mapping in mappings {
                            dup_inherited_fd(mapping.src, mapping.dst)?;
                        }
                    }
                    #[cfg(target_os = "linux")]
                    if let Some(mapping) = memory_mapping {
                        dup_inherited_fd(mapping.src, mapping.dst)?;
                    }

                    // Unblock SIGPIPE before exec so spawned runtimes and child
                    // processes do not inherit a blocked mask from FFI worker
                    // threads (e.g. the Go SDK's Tokio runtime).
                    let mut sigpipe: libc::sigset_t = std::mem::zeroed();
                    if libc::sigemptyset(&mut sigpipe) != 0
                        || libc::sigaddset(&mut sigpipe, libc::SIGPIPE) != 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                    let rc =
                        libc::pthread_sigmask(libc::SIG_UNBLOCK, &sigpipe, std::ptr::null_mut());
                    if rc != 0 {
                        return Err(std::io::Error::from_raw_os_error(rc));
                    }

                    Ok(())
                });
            }
        }

        // Capture stdout for attached startup JSON. Detached mode uses a
        // dedicated startup fd so stdio can be severed from the launcher.
        #[cfg(unix)]
        if startup_pipe.is_some() {
            cmd.stdout(Stdio::null());
            cmd.stderr(Stdio::null());
        } else {
            cmd.stdout(Stdio::piped());
            cmd.stderr(Stdio::inherit());
        }
        #[cfg(windows)]
        {
            let runtime_log = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(log_dir.join("runtime.log"))?;

            if startup_pipe.is_some() {
                cmd.stdout(Stdio::null());
            } else {
                cmd.stdout(Stdio::piped());
            }
            cmd.stderr(Stdio::from(runtime_log));
        }

        // Spawn and Windows lock release form one handoff, before waiting for startup JSON.
        #[cfg(target_os = "linux")]
        let jailed_launch = if let Some(policy) = jail_policy {
            let handoff = prepared_handoff.as_ref().ok_or_else(|| {
                MicrosandboxError::Runtime(
                    "jailed launch has no prepared capability handoff".into(),
                )
            })?;
            let state = runtime_state_files.as_ref().ok_or_else(|| {
                MicrosandboxError::Runtime("jailed launch has no bounded runtime journal".into())
            })?;
            let startup = startup_pipe.as_ref().ok_or_else(|| {
                MicrosandboxError::Runtime("jailed launch has no dedicated startup pipe".into())
            })?;
            let mut inherited = handoff.inherited_fds();
            inherited.extend([
                (
                    log_spool
                        .as_ref()
                        .expect("prepared log producer")
                        .as_raw_fd(),
                    microsandbox_runtime::log_spool::LOG_SPOOL_FD,
                ),
                (
                    state[0].as_raw_fd(),
                    microsandbox_runtime::launch::RUNTIME_JOURNAL_FD,
                ),
                (
                    state[1].as_raw_fd(),
                    microsandbox_runtime::launch::RUNTIME_PROJECTION_A_FD,
                ),
                (
                    state[2].as_raw_fd(),
                    microsandbox_runtime::launch::RUNTIME_PROJECTION_B_FD,
                ),
                (
                    startup.write_fd.as_raw_fd(),
                    microsandbox_runtime::vm::STARTUP_FD,
                ),
                (
                    lifecycle_guard.as_raw_fd(),
                    microsandbox_runtime::vm::LIFECYCLE_LOCK_FD,
                ),
            ]);
            if let Some(fd) = branch_memory_fd {
                inherited.push((fd, microsandbox_runtime::vm::BRANCH_MEMORY_FD));
            }
            let payload =
                microsandbox_runtime::prepared_launch::PreparedLaunch::decode(&launch_bytes)
                    .map_err(MicrosandboxError::Runtime)?;
            let (_image_leases, extents) =
                super::jail_input::image_extents(self, config, &payload).await?;
            let recovery = log_recovery.as_ref().ok_or_else(|| {
                MicrosandboxError::Runtime(
                    "jailed launch has no authenticated recovery handoff".into(),
                )
            })?;
            let agent = microsandbox_filesystem::agentd::AgentdPayload::resolve_from(
                if config.storage_reader.is_some() {
                    None
                } else {
                    global.paths.agentd.clone()
                },
            )
            .map_err(|error| MicrosandboxError::Runtime(error.to_string()))?;
            let mut compiled = super::jail::prepare(
                policy,
                match crate::supervisor::current_effect_isolation() {
                    crate::supervisor::SupervisorRuntimeIsolation::LinuxJailV1(request) => request,
                    _ => {
                        return Err(MicrosandboxError::Runtime(
                            "missing jailed launch authority".into(),
                        ));
                    }
                },
                &global.home(),
                &msb_path,
                env!("CARGO_PKG_VERSION"),
                agent.as_bytes(),
                payload,
                jail_arguments,
                &inherited,
                recovery,
                &disk_locks,
                &extents,
                config
                    .spec
                    .resources
                    .max_memory_mib
                    .max(config.spec.resources.memory_mib),
                &[global.run_dir(), global.cache_dir(), global.sandboxes_dir()],
                &handoff.filesystem_endpoints()?,
            )?;
            // A cancelled SQLite future can still commit. Transfer cleanup before that await,
            // so Drop cannot erase the exact cgroup proof referenced by a durable host record.
            compiled.transfer_cleanup();
            prepared_handoff
                .as_mut()
                .expect("checked prepared jail")
                .bind_jail(compiled.evidence().clone())
                .await?;
            Some(compiled)
        } else {
            None
        };

        let child_result: std::io::Result<super::child::RuntimeChild> = {
            #[cfg(target_os = "linux")]
            if let Some(jailed) = jailed_launch {
                jailed.spawn()
            } else {
                spawn_runtime_command(&mut cmd, mode).map(Into::into)
            }
            #[cfg(not(target_os = "linux"))]
            spawn_runtime_command(
                &mut cmd,
                mode,
                #[cfg(not(unix))]
                lifecycle_guard,
            )
            .map(Into::into)
        };
        let child = match child_result {
            Ok(child) => child,
            Err(error) => {
                release_metrics_reservation(config, metrics_reservation.as_ref());
                return Err(error.into());
            }
        };

        let _pid = match child.id() {
            Some(pid) => pid,
            None => {
                release_metrics_reservation(config, metrics_reservation.as_ref());
                return Err(crate::MicrosandboxError::Runtime(
                    "sandbox process exited immediately".into(),
                ));
            }
        };
        tracing::debug!(pid = _pid, sandbox = %config.spec.name, "spawn_sandbox: process started");

        #[cfg(windows)]
        let job_assignment = child_job
            .as_ref()
            .map(|job| job.assign_pid(_pid))
            .transpose();

        // Install cancellation ownership before the first post-spawn await, including failures
        // during Windows job assignment and the initial startup reply.
        let mut startup_process = StartupProcess::new(ProcessHandle::new(
            _pid,
            config.spec.name.clone(),
            child,
            disk_locks,
            #[cfg(unix)]
            parent_watchdog.map(|pipe| pipe.write_fd),
            #[cfg(windows)]
            child_job,
            metrics_reservation.as_ref().and_then(|reservation| {
                reservation.registry.as_ref().map(|registry| {
                    MetricsReservationCleanup::new(
                        reservation.shm_name.clone(),
                        reservation.slot,
                        reservation.generation,
                        Some(registry.clone()),
                    )
                })
            }),
        ));

        #[cfg(target_os = "linux")]
        let initial_reply_deadline =
            tokio::time::Instant::now() + std::time::Duration::from_secs(30);

        #[cfg(target_os = "linux")]
        if let Some(prepared) = log_recovery.as_ref()
            && let Err(error) =
                microsandbox_runtime::handle_recovery::publish_process(&runtime_dir, prepared, _pid)
        {
            let cleanup = startup_process
                .handle_mut()
                .terminate_failed_startup()
                .await;
            return Err(startup_error_with_cleanup(error.into(), cleanup));
        }

        #[cfg(target_os = "linux")]
        if let Some(prepared) = prepared_handoff.take() {
            let activation = tokio::time::timeout_at(
                initial_reply_deadline,
                prepared.activate(_pid, startup_process.child_mut().broker_id()),
            )
            .await
            .unwrap_or_else(|_| {
                Err(MicrosandboxError::Runtime(
                    "sandbox startup timeout during durable host admission".into(),
                ))
            });
            if let Err(error) = activation {
                let cleanup = startup_process
                    .handle_mut()
                    .terminate_failed_startup()
                    .await;
                return Err(startup_error_with_cleanup(error, cleanup));
            }
        }

        #[cfg(target_os = "linux")]
        if let Err(error) = tokio::time::timeout_at(
            initial_reply_deadline,
            startup_process.child_mut().release_setup(),
        )
        .await
        .unwrap_or_else(|_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "jail broker startup timed out",
            ))
        }) {
            let cleanup = startup_process
                .handle_mut()
                .terminate_failed_startup()
                .await;
            return Err(startup_error_with_cleanup(error.into(), cleanup));
        }

        #[cfg(windows)]
        {
            let process =
                super::ownership::RuntimeProcess::capture(_pid as i32)?.ok_or_else(|| {
                    MicrosandboxError::Runtime("runtime exited during ownership capture".into())
                })?;
            // Released Windows runtimes started owning the lifecycle lock in v0.6.16.
            startup_process.handle_mut().ownership = Some((
                process,
                launch_contract.machine || launch_contract.patch >= 16,
            ));
        }

        #[cfg(windows)]
        if let Err(err) = job_assignment {
            let error = crate::MicrosandboxError::Runtime(format!(
                "failed to assign sandbox process to Windows job: {err}"
            ));
            let cleanup = startup_process
                .handle_mut()
                .terminate_failed_startup()
                .await;
            return Err(startup_error_with_cleanup(error, cleanup));
        }

        #[cfg(windows)]
        if launch_contract.machine {
            let handoff = tokio::time::timeout(
                std::time::Duration::from_secs(30),
                startup_process
                    .handle_mut()
                    .handoff_startup_handles(runtime_state_files),
            )
            .await
            .unwrap_or_else(|_| {
                Err(MicrosandboxError::Runtime(
                    "sandbox startup timeout during handle ownership handoff".into(),
                ))
            });
            if let Err(error) = handoff {
                let cleanup = startup_process
                    .handle_mut()
                    .terminate_failed_startup()
                    .await;
                return Err(startup_error_with_cleanup(error, cleanup));
            }
        }

        #[cfg(target_os = "linux")]
        let initial_reply_budget =
            initial_reply_deadline.saturating_duration_since(tokio::time::Instant::now());
        #[cfg(not(target_os = "linux"))]
        let initial_reply_budget = std::time::Duration::from_secs(30);
        let startup_result = match tokio::time::timeout(
            initial_reply_budget,
            read_startup_line(startup_process.child_mut(), startup_pipe),
        )
        .await
        {
            Ok(reply) => reply.and_then(|(line, reader)| {
                parse_startup_info(&line, _pid).map(|info| (info, reader))
            }),
            Err(_) => Err(crate::MicrosandboxError::Runtime(
                "sandbox startup timeout: no JSON received within 30 seconds".into(),
            )),
        };
        let (startup, reader) = match startup_result {
            Ok(startup) => startup,
            Err(error) => {
                // Decide why launch failed before cleanup. Reaping can fail independently and
                // must never replace the timeout, read error, bad JSON or mismatched identity.
                let cleanup = startup_process
                    .handle_mut()
                    .terminate_failed_startup()
                    .await;
                return Err(startup_error_with_cleanup(error, cleanup));
            }
        };

        if startup.startup_events {
            startup_process.handle_mut().startup_reader = Some(reader);
        }

        tracing::debug!(
            vm_pid = startup.pid,
            agent_sock = %agent_sock_path.display(),
            "spawn_sandbox: startup JSON received"
        );

        Ok((startup_process.into_handle(), agent_sock_path))
    }
}

impl DiskReservations {
    /// Take the lock reserved for the disk at `canonical`, when it was opened through
    /// `path` in the same mode. Any other reservation of that disk is released, so the
    /// disk can be locked again as requested.
    fn take(&mut self, canonical: &Path, path: &Path, readonly: bool) -> Option<File> {
        let reserved = self.locks.remove(canonical)?;
        if reserved.path != path || reserved.readonly != readonly {
            return None;
        }

        Some(reserved.lock)
    }
}

#[cfg(windows)]
impl StdioInheritGuard {
    fn new() -> std::io::Result<Self> {
        let handles = [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE]
            .map(|std_handle| unsafe { GetStdHandle(std_handle) });
        Self::from_handles(handles, |handle| {
            if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) } == 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        })
    }

    fn from_handles(
        handles: impl IntoIterator<Item = HANDLE>,
        mut clear_inherit: impl FnMut(HANDLE) -> std::io::Result<()>,
    ) -> std::io::Result<Self> {
        // Own each successful change immediately so an error on a later handle
        // restores the earlier handles through Drop before returning.
        let mut guard = Self { states: Vec::new() };

        for handle in handles {
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                continue;
            }
            if guard
                .states
                .iter()
                .any(|state: &HandleInheritState| state.handle == handle)
            {
                continue;
            }

            let mut flags = 0u32;
            if unsafe { GetHandleInformation(handle, &mut flags) } == 0 {
                continue;
            }
            if flags & HANDLE_FLAG_INHERIT == 0 {
                continue;
            }

            // A redirected `msb create` can receive inheritable stdout/stderr
            // pipe handles from its own parent. Detached sandbox children must
            // not keep those pipes alive after the launcher exits.
            clear_inherit(handle)?;
            guard.states.push(HandleInheritState { handle, flags });
        }

        Ok(guard)
    }
}

#[cfg(windows)]
impl Drop for StdioInheritGuard {
    fn drop(&mut self) {
        for state in self.states.iter().rev() {
            let inherit = state.flags & HANDLE_FLAG_INHERIT;
            if unsafe { SetHandleInformation(state.handle, HANDLE_FLAG_INHERIT, inherit) } == 0 {
                tracing::debug!(
                    error = %std::io::Error::last_os_error(),
                    "failed to restore stdio handle inheritance flag"
                );
            }
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Spawn a sandbox through the supplied local backend.
///
/// Delegates to [`LocalContext::spawn_sandbox`].
pub async fn spawn_sandbox(
    local: &LocalContext,
    config: &SandboxConfig,
    sandbox_id: i32,
    mode: SpawnMode,
    lifecycle_guard: Option<SandboxLifecycleGuard>,
) -> MicrosandboxResult<(ProcessHandle, PathBuf)> {
    local
        .spawn_sandbox(config, sandbox_id, mode, lifecycle_guard)
        .await
}

/// Validate the reply before cleanup so a teardown failure cannot hide its diagnosis.
fn parse_startup_info(line: &str, expected_pid: u32) -> MicrosandboxResult<StartupInfo> {
    let startup: StartupInfo = serde_json::from_str(line.trim()).map_err(|error| {
        MicrosandboxError::Runtime(format!(
            "invalid sandbox startup JSON: {error} (line: {line:?}, check stderr for details)"
        ))
    })?;
    if startup.pid != expected_pid {
        return Err(MicrosandboxError::Runtime(format!(
            "sandbox startup PID mismatch: spawned pid {expected_pid}, startup pid {}",
            startup.pid,
        )));
    }
    Ok(startup)
}

/// Keep the original typed failure when cleanup succeeds; report both when it does not.
fn startup_error_with_cleanup(
    startup: MicrosandboxError,
    cleanup: MicrosandboxResult<std::process::ExitStatus>,
) -> MicrosandboxError {
    match cleanup {
        Ok(status) => {
            tracing::debug!(?status, error = %startup, "failed startup process reaped");
            startup
        }
        Err(cleanup) => MicrosandboxError::Runtime(format!("{startup}; {cleanup}")),
    }
}

/// Start the process after releasing ownership that cannot be inherited on Windows.
fn spawn_runtime_command(
    cmd: &mut Command,
    _mode: SpawnMode,
    #[cfg(not(unix))] lifecycle_guard: Option<SandboxLifecycleGuard>,
) -> std::io::Result<super::child_process::Child> {
    // The caller retains its transition guard through readiness; only the runtime ownership
    // moves to the child. Keeping this handle during startup creates a parent/child deadlock.
    #[cfg(not(unix))]
    drop(lifecycle_guard);
    #[cfg(windows)]
    let _spawn_guard = WINDOWS_SPAWN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    #[cfg(windows)]
    let _stdio_inherit_guard = if matches!(_mode, SpawnMode::Detached) {
        Some(StdioInheritGuard::new()?)
    } else {
        None
    };

    #[cfg(windows)]
    if matches!(_mode, SpawnMode::Detached) {
        // A detached runtime leaves the launcher's job so it outlives the launcher.
        cmd.creation_flags(DETACHED_SPAWN_FLAGS | CREATE_BREAKAWAY_FROM_JOB);

        return match cmd.spawn() {
            // A launcher job without JOB_OBJECT_LIMIT_BREAKAWAY_OK (Task Scheduler, some
            // terminals and CI agents) makes CreateProcess with CREATE_BREAKAWAY_FROM_JOB fail
            // with ERROR_ACCESS_DENIED. Jobs nest since Windows 8, so start the runtime inside
            // the launcher's job instead.
            Err(error) if error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => {
                cmd.creation_flags(DETACHED_SPAWN_FLAGS);
                let child = cmd.spawn()?;

                tracing::warn!(
                    "detached spawn: the launcher's job object forbids breakaway, so the sandbox \
                     runtime started inside it; it inherits the job's limits and may be \
                     terminated with that job"
                );
                Ok(child)
            }
            result => result,
        };
    }

    super::child_process::spawn(cmd)
}

fn block_writeback_policy(
    config: &RuntimeConfig,
) -> MicrosandboxResult<(Option<u64>, Option<u64>)> {
    #[cfg(target_os = "linux")]
    {
        if matches!(config.block_writeback, BlockWritebackConfig::Off {}) {
            return Ok((None, None));
        }

        let derived_pool_bytes = match config.block_writeback {
            BlockWritebackConfig::Auto { pool_mib: None }
            | BlockWritebackConfig::Fixed { pool_mib: None, .. } => {
                Some(linux_auto_block_writeback_pool_bytes(
                    linux_meminfo_bytes("MemTotal:")?,
                    linux_meminfo_bytes("MemAvailable:")?,
                )?)
            }
            BlockWritebackConfig::Auto { pool_mib: Some(_) }
            | BlockWritebackConfig::Fixed {
                pool_mib: Some(_), ..
            }
            | BlockWritebackConfig::Off {} => None,
        };
        resolve_linux_block_writeback_policy(
            config.block_writeback,
            linux_meminfo_bytes("MemTotal:")?,
            derived_pool_bytes,
        )
    }

    #[cfg(not(target_os = "linux"))]
    {
        match config.block_writeback {
            BlockWritebackConfig::Auto { pool_mib: None } | BlockWritebackConfig::Off {} => {
                Ok((None, None))
            }
            BlockWritebackConfig::Auto { pool_mib: Some(_) }
            | BlockWritebackConfig::Fixed { .. } => Err(MicrosandboxError::Unsupported {
                op: Operation::SandboxCreate,
                reason: UnsupportedReason::NotAvailable(
                    "bounded buffered block writeback requires a Linux host".into(),
                ),
            }),
        }
    }
}

#[cfg(target_os = "linux")]
fn resolve_linux_block_writeback_policy(
    config: BlockWritebackConfig,
    total_memory_bytes: u64,
    derived_pool_bytes: Option<u64>,
) -> MicrosandboxResult<(Option<u64>, Option<u64>)> {
    let (limit_bytes, explicit_pool_mib) = match config {
        BlockWritebackConfig::Auto { pool_mib } => (AUTO_BLOCK_WRITEBACK_LIMIT_BYTES, pool_mib),
        BlockWritebackConfig::Off {} => return Ok((None, None)),
        BlockWritebackConfig::Fixed {
            per_disk_mib,
            pool_mib,
        } => {
            if per_disk_mib.get() < MIN_BLOCK_WRITEBACK_LIMIT_BYTES / (1024 * 1024) {
                return Err(MicrosandboxError::InvalidConfig(format!(
                    "runtime.block_writeback.per_disk_mib must be at least {} MiB",
                    MIN_BLOCK_WRITEBACK_LIMIT_BYTES / (1024 * 1024)
                )));
            }
            let limit_bytes = per_disk_mib.get().checked_mul(1024 * 1024).ok_or_else(|| {
                MicrosandboxError::InvalidConfig(
                    "runtime.block_writeback.per_disk_mib exceeds the supported byte range".into(),
                )
            })?;
            (limit_bytes, pool_mib)
        }
    };
    let explicit_pool_bytes = explicit_pool_mib
        .map(|mib| {
            mib.get().checked_mul(1024 * 1024).ok_or_else(|| {
                MicrosandboxError::InvalidConfig(
                    "runtime.block_writeback.pool_mib exceeds the supported byte range".into(),
                )
            })
        })
        .transpose()?;
    let pool_bytes = explicit_pool_bytes.or(derived_pool_bytes).ok_or_else(|| {
        MicrosandboxError::Runtime(
            "derived writeback pool is unavailable while resolving Linux auto policy".into(),
        )
    })?;
    if pool_bytes > total_memory_bytes {
        return Err(MicrosandboxError::InvalidConfig(format!(
            "writeback pool ({pool_bytes} bytes) exceeds physical host memory ({total_memory_bytes} bytes)"
        )));
    }

    Ok((Some(limit_bytes), Some(pool_bytes)))
}

#[cfg(target_os = "linux")]
fn auto_block_writeback_pool_bytes(
    total_memory_bytes: u64,
    available_memory_bytes: u64,
    dirty_background_bytes: u64,
    dirty_background_ratio: u64,
) -> MicrosandboxResult<u64> {
    if dirty_background_ratio > 100 {
        return Err(MicrosandboxError::InvalidConfig(format!(
            "host vm.dirty_background_ratio must not exceed 100, got {dirty_background_ratio}"
        )));
    }

    // Respect a stricter host dirty-background policy, but never treat a permissive sysctl as
    // permission for Microsandbox alone to reserve more than 10% of physical memory.
    let conservative_cap = total_memory_bytes / AUTO_BLOCK_WRITEBACK_POOL_DIVISOR;
    let kernel_background = if dirty_background_bytes != 0 {
        dirty_background_bytes
    } else {
        // Linux applies the ratio to free and reclaimable memory, explicitly not total physical
        // memory. MemAvailable is a deliberately conservative userspace estimate of that dynamic
        // pool after reserves, so it avoids admitting against RAM the host cannot currently spare.
        available_memory_bytes
            .checked_mul(dirty_background_ratio)
            .ok_or_else(|| {
                MicrosandboxError::Runtime(
                    "host dirty-background threshold calculation overflowed u64".into(),
                )
            })?
            / 100
    };
    // A zero background threshold is a valid host tuning. Preserve one byte of cooperative
    // credit so libkrun can clamp it to one host page and retain forward progress.
    Ok(conservative_cap.min(kernel_background).max(1))
}

#[cfg(target_os = "linux")]
fn linux_auto_block_writeback_pool_bytes(
    total_memory_bytes: u64,
    available_memory_bytes: u64,
) -> MicrosandboxResult<u64> {
    let dirty_background_bytes = linux_u64_file("/proc/sys/vm/dirty_background_bytes")?;
    let dirty_background_ratio = if dirty_background_bytes == 0 {
        linux_u64_file("/proc/sys/vm/dirty_background_ratio")?
    } else {
        0
    };
    auto_block_writeback_pool_bytes(
        total_memory_bytes,
        available_memory_bytes,
        dirty_background_bytes,
        dirty_background_ratio,
    )
}

#[cfg(target_os = "linux")]
fn linux_meminfo_bytes(field: &str) -> MicrosandboxResult<u64> {
    let meminfo = std::fs::read_to_string("/proc/meminfo").map_err(|error| {
        MicrosandboxError::Runtime(format!(
            "read /proc/meminfo for writeback pressure policy: {error}"
        ))
    })?;
    let value_kib = meminfo
        .lines()
        .find_map(|line| {
            let mut fields = line.split_whitespace();
            (fields.next() == Some(field))
                .then(|| fields.next()?.parse::<u64>().ok())
                .flatten()
        })
        .ok_or_else(|| {
            MicrosandboxError::Runtime(format!(
                "parse {field} from /proc/meminfo for writeback pressure policy"
            ))
        })?;
    value_kib.checked_mul(1024).ok_or_else(|| {
        MicrosandboxError::Runtime(format!("{field} byte conversion overflowed u64"))
    })
}

#[cfg(target_os = "linux")]
fn linux_u64_file(path: &str) -> MicrosandboxResult<u64> {
    let value = std::fs::read_to_string(path)
        .map_err(|error| MicrosandboxError::Runtime(format!("read {path}: {error}")))?;
    value.trim().parse::<u64>().map_err(|error| {
        MicrosandboxError::Runtime(format!("parse unsigned integer from {path}: {error}"))
    })
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

/// Grow the sandbox-owned OCI root disk before boot when its persisted target increased.
async fn prepare_oci_upper(
    config: &SandboxConfig,
    sandbox_dir: &CreationStorage,
) -> MicrosandboxResult<()> {
    // A restored checkpoint chain already ends in a fresh writable qcow2 head. Its earlier layers
    // are sealed capture state and must never pass through ordinary root-disk growth.
    if !config.snapshot_upper_layers.is_empty() {
        return Ok(());
    }

    let RootfsSource::Oci(oci) = &config.spec.image else {
        return Ok(());
    };
    let desired_mib = match &oci.root_disk {
        Some(microsandbox_types::RootDisk::Flat { size_mib, .. })
        | Some(microsandbox_types::RootDisk::Managed { size_mib }) => *size_mib,
        _ => None,
    };
    let runtime_dir = sandbox_dir.join("runtime");
    let handled = {
        let worker_storage = sandbox_dir.clone();
        tokio::task::spawn_blocking(move || {
            let _storage = worker_storage;

            microsandbox_runtime::checkpoint::recover_stopped_root_growth(&runtime_dir)?;
            match desired_mib {
                Some(desired) => microsandbox_runtime::checkpoint::grow_stopped_root(
                    &runtime_dir,
                    u64::from(desired) * 1024 * 1024,
                ),
                None => Ok(
                    microsandbox_runtime::checkpoint::layout::host_root(&runtime_dir)?
                        .join("root-disk.json")
                        .exists(),
                ),
            }
        })
    }
    .await
    .map_err(|e| MicrosandboxError::Runtime(e.to_string()))?
    .map_err(MicrosandboxError::Runtime)?;
    if handled {
        return Ok(());
    }
    match &oci.root_disk {
        Some(microsandbox_types::RootDisk::Flat { size_mib, .. }) => {
            let Some(desired_mib) = size_mib else {
                return Ok(());
            };
            let path = sandbox_dir.join(crate::sandbox::flat_rootfs::FLAT_ROOTFS_FILENAME);
            if !tokio::fs::try_exists(&path).await.unwrap_or(false) {
                return Ok(());
            }
            crate::sandbox::flat_rootfs::grow_private_flat_rootfs(
                &sandbox_dir.at(path),
                *desired_mib,
            )
            .await
        }
        Some(microsandbox_types::RootDisk::Managed {
            size_mib: Some(desired_mib),
        }) => {
            let upper_path = sandbox_dir.join("upper.ext4");
            if !tokio::fs::try_exists(&upper_path).await.unwrap_or(false) {
                return Ok(());
            }
            crate::sandbox::upper::grow_upper_to_mib(&sandbox_dir.at(upper_path), *desired_mib)
                .await
        }
        _ => Ok(()),
    }
}

fn reserve_metrics_slot(
    local: &LocalContext,
    config: &SandboxConfig,
    sandbox_id: i32,
) -> Option<MetricsReservation> {
    let memory_limit_bytes = u64::from(config.spec.resources.memory_mib) * 1024 * 1024;
    #[cfg(target_os = "linux")]
    if local.config().runtime.private_metrics {
        return match super::private_metrics::install(
            &local.config().run_dir(),
            sandbox_id,
            &config.spec.name,
            memory_limit_bytes,
        ) {
            Ok((shm_name, slot, generation)) => Some(MetricsReservation {
                shm_name,
                slot,
                generation,
                registry: None,
            }),
            Err(err) => {
                tracing::warn!(error = %err, sandbox = %config.spec.name, "failed to install private metrics file");
                None
            }
        };
    }
    let shm_name = local.config().metrics_registry_shm_name();
    let capacity = local.config().metrics_registry_capacity();
    let registry = match MetricsRegistry::open_or_create(&shm_name, capacity) {
        Ok(registry) => registry,
        Err(err) => {
            tracing::warn!(error = %err, sandbox = %config.spec.name, "failed to open metrics registry");
            return None;
        }
    };
    match registry.reserve(ReserveSlot {
        sandbox_id,
        name: &config.spec.name,
        memory_limit_bytes,
    }) {
        Ok(SlotReservation { slot, generation }) => Some(MetricsReservation {
            shm_name,
            slot,
            generation,
            registry: Some(registry),
        }),
        Err(err) => {
            tracing::warn!(error = %err, sandbox = %config.spec.name, "failed to reserve metrics slot");
            None
        }
    }
}

#[cfg(unix)]
fn create_parent_watchdog_pipe() -> MicrosandboxResult<Pipe> {
    create_pipe()
}

#[cfg(unix)]
fn create_startup_pipe() -> MicrosandboxResult<Pipe> {
    create_pipe()
}

#[cfg(windows)]
fn create_startup_pipe(sandbox_name: &str, sandbox_id: i32) -> MicrosandboxResult<StartupPipe> {
    let pipe_name = startup_pipe_name(sandbox_name, sandbox_id);
    let server = ServerOptions::new()
        .first_pipe_instance(true)
        .pipe_mode(PipeMode::Byte)
        .create(&pipe_name)?;

    Ok(StartupPipe {
        name: OsString::from(pipe_name),
        server,
    })
}

#[cfg(windows)]
fn startup_pipe_name(sandbox_name: &str, sandbox_id: i32) -> String {
    let mut nonce = [0u8; 16];
    rand::rng().fill_bytes(&mut nonce);

    let mut hasher = Sha256::new();
    hasher.update(sandbox_name.as_bytes());
    hasher.update(b"\0");
    hasher.update(sandbox_id.to_le_bytes());
    hasher.update(nonce);
    let digest = hasher.finalize();

    let mut hash = String::with_capacity(STARTUP_PIPE_HASH_HEX_LEN);
    for byte in digest.iter().take(STARTUP_PIPE_HASH_HEX_LEN / 2) {
        let _ = write!(hash, "{byte:02x}");
    }

    format!(r"\\.\pipe\msb-startup-{sandbox_id}-{hash}")
}

#[cfg(unix)]
fn create_pipe() -> MicrosandboxResult<Pipe> {
    let mut fds = [0; 2];
    let rc = create_cloexec_pipe(&mut fds);
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }

    let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };

    #[cfg(not(target_os = "linux"))]
    {
        set_cloexec(&read_fd, true)?;
        set_cloexec(&write_fd, true)?;
    }

    Ok(Pipe { read_fd, write_fd })
}

/// Write the negotiated launch JSON into an anonymous temp file, rewound
/// to offset 0. The file is unlinked on creation, so there is no path to clean
/// up or race on; it is `dup2`'d onto
/// [`CONFIG_FD`](microsandbox_runtime::vm::CONFIG_FD) for the child to read.
#[cfg(unix)]
fn write_launch_config_fd(json: &[u8]) -> MicrosandboxResult<std::fs::File> {
    let mut file = tempfile::tempfile()?;
    file.write_all(json)?;
    file.flush()?;
    file.seek(SeekFrom::Start(0))?;
    Ok(file)
}

/// Write the negotiated launch JSON to a short-lived named file for Windows.
///
/// Windows does not have the Unix anonymous-fd handoff used above, so the
/// launcher keeps the file handle alive until the child reports startup and
/// passes only the path on argv.
#[cfg(windows)]
fn write_launch_config_file(
    json: &[u8],
    runtime_dir: &Path,
) -> MicrosandboxResult<tempfile::NamedTempFile> {
    let mut file = tempfile::NamedTempFile::new_in(runtime_dir)?;
    file.write_all(json)?;
    file.flush()?;
    file.as_file_mut().seek(SeekFrom::Start(0))?;
    Ok(file)
}

#[cfg(unix)]
async fn read_startup_line(
    child: &mut super::child::RuntimeChild,
    startup_pipe: Option<Pipe>,
) -> MicrosandboxResult<(String, Box<dyn AsyncBufRead + Send + Unpin>)> {
    let mut reader: Box<dyn AsyncBufRead + Send + Unpin> = match startup_pipe {
        Some(pipe) => {
            let Pipe { read_fd, write_fd } = pipe;
            drop(write_fd);
            Box::new(tokio::io::BufReader::new(tokio::fs::File::from_std(
                std::fs::File::from(read_fd),
            )))
        }
        None => {
            let stdout = child.take_stdout().ok_or_else(|| {
                crate::MicrosandboxError::Runtime("failed to capture sandbox stdout".into())
            })?;
            Box::new(tokio::io::BufReader::new(stdout))
        }
    };

    let mut line = String::new();
    reader.read_line(&mut line).await?;
    Ok((line, reader))
}

#[cfg(windows)]
async fn read_startup_line(
    child: &mut super::child::RuntimeChild,
    startup_pipe: Option<StartupPipe>,
) -> MicrosandboxResult<(String, Box<dyn AsyncBufRead + Send + Unpin>)> {
    let mut reader: Box<dyn AsyncBufRead + Send + Unpin> = match startup_pipe {
        Some(pipe) => {
            let server = pipe.server;
            server.connect().await?;
            Box::new(tokio::io::BufReader::new(server))
        }
        None => {
            let stdout = child.take_stdout().ok_or_else(|| {
                crate::MicrosandboxError::Runtime("failed to capture sandbox stdout".into())
            })?;
            Box::new(tokio::io::BufReader::new(stdout))
        }
    };

    let mut line = String::new();
    reader.read_line(&mut line).await?;
    Ok((line, reader))
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct InheritedFdMapping {
    src: i32,
    dst: i32,
}

#[cfg(unix)]
impl InheritedFdMapping {
    fn new(src: i32, dst: i32) -> Self {
        Self { src, dst }
    }
}

#[cfg(unix)]
fn move_reserved_source_fd(
    mapping: &mut InheritedFdMapping,
    next_spare_fd: &mut i32,
) -> std::io::Result<()> {
    if !inherited_fd_source_needs_spare(mapping.src, mapping.dst) {
        return Ok(());
    }

    let spare = unsafe { libc::fcntl(mapping.src, libc::F_DUPFD, *next_spare_fd) };
    if spare < 0 {
        return Err(std::io::Error::last_os_error());
    }

    mapping.src = spare;
    *next_spare_fd = spare.saturating_add(1);
    Ok(())
}

#[cfg(unix)]
fn inherited_fd_source_needs_spare(src: i32, dst: i32) -> bool {
    src != dst
        && matches!(
            src,
            81..=90 // Prepared network, device, restore memory, listeners and host services.
                | microsandbox_runtime::log_spool::LOG_SPOOL_FD
                | microsandbox_runtime::launch::RUNTIME_JOURNAL_FD
                | microsandbox_runtime::launch::RUNTIME_PROJECTION_A_FD
                | microsandbox_runtime::launch::RUNTIME_PROJECTION_B_FD
                | microsandbox_runtime::vm::CONFIG_FD
                | microsandbox_runtime::vm::BRANCH_MEMORY_FD
                | microsandbox_runtime::vm::PARENT_WATCH_FD
                | microsandbox_runtime::vm::STARTUP_FD
                | microsandbox_runtime::vm::LIFECYCLE_LOCK_FD
        )
}

/// Create a run-private state set before the sandbox process loses directory authority.
#[cfg(unix)]
fn prepare_runtime_state_files(
    runtime_dir: &Path,
    supervision: &RuntimeSupervisionConfig,
) -> MicrosandboxResult<[File; 3]> {
    let state_dir = microsandbox_runtime::runtime_capability::runtime_state_directory(
        runtime_dir,
        &supervision.runtime_boot_id,
        true,
    )
    .map_err(MicrosandboxError::Runtime)?;
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700))?;

    let open = |name: &str| -> std::io::Result<File> {
        use std::os::unix::fs::OpenOptionsExt;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(state_dir.join(name))?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        Ok(file)
    };

    // A random boot identity makes collisions exceptional. Refusing `create_new` collisions keeps
    // old evidence immutable instead of silently recycling another run's state capability.
    let files = [
        open("runtime.journal")?,
        open("runtime.projection.a")?,
        open("runtime.projection.b")?,
    ];
    microsandbox_runtime::runtime_capability::prepare_runtime_state_files([
        &files[0], &files[1], &files[2],
    ])
    .map_err(|error| MicrosandboxError::Runtime(error.to_string()))?;
    // Persist the directory entries as well as the initialized extents before launch can
    // receive the handles. A failed preparation leaves this boot unlaunchable for recovery.
    #[cfg(target_os = "linux")]
    File::open(&state_dir)?.sync_all()?;
    Ok(files)
}

/// Create a run-private state set on Windows before duplicating non-inheritable handles to the VM.
#[cfg(windows)]
fn prepare_runtime_state_files(
    runtime_dir: &Path,
    supervision: &RuntimeSupervisionConfig,
) -> MicrosandboxResult<[File; 3]> {
    let state_dir = microsandbox_runtime::runtime_capability::runtime_state_directory(
        runtime_dir,
        &supervision.runtime_boot_id,
        true,
    )
    .map_err(MicrosandboxError::Runtime)?;
    microsandbox_utils::private_file::harden_existing_directory(&state_dir)?;

    let open = |name: &str| -> std::io::Result<File> {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT)
            .open(state_dir.join(name))
    };

    let files = [
        open("runtime.journal")?,
        open("runtime.projection.a")?,
        open("runtime.projection.b")?,
    ];
    microsandbox_runtime::runtime_capability::validate_runtime_state_files([
        &files[0], &files[1], &files[2],
    ])
    .map_err(|error| MicrosandboxError::Runtime(error.to_string()))?;
    Ok(files)
}

/// Select disk-lock inheritance only in the forked child, before reserved fd mappings.
/// This function runs inside pre_exec: use only allocation-free, async-signal-safe syscalls.
#[cfg(unix)]
fn inherit_disk_lock_fds(fds: &mut [i32], next_spare_fd: &mut i32) -> std::io::Result<()> {
    for fd in fds {
        // Disk locks have no fixed destination. A reserved number must move even if no
        // optional mapping currently uses it, so later handoff changes cannot overwrite it.
        if inherited_fd_source_needs_spare(*fd, -1) {
            let spare = unsafe { libc::fcntl(*fd, libc::F_DUPFD, *next_spare_fd) };
            if spare < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if unsafe { libc::close(*fd) } < 0 {
                return Err(std::io::Error::last_os_error());
            }
            *fd = spare;
            *next_spare_fd = spare.saturating_add(1);
        }
        clear_cloexec(*fd)?;
    }
    Ok(())
}

#[cfg(unix)]
fn dup_inherited_fd(src: i32, dst: i32) -> std::io::Result<()> {
    if unsafe { libc::dup2(src, dst) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if src != dst && unsafe { libc::close(src) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let flags = unsafe { libc::fcntl(dst, libc::F_GETFD) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(dst, libc::F_SETFD, flags & !libc::FD_CLOEXEC) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(unix)]
fn detach_from_launcher_session() -> std::io::Result<()> {
    if unsafe { libc::setsid() } < 0 {
        return Err(std::io::Error::last_os_error());
    }

    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = libc::SIG_IGN;
    if unsafe { libc::sigemptyset(&mut action.sa_mask) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if unsafe { libc::sigaction(libc::SIGHUP, &action, std::ptr::null_mut()) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn create_cloexec_pipe(fds: &mut [i32; 2]) -> i32 {
    unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn create_cloexec_pipe(fds: &mut [i32; 2]) -> i32 {
    unsafe { libc::pipe(fds.as_mut_ptr()) }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn set_cloexec(fd: &OwnedFd, enabled: bool) -> MicrosandboxResult<()> {
    let current = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
    if current < 0 {
        return Err(std::io::Error::last_os_error().into());
    }

    let mut next = current;
    if enabled {
        next |= libc::FD_CLOEXEC;
    } else {
        next &= !libc::FD_CLOEXEC;
    }

    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, next) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }

    Ok(())
}

fn release_metrics_reservation(config: &SandboxConfig, reservation: Option<&MetricsReservation>) {
    let Some(reservation) = reservation else {
        return;
    };
    let Some(registry) = &reservation.registry else {
        return;
    };
    if let Err(err) = registry.release_reserved(reservation.slot, reservation.generation) {
        tracing::debug!(error = %err, sandbox = %config.spec.name, "release: metrics slot release failed");
    }
}

/// Check disk attachment identities and open modes without taking locks.
pub(crate) async fn validate_disk_attachments(
    local: &LocalContext,
    config: &SandboxConfig,
) -> MicrosandboxResult<()> {
    let named_volumes = local.resolve_named_volumes(config).await?;
    let sandbox_dir = local.sandboxes_dir().join(&config.spec.name);
    let requests = disk_lock_requests(config, &named_volumes, &sandbox_dir, false)?;
    let requests = canonical_disk_lock_requests(requests)?;

    let policy = local.config().host_file_policy();
    for (canonical, request) in requests {
        let path = disk_lock_open_path(&request, &canonical, &policy);
        #[cfg(unix)]
        open_disk_image_unix(path, request.readonly, &policy)?;
        #[cfg(windows)]
        std::fs::OpenOptions::new()
            .read(true)
            .write(!request.readonly)
            .open(path)
            .map_err(|error| {
                MicrosandboxError::InvalidConfig(format!(
                    "open disk image {}: {error}",
                    path.display()
                ))
            })?;
    }

    Ok(())
}

/// Probe disks one at a time and release each lock immediately. The result is a point-in-time
/// check. Only apply reserves locks across the transition.
pub(crate) async fn probe_added_disks(
    local: &LocalContext,
    running: &SandboxConfig,
    prospective: &SandboxConfig,
) -> MicrosandboxResult<()> {
    let policy = local.config().host_file_policy();
    for (canonical, request) in added_disk_requests(local, running, prospective).await? {
        let path = disk_lock_open_path(&request, &canonical, &policy);
        #[cfg(unix)]
        drop(lock_disk_image(
            path,
            request.readonly,
            request.volume_name.as_deref(),
            &policy,
        )?);
        #[cfg(windows)]
        drop(open_disk_lock_windows(
            path,
            request.volume_name.as_deref(),
            false,
            0,
        )?);
    }
    Ok(())
}

/// Reserve the disks the running sandbox does not hold yet and hand their locks to startup.
pub(crate) async fn reserve_added_disks(
    local: &LocalContext,
    running: &SandboxConfig,
    prospective: &SandboxConfig,
) -> MicrosandboxResult<DiskReservations> {
    let policy = local.config().host_file_policy();
    let mut reservations = DiskReservations::default();
    for (canonical, request) in added_disk_requests(local, running, prospective).await? {
        let path = disk_lock_open_path(&request, &canonical, &policy);
        let lock = lock_disk_image(
            path,
            request.readonly,
            request.volume_name.as_deref(),
            &policy,
        )?;
        let reserved = ReservedDisk {
            path: path.to_path_buf(),
            readonly: request.readonly,
            lock,
        };
        reservations.locks.insert(canonical, reserved);
    }

    Ok(reservations)
}

/// Validate the prospective disk identities, then exclude locks already owned by this guest.
async fn added_disk_requests(
    local: &LocalContext,
    running: &SandboxConfig,
    prospective: &SandboxConfig,
) -> MicrosandboxResult<Vec<(PathBuf, DiskLockRequest)>> {
    let sandbox_dir = local.sandboxes_dir().join(&prospective.spec.name);
    let named_volumes = local.resolve_named_volumes(prospective).await?;
    let requests = disk_lock_requests(prospective, &named_volumes, &sandbox_dir, false)?;
    let requests = canonical_disk_lock_requests(requests)?;

    // Match old attachments by path only. The prospective config is the one that must
    // resolve and validate every mount, and can repair a missing or invalid old volume.
    let running_named_disks = local.existing_named_disk_paths(running).await?;
    let held_paths: HashSet<_> = disk_lock_requests(running, &HashMap::new(), &sandbox_dir, false)?
        .into_iter()
        .map(|request| request.path)
        .chain(running_named_disks)
        .filter_map(|path| std::fs::canonicalize(path).ok())
        .collect();

    let mut added = Vec::new();
    #[cfg(unix)]
    let policy = local.config().host_file_policy();
    for (canonical, request) in requests {
        if held_paths.contains(&canonical) {
            // The running guest owns the lock, but the prospective path may spell it differently.
            #[cfg(unix)]
            validate_strict_disk_path(&request, &policy)?;
        } else {
            added.push((canonical, request));
        }
    }
    Ok(added)
}

#[cfg(unix)]
fn validate_strict_disk_path(
    request: &DiskLockRequest,
    policy: &HostFilePolicy,
) -> MicrosandboxResult<()> {
    if *policy != HostFilePolicy::Standard {
        open_disk_image_unix(&request.path, request.readonly, policy)?;
    }
    Ok(())
}

#[cfg(test)]
fn lock_disk_mounts(
    config: &SandboxConfig,
    named_volumes: &HashMap<String, ResolvedNamedVolume>,
    sandbox_dir: &Path,
    strict: bool,
) -> MicrosandboxResult<Vec<File>> {
    let policy = HostFilePolicy::from_strict(strict);
    lock_disk_mounts_with_policy(
        config,
        named_volumes,
        sandbox_dir,
        DiskReservations::default(),
        &policy,
    )
}

fn lock_disk_mounts_with_policy(
    config: &SandboxConfig,
    named_volumes: &HashMap<String, ResolvedNamedVolume>,
    sandbox_dir: &Path,
    mut reservations: DiskReservations,
    policy: &HostFilePolicy,
) -> MicrosandboxResult<Vec<File>> {
    let requests = disk_lock_requests(config, named_volumes, sandbox_dir, true)?;
    let requests = canonical_disk_lock_requests(requests)?;

    let mut locks = Vec::new();
    for (canonical, request) in requests {
        let path = disk_lock_open_path(&request, &canonical, policy);
        let lock = match reservations.take(&canonical, path, request.readonly) {
            Some(lock) => {
                #[cfg(unix)]
                if *policy != HostFilePolicy::Standard {
                    validate_reserved_disk(path, request.readonly, &lock, policy)?;
                }
                lock
            }
            None => lock_disk_image(
                path,
                request.readonly,
                request.volume_name.as_deref(),
                policy,
            )?,
        };
        locks.push(lock);
    }

    Ok(locks)
}

/// Check that the strict path still resolves to the inode the reservation protects.
#[cfg(unix)]
fn validate_reserved_disk(
    path: &Path,
    readonly: bool,
    lock: &File,
    policy: &HostFilePolicy,
) -> MicrosandboxResult<()> {
    let inspect_error = |err: std::io::Error| {
        MicrosandboxError::InvalidConfig(format!("inspect disk image {}: {err}", path.display()))
    };
    let current = open_disk_image_unix(path, readonly, policy)?
        .metadata()
        .map_err(inspect_error)?;
    let reserved = lock.metadata().map_err(inspect_error)?;
    if (current.dev(), current.ino()) != (reserved.dev(), reserved.ino()) {
        return Err(MicrosandboxError::InvalidConfig(format!(
            "disk image {} changed during restart",
            path.display()
        )));
    }

    Ok(())
}

/// Strict access must validate the original spelling, including any symlinks.
fn disk_lock_open_path<'a>(
    request: &'a DiskLockRequest,
    canonical: &'a Path,
    policy: &HostFilePolicy,
) -> &'a Path {
    if *policy == HostFilePolicy::Standard {
        canonical
    } else {
        &request.path
    }
}

/// Disks the configuration attaches, as given in the configuration. Only launch prepares
/// owned-disk lock files. Modify cannot add, replace, or remove owned disks.
fn disk_lock_requests(
    config: &SandboxConfig,
    named_volumes: &HashMap<String, ResolvedNamedVolume>,
    sandbox_dir: &Path,
    prepare_owned_locks: bool,
) -> MicrosandboxResult<Vec<DiskLockRequest>> {
    let mut requests = Vec::new();

    if let RootfsSource::DiskImage { path, .. } = &config.spec.image {
        requests.push(DiskLockRequest {
            path: path.clone(),
            readonly: false,
            label: format!("disk image rootfs {}", path.display()),
            volume_name: None,
        });
    }

    if let RootfsSource::Oci(oci) = &config.spec.image
        && let Some(microsandbox_types::RootDisk::DiskImage { path, .. }) = &oci.root_disk
    {
        // This is an external writable upper, not the shared read-only OCI base. Admit it
        // through the same exclusion and runtime-owned handoff as other writable disks.
        requests.push(DiskLockRequest {
            path: path.clone(),
            readonly: false,
            label: format!("OCI writable root disk {}", path.display()),
            volume_name: None,
        });
    }

    for mount in &config.spec.mounts {
        match mount {
            VolumeMount::Owned {
                guest,
                storage: microsandbox_types::OwnedVolumeStorage::Disk { .. },
                ..
            } if prepare_owned_locks => {
                requests.push(DiskLockRequest {
                    // Checkpoints rotate the head, and compaction can collect disk.raw.
                    // Retain one stable, small lock for this sandbox-owned device instead.
                    path: super::owned_volumes::disk_lock_path(sandbox_dir, guest)?,
                    readonly: false,
                    label: format!("owned disk volume {guest:?}"),
                    volume_name: None,
                });
            }
            VolumeMount::DiskImage { host, options, .. } => {
                requests.push(DiskLockRequest {
                    path: host.clone(),
                    readonly: options.readonly,
                    label: format!("disk image {}", host.display()),
                    volume_name: None,
                });
            }
            VolumeMount::Named { name, options, .. } => {
                if let Some(ResolvedNamedVolume {
                    kind: VolumeKind::Disk,
                    path,
                    ..
                }) = named_volumes.get(name)
                {
                    requests.push(DiskLockRequest {
                        path: path.clone(),
                        readonly: options.readonly,
                        label: format!("named disk volume {name:?}"),
                        volume_name: Some(name.clone()),
                    });
                }
            }
            _ => {}
        }
    }

    Ok(requests)
}

/// Resolve each request to its canonical disk path, refusing a disk attached twice.
fn canonical_disk_lock_requests(
    requests: Vec<DiskLockRequest>,
) -> MicrosandboxResult<Vec<(PathBuf, DiskLockRequest)>> {
    let mut seen = HashMap::new();
    let mut canonical_requests = Vec::new();
    for request in requests {
        let canonical = std::fs::canonicalize(&request.path).map_err(|err| {
            MicrosandboxError::InvalidConfig(format!(
                "disk image host path does not exist: {} ({err})",
                request.path.display()
            ))
        })?;
        if let Some(previous) = seen.insert(canonical.clone(), request.label.clone()) {
            return Err(MicrosandboxError::InvalidConfig(format!(
                "disk images cannot be attached more than once per sandbox: {} ({previous}; {})",
                canonical.display(),
                request.label
            )));
        }

        canonical_requests.push((canonical, request));
    }

    Ok(canonical_requests)
}

fn lock_disk_image(
    path: &Path,
    readonly: bool,
    volume_name: Option<&str>,
    policy: &HostFilePolicy,
) -> MicrosandboxResult<File> {
    #[cfg(unix)]
    {
        lock_disk_image_unix_with_policy(path, readonly, volume_name, policy)
    }

    #[cfg(windows)]
    {
        if *policy != HostFilePolicy::Standard {
            return Err(MicrosandboxError::InvalidConfig(
                "strict host file opens require Unix".into(),
            ));
        }
        lock_disk_image_windows(path, readonly, volume_name)
    }
}

#[cfg(unix)]
#[cfg(test)]
fn lock_disk_image_unix(
    path: &Path,
    readonly: bool,
    volume_name: Option<&str>,
    strict: bool,
) -> MicrosandboxResult<File> {
    let policy = HostFilePolicy::from_strict(strict);
    lock_disk_image_unix_with_policy(path, readonly, volume_name, &policy)
}

#[cfg(unix)]
fn lock_disk_image_unix_with_policy(
    path: &Path,
    readonly: bool,
    volume_name: Option<&str>,
    policy: &HostFilePolicy,
) -> MicrosandboxResult<File> {
    let file = open_disk_image_unix(path, readonly, policy)?;

    let operation = if readonly {
        libc::LOCK_SH | libc::LOCK_NB
    } else {
        libc::LOCK_EX | libc::LOCK_NB
    };

    if unsafe { libc::flock(file.as_raw_fd(), operation) } != 0 {
        let err = std::io::Error::last_os_error();
        let message = if matches!(err.kind(), std::io::ErrorKind::WouldBlock) {
            match volume_name {
                Some(name) => {
                    format!("volume {name:?} is already attached with an incompatible disk mode")
                }
                None => format!(
                    "disk image {:?} is already attached with an incompatible disk mode",
                    path.display().to_string()
                ),
            }
        } else {
            format!("lock disk image {}: {err}", path.display())
        };
        return Err(MicrosandboxError::InvalidConfig(message));
    }

    // Rust opens files CLOEXEC. Preserve that in the parent so concurrent launches cannot
    // inherit one another's disk locks; pre_exec enables only the selected child's locks.
    Ok(file)
}

#[cfg(unix)]
fn open_disk_image_unix(
    path: &Path,
    readonly: bool,
    policy: &HostFilePolicy,
) -> MicrosandboxResult<File> {
    let access = if readonly {
        HostFileAccess::ReadOnly
    } else {
        HostFileAccess::ReadWrite
    };

    host_file::open(path, HostFileKind::Disk, access, policy).map_err(|err| {
        MicrosandboxError::InvalidConfig(format!("open disk image lock {}: {err}", path.display()))
    })
}

#[cfg(windows)]
fn lock_disk_image_windows(
    path: &Path,
    _readonly: bool,
    volume_name: Option<&str>,
) -> MicrosandboxResult<File> {
    open_disk_lock_windows(path, volume_name, true, 0)?.ok_or_else(|| {
        MicrosandboxError::InvalidConfig(format!("missing disk lock for {}", path.display()))
    })
}

/// Take the disk's sidecar lock while allowing the remover to unlink it.
#[cfg(windows)]
pub(crate) fn lock_disk_image_for_removal(path: &Path, name: &str) -> MicrosandboxResult<File> {
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_DELETE;

    open_disk_lock_windows(path, Some(name), true, FILE_SHARE_DELETE)?.ok_or_else(|| {
        MicrosandboxError::InvalidConfig(format!("missing disk lock for {}", path.display()))
    })
}

#[cfg(windows)]
fn open_disk_lock_windows(
    path: &Path,
    volume_name: Option<&str>,
    create: bool,
    share_mode: u32,
) -> MicrosandboxResult<Option<File>> {
    let lock_path = windows_disk_lock_path(path)?;
    if create && let Some(parent) = lock_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    // Windows share modes are mandatory. Holding an exclusive handle on the
    // disk image itself would also block the child VMM from opening it, so use
    // a sidecar lock file while leaving the image handle-free until launch.
    let mut options = std::fs::OpenOptions::new();
    options
        .create(create)
        .read(true)
        .truncate(false)
        .write(true)
        .share_mode(share_mode);

    match options.open(&lock_path) {
        Ok(file) => Ok(Some(file)),
        // Nothing has locked this disk yet, and a probe must not leave a lock file behind.
        Err(err) if !create && err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => {
            let message = if is_windows_lock_conflict(&err) {
                match volume_name {
                    Some(name) => {
                        format!(
                            "volume {name:?} is already attached with an incompatible disk mode"
                        )
                    }
                    None => format!(
                        "disk image {:?} is already attached with an incompatible disk mode",
                        path.display().to_string()
                    ),
                }
            } else {
                format!("lock disk image {}: {err}", path.display())
            };
            Err(MicrosandboxError::InvalidConfig(message))
        }
    }
}

#[cfg(windows)]
pub(crate) fn windows_disk_lock_path(path: &Path) -> MicrosandboxResult<PathBuf> {
    let file_name = path.file_name().ok_or_else(|| {
        MicrosandboxError::InvalidConfig(format!(
            "disk image path has no file name: {}",
            path.display()
        ))
    })?;

    let mut lock_name = file_name.to_os_string();
    lock_name.push(".lock");
    Ok(path.with_file_name(lock_name))
}

#[cfg(windows)]
fn is_windows_lock_conflict(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::WouldBlock
    ) || err.raw_os_error() == Some(32)
}

#[cfg(unix)]
fn clear_cloexec(fd: i32) -> std::io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Resolve bind mounts whose host source is a regular file.
///
/// The runtime opens the source directly through `SingleFileFs`; this map only
/// carries the guest-visible filename and stable virtio-fs tag.
fn resolve_file_mounts(
    config: &SandboxConfig,
) -> MicrosandboxResult<HashMap<String, (String, String)>> {
    let mut file_mounts = HashMap::new();
    for mount in &config.spec.mounts {
        let VolumeMount::Bind { host, guest, .. } = mount else {
            continue;
        };
        if let Some(binding) = config.checkpoint_restore.as_ref().and_then(|restore| {
            restore
                .external_mounts
                .iter()
                .find(|binding| binding.mount.guest_path == *guest)
        }) {
            // A missing or type-changed export must retain its captured transport,
            // never be reclassified from a file facade into a directory share.
            if let Some(filename) = &binding.filename {
                file_mounts.insert(guest.clone(), (filename.clone(), binding.mount.tag.clone()));
            }
            continue;
        }
        if !host.is_file() {
            continue;
        }

        let filename = host
            .file_name()
            .and_then(OsStr::to_str)
            .ok_or_else(|| {
                MicrosandboxError::InvalidConfig(format!(
                    "file mount has no valid UTF-8 filename: {}",
                    host.display()
                ))
            })?
            .to_string();
        file_mounts.insert(guest.clone(), (filename, guest_mount_tag(guest)));
    }
    Ok(file_mounts)
}

/// Push a `--mount tag:host_path[:ro]` arg pair.
#[allow(clippy::too_many_arguments)]
fn push_dir_mount_arg(
    mounts: &mut Vec<String>,
    guest: &str,
    host_display: &impl std::fmt::Display,
    options: MountOptions,
    stat_virtualization: StatVirtualization,
    host_permissions: HostPermissions,
    follow_root_symlinks: bool,
    quota_mib: Option<u32>,
) {
    let tag = guest_mount_tag(guest);
    push_dir_mount_arg_with_tag(
        mounts,
        &tag,
        host_display,
        options,
        stat_virtualization,
        host_permissions,
        follow_root_symlinks,
        quota_mib,
    );
}

/// Render a directory mount with the already-resolved device identity.
#[allow(clippy::too_many_arguments)]
fn push_dir_mount_arg_with_tag(
    mounts: &mut Vec<String>,
    tag: &str,
    host_display: &impl std::fmt::Display,
    options: MountOptions,
    stat_virtualization: StatVirtualization,
    host_permissions: HostPermissions,
    follow_root_symlinks: bool,
    quota_mib: Option<u32>,
) {
    let mut arg = format!("{tag}:{host_display}");
    let mut opts = mount_option_tokens(options);
    append_policy_options(
        &mut opts,
        stat_virtualization,
        host_permissions,
        follow_root_symlinks,
        options.override_uid,
        options.override_gid,
    );
    if let Some(mib) = quota_mib {
        opts.push(format!("quota={mib}"));
    }
    append_option_block(&mut arg, opts);
    mounts.push(arg);
}

/// Collect a typed host-file mount for the runtime's single-file backend.
#[allow(clippy::too_many_arguments)]
fn push_file_mount_arg(
    mounts: &mut Vec<FileMountConfig>,
    tag: &str,
    host_file: &Path,
    filename: &str,
    options: MountOptions,
    stat_virtualization: StatVirtualization,
    host_permissions: HostPermissions,
    quota_mib: u32,
) {
    let mut arg = format!("{tag}:{}", host_file.display());
    let mut opts = mount_option_tokens(options);
    // SingleFileFs canonicalizes the selected source and never exports its
    // parent namespace, so file mounts do not need the directory-root opt-out.
    append_policy_options(
        &mut opts,
        stat_virtualization,
        host_permissions,
        false,
        options.override_uid,
        options.override_gid,
    );
    opts.push(format!("quota={quota_mib}"));
    append_option_block(&mut arg, opts);
    mounts.push(FileMountConfig {
        mount: arg,
        filename: filename.to_string(),
    });
}

/// Collect a `id:host_path:format[:ro][:snapshot-owned]` disk entry.
fn push_disk_mount_arg(
    disks: &mut Vec<String>,
    id: &str,
    host_display: &impl std::fmt::Display,
    format: &DiskImageFormat,
    options: MountOptions,
    snapshot_owned: bool,
) {
    let mut arg = format!("{id}:{host_display}:{}", format.as_str());
    if options.readonly {
        arg.push_str(":ro");
    }
    if snapshot_owned {
        arg.push_str(":snapshot-owned");
    }
    disks.push(arg);
}

/// Recognize only the exact private file created by additional-disk restore for this sandbox.
/// Canonical parent equality prevents a symlinked directory or a textual prefix from granting
/// managed ownership to an external image. The launcher separately retains the file's disk lock.
fn is_owned_restored_disk(host: &Path, sandbox: &Path, id: &str, format: DiskImageFormat) -> bool {
    if id.is_empty()
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return false;
    }
    let Ok(sandbox) = sandbox.canonicalize() else {
        return false;
    };
    let directory = sandbox.join("additional-disks");
    let Ok(canonical_directory) = directory.canonicalize() else {
        return false;
    };
    if canonical_directory != directory {
        return false;
    }
    let expected = directory.join(format!("{id}.{}", format.as_str()));
    host.canonicalize().is_ok_and(|path| path == expected)
        && std::fs::metadata(&expected).is_ok_and(|metadata| metadata.is_file())
}

fn mount_option_tokens(options: MountOptions) -> Vec<String> {
    let mut tokens = Vec::new();
    if options.readonly {
        tokens.push("ro".to_string());
    }
    if options.noexec {
        tokens.push("noexec".to_string());
    }
    if options.nosuid {
        tokens.push("nosuid".to_string());
    }
    if options.nodev {
        tokens.push("nodev".to_string());
    }
    tokens
}

fn bootstrap_mount_flags(options: MountOptions) -> BootstrapMountFlags {
    BootstrapMountFlags {
        readonly: options.readonly,
        noexec: options.noexec,
        nosuid: options.nosuid,
        nodev: options.nodev,
    }
}

fn append_policy_options(
    opts: &mut Vec<String>,
    stat_virtualization: StatVirtualization,
    host_permissions: HostPermissions,
    follow_root_symlinks: bool,
    override_uid: Option<u32>,
    override_gid: Option<u32>,
) {
    match stat_virtualization {
        StatVirtualization::Strict => {}
        StatVirtualization::Relaxed => opts.push("stat-virt=relaxed".to_string()),
        StatVirtualization::Off => opts.push("stat-virt=off".to_string()),
    }
    match host_permissions {
        HostPermissions::Private => {}
        HostPermissions::Mirror => opts.push("host-perms=mirror".to_string()),
    }
    // Presence token opts out of the protective default (no-follow root
    // resolution); its absence keeps the default protection on.
    if follow_root_symlinks {
        opts.push("follow-root-symlinks".to_string());
    }
    // Explicit guest owner for host files with no per-file override. This is a
    // host-side virtiofs presentation policy (like stat-virt/host-perms above):
    // it rides the `--mount` arg the VMM parses and must NOT leak into the guest
    // mount specs (`MSB_DIR_MOUNTS`/`MSB_FILE_MOUNTS`), where agentd would reject
    // `uid`/`gid` as unknown. The runtime requires the pair together; the SDK's
    // `owner()` setter always sets both.
    if let Some(uid) = override_uid {
        opts.push(format!("uid={uid}"));
    }
    if let Some(gid) = override_gid {
        opts.push(format!("gid={gid}"));
    }
}

fn append_option_block(spec: &mut String, opts: Vec<String>) {
    if opts.is_empty() {
        return;
    }
    spec.push(':');
    spec.push_str(&opts.join(","));
}

/// Derive a stable, collision-resistant identifier from a guest mount path.
///
/// Used for virtiofs tags and for virtio-blk `serial` fields (the block id
/// agentd resolves via `/dev/disk/by-id/virtio-<id>`). The naive `/` → `_`
/// mangling collides for adversarial inputs (`/var/log` and `/var_log` both
/// produce `var_log`), so we append a short sha256-derived suffix.
///
/// Output is at most 20 bytes — the kernel's virtio-blk serial length limit.
/// Layout: `<slug[..11]>_<8-hex>`. The slug-part is a debugging hint; the
/// 8-hex suffix is what actually disambiguates.
pub(crate) fn guest_mount_tag(guest_path: &str) -> String {
    use std::fmt::Write as _;

    const SLUG_MAX: usize = 11;
    const HASH_HEX_LEN: usize = 8;

    let slug: String = guest_path
        .replace('/', "_")
        .trim_start_matches('_')
        .chars()
        .take(SLUG_MAX)
        .collect();

    let mut hasher = Sha256::new();
    hasher.update(guest_path.as_bytes());
    let digest = hasher.finalize();

    // Total layout: optional `<slug>_` prefix + HASH_HEX_LEN hex chars.
    let mut out = String::with_capacity(slug.len() + 1 + HASH_HEX_LEN);
    if !slug.is_empty() {
        out.push_str(&slug);
        out.push('_');
    }
    for byte in digest.iter().take(HASH_HEX_LEN / 2) {
        // write! to a String can't fail.
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn machine_cli_args(
    local: &LocalContext,
    config: &SandboxConfig,
    sandbox_id: i32,
    #[cfg(feature = "net")] network_slot: NetworkSlot,
    #[cfg(feature = "net")] resolved_network: ResolvedNetworkConfig,
    db_path: &Path,
    db_connect_timeout_secs: u64,
    log_dir: &Path,
    runtime_dir: &Path,
    agent_sock_path: &Path,
    libkrunfw_path: &Path,
    file_mounts: &HashMap<String, (String, String)>,
    named_volumes: &HashMap<String, ResolvedNamedVolume>,
    metrics_reservation: Option<&MetricsReservation>,
    parent_watch_fd: Option<i32>,
    startup_fd: Option<i32>,
    startup_pipe: Option<&OsStr>,
) -> MicrosandboxResult<(Vec<OsString>, LaunchConfig)> {
    // `visible` stays on the process argv: a small set of operator-readable
    // labels (name, id, sizing, fds) so the sandbox is identifiable in `ps`
    // and logs. Everything bulky, structured, or secret-bearing goes into the
    // typed `LaunchConfig`, delivered over the config fd. See issue #997.
    let mut visible = vec![OsString::from("machine")];

    // An old binary might ignore unknown JSON fields, including the whole restore source.
    // An explicit argv requirement instead fails in its command parser, before any VM exists.
    if config.checkpoint_restore.is_some() {
        visible.push(OsString::from("--restore"));
    }

    if config.records_network_policy_events() {
        visible.push(OsString::from("--network-policy-events"));
        visible.push(OsString::from("--network-policy-event-filters"));
        visible.push(serde_json::to_string(&config.network_event_recording)?.into());
    }

    if let Some(log_level) = config.spec.runtime.log_level {
        visible.push(OsString::from(sandbox_log_level_cli_flag(log_level)));
    }

    visible.push(OsString::from("--name"));
    visible.push(OsString::from(&config.spec.name));
    visible.push(OsString::from("--sandbox-id"));
    visible.push(OsString::from(sandbox_id.to_string()));
    if let Some(fd) = parent_watch_fd {
        visible.push(OsString::from("--parent-watch-fd"));
        visible.push(OsString::from(fd.to_string()));
    }
    if let Some(fd) = startup_fd {
        visible.push(OsString::from("--startup-fd"));
        visible.push(OsString::from(fd.to_string()));
    }
    if let Some(pipe) = startup_pipe {
        visible.push(OsString::from("--startup-pipe"));
        visible.push(pipe.to_os_string());
    }
    visible.push(OsString::from("--vcpus"));
    visible.push(OsString::from(config.spec.resources.cpus.to_string()));
    visible.push(OsString::from("--memory-mib"));
    visible.push(OsString::from(config.spec.resources.memory_mib.to_string()));
    if config.spec.resources.max_cpus > config.spec.resources.cpus {
        visible.push(OsString::from("--max-vcpus"));
        visible.push(OsString::from(config.spec.resources.max_cpus.to_string()));
    }
    if config.spec.resources.max_memory_mib > config.spec.resources.memory_mib {
        visible.push(OsString::from("--max-memory-mib"));
        visible.push(OsString::from(
            config.spec.resources.max_memory_mib.to_string(),
        ));
    }

    let mut launch = LaunchConfig {
        protected_guest_state: true,
        owned_volumes: config
            .spec
            .mounts
            .iter()
            .filter(|mount| matches!(mount, VolumeMount::Owned { .. }))
            .cloned()
            .collect(),
        db_path: db_path.to_path_buf(),
        db_connect_timeout_secs,
        log_dir: log_dir.to_path_buf(),
        runtime_dir: runtime_dir.to_path_buf(),
        sandboxes_dir: local.sandboxes_dir(),
        run_dir: local.config().run_dir(),
        cpu_lease_dir: local.config().run_dir().join("cpu-leases"),
        writeback_lease_dir: {
            #[cfg(target_os = "linux")]
            let dir = if local.config().runtime.private_writeback_leases {
                local.private_writeback_lease_dir(&config.spec.name)
            } else {
                local.config().run_dir().join("writeback-leases")
            };
            #[cfg(not(target_os = "linux"))]
            let dir = local.config().run_dir().join("writeback-leases");
            dir
        },
        cpu_placement: config.spec.resources.cpu_placement,
        placement_profile_name: config.spec.resources.placement_profile.clone(),
        placement_profile: config
            .spec
            .resources
            .placement_profile
            .as_ref()
            .and_then(|name| local.config().runtime.placement_profiles.get(name))
            .copied(),
        agent_sock: agent_sock_path.to_path_buf(),
        libkrunfw_path: libkrunfw_path.to_path_buf(),
        thp: config.spec.resources.thp,
        nested_virt: config.spec.resources.nested_virt,
        guest_clock: config.spec.runtime.guest_clock.unwrap_or_default(),
        fs_state_limit_bytes: local.config().fs_state_limit_override(),
        memory_cache_dir: Some(local.cache_dir().join("memory")),
        startup: startup_command(config),
        lifecycle: Lifecycle {
            max_duration_secs: config.spec.lifecycle.max_duration_secs,
            idle_timeout_secs: config.spec.lifecycle.idle_timeout_secs,
        },
        vsock: config.spec.vsock.routes.clone(),
        execution: if config.checkpoint_restore.is_some() {
            microsandbox_runtime::launch::ExecutionIntent::Restore
        } else {
            microsandbox_runtime::launch::ExecutionIntent::Boot
        },
        checkpoint_restore: config.checkpoint_restore.clone().map(|mut restore| {
            restore.forked = config.forked;
            restore
        }),
        #[cfg(feature = "net")]
        deployment_profile: config.spec.deployment_profile,

        #[cfg(feature = "net")]
        multi_tenant: if config.spec.deployment_profile == DeploymentProfile::MultiTenant {
            MultiTenantConfig {
                nameservers: local.config().dns.nameservers.clone(),
            }
        } else {
            MultiTenantConfig::default()
        },

        bootstrap: guest_bootstrap(config),
        ..Default::default()
    };

    match config.effective_metrics_interval() {
        Some(ms) => launch.metrics.sample_interval_ms = ms.get(),
        None => launch.metrics.disabled = true,
    }
    if let Some(reservation) = metrics_reservation {
        launch.metrics.slot = Some(MetricsSlotHandoff {
            shm_name: reservation.shm_name.clone(),
            slot: reservation.slot,
            generation: reservation.generation,
        });
    }

    match &config.spec.image {
        RootfsSource::Bind {
            path,
            follow_root_symlinks,
        } => {
            launch.rootfs.path = Some(path.clone());
            launch.rootfs.follow_root_symlinks = *follow_root_symlinks;
        }
        RootfsSource::Oci(oci) => {
            if let Some(microsandbox_types::RootDisk::Flat { fstype, .. }) = &oci.root_disk {
                let sandbox_dir = local.sandboxes_dir().join(&config.spec.name);
                if config.snapshot_upper_layers.is_empty() {
                    launch.rootfs.disk =
                        Some(sandbox_dir.join(crate::sandbox::flat_rootfs::FLAT_ROOTFS_FILENAME));
                    launch.rootfs.disk_format = Some("raw".to_string());
                } else {
                    launch.rootfs.disk_layers = config.snapshot_upper_layers.clone();
                }
                launch.rootfs.disk_runtime_owned = true;
                launch.bootstrap.block_root = Some(BootstrapBlockRoot::DiskImage {
                    device: "/dev/vda".to_string(),
                    fstype: Some(fstype.as_deref().unwrap_or("ext4").to_string()),
                });
            // Derive VMDK + upper paths from the stored manifest digest.
            } else if let Some(ref digest_str) = config.manifest_digest {
                let cache_dir = local.resolve_image_cache_dir(config.image_cache_dir.as_deref())?;
                let cache = GlobalCache::new(&cache_dir).map_err(|error| {
                    MicrosandboxError::Custom(format!(
                        "image cache unavailable at {}: {error}",
                        cache_dir.display()
                    ))
                })?;
                let digest: Digest = digest_str.parse().map_err(|error| {
                    MicrosandboxError::InvalidConfig(format!(
                        "invalid manifest digest '{digest_str}': {error}"
                    ))
                })?;
                let vmdk_path = cache.vmdk_path(&digest);

                // VMDK (fsmeta + layers) read-only.
                launch.rootfs.disk = Some(vmdk_path);
                launch.rootfs.disk_format = Some("vmdk".to_string());

                // Writable upper per root disk kind. Managed and disk-image
                // attach /dev/vdb; tmpfs attaches no upper device and the
                // guest assembles a RAM-backed upper itself.
                use microsandbox_types::RootDisk;
                let block_root = match &oci.root_disk {
                    None | Some(RootDisk::Managed { .. }) => {
                        let sandbox_dir = local.sandboxes_dir().join(&config.spec.name);
                        if config.snapshot_upper_layers.is_empty() {
                            launch.rootfs.upper = Some(sandbox_dir.join("upper.ext4"));
                        } else {
                            launch.rootfs.upper_layers = config.snapshot_upper_layers.clone();
                        }
                        BootstrapBlockRoot::OciErofs {
                            lower: "/dev/vda".to_string(),
                            upper: BootstrapBlockRootUpper::Device {
                                device: "/dev/vdb".to_string(),
                                fstype: "ext4".to_string(),
                            },
                        }
                    }
                    Some(RootDisk::Tmpfs { size_mib }) => BootstrapBlockRoot::OciErofs {
                        lower: "/dev/vda".to_string(),
                        upper: BootstrapBlockRootUpper::Tmpfs {
                            size_mib: *size_mib,
                        },
                    },
                    Some(RootDisk::DiskImage {
                        path,
                        format,
                        fstype,
                    }) => {
                        launch.rootfs.upper = Some(path.clone());
                        launch.rootfs.upper_format = Some(format.as_str().to_string());
                        BootstrapBlockRoot::OciErofs {
                            lower: "/dev/vda".to_string(),
                            upper: BootstrapBlockRootUpper::Device {
                                device: "/dev/vdb".to_string(),
                                fstype: fstype.as_deref().unwrap_or("ext4").to_string(),
                            },
                        }
                    }
                    Some(RootDisk::Flat { .. }) => {
                        unreachable!("flat root disks are handled before layered root assembly")
                    }
                };
                launch.bootstrap.block_root = Some(block_root);
            }
        }
        RootfsSource::DiskImage {
            path,
            format,
            fstype,
        } => {
            launch.rootfs.disk = Some(path.clone());
            launch.rootfs.disk_format = Some(format.as_str().to_string());

            launch.bootstrap.block_root = Some(BootstrapBlockRoot::DiskImage {
                device: "/dev/vda".to_string(),
                fstype: fstype.clone(),
            });
        }
    }

    // Process mounts: emit host-side device args and collect the matching
    // typed guest-side mount instructions for agentd.
    for mount in &config.spec.mounts {
        match mount {
            VolumeMount::Owned {
                guest,
                storage,
                options,
                stat_virtualization,
                host_permissions,
            } => {
                let path = super::owned_volumes::backing_path(
                    &local.sandboxes_dir().join(&config.spec.name),
                    guest,
                    storage,
                );
                let id = microsandbox_types::owned_volume_mount_id(guest);
                match storage {
                    microsandbox_types::OwnedVolumeStorage::Directory { quota_mib } => {
                        push_dir_mount_arg_with_tag(
                            &mut launch.mounts,
                            &id,
                            &path.display(),
                            *options,
                            *stat_virtualization,
                            *host_permissions,
                            false,
                            Some(
                                quota_mib.unwrap_or(crate::sandbox::config::DEFAULT_BIND_QUOTA_MIB),
                            ),
                        );
                        launch.bootstrap.dir_mounts.push(BootstrapDirMount {
                            tag: id,
                            guest_path: guest.clone(),
                            flags: bootstrap_mount_flags(*options),
                        });
                    }
                    microsandbox_types::OwnedVolumeStorage::Disk { .. } => {
                        push_disk_mount_arg(
                            &mut launch.disks,
                            &id,
                            &path.display(),
                            &DiskImageFormat::Raw,
                            *options,
                            true,
                        );
                        // Must-understand provenance: named disks remain shared even though
                        // they are also capture-eligible. Never infer lifetime from that bit.
                        launch
                            .disks
                            .last_mut()
                            .expect("owned disk was just appended")
                            .push_str(":lifecycle-owned");
                        launch.bootstrap.disk_mounts.push(BootstrapDiskMount {
                            id,
                            guest_path: guest.clone(),
                            fstype: Some("ext4".into()),
                            flags: bootstrap_mount_flags(*options),
                        });
                    }
                }
            }
            VolumeMount::Bind {
                host,
                guest,
                options,
                stat_virtualization,
                host_permissions,
                follow_root_symlinks,
                quota_mib,
            } => {
                if let Some((filename, tag)) = file_mounts.get(guest) {
                    // File binds receive the same default-on host disk
                    // protection as directory binds.
                    let quota = quota_mib.unwrap_or(crate::sandbox::config::DEFAULT_BIND_QUOTA_MIB);
                    push_file_mount_arg(
                        &mut launch.file_mounts,
                        tag,
                        host,
                        filename,
                        *options,
                        *stat_virtualization,
                        *host_permissions,
                        quota,
                    );
                    launch.bootstrap.file_mounts.push(BootstrapFileMount {
                        tag: tag.clone(),
                        filename: filename.clone(),
                        guest_path: guest.clone(),
                        flags: bootstrap_mount_flags(*options),
                    });
                } else {
                    // A directory bind mount gets a protective guest-write
                    // quota: the caller's override, or the default.
                    let quota = quota_mib.unwrap_or(crate::sandbox::config::DEFAULT_BIND_QUOTA_MIB);
                    push_dir_mount_arg(
                        &mut launch.mounts,
                        guest,
                        &host.display(),
                        *options,
                        *stat_virtualization,
                        *host_permissions,
                        *follow_root_symlinks,
                        Some(quota),
                    );
                    launch.bootstrap.dir_mounts.push(BootstrapDirMount {
                        tag: guest_mount_tag(guest),
                        guest_path: guest.clone(),
                        flags: bootstrap_mount_flags(*options),
                    });
                }
            }
            VolumeMount::Named {
                name,
                guest,
                options,
                stat_virtualization,
                host_permissions,
                follow_root_symlinks,
                create: _,
            } => {
                let named_volume = named_volumes
                    .get(name)
                    .expect("resolve_named_volumes must resolve every named volume before render");
                match named_volume {
                    ResolvedNamedVolume {
                        kind: VolumeKind::Disk,
                        path,
                        format,
                        fstype,
                        ..
                    } => {
                        let format = format
                            .as_ref()
                            .expect("resolved disk named volumes must carry a disk format");
                        let id = guest_mount_tag(guest);
                        push_disk_mount_arg(
                            &mut launch.disks,
                            &id,
                            &path.display(),
                            format,
                            *options,
                            true,
                        );
                        launch.bootstrap.disk_mounts.push(BootstrapDiskMount {
                            id,
                            guest_path: guest.clone(),
                            fstype: fstype.clone(),
                            flags: bootstrap_mount_flags(*options),
                        });
                    }
                    ResolvedNamedVolume {
                        path, quota_mib, ..
                    } => {
                        push_dir_mount_arg(
                            &mut launch.mounts,
                            guest,
                            &path.display(),
                            *options,
                            *stat_virtualization,
                            *host_permissions,
                            *follow_root_symlinks,
                            *quota_mib,
                        );
                        launch.bootstrap.dir_mounts.push(BootstrapDirMount {
                            tag: guest_mount_tag(guest),
                            guest_path: guest.clone(),
                            flags: bootstrap_mount_flags(*options),
                        });
                    }
                }
            }
            VolumeMount::Tmpfs {
                guest,
                size_mib,
                options,
            } => {
                launch.bootstrap.tmpfs_mounts.push(BootstrapTmpfsMount {
                    path: guest.clone(),
                    size_mib: *size_mib,
                    mode: None,
                    flags: bootstrap_mount_flags(*options),
                });
            }
            VolumeMount::DiskImage {
                host,
                guest,
                format,
                fstype,
                options,
            } => {
                let id = guest_mount_tag(guest);
                let snapshot_owned = is_owned_restored_disk(
                    host,
                    &local.sandboxes_dir().join(&config.spec.name),
                    &id,
                    *format,
                );
                push_disk_mount_arg(
                    &mut launch.disks,
                    &id,
                    &host.display(),
                    format,
                    *options,
                    snapshot_owned,
                );
                launch.bootstrap.disk_mounts.push(BootstrapDiskMount {
                    id,
                    guest_path: guest.clone(),
                    fstype: fstype.clone(),
                    flags: bootstrap_mount_flags(*options),
                });
            }
        }
    }

    // Network configuration travels as a typed value inside the JSON payload.
    #[cfg(feature = "net")]
    {
        launch.network = Some(resolved_network);
        launch.sandbox_slot = network_slot.get();
    }

    Ok((visible, launch))
}

/// Build guest settings shared by launch preflight and the final payload.
pub(crate) fn guest_bootstrap(config: &SandboxConfig) -> GuestBootstrap {
    GuestBootstrap {
        storage_preview_oci: config.storage_reader == Some(true),
        exec_limits: Some(config.exec_limits()),
        hostname: Some(
            config
                .spec
                .runtime
                .hostname
                .clone()
                .unwrap_or_else(|| crate::sandbox::hostname_from_sandbox_name(&config.spec.name)),
        ),
        rlimits: config
            .spec
            .rlimits
            .iter()
            .map(|rlimit| ExecRlimit {
                resource: rlimit.resource.as_str().to_string(),
                soft: rlimit.soft,
                hard: rlimit.hard,
            })
            .collect(),
        user: config.spec.runtime.user.clone(),
        default_cwd: config.spec.runtime.workdir.clone(),
        default_env: config
            .spec
            .env
            .iter()
            .map(|var| BootstrapEnvVar {
                key: var.key.clone(),
                value: var.value.clone(),
            })
            .collect(),
        security_profile: match config.spec.security_profile {
            SecurityProfile::Default => BootstrapSecurityProfile::Default,
            SecurityProfile::Restricted => BootstrapSecurityProfile::Restricted,
        },
        handoff_init: config.spec.init.as_ref().map(|init| BootstrapHandoffInit {
            cmd: init.cmd.clone(),
            args: init.args.clone(),
            cwd: config.spec.runtime.workdir.clone(),
            env: init
                .env
                .iter()
                .map(|(key, value)| BootstrapEnvVar {
                    key: key.clone(),
                    value: value.clone(),
                })
                .collect(),
        }),
        ..GuestBootstrap::default()
    }
}

fn startup_command(config: &SandboxConfig) -> Option<StartupCommand> {
    let (cmd, cmd_args) = resolve_startup_command(config)?;
    Some(StartupCommand {
        cmd,
        args: cmd_args,
        env: config
            .spec
            .env
            .iter()
            .map(|var| format!("{}={}", var.key, var.value))
            .collect(),
        cwd: config.spec.runtime.workdir.clone(),
        user: config.spec.runtime.user.clone(),
    })
}

fn resolve_startup_command(config: &SandboxConfig) -> Option<(String, Vec<String>)> {
    if !config.should_launch_background_command() {
        return None;
    }

    match resolve_default_command(
        config.spec.runtime.entrypoint.as_deref(),
        config.spec.runtime.cmd.as_deref(),
        None,
    ) {
        Ok(command) => Some((command.program, command.args)),
        Err(CommandResolutionError::NoDefaultCommand) => None,
        Err(error) => {
            tracing::error!(%error, "invalid startup command reached runtime launch planning");
            None
        }
    }
}

fn sandbox_log_level_cli_flag(level: SandboxLogLevel) -> &'static str {
    match level {
        SandboxLogLevel::Error => "--error",
        SandboxLogLevel::Warn => "--warn",
        SandboxLogLevel::Info => "--info",
        SandboxLogLevel::Debug => "--debug",
        SandboxLogLevel::Trace => "--trace",
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::ffi::{OsStr, OsString};
    #[cfg(target_os = "linux")]
    use std::num::NonZero;
    #[cfg(unix)]
    use std::os::fd::AsRawFd;
    use std::path::{Path, PathBuf};
    #[cfg(windows)]
    use std::{env, io, process::Stdio, ptr, time::Duration};

    use microsandbox_protocol::{
        bootstrap::{BootstrapBlockRoot, BootstrapEnvVar, BootstrapMountFlags},
        exec::ExecRlimit,
    };
    use microsandbox_types::HandoffInit;
    use sea_orm::{ActiveModelTrait, Set};
    use tempfile::tempdir;
    #[cfg(windows)]
    use tokio::{process::Command, time::timeout};
    #[cfg(windows)]
    use windows_sys::Win32::Foundation::CloseHandle;
    #[cfg(windows)]
    use windows_sys::Win32::System::JobObjects::{AssignProcessToJobObject, CreateJobObjectW};
    #[cfg(windows)]
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    use microsandbox_runtime::launch::{
        CheckpointRestoreConfig, LaunchConfig, RootfsUpperLayerConfig,
    };

    #[cfg(feature = "net")]
    use super::NetworkSlot;
    #[cfg(target_os = "linux")]
    use super::{
        AUTO_BLOCK_WRITEBACK_LIMIT_BYTES, MIN_BLOCK_WRITEBACK_LIMIT_BYTES,
        auto_block_writeback_pool_bytes, resolve_linux_block_writeback_policy,
    };
    #[cfg(unix)]
    use super::{DiskReservations, HostFilePolicy, ReservedDisk};
    #[cfg(windows)]
    use super::{SpawnMode, spawn_runtime_command};
    use super::{block_writeback_policy, is_owned_restored_disk, machine_cli_args};
    use crate::db::entity::volume as volume_entity;
    use crate::{
        LogLevel,
        config::{BlockWritebackConfig, RuntimeConfig},
        context::LocalContext,
        sandbox::{
            DiskImageFormat, HostPermissions, MountOptions, OciRootfsSource, RlimitResource,
            RootfsSource, SandboxBuilder, SandboxConfig, StatVirtualization, VolumeMount,
        },
        volume::VolumeKind,
    };
    use crate::{
        SandboxConfigPatch, config::layers::BackendConfig, context::ContextSelectionSource,
    };

    #[test]
    fn restored_disk_ownership_requires_exact_sandbox_directory_and_device_name() {
        let directory = tempfile::tempdir().unwrap();
        let sandbox = directory.path().join("child");
        let owned = sandbox.join("additional-disks");
        std::fs::create_dir_all(&owned).unwrap();
        let disk = owned.join("data_12.raw");
        std::fs::write(&disk, []).unwrap();
        assert!(is_owned_restored_disk(
            &disk,
            &sandbox,
            "data_12",
            DiskImageFormat::Raw
        ));
        assert!(!is_owned_restored_disk(
            &disk,
            &sandbox,
            "other",
            DiskImageFormat::Raw
        ));
        assert!(!is_owned_restored_disk(
            &disk,
            &sandbox,
            "data_12",
            DiskImageFormat::Qcow2
        ));
        assert!(!is_owned_restored_disk(
            &disk,
            &directory.path().join("other"),
            "data_12",
            DiskImageFormat::Raw
        ));
        assert!(!is_owned_restored_disk(
            &disk,
            &sandbox,
            "../data_12",
            DiskImageFormat::Raw
        ));

        #[cfg(unix)]
        {
            let another = directory.path().join("symlinked-child");
            std::fs::create_dir(&another).unwrap();
            std::os::unix::fs::symlink(&owned, another.join("additional-disks")).unwrap();
            assert!(!is_owned_restored_disk(
                &disk,
                &another,
                "data_12",
                DiskImageFormat::Raw
            ));
        }
    }
    #[test]
    fn startup_cleanup_failure_preserves_each_startup_diagnosis() {
        let failures = [
            crate::MicrosandboxError::from(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "startup pipe read failed",
            )),
            crate::MicrosandboxError::Runtime(
                "sandbox startup timeout: no JSON received within 30 seconds".into(),
            ),
            super::parse_startup_info("not JSON", 42).unwrap_err(),
            super::parse_startup_info(r#"{"pid":43}"#, 42).unwrap_err(),
        ];
        for failure in failures {
            let original = failure.to_string();
            let error = super::startup_error_with_cleanup(
                failure,
                Err(crate::MicrosandboxError::Runtime(
                    "startup cleanup pending: runtime process 42 has not exited".into(),
                )),
            )
            .to_string();
            assert!(error.contains(&original), "{error}");
            assert!(error.contains("startup cleanup pending"), "{error}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn successful_startup_cleanup_keeps_the_original_error_variant() {
        use std::os::unix::process::ExitStatusExt;

        let error = super::startup_error_with_cleanup(
            crate::MicrosandboxError::from(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "startup pipe closed",
            )),
            Ok(std::process::ExitStatus::from_raw(0)),
        );
        assert!(
            matches!(error, crate::MicrosandboxError::Io(ref io) if io.kind() == std::io::ErrorKind::BrokenPipe)
        );
    }

    #[test]
    fn startup_reply_requires_the_exact_owned_process() {
        assert_eq!(
            super::parse_startup_info(" {\"pid\":42}\n", 42)
                .unwrap()
                .pid,
            42
        );
        assert!(super::parse_startup_info("", 42).is_err());
        assert!(super::parse_startup_info("{}", 42).is_err());
        assert!(super::parse_startup_info(r#"{"pid":43}"#, 42).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn windows_lifecycle_handoff_child() {
        use std::io::Write;
        let Some(run_dir) = std::env::var_os("MSB_TEST_LIFECYCLE_RUN_DIR") else {
            return;
        };
        let _guard = microsandbox_runtime::ipc::acquire_lifecycle_guard(
            std::path::Path::new(&run_dir),
            "handoff",
        )
        .unwrap();
        let pipe = std::env::var_os("MSB_TEST_LIFECYCLE_STARTUP_PIPE").unwrap();
        let mut writer = std::fs::OpenOptions::new().write(true).open(pipe).unwrap();
        writeln!(writer, "{{\"pid\":{}}}", std::process::id()).unwrap();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_spawn_handoff_releases_lifecycle_before_startup_reply() {
        let directory = tempfile::tempdir().unwrap();
        let run_dir = directory.path().join("run");
        let _transition =
            microsandbox_runtime::ipc::try_acquire_transition_guard(&run_dir, "handoff")
                .unwrap()
                .unwrap();
        let guard =
            microsandbox_runtime::ipc::acquire_lifecycle_guard(&run_dir, "handoff").unwrap();
        let pipe = super::create_startup_pipe("handoff", 1).unwrap();
        let mut command = tokio::process::Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "runtime::spawn::tests::windows_lifecycle_handoff_child",
                "--nocapture",
            ])
            .env("MSB_TEST_LIFECYCLE_RUN_DIR", &run_dir)
            .env("MSB_TEST_LIFECYCLE_STARTUP_PIPE", &pipe.name)
            .kill_on_drop(true);
        let mut child = crate::runtime::child::RuntimeChild::from(
            super::spawn_runtime_command(&mut command, super::SpawnMode::Attached, Some(guard))
                .unwrap(),
        );
        let reply = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            super::read_startup_line(&mut child, Some(pipe)),
        )
        .await;
        if reply.is_err() {
            let _ = child.start_kill();
            let _ = child.wait().await;
        }
        let (reply, _startup_reader) = reply
            .expect("child waited on a lifecycle lock retained by its parent")
            .unwrap();
        let info: serde_json::Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(info["pid"].as_u64(), child.id().map(u64::from));
        assert!(child.wait().await.unwrap().success());
    }

    #[cfg(windows)]
    fn windows_handle_flags(handle: super::HANDLE) -> u32 {
        let mut flags = 0;
        assert_ne!(
            unsafe { super::GetHandleInformation(handle, &mut flags) },
            0
        );
        flags
    }

    #[cfg(windows)]
    fn windows_set_handle_inherit(handle: super::HANDLE, inherit: bool) {
        assert_ne!(
            unsafe {
                super::SetHandleInformation(
                    handle,
                    super::HANDLE_FLAG_INHERIT,
                    if inherit {
                        super::HANDLE_FLAG_INHERIT
                    } else {
                        0
                    },
                )
            },
            0
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_stdio_guard_deduplicates_and_restores_handles() {
        use std::os::windows::io::AsRawHandle;

        // Use private file handles; never change the test runner's process-wide stdio.
        let file = tempfile::tempfile().unwrap();
        let untouched = tempfile::tempfile().unwrap();
        let handle = file.as_raw_handle();
        let untouched_handle = untouched.as_raw_handle();
        windows_set_handle_inherit(handle, true);
        windows_set_handle_inherit(untouched_handle, false);
        let original = windows_handle_flags(handle);
        let mut calls = 0;
        let guard = super::StdioInheritGuard::from_handles(
            [
                std::ptr::null_mut(),
                super::INVALID_HANDLE_VALUE,
                handle,
                handle,
                untouched_handle,
            ],
            |handle| {
                calls += 1;
                windows_set_handle_inherit(handle, false);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(calls, 1);
        assert_eq!(windows_handle_flags(handle) & super::HANDLE_FLAG_INHERIT, 0);
        assert_eq!(
            windows_handle_flags(untouched_handle) & super::HANDLE_FLAG_INHERIT,
            0
        );
        drop(guard);
        assert_eq!(windows_handle_flags(handle), original);
        assert_eq!(
            windows_handle_flags(untouched_handle) & super::HANDLE_FLAG_INHERIT,
            0
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_stdio_guard_rolls_back_partial_failure() {
        use std::os::windows::io::AsRawHandle;

        let first = tempfile::tempfile().unwrap();
        let second = tempfile::tempfile().unwrap();
        let handles = [first.as_raw_handle(), second.as_raw_handle()];
        for handle in handles {
            windows_set_handle_inherit(handle, true);
        }
        let original = handles.map(windows_handle_flags);
        let mut calls = 0;
        let result = super::StdioInheritGuard::from_handles(handles, |handle| {
            calls += 1;
            if calls == 2 {
                return Err(std::io::Error::from_raw_os_error(5));
            }
            windows_set_handle_inherit(handle, false);
            Ok(())
        });
        let error = match result {
            Ok(_) => panic!("expected the second handle update to fail"),
            Err(error) => error,
        };
        assert_eq!(error.raw_os_error(), Some(5));
        assert_eq!(handles.map(windows_handle_flags), original);
    }

    /// Child half of `windows_detached_spawn_inside_job_without_breakaway`. It runs only in
    /// the child process that test starts, because it moves its whole process into a job.
    #[cfg(windows)]
    #[tokio::test]
    async fn windows_detached_spawn_job_child() {
        if env::var_os("MSB_TEST_JOB_WITHOUT_BREAKAWAY").is_none() {
            return;
        }

        // A job without JOB_OBJECT_LIMIT_BREAKAWAY_OK, as Task Scheduler, some terminals and
        // CI agents give their children. Jobs nest, so this works inside the runner's own job.
        let job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        assert!(!job.is_null(), "{}", io::Error::last_os_error());
        let assigned = unsafe { AssignProcessToJobObject(job, GetCurrentProcess()) };
        assert_ne!(assigned, 0, "{}", io::Error::last_os_error());
        // The job lives while this process is in it.
        unsafe { CloseHandle(job) };

        let comspec = env::var_os("ComSpec").unwrap_or_else(|| "cmd.exe".into());
        let mut command = Command::new(comspec);
        command.args(["/d", "/c", "exit 7"]);
        let mut child = spawn_runtime_command(&mut command, SpawnMode::Detached, None)
            .expect("detached spawn inside a job without breakaway");
        let status = child.wait().await.unwrap();

        assert_eq!(status.code(), Some(7));
        println!("detached-spawn-inside-job-ok");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_detached_spawn_inside_job_without_breakaway() {
        let child = Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "runtime::spawn::tests::windows_detached_spawn_job_child",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("MSB_TEST_JOB_WITHOUT_BREAKAWAY", "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();

        let output = timeout(Duration::from_secs(5), child.wait_with_output())
            .await
            .expect("the child that spawns inside a job did not finish")
            .unwrap();

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains("detached-spawn-inside-job-ok"),
            "child failed: {}\nstdout:\n{stdout}\nstderr:\n{stderr}",
            output.status
        );
    }

    #[test]
    #[cfg(unix)]
    fn test_inherited_fd_source_needs_spare_for_cross_reserved_fd() {
        assert!(super::inherited_fd_source_needs_spare(81, 96));
        assert!(!super::inherited_fd_source_needs_spare(81, 81));
        assert!(super::inherited_fd_source_needs_spare(
            83,
            microsandbox_runtime::vm::CONFIG_FD,
        ));
        assert!(super::inherited_fd_source_needs_spare(
            microsandbox_runtime::vm::BRANCH_MEMORY_FD,
            microsandbox_runtime::vm::CONFIG_FD,
        ));
        assert!(super::inherited_fd_source_needs_spare(
            microsandbox_runtime::vm::CONFIG_FD,
            microsandbox_runtime::vm::PARENT_WATCH_FD,
        ));
        assert!(super::inherited_fd_source_needs_spare(
            microsandbox_runtime::vm::PARENT_WATCH_FD,
            microsandbox_runtime::vm::STARTUP_FD,
        ));
    }

    #[test]
    #[cfg(unix)]
    fn test_inherited_fd_source_keeps_own_reserved_fd_in_place() {
        assert!(!super::inherited_fd_source_needs_spare(
            microsandbox_runtime::vm::CONFIG_FD,
            microsandbox_runtime::vm::CONFIG_FD,
        ));
        assert!(!super::inherited_fd_source_needs_spare(
            microsandbox_runtime::vm::PARENT_WATCH_FD,
            microsandbox_runtime::vm::PARENT_WATCH_FD,
        ));
    }

    #[test]
    #[cfg(unix)]
    fn test_inherited_fd_source_leaves_ordinary_fd_in_place() {
        assert!(!super::inherited_fd_source_needs_spare(
            42,
            microsandbox_runtime::vm::CONFIG_FD,
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn disk_lock_handoff_excludes_siblings_and_preserves_reserved_fd_locks() {
        use std::os::fd::{AsRawFd, FromRawFd};

        // Use high source descriptors so forced collisions happen only in the forked child,
        // never in this process where other tests may own one of the runtime's fixed numbers.
        fn high_fd(file: std::fs::File) -> std::fs::File {
            let fd = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 128) };
            assert!(fd >= 0, "{}", std::io::Error::last_os_error());
            unsafe { std::fs::File::from_raw_fd(fd) }
        }

        let directory = tempfile::tempdir().unwrap();
        let selected_path = directory.path().join("selected.raw");
        let unrelated_path = directory.path().join("unrelated.raw");
        std::fs::write(&selected_path, b"selected").unwrap();
        std::fs::write(&unrelated_path, b"unrelated").unwrap();
        for destination in [
            None,
            Some(microsandbox_runtime::vm::BRANCH_MEMORY_FD),
            Some(microsandbox_runtime::vm::CONFIG_FD),
            Some(microsandbox_runtime::vm::PARENT_WATCH_FD),
            Some(microsandbox_runtime::vm::STARTUP_FD),
            Some(microsandbox_runtime::vm::LIFECYCLE_LOCK_FD),
        ] {
            // The previous iteration's last test-owned copy may itself have been forked
            // before being dropped. Fence that transient ownership at reuse as well.
            let selected = high_fd(wait_for_unix_test_disk_release(&selected_path).await);
            let unrelated = wait_for_unix_test_disk_release(&unrelated_path).await;
            let config = high_fd(tempfile::tempfile().unwrap());
            let selected_fd = selected.as_raw_fd();
            let config_fd = config.as_raw_fd();
            for fd in [selected_fd, unrelated.as_raw_fd()] {
                assert_ne!(
                    unsafe { libc::fcntl(fd, libc::F_GETFD) } & libc::FD_CLOEXEC,
                    0
                );
            }

            // cat keeps the inherited descriptors open while waiting on its private stdin.
            // No VM or timing-dependent child setup is required to observe lock ownership.
            let mut command = tokio::process::Command::new("/bin/cat");
            command
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            unsafe {
                command.pre_exec(move || {
                    let source = match destination {
                        Some(fd) => {
                            if libc::dup2(selected_fd, fd) < 0 {
                                return Err(std::io::Error::last_os_error());
                            }
                            fd
                        }
                        None => selected_fd,
                    };
                    let mut disk_fds = [source];
                    let mut mapping = super::InheritedFdMapping::new(
                        config_fd,
                        destination.unwrap_or(microsandbox_runtime::vm::CONFIG_FD),
                    );
                    let mut next_spare_fd = microsandbox_runtime::vm::LIFECYCLE_LOCK_FD + 1;
                    super::move_reserved_source_fd(&mut mapping, &mut next_spare_fd)?;
                    super::inherit_disk_lock_fds(&mut disk_fds, &mut next_spare_fd)?;
                    super::dup_inherited_fd(mapping.src, mapping.dst)
                });
            }
            let mut child =
                crate::runtime::child_process::spawn_kill_on_drop(&mut command).unwrap();
            assert!(child.try_wait().unwrap().is_none());
            assert_ne!(
                unsafe { libc::fcntl(selected_fd, libc::F_GETFD) } & libc::FD_CLOEXEC,
                0,
                "child handoff changed the parent's descriptor flags"
            );
            drop(selected);
            drop(unrelated);
            // The selected child must retain its lock after the creator lets go, even when
            // its original descriptor was overwritten by a fixed runtime handoff mapping.
            assert!(super::lock_disk_image_unix(&selected_path, false, None, false).is_err());
            // Other parallel tests can still be between fork and exec with transient copies
            // of our CLOEXEC descriptors. Keep this child alive while waiting: a real leak
            // into this execed child must time out, not be hidden by killing it first.
            let available = wait_for_unix_test_disk_release(&unrelated_path).await;
            assert!(child.try_wait().unwrap().is_none());
            assert!(super::lock_disk_image_unix(&selected_path, false, None, false).is_err());
            drop(available);
            child.kill().await.unwrap();
            let released = wait_for_unix_test_disk_release(&selected_path).await;
            drop(released);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_disk_lock_handoff_retains_child_ownership_not_creator_handle() {
        use std::os::fd::AsRawFd;

        let disk = tempfile::NamedTempFile::new().unwrap();
        let lock = super::lock_disk_image_unix(disk.path(), false, None, false).unwrap();
        let fd = lock.as_raw_fd();
        assert_ne!(
            unsafe { libc::fcntl(fd, libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
        let mut command = unix_disk_lock_test_command();
        unsafe {
            command.pre_exec(move || {
                let mut next_spare_fd = microsandbox_runtime::vm::LIFECYCLE_LOCK_FD + 1;
                super::inherit_disk_lock_fds(&mut [fd], &mut next_spare_fd)
            });
        }
        let child = crate::runtime::child_process::spawn_kill_on_drop(&mut command).unwrap();
        assert_ne!(
            unsafe { libc::fcntl(fd, libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
        assert_unix_disk_lock_child_handoff(child, vec![lock], &[disk.path()]).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_disk_lock_is_not_inherited_by_an_unrelated_child() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

        let disk = tempfile::NamedTempFile::new().unwrap();
        let lock = super::lock_disk_image_unix(disk.path(), false, None, false).unwrap();
        // No handoff callback: a concurrently spawned ordinary process must not keep this
        // disk busy after the creator releases it, even while the unrelated child stays alive.
        let mut child =
            crate::runtime::child_process::spawn_kill_on_drop(&mut unix_disk_lock_test_command())
                .unwrap();
        let mut reader = tokio::io::BufReader::new(child.stdout.take().unwrap());
        let mut ready = String::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            reader.read_line(&mut ready),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(ready, "ready\n");
        drop(lock);
        // This particular child has execed, but another parallel test may still be in
        // pre-exec with a transient copy. Keep our child alive while proving release.
        let acquired = wait_for_unix_test_disk_release(disk.path()).await;
        assert!(child.try_wait().unwrap().is_none());
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"done\n")
            .await
            .unwrap();
        assert!(child.wait().await.unwrap().success());
        drop(acquired);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_disk_lock_handoff_preserves_reserved_fds_and_launch_sources() {
        use std::io::Write;
        use std::os::fd::AsRawFd;

        let disks = std::array::from_fn::<_, 4, _>(|_| tempfile::NamedTempFile::new().unwrap());
        let locks = disks
            .iter()
            .map(|disk| super::lock_disk_image_unix(disk.path(), false, None, false).unwrap())
            .collect::<Vec<_>>();
        let mut sources = std::array::from_fn::<_, 4, _>(|_| tempfile::tempfile().unwrap());
        for (index, source) in sources.iter_mut().enumerate() {
            source.write_all(&[index as u8]).unwrap();
        }
        let disk_fds = std::array::from_fn::<_, 4, _>(|index| locks[index].as_raw_fd());
        let source_fds = sources.each_ref().map(AsRawFd::as_raw_fd);
        let mut command = unix_disk_lock_test_command();
        unsafe {
            command.pre_exec(move || {
                let slots = [
                    microsandbox_runtime::vm::CONFIG_FD,
                    microsandbox_runtime::vm::PARENT_WATCH_FD,
                    microsandbox_runtime::vm::STARTUP_FD,
                    microsandbox_runtime::vm::LIFECYCLE_LOCK_FD,
                ];
                // Put all four lock descriptors on reserved slots in this child only. First
                // preserve every source above them so the fixture itself cannot overwrite a
                // later source when the test runner already has many open descriptors.
                let mut saved_disks = [0; 4];
                let mut saved_sources = [0; 4];
                for (fds, saved) in [
                    (&disk_fds, &mut saved_disks),
                    (&source_fds, &mut saved_sources),
                ] {
                    for (fd, saved) in fds.iter().zip(saved.iter_mut()) {
                        *saved = libc::fcntl(*fd, libc::F_DUPFD_CLOEXEC, 100);
                        if *saved < 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                    }
                }
                for (source, slot) in saved_disks.iter().zip(slots) {
                    if libc::dup2(*source, slot) < 0
                        || libc::fcntl(slot, libc::F_SETFD, libc::FD_CLOEXEC) < 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                let mut next_spare_fd = microsandbox_runtime::vm::LIFECYCLE_LOCK_FD + 1;
                let mut inherited_slots = slots;
                super::inherit_disk_lock_fds(&mut inherited_slots, &mut next_spare_fd)?;
                for (index, (source, slot)) in saved_sources.iter().zip(slots).enumerate() {
                    super::dup_inherited_fd(*source, slot)?;
                    let mut actual = 255_u8;
                    if libc::pread(slot, (&mut actual as *mut u8).cast(), 1, 0) != 1
                        || actual != index as u8
                    {
                        return Err(std::io::Error::from_raw_os_error(libc::EIO));
                    }
                }
                Ok(())
            });
        }
        let child = crate::runtime::child_process::spawn_kill_on_drop(&mut command).unwrap();
        let paths = disks.each_ref().map(|disk| disk.path());
        assert_unix_disk_lock_child_handoff(child, locks, &paths).await;
    }

    #[cfg(unix)]
    fn unix_disk_lock_test_command() -> tokio::process::Command {
        let mut command = tokio::process::Command::new("sh");
        command
            .args(["-c", "printf 'ready\\n'; read -r reply"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped());
        command
    }

    #[cfg(unix)]
    async fn assert_unix_disk_lock_child_handoff(
        mut child: crate::runtime::child_process::Child,
        locks: Vec<std::fs::File>,
        disks: &[&Path],
    ) {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

        let mut reader = tokio::io::BufReader::new(child.stdout.take().unwrap());
        let mut writer = child.stdin.take().unwrap();
        let mut ready = String::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            reader.read_line(&mut ready),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(ready, "ready\n");
        let mut handle = super::ProcessHandle::new(
            child.id().unwrap(),
            "disk-lock-handoff-test".into(),
            child,
            locks,
            None,
            None,
        );
        for disk in disks {
            let error = super::lock_disk_image_unix(disk, false, None, false).unwrap_err();
            assert!(error.to_string().contains("incompatible disk mode"));
        }
        writer.write_all(b"done\n").await.unwrap();
        assert!(handle.wait().await.unwrap().success());
        for disk in disks {
            // Retain the ProcessHandle across this acquisition: waiting or stopping must not
            // require the SDK caller to drop its original Sandbox object to release disks.
            let _acquired = wait_for_unix_test_disk_release(disk).await;
        }
        assert!(handle.try_wait().unwrap().is_some());
    }

    #[cfg(unix)]
    async fn wait_for_unix_test_disk_release(path: &Path) -> std::fs::File {
        // Parallel tests can fork while our parent still owns these files. CLOEXEC only
        // closes that unrelated child's copies when it execs, not when our child exits.
        // Observe release rather than assuming waitpid fences every inherited reference.
        // A genuinely leaked descriptor still fails this test within the bounded deadline.
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                match super::lock_disk_image_unix(path, false, None, false) {
                    Ok(file) => return file,
                    Err(error) => {
                        assert!(
                            error.to_string().contains("incompatible disk mode"),
                            "unexpected disk-lock error: {error}"
                        );
                        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                    }
                }
            }
        })
        .await
        .expect("disk lock was not released after child exit")
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_disk_lock_release_waits_for_unrelated_pre_exec_reference() {
        use std::io::{Read, Write};
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixStream;
        use std::os::unix::process::CommandExt;

        let disk = tempfile::NamedTempFile::new().unwrap();
        let lock = super::lock_disk_image_unix(disk.path(), false, None, false).unwrap();
        let (mut parent_gate, child_gate) = UnixStream::pair().unwrap();
        for gate in [&parent_gate, &child_gate] {
            gate.set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
        }
        let parent_fd = parent_gate.as_raw_fd();
        let child_fd = child_gate.as_raw_fd();
        let mut command = std::process::Command::new("true");
        unsafe {
            command.pre_exec(move || {
                // Only async-signal-safe operations between fork and exec. Close the child's
                // copy of the parent endpoint so a failed assertion also releases this gate.
                libc::close(parent_fd);
                let mut byte = 1_u8;
                if libc::write(child_fd, (&byte as *const u8).cast(), 1) != 1
                    || libc::read(child_fd, (&mut byte as *mut u8).cast(), 1) != 1
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        // spawn waits for exec, so hold this unrelated process in another thread while
        // the test closes its own lock and observes the inherited pre-exec reference.
        let spawning = std::thread::spawn(move || command.spawn());
        let mut ready = [0];
        parent_gate.read_exact(&mut ready).unwrap();
        drop(child_gate);
        drop(lock);
        assert!(super::lock_disk_image_unix(disk.path(), false, None, false).is_err());
        let path = disk.path().to_owned();
        let waiting = tokio::spawn(async move { wait_for_unix_test_disk_release(&path).await });
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished());
        parent_gate.write_all(&[1]).unwrap();
        assert!(spawning.join().unwrap().unwrap().wait().unwrap().success());
        let _acquired = waiting.await.unwrap();
    }

    //----------------------------------------------------------------------------------------------
    // Functions: Helpers
    //----------------------------------------------------------------------------------------------

    /// Use isolated configuration for pure `machine_cli_args` rendering tests.
    /// The database remains unopened.
    fn test_local_backend() -> LocalContext {
        LocalContext::from_backend_config(
            BackendConfig::new(Default::default(), Default::default())
                .prepare_for_local_backend(Default::default())
                .unwrap(),
            ContextSelectionSource::Programmatic,
            None,
        )
    }

    #[cfg(feature = "net")]
    fn test_network_slot() -> NetworkSlot {
        NetworkSlot::try_from(1).unwrap()
    }

    #[cfg(feature = "net")]
    fn test_resolved_network(
        config: &SandboxConfig,
    ) -> microsandbox_network::ResolvedNetworkConfig {
        config
            .local_network_config()
            .unwrap()
            .resolve(&microsandbox_network::config::EnvNetworkSecretResolver)
            .unwrap()
    }

    /// Return the typed launch payload generated for a sandbox configuration.
    fn render_launch(config: &SandboxConfig) -> LaunchConfig {
        let local = test_local_backend();
        let (_, launch) = machine_cli_args(
            &local,
            config,
            42,
            #[cfg(feature = "net")]
            test_network_slot(),
            #[cfg(feature = "net")]
            test_resolved_network(config),
            Path::new("/tmp/msb.db"),
            30,
            Path::new("/tmp/logs"),
            Path::new("/tmp/runtime"),
            Path::new("/tmp/agent.sock"),
            Path::new("/tmp/libkrunfw.dylib"),
            &HashMap::new(),
            &HashMap::new(),
            None,
            None,
            None,
            None,
        )
        .unwrap();
        launch
    }

    /// Re-expand a [`LaunchConfig`] into the historical `--flag value` token
    /// stream so the token-based assertions below keep working. Mirrors the
    /// former producer output field-for-field.
    fn flatten_launch(launch: &LaunchConfig) -> Vec<String> {
        fn pair(out: &mut Vec<String>, flag: &str, val: String) {
            out.push(flag.to_string());
            out.push(val);
        }
        fn path(p: &Path) -> String {
            p.to_string_lossy().into_owned()
        }

        let mut out: Vec<String> = Vec::new();
        pair(&mut out, "--db-path", path(&launch.db_path));
        pair(
            &mut out,
            "--db-connect-timeout-secs",
            launch.db_connect_timeout_secs.to_string(),
        );
        pair(&mut out, "--log-dir", path(&launch.log_dir));
        pair(&mut out, "--runtime-dir", path(&launch.runtime_dir));
        pair(&mut out, "--sandboxes-dir", path(&launch.sandboxes_dir));
        pair(&mut out, "--agent-sock", path(&launch.agent_sock));
        if let Some(s) = &launch.startup {
            out.push(format!("--startup-cmd={}", s.cmd));
            for a in &s.args {
                out.push(format!("--startup-arg={a}"));
            }
            for e in &s.env {
                out.push(format!("--startup-env={e}"));
            }
            if let Some(c) = &s.cwd {
                out.push(format!("--startup-cwd={c}"));
            }
            if let Some(u) = &s.user {
                out.push(format!("--startup-user={u}"));
            }
        }
        if let Some(d) = launch.lifecycle.max_duration_secs {
            pair(&mut out, "--max-duration", d.to_string());
        }
        if let Some(i) = launch.lifecycle.idle_timeout_secs {
            pair(&mut out, "--idle-timeout", i.to_string());
        }
        pair(&mut out, "--libkrunfw-path", path(&launch.libkrunfw_path));
        if launch.metrics.disabled {
            out.push("--disable-metrics-sample".to_string());
        } else {
            pair(
                &mut out,
                "--metrics-sample-interval-ms",
                launch.metrics.sample_interval_ms.to_string(),
            );
        }
        if let Some(slot) = &launch.metrics.slot {
            pair(&mut out, "--metrics-shm-name", slot.shm_name.clone());
            pair(&mut out, "--metrics-slot", slot.slot.to_string());
            pair(
                &mut out,
                "--metrics-generation",
                slot.generation.to_string(),
            );
        }
        if let Some(p) = &launch.rootfs.path {
            pair(&mut out, "--rootfs-path", path(p));
        }
        if let Some(d) = &launch.rootfs.disk {
            pair(&mut out, "--rootfs-disk", path(d));
        }
        if let Some(f) = &launch.rootfs.disk_format {
            pair(&mut out, "--rootfs-disk-format", f.clone());
        }
        if let Some(u) = &launch.rootfs.upper {
            pair(&mut out, "--rootfs-blk", path(u));
        }
        for m in &launch.mounts {
            pair(&mut out, "--mount", m.clone());
        }
        for m in &launch.file_mounts {
            pair(&mut out, "--file-mount", m.mount.clone());
        }
        for d in &launch.disks {
            pair(&mut out, "--disk", d.clone());
        }

        // Project typed bootstrap mount data into the former environment
        // spelling so long-standing rendering tests can keep checking the
        // exact mount semantics. This is a test-only view, not launch argv.
        fn mount_flags(flags: BootstrapMountFlags) -> Vec<&'static str> {
            let mut values = Vec::new();
            if flags.readonly {
                values.push("ro");
            }
            if flags.noexec {
                values.push("noexec");
            }
            if flags.nosuid {
                values.push("nosuid");
            }
            if flags.nodev {
                values.push("nodev");
            }
            values
        }
        fn with_options(mut base: String, options: Vec<String>) -> String {
            if !options.is_empty() {
                base.push(':');
                base.push_str(&options.join(","));
            }
            base
        }

        if let Some(BootstrapBlockRoot::DiskImage { device, fstype }) = &launch.bootstrap.block_root
        {
            let mut value = format!("kind=disk-image,device={device}");
            if let Some(fstype) = fstype {
                value.push_str(&format!(",fstype={fstype}"));
            }
            pair(&mut out, "--env", format!("MSB_BLOCK_ROOT={value}"));
        }
        if !launch.bootstrap.dir_mounts.is_empty() {
            let value = launch
                .bootstrap
                .dir_mounts
                .iter()
                .map(|mount| {
                    with_options(
                        format!("{}:{}", mount.tag, mount.guest_path),
                        mount_flags(mount.flags)
                            .into_iter()
                            .map(str::to_string)
                            .collect(),
                    )
                })
                .collect::<Vec<_>>()
                .join(";");
            pair(&mut out, "--env", format!("MSB_DIR_MOUNTS={value}"));
        }
        if !launch.bootstrap.file_mounts.is_empty() {
            let value = launch
                .bootstrap
                .file_mounts
                .iter()
                .map(|mount| {
                    with_options(
                        format!("{}:{}:{}", mount.tag, mount.filename, mount.guest_path),
                        mount_flags(mount.flags)
                            .into_iter()
                            .map(str::to_string)
                            .collect(),
                    )
                })
                .collect::<Vec<_>>()
                .join(";");
            pair(&mut out, "--env", format!("MSB_FILE_MOUNTS={value}"));
        }
        if !launch.bootstrap.disk_mounts.is_empty() {
            let value = launch
                .bootstrap
                .disk_mounts
                .iter()
                .map(|mount| {
                    let mut options = Vec::new();
                    if let Some(fstype) = &mount.fstype {
                        options.push(format!("fstype={fstype}"));
                    }
                    options.extend(mount_flags(mount.flags).into_iter().map(str::to_string));
                    with_options(format!("{}:{}", mount.id, mount.guest_path), options)
                })
                .collect::<Vec<_>>()
                .join(";");
            pair(&mut out, "--env", format!("MSB_DISK_MOUNTS={value}"));
        }
        if !launch.bootstrap.tmpfs_mounts.is_empty() {
            let value = launch
                .bootstrap
                .tmpfs_mounts
                .iter()
                .map(|mount| {
                    let mut options = Vec::new();
                    if let Some(size_mib) = mount.size_mib {
                        options.push(format!("size={size_mib}"));
                    }
                    if let Some(mode) = mount.mode {
                        options.push(format!("mode={mode:o}"));
                    }
                    options.extend(mount_flags(mount.flags).into_iter().map(str::to_string));
                    with_options(mount.path.clone(), options)
                })
                .collect::<Vec<_>>()
                .join(";");
            pair(&mut out, "--env", format!("MSB_TMPFS={value}"));
        }
        for variable in &launch.bootstrap.default_env {
            pair(
                &mut out,
                "--env",
                format!("{}={}", variable.key, variable.value),
            );
        }
        #[cfg(feature = "net")]
        if let Some(net) = &launch.network {
            pair(
                &mut out,
                "--network-config",
                serde_json::to_string(net.config()).unwrap(),
            );
            pair(&mut out, "--sandbox-slot", launch.sandbox_slot.to_string());
        }
        if let Some(cwd) = &launch.bootstrap.default_cwd {
            pair(&mut out, "--workdir", cwd.clone());
        }
        out
    }

    /// Render the full arg set (visible argv + the flattened config payload)
    /// as strings. Tests assert on the union since both feed `msb machine`.
    fn render_args(config: &SandboxConfig) -> Vec<String> {
        render_args_with_named_volumes(config, &HashMap::new())
    }

    fn render_args_with_named_volumes(
        config: &SandboxConfig,
        named_volumes: &HashMap<String, super::ResolvedNamedVolume>,
    ) -> Vec<String> {
        let local = test_local_backend();
        let (visible, launch) = machine_cli_args(
            &local,
            config,
            42,
            #[cfg(feature = "net")]
            test_network_slot(),
            #[cfg(feature = "net")]
            test_resolved_network(config),
            Path::new("/tmp/msb.db"),
            30,
            Path::new("/tmp/logs"),
            Path::new("/tmp/runtime"),
            Path::new("/tmp/agent.sock"),
            Path::new("/tmp/libkrunfw.dylib"),
            &HashMap::new(),
            named_volumes,
            None,
            None,
            None,
            None,
        )
        .unwrap();
        visible
            .into_iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .chain(flatten_launch(&launch))
            .collect()
    }

    fn named_disk(path: impl Into<PathBuf>) -> super::ResolvedNamedVolume {
        super::ResolvedNamedVolume {
            kind: VolumeKind::Disk,
            path: path.into(),
            format: Some(DiskImageFormat::Raw),
            fstype: Some("ext4".to_string()),
            quota_mib: None,
        }
    }

    fn named_directory(
        path: impl Into<PathBuf>,
        quota_mib: Option<u32>,
    ) -> super::ResolvedNamedVolume {
        super::ResolvedNamedVolume {
            kind: VolumeKind::Directory,
            path: path.into(),
            format: None,
            fstype: None,
            quota_mib,
        }
    }

    #[cfg(feature = "net")]
    #[tokio::test]
    async fn machine_cli_args_uses_the_supplied_network_slot() {
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .build()
            .await
            .unwrap();

        assert_eq!(render_launch(&config).sandbox_slot, 1);
    }

    /// Render only the `visible` argv (what shows up in `ps`).
    fn render_visible_args(config: &SandboxConfig) -> Vec<String> {
        let local = test_local_backend();
        let (visible, _piped) = machine_cli_args(
            &local,
            config,
            42,
            #[cfg(feature = "net")]
            test_network_slot(),
            #[cfg(feature = "net")]
            test_resolved_network(config),
            Path::new("/tmp/msb.db"),
            30,
            Path::new("/tmp/logs"),
            Path::new("/tmp/runtime"),
            Path::new("/tmp/agent.sock"),
            Path::new("/tmp/libkrunfw.dylib"),
            &HashMap::new(),
            &HashMap::new(),
            None,
            None,
            None,
            None,
        )
        .unwrap();
        visible
            .into_iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect()
    }

    fn render_args_with_file_mounts(
        config: &SandboxConfig,
        file_mounts: &HashMap<String, (String, String)>,
    ) -> Vec<String> {
        let local = test_local_backend();
        let (visible, launch) = machine_cli_args(
            &local,
            config,
            42,
            #[cfg(feature = "net")]
            test_network_slot(),
            #[cfg(feature = "net")]
            test_resolved_network(config),
            Path::new("/tmp/msb.db"),
            30,
            Path::new("/tmp/logs"),
            Path::new("/tmp/runtime"),
            Path::new("/tmp/agent.sock"),
            Path::new("/tmp/libkrunfw.dylib"),
            file_mounts,
            &HashMap::new(),
            None,
            None,
            None,
            None,
        )
        .unwrap();
        visible
            .into_iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .chain(flatten_launch(&launch))
            .collect()
    }

    #[tokio::test]
    async fn test_machine_cli_args_include_selected_log_level() {
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .log_level(LogLevel::Debug)
            .build()
            .await
            .unwrap();

        let args = render_args(&config);

        assert!(args.iter().any(|arg| arg == "--debug"));
    }

    #[tokio::test]
    async fn test_machine_cli_args_are_silent_by_default() {
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .build()
            .await
            .unwrap();

        let args = render_args(&config);

        assert!(!args.iter().any(|arg| {
            matches!(
                arg.as_str(),
                "--error" | "--warn" | "--info" | "--debug" | "--trace"
            )
        }));
    }

    #[tokio::test]
    async fn test_machine_cli_args_include_agent_sock_path() {
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .build()
            .await
            .unwrap();

        let rendered = render_args(&config);

        assert!(
            rendered
                .windows(2)
                .any(|pair| pair == ["--agent-sock", "/tmp/agent.sock"])
        );
    }

    #[tokio::test]
    async fn test_machine_cli_args_include_startup_fd_when_supplied() {
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .build()
            .await
            .unwrap();

        let local = test_local_backend();
        let (visible, _piped) = machine_cli_args(
            &local,
            &config,
            42,
            #[cfg(feature = "net")]
            test_network_slot(),
            #[cfg(feature = "net")]
            test_resolved_network(&config),
            Path::new("/tmp/msb.db"),
            30,
            Path::new("/tmp/logs"),
            Path::new("/tmp/runtime"),
            Path::new("/tmp/agent.sock"),
            Path::new("/tmp/libkrunfw.dylib"),
            &HashMap::new(),
            &HashMap::new(),
            None,
            None,
            Some(microsandbox_runtime::vm::STARTUP_FD),
            None,
        )
        .unwrap();

        // The startup fd is an operator-visible label, so it stays on argv.
        assert!(visible.windows(2).any(|pair| pair
            == [
                OsString::from("--startup-fd"),
                OsString::from(microsandbox_runtime::vm::STARTUP_FD.to_string()),
            ]));
    }

    #[tokio::test]
    async fn test_machine_cli_args_include_detached_startup_command() {
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .entrypoint(["/entrypoint"])
            .env("APP_ENV", "test")
            .workdir("/workspace")
            .user("nobody")
            .background_command(["/bin/sh", "-lc", "echo detached"])
            .build()
            .await
            .unwrap();

        let rendered = render_args(&config);

        assert!(rendered.contains(&"--startup-cmd=/entrypoint".to_string()));
        assert!(rendered.contains(&"--startup-arg=/bin/sh".to_string()));
        assert!(rendered.contains(&"--startup-arg=-lc".to_string()));
        assert!(rendered.contains(&"--startup-arg=echo detached".to_string()));
        assert!(rendered.contains(&"--startup-env=APP_ENV=test".to_string()));
        assert!(rendered.contains(&"--startup-cwd=/workspace".to_string()));
        assert!(rendered.contains(&"--startup-user=nobody".to_string()));
    }

    #[tokio::test]
    async fn test_machine_cli_args_include_detached_image_default_command() {
        let mut config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .entrypoint(["/entrypoint"])
            .build()
            .await
            .unwrap();
        config.spec.runtime.cmd = Some(vec!["bash".to_string()]);
        let mut patch = SandboxConfigPatch::new();
        patch.set_background_command(Vec::new());
        patch.apply_to(&mut config);

        let rendered = render_args(&config);

        assert!(rendered.contains(&"--startup-cmd=/entrypoint".to_string()));
        assert!(rendered.contains(&"--startup-arg=bash".to_string()));
    }

    #[tokio::test]
    async fn test_machine_cli_args_include_startup_pipe_when_supplied() {
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .build()
            .await
            .unwrap();
        let local = test_local_backend();
        let (visible, _launch) = machine_cli_args(
            &local,
            &config,
            42,
            #[cfg(feature = "net")]
            test_network_slot(),
            #[cfg(feature = "net")]
            test_resolved_network(&config),
            Path::new("/tmp/msb.db"),
            30,
            Path::new("/tmp/logs"),
            Path::new("/tmp/runtime"),
            Path::new("/tmp/agent.sock"),
            Path::new("/tmp/libkrunfw.dylib"),
            &HashMap::new(),
            &HashMap::new(),
            None,
            None,
            None,
            Some(OsStr::new(r"\\.\pipe\msb-startup-test")),
        )
        .unwrap();

        assert!(visible.windows(2).any(|pair| pair
            == [
                OsString::from("--startup-pipe"),
                OsString::from(r"\\.\pipe\msb-startup-test"),
            ]));
    }

    #[tokio::test]
    async fn test_machine_cli_args_skip_startup_exec_when_init_owns_argv() {
        let mut config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .workdir("/opt/hermes")
            .background_command(["gateway", "run"])
            .build()
            .await
            .unwrap();
        config.spec.init = Some(HandoffInit {
            cmd: "/init".to_string(),
            args: vec![
                "/opt/hermes/docker/main-wrapper.sh".to_string(),
                "gateway".to_string(),
                "run".to_string(),
            ],
            env: Vec::new(),
        });
        config.clear_launch_intent();

        let launch = render_launch(&config);
        let handoff = launch.bootstrap.handoff_init.expect("handoff bootstrap");

        assert_eq!(handoff.cmd, "/init");
        assert_eq!(
            handoff.args,
            vec![
                "/opt/hermes/docker/main-wrapper.sh".to_string(),
                "gateway".to_string(),
                "run".to_string(),
            ]
        );
        assert_eq!(handoff.cwd.as_deref(), Some("/opt/hermes"));
        assert!(launch.startup.is_none());
    }

    #[tokio::test]
    async fn test_sandbox_bootstrap_includes_rlimits() {
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .rlimit(RlimitResource::Nofile, 65_535)
            .build()
            .await
            .unwrap();

        let launch = render_launch(&config);

        assert_eq!(
            launch.bootstrap.rlimits,
            vec![ExecRlimit {
                resource: "nofile".to_string(),
                soft: 65_535,
                hard: 65_535,
            }]
        );
    }

    #[tokio::test]
    async fn test_visible_args_keep_labels_and_omit_bulk() {
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .env("TOKEN", "secret")
            .build()
            .await
            .unwrap();

        let visible = render_visible_args(&config);
        let all = render_args(&config);

        // Operator-readable labels stay on argv.
        assert_eq!(visible.first().map(String::as_str), Some("machine"));
        assert!(visible.windows(2).any(|p| p == ["--name", "test"]));
        assert!(visible.iter().any(|a| a == "--vcpus"));
        assert!(visible.iter().any(|a| a == "--memory-mib"));

        // Bulk / secret-bearing flags never appear on argv...
        for flag in ["--env", "--db-path", "--log-dir", "--agent-sock"] {
            assert!(
                !visible.iter().any(|a| a == flag),
                "visible argv unexpectedly contains {flag}"
            );
        }
        assert!(!visible.iter().any(|a| a.contains("TOKEN=secret")));

        // ...but are present in the full (piped) arg set.
        assert!(all.iter().any(|a| a == "--db-path"));
        assert!(all.iter().any(|a| a.contains("TOKEN=secret")));
    }

    #[tokio::test]
    async fn test_bootstrap_preserves_quoted_environment_without_visible_argv_exposure() {
        let value = "{\"message\":\"hello\",\"unicode\":\"lambda λ\"}\nnext\tline=a=b";
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .env("APP_CONFIG", value)
            .build()
            .await
            .unwrap();

        let launch = render_launch(&config);
        let visible = render_visible_args(&config);

        assert_eq!(
            launch.bootstrap.default_env,
            vec![BootstrapEnvVar {
                key: "APP_CONFIG".to_string(),
                value: value.to_string(),
            }]
        );
        assert!(
            visible
                .iter()
                .all(|arg| !arg.contains("APP_CONFIG") && !arg.contains(value)),
            "guest environment leaked into visible argv: {visible:?}"
        );
    }

    #[tokio::test]
    async fn test_sandbox_bootstrap_preserves_multiple_rlimits() {
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .rlimit_range(RlimitResource::Nofile, 4096, 65_535)
            .rlimit(RlimitResource::Nproc, 1024)
            .build()
            .await
            .unwrap();

        let launch = render_launch(&config);

        assert_eq!(launch.bootstrap.rlimits.len(), 2);
        assert_eq!(launch.bootstrap.rlimits[0].resource, "nofile");
        assert_eq!(launch.bootstrap.rlimits[0].soft, 4096);
        assert_eq!(launch.bootstrap.rlimits[0].hard, 65_535);
        assert_eq!(launch.bootstrap.rlimits[1].resource, "nproc");
        assert_eq!(launch.bootstrap.rlimits[1].soft, 1024);
        assert_eq!(launch.bootstrap.rlimits[1].hard, 1024);
    }

    #[tokio::test]
    async fn test_machine_cli_args_emit_metrics_interval_flag() {
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .metrics_sample_interval(std::time::Duration::from_millis(1000))
            .build()
            .await
            .unwrap();

        let rendered = render_args(&config);

        assert!(
            rendered
                .windows(2)
                .any(|pair| pair == ["--metrics-sample-interval-ms", "1000"]),
            "expected metrics interval flag in {rendered:?}"
        );
    }

    #[tokio::test]
    async fn test_machine_cli_args_include_custom_metrics_sample_interval() {
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .metrics_sample_interval(std::time::Duration::from_millis(2500))
            .build()
            .await
            .unwrap();

        let rendered = render_args(&config);

        assert!(
            rendered
                .windows(2)
                .any(|pair| pair == ["--metrics-sample-interval-ms", "2500"]),
            "expected custom metrics interval flag in {rendered:?}"
        );
    }

    #[tokio::test]
    async fn test_machine_cli_args_disabled_metrics_emit_disable_flag() {
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .metrics_sample_interval(std::time::Duration::ZERO)
            .build()
            .await
            .unwrap();

        let rendered = render_args(&config);

        assert!(
            rendered.iter().any(|arg| arg == "--disable-metrics-sample"),
            "expected `--disable-metrics-sample` flag; got {rendered:?}"
        );
        assert!(
            !rendered
                .iter()
                .any(|arg| arg == "--metrics-sample-interval-ms"),
            "should not also emit interval flag; got {rendered:?}"
        );
    }

    #[tokio::test]
    async fn test_machine_cli_args_disable_overrides_positive_interval() {
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .metrics_sample_interval(std::time::Duration::from_millis(2500))
            .disable_metrics_sample()
            .build()
            .await
            .unwrap();

        let rendered = render_args(&config);

        assert!(
            rendered.iter().any(|arg| arg == "--disable-metrics-sample"),
            "expected disable flag to win over positive interval; got {rendered:?}"
        );
        assert!(
            !rendered
                .iter()
                .any(|arg| arg == "--metrics-sample-interval-ms"),
            "should not emit interval flag when disable is set; got {rendered:?}"
        );
    }

    #[tokio::test]
    async fn test_machine_cli_args_include_db_connect_timeout() {
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .build()
            .await
            .unwrap();

        let rendered = render_args(&config);

        assert!(
            rendered
                .windows(2)
                .any(|pair| pair == ["--db-connect-timeout-secs", "30"])
        );
    }

    #[tokio::test]
    async fn test_machine_cli_args_use_passthrough_for_bind_rootfs() {
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .build()
            .await
            .unwrap();

        let rendered = render_args(&config);
        assert!(rendered.contains(&"--rootfs-path".to_string()));
        assert!(rendered.contains(&"/tmp/rootfs".to_string()));
        assert!(!rendered.contains(&"--rootfs-lower".to_string()));
        assert!(!rendered.contains(&"--rootfs-upper".to_string()));
        assert!(!rendered.contains(&"--rootfs-staging".to_string()));
    }

    #[tokio::test]
    async fn test_machine_cli_args_oci_without_manifest_digest_emits_no_block_root() {
        let config = SandboxBuilder::new("test")
            .image("alpine")
            .build()
            .await
            .unwrap();
        assert!(matches!(config.spec.image, RootfsSource::Oci(_)));

        let rendered = render_args(&config);
        // Without a manifest_digest set, no block root args should be emitted.
        assert!(!rendered.contains(&"--rootfs-blk".to_string()));
        assert!(!rendered.contains(&"--rootfs-disk".to_string()));
        assert!(!rendered.iter().any(|a| a.starts_with("MSB_BLOCK_ROOT=")));
    }

    #[test]
    fn test_machine_cli_args_preserve_checkpoint_root_chain_and_restore_source() {
        let mut config = SandboxConfig::default();
        config.spec.name = "restored".into();
        config.spec.image = RootfsSource::oci("alpine");
        config.manifest_digest =
            Some("sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into());
        config.snapshot_upper_layers = vec![
            RootfsUpperLayerConfig {
                path: PathBuf::from("/tmp/upper.ext4"),
                format: "raw".into(),
            },
            RootfsUpperLayerConfig {
                path: PathBuf::from("/tmp/upper-active.qcow2"),
                format: "qcow2".into(),
            },
        ];
        config.checkpoint_restore = Some(CheckpointRestoreConfig {
            memory_descriptor: false,
            network_gateway_mac: None,
            external_mount_policy: Default::default(),
            external_mounts: Vec::new(),
            unavailable_disks: Default::default(),
            local_branch: false,
            forked: false,
            closure: PathBuf::from("/tmp/checkpoint"),
            checkpoint_root:
                "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            checkpoint_id: "checkpoint_test".into(),
        });

        let launch = render_launch(&config);

        assert!(launch.rootfs.upper.is_none());
        assert_eq!(
            launch.execution,
            microsandbox_runtime::launch::ExecutionIntent::Restore
        );
        assert!(render_args(&config).contains(&"--restore".to_string()));
        assert_eq!(launch.rootfs.upper_layers.len(), 2);
        assert_eq!(launch.rootfs.upper_layers[0].format, "raw");
        assert_eq!(launch.rootfs.upper_layers[1].format, "qcow2");
        assert_eq!(
            launch
                .checkpoint_restore
                .as_ref()
                .map(|restore| restore.checkpoint_id.as_str()),
            Some("checkpoint_test")
        );
    }

    #[test]
    fn test_machine_cli_args_preserve_flat_checkpoint_root_chain() {
        let mut config = SandboxConfig::default();
        config.spec.name = "restored-flat".into();
        config.spec.image = RootfsSource::Oci(OciRootfsSource {
            reference: "alpine".into(),
            root_disk: Some(microsandbox_types::RootDisk::Flat {
                size_mib: None,
                fstype: Some("ext4".into()),
                clone: microsandbox_types::FlatClone::Auto,
            }),
        });
        config.manifest_digest =
            Some("sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into());
        config.snapshot_upper_layers = vec![
            RootfsUpperLayerConfig {
                path: PathBuf::from("/tmp/rootfs.raw"),
                format: "raw".into(),
            },
            RootfsUpperLayerConfig {
                path: PathBuf::from("/tmp/root-active.qcow2"),
                format: "qcow2".into(),
            },
        ];

        let launch = render_launch(&config);

        assert!(launch.rootfs.disk.is_none());
        assert_eq!(launch.rootfs.disk_layers.len(), 2);
        assert_eq!(launch.rootfs.disk_layers[0].format, "raw");
        assert_eq!(launch.rootfs.disk_layers[1].format, "qcow2");
        assert!(launch.rootfs.disk_runtime_owned);
        assert_eq!(
            launch.bootstrap.block_root,
            Some(BootstrapBlockRoot::DiskImage {
                device: "/dev/vda".into(),
                fstype: Some("ext4".into()),
            })
        );
    }

    #[tokio::test]
    async fn test_checkpoint_root_chain_skips_ordinary_upper_growth() {
        let temp = tempdir().unwrap();
        let upper = temp.path().join("upper.ext4");
        std::fs::File::create(&upper)
            .unwrap()
            .set_len(512 * 1024)
            .unwrap();

        let mut config = SandboxConfig::default();
        config.spec.image = RootfsSource::Oci(OciRootfsSource {
            reference: "alpine".into(),
            root_disk: Some(microsandbox_types::RootDisk::managed(4096)),
        });
        config.snapshot_upper_layers = vec![
            RootfsUpperLayerConfig {
                path: upper.clone(),
                format: "raw".into(),
            },
            RootfsUpperLayerConfig {
                path: temp.path().join("upper-active.qcow2"),
                format: "qcow2".into(),
            },
        ];

        super::prepare_oci_upper(
            &config,
            &crate::context::local::creation::CreationStorage::for_test(temp.path()),
        )
        .await
        .unwrap();

        assert_eq!(std::fs::metadata(upper).unwrap().len(), 512 * 1024);
    }

    #[tokio::test]
    async fn test_invalid_checkpoint_chain_cannot_mutate_the_sealed_base_during_deferred_grow() {
        let temp = tempdir().unwrap();
        let runtime = temp.path().join("runtime");
        std::fs::create_dir(&runtime).unwrap();
        let base = temp.path().join("rootfs.raw");
        let head = temp.path().join("root-active.qcow2");
        std::fs::write(&base, vec![0; 4096]).unwrap();
        // Valid checkpoint chains support growth; a corrupt head must fail before any write.
        std::fs::write(&head, b"qcow").unwrap();
        let head_before = std::fs::read(&head).unwrap();
        let state = serde_json::json!({
            "schema": "microsandbox.runtime-root-disk/1",
            "volume_id": "vol_00000000000000000000000000000000",
            "device_id": "vda",
            "layout": "flat-root",
            "published_generation": 1,
            "layers": [
                {
                    "layer_id": "layer_00000000000000000000000000000001",
                    "path": base,
                    "format": "raw",
                    "integrity_root": microsandbox_image::checkpoint::sparse_file_integrity(&base).unwrap().root
                },
                {
                    "layer_id": "layer_00000000000000000000000000000002",
                    "path": head,
                    "format": "qcow2",
                    "integrity_root": null
                }
            ]
        });
        std::fs::write(
            runtime.parent().unwrap().join("root-disk.json"),
            serde_json::to_vec(&state).unwrap(),
        )
        .unwrap();

        let mut config = SandboxConfig::default();
        config.spec.image = RootfsSource::Oci(OciRootfsSource {
            reference: "alpine".into(),
            root_disk: Some(microsandbox_types::RootDisk::Flat {
                size_mib: Some(8192),
                fstype: Some("ext4".into()),
                clone: microsandbox_types::FlatClone::Auto,
            }),
        });

        let error = super::prepare_oci_upper(
            &config,
            &crate::context::local::creation::CreationStorage::for_test(temp.path()),
        )
        .await
        .unwrap_err();
        let expected = microsandbox_image::checkpoint::layer_capacities(vec![
            microsandbox_image::checkpoint::CompactLayer {
                path: head.clone(),
                qcow2: true,
            },
        ])
        .unwrap_err();
        assert!(error.to_string().contains(&expected.to_string()));
        assert_eq!(std::fs::read(&base).unwrap(), vec![0; 4096]);
        assert_eq!(std::fs::read(&head).unwrap(), head_before);
        assert_eq!(
            std::fs::read(runtime.parent().unwrap().join("root-disk.json")).unwrap(),
            serde_json::to_vec(&state).unwrap()
        );
    }

    #[tokio::test]
    async fn test_machine_cli_args_flat_oci_attaches_one_raw_root_disk() {
        let config = SandboxBuilder::new("test")
            .image("alpine")
            .root_disk_with(|disk| disk.flat().size(8192u32))
            .build()
            .await
            .unwrap();

        let rendered = render_args(&config);
        assert!(rendered.contains(&"--rootfs-disk".to_string()));
        // Compare path components, including native Windows separators.
        let root_tail = Path::new("test").join("rootfs.raw");
        assert!(
            rendered
                .iter()
                .any(|arg| Path::new(arg).ends_with(&root_tail))
        );
        assert!(rendered.contains(&"--rootfs-disk-format".to_string()));
        assert!(rendered.contains(&"raw".to_string()));
        assert!(
            rendered.contains(
                &"MSB_BLOCK_ROOT=kind=disk-image,device=/dev/vda,fstype=ext4".to_string()
            )
        );
        assert!(!rendered.contains(&"--rootfs-upper".to_string()));
        assert!(!rendered.contains(&"--rootfs-lower".to_string()));
    }

    #[tokio::test]
    async fn test_machine_cli_args_inject_tmpfs_env_var() {
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .volume("/tmp", |m| m.tmpfs().size(256u32))
            .volume("/var/tmp", |m| m.tmpfs())
            .build()
            .await
            .unwrap();

        let rendered = render_args(&config);

        assert!(rendered.contains(&"MSB_TMPFS=/tmp:size=256;/var/tmp".to_string()));
    }

    #[tokio::test]
    async fn test_machine_cli_args_tmpfs_readonly_appends_ro() {
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .volume("/seed", |m| m.tmpfs().size(64u32).readonly())
            .build()
            .await
            .unwrap();

        let rendered = render_args(&config);

        assert!(rendered.contains(&"MSB_TMPFS=/seed:size=64,ro".to_string()));
    }

    #[tokio::test]
    async fn test_machine_cli_args_apply_default_oci_tmpfs() {
        let mut config = SandboxConfig {
            spec: microsandbox_types::SandboxSpec {
                name: "test".into(),
                image: RootfsSource::Oci(OciRootfsSource {
                    reference: "alpine".into(),
                    root_disk: Some(crate::sandbox::RootDisk::tmpfs(512)),
                }),
                resources: microsandbox_types::SandboxResources {
                    memory_mib: 1024,
                    ..Default::default()
                },
                ..Default::default()
            },
            manifest_digest: Some(
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            ),
            ..Default::default()
        };
        config.apply_runtime_defaults();

        let rendered = render_args(&config);

        assert!(rendered.contains(&"MSB_TMPFS=/tmp:size=256".to_string()));
    }

    #[tokio::test]
    async fn test_machine_cli_args_omit_tmpfs_env_var_when_no_tmpfs() {
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .build()
            .await
            .unwrap();

        let rendered = render_args(&config);

        assert!(!rendered.iter().any(|a| a.starts_with("MSB_TMPFS=")));
    }

    #[tokio::test]
    async fn test_machine_cli_args_disk_image_with_fstype() {
        let config = SandboxBuilder::new("test")
            .image_with(|i| i.disk("/tmp/ubuntu.qcow2").fstype("ext4"))
            .build()
            .await
            .unwrap();

        assert!(matches!(config.spec.image, RootfsSource::DiskImage { .. }));

        let rendered = render_args(&config);

        assert!(rendered.contains(&"--rootfs-disk".to_string()));
        assert!(rendered.contains(&"/tmp/ubuntu.qcow2".to_string()));
        assert!(rendered.contains(&"--rootfs-disk-format".to_string()));
        assert!(rendered.contains(&"qcow2".to_string()));
        assert!(
            rendered.contains(
                &"MSB_BLOCK_ROOT=kind=disk-image,device=/dev/vda,fstype=ext4".to_string()
            )
        );

        // Should not contain bind or overlay args.
        assert!(!rendered.contains(&"--rootfs-path".to_string()));
        assert!(!rendered.contains(&"--rootfs-lower".to_string()));
        assert!(!rendered.contains(&"--rootfs-upper".to_string()));
        assert!(!rendered.contains(&"--rootfs-staging".to_string()));
    }

    #[tokio::test]
    async fn test_machine_cli_args_disk_image_without_fstype() {
        let config = SandboxBuilder::new("test")
            .image_with(|i| i.disk("/tmp/alpine.raw"))
            .build()
            .await
            .unwrap();

        assert!(matches!(config.spec.image, RootfsSource::DiskImage { .. }));

        let rendered = render_args(&config);

        assert!(rendered.contains(&"--rootfs-disk".to_string()));
        assert!(rendered.contains(&"/tmp/alpine.raw".to_string()));
        assert!(rendered.contains(&"--rootfs-disk-format".to_string()));
        assert!(rendered.contains(&"raw".to_string()));
        assert!(rendered.contains(&"MSB_BLOCK_ROOT=kind=disk-image,device=/dev/vda".to_string()));

        // Should not contain bind or overlay args.
        assert!(!rendered.contains(&"--rootfs-path".to_string()));
        assert!(!rendered.contains(&"--rootfs-lower".to_string()));
    }

    #[tokio::test]
    async fn test_machine_cli_args_file_mount_generates_correct_args() {
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .volume("/guest/config.txt", |m| {
                m.bind("/host/config.txt").readonly().noexec()
            })
            .build()
            .await
            .unwrap();

        let mut file_mounts = HashMap::new();
        file_mounts.insert(
            "/guest/config.txt".to_string(),
            ("config.txt".to_string(), "fm_aabbccdd".to_string()),
        );

        let rendered = render_args_with_file_mounts(&config, &file_mounts);

        assert!(rendered.windows(2).any(|pair| pair[0] == "--file-mount"
            && pair[1]
                == format!(
                    "fm_aabbccdd:/host/config.txt:ro,noexec,quota={}",
                    crate::sandbox::config::DEFAULT_BIND_QUOTA_MIB
                )));
        // MSB_FILE_MOUNTS should contain the spec.
        assert!(rendered.contains(
            &"MSB_FILE_MOUNTS=fm_aabbccdd:config.txt:/guest/config.txt:ro,noexec".to_string()
        ));
        // MSB_DIR_MOUNTS should NOT contain the file mount.
        assert!(!rendered.iter().any(|a| a.starts_with("MSB_DIR_MOUNTS=")));
    }

    #[tokio::test]
    async fn test_machine_cli_args_mixed_file_and_dir_mounts() {
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .volume("/data", |m| m.bind("/host/data"))
            .volume("/guest/file.txt", |m| m.bind("/host/file.txt"))
            .build()
            .await
            .unwrap();

        let mut file_mounts = HashMap::new();
        file_mounts.insert(
            "/guest/file.txt".to_string(),
            ("file.txt".to_string(), "fm_11223344".to_string()),
        );

        let rendered = render_args_with_file_mounts(&config, &file_mounts);

        // Directory mount in MSB_DIR_MOUNTS.
        let data_tag = super::guest_mount_tag("/data");
        assert!(rendered.contains(&format!("MSB_DIR_MOUNTS={data_tag}:/data")));
        // File mount in MSB_FILE_MOUNTS.
        assert!(
            rendered.contains(&"MSB_FILE_MOUNTS=fm_11223344:file.txt:/guest/file.txt".to_string())
        );
    }

    #[tokio::test]
    async fn test_machine_cli_args_bind_mount_gets_default_quota() {
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .volume("/data", |m| m.bind("/host/data"))
            .build()
            .await
            .unwrap();

        let rendered = render_args(&config);
        let data_tag = super::guest_mount_tag("/data");
        let expected = format!(
            "{data_tag}:/host/data:quota={}",
            crate::sandbox::config::DEFAULT_BIND_QUOTA_MIB
        );
        assert!(
            rendered
                .windows(2)
                .any(|pair| pair[0] == "--mount" && pair[1] == expected),
            "missing default-quota --mount arg in {rendered:?}"
        );
    }

    #[tokio::test]
    async fn test_machine_cli_args_file_mount_quota_override() {
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .volume("/guest/file.txt", |m| m.bind("/host/file.txt").quota(32u32))
            .build()
            .await
            .unwrap();

        let mut file_mounts = HashMap::new();
        file_mounts.insert(
            "/guest/file.txt".to_string(),
            ("file.txt".to_string(), "fm_11223344".to_string()),
        );
        let rendered = render_args_with_file_mounts(&config, &file_mounts);

        assert!(
            rendered.windows(2).any(|pair| pair[0] == "--file-mount"
                && pair[1] == "fm_11223344:/host/file.txt:quota=32")
        );
    }

    #[tokio::test]
    async fn test_machine_cli_args_bind_mount_protected_by_default() {
        // No opt-out: the rendered mount spec must NOT carry the token, so the
        // runtime applies the protective no-follow default.
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .volume("/data", |m| m.bind("/host/data"))
            .build()
            .await
            .unwrap();
        let rendered = render_args(&config);
        let data_tag = super::guest_mount_tag("/data");
        let arg = rendered
            .windows(2)
            .find(|p| p[0] == "--mount" && p[1].starts_with(&format!("{data_tag}:/host/data")))
            .map(|p| p[1].clone())
            .unwrap_or_default();
        assert!(
            !arg.contains("follow-root-symlinks"),
            "protected mount must omit the opt-out token, got {arg:?}"
        );
    }

    #[tokio::test]
    async fn test_machine_cli_args_bind_mount_follow_root_symlinks_opt_out() {
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .volume("/data", |m| m.bind("/host/data").follow_root_symlinks(true))
            .build()
            .await
            .unwrap();
        let rendered = render_args(&config);
        let data_tag = super::guest_mount_tag("/data");
        let arg = rendered
            .windows(2)
            .find(|p| p[0] == "--mount" && p[1].starts_with(&format!("{data_tag}:/host/data")))
            .map(|p| p[1].clone())
            .unwrap_or_default();
        assert!(
            arg.contains("follow-root-symlinks"),
            "opt-out mount must carry the token, got {arg:?}"
        );
    }

    #[tokio::test]
    async fn test_machine_cli_args_bind_mount_owner_host_only() {
        // An explicit owner is a host-side virtiofs presentation policy: it must
        // ride the `--mount` arg the VMM parses, and must NOT leak into the guest
        // `MSB_DIR_MOUNTS` spec (where agentd rejects `uid`/`gid` as unknown).
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .volume("/data", |m| m.bind("/host/data").owner(1000, 1000))
            .build()
            .await
            .unwrap();
        let rendered = render_args(&config);
        let data_tag = super::guest_mount_tag("/data");

        let mount_arg = rendered
            .windows(2)
            .find(|p| p[0] == "--mount" && p[1].starts_with(&format!("{data_tag}:/host/data")))
            .map(|p| p[1].clone())
            .unwrap_or_default();
        assert!(
            mount_arg.contains("uid=1000") && mount_arg.contains("gid=1000"),
            "host --mount arg must carry the owner, got {mount_arg:?}"
        );

        let dir_mounts = rendered
            .iter()
            .find(|a| a.starts_with("MSB_DIR_MOUNTS="))
            .cloned()
            .unwrap_or_default();
        assert!(
            !dir_mounts.contains("uid=") && !dir_mounts.contains("gid="),
            "guest MSB_DIR_MOUNTS must not carry uid/gid, got {dir_mounts:?}"
        );
    }

    #[tokio::test]
    async fn test_machine_cli_args_bind_mount_quota_override() {
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .volume("/data", |m| m.bind("/host/data").quota(2048u32))
            .build()
            .await
            .unwrap();

        let rendered = render_args(&config);
        let data_tag = super::guest_mount_tag("/data");
        let expected = format!("{data_tag}:/host/data:quota=2048");
        assert!(
            rendered
                .windows(2)
                .any(|pair| pair[0] == "--mount" && pair[1] == expected),
            "missing override-quota --mount arg in {rendered:?}"
        );
    }

    #[tokio::test]
    #[cfg(windows)]
    async fn test_machine_cli_args_windows_drive_bind_mount_preserves_drive_colon() {
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .volume("/data", |m| {
                m.bind(r"C:\Users\Stephen\data")
                    .readonly()
                    .stat_virtualization(StatVirtualization::Relaxed)
                    .host_permissions(HostPermissions::Mirror)
            })
            .build()
            .await
            .unwrap();

        let rendered = render_args(&config);
        let data_tag = super::guest_mount_tag("/data");
        let expected = format!(
            r"{data_tag}:C:\Users\Stephen\data:ro,stat-virt=relaxed,host-perms=mirror,quota={}",
            crate::sandbox::config::DEFAULT_BIND_QUOTA_MIB
        );

        assert!(
            rendered
                .windows(2)
                .any(|pair| pair[0] == "--mount" && pair[1] == expected),
            "missing Windows drive bind --mount arg in {rendered:?}"
        );
        assert!(rendered.contains(&format!("MSB_DIR_MOUNTS={data_tag}:/data:ro")));
    }

    #[tokio::test]
    #[cfg(windows)]
    async fn test_machine_cli_args_windows_drive_file_mount_preserves_drive_colon() {
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .volume("/guest/config.txt", |m| {
                m.bind(r"C:\Users\Stephen\config.txt").readonly()
            })
            .build()
            .await
            .unwrap();

        let mut file_mounts = HashMap::new();
        file_mounts.insert(
            "/guest/config.txt".to_string(),
            ("config.txt".to_string(), "fm_deadbeef".to_string()),
        );

        let rendered = render_args_with_file_mounts(&config, &file_mounts);

        assert!(rendered.windows(2).any(|pair| pair[0] == "--file-mount"
            && pair[1]
                == format!(
                    r"fm_deadbeef:C:\Users\Stephen\config.txt:ro,quota={}",
                    crate::sandbox::config::DEFAULT_BIND_QUOTA_MIB
                )));
        assert!(
            rendered.contains(
                &"MSB_FILE_MOUNTS=fm_deadbeef:config.txt:/guest/config.txt:ro".to_string()
            )
        );
    }

    #[tokio::test]
    async fn test_machine_cli_args_named_disk_volume() {
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .volume("/var/lib/docker", |m| {
                m.named_with("docker-data", |v| v.disk().size(2048u32).ensure_exists())
            })
            .build()
            .await
            .unwrap();

        let mut named_volumes = HashMap::new();
        let raw_path = PathBuf::from("/tmp/docker-data/disk.raw");
        named_volumes.insert("docker-data".to_string(), named_disk(&raw_path));

        let rendered = render_args_with_named_volumes(&config, &named_volumes);
        let tag = super::guest_mount_tag("/var/lib/docker");

        assert!(rendered.windows(2).any(|pair| pair[0] == "--disk"
            && pair[1] == format!("{tag}:{}:raw:snapshot-owned", raw_path.display())));
        assert!(rendered.contains(&format!(
            "MSB_DISK_MOUNTS={tag}:/var/lib/docker:fstype=ext4"
        )));
        assert!(
            !rendered
                .iter()
                .any(|arg| arg.starts_with("MSB_DIR_MOUNTS=") && arg.contains("/var/lib/docker")),
            "named disk volume must not be routed through virtiofs: {rendered:?}"
        );
    }

    #[tokio::test]
    async fn test_machine_cli_args_named_directory_volume() {
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .volume("/data", |m| {
                m.named_with("mydir", |v| v.quota(512u32).ensure_exists())
            })
            .build()
            .await
            .unwrap();

        let mut named_volumes = HashMap::new();
        named_volumes.insert(
            "mydir".to_string(),
            named_directory("/tmp/mydir", Some(512)),
        );

        let rendered = render_args_with_named_volumes(&config, &named_volumes);
        let tag = super::guest_mount_tag("/data");

        assert!(
            rendered.windows(2).any(
                |pair| pair[0] == "--mount" && pair[1] == format!("{tag}:/tmp/mydir:quota=512")
            )
        );
        assert!(rendered.contains(&format!("MSB_DIR_MOUNTS={tag}:/data")));
        assert!(
            !rendered.windows(2).any(|pair| pair[0] == "--disk"),
            "named directory volume must not emit --disk: {rendered:?}"
        );
        assert!(
            !rendered
                .iter()
                .any(|arg| arg.starts_with("MSB_DISK_MOUNTS=")),
            "named directory volume must not emit disk mount metadata: {rendered:?}"
        );
    }

    #[tokio::test]
    async fn test_resolve_named_volumes_recovers_disk_metadata_from_store() {
        let temp = tempdir().unwrap();
        let local = LocalContext::builder()
            .config_path(temp.path().join("config.json"))
            .managed_config_path(temp.path().join("managed.json"))
            .home(temp.path())
            .build()
            .unwrap();
        let pools = local.db().await.unwrap();
        volume_entity::ActiveModel {
            name: Set("mydata".to_string()),
            kind: Set(VolumeKind::Disk.as_str().to_string()),
            disk_format: Set(Some("raw".to_string())),
            disk_fstype: Set(Some("ext4".to_string())),
            created_at: Set(Some(chrono::Utc::now().naive_utc())),
            updated_at: Set(Some(chrono::Utc::now().naive_utc())),
            ..Default::default()
        }
        .insert(pools.write())
        .await
        .unwrap();

        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .volume("/data", |m| m.named("mydata"))
            .build()
            .await
            .unwrap();

        let resolved = local.resolve_named_volumes(&config).await.unwrap();
        let volume = resolved.get("mydata").expect("volume should resolve");
        assert_eq!(volume.kind, VolumeKind::Disk);
        assert_eq!(volume.format, Some(DiskImageFormat::Raw));
        assert_eq!(volume.fstype.as_deref(), Some("ext4"));
        assert_eq!(volume.path, local.volume_path("mydata").join("disk.raw"));

        let rendered = render_args_with_named_volumes(&config, &resolved);
        let tag = super::guest_mount_tag("/data");
        assert!(rendered.windows(2).any(|pair| pair[0] == "--disk"
            && pair[1] == format!("{tag}:{}:raw:snapshot-owned", volume.path.display())));
        assert!(rendered.contains(&format!("MSB_DISK_MOUNTS={tag}:/data:fstype=ext4")));

        let owned_config = SandboxBuilder::new("owned-test")
            .image("/tmp/rootfs")
            .volume("/data", |m| m.named("mydata").owner(1000, 1000))
            .build()
            .await
            .unwrap();
        let err = local
            .resolve_named_volumes(&owned_config)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("directory named volumes"),
            "got: {err}"
        );
    }

    #[tokio::test]
    async fn test_machine_cli_args_disk_image_volume() {
        // SandboxBuilder::validate canonicalizes disk hosts, so the file
        // must exist. Stage one in a tempdir.
        let dir = tempfile::tempdir().unwrap();
        let host = dir.path().join("data.qcow2");
        std::fs::write(&host, []).unwrap();

        let host_clone = host.clone();
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .volume("/data", |m| {
                m.disk(host_clone)
                    .format(DiskImageFormat::Qcow2)
                    .fstype("ext4")
            })
            .build()
            .await
            .unwrap();

        let rendered = render_args(&config);

        // --disk arg present with correct layout.
        let data_tag = super::guest_mount_tag("/data");
        let expected_disk_arg = format!("{data_tag}:{}:qcow2", host.display());
        assert!(
            rendered
                .windows(2)
                .any(|pair| pair[0] == "--disk" && pair[1] == expected_disk_arg),
            "missing --disk arg in {rendered:?}"
        );

        // MSB_DISK_MOUNTS env entry carries the guest path and fstype.
        let expected_env = format!("MSB_DISK_MOUNTS={data_tag}:/data:fstype=ext4");
        assert!(rendered.contains(&expected_env));
    }

    #[tokio::test]
    async fn test_machine_cli_args_disk_image_readonly() {
        let dir = tempfile::tempdir().unwrap();
        let host = dir.path().join("seed.raw");
        std::fs::write(&host, []).unwrap();

        let host_clone = host.clone();
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .volume("/seed", |m| m.disk(host_clone).readonly().noexec())
            .build()
            .await
            .unwrap();

        let rendered = render_args(&config);
        let tag = super::guest_mount_tag("/seed");

        assert!(rendered.windows(2).any(
            |pair| pair[0] == "--disk" && pair[1] == format!("{tag}:{}:raw:ro", host.display())
        ));
        assert!(rendered.contains(&format!("MSB_DISK_MOUNTS={tag}:/seed:ro,noexec")));
    }

    #[test]
    fn test_lock_disk_mounts_rejects_rootfs_and_mount_same_path() {
        let dir = tempfile::tempdir().unwrap();
        let disk = dir.path().join("root.raw");
        std::fs::write(&disk, b"disk").unwrap();

        let config = SandboxConfig {
            spec: microsandbox_types::SandboxSpec {
                image: RootfsSource::DiskImage {
                    path: disk.clone(),
                    format: DiskImageFormat::Raw,
                    fstype: None,
                },
                mounts: vec![VolumeMount::DiskImage {
                    host: disk,
                    guest: "/data".to_string(),
                    format: DiskImageFormat::Raw,
                    fstype: None,
                    options: MountOptions::default(),
                }],
                ..Default::default()
            },
            ..Default::default()
        };

        let err = super::lock_disk_mounts(&config, &HashMap::new(), Path::new("unused"), false)
            .unwrap_err();
        assert!(err.to_string().contains("more than once per sandbox"));
    }

    fn oci_upper_lock_config(name: &str, path: PathBuf) -> SandboxConfig {
        SandboxConfig {
            spec: microsandbox_types::SandboxSpec {
                name: name.into(),
                image: RootfsSource::Oci(OciRootfsSource {
                    reference: "alpine".into(),
                    root_disk: Some(microsandbox_types::RootDisk::DiskImage {
                        path,
                        format: DiskImageFormat::Raw,
                        fstype: Some("ext4".into()),
                    }),
                }),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    async fn wait_for_test_oci_disk_mounts(config: &SandboxConfig) -> Vec<std::fs::File> {
        // Keep exercising the complete collection/acquisition path, but allow unrelated
        // parallel Unix children to exec and close transient copies of the old locks.
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                match super::lock_disk_mounts(config, &HashMap::new(), Path::new("unused"), false) {
                    Ok(locks) => return locks,
                    Err(error) => {
                        assert!(
                            error.to_string().contains("incompatible disk mode"),
                            "unexpected disk-lock error: {error}"
                        );
                        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                    }
                }
            }
        })
        .await
        .expect("OCI upper locks were not released")
    }

    #[tokio::test]
    async fn oci_upper_lock_excludes_concurrent_sandbox_names() {
        let dir = tempfile::tempdir().unwrap();
        let disk = dir.path().join("upper.ext4");
        std::fs::write(&disk, b"disk").unwrap();
        let gate = std::sync::Barrier::new(2);
        let outcomes = std::thread::scope(|scope| {
            let workers = ["first", "second"].map(|name| {
                let config = oci_upper_lock_config(name, disk.clone());
                let gate = &gate;
                scope.spawn(move || {
                    gate.wait();
                    let locks = super::lock_disk_mounts(
                        &config,
                        &HashMap::new(),
                        Path::new("unused"),
                        false,
                    );
                    // The winner must retain ownership until both contenders have tried.
                    gate.wait();
                    locks
                        .map(|locks| locks.len())
                        .map_err(|error| error.to_string())
                })
            });
            workers.map(|worker| worker.join().unwrap())
        });
        assert_eq!(
            outcomes
                .iter()
                .filter(|result| matches!(result, Ok(1)))
                .count(),
            1
        );
        assert_eq!(
            outcomes
                .iter()
                .filter(|result| result
                    .as_ref()
                    .is_err_and(|error| error.contains("incompatible disk mode")))
                .count(),
            1
        );
        let config = oci_upper_lock_config("third", disk);
        assert_eq!(wait_for_test_oci_disk_mounts(&config).await.len(), 1);
    }

    #[tokio::test]
    async fn oci_upper_lock_rejects_duplicate_mount_and_releases_partial_acquisition() {
        let dir = tempfile::tempdir().unwrap();
        let disk = dir.path().join("upper.ext4");
        std::fs::write(&disk, b"disk").unwrap();
        let mut config = oci_upper_lock_config("duplicate", disk.clone());
        config.spec.mounts.push(VolumeMount::DiskImage {
            host: dir.path().join(".").join("upper.ext4"),
            guest: "/data".into(),
            format: DiskImageFormat::Raw,
            fstype: None,
            options: MountOptions {
                readonly: true,
                ..Default::default()
            },
        });
        let error = super::lock_disk_mounts(&config, &HashMap::new(), Path::new("unused"), false)
            .unwrap_err();
        assert!(error.to_string().contains("more than once per sandbox"));
        // Failure after acquiring the upper must not leave it reserved for a failed launch.
        config.spec.mounts.clear();
        assert_eq!(wait_for_test_oci_disk_mounts(&config).await.len(), 1);
    }

    #[tokio::test]
    async fn oci_upper_lock_excludes_readonly_attachment_and_leaves_plain_oci_unlocked() {
        let dir = tempfile::tempdir().unwrap();
        let disk = dir.path().join("upper.ext4");
        std::fs::write(&disk, b"disk").unwrap();
        let owner = oci_upper_lock_config("owner", disk.clone());
        let locks =
            super::lock_disk_mounts(&owner, &HashMap::new(), Path::new("unused"), false).unwrap();

        let mut reader = oci_upper_lock_config("reader", disk.clone());
        reader.spec.image = RootfsSource::Oci(OciRootfsSource {
            reference: "alpine".into(),
            root_disk: None,
        });
        // Shared OCI image layers do not require attachment locks. The explicit upper
        // does: even a read-only mount in another VM must conflict with its writer.
        assert!(
            super::lock_disk_mounts(&reader, &HashMap::new(), Path::new("unused"), false)
                .unwrap()
                .is_empty()
        );
        reader.spec.mounts.push(VolumeMount::DiskImage {
            host: disk,
            guest: "/data".into(),
            format: DiskImageFormat::Raw,
            fstype: None,
            options: MountOptions {
                readonly: true,
                ..Default::default()
            },
        });
        let error = super::lock_disk_mounts(&reader, &HashMap::new(), Path::new("unused"), false)
            .unwrap_err();
        assert!(error.to_string().contains("incompatible disk mode"));
        drop(locks);
        assert_eq!(wait_for_test_oci_disk_mounts(&reader).await.len(), 1);
    }

    #[test]
    fn oci_upper_lock_excludes_canonical_path_alias() {
        let dir = tempfile::tempdir().unwrap();
        let disk = dir.path().join("upper.ext4");
        std::fs::write(&disk, b"disk").unwrap();
        let owner = oci_upper_lock_config("owner", disk);
        let _locks =
            super::lock_disk_mounts(&owner, &HashMap::new(), Path::new("unused"), false).unwrap();
        let alias = oci_upper_lock_config("alias", dir.path().join(".").join("upper.ext4"));
        let error = super::lock_disk_mounts(&alias, &HashMap::new(), Path::new("unused"), false)
            .unwrap_err();
        assert!(error.to_string().contains("incompatible disk mode"));
    }

    #[cfg(unix)]
    #[test]
    fn oci_upper_lock_excludes_symlink_and_hardlink_aliases() {
        let dir = tempfile::tempdir().unwrap();
        let disk = dir.path().join("upper.ext4");
        std::fs::write(&disk, b"disk").unwrap();
        let symlink = dir.path().join("symlink.ext4");
        let hardlink = dir.path().join("hardlink.ext4");
        std::os::unix::fs::symlink(&disk, &symlink).unwrap();
        std::fs::hard_link(&disk, &hardlink).unwrap();
        let owner = oci_upper_lock_config("owner", disk);
        let _locks =
            super::lock_disk_mounts(&owner, &HashMap::new(), Path::new("unused"), false).unwrap();
        for path in [symlink, hardlink] {
            let config = oci_upper_lock_config("alias", path);
            let error =
                super::lock_disk_mounts(&config, &HashMap::new(), Path::new("unused"), false)
                    .unwrap_err();
            assert!(error.to_string().contains("incompatible disk mode"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn strict_disk_admission_checks_the_original_path_before_locking() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let directory = root.join("images");
        std::fs::create_dir(&directory).unwrap();
        let disk = directory.join("disk.raw");
        std::fs::write(&disk, b"disk").unwrap();
        symlink(&disk, root.join("alias.raw")).unwrap();
        symlink(&directory, root.join("alias-dir")).unwrap();
        let config = oci_upper_lock_config("direct", disk.clone());
        drop(super::lock_disk_mounts(&config, &HashMap::new(), &root, true).unwrap());
        for path in [root.join("alias.raw"), root.join("alias-dir/disk.raw")] {
            let config = oci_upper_lock_config("linked", path);
            drop(super::lock_disk_mounts(&config, &HashMap::new(), &root, false).unwrap());
            let error = super::lock_disk_mounts(&config, &HashMap::new(), &root, true).unwrap_err();
            let message = error.to_string();
            assert!(message.contains("open disk image lock"), "{message}");
            assert!(message.contains("runtime.strict_host_files"), "{message}");
        }

        // A read-only mount takes a shared lock through a read-only strict open.
        let mut reader = SandboxConfig::default();
        reader.spec.mounts.push(VolumeMount::DiskImage {
            host: disk,
            guest: "/data".into(),
            format: DiskImageFormat::Raw,
            fstype: None,
            options: MountOptions {
                readonly: true,
                ..Default::default()
            },
        });
        let first = super::lock_disk_mounts(&reader, &HashMap::new(), &root, true).unwrap();
        let second = super::lock_disk_mounts(&reader, &HashMap::new(), &root, true).unwrap();

        for lock in first.iter().chain(&second) {
            let flags = unsafe { libc::fcntl(lock.as_raw_fd(), libc::F_GETFL) };
            assert_eq!(flags & libc::O_ACCMODE, libc::O_RDONLY);
        }
    }

    #[cfg(unix)]
    #[test]
    fn reserved_disk_locks_are_the_files_handed_to_the_runtime() {
        let dir = tempdir().unwrap();
        let disk = dir.path().join("data.raw");
        std::fs::write(&disk, b"disk").unwrap();
        let canonical = disk.canonicalize().unwrap();
        let config = disk_image_mount_config(disk, false);

        let lock = super::lock_disk_image_unix(&canonical, false, None, false).unwrap();
        let reserved_fd = lock.as_raw_fd();
        let mut reservations = DiskReservations::default();
        let reserved = ReservedDisk {
            path: canonical.clone(),
            readonly: false,
            lock,
        };
        reservations.locks.insert(canonical.clone(), reserved);

        let locks = super::lock_disk_mounts_with_policy(
            &config,
            &HashMap::new(),
            Path::new("unused"),
            reservations,
            &HostFilePolicy::Standard,
        )
        .unwrap();

        assert_eq!(locks.len(), 1);
        assert_eq!(locks[0].as_raw_fd(), reserved_fd);
        let error = super::lock_disk_image_unix(&canonical, true, None, false).unwrap_err();
        assert!(error.to_string().contains("incompatible disk mode"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn reserved_disk_lock_in_another_mode_is_released_and_locked_again() {
        let dir = tempdir().unwrap();
        let disk = dir.path().join("data.raw");
        std::fs::write(&disk, b"disk").unwrap();
        let canonical = disk.canonicalize().unwrap();
        let config = disk_image_mount_config(disk, false);

        // Parallel tests can fork while the shared reservation is open; retry until
        // their transient copies close.
        let locks = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let lock = super::lock_disk_image_unix(&canonical, true, None, false).unwrap();
                let mut reservations = DiskReservations::default();
                let reserved = ReservedDisk {
                    path: canonical.clone(),
                    readonly: true,
                    lock,
                };
                reservations.locks.insert(canonical.clone(), reserved);

                let result = super::lock_disk_mounts_with_policy(
                    &config,
                    &HashMap::new(),
                    Path::new("unused"),
                    reservations,
                    &HostFilePolicy::Standard,
                );

                match result {
                    Ok(locks) => return locks,
                    Err(error) => {
                        assert!(error.to_string().contains("incompatible disk mode"));
                        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                    }
                }
            }
        })
        .await
        .expect("the read-only reservation was not released");

        assert_eq!(locks.len(), 1);
        let error = super::lock_disk_image_unix(&canonical, true, None, false).unwrap_err();
        assert!(error.to_string().contains("incompatible disk mode"));
    }

    #[cfg(unix)]
    fn disk_image_mount_config(host: PathBuf, readonly: bool) -> SandboxConfig {
        SandboxConfig {
            spec: microsandbox_types::SandboxSpec {
                mounts: vec![VolumeMount::DiskImage {
                    host,
                    guest: "/data".into(),
                    format: DiskImageFormat::Raw,
                    fstype: None,
                    options: MountOptions {
                        readonly,
                        ..Default::default()
                    },
                }],
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn oci_upper_lock_handoff_releases_while_creator_handle_is_retained() {
        use std::os::fd::AsRawFd;

        let disk = tempfile::NamedTempFile::new().unwrap();
        let config = oci_upper_lock_config("owner", disk.path().into());
        let locks =
            super::lock_disk_mounts(&config, &HashMap::new(), Path::new("unused"), false).unwrap();
        assert_eq!(locks.len(), 1);
        let fd = locks[0].as_raw_fd();
        assert_ne!(
            unsafe { libc::fcntl(fd, libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
        let mut command = unix_disk_lock_test_command();
        unsafe {
            command.pre_exec(move || {
                let mut next_spare_fd = microsandbox_runtime::vm::LIFECYCLE_LOCK_FD + 1;
                super::inherit_disk_lock_fds(&mut [fd], &mut next_spare_fd)
            });
        }
        let child = crate::runtime::child_process::spawn_kill_on_drop(&mut command).unwrap();
        assert_ne!(
            unsafe { libc::fcntl(fd, libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
        assert_unix_disk_lock_child_handoff(child, locks, &[disk.path()]).await;
    }

    #[test]
    fn test_lock_disk_mounts_rejects_duplicate_named_disk_volume() {
        let dir = tempfile::tempdir().unwrap();
        let disk = dir.path().join("disk.raw");
        std::fs::write(&disk, b"disk").unwrap();

        let config = SandboxConfig {
            spec: microsandbox_types::SandboxSpec {
                mounts: vec![
                    VolumeMount::Named {
                        name: "data".to_string(),
                        guest: "/data-a".to_string(),
                        create: None,
                        options: MountOptions::default(),
                        stat_virtualization: StatVirtualization::Strict,
                        host_permissions: HostPermissions::Private,
                        follow_root_symlinks: false,
                    },
                    VolumeMount::Named {
                        name: "data".to_string(),
                        guest: "/data-b".to_string(),
                        create: None,
                        options: MountOptions::default(),
                        stat_virtualization: StatVirtualization::Strict,
                        host_permissions: HostPermissions::Private,
                        follow_root_symlinks: false,
                    },
                ],
                ..Default::default()
            },
            ..Default::default()
        };
        let mut named_volumes = HashMap::new();
        named_volumes.insert("data".to_string(), named_disk(disk));

        let err = super::lock_disk_mounts(&config, &named_volumes, Path::new("unused"), false)
            .unwrap_err();
        assert!(err.to_string().contains("more than once per sandbox"));
    }

    #[cfg(windows)]
    #[test]
    fn test_lock_disk_image_windows_uses_sidecar_lock() {
        let dir = tempfile::tempdir().unwrap();
        let disk = dir.path().join("disk.raw");
        std::fs::write(&disk, b"disk").unwrap();

        let _lock = super::lock_disk_image_windows(&disk, false, Some("data")).unwrap();
        let _disk_handle = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&disk)
            .unwrap();

        let lock_path = super::windows_disk_lock_path(&disk).unwrap();
        assert_eq!(lock_path.file_name().unwrap(), "disk.raw.lock");
        assert!(lock_path.exists());

        let err = super::lock_disk_image_windows(&disk, false, Some("data")).unwrap_err();
        assert!(err.to_string().contains("already attached"));
    }

    #[cfg(windows)]
    #[test]
    fn disk_removal_excludes_attachments_and_can_delete_the_sidecar() {
        let parent = tempfile::tempdir().unwrap();
        let volume = parent.path().join("volume");
        std::fs::create_dir(&volume).unwrap();
        let disk = volume.join("disk.raw");
        std::fs::write(&disk, b"disk").unwrap();

        let runtime = super::lock_disk_image_windows(&disk, false, Some("data")).unwrap();
        assert!(super::lock_disk_image_for_removal(&disk, "data").is_err());
        drop(runtime);

        let _removal = super::lock_disk_image_for_removal(&disk, "data").unwrap();
        assert!(super::lock_disk_image_windows(&disk, false, Some("data")).is_err());
        std::fs::remove_dir_all(&volume).unwrap();
        assert!(!volume.exists());
    }

    #[tokio::test]
    async fn test_guest_mount_tag_is_deterministic() {
        let a = super::guest_mount_tag("/data");
        let b = super::guest_mount_tag("/data");
        assert_eq!(a, b);
    }

    #[tokio::test]
    async fn owned_disk_lock_survives_data_file_rotation() {
        let temp = tempfile::tempdir().unwrap();
        let sandbox = temp.path().join("worker");
        let config = SandboxBuilder::new("worker")
            .image("/tmp/rootfs")
            .volume("/data", |mount| {
                mount.owned_with(|owned| owned.disk().size(1_u32))
            })
            .build()
            .await
            .unwrap();
        let directory = sandbox
            .join("owned-volumes")
            .join(microsandbox_types::owned_volume_mount_id("/data"));
        std::fs::create_dir_all(&directory).unwrap();
        let base = directory.join("disk.raw");
        std::fs::write(&base, b"original base").unwrap();
        let locks = super::lock_disk_mounts(&config, &HashMap::new(), &sandbox, false).unwrap();
        // Compaction must be able to collect this data file without losing the device lock.
        std::fs::remove_file(&base).unwrap();
        assert!(super::lock_disk_mounts(&config, &HashMap::new(), &sandbox, false).is_err());
        drop(locks);
        // A parallel fork can temporarily retain the marker even though this test dropped
        // its last copy. Verify release of that same marker without racing its next opener.
        #[cfg(unix)]
        let _released = wait_for_unix_test_disk_release(
            &crate::runtime::owned_volumes::disk_lock_path(&sandbox, "/data").unwrap(),
        )
        .await;
        #[cfg(windows)]
        assert!(super::lock_disk_mounts(&config, &HashMap::new(), &sandbox, false).is_ok());
    }

    #[tokio::test]
    async fn test_guest_mount_tag_disambiguates_colliding_paths() {
        // The naive `/` → `_` mangling treats these as identical. The
        // slug+hash form must not.
        let a = super::guest_mount_tag("/var/log");
        let b = super::guest_mount_tag("/var_log");
        assert_ne!(a, b);
        assert!(a.starts_with("var_log_"));
        assert!(b.starts_with("var_log_"));
    }

    #[tokio::test]
    async fn test_guest_mount_tag_fits_virtio_blk_serial_limit() {
        // virtio-blk serial is capped at 20 bytes. Long guest paths must still fit.
        let long = "/a/very/deeply/nested/guest/mount/point/that/exceeds/the/slug/cap";
        let tag = super::guest_mount_tag(long);
        assert!(tag.len() <= 20, "tag {tag:?} exceeds 20 bytes");
    }

    #[tokio::test]
    async fn test_guest_mount_tag_slug_prefix_is_readable() {
        assert!(super::guest_mount_tag("/data").starts_with("data_"));
        assert!(super::guest_mount_tag("/var/log").starts_with("var_log_"));
    }

    //----------------------------------------------------------------------------------------------
    // Tests: Handoff init bootstrap construction
    //----------------------------------------------------------------------------------------------

    #[tokio::test]
    async fn test_handoff_init_bootstrap_contains_only_cmd_when_args_and_env_empty() {
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .init("/lib/systemd/systemd")
            .build()
            .await
            .unwrap();

        let launch = render_launch(&config);
        let handoff = launch.bootstrap.handoff_init.expect("handoff bootstrap");

        assert_eq!(handoff.cmd, "/lib/systemd/systemd");
        assert!(handoff.args.is_empty());
        assert!(handoff.cwd.is_none());
        assert!(handoff.env.is_empty());
    }

    #[tokio::test]
    async fn test_handoff_init_bootstrap_contains_cwd_when_workdir_set() {
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .init("/init")
            .workdir("/opt/hermes")
            .build()
            .await
            .unwrap();

        let launch = render_launch(&config);
        let handoff = launch.bootstrap.handoff_init.expect("handoff bootstrap");

        assert_eq!(handoff.cwd.as_deref(), Some("/opt/hermes"));
    }

    #[tokio::test]
    async fn test_handoff_init_bootstrap_preserves_argv() {
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .init_with("/lib/systemd/systemd", |i| {
                i.args([
                    "--unit=multi-user.target",
                    "--log-level=warning",
                    "literal\x1funit-separator",
                ])
            })
            .build()
            .await
            .unwrap();

        let launch = render_launch(&config);
        let handoff = launch.bootstrap.handoff_init.expect("handoff bootstrap");

        assert_eq!(
            handoff.args,
            vec![
                "--unit=multi-user.target",
                "--log-level=warning",
                "literal\x1funit-separator"
            ]
        );
    }

    #[tokio::test]
    async fn test_handoff_init_bootstrap_preserves_environment() {
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .init_with("/sbin/init", |i| {
                i.env("container", "microsandbox")
                    .env("LANG", "C.UTF-8")
                    .env("TOKEN", "a=b;c\x1fd")
            })
            .build()
            .await
            .unwrap();

        let launch = render_launch(&config);
        let handoff = launch.bootstrap.handoff_init.expect("handoff bootstrap");

        assert_eq!(
            handoff.env,
            vec![
                BootstrapEnvVar {
                    key: "container".to_string(),
                    value: "microsandbox".to_string(),
                },
                BootstrapEnvVar {
                    key: "LANG".to_string(),
                    value: "C.UTF-8".to_string(),
                },
                BootstrapEnvVar {
                    key: "TOKEN".to_string(),
                    value: "a=b;c\x1fd".to_string(),
                },
            ]
        );
    }

    #[tokio::test]
    async fn test_handoff_init_omitted_when_unset() {
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .build()
            .await
            .unwrap();

        let launch = render_launch(&config);

        assert!(launch.bootstrap.handoff_init.is_none());
    }

    #[tokio::test]
    async fn test_handoff_init_unit_separator_in_arg_allowed() {
        let config = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .init_with("/sbin/init", |i| i.args(["foo\x1fbar"]))
            .build()
            .await
            .unwrap();
        let launch = render_launch(&config);
        let handoff = launch.bootstrap.handoff_init.expect("handoff bootstrap");

        assert_eq!(handoff.args, vec!["foo\x1fbar"]);
    }

    #[tokio::test]
    async fn test_handoff_init_equals_in_env_key_rejected_at_build_time() {
        let err = SandboxBuilder::new("test")
            .image("/tmp/rootfs")
            .init_with("/sbin/init", |i| i.env("BAD=KEY", "v"))
            .build()
            .await
            .unwrap_err();
        assert!(format!("{err}").contains("must not contain '='"));
    }

    #[test]
    fn block_writeback_policy_resolves_by_platform() {
        #[cfg(target_os = "linux")]
        {
            let automatic = resolve_linux_block_writeback_policy(
                BlockWritebackConfig::Auto { pool_mib: None },
                64 * 1024 * 1024 * 1024,
                Some(6 * 1024 * 1024 * 1024),
            )
            .unwrap();
            assert_eq!(automatic.0, Some(AUTO_BLOCK_WRITEBACK_LIMIT_BYTES));
            assert_eq!(automatic.1, Some(6 * 1024 * 1024 * 1024));

            let constrained_pool = 512 * 1024 * 1024;
            assert_eq!(
                resolve_linux_block_writeback_policy(
                    BlockWritebackConfig::Auto { pool_mib: None },
                    64 * 1024 * 1024 * 1024,
                    Some(constrained_pool),
                )
                .unwrap(),
                (
                    Some(AUTO_BLOCK_WRITEBACK_LIMIT_BYTES),
                    Some(constrained_pool)
                )
            );

            assert_eq!(
                resolve_linux_block_writeback_policy(
                    BlockWritebackConfig::Auto { pool_mib: None },
                    64 * 1024 * 1024 * 1024,
                    Some(MIN_BLOCK_WRITEBACK_LIMIT_BYTES - 1),
                )
                .unwrap(),
                (
                    Some(AUTO_BLOCK_WRITEBACK_LIMIT_BYTES),
                    Some(MIN_BLOCK_WRITEBACK_LIMIT_BYTES - 1)
                )
            );
            assert_eq!(
                auto_block_writeback_pool_bytes(
                    64 * 1024 * 1024 * 1024,
                    60 * 1024 * 1024 * 1024,
                    0,
                    10,
                )
                .unwrap(),
                60 * 1024 * 1024 * 1024 / 10
            );
            assert_eq!(
                auto_block_writeback_pool_bytes(
                    64 * 1024 * 1024 * 1024,
                    60 * 1024 * 1024 * 1024,
                    2 * 1024 * 1024 * 1024,
                    50,
                )
                .unwrap(),
                2 * 1024 * 1024 * 1024
            );
            assert_eq!(
                auto_block_writeback_pool_bytes(
                    64 * 1024 * 1024 * 1024,
                    60 * 1024 * 1024 * 1024,
                    0,
                    20,
                )
                .unwrap(),
                64 * 1024 * 1024 * 1024 / 10
            );
            assert_eq!(
                auto_block_writeback_pool_bytes(
                    64 * 1024 * 1024 * 1024,
                    8 * 1024 * 1024 * 1024,
                    0,
                    10,
                )
                .unwrap(),
                8 * 1024 * 1024 * 1024 / 10
            );
            assert_eq!(
                auto_block_writeback_pool_bytes(
                    64 * 1024 * 1024 * 1024,
                    60 * 1024 * 1024 * 1024,
                    0,
                    0,
                )
                .unwrap(),
                1
            );
            assert!(
                auto_block_writeback_pool_bytes(
                    64 * 1024 * 1024 * 1024,
                    60 * 1024 * 1024 * 1024,
                    0,
                    101,
                )
                .unwrap_err()
                .to_string()
                .contains("must not exceed 100")
            );
        }
        // The portable default enables live pressure sharing on Linux and remains a no-op on
        // platforms where this host page-cache controller does not apply.
        let default_policy = block_writeback_policy(&RuntimeConfig::default()).unwrap();
        #[cfg(target_os = "linux")]
        {
            assert_eq!(default_policy.0, Some(AUTO_BLOCK_WRITEBACK_LIMIT_BYTES));
            assert!(default_policy.1.is_some_and(|pool_bytes| pool_bytes > 0));
        }
        #[cfg(not(target_os = "linux"))]
        assert_eq!(default_policy, (None, None));

        assert_eq!(
            block_writeback_policy(&RuntimeConfig {
                block_writeback: BlockWritebackConfig::Off {},
                ..Default::default()
            })
            .unwrap(),
            (None, None)
        );

        #[cfg(target_os = "linux")]
        {
            let fixed = resolve_linux_block_writeback_policy(
                BlockWritebackConfig::Fixed {
                    per_disk_mib: NonZero::new(1024).unwrap(),
                    pool_mib: None,
                },
                64 * 1024 * 1024 * 1024,
                Some(4 * 1024 * 1024 * 1024),
            )
            .unwrap();
            assert_eq!(fixed.0, Some(1024 * 1024 * 1024));
            assert_eq!(fixed.1, Some(4 * 1024 * 1024 * 1024));
            assert!(
                resolve_linux_block_writeback_policy(
                    BlockWritebackConfig::Fixed {
                        per_disk_mib: NonZero::new(127).unwrap(),
                        pool_mib: None,
                    },
                    64 * 1024 * 1024 * 1024,
                    Some(4 * 1024 * 1024 * 1024),
                )
                .unwrap_err()
                .to_string()
                .contains("at least 128 MiB")
            );

            assert_eq!(
                resolve_linux_block_writeback_policy(
                    BlockWritebackConfig::Auto {
                        pool_mib: NonZero::new(512),
                    },
                    64 * 1024 * 1024 * 1024,
                    None,
                )
                .unwrap(),
                (
                    Some(AUTO_BLOCK_WRITEBACK_LIMIT_BYTES),
                    Some(512 * 1024 * 1024)
                )
            );
            assert_eq!(
                resolve_linux_block_writeback_policy(
                    BlockWritebackConfig::Fixed {
                        per_disk_mib: NonZero::new(1024).unwrap(),
                        pool_mib: NonZero::new(512),
                    },
                    64 * 1024 * 1024 * 1024,
                    None,
                )
                .unwrap(),
                (Some(1024 * 1024 * 1024), Some(512 * 1024 * 1024))
            );
        }
    }
}
