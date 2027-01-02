//! Supervisor-side preparation for the Linux runtime entry point without catalog authority.

use std::fs::{File, OpenOptions};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::net::{UnixDatagram, UnixListener};
use std::path::{Path, PathBuf};

#[cfg(feature = "net")]
use microsandbox_network::host_resources::PreparedNetworkResources;
use microsandbox_runtime::checkpoint::PreparedRestoreMemory;
#[cfg(feature = "net")]
use microsandbox_runtime::checkpoint::tls_identity::ManagedIdentity;
use microsandbox_runtime::checkpoint::{HostMemoryReservation, MemoryReservationHolder};
use microsandbox_runtime::cpu::PlacementRequest;
use microsandbox_runtime::execution_launch::ExecutionLaunch;
use microsandbox_runtime::handle_recovery::PreparedLogRecovery;
use microsandbox_runtime::ipc::RuntimeSocketPaths;
use microsandbox_runtime::launch::LaunchConfig;
use microsandbox_runtime::prepared_launch::{self, PreparedLaunch, PreparedWritebackMode};
#[cfg(feature = "net")]
use microsandbox_runtime::prepared_network::PreparedNetwork;
use microsandbox_runtime::supervised_host::PreparedHostRun;

use crate::{
    LocalContext as LocalBackend, MicrosandboxError, MicrosandboxResult, sandbox::SandboxConfig,
};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Own every launch capability until the child is tracked and the host commits its birth identity.
pub(super) struct PreparedHandoff {
    owner: PreparedHostRun,
    jail_identity: Option<prepared_launch::PreparedJailIdentity>,
    agent: StagedEndpoint,
    control: StagedEndpoint,
    activation: UnixDatagram,
    child_activation: UnixDatagram,
    metrics: Option<File>,
    pressure: Option<File>,
    restore_memory: Option<PreparedRestoreMemory>,
    #[cfg(feature = "net")]
    network_resources: Option<microsandbox_runtime::prepared_network::PreparedNetwork>,
    run_dir: PathBuf,
    name: String,
    endpoint: PathBuf,
    boot: [u8; 16],
    run_id: i32,
    publication_lease: File,
    /// Source memory remains charged throughout preparation; child birth is added before GO.
    branch_reservation: Option<HostMemoryReservation>,
}

/// A failed preparation removes only the filesystem inode it actually bound. Keeping an O_PATH
/// pin prevents inode reuse from turning a late drop into deletion of another launch's socket.
struct StagedEndpoint {
    listener: UnixListener,
    path: PathBuf,
    pinned: File,
    cleanup: bool,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl PreparedHandoff {
    /// Exact filesystem nodes pinned at bind time; listener fstat identities are different
    /// sockfs objects and cannot authorize special nodes inside a managed execution tree.
    pub(super) fn filesystem_endpoints(&self) -> std::io::Result<Vec<(PathBuf, (u64, u64))>> {
        Ok(vec![
            (self.agent.path.clone(), self.agent.identity()?),
            (self.control.path.clone(), self.control.identity()?),
        ])
    }

    /// Persist confinement ownership before the child can be cloned into its cgroup.
    pub(super) async fn bind_jail(
        &mut self,
        record: microsandbox_runtime::supervised_host::JailRunRecord,
    ) -> MicrosandboxResult<()> {
        self.jail_identity = Some(prepared_launch::PreparedJailIdentity {
            runtime_bundle_digest: record.bundle_digest,
            bootstrap_policy_digest: record.bootstrap_policy_digest,
            runtime_policy_digest: record.runtime_policy_digest,
        });
        self.owner.bind_jail(record).await.map_err(runtime_error)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn prepare(
        local: &LocalBackend,
        config: &SandboxConfig,
        sandbox_id: i32,
        launch: LaunchConfig,
        recovery: &mut PreparedLogRecovery,
        lifecycle_fd: i32,
        jailed: bool,
        #[cfg(feature = "net")] jailed_managed_ca: Option<ManagedIdentity>,
    ) -> MicrosandboxResult<(Self, Vec<u8>)> {
        let (mut execution, host) = launch.into_execution();
        let identity = execution.runtime_supervision.ok_or_else(|| {
            MicrosandboxError::Runtime("prepared launch requires supervisor ownership".into())
        })?;
        let branch_reservation = config
            .branch_memory
            .as_ref()
            .and_then(|pin| pin.memory().supervised_reservation)
            .map(|reservation| {
                HostMemoryReservation::recover(&local.cache_dir().join("memory"), reservation)
            })
            .transpose()?;
        let branch_memory = config
            .branch_memory
            .as_ref()
            .map(|pin| microsandbox_runtime::checkpoint::PreparedBranchMemory::from_pin(pin))
            .transpose()?;
        #[cfg(feature = "net")]
        let network_resources = if let Some(network) = execution
            .network
            .as_ref()
            .filter(|network| network.config().enabled)
        {
            let operator = (execution.deployment_profile
                == microsandbox_types::DeploymentProfile::MultiTenant)
                .then_some(&execution.multi_tenant);
            let prepared = if let Some(managed_ca) = jailed_managed_ca {
                if !jailed || !network.config().tls.enabled {
                    return Err(MicrosandboxError::Runtime(
                        "managed jailed TLS identity supplied for a non-TLS or unjailed launch"
                            .into(),
                    ));
                }
                let resources = PreparedNetworkResources::prepare_with_operator_dns_without_ca(
                    network.config(),
                    operator,
                )
                .await?;
                PreparedNetwork::create_jailed_with_managed_ca(
                    identity.runtime_boot_id,
                    resources,
                    managed_ca,
                )?
            } else {
                let resources = PreparedNetworkResources::prepare_with_operator_dns(
                    network.config(),
                    &local.config().home(),
                    operator,
                )
                .await?;
                if jailed {
                    let (prepared, signer) =
                        PreparedNetwork::create_jailed(identity.runtime_boot_id, resources)?;
                    if signer.is_some() {
                        return Err(MicrosandboxError::Runtime(
                            "jailed network handoff unexpectedly produced a host CA signer".into(),
                        ));
                    }
                    prepared
                } else {
                    PreparedNetwork::create(identity.runtime_boot_id, &resources)?
                }
            };
            Some(prepared)
        } else {
            None
        };
        #[cfg(not(feature = "net"))]
        let _ = jailed;
        // RAM-sized cache work belongs to preparation, before spawning and before the bounded
        // initial-reply/activation deadline. Cancellation retains its lifecycle witness in the
        // worker until all cache I/O and immutable publication have actually finished.
        let restore_memory = prepare_restore_memory(
            &execution,
            &config.creation_progress,
            local.config().fs_state_limit(),
            lifecycle_fd,
        )
        .await?;
        let geometry = PlacementRequest {
            policy: execution.cpu_placement,
            max_vcpus: config
                .spec
                .resources
                .max_cpus
                .max(config.spec.resources.cpus),
            boot_memory_mib: config.spec.resources.memory_mib,
            max_memory_mib: config
                .spec
                .resources
                .max_memory_mib
                .max(config.spec.resources.memory_mib),
            profile: execution.placement_profile,
        };
        let disk_paths = writeback_paths(&execution)?;
        let owner = PreparedHostRun::prepare(
            local.db().await?.write().clone(),
            sandbox_id,
            &config.spec.name,
            identity,
            &host,
            geometry,
            &disk_paths,
            execution.block_writeback_limit_bytes,
            u64::from(config.spec.resources.memory_mib) * 1024 * 1024,
            &execution.runtime_dir,
            &execution.agent_sock,
            execution
                .checkpoint_restore
                .as_ref()
                .is_some_and(|restore| restore.forked),
        )
        .await
        .map_err(runtime_error)?;
        let metrics = owner.metrics_capability().map_err(runtime_error)?;
        let pressure = owner.pressure_capability().map_err(runtime_error)?;
        recovery.bind_auxiliary(
            &execution.runtime_dir,
            metrics.as_ref().map(|(file, _)| file),
            pressure.as_ref().map(|file| {
                (
                    file,
                    owner.writeback_maximum().expect("coordinated maximum"),
                )
            }),
        )?;
        execution.sealed_log_recovery = Some(recovery.identity.clone());
        let paths = RuntimeSocketPaths::new(&host.run_dir, &config.spec.name);
        paths.prepare_canonical_directory(&execution.agent_sock)?;
        // Bind outside the public names. Restore must not become discoverable before activation.
        let agent = StagedEndpoint::bind(&execution.agent_sock.with_extension("new"))?;
        let control = StagedEndpoint::bind(
            &microsandbox_runtime::control::control_socket_path_for(&execution.agent_sock)
                .with_extension("new"),
        )?;
        let (activation, child_activation) = UnixDatagram::pair()?;
        // Publication can outlive the initiating future, but must never race a replacement
        // boot. Retain the same open-file-description lock until READY or exact process exit.
        let lease = unsafe { libc::fcntl(lifecycle_fd, libc::F_DUPFD_CLOEXEC, 100) };
        if lease < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let publication_lease = unsafe { File::from_raw_fd(lease) };
        let endpoint = execution.agent_sock.clone();
        let writeback = if owner.writeback_managed() {
            PreparedWritebackMode::Coordinated
        } else if owner.writeback_maximum().is_some() && !disk_paths.is_empty() {
            PreparedWritebackMode::Fixed
        } else {
            PreparedWritebackMode::Disabled
        };
        let payload = PreparedLaunch {
            execution,
            run_id: owner.run_id(),
            command_policy: owner.command_policy().clone(),
            placement: owner.placement(),
            metrics_generation: metrics.as_ref().map(|(_, generation)| *generation),
            writeback,
            restore_memory: restore_memory
                .as_ref()
                .map(|memory| memory.descriptor().clone()),
            branch_memory: branch_memory
                .as_ref()
                .map(|memory| memory.descriptor().clone()),
            #[cfg(feature = "net")]
            network_resources: network_resources
                .as_ref()
                .map(|network| network.descriptor().clone()),
            trampoline_sandbox_dir: host.sandboxes_dir.join(&config.spec.name),
            jail_identity: None,
            broker_log: None,
        };
        let bytes = serde_json::to_vec(&payload)?;
        Ok((
            Self {
                run_id: owner.run_id(),
                owner,
                jail_identity: None,
                agent,
                control,
                activation,
                child_activation,
                metrics: metrics.map(|(file, _)| file),
                pressure,
                restore_memory,
                #[cfg(feature = "net")]
                network_resources,
                run_dir: host.run_dir,
                name: config.spec.name.clone(),
                endpoint,
                boot: identity.runtime_boot_id,
                publication_lease,
                branch_reservation,
            },
            bytes,
        ))
    }

    pub(super) fn inherited_fds(&self) -> Vec<(i32, i32)> {
        let mut pairs = vec![
            (self.agent.listener.as_raw_fd(), prepared_launch::AGENT_FD),
            (
                self.control.listener.as_raw_fd(),
                prepared_launch::CONTROL_FD,
            ),
            (
                self.child_activation.as_raw_fd(),
                prepared_launch::ACTIVATION_FD,
            ),
        ];
        #[cfg(feature = "net")]
        if let Some(network) = &self.network_resources {
            pairs.push((network.file().as_raw_fd(), prepared_launch::NETWORK_FD));
        }
        if let Some(file) = &self.metrics {
            pairs.push((file.as_raw_fd(), prepared_launch::METRICS_FD));
        }
        if let Some(file) = &self.pressure {
            pairs.push((file.as_raw_fd(), prepared_launch::PRESSURE_FD));
        }
        if let Some(memory) = &self.restore_memory {
            pairs.push((
                memory.file().as_raw_fd(),
                prepared_launch::RESTORE_MEMORY_FD,
            ));
        }
        pairs
    }

    /// Called only after StartupProcess owns cancellation. No guest execution precedes this commit.
    pub(super) async fn activate(
        mut self,
        pid: u32,
        broker: Option<u32>,
    ) -> MicrosandboxResult<()> {
        // Pin process death before making the activation permit visible. This observer also bounds
        // the notification task if startup fails without ever publishing its endpoints.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: this owned pidfd is used exclusively for readiness, never blocking I/O.
        let process =
            unsafe { tokio::io::unix::AsyncFd::register(OwnedFd::from_raw_fd(fd as i32)) }
                .map_err(std::io::Error::from)?;
        let endpoints = [self.agent.identity()?, self.control.identity()?];
        if let Some(reservation) = &self.branch_reservation {
            // PID and kernel birth are verified while StartupProcess owns the unreleased
            // runtime. Merely inheriting the descriptor or receiving a runtime acknowledgement
            // cannot replace this durable host-side enrollment.
            reservation.enroll(MemoryReservationHolder::capture(pid, self.boot)?)?;
        }
        self.owner
            .commit_process_pair(pid, broker, endpoints)
            .await
            .map_err(runtime_error)?;
        // Durable host reconciliation now owns cleanup, including an error before MSBGO001.
        self.agent.cleanup = false;
        self.control.cleanup = false;
        let commit_limits = self.owner.limit_receipt_commit();
        self.owner.start().map_err(runtime_error)?;
        let permit = prepared_launch::activation_permit(self.run_id, self.boot, pid);
        if self.activation.send(&permit)? != permit.len() {
            return Err(std::io::Error::other("incomplete prepared activation permit").into());
        }
        self.activation.set_nonblocking(true)?;
        let activation = tokio::net::UnixDatagram::from_std(self.activation)?;
        let expected = prepared_launch::activation_receipt(
            self.run_id,
            self.boot,
            pid,
            self.jail_identity.as_ref(),
        );
        tokio::spawn(async move {
            let _publication_lease = self.publication_lease;
            let mut packet = [0_u8; prepared_launch::JAILED_READY_PACKET_SIZE + 1];
            tokio::select! {
                received = activation.recv(&mut packet) => {
                    match received {
                        Ok(size) if size == expected.len() && packet[..size] == expected => {
                            if let Err(error) = commit_limits.await {
                                tracing::error!(%error, "could not attest jail limits for this boot; endpoints remain unpublished");
                                return;
                            }
                            if let Err(error) = microsandbox_runtime::supervised_host::publish_endpoints(
                                &self.run_dir, &self.name, &self.endpoint, endpoints,
                            ) { tracing::error!(%error, "prepared endpoint publication failed; retained for recovery"); }
                        }
                        _ => tracing::error!("invalid prepared activation response; endpoints remain unpublished"),
                    }
                }
                _ = process.readable() => {}
            }
        });
        Ok(())
    }
}

impl StagedEndpoint {
    fn bind(path: &Path) -> std::io::Result<Self> {
        Self::bind_with_pin(path, |path| {
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(path)
        })
    }

    fn bind_with_pin(
        path: &Path,
        pin: impl FnOnce(&Path) -> std::io::Result<File>,
    ) -> std::io::Result<Self> {
        let listener = bind_unlistened(path)?;
        let created = std::fs::symlink_metadata(path)?;
        let pinned = match pin(path) {
            Ok(file) => file,
            Err(error) => {
                // This synchronous preparation still holds the caller's lifecycle/transition
                // locks. Unwind a pin-open failure without leaving a blocker for the next launch.
                if let Ok(current) = std::fs::symlink_metadata(path)
                    && (created.dev(), created.ino()) == (current.dev(), current.ino())
                {
                    let _ = std::fs::remove_file(path);
                }
                return Err(error);
            }
        };
        let admitted = pinned.metadata()?;
        if (admitted.dev(), admitted.ino()) != (created.dev(), created.ino()) {
            return Err(std::io::Error::other(
                "prepared endpoint changed before pinning",
            ));
        }
        Ok(Self {
            listener,
            path: path.into(),
            pinned,
            cleanup: true,
        })
    }

    fn identity(&self) -> std::io::Result<(u64, u64)> {
        let metadata = self.pinned.metadata()?;
        Ok((metadata.dev(), metadata.ino()))
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Drop for StagedEndpoint {
    fn drop(&mut self) {
        if self.cleanup
            && let (Ok(pinned), Ok(current)) = (
                self.pinned.metadata(),
                std::fs::symlink_metadata(&self.path),
            )
            && (pinned.dev(), pinned.ino()) == (current.dev(), current.ino())
            && let Err(error) = std::fs::remove_file(&self.path)
        {
            tracing::warn!(%error, "retain failed prepared endpoint for host reconciliation");
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn runtime_error(error: microsandbox_runtime::RuntimeError) -> MicrosandboxError {
    MicrosandboxError::Runtime(error.to_string())
}

async fn prepare_restore_memory(
    execution: &ExecutionLaunch,
    observer: &Option<tokio::sync::mpsc::WeakSender<crate::CreationProgress>>,
    fs_state_limit: usize,
    lifecycle_fd: i32,
) -> MicrosandboxResult<Option<PreparedRestoreMemory>> {
    let Some(restore) = execution
        .checkpoint_restore
        .as_ref()
        .filter(|restore| restore.forked && !restore.local_branch)
        .cloned()
    else {
        // Local branches retain their exact descriptor-95 handoff, including accounting pins.
        // Ordinary eager restore retains the direct memory-source implementation.
        return Ok(None);
    };
    let cache = execution.memory_cache_dir.clone().ok_or_else(|| {
        MicrosandboxError::Runtime(
            "CoW memory requires its backend-resolved cache directory".into(),
        )
    })?;
    let observer = observer.clone();
    let lifecycle = duplicate_lifecycle(lifecycle_fd)?;
    tokio::task::spawn_blocking(move || {
        let _lifecycle = lifecycle;
        let progress: microsandbox_runtime::startup_progress::StartupProgressCallback =
            std::sync::Arc::new(move |event| {
                crate::progress::report(&observer, crate::CreationProgress::Startup(event));
            });
        progress(crate::StartupProgress::phase(
            crate::StartupPhase::PreparingSnapshot,
        ));
        let expected = microsandbox_image::checkpoint::ObjectId::new(&restore.checkpoint_root)?;
        let closure = microsandbox_image::checkpoint::CheckpointClosure::open(
            restore.closure,
            Some(&expected),
            fs_state_limit,
        )?;
        PreparedRestoreMemory::prepare(closure, cache, progress)
            .map(Some)
            .map_err(MicrosandboxError::from)
    })
    .await
    .map_err(|error| MicrosandboxError::Runtime(format!("prepare host restore memory: {error}")))?
}

fn duplicate_lifecycle(fd: i32) -> std::io::Result<File> {
    let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 100) };
    if duplicate < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(duplicate) })
}

/// Only the pathname is allocated here. The runtime calls listen after the durable permit so
/// Linux records its credentials, not the supervisor's, for existing exact-peer PID checks.
fn bind_unlistened(path: &Path) -> std::io::Result<UnixListener> {
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.len() >= address.sun_path.len() || bytes.contains(&0) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid prepared endpoint path",
        ));
    }
    address.sun_family = libc::AF_UNIX as _;
    for (out, value) in address.sun_path.iter_mut().zip(bytes) {
        *out = *value as _;
    }
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // Keep failure ownership before bind; this descriptor is never exposed to async I/O here.
    let socket = unsafe { UnixListener::from_raw_fd(fd) };
    let len = std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1;
    if unsafe { libc::bind(fd, (&address as *const libc::sockaddr_un).cast(), len as _) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(socket)
}

/// Resolve protected journals before pressure admission, just as the runtime does before attach.
/// Saved configuration intentionally retains a nominal raw launch base after rollover/growth;
/// charging that base would allocate pressure for a QCOW2 head that actually uses direct I/O.
fn writeback_paths(launch: &ExecutionLaunch) -> MicrosandboxResult<Vec<PathBuf>> {
    if launch.block_writeback_limit_bytes.is_none() {
        return Ok(Vec::new());
    }
    let mut paths = Vec::new();
    let raw = |format: Option<&str>| matches!(format, None | Some("raw" | "ext4"));
    let root = &launch.rootfs;
    let root_layers = microsandbox_runtime::checkpoint::resolve_runtime_owned_root_layers(
        &launch.runtime_dir,
        root,
    )
    .map_err(MicrosandboxError::Runtime)?;
    if root.path.is_some() {
        // Directory roots have no root virtio-blk writer.
    } else if let Some(layers) = root_layers {
        if let Some(head) = layers.last()
            && raw(Some(&head.format))
        {
            paths.push(head.path.clone());
        }
    } else if root.disk_format.as_deref() == Some("vmdk") {
        if let Some(head) = root.upper_layers.last() {
            if raw(Some(&head.format)) {
                paths.push(head.path.clone());
            }
        } else if let Some(upper) = &root.upper
            && raw(root.upper_format.as_deref())
        {
            paths.push(upper.clone());
        }
    } else if let Some(head) = root.disk_layers.last() {
        if raw(Some(&head.format)) {
            paths.push(head.path.clone());
        }
    } else if !root.disk_readonly
        && let Some(disk) = &root.disk
        && raw(root.disk_format.as_deref())
    {
        paths.push(disk.clone());
    }
    for entry in &launch.disks {
        let (id, rest) = entry
            .split_once(':')
            .ok_or_else(|| MicrosandboxError::Runtime("invalid prepared disk".into()))?;
        let lifecycle_owned = rest.ends_with(":lifecycle-owned");
        let rest = rest.strip_suffix(":lifecycle-owned").unwrap_or(rest);
        let rest = rest.strip_suffix(":snapshot-owned").unwrap_or(rest);
        let readonly = rest.ends_with(":ro");
        let rest = rest.strip_suffix(":ro").unwrap_or(rest);
        let (path, format) = rest
            .rsplit_once(':')
            .ok_or_else(|| MicrosandboxError::Runtime("invalid prepared disk format".into()))?;
        let layers = if lifecycle_owned {
            microsandbox_runtime::checkpoint::resolve_runtime_owned_disk_layers(
                &launch.runtime_dir,
                id,
                Path::new(path),
                readonly,
            )
            .map_err(MicrosandboxError::Runtime)?
        } else {
            None
        };
        if readonly {
            continue;
        }
        if let Some(layers) = layers {
            if let Some(head) = layers.last()
                && raw(Some(&head.format))
            {
                paths.push(head.path.clone());
            }
        } else if raw(Some(format)) {
            paths.push(Path::new(path).to_path_buf());
        }
    }
    Ok(paths)
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn restore_fixture(root: &Path) -> ExecutionLaunch {
        use microsandbox_image::checkpoint::{
            CaptureIntent, CheckpointGeometry, CheckpointManifest, LocalObjectStore,
            MemoryCaptureMode, MemoryExtent, MemoryExtentContent, MemoryManifest, ObjectId,
        };
        let closure = root.join("restore");
        let store = LocalObjectStore::open(&closure).unwrap();
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
        let memory = MemoryManifest {
            schema: "microsandbox.memory/1".into(),
            architecture: std::env::consts::ARCH.into(),
            guest_page_size: 4096,
            topology_generation: 1,
            generation: 1,
            capture_mode: MemoryCaptureMode::Full,
            pause_generation: 1,
            extents: vec![MemoryExtent {
                start: 0,
                length: page,
                content: MemoryExtentContent::Zero,
            }],
        };
        let checkpoint = CheckpointManifest {
            schema: "microsandbox.checkpoint/1".into(),
            checkpoint_id: "prepared-test".into(),
            capture_intent: CaptureIntent::FullSnapshot,
            geometry: CheckpointGeometry {
                vcpus: 1,
                max_vcpus: 1,
                memory_mib: 128,
                max_memory_mib: 128,
            },
            architecture: std::env::consts::ARCH.into(),
            pause_generation: 1,
            execution_state: store.put_bytes(b"opaque execution").unwrap(),
            memory: store
                .put_bytes(&memory.to_canonical_bytes().unwrap())
                .unwrap(),
            disks: vec![],
            devices: vec![],
            resources: vec![],
            owned_volumes: vec![],
            requires: vec![],
        };
        let bytes = checkpoint.to_canonical_bytes().unwrap();
        let id = ObjectId::from_bytes(&bytes).unwrap();
        std::fs::write(closure.join("checkpoint.json"), bytes).unwrap();
        let (mut launch, _) = LaunchConfig::default().into_execution();
        launch.memory_cache_dir = Some(root.join("cache"));
        launch.checkpoint_restore = Some(microsandbox_runtime::launch::CheckpointRestoreConfig {
            closure,
            checkpoint_root: id.to_string(),
            checkpoint_id: "prepared-test".into(),
            forked: true,
            ..Default::default()
        });
        launch
    }

    #[tokio::test]
    async fn host_restore_preparation_reports_progress_and_preserves_other_restore_modes() {
        let root = tempfile::tempdir().unwrap();
        let mut launch = restore_fixture(root.path());
        let lifecycle = tempfile::tempfile().unwrap();
        let (mut events, sender) = crate::progress::channel();
        let observer = Some(sender.downgrade());
        let first =
            prepare_restore_memory(&launch, &observer, 4 * 1024 * 1024, lifecycle.as_raw_fd())
                .await
                .unwrap()
                .unwrap();
        let second =
            prepare_restore_memory(&launch, &observer, 4 * 1024 * 1024, lifecycle.as_raw_fd())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(first.descriptor().inode, second.descriptor().inode);
        drop(sender);
        let mut phases = vec![];
        while let Some(crate::CreationProgress::Startup(event)) = events.recv().await {
            phases.push(event.phase);
        }
        assert!(phases.contains(&crate::StartupPhase::PreparingSnapshot));
        assert!(phases.contains(&crate::StartupPhase::PreparingMemoryBacking));
        assert!(phases.contains(&crate::StartupPhase::ReusingMemoryBacking));
        assert!(!phases.contains(&crate::StartupPhase::Activating));

        // Inapplicable modes must not inspect either the cache path or the extra descriptor.
        launch.memory_cache_dir = None;
        launch.checkpoint_restore.as_mut().unwrap().local_branch = true;
        assert!(
            prepare_restore_memory(&launch, &None, 0, -1)
                .await
                .unwrap()
                .is_none()
        );
        launch.checkpoint_restore.as_mut().unwrap().local_branch = false;
        launch.checkpoint_restore.as_mut().unwrap().forked = false;
        assert!(
            prepare_restore_memory(&launch, &None, 0, -1)
                .await
                .unwrap()
                .is_none()
        );
        launch.checkpoint_restore = None;
        assert!(
            prepare_restore_memory(&launch, &None, 0, -1)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn cancelled_cache_wait_keeps_lifecycle_until_the_worker_finishes() {
        use microsandbox_utils::process_lock::{
            lock_exclusive, open_lock_file, try_lock_exclusive,
        };
        let root = tempfile::tempdir().unwrap();
        let launch = restore_fixture(root.path());
        let restore = launch.checkpoint_restore.as_ref().unwrap();
        let manifest = microsandbox_image::checkpoint::CheckpointClosure::inspect_manifest(
            &restore.closure,
            None,
        )
        .unwrap();
        let cache = launch.memory_cache_dir.as_ref().unwrap();
        microsandbox_runtime::checkpoint::MemoryCache::open(cache).unwrap();
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let build_lock = open_lock_file(&cache.join("snapshots").join(format!(
            "{}-{page}.build-lock",
            manifest.memory.as_str().replace(':', "-"),
        )))
        .unwrap();
        lock_exclusive(&build_lock).unwrap();
        let lifecycle_path = root.path().join("lifecycle.lock");
        let lifecycle = open_lock_file(&lifecycle_path).unwrap();
        lock_exclusive(&lifecycle).unwrap();
        let (mut events, sender) = crate::progress::channel();
        let worker = tokio::spawn(async move {
            prepare_restore_memory(
                &launch,
                &Some(sender.downgrade()),
                4 * 1024 * 1024,
                lifecycle.as_raw_fd(),
            )
            .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while let Some(event) = events.recv().await {
                if matches!(
                    event,
                    crate::CreationProgress::Startup(crate::StartupProgress {
                        phase: crate::StartupPhase::WaitingForMemoryBacking,
                        ..
                    })
                ) {
                    return;
                }
            }
            panic!("preparation did not reach the held cache lock");
        })
        .await
        .unwrap();
        worker.abort();
        assert!(worker.await.unwrap_err().is_cancelled());
        let competing = open_lock_file(&lifecycle_path).unwrap();
        assert!(!try_lock_exclusive(&competing).unwrap());
        drop(build_lock);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !try_lock_exclusive(&competing).unwrap() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }

    #[test]
    fn pressure_admission_selects_only_writable_raw_heads() {
        let directory = tempfile::tempdir().unwrap();
        let (mut launch, _) = LaunchConfig::default().into_execution();
        launch.runtime_dir = directory.path().join("runtime");
        launch.block_writeback_limit_bytes = Some(4096);
        launch.rootfs.path = None;
        launch.rootfs.disk = Some("/root.raw".into());
        launch.rootfs.disk_format = Some("raw".into());
        launch.disks = vec![
            "one:/owned:colon.ext4:raw:snapshot-owned".into(),
            "two:/read-only.raw:raw:ro".into(),
            "three:/immutable.vmdk:vmdk".into(),
        ];
        assert_eq!(
            writeback_paths(&launch).unwrap(),
            vec![
                PathBuf::from("/root.raw"),
                PathBuf::from("/owned:colon.ext4"),
            ]
        );
        launch.block_writeback_limit_bytes = None;
        assert!(writeback_paths(&launch).unwrap().is_empty());
    }

    #[test]
    fn pressure_restart_uses_authoritative_qcow2_root_not_nominal_raw_base() {
        let directory = tempfile::tempdir().unwrap();
        let (mut launch, _) = LaunchConfig::default().into_execution();
        launch.runtime_dir = directory.path().join("runtime");
        microsandbox_runtime::checkpoint::layout::initialize_new(&launch.runtime_dir).unwrap();
        launch.block_writeback_limit_bytes = Some(4096);
        let original = directory.path().join("rootfs.raw");
        let head = directory.path().join("grown.qcow2");
        launch.rootfs.disk = Some(original.clone());
        launch.rootfs.disk_format = Some("raw".into());
        launch.rootfs.disk_runtime_owned = true;
        // A protected format fixture representing completed growth/rollover. Resource selection
        // reads metadata only; the VM's existing attachment reader still validates actual images.
        let journal = serde_json::json!({
            "schema": "microsandbox.runtime-root-disk/1",
            "volume_id": format!("vol_{}", "1".repeat(32)),
            "device_id": "vda", "layout": "flat-root", "published_generation": 1,
            "layers": [
                {"layer_id": format!("layer_{}", "2".repeat(32)), "path": original, "format": "raw", "integrity_root": null},
                {"layer_id": format!("layer_{}", "3".repeat(32)), "path": head, "format": "qcow2", "integrity_root": null}
            ]
        });
        std::fs::write(
            directory.path().join("root-disk.json"),
            serde_json::to_vec(&journal).unwrap(),
        )
        .unwrap();
        assert!(writeback_paths(&launch).unwrap().is_empty());
        let additional = directory.path().join("additional.raw");
        launch.disks = vec![format!("data:{}:raw", additional.display())];
        assert_eq!(writeback_paths(&launch).unwrap(), vec![additional]);
        launch.rootfs.disk = Some(directory.path().join("wrong-base.raw"));
        assert!(writeback_paths(&launch).is_err());
        launch.rootfs.disk = Some(original);
        launch.rootfs.disk_runtime_owned = false;
        assert!(writeback_paths(&launch).is_err());
    }

    #[test]
    fn pressure_restart_resolves_owned_disk_head_and_checks_its_binding() {
        use microsandbox_runtime::checkpoint::{
            RuntimeOwnedRootLayer, seed_runtime_owned_disk_chain,
        };

        let directory = tempfile::tempdir().unwrap();
        let (mut launch, _) = LaunchConfig::default().into_execution();
        launch.runtime_dir = directory.path().join("runtime");
        microsandbox_runtime::checkpoint::layout::initialize_new(&launch.runtime_dir).unwrap();
        launch.block_writeback_limit_bytes = Some(4096);
        let id = microsandbox_types::owned_volume_mount_id("/data");
        let original = directory
            .path()
            .join("owned-volumes")
            .join(&id)
            .join("disk.raw");
        std::fs::create_dir_all(original.parent().unwrap()).unwrap();
        std::fs::write(&original, vec![0u8; 131072]).unwrap();
        let head = original.with_file_name("head.qcow2");
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(microsandbox_image::checkpoint::create_qcow2_overlay(
                &head, 131072, &original, "raw",
            ))
            .unwrap();
        seed_runtime_owned_disk_chain(
            &launch.runtime_dir,
            &id,
            &original,
            &[
                RuntimeOwnedRootLayer {
                    path: original.clone(),
                    format: "raw".into(),
                },
                RuntimeOwnedRootLayer {
                    path: head,
                    format: "qcow2".into(),
                },
            ],
            false,
        )
        .unwrap();
        launch.disks = vec![format!(
            "{id}:{}:raw:snapshot-owned:lifecycle-owned",
            original.display()
        )];
        assert!(writeback_paths(&launch).unwrap().is_empty());
        launch.disks = vec![format!(
            "{id}:{}:raw:ro:snapshot-owned:lifecycle-owned",
            original.display()
        )];
        assert!(writeback_paths(&launch).is_err());
        let wrong = original.with_file_name("wrong.raw");
        launch.disks = vec![format!(
            "{id}:{}:raw:snapshot-owned:lifecycle-owned",
            wrong.display()
        )];
        assert!(writeback_paths(&launch).is_err());
    }

    #[test]
    fn host_binding_does_not_capture_supervisor_listener_credentials() {
        let directory = tempfile::tempdir().unwrap();
        let socket = bind_unlistened(&directory.path().join("pending.sock")).unwrap();
        let mut listening = 1_i32;
        let mut length = std::mem::size_of_val(&listening) as libc::socklen_t;
        assert_eq!(
            unsafe {
                libc::getsockopt(
                    socket.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_ACCEPTCONN,
                    (&mut listening as *mut i32).cast(),
                    &mut length,
                )
            },
            0
        );
        assert_eq!(listening, 0);
    }

    #[test]
    fn failed_endpoint_pin_does_not_block_the_next_launch() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("pending.sock");
        assert!(
            StagedEndpoint::bind_with_pin(&path, |_| Err(std::io::Error::from_raw_os_error(
                libc::EMFILE
            )))
            .is_err()
        );
        assert!(!path.exists());
        let replacement = StagedEndpoint::bind(&path).unwrap();
        drop(replacement);
        assert!(!path.exists());
    }

    #[test]
    fn stale_endpoint_guard_never_deletes_a_replacement() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("pending.sock");
        let old = StagedEndpoint::bind(&path).unwrap();
        std::fs::rename(&path, directory.path().join("old.sock")).unwrap();
        let replacement = StagedEndpoint::bind(&path).unwrap();
        drop(old);
        assert_eq!(
            std::fs::metadata(&path).unwrap().ino(),
            replacement.identity().unwrap().1
        );
    }
}
