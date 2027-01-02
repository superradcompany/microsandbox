//! Trusted compiler from admitted prepared execution inputs to one enforcing jail launch.
//! Own execution paths remain stable for existing journals; external resources are projected
//! individually. The lifecycle witness is consumed/closed before guest execution; no host catalog,
//! cache directory or ambient descriptor survives activation.

use std::ffi::CString;
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use microsandbox_jailer::{
    CapabilityAccess as Access, CapabilityMount, CapabilityPurpose as Purpose, CgroupLimits,
    CredentialPlan, DescriptorGrant, DescriptorIdentity, DescriptorKind as Kind, EnvironmentGrant,
    JailDescriptor, JailLaunchConfig, JailMountSource, JailPlan, LimitPlan, PlannedDescriptor,
    PreparedJailLaunch, PrivateRootLimits, RunCgroup, RuntimeArchitecture, SealedPlan,
};
use microsandbox_runtime::prepared_launch::PreparedLaunch;
use sha2::{Digest, Sha256};

use super::jail_bundle;
use crate::config::JailerConfig;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

pub(super) struct PreparedJailedRun {
    launch: PreparedJailLaunch,
    broker: microsandbox_jailer::BrokerCloneConfig,
    ready: File,
    receipt: [u8; 88],
    resources: JailResources,
}

/// Host-only cleanup ownership. A dropped client/coordinator cannot remove a populated group.
pub(crate) struct JailResources {
    group: RunCgroup,
    group_path: PathBuf,
    staging: Option<(PathBuf, (u64, u64))>,
    broker_staging: Option<(PathBuf, (u64, u64))>,
    evidence: Option<microsandbox_runtime::supervised_host::JailRunRecord>,
    durable_owner: bool,
}

struct Compiler {
    descriptors: Vec<JailDescriptor>,
    planned: Vec<PlannedDescriptor>,
    mounts: Vec<CapabilityMount>,
    sources: Vec<JailMountSource>,
    execution: PathBuf,
    protected: Vec<PathBuf>,
}

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl PreparedJailedRun {
    pub(super) fn evidence(&self) -> &microsandbox_runtime::supervised_host::JailRunRecord {
        self.resources
            .evidence
            .as_ref()
            .expect("compiled jail evidence")
    }

    /// Call only after durable host admission succeeds. Missing cleanup evidence must never
    /// be interpreted as proof that a former cgroup was empty.
    pub(super) fn transfer_cleanup(&mut self) {
        self.resources.durable_owner = true;
    }

    pub(super) fn spawn(self) -> io::Result<super::child::RuntimeChild> {
        super::child_reaper::prepare()?;
        let child = self.launch.spawn(&self.resources.group)?;
        let broker = self.broker.spawn(&self.resources.group, &child)?;
        super::child::RuntimeChild::jailed(child, broker, self.ready, self.receipt, self.resources)
    }
}

impl Compiler {
    /// A read-only FD on a writable host mount can be reopened writable through procfs.
    /// Project disk-backed RAM and let stage1 replace that FD through its private RO mount.
    fn project_memory_backing(&mut self, file: &File) -> io::Result<()> {
        let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
        let immutable = microsandbox_runtime::memory_handoff::MEMORY_SEALS;
        if seals >= 0 && seals & immutable == immutable {
            return Ok(());
        }
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.len() == 0 {
            return Err(invalid("RAM capability is not a nonempty regular backing"));
        }
        if self.planned.iter().any(|entry| {
            entry.purpose == Purpose::MemoryBacking
                && (entry.grant.identity.device, entry.grant.identity.inode)
                    == (metadata.dev(), metadata.ino())
        }) {
            return Ok(());
        }
        let source = fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
        clean_absolute(&source)?;
        let projected = open_resource(&source, false, false)?;
        let observed = projected.metadata()?;
        if (observed.dev(), observed.ino(), observed.len())
            != (metadata.dev(), metadata.ino(), metadata.len())
        {
            return Err(invalid("RAM backing locator changed identity"));
        }
        let target = if source.starts_with(self.execution.canonicalize()?) {
            // No hardlink alias in the otherwise writable execution tree may bypass this
            // exact-file overlay. Child setup checks the link count again before the mount.
            if observed.nlink() != 1 {
                return Err(invalid("in-tree RAM backing has unconfined aliases"));
            }
            source.clone()
        } else {
            PathBuf::from(format!("/cap/{}", self.descriptors.len()))
        };
        self.add(
            projected,
            Purpose::MemoryBacking,
            Kind::RegularFile {
                min_bytes: metadata.len(),
                max_bytes: metadata.len(),
            },
            Access::ReadOnly,
            None,
            Some((source, target, true)),
            None,
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn add(
        &mut self,
        file: File,
        purpose: Purpose,
        kind: Kind,
        access: Access,
        runtime_fd: Option<i32>,
        projection: Option<(PathBuf, PathBuf, bool)>,
        digest: Option<[u8; 32]>,
    ) -> io::Result<u16> {
        let slot = u16::try_from(self.descriptors.len()).map_err(io::Error::other)?;
        let identity = DescriptorIdentity::capture(file.as_fd()).map_err(io::Error::other)?;
        self.planned.push(PlannedDescriptor {
            grant: DescriptorGrant {
                slot,
                identity,
                kind,
                access,
            },
            purpose,
            inherit_into_runtime: runtime_fd.is_some(),
            digest,
        });
        self.descriptors.push(JailDescriptor {
            slot,
            file,
            runtime_fd,
        });
        if let Some((source, target, read_only)) = projection {
            self.sources.push(JailMountSource { slot, path: source });
            self.mounts.push(CapabilityMount {
                slot,
                target: utf8(&target)?.into(),
                read_only,
            });
        }
        Ok(slot)
    }

    fn project(
        &mut self,
        path: &Path,
        purpose: Purpose,
        read_only: bool,
        follow: bool,
        preserve_path: bool,
    ) -> io::Result<PathBuf> {
        clean_absolute(path)?;
        // The runtime can create/roll over its own journals and disks. Preserve those exact
        // logical paths rather than bind-mounting individual files that need atomic rename.
        if path.starts_with(&self.execution) {
            let file = open_resource(path, false, follow)?;
            let resolved = fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
            if !resolved.starts_with(self.execution.canonicalize()?) {
                return Err(invalid("execution resource escapes its admitted own tree"));
            }
            return Ok(path.into());
        }
        let file = open_resource(path, !read_only, follow)?;
        let metadata = file.metadata()?;
        let source = fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
        clean_absolute(&source)?;
        if purpose != Purpose::ImageBacking
            && self.protected.iter().any(|root| {
                source.starts_with(root) || (metadata.is_dir() && root.starts_with(&source))
            })
        {
            return Err(invalid(
                "resource projection would expose protected host authority",
            ));
        }
        if purpose == Purpose::ImageBacking && !metadata.is_file() {
            return Err(invalid(
                "image backing authority is one regular file, never its directory",
            ));
        }
        let kind = if metadata.is_file() {
            Kind::RegularFile {
                min_bytes: 0,
                max_bytes: u64::MAX - 1,
            }
        } else if metadata.is_dir() {
            Kind::Directory
        } else {
            return Err(invalid(
                "projected resource is not a regular file or directory",
            ));
        };
        let identity = (metadata.dev(), metadata.ino());
        if preserve_path
            && let Some(mount) = self
                .mounts
                .iter()
                .find(|mount| Path::new(&mount.target) == path)
        {
            let planned = self
                .planned
                .iter()
                .find(|entry| entry.grant.slot == mount.slot)
                .ok_or_else(|| invalid("existing projection lost its source"))?;
            if (planned.grant.identity.device, planned.grant.identity.inode) != identity
                || mount.read_only != read_only
            {
                return Err(invalid(
                    "same logical resource path resolved to different authority",
                ));
            }
            return Ok(path.into());
        }
        if !preserve_path {
            for (mount, planned) in self.mounts.iter().filter_map(|mount| {
                self.planned
                    .iter()
                    .find(|p| p.grant.slot == mount.slot)
                    .map(|p| (mount, p))
            }) {
                if (planned.grant.identity.device, planned.grant.identity.inode) == identity
                    && mount.read_only == read_only
                {
                    return Ok(PathBuf::from(&mount.target));
                }
            }
        }
        let target = if preserve_path {
            path.into()
        } else {
            PathBuf::from(format!("/cap/{}", self.descriptors.len()))
        };
        self.add(
            file,
            purpose,
            kind,
            if read_only || metadata.is_dir() {
                Access::ReadOnly
            } else {
                Access::ReadWrite
            },
            None,
            Some((source, target.clone(), read_only)),
            None,
        )?;
        Ok(target)
    }

    fn mount_spec(&mut self, value: &str) -> io::Result<String> {
        let (tag, rest) = value
            .split_once(':')
            .ok_or_else(|| invalid("invalid prepared mount"))?;
        let (path, options) = rest
            .rsplit_once(':')
            .map_or((rest, None), |(path, options)| (path, Some(options)));
        let options_list = options
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .collect::<Vec<_>>();
        let path = self.project(
            Path::new(path),
            Purpose::Bind,
            options_list.contains(&"ro"),
            options_list.contains(&"follow-root-symlinks"),
            false,
        )?;
        Ok(format!(
            "{tag}:{}{}",
            utf8(&path)?,
            options.map(|value| format!(":{value}")).unwrap_or_default()
        ))
    }

    fn disk_spec(&mut self, value: &str) -> io::Result<String> {
        let (id, rest) = value
            .split_once(':')
            .ok_or_else(|| invalid("invalid prepared disk"))?;
        let mut body = rest;
        for suffix in [":lifecycle-owned", ":snapshot-owned", ":ro"] {
            if let Some(value) = body.strip_suffix(suffix) {
                body = value;
            }
        }
        let (path, _) = body
            .rsplit_once(':')
            .ok_or_else(|| invalid("invalid prepared disk format"))?;
        let suffix = &rest[path.len()..];
        let readonly = suffix.split(':').any(|part| part == "ro");
        let target = self.project(Path::new(path), Purpose::Disk, readonly, false, false)?;
        Ok(format!("{id}:{}{suffix}", utf8(&target)?))
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Drop for JailResources {
    fn drop(&mut self) {
        // Never infer process death from a handle disappearing. Only remove our exact empty
        // leaf and empty staging inode; failures preserve evidence for host reconciliation.
        if self.durable_owner || self.group.is_empty() != Ok(true) {
            return;
        }
        if let Ok(actual) = fs::symlink_metadata(&self.group_path)
            && let Ok(pin) = self.group.as_fd().try_clone_to_owned()
            && let Ok(expected) = File::from(pin).metadata()
            && (actual.dev(), actual.ino()) == (expected.dev(), expected.ino())
        {
            let _ = fs::remove_dir(&self.group_path);
        }
        for (path, expected) in self.staging.iter().chain(&self.broker_staging) {
            if let Ok(actual) = fs::symlink_metadata(path)
                && (actual.dev(), actual.ino()) == *expected
            {
                let _ = fs::remove_dir(path);
            }
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// All inputs originate in trusted host admission. In particular, OCI backing files must be
/// derived from the selected image's verified metadata, never arbitrary VMDK extent strings.
#[allow(clippy::too_many_arguments)]
pub(super) fn prepare(
    policy: &JailerConfig,
    request: microsandbox_protocol::supervisor::JailLimitRequest,
    home: &Path,
    runtime: &Path,
    runtime_version: &str,
    agentd: &[u8],
    mut launch: PreparedLaunch,
    arguments: Vec<String>,
    inherited: &[(i32, i32)],
    recovery: &microsandbox_runtime::handle_recovery::PreparedLogRecovery,
    disk_locks: &[File],
    readonly_image_extents: &[PathBuf],
    max_memory_mib: u32,
    extra_protected_roots: &[PathBuf],
    execution_socket_nodes: &[(PathBuf, (u64, u64))],
) -> io::Result<PreparedJailedRun> {
    let limits = super::jail_readiness::resolve_limits(policy, request)?;
    if max_memory_mib == 0 {
        return Err(invalid(
            "jailer requires finite nonzero limits and at least 1024 descriptors",
        ));
    }
    PreparedLaunch::decode(&serde_json::to_vec(&launch).map_err(io::Error::other)?)
        .map_err(io::Error::other)?;
    if !launch.execution.vsock.is_empty() {
        return Err(invalid(
            "jailed custom-vsock host route relay is not connected",
        ));
    }
    if launch.execution.runtime_dir.parent() != Some(launch.trampoline_sandbox_dir.as_path()) {
        return Err(invalid(
            "prepared execution root disagrees with its runtime directory",
        ));
    }
    let execution_root = launch.trampoline_sandbox_dir.clone();
    clean_absolute(&execution_root)?;
    // Old private host files cannot be reopened through a writable execution-tree projection.
    // Host migration must finish before this compiler can admit that tree to a jail.
    for forbidden in ["supervised-runs", ".supervised-runs"] {
        match fs::symlink_metadata(execution_root.join(forbidden)) {
            Ok(_) => {
                return Err(invalid(
                    "host supervision state remains inside the execution root",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    let credentials = CredentialPlan::capture_current().map_err(io::Error::other)?;
    let identity = launch
        .execution
        .runtime_supervision
        .ok_or_else(|| invalid("missing jail boot identity"))?;
    let stage1 = policy
        .executable
        .clone()
        .unwrap_or_else(|| runtime.with_file_name("msb-jailer"));
    let bundle = jail_bundle::prepare_bundle(
        &policy
            .bundle_directory
            .clone()
            .unwrap_or_else(|| home.join("bundles/jailer")),
        &launch.execution.libkrunfw_path,
        &stage1,
        agentd,
        runtime_version,
    )?;
    #[cfg(feature = "net")]
    if launch
        .execution
        .network
        .as_ref()
        .is_some_and(|network| network.config().enabled && network.config().tls.enabled)
        && !bundle.supports_managed_tls_ca
    {
        return Err(invalid(
            "selected msb-jail-runtime does not support managed per-sandbox TLS interception under linux-jail-v1; upgrade the jailer runtime bundle",
        ));
    }
    let (bootstrap_policy_digest, runtime_policy_digest) =
        microsandbox_jailer::jail_policy_digests(false)?;
    // Same package versions can contain different compiled filters. Bind the actual policy
    // artifacts into the sealed private bootstrap, and require that identity again at READY.
    launch.jail_identity = Some(
        microsandbox_runtime::prepared_launch::PreparedJailIdentity {
            runtime_bundle_digest: bundle.digest,
            bootstrap_policy_digest,
            runtime_policy_digest,
        },
    );
    // Never seal the authenticated recovery key into a VM-readable config. The host keeps
    // its original identity for the broker; the VMM can validate only its own producer.
    launch.broker_log = Some(
        launch
            .execution
            .sealed_log_recovery
            .take()
            .ok_or_else(|| invalid("missing broker log handoff"))?
            .log_ring_identity(),
    );
    let mut pair = [-1; 2];
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            pair.as_mut_ptr(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    let grant_rx = unsafe { File::from_raw_fd(pair[0]) };
    let grant_tx = unsafe { File::from_raw_fd(pair[1]) };
    let mut inherited = inherited.to_vec();
    inherited.push((
        grant_rx.as_raw_fd(),
        microsandbox_runtime::broker_grants::GRANT_FD,
    ));
    let mut broker_members = Vec::new();
    let mut broker_fds = Vec::new();
    for member in &bundle.members {
        // Firmware and guest init are not broker inputs. The broker receives no VM data.
        if matches!(
            member.target.to_str(),
            Some("/bundle/agentd" | "/bundle/libkrunfw.so")
        ) {
            continue;
        }
        let index = broker_members.len();
        if index >= 64 {
            return Err(invalid("broker loader closure exceeds descriptor budget"));
        }
        broker_members.push(microsandbox_jailer::BrokerMember {
            source: member.source.clone(),
            target: member.target.clone(),
            verity: microsandbox_jailer::measure_bundle_verity(&member.file)?,
        });
        broker_fds.push(microsandbox_jailer::BrokerDescriptor {
            file: member.file.try_clone()?,
            destination: 256 + index as i32,
        });
    }
    let mut compiler = Compiler {
        descriptors: Vec::new(),
        planned: Vec::new(),
        mounts: Vec::new(),
        sources: Vec::new(),
        execution: execution_root.clone(),
        protected: protected_roots(home, policy, extra_protected_roots)?,
    };
    for member in bundle.members {
        let purpose = if member.target == Path::new("/bundle/msb") {
            Purpose::Runtime
        } else {
            Purpose::BundleMember
        };
        let size = member.file.metadata()?.len();
        compiler.add(
            member.file,
            purpose,
            Kind::RegularFile {
                min_bytes: size,
                max_bytes: size,
            },
            Access::ReadOnly,
            None,
            Some((member.source, member.target, true)),
            Some(member.digest),
        )?;
    }
    let execution_file = open_resource(&execution_root, false, false)?;
    if !execution_file.metadata()?.is_dir() {
        return Err(invalid("execution root is not a directory"));
    }
    let socket_nodes = execution_socket_nodes
        .iter()
        .filter_map(|(path, (device, inode))| {
            path.strip_prefix(&execution_root).ok().map(|relative| {
                microsandbox_jailer::ExecutionSocketNode {
                    path: relative.into(),
                    device: *device,
                    inode: *inode,
                }
            })
        })
        .collect::<Vec<_>>();
    microsandbox_jailer::validate_execution_storage(execution_file.as_fd(), &socket_nodes)?;
    compiler.add(
        execution_file,
        Purpose::ExecutionStorage,
        Kind::Directory,
        Access::ReadOnly,
        None,
        Some((
            execution_root.canonicalize()?,
            execution_root.clone(),
            false,
        )),
        None,
    )?;
    for path in readonly_image_extents {
        compiler.project(path, Purpose::ImageBacking, true, false, true)?;
    }
    launch.execution.libkrunfw_path = "/bundle/libkrunfw.so".into();
    launch.execution.memory_cache_dir = None;
    launch.execution.log_dir = "/run/logs".into();
    if let Some(path) = &mut launch.execution.rootfs.path {
        *path = compiler.project(
            path,
            Purpose::RootFilesystem,
            false,
            launch.execution.rootfs.follow_root_symlinks,
            false,
        )?;
    }
    if let Some(path) = &mut launch.execution.rootfs.disk {
        let vmdk = launch.execution.rootfs.disk_format.as_deref() == Some("vmdk");
        if vmdk && readonly_image_extents.is_empty() {
            return Err(invalid("VMDK root has no host-admitted backing closure"));
        }
        *path = compiler.project(
            path,
            if vmdk {
                Purpose::ImageBacking
            } else {
                Purpose::Disk
            },
            vmdk || launch.execution.rootfs.disk_readonly,
            false,
            vmdk,
        )?;
    }
    if let Some(path) = &mut launch.execution.rootfs.upper {
        *path = compiler.project(path, Purpose::Disk, false, false, false)?;
    }
    for chain in [
        &mut launch.execution.rootfs.disk_layers,
        &mut launch.execution.rootfs.upper_layers,
    ] {
        for layer in chain {
            if !layer.path.starts_with(&execution_root) {
                return Err(invalid(
                    "managed disk layer is outside its own execution tree",
                ));
            }
            compiler.project(&layer.path, Purpose::Disk, false, false, false)?;
        }
    }
    for mount in &mut launch.execution.mounts {
        *mount = compiler.mount_spec(mount)?;
    }
    for mount in &mut launch.execution.file_mounts {
        mount.mount = compiler.mount_spec(&mount.mount)?;
    }
    for disk in &mut launch.execution.disks {
        *disk = compiler.disk_spec(disk)?;
    }
    if let Some(restore) = &mut launch.execution.checkpoint_restore {
        restore.closure = compiler.project(&restore.closure, Purpose::Bind, true, false, false)?;
    }
    for (source, destination) in &inherited {
        let (purpose, kind, access) = inherited_kind(*destination, *source)?;
        let file = File::from(unsafe { BorrowedFd::borrow_raw(*source) }.try_clone_to_owned()?);
        if matches!(destination, 83 | 95) {
            compiler.project_memory_backing(&file)?;
        }
        let digest = if *destination == microsandbox_runtime::prepared_launch::NETWORK_FD {
            #[cfg(feature = "net")]
            {
                Some(
                    launch
                        .network_resources
                        .as_ref()
                        .ok_or_else(|| invalid("network capability has no admitted descriptor"))?
                        .sha256,
                )
            }
            #[cfg(not(feature = "net"))]
            {
                return Err(invalid("network capability requires networking support"));
            }
        } else {
            None
        };
        compiler.add(
            file,
            purpose,
            kind,
            access,
            Some(*destination),
            None,
            digest,
        )?;
    }
    for (index, file) in disk_locks.iter().enumerate() {
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(invalid("disk witness is not a regular admitted backing"));
        }
        let admitted = compiler.planned.iter().any(|entry| {
            matches!(
                entry.purpose,
                Purpose::Disk | Purpose::RootFilesystem | Purpose::ImageBacking
            ) && entry.grant.identity.device == metadata.dev()
                && entry.grant.identity.inode == metadata.ino()
        });
        if !admitted {
            let path = fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
            if !path.starts_with(execution_root.canonicalize()?) {
                return Err(invalid("disk lock is outside admitted backing authority"));
            }
            let witness = open_resource(&path, false, false)?.metadata()?;
            if (witness.dev(), witness.ino()) != (metadata.dev(), metadata.ino()) {
                return Err(invalid("disk witness inode changed"));
            }
        }
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        let access = match flags & libc::O_ACCMODE {
            libc::O_RDONLY => Access::ReadOnly,
            libc::O_RDWR => Access::ReadWrite,
            _ => return Err(invalid("invalid disk witness access")),
        };
        compiler.add(
            file.try_clone()?,
            Purpose::DiskWitness,
            Kind::RegularFile {
                min_bytes: 0,
                max_bytes: u64::MAX - 1,
            },
            access,
            Some(512 + index as i32),
            None,
            None,
        )?;
    }
    for (path, purpose, fd, device) in [
        ("/dev/null", Purpose::NullDevice, 80, 259),
        ("/dev/kvm", Purpose::Kvm, 82, 2792),
    ] {
        let file = File::options()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        compiler.add(
            file,
            purpose,
            Kind::CharacterDevice { device },
            Access::ReadWrite,
            Some(fd),
            None,
            None,
        )?;
    }
    let bytes = serde_json::to_vec(&launch).map_err(io::Error::other)?;
    let sealed = SealedPlan::create(&bytes).map_err(io::Error::other)?;
    let config = File::open(format!("/proc/self/fd/{}", sealed.file().as_raw_fd()))?;
    compiler.add(
        config,
        Purpose::RuntimeConfig,
        Kind::RegularFile {
            min_bytes: bytes.len() as u64,
            max_bytes: bytes.len() as u64,
        },
        Access::ReadOnly,
        Some(96),
        None,
        Some(Sha256::digest(&bytes).into()),
    )?;
    // All disk-backed execution capabilities must cross the same throttle queue,
    // including mapped journals, restored RAM, immutable bundle pages and disk witnesses.
    // Memory-only internal handles cannot issue block I/O (swap.max is zero).
    let disk_rates = [
        limits.disk_read_bytes_per_sec,
        None,
        limits.disk_read_iops,
        None,
    ];
    let io_device = if disk_rates.iter().any(Option::is_some) {
        let dev = super::jail_io::DiskDevice::for_file(&bundle.stage1)?;
        for entry in &compiler.descriptors {
            let meta = entry.file.metadata()?;
            if !meta.is_dir() && !meta.is_file() {
                continue;
            }
            if meta.is_file()
                && unsafe { libc::fcntl(entry.file.as_raw_fd(), libc::F_GET_SEALS) } >= 0
            {
                continue;
            }
            dev.verify(&entry.file)?;
        }
        Some(dev)
    } else {
        None
    };
    let memory_bytes =
        (u64::from(max_memory_mib) + u64::from(policy.memory_overhead_mib)) * 1024 * 1024;
    let group_path = policy
        .cgroup_parent
        .join(format!("msb-{}", hex::encode(identity.runtime_boot_id)));
    clean_absolute(&group_path)?;
    fs::DirBuilder::new().mode(0o700).create(&group_path)?;
    let group = match open_resource(&group_path, false, false).and_then(|file| {
        RunCgroup::configure_empty_with_cpu(
            file.into(),
            CgroupLimits {
                memory_bytes,
                swap_bytes: 0,
                tasks: limits.tasks,
            },
            limits.cpu,
        )
        .and_then(|group| match io_device {
            Some(dev) => group.with_disk_limits((dev.0, dev.1), disk_rates),
            None => Ok(group),
        })
        .map_err(io::Error::other)
    }) {
        Ok(group) => group,
        Err(error) => {
            let _ = fs::remove_dir(&group_path);
            return Err(error);
        }
    };
    // Install cleanup ownership before any further fallible host preparation. It observes the
    // exact retained cgroup, so even a partial staging failure cannot retire a live process.
    let mut resources = JailResources {
        group,
        group_path,
        staging: None,
        broker_staging: None,
        evidence: None,
        durable_owner: false,
    };
    let staging_parent = home.join("run/jail-roots");
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&staging_parent)?;
    let staging = staging_parent.join(hex::encode(identity.runtime_boot_id));
    fs::DirBuilder::new().mode(0o700).create(&staging)?;
    let staging_stat = fs::symlink_metadata(&staging)?;
    resources.staging = Some((staging.clone(), (staging_stat.dev(), staging_stat.ino())));
    let staging_file = open_resource(&staging, false, false)?;
    let broker_path =
        staging_parent.join(format!("{}-broker", hex::encode(identity.runtime_boot_id)));
    fs::DirBuilder::new().mode(0o700).create(&broker_path)?;
    let broker_dir = open_resource(&broker_path, false, false)?;
    let bs = broker_dir.metadata()?;
    resources.broker_staging = Some((broker_path.clone(), (bs.dev(), bs.ino())));
    let mut pipe = [-1; 2];
    if unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let ready = unsafe { File::from_raw_fd(pipe[0]) };
    let writer = unsafe { File::from_raw_fd(pipe[1]) };
    let (first, final_filter) = microsandbox_jailer::broker_policy_digests()?;
    let mut receipt = [0; 88];
    receipt[..8].copy_from_slice(b"MSBBRD01");
    receipt[8..24].copy_from_slice(&identity.runtime_boot_id);
    receipt[24..56].copy_from_slice(&first);
    receipt[56..].copy_from_slice(&final_filter);
    let mut auxiliary = [false; 2];
    for (i, dest) in [87, 88].into_iter().enumerate() {
        if let Some(&(source, _)) = inherited.iter().find(|(_, fd)| *fd == dest) {
            auxiliary[i] = true;
            broker_fds.push(microsandbox_jailer::BrokerDescriptor {
                destination: dest,
                file: File::from(unsafe { BorrowedFd::borrow_raw(source) }.try_clone_to_owned()?),
            });
        }
    }
    let core = microsandbox_runtime::resource_broker::BrokerRecoveryConfig {
        generation: 1,
        boot: identity.runtime_boot_id,
        lineage: identity.sandbox_lineage_id,
        policies: [first, final_filter],
        recovery: recovery.identity.clone(),
        metrics: auxiliary[0],
        pressure: auxiliary[1],
    };
    let sealed_core = SealedPlan::create(&serde_json::to_vec(&core).map_err(io::Error::other)?)
        .map_err(io::Error::other)?;
    for (destination, file) in [
        (81, grant_tx),
        (82, writer),
        (89, recovery.reader.try_clone()?),
        (90, File::from(recovery.listener.try_clone()?)),
        (96, sealed_core.file().try_clone()?),
    ] {
        broker_fds.push(microsandbox_jailer::BrokerDescriptor { destination, file });
    }
    let broker = microsandbox_jailer::BrokerCloneConfig {
        credentials: credentials.clone(),
        limits: CgroupLimits {
            memory_bytes,
            swap_bytes: 0,
            tasks: limits.tasks,
        },
        bootstrap: microsandbox_jailer::BrokerStage {
            generation: 1,
            ids: [credentials.uid(), credentials.gid()],
            limits: [limits.open_files, limits.tasks.max(4096)],
            staging: broker_path.canonicalize()?,
            members: broker_members,
            auxiliary,
        }
        .seal()?,
        stage1: bundle.stage1.try_clone()?,
        stage1_sha256: bundle.stage1_digest,
        staging: broker_dir,
        descriptors: broker_fds,
    };
    let metadata = staging_file.metadata()?;
    if (metadata.dev(), metadata.ino()) != (staging_stat.dev(), staging_stat.ino()) {
        return Err(invalid("jail staging inode changed"));
    }
    compiler.add(
        File::from(resources.group.as_fd().try_clone_to_owned()?),
        Purpose::Cgroup,
        Kind::Directory,
        Access::ReadOnly,
        None,
        None,
        None,
    )?;
    compiler.mounts.sort_by(|a, b| a.target.cmp(&b.target));
    let plan = JailPlan {
        architecture: if cfg!(target_arch = "x86_64") {
            RuntimeArchitecture::X86_64
        } else {
            RuntimeArchitecture::Aarch64
        },
        plan_id: identity.runtime_boot_id,
        lineage_id: identity.sandbox_lineage_id,
        runtime_boot_id: identity.runtime_boot_id,
        runtime_bundle_digest: bundle.digest,
        bootstrap_policy_digest,
        runtime_policy_digest,
        credentials,
        limits: LimitPlan {
            memory_bytes,
            swap_bytes: 0,
            processes: limits.tasks,
            open_files: limits.open_files,
            user_processes: limits.tasks.max(4096),
            locked_memory_bytes: 0,
        },
        descriptors: compiler.planned,
        mounts: compiler.mounts,
        environment: vec![
            EnvironmentGrant::LocaleC,
            EnvironmentGrant::TimezoneUtc,
            EnvironmentGrant::AgentdBundle,
        ],
    };
    let group_identity = File::from(resources.group.as_fd().try_clone_to_owned()?).metadata()?;
    resources.evidence = Some(microsandbox_runtime::supervised_host::JailRunRecord {
        prepared_limits: Some(microsandbox_protocol::supervisor::JailLimitRequest {
            runtime_scratch_mib: Some(limits.scratch_mib),
            max_tasks: Some(limits.tasks),
            max_open_files: Some(limits.open_files),
            cpu_weight: limits.cpu.weight(),
            cpu_quota_millicores: limits.cpu.quota().map(|(q, p)| (q * 1000 / p) as u32),
            disk_read_bytes_per_sec: limits.disk_read_bytes_per_sec,
            disk_read_iops: limits.disk_read_iops,
        }),
        plan_digest: Sha256::digest(plan.encode().map_err(io::Error::other)?).into(),
        bundle_digest: plan.runtime_bundle_digest,
        runtime_policy_digest: plan.runtime_policy_digest,
        bootstrap_policy_digest: plan.bootstrap_policy_digest,
        cgroup_path: resources.group_path.clone(),
        cgroup_dev: group_identity.dev(),
        cgroup_ino: group_identity.ino(),
        staging_path: staging.clone(),
        staging_dev: staging_stat.dev(),
        staging_ino: staging_stat.ino(),
        broker_staging: Some((broker_path, bs.dev(), bs.ino())),
    });
    let launch = PreparedJailLaunch::prepare(
        JailLaunchConfig {
            plan,
            descriptors: compiler.descriptors,
            mount_sources: compiler.sources,
            staging_directory: staging_file,
            staging_path: staging.canonicalize()?,
            root_limits: PrivateRootLimits {
                root_bytes: 16 * 1024 * 1024,
                temporary_bytes: u64::from(limits.scratch_mib) * 1024 * 1024,
                run_bytes: 16 * 1024 * 1024,
                inodes: 65536,
            },
            runtime_arguments: arguments,
            custom_vsock: false,
        },
        bundle.stage1,
        bundle.stage1_digest,
    )?;
    Ok(PreparedJailedRun {
        launch,
        broker,
        ready,
        receipt,
        resources,
    })
}

fn inherited_kind(destination: i32, source: i32) -> io::Result<(Purpose, Kind, Access)> {
    let regular = || -> io::Result<Kind> {
        let file = File::from(unsafe { BorrowedFd::borrow_raw(source) }.try_clone_to_owned()?);
        let length = file.metadata()?.len();
        Ok(Kind::RegularFile {
            min_bytes: length,
            max_bytes: length,
        })
    };
    Ok(match destination {
        81 => (Purpose::NetworkConfig, regular()?, Access::ReadOnly),
        microsandbox_runtime::broker_grants::GRANT_FD => {
            (Purpose::HostService, Kind::UnixSeqpacket, Access::ReadWrite)
        }
        83 | 95 => (Purpose::Memory, regular()?, Access::ReadOnly),
        84 => (
            Purpose::AgentListener,
            Kind::UnixBoundStream,
            Access::Accept,
        ),
        85 => (
            Purpose::ControlListener,
            Kind::UnixBoundStream,
            Access::Accept,
        ),
        86 => (
            Purpose::BootstrapChannel,
            Kind::UnixDatagram,
            Access::ReadWrite,
        ),
        87 => (Purpose::Metrics, regular()?, Access::ReadWrite),
        88 => (Purpose::Pressure, regular()?, Access::ReadOnly),
        89 | 90 => {
            return Err(invalid(
                "broker recovery capabilities must not enter the jailed runtime",
            ));
        }
        91 => (Purpose::Log, regular()?, Access::WriteOnly),
        92 => (Purpose::Journal, regular()?, Access::ReadWrite),
        93 => (Purpose::ProjectionA, regular()?, Access::ReadWrite),
        94 => (Purpose::ProjectionB, regular()?, Access::ReadWrite),
        98 => (Purpose::Startup, Kind::Pipe, Access::WriteOnly),
        99 => (Purpose::LifecycleWitness, regular()?, Access::ReadWrite),
        _ => {
            return Err(invalid(
                "unexpected inherited jail descriptor; ambient config/watch handles are forbidden",
            ));
        }
    })
}

pub(super) fn open_resource(path: &Path, writable: bool, follow: bool) -> io::Result<File> {
    clean_absolute(path)?;
    let path = if follow {
        path.canonicalize()?
    } else {
        path.into()
    };
    let name = CString::new(path.as_os_str().as_encoded_bytes()).map_err(io::Error::other)?;
    let how = OpenHow {
        flags: (libc::O_PATH | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: 0x04 | 0x02,
    };
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            name.as_ptr(),
            &how,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let pin = unsafe { File::from_raw_fd(fd as i32) };
    let metadata = pin.metadata()?;
    if !metadata.is_file() && !metadata.is_dir() {
        return Err(invalid("resource is not a regular file or directory"));
    }
    File::options()
        .read(true)
        .write(writable && metadata.is_file())
        .custom_flags(libc::O_CLOEXEC)
        .open(format!("/proc/self/fd/{}", pin.as_raw_fd()))
}

fn protected_roots(
    home: &Path,
    policy: &JailerConfig,
    extra: &[PathBuf],
) -> io::Result<Vec<PathBuf>> {
    let home = home.canonicalize()?;
    let mut roots = ["db", "sandboxes", "run", "cache", "bundles", "logs"]
        .iter()
        .map(|part| home.join(part))
        .collect::<Vec<_>>();
    for directory in [
        Some(&policy.cgroup_parent),
        policy.bundle_directory.as_ref(),
    ]
    .into_iter()
    .flatten()
    .chain(extra)
    {
        // Existing operator-selected aliases are resolved before overlap comparison. An absent
        // bundle directory is still protected lexically beneath its canonical existing parent.
        let value = match directory.canonicalize() {
            Ok(value) => value,
            Err(error) if error.kind() == io::ErrorKind::NotFound => directory
                .parent()
                .ok_or_else(|| invalid("protected directory has no parent"))?
                .canonicalize()?
                .join(
                    directory
                        .file_name()
                        .ok_or_else(|| invalid("invalid protected directory"))?,
                ),
            Err(error) => return Err(error),
        };
        roots.push(value);
    }
    Ok(roots)
}

fn clean_absolute(path: &Path) -> io::Result<()> {
    let value = utf8(path)?;
    if !value.starts_with('/')
        || value.len() > 4096
        || value.contains('\0')
        || value[1..]
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err(invalid("invalid absolute jail resource locator"));
    }
    Ok(())
}

fn utf8(path: &Path) -> io::Result<&str> {
    path.to_str()
        .ok_or_else(|| invalid("non-UTF8 jail resource locator"))
}
fn invalid(message: &str) -> io::Error {
    io::Error::other(message)
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn compiler(root: &Path) -> Compiler {
        Compiler {
            descriptors: Vec::new(),
            planned: Vec::new(),
            mounts: Vec::new(),
            sources: Vec::new(),
            execution: root.into(),
            protected: Vec::new(),
        }
    }

    #[test]
    fn disk_ram_requires_private_projection_and_in_tree_aliases_are_rejected() {
        let root = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let own = root.path().join("ram");
        fs::write(&own, b"memory").unwrap();
        let file = File::open(&own).unwrap();
        let mut local = compiler(root.path());
        local.project_memory_backing(&file).unwrap();
        assert_eq!(local.mounts[0].target, own.to_str().unwrap());
        assert!(local.mounts[0].read_only);
        assert!(!local.planned[0].inherit_into_runtime);
        fs::hard_link(&own, root.path().join("alias")).unwrap();
        assert!(compiler(root.path()).project_memory_backing(&file).is_err());
        let outside = other.path().join("ram");
        fs::write(&outside, b"memory").unwrap();
        let mut external = compiler(root.path());
        external
            .project_memory_backing(&File::open(&outside).unwrap())
            .unwrap();
        assert_eq!(external.mounts[0].target, "/cap/0");
    }

    #[test]
    fn own_paths_keep_identity_but_external_paths_get_exact_capabilities() {
        let root = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        fs::write(root.path().join("disk.raw"), b"own").unwrap();
        fs::write(other.path().join("disk.raw"), b"external").unwrap();
        let mut compiler = compiler(root.path());
        assert_eq!(
            compiler
                .project(
                    &root.path().join("disk.raw"),
                    Purpose::Disk,
                    false,
                    false,
                    false
                )
                .unwrap(),
            root.path().join("disk.raw")
        );
        assert!(compiler.descriptors.is_empty());
        let projected = compiler
            .project(
                &other.path().join("disk.raw"),
                Purpose::Disk,
                false,
                false,
                false,
            )
            .unwrap();
        assert_eq!(projected, Path::new("/cap/0"));
        assert_eq!(compiler.descriptors.len(), 1);
        assert!(!compiler.mounts[0].read_only);
    }

    #[test]
    fn resource_links_and_ambient_config_watch_descriptors_do_not_cross() {
        let root = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        fs::write(other.path().join("secret"), b"host").unwrap();
        symlink(other.path().join("secret"), root.path().join("link")).unwrap();
        assert!(
            compiler(root.path())
                .project(
                    &root.path().join("link"),
                    Purpose::Disk,
                    false,
                    false,
                    false
                )
                .is_err()
        );
        assert!(
            compiler(root.path())
                .project(&root.path().join("link"), Purpose::Disk, false, true, false)
                .is_err()
        );
        for fd in [0, 70, 80, 82, 96, 97, 100] {
            assert!(inherited_kind(fd, -1).is_err());
        }
        // The KVM device is installed by the compiler, never supplied by the handoff.
        // Only the distinct grant slot can carry the broker socket into the VMM.
        assert!(matches!(
            inherited_kind(microsandbox_runtime::broker_grants::GRANT_FD, -1),
            Ok((Purpose::HostService, Kind::UnixSeqpacket, Access::ReadWrite))
        ));
    }

    #[test]
    fn explicit_bind_cannot_reintroduce_catalog_siblings_or_their_ancestors() {
        let own = tempfile::tempdir().unwrap();
        let host = tempfile::tempdir().unwrap();
        let protected = host.path().join("catalog");
        fs::create_dir(&protected).unwrap();
        fs::write(protected.join("msb.db"), b"catalog").unwrap();
        let mut compiler = compiler(own.path());
        compiler.protected.push(protected.clone());
        for path in [
            host.path().to_path_buf(),
            protected.clone(),
            protected.join("msb.db"),
        ] {
            assert!(
                compiler
                    .project(&path, Purpose::Bind, true, false, false)
                    .is_err()
            );
        }
    }
}
