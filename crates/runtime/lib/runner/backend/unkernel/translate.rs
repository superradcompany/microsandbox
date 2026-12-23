//! Translation and validation from Microsandbox [`Config`] into [`UnkernelLaunchPlan`].

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::env;
use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Child, ExitStatus};

use microsandbox_image::checkpoint::validate_standalone_qcow2;
use microsandbox_protocol::bootstrap::{
    BootstrapBlockRoot, BootstrapBlockRootUpper, BootstrapSecurityProfile, GuestBootstrap,
};
use microsandbox_protocol::{
    AGENT_ASLR_CMDLINE_PREFIX, AGENT_BACKEND_CMDLINE_PREFIX, AGENT_BACKEND_CMDLINE_WASM,
    AGENT_BACKEND_WASM, AGENT_ROOTFS_SHARE_CMDLINE_PREFIX, AGENT_RUNTIME_FS_CMDLINE_PREFIX,
    AGENT_TRANSPORT_DUAL_PORT_CMDLINE, AGENT_TRANSPORT_RECONNECT_CMDLINE,
    AGENT_VSOCK_9P_PORT_CMDLINE_PREFIX, AGENT_VSOCK_9P_PORT_DEFAULT,
    AGENT_VSOCK_BULK_PORT_CMDLINE_PREFIX, AGENT_VSOCK_BULK_PORT_DEFAULT,
    AGENT_VSOCK_CONTROL_PORT_CMDLINE_PREFIX, AGENT_VSOCK_CONTROL_PORT_DEFAULT, ROOTFS_SHARE_TAG,
    RUNTIME_FS_TAG,
};
#[cfg(not(unix))]
use microsandbox_types::VsockSocketType;
use microsandbox_types::{ExternalMountRestorePolicy, TransparentHugePagePolicy};

use super::super::{VmBackend, VmBackendKind};
use super::launcher::{self, UnkernelWorkerLauncher};
use super::restore::{self, UnkernelRestore};
use super::spec::{
    UnkernelCheckpointManifest, UnkernelDiskFormat, UnkernelDiskLayerSpec, UnkernelDiskSpec,
    UnkernelDiskTopologyEntry, UnkernelHostEndpoints, UnkernelLaunchPlan, UnkernelLaunchSpec,
    UnkernelShareSpec, UnkernelVsockRoute,
};
use super::worker_client::WorkerControlClient;
use crate::console::ConsoleSharedState;
use crate::vm::{AgentTransportProfile, Config, UpperLayerSpec, VmConfig};
use crate::{RuntimeError, RuntimeResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Environment override controlling guest ASLR (`1`/`true`/`on` or `0`/`false`/`off`).
///
/// Defaults to `1` when [`BootstrapSecurityProfile::Restricted`] is active and `0` otherwise
/// so `kwemu` JIT translation caches stay hot by default.
pub const ENV_UNKERNEL_ASLR: &str = "MSB_WASM_ASLR";

/// Maximum vCPUs supported by `unkernel`'s SMP kernel (`MAX_CPUS`).
pub(super) const UNKERNEL_MAX_CPUS: u8 = 16;

/// Maximum block devices supported by `unkernel`'s `kwblk` driver (`/dev/wda`..`/dev/wdp`).
const UNKERNEL_MAX_DISKS: usize = 16;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Host backend for `unkernel` WebAssembly Linux sandboxes.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnkernelBackend;

struct ResolvedUpperDisk {
    path: PathBuf,
    format: UnkernelDiskFormat,
    layers: Vec<UnkernelDiskLayerSpec>,
    readonly: bool,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl UnkernelBackend {
    /// Create a new `unkernel` host backend.
    pub const fn new() -> Self {
        Self
    }

    /// Translate a validated Microsandbox runner [`Config`] into an [`UnkernelLaunchPlan`].
    pub fn translate(
        &self,
        config: &Config,
        endpoints: &UnkernelHostEndpoints,
    ) -> RuntimeResult<UnkernelLaunchPlan> {
        let restore = Self::resolve_restore(config)?;
        self.translate_admitted(config, endpoints, restore.as_ref())
    }

    pub(crate) fn translate_admitted(
        &self,
        config: &Config,
        endpoints: &UnkernelHostEndpoints,
        restore: Option<&UnkernelRestore>,
    ) -> RuntimeResult<UnkernelLaunchPlan> {
        self.validate(config)?;

        let mut disks = Vec::new();
        let mut bootstrap = config.vm.bootstrap.clone();
        bootstrap.init_failure_ack = true;

        // 1. Assemble rootfs block devices in deterministic `/dev/wda`, `/dev/wdb` order.
        let root_guest_name = translate_rootfs_disks(&config.vm, &mut disks, &mut bootstrap)?;

        // 2. Append extra user disk mounts as `/dev/wdc`..`/dev/wdp` and rewrite their
        //    bootstrap `id` fields so `agentd`'s `UnkernelBackend` resolves them directly.
        //    Use the same execution state that supplied the memory and freeze owner.
        let restore_snapshot = restore
            .map(|image| image.memory.clone())
            .or_else(|| endpoints.restore_snapshot.clone());
        let mut disk_guest_names = BTreeMap::new();
        let mut unavailable_disk_slots = Vec::new();
        let empty_unavailable = BTreeMap::new();
        if let Some(manifest) = restore.and_then(|image| image.manifest.as_ref()) {
            let unavailable_disks = config
                .vm
                .checkpoint_restore
                .as_ref()
                .map_or(&empty_unavailable, |request| &request.unavailable_disks);
            translate_restored_additional_disks(
                &config.vm,
                unavailable_disks,
                manifest,
                &mut disks,
                &mut disk_guest_names,
                &mut unavailable_disk_slots,
            )?;
        } else if restore_snapshot.is_some() && !config.vm.disks.is_empty() {
            return Err(RuntimeError::Custom(
                "cannot restore raw wasm snapshot with additional block disks without a checkpoint manifest"
                    .into(),
            ));
        } else {
            for disk in &config.vm.disks {
                let guest_name = kwblk_name(disks.len())?;
                let (path, format, layers) = if disk.layers.is_empty() {
                    (disk.host.clone(), disk.format.into(), Vec::new())
                } else {
                    translate_layer_chain(&disk.layers)?
                };
                disks.push(UnkernelDiskSpec {
                    guest_name: guest_name.clone(),
                    path,
                    format,
                    readonly: disk.readonly,
                    layers,
                    unavailable: false,
                    size_bytes: None,
                    rebindable: disk.lifecycle_owned,
                });
                disk_guest_names.insert(disk.id.clone(), guest_name);
            }
        }

        for mount in &mut bootstrap.disk_mounts {
            if let Some(mapped) = disk_guest_names.get(&mount.id) {
                mount.id = mapped.clone();
            }
        }

        // 3. Build the 9P2000.L share table, starting with the protected runtime share (`/.msb`).
        let mut shares = vec![UnkernelShareSpec::Directory {
            tag: RUNTIME_FS_TAG.to_owned(),
            host_path: endpoints.guest_dir.clone(),
            private_copy: false,
            readonly: false,
        }];

        // Direct host-directory bind rootfs (`rootfs_path`) is exported as a 9P2000.L share
        // and pivoted into `/` by `agentd` via `microsandbox.rootfs_share=rootfs`.
        let rootfs_share_tag = if let Some(rootfs_path) = &config.vm.rootfs_path {
            shares.push(UnkernelShareSpec::Directory {
                tag: ROOTFS_SHARE_TAG.to_owned(),
                host_path: rootfs_path.clone(),
                private_copy: false,
                readonly: false,
            });
            bootstrap.block_root = None;
            Some(ROOTFS_SHARE_TAG)
        } else {
            None
        };

        let relaxed_restore = config
            .vm
            .checkpoint_restore
            .as_ref()
            .is_some_and(|restore| {
                restore.external_mount_policy == ExternalMountRestorePolicy::Relaxed
            });
        let mut seen_share_tags = HashSet::new();
        for share in &shares {
            match share {
                UnkernelShareSpec::Directory { tag, .. }
                | UnkernelShareSpec::SingleFile { tag, .. }
                | UnkernelShareSpec::Unavailable { tag } => {
                    seen_share_tags.insert(tag.clone());
                }
            }
        }

        for spec in &config.vm.mounts {
            let (tag, host_path, readonly) = parse_simple_mount_spec(spec)?;
            seen_share_tags.insert(tag.clone());
            let unavailable_relaxed = relaxed_restore
                && config
                    .vm
                    .checkpoint_restore
                    .as_ref()
                    .and_then(|r| {
                        r.external_mounts
                            .iter()
                            .find(|b| b.mount.tag == tag && b.filename.is_none())
                    })
                    .is_some_and(|b| !b.require_backing)
                && !host_path.is_dir();
            if unavailable_relaxed {
                shares.push(UnkernelShareSpec::Unavailable { tag });
            } else {
                let private_copy =
                    config.vm.owned_volumes.iter().any(|volume| {
                        microsandbox_types::owned_volume_mount_id(volume.guest()) == tag
                    });
                shares.push(UnkernelShareSpec::Directory {
                    private_copy,
                    tag,
                    host_path,
                    readonly,
                });
            }
        }

        for file_mount in &config.vm.file_mounts {
            let (tag, host_path, readonly) = parse_simple_mount_spec(&file_mount.mount)?;
            seen_share_tags.insert(tag.clone());
            let unavailable_relaxed = relaxed_restore
                && config
                    .vm
                    .checkpoint_restore
                    .as_ref()
                    .and_then(|r| {
                        r.external_mounts
                            .iter()
                            .find(|b| b.mount.tag == tag && b.filename.is_some())
                    })
                    .is_some_and(|b| !b.require_backing)
                && !host_path.is_file();
            if unavailable_relaxed {
                shares.push(UnkernelShareSpec::Unavailable { tag });
            } else {
                shares.push(UnkernelShareSpec::SingleFile {
                    tag,
                    host_path,
                    filename: file_mount.filename.clone(),
                    readonly,
                });
            }
        }

        if let Some(restore) = &config.vm.checkpoint_restore {
            for binding in &restore.external_mounts {
                if binding.unavailable && !relaxed_restore {
                    return Err(RuntimeError::Custom(format!(
                        "strict restore requires backing for external mount {}",
                        binding.mount.guest_path
                    )));
                }
                if binding.unavailable && seen_share_tags.insert(binding.mount.tag.clone()) {
                    shares.push(UnkernelShareSpec::Unavailable {
                        tag: binding.mount.tag.clone(),
                    });
                }
            }
        }

        // 4. Build the guest kernel command line selecting `UnkernelBackend` in `agentd`.
        let aslr_enabled = resolve_unkernel_aslr(bootstrap.security_profile)?;
        let mut cmdline_parts = vec![
            "console=hvc0".to_owned(),
            "rdinit=/init".to_owned(),
            format!("{AGENT_BACKEND_CMDLINE_PREFIX}{AGENT_BACKEND_CMDLINE_WASM}"),
            format!("{AGENT_VSOCK_CONTROL_PORT_CMDLINE_PREFIX}{AGENT_VSOCK_CONTROL_PORT_DEFAULT}"),
            format!("{AGENT_VSOCK_9P_PORT_CMDLINE_PREFIX}{AGENT_VSOCK_9P_PORT_DEFAULT}"),
            format!("{AGENT_RUNTIME_FS_CMDLINE_PREFIX}9p"),
            format!(
                "{AGENT_ASLR_CMDLINE_PREFIX}{}",
                if aslr_enabled { "1" } else { "0" }
            ),
        ];

        if let Some(tag) = rootfs_share_tag {
            cmdline_parts.push(format!("{AGENT_ROOTFS_SHARE_CMDLINE_PREFIX}{tag}"));
        }

        let bulk_port = if endpoints.bulk_sock.is_some() {
            // Older agents can bind at boot but cannot rebind after a wasm restore.
            let hint = if config.agent_transport == AgentTransportProfile::Auto {
                AGENT_TRANSPORT_RECONNECT_CMDLINE
            } else {
                AGENT_TRANSPORT_DUAL_PORT_CMDLINE
            };
            cmdline_parts.push(hint.to_owned());
            cmdline_parts.push(format!(
                "{AGENT_VSOCK_BULK_PORT_CMDLINE_PREFIX}{AGENT_VSOCK_BULK_PORT_DEFAULT}"
            ));
            Some(AGENT_VSOCK_BULK_PORT_DEFAULT)
        } else {
            None
        };

        let vsock_routes = config
            .vm
            .vsock
            .iter()
            .map(|route| UnkernelVsockRoute {
                port: route.port,
                host_socket: route.host_socket.clone(),
                socket_type: route.socket_type,
            })
            .collect();

        let cpus = restore.and_then(|r| r.live_cpus).unwrap_or(config.vm.vcpus);
        let max_cpus = config.vm.max_cpus.max(config.vm.vcpus).max(cpus);
        let memory_mib = restore
            .and_then(|r| r.live_memory_mib)
            .unwrap_or(config.vm.memory_mib);
        let max_memory_mib = config
            .vm
            .max_memory_mib
            .max(config.vm.memory_mib)
            .max(memory_mib);

        if let Some(path) = &config.vm.init_path {
            let guest = path.to_str().filter(|s| {
                s.starts_with('/') && !s.contains(['\0', '"']) && !s.contains(char::is_whitespace)
            }).ok_or_else(|| RuntimeError::Custom(
                "guest init path must be an absolute UTF-8 kernel argument without whitespace, quotes or NUL".into()
            ))?;
            cmdline_parts.push(format!("init={guest}"));
        }

        let spec = UnkernelLaunchSpec {
            agentd_bin: endpoints.agentd_bin.clone(),
            cmdline: cmdline_parts.join(" "),
            cpus,
            max_cpus: Some(max_cpus),
            memory_mib,
            max_memory_mib: Some(max_memory_mib),
            disks,
            disk_identities: BTreeMap::new(),
            shares,
            control_port: AGENT_VSOCK_CONTROL_PORT_DEFAULT,
            control_sock: endpoints.control_sock.clone(),
            bulk_port,
            bulk_sock: endpoints.bulk_sock.clone(),
            p9_port: AGENT_VSOCK_9P_PORT_DEFAULT,
            vsock_routes,
            net: endpoints.net.clone(),
            worker_control_sock: endpoints.worker_control_sock.clone(),
            restore_snapshot,
            restore_memory_bytes: restore
                .and_then(|r| r.manifest.as_ref())
                .map(|m| m.memory_bytes),
            restore_memory_sha256: restore.and_then(|r| r.memory_sha256.clone()),
            kernel_log: endpoints.kernel_log.clone(),
            dgram_bridge_sock: endpoints.dgram_bridge_sock.clone(),
            fs_state_limit_bytes: Some(config.vm.fs_state_limit() as u64),
        };

        Ok(UnkernelLaunchPlan {
            spec,
            bootstrap,
            root_guest_name,
            disk_guest_names,
            unavailable_disk_slots,
        })
    }

    /// Resolve a static `aarch64` `agentd` binary for `unkernel`, verifying its ELF machine header.
    pub fn resolve_agentd_bin(staging_dir: &Path) -> RuntimeResult<PathBuf> {
        launcher::resolve_agentd_bin(staging_dir)
    }

    /// Resolve a wasm memory snapshot path from `config.vm.checkpoint_restore`
    /// or `MSB_WASM_RESTORE`.
    pub fn resolve_restore_snapshot(config: &Config) -> RuntimeResult<Option<PathBuf>> {
        Ok(Self::resolve_restore(config)?.map(|restore| restore.memory))
    }

    /// Resolve memory and its freeze owner together from the same execution state.
    pub(crate) fn resolve_restore(config: &Config) -> RuntimeResult<Option<UnkernelRestore>> {
        restore::resolve_restore(config)
    }

    /// Send one newline-delimited JSON control request to the running `unkernel`
    /// worker over `worker-control.sock` (or Windows named pipe) and decode its response.
    pub fn send_worker_control_request(
        worker_control_sock: &Path,
        request: &serde_json::Value,
    ) -> RuntimeResult<serde_json::Value> {
        WorkerControlClient::new(worker_control_sock).send_request(request)
    }

    /// Freeze the guest over `shared`, capture an encoded memory snapshot atomically
    /// at `output_path` over `worker_control_sock`, and thaw the guest unless `stop`
    /// stopped the worker.
    pub async fn request_worker_snapshot(
        worker_control_sock: &Path,
        shared: &ConsoleSharedState,
        attempt_id: &str,
        external_mount_tags: &[String],
        output_path: &Path,
        stop: bool,
    ) -> RuntimeResult<u64> {
        WorkerControlClient::new(worker_control_sock)
            .snapshot(shared, attempt_id, external_mount_tags, output_path, stop)
            .await
    }

    /// Ask a running `unkernel` worker to flush all attached block devices to
    /// durable host storage.
    pub fn request_worker_flush_disks(worker_control_sock: &Path) -> RuntimeResult<()> {
        WorkerControlClient::new(worker_control_sock).flush_disks()
    }

    /// Ask a running `unkernel` worker to atomically swap one attached block
    /// device (`guest_name`, e.g. `"wda"` or `"wdb"`) onto `spec`.
    pub fn request_worker_rebind_disk(
        worker_control_sock: &Path,
        guest_name: &str,
        spec: &UnkernelDiskSpec,
    ) -> RuntimeResult<u64> {
        WorkerControlClient::new(worker_control_sock).rebind_disk(guest_name, spec)
    }

    /// Ask a running `unkernel` worker to live-resize the guest's online vCPU
    /// count (`1..=max_cpus`) via Linux CPU hotplug without restarting.
    pub fn request_worker_set_cpus(worker_control_sock: &Path, cpus: u32) -> RuntimeResult<u32> {
        WorkerControlClient::new(worker_control_sock).set_cpus(cpus)
    }

    /// Ask a running `unkernel` worker to live-resize the guest's effective RAM
    /// (`1..=max_memory_mib` MiB) via `kwballoon` without restarting.
    pub fn request_worker_set_memory(
        worker_control_sock: &Path,
        memory_mib: u64,
    ) -> RuntimeResult<u64> {
        WorkerControlClient::new(worker_control_sock).set_memory(memory_mib)
    }

    /// Ask a running `unkernel` worker to stop cleanly over `worker_control_sock`.
    pub fn request_worker_stop(worker_control_sock: &Path) -> RuntimeResult<()> {
        WorkerControlClient::new(worker_control_sock).stop()
    }

    /// Resolve the host worker launcher according to operator preference.
    pub fn resolve_worker_launcher(
        msb_home: Option<&Path>,
    ) -> RuntimeResult<UnkernelWorkerLauncher> {
        launcher::resolve_worker_launcher(msb_home)
    }

    /// Resolve the `unkernel` Node runner script (`runner.mjs`) path.
    pub fn resolve_runner_script() -> RuntimeResult<PathBuf> {
        launcher::resolve_runner_script()
    }

    /// Spawn the `unkernel` Node host worker for `spec_path` and return its child handle.
    pub fn spawn_worker(runner_script: &Path, spec_path: &Path) -> RuntimeResult<Child> {
        launcher::spawn_worker(runner_script, spec_path)
    }

    /// Spawn the `unkernel` Node host worker for `spec_path` and wait for it to exit.
    pub fn run_worker(runner_script: &Path, spec_path: &Path) -> RuntimeResult<ExitStatus> {
        launcher::run_worker(runner_script, spec_path)
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl VmBackend for UnkernelBackend {
    fn name(&self) -> &'static str {
        AGENT_BACKEND_WASM
    }

    fn kind(&self) -> VmBackendKind {
        VmBackendKind::Unkernel
    }

    fn validate(&self, config: &Config) -> RuntimeResult<()> {
        let vm = &config.vm;

        if vm.nested_virt {
            return Err(RuntimeError::Custom(
                "wasm runtime does not support nested virtualization; select the vm runtime instead"
                    .into(),
            ));
        }

        let effective_max_cpus = vm.max_cpus.max(vm.vcpus);
        if vm.vcpus == 0 || effective_max_cpus > UNKERNEL_MAX_CPUS {
            return Err(RuntimeError::Custom(format!(
                "wasm runtime supports 1..={UNKERNEL_MAX_CPUS} vCPUs, got vcpus={} max_cpus={}",
                vm.vcpus, vm.max_cpus
            )));
        }

        if vm.memory_mib == 0 {
            return Err(RuntimeError::Custom(
                "wasm runtime requires memory_mib > 0".into(),
            ));
        }

        if vm.thp != TransparentHugePagePolicy::default() {
            return Err(RuntimeError::Custom(format!(
                "wasm runtime does not support transparent huge-page policy {:?}; select the vm runtime or omit transparent huge-page configuration",
                vm.thp
            )));
        }

        if let Some(rootfs_path) = &vm.rootfs_path {
            let meta = if vm.rootfs_follow_root_symlinks {
                fs::metadata(rootfs_path)
            } else {
                fs::symlink_metadata(rootfs_path)
            }
            .map_err(|err| {
                RuntimeError::Custom(format!(
                    "wasm bind rootfs {} is unavailable: {err}",
                    rootfs_path.display()
                ))
            })?;
            if !vm.rootfs_follow_root_symlinks && meta.file_type().is_symlink() {
                return Err(RuntimeError::Custom(format!(
                    "wasm bind rootfs {} must not be a symlink",
                    rootfs_path.display()
                )));
            }
            if !meta.is_dir() {
                return Err(RuntimeError::Custom(format!(
                    "wasm bind rootfs {} is not a directory",
                    rootfs_path.display()
                )));
            }
        }

        if let Some(spec) = &vm.rootfs_disk_spec
            && spec.layers.is_empty()
        {
            return Err(RuntimeError::Custom(
                "wasm root disk chain must contain at least one layer".into(),
            ));
        }

        if let Some(spec) = &vm.rootfs_upper_spec
            && spec.layers.is_empty()
        {
            return Err(RuntimeError::Custom(
                "wasm upper disk chain must contain at least one layer".into(),
            ));
        }

        if !vm.backends.is_empty() {
            return Err(RuntimeError::Custom(
                "wasm runtime does not support custom in-process virtiofs backends".into(),
            ));
        }

        #[cfg(not(unix))]
        for route in &vm.vsock {
            if route.socket_type != VsockSocketType::Stream {
                return Err(RuntimeError::Custom(format!(
                    "wasm runtime only supports AF_VSOCK stream routes on this platform (port {} requested {:?})",
                    route.port, route.socket_type
                )));
            }
        }

        let root_disk_count = usize::from(
            vm.rootfs_vmdk.is_some() || vm.rootfs_disk.is_some() || vm.rootfs_disk_spec.is_some(),
        ) + usize::from(
            vm.rootfs_upper.is_some() || vm.rootfs_upper_spec.is_some(),
        );
        let unavailable_disk_count = vm
            .checkpoint_restore
            .as_ref()
            .map_or(0, |restore| restore.unavailable_disks.len());
        if root_disk_count + vm.disks.len() + unavailable_disk_count > UNKERNEL_MAX_DISKS {
            return Err(RuntimeError::Custom(format!(
                "wasm runtime supports at most {UNKERNEL_MAX_DISKS} total block devices"
            )));
        }

        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn resolve_unkernel_aslr(security_profile: BootstrapSecurityProfile) -> RuntimeResult<bool> {
    if let Ok(raw) = env::var(ENV_UNKERNEL_ASLR)
        && !raw.trim().is_empty()
    {
        return match raw.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "on" => Ok(true),
            "0" | "false" | "off" => Ok(false),
            other => Err(RuntimeError::Custom(format!(
                "invalid {ENV_UNKERNEL_ASLR} value `{other}` (expected 1/0, true/false, or on/off)"
            ))),
        };
    }

    Ok(security_profile == BootstrapSecurityProfile::Restricted)
}

fn kwblk_name(index: usize) -> RuntimeResult<String> {
    if index >= UNKERNEL_MAX_DISKS {
        return Err(RuntimeError::Custom(format!(
            "wasm runtime supports at most {UNKERNEL_MAX_DISKS} block devices"
        )));
    }
    let letter = (b'a' + index as u8) as char;
    Ok(format!("wd{letter}"))
}

fn translate_layer_chain(
    chain: &[UpperLayerSpec],
) -> RuntimeResult<(PathBuf, UnkernelDiskFormat, Vec<UnkernelDiskLayerSpec>)> {
    let head = chain
        .last()
        .ok_or_else(|| RuntimeError::Custom("wasm disk layer chain must not be empty".into()))?;
    let layers = if chain.len() > 1 {
        chain
            .iter()
            .map(|layer| UnkernelDiskLayerSpec {
                path: layer.path.clone(),
                format: layer.format.into(),
            })
            .collect()
    } else {
        Vec::new()
    };
    Ok((head.path.clone(), head.format.into(), layers))
}

pub(super) fn disk_virtual_capacity(
    path: &Path,
    format: UnkernelDiskFormat,
    standalone: bool,
) -> RuntimeResult<u64> {
    let mut file = File::open(path).map_err(|err| {
        RuntimeError::Custom(format!(
            "open restored disk {} to validate capacity: {err}",
            path.display()
        ))
    })?;
    let meta = file.metadata().map_err(|err| {
        RuntimeError::Custom(format!("stat restored disk {}: {err}", path.display()))
    })?;
    if !meta.is_file() {
        return Err(RuntimeError::Custom(format!(
            "restored disk {} is not a regular file",
            path.display()
        )));
    }
    let capacity = match format {
        UnkernelDiskFormat::Raw => meta.len(),
        UnkernelDiskFormat::Qcow2 => {
            let mut header = [0u8; 32];
            file.read_exact(&mut header).map_err(|err| {
                RuntimeError::Custom(format!("read qcow2 header of {}: {err}", path.display()))
            })?;
            if standalone {
                validate_standalone_qcow2(&file).map_err(|err| {
                    RuntimeError::Custom(format!(
                        "validate standalone restored disk {}: {err}",
                        path.display()
                    ))
                })?;
            }
            if &header[0..4] != b"QFI\xfb" {
                return Err(RuntimeError::Custom(format!(
                    "restored disk {} is not a valid qcow2 image",
                    path.display()
                )));
            }
            let version = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
            if !matches!(version, 2 | 3) {
                return Err(RuntimeError::Custom(format!(
                    "restored qcow2 disk {} has unsupported version {version}",
                    path.display()
                )));
            }
            u64::from_be_bytes([
                header[24], header[25], header[26], header[27], header[28], header[29], header[30],
                header[31],
            ])
        }
        other => {
            return Err(RuntimeError::Custom(format!(
                "unsupported restored disk format '{other}' for {}",
                path.display()
            )));
        }
    };
    if capacity == 0 || !capacity.is_multiple_of(512) {
        return Err(RuntimeError::Custom(format!(
            "restored disk {} has invalid virtual capacity {capacity} bytes",
            path.display()
        )));
    }
    Ok(capacity)
}

fn translate_restored_additional_disks(
    vm: &VmConfig,
    unavailable_disks: &BTreeMap<String, String>,
    manifest: &UnkernelCheckpointManifest,
    disks: &mut Vec<UnkernelDiskSpec>,
    disk_guest_names: &mut BTreeMap<String, String>,
    unavailable_disk_slots: &mut Vec<UnkernelDiskTopologyEntry>,
) -> RuntimeResult<()> {
    let root_count = disks.len();
    if root_count + manifest.disks.len() > UNKERNEL_MAX_DISKS {
        return Err(RuntimeError::Custom(format!(
            "wasm checkpoint disk topology exceeds {UNKERNEL_MAX_DISKS} block devices"
        )));
    }

    // Validate captured topology entries before matching destination disks.
    let mut seen_ids = BTreeSet::new();
    let mut seen_paths = BTreeSet::new();
    for (idx, entry) in manifest.disks.iter().enumerate() {
        let expected_slot = kwblk_name(root_count + idx)?;
        if entry.device_id.is_empty()
            || !entry.guest_path.starts_with('/')
            || entry.guest_path == "/"
            || entry.guest_name != expected_slot
            || entry.capacity_bytes == 0
            || !entry.capacity_bytes.is_multiple_of(512)
            || !seen_ids.insert(entry.device_id.as_str())
            || !seen_paths.insert(entry.guest_path.as_str())
        {
            return Err(RuntimeError::Custom(format!(
                "invalid wasm checkpoint disk topology entry for slot {} ({})",
                entry.guest_name, entry.device_id
            )));
        }
    }

    // Index destination disks by stable device ID and reject duplicates or uncaptured extras.
    let mut dest_by_id = HashMap::with_capacity(vm.disks.len());
    for disk in &vm.disks {
        if !seen_ids.contains(disk.id.as_str()) {
            return Err(RuntimeError::Custom(format!(
                "restore supplied disk '{}' which was not present in the captured wasm topology",
                disk.id
            )));
        }
        if dest_by_id.insert(disk.id.as_str(), disk).is_some() {
            return Err(RuntimeError::Custom(format!(
                "duplicate destination disk id '{}'",
                disk.id
            )));
        }
    }

    for (device_id, guest_path) in unavailable_disks {
        if !seen_ids.contains(device_id.as_str()) {
            return Err(RuntimeError::Custom(format!(
                "restore marked unknown disk '{device_id}' ({guest_path}) unavailable"
            )));
        }
        if dest_by_id.contains_key(device_id.as_str()) {
            return Err(RuntimeError::Custom(format!(
                "restore marked disk '{device_id}' both present and unavailable"
            )));
        }
    }

    // Reconstruct every additional disk strictly in captured slot order.
    for entry in &manifest.disks {
        if let Some(disk) = dest_by_id.remove(entry.device_id.as_str()) {
            if disk.lifecycle_owned != entry.lifecycle_owned {
                return Err(RuntimeError::Custom(format!(
                    "restore disk '{}' ownership mismatch (captured lifecycle_owned={}, destination={})",
                    entry.device_id, entry.lifecycle_owned, disk.lifecycle_owned
                )));
            }
            if disk.readonly != entry.readonly {
                return Err(RuntimeError::Custom(format!(
                    "restore disk '{}' ({}) read-only mode mismatch (captured={}, destination={})",
                    entry.device_id, entry.guest_path, entry.readonly, disk.readonly
                )));
            }
            let mounts: Vec<_> = vm
                .bootstrap
                .disk_mounts
                .iter()
                .filter(|m| m.id == entry.device_id)
                .collect();
            if mounts.len() != 1 {
                return Err(RuntimeError::Custom(format!(
                    "restore disk '{}' requires exactly one guest mount binding",
                    entry.device_id
                )));
            }
            let mount = mounts[0];
            if mount.guest_path != entry.guest_path
                || mount.fstype != entry.fstype
                || mount.flags != entry.mount_flags
            {
                return Err(RuntimeError::Custom(format!(
                    "restore disk '{}' ({}) mount options or fstype disagree with captured topology",
                    entry.device_id, entry.guest_path
                )));
            }

            let (path, format, layers) = if disk.layers.is_empty() {
                (disk.host.clone(), disk.format.into(), Vec::new())
            } else {
                translate_layer_chain(&disk.layers)?
            };
            let actual_capacity =
                disk_virtual_capacity(&path, format, !disk.lifecycle_owned || layers.len() <= 1)?;
            if actual_capacity != entry.capacity_bytes {
                return Err(RuntimeError::Custom(format!(
                    "restore disk '{}' ({}) virtual capacity {} bytes disagrees with captured {} bytes",
                    entry.device_id, entry.guest_path, actual_capacity, entry.capacity_bytes
                )));
            }

            disks.push(UnkernelDiskSpec {
                guest_name: entry.guest_name.clone(),
                path,
                format,
                readonly: disk.readonly,
                layers,
                unavailable: false,
                size_bytes: Some(entry.capacity_bytes),
                rebindable: disk.lifecycle_owned,
            });
            disk_guest_names.insert(disk.id.clone(), entry.guest_name.clone());
        } else if !entry.lifecycle_owned
            && let Some(unavailable_path) = unavailable_disks.get(&entry.device_id)
        {
            if unavailable_path != &entry.guest_path {
                return Err(RuntimeError::Custom(format!(
                    "unavailable disk '{}' guest path '{}' disagrees with captured '{}'",
                    entry.device_id, unavailable_path, entry.guest_path
                )));
            }
            disks.push(UnkernelDiskSpec {
                guest_name: entry.guest_name.clone(),
                path: PathBuf::new(),
                format: UnkernelDiskFormat::Unavailable,
                readonly: entry.readonly,
                layers: Vec::new(),
                unavailable: true,
                size_bytes: Some(entry.capacity_bytes),
                rebindable: false,
            });
            unavailable_disk_slots.push(entry.clone());
        } else {
            return Err(RuntimeError::Custom(format!(
                "restore is missing required backing for disk '{}' ({})",
                entry.device_id, entry.guest_path
            )));
        }
    }

    Ok(())
}

fn translate_rootfs_disks(
    vm: &VmConfig,
    disks: &mut Vec<UnkernelDiskSpec>,
    bootstrap: &mut GuestBootstrap,
) -> RuntimeResult<Option<String>> {
    if let Some(vmdk_path) = &vm.rootfs_vmdk {
        let lower_name = kwblk_name(disks.len())?;
        disks.push(UnkernelDiskSpec {
            guest_name: lower_name.clone(),
            path: vmdk_path.clone(),
            format: UnkernelDiskFormat::Vmdk,
            readonly: true,
            layers: Vec::new(),
            unavailable: false,
            size_bytes: None,
            rebindable: false,
        });

        let upper_spec = resolve_upper_disk(vm)?;
        let mut writable_root = None;
        let upper = match upper_spec {
            Some(upper) => {
                let upper_name = kwblk_name(disks.len())?;
                if !upper.readonly {
                    writable_root = Some(upper_name.clone());
                }
                disks.push(UnkernelDiskSpec {
                    guest_name: upper_name.clone(),
                    path: upper.path,
                    format: upper.format,
                    readonly: upper.readonly,
                    layers: upper.layers,
                    unavailable: false,
                    size_bytes: None,
                    rebindable: !upper.readonly,
                });
                let fstype = match &bootstrap.block_root {
                    Some(BootstrapBlockRoot::OciErofs {
                        upper: BootstrapBlockRootUpper::Device { fstype, .. },
                        ..
                    }) => fstype.clone(),
                    _ => "ext4".to_owned(),
                };
                BootstrapBlockRootUpper::Device {
                    device: format!("/dev/{upper_name}"),
                    fstype,
                }
            }
            None => match &bootstrap.block_root {
                Some(BootstrapBlockRoot::OciErofs {
                    upper: BootstrapBlockRootUpper::Tmpfs { size_mib },
                    ..
                }) => BootstrapBlockRootUpper::Tmpfs {
                    size_mib: *size_mib,
                },
                _ => BootstrapBlockRootUpper::Tmpfs { size_mib: None },
            },
        };

        bootstrap.block_root = Some(BootstrapBlockRoot::OciErofs {
            lower: format!("/dev/{lower_name}"),
            upper,
        });
        return Ok(writable_root);
    }

    let root_disk = if let Some(spec) = &vm.rootfs_disk_spec {
        let (path, format, layers) = translate_layer_chain(&spec.layers)?;
        Some(ResolvedUpperDisk {
            path,
            format,
            layers,
            readonly: spec.read_only,
        })
    } else {
        match &vm.rootfs_disk {
            Some(path) => {
                let format = match vm.rootfs_disk_format.as_deref() {
                    Some(raw) => raw.parse::<UnkernelDiskFormat>()?,
                    None => UnkernelDiskFormat::Raw,
                };
                Some(ResolvedUpperDisk {
                    path: path.clone(),
                    format,
                    layers: Vec::new(),
                    readonly: vm.rootfs_disk_readonly,
                })
            }
            None => None,
        }
    };

    let mut writable_root = None;
    if let Some(root) = root_disk {
        let root_name = kwblk_name(disks.len())?;
        if !root.readonly {
            writable_root = Some(root_name.clone());
        }
        disks.push(UnkernelDiskSpec {
            guest_name: root_name.clone(),
            path: root.path,
            format: root.format,
            readonly: root.readonly,
            layers: root.layers,
            unavailable: false,
            size_bytes: None,
            rebindable: !root.readonly,
        });
        let dev = format!("/dev/{root_name}");
        match &mut bootstrap.block_root {
            Some(BootstrapBlockRoot::DiskImage { device, .. }) => {
                *device = dev;
            }
            Some(BootstrapBlockRoot::OciErofs { lower, upper }) => {
                *lower = dev;
                if let Some(upper_disk) = resolve_upper_disk(vm)? {
                    let upper_name = kwblk_name(disks.len())?;
                    if !upper_disk.readonly {
                        writable_root = Some(upper_name.clone());
                    }
                    disks.push(UnkernelDiskSpec {
                        guest_name: upper_name.clone(),
                        path: upper_disk.path,
                        format: upper_disk.format,
                        readonly: upper_disk.readonly,
                        layers: upper_disk.layers,
                        unavailable: false,
                        size_bytes: None,
                        rebindable: !upper_disk.readonly,
                    });
                    if let BootstrapBlockRootUpper::Device { device, .. } = upper {
                        *device = format!("/dev/{upper_name}");
                    }
                }
            }
            None => {
                bootstrap.block_root = Some(BootstrapBlockRoot::DiskImage {
                    device: dev,
                    fstype: None,
                });
            }
        }
    }

    Ok(writable_root)
}

fn resolve_upper_disk(vm: &VmConfig) -> RuntimeResult<Option<ResolvedUpperDisk>> {
    if let Some(spec) = &vm.rootfs_upper_spec {
        let (path, format, layers) = translate_layer_chain(&spec.layers)?;
        return Ok(Some(ResolvedUpperDisk {
            path,
            format,
            layers,
            readonly: spec.read_only,
        }));
    }
    Ok(vm.rootfs_upper.as_ref().map(|path| ResolvedUpperDisk {
        path: path.clone(),
        format: UnkernelDiskFormat::Raw,
        layers: Vec::new(),
        readonly: false,
    }))
}

fn parse_simple_mount_spec(spec: &str) -> RuntimeResult<(String, PathBuf, bool)> {
    let (tag, rest) = spec.split_once(':').ok_or_else(|| {
        RuntimeError::Custom(format!(
            "invalid mount spec {spec:?}: expected tag:path[:opts]"
        ))
    })?;
    if tag.is_empty() {
        return Err(RuntimeError::Custom(format!(
            "empty tag in mount spec {spec:?}"
        )));
    }

    // Split optional trailing `:opts` without misinterpreting drive letters or empty tails.
    let (host_path, opts) = match rest.rsplit_once(':') {
        Some((path, tail))
            if !path.is_empty()
                && tail.split(',').all(|opt| {
                    matches!(opt, "ro" | "rw" | "follow_symlinks") || opt.contains('=')
                }) =>
        {
            (path, Some(tail))
        }
        _ => (rest, None),
    };

    if host_path.is_empty() {
        return Err(RuntimeError::Custom(format!(
            "empty host path in mount spec {spec:?}"
        )));
    }

    let readonly = opts
        .map(|o| o.split(',').any(|token| token == "ro"))
        .unwrap_or(false);

    Ok((tag.to_owned(), PathBuf::from(host_path), readonly))
}
