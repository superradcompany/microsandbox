//! Host-side `unkernel` (Linux-on-WebAssembly) VMM backend.
//!
//! Validates and translates Microsandbox's standard [`Config`] / `LaunchConfig`
//! into an [`UnkernelLaunchSpec`] JSON contract consumed by the `unkernel`
//! worker, while keeping [`crate::relay::AgentRelay`] and all host services
//! unchanged by bridging `AF_VSOCK` streams into [`crate::console::ConsoleSharedState`].

use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};

use microsandbox_protocol::bootstrap::{
    BootstrapBlockRoot, BootstrapBlockRootUpper, GuestBootstrap,
};
use microsandbox_protocol::{
    AGENT_ASLR_CMDLINE_PREFIX, AGENT_BACKEND_CMDLINE_PREFIX, AGENT_BACKEND_UNKERNEL,
    AGENT_RUNTIME_FS_CMDLINE_PREFIX, AGENT_TRANSPORT_DUAL_PORT_CMDLINE,
    AGENT_VSOCK_9P_PORT_CMDLINE_PREFIX, AGENT_VSOCK_9P_PORT_DEFAULT,
    AGENT_VSOCK_BULK_PORT_CMDLINE_PREFIX, AGENT_VSOCK_BULK_PORT_DEFAULT,
    AGENT_VSOCK_CONTROL_PORT_CMDLINE_PREFIX, AGENT_VSOCK_CONTROL_PORT_DEFAULT, RUNTIME_FS_TAG,
};
use microsandbox_types::{TransparentHugePagePolicy, VsockSocketType};
use msb_krun::DiskImageFormat;
use serde::{Deserialize, Serialize};

use super::{VmBackend, VmBackendKind};
use crate::vm::Config;
use crate::{RuntimeError, RuntimeResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Environment override pointing to the `unkernel` Node runner script (`runner.mjs`).
pub const ENV_UNKERNEL_RUNNER: &str = "MSB_UNKERNEL_RUNNER";

/// Environment override selecting the Node.js executable (>= 24) for the `unkernel` worker.
pub const ENV_UNKERNEL_NODE: &str = "MSB_UNKERNEL_NODE";

/// Environment override pointing to a static `aarch64-unknown-linux-musl` `agentd` binary.
pub const ENV_UNKERNEL_AGENTD: &str = "MSB_AGENTD_BIN";

/// Maximum vCPUs supported by `unkernel`'s SMP kernel (`MAX_CPUS`).
const UNKERNEL_MAX_CPUS: u8 = 16;

/// Maximum block devices supported by `unkernel`'s `kwblk` driver (`/dev/wda`..`/dev/wdp`).
const UNKERNEL_MAX_DISKS: usize = 16;

/// ELF `e_machine` constant for AArch64 (`EM_AARCH64`).
const ELF_MACHINE_AARCH64: u16 = 183;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Host backend for `unkernel` WebAssembly Linux sandboxes.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnkernelBackend;

/// Host-side paths resolved before translating a sandbox into an [`UnkernelLaunchSpec`].
#[derive(Debug, Clone)]
pub struct UnkernelHostEndpoints {
    /// Protected guest runtime share directory (`sbx/guest-state/`), exported as `msb_runtime`.
    pub guest_dir: PathBuf,

    /// Static `aarch64` `agentd` ELF binary to pack into the guest initrd.
    pub agentd_bin: PathBuf,

    /// Local Unix stream socket bridging guest control `AF_VSOCK` to `ConsoleSharedState`.
    pub control_sock: PathBuf,

    /// Optional local Unix stream socket bridging guest bulk `AF_VSOCK` to `ConsoleSharedState`.
    pub bulk_sock: Option<PathBuf>,
}

/// Complete translated launch plan: worker JSON spec + rewritten `GuestBootstrap`.
#[derive(Debug, Clone)]
pub struct UnkernelLaunchPlan {
    /// Serializable worker configuration written to disk for the `unkernel` runner.
    pub spec: UnkernelLaunchSpec,

    /// Rewritten guest bootstrap frame pushed into `ConsoleSharedState` before boot.
    pub bootstrap: GuestBootstrap,
}

/// Serializable JSON launch contract consumed by the `unkernel` host worker (`runner.mjs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnkernelLaunchSpec {
    /// Path to the static `aarch64` `agentd` binary packed at `/init` in the initramfs.
    pub agentd_bin: PathBuf,

    /// Kernel command line passed to `unkernel`.
    pub cmdline: String,

    /// Guest vCPU count (`1..=16`).
    pub cpus: u8,

    /// Guest memory size in MiB.
    pub memory_mib: u32,

    /// Ordered `kwblk` disks exposed as `/dev/wda`, `/dev/wdb`, ...
    pub disks: Vec<UnkernelDiskSpec>,

    /// Named 9P2000.L host shares served on `AF_VSOCK` port `p9_port` by `aname`.
    pub shares: Vec<UnkernelShareSpec>,

    /// Host `AF_VSOCK` port carrying the primary `agentd` control stream.
    pub control_port: u32,

    /// Local Unix socket connected to `AgentConsoleStreamBridge` for the control stream.
    pub control_sock: PathBuf,

    /// Optional host `AF_VSOCK` port carrying the dedicated `agent-bulk` stream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bulk_port: Option<u32>,

    /// Optional local Unix socket connected to `AgentConsoleStreamBridge` for the bulk stream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bulk_sock: Option<PathBuf>,

    /// Host `AF_VSOCK` port serving 9P2000.L host shares (`aname=<tag>`).
    pub p9_port: u32,

    /// Additional user-configured `AF_VSOCK` stream routes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vsock_routes: Vec<UnkernelVsockRoute>,
}

/// One block device entry attached to `unkernel`'s `kwblk` driver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnkernelDiskSpec {
    /// Guest block device name (`wda`, `wdb`, ...).
    pub guest_name: String,

    /// Absolute host path to the disk image or VMDK descriptor.
    pub path: PathBuf,

    /// Disk format (`"raw"` or `"vmdk"`).
    pub format: String,

    /// Whether writes are disallowed.
    pub readonly: bool,
}

/// One named host share served over 9P2000.L on `AF_VSOCK`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum UnkernelShareSpec {
    /// Host directory exported at the share root.
    Directory {
        /// Share tag (`aname` in 9P `Tattach`).
        tag: String,

        /// Absolute host directory path.
        host_path: PathBuf,

        /// Reject mutations with `EROFS`.
        readonly: bool,
    },

    /// Single host file exposed in an isolated synthetic directory containing only `filename`.
    SingleFile {
        /// Share tag (`aname` in 9P `Tattach`).
        tag: String,

        /// Absolute host file path.
        host_path: PathBuf,

        /// Synthetic filename presented inside the staging share.
        filename: String,

        /// Reject mutations with `EROFS`.
        readonly: bool,
    },
}

/// One user-configured `AF_VSOCK` stream route bridged to a host Unix socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnkernelVsockRoute {
    /// Guest-addressed port on `VMADDR_CID_HOST` (CID 2).
    pub port: u32,

    /// Host Unix stream socket path.
    pub host_socket: PathBuf,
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
        self.validate(config)?;

        let mut disks = Vec::new();
        let mut bootstrap = config.vm.bootstrap.clone();
        bootstrap.init_failure_ack = true;
        bootstrap.secret_env_keys.get_or_insert_with(Vec::new);

        // 1. Assemble rootfs block devices in deterministic `/dev/wda`, `/dev/wdb` order.
        translate_rootfs_disks(&config.vm, &mut disks, &mut bootstrap)?;

        // 2. Append extra user disk mounts as `/dev/wdc`..`/dev/wdp` and rewrite their
        //    bootstrap `id` fields so `agentd`'s `UnkernelBackend` resolves them directly.
        let mut disk_id_map = HashMap::new();
        for disk in &config.vm.disks {
            let guest_name = kwblk_name(disks.len())?;
            let format = match disk.format {
                DiskImageFormat::Raw => "raw",
                DiskImageFormat::Vmdk => "vmdk",
                DiskImageFormat::Qcow2 => {
                    return Err(RuntimeError::Custom(format!(
                        "unkernel backend does not support qcow2 disk '{}'",
                        disk.id
                    )));
                }
            };
            disks.push(UnkernelDiskSpec {
                guest_name: guest_name.clone(),
                path: disk.host.clone(),
                format: format.to_owned(),
                readonly: disk.readonly,
            });
            disk_id_map.insert(disk.id.clone(), guest_name);
        }

        for mount in &mut bootstrap.disk_mounts {
            if let Some(mapped) = disk_id_map.get(&mount.id) {
                mount.id = mapped.clone();
            }
        }

        // 3. Build the 9P2000.L share table, starting with the protected runtime share (`/.msb`).
        let mut shares = vec![UnkernelShareSpec::Directory {
            tag: RUNTIME_FS_TAG.to_owned(),
            host_path: endpoints.guest_dir.clone(),
            readonly: false,
        }];

        for spec in &config.vm.mounts {
            let (tag, host_path, readonly) = parse_simple_mount_spec(spec)?;
            shares.push(UnkernelShareSpec::Directory {
                tag,
                host_path,
                readonly,
            });
        }

        for file_mount in &config.vm.file_mounts {
            let (tag, host_path, readonly) = parse_simple_mount_spec(&file_mount.mount)?;
            shares.push(UnkernelShareSpec::SingleFile {
                tag,
                host_path,
                filename: file_mount.filename.clone(),
                readonly,
            });
        }

        // 4. Build the guest kernel command line selecting `UnkernelBackend` in `agentd`.
        let mut cmdline_parts = vec![
            "console=hvc0".to_owned(),
            "rdinit=/init".to_owned(),
            format!("{AGENT_BACKEND_CMDLINE_PREFIX}{AGENT_BACKEND_UNKERNEL}"),
            format!("{AGENT_VSOCK_CONTROL_PORT_CMDLINE_PREFIX}{AGENT_VSOCK_CONTROL_PORT_DEFAULT}"),
            format!("{AGENT_VSOCK_9P_PORT_CMDLINE_PREFIX}{AGENT_VSOCK_9P_PORT_DEFAULT}"),
            format!("{AGENT_RUNTIME_FS_CMDLINE_PREFIX}9p"),
            format!("{AGENT_ASLR_CMDLINE_PREFIX}0"),
        ];

        let bulk_port = if endpoints.bulk_sock.is_some() {
            cmdline_parts.push(AGENT_TRANSPORT_DUAL_PORT_CMDLINE.to_owned());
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
            })
            .collect();

        let spec = UnkernelLaunchSpec {
            agentd_bin: endpoints.agentd_bin.clone(),
            cmdline: cmdline_parts.join(" "),
            cpus: config.vm.vcpus,
            memory_mib: config.vm.memory_mib,
            disks,
            shares,
            control_port: AGENT_VSOCK_CONTROL_PORT_DEFAULT,
            control_sock: endpoints.control_sock.clone(),
            bulk_port,
            bulk_sock: endpoints.bulk_sock.clone(),
            p9_port: AGENT_VSOCK_9P_PORT_DEFAULT,
            vsock_routes,
        };

        Ok(UnkernelLaunchPlan { spec, bootstrap })
    }

    /// Resolve a static `aarch64` `agentd` binary for `unkernel`, verifying its ELF machine header.
    pub fn resolve_agentd_bin(staging_dir: &Path) -> RuntimeResult<PathBuf> {
        if let Ok(explicit) = env::var(ENV_UNKERNEL_AGENTD)
            && !explicit.trim().is_empty()
        {
            let path = PathBuf::from(explicit);
            verify_aarch64_elf(&path)?;
            return Ok(path);
        }

        let embedded = microsandbox_filesystem::agentd::agentd_bytes();
        if !embedded.is_empty() && is_aarch64_elf(embedded) {
            let path = staging_dir.join("agentd-aarch64");
            fs::write(&path, embedded).map_err(|err| {
                RuntimeError::Custom(format!(
                    "failed to stage embedded aarch64 agentd at {}: {err}",
                    path.display()
                ))
            })?;
            return Ok(path);
        }

        Err(RuntimeError::Custom(format!(
            "unkernel requires a static aarch64 Linux agentd binary; set {ENV_UNKERNEL_AGENTD} to its path"
        )))
    }

    /// Resolve the `unkernel` Node runner script (`runner.mjs`) path.
    pub fn resolve_runner_script() -> RuntimeResult<PathBuf> {
        if let Ok(explicit) = env::var(ENV_UNKERNEL_RUNNER)
            && !explicit.trim().is_empty()
        {
            let path = PathBuf::from(explicit);
            if path.is_file() {
                return Ok(path);
            }
            return Err(RuntimeError::Custom(format!(
                "{ENV_UNKERNEL_RUNNER} does not point to an existing file: {}",
                path.display()
            )));
        }

        let fallback = PathBuf::from("scripts/smoke/unkernel/runner.mjs");
        if fallback.is_file() {
            return Ok(fallback);
        }

        Err(RuntimeError::Custom(format!(
            "unkernel runner script not found; set {ENV_UNKERNEL_RUNNER} to the path of runner.mjs"
        )))
    }

    /// Spawn the `unkernel` Node host worker for `spec_path` and wait for it to exit.
    pub fn run_worker(runner_script: &Path, spec_path: &Path) -> RuntimeResult<ExitStatus> {
        let node = env::var(ENV_UNKERNEL_NODE)
            .ok()
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| "node".to_owned());

        let status = Command::new(&node)
            .arg(runner_script)
            .arg(spec_path)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()
            .map_err(|err| {
                RuntimeError::Custom(format!(
                    "failed to launch unkernel worker ({node} {}): {err}",
                    runner_script.display()
                ))
            })?;

        Ok(status)
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl VmBackend for UnkernelBackend {
    fn name(&self) -> &'static str {
        AGENT_BACKEND_UNKERNEL
    }

    fn kind(&self) -> VmBackendKind {
        VmBackendKind::Unkernel
    }

    fn validate(&self, config: &Config) -> RuntimeResult<()> {
        let vm = &config.vm;

        if vm.nested_virt {
            return Err(RuntimeError::Custom(
                "unkernel backend does not support nested virtualization".into(),
            ));
        }

        if vm.checkpoint_restore.is_some() {
            return Err(RuntimeError::Custom(
                "unkernel backend cannot restore a libkrun checkpoint".into(),
            ));
        }

        if vm.vcpus == 0 || vm.vcpus > UNKERNEL_MAX_CPUS {
            return Err(RuntimeError::Custom(format!(
                "unkernel backend supports 1..={UNKERNEL_MAX_CPUS} vCPUs, got {}",
                vm.vcpus
            )));
        }

        if vm.max_cpus > vm.vcpus {
            return Err(RuntimeError::Custom(format!(
                "unkernel backend does not support live CPU hotplug (vcpus={}, max_cpus={})",
                vm.vcpus, vm.max_cpus
            )));
        }

        if vm.max_memory_mib > vm.memory_mib {
            return Err(RuntimeError::Custom(format!(
                "unkernel backend does not support live memory hotplug (memory_mib={}, max_memory_mib={})",
                vm.memory_mib, vm.max_memory_mib
            )));
        }

        if vm.thp != TransparentHugePagePolicy::default() {
            return Err(RuntimeError::Custom(format!(
                "unkernel backend does not support transparent huge-page policy {:?}",
                vm.thp
            )));
        }

        if vm.rootfs_path.is_some() {
            return Err(RuntimeError::Custom(
                "unkernel backend does not yet support direct directory bind rootfs".into(),
            ));
        }

        if vm.rootfs_disk_format.as_deref() == Some("qcow2") {
            return Err(RuntimeError::Custom(
                "unkernel backend does not support qcow2 root disks".into(),
            ));
        }

        if let Some(spec) = &vm.rootfs_disk_spec
            && (spec.layers.len() != 1 || spec.layers[0].format == DiskImageFormat::Qcow2)
        {
            return Err(RuntimeError::Custom(
                "unkernel backend does not support multi-layer or qcow2 root disk chains".into(),
            ));
        }

        if let Some(spec) = &vm.rootfs_upper_spec
            && (spec.layers.len() != 1 || spec.layers[0].format == DiskImageFormat::Qcow2)
        {
            return Err(RuntimeError::Custom(
                "unkernel backend does not support multi-layer or qcow2 upper disk chains".into(),
            ));
        }

        for disk in &vm.disks {
            if !disk.layers.is_empty() || disk.format == DiskImageFormat::Qcow2 {
                return Err(RuntimeError::Custom(format!(
                    "unkernel backend does not support qcow2 or layered disk mount '{}'",
                    disk.id
                )));
            }
        }

        if !vm.backends.is_empty() {
            return Err(RuntimeError::Custom(
                "unkernel backend does not support custom in-process virtiofs backends".into(),
            ));
        }

        if vm
            .bootstrap
            .network
            .as_ref()
            .is_some_and(|net| net.ipv6.is_some())
        {
            return Err(RuntimeError::Custom(
                "unkernel backend does not support IPv6 networking".into(),
            ));
        }

        for route in &vm.vsock {
            if route.socket_type != VsockSocketType::Stream {
                return Err(RuntimeError::Custom(format!(
                    "unkernel backend only supports AF_VSOCK stream routes (port {} requested {:?})",
                    route.port, route.socket_type
                )));
            }
        }

        let root_disk_count = usize::from(
            vm.rootfs_vmdk.is_some() || vm.rootfs_disk.is_some() || vm.rootfs_disk_spec.is_some(),
        ) + usize::from(
            vm.rootfs_upper.is_some() || vm.rootfs_upper_spec.is_some(),
        );
        if root_disk_count + vm.disks.len() > UNKERNEL_MAX_DISKS {
            return Err(RuntimeError::Custom(format!(
                "unkernel backend supports at most {UNKERNEL_MAX_DISKS} total block devices"
            )));
        }

        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

fn kwblk_name(index: usize) -> RuntimeResult<String> {
    if index >= UNKERNEL_MAX_DISKS {
        return Err(RuntimeError::Custom(format!(
            "unkernel backend supports at most {UNKERNEL_MAX_DISKS} block devices"
        )));
    }
    let letter = (b'a' + index as u8) as char;
    Ok(format!("wd{letter}"))
}

fn translate_rootfs_disks(
    vm: &crate::vm::VmConfig,
    disks: &mut Vec<UnkernelDiskSpec>,
    bootstrap: &mut GuestBootstrap,
) -> RuntimeResult<()> {
    if let Some(vmdk_path) = &vm.rootfs_vmdk {
        let lower_name = kwblk_name(disks.len())?;
        disks.push(UnkernelDiskSpec {
            guest_name: lower_name.clone(),
            path: vmdk_path.clone(),
            format: "vmdk".to_owned(),
            readonly: true,
        });

        let upper_spec = resolve_raw_upper(vm)?;
        let upper = match upper_spec {
            Some((upper_path, upper_ro)) => {
                let upper_name = kwblk_name(disks.len())?;
                disks.push(UnkernelDiskSpec {
                    guest_name: upper_name.clone(),
                    path: upper_path,
                    format: "raw".to_owned(),
                    readonly: upper_ro,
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
        return Ok(());
    }

    let root_disk = if let Some(spec) = &vm.rootfs_disk_spec {
        let layer = &spec.layers[0];
        let fmt = match layer.format {
            DiskImageFormat::Raw => "raw",
            DiskImageFormat::Vmdk => "vmdk",
            DiskImageFormat::Qcow2 => "qcow2",
        };
        Some((layer.path.clone(), fmt.to_owned(), spec.read_only))
    } else {
        vm.rootfs_disk.as_ref().map(|path| {
            let fmt = vm
                .rootfs_disk_format
                .clone()
                .unwrap_or_else(|| "raw".to_owned());
            (path.clone(), fmt, vm.rootfs_disk_readonly)
        })
    };

    if let Some((path, format, readonly)) = root_disk {
        let root_name = kwblk_name(disks.len())?;
        disks.push(UnkernelDiskSpec {
            guest_name: root_name.clone(),
            path,
            format,
            readonly,
        });
        let dev = format!("/dev/{root_name}");
        match &mut bootstrap.block_root {
            Some(BootstrapBlockRoot::DiskImage { device, .. }) => {
                *device = dev;
            }
            Some(BootstrapBlockRoot::OciErofs { lower, upper }) => {
                *lower = dev;
                if let Some((upper_path, upper_ro)) = resolve_raw_upper(vm)? {
                    let upper_name = kwblk_name(disks.len())?;
                    disks.push(UnkernelDiskSpec {
                        guest_name: upper_name.clone(),
                        path: upper_path,
                        format: "raw".to_owned(),
                        readonly: upper_ro,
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

    Ok(())
}

fn resolve_raw_upper(vm: &crate::vm::VmConfig) -> RuntimeResult<Option<(PathBuf, bool)>> {
    if let Some(spec) = &vm.rootfs_upper_spec {
        let layer = &spec.layers[0];
        return Ok(Some((layer.path.clone(), spec.read_only)));
    }
    Ok(vm.rootfs_upper.as_ref().map(|path| (path.clone(), false)))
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

fn is_aarch64_elf(bytes: &[u8]) -> bool {
    bytes.len() >= 20
        && &bytes[0..4] == b"\x7fELF"
        && bytes[4] == 2 // ELFCLASS64
        && bytes[5] == 1 // ELFDATA2LSB
        && u16::from_le_bytes([bytes[18], bytes[19]]) == ELF_MACHINE_AARCH64
}

fn verify_aarch64_elf(path: &Path) -> RuntimeResult<()> {
    let header = fs::read(path).map_err(|err| {
        RuntimeError::Custom(format!(
            "failed to read agentd binary at {}: {err}",
            path.display()
        ))
    })?;
    if !is_aarch64_elf(&header) {
        return Err(RuntimeError::Custom(format!(
            "{} is not an aarch64 Linux ELF binary (required by unkernel)",
            path.display()
        )));
    }
    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use microsandbox_protocol::bootstrap::{
        BootstrapDiskMount, BootstrapIpv4, BootstrapIpv6, BootstrapNetwork,
    };
    use microsandbox_types::VsockRouteSpec;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn minimal_config(dir: &Path) -> Config {
        let lock_file = fs::File::create(dir.join("lifecycle.lock")).unwrap();
        Config {
            backend: VmBackendKind::Unkernel,
            retention_source: None,
            agent_transport: crate::vm::AgentTransportProfile::Combined,
            sandbox_name: "demo".into(),
            sandbox_id: 1,
            log_level: None,
            sandbox_db_path: dir.join("sandbox.db"),
            sandbox_db_connect_timeout_secs: 5,
            log_dir: dir.join("logs"),
            runtime_dir: dir.join("runtime"),
            sandboxes_dir: dir.to_path_buf(),
            run_dir: dir.join("run"),
            lifecycle_guard: crate::ipc::SandboxLifecycleGuard::from_inherited_file(lock_file),
            cpu_lease_dir: dir.join("cpu"),
            writeback_lease_dir: dir.join("wb"),
            block_writeback_pool_bytes: None,
            agent_sock_path: dir.join("agent.sock"),
            startup_command: None,
            #[cfg(unix)]
            startup_fd: None,
            #[cfg(windows)]
            startup_pipe: None,
            #[cfg(unix)]
            parent_watchdog: None,
            forward_output: false,
            idle_timeout_secs: None,
            max_duration_secs: None,
            metrics_sample_interval_ms: None,
            metrics_slot: None,
            vm: crate::vm::VmConfig {
                libkrunfw_path: PathBuf::new(),
                thp: TransparentHugePagePolicy::default(),
                nested_virt: false,
                guest_clock: microsandbox_types::GuestClockPolicy::default(),
                memory_cache_dir: None,
                vcpus: 2,
                memory_mib: 512,
                max_cpus: 2,
                max_memory_mib: 512,
                cpu_placement: microsandbox_types::CpuPlacement::default(),
                placement_profile_name: None,
                placement_profile: None,
                fs_state_limit_bytes: None,
                block_writeback_limit_bytes: None,
                rootfs_path: None,
                rootfs_follow_root_symlinks: false,
                rootfs_disk: None,
                rootfs_disk_format: None,
                rootfs_disk_readonly: false,
                rootfs_disk_spec: None,
                rootfs_disk_runtime_owned: false,
                rootfs_vmdk: Some(PathBuf::from("/images/alpine.vmdk")),
                rootfs_upper: Some(PathBuf::from("/sbx/upper.ext4")),
                rootfs_upper_spec: None,
                mounts: vec!["work:/host/work:ro".into()],
                owned_volumes: vec![],
                file_mounts: vec![crate::launch::FileMountConfig {
                    mount: "cfg0:/host/app.toml:ro".into(),
                    filename: "app.toml".into(),
                }],
                disks: vec![crate::vm::DiskMountSpec {
                    id: "data0".into(),
                    host: PathBuf::from("/sbx/data.img"),
                    layers: vec![],
                    guest: "/data".into(),
                    format: DiskImageFormat::Raw,
                    fstype: Some("ext4".into()),
                    readonly: false,
                    snapshot_owned: false,
                    lifecycle_owned: false,
                }],
                vsock: vec![VsockRouteSpec {
                    host_socket: PathBuf::from("/tmp/app.sock"),
                    port: 7000,
                    socket_type: VsockSocketType::Stream,
                }],
                backends: vec![],
                init_path: None,
                bootstrap: GuestBootstrap {
                    disk_mounts: vec![BootstrapDiskMount {
                        id: "data0".into(),
                        guest_path: "/data".into(),
                        fstype: Some("ext4".into()),
                        flags: Default::default(),
                    }],
                    ..GuestBootstrap::default()
                },
                exec_path: None,
                exec_args: vec![],
                #[cfg(feature = "net")]
                network: microsandbox_network::ResolvedNetworkConfig::default(),
                #[cfg(feature = "net")]
                deployment_profile: microsandbox_types::DeploymentProfile::default(),
                #[cfg(feature = "net")]
                multi_tenant: microsandbox_network::config::MultiTenantConfig::default(),
                #[cfg(feature = "net")]
                sandbox_slot: 0,
                checkpoint_restore: None,
            },
        }
    }

    fn endpoints() -> UnkernelHostEndpoints {
        UnkernelHostEndpoints {
            guest_dir: PathBuf::from("/sbx/guest-state"),
            agentd_bin: PathBuf::from("/build/agentd"),
            control_sock: PathBuf::from("/run/control.sock"),
            bulk_sock: Some(PathBuf::from("/run/bulk.sock")),
        }
    }

    #[test]
    fn translate_maps_oci_erofs_extra_disks_shares_and_vsock() {
        let dir = tempfile::tempdir().unwrap();
        let backend = UnkernelBackend::new();
        let config = minimal_config(dir.path());
        let plan = backend.translate(&config, &endpoints()).unwrap();

        assert_eq!(plan.spec.cpus, 2);
        assert_eq!(plan.spec.memory_mib, 512);
        assert_eq!(plan.spec.disks.len(), 3);
        assert_eq!(plan.spec.disks[0].guest_name, "wda");
        assert_eq!(plan.spec.disks[0].format, "vmdk");
        assert!(plan.spec.disks[0].readonly);
        assert_eq!(plan.spec.disks[1].guest_name, "wdb");
        assert_eq!(plan.spec.disks[1].format, "raw");
        assert!(!plan.spec.disks[1].readonly);
        assert_eq!(plan.spec.disks[2].guest_name, "wdc");

        assert_eq!(
            plan.bootstrap.block_root,
            Some(BootstrapBlockRoot::OciErofs {
                lower: "/dev/wda".into(),
                upper: BootstrapBlockRootUpper::Device {
                    device: "/dev/wdb".into(),
                    fstype: "ext4".into(),
                },
            })
        );
        assert_eq!(plan.bootstrap.disk_mounts[0].id, "wdc");

        assert_eq!(plan.spec.shares.len(), 3);
        assert_eq!(
            plan.spec.shares[0],
            UnkernelShareSpec::Directory {
                tag: RUNTIME_FS_TAG.into(),
                host_path: PathBuf::from("/sbx/guest-state"),
                readonly: false,
            }
        );
        assert_eq!(
            plan.spec.shares[1],
            UnkernelShareSpec::Directory {
                tag: "work".into(),
                host_path: PathBuf::from("/host/work"),
                readonly: true,
            }
        );
        assert_eq!(
            plan.spec.shares[2],
            UnkernelShareSpec::SingleFile {
                tag: "cfg0".into(),
                host_path: PathBuf::from("/host/app.toml"),
                filename: "app.toml".into(),
                readonly: true,
            }
        );
        assert!(plan.spec.cmdline.contains("microsandbox.backend=unkernel"));
        assert!(plan.spec.cmdline.contains("microsandbox.runtime_fs=9p"));
        assert!(
            plan.spec
                .cmdline
                .contains(AGENT_TRANSPORT_DUAL_PORT_CMDLINE)
        );
        assert_eq!(plan.spec.vsock_routes.len(), 1);
        assert_eq!(plan.spec.vsock_routes[0].port, 7000);
    }

    #[test]
    fn validate_rejects_unsupported_hardware_vm_features() {
        let dir = tempfile::tempdir().unwrap();
        let backend = UnkernelBackend::new();

        let mut nested = minimal_config(dir.path());
        nested.vm.nested_virt = true;
        assert!(
            backend
                .validate(&nested)
                .unwrap_err()
                .to_string()
                .contains("nested virtualization")
        );

        let mut hotplug_cpu = minimal_config(dir.path());
        hotplug_cpu.vm.max_cpus = 4;
        assert!(
            backend
                .validate(&hotplug_cpu)
                .unwrap_err()
                .to_string()
                .contains("CPU hotplug")
        );

        let mut hotplug_mem = minimal_config(dir.path());
        hotplug_mem.vm.max_memory_mib = 1024;
        assert!(
            backend
                .validate(&hotplug_mem)
                .unwrap_err()
                .to_string()
                .contains("memory hotplug")
        );

        let mut dgram = minimal_config(dir.path());
        dgram.vm.vsock[0].socket_type = VsockSocketType::Dgram;
        assert!(
            backend
                .validate(&dgram)
                .unwrap_err()
                .to_string()
                .contains("stream routes")
        );

        let mut ipv6 = minimal_config(dir.path());
        ipv6.vm.bootstrap.network = Some(BootstrapNetwork {
            interface: "eth0".into(),
            mac: [0x02, 0, 0, 0, 0, 1],
            mtu: 1500,
            ipv4: Some(BootstrapIpv4 {
                address: Ipv4Addr::new(10, 0, 2, 15),
                prefix_len: 24,
                gateway: Ipv4Addr::new(10, 0, 2, 2),
                dns: Some(Ipv4Addr::new(10, 0, 2, 3)),
            }),
            ipv6: Some(BootstrapIpv6 {
                address: Ipv6Addr::LOCALHOST,
                prefix_len: 128,
                gateway: Ipv6Addr::LOCALHOST,
                dns: None,
            }),
        });
        assert!(
            backend
                .validate(&ipv6)
                .unwrap_err()
                .to_string()
                .contains("IPv6")
        );
    }
}
