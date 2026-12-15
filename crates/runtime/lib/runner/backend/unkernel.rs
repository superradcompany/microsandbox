//! Host-side `unkernel` (Linux-on-WebAssembly) VMM backend.
//!
//! Validates and translates Microsandbox's standard [`Config`] / `LaunchConfig`
//! into an [`UnkernelLaunchSpec`] JSON contract consumed by the `unkernel`
//! worker, while keeping [`crate::relay::AgentRelay`] and all host services
//! unchanged by bridging `AF_VSOCK` streams into [`crate::console::ConsoleSharedState`].

use std::collections::{BTreeMap, HashMap};
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write};
#[cfg(all(unix, feature = "net"))]
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
#[cfg(unix)]
use std::os::unix::net::UnixDatagram as StdUnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
#[cfg(any(unix, feature = "net"))]
use std::sync::Arc;
#[cfg(feature = "net")]
use std::sync::Mutex;

use microsandbox_protocol::bootstrap::{
    BootstrapBlockRoot, BootstrapBlockRootUpper, BootstrapSecurityProfile, GuestBootstrap,
};
use microsandbox_protocol::core::{
    CoreError, WorkloadFailureDisposition, WorkloadFreeze, WorkloadFrozen, WorkloadThaw,
    WorkloadThawMode, WorkloadThawed,
};
use microsandbox_protocol::message::{Message, MessageType};
use microsandbox_protocol::restore_transport::{ActiveHostShareRefs, FreezeResourceEvidence};
use microsandbox_protocol::{
    AGENT_ASLR_CMDLINE_PREFIX, AGENT_BACKEND_CMDLINE_PREFIX, AGENT_BACKEND_CMDLINE_WASM,
    AGENT_BACKEND_WASM, AGENT_ROOTFS_SHARE_CMDLINE_PREFIX, AGENT_RUNTIME_FS_CMDLINE_PREFIX,
    AGENT_TRANSPORT_DUAL_PORT_CMDLINE, AGENT_TRANSPORT_RECONNECT_CMDLINE,
    AGENT_VSOCK_9P_PORT_CMDLINE_PREFIX, AGENT_VSOCK_9P_PORT_DEFAULT,
    AGENT_VSOCK_BULK_PORT_CMDLINE_PREFIX, AGENT_VSOCK_BULK_PORT_DEFAULT,
    AGENT_VSOCK_CONTROL_PORT_CMDLINE_PREFIX, AGENT_VSOCK_CONTROL_PORT_DEFAULT, ROOTFS_SHARE_TAG,
    RUNTIME_FS_TAG,
};
use microsandbox_types::{TransparentHugePagePolicy, VsockSocketType};
use msb_krun::DiskImageFormat;
#[cfg(feature = "net")]
use msb_krun::backends::net::{NetBackend, ReadError};
use serde::{Deserialize, Serialize};
#[cfg(any(unix, feature = "net"))]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(all(unix, feature = "net"))]
use tokio::io::{Interest, unix::AsyncFd};
#[cfg(unix)]
use tokio::net::{UnixDatagram, UnixListener};
#[cfg(unix)]
use tokio::sync::mpsc;
#[cfg(any(unix, feature = "net"))]
use tokio::task::JoinHandle;

use super::super::workload_control::InputGate;
use super::{VmBackend, VmBackendKind};
use crate::console::ConsoleSharedState;
use crate::vm::{AgentTransportProfile, Config};
use crate::{RuntimeError, RuntimeResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Environment override pointing to a standalone bundled `unkernel` worker executable
/// (for example a Node SEA or Bun single-file executable requiring no external Node).
pub const ENV_UNKERNEL_BIN: &str = "MSB_UNKERNEL_BIN";

/// Environment override pointing to the `unkernel` Node runner script (`runner.mjs`).
pub const ENV_UNKERNEL_RUNNER: &str = "MSB_UNKERNEL_RUNNER";

/// Environment override selecting the Node.js executable (>= 24) for the `unkernel` worker.
pub const ENV_UNKERNEL_NODE: &str = "MSB_UNKERNEL_NODE";

/// Environment override pointing to a static `aarch64-unknown-linux-musl` `agentd` binary.
pub const ENV_UNKERNEL_AGENTD: &str = "MSB_AGENTD_BIN";

/// Environment override pointing to an `unkernel` checkpoint directory or
/// `unkernel-memory.bin` snapshot file to restore instead of cold-booting.
pub const ENV_UNKERNEL_RESTORE: &str = "MSB_UNKERNEL_RESTORE";

/// Environment override controlling guest ASLR (`1`/`true`/`on` or `0`/`false`/`off`).
///
/// Defaults to `1` when [`BootstrapSecurityProfile::Restricted`] is active and `0` otherwise
/// so `kwemu` JIT translation caches stay hot by default.
pub const ENV_UNKERNEL_ASLR: &str = "MSB_UNKERNEL_ASLR";

/// Metadata filename written inside an `unkernel` checkpoint directory.
pub const UNKERNEL_CHECKPOINT_MANIFEST: &str = "unkernel-checkpoint.json";

/// Encoded `unkernel` VM memory snapshot filename inside a checkpoint directory.
pub const UNKERNEL_CHECKPOINT_MEMORY: &str = "unkernel-memory.bin";

/// Maximum vCPUs supported by `unkernel`'s SMP kernel (`MAX_CPUS`).
const UNKERNEL_MAX_CPUS: u8 = 16;

/// Maximum byte length of a guest workload freeze attempt identifier.
const MAX_SNAPSHOT_ATTEMPT_ID_BYTES: usize = 128;

/// Maximum block devices supported by `unkernel`'s `kwblk` driver (`/dev/wda`..`/dev/wdp`).
const UNKERNEL_MAX_DISKS: usize = 16;

/// ELF `e_machine` constant for AArch64 (`EM_AARCH64`).
const ELF_MACHINE_AARCH64: u16 = 183;

/// Size of the `virtio_net_hdr_v1` prefix prepended by [`NetBackend::read_frame`].
#[cfg(feature = "net")]
const VIRTIO_NET_HDR_LEN: usize = 12;

/// Upper bound on one framed L2 Ethernet packet transferred over `net.sock`.
#[cfg(feature = "net")]
const MAX_ETHERNET_FRAME_BYTES: usize = 65_536;

/// Upper bound on one framed `AF_VSOCK` `SOCK_DGRAM` payload over `dgram-bridge.sock`.
#[cfg(unix)]
const MAX_DGRAM_FRAME_BYTES: usize = 65_536;

/// Maximum concurrent `(host_port, guest_port)` Unix datagram peers held by
/// [`VsockDgramStreamBridge`], matching `crates/vsock` peer-cap behavior.
#[cfg(unix)]
const MAX_DGRAM_ACTIVE_PEERS: usize = 256;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[cfg(unix)]
type WorkerStream = std::os::unix::net::UnixStream;
#[cfg(windows)]
type WorkerStream = fs::File;

/// The stream owns the worker hold until its caller commits or aborts.
pub(crate) struct WorkerHold {
    stream: BufReader<WorkerStream>,
    pub(crate) reply: serde_json::Value,
}

/// Resolved host launcher for the out-of-process `unkernel` worker.
///
/// Gives operators full control over execution: a standalone bundled executable
/// (`MSB_UNKERNEL_BIN` or adjacent `unkernel-worker`) with zero Node dependency,
/// or a Node.js (>= 24) script (`MSB_UNKERNEL_RUNNER`, bundled `unkernel/runner.mjs`,
/// or the repo development runner).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnkernelWorkerLauncher {
    /// Standalone executable invoked directly as `<bin> <spec_path>`.
    StandaloneBinary(PathBuf),

    /// Node.js script invoked as `<node> <script> <spec_path>`.
    NodeScript {
        /// Node.js executable name or path (`MSB_UNKERNEL_NODE` or `"node"`).
        node: String,

        /// Path to `runner.mjs`.
        script: PathBuf,
    },
}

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

    /// Optional L2 Ethernet bridge connecting `kwnet` (`eth0`) to `SmoltcpNetwork`.
    pub net: Option<UnkernelNetSpec>,

    /// Optional Unix socket exposed by `runner.mjs` for host snapshot/stop IPC.
    pub worker_control_sock: Option<PathBuf>,

    /// Optional explicit `unkernel-memory.bin` snapshot path to restore instead of booting.
    pub restore_snapshot: Option<PathBuf>,

    /// Optional host path where guest kernel console output (`hvc0`) is appended (`kernel.log`).
    pub kernel_log: Option<PathBuf>,

    /// Optional local Unix stream socket bridging guest `AF_VSOCK` `SOCK_DGRAM` routes
    /// to host Unix datagram sockets via [`VsockDgramStreamBridge`].
    pub dgram_bridge_sock: Option<PathBuf>,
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

    /// Guest vCPU count brought online at boot (`1..=16`).
    pub cpus: u8,

    /// Maximum hotpluggable guest vCPUs reserved at boot (`cpus..=16`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cpus: Option<u8>,

    /// Guest memory size brought online at boot in MiB.
    pub memory_mib: u32,

    /// Maximum hotpluggable guest memory ceiling in MiB (`memory_mib..`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_memory_mib: Option<u32>,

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

    /// Optional L2 Ethernet network device bridged into `SmoltcpNetwork`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net: Option<UnkernelNetSpec>,

    /// Optional Unix socket exposed by `runner.mjs` for host snapshot/stop IPC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_control_sock: Option<PathBuf>,

    /// Optional encoded `unkernel` snapshot file to restore instead of cold-booting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_snapshot: Option<PathBuf>,

    /// Optional host path where guest kernel console output (`hvc0`) is appended (`kernel.log`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_log: Option<PathBuf>,

    /// Optional local Unix stream socket carrying framed `AF_VSOCK` `SOCK_DGRAM`
    /// packets (`[u32 BE host_port][u32 BE guest_port][u32 BE len][payload]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dgram_bridge_sock: Option<PathBuf>,

    /// Maximum cumulative in-memory state (active fids, cached directory listings, open handles)
    /// allowed in the 9P2000.L host server before rejecting new requests with `ENOMEM`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fs_state_limit_bytes: Option<u64>,
}

/// Validated memory path with its optional guest freeze owner.
pub(crate) struct UnkernelRestore {
    pub(crate) memory: PathBuf,
    pub(crate) frozen_attempt: Option<String>,
    pub(crate) requires_p9_restore: bool,
    pub(crate) live_cpus: Option<u8>,
    pub(crate) live_memory_mib: Option<u32>,
    pub(crate) actual_cpus: Option<u8>,
    pub(crate) actual_memory_mib: Option<u32>,
}

/// Live effective CPU and memory state reported by the running `unkernel` worker.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WorkerCapacityState {
    pub(crate) cpus: Option<u32>,
    pub(crate) memory_mib: Option<u64>,
}

/// On-disk metadata manifest written alongside `unkernel-memory.bin` inside an
/// `unkernel` checkpoint directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnkernelCheckpointManifest {
    /// Always `"unkernel"`; distinguishes from `libkrun` checkpoints.
    pub backend: String,

    /// Version 2 requires activation of a frozen workload.
    pub version: u32,

    /// Checkpoint identifier.
    pub checkpoint_id: String,

    /// The captured workload still owns the checkpoint freeze at reconnect.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub workload_frozen: bool,

    /// A resident pause may own a different latch than the capture identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freeze_attempt: Option<String>,

    /// Relative filename of the encoded `unkernel` memory snapshot (`"unkernel-memory.bin"`).
    pub memory_file: String,

    /// Size of the encoded memory snapshot in bytes.
    pub memory_bytes: u64,

    /// Guest vCPU count captured in the snapshot.
    pub cpus: u8,

    /// Guest memory size in MiB captured in the snapshot.
    pub memory_mib: u32,

    /// Enforced live online vCPU count at the capture boundary (preserved across live CPU resize).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_cpus: Option<u8>,

    /// Enforced live guest memory in MiB at the capture boundary (preserved across live memory resize).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_memory_mib: Option<u32>,

    /// Observed actual online vCPU count at the capture boundary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_cpus: Option<u8>,

    /// Observed actual effective guest memory in MiB at the capture boundary
    /// (may exceed requested `live_memory_mib` if boot ballooning fell short).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_memory_mib: Option<u32>,
}

/// One layer in a block device dependency chain (ordered oldest base to active head).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnkernelDiskLayerSpec {
    /// Absolute host path to this layer image.
    pub path: PathBuf,

    /// Disk image format (`"raw"`, `"vmdk"`, or `"qcow2"`).
    pub format: String,
}

/// One block device entry attached to `unkernel`'s `kwblk` driver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnkernelDiskSpec {
    /// Guest block device name (`wda`, `wdb`, ...).
    pub guest_name: String,

    /// Absolute host path to the active (head) disk image or VMDK descriptor.
    pub path: PathBuf,

    /// Disk format (`"raw"`, `"vmdk"`, or `"qcow2"`).
    pub format: String,

    /// Whether writes are disallowed.
    pub readonly: bool,

    /// Optional complete ordered oldest-to-head layer chain (for multi-layer `qcow2` overlays).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub layers: Vec<UnkernelDiskLayerSpec>,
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

        /// Only owned directories are copied to the destination with new host inodes.
        #[serde(default)]
        private_copy: bool,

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

    /// Placeholder share whose root attaches cleanly so the mountpoint stays intact while every
    /// filesystem operation fails with `EIO` (matching `microsandbox_filesystem::UnavailableFs`).
    Unavailable {
        /// Share tag (`aname` in 9P `Tattach`).
        tag: String,
    },
}

/// One user-configured `AF_VSOCK` route bridged to a host Unix socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnkernelVsockRoute {
    /// Guest-addressed port on `VMADDR_CID_HOST` (CID 2).
    pub port: u32,

    /// Host Unix stream or datagram socket path.
    pub host_socket: PathBuf,

    /// Socket type (`stream` or `dgram`; defaults to `stream` for backwards compatibility).
    #[serde(
        default = "default_stream_socket_type",
        skip_serializing_if = "is_stream_socket_type"
    )]
    pub socket_type: VsockSocketType,
}

/// Host L2 Ethernet socket and guest MAC bridging `unkernel`'s `kwnet` device
/// into Microsandbox's in-process `SmoltcpNetwork`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnkernelNetSpec {
    /// Six-byte MAC address assigned to the guest's `eth0` interface.
    pub mac: [u8; 6],

    /// Local Unix stream socket carrying `[u32 BE len][raw Ethernet frame]` packets.
    pub net_sock: PathBuf,
}

/// Bidirectional local-stream bridge (Unix socket or Windows named pipe)
/// connecting an out-of-process `unkernel` `kwnet` `NetDevice` to an in-process
/// [`NetBackend`] (`SmoltcpBackend`).
///
/// Each Ethernet frame is framed as `[u32 big-endian length][raw L2 frame]`,
/// stripping `SmoltcpBackend`'s 12-byte `virtio_net_hdr_v1` on RX and passing
/// `hdr_len = 0` on TX.
#[cfg(feature = "net")]
pub struct NetFrameStreamBridge {
    task: JoinHandle<()>,
}

/// Bidirectional Unix-stream bridge connecting an out-of-process `unkernel`
/// worker's `AF_VSOCK` `SOCK_DGRAM` bindings to host `AF_UNIX` `SOCK_DGRAM`
/// service sockets.
///
/// Each datagram is framed as
/// `[u32 BE host_port][u32 BE guest_port][u32 BE payload_len][payload]`.
/// Each distinct `(host_port, guest_port)` peer receives its own bound
/// `UnixDatagram` socket inside a short `/tmp/msb-uk-dgram-*` directory so
/// host services can reply cleanly on macOS's 104-byte `sockaddr_un` limit.
#[cfg(unix)]
pub struct VsockDgramStreamBridge {
    task: JoinHandle<()>,
    _peer_dir: tempfile::TempDir,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl WorkerHold {
    pub(crate) fn finish(mut self, commit: bool) -> Result<(), String> {
        let decision = if commit { "commit" } else { "abort" };
        writeln!(self.stream.get_mut(), "{decision}")
            .map_err(|e| format!("release worker hold: {e}"))?;
        UnkernelBackend::read_worker_reply(&mut self.stream).map_err(|e| e.to_string())?;
        Ok(())
    }
}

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
            let (path, format, layers) = if disk.layers.is_empty() {
                (
                    disk.host.clone(),
                    disk_format_str(disk.format).to_owned(),
                    Vec::new(),
                )
            } else {
                translate_layer_chain(&disk.layers)?
            };
            disks.push(UnkernelDiskSpec {
                guest_name: guest_name.clone(),
                path,
                format,
                readonly: disk.readonly,
                layers,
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
                restore.external_mount_policy
                    == microsandbox_types::ExternalMountRestorePolicy::Relaxed
            });
        let mut seen_share_tags = std::collections::HashSet::new();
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

        let restore_snapshot = match endpoints.restore_snapshot.clone() {
            Some(path) => Some(path),
            None => Self::resolve_restore_snapshot(config)?,
        };

        let boot_cpus = config.vm.vcpus;
        let max_cpus = config.vm.max_cpus.max(boot_cpus);
        let boot_memory_mib = config.vm.memory_mib;
        let max_memory_mib = config.vm.max_memory_mib.max(boot_memory_mib);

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
            cpus: boot_cpus,
            max_cpus: Some(max_cpus),
            memory_mib: boot_memory_mib,
            max_memory_mib: Some(max_memory_mib),
            disks,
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
            kernel_log: endpoints.kernel_log.clone(),
            dgram_bridge_sock: endpoints.dgram_bridge_sock.clone(),
            fs_state_limit_bytes: Some(config.vm.fs_state_limit() as u64),
        };

        Ok(UnkernelLaunchPlan { spec, bootstrap })
    }

    /// Resolve a static `aarch64` `agentd` binary for `unkernel`, verifying its ELF machine header.
    ///
    /// Search order:
    /// 1. `MSB_AGENTD_BIN` explicit override
    /// 2. Embedded `agentd` when compiled for an `aarch64` host
    /// 3. `agentd-aarch64` sibling next to the resolved worker (`MSB_UNKERNEL_BIN` / `MSB_UNKERNEL_RUNNER`)
    /// 4. `<msb-exe-dir>/unkernel/agentd-aarch64` and `$MSB_HOME/unkernel/agentd-aarch64`
    /// 5. Repo development fallback (`build/agentd` if `aarch64`)
    pub fn resolve_agentd_bin(staging_dir: &Path) -> RuntimeResult<PathBuf> {
        if let Ok(explicit) = env::var(ENV_UNKERNEL_AGENTD)
            && !explicit.trim().is_empty()
        {
            let path = PathBuf::from(explicit);
            verify_aarch64_elf(&path)?;
            return Ok(path);
        }

        if let Some(payload) = microsandbox_filesystem::agentd::embedded_agentd_payload() {
            let embedded = payload.as_bytes();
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
        }

        let mut candidates = Vec::new();
        for env_key in [ENV_UNKERNEL_BIN, ENV_UNKERNEL_RUNNER] {
            if let Ok(val) = env::var(env_key)
                && !val.trim().is_empty()
                && let Some(parent) = PathBuf::from(val).parent()
            {
                candidates.push(parent.join("agentd-aarch64"));
            }
        }
        if let Ok(exe) = env::current_exe()
            && let Some(exe_dir) = exe.parent()
        {
            candidates.push(exe_dir.join("unkernel").join("agentd-aarch64"));
        }
        if let Ok(home) = env::var("MSB_HOME")
            && !home.trim().is_empty()
        {
            candidates.push(PathBuf::from(home).join("unkernel").join("agentd-aarch64"));
        }
        if let Some(user_home) = env::var_os("HOME").or_else(|| env::var_os("USERPROFILE")) {
            candidates.push(
                PathBuf::from(user_home)
                    .join(".microsandbox")
                    .join("unkernel")
                    .join("agentd-aarch64"),
            );
        }
        candidates.push(PathBuf::from("build/agentd"));

        for candidate in candidates {
            if candidate.is_file() && verify_aarch64_elf(&candidate).is_ok() {
                return Ok(candidate);
            }
        }

        Err(RuntimeError::Custom(format!(
            "unkernel requires a static aarch64 Linux agentd binary; install the unkernel runtime (`msb self runtime install unkernel` or `install.sh --runtime unkernel`) or set {ENV_UNKERNEL_AGENTD} to its path"
        )))
    }

    /// Resolve an `unkernel` memory snapshot path from `config.vm.checkpoint_restore`
    /// or `MSB_UNKERNEL_RESTORE`.
    ///
    /// Rejects `libkrun` checkpoints explicitly so incompatible memory/device
    /// formats fail fast before starting the worker.
    pub fn resolve_restore_snapshot(config: &Config) -> RuntimeResult<Option<PathBuf>> {
        Ok(Self::resolve_restore(config)?.map(|restore| restore.memory))
    }

    /// Resolve memory and its freeze owner together from the same execution state.
    pub(crate) fn resolve_restore(config: &Config) -> RuntimeResult<Option<UnkernelRestore>> {
        if let Some(restore) = &config.vm.checkpoint_restore {
            return resolve_unkernel_checkpoint_dir(&restore.closure).map(Some);
        }
        if let Ok(raw) = env::var(ENV_UNKERNEL_RESTORE)
            && !raw.trim().is_empty()
        {
            let path = PathBuf::from(raw.trim());
            if path.is_dir() {
                return resolve_unkernel_checkpoint_dir(&path).map(Some);
            }
            if path.is_file() {
                return Ok(Some(UnkernelRestore {
                    memory: path,
                    frozen_attempt: None,
                    requires_p9_restore: true,
                    live_cpus: None,
                    live_memory_mib: None,
                    actual_cpus: None,
                    actual_memory_mib: None,
                }));
            }
            return Err(RuntimeError::Custom(format!(
                "{ENV_UNKERNEL_RESTORE} does not point to an existing snapshot or checkpoint directory: {}",
                path.display()
            )));
        }
        Ok(None)
    }

    /// Send one newline-delimited JSON control request to the running `unkernel`
    /// worker over `worker-control.sock` (or Windows named pipe) and decode its response.
    pub fn send_worker_control_request(
        worker_control_sock: &Path,
        request: &serde_json::Value,
    ) -> RuntimeResult<serde_json::Value> {
        Ok(Self::worker_request(worker_control_sock, request)?.reply)
    }

    pub(crate) fn hold_worker(
        path: &Path,
        request: &serde_json::Value,
    ) -> Result<WorkerHold, String> {
        let hold = Self::worker_request(path, request).map_err(|e| e.to_string())?;
        if hold.reply["held"] != true {
            return Err("unkernel worker did not confirm hold; upgrade the worker".into());
        }
        Ok(hold)
    }

    fn worker_request(path: &Path, request: &serde_json::Value) -> RuntimeResult<WorkerHold> {
        #[cfg(unix)]
        let mut stream = {
            let stream = WorkerStream::connect(path).map_err(|e| {
                RuntimeError::Custom(format!("connect unkernel worker {}: {e}", path.display()))
            })?;
            stream.set_read_timeout(Some(std::time::Duration::from_secs(60)))?;
            stream.set_write_timeout(Some(std::time::Duration::from_secs(10)))?;
            stream
        };
        #[cfg(windows)]
        let mut stream = fs::OpenOptions::new().read(true).write(true).open(path)?;
        writeln!(stream, "{request}")
            .map_err(|e| RuntimeError::Custom(format!("write unkernel worker request: {e}")))?;
        stream.flush()?;
        let mut stream = BufReader::new(stream);
        // On a timeout the stream drops here. EOF cancels a pending snapshot
        // commit and releases a hold even if its acknowledgement arrived late.
        let reply = Self::read_worker_reply(&mut stream)?;
        Ok(WorkerHold { stream, reply })
    }

    fn read_worker_reply_raw(
        stream: &mut BufReader<WorkerStream>,
    ) -> RuntimeResult<serde_json::Value> {
        let mut response_line = String::new();
        stream
            .read_line(&mut response_line)
            .map_err(|error| match error.kind() {
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => {
                    RuntimeError::Custom("timed out waiting for unkernel worker response".into())
                }
                _ => RuntimeError::Custom(format!("read unkernel worker response: {error}")),
            })?;
        serde_json::from_str(response_line.trim())
            .map_err(|err| RuntimeError::Custom(format!("decode unkernel worker response: {err}")))
    }

    fn read_worker_reply(stream: &mut BufReader<WorkerStream>) -> RuntimeResult<serde_json::Value> {
        let value = Self::read_worker_reply_raw(stream)?;
        if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
            let reason = value
                .get("error")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unknown worker control failure");
            return Err(RuntimeError::Custom(format!(
                "unkernel worker control op failed: {reason}"
            )));
        }
        Ok(value)
    }

    fn send_worker_control_raw(
        path: &Path,
        request: &serde_json::Value,
    ) -> RuntimeResult<serde_json::Value> {
        #[cfg(unix)]
        let mut stream = {
            let stream = WorkerStream::connect(path).map_err(|e| {
                RuntimeError::Custom(format!("connect unkernel worker {}: {e}", path.display()))
            })?;
            stream.set_read_timeout(Some(std::time::Duration::from_secs(60)))?;
            stream.set_write_timeout(Some(std::time::Duration::from_secs(10)))?;
            stream
        };
        #[cfg(windows)]
        let mut stream = fs::OpenOptions::new().read(true).write(true).open(path)?;
        writeln!(stream, "{request}")
            .map_err(|e| RuntimeError::Custom(format!("write unkernel worker request: {e}")))?;
        stream.flush()?;
        let mut stream = BufReader::new(stream);
        Self::read_worker_reply_raw(&mut stream)
    }

    /// Freeze the guest over `shared`, capture an encoded memory snapshot atomically
    /// at `output_path` over `worker_control_sock`, and thaw the guest unless `stop`
    /// stopped the worker.
    ///
    /// Callers restoring a snapshot captured by this method must thaw the reconnected
    /// relay with [`crate::relay::AgentRelay::thaw_reconnected_workload`] using the
    /// same `attempt_id`.
    pub async fn request_worker_snapshot(
        worker_control_sock: &Path,
        shared: &ConsoleSharedState,
        attempt_id: &str,
        external_mount_tags: &[String],
        output_path: &Path,
        stop: bool,
    ) -> RuntimeResult<u64> {
        validate_snapshot_attempt_id(attempt_id)?;

        let workload = &shared.workload_control;
        let (_capture_guard, gate) = workload
            .lock_exclusive_gate()
            .await
            .map_err(RuntimeError::Custom)?;

        // Dropping an un-armed gate before any WorkloadFreeze is enqueued must
        // release the input gate without permanently fencing the transport.
        struct PreFreezeGate(Option<InputGate>);
        impl Drop for PreFreezeGate {
            fn drop(&mut self) {
                if let Some(gate) = self.0.take() {
                    gate.release();
                }
            }
        }

        let mut pre_freeze = PreFreezeGate(Some(gate));
        let timeout = std::time::Duration::from_secs(30);

        let rx = {
            let host_input = tokio::time::timeout(timeout, workload.parked_position())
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
            let reply = tokio::time::timeout(timeout, rx)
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
                .and_then(|evidence| evidence.active_host_shares);
            if frozen.attempt_id != attempt_id {
                return Err("guest acknowledged a different freeze attempt".into());
            }
            workload.update_credit(frozen.input_credit)?;
            tokio::time::timeout(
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
            let reply = tokio::time::timeout(timeout, workload.request(message, attempt_id))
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

        let guest_p9_resume = workload.guest_supports_p9_resume();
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
            if guest_p9_resume && active_host_shares.is_none() {
                return Err(
                    "cannot capture memory without guest 9P active-reference evidence; \
                     retry or restart the sandbox"
                        .into(),
                );
            }
            if !external_mount_tags.is_empty() {
                if !synced {
                    if guest_p9_resume || active_host_shares.is_some() {
                        return Err(
                            "cannot capture memory: guest failed to sync mounted 9P filesystem(s)"
                                .into(),
                        );
                    }
                    return Err(
                        "cannot capture memory without guest acknowledgement of 9P mount sync. \
                         Upgrade agentd if needed and restart the sandbox before capture"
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
            }

            let legacy_agent = !guest_p9_resume && active_host_shares.is_none();
            let sock = worker_control_sock.to_path_buf();
            let request = serde_json::json!({
                "op": "snapshot",
                "path": output_path,
                "stop": stop,
                "active_host_shares": active_host_shares,
                "legacy_agent": legacy_agent,
            });
            tokio::task::spawn_blocking(move || {
                Self::request_worker_flush_disks(&sock)?;
                let value = Self::send_worker_control_request(&sock, &request)?;
                Ok::<u64, RuntimeError>(
                    value
                        .get("bytes")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(0),
                )
            })
            .await
            .map_err(|err| format!("join unkernel snapshot task: {err}"))?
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

    /// Ask a running `unkernel` worker to flush all attached block devices to
    /// durable host storage.
    pub fn request_worker_flush_disks(worker_control_sock: &Path) -> RuntimeResult<()> {
        let _ = Self::request_worker_flush_disks_with_state(worker_control_sock)?;
        Ok(())
    }

    /// Flush all attached worker block devices and return both the live attached
    /// byte capacity of each open device handle (`guest_name -> bytes`) and the
    /// worker's observed effective CPU/memory capacity.
    pub(crate) fn request_worker_flush_disks_with_state(
        worker_control_sock: &Path,
    ) -> RuntimeResult<(BTreeMap<String, u64>, WorkerCapacityState)> {
        let request = serde_json::json!({ "op": "flush_disks" });
        let value = Self::send_worker_control_request(worker_control_sock, &request)?;
        let mut sizes = BTreeMap::new();
        if let Some(map) = value.get("sizes").and_then(serde_json::Value::as_object) {
            for (guest_name, size) in map {
                if let Some(bytes) = size.as_u64() {
                    sizes.insert(guest_name.clone(), bytes);
                }
            }
        }
        let state = WorkerCapacityState {
            cpus: value
                .get("cpus")
                .and_then(serde_json::Value::as_u64)
                .and_then(|v| u32::try_from(v).ok()),
            memory_mib: value.get("memory_mib").and_then(serde_json::Value::as_u64),
        };
        Ok((sizes, state))
    }

    /// Query the running `unkernel` worker's current effective online vCPUs and
    /// effective guest memory in MiB (best-effort on older workers).
    pub(crate) fn request_worker_state(
        worker_control_sock: &Path,
    ) -> RuntimeResult<WorkerCapacityState> {
        let request = serde_json::json!({ "op": "state" });
        let value = Self::send_worker_control_request(worker_control_sock, &request)?;
        Ok(WorkerCapacityState {
            cpus: value
                .get("cpus")
                .and_then(serde_json::Value::as_u64)
                .and_then(|v| u32::try_from(v).ok()),
            memory_mib: value.get("memory_mib").and_then(serde_json::Value::as_u64),
        })
    }

    /// Ask a running `unkernel` worker to atomically swap one attached block
    /// device (`guest_name`, e.g. `"wda"` or `"wdb"`) onto `spec`.
    pub fn request_worker_rebind_disk(
        worker_control_sock: &Path,
        guest_name: &str,
        spec: &UnkernelDiskSpec,
    ) -> RuntimeResult<u64> {
        let request = serde_json::json!({
            "op": "rebind_disk",
            "guest_name": guest_name,
            "spec": spec,
        });
        let value = Self::send_worker_control_request(worker_control_sock, &request)?;
        Ok(value
            .get("size")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0))
    }

    /// Ask a running `unkernel` worker to live-resize the guest's online vCPU
    /// count (`1..=max_cpus`) via Linux CPU hotplug without restarting.
    pub fn request_worker_set_cpus(worker_control_sock: &Path, cpus: u32) -> RuntimeResult<u32> {
        Self::request_worker_set_cpus_checked(worker_control_sock, cpus)
            .map_err(|(err, _)| RuntimeError::Custom(err))
    }

    pub(crate) fn request_worker_set_cpus_checked(
        worker_control_sock: &Path,
        cpus: u32,
    ) -> Result<u32, (String, Option<u32>)> {
        let request = serde_json::json!({
            "op": "set_cpus",
            "cpus": cpus,
        });
        let value = Self::send_worker_control_raw(worker_control_sock, &request)
            .map_err(|err| (err.to_string(), None))?;
        let actual = value
            .get("cpus")
            .and_then(serde_json::Value::as_u64)
            .and_then(|v| u32::try_from(v).ok());
        if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
            let reason = value
                .get("error")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unknown worker control failure");
            return Err((
                format!("unkernel worker control op failed: {reason}"),
                actual,
            ));
        }
        Ok(actual.unwrap_or(cpus))
    }

    /// Ask a running `unkernel` worker to live-resize the guest's effective RAM
    /// (`1..=max_memory_mib` MiB) via `kwballoon` without restarting.
    pub fn request_worker_set_memory(
        worker_control_sock: &Path,
        memory_mib: u64,
    ) -> RuntimeResult<u64> {
        Self::request_worker_set_memory_checked(worker_control_sock, memory_mib)
            .map_err(|(err, _)| RuntimeError::Custom(err))
    }

    pub(crate) fn request_worker_set_memory_checked(
        worker_control_sock: &Path,
        memory_mib: u64,
    ) -> Result<u64, (String, Option<u64>)> {
        let request = serde_json::json!({
            "op": "set_memory",
            "memory_mib": memory_mib,
        });
        let value = Self::send_worker_control_raw(worker_control_sock, &request)
            .map_err(|err| (err.to_string(), None))?;
        let actual = value.get("memory_mib").and_then(serde_json::Value::as_u64);
        if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
            let reason = value
                .get("error")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unknown worker control failure");
            return Err((
                format!("unkernel worker control op failed: {reason}"),
                actual,
            ));
        }
        Ok(actual.unwrap_or(memory_mib))
    }

    /// Ask a running `unkernel` worker to stop cleanly over `worker_control_sock`.
    pub fn request_worker_stop(worker_control_sock: &Path) -> RuntimeResult<()> {
        let request = serde_json::json!({ "op": "stop" });
        let _ = Self::send_worker_control_request(worker_control_sock, &request)?;
        Ok(())
    }

    /// Resolve the host worker launcher according to operator preference:
    ///
    /// 1. `MSB_UNKERNEL_BIN` (standalone bundled executable)
    /// 2. `MSB_UNKERNEL_RUNNER` (explicit Node.js `runner.mjs` script)
    /// 3. Bundled alongside the current `msb` executable (`unkernel-worker` or `unkernel/runner.mjs`)
    /// 4. Installed under `msb_home` (`unkernel/unkernel-worker` or `unkernel/runner.mjs`)
    /// 5. Repo development fallback (`scripts/smoke/unkernel/runner.mjs`)
    pub fn resolve_worker_launcher(
        msb_home: Option<&Path>,
    ) -> RuntimeResult<UnkernelWorkerLauncher> {
        let node = resolved_node_executable();

        if let Ok(explicit_bin) = env::var(ENV_UNKERNEL_BIN)
            && !explicit_bin.trim().is_empty()
        {
            let path = PathBuf::from(explicit_bin);
            if path.is_file() {
                return Ok(UnkernelWorkerLauncher::StandaloneBinary(path));
            }
            return Err(RuntimeError::Custom(format!(
                "{ENV_UNKERNEL_BIN} does not point to an existing file: {}",
                path.display()
            )));
        }

        if let Ok(explicit_runner) = env::var(ENV_UNKERNEL_RUNNER)
            && !explicit_runner.trim().is_empty()
        {
            let path = PathBuf::from(explicit_runner);
            if path.is_file() {
                return Ok(UnkernelWorkerLauncher::NodeScript { node, script: path });
            }
            return Err(RuntimeError::Custom(format!(
                "{ENV_UNKERNEL_RUNNER} does not point to an existing file: {}",
                path.display()
            )));
        }

        let worker_bin_name = if cfg!(windows) {
            "unkernel-worker.exe"
        } else {
            "unkernel-worker"
        };

        if let Ok(exe) = env::current_exe()
            && let Some(exe_dir) = exe.parent()
        {
            let adjacent_bin = exe_dir.join(worker_bin_name);
            if adjacent_bin.is_file() {
                return Ok(UnkernelWorkerLauncher::StandaloneBinary(adjacent_bin));
            }
            let adjacent_script = exe_dir.join("unkernel").join("runner.mjs");
            if adjacent_script.is_file() {
                return Ok(UnkernelWorkerLauncher::NodeScript {
                    node,
                    script: adjacent_script,
                });
            }
        }

        if let Some(home) = msb_home {
            let home_bin = home.join("unkernel").join(worker_bin_name);
            if home_bin.is_file() {
                return Ok(UnkernelWorkerLauncher::StandaloneBinary(home_bin));
            }
            let home_script = home.join("unkernel").join("runner.mjs");
            if home_script.is_file() {
                return Ok(UnkernelWorkerLauncher::NodeScript {
                    node,
                    script: home_script,
                });
            }
        }

        let dev_fallback = PathBuf::from("scripts/smoke/unkernel/runner.mjs");
        if dev_fallback.is_file() {
            return Ok(UnkernelWorkerLauncher::NodeScript {
                node,
                script: dev_fallback,
            });
        }

        Err(RuntimeError::Custom(format!(
            "unkernel backend: worker not found; run 'just install-unkernel', set {ENV_UNKERNEL_BIN} or {ENV_UNKERNEL_RUNNER}, or run 'msb doctor' to inspect runtime availability"
        )))
    }

    /// Resolve the `unkernel` Node runner script (`runner.mjs`) path.
    pub fn resolve_runner_script() -> RuntimeResult<PathBuf> {
        match Self::resolve_worker_launcher(None)? {
            UnkernelWorkerLauncher::NodeScript { script, .. } => Ok(script),
            UnkernelWorkerLauncher::StandaloneBinary(bin) => Ok(bin),
        }
    }

    /// Spawn the `unkernel` Node host worker for `spec_path` and return its child handle.
    pub fn spawn_worker(runner_script: &Path, spec_path: &Path) -> RuntimeResult<Child> {
        UnkernelWorkerLauncher::NodeScript {
            node: resolved_node_executable(),
            script: runner_script.to_path_buf(),
        }
        .spawn(spec_path)
    }

    /// Spawn the `unkernel` Node host worker for `spec_path` and wait for it to exit.
    pub fn run_worker(runner_script: &Path, spec_path: &Path) -> RuntimeResult<ExitStatus> {
        let mut child = Self::spawn_worker(runner_script, spec_path)?;
        child.wait().map_err(|err| {
            RuntimeError::Custom(format!(
                "failed waiting for unkernel worker ({}): {err}",
                runner_script.display()
            ))
        })
    }
}

impl UnkernelWorkerLauncher {
    fn command(&self) -> Command {
        match self {
            Self::StandaloneBinary(bin) => Command::new(bin),
            Self::NodeScript { node, script } => {
                let mut command = Command::new(node);
                command.arg(script);
                command
            }
        }
    }

    /// Probe without handing the worker a launch spec. An old worker can boot
    /// the checkpoint and report ready even after resetting every 9P stream.
    pub(crate) fn require_p9_restore(&self) -> RuntimeResult<()> {
        let output = self
            .command()
            .arg("--capabilities")
            .stderr(Stdio::null())
            .output()
            .map_err(|err| RuntimeError::Custom(format!("probe unkernel worker: {err}")))?;
        let capabilities = serde_json::from_slice::<serde_json::Value>(&output.stdout).ok();
        if !output.status.success()
            || capabilities
                .as_ref()
                .and_then(|value| value.get("p9_state_restore"))
                != Some(&serde_json::Value::Bool(true))
        {
            return Err(RuntimeError::Custom(
                "incompatible unkernel worker: upgrade the worker to restore saved 9P state".into(),
            ));
        }
        Ok(())
    }

    /// Spawn the resolved worker process for `spec_path`.
    pub fn spawn(&self, spec_path: &Path) -> RuntimeResult<Child> {
        let mut command = self.command();
        command.arg(spec_path).stdin(Stdio::null());
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::process::CommandExt;

            let parent_pid = unsafe { libc::getpid() };
            // SAFETY: only async-signal-safe syscalls are invoked in `pre_exec`.
            unsafe {
                command.pre_exec(move || {
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if libc::getppid() != parent_pid {
                        libc::_exit(1);
                    }
                    Ok(())
                });
            }
        }
        command.spawn().map_err(|err| {
            RuntimeError::Custom(format!(
                "failed to launch unkernel worker ({}): {err}",
                self.display()
            ))
        })
    }

    /// Human-readable description for diagnostics.
    pub fn display(&self) -> String {
        match self {
            Self::StandaloneBinary(bin) => bin.display().to_string(),
            Self::NodeScript { node, script } => format!("{node} {}", script.display()),
        }
    }
}

#[cfg(all(unix, feature = "net"))]
impl NetFrameStreamBridge {
    /// Spawn the framed L2 Ethernet bridge on `listener`, forwarding packets to
    /// and from `backend` until the peer disconnects or this handle is dropped.
    pub fn spawn(
        listener: UnixListener,
        backend: Box<dyn NetBackend + Send>,
    ) -> RuntimeResult<Self> {
        let dup_fd = dup_cloexec(backend.raw_socket_fd())?;
        // SAFETY: `OwnedFd` keeps the duplicated descriptor open and valid until `AsyncFd` drops it.
        let rx_wake = unsafe { AsyncFd::register_with_interest(dup_fd, Interest::READABLE) }
            .map_err(|err| RuntimeError::Custom(format!("register unkernel net wake fd: {err}")))?;
        let backend = Arc::new(Mutex::new(backend));

        let task = tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let (mut sock_rx, mut sock_tx) = stream.into_split();

            let tx_backend = Arc::clone(&backend);
            let tx_task = tokio::spawn(async move {
                let mut len_buf = [0u8; 4];
                let mut frame = Vec::new();
                loop {
                    if sock_rx.read_exact(&mut len_buf).await.is_err() {
                        break;
                    }
                    let frame_len = u32::from_be_bytes(len_buf) as usize;
                    if frame_len == 0 || frame_len > MAX_ETHERNET_FRAME_BYTES {
                        tracing::debug!(frame_len, "dropping invalid unkernel TX frame length");
                        break;
                    }
                    frame.resize(frame_len, 0);
                    if sock_rx.read_exact(&mut frame).await.is_err() {
                        break;
                    }
                    if let Ok(mut guard) = tx_backend.lock() {
                        complete_kwnet_tx_checksum(&mut frame);
                        let _ = guard.write_frame(0, &mut frame);
                    }
                }
            });

            let mut scratch = vec![0u8; VIRTIO_NET_HDR_LEN + MAX_ETHERNET_FRAME_BYTES];
            let mut batch = Vec::new();
            'rx: loop {
                drain_backend_rx(&backend, &mut scratch, &mut batch);
                for eth in batch.drain(..) {
                    let len = (eth.len() as u32).to_be_bytes();
                    if sock_tx.write_all(&len).await.is_err()
                        || sock_tx.write_all(&eth).await.is_err()
                    {
                        break 'rx;
                    }
                }

                match rx_wake.readable().await {
                    Ok(mut guard) => {
                        // Clear readiness before draining so any frame pushed after
                        // `read_frame()` drains `rx_wake` triggers a fresh wakeup.
                        guard.clear_ready();
                    }
                    Err(_) => break 'rx,
                }
            }

            tx_task.abort();
        });

        Ok(Self { task })
    }
}

#[cfg(all(windows, feature = "net"))]
impl NetFrameStreamBridge {
    /// Spawn the framed L2 Ethernet bridge on a Windows byte-mode named pipe,
    /// forwarding packets to and from `backend` until the peer disconnects or
    /// this handle is dropped.
    pub fn spawn_named_pipe(
        pipe_name: &Path,
        backend: Box<dyn NetBackend + Send>,
    ) -> RuntimeResult<Self> {
        use tokio::net::windows::named_pipe::{PipeMode, ServerOptions};

        let server = ServerOptions::new()
            .first_pipe_instance(true)
            .pipe_mode(PipeMode::Byte)
            .create(pipe_name)
            .map_err(|err| {
                RuntimeError::Custom(format!(
                    "create unkernel network pipe {}: {err}",
                    pipe_name.display()
                ))
            })?;
        let backend = Arc::new(Mutex::new(backend));

        let task = tokio::spawn(async move {
            if server.connect().await.is_err() {
                return;
            }
            let (mut pipe_rx, mut pipe_tx) = tokio::io::split(server);

            let tx_backend = Arc::clone(&backend);
            let tx_task = tokio::spawn(async move {
                let mut len_buf = [0u8; 4];
                let mut frame = Vec::new();
                loop {
                    if pipe_rx.read_exact(&mut len_buf).await.is_err() {
                        break;
                    }
                    let frame_len = u32::from_be_bytes(len_buf) as usize;
                    if frame_len == 0 || frame_len > MAX_ETHERNET_FRAME_BYTES {
                        tracing::debug!(frame_len, "dropping invalid unkernel TX frame length");
                        break;
                    }
                    frame.resize(frame_len, 0);
                    if pipe_rx.read_exact(&mut frame).await.is_err() {
                        break;
                    }
                    if let Ok(mut guard) = tx_backend.lock() {
                        complete_kwnet_tx_checksum(&mut frame);
                        let _ = guard.write_frame(0, &mut frame);
                    }
                }
            });

            let mut scratch = vec![0u8; VIRTIO_NET_HDR_LEN + MAX_ETHERNET_FRAME_BYTES];
            let mut batch = Vec::new();
            'rx: loop {
                drain_backend_rx(&backend, &mut scratch, &mut batch);
                if batch.is_empty() {
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                    continue;
                }
                for eth in batch.drain(..) {
                    let len = (eth.len() as u32).to_be_bytes();
                    if pipe_tx.write_all(&len).await.is_err()
                        || pipe_tx.write_all(&eth).await.is_err()
                    {
                        break 'rx;
                    }
                }
            }

            tx_task.abort();
        });

        Ok(Self { task })
    }
}

#[cfg(feature = "net")]
impl Drop for NetFrameStreamBridge {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(unix)]
impl VsockDgramStreamBridge {
    /// Spawn the framed `AF_VSOCK` `SOCK_DGRAM` host bridge on `listener`.
    pub fn spawn(listener: UnixListener, routes: HashMap<u32, PathBuf>) -> RuntimeResult<Self> {
        let peer_dir = tempfile::Builder::new()
            .prefix("msb-uk-dgram-")
            .tempdir_in("/tmp")
            .map_err(|err| {
                RuntimeError::Custom(format!("create unkernel vsock dgram peer directory: {err}"))
            })?;
        let peer_dir_path = peer_dir.path().to_path_buf();

        let task = tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let (mut sock_rx, mut sock_tx) = stream.into_split();
            let (reply_tx, mut reply_rx) = mpsc::channel::<(u32, u32, Vec<u8>)>(256);

            let writer_task = tokio::spawn(async move {
                let mut hdr = [0u8; 12];
                while let Some((host_port, guest_port, payload)) = reply_rx.recv().await {
                    hdr[0..4].copy_from_slice(&host_port.to_be_bytes());
                    hdr[4..8].copy_from_slice(&guest_port.to_be_bytes());
                    hdr[8..12].copy_from_slice(&(payload.len() as u32).to_be_bytes());
                    if sock_tx.write_all(&hdr).await.is_err()
                        || sock_tx.write_all(&payload).await.is_err()
                    {
                        break;
                    }
                }
            });

            let mut peers: HashMap<(u32, u32), (Arc<UnixDatagram>, JoinHandle<()>)> =
                HashMap::new();
            let mut next_peer_id: u64 = 1;
            let mut hdr = [0u8; 12];
            let mut payload = Vec::new();

            loop {
                if sock_rx.read_exact(&mut hdr).await.is_err() {
                    break;
                }
                let host_port = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
                let guest_port = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
                let len = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
                if len > MAX_DGRAM_FRAME_BYTES {
                    tracing::debug!(len, "dropping oversized unkernel vsock dgram frame");
                    break;
                }
                payload.resize(len, 0);
                if len > 0 && sock_rx.read_exact(&mut payload).await.is_err() {
                    break;
                }

                let Some(host_socket) = routes.get(&host_port) else {
                    continue;
                };

                let key = (host_port, guest_port);
                if !peers.contains_key(&key) {
                    if peers.len() >= MAX_DGRAM_ACTIVE_PEERS {
                        tracing::debug!(
                            host_port,
                            guest_port,
                            "dropping unkernel vsock dgram peer beyond active limit"
                        );
                        continue;
                    }
                    let bound_path = peer_dir_path.join(format!("{next_peer_id:x}.sock"));
                    next_peer_id += 1;
                    let std_sock = match StdUnixDatagram::bind(&bound_path) {
                        Ok(s) => s,
                        Err(err) => {
                            tracing::debug!(
                                path = %bound_path.display(),
                                %err,
                                "failed to bind unkernel vsock dgram peer socket"
                            );
                            continue;
                        }
                    };
                    if let Err(err) = std_sock
                        .set_nonblocking(true)
                        .and_then(|()| std_sock.connect(host_socket))
                    {
                        let _ = fs::remove_file(&bound_path);
                        tracing::debug!(
                            host_socket = %host_socket.display(),
                            %err,
                            "failed to connect unkernel vsock dgram peer socket"
                        );
                        continue;
                    }
                    let Ok(tokio_sock) = UnixDatagram::from_std(std_sock) else {
                        let _ = fs::remove_file(&bound_path);
                        continue;
                    };
                    let sock_arc = Arc::new(tokio_sock);
                    let rx_sock = Arc::clone(&sock_arc);
                    let rx_reply_tx = reply_tx.clone();
                    let rx_task = tokio::spawn(async move {
                        let mut buf = vec![0u8; MAX_DGRAM_FRAME_BYTES];
                        while let Ok(n) = rx_sock.recv(&mut buf).await {
                            if rx_reply_tx
                                .send((host_port, guest_port, buf[..n].to_vec()))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    });
                    peers.insert(key, (sock_arc, rx_task));
                }

                if let Some((sock_arc, _)) = peers.get(&key) {
                    let _ = sock_arc.send(&payload).await;
                }
            }

            for (_, (_, rx_task)) in peers.drain() {
                rx_task.abort();
            }
            writer_task.abort();
        });

        Ok(Self {
            task,
            _peer_dir: peer_dir,
        })
    }
}

#[cfg(unix)]
impl Drop for VsockDgramStreamBridge {
    fn drop(&mut self) {
        self.task.abort();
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
                "wasm runtime does not support nested virtualization (use --runtime vm)".into(),
            ));
        }

        if let Some(restore) = &vm.checkpoint_restore {
            resolve_unkernel_checkpoint_dir(&restore.closure)?;
        }

        let effective_max_cpus = vm.max_cpus.max(vm.vcpus);
        if vm.vcpus == 0 || effective_max_cpus > UNKERNEL_MAX_CPUS {
            return Err(RuntimeError::Custom(format!(
                "unkernel backend supports 1..={UNKERNEL_MAX_CPUS} vCPUs, got vcpus={} max_cpus={}",
                vm.vcpus, vm.max_cpus
            )));
        }

        if vm.memory_mib == 0 {
            return Err(RuntimeError::Custom(
                "unkernel backend requires memory_mib > 0".into(),
            ));
        }

        if vm.thp != TransparentHugePagePolicy::default() {
            return Err(RuntimeError::Custom(format!(
                "wasm runtime does not support transparent huge-page policy {:?} (use --runtime vm or omit --thp)",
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
                    "unkernel bind rootfs {} is unavailable: {err}",
                    rootfs_path.display()
                ))
            })?;
            if !vm.rootfs_follow_root_symlinks && meta.file_type().is_symlink() {
                return Err(RuntimeError::Custom(format!(
                    "unkernel bind rootfs {} must not be a symlink",
                    rootfs_path.display()
                )));
            }
            if !meta.is_dir() {
                return Err(RuntimeError::Custom(format!(
                    "unkernel bind rootfs {} is not a directory",
                    rootfs_path.display()
                )));
            }
        }

        if let Some(spec) = &vm.rootfs_disk_spec
            && spec.layers.is_empty()
        {
            return Err(RuntimeError::Custom(
                "unkernel root disk chain must contain at least one layer".into(),
            ));
        }

        if let Some(spec) = &vm.rootfs_upper_spec
            && spec.layers.is_empty()
        {
            return Err(RuntimeError::Custom(
                "unkernel upper disk chain must contain at least one layer".into(),
            ));
        }

        if !vm.backends.is_empty() {
            return Err(RuntimeError::Custom(
                "unkernel backend does not support custom in-process virtiofs backends".into(),
            ));
        }

        #[cfg(not(unix))]
        for route in &vm.vsock {
            if route.socket_type != VsockSocketType::Stream {
                return Err(RuntimeError::Custom(format!(
                    "unkernel backend only supports AF_VSOCK stream routes on this platform (port {} requested {:?})",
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

const fn default_stream_socket_type() -> VsockSocketType {
    VsockSocketType::Stream
}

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

const fn is_stream_socket_type(ty: &VsockSocketType) -> bool {
    matches!(ty, VsockSocketType::Stream)
}

#[cfg(all(unix, feature = "net"))]
fn dup_cloexec(raw_fd: RawFd) -> RuntimeResult<OwnedFd> {
    // SAFETY: Standard POSIX `fcntl(F_DUPFD_CLOEXEC)` on an open wake-pipe fd.
    let duped = unsafe { libc::fcntl(raw_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if duped < 0 {
        return Err(RuntimeError::Custom(format!(
            "dup unkernel net wake fd: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: `duped` is a newly created file descriptor owned exclusively here.
    Ok(unsafe { OwnedFd::from_raw_fd(duped) })
}

#[cfg(feature = "net")]
fn drain_backend_rx(
    backend: &Mutex<Box<dyn NetBackend + Send>>,
    scratch: &mut [u8],
    out: &mut Vec<Vec<u8>>,
) {
    let Ok(mut guard) = backend.lock() else {
        return;
    };
    loop {
        match guard.read_frame(scratch) {
            Ok(n) if n > VIRTIO_NET_HDR_LEN => {
                out.push(scratch[VIRTIO_NET_HDR_LEN..n].to_vec());
            }
            Ok(_) => {}
            Err(ReadError::NothingRead) => break,
            Err(_) => break,
        }
    }
}

/// Complete Linux `CHECKSUM_PARTIAL` L4 checksums left by `unkernel`'s `kwnet`
/// driver (`NETIF_F_HW_CSUM`) so `smoltcp`'s strict RX checksum validation
/// accepts guest IPv4 (TCP/UDP) and IPv6 (TCP/UDP/ICMPv6) frames.
#[cfg(feature = "net")]
fn complete_kwnet_tx_checksum(frame: &mut [u8]) {
    if frame.len() < 14 {
        return;
    }

    match [frame[12], frame[13]] {
        [0x08, 0x00] => complete_kwnet_ipv4_tx_checksum(frame),
        [0x86, 0xdd] => complete_kwnet_ipv6_tx_checksum(frame),
        _ => {}
    }
}

#[cfg(feature = "net")]
fn complete_kwnet_ipv4_tx_checksum(frame: &mut [u8]) {
    if frame.len() < 14 + 20 {
        return;
    }

    let ip_start = 14;
    let version = frame[ip_start] >> 4;
    let ihl = usize::from(frame[ip_start] & 0x0f) * 4;
    if version != 4 || ihl < 20 || frame.len() < ip_start + ihl {
        return;
    }

    let total_len = usize::from(u16::from_be_bytes([
        frame[ip_start + 2],
        frame[ip_start + 3],
    ]));
    if total_len < ihl || ip_start + total_len > frame.len() {
        return;
    }

    // Skip non-initial IPv4 fragments; L4 headers are only in fragment 0.
    let frag = u16::from_be_bytes([frame[ip_start + 6], frame[ip_start + 7]]);
    if (frag & 0x3fff) != 0 {
        return;
    }

    let proto = frame[ip_start + 9];
    let l4_start = ip_start + ihl;
    let l4_end = ip_start + total_len;
    let l4_len = l4_end - l4_start;
    let csum_rel = match proto {
        6 if l4_len >= 20 => 16,
        17 if l4_len >= 8 => 6,
        _ => return,
    };

    let csum_off = l4_start + csum_rel;
    let existing = u16::from_be_bytes([frame[csum_off], frame[csum_off + 1]]);
    if proto == 17 && existing == 0 {
        return;
    }

    // Linux `CHECKSUM_PARTIAL` seeds the L4 checksum field with the folded
    // non-complemented IPv4 pseudo-header sum.
    let mut pseudo: u32 = 0;
    for chunk in frame[ip_start + 12..ip_start + 20].chunks_exact(2) {
        pseudo += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    pseudo += u32::from(proto);
    pseudo += l4_len as u32;
    finalize_partial_l4_checksum(frame, l4_start, l4_end, csum_off, proto, pseudo);
}

#[cfg(feature = "net")]
fn complete_kwnet_ipv6_tx_checksum(frame: &mut [u8]) {
    if frame.len() < 14 + 40 {
        return;
    }

    let ip_start = 14;
    if (frame[ip_start] >> 4) != 6 {
        return;
    }

    let payload_len = usize::from(u16::from_be_bytes([
        frame[ip_start + 4],
        frame[ip_start + 5],
    ]));
    let packet_end = ip_start + 40 + payload_len;
    if packet_end > frame.len() {
        return;
    }

    // Walk standard IPv6 extension headers until the upper-layer protocol.
    let mut next_hdr = frame[ip_start + 6];
    let mut offset = ip_start + 40;
    loop {
        match next_hdr {
            // Hop-by-Hop (0), Routing (43), Destination Options (60).
            0 | 43 | 60 => {
                if offset + 2 > packet_end {
                    return;
                }
                let hdr_len = (usize::from(frame[offset + 1]) + 1) * 8;
                if offset + hdr_len > packet_end {
                    return;
                }
                next_hdr = frame[offset];
                offset += hdr_len;
            }
            // Fragment (44): only complete L4 checksums on fragment offset 0.
            44 => {
                if offset + 8 > packet_end {
                    return;
                }
                let frag_off = u16::from_be_bytes([frame[offset + 2], frame[offset + 3]]) >> 3;
                if frag_off != 0 {
                    return;
                }
                next_hdr = frame[offset];
                offset += 8;
            }
            _ => break,
        }
    }

    let l4_start = offset;
    let l4_end = packet_end;
    let l4_len = l4_end.saturating_sub(l4_start);
    let csum_rel = match next_hdr {
        6 if l4_len >= 20 => 16, // TCP
        17 if l4_len >= 8 => 6,  // UDP
        58 if l4_len >= 4 => 2,  // ICMPv6
        _ => return,
    };

    let csum_off = l4_start + csum_rel;

    // RFC 8200 IPv6 pseudo-header: 16-byte src + 16-byte dst + u32 upper-layer
    // packet length + u32 next-header.
    let mut pseudo: u32 = 0;
    for chunk in frame[ip_start + 8..ip_start + 40].chunks_exact(2) {
        pseudo += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    pseudo += (l4_len as u32) >> 16;
    pseudo += (l4_len as u32) & 0xffff;
    pseudo += u32::from(next_hdr);

    finalize_partial_l4_checksum(frame, l4_start, l4_end, csum_off, next_hdr, pseudo);
}

#[cfg(feature = "net")]
fn finalize_partial_l4_checksum(
    frame: &mut [u8],
    l4_start: usize,
    l4_end: usize,
    csum_off: usize,
    proto: u8,
    pseudo: u32,
) {
    let existing = u16::from_be_bytes([frame[csum_off], frame[csum_off + 1]]);
    let pseudo_folded = fold_internet_checksum(pseudo);

    if existing != pseudo_folded {
        return;
    }

    // Compute the full RFC 1071 ones'-complement L4 checksum.
    frame[csum_off] = 0;
    frame[csum_off + 1] = 0;
    let mut sum = u32::from(pseudo_folded);
    let mut chunks = frame[l4_start..l4_end].chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let [last] = chunks.remainder() {
        sum += u32::from(u16::from_be_bytes([*last, 0]));
    }
    let mut completed = !fold_internet_checksum(sum);
    if proto == 17 && completed == 0 {
        completed = 0xffff;
    }
    let bytes = completed.to_be_bytes();
    frame[csum_off] = bytes[0];
    frame[csum_off + 1] = bytes[1];
}

#[cfg(feature = "net")]
fn fold_internet_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

fn validate_snapshot_attempt_id(attempt_id: &str) -> RuntimeResult<()> {
    if attempt_id.is_empty()
        || attempt_id.len() > MAX_SNAPSHOT_ATTEMPT_ID_BYTES
        || !attempt_id.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(RuntimeError::Custom(
            "snapshot freeze attempt id must be 1-128 printable ASCII bytes without spaces".into(),
        ));
    }

    Ok(())
}

fn resolve_unkernel_checkpoint_dir(dir: &Path) -> RuntimeResult<UnkernelRestore> {
    let manifest = read_unkernel_manifest(dir)?;
    let memory = resolve_unkernel_manifest_memory(dir, &manifest)?;
    Ok(UnkernelRestore {
        memory,
        // Both v2 (saved 9P state) and v1 (missing-share remount guard, exit 79)
        // require the updated worker before activating a memory restore.
        requires_p9_restore: true,
        frozen_attempt: (manifest.version == 2 || manifest.workload_frozen)
            .then(|| manifest.freeze_attempt.unwrap_or(manifest.checkpoint_id)),
        live_cpus: manifest.live_cpus.filter(|&n| n > 0),
        live_memory_mib: manifest.live_memory_mib.filter(|&m| m > 0),
        actual_cpus: manifest.actual_cpus.filter(|&n| n > 0),
        actual_memory_mib: manifest.actual_memory_mib.filter(|&m| m > 0),
    })
}

fn read_unkernel_manifest(dir: &Path) -> RuntimeResult<UnkernelCheckpointManifest> {
    let manifest_path = dir.join(UNKERNEL_CHECKPOINT_MANIFEST);
    if manifest_path.is_file() {
        let raw = fs::read_to_string(&manifest_path).map_err(|err| {
            RuntimeError::Custom(format!(
                "read unkernel checkpoint manifest {}: {err}",
                manifest_path.display()
            ))
        })?;
        let manifest: UnkernelCheckpointManifest = serde_json::from_str(&raw).map_err(|err| {
            RuntimeError::Custom(format!(
                "parse unkernel checkpoint manifest {}: {err}",
                manifest_path.display()
            ))
        })?;
        return Ok(manifest);
    }

    // Full snapshots published through `CheckpointClosure` store the `UnkernelCheckpointManifest`
    // as the content-addressed `execution_state` object and the encoded VM snapshot under `objects/`.
    let canonical_manifest = dir.join("checkpoint.json");
    if canonical_manifest.is_file() {
        let raw = fs::read(&canonical_manifest).map_err(|err| {
            RuntimeError::Custom(format!(
                "read checkpoint manifest {}: {err}",
                canonical_manifest.display()
            ))
        })?;
        let checkpoint = microsandbox_image::checkpoint::CheckpointManifest::from_bytes(&raw)
            .map_err(|err| RuntimeError::Custom(format!("parse checkpoint manifest: {err}")))?;
        let store = microsandbox_image::checkpoint::LocalObjectStore::open(dir)
            .map_err(|err| RuntimeError::Custom(format!("open checkpoint object store: {err}")))?;
        let exec_bytes =
            fs::read(store.object_path(&checkpoint.execution_state)).map_err(|err| {
                RuntimeError::Custom(format!("read checkpoint execution state: {err}"))
            })?;
        if let Ok(manifest) = serde_json::from_slice::<UnkernelCheckpointManifest>(&exec_bytes) {
            return Ok(manifest);
        }
    }

    Err(RuntimeError::Custom(
        "wasm runtime cannot restore a vm full checkpoint (use --runtime vm)".into(),
    ))
}

fn resolve_unkernel_manifest_memory(
    dir: &Path,
    manifest: &UnkernelCheckpointManifest,
) -> RuntimeResult<PathBuf> {
    if manifest.backend != AGENT_BACKEND_WASM || !matches!(manifest.version, 1 | 2) {
        return Err(RuntimeError::Custom(format!(
            "unsupported unkernel checkpoint manifest (backend={}, version={})",
            manifest.backend, manifest.version
        )));
    }
    if manifest.memory_file.starts_with("sha256:") {
        let id = microsandbox_image::checkpoint::ObjectId::new(&manifest.memory_file).map_err(
            |err| RuntimeError::Custom(format!("invalid unkernel memory object id: {err}")),
        )?;
        let store = microsandbox_image::checkpoint::LocalObjectStore::open(dir)
            .map_err(|err| RuntimeError::Custom(format!("open checkpoint object store: {err}")))?;
        let object_path = store.object_path(&id);
        if !object_path.is_file() {
            return Err(RuntimeError::Custom(format!(
                "unkernel checkpoint is missing memory object {}",
                object_path.display()
            )));
        }
        return Ok(object_path);
    }
    if manifest.memory_file.contains('/')
        || manifest.memory_file.contains('\\')
        || manifest.memory_file.contains("..")
    {
        return Err(RuntimeError::Custom(format!(
            "invalid unkernel checkpoint memory filename: {}",
            manifest.memory_file
        )));
    }
    let memory_path = dir.join(&manifest.memory_file);
    if !memory_path.is_file() {
        return Err(RuntimeError::Custom(format!(
            "unkernel checkpoint is missing memory snapshot {}",
            memory_path.display()
        )));
    }
    Ok(memory_path)
}

fn resolved_node_executable() -> String {
    env::var(ENV_UNKERNEL_NODE)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "node".to_owned())
}

fn kwblk_name(index: usize) -> RuntimeResult<String> {
    if index >= UNKERNEL_MAX_DISKS {
        return Err(RuntimeError::Custom(format!(
            "unkernel backend supports at most {UNKERNEL_MAX_DISKS} block devices"
        )));
    }
    let letter = (b'a' + index as u8) as char;
    Ok(format!("wd{letter}"))
}

fn disk_format_str(format: DiskImageFormat) -> &'static str {
    match format {
        DiskImageFormat::Raw => "raw",
        DiskImageFormat::Vmdk => "vmdk",
        DiskImageFormat::Qcow2 => "qcow2",
    }
}

fn translate_layer_chain(
    chain: &[crate::vm::UpperLayerSpec],
) -> RuntimeResult<(PathBuf, String, Vec<UnkernelDiskLayerSpec>)> {
    let head = chain.last().ok_or_else(|| {
        RuntimeError::Custom("unkernel disk layer chain must not be empty".into())
    })?;
    let layers = if chain.len() > 1 {
        chain
            .iter()
            .map(|layer| UnkernelDiskLayerSpec {
                path: layer.path.clone(),
                format: disk_format_str(layer.format).to_owned(),
            })
            .collect()
    } else {
        Vec::new()
    };
    Ok((
        head.path.clone(),
        disk_format_str(head.format).to_owned(),
        layers,
    ))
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
            layers: Vec::new(),
        });

        let upper_spec = resolve_upper_disk(vm)?;
        let upper = match upper_spec {
            Some((upper_path, upper_fmt, upper_layers, upper_ro)) => {
                let upper_name = kwblk_name(disks.len())?;
                disks.push(UnkernelDiskSpec {
                    guest_name: upper_name.clone(),
                    path: upper_path,
                    format: upper_fmt,
                    readonly: upper_ro,
                    layers: upper_layers,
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
        let (path, fmt, layers) = translate_layer_chain(&spec.layers)?;
        Some((path, fmt, layers, spec.read_only))
    } else {
        vm.rootfs_disk.as_ref().map(|path| {
            let fmt = vm
                .rootfs_disk_format
                .clone()
                .unwrap_or_else(|| "raw".to_owned());
            (path.clone(), fmt, Vec::new(), vm.rootfs_disk_readonly)
        })
    };

    if let Some((path, format, layers, readonly)) = root_disk {
        let root_name = kwblk_name(disks.len())?;
        disks.push(UnkernelDiskSpec {
            guest_name: root_name.clone(),
            path,
            format,
            readonly,
            layers,
        });
        let dev = format!("/dev/{root_name}");
        match &mut bootstrap.block_root {
            Some(BootstrapBlockRoot::DiskImage { device, .. }) => {
                *device = dev;
            }
            Some(BootstrapBlockRoot::OciErofs { lower, upper }) => {
                *lower = dev;
                if let Some((upper_path, upper_fmt, upper_layers, upper_ro)) =
                    resolve_upper_disk(vm)?
                {
                    let upper_name = kwblk_name(disks.len())?;
                    disks.push(UnkernelDiskSpec {
                        guest_name: upper_name.clone(),
                        path: upper_path,
                        format: upper_fmt,
                        readonly: upper_ro,
                        layers: upper_layers,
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

type ResolvedUpperDisk = (PathBuf, String, Vec<UnkernelDiskLayerSpec>, bool);

fn resolve_upper_disk(vm: &crate::vm::VmConfig) -> RuntimeResult<Option<ResolvedUpperDisk>> {
    if let Some(spec) = &vm.rootfs_upper_spec {
        let (path, fmt, layers) = translate_layer_chain(&spec.layers)?;
        return Ok(Some((path, fmt, layers, spec.read_only)));
    }
    Ok(vm
        .rootfs_upper
        .as_ref()
        .map(|path| (path.clone(), "raw".to_owned(), Vec::new(), false)))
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

    #[test]
    fn restore_distinguishes_legacy_and_frozen_execution_state() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(UNKERNEL_CHECKPOINT_MEMORY), b"memory").unwrap();
        let mut manifest = serde_json::json!({
            "backend": AGENT_BACKEND_WASM, "version": 1, "checkpoint_id": "capture",
            "memory_file": UNKERNEL_CHECKPOINT_MEMORY, "memory_bytes": 6,
            "cpus": 1, "memory_mib": 256,
        });
        let resolve = |state: &serde_json::Value| {
            fs::write(
                dir.path().join(UNKERNEL_CHECKPOINT_MANIFEST),
                state.to_string(),
            )
            .unwrap();
            resolve_unkernel_checkpoint_dir(dir.path())
                .map(|restore| (restore.frozen_attempt, restore.requires_p9_restore))
        };

        assert_eq!(resolve(&manifest).unwrap(), (None, true));
        manifest["workload_frozen"] = true.into();
        assert_eq!(resolve(&manifest).unwrap(), (Some("capture".into()), true));
        manifest["version"] = 2.into();
        manifest["freeze_attempt"] = "pause".into();
        assert_eq!(resolve(&manifest).unwrap(), (Some("pause".into()), true));
        manifest["version"] = 3.into();
        assert!(
            resolve(&manifest)
                .unwrap_err()
                .to_string()
                .contains("version=3")
        );
    }

    fn minimal_config(dir: &Path) -> Config {
        static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let id = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let run_dir = dir.join("run");
        fs::create_dir_all(&run_dir).unwrap();
        let lifecycle_guard =
            crate::ipc::SandboxLifecycleGuard::try_acquire(&run_dir, &format!("demo-{id}"))
                .unwrap()
                .unwrap();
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
            run_dir,
            lifecycle_guard,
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
            net: None,
            worker_control_sock: None,
            restore_snapshot: None,
            kernel_log: None,
            dgram_bridge_sock: None,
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
                private_copy: false,
                readonly: false,
            }
        );
        assert_eq!(
            plan.spec.shares[1],
            UnkernelShareSpec::Directory {
                tag: "work".into(),
                host_path: PathBuf::from("/host/work"),
                private_copy: false,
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

        let mut soft_scale_cpu = minimal_config(dir.path());
        soft_scale_cpu.vm.max_cpus = 4;
        assert!(backend.validate(&soft_scale_cpu).is_ok());
        let plan = backend.translate(&soft_scale_cpu, &endpoints()).unwrap();
        assert_eq!(plan.spec.cpus, 2);
        assert_eq!(plan.spec.max_cpus, Some(4));

        let mut too_many_cpus = minimal_config(dir.path());
        too_many_cpus.vm.max_cpus = UNKERNEL_MAX_CPUS + 1;
        assert!(
            backend
                .validate(&too_many_cpus)
                .unwrap_err()
                .to_string()
                .contains("vCPUs")
        );

        let mut soft_scale_mem = minimal_config(dir.path());
        soft_scale_mem.vm.max_memory_mib = 1024;
        assert!(backend.validate(&soft_scale_mem).is_ok());
        let mem_plan = backend.translate(&soft_scale_mem, &endpoints()).unwrap();
        assert_eq!(mem_plan.spec.memory_mib, 512);
        assert_eq!(mem_plan.spec.max_memory_mib, Some(1024));

        let mut dgram = minimal_config(dir.path());
        dgram.vm.vsock[0].socket_type = VsockSocketType::Dgram;
        #[cfg(unix)]
        {
            assert!(backend.validate(&dgram).is_ok());
            let dgram_plan = backend.translate(&dgram, &endpoints()).unwrap();
            assert_eq!(
                dgram_plan.spec.vsock_routes[0].socket_type,
                VsockSocketType::Dgram
            );
        }
        #[cfg(not(unix))]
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
        assert!(backend.validate(&ipv6).is_ok());
    }

    #[cfg(all(unix, feature = "net"))]
    #[test]
    fn complete_kwnet_tx_checksum_fills_partial_tcp_syn_checksum() {
        // Real 74-byte TCP SYN captured from unkernel `kwnet` with Linux CHECKSUM_PARTIAL (0x585a).
        let mut frame = hex::decode(
            "026d73000101026d730001020800\
             4500003c419240004006a0feac100006ac100005\
             a3d8fe1e41b5674800000000a002faf0585a0000\
             020405b40402080aa4298faa0000000001030307",
        )
        .unwrap();

        complete_kwnet_tx_checksum(&mut frame);

        // Verify RFC 1071 ones'-complement verification over pseudo-header + completed TCP segment == 0xffff.
        let mut sum: u32 = 0;
        for chunk in frame[26..34].chunks_exact(2) {
            sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
        sum += 6 + 40;
        for chunk in frame[34..74].chunks_exact(2) {
            sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
        assert_eq!(fold_internet_checksum(sum), 0xffff);
        assert_ne!(&frame[50..52], &[0x58, 0x5a]);

        // Second call must be a no-op because the checksum is already completed.
        let completed = frame.clone();
        complete_kwnet_tx_checksum(&mut frame);
        assert_eq!(frame, completed);
    }

    #[test]
    fn translate_supports_bind_rootfs_over_9p_and_rejects_symlink_by_default() {
        let dir = tempfile::tempdir().unwrap();
        let rootfs_dir = dir.path().join("my-rootfs");
        fs::create_dir_all(&rootfs_dir).unwrap();

        let backend = UnkernelBackend::new();
        let mut cfg = minimal_config(dir.path());
        cfg.vm.rootfs_vmdk = None;
        cfg.vm.rootfs_upper = None;
        cfg.vm.rootfs_path = Some(rootfs_dir.clone());
        cfg.vm.disks.clear();
        cfg.vm.bootstrap.disk_mounts.clear();

        let plan = backend.translate(&cfg, &endpoints()).unwrap();
        assert!(plan.spec.disks.is_empty());
        assert!(plan.bootstrap.block_root.is_none());
        assert!(plan.spec.cmdline.contains(&format!(
            "{AGENT_ROOTFS_SHARE_CMDLINE_PREFIX}{ROOTFS_SHARE_TAG}"
        )));
        assert!(plan.spec.shares.iter().any(|share| matches!(
            share,
            UnkernelShareSpec::Directory { tag, host_path, readonly: false, private_copy: false }
                if tag == ROOTFS_SHARE_TAG && host_path == &rootfs_dir
        )));

        #[cfg(unix)]
        {
            let link = dir.path().join("rootfs-link");
            std::os::unix::fs::symlink(&rootfs_dir, &link).unwrap();
            cfg.vm.rootfs_path = Some(link);
            cfg.vm.rootfs_follow_root_symlinks = false;
            assert!(
                backend
                    .validate(&cfg)
                    .unwrap_err()
                    .to_string()
                    .contains("must not be a symlink")
            );
            cfg.vm.rootfs_follow_root_symlinks = true;
            assert!(backend.validate(&cfg).is_ok());
        }
    }

    #[test]
    fn translate_maps_multi_layer_qcow2_upper_and_disk_chains() {
        let dir = tempfile::tempdir().unwrap();
        let backend = UnkernelBackend::new();
        let mut cfg = minimal_config(dir.path());
        cfg.vm.rootfs_upper_spec = Some(crate::vm::UpperSpec {
            layers: vec![
                crate::vm::UpperLayerSpec {
                    path: PathBuf::from("/sbx/base.ext4"),
                    format: DiskImageFormat::Raw,
                },
                crate::vm::UpperLayerSpec {
                    path: PathBuf::from("/sbx/snap1.qcow2"),
                    format: DiskImageFormat::Qcow2,
                },
                crate::vm::UpperLayerSpec {
                    path: PathBuf::from("/sbx/head.qcow2"),
                    format: DiskImageFormat::Qcow2,
                },
            ],
            read_only: false,
        });
        cfg.vm.disks[0].format = DiskImageFormat::Qcow2;
        cfg.vm.disks[0].host = PathBuf::from("/sbx/data.qcow2");

        let plan = backend.translate(&cfg, &endpoints()).unwrap();
        assert_eq!(plan.spec.disks[1].guest_name, "wdb");
        assert_eq!(plan.spec.disks[1].format, "qcow2");
        assert_eq!(plan.spec.disks[1].path, PathBuf::from("/sbx/head.qcow2"));
        assert_eq!(plan.spec.disks[1].layers.len(), 3);
        assert_eq!(plan.spec.disks[1].layers[0].format, "raw");
        assert_eq!(plan.spec.disks[1].layers[1].format, "qcow2");
        assert_eq!(plan.spec.disks[1].layers[2].format, "qcow2");
        assert_eq!(plan.spec.disks[2].guest_name, "wdc");
        assert_eq!(plan.spec.disks[2].format, "qcow2");
    }

    #[cfg(all(unix, feature = "net"))]
    #[test]
    fn complete_kwnet_tx_checksum_completes_ipv6_tcp_and_icmpv6_partial_checksums() {
        // Build an Ethernet + IPv6 + TCP packet with a Linux CHECKSUM_PARTIAL seed.
        let src: [u8; 16] = [0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let dst: [u8; 16] = [0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&40000u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[12] = 0x50; // data offset = 5 words
        tcp[13] = 0x02; // SYN
        tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());

        let mut pseudo: u32 = 0;
        for chunk in src.chunks_exact(2).chain(dst.chunks_exact(2)) {
            pseudo += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
        pseudo += tcp.len() as u32;
        pseudo += 6u32;
        let seed = fold_internet_checksum(pseudo);
        tcp[16..18].copy_from_slice(&seed.to_be_bytes());

        let mut frame = vec![0u8; 14 + 40 + tcp.len()];
        frame[12] = 0x86;
        frame[13] = 0xdd;
        frame[14] = 0x60; // IPv6
        frame[18..20].copy_from_slice(&(tcp.len() as u16).to_be_bytes());
        frame[20] = 6; // TCP
        frame[21] = 64;
        frame[22..38].copy_from_slice(&src);
        frame[38..54].copy_from_slice(&dst);
        frame[54..].copy_from_slice(&tcp);

        complete_kwnet_tx_checksum(&mut frame);

        // RFC 1071 verification: summing pseudo-header + completed TCP segment folds to 0xffff.
        let mut verify = u32::from(seed);
        for chunk in frame[54..].chunks_exact(2) {
            verify += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
        assert_eq!(fold_internet_checksum(verify), 0xffff);
    }

    #[test]
    fn translate_wires_custom_init_path_fs_state_limit_aslr_and_unavailable_shares() {
        let dir = tempfile::tempdir().unwrap();
        let backend = UnkernelBackend::new();

        let mut cfg = minimal_config(dir.path());
        cfg.agent_transport = AgentTransportProfile::Auto;
        cfg.vm.init_path = Some("/sbin/guest-init".into());
        cfg.vm.fs_state_limit_bytes = Some(123_456);
        cfg.vm.bootstrap.security_profile = BootstrapSecurityProfile::Restricted;

        let plan = backend.translate(&cfg, &endpoints()).unwrap();
        assert_eq!(plan.spec.agentd_bin, endpoints().agentd_bin);
        assert!(
            plan.spec
                .cmdline
                .split_whitespace()
                .any(|arg| arg == "init=/sbin/guest-init")
        );
        assert!(
            plan.spec
                .cmdline
                .contains(AGENT_TRANSPORT_RECONNECT_CMDLINE)
        );
        assert!(
            !plan
                .spec
                .cmdline
                .contains(AGENT_TRANSPORT_DUAL_PORT_CMDLINE)
        );
        assert_eq!(plan.spec.fs_state_limit_bytes, Some(123_456));
        assert!(plan.spec.cmdline.contains("microsandbox.aslr=1"));

        cfg.agent_transport = AgentTransportProfile::DualPortV1;
        let explicit = backend.translate(&cfg, &endpoints()).unwrap();
        assert!(
            explicit
                .spec
                .cmdline
                .contains(AGENT_TRANSPORT_DUAL_PORT_CMDLINE)
        );
        assert!(
            !explicit
                .spec
                .cmdline
                .contains(AGENT_TRANSPORT_RECONNECT_CMDLINE)
        );

        // Default profile keeps microsandbox.aslr=0 for JIT cache efficiency.
        cfg.vm.bootstrap.security_profile = BootstrapSecurityProfile::Default;
        let default_plan = backend.translate(&cfg, &endpoints()).unwrap();
        assert!(default_plan.spec.cmdline.contains("microsandbox.aslr=0"));

        // Unavailable share JSON serializes with `"kind": "unavailable"`.
        let unavail = UnkernelShareSpec::Unavailable {
            tag: "ext_missing".into(),
        };
        let encoded = serde_json::to_value(&unavail).unwrap();
        assert_eq!(encoded["kind"], "unavailable");
        assert_eq!(encoded["tag"], "ext_missing");
    }

    #[test]
    fn validate_snapshot_attempt_id_matches_guest_contract() {
        assert!(validate_snapshot_attempt_id("checkpoint-1_ok").is_ok());
        assert!(validate_snapshot_attempt_id(&"a".repeat(128)).is_ok());

        assert!(validate_snapshot_attempt_id("").is_err());
        assert!(validate_snapshot_attempt_id("bad id").is_err());
        assert!(validate_snapshot_attempt_id("bad\tid").is_err());
        assert!(validate_snapshot_attempt_id("bad\nid").is_err());
        assert!(validate_snapshot_attempt_id("non-ascii-é").is_err());
        assert!(validate_snapshot_attempt_id(&"x".repeat(129)).is_err());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn request_worker_snapshot_handles_pre_freeze_cancel_oversized_and_recovery_required() {
        use std::future::Future;

        use crate::runner::workload_control::WORKLOAD_CONTROL_ID;
        use microsandbox_protocol::codec;
        use microsandbox_protocol::core::{
            CoreErrorKind, Ready, WORKLOAD_TRANSPORT_BARRIER_VERSION, WorkloadFailure,
        };

        let shared = Arc::new(ConsoleSharedState::new());
        shared.workload_control.install_ready(
            12,
            Ready {
                workload_transport_barrier_version: Some(WORKLOAD_TRANSPORT_BARRIER_VERSION),
                ..Ready::default()
            },
            false,
        );
        let mut writes = shared.workload_control.start();
        let sock = PathBuf::from("/tmp/unused-worker.sock");
        let out = PathBuf::from("/tmp/unused-snapshot.bin");

        // 1. Cancelling while awaiting parked_position() must not fence input.
        {
            let fut = UnkernelBackend::request_worker_snapshot(
                &sock,
                &shared,
                "cancel-before-freeze",
                &[],
                &out,
                false,
            );
            tokio::pin!(fut);
            let waker = std::task::Waker::noop();
            let mut cx = std::task::Context::from_waker(waker);
            assert!(fut.as_mut().poll(&mut cx).is_pending());
        }
        assert!(
            shared.workload_control.admit(false, 1).unwrap(),
            "pre-freeze cancellation must release the gate without fencing"
        );
        assert!(writes.try_recv().is_err());

        // 2. Oversized mount selector fails local encoding before sending or fencing.
        let shared_park = Arc::clone(&shared);
        let parker = tokio::spawn(async move {
            tokio::task::yield_now().await;
            shared_park.workload_control.park(false);
        });
        let oversized = vec!["x".repeat(4 * 1024 * 1024)];
        let err = UnkernelBackend::request_worker_snapshot(
            &sock,
            &shared,
            "oversized-selector",
            &oversized,
            &out,
            false,
        )
        .await
        .unwrap_err();
        parker.await.unwrap();
        assert!(
            !err.to_string().is_empty(),
            "oversized selector must return encode error"
        );
        assert!(writes.try_recv().is_err(), "no wire frame should be sent");
        assert!(
            shared.workload_control.admit(false, 1).unwrap(),
            "local encode failure must not fence input"
        );

        // 3. RecoveryRequired CoreError (even without "rollback failed" text)
        // must send WorkloadThaw(Continue) before releasing the gate.
        let shared_guest = Arc::clone(&shared);
        let guest = tokio::spawn(async move {
            tokio::task::yield_now().await;
            shared_guest.workload_control.park(false);

            let frame = writes.recv().await.expect("WorkloadFreeze frame");
            let req = codec::decode_message_frame(&frame.0).unwrap();
            assert_eq!(req.t, MessageType::WorkloadFreeze);
            shared_guest
                .workload_control
                .reply(
                    Message::with_payload(
                        MessageType::CoreError,
                        WORKLOAD_CONTROL_ID,
                        &CoreError {
                            kind: CoreErrorKind::CapabilityUnavailable,
                            message: "freezer io failure".into(),
                            offending_type: Some(MessageType::WorkloadFreeze.as_str().into()),
                            init_failure: None,
                            workload_failure: Some(WorkloadFailure {
                                attempt_id: "io-recovery".into(),
                                disposition: WorkloadFailureDisposition::RecoveryRequired,
                            }),
                        },
                    )
                    .unwrap(),
                )
                .unwrap();

            let thaw_frame = writes.recv().await.expect("WorkloadThaw recovery frame");
            let thaw_req = codec::decode_message_frame(&thaw_frame.0).unwrap();
            assert_eq!(thaw_req.t, MessageType::WorkloadThaw);
            let thaw_payload = thaw_req.payload::<WorkloadThaw>().unwrap();
            assert_eq!(thaw_payload.attempt_id, "io-recovery");
            assert_eq!(thaw_payload.mode, WorkloadThawMode::Continue);
            shared_guest
                .workload_control
                .reply(
                    Message::with_payload(
                        MessageType::WorkloadThawed,
                        WORKLOAD_CONTROL_ID,
                        &WorkloadThawed {
                            attempt_id: "io-recovery".into(),
                        },
                    )
                    .unwrap(),
                )
                .unwrap();
        });
        let err = UnkernelBackend::request_worker_snapshot(
            &sock,
            &shared,
            "io-recovery",
            &[],
            &out,
            false,
        )
        .await
        .unwrap_err();
        guest.await.unwrap();
        assert!(err.to_string().contains("freezer io failure"));
        assert!(
            shared.workload_control.admit(false, 1).unwrap(),
            "confirmed recovery thaw must release gate without fencing"
        );
    }
}
