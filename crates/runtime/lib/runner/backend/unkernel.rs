//! Host-side `unkernel` (Linux-on-WebAssembly) VMM backend.
//!
//! Validates and translates Microsandbox's standard [`Config`] / `LaunchConfig`
//! into an [`UnkernelLaunchSpec`] JSON contract consumed by the `unkernel`
//! worker, while keeping [`crate::relay::AgentRelay`] and all host services
//! unchanged by bridging `AF_VSOCK` streams into [`crate::console::ConsoleSharedState`].

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::env;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read as _, Write};
#[cfg(all(unix, feature = "net"))]
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
#[cfg(unix)]
use std::os::unix::net::{UnixDatagram as StdUnixDatagram, UnixStream as StdUnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
#[cfg(feature = "net")]
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc as std_mpsc;
use std::thread;
use std::time::{Duration, Instant};

use microsandbox_image::checkpoint::{
    CheckpointClosure, LocalObjectStore, MemoryExtentContent, ObjectId, validate_standalone_qcow2,
};
use microsandbox_protocol::bootstrap::{
    BootstrapBlockRoot, BootstrapBlockRootUpper, BootstrapMountFlags, BootstrapSecurityProfile,
    GuestBootstrap,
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
use sha2::{Digest, Sha256};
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
use crate::checkpoint::LocalBranchState;
use crate::console::ConsoleSharedState;
use crate::launch::CheckpointRestoreConfig;
use crate::vm::{AgentTransportProfile, Config, UpperLayerSpec, VmConfig};
use crate::{RuntimeError, RuntimeResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Maximum wall-clock duration allowed for `msb-wasm-worker --capabilities`.
const WORKER_CAPABILITY_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum stdout bytes accepted from `msb-wasm-worker --capabilities`.
const WORKER_CAPABILITY_PROBE_MAX_BYTES: u64 = 16 * 1024;

/// Environment override pointing to a standalone bundled wasm worker executable
/// (for example a Node SEA or Bun single-file executable requiring no external Node).
pub const ENV_UNKERNEL_BIN: &str = "MSB_WASM_BIN";

/// Environment override pointing to the wasm Node runner script (`runner.mjs`).
pub const ENV_UNKERNEL_RUNNER: &str = "MSB_WASM_RUNNER";

/// Environment override selecting the Node.js executable (>= 24) for the wasm worker.
pub const ENV_UNKERNEL_NODE: &str = "MSB_WASM_NODE";

/// Environment override pointing to a static `aarch64-unknown-linux-musl` `agentd` binary.
pub const ENV_UNKERNEL_AGENTD: &str = "MSB_AGENTD_BIN";

/// Environment override pointing to a wasm checkpoint directory or
/// `unkernel-memory.bin` snapshot file to restore instead of cold-booting.
pub const ENV_UNKERNEL_RESTORE: &str = "MSB_WASM_RESTORE";

/// Environment override controlling guest ASLR (`1`/`true`/`on` or `0`/`false`/`off`).
///
/// Defaults to `1` when [`BootstrapSecurityProfile::Restricted`] is active and `0` otherwise
/// so `kwemu` JIT translation caches stay hot by default.
pub const ENV_UNKERNEL_ASLR: &str = "MSB_WASM_ASLR";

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
type WorkerStream = StdUnixStream;
#[cfg(windows)]
type WorkerStream = fs::File;

/// The stream owns the worker hold until its caller commits or aborts.
pub(crate) struct WorkerHold {
    stream: BufReader<WorkerStream>,
    pub(crate) reply: serde_json::Value,
}

/// Resolved host launcher for the out-of-process wasm worker.
///
/// Gives operators full control over execution: a standalone bundled executable
/// (`MSB_WASM_BIN` or adjacent `msb-wasm-worker`) with zero Node dependency,
/// or a Node.js (>= 24) script (`MSB_WASM_RUNNER`, bundled `wasm/runner.mjs`,
/// or the repo development runner).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnkernelWorkerLauncher {
    /// Standalone executable invoked directly as `<bin> <spec_path>`.
    StandaloneBinary(PathBuf),

    /// Node.js script invoked as `<node> <script> <spec_path>`.
    NodeScript {
        /// Node.js executable name or path (`MSB_WASM_NODE` or `"node"`).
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

    /// Assigned `kwblk` guest device name (`wda` or `wdb`) of the writable root/upper disk,
    /// if one is attached (`None` for OCI `tmpfs` upper or read-only roots).
    pub root_guest_name: Option<String>,

    /// Explicit mapping from Microsandbox disk ID (`DiskMountSpec.id`) to assigned `kwblk`
    /// guest device name (`wdc`, `wdd`, ...) for every attached additional disk.
    pub disk_guest_names: BTreeMap<String, String>,

    /// Captured additional disk slots instantiated as error-serving placeholders under relaxed
    /// checkpoint restore (`--allow-missing-resources`).
    pub unavailable_disk_slots: Vec<UnkernelDiskTopologyEntry>,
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

    /// Pinned device and file index by independent managed guest slot.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub disk_identities: BTreeMap<String, [String; 2]>,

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

    /// Exact encoded length admitted from the execution manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_memory_bytes: Option<u64>,

    /// Lowercase SHA-256 of the encoded bytes the worker must decode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_memory_sha256: Option<String>,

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

/// Admitted execution state shared by worker launch, disk translation and reconnect.
pub(crate) struct UnkernelRestore {
    manifest: Option<UnkernelCheckpointManifest>,
    pub(crate) memory: PathBuf,
    memory_sha256: Option<String>,
    pub(crate) frozen_attempt: Option<String>,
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

/// Persisted slot topology for one additional (non-root) block device captured in a wasm
/// checkpoint or local branch. Contains no host paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnkernelDiskTopologyEntry {
    /// Stable Microsandbox device identifier (`DiskMountSpec.id`).
    pub device_id: String,

    /// Assigned `kwblk` guest device name (`wdc`, `wdd`, ...).
    pub guest_name: String,

    /// Canonical guest mount path (`/mnt/data`, ...).
    pub guest_path: String,

    /// Exact virtual capacity in bytes observed at capture time (non-zero, 512-byte aligned).
    pub capacity_bytes: u64,

    /// Whether the block device was attached read-only.
    pub readonly: bool,

    /// Whether the disk is sandbox-owned (`lifecycle_owned`) rather than an independent managed disk.
    #[serde(default)]
    pub lifecycle_owned: bool,

    /// Guest filesystem type (`ext4`, ...), if specified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fstype: Option<String>,

    /// Captured guest mount flags (`readonly`, `noexec`, `nosuid`, `nodev`).
    #[serde(default)]
    pub mount_flags: BootstrapMountFlags,
}

/// On-disk metadata manifest written alongside `unkernel-memory.bin` inside an
/// `unkernel` checkpoint directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnkernelCheckpointManifest {
    /// Always `"wasm"`; distinguishes from `vm` checkpoints.
    pub backend: String,

    /// Canonical wasm checkpoint manifest schema version (`1`).
    pub version: u32,

    /// Checkpoint identifier.
    pub checkpoint_id: String,

    /// The captured workload still owns the checkpoint freeze at reconnect.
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

    /// Ordered additional (non-root) block devices captured at the snapshot boundary.
    pub disks: Vec<UnkernelDiskTopologyEntry>,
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

    /// When true, this slot is an error-serving placeholder (`--allow-missing-resources`)
    /// with no host backing path or layer chain.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unavailable: bool,

    /// Expected virtual size in bytes for restored or pinned slots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,

    /// Whether the worker may atomically rebind (`stage_disk`/`rebind_disk`) this slot.
    /// External/independent disks and unavailable slots set this to `false`.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub rebindable: bool,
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
        bootstrap.secret_env_keys.get_or_insert_with(Vec::new);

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
                restore.external_mount_policy
                    == microsandbox_types::ExternalMountRestorePolicy::Relaxed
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
    ///
    /// Search order:
    /// 1. `MSB_AGENTD_BIN` explicit override
    /// 2. Embedded `agentd` when compiled for an `aarch64` host
    /// 3. `agentd-aarch64` sibling next to the resolved worker (`MSB_WASM_BIN` / `MSB_WASM_RUNNER`)
    /// 4. `<msb-exe-dir>/wasm/agentd-aarch64` and `$MSB_HOME/wasm/agentd-aarch64`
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
            candidates.push(exe_dir.join("wasm").join("agentd-aarch64"));
        }
        if let Ok(home) = env::var("MSB_HOME")
            && !home.trim().is_empty()
        {
            candidates.push(PathBuf::from(home).join("wasm").join("agentd-aarch64"));
        }
        if let Some(user_home) = env::var_os("HOME").or_else(|| env::var_os("USERPROFILE")) {
            candidates.push(
                PathBuf::from(user_home)
                    .join(".microsandbox")
                    .join("wasm")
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
            "wasm runtime requires a static aarch64 Linux agentd binary; install the wasm runtime (`msb self runtime install wasm` or `install.sh --runtime wasm`) or set {ENV_UNKERNEL_AGENTD} to its path"
        )))
    }

    /// Resolve a wasm memory snapshot path from `config.vm.checkpoint_restore`
    /// or `MSB_WASM_RESTORE`.
    ///
    /// Rejects `libkrun` checkpoints explicitly so incompatible memory/device
    /// formats fail fast before starting the worker.
    pub fn resolve_restore_snapshot(config: &Config) -> RuntimeResult<Option<PathBuf>> {
        Ok(Self::resolve_restore(config)?.map(|restore| restore.memory))
    }

    /// Resolve memory and its freeze owner together from the same execution state.
    pub(crate) fn resolve_restore(config: &Config) -> RuntimeResult<Option<UnkernelRestore>> {
        if let Some(restore) = &config.vm.checkpoint_restore {
            return resolve_unkernel_checkpoint_dir(
                &restore.closure,
                Some(restore),
                config.vm.memory_cache_dir.as_deref(),
                config.vm.fs_state_limit(),
            )
            .map(Some);
        }
        if let Ok(raw) = env::var(ENV_UNKERNEL_RESTORE)
            && !raw.trim().is_empty()
        {
            let path = PathBuf::from(raw.trim());
            if path.is_dir() {
                return resolve_unkernel_checkpoint_dir(
                    &path,
                    None,
                    config.vm.memory_cache_dir.as_deref(),
                    config.vm.fs_state_limit(),
                )
                .map(Some);
            }
            if path.is_file() {
                return Ok(Some(UnkernelRestore {
                    manifest: None,
                    memory: path,
                    memory_sha256: None,
                    frozen_attempt: None,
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
            return Err("wasm worker did not confirm hold; upgrade the worker".into());
        }
        Ok(hold)
    }

    fn worker_request(path: &Path, request: &serde_json::Value) -> RuntimeResult<WorkerHold> {
        #[cfg(unix)]
        let mut stream = {
            let stream = WorkerStream::connect(path).map_err(|e| {
                RuntimeError::Custom(format!("connect wasm worker {}: {e}", path.display()))
            })?;
            stream.set_read_timeout(Some(Duration::from_secs(60)))?;
            stream.set_write_timeout(Some(Duration::from_secs(10)))?;
            stream
        };
        #[cfg(windows)]
        let mut stream = fs::OpenOptions::new().read(true).write(true).open(path)?;
        writeln!(stream, "{request}")
            .map_err(|e| RuntimeError::Custom(format!("write wasm worker request: {e}")))?;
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
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => {
                    RuntimeError::Custom("timed out waiting for wasm worker response".into())
                }
                _ => RuntimeError::Custom(format!("read wasm worker response: {error}")),
            })?;
        serde_json::from_str(response_line.trim())
            .map_err(|err| RuntimeError::Custom(format!("decode wasm worker response: {err}")))
    }

    fn read_worker_reply(stream: &mut BufReader<WorkerStream>) -> RuntimeResult<serde_json::Value> {
        let value = Self::read_worker_reply_raw(stream)?;
        if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
            let reason = value
                .get("error")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unknown worker control failure");
            return Err(RuntimeError::Custom(format!(
                "wasm worker control op failed: {reason}"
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
                RuntimeError::Custom(format!("connect wasm worker {}: {e}", path.display()))
            })?;
            stream.set_read_timeout(Some(Duration::from_secs(60)))?;
            stream.set_write_timeout(Some(Duration::from_secs(10)))?;
            stream
        };
        #[cfg(windows)]
        let mut stream = fs::OpenOptions::new().read(true).write(true).open(path)?;
        writeln!(stream, "{request}")
            .map_err(|e| RuntimeError::Custom(format!("write wasm worker request: {e}")))?;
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
        let timeout = Duration::from_secs(30);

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

            let sock = worker_control_sock.to_path_buf();
            let request = serde_json::json!({
                "op": "snapshot",
                "path": output_path,
                "stop": stop,
                "active_host_shares": active_host_shares,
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
    /// effective guest memory in MiB.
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
            return Err((format!("wasm worker control op failed: {reason}"), actual));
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
            return Err((format!("wasm worker control op failed: {reason}"), actual));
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
    /// 1. `MSB_WASM_BIN` (standalone bundled executable)
    /// 2. `MSB_WASM_RUNNER` (explicit Node.js `runner.mjs` script)
    /// 3. Bundled alongside the current `msb` executable (`msb-wasm-worker` or `wasm/runner.mjs`)
    /// 4. Installed under `msb_home` (`wasm/msb-wasm-worker` or `wasm/runner.mjs`)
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
            "msb-wasm-worker.exe"
        } else {
            "msb-wasm-worker"
        };

        if let Ok(exe) = env::current_exe()
            && let Some(exe_dir) = exe.parent()
        {
            let adjacent_bin = exe_dir.join(worker_bin_name);
            if adjacent_bin.is_file() {
                return Ok(UnkernelWorkerLauncher::StandaloneBinary(adjacent_bin));
            }
            let adjacent_script = exe_dir.join("wasm").join("runner.mjs");
            if adjacent_script.is_file() {
                return Ok(UnkernelWorkerLauncher::NodeScript {
                    node,
                    script: adjacent_script,
                });
            }
        }

        if let Some(home) = msb_home {
            let home_bin = home.join("wasm").join(worker_bin_name);
            if home_bin.is_file() {
                return Ok(UnkernelWorkerLauncher::StandaloneBinary(home_bin));
            }
            let home_script = home.join("wasm").join("runner.mjs");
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
            "wasm runtime: worker not found; run 'msb self runtime install wasm' (or 'just install-wasm'), set {ENV_UNKERNEL_BIN} or {ENV_UNKERNEL_RUNNER}, or run 'msb doctor' to inspect runtime availability"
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
                "failed waiting for wasm worker ({}): {err}",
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

    /// Check only the contracts used by this launch, before activating the worker.
    pub(crate) fn require_capabilities(&self, spec: &UnkernelLaunchSpec) -> RuntimeResult<()> {
        self.require_capabilities_with_timeout(spec, WORKER_CAPABILITY_PROBE_TIMEOUT)
    }

    fn require_capabilities_with_timeout(
        &self,
        spec: &UnkernelLaunchSpec,
        timeout: Duration,
    ) -> RuntimeResult<()> {
        let required = [
            ("p9_state_restore", spec.restore_snapshot.is_some()),
            (
                "verified_restore_memory",
                spec.restore_memory_bytes.is_some() || spec.restore_memory_sha256.is_some(),
            ),
            ("managed_disk_identity", !spec.disk_identities.is_empty()),
            (
                "unavailable_block_device",
                spec.disks.iter().any(|disk| disk.unavailable),
            ),
        ];
        if !required.iter().any(|(_, needed)| *needed) {
            return Ok(());
        }

        let incompatible = |reason: &str| {
            RuntimeError::Custom(format!(
                "incompatible wasm worker ({reason}), upgrade or reinstall it with `msb self runtime install wasm`"
            ))
        };
        let stdout = self
            .run_capabilities_probe(timeout)
            .map_err(|reason| incompatible(&reason))?;
        let capabilities: serde_json::Value = serde_json::from_slice(&stdout)
            .map_err(|_| incompatible("invalid --capabilities response"))?;
        for (name, needed) in required {
            if needed && capabilities.get(name).and_then(serde_json::Value::as_bool) != Some(true) {
                return Err(incompatible(&format!("missing {name}")));
            }
        }
        Ok(())
    }

    fn run_capabilities_probe(&self, timeout: Duration) -> Result<Vec<u8>, String> {
        let mut child = self
            .command()
            .arg("--capabilities")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|err| format!("--capabilities failed: {err}"))?;
        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err("--capabilities stdout unavailable".into());
        };
        let (tx, rx) = std_mpsc::channel();
        let exceeded = Arc::new(AtomicBool::new(false));
        let exceeded_flag = Arc::clone(&exceeded);
        thread::spawn(move || {
            let mut buf = Vec::new();
            let res = stdout
                .take(WORKER_CAPABILITY_PROBE_MAX_BYTES + 1)
                .read_to_end(&mut buf);
            if buf.len() as u64 > WORKER_CAPABILITY_PROBE_MAX_BYTES {
                exceeded_flag.store(true, Ordering::Release);
            }
            let _ = tx.send(res.map(|_| buf));
        });

        let deadline = Instant::now() + timeout;
        let status = loop {
            if exceeded.load(Ordering::Acquire) {
                let _ = child.kill();
                let _ = child.wait();
                return Err("--capabilities output exceeds limit".into());
            }
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err("--capabilities timed out".into());
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("--capabilities wait failed: {err}"));
                }
            }
        };

        let remaining = deadline.saturating_duration_since(Instant::now());
        let bytes = match rx.recv_timeout(remaining) {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(err)) => return Err(format!("--capabilities read failed: {err}")),
            Err(std_mpsc::RecvTimeoutError::Timeout) => {
                return Err("--capabilities timed out".into());
            }
            Err(std_mpsc::RecvTimeoutError::Disconnected) => {
                return Err("--capabilities reader failed".into());
            }
        };
        if bytes.len() as u64 > WORKER_CAPABILITY_PROBE_MAX_BYTES {
            return Err("--capabilities output exceeds limit".into());
        }
        if !status.success() {
            return Err("--capabilities failed".into());
        }
        Ok(bytes)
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
                        return Err(io::Error::last_os_error());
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
                "failed to launch wasm worker ({}): {err}",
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
            .map_err(|err| RuntimeError::Custom(format!("register wasm net wake fd: {err}")))?;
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
                        tracing::debug!(frame_len, "dropping invalid wasm TX frame length");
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
                    "create wasm network pipe {}: {err}",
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
                        tracing::debug!(frame_len, "dropping invalid wasm TX frame length");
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
                    tokio::time::sleep(Duration::from_millis(1)).await;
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
                RuntimeError::Custom(format!("create wasm vsock dgram peer directory: {err}"))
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
                    tracing::debug!(len, "dropping oversized wasm vsock dgram frame");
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
                            "dropping wasm vsock dgram peer beyond active limit"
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
                                "failed to bind wasm vsock dgram peer socket"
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
                            "failed to connect wasm vsock dgram peer socket"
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
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

const fn default_stream_socket_type() -> VsockSocketType {
    VsockSocketType::Stream
}

const fn default_true() -> bool {
    true
}

const fn is_true(value: &bool) -> bool {
    *value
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
            "dup wasm net wake fd: {}",
            io::Error::last_os_error()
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

fn resolve_unkernel_checkpoint_dir(
    dir: &Path,
    request: Option<&CheckpointRestoreConfig>,
    memory_cache: Option<&Path>,
    fs_state_limit: usize,
) -> RuntimeResult<UnkernelRestore> {
    let manifest = read_unkernel_manifest(dir, request, memory_cache, fs_state_limit)?;
    if manifest.backend != AGENT_BACKEND_WASM || manifest.version != 1 {
        return Err(RuntimeError::Custom(format!(
            "unsupported wasm checkpoint manifest (backend={}, version={})",
            manifest.backend, manifest.version
        )));
    }
    match (manifest.workload_frozen, manifest.freeze_attempt.as_deref()) {
        (true, Some(owner)) => validate_snapshot_attempt_id(owner)?,
        (false, None) => {}
        _ => {
            return Err(RuntimeError::Custom(
                "wasm checkpoint freeze_attempt disagrees with workload_frozen".into(),
            ));
        }
    }
    let (memory, memory_sha256) = resolve_unkernel_manifest_memory(dir, &manifest)?;
    Ok(UnkernelRestore {
        memory,
        memory_sha256: Some(memory_sha256),
        frozen_attempt: manifest.freeze_attempt.clone(),
        live_cpus: manifest.live_cpus.filter(|&n| n > 0),
        live_memory_mib: manifest.live_memory_mib.filter(|&m| m > 0),
        actual_cpus: manifest.actual_cpus.filter(|&n| n > 0),
        actual_memory_mib: manifest.actual_memory_mib.filter(|&m| m > 0),
        manifest: Some(manifest),
    })
}

fn read_unkernel_manifest(
    dir: &Path,
    request: Option<&CheckpointRestoreConfig>,
    memory_cache: Option<&Path>,
    fs_state_limit: usize,
) -> RuntimeResult<UnkernelCheckpointManifest> {
    let decode = |bytes: &[u8]| {
        serde_json::from_slice::<UnkernelCheckpointManifest>(bytes).map_err(|err| {
            RuntimeError::Custom(format!(
                "invalid wasm execution state (use --runtime vm for vm checkpoints): {err}"
            ))
        })
    };
    let sidecar = || {
        fs::read(dir.join(UNKERNEL_CHECKPOINT_MANIFEST))
            .map_err(|err| RuntimeError::Custom(format!("read wasm checkpoint manifest: {err}")))
    };

    // Only explicit development restores may discover the format from directory contents.
    if request.map_or_else(|| dir.join("checkpoint.json").exists(), |r| !r.local_branch) {
        let expected = request
            .map(|r| ObjectId::new(&r.checkpoint_root))
            .transpose()
            .map_err(|err| RuntimeError::Custom(format!("invalid checkpoint root: {err}")))?;
        let closure =
            CheckpointClosure::open(dir, expected.as_ref(), fs_state_limit).map_err(|err| {
                RuntimeError::Custom(format!("validate wasm checkpoint closure: {err}"))
            })?;
        let checkpoint = closure.checkpoint();
        let bytes = closure
            .read_object(&checkpoint.execution_state, 16 * 1024 * 1024)
            .map_err(|err| RuntimeError::Custom(format!("read wasm execution state: {err}")))?;
        let manifest = decode(&bytes)?;
        if request.is_some_and(|r| r.checkpoint_id != checkpoint.checkpoint_id)
            || manifest.checkpoint_id != checkpoint.checkpoint_id
        {
            return Err(RuntimeError::Custom("wasm checkpoint ID mismatch".into()));
        }
        let [extent] = closure.memory().extents.as_slice() else {
            return Err(RuntimeError::Custom(
                "expected one wasm memory extent".into(),
            ));
        };
        if !matches!(&extent.content, MemoryExtentContent::Object(content)
            if content.object_offset == 0 && content.object.as_str() == manifest.memory_file)
            || extent.start != 0
            || extent.length != manifest.memory_bytes
        {
            return Err(RuntimeError::Custom(
                "wasm memory object disagrees with checkpoint".into(),
            ));
        }
        closure
            .verify_memory_objects()
            .map_err(|err| RuntimeError::Custom(format!("verify wasm memory: {err}")))?;
        return Ok(manifest);
    }

    if request.is_some() || dir.join("branch.json").exists() {
        let branch = LocalBranchState::open(dir)
            .map_err(|err| RuntimeError::Custom(format!("validate wasm branch: {err}")))?;
        let bytes = sidecar()?;
        let digest = ObjectId::from_bytes(&bytes)
            .map_err(|err| RuntimeError::Custom(format!("hash wasm branch manifest: {err}")))?;
        if digest != branch.execution_state {
            return Err(RuntimeError::Custom(
                "wasm branch execution state digest mismatch".into(),
            ));
        }
        let manifest = decode(&bytes)?;
        if request.is_some_and(|r| r.checkpoint_id != branch.id)
            || manifest.checkpoint_id != branch.id
        {
            return Err(RuntimeError::Custom("wasm branch ID mismatch".into()));
        }
        if manifest.memory_file != UNKERNEL_CHECKPOINT_MEMORY {
            return Err(RuntimeError::Custom(
                "invalid wasm branch memory filename".into(),
            ));
        }
        // The cache backing may have been copied into the closure. Never open a
        // path supplied by branch.json or assume the two files share an inode.
        let memory = &branch.memory;
        let cache_name = memory
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_suffix(".ram"))
            .and_then(|name| name.rsplit_once('-'));
        let cache_path = memory.path.parent().is_some_and(|parent| {
            parent.ends_with("branches")
                && memory_cache.is_none_or(|root| parent == root.join("branches"))
        }) && matches!(cache_name, Some((id, page)) if id == branch.id
            && page.parse::<u64>().is_ok_and(u64::is_power_of_two));
        if (memory.path != dir.join(UNKERNEL_CHECKPOINT_MEMORY) && !cache_path)
            || request.is_some_and(|r| r.memory_descriptor)
            || memory.memfd_lease.is_some()
            || memory.generation != branch.pause_generation
            || memory.topology != 1
            || !matches!(memory.regions.as_slice(), [region] if region.guest_address == 0
                && region.file_offset == 0 && region.length == manifest.memory_bytes)
        {
            return Err(RuntimeError::Custom(
                "wasm branch memory handoff mismatch".into(),
            ));
        }
        return Ok(manifest);
    }
    decode(&sidecar()?)
}

fn resolve_unkernel_manifest_memory(
    dir: &Path,
    manifest: &UnkernelCheckpointManifest,
) -> RuntimeResult<(PathBuf, String)> {
    if manifest.memory_file.starts_with("sha256:") {
        let id = ObjectId::new(&manifest.memory_file)
            .map_err(|err| RuntimeError::Custom(format!("invalid wasm memory object id: {err}")))?;
        let store = LocalObjectStore::open(dir)
            .map_err(|err| RuntimeError::Custom(format!("open checkpoint object store: {err}")))?;
        let object_path = store.object_path(&id);
        if !object_path.is_file() {
            return Err(RuntimeError::Custom(format!(
                "wasm checkpoint is missing memory object {}",
                object_path.display()
            )));
        }
        return Ok((object_path, id.hex().to_owned()));
    }
    if manifest.memory_file.contains('/')
        || manifest.memory_file.contains('\\')
        || manifest.memory_file.contains("..")
    {
        return Err(RuntimeError::Custom(format!(
            "invalid wasm checkpoint memory filename: {}",
            manifest.memory_file
        )));
    }
    let memory_path = dir.join(&manifest.memory_file);
    let digest = hash_restore_memory(&memory_path, manifest.memory_bytes)
        .map_err(|err| RuntimeError::Custom(format!("verify wasm restore memory: {err}")))?;
    Ok((memory_path, digest))
}

fn hash_restore_memory(path: &Path, expected: u64) -> io::Result<String> {
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & 0x400 != 0 {
            return Err(io::Error::other("unexpected memory reparse point"));
        }
    }
    if !metadata.is_file() || metadata.len() != expected || expected == 0 {
        return Err(io::Error::other("memory file type or length mismatch"));
    }

    let mut hash = Sha256::new();
    let mut reader = BufReader::with_capacity(128 * 1024, file.take(expected.saturating_add(1)));
    let mut length = 0;
    loop {
        let bytes = reader.fill_buf()?;
        if bytes.is_empty() {
            break;
        }
        let count = bytes.len();
        hash.update(bytes);
        length += count as u64;
        reader.consume(count);
    }
    if length != expected {
        return Err(io::Error::other("memory length changed during admission"));
    }
    Ok(hex::encode(hash.finalize()))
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
            "wasm runtime supports at most {UNKERNEL_MAX_DISKS} block devices"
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
    chain: &[UpperLayerSpec],
) -> RuntimeResult<(PathBuf, String, Vec<UnkernelDiskLayerSpec>)> {
    let head = chain
        .last()
        .ok_or_else(|| RuntimeError::Custom("wasm disk layer chain must not be empty".into()))?;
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

fn disk_virtual_capacity(path: &Path, format: &str, standalone: bool) -> RuntimeResult<u64> {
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
        "raw" => meta.len(),
        "qcow2" => {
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
                (
                    disk.host.clone(),
                    disk_format_str(disk.format).to_owned(),
                    Vec::new(),
                )
            } else {
                translate_layer_chain(&disk.layers)?
            };
            let actual_capacity =
                disk_virtual_capacity(&path, &format, !disk.lifecycle_owned || layers.len() <= 1)?;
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
                format: "unavailable".to_owned(),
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
            format: "vmdk".to_owned(),
            readonly: true,
            layers: Vec::new(),
            unavailable: false,
            size_bytes: None,
            rebindable: false,
        });

        let upper_spec = resolve_upper_disk(vm)?;
        let mut writable_root = None;
        let upper = match upper_spec {
            Some((upper_path, upper_fmt, upper_layers, upper_ro)) => {
                let upper_name = kwblk_name(disks.len())?;
                if !upper_ro {
                    writable_root = Some(upper_name.clone());
                }
                disks.push(UnkernelDiskSpec {
                    guest_name: upper_name.clone(),
                    path: upper_path,
                    format: upper_fmt,
                    readonly: upper_ro,
                    layers: upper_layers,
                    unavailable: false,
                    size_bytes: None,
                    rebindable: !upper_ro,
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

    let mut writable_root = None;
    if let Some((path, format, layers, readonly)) = root_disk {
        let root_name = kwblk_name(disks.len())?;
        if !readonly {
            writable_root = Some(root_name.clone());
        }
        disks.push(UnkernelDiskSpec {
            guest_name: root_name.clone(),
            path,
            format,
            readonly,
            layers,
            unavailable: false,
            size_bytes: None,
            rebindable: !readonly,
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
                    if !upper_ro {
                        writable_root = Some(upper_name.clone());
                    }
                    disks.push(UnkernelDiskSpec {
                        guest_name: upper_name.clone(),
                        path: upper_path,
                        format: upper_fmt,
                        readonly: upper_ro,
                        layers: upper_layers,
                        unavailable: false,
                        size_bytes: None,
                        rebindable: !upper_ro,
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

type ResolvedUpperDisk = (PathBuf, String, Vec<UnkernelDiskLayerSpec>, bool);

fn resolve_upper_disk(vm: &VmConfig) -> RuntimeResult<Option<ResolvedUpperDisk>> {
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
            "{} is not an aarch64 Linux ELF binary (required by wasm runtime)",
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
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::task::{Context, Waker};

    use microsandbox_image::checkpoint::{
        CaptureIntent, CheckpointGeometry, CheckpointManifest, ContentRef, LocalObjectStore,
        MemoryCaptureMode, MemoryExtent, MemoryManifest, ObjectId,
    };
    #[cfg(feature = "net")]
    use microsandbox_network::config::MultiTenantConfig;
    use microsandbox_protocol::bootstrap::{
        BootstrapDiskMount, BootstrapIpv4, BootstrapIpv6, BootstrapMountFlags, BootstrapNetwork,
    };
    use microsandbox_types::VsockRouteSpec;

    use crate::checkpoint::{CachedMemoryRegion, LocalMemory};
    use crate::ipc::SandboxLifecycleGuard;
    use crate::launch::{CheckpointRestoreConfig, FileMountConfig};
    use crate::vm::{DiskMountSpec, UpperSpec};

    use super::*;

    #[test]
    fn restore_resolves_canonical_manifest_version_and_freeze_attempt() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(UNKERNEL_CHECKPOINT_MEMORY), b"memory").unwrap();
        let mut manifest = serde_json::json!({
            "backend": AGENT_BACKEND_WASM, "version": 1, "checkpoint_id": "capture",
            "memory_file": UNKERNEL_CHECKPOINT_MEMORY, "memory_bytes": 6,
            "cpus": 1, "memory_mib": 256, "disks": [], "workload_frozen": false,
        });
        let resolve = |state: &serde_json::Value| {
            fs::write(
                dir.path().join(UNKERNEL_CHECKPOINT_MANIFEST),
                state.to_string(),
            )
            .unwrap();
            resolve_unkernel_checkpoint_dir(dir.path(), None, None, 0)
                .map(|restore| restore.frozen_attempt)
        };

        assert_eq!(resolve(&manifest).unwrap(), None);
        for field in ["workload_frozen", "disks"] {
            let mut missing = manifest.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert!(resolve(&missing).is_err());
        }
        manifest["freeze_attempt"] = "stray".into();
        assert!(resolve(&manifest).is_err());
        manifest["workload_frozen"] = true.into();
        for invalid in [
            serde_json::Value::Null,
            "".into(),
            "bad id".into(),
            "a".repeat(129).into(),
        ] {
            manifest["freeze_attempt"] = invalid;
            assert!(resolve(&manifest).is_err());
        }
        manifest["freeze_attempt"] = "pause".into();
        assert_eq!(resolve(&manifest).unwrap(), Some("pause".into()));
        manifest["version"] = 2.into();
        assert!(
            resolve(&manifest)
                .unwrap_err()
                .to_string()
                .contains("version=2")
        );
    }

    #[test]
    fn canonical_branch_requires_the_requested_branch_and_execution_id() {
        let dir = tempfile::tempdir().unwrap();
        let memory = dir.path().join(UNKERNEL_CHECKPOINT_MEMORY);
        fs::write(&memory, b"memory").unwrap();
        let state = serde_json::json!({
            "backend": AGENT_BACKEND_WASM, "version": 1, "checkpoint_id": "branch-a",
            "memory_file": UNKERNEL_CHECKPOINT_MEMORY, "memory_bytes": 6,
            "cpus": 1, "memory_mib": 256, "disks": [], "workload_frozen": false,
        })
        .to_string();
        fs::write(dir.path().join(UNKERNEL_CHECKPOINT_MANIFEST), &state).unwrap();
        let mut request = CheckpointRestoreConfig {
            local_branch: true,
            closure: dir.path().into(),
            checkpoint_id: "branch-a".into(),
            ..Default::default()
        };
        let resolve = |request: &CheckpointRestoreConfig| {
            resolve_unkernel_checkpoint_dir(dir.path(), Some(request), Some(dir.path()), 0)
        };
        assert!(resolve(&request).is_err());

        let mut branch = LocalBranchState {
            id: "branch-a".into(),
            architecture: std::env::consts::ARCH.into(),
            pause_generation: 1,
            execution_state: ObjectId::from_bytes(state.as_bytes()).unwrap(),
            devices: vec![],
            resources: vec![],
            disks: vec![],
            owned_volumes: vec![],
            memory: LocalMemory {
                path: memory.clone(),
                memfd_lease: None,
                regions: vec![CachedMemoryRegion {
                    guest_address: 0,
                    file_offset: 0,
                    length: 6,
                }],
                generation: 1,
                topology: 1,
            },
            vcpus: 1,
            max_cpus: 1,
            memory_mib: 256,
            max_memory_mib: 256,
        };
        let write_branch = |branch: &LocalBranchState| {
            fs::write(
                dir.path().join("branch.json"),
                serde_json::to_vec(branch).unwrap(),
            )
            .unwrap()
        };
        write_branch(&branch);
        let admitted = resolve(&request).unwrap();
        assert_eq!(admitted.memory, memory);
        assert_eq!(
            admitted.memory_sha256.as_deref(),
            Some(ObjectId::from_bytes(b"memory").unwrap().hex())
        );

        branch.memory.path = dir.path().join("other/branches/branch-a-4096.ram");
        write_branch(&branch);
        assert!(resolve(&request).is_err());
        branch.memory.path = dir.path().join("branches/branch-a-4096.ram");
        write_branch(&branch);
        assert!(resolve(&request).is_ok());
        branch.memory.regions[0].length = 5;
        write_branch(&branch);
        assert!(resolve(&request).is_err());
        branch.memory.regions[0].length = 6;
        write_branch(&branch);
        fs::write(&memory, b"short").unwrap();
        assert!(resolve(&request).is_err());
        fs::remove_file(&memory).unwrap();
        fs::create_dir(&memory).unwrap();
        assert!(resolve(&request).is_err());
        fs::remove_dir(&memory).unwrap();
        #[cfg(unix)]
        {
            let other = dir.path().join("other");
            fs::write(&other, b"memory").unwrap();
            std::os::unix::fs::symlink(other, &memory).unwrap();
            assert!(resolve(&request).is_err());
            fs::remove_file(&memory).unwrap();
        }
        fs::write(&memory, b"memory").unwrap();
        request.checkpoint_id = "branch-b".into();
        assert!(resolve(&request).is_err());
        branch.id = request.checkpoint_id.clone();
        write_branch(&branch);
        assert!(resolve(&request).is_err());
    }

    #[test]
    fn standalone_restore_rejects_qcow2_backing_but_explicit_chains_allow_it() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("base.raw");
        let head = dir.path().join("head.qcow2");
        fs::write(&base, [0; 4096]).unwrap();
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(microsandbox_image::checkpoint::create_qcow2_overlay(
                &head, 4096, &base, "raw",
            ))
            .unwrap();

        assert!(
            disk_virtual_capacity(&head, "qcow2", true)
                .is_err_and(|err| err.to_string().contains("backing file"))
        );
        assert_eq!(disk_virtual_capacity(&head, "qcow2", false).unwrap(), 4096);
    }

    fn minimal_config(dir: &Path) -> Config {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let run_dir = dir.join("run");
        fs::create_dir_all(&run_dir).unwrap();
        let lifecycle_guard = SandboxLifecycleGuard::try_acquire(&run_dir, &format!("demo-{id}"))
            .unwrap()
            .unwrap();
        Config {
            backend: VmBackendKind::Unkernel,
            retention_source: None,
            agent_transport: AgentTransportProfile::Combined,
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
            vm: VmConfig {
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
                file_mounts: vec![FileMountConfig {
                    mount: "cfg0:/host/app.toml:ro".into(),
                    filename: "app.toml".into(),
                }],
                disks: vec![DiskMountSpec {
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
                multi_tenant: MultiTenantConfig::default(),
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

    #[cfg(unix)]
    #[test]
    fn worker_requires_only_used_capabilities_and_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let mut spec = UnkernelBackend::new()
            .translate(&minimal_config(dir.path()), &endpoints())
            .unwrap()
            .spec;
        let script = dir.path().join("probe.sh");
        let launcher = UnkernelWorkerLauncher::NodeScript {
            node: "/bin/sh".into(),
            script: script.clone(),
        };
        launcher.require_capabilities(&spec).unwrap();
        let probe = |spec: &UnkernelLaunchSpec, response: &str, status: i32| {
            fs::write(
                &script,
                format!(
                    r#"[ "$1" = "--capabilities" ] || exit 2
echo '{response}'
exit {status}
"#
                ),
            )
            .unwrap();
            launcher.require_capabilities(spec)
        };

        spec.restore_snapshot = Some("raw".into());
        for bad in ["", "invalid", "{}", r#"{"p9_state_restore":"true"}"#] {
            let err = probe(&spec, bad, 0).unwrap_err();
            assert!(err.to_string().contains("msb self runtime install wasm"));
        }
        let p9 = r#"{"p9_state_restore":true}"#;
        assert!(probe(&spec, p9, 1).is_err());
        probe(&spec, p9, 0).unwrap();
        spec.restore_memory_bytes = Some(6);
        assert!(
            probe(&spec, p9, 0)
                .unwrap_err()
                .to_string()
                .contains("verified_restore_memory")
        );
        spec.disk_identities
            .insert("wdc".into(), ["1".into(), "2".into()]);
        spec.disks[0].unavailable = true;
        let mut all = serde_json::json!({"p9_state_restore":true, "verified_restore_memory":true,
            "managed_disk_identity":true, "unavailable_block_device":true});
        probe(&spec, &all.to_string(), 0).unwrap();
        for name in ["managed_disk_identity", "unavailable_block_device"] {
            all[name] = false.into();
            assert!(
                probe(&spec, &all.to_string(), 0)
                    .unwrap_err()
                    .to_string()
                    .contains(name)
            );
            all[name] = true.into();
        }

        // A stalled worker must be terminated and reaped at the deadline.
        fs::write(&script, "exec sleep 10\n").unwrap();
        let started = Instant::now();
        let err = launcher
            .require_capabilities_with_timeout(&spec, Duration::from_millis(120))
            .unwrap_err();
        assert!(err.to_string().contains("timed out"), "{err}");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "probe hung past deadline: {:?}",
            started.elapsed()
        );

        // A descendant holding stdout open after the direct child exits must still hit the deadline.
        fs::write(&script, "sleep 2 &\nexit 0\n").unwrap();
        let started = Instant::now();
        let err = launcher
            .require_capabilities_with_timeout(&spec, Duration::from_millis(120))
            .unwrap_err();
        assert!(err.to_string().contains("timed out"), "{err}");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "probe hung after child exit: {:?}",
            started.elapsed()
        );

        // Oversized capability output must fail closed rather than buffering unbounded stdout.
        fs::write(&script, "head -c 20000 /dev/zero | tr '\\0' 'a'\n").unwrap();
        let err = launcher.require_capabilities(&spec).unwrap_err();
        assert!(err.to_string().contains("exceeds limit"), "{err}");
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
        cfg.vm.rootfs_upper_spec = Some(UpperSpec {
            layers: vec![
                UpperLayerSpec {
                    path: PathBuf::from("/sbx/base.ext4"),
                    format: DiskImageFormat::Raw,
                },
                UpperLayerSpec {
                    path: PathBuf::from("/sbx/snap1.qcow2"),
                    format: DiskImageFormat::Qcow2,
                },
                UpperLayerSpec {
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
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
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

    #[test]
    fn tmpfs_upper_with_external_disk_keeps_root_guest_name_none() {
        let dir = tempfile::tempdir().unwrap();
        let lower = dir.path().join("lower.vmdk");
        let ext = dir.path().join("ext.raw");
        fs::write(&lower, vec![0u8; 4096]).unwrap();
        fs::write(&ext, vec![0u8; 8192]).unwrap();

        let mut config = minimal_config(dir.path());
        config.vm.rootfs_vmdk = Some(lower);
        config.vm.rootfs_upper = None;
        config.vm.rootfs_upper_spec = None;
        config.vm.disks = vec![DiskMountSpec {
            id: "disk_ext".into(),
            host: ext,
            layers: Vec::new(),
            guest: "/mnt/data".into(),
            format: DiskImageFormat::Raw,
            fstype: Some("ext4".into()),
            readonly: false,
            snapshot_owned: true,
            lifecycle_owned: false,
        }];
        config.vm.bootstrap = GuestBootstrap {
            disk_mounts: vec![BootstrapDiskMount {
                id: "disk_ext".into(),
                guest_path: "/mnt/data".into(),
                fstype: Some("ext4".into()),
                flags: Default::default(),
            }],
            ..GuestBootstrap::default()
        };

        let backend = UnkernelBackend::new();
        let plan = backend.translate(&config, &endpoints()).unwrap();
        assert_eq!(plan.root_guest_name, None);
        assert_eq!(
            plan.disk_guest_names.get("disk_ext").map(String::as_str),
            Some("wdb")
        );
        assert_eq!(plan.spec.disks.len(), 2);
        assert_eq!(plan.spec.disks[0].guest_name, "wda");
        assert!(plan.spec.disks[0].readonly);
        assert_eq!(plan.spec.disks[1].guest_name, "wdb");
        assert!(!plan.spec.disks[1].readonly);
    }

    #[test]
    fn restored_additional_disk_topology_preserves_slot_order_and_rejects_mismatches() {
        let dir = tempfile::tempdir().unwrap();
        let lower = dir.path().join("lower.vmdk");
        let upper = dir.path().join("upper.ext4");
        let disk_a = dir.path().join("named_a.raw");
        let disk_b = dir.path().join("owned_b.raw");
        let disk_small = dir.path().join("small.raw");
        let disk_large = dir.path().join("large.raw");
        fs::write(&lower, vec![0u8; 4096]).unwrap();
        fs::write(&upper, vec![0u8; 4096]).unwrap();
        fs::write(&disk_a, vec![0u8; 16384]).unwrap();
        fs::write(&disk_b, vec![0u8; 16384]).unwrap();
        fs::write(&disk_small, vec![0u8; 8192]).unwrap();
        fs::write(&disk_large, vec![0u8; 32768]).unwrap();

        let closure = dir.path().join("closure");
        fs::create_dir_all(&closure).unwrap();
        fs::write(closure.join(UNKERNEL_CHECKPOINT_MEMORY), b"memory").unwrap();

        let store = LocalObjectStore::open(&closure).unwrap();
        let memory = store.put_bytes(b"memory").unwrap();
        let manifest = UnkernelCheckpointManifest {
            backend: AGENT_BACKEND_WASM.into(),
            version: 1,
            checkpoint_id: "cp-topo".into(),
            memory_file: memory.to_string(),
            memory_bytes: 6,
            cpus: 1,
            memory_mib: 256,
            live_cpus: None,
            live_memory_mib: None,
            actual_cpus: None,
            actual_memory_mib: None,
            workload_frozen: true,
            freeze_attempt: Some("cp-topo".into()),
            disks: vec![
                UnkernelDiskTopologyEntry {
                    device_id: "named_a".into(),
                    guest_name: "wdc".into(),
                    guest_path: "/mnt/a".into(),
                    capacity_bytes: 16384,
                    readonly: false,
                    lifecycle_owned: false,
                    fstype: Some("ext4".into()),
                    mount_flags: BootstrapMountFlags::default(),
                },
                UnkernelDiskTopologyEntry {
                    device_id: "owned_b".into(),
                    guest_name: "wdd".into(),
                    guest_path: "/mnt/b".into(),
                    capacity_bytes: 16384,
                    readonly: false,
                    lifecycle_owned: true,
                    fstype: Some("ext4".into()),
                    mount_flags: BootstrapMountFlags::default(),
                },
            ],
        };
        let exec_id = store
            .put_bytes(&serde_json::to_vec(&manifest).unwrap())
            .unwrap();
        let memory_manifest = MemoryManifest {
            schema: "microsandbox.memory/1".into(),
            architecture: std::env::consts::ARCH.into(),
            guest_page_size: 4096,
            topology_generation: 1,
            generation: 1,
            capture_mode: MemoryCaptureMode::Full,
            pause_generation: 0,
            extents: vec![MemoryExtent {
                start: 0,
                length: 6,
                content: MemoryExtentContent::Object(ContentRef {
                    object: memory.clone(),
                    object_offset: 0,
                }),
            }],
        };
        let mem_id = store
            .put_bytes(&memory_manifest.to_canonical_bytes().unwrap())
            .unwrap();
        let checkpoint = CheckpointManifest {
            schema: "microsandbox.checkpoint/1".into(),
            checkpoint_id: "cp-topo".into(),
            capture_intent: CaptureIntent::FullSnapshot,
            architecture: std::env::consts::ARCH.into(),
            geometry: CheckpointGeometry {
                vcpus: 1,
                max_vcpus: 1,
                memory_mib: 256,
                max_memory_mib: 256,
            },
            pause_generation: 0,
            execution_state: exec_id.clone(),
            memory: mem_id,
            disks: Vec::new(),
            owned_volumes: Vec::new(),
            devices: Vec::new(),
            resources: Vec::new(),
            requires: Vec::new(),
        };
        fs::write(
            closure.join("checkpoint.json"),
            checkpoint.to_canonical_bytes().unwrap(),
        )
        .unwrap();
        // A tampered loose sidecar must be ignored in favor of checkpoint.json's execution_state.
        fs::write(
            closure.join(UNKERNEL_CHECKPOINT_MANIFEST),
            r#"{"backend":"wasm","version":99}"#,
        )
        .unwrap();

        let make_config = |disks: Vec<DiskMountSpec>,
                           mounts: Vec<BootstrapDiskMount>,
                           unavailable: BTreeMap<String, String>| {
            let mut config = minimal_config(dir.path());
            config.vm.rootfs_vmdk = Some(lower.clone());
            config.vm.rootfs_upper = Some(upper.clone());
            config.vm.rootfs_upper_spec = None;
            config.vm.mounts.clear();
            config.vm.file_mounts.clear();
            config.vm.disks = disks;
            config.vm.bootstrap = GuestBootstrap {
                disk_mounts: mounts,
                ..GuestBootstrap::default()
            };
            config.vm.checkpoint_restore = Some(CheckpointRestoreConfig {
                closure: closure.clone(),
                checkpoint_root: ObjectId::from_bytes(&checkpoint.to_canonical_bytes().unwrap())
                    .unwrap()
                    .to_string(),
                checkpoint_id: "cp-topo".into(),
                memory_descriptor: false,
                local_branch: false,
                forked: false,
                network_gateway_mac: None,
                external_mount_policy: Default::default(),
                external_mounts: Vec::new(),
                unavailable_disks: unavailable,
            });
            config
        };

        let spec_a = |path: PathBuf, ro: bool, owned: bool| DiskMountSpec {
            id: "named_a".into(),
            host: path,
            layers: Vec::new(),
            guest: "/mnt/a".into(),
            format: DiskImageFormat::Raw,
            fstype: Some("ext4".into()),
            readonly: ro,
            snapshot_owned: true,
            lifecycle_owned: owned,
        };
        let spec_b = |path: PathBuf, ro: bool, owned: bool| DiskMountSpec {
            id: "owned_b".into(),
            host: path,
            layers: Vec::new(),
            guest: "/mnt/b".into(),
            format: DiskImageFormat::Raw,
            fstype: Some("ext4".into()),
            readonly: ro,
            snapshot_owned: true,
            lifecycle_owned: owned,
        };
        let mount_a = |fstype: &str, flags: BootstrapMountFlags| BootstrapDiskMount {
            id: "named_a".into(),
            guest_path: "/mnt/a".into(),
            fstype: Some(fstype.into()),
            flags,
        };
        let mount_b = || BootstrapDiskMount {
            id: "owned_b".into(),
            guest_path: "/mnt/b".into(),
            fstype: Some("ext4".into()),
            flags: BootstrapMountFlags::default(),
        };

        let backend = UnkernelBackend::new();

        // 1. Reversed launch order (owned_b before named_a) still binds captured slots wdc/wdd.
        let reversed = make_config(
            vec![
                spec_b(disk_b.clone(), false, true),
                spec_a(disk_a.clone(), false, false),
            ],
            vec![mount_b(), mount_a("ext4", BootstrapMountFlags::default())],
            BTreeMap::new(),
        );
        let mut wrong = make_config(vec![], vec![], BTreeMap::new());
        wrong.vm.checkpoint_restore.as_mut().unwrap().checkpoint_id = "different".into();
        assert!(UnkernelBackend::resolve_restore(&wrong).is_err());
        let request = wrong.vm.checkpoint_restore.as_mut().unwrap();
        request.checkpoint_id = checkpoint.checkpoint_id.clone();
        request.checkpoint_root = ObjectId::from_bytes(b"different root").unwrap().to_string();
        assert!(UnkernelBackend::resolve_restore(&wrong).is_err());

        let admitted = UnkernelBackend::resolve_restore(&reversed)
            .unwrap()
            .unwrap();
        let root_path = closure.join("checkpoint.json");
        fs::remove_file(&root_path).unwrap();
        fs::write(
            closure.join(UNKERNEL_CHECKPOINT_MANIFEST),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        assert!(UnkernelBackend::resolve_restore(&reversed).is_err());
        let plan = backend
            .translate_admitted(&reversed, &endpoints(), Some(&admitted))
            .unwrap();
        assert_eq!(plan.spec.restore_snapshot, Some(admitted.memory));
        assert_eq!(plan.spec.restore_memory_bytes, Some(6));
        assert_eq!(
            plan.spec.restore_memory_sha256.as_deref(),
            Some(memory.hex())
        );
        assert_eq!(plan.spec.disks[2].size_bytes, Some(16384));
        fs::write(root_path, checkpoint.to_canonical_bytes().unwrap()).unwrap();
        let plan = backend.translate(&reversed, &endpoints()).unwrap();
        assert_eq!(plan.root_guest_name.as_deref(), Some("wdb"));
        assert_eq!(
            plan.disk_guest_names.get("named_a").map(String::as_str),
            Some("wdc")
        );
        assert_eq!(
            plan.disk_guest_names.get("owned_b").map(String::as_str),
            Some("wdd")
        );
        assert_eq!(plan.spec.disks[2].guest_name, "wdc");
        assert_eq!(plan.spec.disks[2].path, disk_a);
        assert!(!plan.spec.disks[2].rebindable);
        assert_eq!(plan.spec.disks[3].guest_name, "wdd");
        assert_eq!(plan.spec.disks[3].path, disk_b);
        assert!(plan.spec.disks[3].rebindable);

        // 2. Relaxed unavailable external disk emits an unavailable ErrorBlockDevice placeholder.
        let relaxed = make_config(
            vec![spec_b(disk_b.clone(), false, true)],
            vec![mount_b()],
            BTreeMap::from([("named_a".into(), "/mnt/a".into())]),
        );
        let plan = backend.translate(&relaxed, &endpoints()).unwrap();
        assert_eq!(plan.spec.disks[2].guest_name, "wdc");
        assert!(plan.spec.disks[2].unavailable);
        assert_eq!(plan.spec.disks[2].size_bytes, Some(16384));
        assert!(plan.spec.disks[2].path.as_os_str().is_empty());
        assert!(!plan.spec.disks[2].rebindable);
        assert_eq!(plan.unavailable_disk_slots.len(), 1);
        assert_eq!(plan.unavailable_disk_slots[0].device_id, "named_a");
        assert_eq!(plan.unavailable_disk_slots[0].guest_path, "/mnt/a");
        assert_eq!(plan.spec.disks[3].guest_name, "wdd");
        assert!(!plan.spec.disks[3].unavailable);

        // 3. Mismatched capacity (smaller & larger), readonly, ownership, fstype, flags, extra, missing.
        let noexec_flags = BootstrapMountFlags {
            noexec: true,
            ..BootstrapMountFlags::default()
        };
        for (label, cfg) in [
            (
                "smaller capacity",
                make_config(
                    vec![
                        spec_a(disk_small, false, false),
                        spec_b(disk_b.clone(), false, true),
                    ],
                    vec![mount_a("ext4", BootstrapMountFlags::default()), mount_b()],
                    BTreeMap::new(),
                ),
            ),
            (
                "larger capacity",
                make_config(
                    vec![
                        spec_a(disk_large, false, false),
                        spec_b(disk_b.clone(), false, true),
                    ],
                    vec![mount_a("ext4", BootstrapMountFlags::default()), mount_b()],
                    BTreeMap::new(),
                ),
            ),
            (
                "readonly mismatch",
                make_config(
                    vec![
                        spec_a(disk_a.clone(), true, false),
                        spec_b(disk_b.clone(), false, true),
                    ],
                    vec![mount_a("ext4", BootstrapMountFlags::default()), mount_b()],
                    BTreeMap::new(),
                ),
            ),
            (
                "ownership mismatch",
                make_config(
                    vec![
                        spec_a(disk_a.clone(), false, true),
                        spec_b(disk_b.clone(), false, true),
                    ],
                    vec![mount_a("ext4", BootstrapMountFlags::default()), mount_b()],
                    BTreeMap::new(),
                ),
            ),
            (
                "fstype mismatch",
                make_config(
                    vec![
                        spec_a(disk_a.clone(), false, false),
                        spec_b(disk_b.clone(), false, true),
                    ],
                    vec![mount_a("xfs", BootstrapMountFlags::default()), mount_b()],
                    BTreeMap::new(),
                ),
            ),
            (
                "mount flags mismatch",
                make_config(
                    vec![
                        spec_a(disk_a.clone(), false, false),
                        spec_b(disk_b.clone(), false, true),
                    ],
                    vec![mount_a("ext4", noexec_flags), mount_b()],
                    BTreeMap::new(),
                ),
            ),
            (
                "missing required disk",
                make_config(
                    vec![spec_b(disk_b.clone(), false, true)],
                    vec![mount_b()],
                    BTreeMap::new(),
                ),
            ),
            (
                "extra uncaptured disk",
                make_config(
                    vec![
                        spec_a(disk_a.clone(), false, false),
                        spec_b(disk_b.clone(), false, true),
                        DiskMountSpec {
                            id: "extra_c".into(),
                            host: disk_a,
                            layers: Vec::new(),
                            guest: "/mnt/c".into(),
                            format: DiskImageFormat::Raw,
                            fstype: Some("ext4".into()),
                            readonly: false,
                            snapshot_owned: true,
                            lifecycle_owned: false,
                        },
                    ],
                    vec![mount_a("ext4", BootstrapMountFlags::default()), mount_b()],
                    BTreeMap::new(),
                ),
            ),
        ] {
            let err = backend.translate(&cfg, &endpoints()).expect_err(label);
            assert!(!err.to_string().is_empty(), "{label} must return an error");
        }

        // 4. Raw snapshot restore (without checkpoint manifest) refuses additional disks.
        let mut raw_restore_cfg = minimal_config(dir.path());
        raw_restore_cfg.vm.rootfs_vmdk = Some(lower.clone());
        raw_restore_cfg.vm.rootfs_upper = Some(upper.clone());
        raw_restore_cfg.vm.disks = vec![spec_b(disk_b.clone(), false, true)];
        let mut raw_endpoints = endpoints();
        raw_endpoints.restore_snapshot = Some(closure.join(UNKERNEL_CHECKPOINT_MEMORY));
        let err = backend
            .translate(&raw_restore_cfg, &raw_endpoints)
            .expect_err("raw restore with extra disks must fail");
        assert!(err.to_string().contains("checkpoint manifest"));

        // The memory object can have the expected size but the wrong contents.
        fs::write(store.object_path(&memory), b"edited").unwrap();
        let err = backend
            .translate(&reversed, &endpoints())
            .expect_err("tampered memory");
        assert!(err.to_string().contains("digest mismatch"));
        fs::write(store.object_path(&memory), b"memory").unwrap();

        // 5. Tampered execution_state object fails digest verification against checkpoint.json.
        fs::write(
            store.object_path(&exec_id),
            r#"{"backend":"wasm","version":1,"checkpoint_id":"tampered","memory_file":"memory.snap","memory_bytes":6,"cpus":1,"memory_mib":256,"disks":[]}"#,
        )
        .unwrap();
        let err = backend
            .translate(&reversed, &endpoints())
            .expect_err("tampered execution_state object must fail digest verification");
        assert!(err.to_string().contains("digest mismatch"));
    }

    #[test]
    fn env_restore_validates_directory_topology_and_rejects_raw_with_extra_disks() {
        const CHILD_GUARD: &str = "MSB_TEST_ENV_RESTORE_CHILD";
        if env::var_os(CHILD_GUARD).is_none() {
            let exe = env::current_exe().unwrap();
            let status = Command::new(exe)
                .args([
                    "--exact",
                    "runner::backend::unkernel::tests::env_restore_validates_directory_topology_and_rejects_raw_with_extra_disks",
                    "--test-threads=1",
                ])
                .env(CHILD_GUARD, "1")
                .status()
                .unwrap();
            assert!(
                status.success(),
                "isolated env-restore test subprocess failed"
            );
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let lower = dir.path().join("lower.vmdk");
        let upper = dir.path().join("upper.ext4");
        let extra = dir.path().join("extra.raw");
        let raw_snap = dir.path().join("raw.snap");
        fs::write(&lower, vec![0u8; 4096]).unwrap();
        fs::write(&upper, vec![0u8; 4096]).unwrap();
        fs::write(&extra, vec![0u8; 16384]).unwrap();
        fs::write(&raw_snap, b"raw-memory").unwrap();

        let mut cfg = minimal_config(dir.path());
        cfg.vm.rootfs_vmdk = Some(lower);
        cfg.vm.rootfs_upper = Some(upper);
        cfg.vm.mounts.clear();
        cfg.vm.file_mounts.clear();
        cfg.vm.disks = vec![DiskMountSpec {
            id: "extra".into(),
            host: extra,
            layers: Vec::new(),
            guest: "/mnt/extra".into(),
            format: DiskImageFormat::Raw,
            fstype: Some("ext4".into()),
            readonly: false,
            snapshot_owned: true,
            lifecycle_owned: false,
        }];
        cfg.vm.bootstrap = GuestBootstrap {
            disk_mounts: vec![BootstrapDiskMount {
                id: "extra".into(),
                guest_path: "/mnt/extra".into(),
                fstype: Some("ext4".into()),
                flags: BootstrapMountFlags::default(),
            }],
            ..GuestBootstrap::default()
        };

        let backend = UnkernelBackend::new();
        // SAFETY: isolated single-threaded child test process.
        unsafe { env::set_var(ENV_UNKERNEL_RESTORE, &raw_snap) };
        let err = backend
            .translate(&cfg, &endpoints())
            .expect_err("MSB_WASM_RESTORE raw file with extra disks must fail");
        assert!(err.to_string().contains("checkpoint manifest"));

        let cp_dir = dir.path().join("cp");
        fs::create_dir_all(&cp_dir).unwrap();
        fs::write(cp_dir.join(UNKERNEL_CHECKPOINT_MEMORY), b"memory").unwrap();
        let manifest = UnkernelCheckpointManifest {
            backend: AGENT_BACKEND_WASM.into(),
            version: 1,
            checkpoint_id: "cp-env".into(),
            memory_file: UNKERNEL_CHECKPOINT_MEMORY.into(),
            memory_bytes: 6,
            cpus: 1,
            memory_mib: 256,
            live_cpus: None,
            live_memory_mib: None,
            actual_cpus: None,
            actual_memory_mib: None,
            workload_frozen: true,
            freeze_attempt: Some("cp-env".into()),
            disks: vec![UnkernelDiskTopologyEntry {
                device_id: "extra".into(),
                guest_name: "wdc".into(),
                guest_path: "/mnt/extra".into(),
                capacity_bytes: 8192,
                readonly: false,
                lifecycle_owned: false,
                fstype: Some("ext4".into()),
                mount_flags: BootstrapMountFlags::default(),
            }],
        };
        fs::write(
            cp_dir.join(UNKERNEL_CHECKPOINT_MANIFEST),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        // SAFETY: isolated single-threaded child test process.
        unsafe { env::set_var(ENV_UNKERNEL_RESTORE, &cp_dir) };
        let err = backend
            .translate(&cfg, &endpoints())
            .expect_err("MSB_WASM_RESTORE dir must reject mismatched disk capacity");
        assert!(err.to_string().contains("virtual capacity"));
        // SAFETY: isolated single-threaded child test process.
        unsafe { env::remove_var(ENV_UNKERNEL_RESTORE) };
    }
}
