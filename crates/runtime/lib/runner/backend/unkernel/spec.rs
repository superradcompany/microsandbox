//! Serializable worker launch specifications, disk topology, and checkpoint manifests.

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

use microsandbox_protocol::bootstrap::{BootstrapMountFlags, GuestBootstrap};
use microsandbox_types::VsockSocketType;
use msb_krun::DiskImageFormat;
use serde::{Deserialize, Serialize};

use crate::RuntimeError;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Metadata filename written inside an `unkernel` checkpoint directory.
pub const UNKERNEL_CHECKPOINT_MANIFEST: &str = "unkernel-checkpoint.json";

/// Encoded `unkernel` VM memory snapshot filename inside a checkpoint directory.
pub const UNKERNEL_CHECKPOINT_MEMORY: &str = "unkernel-memory.bin";

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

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
    /// to host Unix datagram sockets via [`super::VsockDgramStreamBridge`].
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

    /// Captured additional disk slots instantiated as error-serving placeholders under
    /// [`microsandbox_types::ExternalMountRestorePolicy::Relaxed`].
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

/// Wire format tag for block device images attached to `unkernel`'s `kwblk` driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UnkernelDiskFormat {
    /// Flat raw block image (`"raw"`).
    Raw,

    /// VMDK descriptor/image (`"vmdk"`).
    Vmdk,

    /// QCOW2 copy-on-write image (`"qcow2"`).
    Qcow2,

    /// Error-serving placeholder slot with no host backing (`"unavailable"`).
    Unavailable,
}

/// One layer in a block device dependency chain (ordered oldest base to active head).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnkernelDiskLayerSpec {
    /// Absolute host path to this layer image.
    pub path: PathBuf,

    /// Disk image format (`"raw"`, `"vmdk"`, or `"qcow2"`).
    pub format: UnkernelDiskFormat,
}

/// One block device entry attached to `unkernel`'s `kwblk` driver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnkernelDiskSpec {
    /// Guest block device name (`wda`, `wdb`, ...).
    pub guest_name: String,

    /// Absolute host path to the active (head) disk image or VMDK descriptor.
    pub path: PathBuf,

    /// Disk format (`"raw"`, `"vmdk"`, `"qcow2"`, or `"unavailable"`).
    pub format: UnkernelDiskFormat,

    /// Whether writes are disallowed.
    pub readonly: bool,

    /// Optional complete ordered oldest-to-head layer chain (for multi-layer `qcow2` overlays).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub layers: Vec<UnkernelDiskLayerSpec>,

    /// When true, this slot is an error-serving placeholder under relaxed checkpoint restore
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

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl UnkernelDiskFormat {
    /// Return the stable lowercase wire identifier for this disk format.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Vmdk => "vmdk",
            Self::Qcow2 => "qcow2",
            Self::Unavailable => "unavailable",
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl From<DiskImageFormat> for UnkernelDiskFormat {
    fn from(format: DiskImageFormat) -> Self {
        match format {
            DiskImageFormat::Raw => Self::Raw,
            DiskImageFormat::Vmdk => Self::Vmdk,
            DiskImageFormat::Qcow2 => Self::Qcow2,
        }
    }
}

impl FromStr for UnkernelDiskFormat {
    type Err = RuntimeError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim() {
            "raw" => Ok(Self::Raw),
            "vmdk" => Ok(Self::Vmdk),
            "qcow2" => Ok(Self::Qcow2),
            "unavailable" => Ok(Self::Unavailable),
            other => Err(RuntimeError::Custom(format!(
                "unsupported wasm disk format '{other}'"
            ))),
        }
    }
}

impl fmt::Display for UnkernelDiskFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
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

const fn is_stream_socket_type(ty: &VsockSocketType) -> bool {
    matches!(ty, VsockSocketType::Stream)
}
