//! Shared guest backend trait, host-share filesystem discriminant, and `/proc/cmdline` dispatch.

use std::fs::{self, File};
use std::io;
use std::time::Duration;

#[cfg(feature = "wasm")]
use microsandbox_protocol::AGENT_P9_FS_TYPE;
#[cfg(feature = "wasm")]
use microsandbox_protocol::AGENT_P9_MOUNT_SOURCE_PREFIX;
use microsandbox_protocol::{
    AGENT_BACKEND_CMDLINE_PREFIX, AGENT_BACKEND_VM, AGENT_BACKEND_WASM, AGENT_VIRTIOFS_FS_TYPE,
    AgentBackend,
};
use nix::mount::MsFlags;

use super::libkrun::LibkrunBackend;
#[cfg(feature = "wasm")]
use super::unkernel::{UnkernelBackend, UnkernelConfig};
use crate::error::{AgentdError, AgentdResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Default kernel command-line path read during early backend selection.
const PROC_CMDLINE_PATH: &str = "/proc/cmdline";

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Guest filesystem type used to mount host-exported shares.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HostShareFs {
    /// Virtiofs host shares (`libkrun`).
    #[default]
    VirtioFs,

    /// 9P2000.L over `AF_VSOCK` host shares (`unkernel` / Wasm).
    #[cfg(feature = "wasm")]
    P9,
}

/// VMM-specific operations required by `agentd` during boot and runtime.
pub trait GuestBackend: Send + Sync {
    /// Typed backend discriminant (`Vm` or `Wasm`).
    fn kind(&self) -> AgentBackend;

    /// Short identifier used in diagnostics (`"vm"` or `"wasm"`).
    fn name(&self) -> &'static str {
        self.kind().as_str()
    }

    /// Guest filesystem kind used for host-exported directory and file shares.
    fn host_share_fs(&self) -> HostShareFs;

    /// Open the primary host↔guest control channel for bootstrap and agent frames.
    fn open_control_port(&self) -> AgentdResult<File>;

    /// Open the optional dedicated bulk channel within `timeout`.
    fn open_bulk_port(&self, timeout: Duration) -> AgentdResult<File>;

    /// Mount the runtime filesystem (`/.msb`) for the given share tag.
    fn mount_runtime_fs(&self, tag: &str, target: &str) -> AgentdResult<()>;

    /// Mount a host-provided directory or single-file staging share by tag.
    fn mount_host_share(&self, tag: &str, target: &str, flags: MsFlags) -> AgentdResult<()>;

    /// Mount an isolated single-file staging share by tag.
    ///
    /// Defaults to [`Self::mount_host_share`]; backends with loose metadata
    /// caching override this so pinned single-file inodes refresh immediately.
    fn mount_single_file_share(&self, tag: &str, target: &str, flags: MsFlags) -> AgentdResult<()> {
        self.mount_host_share(tag, target, flags)
    }

    /// Resolve a user disk-mount identifier to a guest block-device path.
    fn resolve_disk_device(&self, id: &str) -> AgentdResult<String>;

    /// Whether the guest kernel supports IPv6 loopback and interface addresses.
    fn supports_ipv6(&self) -> bool;

    /// Whether failing `SIOCSIFHWADDR` with `EOPNOTSUPP` is fatal on this backend.
    fn require_mac_config(&self) -> bool;

    /// Whether the guest kernel exposes `/sys/kernel/msb_metrics/upper_path`.
    fn supports_upper_metrics(&self) -> bool;

    /// Whether a host control-channel disconnect (`EOF` / `ECONNRESET` / `EPIPE`)
    /// should reconnect via [`open_control_port`](Self::open_control_port) and
    /// re-advertise `core.ready` (used by `unkernel` snapshot restore, where
    /// `kwvsock` resets guest streams).
    fn reconnect_control_on_reset(&self) -> bool {
        false
    }

    /// Whether restored host shares retain their original guest mounts.
    fn preserves_host_shares(&self) -> bool {
        false
    }

    /// Optional host share tag to mount and pivot into as `/` when no block root is configured.
    fn rootfs_share_tag(&self) -> Option<&str> {
        None
    }

    /// Apply optional backend-specific kernel tuning once `/proc` is mounted.
    fn tune_kernel(&self) -> AgentdResult<()> {
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl HostShareFs {
    /// Linux mount filesystem type string (`"virtiofs"` or `"9p"`).
    pub const fn fs_type(self) -> &'static str {
        match self {
            Self::VirtioFs => AGENT_VIRTIOFS_FS_TYPE,
            #[cfg(feature = "wasm")]
            Self::P9 => AGENT_P9_FS_TYPE,
        }
    }

    /// Extract a host-share tag from a `/proc/self/mountinfo` filesystem type and mount source.
    ///
    /// Returns `None` unless `kind` matches this backend's share filesystem and, for 9P shares,
    /// `source` carries the `kw9p:` prefix.
    pub fn extract_mount_tag<'a>(self, kind: &str, source: &'a str) -> Option<&'a str> {
        if kind != self.fs_type() {
            return None;
        }

        match self {
            Self::VirtioFs => Some(source),
            #[cfg(feature = "wasm")]
            Self::P9 => source.strip_prefix(AGENT_P9_MOUNT_SOURCE_PREFIX),
        }
    }

    /// Format the mount source string for a 9P host share (`kw9p:<tag>`).
    #[cfg(feature = "wasm")]
    pub fn format_p9_source(tag: &str) -> String {
        format!("{AGENT_P9_MOUNT_SOURCE_PREFIX}{tag}")
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Detect the active guest VMM backend from `/proc/cmdline`.
///
/// Defaults to [`LibkrunBackend`] when no explicit `microsandbox.backend=` token
/// is present so existing libkrun launches remain unchanged.
pub fn detect() -> AgentdResult<Box<dyn GuestBackend>> {
    let cmdline = match fs::read_to_string(PROC_CMDLINE_PATH) {
        Ok(contents) => contents,
        Err(err) if err.kind() == io::ErrorKind::NotFound => String::new(),
        Err(err) => {
            return Err(AgentdError::Init(format!(
                "failed to read {PROC_CMDLINE_PATH}: {err}"
            )));
        }
    };

    from_cmdline(&cmdline)
}

/// Construct the [`GuestBackend`] selected by a kernel command line string.
pub fn from_cmdline(cmdline: &str) -> AgentdResult<Box<dyn GuestBackend>> {
    let mut selected: Option<&str> = None;

    for token in cmdline.split_whitespace() {
        if let Some(value) = token.strip_prefix(AGENT_BACKEND_CMDLINE_PREFIX) {
            selected = Some(value);
        }
    }

    let Some(raw) = selected else {
        return Ok(Box::new(LibkrunBackend::new()));
    };

    match AgentBackend::parse_cmdline_value(raw) {
        Some(AgentBackend::Vm) => Ok(Box::new(LibkrunBackend::new())),
        #[cfg(feature = "wasm")]
        Some(AgentBackend::Wasm) => {
            let config = UnkernelConfig::from_cmdline(cmdline)?;
            Ok(Box::new(UnkernelBackend::new(config)))
        }
        #[cfg(not(feature = "wasm"))]
        Some(AgentBackend::Wasm) => Err(AgentdError::Config(format!(
            "guest backend '{AGENT_BACKEND_WASM}' is not enabled in this agentd build"
        ))),
        None => Err(AgentdError::Config(format!(
            "unsupported guest backend '{raw}' (expected '{AGENT_BACKEND_VM}' or '{AGENT_BACKEND_WASM}')"
        ))),
    }
}
