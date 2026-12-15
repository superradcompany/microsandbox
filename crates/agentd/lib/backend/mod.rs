//! Guest-side VMM backend abstraction for `microsandbox-agentd`.
//!
//! Isolates every VMM-specific boundary behind [`GuestBackend`] so core init,
//! networking, and the agent loop stay backend-agnostic:
//!
//! - [`LibkrunBackend`] (`backend/libkrun.rs`): virtio-serial ports, virtiofs
//!   shares, virtio-blk serial discovery, IPv4/IPv6 loopback, and MAC setup.
//! - [`UnkernelBackend`] (`backend/unkernel.rs`): `AF_VSOCK` stream transport,
//!   9P2000.L-over-`AF_VSOCK` (or `tmpfs`) host shares, `kwblk` (`/dev/wd*`)
//!   disk discovery, IPv4-only loopback, and optional `kwnet` MAC tolerance.

mod libkrun;
mod unkernel;

use std::fs::{self, File};
use std::io;
use std::time::Duration;

use microsandbox_protocol::{
    AGENT_ASLR_CMDLINE_PREFIX, AGENT_BACKEND_CMDLINE_PREFIX, AGENT_BACKEND_CMDLINE_WASM,
    AGENT_BACKEND_VM, AGENT_BACKEND_WASM, AGENT_ROOTFS_SHARE_CMDLINE_PREFIX,
    AGENT_RUNTIME_FS_CMDLINE_PREFIX, AGENT_VSOCK_9P_PORT_CMDLINE_PREFIX,
    AGENT_VSOCK_9P_PORT_DEFAULT, AGENT_VSOCK_BULK_PORT_CMDLINE_PREFIX,
    AGENT_VSOCK_BULK_PORT_DEFAULT, AGENT_VSOCK_CONTROL_PORT_CMDLINE_PREFIX,
    AGENT_VSOCK_CONTROL_PORT_DEFAULT,
};
use nix::mount::MsFlags;

use crate::error::{AgentdError, AgentdResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Default kernel command-line path read during early backend selection.
const PROC_CMDLINE_PATH: &str = "/proc/cmdline";

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Backing filesystem mode for the `/.msb` runtime share on `unkernel`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RuntimeFsMode {
    /// Mount `/.msb` from the host over 9P2000.L on `AF_VSOCK`.
    #[default]
    P9Vsock,

    /// Mount an in-guest `tmpfs` at `/.msb` (for hosts without a 9p server).
    Tmpfs,
}

/// Parsed configuration for [`UnkernelBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnkernelConfig {
    /// Host `AF_VSOCK` port for the primary agent control stream.
    pub control_port: u32,

    /// Host `AF_VSOCK` port for the optional dedicated bulk stream.
    pub bulk_port: u32,

    /// Host `AF_VSOCK` port serving 9P2000.L host shares.
    pub p9_port: u32,

    /// The worker preserves live 9P connections and fids across restore.
    pub preserve_p9: bool,

    /// Backing mode for the `/.msb` runtime mount.
    pub runtime_fs: RuntimeFsMode,

    /// Optional explicit override for `/proc/sys/kernel/randomize_va_space`.
    pub aslr: Option<bool>,

    /// Optional 9P2000.L share tag to mount as `/` (direct host-directory bind rootfs).
    pub rootfs_share: Option<String>,
}

/// VMM-specific operations required by `agentd` during boot and runtime.
pub trait GuestBackend: Send + Sync {
    /// Short identifier used in diagnostics (`"vm"` or `"wasm"`).
    fn name(&self) -> &'static str;

    /// Open the primary host↔guest control channel for bootstrap and agent frames.
    fn open_control_port(&self) -> AgentdResult<File>;

    /// Open the optional dedicated bulk channel within `timeout`.
    fn open_bulk_port(&self, timeout: Duration) -> AgentdResult<File>;

    /// Mount the runtime filesystem (`/.msb`) for the given share tag.
    fn mount_runtime_fs(&self, tag: &str, target: &str) -> AgentdResult<()>;

    /// Mount a host-provided directory or single-file staging share by tag.
    fn mount_host_share(&self, tag: &str, target: &str, flags: MsFlags) -> AgentdResult<()>;

    /// Mount an isolated single-file staging share by tag.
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
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Default for UnkernelConfig {
    fn default() -> Self {
        Self {
            control_port: AGENT_VSOCK_CONTROL_PORT_DEFAULT,
            bulk_port: AGENT_VSOCK_BULK_PORT_DEFAULT,
            p9_port: AGENT_VSOCK_9P_PORT_DEFAULT,
            preserve_p9: false,
            runtime_fs: RuntimeFsMode::P9Vsock,
            aslr: None,
            rootfs_share: None,
        }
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

    match selected {
        None | Some(AGENT_BACKEND_VM) | Some("libkrun") => Ok(Box::new(LibkrunBackend::new())),
        Some(AGENT_BACKEND_WASM) | Some(AGENT_BACKEND_CMDLINE_WASM) => {
            let config = parse_unkernel_config(cmdline)?;
            Ok(Box::new(UnkernelBackend::new(config)))
        }
        Some(other) => Err(AgentdError::Config(format!(
            "unsupported guest backend '{other}' (expected '{AGENT_BACKEND_VM}' or '{AGENT_BACKEND_WASM}')"
        ))),
    }
}

/// Parse `unkernel`-specific options from a kernel command line string.
pub fn parse_unkernel_config(cmdline: &str) -> AgentdResult<UnkernelConfig> {
    let mut config = UnkernelConfig::default();

    for token in cmdline.split_whitespace() {
        if let Some(raw) = token.strip_prefix(AGENT_VSOCK_CONTROL_PORT_CMDLINE_PREFIX) {
            config.control_port = parse_port(AGENT_VSOCK_CONTROL_PORT_CMDLINE_PREFIX, raw)?;
        } else if let Some(raw) = token.strip_prefix(AGENT_VSOCK_BULK_PORT_CMDLINE_PREFIX) {
            config.bulk_port = parse_port(AGENT_VSOCK_BULK_PORT_CMDLINE_PREFIX, raw)?;
        } else if let Some(raw) = token.strip_prefix(AGENT_VSOCK_9P_PORT_CMDLINE_PREFIX) {
            config.p9_port = parse_port(AGENT_VSOCK_9P_PORT_CMDLINE_PREFIX, raw)?;
        } else if token == "microsandbox.p9_resume=1" {
            config.preserve_p9 = true;
        } else if let Some(raw) = token.strip_prefix(AGENT_RUNTIME_FS_CMDLINE_PREFIX) {
            config.runtime_fs = match raw {
                "9p" => RuntimeFsMode::P9Vsock,
                "tmpfs" => RuntimeFsMode::Tmpfs,
                _ => {
                    return Err(AgentdError::Config(format!(
                        "invalid {AGENT_RUNTIME_FS_CMDLINE_PREFIX}{raw} (expected '9p' or 'tmpfs')"
                    )));
                }
            };
        } else if let Some(raw) = token.strip_prefix(AGENT_ROOTFS_SHARE_CMDLINE_PREFIX) {
            if raw.is_empty() {
                return Err(AgentdError::Config(format!(
                    "{AGENT_ROOTFS_SHARE_CMDLINE_PREFIX} requires a non-empty share tag"
                )));
            }
            config.rootfs_share = Some(raw.to_owned());
        } else if let Some(raw) = token.strip_prefix(AGENT_ASLR_CMDLINE_PREFIX) {
            config.aslr = Some(match raw {
                "0" => false,
                "1" => true,
                _ => {
                    return Err(AgentdError::Config(format!(
                        "invalid {AGENT_ASLR_CMDLINE_PREFIX}{raw} (expected '0' or '1')"
                    )));
                }
            });
        }
    }

    Ok(config)
}

fn parse_port(prefix: &str, raw: &str) -> AgentdResult<u32> {
    let port = raw
        .parse::<u32>()
        .map_err(|_| AgentdError::Config(format!("invalid port value for {prefix}{raw}")))?;
    if port == 0 {
        return Err(AgentdError::Config(format!(
            "port value for {prefix} must be non-zero"
        )));
    }
    Ok(port)
}

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

pub use libkrun::LibkrunBackend;
pub use unkernel::UnkernelBackend;

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn from_cmdline_defaults_to_libkrun() {
        let backend = from_cmdline("console=hvc0 quiet").unwrap();
        assert_eq!(backend.name(), "vm");
        assert!(backend.supports_ipv6());
        assert!(backend.require_mac_config());
    }

    #[test]
    fn from_cmdline_selects_unkernel_with_defaults() {
        let backend = from_cmdline("console=hvc0 microsandbox.backend=unkernel").unwrap();
        assert_eq!(backend.name(), "wasm");
        assert_eq!(
            backend.supports_ipv6(),
            Path::new("/proc/net/if_inet6").exists()
        );
        assert!(!backend.require_mac_config());
    }

    #[test]
    fn from_cmdline_rejects_unknown_backend() {
        let err = from_cmdline("microsandbox.backend=qemu").err().unwrap();
        assert!(err.to_string().contains("unsupported guest backend 'qemu'"));
    }

    #[test]
    fn parse_unkernel_config_reads_overrides() {
        let cfg = parse_unkernel_config(
            "microsandbox.backend=unkernel \
             microsandbox.vsock_control_port=6000 \
             microsandbox.vsock_bulk_port=6001 \
             microsandbox.vsock_9p_port=1564 \
             microsandbox.runtime_fs=tmpfs \
             microsandbox.aslr=0",
        )
        .unwrap();

        assert_eq!(cfg.control_port, 6000);
        assert_eq!(cfg.bulk_port, 6001);
        assert_eq!(cfg.p9_port, 1564);
        assert_eq!(cfg.runtime_fs, RuntimeFsMode::Tmpfs);
        assert_eq!(cfg.aslr, Some(false));
    }

    #[test]
    fn parse_unkernel_config_rejects_zero_port_and_bad_runtime_fs() {
        assert!(parse_unkernel_config("microsandbox.vsock_control_port=0").is_err());
        assert!(parse_unkernel_config("microsandbox.runtime_fs=virtiofs").is_err());
        assert!(parse_unkernel_config("microsandbox.aslr=maybe").is_err());
    }
}
