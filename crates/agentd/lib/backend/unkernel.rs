//! `unkernel` (Linux-on-WebAssembly) guest backend implementation.
//!
//! Uses `kwvsock` (`AF_VSOCK` `SOCK_STREAM`) for the agent control and bulk
//! channels, 9P2000.L over `AF_VSOCK` (or `tmpfs` for `/.msb`) for host shares,
//! `kwblk` (`/dev/wd*`) for block devices, and IPv4-only `kwnet` defaults.

use std::fs::{self, File};
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::str::FromStr;
use std::thread;
use std::time::{Duration, Instant};

use microsandbox_protocol::{
    AGENT_ASLR_CMDLINE_PREFIX, AGENT_P9_FS_TYPE, AGENT_P9_RESUME_CMDLINE,
    AGENT_ROOTFS_SHARE_CMDLINE_PREFIX, AGENT_RUNTIME_FS_CMDLINE_PREFIX,
    AGENT_VSOCK_9P_PORT_CMDLINE_PREFIX, AGENT_VSOCK_9P_PORT_DEFAULT,
    AGENT_VSOCK_BULK_PORT_CMDLINE_PREFIX, AGENT_VSOCK_BULK_PORT_DEFAULT,
    AGENT_VSOCK_CONTROL_PORT_CMDLINE_PREFIX, AGENT_VSOCK_CONTROL_PORT_DEFAULT, AgentBackend,
};
use nix::mount::{self, MsFlags};

use super::{GuestBackend, HostShareFs};
use crate::error::{AgentdError, AgentdResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Maximum time to wait for the host vsock listener on the primary control port.
const CONTROL_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum time to wait for the host 9p vsock listener when mounting a share.
const P9_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Backoff between vsock connect retries while the host finishes attaching listeners.
const VSOCK_CONNECT_RETRY_INTERVAL: Duration = Duration::from_millis(10);

/// Fixed 9P2000.L mount options matching `unkernel`'s `kw9p` / `js/core/9p.ts`.
const P9_MOUNT_OPTIONS: &str =
    "version=9p2000.L,cache=readahead,metatimeout=1000,noxattr,access=client,msize=131072";

/// Uncached 9P2000.L mount options for isolated single-file bind mounts so a
/// pinned single-file inode never retains a stale size or pagecache across remaps.
const P9_SINGLE_FILE_MOUNT_OPTIONS: &str =
    "version=9p2000.L,cache=none,noxattr,access=client,msize=131072";

/// Linux tmpfs filesystem type string.
const TMPFS_FS_TYPE: &str = "tmpfs";

/// Sysctl path controlling guest address-space layout randomization.
const ASLR_SYSCTL_PATH: &str = "/proc/sys/kernel/randomize_va_space";

/// Procfs file present when the running guest kernel has IPv6 enabled.
const PROC_NET_IF_INET6_PATH: &str = "/proc/net/if_inet6";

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

/// Guest VMM backend for `unkernel` WebAssembly Linux kernels.
#[derive(Debug, Clone)]
pub struct UnkernelBackend {
    config: UnkernelConfig,
}

enum MountP9Error {
    Mount(nix::Error),
    Other(AgentdError),
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl UnkernelConfig {
    /// Parse `unkernel`-specific options from a kernel command line string.
    pub fn from_cmdline(cmdline: &str) -> AgentdResult<Self> {
        let mut config = Self::default();

        for token in cmdline.split_whitespace() {
            if let Some(raw) = token.strip_prefix(AGENT_VSOCK_CONTROL_PORT_CMDLINE_PREFIX) {
                config.control_port = parse_port(AGENT_VSOCK_CONTROL_PORT_CMDLINE_PREFIX, raw)?;
            } else if let Some(raw) = token.strip_prefix(AGENT_VSOCK_BULK_PORT_CMDLINE_PREFIX) {
                config.bulk_port = parse_port(AGENT_VSOCK_BULK_PORT_CMDLINE_PREFIX, raw)?;
            } else if let Some(raw) = token.strip_prefix(AGENT_VSOCK_9P_PORT_CMDLINE_PREFIX) {
                config.p9_port = parse_port(AGENT_VSOCK_9P_PORT_CMDLINE_PREFIX, raw)?;
            } else if token == AGENT_P9_RESUME_CMDLINE {
                config.preserve_p9 = true;
            } else if let Some(raw) = token.strip_prefix(AGENT_RUNTIME_FS_CMDLINE_PREFIX) {
                config.runtime_fs = raw.parse()?;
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
}

impl UnkernelBackend {
    /// Create a new `unkernel` backend with the given configuration.
    pub const fn new(config: UnkernelConfig) -> Self {
        Self { config }
    }

    /// Return the parsed `unkernel` backend configuration.
    pub const fn config(&self) -> &UnkernelConfig {
        &self.config
    }

    fn mount_p9_share_raw(
        &self,
        tag: &str,
        target: &str,
        flags: MsFlags,
        options: &str,
    ) -> Result<(), MountP9Error> {
        validate_p9_tag(tag).map_err(MountP9Error::Other)?;

        let sock = connect_host_vsock(self.config.p9_port, P9_CONNECT_TIMEOUT)
            .map_err(MountP9Error::Other)?;
        let raw_fd = sock.as_raw_fd();
        let source = HostShareFs::format_p9_source(tag);
        let data = format!("trans=fd,rfdno={raw_fd},wfdno={raw_fd},aname={tag},{options}");

        // The kernel's 9p client takes its own reference to the socket during mount(2),
        // so dropping `sock` right after mount closes only our userspace descriptor.
        mount::mount(
            Some(source.as_str()),
            target,
            Some(AGENT_P9_FS_TYPE),
            flags,
            Some(data.as_str()),
        )
        .map_err(MountP9Error::Mount)
    }

    fn mount_p9_share(
        &self,
        tag: &str,
        target: &str,
        flags: MsFlags,
        options: &str,
    ) -> AgentdResult<()> {
        self.mount_p9_share_raw(tag, target, flags, options)
            .map_err(|err| self.format_mount_p9_error(tag, target, err))
    }

    fn format_mount_p9_error(&self, tag: &str, target: &str, err: MountP9Error) -> AgentdError {
        match err {
            MountP9Error::Mount(errno) => AgentdError::Init(format!(
                "failed to mount 9p share '{tag}' at {target} via vsock port {}: {errno}",
                self.config.p9_port
            )),
            MountP9Error::Other(err) => err,
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl FromStr for RuntimeFsMode {
    type Err = AgentdError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw {
            AGENT_P9_FS_TYPE => Ok(Self::P9Vsock),
            TMPFS_FS_TYPE => Ok(Self::Tmpfs),
            _ => Err(AgentdError::Config(format!(
                "invalid {AGENT_RUNTIME_FS_CMDLINE_PREFIX}{raw} (expected '{AGENT_P9_FS_TYPE}' or '{TMPFS_FS_TYPE}')"
            ))),
        }
    }
}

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

impl GuestBackend for UnkernelBackend {
    fn kind(&self) -> AgentBackend {
        AgentBackend::Wasm
    }

    fn host_share_fs(&self) -> HostShareFs {
        HostShareFs::P9
    }

    fn open_control_port(&self) -> AgentdResult<File> {
        let fd = connect_host_vsock(self.config.control_port, CONTROL_CONNECT_TIMEOUT)?;
        Ok(File::from(fd))
    }

    fn open_bulk_port(&self, timeout: Duration) -> AgentdResult<File> {
        let fd = connect_host_vsock(self.config.bulk_port, timeout)?;
        Ok(File::from(fd))
    }

    fn mount_runtime_fs(&self, tag: &str, target: &str) -> AgentdResult<()> {
        match self.config.runtime_fs {
            RuntimeFsMode::Tmpfs => {
                match mount::mount(
                    Some(TMPFS_FS_TYPE),
                    target,
                    Some(TMPFS_FS_TYPE),
                    MsFlags::MS_RELATIME,
                    Some("mode=755"),
                ) {
                    Ok(()) | Err(nix::Error::EBUSY) => Ok(()),
                    Err(e) => Err(AgentdError::Init(format!(
                        "failed to mount tmpfs runtime at {target}: {e}"
                    ))),
                }
            }
            RuntimeFsMode::P9Vsock => {
                match self.mount_p9_share_raw(tag, target, MsFlags::empty(), P9_MOUNT_OPTIONS) {
                    Ok(()) | Err(MountP9Error::Mount(nix::Error::EBUSY)) => Ok(()),
                    Err(err) => Err(self.format_mount_p9_error(tag, target, err)),
                }
            }
        }
    }

    fn mount_host_share(&self, tag: &str, target: &str, flags: MsFlags) -> AgentdResult<()> {
        self.mount_p9_share(tag, target, flags, P9_MOUNT_OPTIONS)
    }

    fn mount_single_file_share(&self, tag: &str, target: &str, flags: MsFlags) -> AgentdResult<()> {
        self.mount_p9_share(tag, target, flags, P9_SINGLE_FILE_MOUNT_OPTIONS)
    }

    fn resolve_disk_device(&self, id: &str) -> AgentdResult<String> {
        let candidate = resolve_kwblk_path(id).ok_or_else(|| {
            AgentdError::Init(format!(
                "disk mount: invalid wasm block device id '{id}' (expected 'wd*' or '/dev/wd*')"
            ))
        })?;

        if Path::new(&candidate).exists() {
            return Ok(candidate);
        }

        Err(AgentdError::Init(format!(
            "disk mount: block device {candidate} for id '{id}' does not exist"
        )))
    }

    fn supports_ipv6(&self) -> bool {
        // Stock `unkernel` builds omit `CONFIG_IPV6`, while custom builds may
        // enable it. Probe `/proc/net/if_inet6` dynamically rather than
        // hardcoding a capability guess.
        Path::new(PROC_NET_IF_INET6_PATH).exists()
    }

    fn require_mac_config(&self) -> bool {
        false
    }

    fn supports_upper_metrics(&self) -> bool {
        false
    }

    fn reconnect_control_on_reset(&self) -> bool {
        true
    }

    fn preserves_host_shares(&self) -> bool {
        self.config.preserve_p9
    }

    fn rootfs_share_tag(&self) -> Option<&str> {
        self.config.rootfs_share.as_deref()
    }

    fn tune_kernel(&self) -> AgentdResult<()> {
        let Some(aslr_enabled) = self.config.aslr else {
            return Ok(());
        };

        let value = if aslr_enabled { "2" } else { "0" };
        match fs::write(ASLR_SYSCTL_PATH, value) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(AgentdError::Init(format!(
                "failed to set {ASLR_SYSCTL_PATH}={value}: {err}"
            ))),
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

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

/// Validate that a 9p `aname` tag cannot inject extra mount options.
fn validate_p9_tag(tag: &str) -> AgentdResult<()> {
    if tag.is_empty() || tag.len() > 64 || tag.contains(',') || tag.contains('\0') {
        return Err(AgentdError::Init(format!("invalid 9p mount tag '{tag}'")));
    }
    Ok(())
}

/// Map a `kwblk` identifier (`wda`..`wdp` or `/dev/wda`..`/dev/wdp`) to its device path.
fn resolve_kwblk_path(id: &str) -> Option<String> {
    let name = id.strip_prefix("/dev/").unwrap_or(id);
    if !name.starts_with("wd") || name.len() < 3 {
        return None;
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return None;
    }
    Some(format!("/dev/{name}"))
}

/// Connect an `AF_VSOCK` `SOCK_STREAM` socket to the host (`VMADDR_CID_HOST`) on `port`.
fn connect_host_vsock(port: u32, timeout: Duration) -> AgentdResult<OwnedFd> {
    let deadline = Instant::now() + timeout;

    loop {
        match try_connect_host_vsock(port) {
            Ok(fd) => return Ok(fd),
            Err(err) if is_retryable_vsock_error(&err) && Instant::now() < deadline => {
                thread::sleep(VSOCK_CONNECT_RETRY_INTERVAL);
            }
            Err(err) => {
                return Err(AgentdError::Init(format!(
                    "failed to connect AF_VSOCK to host CID {} port {port}: {err}",
                    libc::VMADDR_CID_HOST
                )));
            }
        }
    }
}

fn is_retryable_vsock_error(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::ECONNREFUSED | libc::EAGAIN | libc::ETIMEDOUT | libc::ECONNRESET)
    )
}

fn try_connect_host_vsock(port: u32) -> io::Result<OwnedFd> {
    // SAFETY: Standard Linux socket(2)/connect(2) syscalls on a zeroed sockaddr_vm.
    unsafe {
        let raw_fd = libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        if raw_fd < 0 {
            return Err(io::Error::last_os_error());
        }

        let fd = OwnedFd::from_raw_fd(raw_fd);
        let mut addr: libc::sockaddr_vm = mem::zeroed();
        addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
        addr.svm_cid = libc::VMADDR_CID_HOST;
        addr.svm_port = port;

        let rc = libc::connect(
            fd.as_raw_fd(),
            (&addr as *const libc::sockaddr_vm).cast::<libc::sockaddr>(),
            mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
        );
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(fd)
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_kwblk_path_accepts_short_and_full_names() {
        assert_eq!(resolve_kwblk_path("wda").as_deref(), Some("/dev/wda"));
        assert_eq!(
            resolve_kwblk_path("/dev/wdb1").as_deref(),
            Some("/dev/wdb1")
        );
        assert_eq!(resolve_kwblk_path("vda"), None);
        assert_eq!(resolve_kwblk_path("../wda"), None);
        assert_eq!(resolve_kwblk_path("wd"), None);
    }

    #[test]
    fn validate_p9_tag_rejects_option_injection() {
        assert!(validate_p9_tag("msb_runtime").is_ok());
        assert!(validate_p9_tag("vol0").is_ok());
        assert!(validate_p9_tag("").is_err());
        assert!(validate_p9_tag("foo,ro").is_err());
    }
}
