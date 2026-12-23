//! `libkrun` guest backend implementation.
//!
//! Uses virtio-serial multiport devices (`agent`, `agent-bulk`), virtiofs for
//! host shares (`/.msb` and user mounts), virtio-blk serial discovery, and
//! full IPv4/IPv6 + MAC interface configuration.

use std::fs::{self, File, OpenOptions};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use microsandbox_protocol::{
    AGENT_BULK_PORT_NAME, AGENT_PORT_NAME, AGENT_VIRTIOFS_FS_TYPE, AgentBackend,
};
use nix::mount::{self, MsFlags};

use super::{GuestBackend, HostShareFs};
use crate::error::{AgentdError, AgentdResult};
use crate::serial;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Number of retries when resolving `/dev/disk/by-id/virtio-<id>`.
const DISK_RESOLVE_RETRIES: u32 = 20;

/// Delay between disk-resolution attempts.
const DISK_RESOLVE_INTERVAL: Duration = Duration::from_millis(10);

/// Delay between bulk virtio-serial port discovery attempts.
const BULK_PORT_POLL_INTERVAL: Duration = Duration::from_millis(10);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Guest VMM backend for `libkrun` microVMs.
#[derive(Debug, Default, Clone, Copy)]
pub struct LibkrunBackend;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl LibkrunBackend {
    /// Create a new `libkrun` backend instance.
    pub const fn new() -> Self {
        Self
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl GuestBackend for LibkrunBackend {
    fn kind(&self) -> AgentBackend {
        AgentBackend::Vm
    }

    fn host_share_fs(&self) -> HostShareFs {
        HostShareFs::VirtioFs
    }

    fn open_control_port(&self) -> AgentdResult<File> {
        let port_path = serial::find_serial_port(AGENT_PORT_NAME)?;

        // Open once with read+write. Virtio-console multiport devices only allow
        // a single open; a second open returns EBUSY.
        Ok(OpenOptions::new().read(true).write(true).open(&port_path)?)
    }

    fn open_bulk_port(&self, timeout: Duration) -> AgentdResult<File> {
        let deadline = Instant::now() + timeout;
        let port_path = loop {
            match serial::find_serial_port(AGENT_BULK_PORT_NAME) {
                Ok(path) => break path,
                Err(_) if Instant::now() < deadline => {
                    thread::sleep(BULK_PORT_POLL_INTERVAL);
                }
                Err(error) => return Err(error),
            }
        };

        Ok(OpenOptions::new().read(true).write(true).open(port_path)?)
    }

    fn mount_runtime_fs(&self, tag: &str, target: &str) -> AgentdResult<()> {
        match mount::mount(
            Some(tag),
            target,
            Some(AGENT_VIRTIOFS_FS_TYPE),
            MsFlags::empty(),
            None::<&str>,
        ) {
            Ok(()) | Err(nix::Error::EBUSY) => Ok(()),
            Err(e) => Err(AgentdError::Init(format!(
                "failed to mount {AGENT_VIRTIOFS_FS_TYPE} runtime tag '{tag}' at {target}: {e}"
            ))),
        }
    }

    fn mount_host_share(&self, tag: &str, target: &str, flags: MsFlags) -> AgentdResult<()> {
        mount::mount(
            Some(tag),
            target,
            Some(AGENT_VIRTIOFS_FS_TYPE),
            flags,
            None::<&str>,
        )
        .map_err(|e| {
            AgentdError::Init(format!(
                "failed to mount {AGENT_VIRTIOFS_FS_TYPE} tag '{tag}' at {target}: {e}"
            ))
        })
    }

    fn resolve_disk_device(&self, id: &str) -> AgentdResult<String> {
        let by_id = format!("/dev/disk/by-id/virtio-{id}");

        for attempt in 0..DISK_RESOLVE_RETRIES {
            if Path::new(&by_id).exists() {
                return Ok(by_id);
            }
            if let Some(dev) = scan_virtio_block_serial(id) {
                return Ok(dev);
            }
            if attempt + 1 < DISK_RESOLVE_RETRIES {
                thread::sleep(DISK_RESOLVE_INTERVAL);
            }
        }

        Err(AgentdError::Init(format!(
            "disk mount: no block device found for id '{id}' \
             (checked /dev/disk/by-id/virtio-{id} and /sys/block/*/serial)"
        )))
    }

    fn supports_ipv6(&self) -> bool {
        true
    }

    fn require_mac_config(&self) -> bool {
        true
    }

    fn supports_upper_metrics(&self) -> bool {
        true
    }
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

/// Walk `/sys/block/vd*` for an entry whose `serial` file matches `id`.
fn scan_virtio_block_serial(id: &str) -> Option<String> {
    let entries = fs::read_dir("/sys/block").ok()?;

    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with("vd") {
            continue;
        }
        let serial_path = entry.path().join("serial");
        let Ok(serial) = fs::read_to_string(&serial_path) else {
            continue;
        };
        if serial.trim() == id {
            return Some(format!("/dev/{name_str}"));
        }
    }

    None
}
