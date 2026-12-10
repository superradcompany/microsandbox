//! Host-side VMM backend abstraction for `microsandbox-runtime`.
//!
//! Mirrors `crates/agentd/lib/backend/` on the host side so every VMM-specific
//! boundary lives behind [`VmBackend`]:
//!
//! - [`LibkrunBackend`] (`backend/libkrun.rs`): in-process `msb_krun` hardware
//!   virtualization (the default).
//! - [`UnkernelBackend`] (`backend/unkernel.rs`): out-of-process `unkernel`
//!   WebAssembly Linux runner, translating the exact same `LaunchConfig` /
//!   [`crate::vm::Config`] into an [`UnkernelLaunchSpec`] and bridging
//!   `AF_VSOCK` into [`crate::console::ConsoleSharedState`] so
//!   [`crate::relay::AgentRelay`] and every SDK work identically.

mod libkrun;
mod unkernel;

use std::env;

use microsandbox_protocol::{AGENT_BACKEND_LIBKRUN, AGENT_BACKEND_UNKERNEL};

use crate::vm::Config;
use crate::{RuntimeError, RuntimeResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Preferred environment variable selecting the execution runtime (`libkrun` or `unkernel`).
pub const ENV_RUNTIME: &str = "MSB_RUNTIME";

/// Legacy alias environment variable selecting the host VMM backend (`libkrun` or `unkernel`).
pub const ENV_VM_BACKEND: &str = "MSB_VM_BACKEND";

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Host VMM implementation selected for a sandbox run.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum VmBackendKind {
    /// Hardware-virtualized `libkrun` microVM (default).
    #[default]
    Libkrun,

    /// WebAssembly Linux kernel (`unkernel`) running unmodified `aarch64` `agentd`.
    Unkernel,
}

/// Host-side VMM capability validation and metadata boundary.
pub trait VmBackend: Send + Sync {
    /// Stable backend identifier (`"libkrun"` or `"unkernel"`).
    fn name(&self) -> &'static str;

    /// Backend kind discriminant.
    fn kind(&self) -> VmBackendKind;

    /// Validate that every requested feature in `config` is supported by this
    /// backend, failing explicitly before any runtime state is mutated.
    fn validate(&self, config: &Config) -> RuntimeResult<()>;
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl VmBackendKind {
    /// Parse a backend name (`"libkrun"` or `"unkernel"`).
    pub fn parse(raw: &str) -> RuntimeResult<Self> {
        match raw.trim() {
            AGENT_BACKEND_LIBKRUN => Ok(Self::Libkrun),
            AGENT_BACKEND_UNKERNEL => Ok(Self::Unkernel),
            other => Err(RuntimeError::Custom(format!(
                "unsupported VM backend '{other}' (expected '{AGENT_BACKEND_LIBKRUN}' or '{AGENT_BACKEND_UNKERNEL}')"
            ))),
        }
    }

    /// Resolve the backend from [`ENV_RUNTIME`] (falling back to [`ENV_VM_BACKEND`]),
    /// defaulting to [`Self::Libkrun`].
    pub fn from_env() -> RuntimeResult<Self> {
        for key in [ENV_RUNTIME, ENV_VM_BACKEND] {
            match env::var(key) {
                Ok(raw) if !raw.trim().is_empty() => return Self::parse(&raw),
                Ok(_) | Err(env::VarError::NotPresent) => continue,
                Err(env::VarError::NotUnicode(_)) => {
                    return Err(RuntimeError::Custom(format!("{key} must be valid UTF-8")));
                }
            }
        }
        Ok(Self::Libkrun)
    }

    /// Return the stable string name for this backend.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Libkrun => AGENT_BACKEND_LIBKRUN,
            Self::Unkernel => AGENT_BACKEND_UNKERNEL,
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Construct the [`VmBackend`] implementation for `kind`.
pub fn for_kind(kind: VmBackendKind) -> Box<dyn VmBackend> {
    match kind {
        VmBackendKind::Libkrun => Box::new(LibkrunBackend::new()),
        VmBackendKind::Unkernel => Box::new(UnkernelBackend::new()),
    }
}

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

pub use libkrun::LibkrunBackend;
#[cfg(feature = "net")]
pub use unkernel::NetFrameStreamBridge;
#[cfg(unix)]
pub use unkernel::VsockDgramStreamBridge;
pub use unkernel::{
    ENV_UNKERNEL_AGENTD, ENV_UNKERNEL_BIN, ENV_UNKERNEL_NODE, ENV_UNKERNEL_RESTORE,
    ENV_UNKERNEL_RUNNER, UNKERNEL_CHECKPOINT_MANIFEST, UNKERNEL_CHECKPOINT_MEMORY, UnkernelBackend,
    UnkernelCheckpointManifest, UnkernelDiskLayerSpec, UnkernelDiskSpec, UnkernelHostEndpoints,
    UnkernelLaunchPlan, UnkernelLaunchSpec, UnkernelNetSpec, UnkernelShareSpec, UnkernelVsockRoute,
    UnkernelWorkerLauncher,
};

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_recognizes_libkrun_and_unkernel() {
        assert_eq!(
            VmBackendKind::parse("libkrun").unwrap(),
            VmBackendKind::Libkrun
        );
        assert_eq!(
            VmBackendKind::parse("unkernel").unwrap(),
            VmBackendKind::Unkernel
        );
        assert!(VmBackendKind::parse("qemu").is_err());
    }
}
