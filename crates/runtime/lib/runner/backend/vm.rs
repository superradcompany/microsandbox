//! Host VMM backend discriminant, trait, and environment selection.

use std::env;
use std::fmt;
use std::str::FromStr;

use microsandbox_protocol::{AGENT_BACKEND_VM, AGENT_BACKEND_WASM};

use super::libkrun::LibkrunBackend;
use super::unkernel::UnkernelBackend;
use crate::vm::Config;
use crate::{RuntimeError, RuntimeResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Preferred environment variable selecting the execution runtime (`vm` or `wasm`).
pub const ENV_RUNTIME: &str = "MSB_RUNTIME";

/// Legacy alias environment variable selecting the host VMM backend (`vm` or `wasm`).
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
    /// Stable backend identifier (`"vm"` or `"wasm"`).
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
    /// Resolve the backend from [`ENV_RUNTIME`] (falling back to [`ENV_VM_BACKEND`]),
    /// defaulting to [`Self::Libkrun`].
    pub fn from_env() -> RuntimeResult<Self> {
        for key in [ENV_RUNTIME, ENV_VM_BACKEND] {
            match env::var(key) {
                Ok(raw) if !raw.trim().is_empty() => return raw.parse(),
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
            Self::Libkrun => AGENT_BACKEND_VM,
            Self::Unkernel => AGENT_BACKEND_WASM,
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl FromStr for VmBackendKind {
    type Err = RuntimeError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim() {
            AGENT_BACKEND_VM => Ok(Self::Libkrun),
            AGENT_BACKEND_WASM => Ok(Self::Unkernel),
            other => Err(RuntimeError::Custom(format!(
                "unsupported VM backend '{other}' (expected '{AGENT_BACKEND_VM}' or '{AGENT_BACKEND_WASM}')"
            ))),
        }
    }
}

impl fmt::Display for VmBackendKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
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
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_recognizes_libkrun_and_unkernel() {
        assert_eq!(
            "vm".parse::<VmBackendKind>().unwrap(),
            VmBackendKind::Libkrun
        );
        assert_eq!(
            "wasm".parse::<VmBackendKind>().unwrap(),
            VmBackendKind::Unkernel
        );
        assert_eq!(VmBackendKind::Libkrun.to_string(), "vm");
        assert_eq!(VmBackendKind::Unkernel.to_string(), "wasm");
        assert!("qemu".parse::<VmBackendKind>().is_err());
    }
}
