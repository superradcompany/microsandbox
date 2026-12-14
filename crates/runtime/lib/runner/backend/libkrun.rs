//! Host-side `libkrun` VMM backend descriptor.

use microsandbox_protocol::AGENT_BACKEND_VM;

use super::{VmBackend, VmBackendKind};
use crate::RuntimeResult;
use crate::vm::Config;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Host backend for in-process `msb_krun` hardware microVMs.
#[derive(Debug, Default, Clone, Copy)]
pub struct LibkrunBackend;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl LibkrunBackend {
    /// Create a new `libkrun` host backend.
    pub const fn new() -> Self {
        Self
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl VmBackend for LibkrunBackend {
    fn name(&self) -> &'static str {
        AGENT_BACKEND_VM
    }

    fn kind(&self) -> VmBackendKind {
        VmBackendKind::Libkrun
    }

    fn validate(&self, _config: &Config) -> RuntimeResult<()> {
        Ok(())
    }
}
