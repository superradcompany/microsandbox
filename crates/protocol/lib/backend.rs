//! Shared guest VMM backend discriminant used across protocol, agentd, and runtime.

use std::fmt;
use std::str::FromStr;

use thiserror::Error;

use crate::{
    AGENT_BACKEND_CMDLINE_VM, AGENT_BACKEND_CMDLINE_WASM, AGENT_BACKEND_VM, AGENT_BACKEND_WASM,
};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Error returned when parsing an unrecognized [`AgentBackend`] name.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("invalid agent backend `{0}`; expected `{AGENT_BACKEND_VM}` or `{AGENT_BACKEND_WASM}`")]
pub struct InvalidAgentBackendError(pub String);

/// Guest VMM backend selected for a sandbox launch.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AgentBackend {
    /// Default hardware-virtualized microVM runtime (`vm` / `libkrun`).
    #[default]
    Vm,

    /// Portable WebAssembly Linux VM runtime (`wasm` / `unkernel`).
    Wasm,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl AgentBackend {
    /// Return the stable canonical string identifier (`"vm"` or `"wasm"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Vm => AGENT_BACKEND_VM,
            Self::Wasm => AGENT_BACKEND_WASM,
        }
    }

    /// Parse a guest kernel command-line backend value, accepting internal aliases
    /// (`"libkrun"` for `Vm`, `"unkernel"` for `Wasm`).
    pub fn parse_cmdline_value(raw: &str) -> Option<Self> {
        match raw.trim() {
            AGENT_BACKEND_VM | AGENT_BACKEND_CMDLINE_VM => Some(Self::Vm),
            AGENT_BACKEND_WASM | AGENT_BACKEND_CMDLINE_WASM => Some(Self::Wasm),
            _ => None,
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl fmt::Display for AgentBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AgentBackend {
    type Err = InvalidAgentBackendError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim() {
            AGENT_BACKEND_VM => Ok(Self::Vm),
            AGENT_BACKEND_WASM => Ok(Self::Wasm),
            other => Err(InvalidAgentBackendError(other.to_owned())),
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::AgentBackend;

    #[test]
    fn parses_canonical_and_cmdline_aliases() {
        assert_eq!("vm".parse::<AgentBackend>(), Ok(AgentBackend::Vm));
        assert_eq!("wasm".parse::<AgentBackend>(), Ok(AgentBackend::Wasm));
        assert!("libkrun".parse::<AgentBackend>().is_err());
        assert!("unkernel".parse::<AgentBackend>().is_err());

        assert_eq!(
            AgentBackend::parse_cmdline_value("vm"),
            Some(AgentBackend::Vm)
        );
        assert_eq!(
            AgentBackend::parse_cmdline_value("libkrun"),
            Some(AgentBackend::Vm)
        );
        assert_eq!(
            AgentBackend::parse_cmdline_value("wasm"),
            Some(AgentBackend::Wasm)
        );
        assert_eq!(
            AgentBackend::parse_cmdline_value("unkernel"),
            Some(AgentBackend::Wasm)
        );
        assert_eq!(AgentBackend::parse_cmdline_value("qemu"), None);
    }

    #[test]
    fn displays_canonical_names() {
        assert_eq!(AgentBackend::Vm.as_str(), "vm");
        assert_eq!(AgentBackend::Vm.to_string(), "vm");
        assert_eq!(AgentBackend::Wasm.as_str(), "wasm");
        assert_eq!(AgentBackend::Wasm.to_string(), "wasm");
    }
}
