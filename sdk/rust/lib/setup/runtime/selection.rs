//! Local sandbox execution runtime selection (`vm`, `wasm`, or `auto`).

use std::env;

use microsandbox_protocol::{AGENT_BACKEND_VM, AGENT_BACKEND_WASM};

use super::resolve::resolve_runtime_for_backend;
use crate::config::{AGENT_BACKEND_AUTO, GlobalConfig};
use crate::setup::host::is_hardware_virt_available;
use crate::setup::wasm_probe::probe_wasm_runtime;
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Preferred environment variable selecting the execution runtime (`vm`, `wasm`, or `auto`).
pub const ENV_RUNTIME: &str = "MSB_RUNTIME";

/// Legacy alias environment variable selecting the host VMM backend (`vm`, `wasm`, or `auto`).
pub const ENV_VM_BACKEND: &str = "MSB_VM_BACKEND";

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Resolved sandbox execution runtime selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSandboxRuntime {
    /// Concrete local VM runtime name (`"vm"` or `"wasm"`).
    pub runtime: &'static str,

    /// Populated with a human-readable explanation when `"auto"` could not use `vm` and fell back to `wasm`.
    pub auto_fallback_message: Option<String>,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Resolve a requested sandbox execution runtime (`"vm"`, `"wasm"`, or `"auto"`) to a
/// concrete local VM runtime name.
///
/// Priority:
/// 1. Explicit `requested` value (e.g. from `SandboxBuilder::runtime`).
/// 2. Ambient `MSB_RUNTIME` environment variable (falling back to legacy `MSB_VM_BACKEND`).
/// 3. Persisted default from `config.sandbox_defaults.runtime`.
/// 4. Zero-config auto-selection based on installed runtimes:
///    - `vm` when host hardware virtualization and `libkrunfw` are available.
///    - `wasm` when `vm` is unavailable and an installed `wasm` runtime is ready.
///    - `vm` otherwise.
///
/// `"auto"` explicitly selects `"vm"` when host hardware virtualization and the
/// `msb` + `libkrunfw` runtime pair are available, and falls back to `"wasm"`
/// otherwise.
pub fn resolve_sandbox_runtime(
    requested: Option<&str>,
    config: &GlobalConfig,
) -> MicrosandboxResult<ResolvedSandboxRuntime> {
    let env_value = match requested {
        Some(_) => None,
        None => ambient_runtime_env(),
    };
    let configured = config
        .sandbox_defaults
        .runtime
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let selected = requested
        .or(env_value.as_deref())
        .or(configured)
        .map(str::trim);

    match selected {
        Some(AGENT_BACKEND_VM) => Ok(ResolvedSandboxRuntime {
            runtime: AGENT_BACKEND_VM,
            auto_fallback_message: None,
        }),
        Some(AGENT_BACKEND_WASM) => Ok(ResolvedSandboxRuntime {
            runtime: AGENT_BACKEND_WASM,
            auto_fallback_message: None,
        }),
        Some(AGENT_BACKEND_AUTO) => {
            if !is_hardware_virt_available() {
                return Ok(ResolvedSandboxRuntime {
                    runtime: AGENT_BACKEND_WASM,
                    auto_fallback_message: Some(
                        "host hardware virtualization is unavailable".to_string(),
                    ),
                });
            }
            if resolve_runtime_for_backend(config, Some(AGENT_BACKEND_VM)).is_err() {
                return Ok(ResolvedSandboxRuntime {
                    runtime: AGENT_BACKEND_WASM,
                    auto_fallback_message: Some("vm runtime is unavailable".to_string()),
                });
            }
            Ok(ResolvedSandboxRuntime {
                runtime: AGENT_BACKEND_VM,
                auto_fallback_message: None,
            })
        }
        Some(other) => Err(MicrosandboxError::InvalidConfig(format!(
            "unsupported runtime '{other}' (expected 'vm', 'wasm', or 'auto')"
        ))),
        None => {
            if is_hardware_virt_available()
                && resolve_runtime_for_backend(config, Some(AGENT_BACKEND_VM)).is_ok()
            {
                return Ok(ResolvedSandboxRuntime {
                    runtime: AGENT_BACKEND_VM,
                    auto_fallback_message: None,
                });
            }
            if is_wasm_runtime_installed(config) {
                return Ok(ResolvedSandboxRuntime {
                    runtime: AGENT_BACKEND_WASM,
                    auto_fallback_message: None,
                });
            }
            Ok(ResolvedSandboxRuntime {
                runtime: AGENT_BACKEND_VM,
                auto_fallback_message: None,
            })
        }
    }
}

/// Return whether an installed `wasm` runtime (excluding repo-local dev scripts)
/// is ready for `config`.
pub fn is_wasm_runtime_installed(config: &GlobalConfig) -> bool {
    let Ok(runtime) = resolve_runtime_for_backend(config, Some(AGENT_BACKEND_WASM)) else {
        return false;
    };
    probe_wasm_runtime(Some(&config.home()), Some(&runtime.msb_path), false).is_ready()
}

pub(super) fn ambient_runtime_env() -> Option<String> {
    for key in [ENV_RUNTIME, ENV_VM_BACKEND] {
        if let Ok(value) = env::var(key)
            && !value.trim().is_empty()
        {
            return Some(value);
        }
    }
    None
}

pub(super) fn wasm_backend_selected(vm_backend: Option<&str>, config: &GlobalConfig) -> bool {
    match vm_backend {
        Some(value) => value.trim() == AGENT_BACKEND_WASM,
        None => {
            if let Some(env_value) = ambient_runtime_env() {
                return env_value.trim() == AGENT_BACKEND_WASM;
            }
            config
                .sandbox_defaults
                .runtime
                .as_deref()
                .is_some_and(|value| value.trim() == AGENT_BACKEND_WASM)
        }
    }
}
