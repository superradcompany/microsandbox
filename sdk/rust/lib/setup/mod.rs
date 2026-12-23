//! Setup and installation utilities for microsandbox runtime dependencies.

mod bindings;
mod host;
mod runtime;
#[cfg(feature = "local")]
mod storage;
mod verify;
mod version;
mod wasm_probe;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

#[cfg(feature = "local")]
#[doc(hidden)]
pub use bindings::{binding_diagnose_storage, binding_diagnose_storage_in};
#[doc(hidden)]
pub use bindings::{binding_install_options, binding_runtime_config};
pub use host::{
    Check, CheckState, Diagnosis, Fix, FixCommand, Problem, Section, diagnose,
    is_hardware_virt_available,
};
pub use runtime::{
    ENV_RUNTIME, ENV_VM_BACKEND, InstallOptions, InstallSource, InstalledWasmRuntime,
    ResolvedRuntime, ResolvedSandboxRuntime, RuntimeOrigin, WasmInstallMode, ensure_runtime,
    ensure_runtime_for_backend, install_libkrun_runtime, install_msb_binary, install_runtime,
    install_wasm_runtime, is_runtime_installed, is_wasm_runtime_installed, remove_libkrun_runtime,
    remove_wasm_runtime, resolve_runtime, resolve_runtime_for_backend, resolve_sandbox_runtime,
    resolve_wasm_install_mode,
};
#[cfg(feature = "local")]
pub use storage::*;
pub use version::{Version, resolve_runtime_version};
pub use wasm_probe::{
    WasmRuntimeStatus, WasmWorkerKind, probe_default_node_version, probe_wasm_runtime,
};
#[cfg(windows)]
pub use windows::*;
