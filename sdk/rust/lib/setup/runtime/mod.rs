//! Paired resolution, selection, and installation of local host runtimes (`vm` and `wasm`).

mod install;
mod resolve;
mod selection;
mod wasm;

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

pub use install::{
    InstallOptions, InstallSource, ensure_runtime, ensure_runtime_for_backend,
    install_libkrun_runtime, install_msb_binary, install_runtime, remove_libkrun_runtime,
};
pub use resolve::{
    ResolvedRuntime, RuntimeOrigin, is_runtime_installed, resolve_runtime,
    resolve_runtime_for_backend,
};
pub use selection::{
    ENV_RUNTIME, ENV_VM_BACKEND, ResolvedSandboxRuntime, is_wasm_runtime_installed,
    resolve_sandbox_runtime,
};
pub use wasm::{
    InstalledWasmRuntime, WasmInstallMode, install_wasm_runtime, remove_wasm_runtime,
    resolve_wasm_install_mode,
};

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests;
