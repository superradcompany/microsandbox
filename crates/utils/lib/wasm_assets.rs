//! Shared wasm runtime installation layout.

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Environment variable pointing directly at a standalone `msb-wasm-worker` executable.
pub const ENV_MSB_WASM_BIN: &str = "MSB_WASM_BIN";

/// Environment variable pointing directly at a `runner.mjs` bundle entry point.
pub const ENV_MSB_WASM_RUNNER: &str = "MSB_WASM_RUNNER";

/// Environment variable overriding the `node` executable used for Node-bundle wasm workers.
pub const ENV_MSB_WASM_NODE: &str = "MSB_WASM_NODE";

/// Subdirectory under `MSB_HOME` (or beside `msb`) where `wasm` runtime assets live.
pub const WASM_SUBDIR: &str = "wasm";

/// Standalone `wasm` worker binary filename for the current target OS.
#[cfg(windows)]
pub const WASM_WORKER_BIN: &str = "msb-wasm-worker.exe";
#[cfg(not(windows))]
pub const WASM_WORKER_BIN: &str = "msb-wasm-worker";

/// Entry-point script filename for the lean Node-bundle `wasm` runtime.
pub const WASM_RUNNER_SCRIPT: &str = "runner.mjs";

/// Guest executable in the installed bundle.
pub const WASM_AGENTD: &str = "agentd-aarch64";
