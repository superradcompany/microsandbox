//! Probing local `wasm` runtime installations and Node.js prerequisites.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

pub(crate) use microsandbox_utils::wasm_assets::{
    ENV_MSB_WASM_BIN, ENV_MSB_WASM_NODE, ENV_MSB_WASM_RUNNER, WASM_RUNNER_SCRIPT, WASM_SUBDIR,
    WASM_WORKER_BIN,
};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Minimum Node.js major version required by the lean JS+Wasm bundle.
pub(crate) const MIN_NODE_MAJOR: u32 = 24;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// How the local `wasm` worker is packaged on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WasmWorkerKind {
    /// Standalone single-executable binary (`msb-wasm-worker` / `msb-wasm-worker.exe`).
    Standalone,
    /// Lean JavaScript + Wasm bundle (`runner.mjs` + `unkernel*.wasm`) backed by local Node.js >= 24.
    NodeBundle {
        /// Detected Node.js version string (e.g. `"v24.11.0"`).
        node_version: String,
    },
}

/// Probe result for the local `wasm` runtime installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WasmRuntimeStatus {
    /// Ready to launch `wasm` sandboxes.
    Ready {
        /// Resolved worker executable or `runner.mjs` path.
        path: PathBuf,
        /// Packaging mode.
        kind: WasmWorkerKind,
    },
    /// Installed (or explicitly configured), but missing a prerequisite (e.g. Node.js >= 24).
    Unavailable {
        /// Path that was found or configured.
        path: PathBuf,
        /// Human-readable message describing why it cannot run yet.
        message: String,
    },
    /// Not installed on this host.
    NotInstalled,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl WasmRuntimeStatus {
    /// Return true when `wasm` is ready to run sandboxes.
    pub fn is_ready(&self) -> bool {
        matches!(self, Self::Ready { .. })
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Probe `wasm` worker availability using the same search order as the runtime launcher.
///
/// Set `include_dev_fallback` to `false` when checking whether `wasm` is
/// explicitly installed for zero-config auto-selection.
pub fn probe_wasm_runtime(
    msb_home: Option<&Path>,
    msb_bin: Option<&Path>,
    include_dev_fallback: bool,
) -> WasmRuntimeStatus {
    if let Ok(explicit_bin) = env::var(ENV_MSB_WASM_BIN)
        && !explicit_bin.trim().is_empty()
    {
        let path = match std::path::absolute(explicit_bin.trim()) {
            Ok(path) => path,
            Err(error) => {
                return WasmRuntimeStatus::Unavailable {
                    path: PathBuf::from(explicit_bin),
                    message: format!("cannot resolve wasm worker path: {error}"),
                };
            }
        };
        return if path.is_file() {
            WasmRuntimeStatus::Ready {
                path,
                kind: WasmWorkerKind::Standalone,
            }
        } else {
            WasmRuntimeStatus::Unavailable {
                path,
                message: format!("{ENV_MSB_WASM_BIN} not found"),
            }
        };
    }

    if let Ok(explicit_runner) = env::var(ENV_MSB_WASM_RUNNER)
        && !explicit_runner.trim().is_empty()
    {
        let path = match std::path::absolute(explicit_runner.trim()) {
            Ok(path) => path,
            Err(error) => {
                return WasmRuntimeStatus::Unavailable {
                    path: PathBuf::from(explicit_runner),
                    message: format!("cannot resolve wasm worker path: {error}"),
                };
            }
        };
        return if path.is_file() {
            probe_wasm_script(&path)
        } else {
            WasmRuntimeStatus::Unavailable {
                path,
                message: format!("{ENV_MSB_WASM_RUNNER} not found"),
            }
        };
    }

    let exe_dir = msb_bin
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .or_else(|| {
            include_dev_fallback
                .then(|| {
                    env::current_exe()
                        .ok()
                        .and_then(|p| p.parent().map(Path::to_path_buf))
                })
                .flatten()
        });

    if let Some(dir) = exe_dir {
        let adjacent_bin = dir.join(WASM_WORKER_BIN);
        if adjacent_bin.is_file() {
            return WasmRuntimeStatus::Ready {
                path: adjacent_bin,
                kind: WasmWorkerKind::Standalone,
            };
        }

        let adjacent_script = dir.join(WASM_SUBDIR).join(WASM_RUNNER_SCRIPT);
        if adjacent_script.is_file() {
            return probe_wasm_script(&adjacent_script);
        }
    }

    if let Some(home) = msb_home {
        let home_bin = home.join(WASM_SUBDIR).join(WASM_WORKER_BIN);
        if home_bin.is_file() {
            return WasmRuntimeStatus::Ready {
                path: home_bin,
                kind: WasmWorkerKind::Standalone,
            };
        }

        let home_script = home.join(WASM_SUBDIR).join(WASM_RUNNER_SCRIPT);
        if home_script.is_file() {
            return probe_wasm_script(&home_script);
        }
    }

    WasmRuntimeStatus::NotInstalled
}

/// Probe the configured or default `node` executable and return `(major, raw_version)`.
pub fn probe_default_node_version() -> Result<(u32, String), String> {
    let node = env::var(ENV_MSB_WASM_NODE)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "node".to_string());
    probe_node_version(&node)
}

fn probe_wasm_script(script: &Path) -> WasmRuntimeStatus {
    match probe_default_node_version() {
        Ok((major, version)) if major >= MIN_NODE_MAJOR => WasmRuntimeStatus::Ready {
            path: script.to_path_buf(),
            kind: WasmWorkerKind::NodeBundle {
                node_version: version,
            },
        },
        Ok((_, version)) => WasmRuntimeStatus::Unavailable {
            path: script.to_path_buf(),
            message: format!("node {version} found; requires Node.js >= {MIN_NODE_MAJOR}"),
        },
        Err(error) => WasmRuntimeStatus::Unavailable {
            path: script.to_path_buf(),
            message: format!("Node.js >= {MIN_NODE_MAJOR} unavailable: {error}"),
        },
    }
}

fn probe_node_version(node: &str) -> Result<(u32, String), String> {
    let output = Command::new(node)
        .arg("--version")
        .output()
        .map_err(|err| err.to_string())?;
    if !output.status.success() {
        return Err(format!("exited with {}", output.status));
    }

    let version = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let major = version
        .trim_start_matches('v')
        .split('.')
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or_else(|| format!("unrecognized version '{version}'"))?;

    Ok((major, version))
}
