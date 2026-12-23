//! Installation and removal of the local `wasm` runtime under `MSB_HOME/wasm/`.

use std::path::{Component, PathBuf};
use std::{env, fs};

use flate2::read::GzDecoder;
use microsandbox_utils::{wasm_bundle_download_url, wasm_worker_download_url};
use tar::Archive;
use tempfile::Builder as TempfileBuilder;

use super::install::{
    asset_name_from_url, download_bytes, fetch_release_checksum, set_executable,
    verify_archive_digest, with_install_lock,
};
use crate::config::GlobalConfig;
use crate::setup::wasm_probe::{MIN_NODE_MAJOR, WASM_SUBDIR, probe_default_node_version};
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const EXECUTABLE_ENTRIES: &[&str] = &["msb-wasm-worker", "msb-wasm-worker.exe", "agentd-aarch64"];

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Packaging preference when installing the `wasm` runtime.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum WasmInstallMode {
    /// Use the 13 MB lean JS+Wasm bundle if local Node.js >= 24 is available;
    /// otherwise download the standalone SEA worker executable.
    #[default]
    Auto,
    /// Force the lean JS+Wasm bundle (`msb-wasm-bundle.tar.gz`, requires Node.js >= 24).
    NodeBundle,
    /// Force the standalone SEA worker executable (`msb-wasm-worker-<os>-<arch>.tar.gz`).
    Standalone,
}

/// Result of installing the wasm runtime into `MSB_HOME/wasm/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledWasmRuntime {
    /// Target directory (`$MSB_HOME/wasm`).
    pub dir: PathBuf,
    /// Installed packaging flavor (`NodeBundle` or `Standalone`).
    pub mode: WasmInstallMode,
    /// Release asset filename that was installed.
    pub asset_name: String,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Install the wasm runtime for `version` into `MSB_HOME/wasm/`.
///
/// When `mode` is [`WasmInstallMode::Auto`], prefers the lean cross-platform
/// JS+Wasm bundle if local Node.js >= 24 is found, and falls back to the standalone
/// SEA worker executable otherwise.
pub async fn install_wasm_runtime(
    config: &GlobalConfig,
    version: &str,
    mode: WasmInstallMode,
) -> MicrosandboxResult<InstalledWasmRuntime> {
    let resolved_mode = resolve_wasm_install_mode(mode);
    let url = match resolved_mode {
        WasmInstallMode::NodeBundle => {
            // Always fetch `.tar.gz` from Rust so Linux/macOS/Windows share one tar+gzip extractor.
            wasm_bundle_download_url(version, "linux")
        }
        WasmInstallMode::Standalone => {
            let raw = wasm_worker_download_url(version, env::consts::ARCH, env::consts::OS);
            // Windows releases publish both `.zip` and `.tar.gz`; request `.tar.gz` so every
            // platform shares the single tar+gzip extractor below.
            match raw.strip_suffix(".zip") {
                Some(base) => format!("{base}.tar.gz"),
                None => raw,
            }
        }
        WasmInstallMode::Auto => unreachable!("resolved above"),
    };

    let asset_name = asset_name_from_url(&url).to_string();
    let expected_sha256 = fetch_release_checksum(version, &asset_name).await?;
    let archive = download_bytes(&url).await?;
    if let Some(expected) = expected_sha256.as_deref() {
        verify_archive_digest(&archive, expected)?;
    }

    let dir = install_wasm_archive_bytes(config, &archive, resolved_mode)?;
    Ok(InstalledWasmRuntime {
        dir,
        mode: resolved_mode,
        asset_name,
    })
}

/// Remove `MSB_HOME/wasm/` if installed.
///
/// Returns `true` if the directory existed and was removed.
pub fn remove_wasm_runtime(config: &GlobalConfig) -> MicrosandboxResult<bool> {
    with_install_lock(config, || {
        let wasm_dir = config.home().join(WASM_SUBDIR);
        if !wasm_dir.exists() {
            return Ok(false);
        }
        fs::remove_dir_all(&wasm_dir)?;
        Ok(true)
    })
}

/// Resolve [`WasmInstallMode::Auto`] into the concrete packaging mode for this host.
pub fn resolve_wasm_install_mode(mode: WasmInstallMode) -> WasmInstallMode {
    match mode {
        WasmInstallMode::Auto => match probe_default_node_version() {
            Ok((major, _)) if major >= MIN_NODE_MAJOR => WasmInstallMode::NodeBundle,
            _ => WasmInstallMode::Standalone,
        },
        explicit => explicit,
    }
}

pub(super) fn install_wasm_archive_bytes(
    config: &GlobalConfig,
    archive: &[u8],
    mode: WasmInstallMode,
) -> MicrosandboxResult<PathBuf> {
    with_install_lock(config, || {
        let home = config.home();
        fs::create_dir_all(&home)?;
        let stage = TempfileBuilder::new()
            .prefix(".wasm-stage-")
            .tempdir_in(&home)?;

        let mut tar = Archive::new(GzDecoder::new(archive));
        let required: &[&str] = match mode {
            WasmInstallMode::NodeBundle => &[
                "runner.mjs",
                "unkernel.wasm",
                "unkernel-m64.wasm",
                "agentd-aarch64",
            ],
            WasmInstallMode::Standalone => &[
                microsandbox_utils::wasm_assets::WASM_WORKER_BIN,
                "agentd-aarch64",
            ],
            WasmInstallMode::Auto => {
                return Err(MicrosandboxError::Custom(
                    "wasm packaging mode must be resolved before extraction".into(),
                ));
            }
        };
        for entry in tar.entries()? {
            let mut entry = entry?;
            let path = entry.path()?;
            let mut components = path.components();
            let filename = match (components.next(), components.next()) {
                (Some(Component::Normal(filename)), None)
                    if entry.header().entry_type().is_file() =>
                {
                    filename
                }
                (Some(Component::CurDir), Some(Component::Normal(filename)))
                    if components.next().is_none() && entry.header().entry_type().is_file() =>
                {
                    filename
                }
                _ => {
                    return Err(MicrosandboxError::Custom(format!(
                        "wasm runtime archive contains unexpected entry {}",
                        path.display()
                    )));
                }
            };
            let Some(name_str) = filename.to_str() else {
                return Err(MicrosandboxError::Custom(
                    "wasm runtime archive contains non-UTF-8 entry name".into(),
                ));
            };
            if !required.contains(&name_str)
                || stage.path().join(name_str).exists()
                || entry.size() == 0
            {
                return Err(MicrosandboxError::Custom(format!(
                    "wasm runtime archive contains unexpected entry {name_str}"
                )));
            }
            let dest = stage.path().join(name_str);
            let is_exec = EXECUTABLE_ENTRIES.contains(&name_str);
            entry.unpack(&dest)?;
            if is_exec {
                set_executable(&dest)?;
            }
        }

        for name in required {
            if !stage.path().join(name).is_file() {
                return Err(MicrosandboxError::Custom(format!(
                    "wasm runtime archive missing {name}"
                )));
            }
        }

        let target_dir = home.join(WASM_SUBDIR);
        let backup_holder = TempfileBuilder::new()
            .prefix(".wasm-backup-")
            .tempdir_in(&home)?;
        let backup_dir = backup_holder.path().join(WASM_SUBDIR);
        let had_existing = target_dir.exists();
        if had_existing {
            fs::rename(&target_dir, &backup_dir)?;
        }

        let stage_path = stage.keep();
        if let Err(error) = fs::rename(&stage_path, &target_dir) {
            let _ = fs::remove_dir_all(&stage_path);
            if had_existing && let Err(rollback) = fs::rename(&backup_dir, &target_dir) {
                let recovery = backup_holder.keep().join(WASM_SUBDIR);
                return Err(MicrosandboxError::Custom(format!(
                    "wasm publication failed: {error}; rollback failed: {rollback}; previous installation preserved at {}",
                    recovery.display()
                )));
            }
            return Err(error.into());
        }

        Ok(target_dir)
    })
}
