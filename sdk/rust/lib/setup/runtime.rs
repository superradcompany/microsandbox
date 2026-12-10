//! Paired resolution and installation of the host runtime.

use std::{
    fs,
    path::{Component, Path, PathBuf},
};

use flate2::read::GzDecoder;
use futures::StreamExt;
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use tar::Archive;

use crate::{MicrosandboxError, MicrosandboxResult, config::GlobalConfig};
#[cfg(unix)]
use microsandbox_utils::LIBKRUNFW_ABI;
use microsandbox_utils::{BIN_SUBDIR, LIB_SUBDIR, PREBUILT_VERSION};

use super::verify::verify_installation;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Preferred environment variable selecting the execution runtime (`libkrun`, `unkernel`, or `auto`).
pub const ENV_RUNTIME: &str = "MSB_RUNTIME";

/// Legacy alias environment variable selecting the host VMM backend (`libkrun`, `unkernel`, or `auto`).
pub const ENV_VM_BACKEND: &str = "MSB_VM_BACKEND";

#[cfg(feature = "embed-binaries")]
const EMBEDDED_RUNTIME_ARCHIVE: Option<&[u8]> = Some(include_bytes!(concat!(
    env!("OUT_DIR"),
    "/runtime-bundle.tar.gz"
)));
#[cfg(not(feature = "embed-binaries"))]
const EMBEDDED_RUNTIME_ARCHIVE: Option<&[u8]> = None;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Snapshot process-wide paths before resolving; tests can supply candidates without
/// mutating environment variables or the set-once SDK bridge.
#[derive(Default)]
struct RuntimeCandidates {
    env_msb: Option<PathBuf>,
    env_library: Option<PathBuf>,
    explicit_msb: Option<PathBuf>,
    explicit_library: Option<PathBuf>,
    packaged_msb: Option<PathBuf>,
}

/// Where a resolved host runtime pair came from.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeOrigin {
    /// Explicit `MSB_PATH` and optional `MSB_LIBKRUNFW_PATH` environment configuration.
    Environment,
    /// Paths supplied by an SDK package or explicit process-level setter.
    SdkPackage,
    /// Paths from [`GlobalConfig`].
    Configuration,
    /// The normal `MSB_HOME` installation.
    Home,
    /// An explicit installer source.
    Installed,
}

/// The matched host runtime pair used for local sandbox execution.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ResolvedRuntime {
    /// Path to the `msb` executable.
    pub msb_path: PathBuf,
    /// Path to the matching `libkrunfw` library.
    pub libkrunfw_path: PathBuf,
    /// Resolution source.
    pub origin: RuntimeOrigin,
}

/// Source used by [`install_runtime`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum InstallSource {
    /// Download an official release archive.
    #[default]
    ReleaseDownload,
    /// Install from an existing `.tar.gz` runtime archive.
    Archive(PathBuf),
    /// Install the exact `msb` and `libkrunfw` files from a directory.
    Directory(PathBuf),
    /// Install from bytes compiled into the Rust SDK.
    EmbeddedArchive,
}

/// Options for an explicit runtime installation.
#[derive(Clone, Debug)]
pub struct InstallOptions {
    /// Runtime source.
    pub source: InstallSource,
    /// Release version for [`InstallSource::ReleaseDownload`].
    pub version: String,
    /// Replace an already complete installation.
    pub force: bool,
    /// Verify the published pair after installation.
    pub verify: bool,
    /// Optional expected SHA-256 for archive bytes.
    pub expected_archive_sha256: Option<String>,
}

/// Resolved sandbox execution runtime selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSandboxRuntime {
    /// Concrete local VM runtime name (`"libkrun"` or `"unkernel"`).
    pub runtime: &'static str,

    /// Populated when `"auto"` could not use `libkrun` and fell back to `unkernel`.
    pub auto_fallback_reason: Option<String>,
}

/// Packaging preference when installing the `unkernel` runtime.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum UnkernelInstallMode {
    /// Use the 13 MB lean JS+Wasm bundle if local Node.js >= 24 is available;
    /// otherwise download the standalone SEA worker executable.
    #[default]
    Auto,
    /// Force the lean JS+Wasm bundle (`msb-unkernel-bundle.tar.gz`, requires Node.js >= 24).
    NodeBundle,
    /// Force the standalone SEA worker executable (`msb-unkernel-worker-<os>-<arch>.tar.gz`).
    Standalone,
}

/// Result of installing the `unkernel` runtime into `MSB_HOME/unkernel/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledUnkernelRuntime {
    /// Target directory (`$MSB_HOME/unkernel`).
    pub dir: PathBuf,
    /// Installed packaging flavor (`NodeBundle` or `Standalone`).
    pub mode: UnkernelInstallMode,
    /// Release asset filename that was installed.
    pub asset_name: String,
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Default for InstallOptions {
    fn default() -> Self {
        Self {
            source: InstallSource::ReleaseDownload,
            version: PREBUILT_VERSION.to_string(),
            force: false,
            verify: true,
            expected_archive_sha256: None,
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Resolve a requested sandbox execution runtime (`"libkrun"`, `"unkernel"`, or `"auto"`) to a
/// concrete local VM runtime name.
///
/// Priority:
/// 1. Explicit `requested` value (e.g. from `--runtime` / `--unkernel` / `--libkrun` or
///    `SandboxBuilder::runtime`).
/// 2. Ambient `MSB_RUNTIME` environment variable (falling back to legacy `MSB_VM_BACKEND`).
/// 3. Persisted default from `config.sandbox_defaults.runtime` (set via `msb self runtime default`).
/// 4. Zero-config auto-selection based on installed runtimes:
///    - `libkrun` when host hardware virtualization and `libkrunfw` are available.
///    - `unkernel` when `libkrun` is unavailable and an installed `unkernel` runtime is ready.
///    - `libkrun` otherwise.
///
/// `"auto"` explicitly selects `"libkrun"` when host hardware virtualization and the
/// `msb` + `libkrunfw` runtime pair are available, and falls back to `"unkernel"`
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
        Some(microsandbox_protocol::AGENT_BACKEND_LIBKRUN) => Ok(ResolvedSandboxRuntime {
            runtime: microsandbox_protocol::AGENT_BACKEND_LIBKRUN,
            auto_fallback_reason: None,
        }),
        Some(microsandbox_protocol::AGENT_BACKEND_UNKERNEL) => Ok(ResolvedSandboxRuntime {
            runtime: microsandbox_protocol::AGENT_BACKEND_UNKERNEL,
            auto_fallback_reason: None,
        }),
        Some("auto") => {
            if !super::host::is_hardware_virt_available() {
                return Ok(ResolvedSandboxRuntime {
                    runtime: microsandbox_protocol::AGENT_BACKEND_UNKERNEL,
                    auto_fallback_reason: Some(
                        "host hardware virtualization is unavailable".to_string(),
                    ),
                });
            }
            if resolve_runtime_for_backend(
                config,
                Some(microsandbox_protocol::AGENT_BACKEND_LIBKRUN),
            )
            .is_err()
            {
                return Ok(ResolvedSandboxRuntime {
                    runtime: microsandbox_protocol::AGENT_BACKEND_UNKERNEL,
                    auto_fallback_reason: Some("libkrunfw runtime is unavailable".to_string()),
                });
            }
            Ok(ResolvedSandboxRuntime {
                runtime: microsandbox_protocol::AGENT_BACKEND_LIBKRUN,
                auto_fallback_reason: None,
            })
        }
        Some(other) => Err(MicrosandboxError::InvalidConfig(format!(
            "unsupported runtime '{other}' (expected 'libkrun', 'unkernel', or 'auto')"
        ))),
        None => {
            if super::host::is_hardware_virt_available()
                && resolve_runtime_for_backend(
                    config,
                    Some(microsandbox_protocol::AGENT_BACKEND_LIBKRUN),
                )
                .is_ok()
            {
                return Ok(ResolvedSandboxRuntime {
                    runtime: microsandbox_protocol::AGENT_BACKEND_LIBKRUN,
                    auto_fallback_reason: None,
                });
            }
            if is_unkernel_runtime_installed(config) {
                return Ok(ResolvedSandboxRuntime {
                    runtime: microsandbox_protocol::AGENT_BACKEND_UNKERNEL,
                    auto_fallback_reason: None,
                });
            }
            Ok(ResolvedSandboxRuntime {
                runtime: microsandbox_protocol::AGENT_BACKEND_LIBKRUN,
                auto_fallback_reason: None,
            })
        }
    }
}

/// Return whether an installed `unkernel` runtime (excluding repo-local dev scripts)
/// is ready for `config`.
pub fn is_unkernel_runtime_installed(config: &GlobalConfig) -> bool {
    let Ok(runtime) =
        resolve_runtime_for_backend(config, Some(microsandbox_protocol::AGENT_BACKEND_UNKERNEL))
    else {
        return false;
    };
    super::host::probe_unkernel_runtime(Some(&config.home()), Some(&runtime.msb_path), false)
        .is_ready()
}

/// Resolve a complete `msb` and `libkrunfw` pair without network access.
///
/// Uses the already-layered runtime paths, followed by the resolved home and then
/// automatically discovered SDK package binaries. Context construction captures
/// environment and SDK overrides below administrator policy.
///
/// This operation never creates directories, extracts archives, or accesses
/// the network. A partial installation is never repaired implicitly.
pub fn resolve_runtime(config: &GlobalConfig) -> MicrosandboxResult<ResolvedRuntime> {
    resolve_runtime_for_backend(config, None)
}

/// Resolve the host runtime for a specific VM backend without network access.
///
/// When `vm_backend` selects `"unkernel"` (or is `None` while `MSB_VM_BACKEND=unkernel`),
/// `libkrunfw` is optional because `unkernel` runs its own WebAssembly Linux kernel.
pub fn resolve_runtime_for_backend(
    config: &GlobalConfig,
    vm_backend: Option<&str>,
) -> MicrosandboxResult<ResolvedRuntime> {
    resolve_runtime_candidates_for_backend(
        config,
        RuntimeCandidates {
            packaged_msb: crate::config::sdk_packaged_msb_path()?,
            ..Default::default()
        },
        unkernel_backend_selected(vm_backend, config),
    )
}

/// Install a complete host runtime pair from an explicit source.
pub async fn install_runtime(
    config: &GlobalConfig,
    options: InstallOptions,
) -> MicrosandboxResult<ResolvedRuntime> {
    let archive = match &options.source {
        InstallSource::ReleaseDownload => {
            let url = microsandbox_utils::bundle_download_url(
                &options.version,
                std::env::consts::ARCH,
                std::env::consts::OS,
            );
            tracing::info!(version = %options.version, %url, "downloading microsandbox runtime");
            download_bytes(&url).await?
        }
        InstallSource::Archive(path) => tokio::fs::read(path).await?,
        InstallSource::EmbeddedArchive => EMBEDDED_RUNTIME_ARCHIVE
            .ok_or_else(|| {
                MicrosandboxError::RuntimeNotInstalled(
                    "this SDK was built without embed-binaries".into(),
                )
            })?
            .to_vec(),
        InstallSource::Directory(directory) => {
            install_directory(config, directory, options.force)?;
            if options.verify {
                verify_home(config)?;
            }
            return resolved_installed(config);
        }
    };

    if let Some(expected) = options.expected_archive_sha256.as_deref() {
        verify_archive_digest(&archive, expected)?;
    }
    install_archive_bytes(config, &archive, options.force)?;
    if options.verify {
        verify_home(config)?;
    }
    resolved_installed(config)
}

/// Resolve the host runtime or explicitly install it when wholly absent.
///
/// `install_options` is ignored when a complete runtime already resolves. An
/// incomplete or invalid explicit pair fails closed instead of being repaired.
pub async fn ensure_runtime(
    config: &GlobalConfig,
    install_options: InstallOptions,
) -> MicrosandboxResult<ResolvedRuntime> {
    ensure_runtime_for_backend(config, None, install_options).await
}

/// Resolve or install the host runtime for a specific VM backend.
pub async fn ensure_runtime_for_backend(
    config: &GlobalConfig,
    vm_backend: Option<&str>,
    install_options: InstallOptions,
) -> MicrosandboxResult<ResolvedRuntime> {
    match resolve_runtime_for_backend(config, vm_backend) {
        Ok(runtime) => Ok(runtime),
        Err(MicrosandboxError::RuntimeNotInstalled(_)) => {
            install_runtime(config, install_options).await
        }
        Err(error) => Err(error),
    }
}

/// Return whether a complete runtime pair resolves for the supplied config.
pub fn is_runtime_installed(config: &GlobalConfig) -> bool {
    resolve_runtime(config).is_ok()
}

/// Install only the standalone `msb` executable for `version` into `MSB_HOME/bin/`.
///
/// Used when updating an `unkernel`-only installation without pulling `libkrunfw`.
pub async fn install_msb_binary(
    config: &GlobalConfig,
    version: &str,
) -> MicrosandboxResult<PathBuf> {
    let url = microsandbox_utils::msb_binary_download_url(
        version,
        std::env::consts::ARCH,
        std::env::consts::OS,
    );
    let asset_name = asset_name_from_url(&url).to_string();
    let expected_sha256 = fetch_release_checksum(version, &asset_name).await?;
    let bytes = download_bytes(&url).await?;
    if let Some(expected) = expected_sha256.as_deref() {
        verify_archive_digest(&bytes, expected)?;
    }
    publish_msb_binary_bytes(config, &bytes)
}

/// Install only the `libkrunfw` library for `version` into `MSB_HOME/lib/`.
pub async fn install_libkrun_runtime(
    config: &GlobalConfig,
    version: &str,
) -> MicrosandboxResult<PathBuf> {
    let url = microsandbox_utils::libkrunfw_download_url(
        version,
        std::env::consts::ARCH,
        std::env::consts::OS,
    );
    let asset_name = asset_name_from_url(&url).to_string();
    let expected_sha256 = fetch_release_checksum(version, &asset_name).await?;
    let bytes = download_bytes(&url).await?;
    if let Some(expected) = expected_sha256.as_deref() {
        verify_archive_digest(&bytes, expected)?;
    }
    publish_libkrunfw_bytes(config, &bytes)
}

/// Install the `unkernel` runtime for `version` into `MSB_HOME/unkernel/`.
///
/// When `mode` is [`UnkernelInstallMode::Auto`], prefers the lean cross-platform
/// JS+Wasm bundle if local Node.js >= 24 is found, and falls back to the standalone
/// SEA worker executable otherwise.
pub async fn install_unkernel_runtime(
    config: &GlobalConfig,
    version: &str,
    mode: UnkernelInstallMode,
) -> MicrosandboxResult<InstalledUnkernelRuntime> {
    let resolved_mode = resolve_unkernel_install_mode(mode);
    let url = match resolved_mode {
        UnkernelInstallMode::NodeBundle => {
            // Always fetch `.tar.gz` from Rust so Linux/macOS/Windows share one tar+gzip extractor.
            microsandbox_utils::unkernel_bundle_download_url(version, "linux")
        }
        UnkernelInstallMode::Standalone => {
            let target_os = match std::env::consts::OS {
                "macos" => "darwin",
                "windows" => "windows",
                _ => "linux",
            };
            format!(
                "https://github.com/{}/{}/releases/download/v{version}/msb-unkernel-worker-{target_os}-{}.tar.gz",
                microsandbox_utils::GITHUB_ORG,
                microsandbox_utils::MICROSANDBOX_REPO,
                std::env::consts::ARCH,
            )
        }
        UnkernelInstallMode::Auto => unreachable!("resolved above"),
    };
    let asset_name = asset_name_from_url(&url).to_string();
    let expected_sha256 = fetch_release_checksum(version, &asset_name).await?;
    let archive = download_bytes(&url).await?;
    if let Some(expected) = expected_sha256.as_deref() {
        verify_archive_digest(&archive, expected)?;
    }
    let dir = install_unkernel_archive_bytes(config, &archive)?;
    Ok(InstalledUnkernelRuntime {
        dir,
        mode: resolved_mode,
        asset_name,
    })
}

/// Remove `libkrunfw` files and symlinks from `MSB_HOME/lib/`.
///
/// Returns `true` if at least one file or symlink was removed.
pub fn remove_libkrun_runtime(config: &GlobalConfig) -> MicrosandboxResult<bool> {
    with_install_lock(config, || {
        let lib_dir = config.home().join(LIB_SUBDIR);
        if !lib_dir.is_dir() {
            return Ok(false);
        }
        let mut removed = false;
        for entry in fs::read_dir(&lib_dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if name.to_string_lossy().starts_with("libkrunfw") {
                fs::remove_file(entry.path())?;
                removed = true;
            }
        }
        Ok(removed)
    })
}

/// Remove `MSB_HOME/unkernel/` if installed.
///
/// Returns `true` if the directory existed and was removed.
pub fn remove_unkernel_runtime(config: &GlobalConfig) -> MicrosandboxResult<bool> {
    with_install_lock(config, || {
        let unkernel_dir = config.home().join("unkernel");
        if !unkernel_dir.exists() {
            return Ok(false);
        }
        fs::remove_dir_all(&unkernel_dir)?;
        Ok(true)
    })
}

/// Resolve [`UnkernelInstallMode::Auto`] into the concrete packaging mode for this host.
pub fn resolve_unkernel_install_mode(mode: UnkernelInstallMode) -> UnkernelInstallMode {
    match mode {
        UnkernelInstallMode::Auto => match super::host::probe_default_node_version() {
            Ok((major, _)) if major >= 24 => UnkernelInstallMode::NodeBundle,
            _ => UnkernelInstallMode::Standalone,
        },
        explicit => explicit,
    }
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PairPresence {
    Complete,
    Partial,
    Absent,
}

fn pair_presence(msb: &Path, library: &Path) -> PairPresence {
    match (msb.is_file(), library.is_file()) {
        (true, true) => PairPresence::Complete,
        (false, false) => PairPresence::Absent,
        _ => PairPresence::Partial,
    }
}

fn ambient_runtime_env() -> Option<String> {
    for key in [ENV_RUNTIME, ENV_VM_BACKEND] {
        if let Ok(value) = std::env::var(key)
            && !value.trim().is_empty()
        {
            return Some(value);
        }
    }
    None
}

fn unkernel_backend_selected(vm_backend: Option<&str>, config: &GlobalConfig) -> bool {
    match vm_backend {
        Some(value) => value.trim() == microsandbox_protocol::AGENT_BACKEND_UNKERNEL,
        None => {
            if let Some(env_value) = ambient_runtime_env() {
                return env_value.trim() == microsandbox_protocol::AGENT_BACKEND_UNKERNEL;
            }
            config
                .sandbox_defaults
                .runtime
                .as_deref()
                .is_some_and(|value| value.trim() == microsandbox_protocol::AGENT_BACKEND_UNKERNEL)
        }
    }
}

fn require_pair(
    msb: PathBuf,
    library: Option<PathBuf>,
    origin: RuntimeOrigin,
    unkernel_selected: bool,
) -> MicrosandboxResult<ResolvedRuntime> {
    if unkernel_selected {
        if msb.is_file() {
            let libkrunfw_path = library.filter(|path| path.is_file()).unwrap_or_default();
            return Ok(ResolvedRuntime {
                msb_path: msb,
                libkrunfw_path,
                origin,
            });
        }
        return Err(MicrosandboxError::RuntimeIncomplete(format!(
            "expected msb executable at {}",
            msb.display()
        )));
    }

    let Some(library) = library else {
        return Err(MicrosandboxError::RuntimeIncomplete(format!(
            "{} has no matching libkrunfw",
            msb.display()
        )));
    };
    match pair_presence(&msb, &library) {
        PairPresence::Complete => Ok(ResolvedRuntime {
            msb_path: msb,
            libkrunfw_path: library,
            origin,
        }),
        PairPresence::Partial | PairPresence::Absent => Err(MicrosandboxError::RuntimeIncomplete(
            format!("expected both {} and {}", msb.display(), library.display()),
        )),
    }
}

#[cfg(test)]
fn resolve_runtime_candidates(
    config: &GlobalConfig,
    candidates: RuntimeCandidates,
) -> MicrosandboxResult<ResolvedRuntime> {
    resolve_runtime_candidates_for_backend(
        config,
        candidates,
        unkernel_backend_selected(None, config),
    )
}

fn resolve_runtime_candidates_for_backend(
    config: &GlobalConfig,
    candidates: RuntimeCandidates,
    unkernel_selected: bool,
) -> MicrosandboxResult<ResolvedRuntime> {
    if candidates.env_library.is_some() && candidates.env_msb.is_none() {
        return Err(MicrosandboxError::RuntimeIncomplete(
            "MSB_LIBKRUNFW_PATH requires MSB_PATH so the pair is explicit".into(),
        ));
    }

    if let Some(msb) = candidates.env_msb {
        let library = candidates.env_library.or_else(|| adjacent_library(&msb));
        return require_pair(msb, library, RuntimeOrigin::Environment, unkernel_selected);
    }

    if let Some(msb) = candidates.explicit_msb {
        let library = candidates
            .explicit_library
            .clone()
            .or_else(|| adjacent_library(&msb));
        return require_pair(msb, library, RuntimeOrigin::SdkPackage, unkernel_selected);
    }

    if let Some(msb) = config.paths.msb.clone() {
        let library = candidates
            .explicit_library
            .clone()
            .or_else(|| config.paths.libkrunfw.clone())
            .or_else(|| adjacent_library(&msb));
        return require_pair(
            msb,
            library,
            RuntimeOrigin::Configuration,
            unkernel_selected,
        );
    }
    if config.paths.libkrunfw.is_some() {
        return Err(MicrosandboxError::RuntimeIncomplete(
            "config.paths.libkrunfw requires config.paths.msb".into(),
        ));
    }

    let home_runtime = runtime_in_home(config);
    // A caller-selected library stays an explicit override even when the executable
    // is discovered in home rather than supplied by the language package.
    if home_runtime.msb_path.is_file()
        && let Some(library) = candidates.explicit_library.clone()
    {
        return require_pair(
            home_runtime.msb_path,
            Some(library),
            RuntimeOrigin::Configuration,
            unkernel_selected,
        );
    }
    if unkernel_selected && home_runtime.msb_path.is_file() {
        let libkrunfw_path = if home_runtime.libkrunfw_path.is_file() {
            home_runtime.libkrunfw_path
        } else {
            PathBuf::new()
        };
        return Ok(ResolvedRuntime {
            msb_path: home_runtime.msb_path,
            libkrunfw_path,
            origin: home_runtime.origin,
        });
    }
    match pair_presence(&home_runtime.msb_path, &home_runtime.libkrunfw_path) {
        PairPresence::Complete => return Ok(home_runtime),
        PairPresence::Partial => {
            return Err(MicrosandboxError::RuntimeIncomplete(format!(
                "expected both {} and {}",
                home_runtime.msb_path.display(),
                home_runtime.libkrunfw_path.display()
            )));
        }
        PairPresence::Absent => {}
    }

    // Do not let a package mask a partial home installation. Only an absent home
    // reaches this fallback, which must also provide a complete runtime pair.
    if let Some(msb) = candidates.packaged_msb {
        let library = candidates
            .explicit_library
            .or_else(|| adjacent_library(&msb));
        return require_pair(msb, library, RuntimeOrigin::SdkPackage, unkernel_selected);
    }

    if candidates.explicit_library.is_some() {
        return Err(MicrosandboxError::RuntimeIncomplete(
            "explicit library override has no resolvable msb executable".into(),
        ));
    }

    Err(MicrosandboxError::RuntimeNotInstalled(format!(
        "expected {} and {}; run setup::install_runtime or set MSB_PATH and MSB_LIBKRUNFW_PATH",
        home_runtime.msb_path.display(),
        home_runtime.libkrunfw_path.display()
    )))
}

fn runtime_in_home(config: &GlobalConfig) -> ResolvedRuntime {
    ResolvedRuntime {
        msb_path: config
            .home()
            .join(BIN_SUBDIR)
            .join(microsandbox_utils::msb_binary_filename(
                std::env::consts::OS,
            )),
        libkrunfw_path: config
            .home()
            .join(LIB_SUBDIR)
            .join(microsandbox_utils::libkrunfw_filename(std::env::consts::OS)),
        origin: RuntimeOrigin::Home,
    }
}

fn adjacent_library(msb: &Path) -> Option<PathBuf> {
    // Installers expose msb through symlinks (for example ~/.local/bin/msb).
    // Discover the matching firmware beside the executable, not the launcher link.
    let msb = msb.canonicalize().ok()?;
    let filename = microsandbox_utils::libkrunfw_filename(std::env::consts::OS);
    let parent = msb.parent()?;
    [
        parent.join(&filename),
        parent.join("..").join(LIB_SUBDIR).join(filename),
    ]
    .into_iter()
    .find(|path| path.is_file())
}

fn install_directory(config: &GlobalConfig, source: &Path, force: bool) -> MicrosandboxResult<()> {
    let msb = source.join(microsandbox_utils::msb_binary_filename(
        std::env::consts::OS,
    ));
    let library = source.join(microsandbox_utils::libkrunfw_filename(std::env::consts::OS));
    if pair_presence(&msb, &library) != PairPresence::Complete {
        return Err(MicrosandboxError::RuntimeIncomplete(format!(
            "directory must contain both {} and {}",
            msb.display(),
            library.display()
        )));
    }

    with_install_lock(config, || publish_pair(config, &msb, &library, force))
}

fn install_archive_bytes(
    config: &GlobalConfig,
    bytes: &[u8],
    force: bool,
) -> MicrosandboxResult<()> {
    with_install_lock(config, || {
        let home = config.home();
        fs::create_dir_all(&home)?;
        let stage = tempfile::Builder::new()
            .prefix(".runtime-stage-")
            .tempdir_in(&home)?;
        let staged_msb = stage.path().join(microsandbox_utils::msb_binary_filename(
            std::env::consts::OS,
        ));
        let mut staged_library = stage
            .path()
            .join(microsandbox_utils::libkrunfw_filename(std::env::consts::OS));

        let decoder = GzDecoder::new(std::io::Cursor::new(bytes));
        let mut archive = Archive::new(decoder);
        let mut found_msb = false;
        let mut found_library = false;
        for entry in archive.entries()? {
            let mut entry = entry?;
            let path = entry.path()?;
            let mut components = path.components();
            // A lone `.` or `..` is one component but has no filename. Require a
            // normal basename so malformed archives return an error instead of panicking.
            let filename = match (components.next(), components.next()) {
                (Some(Component::Normal(filename)), None)
                    if entry.header().entry_type().is_file() =>
                {
                    filename
                }
                _ => {
                    return Err(MicrosandboxError::Custom(format!(
                        "runtime archive contains unexpected entry {}",
                        path.display()
                    )));
                }
            };
            let destination = if filename == staged_msb.file_name().expect("msb filename") {
                if found_msb {
                    return Err(MicrosandboxError::Custom(
                        "runtime archive contains duplicate msb entries".into(),
                    ));
                }
                found_msb = true;
                &staged_msb
            } else if filename == staged_library.file_name().expect("library filename")
                || (cfg!(target_os = "linux")
                    && matches!(
                        filename.to_str(),
                        Some("libkrunfw.so.5.2.1" | "libkrunfw.so.5.5.0" | "libkrunfw.so.5.6.0")
                    ))
            {
                if found_library {
                    return Err(MicrosandboxError::Custom(
                        "runtime archive contains duplicate libkrunfw entries".into(),
                    ));
                }
                found_library = true;
                // Keep the released basename for old SDKs that resolve the exact
                // firmware filename. Publication also keeps our canonical path.
                staged_library = stage.path().join(filename);
                &staged_library
            } else {
                return Err(MicrosandboxError::Custom(format!(
                    "runtime archive contains unexpected entry {}",
                    path.display()
                )));
            };
            entry.unpack(destination)?;
        }
        publish_pair(config, &staged_msb, &staged_library, force)
    })
}

fn publish_pair(
    config: &GlobalConfig,
    source_msb: &Path,
    source_library: &Path,
    force: bool,
) -> MicrosandboxResult<()> {
    if pair_presence(source_msb, source_library) != PairPresence::Complete {
        return Err(MicrosandboxError::RuntimeIncomplete(
            "source did not provide both runtime files".into(),
        ));
    }
    let runtime = runtime_in_home(config);
    let existing = pair_presence(&runtime.msb_path, &runtime.libkrunfw_path);
    if existing == PairPresence::Partial {
        return Err(MicrosandboxError::RuntimeIncomplete(format!(
            "refusing to repair partial installation at {}",
            config.home().display()
        )));
    }
    if existing == PairPresence::Complete && !force {
        return Ok(());
    }

    let bin_dir = runtime.msb_path.parent().expect("msb has parent");
    let lib_dir = runtime.libkrunfw_path.parent().expect("library has parent");
    fs::create_dir_all(bin_dir)?;
    fs::create_dir_all(lib_dir)?;
    let staged_library = runtime
        .libkrunfw_path
        .with_extension(format!("stage-{}", std::process::id()));
    let staged_msb = runtime
        .msb_path
        .with_extension(format!("stage-{}", std::process::id()));
    fs::copy(source_library, &staged_library)?;
    fs::copy(source_msb, &staged_msb)?;
    set_executable(&staged_library)?;
    set_executable(&staged_msb)?;

    let backup_library = runtime
        .libkrunfw_path
        .with_extension(format!("backup-{}", std::process::id()));
    let backup_msb = runtime
        .msb_path
        .with_extension(format!("backup-{}", std::process::id()));
    let replacing = existing == PairPresence::Complete;
    if replacing {
        // Remove the completion marker before changing the library. Readers
        // now fail closed until the new msb is published last.
        fs::rename(&runtime.msb_path, &backup_msb)?;
        if let Err(error) = fs::rename(&runtime.libkrunfw_path, &backup_library) {
            let _ = fs::rename(&backup_msb, &runtime.msb_path);
            return Err(error.into());
        }
    }

    if let Err(error) = fs::rename(&staged_library, &runtime.libkrunfw_path) {
        restore_pair(&runtime, &backup_msb, &backup_library, replacing);
        return Err(error.into());
    }
    let links_result = create_library_links(
        lib_dir,
        runtime
            .libkrunfw_path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default(),
        source_library.file_name().and_then(|name| name.to_str()),
    );
    if let Err(error) = links_result {
        let _ = fs::remove_file(&runtime.libkrunfw_path);
        restore_pair(&runtime, &backup_msb, &backup_library, replacing);
        return Err(error);
    }
    // Publish msb last: its presence is the completion marker for readers.
    if let Err(error) = fs::rename(&staged_msb, &runtime.msb_path) {
        let _ = fs::remove_file(&runtime.libkrunfw_path);
        restore_pair(&runtime, &backup_msb, &backup_library, replacing);
        return Err(error.into());
    }
    if replacing {
        let _ = fs::remove_file(backup_library);
        let _ = fs::remove_file(backup_msb);
    }
    Ok(())
}

fn with_install_lock<T>(
    config: &GlobalConfig,
    operation: impl FnOnce() -> MicrosandboxResult<T>,
) -> MicrosandboxResult<T> {
    fs::create_dir_all(config.home())?;
    let lock = microsandbox_utils::process_lock::open_lock_file(
        &config.home().join(".runtime-install.lock"),
    )?;
    microsandbox_utils::process_lock::lock_exclusive(&lock)?;
    let result = operation();
    let _ = microsandbox_utils::process_lock::unlock(&lock);
    result
}

fn restore_pair(
    runtime: &ResolvedRuntime,
    backup_msb: &Path,
    backup_library: &Path,
    replacing: bool,
) {
    if !replacing {
        return;
    }
    let _ = fs::rename(backup_library, &runtime.libkrunfw_path);
    let _ = fs::rename(backup_msb, &runtime.msb_path);
}

#[cfg(unix)]
fn set_executable(path: &Path) -> MicrosandboxResult<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_executable(_path: &Path) -> MicrosandboxResult<()> {
    Ok(())
}

#[cfg(unix)]
fn create_library_links(
    lib_dir: &Path,
    filename: &str,
    source_filename: Option<&str>,
) -> MicrosandboxResult<()> {
    let mut links: Vec<(String, String)> = if cfg!(target_os = "macos") {
        vec![("libkrunfw.dylib".into(), filename.into())]
    } else {
        let soname = format!("libkrunfw.so.{LIBKRUNFW_ABI}");
        vec![
            (soname.clone(), filename.into()),
            ("libkrunfw.so".into(), soname),
        ]
    };
    if cfg!(target_os = "linux")
        && let Some(previous_name) = source_filename.filter(|name| *name != filename)
    {
        links.push((previous_name.into(), filename.into()));
    }
    for (name, target) in links {
        let path = lib_dir.join(name);
        if path.exists() || path.is_symlink() {
            fs::remove_file(&path)?;
        }
        std::os::unix::fs::symlink(target, path)?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn create_library_links(
    _lib_dir: &Path,
    _filename: &str,
    _source_filename: Option<&str>,
) -> MicrosandboxResult<()> {
    Ok(())
}

async fn download_bytes(url: &str) -> MicrosandboxResult<Vec<u8>> {
    let response = reqwest::get(url).await?.error_for_status()?;
    let mut stream = response.bytes_stream();
    let mut data = Vec::new();
    while let Some(chunk) = stream.next().await {
        data.extend_from_slice(&chunk?);
    }
    Ok(data)
}

fn verify_archive_digest(bytes: &[u8], expected: &str) -> MicrosandboxResult<()> {
    let expected = expected.strip_prefix("sha256:").unwrap_or(expected);
    if expected.len() != 64 || !expected.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(MicrosandboxError::Custom(
            "invalid expected SHA-256 digest".into(),
        ));
    }
    let actual = hex::encode(Sha256::digest(bytes));
    if !actual.eq_ignore_ascii_case(expected) {
        return Err(MicrosandboxError::Custom(format!(
            "runtime archive SHA-256 mismatch: expected {expected}, got {actual}"
        )));
    }
    Ok(())
}

fn asset_name_from_url(url: &str) -> &str {
    url.rsplit('/').next().unwrap_or(url)
}

async fn fetch_release_checksum(
    version: &str,
    asset_name: &str,
) -> MicrosandboxResult<Option<String>> {
    let url = microsandbox_utils::checksums_download_url(version);
    let response = reqwest::get(&url).await?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let body = response.error_for_status()?.text().await?;
    Ok(parse_checksums_entry(&body, asset_name))
}

fn parse_checksums_entry(body: &str, asset_name: &str) -> Option<String> {
    for line in body.lines() {
        let mut parts = line.split_whitespace();
        let Some(digest) = parts.next() else {
            continue;
        };
        let Some(name) = parts.next() else {
            continue;
        };
        let clean = name.trim_start_matches('*');
        let clean = clean.strip_prefix("./").unwrap_or(clean);
        if clean == asset_name {
            return Some(digest.to_string());
        }
    }
    None
}

fn publish_msb_binary_bytes(config: &GlobalConfig, bytes: &[u8]) -> MicrosandboxResult<PathBuf> {
    with_install_lock(config, || {
        let runtime = runtime_in_home(config);
        let bin_dir = runtime.msb_path.parent().expect("msb has parent");
        fs::create_dir_all(bin_dir)?;
        let staged = runtime
            .msb_path
            .with_extension(format!("stage-{}", std::process::id()));
        fs::write(&staged, bytes)?;
        set_executable(&staged)?;
        fs::rename(&staged, &runtime.msb_path)?;
        Ok(runtime.msb_path)
    })
}

fn publish_libkrunfw_bytes(config: &GlobalConfig, bytes: &[u8]) -> MicrosandboxResult<PathBuf> {
    with_install_lock(config, || {
        let runtime = runtime_in_home(config);
        let lib_dir = runtime.libkrunfw_path.parent().expect("library has parent");
        fs::create_dir_all(lib_dir)?;
        let staged = runtime
            .libkrunfw_path
            .with_extension(format!("stage-{}", std::process::id()));
        fs::write(&staged, bytes)?;
        set_executable(&staged)?;
        fs::rename(&staged, &runtime.libkrunfw_path)?;
        create_library_links(
            lib_dir,
            runtime
                .libkrunfw_path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default(),
            None,
        )?;
        Ok(runtime.libkrunfw_path)
    })
}

fn install_unkernel_archive_bytes(
    config: &GlobalConfig,
    archive: &[u8],
) -> MicrosandboxResult<PathBuf> {
    const ALLOWED_ENTRIES: &[&str] = &[
        "runner.mjs",
        "unkernel.wasm",
        "unkernel-m64.wasm",
        "unkernel-worker",
        "unkernel-worker.exe",
        "agentd-aarch64",
    ];
    const EXECUTABLE_ENTRIES: &[&str] =
        &["unkernel-worker", "unkernel-worker.exe", "agentd-aarch64"];

    with_install_lock(config, || {
        let home = config.home();
        fs::create_dir_all(&home)?;
        let stage = tempfile::Builder::new()
            .prefix(".unkernel-stage-")
            .tempdir_in(&home)?;

        let mut tar = Archive::new(GzDecoder::new(archive));
        let mut unpacked_count = 0usize;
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
                        "unkernel archive contains unexpected entry {}",
                        path.display()
                    )));
                }
            };
            let Some(name_str) = filename.to_str() else {
                return Err(MicrosandboxError::Custom(
                    "unkernel archive contains non-UTF-8 entry name".into(),
                ));
            };
            if !ALLOWED_ENTRIES.contains(&name_str) {
                return Err(MicrosandboxError::Custom(format!(
                    "unkernel archive contains unexpected entry {name_str}"
                )));
            }
            let dest = stage.path().join(name_str);
            let is_exec = EXECUTABLE_ENTRIES.contains(&name_str);
            entry.unpack(&dest)?;
            if is_exec {
                set_executable(&dest)?;
            }
            unpacked_count += 1;
        }

        if unpacked_count == 0 {
            return Err(MicrosandboxError::Custom(
                "unkernel archive was empty".into(),
            ));
        }

        let target_dir = home.join("unkernel");
        let backup_dir = home.join(format!(".unkernel-backup-{}", std::process::id()));
        if backup_dir.exists() {
            let _ = fs::remove_dir_all(&backup_dir);
        }
        let had_existing = target_dir.exists();
        if had_existing {
            fs::rename(&target_dir, &backup_dir)?;
        }

        let stage_path = stage.keep();
        if let Err(error) = fs::rename(&stage_path, &target_dir) {
            let _ = fs::remove_dir_all(&stage_path);
            if had_existing {
                let _ = fs::rename(&backup_dir, &target_dir);
            }
            return Err(error.into());
        }
        if had_existing {
            let _ = fs::remove_dir_all(&backup_dir);
        }
        Ok(target_dir)
    })
}

fn verify_home(config: &GlobalConfig) -> MicrosandboxResult<()> {
    verify_installation(
        &config.home().join(BIN_SUBDIR),
        &config.home().join(LIB_SUBDIR),
    )
}

fn resolved_installed(config: &GlobalConfig) -> MicrosandboxResult<ResolvedRuntime> {
    let runtime = runtime_in_home(config);
    require_pair(
        runtime.msb_path,
        Some(runtime.libkrunfw_path),
        RuntimeOrigin::Installed,
        false,
    )
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn archive_bytes(entries: &[(&str, tar::EntryType, &[u8])]) -> Vec<u8> {
        let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let mut archive = tar::Builder::new(encoder);
        for (name, entry_type, bytes) in entries {
            let mut header = tar::Header::new_gnu();
            // Write the raw name so malicious fixtures reach our reader instead
            // of being rejected by tar::Builder's safe path setter first.
            assert!(name.len() < 100, "fixture name fits the tar name field");
            header.as_mut_bytes()[..name.len()].copy_from_slice(name.as_bytes());
            header.set_entry_type(*entry_type);
            if entry_type.is_symlink() || entry_type.is_hard_link() {
                header.set_link_name("../outside-target").unwrap();
            }
            header.set_mode(0o755);
            header.set_size(bytes.len() as u64);
            header.set_cksum();
            archive.append(&header, *bytes).unwrap();
        }
        archive
            .into_inner()
            .unwrap()
            .finish()
            .expect("finish test runtime archive")
    }

    fn pair_fixture(root: &Path, name: &str) -> (GlobalConfig, PathBuf) {
        let config = GlobalConfig {
            home: Some(root.join(name)),
            ..Default::default()
        };
        let runtime = runtime_in_home(&config);
        fs::create_dir_all(runtime.msb_path.parent().unwrap()).unwrap();
        fs::create_dir_all(runtime.libkrunfw_path.parent().unwrap()).unwrap();
        fs::write(&runtime.msb_path, b"an older installed runtime").unwrap();
        fs::write(&runtime.libkrunfw_path, b"matching firmware").unwrap();
        (config, runtime.msb_path)
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_executable_uses_target_firmware() {
        let temp = tempfile::tempdir().unwrap();
        let (config, msb) = pair_fixture(temp.path(), "runtime");
        let library = runtime_in_home(&config).libkrunfw_path;
        let link_dir = temp.path().join("local/bin");
        fs::create_dir_all(&link_dir).unwrap();
        let link = link_dir.join("msb");
        // Cover the installer's command alias and relative symlink chains too.
        std::os::unix::fs::symlink("msb", msb.with_file_name("microsandbox")).unwrap();
        std::os::unix::fs::symlink("../../runtime/bin/microsandbox", &link).unwrap();
        let unrelated = link_dir.join(microsandbox_utils::libkrunfw_filename(std::env::consts::OS));
        fs::write(&unrelated, b"unrelated firmware").unwrap();

        for flat_layout in [false, true] {
            let expected = if flat_layout {
                let adjacent = msb.parent().unwrap().join(library.file_name().unwrap());
                fs::rename(&library, &adjacent).unwrap();
                adjacent
            } else {
                library.clone()
            };
            let mut config = config.clone();
            config.paths.msb = Some(link.clone());
            let runtime = resolve_runtime(&config).unwrap();
            assert_eq!(runtime.msb_path, link);
            assert_eq!(
                runtime.libkrunfw_path.canonicalize().unwrap(),
                expected.canonicalize().unwrap()
            );

            // Explicit overrides still take precedence over inferred firmware.
            config.paths.libkrunfw = Some(unrelated.clone());
            assert_eq!(resolve_runtime(&config).unwrap().libkrunfw_path, unrelated);
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_incomplete_runtime_does_not_fall_back_to_home() {
        let temp = tempfile::tempdir().unwrap();
        let (mut config, _) = pair_fixture(temp.path(), "home");
        let (incomplete, msb) = pair_fixture(temp.path(), "incomplete");
        fs::remove_file(runtime_in_home(&incomplete).libkrunfw_path).unwrap();
        let link = temp.path().join("msb");
        std::os::unix::fs::symlink(&msb, &link).unwrap();
        config.paths.msb = Some(link);
        assert!(matches!(
            resolve_runtime(&config),
            Err(MicrosandboxError::RuntimeIncomplete(_))
        ));
    }

    #[test]
    fn home_precedes_package_without_inspecting_versions() {
        let temp = tempfile::tempdir().unwrap();
        let (config, home_msb) = pair_fixture(temp.path(), "home");
        let (_, packaged_msb) = pair_fixture(temp.path(), "package");
        let runtime = resolve_runtime_candidates(
            &config,
            RuntimeCandidates {
                packaged_msb: Some(packaged_msb),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(runtime.msb_path, home_msb);
        assert_eq!(runtime.origin, RuntimeOrigin::Home);
    }

    #[test]
    fn package_is_used_only_when_home_is_absent() {
        let temp = tempfile::tempdir().unwrap();
        let (_, packaged_msb) = pair_fixture(temp.path(), "package");
        let config = GlobalConfig {
            home: Some(temp.path().join("absent")),
            ..Default::default()
        };
        let runtime = resolve_runtime_candidates(
            &config,
            RuntimeCandidates {
                packaged_msb: Some(packaged_msb.clone()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(runtime.msb_path, packaged_msb);
        assert_eq!(runtime.origin, RuntimeOrigin::SdkPackage);
        assert!(!config.home().exists(), "resolution must remain read-only");
    }

    #[test]
    fn neither_half_of_a_partial_home_is_masked_by_package() {
        let temp = tempfile::tempdir().unwrap();
        let (_, packaged_msb) = pair_fixture(temp.path(), "package");
        for remove_msb in [false, true] {
            let (config, _) =
                pair_fixture(temp.path(), if remove_msb { "no-msb" } else { "no-lib" });
            let home = runtime_in_home(&config);
            fs::remove_file(if remove_msb {
                &home.msb_path
            } else {
                &home.libkrunfw_path
            })
            .unwrap();
            assert!(matches!(
                resolve_runtime_candidates(
                    &config,
                    RuntimeCandidates {
                        packaged_msb: Some(packaged_msb.clone()),
                        ..Default::default()
                    }
                ),
                Err(MicrosandboxError::RuntimeIncomplete(_))
            ));
        }
    }

    #[test]
    fn explicit_paths_precede_home_and_package_and_fail_closed() {
        let temp = tempfile::tempdir().unwrap();
        let (mut config, _) = pair_fixture(temp.path(), "home");
        let (_, packaged_msb) = pair_fixture(temp.path(), "package");
        let (_, configured_msb) = pair_fixture(temp.path(), "configured");
        let (_, explicit_msb) = pair_fixture(temp.path(), "explicit");
        let (_, env_msb) = pair_fixture(temp.path(), "environment");
        config.paths.msb = Some(configured_msb.clone());
        for (environment, explicit, expected) in [
            (Some(env_msb.clone()), Some(explicit_msb.clone()), env_msb),
            (None, Some(explicit_msb.clone()), explicit_msb),
            (None, None, configured_msb),
        ] {
            let runtime = resolve_runtime_candidates(
                &config,
                RuntimeCandidates {
                    env_msb: environment,
                    explicit_msb: explicit,
                    packaged_msb: Some(packaged_msb.clone()),
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(runtime.msb_path, expected);
        }
        assert!(matches!(
            resolve_runtime_candidates(
                &config,
                RuntimeCandidates {
                    env_msb: Some(temp.path().join("missing")),
                    packaged_msb: Some(packaged_msb),
                    ..Default::default()
                }
            ),
            Err(MicrosandboxError::RuntimeIncomplete(_))
        ));
    }

    #[test]
    fn explicit_library_override_applies_to_home_or_package() {
        let temp = tempfile::tempdir().unwrap();
        let (home, _) = pair_fixture(temp.path(), "home");
        let (_, packaged_msb) = pair_fixture(temp.path(), "package");
        let library = temp.path().join("user-library");
        fs::write(&library, b"explicit firmware").unwrap();
        for config in [
            home,
            GlobalConfig {
                home: Some(temp.path().join("absent")),
                ..Default::default()
            },
        ] {
            let runtime = resolve_runtime_candidates(
                &config,
                RuntimeCandidates {
                    explicit_library: Some(library.clone()),
                    packaged_msb: Some(packaged_msb.clone()),
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(runtime.libkrunfw_path, library);
        }
    }

    #[test]
    fn explicit_library_without_any_executable_does_not_trigger_installation() {
        let temp = tempfile::tempdir().unwrap();
        let config = GlobalConfig {
            home: Some(temp.path().join("absent")),
            ..Default::default()
        };
        assert!(matches!(
            resolve_runtime_candidates(
                &config,
                RuntimeCandidates {
                    explicit_library: Some(temp.path().join("library")),
                    ..Default::default()
                }
            ),
            Err(MicrosandboxError::RuntimeIncomplete(_))
        ));
    }

    #[tokio::test]
    async fn ensure_reuses_home_even_when_embedded_install_is_requested() {
        let temp = tempfile::tempdir().unwrap();
        let (config, home_msb) = pair_fixture(temp.path(), "home");
        // This also works without the feature: resolution wins before inspecting
        // the install source, force flag, digest, or requested release version.
        let runtime = ensure_runtime(
            &config,
            InstallOptions {
                source: InstallSource::EmbeddedArchive,
                force: true,
                expected_archive_sha256: Some("invalid".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(runtime.msb_path, home_msb);
        // Read the fixture-owned path after checking the returned selection. A
        // resolver result must never choose which file this assertion reads.
        assert_eq!(fs::read(&home_msb).unwrap(), b"an older installed runtime");
    }

    #[cfg(feature = "embed-binaries")]
    #[tokio::test]
    async fn embedded_archive_is_installed_only_by_explicit_ensure() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("absent");
        let expected_msb = home
            .join(BIN_SUBDIR)
            .join(microsandbox_utils::msb_binary_filename(
                std::env::consts::OS,
            ));
        let expected_library = home
            .join(LIB_SUBDIR)
            .join(microsandbox_utils::libkrunfw_filename(std::env::consts::OS));
        let config = GlobalConfig {
            home: Some(home),
            ..Default::default()
        };
        assert!(matches!(
            resolve_runtime(&config),
            Err(MicrosandboxError::RuntimeNotInstalled(_))
        ));
        assert!(!config.home().exists());
        let runtime = ensure_runtime(
            &config,
            InstallOptions {
                source: InstallSource::EmbeddedArchive,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(runtime.origin, RuntimeOrigin::Installed);
        // Assert exact destinations before checking fixture-owned paths. Archive
        // contents and resolver results cannot redirect these filesystem probes.
        assert_eq!(runtime.msb_path, expected_msb);
        assert_eq!(runtime.libkrunfw_path, expected_library);
        assert!(expected_msb.is_file());
        assert!(expected_library.is_file());
        assert_eq!(
            resolve_runtime(&config).unwrap().origin,
            RuntimeOrigin::Home
        );
    }

    #[tokio::test]
    async fn directory_install_publishes_the_complete_pair() {
        let source = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let msb_name = microsandbox_utils::msb_binary_filename(std::env::consts::OS);
        let library_name = microsandbox_utils::libkrunfw_filename(std::env::consts::OS);
        fs::write(source.path().join(&msb_name), b"msb").unwrap();
        fs::write(source.path().join(&library_name), b"libkrunfw").unwrap();
        let config = GlobalConfig {
            home: Some(home.path().to_path_buf()),
            ..Default::default()
        };

        let runtime = install_runtime(
            &config,
            InstallOptions {
                source: InstallSource::Directory(source.path().to_path_buf()),
                verify: false,
                ..Default::default()
            },
        )
        .await
        .unwrap();

        assert_eq!(runtime.origin, RuntimeOrigin::Installed);
        let expected_msb = home.path().join(BIN_SUBDIR).join(msb_name);
        let expected_library = home.path().join(LIB_SUBDIR).join(library_name);
        assert_eq!(runtime.msb_path, expected_msb);
        assert_eq!(runtime.libkrunfw_path, expected_library);
        assert!(expected_msb.is_file());
        assert!(expected_library.is_file());
    }

    #[tokio::test]
    async fn forced_directory_install_replaces_both_files() {
        let source = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let msb_name = microsandbox_utils::msb_binary_filename(std::env::consts::OS);
        let library_name = microsandbox_utils::libkrunfw_filename(std::env::consts::OS);
        fs::create_dir_all(home.path().join(BIN_SUBDIR)).unwrap();
        fs::create_dir_all(home.path().join(LIB_SUBDIR)).unwrap();
        fs::write(home.path().join(BIN_SUBDIR).join(&msb_name), b"old-msb").unwrap();
        fs::write(
            home.path().join(LIB_SUBDIR).join(&library_name),
            b"old-library",
        )
        .unwrap();
        fs::write(source.path().join(&msb_name), b"new-msb").unwrap();
        fs::write(source.path().join(&library_name), b"new-library").unwrap();
        let config = GlobalConfig {
            home: Some(home.path().to_path_buf()),
            ..Default::default()
        };

        let runtime = install_runtime(
            &config,
            InstallOptions {
                source: InstallSource::Directory(source.path().to_path_buf()),
                force: true,
                verify: false,
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let expected_msb = home.path().join(BIN_SUBDIR).join(msb_name);
        let expected_library = home.path().join(LIB_SUBDIR).join(library_name);
        assert_eq!(runtime.msb_path, expected_msb);
        assert_eq!(runtime.libkrunfw_path, expected_library);
        assert_eq!(fs::read(expected_msb).unwrap(), b"new-msb");
        assert_eq!(fs::read(expected_library).unwrap(), b"new-library");
    }

    #[test]
    fn explicit_partial_pair_fails_closed() {
        let temp = tempfile::tempdir().unwrap();
        let msb = temp.path().join("msb");
        fs::write(&msb, b"msb").unwrap();
        let config = GlobalConfig {
            paths: crate::config::PathsConfig {
                msb: Some(msb),
                libkrunfw: Some(temp.path().join("missing-libkrunfw")),
                ..Default::default()
            },
            ..Default::default()
        };

        assert!(matches!(
            resolve_runtime(&config),
            Err(MicrosandboxError::RuntimeIncomplete(_))
        ));
        // Public path helpers must not independently accept the existing half of a broken pair.
        assert!(matches!(
            config.resolve_msb_path(),
            Err(MicrosandboxError::RuntimeIncomplete(_))
        ));
        assert!(matches!(
            config.resolve_libkrunfw_path(),
            Err(MicrosandboxError::RuntimeIncomplete(_))
        ));
    }

    #[test]
    fn runtime_resolution_is_read_only_when_the_pair_is_absent() {
        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("missing-home");
        let config = GlobalConfig {
            home: Some(home.clone()),
            ..Default::default()
        };

        assert!(matches!(
            resolve_runtime(&config),
            Err(MicrosandboxError::RuntimeNotInstalled(_))
        ));
        assert!(config.resolve_msb_path().is_err());
        assert!(config.resolve_libkrunfw_path().is_err());
        assert!(!home.exists());
    }

    #[tokio::test]
    async fn archive_digest_mismatch_precedes_installation_mutations() {
        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("uncreated-home");
        let archive = root.path().join("runtime.tar.gz");
        fs::write(&archive, b"untrusted archive bytes").unwrap();
        let config = GlobalConfig {
            home: Some(home.clone()),
            ..Default::default()
        };
        let error = install_runtime(
            &config,
            InstallOptions {
                source: InstallSource::Archive(archive),
                expected_archive_sha256: Some("00".repeat(32)),
                verify: false,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("SHA-256"), "{error}");
        assert!(!home.exists());
    }

    #[test]
    fn runtime_archive_rejects_unexpected_entries() {
        let home = tempfile::tempdir().unwrap();
        let config = GlobalConfig {
            home: Some(home.path().to_path_buf()),
            ..Default::default()
        };
        let msb_name = microsandbox_utils::msb_binary_filename(std::env::consts::OS);
        let library_name = microsandbox_utils::libkrunfw_filename(std::env::consts::OS);
        let archive = archive_bytes(&[
            (&msb_name, tar::EntryType::Regular, b"msb"),
            (&library_name, tar::EntryType::Regular, b"libkrunfw"),
            ("unexpected", tar::EntryType::Regular, b"unexpected"),
        ]);

        let error = install_archive_bytes(&config, &archive, false).unwrap_err();
        assert!(error.to_string().contains("unexpected entry"));
        assert!(!runtime_in_home(&config).msb_path.exists());
        assert!(!runtime_in_home(&config).libkrunfw_path.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn previous_firmware_basenames_remain_resolvable_after_installation() {
        for previous in [
            "libkrunfw.so.5.2.1",
            "libkrunfw.so.5.5.0",
            "libkrunfw.so.5.6.0",
        ] {
            let home = tempfile::tempdir().unwrap();
            let config = GlobalConfig {
                home: Some(home.path().to_path_buf()),
                ..Default::default()
            };
            let bytes = archive_bytes(&[
                ("msb", tar::EntryType::Regular, b"previous-msb"),
                (
                    previous,
                    tar::EntryType::Regular,
                    b"matching-previous-firmware",
                ),
            ]);
            install_archive_bytes(&config, &bytes, false).unwrap();
            let current = runtime_in_home(&config);
            assert_eq!(
                fs::read(&current.libkrunfw_path).unwrap(),
                b"matching-previous-firmware"
            );
            assert_eq!(
                fs::read(home.path().join(LIB_SUBDIR).join(previous)).unwrap(),
                b"matching-previous-firmware"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn runtime_archive_rejects_multiple_firmware_versions_before_publication() {
        let home = tempfile::tempdir().unwrap();
        let config = GlobalConfig {
            home: Some(home.path().to_path_buf()),
            ..Default::default()
        };
        let archive = archive_bytes(&[
            ("msb", tar::EntryType::Regular, b"msb"),
            ("libkrunfw.so.5.2.1", tar::EntryType::Regular, b"first"),
            ("libkrunfw.so.5.5.0", tar::EntryType::Regular, b"second"),
        ]);
        let error = install_archive_bytes(&config, &archive, false).unwrap_err();
        assert!(error.to_string().contains("duplicate libkrunfw"));
        assert!(!runtime_in_home(&config).msb_path.exists());
    }

    #[tokio::test]
    async fn archive_install_cannot_choose_the_returned_executable_path() {
        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("home");
        let archive_path = root.path().join("caller-selected-archive-name.tar.gz");
        let msb_name = microsandbox_utils::msb_binary_filename(std::env::consts::OS);
        let library_name = microsandbox_utils::libkrunfw_filename(std::env::consts::OS);
        let archive = archive_bytes(&[
            (
                &msb_name,
                tar::EntryType::Regular,
                b"../not-an-executable-path",
            ),
            (&library_name, tar::EntryType::Regular, b"library payload"),
        ]);
        fs::write(&archive_path, archive).unwrap();
        let config = GlobalConfig {
            home: Some(home.clone()),
            ..Default::default()
        };
        let runtime = install_runtime(
            &config,
            InstallOptions {
                source: InstallSource::Archive(archive_path),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        assert_eq!(runtime.origin, RuntimeOrigin::Installed);
        assert_eq!(runtime.msb_path, home.join(BIN_SUBDIR).join(msb_name));
        assert_eq!(
            runtime.libkrunfw_path,
            home.join(LIB_SUBDIR).join(library_name)
        );
        assert_eq!(
            fs::read(runtime.msb_path).unwrap(),
            b"../not-an-executable-path"
        );
        assert_eq!(
            fs::read(runtime.libkrunfw_path).unwrap(),
            b"library payload"
        );
        assert!(!root.path().join("not-an-executable-path").exists());
    }

    #[test]
    fn unsafe_archive_entries_fail_before_publishing_or_replacing_a_pair() {
        let msb_name = microsandbox_utils::msb_binary_filename(std::env::consts::OS);
        let library_name = microsandbox_utils::libkrunfw_filename(std::env::consts::OS);
        for (name, entry_type, expected_error) in [
            (".", tar::EntryType::Regular, "unexpected entry"),
            ("..", tar::EntryType::Regular, "unexpected entry"),
            ("", tar::EntryType::Regular, "unexpected entry"),
            (
                "../escaped-msb",
                tar::EntryType::Regular,
                "unexpected entry",
            ),
            ("/absolute-msb", tar::EntryType::Regular, "unexpected entry"),
            ("nested/msb", tar::EntryType::Regular, "unexpected entry"),
            ("unexpected", tar::EntryType::Regular, "unexpected entry"),
            (
                msb_name.as_str(),
                tar::EntryType::Symlink,
                "unexpected entry",
            ),
            (
                library_name.as_str(),
                tar::EntryType::Link,
                "unexpected entry",
            ),
            (msb_name.as_str(), tar::EntryType::Regular, "duplicate msb"),
        ] {
            for existing in [false, true] {
                let root = tempfile::tempdir().unwrap();
                let config = GlobalConfig {
                    home: Some(root.path().join("home")),
                    ..Default::default()
                };
                let runtime = runtime_in_home(&config);
                if existing {
                    fs::create_dir_all(runtime.msb_path.parent().unwrap()).unwrap();
                    fs::create_dir_all(runtime.libkrunfw_path.parent().unwrap()).unwrap();
                    fs::write(&runtime.msb_path, b"original-msb").unwrap();
                    fs::write(&runtime.libkrunfw_path, b"original-library").unwrap();
                }
                // Place the bad entry after both legitimate files: even a
                // complete staged pair must not publish until parsing finishes.
                let archive = archive_bytes(&[
                    (&msb_name, tar::EntryType::Regular, b"replacement-msb"),
                    (
                        &library_name,
                        tar::EntryType::Regular,
                        b"replacement-library",
                    ),
                    (name, entry_type, b""),
                ]);
                let error = install_archive_bytes(&config, &archive, true).unwrap_err();
                assert!(
                    error.to_string().contains(expected_error),
                    "{name}: {error}"
                );
                if existing {
                    assert_eq!(fs::read(&runtime.msb_path).unwrap(), b"original-msb");
                    assert_eq!(
                        fs::read(&runtime.libkrunfw_path).unwrap(),
                        b"original-library"
                    );
                } else {
                    assert!(!runtime.msb_path.exists());
                    assert!(!runtime.libkrunfw_path.exists());
                }
                assert!(!root.path().join("escaped-msb").exists());
                assert!(!config.home().join("nested").exists());
            }
        }
    }

    #[cfg(feature = "embed-binaries")]
    #[test]
    fn embedded_ensure_materializes_into_normal_home_layout_without_network_io() {
        let home = tempfile::tempdir().unwrap();
        let config = GlobalConfig {
            home: Some(home.path().to_path_buf()),
            ..Default::default()
        };

        // No I/O driver is enabled: a Tokio/reqwest download cannot complete
        // here. This tests the selected embedded branch, not packet filtering
        // or the separate, explicitly requested ReleaseDownload installer.
        let offline = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let embedded = EMBEDDED_RUNTIME_ARCHIVE.expect("compiled embedded runtime");
        let runtime = offline
            .block_on(ensure_runtime(
                &config,
                InstallOptions {
                    source: InstallSource::EmbeddedArchive,
                    expected_archive_sha256: Some(hex::encode(Sha256::digest(embedded))),
                    verify: false,
                    ..Default::default()
                },
            ))
            .unwrap();

        assert_eq!(runtime.origin, RuntimeOrigin::Installed);
        let expected_msb =
            home.path()
                .join(BIN_SUBDIR)
                .join(microsandbox_utils::msb_binary_filename(
                    std::env::consts::OS,
                ));
        let expected_library = home
            .path()
            .join(LIB_SUBDIR)
            .join(microsandbox_utils::libkrunfw_filename(std::env::consts::OS));
        assert_eq!(runtime.msb_path, expected_msb);
        assert_eq!(runtime.libkrunfw_path, expected_library);
        assert!(expected_msb.is_file());
        assert!(expected_library.is_file());
        let mut archive = Archive::new(GzDecoder::new(embedded));
        for entry in archive.entries().unwrap() {
            let mut entry = entry.unwrap();
            let name = entry.path().unwrap();
            let destination = if name == Path::new(expected_msb.file_name().unwrap()) {
                &expected_msb
            } else {
                assert_eq!(name, Path::new(expected_library.file_name().unwrap()));
                &expected_library
            };
            let mut expected = Vec::new();
            std::io::Read::read_to_end(&mut entry, &mut expected).unwrap();
            assert_eq!(fs::read(destination).unwrap(), expected);
        }
    }

    #[test]
    fn resolve_sandbox_runtime_handles_explicit_env_config_auto_and_invalid() {
        let _env_guard = crate::test_support::lock_env();
        let dir = tempfile::tempdir().unwrap();
        let mut config = GlobalConfig {
            home: Some(dir.path().to_path_buf()),
            ..Default::default()
        };
        let previous = [
            ENV_RUNTIME,
            ENV_VM_BACKEND,
            "MSB_UNKERNEL_BIN",
            "MSB_UNKERNEL_RUNNER",
        ]
        .map(|name| (name, std::env::var_os(name)));
        let _restore = scopeguard::guard(previous, |previous| {
            for (name, value) in previous {
                // SAFETY: shared environment lock is held by `_env_guard`.
                unsafe {
                    match value {
                        Some(value) => std::env::set_var(name, value),
                        None => std::env::remove_var(name),
                    }
                }
            }
        });

        // SAFETY: shared environment lock is held by `_env_guard`.
        unsafe {
            std::env::remove_var(ENV_RUNTIME);
            std::env::remove_var(ENV_VM_BACKEND);
            std::env::remove_var("MSB_UNKERNEL_BIN");
            std::env::remove_var("MSB_UNKERNEL_RUNNER");
        }
        assert_eq!(
            resolve_sandbox_runtime(None, &config).unwrap().runtime,
            "libkrun"
        );
        assert_eq!(
            resolve_sandbox_runtime(Some("unkernel"), &config)
                .unwrap()
                .runtime,
            "unkernel"
        );
        assert!(resolve_sandbox_runtime(Some("qemu"), &config).is_err());

        // Persisted sandbox_defaults.runtime applies when no explicit/env override is set.
        config.sandbox_defaults.runtime = Some("unkernel".to_string());
        assert_eq!(
            resolve_sandbox_runtime(None, &config).unwrap().runtime,
            "unkernel"
        );
        assert_eq!(
            resolve_sandbox_runtime(Some("libkrun"), &config)
                .unwrap()
                .runtime,
            "libkrun"
        );

        // Env overrides persisted config.
        // SAFETY: shared environment lock is held by `_env_guard`.
        unsafe {
            std::env::set_var(ENV_RUNTIME, "libkrun");
        }
        assert_eq!(
            resolve_sandbox_runtime(None, &config).unwrap().runtime,
            "libkrun"
        );
        config.sandbox_defaults.runtime = None;

        // Legacy MSB_VM_BACKEND applies when MSB_RUNTIME is unset, and MSB_RUNTIME wins.
        // SAFETY: shared environment lock is held by `_env_guard`.
        unsafe {
            std::env::remove_var(ENV_RUNTIME);
            std::env::set_var(ENV_VM_BACKEND, "unkernel");
        }
        assert_eq!(
            resolve_sandbox_runtime(None, &config).unwrap().runtime,
            "unkernel"
        );
        // SAFETY: shared environment lock is held by `_env_guard`.
        unsafe {
            std::env::set_var(ENV_RUNTIME, "libkrun");
        }
        assert_eq!(
            resolve_sandbox_runtime(None, &config).unwrap().runtime,
            "libkrun"
        );
        assert_eq!(
            resolve_sandbox_runtime(Some("unkernel"), &config)
                .unwrap()
                .runtime,
            "unkernel"
        );

        // SAFETY: shared environment lock is held by `_env_guard`.
        unsafe {
            std::env::remove_var(ENV_RUNTIME);
            std::env::remove_var(ENV_VM_BACKEND);
        }

        // With no libkrunfw installed in this empty temp home, `auto` falls back to unkernel.
        let auto = resolve_sandbox_runtime(Some("auto"), &config).unwrap();
        assert_eq!(auto.runtime, "unkernel");
        assert!(auto.auto_fallback_reason.is_some());

        // Exclusive unkernel install (msb + unkernel-worker, no libkrunfw) auto-selects unkernel
        // with zero configuration.
        let msb = dir
            .path()
            .join(BIN_SUBDIR)
            .join(microsandbox_utils::msb_binary_filename(
                std::env::consts::OS,
            ));
        fs::create_dir_all(msb.parent().unwrap()).unwrap();
        fs::write(&msb, "msb").unwrap();
        let worker = dir.path().join("unkernel").join(if cfg!(windows) {
            "unkernel-worker.exe"
        } else {
            "unkernel-worker"
        });
        fs::create_dir_all(worker.parent().unwrap()).unwrap();
        fs::write(&worker, "worker").unwrap();
        assert_eq!(
            resolve_sandbox_runtime(None, &config).unwrap().runtime,
            "unkernel"
        );
    }

    #[test]
    fn resolve_runtime_for_backend_allows_unkernel_without_libkrunfw() {
        let _env_guard = crate::test_support::lock_env();
        let dir = tempfile::tempdir().unwrap();
        let msb = dir
            .path()
            .join(BIN_SUBDIR)
            .join(microsandbox_utils::msb_binary_filename(
                std::env::consts::OS,
            ));
        fs::create_dir_all(msb.parent().unwrap()).unwrap();
        fs::write(&msb, "msb").unwrap();
        let config = GlobalConfig {
            home: Some(dir.path().to_path_buf()),
            ..Default::default()
        };

        assert!(resolve_runtime_for_backend(&config, Some("libkrun")).is_err());
        let resolved = resolve_runtime_for_backend(&config, Some("unkernel")).unwrap();
        assert_eq!(resolved.msb_path, msb);
        assert!(resolved.libkrunfw_path.as_os_str().is_empty());
    }

    #[test]
    fn parse_checksums_entry_matches_plain_binary_and_dot_slash_formats() {
        let body = "\
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  msb-unkernel-bundle.tar.gz\n\
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb *./libkrunfw-darwin-aarch64.dylib\n";
        assert_eq!(
            parse_checksums_entry(body, "msb-unkernel-bundle.tar.gz").as_deref(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert_eq!(
            parse_checksums_entry(body, "libkrunfw-darwin-aarch64.dylib").as_deref(),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        );
        assert_eq!(parse_checksums_entry(body, "missing.tar.gz"), None);
    }

    #[test]
    fn install_unkernel_archive_validates_entries_swaps_atomically_and_removes() {
        let dir = tempfile::tempdir().unwrap();
        let config = GlobalConfig {
            home: Some(dir.path().to_path_buf()),
            ..Default::default()
        };

        let make_tar_gz = |files: &[(&str, &[u8])]| -> Vec<u8> {
            let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            {
                let mut builder = tar::Builder::new(&mut gz);
                for (name, data) in files {
                    let mut header = tar::Header::new_gnu();
                    header.set_size(data.len() as u64);
                    header.set_mode(0o644);
                    header.set_cksum();
                    builder.append_data(&mut header, *name, *data).unwrap();
                }
                builder.finish().unwrap();
            }
            gz.finish().unwrap()
        };

        // Unexpected files are rejected before mutating MSB_HOME.
        let bad_archive = make_tar_gz(&[("evil.sh", b"#!/bin/sh")]);
        assert!(install_unkernel_archive_bytes(&config, &bad_archive).is_err());
        assert!(!dir.path().join("unkernel").exists());

        // Valid lean bundle installs cleanly.
        let bundle = make_tar_gz(&[
            ("runner.mjs", b"// runner"),
            ("unkernel.wasm", b"wasm32"),
            ("unkernel-m64.wasm", b"wasm64"),
            ("agentd-aarch64", b"elf"),
        ]);
        let installed = install_unkernel_archive_bytes(&config, &bundle).unwrap();
        assert_eq!(installed, dir.path().join("unkernel"));
        assert!(installed.join("runner.mjs").is_file());
        assert!(installed.join("unkernel-m64.wasm").is_file());

        // Switching to standalone SEA replaces previous bundle files cleanly (no stale runner.mjs).
        let sea = make_tar_gz(&[("unkernel-worker", b"sea"), ("agentd-aarch64", b"elf2")]);
        install_unkernel_archive_bytes(&config, &sea).unwrap();
        assert!(installed.join("unkernel-worker").is_file());
        assert!(!installed.join("runner.mjs").exists());

        // Removal cleans the directory and reports presence accurately.
        assert!(remove_unkernel_runtime(&config).unwrap());
        assert!(!installed.exists());
        assert!(!remove_unkernel_runtime(&config).unwrap());

        // libkrunfw publish & remove round-trip.
        let lib_path = publish_libkrunfw_bytes(&config, b"libkrunfw-bytes").unwrap();
        assert!(lib_path.is_file());
        assert!(remove_libkrun_runtime(&config).unwrap());
        assert!(!lib_path.exists());
        assert!(!remove_libkrun_runtime(&config).unwrap());
    }
}
