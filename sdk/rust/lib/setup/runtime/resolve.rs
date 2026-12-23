//! Read-only host runtime resolution for `msb` and `libkrunfw`.

use std::env;
use std::path::{Path, PathBuf};

use microsandbox_utils::{BIN_SUBDIR, LIB_SUBDIR, libkrunfw_filename, msb_binary_filename};
use serde::Serialize;

use super::selection::wasm_backend_selected;
use crate::config::{GlobalConfig, sdk_packaged_msb_path};
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Snapshot process-wide paths before resolving; tests can supply candidates without
/// mutating environment variables or the set-once SDK bridge.
#[derive(Default)]
pub(super) struct RuntimeCandidates {
    pub(super) env_msb: Option<PathBuf>,
    pub(super) env_library: Option<PathBuf>,
    pub(super) explicit_msb: Option<PathBuf>,
    pub(super) explicit_library: Option<PathBuf>,
    pub(super) packaged_msb: Option<PathBuf>,
}

/// Presence state of a matched `(msb, libkrunfw)` file pair on disk.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PairPresence {
    Complete,
    Partial,
    Absent,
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

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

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
/// When `vm_backend` selects `"wasm"` (or is `None` while `MSB_RUNTIME=wasm`),
/// `libkrunfw` is optional because the `wasm` runtime runs its own WebAssembly Linux kernel.
pub fn resolve_runtime_for_backend(
    config: &GlobalConfig,
    vm_backend: Option<&str>,
) -> MicrosandboxResult<ResolvedRuntime> {
    resolve_runtime_candidates_for_backend(
        config,
        RuntimeCandidates {
            packaged_msb: sdk_packaged_msb_path()?,
            ..Default::default()
        },
        wasm_backend_selected(vm_backend, config),
    )
}

/// Return whether a complete runtime pair resolves for the supplied config.
pub fn is_runtime_installed(config: &GlobalConfig) -> bool {
    resolve_runtime(config).is_ok()
}

pub(super) fn pair_presence(msb: &Path, library: &Path) -> PairPresence {
    match (msb.is_file(), library.is_file()) {
        (true, true) => PairPresence::Complete,
        (false, false) => PairPresence::Absent,
        _ => PairPresence::Partial,
    }
}

pub(super) fn require_pair(
    msb: PathBuf,
    library: Option<PathBuf>,
    origin: RuntimeOrigin,
    wasm_selected: bool,
) -> MicrosandboxResult<ResolvedRuntime> {
    if wasm_selected {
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
pub(super) fn resolve_runtime_candidates(
    config: &GlobalConfig,
    candidates: RuntimeCandidates,
) -> MicrosandboxResult<ResolvedRuntime> {
    resolve_runtime_candidates_for_backend(config, candidates, wasm_backend_selected(None, config))
}

pub(super) fn resolve_runtime_candidates_for_backend(
    config: &GlobalConfig,
    candidates: RuntimeCandidates,
    wasm_selected: bool,
) -> MicrosandboxResult<ResolvedRuntime> {
    if candidates.env_library.is_some() && candidates.env_msb.is_none() {
        return Err(MicrosandboxError::RuntimeIncomplete(
            "MSB_LIBKRUNFW_PATH requires MSB_PATH so the pair is explicit".into(),
        ));
    }

    if let Some(msb) = candidates.env_msb {
        let library = candidates.env_library.or_else(|| adjacent_library(&msb));
        return require_pair(msb, library, RuntimeOrigin::Environment, wasm_selected);
    }

    if let Some(msb) = candidates.explicit_msb {
        let library = candidates
            .explicit_library
            .clone()
            .or_else(|| adjacent_library(&msb));
        return require_pair(msb, library, RuntimeOrigin::SdkPackage, wasm_selected);
    }

    if let Some(msb) = config.paths.msb.clone() {
        let library = candidates
            .explicit_library
            .clone()
            .or_else(|| config.paths.libkrunfw.clone())
            .or_else(|| adjacent_library(&msb));
        return require_pair(msb, library, RuntimeOrigin::Configuration, wasm_selected);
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
            wasm_selected,
        );
    }
    if wasm_selected && home_runtime.msb_path.is_file() {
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
        return require_pair(msb, library, RuntimeOrigin::SdkPackage, wasm_selected);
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

pub(super) fn runtime_in_home(config: &GlobalConfig) -> ResolvedRuntime {
    ResolvedRuntime {
        msb_path: config
            .home()
            .join(BIN_SUBDIR)
            .join(msb_binary_filename(env::consts::OS)),
        libkrunfw_path: config
            .home()
            .join(LIB_SUBDIR)
            .join(libkrunfw_filename(env::consts::OS)),
        origin: RuntimeOrigin::Home,
    }
}

fn adjacent_library(msb: &Path) -> Option<PathBuf> {
    // Installers expose msb through symlinks (for example ~/.local/bin/msb).
    // Discover the matching firmware beside the executable, not the launcher link.
    let msb = msb.canonicalize().ok()?;
    let filename = libkrunfw_filename(env::consts::OS);
    let parent = msb.parent()?;
    [
        parent.join(&filename),
        parent.join("..").join(LIB_SUBDIR).join(filename),
    ]
    .into_iter()
    .find(|path| path.is_file())
}
