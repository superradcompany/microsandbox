//! Installation and atomic publication of `msb` and `libkrunfw` host runtimes.

use std::io::Cursor;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};
use std::{env, fs};

use flate2::read::GzDecoder;
use futures::StreamExt;
#[cfg(unix)]
use microsandbox_utils::LIBKRUNFW_ABI;
use microsandbox_utils::process_lock::{lock_exclusive, open_lock_file, unlock};
use microsandbox_utils::{
    BIN_SUBDIR, LIB_SUBDIR, PREBUILT_VERSION, bundle_download_url, checksums_download_url,
    libkrunfw_download_url, libkrunfw_filename, msb_binary_download_url, msb_binary_filename,
};
use reqwest::StatusCode;
use sha2::{Digest as _, Sha256};
use tar::Archive;
use tempfile::Builder as TempfileBuilder;

use super::resolve::{
    PairPresence, ResolvedRuntime, RuntimeOrigin, pair_presence, require_pair,
    resolve_runtime_for_backend, runtime_in_home,
};
use crate::config::GlobalConfig;
use crate::setup::verify::verify_installation;
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

#[cfg(feature = "embed-binaries")]
pub(super) const EMBEDDED_RUNTIME_ARCHIVE: Option<&[u8]> = Some(include_bytes!(concat!(
    env!("OUT_DIR"),
    "/runtime-bundle.tar.gz"
)));
#[cfg(not(feature = "embed-binaries"))]
pub(super) const EMBEDDED_RUNTIME_ARCHIVE: Option<&[u8]> = None;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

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

/// Install a complete host runtime pair from an explicit source.
pub async fn install_runtime(
    config: &GlobalConfig,
    options: InstallOptions,
) -> MicrosandboxResult<ResolvedRuntime> {
    let archive = match &options.source {
        InstallSource::ReleaseDownload => {
            let url = bundle_download_url(&options.version, env::consts::ARCH, env::consts::OS);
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

/// Install only the standalone `msb` executable for `version` into `MSB_HOME/bin/`.
///
/// Used when updating a `wasm`-only installation without pulling `libkrunfw`.
pub async fn install_msb_binary(
    config: &GlobalConfig,
    version: &str,
) -> MicrosandboxResult<PathBuf> {
    let url = msb_binary_download_url(version, env::consts::ARCH, env::consts::OS);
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
    let url = libkrunfw_download_url(version, env::consts::ARCH, env::consts::OS);
    let asset_name = asset_name_from_url(&url).to_string();
    let expected_sha256 = fetch_release_checksum(version, &asset_name).await?;
    let bytes = download_bytes(&url).await?;
    if let Some(expected) = expected_sha256.as_deref() {
        verify_archive_digest(&bytes, expected)?;
    }
    publish_libkrunfw_bytes(config, &bytes)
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

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

fn install_directory(config: &GlobalConfig, source: &Path, force: bool) -> MicrosandboxResult<()> {
    let msb = source.join(msb_binary_filename(env::consts::OS));
    let library = source.join(libkrunfw_filename(env::consts::OS));
    if pair_presence(&msb, &library) != PairPresence::Complete {
        return Err(MicrosandboxError::RuntimeIncomplete(format!(
            "directory must contain both {} and {}",
            msb.display(),
            library.display()
        )));
    }

    with_install_lock(config, || publish_pair(config, &msb, &library, force))
}

pub(super) fn install_archive_bytes(
    config: &GlobalConfig,
    bytes: &[u8],
    force: bool,
) -> MicrosandboxResult<()> {
    with_install_lock(config, || {
        let home = config.home();
        fs::create_dir_all(&home)?;
        let stage = TempfileBuilder::new()
            .prefix(".runtime-stage-")
            .tempdir_in(&home)?;
        let staged_msb = stage.path().join(msb_binary_filename(env::consts::OS));
        let mut staged_library = stage.path().join(libkrunfw_filename(env::consts::OS));

        let decoder = GzDecoder::new(Cursor::new(bytes));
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

    let stage_dir = TempfileBuilder::new()
        .prefix(".runtime-publish-")
        .tempdir_in(config.home())?;
    let staged_library = stage_dir.path().join("libkrunfw");
    let staged_msb = stage_dir.path().join("msb");
    fs::copy(source_library, &staged_library)?;
    fs::copy(source_msb, &staged_msb)?;
    set_executable(&staged_library)?;
    set_executable(&staged_msb)?;

    let backup_dir = TempfileBuilder::new()
        .prefix(".runtime-backup-")
        .tempdir_in(config.home())?;
    let backup_library = backup_dir.path().join("libkrunfw");
    let backup_msb = backup_dir.path().join("msb");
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

    Ok(())
}

pub(super) fn with_install_lock<T>(
    config: &GlobalConfig,
    operation: impl FnOnce() -> MicrosandboxResult<T>,
) -> MicrosandboxResult<T> {
    fs::create_dir_all(config.home())?;
    let lock = open_lock_file(&config.home().join(".runtime-install.lock"))?;
    lock_exclusive(&lock)?;
    let result = operation();
    let _ = unlock(&lock);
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
pub(super) fn set_executable(path: &Path) -> MicrosandboxResult<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

#[cfg(not(unix))]
pub(super) fn set_executable(_path: &Path) -> MicrosandboxResult<()> {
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
        symlink(target, path)?;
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

pub(super) async fn download_bytes(url: &str) -> MicrosandboxResult<Vec<u8>> {
    let response = reqwest::get(url).await?.error_for_status()?;
    let mut stream = response.bytes_stream();
    let mut data = Vec::new();
    while let Some(chunk) = stream.next().await {
        data.extend_from_slice(&chunk?);
    }
    Ok(data)
}

pub(super) fn verify_archive_digest(bytes: &[u8], expected: &str) -> MicrosandboxResult<()> {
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

pub(super) fn asset_name_from_url(url: &str) -> &str {
    url.rsplit('/').next().unwrap_or(url)
}

pub(super) async fn fetch_release_checksum(
    version: &str,
    asset_name: &str,
) -> MicrosandboxResult<Option<String>> {
    let url = checksums_download_url(version);
    let response = reqwest::get(&url).await?;
    if response.status() == StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let body = response.error_for_status()?.text().await?;
    Ok(parse_checksums_entry(&body, asset_name))
}

pub(super) fn parse_checksums_entry(body: &str, asset_name: &str) -> Option<String> {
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

        let stage = TempfileBuilder::new()
            .prefix(".msb-stage-")
            .tempdir_in(bin_dir)?;
        let staged = stage.path().join("msb");
        fs::write(&staged, bytes)?;
        set_executable(&staged)?;
        fs::rename(&staged, &runtime.msb_path)?;

        Ok(runtime.msb_path)
    })
}

pub(super) fn publish_libkrunfw_bytes(
    config: &GlobalConfig,
    bytes: &[u8],
) -> MicrosandboxResult<PathBuf> {
    with_install_lock(config, || {
        let runtime = runtime_in_home(config);
        let lib_dir = runtime.libkrunfw_path.parent().expect("library has parent");
        fs::create_dir_all(lib_dir)?;

        let stage = TempfileBuilder::new()
            .prefix(".libkrunfw-stage-")
            .tempdir_in(lib_dir)?;
        let staged = stage.path().join("libkrunfw");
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
