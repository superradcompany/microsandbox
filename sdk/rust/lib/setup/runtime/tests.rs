//! Unit tests for runtime resolution, selection, and installation.

#[cfg(unix)]
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::{env, fs};

use flate2::Compression;
use flate2::write::GzEncoder;
use microsandbox_utils::{BIN_SUBDIR, LIB_SUBDIR, libkrunfw_filename, msb_binary_filename};
use tar::{Builder as TarBuilder, EntryType, Header as TarHeader};

use super::install::{install_archive_bytes, parse_checksums_entry, publish_libkrunfw_bytes};
use super::resolve::{RuntimeCandidates, resolve_runtime_candidates, runtime_in_home};
use super::wasm::install_wasm_archive_bytes;
use super::*;
use crate::MicrosandboxError;
use crate::config::{GlobalConfig, PathsConfig};
use crate::setup::wasm_probe::{
    ENV_MSB_WASM_BIN, ENV_MSB_WASM_RUNNER, WASM_SUBDIR, WASM_WORKER_BIN,
};

fn archive_bytes(entries: &[(&str, EntryType, &[u8])]) -> Vec<u8> {
    let encoder = GzEncoder::new(Vec::new(), Compression::default());
    let mut archive = TarBuilder::new(encoder);
    for (name, entry_type, bytes) in entries {
        let mut header = TarHeader::new_gnu();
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
    symlink("msb", msb.with_file_name("microsandbox")).unwrap();
    symlink("../../runtime/bin/microsandbox", &link).unwrap();
    let unrelated = link_dir.join(libkrunfw_filename(env::consts::OS));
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
    symlink(&msb, &link).unwrap();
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
        let (config, _) = pair_fixture(temp.path(), if remove_msb { "no-msb" } else { "no-lib" });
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
        .join(msb_binary_filename(env::consts::OS));
    let expected_library = home
        .join(LIB_SUBDIR)
        .join(libkrunfw_filename(env::consts::OS));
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
    let msb_name = msb_binary_filename(env::consts::OS);
    let library_name = libkrunfw_filename(env::consts::OS);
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
    let msb_name = msb_binary_filename(env::consts::OS);
    let library_name = libkrunfw_filename(env::consts::OS);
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
        paths: PathsConfig {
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
    let msb_name = msb_binary_filename(env::consts::OS);
    let library_name = libkrunfw_filename(env::consts::OS);
    let archive = archive_bytes(&[
        (&msb_name, EntryType::Regular, b"msb"),
        (&library_name, EntryType::Regular, b"libkrunfw"),
        ("unexpected", EntryType::Regular, b"unexpected"),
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
            ("msb", EntryType::Regular, b"previous-msb"),
            (previous, EntryType::Regular, b"matching-previous-firmware"),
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
        ("msb", EntryType::Regular, b"msb"),
        ("libkrunfw.so.5.2.1", EntryType::Regular, b"first"),
        ("libkrunfw.so.5.5.0", EntryType::Regular, b"second"),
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
    let msb_name = msb_binary_filename(env::consts::OS);
    let library_name = libkrunfw_filename(env::consts::OS);
    let archive = archive_bytes(&[
        (&msb_name, EntryType::Regular, b"../not-an-executable-path"),
        (&library_name, EntryType::Regular, b"library payload"),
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
    let msb_name = msb_binary_filename(env::consts::OS);
    let library_name = libkrunfw_filename(env::consts::OS);
    for (name, entry_type, expected_error) in [
        (".", EntryType::Regular, "unexpected entry"),
        ("..", EntryType::Regular, "unexpected entry"),
        ("", EntryType::Regular, "unexpected entry"),
        ("../escaped-msb", EntryType::Regular, "unexpected entry"),
        ("/absolute-msb", EntryType::Regular, "unexpected entry"),
        ("nested/msb", EntryType::Regular, "unexpected entry"),
        ("unexpected", EntryType::Regular, "unexpected entry"),
        (msb_name.as_str(), EntryType::Symlink, "unexpected entry"),
        (library_name.as_str(), EntryType::Link, "unexpected entry"),
        (msb_name.as_str(), EntryType::Regular, "duplicate msb"),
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
                (&msb_name, EntryType::Regular, b"replacement-msb"),
                (&library_name, EntryType::Regular, b"replacement-library"),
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
    use std::io::Read;

    use flate2::read::GzDecoder;
    use sha2::{Digest as _, Sha256};
    use tar::Archive;

    use super::install::EMBEDDED_RUNTIME_ARCHIVE;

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
    let expected_msb = home
        .path()
        .join(BIN_SUBDIR)
        .join(msb_binary_filename(env::consts::OS));
    let expected_library = home
        .path()
        .join(LIB_SUBDIR)
        .join(libkrunfw_filename(env::consts::OS));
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
        entry.read_to_end(&mut expected).unwrap();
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
        ENV_MSB_WASM_BIN,
        ENV_MSB_WASM_RUNNER,
    ]
    .map(|name| (name, env::var_os(name)));
    let _restore = scopeguard::guard(previous, |previous| {
        for (name, value) in previous {
            // SAFETY: shared environment lock is held by `_env_guard`.
            unsafe {
                match value {
                    Some(value) => env::set_var(name, value),
                    None => env::remove_var(name),
                }
            }
        }
    });

    // SAFETY: shared environment lock is held by `_env_guard`.
    unsafe {
        env::remove_var(ENV_RUNTIME);
        env::remove_var(ENV_VM_BACKEND);
        env::remove_var(ENV_MSB_WASM_BIN);
        env::remove_var(ENV_MSB_WASM_RUNNER);
    }
    assert_eq!(
        resolve_sandbox_runtime(None, &config).unwrap().runtime,
        "vm"
    );
    assert_eq!(
        resolve_sandbox_runtime(Some("wasm"), &config)
            .unwrap()
            .runtime,
        "wasm"
    );
    assert!(resolve_sandbox_runtime(Some("qemu"), &config).is_err());

    // Persisted sandbox_defaults.runtime applies when no explicit/env override is set.
    config.sandbox_defaults.runtime = Some("wasm".to_string());
    assert_eq!(
        resolve_sandbox_runtime(None, &config).unwrap().runtime,
        "wasm"
    );
    assert_eq!(
        resolve_sandbox_runtime(Some("vm"), &config)
            .unwrap()
            .runtime,
        "vm"
    );

    // Env overrides persisted config.
    // SAFETY: shared environment lock is held by `_env_guard`.
    unsafe {
        env::set_var(ENV_RUNTIME, "vm");
    }
    assert_eq!(
        resolve_sandbox_runtime(None, &config).unwrap().runtime,
        "vm"
    );
    config.sandbox_defaults.runtime = None;

    // Legacy MSB_VM_BACKEND applies when MSB_RUNTIME is unset, and MSB_RUNTIME wins.
    // SAFETY: shared environment lock is held by `_env_guard`.
    unsafe {
        env::remove_var(ENV_RUNTIME);
        env::set_var(ENV_VM_BACKEND, "wasm");
    }
    assert_eq!(
        resolve_sandbox_runtime(None, &config).unwrap().runtime,
        "wasm"
    );
    // SAFETY: shared environment lock is held by `_env_guard`.
    unsafe {
        env::set_var(ENV_RUNTIME, "vm");
    }
    assert_eq!(
        resolve_sandbox_runtime(None, &config).unwrap().runtime,
        "vm"
    );
    assert_eq!(
        resolve_sandbox_runtime(Some("wasm"), &config)
            .unwrap()
            .runtime,
        "wasm"
    );

    // SAFETY: shared environment lock is held by `_env_guard`.
    unsafe {
        env::remove_var(ENV_RUNTIME);
        env::remove_var(ENV_VM_BACKEND);
    }

    // With no libkrunfw installed in this empty temp home, `auto` falls back to wasm.
    let auto = resolve_sandbox_runtime(Some("auto"), &config).unwrap();
    assert_eq!(auto.runtime, "wasm");
    assert!(auto.auto_fallback_message.is_some());

    // Exclusive wasm install (msb + msb-wasm-worker, no libkrunfw) auto-selects wasm
    // with zero configuration.
    let msb = dir
        .path()
        .join(BIN_SUBDIR)
        .join(msb_binary_filename(env::consts::OS));
    fs::create_dir_all(msb.parent().unwrap()).unwrap();
    fs::write(&msb, "msb").unwrap();
    let worker = dir.path().join(WASM_SUBDIR).join(WASM_WORKER_BIN);
    fs::create_dir_all(worker.parent().unwrap()).unwrap();
    fs::write(&worker, "worker").unwrap();
    assert_eq!(
        resolve_sandbox_runtime(None, &config).unwrap().runtime,
        "wasm"
    );
}

#[test]
fn resolve_runtime_for_backend_allows_wasm_without_libkrunfw() {
    let _env_guard = crate::test_support::lock_env();
    let dir = tempfile::tempdir().unwrap();
    let msb = dir
        .path()
        .join(BIN_SUBDIR)
        .join(msb_binary_filename(env::consts::OS));
    fs::create_dir_all(msb.parent().unwrap()).unwrap();
    fs::write(&msb, "msb").unwrap();
    let config = GlobalConfig {
        home: Some(dir.path().to_path_buf()),
        ..Default::default()
    };

    assert!(resolve_runtime_for_backend(&config, Some("vm")).is_err());
    let resolved = resolve_runtime_for_backend(&config, Some("wasm")).unwrap();
    assert_eq!(resolved.msb_path, msb);
    assert!(resolved.libkrunfw_path.as_os_str().is_empty());
}

#[test]
fn parse_checksums_entry_matches_plain_binary_and_dot_slash_formats() {
    let body = "\
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  msb-wasm-bundle.tar.gz\n\
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb *./libkrunfw-darwin-aarch64.dylib\n";
    assert_eq!(
        parse_checksums_entry(body, "msb-wasm-bundle.tar.gz").as_deref(),
        Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    );
    assert_eq!(
        parse_checksums_entry(body, "libkrunfw-darwin-aarch64.dylib").as_deref(),
        Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
    );
    assert_eq!(parse_checksums_entry(body, "missing.tar.gz"), None);
}

#[test]
fn install_wasm_archive_validates_entries_swaps_atomically_and_removes() {
    let dir = tempfile::tempdir().unwrap();
    let config = GlobalConfig {
        home: Some(dir.path().to_path_buf()),
        ..Default::default()
    };

    let make_tar_gz = |files: &[(&str, &[u8])]| -> Vec<u8> {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut builder = TarBuilder::new(&mut gz);
            for (name, data) in files {
                let mut header = TarHeader::new_gnu();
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
    assert!(
        install_wasm_archive_bytes(&config, &bad_archive, WasmInstallMode::NodeBundle).is_err()
    );
    assert!(!dir.path().join(WASM_SUBDIR).exists());

    // Valid lean bundle installs cleanly.
    let bundle = make_tar_gz(&[
        ("runner.mjs", b"// runner"),
        ("unkernel.wasm", b"wasm32"),
        ("unkernel-m64.wasm", b"wasm64"),
        ("agentd-aarch64", b"elf"),
    ]);
    let installed =
        install_wasm_archive_bytes(&config, &bundle, WasmInstallMode::NodeBundle).unwrap();
    assert_eq!(installed, dir.path().join(WASM_SUBDIR));
    assert!(installed.join("runner.mjs").is_file());
    assert!(installed.join("unkernel-m64.wasm").is_file());

    let incomplete = make_tar_gz(&[("runner.mjs", b"partial")]);
    assert!(install_wasm_archive_bytes(&config, &incomplete, WasmInstallMode::NodeBundle).is_err());
    assert_eq!(
        fs::read(installed.join("runner.mjs")).unwrap(),
        b"// runner"
    );

    // Switching to standalone SEA replaces previous bundle files cleanly (no stale runner.mjs).
    let sea = make_tar_gz(&[(WASM_WORKER_BIN, b"sea"), ("agentd-aarch64", b"elf2")]);
    install_wasm_archive_bytes(&config, &sea, WasmInstallMode::Standalone).unwrap();
    assert!(installed.join(WASM_WORKER_BIN).is_file());
    assert!(!installed.join("runner.mjs").exists());

    // Removal cleans the directory and reports presence accurately.
    assert!(remove_wasm_runtime(&config).unwrap());
    assert!(!installed.exists());
    assert!(!remove_wasm_runtime(&config).unwrap());

    // libkrunfw publish & remove round-trip.
    let lib_path = publish_libkrunfw_bytes(&config, b"libkrunfw-bytes").unwrap();
    assert!(lib_path.is_file());
    assert!(remove_libkrun_runtime(&config).unwrap());
    assert!(!lib_path.exists());
    assert!(!remove_libkrun_runtime(&config).unwrap());
}
