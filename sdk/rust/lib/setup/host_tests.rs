//! Unit tests for host and runtime readiness diagnosis.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::{env, fs};

use microsandbox_utils::copy::FastCopyStrategy;
use microsandbox_utils::{libkrunfw_filename, msb_binary_filename};
use serde_json::json;

use super::super::wasm_probe::{
    ENV_MSB_WASM_BIN, ENV_MSB_WASM_NODE, ENV_MSB_WASM_RUNNER, WASM_SUBDIR, WASM_WORKER_BIN,
    WasmRuntimeStatus, WasmWorkerKind, probe_wasm_runtime,
};
use super::*;

#[test]
fn runtime_section_uses_managed_paths_and_reports_config_errors() {
    let _env_guard = crate::test_support::lock_env();
    let dir = tempfile::tempdir().unwrap();
    let user = dir.path().join("config.json");
    let managed = dir.path().join("managed.json");
    let msb = dir.path().join("msb");
    let libkrunfw = dir.path().join("libkrunfw");
    fs::write(&msb, "").unwrap();
    fs::write(&libkrunfw, "").unwrap();

    let previous = ["MSB_PATH", "MSB_LIBKRUNFW_PATH"].map(|name| (name, env::var_os(name)));
    let _restore = scopeguard::guard(previous, |previous| {
        for (name, value) in previous {
            // SAFETY: the shared environment lock remains held during restoration.
            unsafe {
                match value {
                    Some(value) => env::set_var(name, value),
                    None => env::remove_var(name),
                }
            }
        }
    });

    let user_config = json!({
        "home": dir.path(),
        "paths": {"msb": "/user/msb", "libkrunfw": "/user/libkrunfw"}
    });
    fs::write(&user, user_config.to_string()).unwrap();

    for with_managed in [false, true] {
        let (env_msb, env_libkrunfw) = if with_managed {
            (Path::new("/env/msb"), Path::new("/env/libkrunfw"))
        } else {
            (msb.as_path(), libkrunfw.as_path())
        };
        // SAFETY: environment-dependent SDK tests hold the shared lock.
        unsafe {
            env::set_var("MSB_PATH", env_msb);
            env::set_var("MSB_LIBKRUNFW_PATH", env_libkrunfw);
        }
        if with_managed {
            let policy = json!({"overrides": {
                "paths": {"msb": msb, "libkrunfw": libkrunfw}
            }});
            fs::write(&managed, policy.to_string()).unwrap();
        }

        let (section, problems) = runtime_section(BackendConfig::load_from(&user, Some(&managed)));
        for (label, expected) in [("msb", &msb), ("libkrunfw", &libkrunfw)] {
            let check = section
                .checks
                .iter()
                .find(|check| check.label == label)
                .unwrap();
            assert_eq!(check.state, CheckState::Pass);
            assert_eq!(check.value, expected.display().to_string());
        }
        assert!(problems.is_empty());
    }

    for invalid in [&managed, &user] {
        fs::write(&user, user_config.to_string()).unwrap();
        fs::write(&managed, "{}").unwrap();
        fs::write(invalid, "invalid").unwrap();
        let (section, problems) = runtime_section(BackendConfig::load_from(&user, Some(&managed)));
        assert!(!problems.is_empty());
        assert!(
            section
                .checks
                .iter()
                .any(|check| check.label == "config" && check.state == CheckState::Fail)
        );
        assert!(
            section
                .checks
                .iter()
                .filter(|check| ["msb", "libkrunfw"].contains(&check.label.as_str()))
                .all(|check| check.state == CheckState::Fail)
        );
    }
}

#[test]
fn root_clone_probe_cleans_up_its_temporary_files() {
    let base = tempfile::tempdir().unwrap();

    let strategy = probe_root_clone(base.path()).unwrap();

    assert!(matches!(
        strategy,
        FastCopyStrategy::Reflink | FastCopyStrategy::SparseCopy
    ));
    assert_eq!(fs::read_dir(base.path()).unwrap().count(), 0);
}

#[test]
fn runtime_section_accepts_resolved_side_by_side_runtime() {
    let dir = PathBuf::from("C:/Tools/microsandbox");
    let msb = dir.join(msb_binary_filename("windows"));
    let libkrunfw = dir.join(libkrunfw_filename("windows"));

    let (section, problems) = runtime_section_from_results(
        Some(Path::new("C:/Users/me/.microsandbox")),
        None,
        Some(Ok("keyring (default)".to_string())),
        Ok(msb.clone()),
        Ok(libkrunfw.clone()),
    );

    assert!(problems.is_empty());
    assert_eq!(section.checks[0].label, "Version");
    assert_eq!(section.checks[0].value, format!("v{PACKAGE_VERSION}"));
    assert_eq!(section.checks[1].label, "MSB_HOME");
    assert_eq!(section.checks[2].label, "Secret store");
    assert_eq!(section.checks[2].state, CheckState::Info);
    assert_eq!(section.checks[2].value, "keyring (default)");
    assert_eq!(section.checks[3].state, CheckState::Pass);
    assert_eq!(section.checks[3].value, msb.display().to_string());
    assert_eq!(section.checks[4].state, CheckState::Pass);
    assert_eq!(section.checks[4].value, libkrunfw.display().to_string());
}

#[test]
fn runtime_section_reports_resolution_errors() {
    let (section, problems) = runtime_section_from_results(
        Some(Path::new("/home/me/.microsandbox")),
        None,
        Some(Ok("keyring (default)".to_string())),
        Err("resolved path is not a file: /tmp/msb".to_string()),
        Err("searched: /tmp/libkrunfw.so.5.6.1".to_string()),
    );

    assert_eq!(section.checks[3].state, CheckState::Fail);
    assert_eq!(section.checks[4].state, CheckState::Fail);
    assert_eq!(problems.len(), 1);
    assert!(problems[0].hints[0].contains("/tmp/msb"));
    assert!(problems[0].hints[1].contains("/tmp/libkrunfw.so.5.6.1"));
}

#[test]
fn runtime_section_reports_config_errors() {
    let (section, problems) = runtime_section_from_results(
        Some(Path::new("/home/me/.microsandbox")),
        Some("failed to parse config `/home/me/.microsandbox/config.json`".to_string()),
        None,
        Ok(PathBuf::from("/usr/bin/msb")),
        Ok(PathBuf::from("/usr/lib/libkrunfw.so.5.6.1")),
    );

    assert_eq!(section.checks[2].label, "config");
    assert_eq!(section.checks[2].state, CheckState::Fail);
    assert_eq!(problems.len(), 1);
    assert_eq!(
        problems[0].headline,
        "microsandbox config could not be read"
    );
}

#[test]
fn diagnose_wasm_backend_detects_standalone_and_home_layouts() {
    let _env_guard = crate::test_support::lock_env();
    let previous = [ENV_MSB_WASM_BIN, ENV_MSB_WASM_RUNNER, ENV_MSB_WASM_NODE]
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
        env::remove_var(ENV_MSB_WASM_BIN);
        env::remove_var(ENV_MSB_WASM_RUNNER);
    }

    let dir = tempfile::tempdir().unwrap();
    let home_bin = dir.path().join(WASM_SUBDIR).join(WASM_WORKER_BIN);
    fs::create_dir_all(home_bin.parent().unwrap()).unwrap();
    fs::write(&home_bin, "").unwrap();

    let status = probe_wasm_runtime(Some(dir.path()), None, true);
    assert_eq!(
        status,
        WasmRuntimeStatus::Ready {
            path: home_bin.clone(),
            kind: WasmWorkerKind::Standalone,
        }
    );

    let check = diagnose_wasm_backend(Some(dir.path()), None);
    assert_eq!(check.state, CheckState::Pass);
    assert_eq!(check.label, "wasm runtime");
    assert_eq!(check.value, "ready (standalone)");
}

#[test]
fn probe_ignores_working_directory_even_with_development_enabled() {
    const CHILD: &str = "MSB_TEST_PROBE_CWD";
    if env::var_os(CHILD).is_some() {
        assert_eq!(
            probe_wasm_runtime(None, None, true),
            WasmRuntimeStatus::NotInstalled
        );
        return;
    }

    let checkout = tempfile::tempdir().unwrap();
    let runner = checkout.path().join("scripts/smoke/unkernel/runner.mjs");
    fs::create_dir_all(runner.parent().unwrap()).unwrap();
    fs::write(runner, "// fixture").unwrap();
    let status = Command::new(env::current_exe().unwrap())
        .arg("probe_ignores_working_directory_even_with_development_enabled")
        .env(CHILD, "1")
        .env_remove(ENV_MSB_WASM_BIN)
        .env_remove(ENV_MSB_WASM_RUNNER)
        .current_dir(checkout.path())
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
fn probe_wasm_runtime_without_dev_fallback_ignores_empty_home() {
    let _env_guard = crate::test_support::lock_env();
    let previous = [ENV_MSB_WASM_BIN, ENV_MSB_WASM_RUNNER, ENV_MSB_WASM_NODE]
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
        env::remove_var(ENV_MSB_WASM_BIN);
        env::remove_var(ENV_MSB_WASM_RUNNER);
    }

    let dir = tempfile::tempdir().unwrap();
    assert_eq!(
        probe_wasm_runtime(Some(dir.path()), None, false),
        WasmRuntimeStatus::NotInstalled
    );
}

#[test]
fn runtime_section_reports_secret_store_source_and_invalid_env() {
    let _env_guard = crate::test_support::lock_env();
    let previous = [SECRET_STORE_ENV_VAR, "MSB_PATH", "MSB_LIBKRUNFW_PATH"]
        .map(|name| (name, env::var_os(name)));
    let _restore = scopeguard::guard(previous, |previous| {
        for (name, value) in previous {
            // SAFETY: the shared environment lock remains held during restoration.
            unsafe {
                match value {
                    Some(value) => env::set_var(name, value),
                    None => env::remove_var(name),
                }
            }
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let user = dir.path().join("config.json");
    let managed = dir.path().join("managed.json");
    let msb = dir.path().join("msb");
    let libkrunfw = dir.path().join("libkrunfw");
    fs::write(&msb, "").unwrap();
    fs::write(&libkrunfw, "").unwrap();

    // SAFETY: environment-dependent SDK tests hold the shared lock.
    unsafe {
        env::remove_var(SECRET_STORE_ENV_VAR);
        env::set_var("MSB_PATH", &msb);
        env::set_var("MSB_LIBKRUNFW_PATH", &libkrunfw);
    }

    // User config selects file mode.
    fs::write(
        &user,
        json!({
            "home": dir.path(),
            "secrets": {"store": "file"}
        })
        .to_string(),
    )
    .unwrap();
    let (section, problems) = runtime_section(BackendConfig::load_from(&user, Some(&managed)));
    assert!(problems.is_empty());
    let check = section
        .checks
        .iter()
        .find(|check| check.label == "Secret store")
        .unwrap();
    assert_eq!(check.state, CheckState::Info);
    assert_eq!(check.value, "file (config.json)");

    // Managed policy overrides user config and env.
    // SAFETY: environment-dependent SDK tests hold the shared lock.
    unsafe { env::set_var(SECRET_STORE_ENV_VAR, "file") };
    fs::write(&managed, r#"{"overrides":{"secrets":{"store":"keyring"}}}"#).unwrap();
    let (section, problems) = runtime_section(BackendConfig::load_from(&user, Some(&managed)));
    assert!(problems.is_empty());
    let check = section
        .checks
        .iter()
        .find(|check| check.label == "Secret store")
        .unwrap();
    assert_eq!(check.state, CheckState::Info);
    assert_eq!(check.value, "keyring (managed.json)");

    // Invalid MSB_SECRET_STORE surfaces as a failing check and problem.
    // SAFETY: environment-dependent SDK tests hold the shared lock.
    unsafe { env::set_var(SECRET_STORE_ENV_VAR, "plaintext") };
    let (section, problems) = runtime_section(BackendConfig::load_from(&user, Some(&managed)));
    let check = section
        .checks
        .iter()
        .find(|check| check.label == "Secret store")
        .unwrap();
    assert_eq!(check.state, CheckState::Fail);
    assert!(
        problems
            .iter()
            .any(|problem| problem.headline.contains("secret store"))
    );
}
