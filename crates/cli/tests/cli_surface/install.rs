//! Offline CLI tests for installed alias names.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[test]
fn persisted_alias_rejects_space_in_name() {
    assert_alias_name_rejected(
        "my app",
        "my-app",
        "sandbox name must start with an alphanumeric and contain only \
         alphanumeric, dots, hyphens, and underscores: my app",
    );
}

#[test]
fn persisted_alias_rejects_name_over_128_bytes() {
    assert_alias_name_rejected(
        &"a".repeat(129),
        &"a".repeat(128),
        "sandbox name must be at most 128 characters: got 129",
    );
}

fn assert_alias_name_rejected(name: &str, valid_name: &str, expected_error: &str) {
    let controls = tempfile::tempdir().unwrap();

    let valid = install(controls.path(), valid_name, &[]);

    assert!(
        valid.status.success(),
        "{}",
        String::from_utf8_lossy(&valid.stderr)
    );
    let script = fs::read_to_string(alias_path(controls.path(), valid_name)).unwrap();
    assert!(script.contains(" run -n "));

    let tmp = install(controls.path(), name, &["--tmp"]);

    assert!(
        tmp.status.success(),
        "{}",
        String::from_utf8_lossy(&tmp.stderr)
    );
    let script = fs::read_to_string(alias_path(controls.path(), name)).unwrap();
    assert!(script.contains("# mode: tmp"));
    assert!(!script.contains(" run -n "));

    let home = tempfile::tempdir().unwrap();
    let invalid = install(home.path(), name, &[]);

    let stderr = String::from_utf8_lossy(&invalid.stderr);
    assert!(
        !invalid.status.success(),
        "expected persisted install of {name:?} to fail: {stderr}"
    );
    assert!(stderr.contains(expected_error), "{stderr}");
    assert!(!alias_path(home.path(), name).exists());
}

fn install(home: &Path, name: &str, options: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_msb"));
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("MSB_") {
            command.env_remove(key);
        }
    }
    command
        .current_dir(home)
        .env("MSB_CONFIG_PATH", home.join("config.json"))
        .env("MSB_HOME", home)
        .args(["install", "--no-pull", "--name", name, "alpine"])
        .args(options)
        .output()
        .unwrap()
}

fn alias_path(home: &Path, name: &str) -> PathBuf {
    let bin_dir = home.join("bin");
    if cfg!(windows) {
        bin_dir.join(format!("{name}.cmd"))
    } else {
        bin_dir.join(name)
    }
}
