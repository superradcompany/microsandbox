//! Runtime management must never switch homes when configuration cannot be read.

use std::{fs, process::Command};

#[test]
fn invalid_config_preserves_installed_runtime() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    let runtime = dir.path().join("wasm");
    fs::create_dir(&runtime).unwrap();
    fs::write(runtime.join("runner.mjs"), "existing").unwrap();
    fs::write(&config, "{broken").unwrap();

    for args in [
        vec!["remove", "wasm"],
        vec!["default", "auto"],
        vec!["default"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_msb"))
            .args(["self", "runtime"])
            .args(args)
            .env("MSB_CONFIG_PATH", &config)
            .env("MSB_HOME", dir.path())
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("config"));
        assert_eq!(fs::read(runtime.join("runner.mjs")).unwrap(), b"existing");
        assert_eq!(fs::read(&config).unwrap(), b"{broken");
    }
}
