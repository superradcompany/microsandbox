//! Host secret management and profile lookup through the public CLI.

use std::{
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[cfg(feature = "keyring")]
struct StoredSecret<'a> {
    dir: &'a Path,
    reference: &'a str,
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

#[cfg(feature = "keyring")]
impl Drop for StoredSecret<'_> {
    fn drop(&mut self) {
        let _ = command(self.dir, &["secret", "remove", self.reference]).output();
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn command(dir: &Path, arguments: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_msb"));
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("MSB_") {
            command.env_remove(key);
        }
    }
    command
        .args(arguments)
        .env("MSB_CONFIG_PATH", dir.join("config.json"))
        .env("MSB_HOME", dir.join("runtime"))
        .env("NO_COLOR", "1");
    command
}

fn set(dir: &Path, reference: &str, value: &str) -> Output {
    let mut child = command(dir, &["secret", "set", reference, "--value-stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(value.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[test]
fn empty_secret_input_is_rejected_without_loading_backend_configuration() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.json"), "invalid config").unwrap();

    let output = set(dir.path(), "unused-empty-input", "\n");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("secret value cannot be empty"));
    assert!(!dir.path().join("runtime").exists());
}

#[test]
#[cfg(feature = "keyring")]
#[ignore = "writes disposable credentials to the current user's OS keyring; requires an unmanaged host"]
fn secret_commands_supply_profile_credentials_without_printing_values() {
    let dir = tempfile::tempdir().unwrap();
    let reference = format!(
        "test/cli/{}",
        dir.path().file_name().unwrap().to_string_lossy()
    );
    let _cleanup = StoredSecret {
        dir: dir.path(),
        reference: &reference,
    };
    std::fs::write(dir.path().join("config.json"), "invalid config").unwrap();

    for value in ["disposable-cli-secret-one", "disposable-cli-secret-two"] {
        let output = set(dir.path(), &reference, value);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!String::from_utf8_lossy(&output.stdout).contains(value));
        assert!(!String::from_utf8_lossy(&output.stderr).contains(value));
    }

    let config = serde_json::json!({
        "active_profile": "work",
        "profiles": {"work": {
            "kind": "remote",
            "api_key_ref": format!("keyring:dev.microsandbox.secret:{reference}")
        }}
    });
    std::fs::write(dir.path().join("config.json"), config.to_string()).unwrap();
    let output = command(dir.path(), &["context", "--format", "json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let info: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(info["kind"], "remote");
    assert!(!String::from_utf8_lossy(&output.stdout).contains("disposable-cli-secret"));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("disposable-cli-secret"));

    let output = command(dir.path(), &["secrets", "remove", &reference])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = command(dir.path(), &["context"]).output().unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("was not found"));
    assert!(!dir.path().join("runtime").exists());
    let saved: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("config.json")).unwrap()).unwrap();
    assert_eq!(saved, config);
}
