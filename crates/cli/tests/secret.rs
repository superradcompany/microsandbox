//! Host secret management and profile lookup through the public CLI.

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};

use microsandbox::{LocalContext, SandboxConfig};
use microsandbox_db::entity::sandbox::{self as sandbox_entity, SandboxStatus};
use microsandbox_types::{
    HostPattern, SecretEntry, SecretSubstitution, SecretViolationAction, SecretsConfig,
};
use sea_orm::{ActiveModelTrait, Set};
use zeroize::Zeroizing;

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
    let config = serde_json::json!({
        "active_profile": "work",
        "profiles": {"work": {
            "kind": "remote",
            "api_key_ref": format!("keyring:dev.microsandbox.secret:{reference}")
        }}
    });
    // Profile references a credential that has not been provisioned yet; `msb secret set`
    // must still succeed without resolving the active backend.
    fs::write(dir.path().join("config.json"), config.to_string()).unwrap();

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

#[test]
fn file_secret_store_round_trips_rejects_reserved_prefix_and_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("config.json"), "invalid config").unwrap();

    // Reserved msb-managed/ prefix is rejected before writing anything.
    let mut reserved = command(
        dir.path(),
        &["secret", "set", "msb-managed/a/b/c", "--value-stdin"],
    );
    reserved
        .env("MSB_SECRET_STORE", "file")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = reserved.spawn().unwrap();
    child.stdin.take().unwrap().write_all(b"secret").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("msb-managed/"));
    assert!(!dir.path().join("runtime").exists());

    // Unknown MSB_SECRET_STORE fails closed.
    let mut bogus = command(dir.path(), &["secret", "set", "team/key", "--value-stdin"]);
    bogus
        .env("MSB_SECRET_STORE", "plaintext")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = bogus.spawn().unwrap();
    child.stdin.take().unwrap().write_all(b"secret").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("MSB_SECRET_STORE"));

    // Opt-in file backend stores under $MSB_HOME/secrets/user/ without printing the value.
    let value = "file-mode-cli-secret-sentinel";
    let mut child = command(dir.path(), &["secret", "set", "team/key", "--value-stdin"])
        .env("MSB_SECRET_STORE", "file")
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
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains(value));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(value));

    let user_dir = dir.path().join("runtime").join("secrets").join("user");
    let entries: Vec<_> = fs::read_dir(&user_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(entries.len(), 1);
    assert_eq!(fs::read(&entries[0]).unwrap(), value.as_bytes());
    #[cfg(unix)]
    {
        assert_eq!(
            fs::metadata(&user_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&entries[0]).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    let output = command(dir.path(), &["secret", "remove", "team/key"])
        .env("MSB_SECRET_STORE", "file")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read_dir(&user_dir).unwrap().count(), 0);
}

#[tokio::test]
async fn secret_migrate_cli_supports_dry_run_apply_vacuum_json_and_refuses_cloud() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("runtime");
    fs::create_dir_all(&home).unwrap();

    let local = LocalContext::builder()
        .home(&home)
        .config_path(dir.path().join("config.json"))
        .build()
        .unwrap();
    let pools = local.db().await.unwrap();

    let sentinel = "CLI_MIGRATE_LEGACY_SECRET_SENTINEL";
    let mut cfg = SandboxConfig::default();
    cfg.spec.name = "legacy-cli-box".to_string();
    cfg.spec.network.secrets = Some(SecretsConfig {
        secrets: vec![SecretEntry {
            env_var: "API_KEY".to_string(),
            value: Zeroizing::new(sentinel.to_string()),
            source: None,
            placeholder: "$MSB_API_KEY".to_string(),
            allowed_hosts: vec![HostPattern::Exact("api.example.com".to_string())],
            substitution: SecretSubstitution::default(),
            passthrough_hosts: Vec::new(),
            violation_action: Some(SecretViolationAction::Block),
            require_tls_identity: true,
        }],
        ..Default::default()
    });
    sandbox_entity::ActiveModel {
        name: Set("legacy-cli-box".to_string()),
        config: Set(serde_json::to_string(&cfg).unwrap()),
        status: Set(SandboxStatus::Stopped),
        ..Default::default()
    }
    .insert(pools.write())
    .await
    .unwrap();
    drop(local);

    // `msb doctor` warns about legacy plaintext secrets without printing values.
    let doctor_before = command(dir.path(), &["doctor"]).output().unwrap();
    let doctor_before_stderr = String::from_utf8_lossy(&doctor_before.stderr);
    let doctor_before_stdout = String::from_utf8_lossy(&doctor_before.stdout);
    let doctor_before_combined = format!("{doctor_before_stdout}\n{doctor_before_stderr}");
    assert!(
        doctor_before_combined.contains("legacy plaintext secret"),
        "expected doctor advisory, got:\n{doctor_before_combined}"
    );
    assert!(doctor_before_combined.contains("msb secret migrate"));
    assert!(!doctor_before_combined.contains(sentinel));

    // Dry-run reports eligible count in JSON and never prints the secret value.
    let dry = command(
        dir.path(),
        &["secret", "migrate", "--dry-run", "--format", "json"],
    )
    .env("MSB_SECRET_STORE", "file")
    .output()
    .unwrap();
    assert!(
        dry.status.success(),
        "{}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_stdout = String::from_utf8_lossy(&dry.stdout);
    assert!(!dry_stdout.contains(sentinel));
    assert!(!String::from_utf8_lossy(&dry.stderr).contains(sentinel));
    let dry_json: serde_json::Value = serde_json::from_str(&dry_stdout).unwrap();
    assert_eq!(dry_json["dry_run"], true);
    assert_eq!(dry_json["sandboxes_migrated"], 1);
    assert_eq!(dry_json["secrets_migrated"], 1);
    assert_eq!(dry_json["compacted"], false);

    // Applying migration automatically compacts the catalog and never prints the secret value.
    let applied = command(dir.path(), &["secret", "migrate", "--format", "json"])
        .env("MSB_SECRET_STORE", "file")
        .output()
        .unwrap();
    assert!(
        applied.status.success(),
        "{}",
        String::from_utf8_lossy(&applied.stderr)
    );
    let applied_stdout = String::from_utf8_lossy(&applied.stdout);
    assert!(!applied_stdout.contains(sentinel));
    assert!(!String::from_utf8_lossy(&applied.stderr).contains(sentinel));
    let applied_json: serde_json::Value = serde_json::from_str(&applied_stdout).unwrap();
    assert_eq!(applied_json["dry_run"], false);
    assert_eq!(applied_json["sandboxes_migrated"], 1);
    assert_eq!(applied_json["secrets_migrated"], 1);
    assert_eq!(applied_json["compacted"], true);

    let managed_dir = home.join("secrets").join("managed");
    assert_eq!(fs::read_dir(&managed_dir).unwrap().count(), 1);
    for filename in ["msb.db", "msb.db-wal"] {
        let path = home.join("db").join(filename);
        if path.exists() {
            let bytes = fs::read(&path).unwrap();
            assert!(
                !bytes
                    .windows(sentinel.len())
                    .any(|window| window == sentinel.as_bytes()),
                "{filename} retained plaintext secret after automatic compaction"
            );
        }
    }

    // `msb doctor` no longer warns once legacy secrets are migrated.
    let doctor_after = command(dir.path(), &["doctor"]).output().unwrap();
    let doctor_after_combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&doctor_after.stdout),
        String::from_utf8_lossy(&doctor_after.stderr)
    );
    assert!(
        !doctor_after_combined.contains("legacy plaintext secret"),
        "expected doctor advisory to clear after migration, got:\n{doctor_after_combined}"
    );

    // Re-running is an idempotent no-op.
    let rerun = command(dir.path(), &["secret", "migrate", "--format", "json"])
        .env("MSB_SECRET_STORE", "file")
        .output()
        .unwrap();
    assert!(
        rerun.status.success(),
        "{}",
        String::from_utf8_lossy(&rerun.stderr)
    );
    let rerun_json: serde_json::Value = serde_json::from_slice(&rerun.stdout).unwrap();
    assert_eq!(rerun_json["sandboxes_migrated"], 0);
    assert_eq!(rerun_json["sandboxes_unchanged"], 1);

    // Cloud backend refuses `msb secret migrate`.
    let cloud_config = serde_json::json!({
        "active_profile": "work",
        "profiles": {
            "work": {
                "kind": "remote",
                "api_key_ref": "env:MSB_TEST_CLOUD_KEY"
            }
        }
    });
    fs::write(dir.path().join("config.json"), cloud_config.to_string()).unwrap();
    let cloud_out = command(dir.path(), &["secret", "migrate"])
        .env("MSB_TEST_CLOUD_KEY", "test-cloud-token")
        .env("MSB_SECRET_STORE", "file")
        .output()
        .unwrap();
    assert!(!cloud_out.status.success());
    assert!(
        String::from_utf8_lossy(&cloud_out.stderr).contains("local backend"),
        "expected local-only error, got: {}",
        String::from_utf8_lossy(&cloud_out.stderr)
    );
}

#[tokio::test]
async fn secret_migrate_to_flag_and_doctor_honor_configured_home_without_rewriting_config() {
    let dir = tempfile::tempdir().unwrap();
    let configured_home = dir.path().join("configured-home");
    let config_path = dir.path().join("config.json");
    fs::create_dir_all(&configured_home).unwrap();

    // Point `config.json` at a custom home directory (distinct from MSB_HOME).
    let original_config = serde_json::json!({
        "home": configured_home.to_string_lossy()
    })
    .to_string();
    fs::write(&config_path, &original_config).unwrap();

    let local = LocalContext::builder()
        .home(&configured_home)
        .config_path(&config_path)
        .build()
        .unwrap();
    let pools = local.db().await.unwrap();

    let sentinel = "CUSTOM_HOME_TO_FILE_SENTINEL";
    let mut cfg = SandboxConfig::default();
    cfg.spec.name = "custom-home-box".to_string();
    cfg.spec.network.secrets = Some(SecretsConfig {
        secrets: vec![SecretEntry {
            env_var: "API_KEY".to_string(),
            value: Zeroizing::new(sentinel.to_string()),
            source: None,
            placeholder: "$MSB_API_KEY".to_string(),
            allowed_hosts: vec![HostPattern::Exact("api.example.com".to_string())],
            substitution: SecretSubstitution::default(),
            passthrough_hosts: Vec::new(),
            violation_action: Some(SecretViolationAction::Block),
            require_tls_identity: true,
        }],
        ..Default::default()
    });
    sandbox_entity::ActiveModel {
        name: Set("custom-home-box".to_string()),
        config: Set(serde_json::to_string(&cfg).unwrap()),
        status: Set(SandboxStatus::Stopped),
        ..Default::default()
    }
    .insert(pools.write())
    .await
    .unwrap();
    drop(local);

    let run_with_config_only = |args: &[&str]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_msb"));
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("MSB_") {
                cmd.env_remove(key);
            }
        }
        cmd.env("MSB_CONFIG_PATH", &config_path).args(args);
        cmd
    };

    // `msb doctor` resolves `paths.home` from `config.json` even when MSB_HOME is unset.
    let doctor_out = run_with_config_only(&["doctor"]).output().unwrap();
    let doctor_combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&doctor_out.stdout),
        String::from_utf8_lossy(&doctor_out.stderr)
    );
    assert!(
        doctor_combined.contains("legacy plaintext secret"),
        "expected doctor to inspect configured home, got:\n{doctor_combined}"
    );

    // Running `--to file` on legacy plaintext while keyring is still active refuses to strand the
    // row in an inactive store, leaving config.json and the file store untouched.
    let inactive_out = run_with_config_only(&[
        "secret",
        "migrate",
        "--sandbox",
        "custom-home-box",
        "--to",
        "file",
    ])
    .output()
    .unwrap();
    assert!(!inactive_out.status.success());
    let inactive_combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&inactive_out.stdout),
        String::from_utf8_lossy(&inactive_out.stderr)
    );
    assert!(
        inactive_combined.contains("inactive `file` store"),
        "expected inactive-store refusal, got:\n{inactive_combined}"
    );
    assert!(!inactive_combined.contains(sentinel));
    assert!(!configured_home.join("secrets").exists());
    assert_eq!(fs::read_to_string(&config_path).unwrap(), original_config);

    // Once `MSB_SECRET_STORE=file` activates the file store (without rewriting config.json),
    // `--to file` + `--sandbox` migrates cleanly into the configured home.
    let migrate_out = run_with_config_only(&[
        "secret",
        "migrate",
        "--sandbox",
        "custom-home-box",
        "--to",
        "file",
    ])
    .env("MSB_SECRET_STORE", "file")
    .output()
    .unwrap();
    assert!(
        migrate_out.status.success(),
        "{}",
        String::from_utf8_lossy(&migrate_out.stderr)
    );
    let migrate_combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&migrate_out.stdout),
        String::from_utf8_lossy(&migrate_out.stderr)
    );
    assert!(!migrate_combined.contains(sentinel));
    assert_eq!(fs::read_to_string(&config_path).unwrap(), original_config);
    assert_eq!(
        fs::read_dir(configured_home.join("secrets").join("managed"))
            .unwrap()
            .count(),
        1
    );
}

#[test]
fn global_config_secret_store_drives_status_set_remove_and_doctor() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("config.json");
    let configured_home = dir.path().join("configured-home");
    fs::create_dir_all(&configured_home).unwrap();

    // Configure file store and custom home purely via config.json (MSB_SECRET_STORE unset).
    let config = serde_json::json!({
        "home": configured_home,
        "secrets": {
            "store": "file"
        }
    });
    fs::write(&config_path, config.to_string()).unwrap();

    let run_config_only = |args: &[&str]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_msb"));
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("MSB_") {
                cmd.env_remove(key);
            }
        }
        cmd.env("MSB_CONFIG_PATH", &config_path)
            .env("NO_COLOR", "1")
            .args(args);
        cmd
    };

    // `msb secret status --format json` reports file mode from config.json and the anchored dir.
    let status_out = run_config_only(&["secret", "status", "--format", "json"])
        .output()
        .unwrap();
    assert!(
        status_out.status.success(),
        "{}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let status_json: serde_json::Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status_json["mode"], "file");
    assert_eq!(status_json["source"], "user_config");
    assert_eq!(
        status_json["source_path"],
        config_path.to_string_lossy().as_ref()
    );
    assert_eq!(
        status_json["file_dir"],
        configured_home.join("secrets").to_string_lossy().as_ref()
    );
    assert!(status_json.get("managed").is_none());

    // `msb doctor` shows the active store and source.
    let doctor_out = run_config_only(&["doctor"]).output().unwrap();
    let doctor_combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&doctor_out.stdout),
        String::from_utf8_lossy(&doctor_out.stderr)
    );
    assert!(
        doctor_combined.contains("file (config.json)"),
        "expected doctor to report file (config.json), got:\n{doctor_combined}"
    );

    // `msb secret set` and `remove` use the configured file store without MSB_SECRET_STORE.
    let value = "config-driven-file-secret-sentinel";
    let mut child = run_config_only(&["secret", "set", "team/config-key", "--value-stdin"])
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
    let set_out = child.wait_with_output().unwrap();
    assert!(
        set_out.status.success(),
        "{}",
        String::from_utf8_lossy(&set_out.stderr)
    );
    let user_dir = configured_home.join("secrets").join("user");
    assert_eq!(fs::read_dir(&user_dir).unwrap().count(), 1);

    let remove_out = run_config_only(&["secret", "remove", "team/config-key"])
        .output()
        .unwrap();
    assert!(
        remove_out.status.success(),
        "{}",
        String::from_utf8_lossy(&remove_out.stderr)
    );
    assert_eq!(fs::read_dir(&user_dir).unwrap().count(), 0);

    // MSB_SECRET_STORE overrides config.json.
    let env_override = run_config_only(&["secret", "status", "--format", "json"])
        .env("MSB_SECRET_STORE", "keyring")
        .output()
        .unwrap();
    assert!(env_override.status.success());
    let env_json: serde_json::Value = serde_json::from_slice(&env_override.stdout).unwrap();
    assert_eq!(env_json["mode"], "keyring");
    assert_eq!(env_json["source"], "env");

    // Corrupt config.json fails closed when MSB_SECRET_STORE is unset.
    fs::write(&config_path, "not valid json").unwrap();
    let corrupt_status = run_config_only(&["secret", "status"]).output().unwrap();
    assert!(!corrupt_status.status.success());
    assert!(
        String::from_utf8_lossy(&corrupt_status.stderr).contains("failed to parse config"),
        "expected parse error, got: {}",
        String::from_utf8_lossy(&corrupt_status.stderr)
    );

    // `--prune-source` without `--to` fails closed before opening the catalog.
    fs::write(&config_path, config.to_string()).unwrap();
    let prune_without_to = run_config_only(&["secret", "migrate", "--prune-source"])
        .output()
        .unwrap();
    assert!(!prune_without_to.status.success());
    let prune_err = String::from_utf8_lossy(&prune_without_to.stderr);
    assert!(
        prune_err.contains("--prune-source") && prune_err.contains("--to"),
        "expected --prune-source requires --to error, got: {prune_err}"
    );
}
