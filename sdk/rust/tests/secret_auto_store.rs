//! End-to-end tests for automatic local secret storage, rotation, rollback, and cleanup.
//!
//! Runs in its own test binary so setting `MSB_SECRET_STORE=file` and `MSB_HOME` never races
//! unrelated library tests.

#![cfg(all(feature = "local", feature = "net"))]

use std::{env, fs, path::Path, sync::Arc};

use chrono::Utc;
use microsandbox::{
    HostSecretStore, LocalContext, SandboxConfig, SandboxConfigPatch, SecretMigrationOptions,
    SecretSource, context::Context, sandbox::SandboxStatus,
};
use microsandbox_db::entity::sandbox as sandbox_entity;
use microsandbox_runtime::maintenance::{CleanupOutcome, cleanup_terminal_ephemeral_sandbox};
use microsandbox_types::{
    HostPattern, SandboxSpecPatch, SecretEntry, SecretSubstitution, SecretViolationAction,
    SecretsConfig, SecretsConfigPatch,
};
use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, Set, sea_query::Expr};
use serde_json::{Value, json};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

static ENV_LOCK: Mutex<()> = Mutex::const_new(());

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn managed_entry_count(home: &Path) -> usize {
    let dir = home.join("secrets").join("managed");
    if !dir.exists() {
        return 0;
    }

    fs::read_dir(dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| !name.starts_with(".tmp."))
        })
        .count()
}

fn user_entry_count(home: &Path) -> usize {
    let dir = home.join("secrets").join("user");
    if !dir.exists() {
        return 0;
    }

    fs::read_dir(dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| !name.starts_with(".tmp."))
        })
        .count()
}

fn assert_sqlite_files_omit_plaintext(home: &Path, sentinels: &[&str]) {
    let db_dir = home.join("db");

    for filename in ["msb.db", "msb.db-wal", "msb.db-shm"] {
        let path = db_dir.join(filename);
        if !path.exists() {
            continue;
        }

        let bytes = fs::read(&path).unwrap();
        for sentinel in sentinels {
            assert!(
                !bytes
                    .windows(sentinel.len())
                    .any(|window| window == sentinel.as_bytes()),
                "SQLite file `{}` leaked plaintext secret `{sentinel}`",
                path.display()
            );
        }
    }
}

async fn insert_stopped_sandbox(local: &LocalContext, name: &str) -> i32 {
    let pools = local.db().await.unwrap();
    let mut config = SandboxConfig::default();
    config.spec.name = name.to_owned();
    let config_json = serde_json::to_string(&config).unwrap();
    let now = Utc::now().naive_utc();

    let row = sandbox_entity::ActiveModel {
        name: Set(name.to_owned()),
        config: Set(config_json),
        status: Set(sandbox_entity::SandboxStatus::Stopped),
        created_at: Set(Some(now)),
        updated_at: Set(Some(now)),
        ..Default::default()
    }
    .insert(pools.write())
    .await
    .unwrap();

    row.id
}

async fn load_row(local: &LocalContext, name: &str) -> sandbox_entity::Model {
    let pools = local.db().await.unwrap();
    sandbox_entity::Entity::find()
        .filter(sandbox_entity::Column::Name.eq(name))
        .one(pools.read())
        .await
        .unwrap()
        .expect("sandbox row exists")
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[tokio::test]
async fn modify_auto_stores_rotates_and_cleans_up_managed_secrets_without_sqlite_plaintext() {
    let _env_guard = ENV_LOCK.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let prev_store = env::var_os("MSB_SECRET_STORE");
    let prev_home = env::var_os("MSB_HOME");
    unsafe {
        env::set_var("MSB_SECRET_STORE", "file");
        env::set_var("MSB_HOME", &home);
    }
    let _restore_env = scopeguard::guard((), |_| {
        match prev_store {
            Some(v) => unsafe { env::set_var("MSB_SECRET_STORE", v) },
            None => unsafe { env::remove_var("MSB_SECRET_STORE") },
        }
        match prev_home {
            Some(v) => unsafe { env::set_var("MSB_HOME", v) },
            None => unsafe { env::remove_var("MSB_HOME") },
        }
    });

    let local = LocalContext::builder()
        .home(&home)
        .config_path(dir.path().join("config.json"))
        .build()
        .unwrap();
    let backend: Arc<dyn Context> = Arc::new(local.clone());

    let name = "auto-store-modify-lifecycle";
    insert_stopped_sandbox(&local, name).await;
    let handle = backend
        .sandbox_ops()
        .get(backend.clone(), name)
        .await
        .unwrap();

    // 1. Caller-supplied msb-managed/ reference is rejected in dry_run and apply.
    let dry_plan = handle
        .modify()
        .secret(|s| {
            s.env("API_KEY")
                .source(SecretSource::store("msb-managed/cat/owner/entry"))
                .allow("api.example.com")
        })
        .dry_run()
        .await
        .unwrap();
    assert!(!dry_plan.conflicts.is_empty());
    assert!(
        handle
            .modify()
            .secret(|s| {
                s.env("API_KEY")
                    .source(SecretSource::store("msb-managed/cat/owner/entry"))
                    .allow("api.example.com")
            })
            .apply()
            .await
            .is_err()
    );
    assert_eq!(managed_entry_count(&home), 0);

    // 2. Adding a literal secret stages it into managed store and writes only a reference to SQLite.
    let sentinel_v1 = "SENTINEL_LITERAL_V1_NEVER_IN_SQLITE";
    handle
        .modify()
        .secret(|s| s.env("API_KEY").value(sentinel_v1).allow("api.example.com"))
        .apply()
        .await
        .unwrap();
    assert_eq!(managed_entry_count(&home), 1);

    let row_v1 = load_row(&local, name).await;
    assert!(row_v1.config.contains("msb-managed/"));
    assert!(!row_v1.config.contains(sentinel_v1));
    if let Some(overrides) = &row_v1.caller_config_overrides {
        assert!(!overrides.contains(sentinel_v1));
        assert!(overrides.contains("msb-managed/"));
    }
    assert_sqlite_files_omit_plaintext(&home, &[sentinel_v1]);

    // 3. Rotating with a new literal stages a fresh entry and cleans up the superseded entry.
    let sentinel_v2 = "SENTINEL_LITERAL_V2_NEVER_IN_SQLITE";
    handle
        .modify()
        .secret(|s| s.env("API_KEY").value(sentinel_v2))
        .apply()
        .await
        .unwrap();
    assert_eq!(managed_entry_count(&home), 1);

    let row_v2 = load_row(&local, name).await;
    assert_ne!(row_v1.config, row_v2.config);
    assert!(row_v2.config.contains("msb-managed/"));
    assert_sqlite_files_omit_plaintext(&home, &[sentinel_v1, sentinel_v2]);

    // 4. User-owned Store references stay in secrets/user/ and are never deleted by sandbox edits/removal.
    let user_sentinel = "SENTINEL_USER_SHARED_KEY";
    HostSecretStore::set("team/shared-key", user_sentinel).unwrap();
    assert_eq!(user_entry_count(&home), 1);

    handle
        .modify()
        .secret(|s| {
            s.env("SHARED_KEY")
                .source(SecretSource::store("team/shared-key"))
                .allow("api.example.com")
        })
        .apply()
        .await
        .unwrap();
    handle
        .modify()
        .remove_secret("SHARED_KEY")
        .apply()
        .await
        .unwrap();
    assert_eq!(user_entry_count(&home), 1);
    assert_eq!(managed_entry_count(&home), 1);

    // 5. Removing a managed secret deletes its managed store entry.
    handle
        .modify()
        .remove_secret("API_KEY")
        .apply()
        .await
        .unwrap();
    assert_eq!(managed_entry_count(&home), 0);

    // 6. Re-adding a literal secret then removing the sandbox cleans up the managed entry.
    let sentinel_v3 = "SENTINEL_LITERAL_V3_REMOVE_CLEANUP";
    handle
        .modify()
        .secret(|s| s.env("API_KEY").value(sentinel_v3).allow("api.example.com"))
        .apply()
        .await
        .unwrap();
    assert_eq!(managed_entry_count(&home), 1);
    assert_sqlite_files_omit_plaintext(&home, &[sentinel_v1, sentinel_v2, sentinel_v3]);

    // 7. Removing the sandbox deletes its managed entry while keeping user-owned secrets intact.
    handle.remove().await.unwrap();
    assert_eq!(managed_entry_count(&home), 0);
    assert_eq!(user_entry_count(&home), 1);
    HostSecretStore::remove("team/shared-key").unwrap();
    assert_eq!(user_entry_count(&home), 0);

    // 8. Ephemeral sandbox exit cleanup (via runtime maintenance hook) deletes its managed entry.
    let eph_name = "ephemeral-auto-store-cleanup";
    let eph_id = insert_stopped_sandbox(&local, eph_name).await;
    let eph_handle = backend
        .sandbox_ops()
        .get(backend.clone(), eph_name)
        .await
        .unwrap();
    eph_handle
        .modify()
        .secret(|s| {
            s.env("API_KEY")
                .value("SENTINEL_EPHEMERAL_SECRET")
                .allow("api.example.com")
        })
        .apply()
        .await
        .unwrap();
    assert_eq!(managed_entry_count(&home), 1);
    {
        let pools = local.db().await.unwrap();
        sandbox_entity::Entity::update_many()
            .col_expr(sandbox_entity::Column::Ephemeral, Expr::value(true))
            .filter(sandbox_entity::Column::Id.eq(eph_id))
            .exec(pools.write())
            .await
            .unwrap();

        let outcome = cleanup_terminal_ephemeral_sandbox(
            pools.write(),
            &local.sandboxes_dir(),
            &local.config().run_dir(),
            eph_id,
        )
        .await
        .unwrap();
        assert_eq!(outcome, CleanupOutcome::Removed);
    }
    assert_eq!(managed_entry_count(&home), 0);

    // 9. Deferred --next-start rotation keeps active_config's ref until terminal stop/reconcile,
    //    then reclaims the superseded active ref while retaining the desired config ref.
    let next_name = "next-start-secret-cleanup";
    let next_id = insert_stopped_sandbox(&local, next_name).await;
    let next_handle = backend
        .sandbox_ops()
        .get(backend.clone(), next_name)
        .await
        .unwrap();
    next_handle
        .modify()
        .secret(|s| {
            s.env("API_KEY")
                .value("SENTINEL_NEXT_START_V1")
                .allow("api.example.com")
        })
        .apply()
        .await
        .unwrap();
    assert_eq!(managed_entry_count(&home), 1);

    // Simulate a running sandbox with active_config == config (v1).
    let v1_row = load_row(&local, next_name).await;
    {
        let pools = local.db().await.unwrap();
        sandbox_entity::Entity::update_many()
            .col_expr(
                sandbox_entity::Column::Status,
                Expr::value(sandbox_entity::SandboxStatus::Running),
            )
            .col_expr(
                sandbox_entity::Column::ActiveConfig,
                Expr::value(Some(v1_row.config.clone())),
            )
            .filter(sandbox_entity::Column::Id.eq(next_id))
            .exec(pools.write())
            .await
            .unwrap();
    }

    // Deferred rotation stages v2 into desired config while active_config still holds v1.
    next_handle
        .modify()
        .secret(|s| s.env("API_KEY").value("SENTINEL_NEXT_START_V2"))
        .next_start()
        .apply()
        .await
        .unwrap();
    assert_eq!(managed_entry_count(&home), 2);

    // Simulate the VM exiting while draining so stale-state reconciliation transitions it to
    // Stopped, clears active_config, and reclaims v1 while preserving v2.
    {
        let pools = local.db().await.unwrap();
        sandbox_entity::Entity::update_many()
            .col_expr(
                sandbox_entity::Column::Status,
                Expr::value(sandbox_entity::SandboxStatus::Draining),
            )
            .filter(sandbox_entity::Column::Id.eq(next_id))
            .exec(pools.write())
            .await
            .unwrap();
    }

    let reconciled = backend
        .sandbox_ops()
        .get(backend.clone(), next_name)
        .await
        .unwrap();
    assert_eq!(reconciled.status_snapshot(), SandboxStatus::Stopped);
    assert_eq!(managed_entry_count(&home), 1);

    // 10. Victim protection: passing another sandbox's msb-managed/ ref on a create attempt
    //     must be rejected before staging and never delete the victim's secret.
    let victim_row = load_row(&local, next_name).await;
    let victim_json: Value = serde_json::from_str(&victim_row.config).unwrap();
    let victim_ref = victim_json["network"]["secrets"]["secrets"][0]["source"]["reference"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(victim_ref.starts_with("msb-managed/"));

    let rootfs_dir = dir.path().join("empty-rootfs");
    fs::create_dir_all(&rootfs_dir).unwrap();
    let attacker_err = local
        .sandboxes()
        .builder("attacker-create")
        .image(rootfs_dir.clone())
        .proxy(|p| {
            p.socks5("127.0.0.1:1080")
                .credentials("u", SecretSource::store(&victim_ref))
        })
        .create()
        .await
        .err()
        .expect("create with victim msb-managed/ proxy ref must fail");
    assert!(
        attacker_err.to_string().contains("msb-managed/"),
        "expected reserved prefix rejection, got: {attacker_err}"
    );
    let attacker_secret_err = local
        .sandboxes()
        .builder("attacker-create-secret")
        .image(rootfs_dir)
        .secret(|s| {
            s.env("API_KEY")
                .source(SecretSource::store(&victim_ref))
                .allow("api.example.com")
        })
        .create()
        .await
        .err()
        .expect("create with victim msb-managed/ secret ref must fail");
    assert!(
        attacker_secret_err.to_string().contains("msb-managed/"),
        "expected reserved prefix rejection, got: {attacker_secret_err}"
    );
    assert_eq!(
        managed_entry_count(&home),
        1,
        "victim managed secret must remain intact after rejected create attempts"
    );

    reconciled.remove().await.unwrap();
    assert_eq!(managed_entry_count(&home), 0);
}

#[tokio::test]
async fn migrate_secrets_converts_legacy_rows_verifies_overrides_and_vacuums() {
    let _env_guard = ENV_LOCK.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let prev_store = env::var_os("MSB_SECRET_STORE");
    let prev_home = env::var_os("MSB_HOME");
    unsafe {
        env::set_var("MSB_SECRET_STORE", "file");
        env::set_var("MSB_HOME", &home);
    }
    let _restore_env = scopeguard::guard((), |_| {
        match prev_store {
            Some(v) => unsafe { env::set_var("MSB_SECRET_STORE", v) },
            None => unsafe { env::remove_var("MSB_SECRET_STORE") },
        }
        match prev_home {
            Some(v) => unsafe { env::set_var("MSB_HOME", v) },
            None => unsafe { env::remove_var("MSB_HOME") },
        }
    });

    let local = LocalContext::builder()
        .home(&home)
        .config_path(dir.path().join("config.json"))
        .build()
        .unwrap();
    let pools = local.db().await.unwrap();

    let literal_entry = |env_var: &str, value: &str| SecretEntry {
        env_var: env_var.to_string(),
        value: Zeroizing::new(value.to_string()),
        source: None,
        placeholder: format!("$MSB_{env_var}"),
        allowed_hosts: vec![HostPattern::Exact("api.example.com".to_string())],
        substitution: SecretSubstitution::default(),
        passthrough_hosts: Vec::new(),
        violation_action: Some(SecretViolationAction::Block),
        require_tls_identity: true,
    };

    let stopped_sentinel = "LEGACY_STOPPED_PLAINTEXT_SENTINEL_1";
    let active_v1_sentinel = "LEGACY_ACTIVE_V1_PLAINTEXT_SENTINEL_2";
    let desired_v2_sentinel = "LEGACY_DESIRED_V2_PLAINTEXT_SENTINEL_3";
    let stale_override_sentinel = "LEGACY_STALE_OVERRIDE_SENTINEL_4";
    let all_sentinels = [
        stopped_sentinel,
        active_v1_sentinel,
        desired_v2_sentinel,
        stale_override_sentinel,
    ];

    // 1. Legacy stopped sandbox with literal, env, and user store secrets + valid caller overrides.
    let mut stopped_cfg = SandboxConfig::default();
    stopped_cfg.spec.name = "a-legacy-stopped".to_string();
    stopped_cfg.spec.runtime.workdir = Some("/workspace".to_string());
    let stopped_entries = vec![
        literal_entry("API_KEY", stopped_sentinel),
        SecretEntry {
            env_var: "ENV_KEY".to_string(),
            value: Zeroizing::new(String::new()),
            source: Some(SecretSource::env("HOST_ENV_KEY")),
            placeholder: "$MSB_ENV_KEY".to_string(),
            allowed_hosts: vec![HostPattern::Exact("api.example.com".to_string())],
            substitution: SecretSubstitution::default(),
            passthrough_hosts: Vec::new(),
            violation_action: Some(SecretViolationAction::Block),
            require_tls_identity: true,
        },
        SecretEntry {
            env_var: "USER_KEY".to_string(),
            value: Zeroizing::new(String::new()),
            source: Some(SecretSource::store("team/user-key")),
            placeholder: "$MSB_USER_KEY".to_string(),
            allowed_hosts: vec![HostPattern::Exact("api.example.com".to_string())],
            substitution: SecretSubstitution::default(),
            passthrough_hosts: Vec::new(),
            violation_action: Some(SecretViolationAction::Block),
            require_tls_identity: true,
        },
    ];
    stopped_cfg.spec.network.secrets = Some(SecretsConfig {
        secrets: stopped_entries.clone(),
        ..Default::default()
    });
    let mut overrides_patch = SandboxConfigPatch::new();
    overrides_patch.spec = SandboxSpecPatch::new();
    overrides_patch.spec.runtime.workdir = Some(Some("/workspace".to_string()));
    overrides_patch.spec.network.secrets =
        Some(SecretsConfigPatch::new().replace_secrets(stopped_entries));
    let stopped_json = serde_json::to_string(&stopped_cfg).unwrap();
    let stopped_digest: [u8; 32] = {
        use sha2::{Digest, Sha256};
        Sha256::digest(stopped_json.as_bytes()).into()
    };
    let stopped_overrides_json = serde_json::to_string(&json!({
        "config_digest": stopped_digest,
        "caller_config_overrides": overrides_patch,
    }))
    .unwrap();
    sandbox_entity::ActiveModel {
        name: Set("a-legacy-stopped".to_string()),
        config: Set(stopped_json),
        caller_config_overrides: Set(Some(stopped_overrides_json)),
        status: Set(SandboxStatus::Stopped),
        ..Default::default()
    }
    .insert(pools.write())
    .await
    .unwrap();

    // 2. Legacy running sandbox with deferred next-start rotation (distinct active vs desired values).
    let mut running_desired = SandboxConfig::default();
    running_desired.spec.name = "b-legacy-running".to_string();
    running_desired.spec.network.secrets = Some(SecretsConfig {
        secrets: vec![literal_entry("API_KEY", desired_v2_sentinel)],
        ..Default::default()
    });
    let mut running_active = SandboxConfig::default();
    running_active.spec.name = "b-legacy-running".to_string();
    running_active.spec.network.secrets = Some(SecretsConfig {
        secrets: vec![literal_entry("API_KEY", active_v1_sentinel)],
        ..Default::default()
    });
    sandbox_entity::ActiveModel {
        name: Set("b-legacy-running".to_string()),
        config: Set(serde_json::to_string(&running_desired).unwrap()),
        active_config: Set(Some(serde_json::to_string(&running_active).unwrap())),
        status: Set(SandboxStatus::Running),
        ..Default::default()
    }
    .insert(pools.write())
    .await
    .unwrap();

    // 3. Sandbox already using a managed reference (must remain unchanged).
    let mut clean_cfg = SandboxConfig::default();
    clean_cfg.spec.name = "c-already-clean".to_string();
    clean_cfg.spec.network.secrets = Some(SecretsConfig {
        secrets: vec![SecretEntry {
            env_var: "API_KEY".to_string(),
            value: Zeroizing::new(String::new()),
            source: Some(SecretSource::store("msb-managed/cat/owner/entry")),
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
        name: Set("c-already-clean".to_string()),
        config: Set(serde_json::to_string(&clean_cfg).unwrap()),
        status: Set(SandboxStatus::Stopped),
        ..Default::default()
    }
    .insert(pools.write())
    .await
    .unwrap();

    // 4. Sandbox with stale (digest-mismatched) caller_config_overrides containing plaintext.
    let mut stale_cfg = SandboxConfig::default();
    stale_cfg.spec.name = "d-stale-overrides".to_string();
    let stale_digest = [0u8; 32];
    let stale_overrides = serde_json::to_string(&json!({
        "config_digest": stale_digest,
        "caller_config_overrides": {
            "network": {
                "secrets": {
                    "secrets": [{
                        "env_var": "OLD_KEY",
                        "value": stale_override_sentinel,
                        "placeholder": "$MSB_OLD_KEY",
                        "allowed_hosts": [{"exact": "api.example.com"}]
                    }]
                }
            }
        }
    }))
    .unwrap();
    sandbox_entity::ActiveModel {
        name: Set("d-stale-overrides".to_string()),
        config: Set(serde_json::to_string(&stale_cfg).unwrap()),
        caller_config_overrides: Set(Some(stale_overrides)),
        status: Set(SandboxStatus::Stopped),
        ..Default::default()
    }
    .insert(pools.write())
    .await
    .unwrap();

    // 5. Invalid row (both value and source set) to verify partial-failure resilience.
    let mut invalid_cfg = SandboxConfig::default();
    invalid_cfg.spec.name = "e-invalid-row".to_string();
    let mut invalid_entry = literal_entry("BAD_KEY", "bad-secret");
    invalid_entry.source = Some(SecretSource::env("CONFLICTING_ENV"));
    invalid_cfg.spec.network.secrets = Some(SecretsConfig {
        secrets: vec![invalid_entry],
        ..Default::default()
    });
    sandbox_entity::ActiveModel {
        name: Set("e-invalid-row".to_string()),
        config: Set(serde_json::to_string(&invalid_cfg).unwrap()),
        status: Set(SandboxStatus::Stopped),
        ..Default::default()
    }
    .insert(pools.write())
    .await
    .unwrap();

    // Dry run reports exact counts without writing to the store or SQLite.
    let preview = local
        .migrate_secrets(&SecretMigrationOptions {
            sandbox: None,
            to: None,
            dry_run: true,
            prune_source: false,
        })
        .await
        .unwrap();
    assert!(preview.dry_run);
    assert_eq!(preview.store_mode, "file");
    assert!(!preview.compacted);
    assert!(preview.compaction_message.is_none());
    assert_eq!(preview.sandboxes_scanned, 5);
    assert_eq!(preview.sandboxes_migrated, 3);
    assert_eq!(preview.sandboxes_unchanged, 1);
    assert_eq!(preview.sandboxes_failed, 1);
    assert_eq!(preview.secrets_migrated, 3);
    assert_eq!(managed_entry_count(&home), 0);

    // Single-sandbox migration migrates only `a-legacy-stopped` and keeps valid overrides intact.
    let single = local
        .migrate_secrets(&SecretMigrationOptions {
            sandbox: Some("a-legacy-stopped".to_string()),
            to: None,
            dry_run: false,
            prune_source: false,
        })
        .await
        .unwrap();
    assert!(single.compacted);
    assert_eq!(single.sandboxes_scanned, 1);
    assert_eq!(single.sandboxes_migrated, 1);
    assert_eq!(single.secrets_migrated, 1);
    assert_eq!(managed_entry_count(&home), 1);

    let stopped_row = load_row(&local, "a-legacy-stopped").await;
    assert!(!stopped_row.config.contains(stopped_sentinel));
    assert!(stopped_row.config.contains("msb-managed/"));
    assert!(stopped_row.config.contains("HOST_ENV_KEY"));
    assert!(stopped_row.config.contains("team/user-key"));
    let overrides_after = stopped_row
        .caller_config_overrides
        .as_deref()
        .expect("caller_config_overrides preserved");
    assert!(!overrides_after.contains(stopped_sentinel));
    assert!(overrides_after.contains("msb-managed/"));
    assert!(overrides_after.contains("/workspace"));

    // Verify full catalog migration is resumable and idempotent for already-migrated rows.
    let full = local
        .migrate_secrets(&SecretMigrationOptions {
            sandbox: None,
            to: None,
            dry_run: false,
            prune_source: false,
        })
        .await
        .unwrap();
    assert!(!full.compacted);
    assert_eq!(full.sandboxes_scanned, 5);
    assert_eq!(full.sandboxes_migrated, 2);
    assert_eq!(full.sandboxes_unchanged, 2);
    assert_eq!(full.sandboxes_failed, 1);
    assert_eq!(full.secrets_migrated, 2);
    assert_eq!(managed_entry_count(&home), 3);

    // `b-legacy-running` must have two distinct managed refs for desired vs active.
    let running_row = load_row(&local, "b-legacy-running").await;
    let running_desired_val: Value = serde_json::from_str(&running_row.config).unwrap();
    let running_active_val: Value =
        serde_json::from_str(running_row.active_config.as_deref().unwrap()).unwrap();
    let desired_ref =
        running_desired_val["network"]["secrets"]["secrets"][0]["source"]["reference"]
            .as_str()
            .unwrap();
    let active_ref = running_active_val["network"]["secrets"]["secrets"][0]["source"]["reference"]
        .as_str()
        .unwrap();
    assert!(desired_ref.starts_with("msb-managed/"));
    assert!(active_ref.starts_with("msb-managed/"));
    assert_ne!(desired_ref, active_ref);

    // `d-stale-overrides` cleared its stale plaintext overrides column.
    let stale_row = load_row(&local, "d-stale-overrides").await;
    assert!(stale_row.caller_config_overrides.is_none());

    // Missing sandbox returns SandboxNotFound.
    let missing_err = local
        .migrate_secrets(&SecretMigrationOptions {
            sandbox: Some("does-not-exist".to_string()),
            to: None,
            dry_run: false,
            prune_source: false,
        })
        .await
        .unwrap_err();
    assert!(missing_err.to_string().contains("does-not-exist"));

    // Remove the invalid row, re-run migration, and confirm automatic compaction omits all sentinels.
    sandbox_entity::Entity::delete_many()
        .filter(sandbox_entity::Column::Name.eq("e-invalid-row"))
        .exec(pools.write())
        .await
        .unwrap();
    let compacted = local
        .migrate_secrets(&SecretMigrationOptions {
            sandbox: None,
            to: None,
            dry_run: false,
            prune_source: false,
        })
        .await
        .unwrap();
    assert!(compacted.compacted);
    assert!(compacted.compaction_message.is_none());
    assert_eq!(compacted.sandboxes_migrated, 0);
    assert_eq!(compacted.sandboxes_unchanged, 4);
    assert_sqlite_files_omit_plaintext(&home, &all_sentinels);
}
