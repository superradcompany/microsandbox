//! End-to-end tests for automatic local secret storage, rotation, rollback, and cleanup.
//!
//! Runs in its own test binary so setting `MSB_SECRET_STORE=file` and `MSB_HOME` never races
//! unrelated library tests.

#![cfg(all(feature = "local", feature = "net"))]

use std::{path::Path, sync::Arc};

use microsandbox::{HostSecretStore, LocalContext, SandboxConfig, SecretSource, context::Context};
use microsandbox_db::entity::sandbox as sandbox_entity;
use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, Set};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

fn managed_entry_count(home: &Path) -> usize {
    let dir = home.join("secrets").join("managed");
    if !dir.exists() {
        return 0;
    }
    std::fs::read_dir(dir)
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
    std::fs::read_dir(dir)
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
        let bytes = std::fs::read(&path).unwrap();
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
    let now = chrono::Utc::now().naive_utc();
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
    std::fs::create_dir_all(&home).unwrap();
    let prev_store = std::env::var_os("MSB_SECRET_STORE");
    let prev_home = std::env::var_os("MSB_HOME");
    unsafe {
        std::env::set_var("MSB_SECRET_STORE", "file");
        std::env::set_var("MSB_HOME", &home);
    }
    let _restore_env = scopeguard::guard((), |_| {
        match prev_store {
            Some(v) => unsafe { std::env::set_var("MSB_SECRET_STORE", v) },
            None => unsafe { std::env::remove_var("MSB_SECRET_STORE") },
        }
        match prev_home {
            Some(v) => unsafe { std::env::set_var("MSB_HOME", v) },
            None => unsafe { std::env::remove_var("MSB_HOME") },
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
        use sea_orm::sea_query::Expr;
        sandbox_entity::Entity::update_many()
            .col_expr(sandbox_entity::Column::Ephemeral, Expr::value(true))
            .filter(sandbox_entity::Column::Id.eq(eph_id))
            .exec(pools.write())
            .await
            .unwrap();
        let outcome = microsandbox_runtime::maintenance::cleanup_terminal_ephemeral_sandbox(
            pools.write(),
            &local.sandboxes_dir(),
            &local.config().run_dir(),
            eph_id,
        )
        .await
        .unwrap();
        assert_eq!(
            outcome,
            microsandbox_runtime::maintenance::CleanupOutcome::Removed
        );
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
        use sea_orm::sea_query::Expr;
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
        use sea_orm::sea_query::Expr;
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
    assert_eq!(
        reconciled.status_snapshot(),
        microsandbox::sandbox::SandboxStatus::Stopped
    );
    assert_eq!(managed_entry_count(&home), 1);

    // 10. Victim protection: passing another sandbox's msb-managed/ ref on a create attempt
    //     must be rejected before staging and never delete the victim's secret.
    let victim_row = load_row(&local, next_name).await;
    let victim_json: serde_json::Value = serde_json::from_str(&victim_row.config).unwrap();
    let victim_ref = victim_json["network"]["secrets"]["secrets"][0]["source"]["reference"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(victim_ref.starts_with("msb-managed/"));

    let rootfs_dir = dir.path().join("empty-rootfs");
    std::fs::create_dir_all(&rootfs_dir).unwrap();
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
