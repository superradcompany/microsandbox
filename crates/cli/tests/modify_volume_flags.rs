//! Mount-flag coverage through the real CLI, without starting a VM.

use std::{path::Path, process::Output, time::Duration};

use microsandbox::SandboxConfig;
use microsandbox::sandbox::{MountBuilder, VolumeMount};
use microsandbox_db::{
    DbWriteConnection, entity::sandbox, pool::ensure_private_database_directory,
};
use microsandbox_migration::{Migrator, MigratorTrait};
use sea_orm::{ActiveModelTrait, EntityTrait, Set};
use tokio::{process::Command, time::timeout};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const SANDBOX: &str = "modify-volume-flags";
const ADDED_GUEST: &str = "/opt/apps";
const REMOVED_GUEST: &str = "/opt/old";
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

async fn modify(home: &Path, invocation_dir: &Path) -> Output {
    let msb = env!("CARGO_BIN_EXE_msb");
    // Adding a mount checks it against the runtime's launch contract. Pair the
    // freshly built msb with a placeholder firmware file: no VM starts, so only
    // the executable is ever consulted.
    let firmware = home.join(microsandbox_utils::libkrunfw_filename(std::env::consts::OS));
    std::fs::write(&firmware, b"").expect("write placeholder firmware");

    let mut command = Command::new(msb);
    // Isolate selection and runtime configuration without mutating the test
    // process's environment.
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("MSB_") {
            command.env_remove(key);
        }
    }
    command
        .current_dir(invocation_dir)
        .env("MSB_HOME", home)
        .env("MSB_BACKEND", "local")
        .env("MSB_PATH", msb)
        .env("MSB_LIBKRUNFW_PATH", firmware)
        .env("NO_COLOR", "1")
        .args(["modify", SANDBOX, "--volume"])
        .arg(format!("./apps:{ADDED_GUEST}:ro"))
        .args(["--volume-rm", REMOVED_GUEST])
        .kill_on_drop(true);

    timeout(COMMAND_TIMEOUT, command.output())
        .await
        .expect("modify must finish without a running VM")
        .expect("spawn freshly built msb")
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[tokio::test]
async fn volume_flags_add_and_remove_saved_mounts() {
    let home = tempfile::tempdir().expect("isolated home");
    let invocation_dir = tempfile::tempdir().expect("invocation directory");
    // Bind roots must not pass through a symlink, as the macOS temp dir does.
    let invocation_path = invocation_dir
        .path()
        .canonicalize()
        .expect("invocation path");
    let source = invocation_path.join("apps");
    std::fs::create_dir(&source).expect("create bind source");
    let db_dir = home.path().join(microsandbox_utils::DB_SUBDIR);
    // Create the catalog directory as the CLI does, so it is private under any umask.
    ensure_private_database_directory(&db_dir).expect("create isolated database directory");
    let database = DbWriteConnection::open(
        &db_dir.join(microsandbox_utils::DB_FILENAME),
        Duration::from_secs(5),
        Duration::from_secs(5),
    )
    .await
    .expect("open fixture database");
    Migrator::up(database.inner(), None)
        .await
        .expect("apply real database migrations");

    // A stopped, non-ephemeral row needs no image, runtime, or agent.
    let mut config = SandboxConfig::default();
    config.spec.name = SANDBOX.to_string();
    config.spec.mounts = vec![
        MountBuilder::new(REMOVED_GUEST)
            .tmpfs()
            .build()
            .expect("build saved mount"),
    ];
    let model = sandbox::ActiveModel {
        name: Set(SANDBOX.to_string()),
        config: Set(serde_json::to_string(&config).expect("serialize fixture config")),
        active_config: Set(None),
        status: Set(sandbox::SandboxStatus::Stopped),
        ephemeral: Set(false),
        created_at: Set(None),
        updated_at: Set(None),
        ..Default::default()
    }
    .insert(&database)
    .await
    .expect("insert stopped sandbox");

    let output = modify(home.path(), &invocation_path).await;

    assert!(
        output.status.success(),
        "modify failed: stdout={}; stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let applied = sandbox::Entity::find_by_id(model.id)
        .one(&database)
        .await
        .unwrap()
        .expect("sandbox remains after apply");
    let config: SandboxConfig = serde_json::from_str(&applied.config).unwrap();
    match config.spec.mounts.as_slice() {
        [
            VolumeMount::Bind {
                host,
                guest,
                options,
                ..
            },
        ] => {
            assert_eq!(host.canonicalize().expect("saved bind source"), source);
            assert!(host.is_absolute());
            assert_eq!(guest, ADDED_GUEST);
            assert!(options.readonly);
        }
        other => panic!("expected only the added bind mount, got {other:?}"),
    }
    // Close SQLite explicitly before the temporary directory is removed,
    // including on Windows where open handles prevent file deletion.
    database.inner().clone().close().await.unwrap();
}
