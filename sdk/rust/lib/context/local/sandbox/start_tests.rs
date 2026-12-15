//! Named-volume ownership during restart of a persisted sandbox.

use std::sync::Arc;
use std::time::Duration;

use microsandbox_utils::process_lock::unlock;
use tempfile::TempDir;

use super::{LocalContext, SandboxStartOptions, SpawnMode};
use crate::MicrosandboxError;
use crate::context::Context;
use crate::sandbox::{Sandbox, SandboxConfig, SandboxStatus, load_sandbox_record};
use crate::volume::{Volume, lock_volume_name};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

async fn stopped_sandbox_with_named_volume() -> (TempDir, Arc<LocalContext>, i32, Volume) {
    #[cfg(unix)]
    let home = tempfile::tempdir_in("/tmp").unwrap();
    #[cfg(not(unix))]
    let home = tempfile::tempdir().unwrap();
    let local = Arc::new(
        crate::test_support::local_backend_builder(home.path().join("home"))
            .build()
            .unwrap(),
    );
    let rootfs = home.path().join("rootfs");
    std::fs::create_dir(&rootfs).unwrap();
    let volume = Volume::ctx(local.as_ref())
        .builder("data")
        .create()
        .await
        .unwrap();
    let config = Sandbox::ctx(local.as_ref())
        .builder("app")
        .image(rootfs)
        .volume("/data", |mount| mount.named("data"))
        .build()
        .await
        .unwrap();
    let pools = local.db().await.unwrap();
    let id = LocalContext::insert_sandbox_record(pools.write(), &config)
        .await
        .unwrap();
    LocalContext::update_sandbox_status(pools.write(), id, SandboxStatus::Stopped)
        .await
        .unwrap();
    let marker = local.volume_path("data").join("keep.txt");
    std::fs::write(&marker, b"retained data").unwrap();
    (home, local, id, volume)
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[tokio::test]
async fn start_waits_for_named_volume_removal_before_claiming_start() {
    let (_home, local, id, volume) = stopped_sandbox_with_named_volume().await;
    let marker = local.volume_path("data").join("keep.txt");

    // A remover has checked the stopped row and still owns the name while deleting storage.
    let removal = lock_volume_name(&local, "data").await.unwrap();
    let backend: Arc<dyn Context> = local.clone();
    let mut start = Box::pin(local.start_sandbox(backend, "app", Some(id), SpawnMode::Detached));
    let outcome = tokio::time::timeout(Duration::from_millis(100), start.as_mut()).await;
    assert!(
        outcome.is_err(),
        "start passed an in-progress volume removal: {:?}",
        outcome.map(|result| result.err())
    );
    assert_eq!(std::fs::read(&marker).unwrap(), b"retained data");

    local
        .remove_volume_storage(
            volume.local_state().unwrap().db_id,
            local.volume_path("data"),
            removal.clone(),
            None,
        )
        .await
        .unwrap();
    unlock(&removal).unwrap();
    let error = tokio::time::timeout(Duration::from_secs(5), start)
        .await
        .unwrap()
        .err()
        .expect("start adopted a removed named volume");
    assert!(matches!(error, MicrosandboxError::VolumeNotFound(name) if name == "data"));
    let record = local.sandbox_ops().get(local.clone(), "app").await.unwrap();
    assert_eq!(record.status_snapshot(), SandboxStatus::Stopped);
    assert!(!marker.exists());
}

#[tokio::test]
async fn starting_claim_rejects_volume_removal_without_holding_the_name_lock() {
    let (_home, local, id, _volume) = stopped_sandbox_with_named_volume().await;
    std::fs::create_dir_all(local.sandboxes_dir().join("app")).unwrap();
    let pools = local.db().await.unwrap();
    let model = load_sandbox_record(pools.read(), "app").await.unwrap();
    let config = SandboxConfig::from_stored(&model.config, None).unwrap();
    assert!(
        local
            .claim_sandbox_start(pools.write(), &model, &config, None)
            .await
            .unwrap()
    );

    // Boot has not completed. Removal must reach the active-reference check now.
    let error = tokio::time::timeout(
        Duration::from_secs(5),
        crate::volume::remove_local(local.clone(), "data"),
    )
    .await
    .expect("volume removal waited for boot")
    .unwrap_err();
    assert!(matches!(error, MicrosandboxError::InvalidConfig(message)
        if message.contains("attached to active sandbox")));
    let marker = local.volume_path("data").join("keep.txt");
    assert_eq!(std::fs::read(&marker).unwrap(), b"retained data");

    // A failed launch releases the claim, so the same removal can finish.
    LocalContext::update_sandbox_status(pools.write(), id, SandboxStatus::Stopped)
        .await
        .unwrap();
    crate::volume::remove_local(local.clone(), "data")
        .await
        .unwrap();
    assert!(!marker.exists());
}

#[tokio::test]
async fn start_reuses_named_volume_locks_reserved_by_modify() {
    let (_home, local, id, _volume) = stopped_sandbox_with_named_volume().await;
    let backend: Arc<dyn Context> = local.clone();
    let record = local
        .sandbox_ops()
        .get(backend.clone(), "app")
        .await
        .unwrap();
    let locks = [lock_volume_name(&local, "data").await.unwrap()];

    // Missing sandbox state stops before launching a VM, after mount admission.
    let error = tokio::time::timeout(
        Duration::from_secs(5),
        local.start_sandbox_with_options(
            backend.clone(),
            "app",
            Some(id),
            SpawnMode::Detached,
            SandboxStartOptions {
                expected_config: Some(record.config_json()),
                named_volume_locks: Some(&locks),
                ..Default::default()
            },
        ),
    )
    .await
    .expect("modify restart tried to reacquire its own named-volume lock")
    .err()
    .expect("start accepted missing sandbox state");
    assert!(
        error.to_string().contains("sandbox state missing"),
        "{error}"
    );
    assert!(
        tokio::time::timeout(
            Duration::from_millis(100),
            crate::volume::remove_local(backend, "data"),
        )
        .await
        .is_err(),
        "start released the caller's volume lock"
    );
    assert_eq!(
        std::fs::read(local.volume_path("data").join("keep.txt")).unwrap(),
        b"retained data"
    );
    unlock(&locks[0]).unwrap();
}
