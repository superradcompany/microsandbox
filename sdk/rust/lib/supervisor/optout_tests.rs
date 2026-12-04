//! Disabled clients must neither contact the supervisor nor take over its catalog rows.

use super::*;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn disabled_backend() -> (tempfile::TempDir, Arc<LocalBackend>) {
    let directory = tempfile::tempdir().unwrap();
    // Production catalog admission rejects replaceable ancestors, even for test homes.
    #[cfg(unix)]
    std::fs::set_permissions(
        directory.path(),
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
    )
    .unwrap();
    let config = directory.path().join("config.json");
    std::fs::write(&config, r#"{"supervisor":{"enabled":false}}"#).unwrap();
    let backend = Arc::new(
        LocalBackend::builder()
            .home(directory.path().join("home"))
            .config_path(config)
            .build()
            .unwrap(),
    );
    assert!(!backend.config().supervisor.enabled);
    (directory, backend)
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[test]
fn optout_is_captured_until_a_new_backend_is_constructed() {
    let (directory, backend) = disabled_backend();
    let config = directory.path().join("config.json");
    std::fs::write(&config, r#"{"supervisor":{"enabled":true}}"#).unwrap();
    assert!(!backend.config().supervisor.enabled);
    let fresh = LocalBackend::builder()
        .home(directory.path().join("home"))
        .config_path(config)
        .build()
        .unwrap();
    assert!(fresh.config().supervisor.enabled);
    assert!(!backend.config().home().exists());
}

#[tokio::test]
async fn disabled_resolution_and_explicit_creation_never_initialize_or_spawn() {
    let (_directory, backend) = disabled_backend();
    for policy in [
        SupervisorStartPolicy::Autostart,
        SupervisorStartPolicy::RequireRunning,
    ] {
        // This is the common entry point for initial connection, reconnect, and replay.
        assert!(matches!(
            resolve(&backend, policy).await,
            Err(MicrosandboxError::SupervisorDisabled)
        ));
    }
    {
        let result = backend
            .sandboxes()
            .builder("disabled")
            .mode(|m| m.supervised())
            .create()
            .await;
        assert!(matches!(result, Err(MicrosandboxError::SupervisorDisabled)));
        let result = backend
            .sandboxes()
            .builder("disabled")
            .mode(|m| m.supervised())
            .connect_or_create()
            .await;
        assert!(matches!(result, Err(MicrosandboxError::SupervisorDisabled)));
        let result = backend
            .sandboxes()
            .restore("missing-snapshot")
            .name("disabled")
            .mode(|m| m.supervised())
            .restore()
            .await;
        assert!(matches!(result, Err(MicrosandboxError::SupervisorDisabled)));
    }
    assert!(
        !backend.config().home().exists(),
        "no catalog, socket or supervisor log may be created"
    );
}

#[tokio::test]
async fn disabled_mode_preserves_supervised_ownership_and_rejects_lifecycle() {
    let (_directory, backend) = disabled_backend();
    let pools = backend.db().await.unwrap();
    pools.write().execute_unprepared("INSERT INTO sandbox_local_control (sandbox_lineage_id, sandbox_name, preferred_control_mode, desired_lifecycle, observed_lifecycle, isolation_profile) VALUES (X'01010101010101010101010101010101', 'owned', 'supervised', 'stopped', 'stopped', 'none')").await.unwrap();
    let locator = supervised_locator(&backend, "owned", None).await.unwrap();
    assert!(locator.is_some(), "disabled does not mean direct-owned");
    let owner: Arc<dyn Backend> = backend.clone();
    for result in [
        backend.sandbox_ops().kill(owner.clone(), "owned").await,
        backend.sandbox_ops().stop(owner.clone(), "owned").await,
        backend.sandbox_ops().remove(owner.clone(), "owned").await,
    ] {
        assert!(matches!(result, Err(MicrosandboxError::SupervisorDisabled)));
    }
    assert_eq!(
        supervised_locator(&backend, "owned", None).await.unwrap(),
        locator
    );
    let row = pools
        .read()
        .query_one_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            "SELECT COUNT(*) AS value FROM supervisor_operation",
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.try_get::<i64>("", "value").unwrap(), 0);
    assert!(!backend.config().home().join("run/supervisor.log").exists());
}
