//! Host-only run evidence outside the subtree granted to an executing sandbox.
//!
//! Moving evidence is a host lifecycle operation, never an implicit side effect of recovery.
//! Readers accept either complete location but refuse ambiguous duplicate namespaces.

use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

use microsandbox_db::DbWriteConnection;
use sea_orm::{ConnectionTrait, DbBackend, Statement};

use crate::checkpoint::layout;
use crate::{RuntimeError, RuntimeResult};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

struct Locations {
    sandbox: PathBuf,
    anchor: PathBuf,
    legacy: PathBuf,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Prepare host-only evidence before a new Linux supervised launch.
///
/// The caller must hold this sandbox's transition and lifecycle guards and independently
/// prove that its previous runtime has exited. The function does not acquire those guards,
/// stop a runtime, retire receipts, or authorize cleanup. Never call it from live recovery.
/// Complete boot directories move individually via no-replace rename; no files are merged or
/// copied. An interrupted sequence leaves exactly one authoritative location per boot. Retry
/// resumes the remaining moves. Launch must not proceed until the old root is entirely absent.
#[cfg(target_os = "linux")]
pub fn prepare_supervised_storage(runtime: &Path, new_boot: &[u8; 16]) -> io::Result<()> {
    validate_boot(new_boot)?;
    layout::require_ready(runtime).map_err(io::Error::other)?;
    let paths = locations(runtime)?;
    private_directory(&paths.anchor)?;
    // Durably publish the private anchor before publishing the moved evidence beneath it.
    File::open(paths.anchor.parent().expect("sandbox storage parent"))?.sync_all()?;
    if directory_exists(&paths.legacy)? {
        validate_host_directory(&paths.legacy, false)?;
        for entry in fs::read_dir(&paths.legacy)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name
                .to_str()
                .ok_or_else(|| io::Error::other("invalid supervised boot directory"))?;
            decode_boot(name)?;
            validate_host_directory(&entry.path(), false)?;
            let destination = paths.anchor.join(name);
            if directory_exists(&destination)? {
                return Err(ambiguous());
            }
            rename_no_replace(&entry.path(), &destination)?;
            File::open(&paths.anchor)?.sync_all()?;
            File::open(&paths.legacy)?.sync_all()?;
        }
        // Unknown entries and concurrent changes are errors, never recursive deletion.
        fs::remove_dir(&paths.legacy)?;
    }
    private_directory(&paths.anchor.join(hex::encode(new_boot)))?;
    // Sync both publication parents, including retry after interrupted directory removal.
    File::open(&paths.anchor)?.sync_all()?;
    File::open(&paths.sandbox)?.sync_all()?;
    Ok(())
}

/// Resolve one complete host-evidence namespace without migration or merging. Legacy
/// creation remains available for old prepared callers; a new jailed launcher must explicitly
/// call `prepare_supervised_storage` under lifecycle exclusion before requesting its files.
pub(crate) fn evidence_directory(
    runtime: &Path,
    boot: &[u8; 16],
    create: bool,
) -> io::Result<PathBuf> {
    validate_boot(boot)?;
    layout::require_ready(runtime).map_err(io::Error::other)?;
    let paths = locations(runtime)?;
    let name = hex::encode(boot);
    let legacy_root = directory_exists(&paths.legacy)?;
    let legacy_path = paths.legacy.join(&name);
    let legacy = legacy_root && directory_exists(&legacy_path)?;
    let anchor = directory_exists(&paths.anchor)?;
    let detached_path = paths.anchor.join(&name);
    let detached = if anchor {
        validate_host_directory(&paths.anchor, true)?;
        directory_exists(&detached_path)?
    } else {
        false
    };
    if legacy && detached {
        return Err(ambiguous());
    }
    if detached {
        validate_host_directory(&detached_path, false)?;
        return Ok(detached_path);
    }
    // This preserves already-running prepared boots and their existing tests. Merely reading
    // a legacy boot must never rename files underneath its still-active host collector.
    layout::real_directory(&paths.legacy, create).map_err(io::Error::other)?;
    layout::real_directory(&legacy_path, create).map_err(io::Error::other)?;
    Ok(legacy_path)
}

/// Retain exact terminal boot provenance before a sandbox/run deletion cascade.
///
/// The caller owns transition and lifecycle exclusion and rechecks the exact sandbox ID.
/// Only detached evidence participates; legacy/direct cleanup remains unchanged. Files and
/// outstanding operation receipts are retained, not deleted by this function. A later
/// exact-boot cleanup must wait for all durable obligations and final log collection.
pub async fn preserve_detached_history_before_removal(
    db: &DbWriteConnection,
    sandbox: &Path,
    sandbox_id: i32,
    sandbox_name: &str,
) -> RuntimeResult<()> {
    // Do not inspect or modify detached storage while performing ordinary direct cleanup.
    if db.query_one_raw(Statement::from_sql_and_values(
        DbBackend::Sqlite,
        "SELECT 1 AS present FROM sandbox_local_control c JOIN sandbox s ON s.id = c.sandbox_id WHERE s.id = ? AND s.name = ? AND c.preferred_control_mode = 'supervised'",
        vec![sandbox_id.into(), sandbox_name.into()],
    )).await?.is_none() {
        return Ok(());
    }
    let paths = locations(&sandbox.join("runtime"))?;
    if !directory_exists(&paths.anchor)? {
        return Ok(());
    }
    validate_host_directory(&paths.anchor, true)?;
    let anchor = paths.anchor;
    let name = sandbox_name.to_owned();
    db.transaction(|transaction| {
        let anchor = anchor.clone();
        let name = name.clone();
        async move {
            let rows = transaction.query_all_raw(Statement::from_sql_and_values(
                DbBackend::Sqlite,
                "SELECT sr.id, sr.run_id, sr.runtime_boot_id, sr.sandbox_lineage_id, sr.process_identity, sr.terminal_at, sr.jail_plan_digest FROM supervisor_run sr JOIN sandbox_local_control c ON c.sandbox_lineage_id = sr.sandbox_lineage_id JOIN sandbox s ON s.id = c.sandbox_id WHERE s.id = ? AND s.name = ? AND c.preferred_control_mode = 'supervised' AND sr.control_mode = 'supervised'",
                vec![sandbox_id.into(), name.clone().into()],
            )).await?;
            for row in rows {
                let boot: [u8; 16] = row.try_get::<Vec<u8>>("", "runtime_boot_id")?.try_into()
                    .map_err(|_| RuntimeError::Custom("invalid detached history boot".into()))?;
                let directory = anchor.join(hex::encode(boot));
                if !directory_exists(&directory)? {
                    continue;
                }
                validate_host_directory(&directory, false)?;
                let lineage: [u8; 16] = row.try_get::<Vec<u8>>("", "sandbox_lineage_id")?.try_into()
                    .map_err(|_| RuntimeError::Custom("invalid detached history lineage".into()))?;
                if row.try_get::<Option<String>>("", "terminal_at")?.is_none() {
                    return Err(RuntimeError::Custom("detached history requires terminal runtime and confinement reconciliation".into()));
                }
                let identity: Vec<u8> = row.try_get::<Option<Vec<u8>>>("", "process_identity")?
                    .ok_or_else(|| RuntimeError::Custom("detached history has no host process identity".into()))?;
                let jail_plan_digest: Option<Vec<u8>> = row.try_get("", "jail_plan_digest")?;
                let expected_run = super::supervised_host::verify_terminal_history_owner(&identity, sandbox_id, &name, &lineage, &boot, jail_plan_digest.as_deref())?;
                let run_id: Option<i32> = row.try_get("", "run_id")?;
                if run_id.is_some_and(|run| run != expected_run) {
                    return Err(RuntimeError::Custom("detached history run identity changed".into()));
                }
                if transaction.query_one_raw(Statement::from_sql_and_values(
                    DbBackend::Sqlite,
                    "SELECT 1 AS present FROM supervisor_resource_reservation WHERE run_id = ?",
                    vec![expected_run.into()],
                )).await?.is_some() {
                    return Err(RuntimeError::Custom("detached history retains live resource reservations".into()));
                }
                if run_id.is_some() && transaction.query_one_raw(Statement::from_sql_and_values(
                    DbBackend::Sqlite,
                    "SELECT 1 AS present FROM run WHERE id = ? AND sandbox_id = ? AND status = 'Terminated'",
                    vec![expected_run.into(), sandbox_id.into()],
                )).await?.is_none() {
                    return Err(RuntimeError::Custom("detached history run is not terminal".into()));
                }
                // NULL avoids ON DELETE CASCADE while preserving the exact old run identity
                // inside the validated host record. Retrying a failed filesystem delete is safe.
                let updated = transaction.execute_raw(Statement::from_sql_and_values(
                    DbBackend::Sqlite,
                    "UPDATE supervisor_run SET run_id = NULL WHERE id = ? AND run_id IS ? AND sandbox_lineage_id = ? AND runtime_boot_id = ? AND process_identity = ? AND terminal_at IS NOT NULL",
                    vec![row.try_get::<i64>("", "id")?.into(), run_id.into(), lineage.to_vec().into(), boot.to_vec().into(), identity.into()],
                )).await?;
                if updated.rows_affected() != 1 {
                    return Err(RuntimeError::Custom("detached history changed during catalog removal".into()));
                }
            }
            Ok((transaction, ()))
        }
    }).await
}

fn locations(runtime: &Path) -> io::Result<Locations> {
    let sandbox = layout::host_root(runtime).map_err(io::Error::other)?;
    let parent = sandbox
        .parent()
        .ok_or_else(|| io::Error::other("sandbox has no host storage parent"))?;
    let anchor = parent.join(".supervised-runs");
    Ok(Locations {
        sandbox: sandbox.into(),
        anchor,
        legacy: sandbox.join("supervised-runs"),
    })
}

fn validate_boot(boot: &[u8; 16]) -> io::Result<()> {
    if *boot == [0; 16] {
        return Err(io::Error::other("invalid supervised boot identity"));
    }
    Ok(())
}

fn decode_boot(name: &str) -> io::Result<[u8; 16]> {
    if name.len() != 32
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(io::Error::other("invalid supervised boot directory"));
    }
    let mut boot = [0; 16];
    hex::decode_to_slice(name, &mut boot).map_err(io::Error::other)?;
    validate_boot(&boot)?;
    Ok(boot)
}

#[cfg(target_os = "linux")]
fn rename_no_replace(source: &Path, target: &Path) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let source = CString::new(source.as_os_str().as_bytes()).map_err(io::Error::other)?;
    let target = CString::new(target.as_os_str().as_bytes()).map_err(io::Error::other)?;
    if unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            source.as_ptr(),
            libc::AT_FDCWD,
            target.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn directory_exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => Ok(true),
        Ok(_) => Err(io::Error::other(
            "supervised evidence path is not a real directory",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn private_directory(path: &Path) -> io::Result<()> {
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    validate_host_directory(path, true)
}

fn validate_host_directory(path: &Path, private: bool) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    // A moved legacy directory may be 0755, but its new private ancestor excludes other
    // users. Existing permissions are not silently repaired or broadened during admission.
    let forbidden = if private { 0o077 } else { 0o022 };
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & forbidden != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "supervised evidence directory is not protected by its host owner",
        ));
    }
    Ok(())
}

fn ambiguous() -> io::Error {
    io::Error::other("supervised evidence exists in both host locations; refusing to merge")
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::time::Duration;

    use microsandbox_migration::{Migrator, MigratorTrait};

    use super::*;

    fn fixture() -> (tempfile::TempDir, PathBuf) {
        let parent = tempfile::tempdir().unwrap();
        let runtime = parent.path().join("sandbox/runtime");
        layout::initialize_new(&runtime).unwrap();
        (parent, runtime)
    }

    fn legacy_fixture(runtime: &Path, boot: &[u8; 16]) -> PathBuf {
        let directory = evidence_directory(runtime, boot, true).unwrap();
        // Explicit protected fixture permissions, independent of the test runner's umask.
        for path in [directory.as_path(), directory.parent().unwrap()] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        directory
    }

    async fn catalog_fixture() -> (tempfile::TempDir, PathBuf, DbWriteConnection) {
        let (parent, runtime) = fixture();
        prepare_supervised_storage(&runtime, &[2; 16]).unwrap();
        let db = DbWriteConnection::open(
            &parent.path().join("catalog.db"),
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        Migrator::up(db.inner(), None).await.unwrap();
        db.execute_unprepared("INSERT INTO sandbox(id,name,config,status) VALUES (1,'sandbox','{}','Stopped'); UPDATE sandbox_local_control SET preferred_control_mode='supervised', sandbox_lineage_id=X'01010101010101010101010101010101' WHERE sandbox_id=1; INSERT INTO run(id,sandbox_id,status) VALUES (1,1,'Terminated');").await.unwrap();
        let process = serde_json::json!({"pid":1,"host_boot":"00000000-0000-0000-0000-000000000001","start_ticks":1});
        let record = serde_json::json!({
            "run_id":1,"sandbox_id":1,"sandbox_name":"sandbox","lineage":vec![1_u8;16],"boot":vec![2_u8;16],
            "launcher":process,"process":process,"run_dir":parent.path().join("run"),
            "runtime_dir":runtime,"agent_endpoint":parent.path().join("agent.sock"),"endpoints":null,
            "metrics":null,"metrics_generation":null,"writeback_maximum":null,"coordinated_writeback":false
        });
        let mut identity = b"MSBHOST1".to_vec();
        identity.extend(serde_json::to_vec(&record).unwrap());
        db.execute_raw(Statement::from_sql_and_values(DbBackend::Sqlite,
            "INSERT INTO supervisor_run(id,run_id,sandbox_lineage_id,control_mode,runtime_boot_id,observed_lifecycle,process_identity,agent_endpoint,terminal_at) VALUES (1,1,?,'supervised',?,'stopped',?,'agent',CURRENT_TIMESTAMP)",
            vec![vec![1_u8;16].into(),vec![2_u8;16].into(),identity.into()],
        )).await.unwrap();
        (parent, runtime, db)
    }

    async fn selected_run(db: &DbWriteConnection) -> Option<i32> {
        db.query_one_raw(Statement::from_string(
            DbBackend::Sqlite,
            "SELECT run_id FROM supervisor_run WHERE id=1",
        ))
        .await
        .unwrap()
        .unwrap()
        .try_get("", "run_id")
        .unwrap()
    }

    #[tokio::test]
    async fn terminal_history_survives_catalog_cascade_and_repeated_preservation() {
        let (_parent, runtime, db) = catalog_fixture().await;
        let sandbox = runtime.parent().unwrap();
        preserve_detached_history_before_removal(&db, sandbox, 1, "sandbox")
            .await
            .unwrap();
        assert_eq!(selected_run(&db).await, None);
        preserve_detached_history_before_removal(&db, sandbox, 1, "sandbox")
            .await
            .unwrap();
        db.execute_unprepared("DELETE FROM sandbox WHERE id=1;")
            .await
            .unwrap();
        assert_eq!(selected_run(&db).await, None);
        assert!(
            evidence_directory(&runtime, &[2; 16], false)
                .unwrap()
                .exists()
        );
        // A replacement's lineage is not the retained old history's authority.
        db.execute_unprepared("DELETE FROM sandbox_local_control WHERE sandbox_id IS NULL; INSERT INTO sandbox(id,name,config,status) VALUES(2,'sandbox','{}','Stopped');").await.unwrap();
        preserve_detached_history_before_removal(&db, sandbox, 2, "sandbox")
            .await
            .unwrap();
        assert_eq!(selected_run(&db).await, None);
        assert!(
            evidence_directory(&runtime, &[2; 16], false)
                .unwrap()
                .exists()
        );
    }

    #[tokio::test]
    async fn live_or_unreconciled_history_cannot_be_detached_from_catalog() {
        for mutation in [
            "UPDATE supervisor_run SET terminal_at=NULL WHERE id=1",
            "UPDATE supervisor_run SET jail_plan_digest=X'01' WHERE id=1",
            "UPDATE run SET status='Running' WHERE id=1",
            "UPDATE supervisor_run SET process_identity=X'00' WHERE id=1",
        ] {
            let (_parent, runtime, db) = catalog_fixture().await;
            db.execute_unprepared(mutation).await.unwrap();
            assert!(
                preserve_detached_history_before_removal(
                    &db,
                    runtime.parent().unwrap(),
                    1,
                    "sandbox"
                )
                .await
                .is_err()
            );
            assert_eq!(selected_run(&db).await, Some(1));
        }
    }

    #[tokio::test]
    async fn direct_cleanup_and_wrong_current_identity_do_not_detach_history() {
        let (_parent, runtime, db) = catalog_fixture().await;
        preserve_detached_history_before_removal(&db, runtime.parent().unwrap(), 2, "sandbox")
            .await
            .unwrap();
        assert_eq!(selected_run(&db).await, Some(1));
        db.execute_unprepared(
            "UPDATE sandbox_local_control SET preferred_control_mode='direct' WHERE sandbox_id=1",
        )
        .await
        .unwrap();
        preserve_detached_history_before_removal(&db, runtime.parent().unwrap(), 1, "sandbox")
            .await
            .unwrap();
        assert_eq!(selected_run(&db).await, Some(1));
    }

    #[test]
    fn legacy_lookup_does_not_relocate_running_evidence() {
        let (_parent, runtime) = fixture();
        let paths = locations(&runtime).unwrap();
        let root = evidence_directory(&runtime, &[1; 16], true).unwrap();
        assert_eq!(root, paths.legacy.join(hex::encode([1; 16])));
        fs::write(root.join("receipt"), b"retained").unwrap();
        assert_eq!(evidence_directory(&runtime, &[1; 16], false).unwrap(), root);
        assert!(!paths.anchor.exists());
    }

    #[test]
    fn preparation_moves_complete_history_without_changing_inodes() {
        let (_parent, runtime) = fixture();
        let legacy = legacy_fixture(&runtime, &[1; 16]);
        fs::write(legacy.join("receipt"), b"retained").unwrap();
        let identity = fs::metadata(legacy.join("receipt")).unwrap().ino();
        prepare_supervised_storage(&runtime, &[2; 16]).unwrap();
        let paths = locations(&runtime).unwrap();
        let detached = paths.anchor.join(hex::encode([1; 16]));
        assert!(!paths.legacy.exists());
        assert_eq!(
            evidence_directory(&runtime, &[1; 16], false).unwrap(),
            detached
        );
        assert_eq!(fs::read(detached.join("receipt")).unwrap(), b"retained");
        assert_eq!(
            fs::metadata(detached.join("receipt")).unwrap().ino(),
            identity
        );
        assert!(!detached.starts_with(&paths.sandbox));
        prepare_supervised_storage(&runtime, &[2; 16]).unwrap();
    }

    #[test]
    fn interrupted_before_or_after_atomic_move_keeps_one_authoritative_root() {
        let (_parent, runtime) = fixture();
        let paths = locations(&runtime).unwrap();
        let legacy = legacy_fixture(&runtime, &[1; 16]);
        let other_legacy = legacy_fixture(&runtime, &[2; 16]);
        fs::write(legacy.join("receipt"), b"before").unwrap();
        // A crash after private-anchor creation but before rename still selects legacy.
        private_directory(&paths.anchor).unwrap();
        assert_eq!(
            evidence_directory(&runtime, &[1; 16], false).unwrap(),
            legacy
        );
        // A crash after rename but before directory synchronization still selects the whole
        // moved namespace in this filesystem state; retry performs both missing syncs.
        let detached = paths.anchor.join(hex::encode([1; 16]));
        fs::rename(&legacy, &detached).unwrap();
        assert_eq!(
            evidence_directory(&runtime, &[1; 16], false).unwrap(),
            detached
        );
        assert_eq!(
            evidence_directory(&runtime, &[2; 16], false).unwrap(),
            other_legacy
        );
        prepare_supervised_storage(&runtime, &[3; 16]).unwrap();
        assert_eq!(fs::read(detached.join("receipt")).unwrap(), b"before");
        assert!(!paths.legacy.exists());
        assert_eq!(
            evidence_directory(&runtime, &[2; 16], false).unwrap(),
            paths.anchor.join(hex::encode([2; 16]))
        );
    }

    #[test]
    fn dual_roots_and_symlinks_never_select_or_merge_evidence() {
        for symlink_slot in 0..4 {
            let (_parent, runtime) = fixture();
            let paths = locations(&runtime).unwrap();
            let detached = paths.anchor.join(hex::encode([1; 16]));
            let legacy = paths.legacy.join(hex::encode([1; 16]));
            let other = tempfile::tempdir().unwrap();
            match symlink_slot {
                0 => symlink(other.path(), &paths.legacy).unwrap(),
                1 => symlink(other.path(), &paths.anchor).unwrap(),
                2 => {
                    private_directory(&paths.anchor).unwrap();
                    symlink(other.path(), &detached).unwrap();
                }
                _ => {
                    evidence_directory(&runtime, &[1; 16], true).unwrap();
                    private_directory(&paths.anchor).unwrap();
                    private_directory(&detached).unwrap();
                    fs::write(legacy.join("old"), b"old").unwrap();
                    fs::write(detached.join("new"), b"new").unwrap();
                }
            }
            assert!(prepare_supervised_storage(&runtime, &[1; 16]).is_err());
            assert!(evidence_directory(&runtime, &[1; 16], false).is_err());
            assert_eq!(fs::read_dir(other.path()).unwrap().count(), 0);
            if symlink_slot == 3 {
                assert_eq!(fs::read(legacy.join("old")).unwrap(), b"old");
                assert_eq!(fs::read(detached.join("new")).unwrap(), b"new");
            }
        }
    }

    #[test]
    fn fresh_namespace_is_private_and_existing_weak_permissions_are_not_repaired() {
        let (_parent, runtime) = fixture();
        prepare_supervised_storage(&runtime, &[1; 16]).unwrap();
        let paths = locations(&runtime).unwrap();
        let detached = paths.anchor.join(hex::encode([1; 16]));
        assert_eq!(fs::metadata(&paths.anchor).unwrap().mode() & 0o777, 0o700);
        assert_eq!(fs::metadata(&detached).unwrap().mode() & 0o777, 0o700);
        fs::set_permissions(&paths.anchor, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(prepare_supervised_storage(&runtime, &[1; 16]).is_err());
        assert!(evidence_directory(&runtime, &[1; 16], false).is_err());
        assert_eq!(fs::metadata(&paths.anchor).unwrap().mode() & 0o777, 0o755);
    }
}
