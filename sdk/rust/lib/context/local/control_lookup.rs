//! Read-only lookup for a live control target, without unrelated snapshot reconciliation.

use std::path::Path;

use microsandbox_runtime::ipc::lifecycle_lock_path;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};

use super::LocalContext;
use crate::db::entity::sandbox as sandbox_entity;
use crate::sandbox::SandboxStatus;
use crate::sandbox::identity::SandboxRunIdentity;
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl LocalContext {
    /// Select the exact live run while the caller owns the name's transition guard.
    pub(crate) async fn control_run_identity(
        &self,
        name: &str,
        expected_id: i32,
    ) -> MicrosandboxResult<SandboxRunIdentity> {
        if let Some((model, run)) = self.try_control_target(name).await? {
            if model.id != expected_id {
                return Err(MicrosandboxError::SandboxReplaced {
                    name: name.into(),
                    expected: format!("local:{expected_id}"),
                    actual: format!("local:{}", model.id),
                });
            }
            return Ok(run);
        }
        let (model, _) = self.sandbox_handle_state(name, Some(expected_id)).await?;
        let run = Self::load_active_run(self.db().await?.read(), model.id).await?;
        let lifecycle = lifecycle_lock_path(&self.config().run_dir(), name);
        let (run_id, pid) = run
            .and_then(|run| Some((run.id, visible_run_pid(&lifecycle, run.id, run.pid?))))
            .filter(|(_, pid)| Self::pid_is_alive(*pid))
            .ok_or_else(|| {
                MicrosandboxError::SandboxNotRunning(format!(
                    "sandbox {name:?} has no live runtime"
                ))
            })?;
        Ok(SandboxRunIdentity {
            sandbox_id: model.id,
            run_id,
            pid,
        })
    }

    /// A runtime restart must not redirect a control request selected for its predecessor.
    pub(crate) async fn validate_control_run(
        &self,
        name: &str,
        expected: SandboxRunIdentity,
    ) -> MicrosandboxResult<()> {
        let current = self.control_run_identity(name, expected.sandbox_id).await?;
        if current != expected {
            return Err(MicrosandboxError::Runtime(format!(
                "sandbox {name:?} changed runtime during control operation"
            )));
        }
        Ok(())
    }

    /// Return a healthy live target from a current catalog. `None` requests the existing
    /// migration/stale-runtime path; errors must never become an unvalidated fast path.
    pub(crate) async fn try_control_handle_state(
        &self,
        name: &str,
    ) -> MicrosandboxResult<Option<(sandbox_entity::Model, Option<i32>)>> {
        Ok(self
            .try_control_target(name)
            .await?
            .map(|(model, run)| (model, Some(run.pid))))
    }

    /// Keep authoritative control selection on the same read-only path as CLI lookup.
    async fn try_control_target(
        &self,
        name: &str,
    ) -> MicrosandboxResult<Option<(sandbox_entity::Model, SandboxRunIdentity)>> {
        let Some(catalog) = self.read_current_catalog().await? else {
            return Ok(None);
        };
        let read = &catalog.read;
        let model = sandbox_entity::Entity::find()
            .filter(sandbox_entity::Column::Name.eq(name))
            .one(read)
            .await?
            .ok_or_else(|| MicrosandboxError::SandboxNotFound(name.into()))?;
        if !matches!(
            model.status,
            SandboxStatus::Running | SandboxStatus::Draining
        ) {
            return Ok(None);
        }
        let run = Self::load_active_run(read, model.id).await?;
        let lifecycle = lifecycle_lock_path(&self.config().run_dir(), name);
        let pid = run.as_ref().and_then(|run| {
            let pid = visible_run_pid(&lifecycle, run.id, run.pid?);
            Self::pid_is_alive(pid).then_some(pid)
        });
        // Do not clean up sockets from this read-only observation. The slow path rechecks
        // the exact row/run under lifecycle ownership before touching stale artifacts.
        if let (Some(run), Some(pid)) = (run, pid) {
            let identity = SandboxRunIdentity {
                sandbox_id: model.id,
                run_id: run.id,
                pid,
            };
            Ok(Some((model, identity)))
        } else {
            Ok(None)
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// The PID under which the caller sees a run's runtime.
///
/// A runtime started inside a PID namespace records its PID in that namespace. On Linux the
/// kernel reports the holder of the run-owner lock in the caller's namespace, and that holder
/// is accepted only if its PID in its own namespace is the recorded one. Otherwise the
/// recorded PID stands, and the callers' ownership checks still apply to it.
pub(crate) fn visible_run_pid(lifecycle: &Path, run_id: i32, recorded: i32) -> i32 {
    #[cfg(target_os = "linux")]
    if let Ok(Some(owner)) = microsandbox_runtime::ipc::run_owner_pid(lifecycle, run_id)
        && owner != recorded
        && std::fs::read_to_string(format!("/proc/{owner}/status"))
            .is_ok_and(|status| namespaced_pid(&status) == Some(recorded))
    {
        return owner;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (lifecycle, run_id);
    recorded
}

/// The PID of a process inside its own PID namespace, from its `/proc/<pid>/status`.
/// `None` for a process in the caller's namespace.
#[cfg(target_os = "linux")]
fn namespaced_pid(status: &str) -> Option<i32> {
    let mut pids = status
        .lines()
        .find_map(|line| line.strip_prefix("NSpid:"))?
        .split_whitespace();
    // The first field is the caller's view; the last is the innermost namespace's.
    pids.next()?;
    pids.next_back()?.parse().ok()
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    #[test]
    fn namespaced_pid_reads_only_the_innermost_of_nested_namespaces() {
        use super::namespaced_pid;

        assert_eq!(
            namespaced_pid("Name:\tmsb\nNSpid:\t1478691\t23\n"),
            Some(23)
        );
        assert_eq!(namespaced_pid("NSpid:\t900\t40\t7\n"), Some(7));
        assert_eq!(namespaced_pid("NSpid:\t900\n"), None);
        assert_eq!(namespaced_pid("Name:\tmsb\n"), None);
    }

    use microsandbox_migration::schema_metadata;
    use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};

    use crate::{context::local::creation::CreationStorage, sandbox::identity::BranchSource};

    use super::*;

    async fn fixture() -> (tempfile::TempDir, LocalContext) {
        let home = tempfile::tempdir().unwrap();
        let backend = crate::test_support::local_backend(crate::config::GlobalConfig {
            home: Some(home.path().to_path_buf()),
            ..Default::default()
        });
        let pools = backend.db().await.unwrap();
        pools.write().execute_unprepared(
            "INSERT INTO sandbox (id, name, config, status, ephemeral) VALUES (1, 'source', '{}', 'Running', 0)",
        ).await.unwrap();
        pools
            .write()
            .execute_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "INSERT INTO run (sandbox_id, pid, status) VALUES (1, ?, 'Running')",
                [i64::from(std::process::id()).into()],
            ))
            .await
            .unwrap();
        (home, backend)
    }

    #[tokio::test]
    async fn healthy_lookup_does_not_initialize_writer_or_reconcile_snapshots() {
        let (home, _) = fixture().await;
        // A non-directory snapshot path would fail normal reconciliation. The live
        // control path has no reason to inspect it or mutate the target's catalog.
        let snapshots = home.path().join("snapshots");
        if snapshots.exists() {
            std::fs::remove_dir(&snapshots).unwrap();
        }
        std::fs::write(&snapshots, b"unrelated snapshot inventory").unwrap();
        let backend = crate::test_support::local_backend(crate::config::GlobalConfig {
            home: Some(home.path().to_path_buf()),
            ..Default::default()
        });
        let (model, pid) = backend
            .try_control_handle_state("source")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(model.id, 1);
        assert_eq!(pid, Some(std::process::id() as i32));
        assert!(backend.inner.db.get().is_none());
        let run = backend
            .control_run_identity("source", model.id)
            .await
            .unwrap();
        backend.validate_control_run("source", run).await.unwrap();
        assert!(
            backend.inner.db.get().is_none(),
            "control run validation must stay read-only"
        );
        assert_eq!(
            std::fs::read(snapshots).unwrap(),
            b"unrelated snapshot inventory"
        );
    }

    #[tokio::test]
    async fn branch_refuses_a_restarted_source_before_writing_handoff_state() {
        let (home, backend) = fixture().await;
        // Keep this fixture eligible for storage operations so the test reaches run identity validation.
        let runtime = backend.sandboxes_dir().join("source/runtime");
        std::fs::create_dir_all(&runtime).unwrap();
        microsandbox_runtime::checkpoint::layout::initialize_new(&runtime).unwrap();
        let selected = backend.control_run_identity("source", 1).await.unwrap();
        let writer = backend.db().await.unwrap().write();
        writer
            .execute_unprepared("UPDATE run SET status = 'Terminated' WHERE sandbox_id = 1")
            .await
            .unwrap();
        writer
            .execute_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "INSERT INTO run (sandbox_id, pid, status) VALUES (1, ?, 'Running')",
                [i64::from(std::process::id()).into()],
            ))
            .await
            .unwrap();
        assert_ne!(
            selected.run_id,
            backend
                .control_run_identity("source", 1)
                .await
                .unwrap()
                .run_id
        );
        let mut child = crate::sandbox::SandboxConfig::default();
        child.spec.name = "child".into();
        let child_dir = home.path().join("child");
        std::fs::create_dir(&child_dir).unwrap();
        let result = crate::sandbox::branch::capture_child(
            &backend,
            &mut child,
            &BranchSource {
                guest_flush: None,
                batch: None,
                record_integrity: false,
                name: "source".into(),
                run: selected,
            },
            &CreationStorage::for_test(&child_dir),
            2,
        )
        .await;
        assert!(result.unwrap_err().to_string().contains("changed runtime"));
        assert_eq!(std::fs::read_dir(child_dir).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn absent_catalog_and_terminal_target_request_slow_path() {
        let home = tempfile::tempdir().unwrap();
        let empty = crate::test_support::local_backend(crate::config::GlobalConfig {
            home: Some(home.path().to_path_buf()),
            ..Default::default()
        });
        assert!(
            empty
                .try_control_handle_state("source")
                .await
                .unwrap()
                .is_none()
        );
        assert!(!home.path().join("db").exists());
        let (_home, backend) = fixture().await;
        backend
            .db()
            .await
            .unwrap()
            .write()
            .execute_unprepared("UPDATE sandbox SET status = 'Stopped' WHERE id = 1")
            .await
            .unwrap();
        assert!(
            backend
                .try_control_handle_state("source")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn schema_and_install_gates_are_not_bypassed() {
        let (home, backend) = fixture().await;
        let writer = backend.db().await.unwrap().write();
        writer.execute_unprepared(
            "INSERT INTO seaql_migrations (version, applied_at) VALUES ('future_unknown_migration', 0)",
        ).await.unwrap();
        assert!(
            backend
                .try_control_handle_state("source")
                .await
                .unwrap_err()
                .to_string()
                .contains("newer or unrecognized database schema")
        );
        writer
            .execute_unprepared(
                "DELETE FROM seaql_migrations WHERE version = 'future_unknown_migration'",
            )
            .await
            .unwrap();
        writer.execute_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
                "INSERT OR REPLACE INTO maintenance_lease (name, holder_pid, lease_expires_at) VALUES ('install_exclusive', ?, ?)",
            [(std::process::id() as i32).into(), (chrono::Utc::now().naive_utc() + chrono::Duration::minutes(10)).into()],
        )).await.unwrap();
        assert!(
            backend
                .try_control_handle_state("source")
                .await
                .unwrap_err()
                .to_string()
                .contains("install operation in progress")
        );
        writer
            .execute_unprepared("DELETE FROM maintenance_lease WHERE name = 'install_exclusive'")
            .await
            .unwrap();
        let journal_dir = home.path().join("db/self-downgrade/test-operation");
        std::fs::create_dir_all(&journal_dir).unwrap();
        std::fs::write(
            journal_dir.join("journal.json"),
            br#"{"phase":"preparing"}"#,
        )
        .unwrap();
        assert!(
            backend
                .try_control_handle_state("source")
                .await
                .unwrap_err()
                .to_string()
                .contains("self_downgrade_recovery_required")
        );
    }

    #[tokio::test]
    async fn older_schema_and_missing_active_run_fall_back_without_cleanup() {
        let (home, backend) = fixture().await;
        let writer = backend.db().await.unwrap().write();
        writer
            .execute_unprepared("DELETE FROM run WHERE sandbox_id = 1")
            .await
            .unwrap();
        let runtime = home.path().join("sandboxes/source/runtime");
        std::fs::create_dir_all(&runtime).unwrap();
        let hint = runtime.join("runtime-boot-id");
        std::fs::write(&hint, b"do-not-clean-during-observation").unwrap();
        assert!(
            backend
                .try_control_handle_state("source")
                .await
                .unwrap()
                .is_none()
        );
        assert!(hint.exists());
        let last = schema_metadata::migration_ids().last().unwrap();
        writer
            .execute_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "DELETE FROM seaql_migrations WHERE version = ?",
                [last.into()],
            ))
            .await
            .unwrap();
        assert!(
            backend
                .try_control_handle_state("source")
                .await
                .unwrap()
                .is_none()
        );
        assert!(hint.exists());
    }
}
