//! Record a live effect only in the run and snapshot that produced the request.

use microsandbox_db::DbWriteConnection;
use sea_orm::{ConnectionTrait, DbBackend, Statement};
use tokio::time::Instant;

use super::owner::SESSION_VERIFY_TIMEOUT;
use super::session::ControlSession;
use crate::{MicrosandboxError, MicrosandboxResult, SandboxConfig};

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl ControlSession {
    /// Save a policy's live and desired snapshots together, fenced to the observed run and config.
    pub(crate) async fn persist_network_config(
        &self,
        db: &DbWriteConnection,
        expected_active: Option<&str>,
        expected_saved: &str,
        active: &SandboxConfig,
        saved: &SandboxConfig,
    ) -> MicrosandboxResult<()> {
        if self.entry.invalidated.is_cancelled() {
            return Err(MicrosandboxError::ControlStateChanged);
        }
        self.entry
            .connector
            .verify_session(Instant::now() + SESSION_VERIFY_TIMEOUT)
            .await
            .map_err(|_| MicrosandboxError::ControlStateChanged)?;
        let key = self.entry.key;
        let active = serde_json::to_string(active)?;
        let saved_json = serde_json::to_string(saved)?;
        let caller_overrides = saved.caller_config_overrides_json(&saved_json)?;
        let expected_active = expected_active.map(str::to_owned);
        let expected_saved = expected_saved.to_owned();
        let labels = saved.spec.labels.clone();

        db.transaction(|txn| {
            let active = active.clone();
            let saved_json = saved_json.clone();
            let caller_overrides = caller_overrides.clone();
            let expected_active = expected_active.clone();
            let expected_saved = expected_saved.clone();
            let labels = labels.clone();
            async move {
                let result = txn.execute_raw(Statement::from_sql_and_values(
                    DbBackend::Sqlite,
                    "UPDATE sandbox SET config = ?, active_config = ?, caller_config_overrides = ?, updated_at = ?
                     WHERE id = ? AND status IN ('Running', 'Draining') AND config = ?
                       AND active_config IS ?
                       AND ? = (SELECT id FROM run WHERE sandbox_id = ?
                                AND status = 'Running' ORDER BY id DESC LIMIT 1)
                       AND EXISTS (SELECT 1 FROM run WHERE id = ? AND pid = ? AND status = 'Running')",
                    [
                        saved_json.into(), active.into(), caller_overrides.into(), chrono::Utc::now().naive_utc().into(),
                        key.sandbox_id.into(), expected_saved.into(), expected_active.into(),
                        key.run_id.into(), key.sandbox_id.into(), key.run_id.into(), key.pid.into(),
                    ],
                )).await?;
                if result.rows_affected() != 1 {
                    return Err(MicrosandboxError::ControlStateChanged);
                }

                txn.execute_raw(Statement::from_sql_and_values(
                    DbBackend::Sqlite,
                    "DELETE FROM sandbox_labels WHERE sandbox_id = ?",
                    [key.sandbox_id.into()],
                )).await?;
                for (name, value) in labels {
                    txn.execute_raw(Statement::from_sql_and_values(
                        DbBackend::Sqlite,
                        "INSERT INTO sandbox_labels (sandbox_id, key, value) VALUES (?, ?, ?)",
                        [key.sandbox_id.into(), name.into(), value.into()],
                    )).await?;
                }
                Ok((txn, ()))
            }
        }).await
    }

    pub(crate) async fn persist_active_config(
        &self,
        db: &DbWriteConnection,
        expected: Option<&str>,
        active: &SandboxConfig,
    ) -> MicrosandboxResult<String> {
        let conflict = || MicrosandboxError::ControlStateChanged;
        if self.entry.invalidated.is_cancelled() {
            return Err(conflict());
        }
        self.entry
            .connector
            .verify_session(Instant::now() + SESSION_VERIFY_TIMEOUT)
            .await
            .map_err(|_| conflict())?;
        let key = self.entry.key;
        let json = serde_json::to_string(active)?;
        // Verification alone would leave a restart race before the write. This
        // single statement compares the latest run and the exact snapshot in
        // the same SQLite write. A concurrent modifier is also detected rather
        // than overwriting its accepted changes with our earlier snapshot.
        let result = db
            .execute_raw(Statement::from_sql_and_values(
                DbBackend::Sqlite,
                "UPDATE sandbox SET active_config = ?, updated_at = ?
                 WHERE id = ? AND status IN ('Running', 'Draining')
                   AND active_config IS ?
                   AND ? = (SELECT id FROM run WHERE sandbox_id = ?
                            AND status = 'Running' ORDER BY id DESC LIMIT 1)
                   AND EXISTS (SELECT 1 FROM run WHERE id = ? AND pid = ?
                               AND status = 'Running')",
                [
                    json.clone().into(),
                    chrono::Utc::now().naive_utc().into(),
                    key.sandbox_id.into(),
                    expected.map(str::to_owned).into(),
                    key.run_id.into(),
                    key.sandbox_id.into(),
                    key.run_id.into(),
                    key.pid.into(),
                ],
            ))
            .await?;
        if result.rows_affected() != 1 {
            return Err(conflict());
        }
        Ok(json)
    }
}
