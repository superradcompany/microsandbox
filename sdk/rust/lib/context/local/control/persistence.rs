//! Record a live effect only in the run and snapshot that produced the request.

use microsandbox_db::DbWriteConnection;
use sea_orm::{ConnectionTrait, DbBackend, Statement};

use super::session::ControlSession;
use crate::{MicrosandboxError, MicrosandboxResult, SandboxConfig};

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl ControlSession {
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
            .verify_session(tokio::time::Instant::now() + std::time::Duration::from_secs(10))
            .await
            .map_err(|_| conflict())?;
        let key = self.entry.key;
        let json = serde_json::to_string(active)?;
        let expected_owned = expected.map(str::to_owned);
        // Verification alone would leave a restart race before the write. This
        // transaction compares the latest run and exact snapshot atomically with
        // recording the jailed binding inventory for the active boot.
        db.transaction(|tx| {
            let json = json.clone();
            let expected_owned = expected_owned.clone();
            async move {
                let result = tx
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
                            expected_owned.into(),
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
                microsandbox_db::jailed_bindings::record_for_sandbox(&tx, key.sandbox_id, &json)
                    .await?;
                Ok::<_, MicrosandboxError>((tx, ()))
            }
        })
        .await?;
        Ok(json)
    }
}
