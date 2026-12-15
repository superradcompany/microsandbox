//! Bind the host policy journal to the runtime's admitted sandbox identity.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;
use std::sync::Mutex;

use microsandbox_db::DbWriteConnection;
use microsandbox_network::POLICY_EVENTS;
use microsandbox_types::DeploymentProfile;
use microsandbox_utils::DB_SUBDIR;
use microsandbox_utils::event_retention::EventRetention;
use sea_orm::{ConnectionTrait, DbBackend, Statement};
use serde::Deserialize;

use super::vm::Config;
use crate::policy_journal::{RunMetadata, Writer};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct SavedLabels {
    #[serde(default)]
    labels: BTreeMap<String, String>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl Config {
    pub(super) async fn install_policy_recording(
        &self,
        db: &DbWriteConnection,
        run_id: i32,
        boot_id: &str,
    ) -> io::Result<()> {
        let home = self
            .sandbox_db_path
            .parent()
            .filter(|directory| directory.file_name().is_some_and(|name| name == DB_SUBDIR))
            .and_then(Path::parent)
            .filter(|home| home.is_absolute())
            .ok_or_else(|| io::Error::other("sandbox catalog has no Microsandbox home"))?;

        let saved: SavedLabels = match &self.retention_source {
            Some(source) => SavedLabels::deserialize(&source.configuration)?,
            None => {
                let row = db
                    .query_one_raw(Statement::from_sql_and_values(
                        DbBackend::Sqlite,
                        "SELECT config FROM sandbox WHERE id = ?",
                        [self.sandbox_id.into()],
                    ))
                    .await
                    .map_err(io::Error::other)?
                    .ok_or_else(|| io::Error::other("sandbox has no catalog configuration"))?;
                let saved: String = row.try_get("", "config").map_err(io::Error::other)?;
                serde_json::from_str(&saved)?
            }
        };

        let mut labels = saved.labels;
        if self.vm.deployment_profile == DeploymentProfile::MultiTenant {
            // Cloud platform labels can include private ownership tokens.
            labels.retain(|key, _| !key.starts_with("msb-cloud."));
        }
        // Labels are supplied by the sandbox configuration, so they cannot
        // establish tenant ownership. A cloud collector must use trusted metadata.
        let metadata = RunMetadata::new(
            self.sandbox_name.clone(),
            self.sandbox_id,
            run_id,
            boot_id.to_owned(),
            None,
            labels,
        );

        let writer = Mutex::new(Writer::create(
            home,
            metadata,
            EventRetention::from_launch_env()?,
        )?);
        POLICY_EVENTS.set_sink(move |event| {
            writer
                .lock()
                .map_err(|_| io::Error::other("policy journal writer lock poisoned"))?
                .append(event)
        });
        Ok(())
    }
}
