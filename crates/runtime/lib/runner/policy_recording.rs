//! Bind the host policy journal to the runtime's admitted sandbox identity.

use std::collections::BTreeMap;
use std::env;
use std::io;
use std::path::Path;
use std::sync::Mutex;

use microsandbox_db::DbWriteConnection;
use microsandbox_types::DeploymentProfile;
use microsandbox_utils::DB_SUBDIR;
use microsandbox_utils::event_retention::{
    EventRetention, MAX_AGE_ENV, MAX_BYTES_ENV, MIN_EVENT_BUDGET_BYTES,
};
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
// Functions
//--------------------------------------------------------------------------------------------------

pub(super) async fn install(
    config: &Config,
    db: &DbWriteConnection,
    run_id: i32,
    boot_id: &str,
) -> io::Result<()> {
    let home = config
        .sandbox_db_path
        .parent()
        .filter(|directory| directory.file_name().is_some_and(|name| name == DB_SUBDIR))
        .and_then(Path::parent)
        .filter(|home| home.is_absolute())
        .ok_or_else(|| io::Error::other("sandbox catalog has no Microsandbox home"))?;

    let saved: SavedLabels = match &config.retention_source {
        Some(source) => SavedLabels::deserialize(&source.configuration)?,
        None => {
            let row = db
                .query_one_raw(Statement::from_sql_and_values(
                    DbBackend::Sqlite,
                    "SELECT config FROM sandbox WHERE id = ?",
                    [config.sandbox_id.into()],
                ))
                .await
                .map_err(io::Error::other)?
                .ok_or_else(|| io::Error::other("sandbox has no catalog configuration"))?;
            let saved: String = row.try_get("", "config").map_err(io::Error::other)?;
            serde_json::from_str(&saved)?
        }
    };

    let mut labels = saved.labels;
    if config.vm.deployment_profile == DeploymentProfile::MultiTenant {
        // Cloud platform labels can include private ownership tokens.
        labels.retain(|key, _| !key.starts_with("msb-cloud."));
    }
    // Labels are supplied by the sandbox configuration, so they cannot
    // establish tenant ownership. A cloud collector must use trusted metadata.
    let metadata = RunMetadata::new(
        config.sandbox_name.clone(),
        config.sandbox_id,
        run_id,
        boot_id.to_owned(),
        None,
        labels,
    );

    let writer = Mutex::new(Writer::create(home, metadata, event_retention()?)?);
    microsandbox_network::set_vm_process_policy_event_sink(move |event| {
        writer
            .lock()
            .map_err(|_| io::Error::other("policy journal writer lock poisoned"))?
            .append(event)
    });
    Ok(())
}

fn event_retention() -> io::Result<Option<EventRetention>> {
    let age = env::var_os(MAX_AGE_ENV);
    let bytes = env::var_os(MAX_BYTES_ENV);
    if age.is_none() && bytes.is_none() {
        // Older launchers cannot publish a policy. The journal uses the
        // home's current limits, or the defaults for an unconfigured home.
        return Ok(None);
    }
    let mut retention = EventRetention::default();
    if let Some(max_age) = age {
        let max_age = max_age
            .to_str()
            .ok_or_else(|| io::Error::other("invalid event retention age"))?;
        retention.max_age = EventRetention::parse_age(max_age).map_err(io::Error::other)?;
    }
    if let Some(max_bytes) = bytes {
        retention.max_bytes = max_bytes
            .to_str()
            .and_then(|value| value.parse::<std::num::NonZeroU64>().ok())
            .filter(|value| value.get() >= MIN_EVENT_BUDGET_BYTES)
            .ok_or_else(|| io::Error::other("invalid event retention byte limit"))?;
    }
    Ok(Some(retention))
}
