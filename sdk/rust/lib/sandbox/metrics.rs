//! Sandbox metrics APIs backed by the shared-memory live registry.

#[cfg(feature = "local")]
use std::collections::{HashMap, HashSet};
#[cfg(feature = "local")]
use std::num::NonZero;
#[cfg(feature = "local")]
use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "local")]
use chrono::Utc;
#[cfg(feature = "local")]
use futures::stream;
#[cfg(feature = "local")]
use microsandbox_db::DbReadConnection;
#[cfg(feature = "local")]
use microsandbox_metrics::{LiveMetric, LiveMetricState};
#[cfg(feature = "local")]
use sea_orm::{ColumnTrait, QueryFilter};

use crate::MicrosandboxResult;
#[cfg(feature = "local")]
use crate::{
    MicrosandboxError,
    context::{Context, LocalContext, sandbox::MetricsStream},
    db::entity::sandbox as sandbox_entity,
    error::Operation,
};

use super::Sandbox;
#[cfg(feature = "local")]
use super::SandboxConfig;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Point-in-time metrics for a running sandbox.
#[derive(Clone, Debug, PartialEq)]
pub struct SandboxMetrics {
    /// CPU usage as a percentage across all host CPUs.
    pub cpu_percent: f32,
    /// Cumulative guest vCPU execution time across all vCPUs.
    pub vcpu_time_ns: u64,
    /// Guest memory in use in bytes.
    pub memory_bytes: u64,
    /// Guest-available memory in bytes when reported by the guest.
    pub memory_available_bytes: Option<u64>,
    /// Host-resident guest memory in bytes for capacity diagnostics.
    pub memory_host_resident_bytes: Option<u64>,
    /// Guest memory limit in bytes: the live guest memory size when the runtime reports it,
    /// otherwise the configured size.
    pub memory_limit_bytes: u64,
    /// Cumulative disk bytes read by the sandbox process.
    pub disk_read_bytes: u64,
    /// Cumulative disk bytes written by the sandbox process.
    pub disk_write_bytes: u64,
    /// Cumulative network bytes delivered from the runtime to the guest.
    pub net_rx_bytes: u64,
    /// Cumulative network bytes transmitted from the guest into the runtime.
    pub net_tx_bytes: u64,
    /// Guest-visible OCI upper filesystem used bytes when available.
    pub upper_used_bytes: Option<u64>,
    /// Guest-visible OCI upper filesystem free bytes when available.
    pub upper_free_bytes: Option<u64>,
    /// Host-allocated bytes for the writable upper image when available.
    pub upper_host_allocated_bytes: Option<u64>,
    /// Sandbox uptime at the moment the sample was taken.
    pub uptime: Duration,
    /// Timestamp of the sample.
    pub timestamp: chrono::DateTime<chrono::Utc>,
}

/// Presentation-level state of a sandbox metrics row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg(feature = "local")]
pub enum SandboxMetricsState {
    /// The runtime owns its slot, is alive, and its sample is fresh.
    Running,
    /// The runtime is alive but no sample landed within three sampling
    /// intervals — the sampler is wedged or the host is starved.
    Stalled,
    /// The runtime exited (cleanly or not); the metrics are the preserved
    /// terminal sample, not a live reading.
    Exited,
}

/// One sandbox's live metrics joined with catalog config context.
///
/// Unlike a bare [`SandboxMetrics`], a report resolves `cpus` from the
/// catalog's *active* config. `memory_limit_bytes` comes from the live slot
/// when the runtime reports live memory, else from the active config.
#[derive(Clone, Debug)]
#[cfg(feature = "local")]
pub struct SandboxMetricsReport {
    /// Sandbox name.
    pub name: String,
    /// Catalog sandbox id.
    pub sandbox_id: i32,
    /// Catalog run id that produced the sample.
    pub run_id: i32,
    /// Row state derived from slot state, owner liveness, and sample age.
    pub state: SandboxMetricsState,
    /// vCPUs allocated per the catalog config, when resolvable.
    pub cpus: Option<u32>,
    /// The metrics sample.
    pub metrics: SandboxMetrics,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl Sandbox {
    /// Get the latest metrics snapshot for this running sandbox.
    ///
    /// Returns [`MicrosandboxError::MetricsDisabled`] when the sandbox
    /// was created with metrics sampling disabled
    /// (`metrics_sample_interval_ms == None`). **Local backend only** —
    /// cloud routes return [`MicrosandboxError::Unsupported`].
    pub async fn metrics(&self) -> MicrosandboxResult<SandboxMetrics> {
        self.backend()
            .sandbox_ops()
            .metrics(
                self.backend().clone(),
                self.name(),
                &self.refresh_handle().await?.config()?,
            )
            .await
    }

    /// Stream metrics snapshots at the requested interval. **Local backend only**.
    /// Cloud routes yield a single [`MicrosandboxError::Unsupported`].
    pub fn metrics_stream(
        &self,
        interval: Duration,
    ) -> impl futures::Stream<Item = MicrosandboxResult<SandboxMetrics>> + Send + 'static {
        let sandbox = self.observer();
        use futures::TryStreamExt;
        futures::stream::once(async move {
            let config = sandbox.refresh_handle().await?.config()?;
            Ok::<_, crate::MicrosandboxError>(sandbox.backend().sandbox_ops().metrics_stream(
                sandbox.backend().clone(),
                sandbox.name().to_owned(),
                config,
                interval,
            ))
        })
        .try_flatten()
    }
}

//--------------------------------------------------------------------------------------------------
// Functions: backend-trait dispatch
//--------------------------------------------------------------------------------------------------

/// Local-backend metrics fetch keyed by sandbox name. Called from the
/// [`SandboxOps::metrics`](crate::context::SandboxOps::metrics) impl on
/// [`LocalContext`](crate::context::LocalContext).
#[cfg(feature = "local")]
pub(crate) async fn local_metrics(
    local: &LocalContext,
    name: &str,
    config: &SandboxConfig,
) -> MicrosandboxResult<SandboxMetrics> {
    if config.effective_metrics_interval().is_none() {
        return Err(MicrosandboxError::MetricsDisabled(name.to_string()));
    }
    let pools = local.db().await?;
    let model = microsandbox_db::catalog::sandbox_query(pools.read())
        .await?
        .filter(sandbox_entity::Column::Name.eq(name))
        .one(pools.read())
        .await?
        .ok_or_else(|| MicrosandboxError::SandboxNotFound(name.to_string()))?;
    // Prefer the catalog's active config over the caller-supplied one so
    // limits reflect accepted live resizes, not the boot-time spec.
    let effective = model_effective_config(&model).unwrap_or_else(|| config.clone());
    metrics_for_sandbox(pools.read(), local, model.id, &effective).await
}

/// Local-backend streaming metrics. Called from the
/// [`SandboxOps::metrics_stream`](crate::context::SandboxOps::metrics_stream)
/// impl on [`LocalContext`](crate::context::LocalContext).
#[cfg(feature = "local")]
pub(crate) fn local_metrics_stream(
    backend: Arc<dyn Context>,
    name: String,
    config: SandboxConfig,
    interval: Duration,
) -> MetricsStream {
    if config.effective_metrics_interval().is_none() {
        return Box::pin(stream::once(async move {
            Err(MicrosandboxError::MetricsDisabled(name))
        }));
    }

    let interval = if interval.is_zero() {
        Duration::from_millis(1)
    } else {
        interval
    };

    Box::pin(stream::unfold(
        (tokio::time::interval(interval), backend, name, config),
        move |(mut ticker, backend, name, config)| async move {
            ticker.tick().await;
            let item = match backend.as_local() {
                Some(local) => match metrics_stream_tick(local, &name, &config).await {
                    // The sandbox has no active run; end the stream, which
                    // surfaces to SDK callers as the documented (nil, nil).
                    Ok(None) => return None,
                    Ok(Some(metrics)) => Ok(metrics),
                    Err(error) => Err(error),
                },
                None => Err(MicrosandboxError::local_only(
                    Operation::SandboxMetricsStream,
                )),
            };
            Some((item, (ticker, backend, name, config)))
        },
    ))
}

/// One metrics-stream tick. `Ok(None)` means the sandbox no longer has an
/// active run: the stream then ends with the documented (nil, nil) signal
/// instead of a per-tick error.
#[cfg(feature = "local")]
async fn metrics_stream_tick(
    local: &LocalContext,
    name: &str,
    config: &SandboxConfig,
) -> MicrosandboxResult<Option<SandboxMetrics>> {
    let pools = local.db().await?;
    let Some(model) = microsandbox_db::catalog::sandbox_query(pools.read())
        .await?
        .filter(sandbox_entity::Column::Name.eq(name))
        .one(pools.read())
        .await?
    else {
        // Ephemeral teardown can remove the catalog row entirely.
        return Ok(None);
    };
    // The run is gone: no active run row, or the runtime released its
    // ownership of this sandbox.
    if LocalContext::load_active_run(pools.read(), model.id)
        .await?
        .is_none()
        || runtime_released(local, name).await?
    {
        return Ok(None);
    }
    let effective = model_effective_config(&model).unwrap_or_else(|| config.clone());
    match metrics_for_sandbox(pools.read(), local, model.id, &effective).await {
        Ok(metrics) => Ok(Some(metrics)),
        // A stop completing between the check and the read still ends the
        // stream rather than surfacing a timing-dependent error.
        Err(error) => {
            if runtime_released(local, name).await? {
                Ok(None)
            } else {
                Err(error)
            }
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Whether the runtime has released ownership of this sandbox.
///
/// Runtimes newer than 0.8.x patch 9 hold the lifecycle lock, and Windows
/// runtimes have owned it since v0.6.16, so a free lock is exit evidence —
/// but older supported Unix runtimes never take the lock, and a free lock
/// alone must not end a live sandbox's stream. The sandbox socket answering
/// is the ownership check both generations share.
#[cfg(feature = "local")]
async fn runtime_released(local: &LocalContext, name: &str) -> MicrosandboxResult<bool> {
    let run_dir = local.config().run_dir();
    if microsandbox_runtime::ipc::try_acquire_lifecycle_guard(&run_dir, name)?.is_none() {
        return Ok(false);
    }
    #[cfg(unix)]
    {
        Ok(
            !microsandbox_runtime::ipc::SandboxSocketPaths::in_sandboxes_dir(
                &run_dir,
                &local.sandboxes_dir(),
                name,
            )
            .may_be_live()
            .await?,
        )
    }
    #[cfg(not(unix))]
    {
        Ok(true)
    }
}

/// Get the latest metrics snapshot for every running sandbox from the active local backend.
#[cfg(feature = "local")]
pub async fn all_sandbox_metrics() -> MicrosandboxResult<HashMap<String, SandboxMetrics>> {
    let backend = crate::context::configured_context();
    let local = backend
        .as_local()
        .ok_or_else(|| MicrosandboxError::local_only(Operation::AllSandboxMetrics))?;
    all_sandbox_metrics_local(local).await
}

/// Get the latest metrics snapshot for every running sandbox from an explicit local backend.
#[cfg(feature = "local")]
pub async fn all_sandbox_metrics_local(
    local: &LocalContext,
) -> MicrosandboxResult<HashMap<String, SandboxMetrics>> {
    let mut snapshot = local.verified_metrics(None, false).await?;
    // If a restart briefly leaves two active samples, the latest wins by name.
    snapshot.sort_by_key(|live| live.timestamp);
    Ok(snapshot
        .into_iter()
        .map(|live| {
            let metrics = to_sandbox_metrics(&live, None);
            (live.name, metrics)
        })
        .collect())
}

/// Build a metrics report for every sandbox present in the live registry,
/// joining each row with its catalog config.
///
/// `include_exited` keeps rows whose slot is stale — exited sandboxes whose
/// terminal sample is preserved until the slot is reused. Rows for sandboxes
/// that were removed from the catalog are always dropped.
#[cfg(feature = "local")]
pub async fn all_sandbox_metrics_reports_local(
    local: &LocalContext,
    include_exited: bool,
) -> MicrosandboxResult<Vec<SandboxMetricsReport>> {
    let snapshot = local.verified_metrics(None, include_exited).await?;

    // A sandbox restarted since its last run can own two slots: the stale
    // one from the previous run and the active one. Keep the active row, or
    // the freshest stale one. Keyed by (id, name) so a ghost slot from a
    // removed sandbox with a recycled id never displaces the real row.
    let mut best: HashMap<(i32, String), LiveMetric> = HashMap::new();
    for live in snapshot {
        let key = (live.sandbox_id, live.name.clone());
        match best.get(&key) {
            Some(existing)
                if slot_rank(existing) > slot_rank(&live)
                    || (slot_rank(existing) == slot_rank(&live)
                        && existing.timestamp >= live.timestamp) => {}
            _ => {
                best.insert(key, live);
            }
        }
    }

    let ids: Vec<i32> = best.keys().map(|(id, _)| *id).collect();
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let pools = local.db().await?;
    let models = microsandbox_db::catalog::sandbox_query(pools.read())
        .await?
        .filter(sandbox_entity::Column::Id.is_in(ids))
        .all(pools.read())
        .await?;
    // Require the slot's inline name to match the catalog row: ids are
    // recycled after removal, so a ghost slot from a deleted sandbox can
    // share an id with (and must not masquerade as) a current sandbox.
    let known: HashSet<(i32, &str)> = models
        .iter()
        .map(|model| (model.id, model.name.as_str()))
        .collect();
    let configs: HashMap<i32, SandboxConfig> = models
        .iter()
        .filter_map(|model| model_effective_config(model).map(|config| (model.id, config)))
        .collect();

    let mut reports: Vec<SandboxMetricsReport> = best
        .into_values()
        .filter(|live| known.contains(&(live.sandbox_id, live.name.as_str())))
        .map(|live| {
            let config = configs.get(&live.sandbox_id);
            report_from_live(live, config)
        })
        .collect();
    reports.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(reports)
}

/// Build a metrics report for one sandbox by name, in any state.
///
/// Unlike [`Sandbox::metrics`], this answers for exited sandboxes too (the
/// report's state says so). Returns `Ok(None)` when the sandbox exists but
/// has no slot in the registry — never sampled, or the slot was reused.
#[cfg(feature = "local")]
pub async fn sandbox_metrics_report_local(
    local: &LocalContext,
    name: &str,
) -> MicrosandboxResult<Option<SandboxMetricsReport>> {
    let pools = local.db().await?;
    let model = microsandbox_db::catalog::sandbox_query(pools.read())
        .await?
        .filter(sandbox_entity::Column::Name.eq(name))
        .one(pools.read())
        .await?
        .ok_or_else(|| MicrosandboxError::SandboxNotFound(name.to_string()))?;

    let live = local
        .verified_metrics(None, true)
        .await?
        .into_iter()
        .filter(|live| live.sandbox_id == model.id && live.name == model.name)
        .max_by_key(|live| (slot_rank(live), live.timestamp));
    let Some(live) = live else {
        return Ok(None);
    };
    let config = model_effective_config(&model);
    Ok(Some(report_from_live(live, config.as_ref())))
}

#[cfg(feature = "local")]
pub(super) async fn metrics_for_sandbox(
    db: &DbReadConnection,
    local: &LocalContext,
    sandbox_id: i32,
    config: &SandboxConfig,
) -> MicrosandboxResult<SandboxMetrics> {
    let run = LocalContext::load_active_run(db, sandbox_id)
        .await?
        .ok_or_else(|| {
            MicrosandboxError::Custom(format!(
                "sandbox {sandbox_id} is not running; metrics are unavailable"
            ))
        })?;

    let live = local
        .verified_metrics(Some(run.id), true)
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| {
            MicrosandboxError::Custom(format!(
                "sandbox {sandbox_id} has no verified live metrics slot"
            ))
        })?;

    Ok(to_sandbox_metrics(&live, Some(config)))
}

#[cfg(feature = "local")]
fn to_sandbox_metrics(live: &LiveMetric, config: Option<&SandboxConfig>) -> SandboxMetrics {
    SandboxMetrics {
        cpu_percent: live.cpu_percent,
        vcpu_time_ns: live.vcpu_time_ns,
        memory_bytes: live.memory_bytes,
        memory_available_bytes: live.memory_available_bytes,
        memory_host_resident_bytes: live.memory_host_resident_bytes,
        memory_limit_bytes: resolve_memory_limit_bytes(live, config),
        disk_read_bytes: live.disk_read_bytes,
        disk_write_bytes: live.disk_write_bytes,
        net_rx_bytes: live.net_rx_bytes,
        net_tx_bytes: live.net_tx_bytes,
        upper_used_bytes: live.upper_used_bytes,
        upper_free_bytes: live.upper_free_bytes,
        upper_host_allocated_bytes: live.upper_host_allocated_bytes,
        uptime: live.uptime,
        timestamp: live.timestamp,
    }
}

/// Older runtimes and VMs without memory hotplug do not refresh the slot limit,
/// so the catalog config wins for them.
#[cfg(feature = "local")]
fn resolve_memory_limit_bytes(live: &LiveMetric, config: Option<&SandboxConfig>) -> u64 {
    if live.memory_limit_live {
        return live.memory_limit_bytes;
    }
    config
        .map(memory_limit_bytes)
        .filter(|&limit| limit != 0)
        .unwrap_or(live.memory_limit_bytes)
}

#[cfg(feature = "local")]
fn memory_limit_bytes(config: &SandboxConfig) -> u64 {
    u64::from(config.spec.resources.memory_mib) * 1024 * 1024
}

/// Parse the config that best describes the sandbox's current allocation:
/// the active-config snapshot when one is recorded, else the desired config.
#[cfg(feature = "local")]
fn model_effective_config(model: &sandbox_entity::Model) -> Option<SandboxConfig> {
    model
        .active_config
        .as_deref()
        .and_then(|json| serde_json::from_str(json).ok())
        .or_else(|| serde_json::from_str::<SandboxConfig>(&model.config).ok())
}

#[cfg(feature = "local")]
fn slot_rank(live: &LiveMetric) -> u8 {
    match live.state {
        LiveMetricState::Active => 1,
        LiveMetricState::Stale => 0,
    }
}

#[cfg(feature = "local")]
fn report_from_live(live: LiveMetric, config: Option<&SandboxConfig>) -> SandboxMetricsReport {
    let state = classify_state(&live, config);
    let cpus = config.map(|config| u32::from(config.spec.resources.cpus));
    let metrics = to_sandbox_metrics(&live, config);
    SandboxMetricsReport {
        name: live.name,
        sandbox_id: live.sandbox_id,
        run_id: live.run_id,
        state,
        cpus,
        metrics,
    }
}

/// Derive the row state. Stale slots are exited by definition; active slots
/// are stalled when no sample landed within three sampling intervals
/// (minimum 3s), mirroring the sampler's own guest-freshness policy.
#[cfg(feature = "local")]
fn classify_state(live: &LiveMetric, config: Option<&SandboxConfig>) -> SandboxMetricsState {
    match live.state {
        LiveMetricState::Stale => SandboxMetricsState::Exited,
        LiveMetricState::Active => {
            let interval_ms = config
                .and_then(|config| config.effective_metrics_interval())
                .map(NonZero::get)
                .unwrap_or(1000);
            let stall_after_ms = interval_ms.saturating_mul(3).max(3000);
            let age_ms = Utc::now()
                .signed_duration_since(live.timestamp)
                .num_milliseconds();
            if age_ms > stall_after_ms as i64 {
                SandboxMetricsState::Stalled
            } else {
                SandboxMetricsState::Running
            }
        }
    }
}

#[cfg(feature = "local")]
pub(crate) fn is_missing_registry_io_error(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::NotFound || error.raw_os_error() == Some(libc::ENOENT)
}

#[cfg(all(test, feature = "local"))]
mod tests {
    use std::time::Duration;

    use microsandbox_metrics::{LiveMetric, LiveMetricState};

    use super::{SandboxConfig, is_missing_registry_io_error, to_sandbox_metrics};

    const MIB: u64 = 1024 * 1024;

    fn live_metric(memory_limit_bytes: u64, memory_limit_live: bool) -> LiveMetric {
        LiveMetric {
            state: LiveMetricState::Active,
            sandbox_id: 1,
            run_id: 1,
            pid: 1,
            name: "metrics".to_string(),
            timestamp: chrono::Utc::now(),
            uptime: Duration::from_secs(1),
            cpu_percent: 0.0,
            vcpu_time_ns: 0,
            memory_bytes: 128 * MIB,
            memory_bytes_reported: true,
            memory_total_bytes: None,
            guest_memory_observation: None,
            guest_memory_validity: None,
            memory_available_bytes: None,
            memory_host_resident_bytes: None,
            memory_limit_bytes,
            memory_limit_live,
            disk_read_bytes: 0,
            disk_write_bytes: 0,
            net_rx_bytes: 0,
            net_tx_bytes: 0,
            net_inbound_tcp_rejected: None,
            net_outbound_tcp_rejected: None,
            net_outbound_udp_evicted: None,
            upper_used_bytes: None,
            upper_free_bytes: None,
            upper_host_allocated_bytes: None,
        }
    }

    fn config_with_memory_mib(memory_mib: u32) -> SandboxConfig {
        let mut config = SandboxConfig::default();
        config.spec.resources.memory_mib = memory_mib;
        config
    }

    #[test]
    fn live_slot_limit_wins_over_catalog_config() {
        let config = config_with_memory_mib(512);
        let metrics = to_sandbox_metrics(&live_metric(1024 * MIB, true), Some(&config));

        assert_eq!(metrics.memory_limit_bytes, 1024 * MIB);
    }

    #[test]
    fn catalog_config_wins_when_slot_limit_is_not_live() {
        let config = config_with_memory_mib(512);
        let metrics = to_sandbox_metrics(&live_metric(1024 * MIB, false), Some(&config));

        assert_eq!(metrics.memory_limit_bytes, 512 * MIB);
    }

    #[test]
    fn slot_limit_is_used_without_catalog_config() {
        let metrics = to_sandbox_metrics(&live_metric(1024 * MIB, false), None);

        assert_eq!(metrics.memory_limit_bytes, 1024 * MIB);
    }

    #[test]
    fn missing_registry_accepts_error_kind_not_found() {
        let err = std::io::Error::new(std::io::ErrorKind::NotFound, "missing mapping");

        assert!(is_missing_registry_io_error(&err));
    }

    #[test]
    fn missing_registry_accepts_unix_enoent() {
        let err = std::io::Error::from_raw_os_error(libc::ENOENT);

        assert!(is_missing_registry_io_error(&err));
    }

    #[test]
    fn missing_registry_rejects_other_io_errors() {
        let err = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied");

        assert!(!is_missing_registry_io_error(&err));
    }

    #[tokio::test]
    async fn metrics_stream_ends_when_sandbox_has_no_active_run() {
        use futures::StreamExt;
        use sea_orm::{ActiveModelTrait, Set};
        use serde_json;
        use std::sync::Arc;

        use crate::context::{Context, LocalContext};
        use crate::db::entity::sandbox as sandbox_entity;
        use crate::sandbox::SandboxStatus;

        let temp = tempfile::tempdir().unwrap();
        let backend: Arc<dyn Context> = Arc::new(
            LocalContext::builder()
                .config_path(temp.path().join("config.json"))
                .managed_config_path(temp.path().join("managed.json"))
                .home(temp.path())
                .build()
                .unwrap(),
        );
        let pools = backend.as_local().unwrap().db().await.unwrap();

        let mut config = SandboxConfig::default();
        config.spec.name = "metrics".to_string();
        let stored = serde_json::to_string(&config).unwrap();
        sandbox_entity::ActiveModel {
            name: Set(config.spec.name.clone()),
            config: Set(stored),
            active_config: Set(None),
            status: Set(SandboxStatus::Stopped),
            ephemeral: Set(false),
            ..Default::default()
        }
        .insert(pools.write())
        .await
        .unwrap();

        // A stopped sandbox has no active run: the documented end-of-stream
        // signal is (nil, nil), not a per-tick error.
        let mut stream = super::local_metrics_stream(
            backend,
            "metrics".to_string(),
            config,
            Duration::from_millis(1),
        );
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn metrics_stream_ends_when_active_run_has_no_live_runtime() {
        use futures::StreamExt;
        use sea_orm::{ActiveModelTrait, Set};
        use serde_json;
        use std::sync::Arc;

        use crate::context::{Context, LocalContext};
        use crate::db::entity::{run as run_entity, sandbox as sandbox_entity};
        use crate::sandbox::SandboxStatus;

        let temp = tempfile::tempdir().unwrap();
        let backend: Arc<dyn Context> = Arc::new(
            LocalContext::builder()
                .config_path(temp.path().join("config.json"))
                .managed_config_path(temp.path().join("managed.json"))
                .home(temp.path())
                .build()
                .unwrap(),
        );
        let pools = backend.as_local().unwrap().db().await.unwrap();

        let mut config = SandboxConfig::default();
        config.spec.name = "crashed".to_string();
        let stored = serde_json::to_string(&config).unwrap();
        let model = sandbox_entity::ActiveModel {
            name: Set(config.spec.name.clone()),
            config: Set(stored),
            active_config: Set(None),
            status: Set(SandboxStatus::Running),
            ephemeral: Set(false),
            ..Default::default()
        }
        .insert(pools.write())
        .await
        .unwrap();
        // A crash or external SIGKILL can leave the run row Running while no
        // runtime holds the lifecycle lock; the stream must still end.
        run_entity::ActiveModel {
            sandbox_id: Set(model.id),
            status: Set(run_entity::RunStatus::Running),
            ..Default::default()
        }
        .insert(pools.write())
        .await
        .unwrap();

        let mut stream = super::local_metrics_stream(
            backend,
            "crashed".to_string(),
            config,
            Duration::from_millis(1),
        );
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn metrics_stream_continues_while_lock_free_runtime_answers() {
        use futures::StreamExt;
        use sea_orm::{ActiveModelTrait, Set};
        use serde_json;
        use std::sync::Arc;

        use crate::context::{Context, LocalContext};
        use crate::db::entity::{run as run_entity, sandbox as sandbox_entity};
        use crate::sandbox::SandboxStatus;

        let temp = tempfile::tempdir().unwrap();
        let backend: Arc<dyn Context> = Arc::new(
            LocalContext::builder()
                .config_path(temp.path().join("config.json"))
                .managed_config_path(temp.path().join("managed.json"))
                .home(temp.path())
                .build()
                .unwrap(),
        );
        let pools = backend.as_local().unwrap().db().await.unwrap();

        let mut config = SandboxConfig::default();
        config.spec.name = "legacy".to_string();
        let stored = serde_json::to_string(&config).unwrap();
        let model = sandbox_entity::ActiveModel {
            name: Set(config.spec.name.clone()),
            config: Set(stored),
            active_config: Set(None),
            status: Set(SandboxStatus::Running),
            ephemeral: Set(false),
            ..Default::default()
        }
        .insert(pools.write())
        .await
        .unwrap();
        // Runtimes older than 0.8.x patch 9 never take the lifecycle lock,
        // so a free lock alone must not end a live sandbox's stream: the
        // answering sandbox socket keeps it open.
        run_entity::ActiveModel {
            sandbox_id: Set(model.id),
            status: Set(run_entity::RunStatus::Running),
            ..Default::default()
        }
        .insert(pools.write())
        .await
        .unwrap();
        let local = backend.as_local().unwrap();
        let _listeners: Vec<tokio::net::UnixListener> = local
            .agent_socket_paths("legacy")
            .into_iter()
            .map(|path| {
                if let Some(directory) = path.parent() {
                    std::fs::create_dir_all(directory).unwrap();
                }
                tokio::net::UnixListener::bind(&path).unwrap()
            })
            .collect();

        let mut stream = super::local_metrics_stream(
            backend,
            "legacy".to_string(),
            config,
            Duration::from_millis(1),
        );
        assert!(
            stream.next().await.is_some(),
            "a live lock-free runtime must keep its metrics stream open"
        );
    }
}
