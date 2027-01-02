//! Context-scoped dual-name metrics lookup. Writers and persisted state are untouched.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use microsandbox_control_client::ControlClientError;
#[cfg(any(unix, windows))]
use microsandbox_control_client::ErrorKind;
use microsandbox_db::entity::{run, sandbox};
use microsandbox_metrics::{IdentifiedMetric, LiveMetric, LiveMetricState, MetricsRegistry};
#[cfg(unix)]
use microsandbox_runtime::ipc::SandboxSocketPaths;
use microsandbox_runtime::ipc::lifecycle_lock_path;
#[cfg(any(unix, windows))]
use microsandbox_runtime::ipc::{try_acquire_lifecycle_guard, try_acquire_transition_guard};
use microsandbox_utils::process::pid_is_alive;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};

use super::LocalContext;
use super::control::identity::{DatabaseIdentity, ProcessIdentity};
use super::control_lookup::visible_run_pid;
use crate::{MicrosandboxError, MicrosandboxResult};

#[cfg(test)]
mod tests;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[derive(Default)]
pub(super) struct MetricsLookup {
    state: Mutex<LookupState>,
}

#[derive(Default)]
struct LookupState {
    database: Option<Arc<DatabaseIdentity>>,
    matches: HashMap<i32, CachedMatch>,
}

struct CachedMatch {
    registry: String,
    slot: u32,
    generation: u64,
    created_at_ms: i64,
    started_at_ms: i64,
    sandbox_id: i32,
    catalog_started_at: Option<chrono::NaiveDateTime>,
    process: Option<Arc<ProcessIdentity>>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl MetricsLookup {
    pub(super) fn bind_database(&self, identity: Arc<DatabaseIdentity>) -> MicrosandboxResult<()> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = &state.database {
            existing.verify().map_err(metrics_error)?;
        } else {
            state.database = Some(identity);
        }
        Ok(())
    }
}

impl LocalContext {
    /// Check the runtime recorded for a run when its live metrics slot is missing.
    pub(crate) async fn metrics_runtime_has_exited(
        &self,
        name: &str,
        run: &run::Model,
    ) -> MicrosandboxResult<bool> {
        let lifecycle = lifecycle_lock_path(&self.config().run_dir(), name);
        let Some(pid) = run
            .pid
            .map(|pid| visible_run_pid(&lifecycle, run.id, pid))
            .filter(|pid| pid_is_alive(*pid) && !belongs_to_another_user(*pid))
        else {
            return Ok(true);
        };

        match ProcessIdentity::capture(pid) {
            Ok(process) => {
                let started_later = run
                    .started_at
                    .and_then(|started| process.compare_start_to(started))
                    .is_some_and(|order| order.is_gt());
                #[cfg(target_os = "linux")]
                if started_later {
                    // Linux projects a monotonic birth time onto wall time. Clock
                    // adjustments and scheduling delays can skew the comparison.
                    return self.metrics_runtime_released(name, run).await;
                }
                Ok(started_later)
            }
            Err(ControlClientError::RuntimeChanged) => Ok(true),
            #[cfg(any(unix, windows))]
            Err(ControlClientError::Client(error))
                if error.kind == ErrorKind::Io(std::io::ErrorKind::PermissionDenied) =>
            {
                self.metrics_runtime_released(name, run).await
            }
            // A failed identity query alone cannot establish that the run exited.
            Err(_) => Ok(!pid_is_alive(pid)),
        }
    }

    #[cfg(any(unix, windows))]
    async fn metrics_runtime_released(
        &self,
        name: &str,
        run: &run::Model,
    ) -> MicrosandboxResult<bool> {
        let run_dir = self.config().run_dir();
        let Some(_transition) = try_acquire_transition_guard(&run_dir, name)? else {
            return Ok(false);
        };
        let Some(_ownership) = try_acquire_lifecycle_guard(&run_dir, name)? else {
            return Ok(false);
        };

        #[cfg(unix)]
        {
            let _ = run;
            // Older Unix runtimes can own an endpoint without a lifecycle lock.
            let paths = SandboxSocketPaths::in_sandboxes_dir(&run_dir, &self.sandboxes_dir(), name);
            Ok(!paths.may_be_live().await?)
        }
        #[cfg(windows)]
        {
            // A free lock is useful only when this run was recorded as holding it.
            crate::runtime::ownership::recorded_lifecycle_lock(
                &self.sandboxes_dir().join(name).join("runtime"),
                run,
            )
        }
    }

    /// Every metrics API passes through this catalog- and process-verified lookup.
    pub(crate) async fn verified_metrics(
        &self,
        requested_run: Option<i32>,
        include_exited: bool,
    ) -> MicrosandboxResult<Vec<LiveMetric>> {
        let pools = self.db().await?;
        let models = microsandbox_db::catalog::sandbox_query(pools.read())
            .await?
            .all(pools.read())
            .await?;
        let mut query = run::Entity::find();
        if let Some(id) = requested_run {
            query = query.filter(run::Column::Id.eq(id));
        }
        let runs: HashMap<_, _> = query
            .all(pools.read())
            .await?
            .into_iter()
            .map(|run| (run.id, run))
            .collect();
        let models: HashMap<_, _> = models.into_iter().map(|model| (model.id, model)).collect();
        let mut state = self
            .inner
            .metrics_lookup
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let database = state
            .database
            .as_ref()
            .ok_or_else(|| metrics_error("unbound metrics catalog"))?;
        if let Err(error) = database.verify() {
            state.matches.clear();
            return Err(metrics_error(error));
        }
        let run_dir = self.config().run_dir();
        let host_pid = |metric: &LiveMetric| slot_host_pid(&run_dir, metric);
        let mut found = HashMap::new();
        let mut output: Vec<LiveMetric> = Vec::new();
        let mut sources: Vec<(String, Vec<IdentifiedMetric>)> = Vec::new();
        #[cfg(target_os = "linux")]
        if self.config().runtime.private_metrics {
            let target_names: Vec<&str> = if let Some(id) = requested_run {
                runs.get(&id)
                    .and_then(|run| models.get(&run.sandbox_id))
                    .map(|model| vec![model.name.as_str()])
                    .unwrap_or_default()
            } else {
                models.values().map(|model| model.name.as_str()).collect()
            };
            let home = self.config().home();
            let run_dir = self.config().run_dir();
            for sandbox_name in target_names {
                let Some(samples) = crate::runtime::private_metrics::read(
                    &home,
                    &run_dir,
                    sandbox_name,
                    include_exited,
                    &host_pid,
                )
                .map_err(metrics_error)?
                else {
                    continue;
                };
                sources.push((
                    crate::runtime::private_metrics::shm_name(sandbox_name),
                    samples,
                ));
            }
        }

        // Always inspect the shared registries as well so sandboxes started
        // before `runtime.private_metrics` was enabled remain observable until
        // they restart.
        for name in &self.inner.metrics_registry_names {
            // Reopen by name even for a cached match: retaining a mapping alone
            // would keep reading an unlinked/replaced registry indefinitely.
            let registry = match MetricsRegistry::open(name) {
                Ok(registry) => registry,
                Err(microsandbox_metrics::MetricsError::Io(error))
                    if crate::sandbox::metrics::is_missing_registry_io_error(&error) =>
                {
                    continue;
                }
                Err(error) => return Err(metrics_error(error)),
            };
            let cached = requested_run
                .and_then(|id| state.matches.get(&id))
                .filter(|entry| entry.registry == *name)
                .and_then(|entry| {
                    registry.identified_at_resolving(entry.slot, include_exited, &host_pid)
                })
                .filter(|sample| Some(sample.metric.run_id) == requested_run);
            // A cache hit is a slot hint, never an authority. A changed slot still
            // falls back to searching the registry and is validated below.
            let mut samples = registry.identified_snapshot_resolving(include_exited, &host_pid);
            if let Some(cached) = cached
                && let Some(index) = samples.iter().position(|sample| sample.slot == cached.slot)
            {
                // Prefer the successful slot, but keep searching if its process
                // identity no longer verifies. A hint cannot suppress fallback.
                samples.swap(0, index);
            }
            sources.push((name.clone(), samples));
        }

        for (name, samples) in sources {
            for sample in samples {
                let live = &sample.metric;
                if requested_run.is_some_and(|id| live.run_id != id)
                    || found
                        .get(&live.run_id)
                        .is_some_and(|active| *active || live.state != LiveMetricState::Active)
                    || !sample_matches(&sample, &runs, &models)
                {
                    continue;
                }
                let run = &runs[&live.run_id];
                let process = if live.state == LiveMetricState::Active {
                    if run.status != run::RunStatus::Running {
                        continue;
                    }
                    let cached = state
                        .matches
                        .get(&live.run_id)
                        .filter(|entry| {
                            entry.registry == name
                                && entry.slot == sample.slot
                                && entry.generation == sample.generation
                                && entry.created_at_ms == sample.registry_created_at_ms
                                && entry.started_at_ms == sample.started_at_ms
                                && entry.sandbox_id == live.sandbox_id
                                && entry.catalog_started_at == run.started_at
                        })
                        .and_then(|entry| entry.process.clone());
                    // The sample carries the runtime's own PID, which may be namespaced.
                    let pid = host_pid(live);
                    let process = match cached {
                        Some(process) => process,
                        None => match ProcessIdentity::capture(pid) {
                            Ok(process) => Arc::new(process),
                            Err(_) => continue,
                        },
                    };
                    if process.verify_peer(pid).is_err()
                        || run
                            .started_at
                            .is_some_and(|started| !process.started_by(started))
                    {
                        state.matches.remove(&live.run_id);
                        continue;
                    }
                    Some(process)
                } else {
                    // Terminal samples have no live OS process to inspect. Their
                    // catalog identity and activation time must still match.
                    None
                };
                state.matches.insert(
                    live.run_id,
                    CachedMatch {
                        registry: name.clone(),
                        slot: sample.slot,
                        generation: sample.generation,
                        created_at_ms: sample.registry_created_at_ms,
                        started_at_ms: sample.started_at_ms,
                        sandbox_id: live.sandbox_id,
                        catalog_started_at: run.started_at,
                        process,
                    },
                );
                // Active samples beat stale duplicates across either name. When
                // states tie, the normalized registry encountered first wins.
                found.insert(live.run_id, live.state == LiveMetricState::Active);
                if let Some(existing) = output.iter_mut().find(|item| item.run_id == live.run_id) {
                    *existing = sample.metric;
                } else {
                    output.push(sample.metric);
                }
            }
        }
        if let Some(id) = requested_run {
            if !found.contains_key(&id) {
                state.matches.remove(&id);
            }
        } else {
            state.matches.retain(|id, _| found.contains_key(id));
        }
        // Bound reader memory independently of historical catalog size. Eviction
        // changes only lookup cost; it does not release slots or cache misses.
        if state.matches.len() > 4096 {
            state.matches.clear();
        }
        state
            .database
            .as_ref()
            .unwrap()
            .verify()
            .map_err(metrics_error)?;
        Ok(output)
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn sample_matches(
    sample: &IdentifiedMetric,
    runs: &HashMap<i32, run::Model>,
    models: &HashMap<i32, sandbox::Model>,
) -> bool {
    let live = &sample.metric;
    let Some(run) = runs.get(&live.run_id) else {
        return false;
    };
    let Some(model) = models.get(&live.sandbox_id) else {
        return false;
    };
    run.sandbox_id == live.sandbox_id
        && run.pid == Some(live.pid)
        && live.pid > 0
        && model.name == live.name
        && run
            .started_at
            .is_none_or(|start| sample.started_at_ms >= start.and_utc().timestamp_millis())
        && run
            .terminated_at
            .is_none_or(|end| sample.started_at_ms <= end.and_utc().timestamp_millis())
}

/// The PID under which this process sees a metrics slot's writer, or `0` when the stored PID
/// cannot be that writer.
fn slot_host_pid(run_dir: &Path, metric: &LiveMetric) -> i32 {
    let lifecycle = lifecycle_lock_path(run_dir, &metric.name);
    let pid = visible_run_pid(&lifecycle, metric.run_id, metric.pid);
    if pid == metric.pid && belongs_to_another_user(pid) {
        return 0;
    }
    pid
}

/// Whether `pid` names a process this user may not signal. A runtime runs as its caller, but a
/// namespaced PID such as `1` or `2` often names a root process on the host.
fn belongs_to_another_user(pid: i32) -> bool {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: signal 0 only performs the permission and existence checks.
        pid > 0
            && unsafe { libc::kill(pid, 0) } != 0
            && std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        false
    }
}

fn metrics_error(error: impl std::fmt::Display) -> MicrosandboxError {
    MicrosandboxError::Custom(format!("metrics lookup: {error}"))
}
