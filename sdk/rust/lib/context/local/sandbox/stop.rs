//! Graceful stop completion for one persisted sandbox and runtime generation.

use std::{
    collections::HashMap,
    io::Read,
    path::{Path, PathBuf},
    sync::{Arc, LazyLock, Mutex},
    time::Duration,
};

use microsandbox_db::catalog::sandbox_query;
use microsandbox_runtime::checkpoint::LocalMemory;
use microsandbox_runtime::ipc::try_acquire_lifecycle_guard;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QueryOrder};
use serde::Deserialize;
use tokio::sync::watch;

use crate::context::local::snapshot::deletion::{StoreCleanup, release_store_objects};
use crate::db::entity::{run, sandbox};
use crate::sandbox::SandboxStatus;
use crate::secret_store::ManagedSecretRefs;
use crate::{MicrosandboxError, MicrosandboxResult, SandboxConfig};

use super::LocalContext;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const BRANCH_STATE_LIMIT: u64 = 16 * 1024 * 1024;
const DISPATCH_EXIT_GRACE: Duration = Duration::from_secs(1);
const DISPATCH_EXIT_POLL_INTERVAL: Duration = Duration::from_millis(10);
const STORE_CLEANUP_RETRY_INTERVAL: Duration = Duration::from_millis(100);

static STOP_MEMORY_SWEEPS: LazyLock<Mutex<HashMap<PathBuf, StopMemorySweep>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

struct StopMemorySweep {
    // The token distinguishes this worker from one registered after it has exited.
    token: Arc<()>,
    pending: bool,
    targets: Vec<StoppedMemoryTarget>,
    finished: watch::Sender<bool>,
}

#[derive(Clone)]
struct StoppedMemoryTarget {
    directory: PathBuf,
    // The source is selected by completed stop; cleanup rechecks current ownership.
    context: Option<LocalContext>,
}

struct StopMemorySweepRegistration {
    root: PathBuf,
    token: Arc<()>,
}

#[derive(Deserialize)]
struct BranchMemoryReference {
    id: String,
    memory: LocalMemory,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl LocalContext {
    /// Reuse the per-root stop worker when snapshot removal finds a busy stopped source.
    /// Sharing its queue preserves coalescing and the CLI's existing cleanup drain.
    pub(crate) fn schedule_stopped_storage_cleanup(&self, name: &str) {
        schedule_stopped_memory_sweep(self.clone(), name);
    }

    /// Wait for cleanup requested by completed stops or deferred snapshot removals.
    /// CLI callers drain before exit, outside the graceful-stop deadline.
    pub async fn finish_stopped_memory_cleanup(&self) {
        let root = self.cache_dir().join("memory");
        loop {
            let mut finished = {
                let sweeps = STOP_MEMORY_SWEEPS
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                sweeps.get(&root).map(|sweep| sweep.finished.subscribe())
            };
            let Some(ref mut finished) = finished else {
                return;
            };
            while !*finished.borrow_and_update() && finished.changed().await.is_ok() {}
        }
    }

    /// Send shutdown and prove terminal state plus ownership release for the same run.
    pub(crate) async fn stop_complete(
        &self,
        name: &str,
        id: i32,
        ephemeral: bool,
    ) -> MicrosandboxResult<()> {
        self.stop_selected_generation(name, id, ephemeral, None, false, None)
            .await
    }

    /// A repair prompt authorizes only the observed runtime generation. Check it after
    /// acquiring transition ownership, before sending shutdown to the local control socket.
    pub(crate) async fn stop_complete_generation(
        &self,
        name: &str,
        id: i32,
        ephemeral: bool,
        expected_run: Option<i32>,
    ) -> MicrosandboxResult<()> {
        self.stop_complete_generation_with_timeout(name, id, ephemeral, expected_run, None)
            .await
    }

    /// Stop the selected generation, bounding only acquisition of the transition guard.
    pub(crate) async fn stop_complete_generation_with_timeout(
        &self,
        name: &str,
        id: i32,
        ephemeral: bool,
        expected_run: Option<i32>,
        transition_timeout: Option<Duration>,
    ) -> MicrosandboxResult<()> {
        self.stop_selected_generation(name, id, ephemeral, expected_run, false, transition_timeout)
            .await
    }

    /// Scope cleanup is authorized only for the generation this object started.
    pub(crate) async fn stop_owned_generation(
        &self,
        name: &str,
        id: i32,
        ephemeral: bool,
        run: i32,
    ) -> MicrosandboxResult<()> {
        self.stop_selected_generation(name, id, ephemeral, Some(run), true, None)
            .await
    }

    async fn stop_selected_generation(
        &self,
        name: &str,
        id: i32,
        ephemeral: bool,
        expected_run: Option<i32>,
        owner_cleanup: bool,
        transition_timeout: Option<Duration>,
    ) -> MicrosandboxResult<()> {
        let run_dir = self.config().run_dir();
        let transition =
            Self::acquire_sandbox_transition_guard_with_timeout(&run_dir, name, transition_timeout)
                .await?;
        let (model, _) = match self.sandbox_handle_state_owned(name, Some(id), true).await {
            Ok(state) => state,
            // An old group's authority ends with its resource. Never follow a
            // replacement, and do not turn transport or database failures into success.
            Err(
                MicrosandboxError::SandboxNotFound(_) | MicrosandboxError::SandboxReplaced { .. },
            ) if owner_cleanup => return Ok(()),
            Err(MicrosandboxError::SandboxNotFound(_)) if ephemeral => {
                // Ephemeral teardown can remove the row before dropping runtime ownership.
                // A same-name replacement is still rejected by the identity-aware lookup.
                drop(transition);
                return self
                    .wait_stop_complete(
                        name,
                        id,
                        None,
                        true,
                        transition_timeout,
                        #[cfg(windows)]
                        None,
                    )
                    .await;
            }
            Err(error) => return Err(error),
        };
        let run = self.latest_stop_run(id).await?;
        let run_id = run.as_ref().map(|run| run.id);
        if let Some(expected) = expected_run {
            if owner_cleanup && run_id != Some(expected) {
                return Ok(());
            }
            if !owner_cleanup
                && (run_id != Some(expected) || !model.status.has_active_runtime_state())
            {
                return Err(MicrosandboxError::InvalidConfig(
                    "the selected runtime generation changed; inspect the sandbox before retrying"
                        .into(),
                ));
            }
            if !owner_cleanup && model.ephemeral {
                return Err(MicrosandboxError::InvalidConfig(
                    "stopping this ephemeral sandbox could remove its storage; preserve its data before stopping it separately".into()));
            }
        }
        #[cfg(windows)]
        let owner = run
            .as_ref()
            .map(|run| {
                crate::runtime::ownership::recorded_owner(
                    &self.sandboxes_dir().join(name).join("runtime"),
                    run,
                )
            })
            .transpose()?
            .flatten();
        #[allow(unused_mut)]
        let mut lock_owned = try_acquire_lifecycle_guard(&run_dir, name)?.is_none();
        #[cfg(windows)]
        let legacy_alive = match &owner {
            Some(owner) if !owner.lifecycle_lock => owner
                .process
                .as_ref()
                .map(|process| process.alive())
                .transpose()?
                .unwrap_or(false),
            None if !lock_owned
                && run
                    .as_ref()
                    .and_then(|run| run.pid)
                    .is_some_and(Self::pid_is_alive) =>
            {
                return Err(MicrosandboxError::Runtime("cannot prove legacy runtime ownership: no matching SDK process record; refusing to report stop complete".into()));
            }
            _ => false,
        };
        #[cfg(not(windows))]
        let legacy_alive = false;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let departing = match super::signals::capture_run_exit(
            run.as_ref(),
            &microsandbox_runtime::ipc::lifecycle_lock_path(&run_dir, name),
        ) {
            // A foreign PID after reboot, or an exiting runtime that released its
            // locks between the probe above and procfs inspection, can deny
            // descriptor access. Re-check lifecycle ownership before failing.
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                if lock_owned {
                    lock_owned = try_acquire_lifecycle_guard(&run_dir, name)?.is_none();
                }
                if lock_owned
                    || microsandbox_runtime::ipc::SandboxSocketPaths::in_sandboxes_dir(
                        &run_dir,
                        &self.sandboxes_dir(),
                        name,
                    )
                    .may_be_live()
                    .await?
                {
                    return Err(error.into());
                }
                None
            }
            result => result?,
        };
        // Ownership, not a potentially recycled PID, decides whether there is a
        // runtime to signal. A stale Running row must still converge successfully.
        if (lock_owned || legacy_alive)
            && let Err(error) = self.request_stop_owned(name, &model).await
            && !self
                .wait_for_exiting_owner_after_dispatch_error(
                    name,
                    &model,
                    run_id,
                    &error,
                    #[cfg(windows)]
                    owner.as_ref(),
                )
                .await?
        {
            return Err(error);
        }
        // Exit cleanup also needs transition ownership. Never retain this guard while waiting.
        drop(transition);
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let Some(departing) = departing {
            // Do not poll the external upper's lock: a different sandbox may legitimately
            // own it by now. Wait only for the process selected before shutdown dispatch.
            while !departing.has_exited()? {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
        self.wait_stop_complete(
            name,
            id,
            run_id,
            model.ephemeral,
            transition_timeout,
            #[cfg(windows)]
            owner,
        )
        .await?;
        self.reclaim_terminal_managed_secrets(
            model.id,
            &model.config,
            model.active_config.as_deref(),
            model.caller_config_overrides.as_deref(),
        )
        .await;
        Ok(())
    }

    /// Best-effort reclaim SDK-managed secrets after a sandbox reaches a terminal state or its
    /// ephemeral row is deleted (covers both current runtimes and older `msb` binaries).
    pub(super) async fn reclaim_terminal_managed_secrets(
        &self,
        sandbox_id: i32,
        before_config: &str,
        before_active_config: Option<&str>,
        before_caller_overrides: Option<&str>,
    ) {
        let before_all = ManagedSecretRefs::from_row(
            Some(before_config),
            before_active_config,
            before_caller_overrides,
        );
        if before_all.is_empty() {
            return;
        }

        let Ok(pools) = self.db().await else {
            return;
        };
        let current = match sandbox_query(pools.read()).await {
            Ok(query) => query
                .filter(sandbox::Column::Id.eq(sandbox_id))
                .one(pools.read())
                .await
                .ok(),
            Err(_) => None,
        };
        let stale = match current {
            // Ephemeral row was removed by runtime teardown.
            Some(None) => before_all,
            // Persistent row is now terminal: reclaim any active_config refs superseded by desired config.
            Some(Some(row)) if !row.status.has_active_runtime_state() => {
                let Some(active_json) = before_active_config else {
                    return;
                };
                let before_active = ManagedSecretRefs::from_json(active_json);
                if before_active.is_empty() {
                    return;
                }

                let retained = ManagedSecretRefs::from_row(
                    Some(&row.config),
                    row.active_config.as_deref(),
                    row.caller_config_overrides.as_deref(),
                );
                before_active.difference(&retained)
            }
            _ => return,
        };

        self.managed_secrets().cleanup(stale).await;
    }

    /// Distinguish a genuinely unreachable live runtime from one already in its
    /// exit observer (which unlinks its agent socket before updating SQLite and
    /// releasing its lifecycle lock at `_exit`).
    async fn wait_for_exiting_owner_after_dispatch_error(
        &self,
        name: &str,
        model: &sandbox::Model,
        run_id: Option<i32>,
        error: &MicrosandboxError,
        #[cfg(windows)] owner: Option<&crate::runtime::ownership::RecordedOwner>,
    ) -> MicrosandboxResult<bool> {
        if matches!(error, MicrosandboxError::SandboxReplaced { .. }) {
            return Ok(false);
        }
        if crate::sandbox::pause::projected_status(self, name, model.status).await
            == SandboxStatus::Paused
        {
            return Ok(false);
        }

        let run_dir = self.config().run_dir();
        let deadline = tokio::time::Instant::now() + DISPATCH_EXIT_GRACE;
        loop {
            #[cfg(windows)]
            let legacy_alive = owner
                .filter(|owner| !owner.lifecycle_lock)
                .and_then(|owner| owner.process.as_ref())
                .map(|process| process.alive())
                .transpose()?
                .unwrap_or(false);
            #[cfg(not(windows))]
            let legacy_alive = false;
            if try_acquire_lifecycle_guard(&run_dir, name)?.is_some() && !legacy_alive {
                return Ok(true);
            }

            let pools = self.db().await?;
            let current = microsandbox_db::catalog::sandbox_query(pools.read())
                .await?
                .filter(sandbox::Column::Id.eq(model.id))
                .one(pools.read())
                .await?;
            let latest = self.latest_stop_run(model.id).await?;
            let terminal_sandbox = match current {
                None => model.ephemeral,
                Some(current) => matches!(
                    current.status,
                    SandboxStatus::Created | SandboxStatus::Stopped | SandboxStatus::Crashed
                ),
            };
            let terminal_run = run_id.is_some()
                && latest.as_ref().map(|run| run.id) == run_id
                && latest
                    .as_ref()
                    .is_some_and(|run| run.status == run::RunStatus::Terminated);
            if terminal_sandbox || terminal_run {
                return Ok(true);
            }

            if tokio::time::Instant::now() >= deadline {
                return Ok(false);
            }
            tokio::time::sleep(DISPATCH_EXIT_POLL_INTERVAL).await;
        }
    }

    async fn latest_stop_run(&self, id: i32) -> MicrosandboxResult<Option<run::Model>> {
        Ok(run::Entity::find()
            .filter(run::Column::SandboxId.eq(id))
            .order_by_desc(run::Column::Id)
            .one(self.db().await?.read())
            .await?)
    }

    async fn wait_stop_complete(
        &self,
        name: &str,
        id: i32,
        run_id: Option<i32>,
        ephemeral: bool,
        transition_timeout: Option<Duration>,
        #[cfg(windows)] owner: Option<crate::runtime::ownership::RecordedOwner>,
    ) -> MicrosandboxResult<()> {
        let run_dir = self.config().run_dir();
        // Retain the pre-dispatch process object even if ephemeral teardown deletes its record.
        loop {
            let transition = Self::acquire_sandbox_transition_guard_with_timeout(
                &run_dir,
                name,
                transition_timeout,
            )
            .await?;
            // Reconcile a crashed owner using the existing recovery rules before inspecting the
            // selected run. A reused name or restarted run must never redirect this operation.
            let model = match self.sandbox_handle_state_owned(name, Some(id), true).await {
                Ok((model, _)) => Some(model),
                Err(MicrosandboxError::SandboxNotFound(_)) if ephemeral => None,
                Err(error) => return Err(error),
            };
            let latest = self.latest_stop_run(id).await?;
            // Ephemeral teardown can delete the row between the two reads above, and its runs
            // go with it (cascade). A run that vanished is that removal, not a restart.
            let model = model.filter(|_| !(ephemeral && run_id.is_some() && latest.is_none()));
            if model.is_some() && latest.as_ref().map(|run| run.id) != run_id {
                return Err(MicrosandboxError::Runtime(format!(
                    "sandbox {name:?} (id {id}) restarted while stopping run {run_id:?}; refusing to follow run {:?}",
                    latest.as_ref().map(|run| run.id)
                )));
            }
            #[cfg(windows)]
            let process_released = !owner
                .as_ref()
                .and_then(|owner| {
                    let process = owner.process.as_ref()?;
                    // Modern runtimes hold the lifecycle lock, but `_exit()` closes the
                    // Windows handle table incrementally: the lock handle can close before
                    // branch RAM or disk handles are released. Still wait for the recorded
                    // child process object to signal exit (never self in unit-test fixtures).
                    (!owner.lifecycle_lock || process.pid() != std::process::id() as i32)
                        .then_some(process)
                })
                .map(|process| process.alive())
                .transpose()?
                .unwrap_or(false);
            #[cfg(not(windows))]
            let process_released = true;
            if process_released
                && let Some(_ownership) = try_acquire_lifecycle_guard(&run_dir, name)?
            {
                // Both guards fence cooperative restart/removal. Windows additionally
                // requires the retained process object to exit so kernel handle teardown
                // finishes releasing branch memory and disk locks before stop returns.
                let _disk_guards = if let Some(model) = model.as_ref() {
                    let config: crate::sandbox::SandboxConfig =
                        serde_json::from_str::<SandboxConfig>(&model.config)?;
                    match crate::runtime::owned_volumes::try_acquire_disk_guards(
                        &self.sandboxes_dir().join(name),
                        &config.spec.mounts,
                    )? {
                        Some(guards) => guards,
                        None => {
                            drop(_ownership);
                            drop(transition);
                            tokio::time::sleep(Duration::from_millis(1)).await;
                            continue;
                        }
                    }
                } else {
                    Vec::new()
                };
                if let Some(model) = model {
                    let terminal = matches!(
                        model.status,
                        SandboxStatus::Created | SandboxStatus::Stopped | SandboxStatus::Crashed
                    ) && latest
                        .as_ref()
                        .is_none_or(|run| run.status == run::RunStatus::Terminated);
                    if !terminal {
                        // A crashed runtime may not have published its terminal row. Ownership
                        // and owned-disk release prove completion even if its PID is recycled.
                        let (status, reason) = Self::stale_runtime_terminal_state(model.status);
                        Self::mark_sandbox_runtime_stale(
                            self.db().await?.write(),
                            id,
                            run_id,
                            status,
                            reason,
                        )
                        .await?;
                    }
                }
                // VM teardown uses _exit(), which bypasses Rust drop guards. Only retry
                // cache reclamation after runtime ownership is gone; surviving source,
                // paused-child and pending-handoff locks still protect shared generations.
                // Release sandbox ownership before scheduling unrelated cache I/O. A slow
                // sweep must not delay restart/removal or occupy an async runtime worker.
                drop(_disk_guards);
                drop(_ownership);
                drop(transition);
                schedule_stopped_memory_sweep(self.clone(), name);
                return Ok(());
            }
            drop(transition);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Drop for StopMemorySweepRegistration {
    fn drop(&mut self) {
        // Clear the registration if its Tokio runtime shuts down mid-traversal.
        // Never remove a newer worker registered for the same root.
        let mut sweeps = STOP_MEMORY_SWEEPS
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if sweeps
            .get(&self.root)
            .is_some_and(|sweep| Arc::ptr_eq(&sweep.token, &self.token))
            && let Some(sweep) = sweeps.remove(&self.root)
        {
            sweep.finished.send_replace(true);
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Read only the RAM reference; unrelated disk payloads can already be gone on stop.
/// An invalid or stale descriptor is harmless because the full sweep still runs.
fn branch_memory_for_stop(sandbox: &Path, root: &Path) -> Option<LocalMemory> {
    let state_path = sandbox.join(".branch-restore").join("branch.json");
    let metadata = std::fs::symlink_metadata(&state_path).ok()?;
    if !metadata.is_file() || metadata.len() > BRANCH_STATE_LIMIT {
        return None;
    }
    let mut bytes = Vec::new();
    std::fs::File::open(&state_path)
        .ok()?
        .take(BRANCH_STATE_LIMIT + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > BRANCH_STATE_LIMIT {
        return None;
    }
    let reference: BranchMemoryReference = serde_json::from_slice(&bytes).ok()?;
    if reference.memory.memfd_lease.is_some() {
        return None;
    }
    let branches = root.join("branches");
    let metadata = std::fs::symlink_metadata(&branches).ok()?;
    #[cfg(windows)]
    let reparse = {
        use std::os::windows::fs::MetadataExt;
        metadata.file_attributes() & 0x400 != 0
    };
    #[cfg(not(windows))]
    let reparse = metadata.file_type().is_symlink();
    if !metadata.is_dir() || reparse || reference.memory.path.parent() != Some(branches.as_path()) {
        return None;
    }
    let file_name = reference.memory.path.file_name()?.to_str()?;
    let (identity, page_size) = file_name.strip_suffix(".ram")?.rsplit_once('-')?;
    if identity != reference.id
        || identity.is_empty()
        || identity.len() > 128
        || !identity
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        || !page_size
            .parse::<u64>()
            .is_ok_and(|size| size.is_power_of_two())
    {
        return None;
    }
    Some(reference.memory)
}

fn schedule_stopped_memory_sweep(local: LocalContext, name: &str) {
    let root = local.cache_dir().join("memory");
    let target = Some(StoppedMemoryTarget {
        directory: local.sandboxes_dir().join(name),
        context: Some(local),
    });
    let session = Mutex::new(microsandbox_runtime::checkpoint::MemoryPruneSession::default());
    schedule_memory_cleanup(root, target, move |root| {
        let options = microsandbox_runtime::checkpoint::MemoryPruneOptions {
            branches_only: true,
            max_entries: Some(256),
            ..Default::default()
        };
        let mut session = session.lock().unwrap_or_else(|error| error.into_inner());
        match session.prune(root, &options) {
            Ok(report) => report.truncated,
            Err(error) => {
                tracing::debug!(%error, "deferred stopped sandbox memory cleanup");
                false
            }
        }
    });
}

#[cfg(test)]
fn schedule_stopped_memory_sweep_with(
    root: PathBuf,
    target: Option<PathBuf>,
    sweep: impl Fn(&Path) -> bool + Send + Sync + 'static,
) {
    schedule_memory_cleanup(
        root,
        target.map(|directory| StoppedMemoryTarget {
            directory,
            context: None,
        }),
        sweep,
    );
}

fn schedule_memory_cleanup(
    root: PathBuf,
    target: Option<StoppedMemoryTarget>,
    sweep: impl Fn(&Path) -> bool + Send + Sync + 'static,
) {
    let token = {
        let mut sweeps = STOP_MEMORY_SWEEPS
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(active) = sweeps.get_mut(&root) {
            // A new stop can release an entry already visited by this traversal.
            // Remember it for a complete follow-up traversal.
            active.pending = true;
            active.targets.extend(target);
            return;
        }
        let token = Arc::new(());
        let (finished, _) = watch::channel(false);
        sweeps.insert(
            root.clone(),
            StopMemorySweep {
                token: Arc::clone(&token),
                pending: false,
                targets: target.into_iter().collect(),
                finished,
            },
        );
        token
    };
    let sweep = Arc::new(sweep);
    let registration = StopMemorySweepRegistration {
        root: root.clone(),
        token,
    };

    tokio::spawn(async move {
        // Own the guard before the first poll so runtime shutdown cannot strand this root.
        let _registration = registration;
        let mut deferred = Vec::<StoppedMemoryTarget>::new();
        let mut scan_memory = true;
        loop {
            let targets = {
                let mut sweeps = STOP_MEMORY_SWEEPS
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                sweeps
                    .get_mut(&root)
                    .map(|active| std::mem::take(&mut active.targets))
                    .unwrap_or_default()
            };
            scan_memory |= !targets.is_empty();
            for target in &targets {
                if !deferred
                    .iter()
                    .any(|queued| queued.directory == target.directory)
                {
                    deferred.push(target.clone());
                }
            }
            let mut retry = Vec::new();
            for target in deferred {
                if let Some(local) = &target.context
                    && let Some(source) =
                        target.directory.file_name().and_then(|name| name.to_str())
                {
                    match release_store_objects(local, source).await {
                        Ok(StoreCleanup::Deferred) => retry.push(target),
                        Ok(StoreCleanup::Finished) => {}
                        Err(error) => {
                            // Filesystem/catalog errors need operator attention, not an
                            // endless retry loop that prevents CLI stop from returning.
                            tracing::warn!(%error, source, "stopped sandbox checkpoint cleanup failed");
                        }
                    }
                }
            }
            deferred = retry;
            let scan_root = root.clone();
            let scan = Arc::clone(&sweep);
            let truncated = if scan_memory {
                match tokio::task::spawn_blocking(move || {
                    for sandbox in targets {
                        if let Some(memory) = branch_memory_for_stop(&sandbox.directory, &scan_root)
                            && let Err(error) = memory.evict()
                        {
                            tracing::debug!(%error, "targeted stopped sandbox memory cleanup");
                        }
                    }
                    scan(&scan_root)
                })
                .await
                {
                    Ok(truncated) => truncated,
                    Err(error) => {
                        tracing::debug!(%error, "stopped sandbox memory cleanup worker failed");
                        false
                    }
                }
            } else {
                false
            };
            // Each filesystem pass remains bounded, but draining the cursor has no
            // 30-second gaps. Keep a stop's pending bit until a full pass ends.
            let (again, next_scan) = {
                let mut sweeps = STOP_MEMORY_SWEEPS
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                if truncated {
                    (true, true)
                } else if let Some(active) = sweeps.get_mut(&root)
                    && active.pending
                {
                    active.pending = false;
                    (true, true)
                } else if !deferred.is_empty() {
                    // Keep capture/transition contention queued without repeatedly
                    // scanning the RAM cache or spinning while an archive is written.
                    (true, false)
                } else {
                    // Remove under the same lock used by new stops. Otherwise a
                    // stop arriving between this check and Drop could be lost.
                    if let Some(active) = sweeps.remove(&root) {
                        active.finished.send_replace(true);
                    }
                    (false, false)
                }
            };
            if again {
                scan_memory = next_scan;
                if scan_memory {
                    tokio::task::yield_now().await;
                } else {
                    tokio::time::sleep(STORE_CLEANUP_RETRY_INTERVAL).await;
                }
                continue;
            }
            // Registration drop is the cancellation fallback.
            break;
        }
    });
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::sync::{
        Condvar,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    use sea_orm::Set;
    use tokio::sync::Notify;

    use super::*;
    use crate::sandbox::SandboxConfig;

    #[tokio::test]
    async fn completed_stop_retries_checkpoint_store_cleanup_and_preserves_recovery_links() {
        use microsandbox_image::checkpoint::LocalObjectStore;
        let (_home, local, id, run_id) = fixture("checkpoint-stop").await;
        let sandbox = local.sandboxes_dir().join("checkpoint-stop");
        let store = LocalObjectStore::open(sandbox.join("checkpoint-store")).unwrap();
        let orphan = store.object_path(&store.put_bytes(b"removed snapshot").unwrap());
        let recovery = store.object_path(&store.put_bytes(b"recovery").unwrap());
        let capture = sandbox.join("checkpoints/checkpoint_recovery");
        std::fs::create_dir_all(&capture).unwrap();
        std::fs::hard_link(&recovery, capture.join("object")).unwrap();
        let runtime = try_acquire_lifecycle_guard(&local.config().run_dir(), "checkpoint-stop")
            .unwrap()
            .unwrap();
        crate::context::local::snapshot::deletion::release_store_objects(&local, "checkpoint-stop")
            .await
            .unwrap();
        assert!(orphan.exists());
        drop(runtime);

        local
            .wait_stop_complete(
                "checkpoint-stop",
                id,
                Some(run_id),
                false,
                None,
                #[cfg(windows)]
                None,
            )
            .await
            .unwrap();
        local.finish_stopped_memory_cleanup().await;

        assert!(!orphan.exists());
        assert!(recovery.exists());
        assert_eq!(std::fs::read(capture.join("object")).unwrap(), b"recovery");
    }

    #[tokio::test]
    async fn checkpoint_store_cleanup_retries_contended_locks_without_another_stop() {
        use microsandbox_image::checkpoint::LocalObjectStore;
        use microsandbox_runtime::ipc::{
            try_acquire_snapshot_lineage_guard, try_acquire_transition_guard,
        };

        for capture in [false, true] {
            let (_home, local, _, _) = fixture("checkpoint-retry").await;
            let directory = local.sandboxes_dir().join("checkpoint-retry");
            let store = LocalObjectStore::open(directory.join("checkpoint-store")).unwrap();
            let orphan = store.object_path(&store.put_bytes(b"removed snapshot").unwrap());
            let recovery = store.object_path(&store.put_bytes(b"recovery").unwrap());
            let retained = directory.join("recovery-object");
            std::fs::hard_link(&recovery, &retained).unwrap();
            let run_dir = local.config().run_dir();
            let owner = if capture {
                try_acquire_snapshot_lineage_guard(&run_dir, "checkpoint-retry")
            } else {
                try_acquire_transition_guard(&run_dir, "checkpoint-retry")
            }
            .unwrap()
            .unwrap();
            let attempted = Arc::new(Notify::new());
            let scans = Arc::new(AtomicUsize::new(0));
            schedule_memory_cleanup(
                local.cache_dir().join("memory"),
                Some(StoppedMemoryTarget {
                    directory,
                    context: Some(local.clone()),
                }),
                {
                    let attempted = Arc::clone(&attempted);
                    let scans = Arc::clone(&scans);
                    move |_| {
                        scans.fetch_add(1, Ordering::SeqCst);
                        attempted.notify_one();
                        false
                    }
                },
            );
            // The memory scan follows the store attempt, proving that cleanup encountered
            // the held lock before publication/transition ownership is released.
            tokio::time::timeout(Duration::from_secs(5), attempted.notified())
                .await
                .unwrap();
            assert!(orphan.exists());
            tokio::time::sleep(STORE_CLEANUP_RETRY_INTERVAL * 2).await;
            assert_eq!(scans.load(Ordering::SeqCst), 1, "retry rescanned RAM cache");
            drop(owner);
            tokio::time::timeout(
                Duration::from_secs(5),
                local.finish_stopped_memory_cleanup(),
            )
            .await
            .unwrap();
            assert!(!orphan.exists(), "contended cleanup request was discarded");
            assert!(recovery.exists());
            assert_eq!(std::fs::read(retained).unwrap(), b"recovery");
        }
    }

    #[tokio::test]
    async fn checkpoint_store_retry_stops_when_runtime_restarts_during_publication() {
        use microsandbox_image::checkpoint::LocalObjectStore;
        use microsandbox_runtime::ipc::try_acquire_snapshot_lineage_guard;

        // Exercise each independent owner signal, including a live legacy process
        // with no lifecycle lock and a current runtime before its status is published.
        for owner_kind in 0..3 {
            let (_home, local, id, _) = fixture("checkpoint-retry-restart").await;
            let directory = local.sandboxes_dir().join("checkpoint-retry-restart");
            let store = LocalObjectStore::open(directory.join("checkpoint-store")).unwrap();
            let object = store.object_path(&store.put_bytes(b"runtime baseline").unwrap());
            let run_dir = local.config().run_dir();
            let capture = try_acquire_snapshot_lineage_guard(&run_dir, "checkpoint-retry-restart")
                .unwrap()
                .unwrap();
            let attempted = Arc::new(Notify::new());
            schedule_memory_cleanup(
                local.cache_dir().join("memory"),
                Some(StoppedMemoryTarget {
                    directory,
                    context: Some(local.clone()),
                }),
                {
                    let attempted = Arc::clone(&attempted);
                    move |_| {
                        attempted.notify_one();
                        false
                    }
                },
            );
            tokio::time::timeout(Duration::from_secs(5), attempted.notified())
                .await
                .unwrap();
            let runtime = if owner_kind == 0 {
                Some(
                    try_acquire_lifecycle_guard(&run_dir, "checkpoint-retry-restart")
                        .unwrap()
                        .unwrap(),
                )
            } else {
                if owner_kind == 1 {
                    LocalContext::update_sandbox_status(
                        local.db().await.unwrap().write(),
                        id,
                        SandboxStatus::Running,
                    )
                    .await
                    .unwrap();
                } else {
                    run::Entity::insert(run::ActiveModel {
                        sandbox_id: Set(id),
                        pid: Set(Some(std::process::id() as i32)),
                        status: Set(run::RunStatus::Running),
                        ..Default::default()
                    })
                    .exec(local.db().await.unwrap().write())
                    .await
                    .unwrap();
                }
                None
            };
            // Keep capture ownership held: cleanup must notice the restart before
            // waiting for publication, and the CLI drain must complete promptly.
            tokio::time::timeout(
                Duration::from_secs(5),
                local.finish_stopped_memory_cleanup(),
            )
            .await
            .unwrap();
            assert!(object.exists());
            drop(runtime);
            drop(capture);
        }
    }

    #[tokio::test]
    async fn deferred_checkpoint_store_cleanup_rechecks_a_restarted_runtime() {
        use microsandbox_image::checkpoint::LocalObjectStore;
        let (_home, local, _, _) = fixture("checkpoint-restart").await;
        let store = LocalObjectStore::open(
            local
                .sandboxes_dir()
                .join("checkpoint-restart/checkpoint-store"),
        )
        .unwrap();
        let object = store.object_path(&store.put_bytes(b"new runtime baseline").unwrap());
        let runtime = try_acquire_lifecycle_guard(&local.config().run_dir(), "checkpoint-restart")
            .unwrap()
            .unwrap();
        schedule_stopped_memory_sweep(local.clone(), "checkpoint-restart");
        local.finish_stopped_memory_cleanup().await;
        assert!(object.exists());
        drop(runtime);
        schedule_stopped_memory_sweep(local.clone(), "checkpoint-restart");
        local.finish_stopped_memory_cleanup().await;
        assert!(!object.exists());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stopped_memory_sweeps_coalesce_without_blocking_other_roots() {
        let home = tempfile::tempdir().unwrap();
        let root = home.path().join("first");
        let other_root = home.path().join("second");
        let started = Arc::new(Notify::new());
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let scans = Arc::new(AtomicUsize::new(0));
        let unexpected = Arc::new(AtomicUsize::new(0));
        schedule_stopped_memory_sweep_with(root.clone(), None, {
            let started = Arc::clone(&started);
            let release = Arc::clone(&release);
            let scans = Arc::clone(&scans);
            move |_| {
                let number = scans.fetch_add(1, Ordering::SeqCst);
                started.notify_one();
                if number == 0 {
                    let (lock, ready) = &*release;
                    let mut released = lock.lock().unwrap();
                    while !*released {
                        released = ready.wait(released).unwrap();
                    }
                }
                false
            }
        });
        tokio::time::timeout(Duration::from_secs(2), started.notified())
            .await
            .unwrap();

        // A burst while the first scan is blocked must request only one trailing pass.
        for _ in 0..100 {
            schedule_stopped_memory_sweep_with(root.clone(), None, {
                let unexpected = Arc::clone(&unexpected);
                move |_| {
                    unexpected.fetch_add(1, Ordering::SeqCst);
                    false
                }
            });
        }
        assert_eq!(scans.load(Ordering::SeqCst), 1);

        // The per-root limit must not serialize an unrelated cache root.
        let other_started = Arc::new(Notify::new());
        schedule_stopped_memory_sweep_with(other_root, None, {
            let other_started = Arc::clone(&other_started);
            move |_| {
                other_started.notify_one();
                false
            }
        });
        tokio::time::timeout(Duration::from_secs(2), other_started.notified())
            .await
            .unwrap();

        let (lock, ready) = &*release;
        *lock.lock().unwrap() = true;
        ready.notify_one();
        tokio::time::timeout(Duration::from_secs(2), started.notified())
            .await
            .unwrap();
        assert_eq!(scans.load(Ordering::SeqCst), 2);
        assert_eq!(unexpected.load(Ordering::SeqCst), 0);
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if !STOP_MEMORY_SWEEPS.lock().unwrap().contains_key(&root) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(scans.load(Ordering::SeqCst), 2);

        // A later stop starts a fresh worker after the previous traversal ends.
        let fresh = Arc::new(Notify::new());
        schedule_stopped_memory_sweep_with(root, None, {
            let fresh = Arc::clone(&fresh);
            move |_| {
                fresh.notify_one();
                false
            }
        });
        tokio::time::timeout(Duration::from_secs(2), fresh.notified())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn stopped_memory_sweep_finishes_a_large_bounded_traversal() {
        use microsandbox_utils::process_lock::lock_shared;

        let home = tempfile::tempdir().unwrap();
        let root = home.path().join("memory");
        let branches = root.join("branches");
        std::fs::create_dir_all(&branches).unwrap();
        let mut pins = Vec::new();
        for id in 0..611 {
            let path = branches.join(format!("branch-{id:04}-4096.ram"));
            std::fs::write(&path, [7_u8]).unwrap();
            std::fs::File::create(path.with_extension("handoff-lock")).unwrap();
            if id < 10 {
                let pin = std::fs::File::open(&path).unwrap();
                lock_shared(&pin).unwrap();
                pins.push(pin);
            }
        }

        let passes = Arc::new(AtomicUsize::new(0));
        schedule_stopped_memory_sweep_with(root.clone(), None, {
            let passes = Arc::clone(&passes);
            move |root| {
                let report = microsandbox_runtime::checkpoint::prune_memory_cache(
                    root,
                    &microsandbox_runtime::checkpoint::MemoryPruneOptions {
                        branches_only: true,
                        max_entries: Some(256),
                        ..Default::default()
                    },
                )
                .unwrap();
                passes.fetch_add(1, Ordering::SeqCst);
                report.truncated
            }
        });
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if !STOP_MEMORY_SWEEPS.lock().unwrap().contains_key(&root) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();

        // The first 512 directory positions cannot cover 611 RAM files, let alone
        // their lock files. A full traversal removes every unpinned generation.
        assert!(passes.load(Ordering::SeqCst) >= 5);
        for id in 0..611 {
            let path = branches.join(format!("branch-{id:04}-4096.ram"));
            assert_eq!(path.exists(), id < 10, "{}", path.display());
        }
        assert_eq!(pins.len(), 10);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cli_drain_waits_for_a_scheduled_sweep() {
        let (_home, backend, _, _) = fixture("drain").await;
        let root = backend.cache_dir().join("memory");
        let started = Arc::new(Notify::new());
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        schedule_stopped_memory_sweep_with(root.clone(), None, {
            let started = Arc::clone(&started);
            let release = Arc::clone(&release);
            move |_| {
                started.notify_one();
                let (lock, ready) = &*release;
                let mut released = lock.lock().unwrap();
                while !*released {
                    released = ready.wait(released).unwrap();
                }
                false
            }
        });
        tokio::time::timeout(Duration::from_secs(2), started.notified())
            .await
            .unwrap();
        let drain = backend.finish_stopped_memory_cleanup();
        tokio::pin!(drain);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut drain)
                .await
                .is_err()
        );
        let (lock, ready) = &*release;
        *lock.lock().unwrap() = true;
        ready.notify_one();
        tokio::time::timeout(Duration::from_secs(2), drain)
            .await
            .unwrap();
        assert!(!STOP_MEMORY_SWEEPS.lock().unwrap().contains_key(&root));
    }

    #[tokio::test]
    async fn targeted_eviction_rejects_a_branch_reference_outside_the_cache() {
        let (_home, backend, _, _) = fixture("target").await;
        let root = backend.cache_dir().join("memory");
        let branches = root.join("branches");
        std::fs::create_dir_all(&branches).unwrap();
        let sandbox = backend.sandboxes_dir().join("target");
        let closure = sandbox.join(".branch-restore");
        std::fs::create_dir_all(&closure).unwrap();
        let id = "branch_test";
        let path = branches.join(format!("{id}-4096.ram"));
        std::fs::write(&path, [7_u8]).unwrap();
        std::fs::write(path.with_extension("handoff-lock"), []).unwrap();
        let memory = LocalMemory {
            path: path.clone(),
            memfd_lease: None,
            regions: Vec::new(),
            generation: 1,
            topology: 1,
        };
        let state = serde_json::json!({ "id": id, "memory": memory });
        std::fs::write(closure.join("branch.json"), state.to_string()).unwrap();
        assert_eq!(branch_memory_for_stop(&sandbox, &root).unwrap().path, path);
        let observed = Arc::new(AtomicBool::new(false));
        schedule_stopped_memory_sweep_with(root.clone(), Some(sandbox.clone()), {
            let path = path.clone();
            let observed = Arc::clone(&observed);
            move |_| {
                observed.store(!path.exists(), Ordering::SeqCst);
                false
            }
        });
        backend.finish_stopped_memory_cleanup().await;
        assert!(
            observed.load(Ordering::SeqCst),
            "exact eviction precedes the scan"
        );

        let outside = sandbox.join("outside.ram");
        std::fs::write(&outside, [9_u8]).unwrap();
        let state = serde_json::json!({
            "id": id,
            "memory": LocalMemory { path: outside.clone(), ..memory }
        });
        std::fs::write(closure.join("branch.json"), state.to_string()).unwrap();
        assert!(branch_memory_for_stop(&sandbox, &root).is_none());
        schedule_stopped_memory_sweep_with(root, Some(sandbox), |_| false);
        backend.finish_stopped_memory_cleanup().await;
        assert!(outside.exists());
    }

    #[test]
    fn stopped_memory_sweep_registration_clears_on_runtime_shutdown() {
        for wait_for_start in [false, true] {
            let home = tempfile::tempdir().unwrap();
            let root = home.path().join("memory");
            let started = Arc::new(Notify::new());
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();

            runtime.block_on(async {
                schedule_stopped_memory_sweep_with(root.clone(), None, {
                    let started = Arc::clone(&started);
                    move |_| {
                        started.notify_one();
                        false
                    }
                });

                if wait_for_start {
                    tokio::time::timeout(Duration::from_secs(2), started.notified())
                        .await
                        .unwrap();
                }
            });
            drop(runtime);
            assert!(!STOP_MEMORY_SWEEPS.lock().unwrap().contains_key(&root));
        }
    }

    async fn fixture(name: &str) -> (tempfile::TempDir, LocalContext, i32, i32) {
        let home = tempfile::tempdir().unwrap();
        let backend = crate::test_support::local_backend_builder(home.path())
            .build()
            .unwrap();
        let config = SandboxConfig {
            spec: microsandbox_types::SandboxSpec {
                name: name.into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let pools = backend.db().await.unwrap();
        let id = LocalContext::insert_sandbox_record(pools.write(), &config)
            .await
            .unwrap();
        LocalContext::update_sandbox_status(pools.write(), id, SandboxStatus::Stopped)
            .await
            .unwrap();
        let run_id = run::Entity::insert(run::ActiveModel {
            sandbox_id: Set(id),
            // A visible PID cannot substitute for the runtime's ownership lock.
            pid: Set(Some(std::process::id() as i32)),
            status: Set(run::RunStatus::Terminated),
            ..Default::default()
        })
        .exec(pools.write())
        .await
        .unwrap()
        .last_insert_id;
        #[cfg(windows)]
        {
            // This fixture models a current runtime whose lifecycle lock is authoritative.
            let directory = backend.sandboxes_dir().join(name).join("runtime");
            std::fs::create_dir_all(&directory).unwrap();
            let run = backend.latest_stop_run(id).await.unwrap().unwrap();
            crate::runtime::ownership::RuntimeProcess::capture(std::process::id() as i32)
                .unwrap()
                .unwrap()
                .publish(&directory, &run, true)
                .unwrap();
        }
        (home, backend, id, run_id)
    }

    async fn owned_disk_fixture(
        name: &str,
    ) -> (
        tempfile::TempDir,
        LocalContext,
        i32,
        i32,
        Vec<crate::sandbox::VolumeMount>,
    ) {
        let (home, backend, id, run_id) = fixture(name).await;
        let mounts: Vec<_> = ["/data", "/logs"]
            .into_iter()
            .map(|guest| {
                crate::sandbox::MountBuilder::new(guest)
                    .owned_with(|owned| owned.disk().size(1_u32))
                    .build()
                    .unwrap()
            })
            .collect();
        let config = SandboxConfig {
            spec: microsandbox_types::SandboxSpec {
                name: name.into(),
                mounts: mounts.clone(),
                ..Default::default()
            },
            ..Default::default()
        };
        sandbox::Entity::update_many()
            .col_expr(
                sandbox::Column::Config,
                sea_orm::sea_query::Expr::value(serde_json::to_string(&config).unwrap()),
            )
            .filter(sandbox::Column::Id.eq(id))
            .exec(backend.db().await.unwrap().write())
            .await
            .unwrap();
        for mount in &mounts {
            let directory = backend
                .sandboxes_dir()
                .join(name)
                .join("owned-volumes")
                .join(microsandbox_types::owned_volume_mount_id(mount.guest()));
            std::fs::create_dir_all(directory).unwrap();
            crate::runtime::owned_volumes::disk_lock_path(
                &backend.sandboxes_dir().join(name),
                mount.guest(),
            )
            .unwrap();
            #[cfg(windows)]
            {
                let marker = crate::runtime::owned_volumes::disk_lock_path(
                    &backend.sandboxes_dir().join(name),
                    mount.guest(),
                )
                .unwrap();
                drop(
                    std::fs::File::create(
                        crate::runtime::spawn::windows_disk_lock_path(&marker).unwrap(),
                    )
                    .unwrap(),
                );
            }
        }
        (home, backend, id, run_id, mounts)
    }

    #[tokio::test]
    async fn stop_waits_for_every_owned_disk_after_lifecycle_release() {
        use crate::context::Context;
        use crate::runtime::owned_volumes::try_acquire_disk_guards;
        let (_home, backend, _, _, mounts) = owned_disk_fixture("disk-teardown").await;
        let directory = backend.sandboxes_dir().join("disk-teardown");
        let mut disks = try_acquire_disk_guards(&directory, &mounts)
            .unwrap()
            .unwrap();
        // Deterministically reproduce the kernel trace's critical state: terminal row and
        // available lifecycle lock, but disk descriptors still owned by an exiting worker.
        let lifecycle = try_acquire_lifecycle_guard(&backend.config().run_dir(), "disk-teardown")
            .unwrap()
            .unwrap();
        drop(lifecycle);
        let backend: std::sync::Arc<dyn Context> = std::sync::Arc::new(backend);
        let handle = backend
            .sandbox_ops()
            .get(backend.clone(), "disk-teardown")
            .await
            .unwrap();
        for _ in 0..2 {
            assert!(matches!(
                handle.stop_with_timeout(Duration::from_millis(20)).await,
                Err(MicrosandboxError::StopTimeout { .. })
            ));
            assert!(
                try_acquire_disk_guards(&directory, &mounts)
                    .unwrap()
                    .is_none()
            );
            // Releasing just one device is insufficient; both must be available.
            disks.pop();
        }
        handle.stop().await.unwrap();
        assert_eq!(
            try_acquire_disk_guards(&directory, &mounts)
                .unwrap()
                .unwrap()
                .len(),
            2
        );
        handle.remove().await.unwrap();
    }

    #[tokio::test]
    async fn cancelled_disk_teardown_stop_preserves_locks_and_rejects_new_run() {
        use crate::runtime::owned_volumes::try_acquire_disk_guards;
        let (_home, backend, id, run_id, mounts) = owned_disk_fixture("disk-new-run").await;
        let directory = backend.sandboxes_dir().join("disk-new-run");
        let owner = try_acquire_disk_guards(&directory, &mounts)
            .unwrap()
            .unwrap();
        assert!(
            tokio::time::timeout(
                Duration::from_millis(20),
                backend.wait_stop_complete(
                    "disk-new-run",
                    id,
                    Some(run_id),
                    false,
                    None,
                    #[cfg(windows)]
                    None,
                )
            )
            .await
            .is_err()
        );
        assert!(
            try_acquire_disk_guards(&directory, &mounts)
                .unwrap()
                .is_none()
        );
        run::Entity::insert(run::ActiveModel {
            sandbox_id: Set(id),
            status: Set(run::RunStatus::Terminated),
            ..Default::default()
        })
        .exec(backend.db().await.unwrap().write())
        .await
        .unwrap();
        let error = backend
            .wait_stop_complete(
                "disk-new-run",
                id,
                Some(run_id),
                false,
                None,
                #[cfg(windows)]
                None,
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("refusing to follow run"));
        drop(owner);
    }

    #[tokio::test]
    async fn terminal_database_does_not_complete_stop_until_runtime_releases_ownership() {
        let (_home, backend, id, _) = fixture("delayed-teardown").await;
        let ownership =
            try_acquire_lifecycle_guard(&backend.config().run_dir(), "delayed-teardown")
                .unwrap()
                .unwrap();
        assert!(
            tokio::time::timeout(
                Duration::from_millis(80),
                backend.stop_complete("delayed-teardown", id, false)
            )
            .await
            .is_err()
        );
        assert!(
            try_acquire_lifecycle_guard(&backend.config().run_dir(), "delayed-teardown")
                .unwrap()
                .is_none()
        );
        drop(ownership);
        backend
            .stop_complete("delayed-teardown", id, false)
            .await
            .unwrap();
        crate::sandbox::remove_local_persisted_sandbox(&backend, "delayed-teardown", id)
            .await
            .unwrap();
        assert!(
            sandbox::Entity::find_by_id(id)
                .one(backend.db().await.unwrap().read())
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn stopped_wait_rejects_a_new_run_of_the_same_persisted_sandbox() {
        let (_home, backend, id, run_id) = fixture("restarted").await;
        run::Entity::insert(run::ActiveModel {
            sandbox_id: Set(id),
            status: Set(run::RunStatus::Terminated),
            ..Default::default()
        })
        .exec(backend.db().await.unwrap().write())
        .await
        .unwrap();
        let error = backend
            .wait_stop_complete(
                "restarted",
                id,
                Some(run_id),
                false,
                None,
                #[cfg(windows)]
                None,
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("refusing to follow run"));
    }

    #[tokio::test]
    async fn ephemeral_wait_treats_a_vanished_run_as_removal_not_a_restart() {
        let (_home, backend, id, run_id) = fixture("ephemeral-teardown").await;
        // Teardown deleted the row after the sandbox read: its runs are already gone.
        run::Entity::delete_by_id(run_id)
            .exec(backend.db().await.unwrap().write())
            .await
            .unwrap();
        backend
            .wait_stop_complete(
                "ephemeral-teardown",
                id,
                Some(run_id),
                true,
                None,
                #[cfg(windows)]
                None,
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn ephemeral_wait_still_rejects_a_new_run() {
        let (_home, backend, id, run_id) = fixture("ephemeral-restarted").await;
        run::Entity::insert(run::ActiveModel {
            sandbox_id: Set(id),
            status: Set(run::RunStatus::Terminated),
            ..Default::default()
        })
        .exec(backend.db().await.unwrap().write())
        .await
        .unwrap();
        let error = backend
            .wait_stop_complete(
                "ephemeral-restarted",
                id,
                Some(run_id),
                true,
                None,
                #[cfg(windows)]
                None,
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("refusing to follow run"));
    }

    #[tokio::test]
    async fn persisted_wait_still_rejects_a_vanished_run() {
        let (_home, backend, id, run_id) = fixture("persisted-vanished").await;
        run::Entity::delete_by_id(run_id)
            .exec(backend.db().await.unwrap().write())
            .await
            .unwrap();
        let error = backend
            .wait_stop_complete(
                "persisted-vanished",
                id,
                Some(run_id),
                false,
                None,
                #[cfg(windows)]
                None,
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("refusing to follow run"));
    }

    #[tokio::test]
    async fn ownership_release_reconciles_a_stale_run_despite_a_visible_pid() {
        let (_home, backend, id, run_id) = fixture("stale-run").await;
        run::Entity::update_many()
            .col_expr(
                run::Column::Status,
                sea_orm::sea_query::Expr::value(run::RunStatus::Running),
            )
            .filter(run::Column::Id.eq(run_id))
            .exec(backend.db().await.unwrap().write())
            .await
            .unwrap();
        LocalContext::update_sandbox_status(
            backend.db().await.unwrap().write(),
            id,
            SandboxStatus::Running,
        )
        .await
        .unwrap();
        use crate::context::Context;
        let backend: std::sync::Arc<dyn Context> = std::sync::Arc::new(backend);
        // Exercise public Stop, including dispatch selection, not just the polling helper.
        let handle = backend
            .sandbox_ops()
            .get(backend.clone(), "stale-run")
            .await
            .unwrap();
        handle.stop().await.unwrap();
        let backend = backend.as_local().unwrap();
        assert_eq!(
            backend.latest_stop_run(id).await.unwrap().unwrap().status,
            run::RunStatus::Terminated
        );
    }

    #[tokio::test]
    async fn public_stop_zero_and_wait_timeout_preserve_runtime_ownership() {
        use crate::context::Context;
        let (_home, backend, _, _) = fixture("public-stop").await;
        let backend: std::sync::Arc<dyn Context> = std::sync::Arc::new(backend);
        let local = backend.as_local().unwrap();
        let owner = try_acquire_lifecycle_guard(&local.config().run_dir(), "public-stop")
            .unwrap()
            .unwrap();
        let handle = backend
            .sandbox_ops()
            .get(backend.clone(), "public-stop")
            .await
            .unwrap();
        for budget in [Duration::ZERO, Duration::from_millis(80)] {
            assert!(matches!(handle.stop_with_timeout(budget).await,
                Err(MicrosandboxError::StopTimeout { timeout, .. }) if timeout == budget));
            assert!(
                try_acquire_lifecycle_guard(&local.config().run_dir(), "public-stop")
                    .unwrap()
                    .is_none()
            );
        }
        // Dropping an indefinitely pending Stop future cancels only this observer.
        assert!(
            tokio::time::timeout(Duration::from_millis(80), handle.stop())
                .await
                .is_err()
        );
        assert!(
            try_acquire_lifecycle_guard(&local.config().run_dir(), "public-stop")
                .unwrap()
                .is_none()
        );
        drop(owner);
        handle.stop().await.unwrap();
        handle.remove().await.unwrap();
    }

    #[tokio::test]
    async fn public_stop_budget_includes_waiting_for_transition_ownership() {
        use crate::context::Context;
        let (_home, backend, _, _) = fixture("transition-budget").await;
        let backend: std::sync::Arc<dyn Context> = std::sync::Arc::new(backend);
        let handle = backend
            .sandbox_ops()
            .get(backend.clone(), "transition-budget")
            .await
            .unwrap();
        let local = backend.as_local().unwrap();
        let _transition = LocalContext::acquire_sandbox_transition_guard(
            &local.config().run_dir(),
            "transition-budget",
        )
        .await
        .unwrap();
        assert!(matches!(
            handle.stop_with_timeout(Duration::from_millis(30)).await,
            Err(MicrosandboxError::StopTimeout { .. })
        ));
    }

    #[tokio::test]
    async fn ephemeral_row_disappearance_still_waits_for_ownership_release() {
        let (_home, backend, id, _) = fixture("ephemeral-stop").await;
        let owner = try_acquire_lifecycle_guard(&backend.config().run_dir(), "ephemeral-stop")
            .unwrap()
            .unwrap();
        sandbox::Entity::delete_by_id(id)
            .exec(backend.db().await.unwrap().write())
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(
                Duration::from_millis(80),
                backend.stop_complete("ephemeral-stop", id, true)
            )
            .await
            .is_err()
        );
        drop(owner);
        backend
            .stop_complete("ephemeral-stop", id, true)
            .await
            .unwrap();
    }
    #[cfg(windows)]
    #[tokio::test]
    async fn legacy_terminal_row_waits_for_exact_process_even_without_its_sidecar() {
        use std::process::{Command, Stdio};
        let (_home, backend, id, run_id) = fixture("legacy-exit").await;
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "runtime::ownership::tests::ownership_child",
                "--ignored",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let process = crate::runtime::ownership::RuntimeProcess::capture(child.id() as i32)
            .unwrap()
            .unwrap();
        let directory = backend.sandboxes_dir().join("legacy-exit").join("runtime");
        run::Entity::update_many()
            .col_expr(
                run::Column::Pid,
                sea_orm::sea_query::Expr::value(child.id() as i32),
            )
            .filter(run::Column::Id.eq(run_id))
            .exec(backend.db().await.unwrap().write())
            .await
            .unwrap();
        let run = backend.latest_stop_run(id).await.unwrap().unwrap();
        process.publish(&directory, &run, false).unwrap();
        let owner = crate::runtime::ownership::recorded_owner(&directory, &run).unwrap();
        std::fs::remove_file(directory.join("sdk-process.json")).unwrap();
        let mut wait = Box::pin(backend.wait_stop_complete(
            "legacy-exit",
            id,
            Some(run_id),
            false,
            None,
            owner,
        ));
        let pending = tokio::time::timeout(Duration::from_millis(80), &mut wait)
            .await
            .is_err();
        // Always clean up the fixture before asserting, including a regression returning early.
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(
            pending,
            "a terminal row and an unused lock cannot prove legacy process exit"
        );
        tokio::time::timeout(Duration::from_secs(2), wait)
            .await
            .unwrap()
            .unwrap();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn modern_lifecycle_lock_release_still_waits_for_recorded_process_exit() {
        use std::process::{Command, Stdio};
        let (_home, backend, id, run_id) = fixture("modern-exit").await;
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "runtime::ownership::tests::ownership_child",
                "--ignored",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let process = crate::runtime::ownership::RuntimeProcess::capture(child.id() as i32)
            .unwrap()
            .unwrap();
        let directory = backend.sandboxes_dir().join("modern-exit").join("runtime");
        run::Entity::update_many()
            .col_expr(
                run::Column::Pid,
                sea_orm::sea_query::Expr::value(child.id() as i32),
            )
            .filter(run::Column::Id.eq(run_id))
            .exec(backend.db().await.unwrap().write())
            .await
            .unwrap();
        let run = backend.latest_stop_run(id).await.unwrap().unwrap();
        process.publish(&directory, &run, true).unwrap();
        let owner = crate::runtime::ownership::recorded_owner(&directory, &run).unwrap();
        let mut wait = Box::pin(backend.wait_stop_complete(
            "modern-exit",
            id,
            Some(run_id),
            false,
            None,
            owner,
        ));
        let pending = tokio::time::timeout(Duration::from_millis(80), &mut wait)
            .await
            .is_err();
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(
            pending,
            "releasing the lifecycle lock before process exit must not complete Windows stop"
        );
        tokio::time::timeout(Duration::from_secs(2), wait)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn stop_converges_when_exiting_runtime_releases_ownership_after_missing_endpoint() {
        let (_home, backend, id, run_id) = fixture("exiting-no-socket").await;
        run::Entity::update_many()
            .col_expr(
                run::Column::Status,
                sea_orm::sea_query::Expr::value(run::RunStatus::Running),
            )
            .filter(run::Column::Id.eq(run_id))
            .exec(backend.db().await.unwrap().write())
            .await
            .unwrap();
        LocalContext::update_sandbox_status(
            backend.db().await.unwrap().write(),
            id,
            SandboxStatus::Running,
        )
        .await
        .unwrap();
        let owner = try_acquire_lifecycle_guard(&backend.config().run_dir(), "exiting-no-socket")
            .unwrap()
            .unwrap();
        let release = tokio::spawn(async move {
            // Model the VM exit observer unlinking agent.sock before releasing
            // its lifecycle guard at _exit().
            tokio::time::sleep(Duration::from_millis(40)).await;
            drop(owner);
        });
        tokio::time::timeout(
            Duration::from_secs(5),
            backend.stop_complete("exiting-no-socket", id, false),
        )
        .await
        .unwrap()
        .unwrap();
        release.await.unwrap();
        assert_eq!(
            backend.latest_stop_run(id).await.unwrap().unwrap().status,
            run::RunStatus::Terminated
        );
    }

    #[tokio::test]
    async fn stop_converges_when_exiting_runtime_marks_terminal_after_missing_endpoint() {
        let (_home, backend, id, run_id) = fixture("exiting-terminal-row").await;
        run::Entity::update_many()
            .col_expr(
                run::Column::Status,
                sea_orm::sea_query::Expr::value(run::RunStatus::Running),
            )
            .filter(run::Column::Id.eq(run_id))
            .exec(backend.db().await.unwrap().write())
            .await
            .unwrap();
        LocalContext::update_sandbox_status(
            backend.db().await.unwrap().write(),
            id,
            SandboxStatus::Running,
        )
        .await
        .unwrap();
        let owner =
            try_acquire_lifecycle_guard(&backend.config().run_dir(), "exiting-terminal-row")
                .unwrap()
                .unwrap();
        let finish = {
            let backend = backend.clone();
            tokio::spawn(async move {
                // Exit observer marks the run/sandbox terminal before _exit()
                // finally drops the lifecycle lock.
                tokio::time::sleep(Duration::from_millis(30)).await;
                run::Entity::update_many()
                    .col_expr(
                        run::Column::Status,
                        sea_orm::sea_query::Expr::value(run::RunStatus::Terminated),
                    )
                    .filter(run::Column::Id.eq(run_id))
                    .exec(backend.db().await.unwrap().write())
                    .await
                    .unwrap();
                LocalContext::update_sandbox_status(
                    backend.db().await.unwrap().write(),
                    id,
                    SandboxStatus::Stopped,
                )
                .await
                .unwrap();
                tokio::time::sleep(Duration::from_millis(60)).await;
                drop(owner);
            })
        };
        tokio::time::timeout(
            Duration::from_secs(5),
            backend.stop_complete("exiting-terminal-row", id, false),
        )
        .await
        .unwrap()
        .unwrap();
        finish.await.unwrap();
        assert!(
            try_acquire_lifecycle_guard(&backend.config().run_dir(), "exiting-terminal-row")
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn stop_reports_missing_endpoint_when_runtime_stays_live() {
        let (_home, backend, id, run_id) = fixture("wedged-no-socket").await;
        run::Entity::update_many()
            .col_expr(
                run::Column::Status,
                sea_orm::sea_query::Expr::value(run::RunStatus::Running),
            )
            .filter(run::Column::Id.eq(run_id))
            .exec(backend.db().await.unwrap().write())
            .await
            .unwrap();
        LocalContext::update_sandbox_status(
            backend.db().await.unwrap().write(),
            id,
            SandboxStatus::Running,
        )
        .await
        .unwrap();
        let _owner = try_acquire_lifecycle_guard(&backend.config().run_dir(), "wedged-no-socket")
            .unwrap()
            .unwrap();
        let error = tokio::time::timeout(
            Duration::from_secs(5),
            backend.stop_complete("wedged-no-socket", id, false),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert!(matches!(error, MicrosandboxError::SandboxNotRunning(_)));
    }
}
