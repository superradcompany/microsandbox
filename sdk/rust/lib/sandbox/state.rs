//! Receiver-shared preparation state, separate from stable resource identity.

use std::sync::{
    Arc, RwLock, Weak,
    atomic::{AtomicBool, Ordering},
};

use tokio::sync::Mutex;

#[cfg(feature = "cloud")]
use super::agent_pool::AgentPool;
use super::{Sandbox, SandboxConfig, SandboxIdentity};
use crate::context::SandboxInner;
use crate::{Context, MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Clones of one resource coordinate preparation and retain the run they start.
/// Independent lookups create independent bindings and never inherit ownership.
#[derive(Default)]
pub(crate) struct SandboxBinding {
    pub(crate) preparation: Mutex<()>,
    /// Held by one `modify` apply at a time, from reading the saved config to
    /// updating the retained session config, so a slower apply cannot overwrite
    /// a newer one.
    #[cfg(feature = "local")]
    modify: Arc<Mutex<()>>,
    current: RwLock<Option<Arc<RuntimeSession>>>,
}

/// An idle helper retains its destination and identity, never the shutdown owner.
#[derive(Clone)]
pub(super) struct WeakSandbox {
    backend: Arc<dyn Context>,
    binding: Weak<SandboxBinding>,
    identity: SandboxIdentity,
    name: String,
    ephemeral: bool,
}

/// One immutable connection/generation and its construction-time runtime settings.
/// Active operations retain this object rather than following a receiver's next run.
pub(crate) struct RuntimeSession {
    pub(crate) inner: SandboxInner,
    pub(crate) config: SandboxConfig,
    /// Whether this cloud session was built from an observed `Running` state and
    /// has not been invalidated by a lifecycle change or stale-connection signal.
    #[cfg(feature = "cloud")]
    cloud_confirmed_running: AtomicBool,
    /// Idle cloud agent WebSockets for this run; cleared when the run is invalidated or dropped.
    #[cfg(feature = "cloud")]
    pub(super) agents: Arc<AgentPool>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl RuntimeSession {
    pub(crate) fn new(inner: SandboxInner, config: SandboxConfig) -> Self {
        Self {
            inner,
            config,
            #[cfg(feature = "cloud")]
            cloud_confirmed_running: AtomicBool::new(false),
            #[cfg(feature = "cloud")]
            agents: Arc::new(AgentPool::new()),
        }
    }

    #[cfg(feature = "cloud")]
    pub(crate) fn cloud(
        inner: SandboxInner,
        config: SandboxConfig,
        confirmed_running: bool,
    ) -> Self {
        Self {
            inner,
            config,
            cloud_confirmed_running: AtomicBool::new(confirmed_running),
            agents: Arc::new(AgentPool::new()),
        }
    }

    #[cfg(feature = "local")]
    pub(super) fn with_config(&self, config: SandboxConfig) -> Self {
        Self {
            inner: self.inner.clone(),
            config,
            #[cfg(feature = "cloud")]
            cloud_confirmed_running: AtomicBool::new(
                self.cloud_confirmed_running.load(Ordering::Acquire),
            ),
            #[cfg(feature = "cloud")]
            agents: Arc::clone(&self.agents),
        }
    }

    pub(crate) fn shell(&self) -> String {
        self.config
            .spec
            .runtime
            .shell
            .as_deref()
            .unwrap_or("/bin/sh")
            .to_string()
    }

    pub(crate) fn default_command(
        &self,
    ) -> MicrosandboxResult<microsandbox_types::ResolvedCommand> {
        microsandbox_types::resolve_default_command(
            self.config.spec.runtime.entrypoint.as_deref(),
            self.config.spec.runtime.cmd.as_deref(),
            None,
        )
        .map_err(Into::into)
    }

    #[cfg(feature = "cloud")]
    pub(crate) fn is_cloud_confirmed_running(&self) -> bool {
        matches!(self.inner, SandboxInner::Cloud(_))
            && self.cloud_confirmed_running.load(Ordering::Acquire)
    }

    #[cfg(feature = "cloud")]
    pub(crate) fn invalidate_cloud_running(&self) {
        self.cloud_confirmed_running.store(false, Ordering::Release);
        self.agents.evict();
    }
}

impl SandboxBinding {
    pub(super) fn new(session: Option<Arc<RuntimeSession>>) -> Self {
        Self {
            preparation: Mutex::new(()),
            #[cfg(feature = "local")]
            modify: Arc::default(),
            current: RwLock::new(session),
        }
    }

    pub(super) fn current(&self) -> Option<Arc<RuntimeSession>> {
        self.current
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    #[cfg(feature = "cloud")]
    pub(super) fn confirmed_cloud_session(&self) -> Option<Arc<RuntimeSession>> {
        let session = self.current()?;
        session.is_cloud_confirmed_running().then_some(session)
    }

    #[cfg(feature = "cloud")]
    pub(super) fn invalidate_cloud_running(&self) {
        if let Some(session) = self.current() {
            session.invalidate_cloud_running();
        }
    }

    pub(crate) fn publish(&self, session: Arc<RuntimeSession>) {
        // No await separates successful startup from receiver ownership. If a
        // preparation future is dropped earlier, its unpublished owner drops too.
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = Some(session);
    }

    /// Wait until no other `modify` apply of this sandbox or its clones is running.
    #[cfg(feature = "local")]
    pub(crate) async fn lock_modify(&self) -> tokio::sync::OwnedMutexGuard<()> {
        Arc::clone(&self.modify).lock_owned().await
    }

    #[cfg(feature = "local")]
    pub(crate) async fn refresh_local_config<F, Fut>(&self, load: F)
    where
        F: FnOnce(Option<i32>) -> Fut,
        Fut: std::future::Future<Output = Option<SandboxConfig>>,
    {
        let _preparing = self.preparation.lock().await;
        let session_run_id = {
            let current = self.current.read().unwrap_or_else(|e| e.into_inner());
            let Some(session) = current.as_ref() else {
                return;
            };
            match &session.inner {
                SandboxInner::Local(local) => local.run_id,
                SandboxInner::Cloud(_) => return,
            }
        };
        let Some(config) = load(session_run_id).await else {
            return;
        };
        let mut current = self.current.write().unwrap_or_else(|e| e.into_inner());
        if let Some(session) = current.as_ref()
            && matches!(
                &session.inner,
                SandboxInner::Local(local) if local.run_id == session_run_id
            )
        {
            *current = Some(Arc::new(session.with_config(config)));
        }
    }
}

impl WeakSandbox {
    pub(super) fn new(sandbox: &Sandbox) -> Self {
        Self {
            backend: sandbox.backend.clone(),
            binding: Arc::downgrade(&sandbox.binding),
            identity: sandbox.identity.clone(),
            name: sandbox.name.clone(),
            ephemeral: sandbox.ephemeral,
        }
    }

    pub(super) fn upgrade(&self) -> MicrosandboxResult<Sandbox> {
        // Weak::upgrade is the admission point: a helper cannot resurrect a
        // binding whose final owner has already begun cleanup.
        let binding = self.binding.upgrade().ok_or_else(|| MicrosandboxError::Custom(
            format!("sandbox receiver '{}' has been released; acquire a new Sandbox to begin another operation", self.name),
        ))?;
        Ok(Sandbox {
            backend: self.backend.clone(),
            binding,
            identity: self.identity.clone(),
            name: self.name.clone(),
            ephemeral: self.ephemeral,
        })
    }
}
