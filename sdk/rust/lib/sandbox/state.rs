//! Receiver-shared preparation state, separate from stable resource identity.

use std::sync::{Arc, RwLock, Weak};

use tokio::sync::Mutex;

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
    pub(super) preparation: Mutex<()>,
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
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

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

    pub(super) fn publish(&self, session: Arc<RuntimeSession>) {
        // No await separates successful startup from receiver ownership. If a
        // preparation future is dropped earlier, its unpublished owner drops too.
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = Some(session);
    }

    /// Wait until no other `modify` apply of this sandbox or its clones is running.
    #[cfg(feature = "local")]
    pub(crate) async fn lock_modify(&self) -> tokio::sync::OwnedMutexGuard<()> {
        Arc::clone(&self.modify).lock_owned().await
    }

    /// Update the retained session's config after a live modify through this
    /// sandbox, preserving its connection and lifecycle ownership.
    #[cfg(feature = "local")]
    pub(crate) fn replace_config(&self, config: SandboxConfig) {
        let mut current = self.current.write().unwrap_or_else(|e| e.into_inner());
        if let Some(session) = current.as_ref() {
            *current = Some(Arc::new(RuntimeSession {
                inner: session.inner.clone(),
                config,
            }));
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
