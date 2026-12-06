//! Live-swappable view of the active tenant network policy.
//!
//! Admission points load the current [`NetworkPolicy`] snapshot. Replacing it also
//! rechecks established TCP connections and closes those now denied; allowed flows remain
//! open. Intercepted DNS checks each query, while UDP and ICMP check each packet.
//!
//! Only the tenant policy is swappable. The host-owned platform policy floor is fixed for the
//! lifetime of the sandbox and is evaluated separately by the poll loop.

use std::mem;
use std::sync::{Arc, Weak};

use parking_lot::{RwLock, RwLockReadGuard, RwLockWriteGuard};

use crate::netstack::shared::SharedState;
use crate::policy::NetworkPolicy;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Shared handle to the tenant network policy consumed by the network stack.
///
/// Cloning is cheap; all clones observe the same swappable snapshot.
#[derive(Clone)]
pub struct NetworkPolicyHandle {
    inner: Arc<RwLock<Arc<NetworkPolicy>>>,
    engine: Weak<SharedState>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl NetworkPolicyHandle {
    /// Create a handle over the boot-time network policy.
    pub fn new(policy: NetworkPolicy) -> Self {
        Self {
            engine: Default::default(),
            inner: Arc::new(RwLock::new(Arc::new(policy))),
        }
    }

    pub(crate) fn with_engine(mut self, shared: &Arc<SharedState>) -> Self {
        self.engine = Arc::downgrade(shared);
        self
    }

    /// Load the current policy.
    pub fn load(&self) -> Arc<NetworkPolicy> {
        self.inner.read().clone()
    }

    /// Borrow the policy read lock to snapshot policy and settings together atomically.
    pub(crate) fn read_guard(&self) -> RwLockReadGuard<'_, Arc<NetworkPolicy>> {
        self.inner.read()
    }

    /// Borrow the policy write lock to publish policy and settings together atomically.
    pub(crate) fn write_guard(&self) -> RwLockWriteGuard<'_, Arc<NetworkPolicy>> {
        self.inner.write()
    }

    /// Replace the active policy for admission and established-flow checks.
    ///
    /// The caller must validate the policy before installing it. Concurrent
    /// replacements use the last policy installed.
    pub fn replace(&self, policy: NetworkPolicy) {
        let policy = Arc::new(policy);

        // Allocate before locking and release the old policy after unlocking.
        let previous = {
            let mut active = self.inner.write();
            mem::replace(&mut *active, policy)
        };
        drop(previous);
        if let Some(engine) = self.engine.upgrade() {
            engine.proxy_wake.wake();
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replace_swaps_policy_for_future_loads() {
        let handle = NetworkPolicyHandle::new(NetworkPolicy::allow_all());
        let before = handle.load();

        handle.replace(NetworkPolicy::none());

        // The pre-swap snapshot is untouched; new loads see the new policy.
        assert!(before.default_egress.is_allow());
        let policy = handle.load();
        assert!(policy.default_egress.is_deny());
        handle.replace(NetworkPolicy::allow_all());
        assert!(handle.load().default_egress.is_allow());
    }

    #[test]
    fn clones_observe_the_same_snapshot() {
        let handle = NetworkPolicyHandle::new(NetworkPolicy::allow_all());
        let clone = handle.clone();

        clone.replace(NetworkPolicy::none());

        assert!(handle.load().default_egress.is_deny());
    }
}
