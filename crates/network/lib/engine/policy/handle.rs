//! Live-swappable view of the active tenant network policy.
//!
//! Admission points load the current [`NetworkPolicy`] snapshot. Replacing it also
//! rechecks established TCP connections and closes those now denied; allowed flows remain
//! open. Intercepted DNS checks each query, while UDP and ICMP check each packet.
//!
//! Only the tenant policy is swappable. The host-owned platform policy floor is fixed for the
//! lifetime of the sandbox and is evaluated separately by the poll loop.

use std::mem;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use parking_lot::{RwLock, RwLockReadGuard, RwLockWriteGuard};

use crate::netstack::shared::SharedState;
use crate::policy::NetworkPolicy;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Atomic enforcement view paired under one lock so policy and `strict` never tear.
#[derive(Clone)]
pub(crate) struct EnforcementSnapshot {
    pub(crate) policy: Arc<NetworkPolicy>,
    pub(crate) strict: bool,
    pub(crate) generation: u64,
}

/// Shared handle to the tenant network policy consumed by the network stack.
///
/// Cloning is cheap; all clones observe the same swappable snapshot.
#[derive(Clone)]
pub struct NetworkPolicyHandle {
    inner: Arc<RwLock<EnforcementSnapshot>>,
    generation: Arc<AtomicU64>,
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
            inner: Arc::new(RwLock::new(EnforcementSnapshot {
                policy: Arc::new(policy),
                strict: false,
                generation: 0,
            })),
            generation: Arc::new(AtomicU64::new(0)),
        }
    }

    pub(crate) fn with_engine(mut self, shared: &Arc<SharedState>) -> Self {
        self.engine = Arc::downgrade(shared);
        self
    }

    pub(crate) fn set_initial_strict(&self, strict: bool) {
        self.inner.write().strict = strict;
    }

    /// Load the current policy.
    pub fn load(&self) -> Arc<NetworkPolicy> {
        Arc::clone(&self.inner.read().policy)
    }

    /// Load policy, `strict`, and generation atomically.
    pub(crate) fn load_snapshot(&self) -> EnforcementSnapshot {
        self.inner.read().clone()
    }

    /// Fast lock-free read of the current policy/settings generation.
    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub(crate) fn bump_generation(&self) -> u64 {
        self.generation.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Borrow the enforcement read lock to snapshot policy and settings together atomically.
    pub(crate) fn read_guard(&self) -> RwLockReadGuard<'_, EnforcementSnapshot> {
        self.inner.read()
    }

    /// Borrow the enforcement write lock to publish policy and settings together atomically.
    pub(crate) fn write_guard(&self) -> RwLockWriteGuard<'_, EnforcementSnapshot> {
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
            let prev = mem::replace(&mut active.policy, policy);
            active.generation = self.bump_generation();
            if let Some(engine) = self.engine.upgrade() {
                engine.advance_enforcement_gen();
            }
            prev
        };
        drop(previous);
        if let Some(engine) = self.engine.upgrade() {
            engine.proxy_wake.wake();
        }
    }

    /// Wait until the packet loop has snapshotted and enforced the latest published change.
    ///
    /// Returns `true` when enforcement has caught up or when no packet loop is attached.
    pub fn wait_for_enforcement(&self, timeout: Duration) -> bool {
        let Some(engine) = self.engine.upgrade() else {
            return true;
        };
        let target = engine.published_enforcement_gen();
        engine.proxy_wake.wake();
        engine.wait_for_enforcement(target, timeout)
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
