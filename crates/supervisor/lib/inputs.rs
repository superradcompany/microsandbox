//! Bounded process-local leases for transient operation authority.

use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use microsandbox_protocol::supervisor::{
    InputDeliveryId, InputRequirement, InputSlotId, OperationId, SensitiveRegistryAuth,
    TransientInput, TransientInputDelivery,
};

use crate::{SupervisorServiceError, SupervisorServiceResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const MAX_INPUT_SLOTS: usize = 1_024;
const MAX_SECRET_BYTES: usize = 16 * 1024 * 1024;
const AVAILABLE_LEASE_LIFETIME: Duration = Duration::from_secs(5 * 60);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

struct AvailableLease {
    input: TransientInput,
    expires_at: Instant,
}

#[derive(Default)]
struct LeaseState {
    available: HashMap<(OperationId, InputSlotId), AvailableLease>,
    deliveries: HashMap<InputDeliveryId, (OperationId, Instant)>,
}

#[derive(Default)]
struct LeaseBudget {
    slots: AtomicUsize,
    secret_bytes: AtomicUsize,
}

/// Sensitive inputs borrowed atomically for one bounded effect attempt.
#[derive(Default)]
pub struct BorrowedTransientInputs {
    inputs: Vec<TransientInput>,
    budget: Option<Arc<LeaseBudget>>,
    slots: usize,
    secret_bytes: usize,
}

/// Supervisor-wide, bounded registry of process-local transient input leases.
#[derive(Default)]
pub struct TransientInputLeases {
    state: tokio::sync::Mutex<LeaseState>,
    budget: Arc<LeaseBudget>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl BorrowedTransientInputs {
    /// Return the one registry credential declared for this operation, when present.
    pub fn registry_auth(&self) -> Option<&SensitiveRegistryAuth> {
        self.inputs.iter().find_map(|input| match input {
            TransientInput::RegistryAuth { auth, .. } => Some(auth),
            _ => None,
        })
    }

    /// Restore only the admitted one-based entry, never look up a target by mutable name.
    pub(crate) fn inline_secret(&self, slot: InputSlotId) -> Option<&zeroize::Zeroizing<String>> {
        self.inputs.iter().find_map(|input| match input {
            TransientInput::InlineSecret { slot_id, value } if *slot_id == slot => Some(value),
            _ => None,
        })
    }

    /// Whether no transient authority was borrowed.
    pub fn is_empty(&self) -> bool {
        self.inputs.is_empty()
    }
}

impl TransientInputLeases {
    /// Attach a validated delivery without persisting any raw input value.
    pub async fn attach(
        &self,
        operation_id: OperationId,
        requirements: &[InputRequirement],
        delivery: TransientInputDelivery,
    ) -> SupervisorServiceResult<()> {
        if !delivery.validate() {
            return Err(SupervisorServiceError::InvalidRequest(
                "transient input delivery is invalid or exceeds its byte limit".into(),
            ));
        }

        let now = Instant::now();
        let mut state = self.state.lock().await;
        purge_expired(&mut state, &self.budget, now);
        if let Some((recorded_operation, _)) = state.deliveries.get(&delivery.input_delivery_id) {
            if *recorded_operation == operation_id {
                return Ok(());
            }
            return Err(SupervisorServiceError::Conflict(
                "input_delivery_id was already used for another operation".into(),
            ));
        }

        for input in &delivery.inputs {
            let Some(requirement) = requirements
                .iter()
                .find(|requirement| requirement.slot_id() == input.slot_id())
            else {
                return Err(SupervisorServiceError::InvalidRequest(
                    "transient input targets an undeclared slot".into(),
                ));
            };
            if requirement.kind() != input.kind() {
                return Err(SupervisorServiceError::InvalidRequest(
                    "transient input kind does not match its declared slot".into(),
                ));
            }
            if state
                .available
                .contains_key(&(operation_id, input.slot_id()))
            {
                return Err(SupervisorServiceError::Conflict(
                    "a live transient input lease already occupies this slot".into(),
                ));
            }
        }

        let added_slots = delivery.inputs.len();
        let added_secret_bytes = delivery
            .inputs
            .iter()
            .map(TransientInput::sensitive_bytes)
            .sum::<usize>();
        if self
            .budget
            .slots
            .load(Ordering::Acquire)
            .saturating_add(added_slots)
            > MAX_INPUT_SLOTS
            || self
                .budget
                .secret_bytes
                .load(Ordering::Acquire)
                .saturating_add(added_secret_bytes)
                > MAX_SECRET_BYTES
        {
            return Err(SupervisorServiceError::Capacity(
                "supervisor transient input capacity is exhausted".into(),
            ));
        }

        self.budget.slots.fetch_add(added_slots, Ordering::AcqRel);
        self.budget
            .secret_bytes
            .fetch_add(added_secret_bytes, Ordering::AcqRel);

        let expires_at = now + AVAILABLE_LEASE_LIFETIME;
        state
            .deliveries
            .insert(delivery.input_delivery_id, (operation_id, expires_at));
        for input in delivery.inputs {
            state.available.insert(
                (operation_id, input.slot_id()),
                AvailableLease { input, expires_at },
            );
        }
        Ok(())
    }

    /// Borrow every required slot atomically immediately before effect issue.
    pub async fn borrow(
        &self,
        operation_id: OperationId,
        requirements: &[InputRequirement],
    ) -> Option<BorrowedTransientInputs> {
        if requirements.is_empty() {
            return Some(BorrowedTransientInputs::default());
        }
        let now = Instant::now();
        let mut state = self.state.lock().await;
        purge_expired(&mut state, &self.budget, now);
        if requirements.iter().any(|requirement| {
            !state
                .available
                .contains_key(&(operation_id, requirement.slot_id()))
        }) {
            return None;
        }
        let inputs: Vec<_> = requirements
            .iter()
            .filter_map(|requirement| {
                state
                    .available
                    .remove(&(operation_id, requirement.slot_id()))
                    .map(|lease| lease.input)
            })
            .collect();
        let secret_bytes = inputs.iter().map(TransientInput::sensitive_bytes).sum();
        Some(BorrowedTransientInputs {
            slots: inputs.len(),
            secret_bytes,
            inputs,
            budget: Some(Arc::clone(&self.budget)),
        })
    }

    /// Whether every still-required slot currently has an available lease.
    pub async fn inputs_ready(
        &self,
        operation_id: OperationId,
        requirements: &[InputRequirement],
    ) -> bool {
        let mut state = self.state.lock().await;
        purge_expired(&mut state, &self.budget, Instant::now());
        !requirements.is_empty()
            && requirements.iter().all(|requirement| {
                state
                    .available
                    .contains_key(&(operation_id, requirement.slot_id()))
            })
    }

    /// Destroy every available lease for a terminal or re-blocked operation.
    pub async fn discard(&self, operation_id: OperationId) {
        let mut state = self.state.lock().await;
        release_matching_available(&mut state, &self.budget, |candidate| {
            candidate == operation_id
        });
        state
            .deliveries
            .retain(|_, (candidate, _)| *candidate != operation_id);
    }

    /// Return available plus actively borrowed slots for shutdown accounting.
    pub async fn available_count(&self) -> u64 {
        let mut state = self.state.lock().await;
        purge_expired(&mut state, &self.budget, Instant::now());
        self.budget.slots.load(Ordering::Acquire) as u64
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Drop for BorrowedTransientInputs {
    fn drop(&mut self) {
        if let Some(budget) = &self.budget {
            budget.slots.fetch_sub(self.slots, Ordering::AcqRel);
            budget
                .secret_bytes
                .fetch_sub(self.secret_bytes, Ordering::AcqRel);
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn purge_expired(state: &mut LeaseState, budget: &LeaseBudget, now: Instant) {
    let mut slots = 0_usize;
    let mut secret_bytes = 0_usize;
    state.available.retain(|_, lease| {
        let keep = lease.expires_at > now;
        if !keep {
            slots += 1;
            secret_bytes += lease.input.sensitive_bytes();
        }
        keep
    });
    budget.slots.fetch_sub(slots, Ordering::AcqRel);
    budget
        .secret_bytes
        .fetch_sub(secret_bytes, Ordering::AcqRel);
    state
        .deliveries
        .retain(|_, (_, expires_at)| *expires_at > now);
}

fn release_matching_available(
    state: &mut LeaseState,
    budget: &LeaseBudget,
    mut matches: impl FnMut(OperationId) -> bool,
) {
    let mut slots = 0_usize;
    let mut secret_bytes = 0_usize;
    state.available.retain(|(operation, _), lease| {
        let keep = !matches(*operation);
        if !keep {
            slots += 1;
            secret_bytes += lease.input.sensitive_bytes();
        }
        keep
    });
    budget.slots.fetch_sub(slots, Ordering::AcqRel);
    budget
        .secret_bytes
        .fetch_sub(secret_bytes, Ordering::AcqRel);
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use zeroize::Zeroizing;

    use super::*;

    fn requirement() -> InputRequirement {
        InputRequirement::RegistryAuth {
            slot_id: InputSlotId(1),
            registry_reference: "registry.example/acme/image:latest".into(),
        }
    }

    fn delivery(id: u8) -> TransientInputDelivery {
        TransientInputDelivery {
            input_delivery_id: InputDeliveryId([id; 16]),
            inputs: vec![TransientInput::RegistryAuth {
                slot_id: InputSlotId(1),
                auth: SensitiveRegistryAuth {
                    username: Zeroizing::new("user".into()),
                    password: Zeroizing::new("secret".into()),
                },
            }],
        }
    }

    #[tokio::test]
    async fn delivery_is_deduplicated_and_borrowed_exactly_once() {
        let registry = TransientInputLeases::default();
        let operation = OperationId([1; 16]);
        registry
            .attach(operation, &[requirement()], delivery(2))
            .await
            .unwrap();
        registry
            .attach(operation, &[requirement()], delivery(2))
            .await
            .unwrap();
        let borrowed = registry.borrow(operation, &[requirement()]).await.unwrap();
        assert_eq!(borrowed.registry_auth().unwrap().username.as_str(), "user");
        assert_eq!(registry.available_count().await, 1);
        assert!(registry.borrow(operation, &[requirement()]).await.is_none());
        drop(borrowed);
        assert_eq!(registry.available_count().await, 0);
    }
}
