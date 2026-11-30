//! Strict, private supervisor-owned launch contract. No catalog or allocator paths cross it.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use super::cpu::PreparedCpuPlacement;
use super::execution_launch::ExecutionLaunch;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Sealed, boot-bound host DNS and trust snapshot, consumed before runtime activation.
pub const NETWORK_FD: i32 = 81;
/// Optional host-materialized durable restore memory, separate from local-branch descriptor 95.
pub const RESTORE_MEMORY_FD: i32 = 83;
/// Inherited listener for this run's agent endpoint.
pub const AGENT_FD: i32 = 84;
/// Inherited listener for this run's control endpoint.
pub const CONTROL_FD: i32 = 85;
/// Connected, private launch admission and activation notification socket.
pub const ACTIVATION_FD: i32 = 86;
/// Optional isolated, single-slot metrics mapping.
pub const METRICS_FD: i32 = 87;
/// Optional read-only host pressure mapping.
pub const PRESSURE_FD: i32 = 88;
/// Exact size of each boot-bound launch notification, including its tag.
pub const ACTIVATION_PACKET_SIZE: usize = 32;
/// Jailed readiness additionally binds the complete bundle and both syscall policies.
pub const JAILED_READY_PACKET_SIZE: usize = 128;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// A host-prepared runtime recipe, selected only by the explicit prepared-host CLI contract.
/// Resource handles are inherited separately at fixed slots. This is not a jail attestation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedLaunch {
    /// Execution inputs, without database, allocator or global metrics coordinates.
    pub execution: ExecutionLaunch,
    /// Catalog run reserved by the trusted supervisor before process creation.
    pub run_id: i32,
    /// Always present, even on unconstrained boots; an old handoff cannot silently skip admission.
    pub command_policy: PreparedCommandPolicy,
    /// Resolved CPU and NUMA geometry; no runtime allocation is permitted.
    pub placement: PreparedCpuPlacement,
    /// Reserved generation of the isolated metrics slot, when sampling is enabled.
    pub metrics_generation: Option<u64>,
    /// Exact selected writeback policy; missing capabilities never imply no limit.
    pub writeback: PreparedWritebackMode,
    /// Exact durable CoW restore backing prepared and pinned by the host.
    pub restore_memory: Option<crate::checkpoint::PreparedMemoryDescriptor>,
    /// Exact local-branch RAM backing at descriptor95, including named disk generations.
    pub branch_memory: Option<crate::checkpoint::PreparedBranchMemoryDescriptor>,
    /// Secret-bearing network material is in a sealed descriptor, never in saved launch JSON.
    #[cfg(feature = "net")]
    pub network_resources: Option<super::prepared_network::PreparedNetworkDescriptor>,
    /// Admitted per-sandbox bootstrap location, not the global sandbox directory.
    pub trampoline_sandbox_dir: PathBuf,
    /// Present only for enforcing jailed entry; omitted on ordinary supervised launches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jail_identity: Option<PreparedJailIdentity>,
    /// Producer identity only. The broker, not the VMM, owns the recovery key and reader.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broker_log: Option<super::handle_recovery::LogRingIdentity>,
}

/// Destination-owned guest command restrictions, selected by the transaction that inserts the run.
/// Bindings contain only logical references; this is not a channel for bound secret values.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedCommandPolicy {
    /// Logical references still required when starting a command; no bound values.
    pub bindings: Option<microsandbox_protocol::exec_bindings::DeferredCommandBindings>,
    /// Unlike the ordinary SDK bootstrap shape, an admitted limit contains all five fields.
    pub exec_limits: Option<microsandbox_types::snapshot::saved_config::SavedExecLimits>,
}

/// Host-admitted immutable code and policy identity, independent of the enclosing plan hash.
/// Excluding that hash avoids a cycle between the plan's config digest and this sealed payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedJailIdentity {
    /// Digest of the exact projected executable, helper, libraries and firmware closure.
    pub runtime_bundle_digest: [u8; 32],
    /// Expected stage-one bootstrap syscall policy.
    pub bootstrap_policy_digest: [u8; 32],
    /// Expected final thread-synchronized VMM syscall policy.
    pub runtime_policy_digest: [u8; 32],
}

/// Whether a prepared VM needs the inherited pressure handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreparedWritebackMode {
    /// No bounded writable raw backing requires coordination.
    Disabled,
    /// Per-disk bounded writeback without a shared pool.
    Fixed,
    /// Shared pool membership, controlled by the inherited read-only pressure page.
    Coordinated,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl PreparedLaunch {
    /// Decode only this contract. A malformed prepared request is never retried as direct.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        let value: Self = serde_json::from_slice(bytes)
            .map_err(|error| format!("invalid prepared launch: {error}"))?;
        let execution = &value.execution;
        if let Some(limits) = value.command_policy.exec_limits {
            limits.0.validate().map_err(str::to_owned)?;
        }
        if value.run_id <= 0
            || !execution.protected_guest_state
            || !execution.supervised_logs
            || execution.sealed_log_recovery.is_some() == value.jail_identity.is_some()
            || value.broker_log.is_some() != value.jail_identity.is_some()
            || value.trampoline_sandbox_dir.as_os_str().is_empty()
            || execution.runtime_supervision.is_none_or(|identity| {
                identity.runtime_boot_id == [0; 16] || identity.sandbox_lineage_id == [0; 16]
            })
        {
            return Err("prepared launch is missing admitted host resources".into());
        }
        if execution.metrics_sample_interval_ms.is_some() != value.metrics_generation.is_some()
            || value.metrics_generation == Some(0)
        {
            return Err("prepared metrics policy and reserved generation disagree".into());
        }
        let needs_memory = execution
            .checkpoint_restore
            .as_ref()
            .is_some_and(|restore| restore.forked && !restore.local_branch);
        if needs_memory != value.restore_memory.is_some() {
            return Err("prepared restore intent and memory capability disagree".into());
        }
        if execution
            .checkpoint_restore
            .as_ref()
            .is_some_and(|restore| restore.local_branch)
            != value.branch_memory.is_some()
        {
            return Err("prepared local branch and memory capability disagree".into());
        }
        execution.validate()?;
        if let Some(identity) = &value.jail_identity {
            identity.validate()?;
            let producer = value.broker_log.expect("checked broker handoff");
            if producer.boot
                != execution
                    .runtime_supervision
                    .expect("checked identity")
                    .runtime_boot_id
                || producer.length != super::log_spool::SPOOL_BYTES as u64
            {
                return Err("jailed log producer does not belong to the admitted boot".into());
            }
        }
        #[cfg(feature = "net")]
        if execution
            .network
            .as_ref()
            .is_some_and(|network| network.config().enabled)
            != value.network_resources.is_some()
        {
            return Err("prepared network configuration and capability disagree".into());
        }
        #[cfg(feature = "net")]
        if value.network_resources.as_ref().is_some_and(|network| {
            network.boot
                != execution
                    .runtime_supervision
                    .expect("validated identity")
                    .runtime_boot_id
                || network.length == 0
                || network.length > super::prepared_network::MAX_NETWORK_BYTES
                || network.sha256 == [0; 32]
        }) {
            return Err("prepared network capability identity is invalid".into());
        }
        Ok(value)
    }
}

impl PreparedJailIdentity {
    /// Reject incomplete identity instead of accepting an unconstrained policy selector.
    pub fn validate(&self) -> Result<(), String> {
        if [
            self.runtime_bundle_digest,
            self.bootstrap_policy_digest,
            self.runtime_policy_digest,
        ]
        .contains(&[0; 32])
        {
            return Err("prepared jail identity has a missing digest".into());
        }
        Ok(())
    }

    /// Check the selected executable's compiled policies before final activation.
    pub fn verify_compiled(&self, bootstrap: [u8; 32], runtime: [u8; 32]) -> Result<(), String> {
        self.validate()?;
        if self.bootstrap_policy_digest != bootstrap || self.runtime_policy_digest != runtime {
            return Err("runtime syscall policy differs from admitted jail identity".into());
        }
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Release the child only after its exact process identity and ownership are durable.
pub fn activation_permit(run_id: i32, boot: [u8; 16], host_pid: u32) -> [u8; 32] {
    activation_packet(b"MSBGO001", run_id, boot, host_pid)
}

/// Notification that the admitted runtime has reached its endpoint-publication barrier.
pub fn activation_ready(run_id: i32, boot: [u8; 16], host_pid: u32) -> [u8; 32] {
    activation_packet(b"MSBRDY01", run_id, boot, host_pid)
}

/// Exact readiness for a jailed runtime after it verified and installed the admitted policy.
pub fn jailed_activation_ready(
    run_id: i32,
    boot: [u8; 16],
    host_pid: u32,
    identity: &PreparedJailIdentity,
) -> [u8; JAILED_READY_PACKET_SIZE] {
    let mut packet = [0; JAILED_READY_PACKET_SIZE];
    packet[..32].copy_from_slice(&activation_packet(b"MSBJRD01", run_id, boot, host_pid));
    packet[32..64].copy_from_slice(&identity.runtime_bundle_digest);
    packet[64..96].copy_from_slice(&identity.bootstrap_policy_digest);
    packet[96..].copy_from_slice(&identity.runtime_policy_digest);
    packet
}

/// Select a single private readiness encoding; a jail never accepts the ordinary receipt.
pub fn activation_receipt(
    run_id: i32,
    boot: [u8; 16],
    host_pid: u32,
    jail: Option<&PreparedJailIdentity>,
) -> Vec<u8> {
    match jail {
        Some(identity) => jailed_activation_ready(run_id, boot, host_pid, identity).to_vec(),
        None => activation_ready(run_id, boot, host_pid).to_vec(),
    }
}

/// Validate the admission permit against this launch, retaining the host's PID namespace.
pub fn admitted_host_pid(packet: &[u8], run_id: i32, boot: [u8; 16]) -> Result<u32, String> {
    if packet.len() != ACTIVATION_PACKET_SIZE {
        return Err("invalid prepared activation packet length".into());
    }
    let pid = u32::from_le_bytes(packet[28..32].try_into().expect("length checked"));
    if run_id <= 0
        || boot == [0; 16]
        || pid == 0
        || pid > i32::MAX as u32
        || packet != activation_permit(run_id, boot, pid)
    {
        return Err("prepared activation identity mismatch".into());
    }
    Ok(pid)
}

fn activation_packet(tag: &[u8; 8], run_id: i32, boot: [u8; 16], pid: u32) -> [u8; 32] {
    let mut packet = [0; 32];
    packet[..8].copy_from_slice(tag);
    packet[8..24].copy_from_slice(&boot);
    packet[24..28].copy_from_slice(&run_id.to_le_bytes());
    packet[28..32].copy_from_slice(&pid.to_le_bytes());
    packet
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> PreparedLaunch {
        let (mut execution, _) = super::super::launch::LaunchConfig::default().into_execution();
        execution.protected_guest_state = true;
        execution.supervised_logs = true;
        execution.runtime_supervision = Some(super::super::launch::RuntimeSupervisionConfig {
            sandbox_lineage_id: [1; 16],
            runtime_boot_id: [2; 16],
        });
        execution.sealed_log_recovery = Some(
            serde_json::from_value(serde_json::json!({
                "boot": vec![2; 16], "key": vec![3; 32], "device": 1, "inode": 2,
            }))
            .unwrap(),
        );
        execution.metrics_sample_interval_ms = None;
        #[cfg(feature = "net")]
        {
            execution.network = Some(microsandbox_network::ResolvedNetworkConfig::new(
                Default::default(),
                None,
            ));
        }
        PreparedLaunch {
            execution,
            run_id: 7,
            command_policy: PreparedCommandPolicy::default(),
            placement: PreparedCpuPlacement::default(),
            metrics_generation: None,
            writeback: PreparedWritebackMode::Disabled,
            restore_memory: None,
            branch_memory: None,
            #[cfg(feature = "net")]
            network_resources: Some(super::super::prepared_network::PreparedNetworkDescriptor {
                boot: [2; 16],
                length: 1,
                sha256: [3; 32],
            }),
            trampoline_sandbox_dir: "/owned/sandbox".into(),
            jail_identity: None,
            broker_log: None,
        }
    }

    #[test]
    fn prepared_policy_must_be_explicit_and_must_not_invent_limits() {
        let mut wire = serde_json::to_value(request()).unwrap();
        wire.as_object_mut().unwrap().remove("command_policy");
        assert!(PreparedLaunch::decode(&serde_json::to_vec(&wire).unwrap()).is_err());
        wire["command_policy"] =
            serde_json::json!({"bindings": null, "exec_limits": {"max_executions": 1}});
        assert!(PreparedLaunch::decode(&serde_json::to_vec(&wire).unwrap()).is_err());
    }

    #[test]
    fn jailed_readiness_binds_bundle_both_policies_and_exact_boot() {
        let identity = PreparedJailIdentity {
            runtime_bundle_digest: [3; 32],
            bootstrap_policy_digest: [4; 32],
            runtime_policy_digest: [5; 32],
        };
        assert!(identity.verify_compiled([4; 32], [5; 32]).is_ok());
        assert!(identity.verify_compiled([9; 32], [5; 32]).is_err());
        assert!(identity.verify_compiled([4; 32], [9; 32]).is_err());
        let packet = jailed_activation_ready(7, [8; 16], 9, &identity);
        assert_eq!(&packet[..8], b"MSBJRD01");
        assert_eq!(&packet[8..24], &[8; 16]);
        assert_eq!(&packet[32..64], &[3; 32]);
        assert_eq!(&packet[64..96], &[4; 32]);
        assert_eq!(&packet[96..128], &[5; 32]);
        assert_ne!(
            activation_receipt(7, [8; 16], 9, Some(&identity)),
            activation_receipt(7, [8; 16], 9, None)
        );
        let changed = PreparedJailIdentity {
            runtime_policy_digest: [6; 32],
            ..identity
        };
        assert_ne!(packet, jailed_activation_ready(7, [8; 16], 9, &changed));
        let changed = PreparedJailIdentity {
            runtime_bundle_digest: [6; 32],
            ..identity
        };
        assert_ne!(packet, jailed_activation_ready(7, [8; 16], 9, &changed));
        let changed = PreparedJailIdentity {
            bootstrap_policy_digest: [6; 32],
            ..identity
        };
        assert_ne!(packet, jailed_activation_ready(7, [8; 16], 9, &changed));
        assert_ne!(packet, jailed_activation_ready(7, [9; 16], 9, &identity));
        assert_ne!(packet, jailed_activation_ready(8, [8; 16], 9, &identity));
        assert_ne!(packet, jailed_activation_ready(7, [8; 16], 10, &identity));
        let mut payload = request();
        payload.jail_identity = Some(PreparedJailIdentity {
            runtime_bundle_digest: [0; 32],
            ..identity
        });
        assert!(PreparedLaunch::decode(&serde_json::to_vec(&payload).unwrap()).is_err());
    }

    #[test]
    fn prepared_payload_rejects_ambient_authority_and_missing_resources() {
        let value = serde_json::to_value(request()).unwrap();
        assert!(PreparedLaunch::decode(&serde_json::to_vec(&value).unwrap()).is_ok());
        for field in [
            "db_path",
            "run_dir",
            "sandboxes_dir",
            "cpu_lease_dir",
            "metrics",
        ] {
            let mut invalid = value.clone();
            invalid["execution"][field] = serde_json::json!("forbidden");
            assert!(PreparedLaunch::decode(&serde_json::to_vec(&invalid).unwrap()).is_err());
        }
        for field in ["runtime_supervision", "sealed_log_recovery"] {
            let mut invalid = value.clone();
            invalid["execution"][field] = serde_json::Value::Null;
            assert!(PreparedLaunch::decode(&serde_json::to_vec(&invalid).unwrap()).is_err());
        }
        let mut invalid = request();
        invalid.run_id = 0;
        assert!(PreparedLaunch::decode(&serde_json::to_vec(&invalid).unwrap()).is_err());
        invalid = request();
        invalid.metrics_generation = Some(1);
        assert!(PreparedLaunch::decode(&serde_json::to_vec(&invalid).unwrap()).is_err());
        invalid = request();
        invalid.execution.execution = super::super::launch::ExecutionIntent::Restore;
        assert!(PreparedLaunch::decode(&serde_json::to_vec(&invalid).unwrap()).is_err());
    }

    #[cfg(feature = "net")]
    #[test]
    fn prepared_network_missing_or_wrong_boot_is_not_direct_fallback() {
        let mut value = request();
        value.network_resources = None;
        assert!(PreparedLaunch::decode(&serde_json::to_vec(&value).unwrap()).is_err());
        let mut value = request();
        value.network_resources.as_mut().unwrap().boot = [9; 16];
        assert!(PreparedLaunch::decode(&serde_json::to_vec(&value).unwrap()).is_err());
    }

    #[test]
    fn admission_binds_boot_run_pid_and_direction() {
        let packet = activation_permit(7, [3; 16], 19);
        assert_eq!(admitted_host_pid(&packet, 7, [3; 16]).unwrap(), 19);
        assert!(admitted_host_pid(&packet, 8, [3; 16]).is_err());
        assert!(admitted_host_pid(&packet, 7, [4; 16]).is_err());
        assert!(admitted_host_pid(&packet[..31], 7, [3; 16]).is_err());
        assert!(admitted_host_pid(&activation_ready(7, [3; 16], 19), 7, [3; 16]).is_err());
        assert!(admitted_host_pid(&activation_permit(7, [3; 16], 0), 7, [3; 16]).is_err());
        assert!(admitted_host_pid(&activation_permit(7, [3; 16], u32::MAX), 7, [3; 16]).is_err());
    }

    #[test]
    fn direct_payload_cannot_be_reinterpreted_as_prepared() {
        let bytes = serde_json::to_vec(&super::super::launch::LaunchConfig::default()).unwrap();
        assert!(PreparedLaunch::decode(&bytes).is_err());
    }

    #[test]
    fn durable_cow_requires_its_own_capability_without_reinterpreting_local_branches() {
        use crate::checkpoint::{CachedMemoryRegion, PreparedMemoryDescriptor};
        use crate::launch::{CheckpointRestoreConfig, ExecutionIntent};

        let mut value = request();
        value.execution.execution = ExecutionIntent::Restore;
        value.execution.checkpoint_restore = Some(CheckpointRestoreConfig {
            closure: "/owned/restore".into(),
            checkpoint_root: "sha256:root".into(),
            checkpoint_id: "restored".into(),
            forked: true,
            ..Default::default()
        });
        assert!(PreparedLaunch::decode(&serde_json::to_vec(&value).unwrap()).is_err());
        value.restore_memory = Some(PreparedMemoryDescriptor {
            memory_identity: microsandbox_image::checkpoint::ObjectId::from_bytes(b"manifest")
                .unwrap(),
            regions: vec![CachedMemoryRegion {
                guest_address: 0,
                length: 4096,
                file_offset: 0,
            }],
            device: 1,
            inode: 2,
            length: 4096,
        });
        assert!(PreparedLaunch::decode(&serde_json::to_vec(&value).unwrap()).is_ok());
        let restore = value.execution.checkpoint_restore.as_mut().unwrap();
        restore.local_branch = true;
        restore.memory_descriptor = true;
        restore.checkpoint_root.clear();
        assert!(PreparedLaunch::decode(&serde_json::to_vec(&value).unwrap()).is_err());
        value.restore_memory = None;
        assert!(PreparedLaunch::decode(&serde_json::to_vec(&value).unwrap()).is_err());
        value.branch_memory = Some(crate::checkpoint::PreparedBranchMemoryDescriptor {
            memory_digest: [3; 32],
            kind: crate::checkpoint::PreparedBranchMemoryKind::Sealed,
            device: 1,
            inode: 2,
            length: 4096,
        });
        assert!(PreparedLaunch::decode(&serde_json::to_vec(&value).unwrap()).is_ok());
        let restore = value.execution.checkpoint_restore.as_mut().unwrap();
        restore.local_branch = false;
        restore.memory_descriptor = false;
        restore.forked = false;
        restore.checkpoint_root = "sha256:root".into();
        assert!(PreparedLaunch::decode(&serde_json::to_vec(&value).unwrap()).is_err());
        value.branch_memory = None;
        assert!(PreparedLaunch::decode(&serde_json::to_vec(&value).unwrap()).is_ok());
    }
}
