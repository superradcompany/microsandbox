//! Resolved per-run placement data. No catalog, lease directory or allocator authority is encoded.

use std::collections::BTreeSet;

use microsandbox_types::MemoryPlacement;
use serde::{Deserialize, Serialize};

use super::CpuPlacementGuard;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Exact vCPU coordinates and optional NUMA geometry chosen by the host before launch.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedCpuPlacement {
    /// One host processor-group/index coordinate for each possible vCPU; None inherits affinity.
    pub targets: Option<Vec<(u16, u16)>>,
    /// Concrete NUMA layout; None retains the existing non-NUMA VM configuration.
    pub numa: Option<PreparedNumaPlacement>,
}

/// Host-selected NUMA topology, not a request for runtime topology discovery.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedNumaPlacement {
    /// Guest nodes and their exact host backing policy coordinates.
    pub nodes: Vec<PreparedNumaNode>,
    /// Directed guest-node distance entries.
    pub distances: Vec<(u16, u16, u8)>,
    /// Memory policy resolved by the host allocator.
    pub memory: MemoryPlacement,
    /// Whether failure to apply the selected policy must abort launch.
    pub required: bool,
}

/// One admitted guest node. All vCPUs and guest memory must be accounted for exactly once.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedNumaNode {
    /// Guest-visible NUMA node identifier.
    pub guest_node_id: u16,
    /// Exact host NUMA node used for the selected memory policy.
    pub host_node_id: u32,
    /// Guest vCPU indices owned by this node.
    pub vcpu_indices: Vec<u8>,
    /// Initial guest RAM assigned to this node.
    pub boot_memory_mib: u32,
    /// Maximum guest RAM including hotplug capacity.
    pub max_memory_mib: u32,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl CpuPlacementGuard {
    /// Copy only resolved execution settings into the private runtime bootstrap. The guard and
    /// its durable reservation remain host-owned; dropping this copy cannot release capacity.
    pub fn prepared(&self) -> PreparedCpuPlacement {
        let Some(resolved) = &self.resolved else {
            return PreparedCpuPlacement::default();
        };
        PreparedCpuPlacement {
            targets: Some(
                resolved
                    .vcpu_targets
                    .iter()
                    .map(|cpu| (cpu.group, cpu.index))
                    .collect(),
            ),
            numa: resolved.numa.as_ref().map(|numa| PreparedNumaPlacement {
                nodes: numa
                    .nodes
                    .iter()
                    .map(|node| PreparedNumaNode {
                        guest_node_id: node.guest_node_id,
                        host_node_id: node.host_node_id,
                        vcpu_indices: node.vcpu_indices.clone(),
                        boot_memory_mib: node.boot_memory_mib,
                        max_memory_mib: node.max_memory_mib,
                    })
                    .collect(),
                distances: numa.distances.clone(),
                memory: numa.memory,
                required: numa.required,
            }),
        }
    }
}

impl PreparedCpuPlacement {
    /// Reject malformed/inconsistent bootstrap geometry before constructing a VM. This does not
    /// authorize host CPUs: only the trusted allocator and sealed launch binding grant them.
    pub fn validate(
        &self,
        max_vcpus: u8,
        boot_memory_mib: u32,
        max_memory_mib: u32,
    ) -> Result<(), String> {
        if max_vcpus == 0 || boot_memory_mib == 0 || max_memory_mib < boot_memory_mib {
            return Err("invalid VM placement geometry".into());
        }
        if self
            .targets
            .as_ref()
            .is_some_and(|targets| targets.len() != usize::from(max_vcpus))
        {
            return Err("prepared placement does not cover every possible vCPU".into());
        }
        let Some(numa) = &self.numa else {
            return Ok(());
        };
        if self.targets.is_none()
            || numa.nodes.is_empty()
            || numa.nodes.len() > usize::from(max_vcpus)
        {
            return Err("prepared NUMA placement has no complete CPU allocation".into());
        }
        let mut nodes = BTreeSet::new();
        let mut cpus = BTreeSet::new();
        let (mut boot, mut maximum) = (0u64, 0u64);
        for node in &numa.nodes {
            if !nodes.insert(node.guest_node_id)
                || node.vcpu_indices.is_empty()
                || node.boot_memory_mib == 0
                || node.max_memory_mib < node.boot_memory_mib
            {
                return Err("invalid or repeated prepared NUMA node".into());
            }
            for cpu in &node.vcpu_indices {
                if *cpu >= max_vcpus || !cpus.insert(*cpu) {
                    return Err("prepared NUMA vCPU is missing, duplicated or out of range".into());
                }
            }
            boot += u64::from(node.boot_memory_mib);
            maximum += u64::from(node.max_memory_mib);
        }
        if cpus.len() != usize::from(max_vcpus)
            || boot != u64::from(boot_memory_mib)
            || maximum != u64::from(max_memory_mib)
        {
            return Err("prepared NUMA geometry differs from the admitted VM".into());
        }
        let mut distances = BTreeSet::new();
        if numa.distances.len() > nodes.len() * nodes.len() {
            return Err("prepared NUMA distances exceed the node matrix".into());
        }
        for &(from, to, value) in &numa.distances {
            if !nodes.contains(&from)
                || !nodes.contains(&to)
                || value < 10
                || (from == to && value != 10)
                || !distances.insert((from, to))
            {
                return Err("invalid or duplicate prepared NUMA distance".into());
            }
        }
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn prepared() -> PreparedCpuPlacement {
        PreparedCpuPlacement {
            targets: Some(vec![(0, 1), (0, 2)]),
            numa: Some(PreparedNumaPlacement {
                nodes: vec![PreparedNumaNode {
                    guest_node_id: 0,
                    host_node_id: 1,
                    vcpu_indices: vec![0, 1],
                    boot_memory_mib: 256,
                    max_memory_mib: 512,
                }],
                distances: vec![(0, 0, 10)],
                memory: MemoryPlacement::FollowCpu,
                required: true,
            }),
        }
    }

    #[test]
    fn resolved_bootstrap_carries_geometry_without_allocator_authority() {
        let config = prepared();
        let encoded = serde_json::to_value(&config).unwrap();
        assert_eq!(encoded.as_object().unwrap().len(), 2);
        let decoded: PreparedCpuPlacement = serde_json::from_value(encoded).unwrap();
        decoded.validate(2, 256, 512).unwrap();
        PreparedCpuPlacement::default()
            .validate(2, 256, 512)
            .unwrap();
    }

    #[test]
    fn bootstrap_refuses_incomplete_repeated_or_changed_geometry() {
        let config = prepared();
        assert!(config.validate(3, 256, 512).is_err());
        assert!(config.validate(2, 257, 512).is_err());
        assert!(config.validate(2, 256, 513).is_err());
        let mut missing = config.clone();
        missing.numa.as_mut().unwrap().nodes[0].vcpu_indices = vec![0, 0];
        assert!(missing.validate(2, 256, 512).is_err());
        let mut repeated = config;
        repeated.numa.as_mut().unwrap().distances.push((0, 0, 10));
        assert!(repeated.validate(2, 256, 512).is_err());
    }
}
