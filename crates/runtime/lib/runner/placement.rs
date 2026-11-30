//! Convert admitted placement values into VMM settings without an allocator or catalog handle.

use microsandbox_types::MemoryPlacement;

use crate::cpu::PreparedCpuPlacement;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl PreparedCpuPlacement {
    /// Returns the concrete topology libkrun must realize for this allocation.
    pub(crate) fn numa_topology(&self) -> Option<msb_krun::NumaTopology> {
        let numa = self.numa.as_ref()?;
        Some(msb_krun::NumaTopology {
            nodes: numa
                .nodes
                .iter()
                .map(|node| msb_krun::NumaNodeConfig {
                    guest_node_id: node.guest_node_id,
                    vcpu_indices: node.vcpu_indices.clone(),
                    memory_mib: node.boot_memory_mib as usize,
                    max_memory_mib: node.max_memory_mib as usize,
                    host_memory: match numa.memory {
                        MemoryPlacement::Inherit => msb_krun::HostMemoryPolicy::Inherit,
                        MemoryPlacement::FollowCpu => {
                            #[cfg(target_os = "linux")]
                            {
                                if numa.required {
                                    msb_krun::HostMemoryPolicy::Bind {
                                        host_nodes: vec![node.host_node_id],
                                    }
                                } else {
                                    msb_krun::HostMemoryPolicy::PreferredMany {
                                        host_nodes: vec![node.host_node_id],
                                    }
                                }
                            }
                            #[cfg(target_os = "windows")]
                            {
                                if numa.required {
                                    msb_krun::HostMemoryPolicy::Preferred {
                                        host_node: node.host_node_id,
                                    }
                                } else {
                                    msb_krun::HostMemoryPolicy::Inherit
                                }
                            }
                            #[cfg(not(any(target_os = "linux", target_os = "windows")))]
                            {
                                msb_krun::HostMemoryPolicy::Inherit
                            }
                        }
                    },
                })
                .collect(),
            distances: numa
                .distances
                .iter()
                .map(|&(from, to, value)| msb_krun::NumaDistance { from, to, value })
                .collect(),
        })
    }
}
