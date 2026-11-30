//! Internal launch-input primitives for the one-shot jailer.
//!
//! Successful admission here is not confinement or authorization to start a runtime. No launcher
//! is exposed until the complete capability bootstrap and Linux isolation profile are enforced.

#![warn(missing_docs)]

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod bundle_identity;

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod broker_policy;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod broker_stage;

#[cfg(target_os = "linux")]
mod cgroup;
mod cpu_budget;
mod credentials;
mod error;
#[cfg(target_os = "linux")]
mod execution_storage;
#[cfg(target_os = "linux")]
mod fd_table;
#[cfg(unix)]
mod immutable;
#[cfg(target_os = "linux")]
mod landlock;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod launch_spec;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod launcher;
#[cfg(target_os = "linux")]
mod lifecycle_policy;
mod limit_policy;
#[cfg(unix)]
mod manifest;
#[cfg(all(
    feature = "qualification",
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod namespace;
#[cfg(unix)]
mod plan;
#[cfg(unix)]
mod plan_codec;
#[cfg(all(test, unix))]
mod plan_tests;
#[cfg(target_os = "linux")]
mod private_root;
#[cfg(all(feature = "qualification", target_os = "linux"))]
mod qualification_bundle;
#[cfg(all(
    feature = "qualification",
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod qualification_cgroup;
#[cfg(all(feature = "qualification", target_os = "linux"))]
mod qualification_root;
#[cfg(all(
    feature = "qualification",
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod qualification_scope;
#[cfg(target_os = "linux")]
mod restrictions;
mod sealed_plan;
#[cfg(target_os = "linux")]
mod seccomp;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod stage1;
#[cfg(target_os = "linux")]
mod verity;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod vmm_policy;

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

#[cfg(target_os = "linux")]
pub use cgroup::{CgroupLimits, RunCgroup};
pub use cpu_budget::JailCpuBudget;
pub use credentials::{CredentialPlan, MAX_SUPPLEMENTARY_GROUPS};
pub use error::AdmissionError;
#[cfg(target_os = "linux")]
pub use execution_storage::{ExecutionSocketNode, validate_execution_storage};
#[cfg(target_os = "linux")]
pub use fd_table::close_unlisted_descriptors;
#[cfg(unix)]
pub use immutable::MAX_IMMUTABLE_BYTES;
#[cfg(target_os = "linux")]
pub use landlock::{
    AbstractSocketScope, CUSTOM_VSOCK_MIN_LANDLOCK_ABI, require_custom_vsock_landlock,
    restrict_custom_vsock,
};
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub use launch_spec::JailMountSource;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub use launcher::{
    BrokerCloneConfig, BrokerDescriptor, JailDescriptor, JailLaunchConfig, JailedChild,
    PreparedJailLaunch, check_namespace_readiness, verify_static_stage1,
};
pub use limit_policy::{JailLimit, JailLimitError, JailLimitRule, ResolvedJailLimit};
#[cfg(unix)]
pub use manifest::{
    CapabilityAccess, DescriptorGrant, DescriptorIdentity, DescriptorKind, MAX_DESCRIPTORS,
    validate_descriptor_bundle,
};
#[cfg(all(
    feature = "qualification",
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub use namespace::qualify_namespace_bootstrap;
#[cfg(unix)]
pub use plan::{
    CapabilityMount, CapabilityPurpose, EnvironmentGrant, JailPlan, LimitPlan,
    MAX_ENVIRONMENT_GRANTS, MAX_MOUNTS, MAX_PLAN_STRING_BYTES, PlannedDescriptor,
    RuntimeArchitecture,
};
#[cfg(target_os = "linux")]
pub use private_root::{NamespaceMountSource, PrivateRootLimits, PrivateRootPlan};
#[cfg(all(
    feature = "qualification",
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub use qualification_scope::qualify_custom_vsock_scope;
#[cfg(target_os = "linux")]
pub use restrictions::{restrict_namespace_child, restrict_runtime_dumpability};
pub use sealed_plan::{MAX_PLAN_BYTES, SealedPlan};
#[cfg(target_os = "linux")]
pub use seccomp::{ArgumentCondition, SeccompFilter, SyscallRule};
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub use stage1::{enter_jailer_stage1, report_jailer_setup_error};
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub use vmm_policy::{activate_scoped_vmm_seccomp, jail_policy_digests, vmm_seccomp_policy};

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub use broker_policy::{broker_policy_digests, broker_seccomp_policy};
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub use broker_stage::{BrokerMember, BrokerStage, enter_broker_stage};

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub use bundle_identity::JailerBundleIdentity;
#[cfg(target_os = "linux")]
pub use verity::{enable_bundle_verity, measure_bundle_verity};
