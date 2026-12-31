//! Shared task and wire contract types for microsandbox.

#![warn(missing_docs)]

extern crate self as microsandbox_types;

mod cloud;
mod command;
mod domain;
mod error;
mod exec;

#[doc(hidden)]
pub mod compat;
pub mod events;
mod guest_flush;
#[doc(hidden)]
pub mod helpers;
pub mod memory_cache;
pub mod modify;
pub mod network_event;
#[doc(hidden)]
#[cfg(feature = "progress")]
pub mod pull_progress;
mod registry;
mod secret;
#[doc(hidden)]
pub mod secret_plan;
pub mod snapshot;
pub mod startup_progress;
mod validation;

#[cfg(feature = "ts")]
pub mod typescript;

//--------------------------------------------------------------------------------------------------
// Exports
//--------------------------------------------------------------------------------------------------

pub use microsandbox_types_macros::ConfigPatch;

pub use cloud::{
    CLOUD_MODIFICATION_FAILED, CLOUD_MODIFICATION_IN_PROGRESS, CLOUD_MODIFICATION_REFUSED,
    CLOUD_MODIFICATION_UNSUPPORTED, CloudChangeKind, CloudCheckpointRemoveResult, CloudCompute,
    CloudComputeType, CloudConfigPlannedChange, CloudCreateSandboxRequest,
    CloudCreateSandboxResponse, CloudCreateServiceRequest, CloudCreateSnapshotRequest,
    CloudDiskImageFormat, CloudErrorBody, CloudErrorDetails, CloudHeadUpdate,
    CloudHeadUpdateReason, CloudHostPattern, CloudMessageResponse, CloudModificationConflict,
    CloudModificationDisposition, CloudModificationRejection, CloudModificationWarning,
    CloudNetworkSpec, CloudPaginated, CloudPatch, CloudPlannedChange, CloudPullPolicy,
    CloudRemovedCheckpoint, CloudResourceConvergenceState, CloudResourceKind,
    CloudResourceResizeStatus, CloudRlimit, CloudRlimitResource, CloudRootfsSource,
    CloudSandboxComputeResources, CloudSandboxModificationApplyRequest,
    CloudSandboxModificationPlan, CloudSandboxModificationPlanRequest, CloudSandboxResources,
    CloudSandboxRuntimeOptions, CloudSandboxSpec, CloudSandboxStatus, CloudSandboxStatusReason,
    CloudSecretApplyEntry, CloudSecretChangeKind, CloudSecretEntry, CloudSecretMaterial,
    CloudSecretPlanEntry, CloudSecretPlannedChange, CloudSecretSource, CloudSecretValue,
    CloudSecretsConfig, CloudService, CloudServiceStatus, CloudServiceTarget, CloudSnapshot,
    CloudSnapshotDetails, CloudSnapshotGroupInfo, CloudSnapshotGroupRemoveResult,
    CloudSnapshotGroupTarget, CloudSnapshotKind, CloudSnapshotLocation, CloudSnapshotOperation,
    CloudSnapshotOperationStatus, CloudSnapshotSourceBinding, CloudSnapshotSourceStatus,
    CloudSnapshotSpec, CloudUpdateServiceRequest, CloudUpdateSnapshotGroupRequest,
    CloudViolationAction, CloudVolumeMount,
};
#[doc(hidden)]
pub use command::{CommandResolutionError, ResolvedCommand, resolve_default_command};
pub use domain::{
    Action, CertCacheConfig, CpuPlacement, DEFAULT_DNS_EXPIRY_GRACE_SECS,
    DEFAULT_METRICS_SAMPLE_INTERVAL_MS, DEFAULT_SANDBOX_CPUS, DEFAULT_SANDBOX_MEMORY_MIB,
    DeploymentProfile, Destination, DestinationGroup, Direction, DiskImageFormat, DnsConfig,
    DnsConfigPatch, EnvVar, FlatClone, GuestClockPolicy, HandoffInit, HostPattern, HostPermissions,
    HttpConfig, HttpConfigPatch, HttpConnectCredentials, HttpDenyResponseFormat, InterceptCaConfig,
    InterfaceOverrides, InterfaceOverridesPatch, LogSource, MAX_DNS_EXPIRY_GRACE_SECS,
    MAX_SECRET_PLACEHOLDER_BYTES, MemoryPlacement, MountOptions, NamedVolumeCreate,
    NamedVolumeMode, NetworkPolicy, NetworkRateLimitDirection, NetworkRateLimiterConfig,
    NetworkRateLimiterConfigPatch, NetworkSpec, NetworkSpecPatch, NumaPlacement, OciRootfsSource,
    OutboundProxy, OwnedVolumeStorage, Patch, PlacementProfile, PortProtocol, PortRange, Protocol,
    PublishedPortSpec, PullPolicy, RateLimitConfigError, RateLimiterConfig, Rlimit, RlimitResource,
    RootDisk, RootfsSource, Rule, SandboxLogLevel, SandboxPolicy, SandboxPolicyPatch,
    SandboxResources, SandboxResourcesPatch, SandboxRuntimeOptions, SandboxRuntimeOptionsPatch,
    SandboxSpec, SandboxSpecPatch, ScopedUpstreamCaCert, ScopedVerifyUpstream, SecretConfigError,
    SecretEntry, SecretSubstitution, SecretViolationAction, SecretsConfig, SecretsConfigPatch,
    SecurityProfile, SnapshotSpec, Socks5Credentials, StatVirtualization, TlsConfig,
    TlsConfigPatch, TokenBucketConfig, TransparentHugePagePolicy, VolumeKind, VolumeMount,
    VolumeSpec, VsockRouteSpec, VsockSocketType, VsockSpec, VsockSpecPatch,
    WELL_KNOWN_NAT64_PREFIX, canonical_guest_mount_path, canonicalize_volume_mounts,
    owned_volume_mount_id,
};
pub use error::{SnapshotManifestError, SnapshotManifestResult, TypesError, TypesResult};
pub use exec::{EXEC_OUTPUT_EVENT_OVERHEAD, ExecLimits};
pub use guest_flush::GuestFlush;
pub use modify::{
    ChangeKind, ConfigPlannedChange, ModificationConflict, ModificationDisposition,
    ModificationPolicy, ModificationWarning, PlannedChange, ResourceConvergenceState, ResourceKind,
    ResourceResizeStatus, SandboxModificationPatch, SandboxModificationPlan, SecretChangeKind,
    SecretModificationPatch, SecretPlannedChange, SecretSource,
};
pub use registry::RegistryAuth;
pub use secret::SecretValue;
pub use snapshot::manifest::Manifest as SnapshotManifest;
pub use snapshot::{
    DiskCompactionDiskResult, DiskCompactionResult, DiskCompactionTarget,
    ExternalMountRestorePolicy, ExternalMountWarning,
};
pub use validation::{
    MAX_HOSTNAME_BYTES, MAX_SANDBOX_NAME_BYTES, hostname_from_sandbox_name, validate_hostname,
    validate_sandbox_name,
};
