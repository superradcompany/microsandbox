//! Explicit SDK destinations and retained resource collections.
//!
//! Contexts own shared configuration and transport state. Collections and builders
//! retain that state without requiring callers to own an `Arc`.

mod bridge;
#[cfg(feature = "cloud")]
mod cloud;
mod collections;
mod default_local;
mod dispatch;
#[cfg(feature = "local")]
pub(crate) mod local;
mod metadata;
mod misconfigured;
mod options;
mod profile;
pub(crate) mod sandbox;
mod service;
pub(crate) mod snapshot;
pub(crate) mod volume;

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

pub use bridge::{
    BridgeByteStream, BridgeContext, BridgeTransport, bridge_error_code, bridge_error_json,
    build_portable_sandbox_config, build_portable_volume_config,
};
#[cfg(feature = "net")]
pub use bridge::{
    parse_portable_network_config, parse_portable_network_policy, parse_portable_outbound_proxy,
};
#[cfg(feature = "cloud")]
pub use cloud::{DEFAULT_CLOUD_API_URL, RemoteContext, RemoteContextBuilder};
pub use collections::{Checkpoints, Sandboxes, Snapshots, Volumes};
pub use default_local::default_local_context;
pub use dispatch::Context;
#[cfg(feature = "local")]
pub(crate) use local::ControlSession;
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub use local::fuzz_unpack_local_snapshot_archive;
#[cfg(feature = "local")]
#[doc(hidden)]
pub use local::snapshot_downgrade as local_snapshot_downgrade;
#[cfg(feature = "local")]
pub use local::{LocalContext, LocalContextBuilder};
pub use metadata::{ContextInfo, ContextKind, ContextSelectionSource};
/// Compute capacity for new remote sandboxes.
pub use microsandbox_types::CloudComputeType as ComputeType;
/// Previous name for [`ComputeType`].
#[deprecated(note = "use ComputeType instead")]
pub use microsandbox_types::CloudComputeType;
pub use microsandbox_types::{
    CloudCreateSandboxRequest, CloudCreateSandboxResponse, CloudCreateServiceRequest,
    CloudErrorBody, CloudErrorDetails, CloudMessageResponse, CloudPaginated, CloudSandboxStatus,
    CloudSandboxStatusReason, CloudService, CloudServiceStatus, CloudServiceTarget,
    CloudUpdateServiceRequest,
};
#[cfg(test)]
pub(crate) use misconfigured::ConfigurationErrorBackend;
#[doc(hidden)]
pub use options::{derive_remote_from_options_json, from_options_json, remote_from_env};
pub use profile::{
    Profile, ProfileKind, configured_context, configured_provider_kind, resolve_cli_context,
    resolve_cli_context_async, resolve_context, resolve_default_backend,
};
pub(crate) use profile::{configured_context_async, resolve_default_backend_async};
pub use sandbox::{
    SandboxIdentity, SandboxInner, SandboxLocalState, SandboxOps, SandboxRecordCloudState,
    SandboxRecordInner, SandboxRecordLocalState, SandboxRemoteState,
};
pub use service::ServiceOps;
pub use snapshot::SnapshotOps;
pub use volume::{
    CloudVolumeKind, CloudVolumeStatus, VolumeInner, VolumeLocalState, VolumeOps, VolumeRemoteState,
};
