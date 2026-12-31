//! Select, validate, and encode the launch contract for an installed runtime.

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
#[cfg(windows)]
use std::os::windows::io::AsRawHandle;
use std::{
    collections::HashMap,
    fs::File,
    io::Read as _,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, LazyLock, OnceLock},
    time::{Duration, SystemTime},
};

#[cfg(feature = "net")]
use microsandbox_network::policy::{Action, Destination, Direction};
use microsandbox_protocol::bootstrap::*;
use microsandbox_runtime::launch::{LaunchCapabilities, LaunchConfig};
use microsandbox_types::compat as types_compat;
use microsandbox_types::{
    CpuPlacement, RootDisk, RootfsSource, TransparentHugePagePolicy, VolumeMount,
};
#[cfg(feature = "net")]
use microsandbox_types::{DEFAULT_DNS_EXPIRY_GRACE_SECS, HttpDenyResponseFormat};
use semver::Version;
use serde_json::{Value, json};
use tokio::{io::AsyncReadExt, process::Command, sync::Mutex};
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
};

use crate::runtime::launch_input::{legacy_cwd, legacy_env, unsupported};
use crate::{
    LocalContext, MicrosandboxError, MicrosandboxResult, SandboxConfig, config::GlobalConfig,
};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

static CONTRACTS: LazyLock<Mutex<HashMap<PathBuf, CachedContract>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static CAPABILITIES: LazyLock<Mutex<HashMap<PathBuf, CachedCapabilities>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static OWN_RUNTIME: OnceLock<OwnRuntime> = OnceLock::new();
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_VERSION_OUTPUT: u64 = 4096;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Selected process-launch contract. Previous patch numbers are v0.6.x releases.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LaunchContract {
    /// Previous runtime patch used for feature boundaries.
    pub patch: u64,
    /// Whether the executable uses the current `machine` entry point.
    pub machine: bool,
    /// Whether per-header secret scopes survive launch decoding.
    pub header_fields: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct FileIdentity {
    object: (u64, u64, u64),
    size: u64,
    modified: SystemTime,
    #[cfg(unix)]
    changed: (i64, i64),
}

struct CachedContract {
    identity: FileIdentity,
    contract: LaunchContract,
    // Retain the object so deleting/replacing a path cannot recycle its file ID.
    _file: File,
}

struct CachedCapabilities {
    identity: FileIdentity,
    capabilities: Arc<LaunchCapabilities>,
    _file: File,
}

/// The running executable, captured at registration: launch checks of a
/// runtime that is this very file read its advertisement in-process.
struct OwnRuntime {
    path: PathBuf,
    identity: FileIdentity,
    advertise: fn() -> LaunchCapabilities,
    _file: File,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl LaunchContract {
    /// Probe network features that `machine` runtimes advertise individually. Earlier contracts
    /// are covered by [`Self::validate_network`]. Callers run this before any destructive step.
    #[cfg(feature = "net")]
    pub(crate) async fn require_network_capabilities(
        self,
        msb_path: &Path,
        network: &microsandbox_network::config::NetworkConfig,
    ) -> MicrosandboxResult<()> {
        if self.machine && network.max_inbound_tcp_connections.is_some() {
            require_capability(
                msb_path,
                |capabilities| capabilities.max_inbound_tcp_connections,
                "inbound tcp connection limits",
            )
            .await?;
        }

        if self.machine && network.tcp_accept_queue_size.is_some() {
            require_tcp_accept_queue_size(msb_path).await?;
        }

        if self.machine && network.dns_expiry_grace_secs.is_some() {
            require_dns_expiry_grace(msb_path).await?;
        }

        if self.machine && network.tcp_nagle == Some(true) {
            require_tcp_nagle(msb_path).await?;
        }

        if self.machine
            && matches!(
                network.outbound_proxy,
                Some(microsandbox_network::OutboundProxy::HttpConnect { .. })
            )
        {
            require_capability(
                msb_path,
                |capabilities| capabilities.http_connect_proxy,
                "HTTP CONNECT outbound proxies",
            )
            .await?;
        }

        if self.machine
            && matches!(
                network.outbound_proxy,
                Some(microsandbox_network::OutboundProxy::HttpConnect {
                    credentials: Some(_),
                    ..
                })
            )
        {
            require_capability(
                msb_path,
                |capabilities| capabilities.http_connect_proxy_auth,
                "HTTP CONNECT proxy authentication",
            )
            .await?;
        }

        Ok(())
    }

    /// Check unresolved network intent against the selected launch contract.
    /// Source values are resolved only when building the final launch payload.
    #[cfg(feature = "net")]
    pub(crate) fn validate_network(
        self,
        network: &microsandbox_network::config::NetworkConfig,
        profile: microsandbox_types::DeploymentProfile,
    ) -> MicrosandboxResult<()> {
        network.secrets.validate().map_err(|error| {
            MicrosandboxError::InvalidConfig(format!("invalid secret configuration: {error}"))
        })?;
        if !self.header_fields()
            && network
                .secrets
                .secrets
                .iter()
                .any(|secret| !secret.substitution.header_fields.is_empty())
        {
            return unsupported("per-header secret substitution scope");
        }
        // Deserialized configs bypass the builder; refuse before spawning rather than at VM start.
        if let Some(secs) = network.dns_expiry_grace_secs
            && secs > microsandbox_types::MAX_DNS_EXPIRY_GRACE_SECS
        {
            return Err(MicrosandboxError::InvalidConfig(format!(
                "invalid DNS revalidation grace period {secs}s: must be at most {} seconds",
                microsandbox_types::MAX_DNS_EXPIRY_GRACE_SECS
            )));
        }
        if self.machine {
            return Ok(());
        }

        if matches!(
            network.outbound_proxy,
            Some(microsandbox_network::OutboundProxy::HttpConnect { .. })
        ) {
            return Err(MicrosandboxError::Runtime(upgrade_required(
                "HTTP CONNECT outbound proxies",
            )));
        }

        if network.max_udp_connections.is_some() {
            return unsupported("UDP connection limits");
        }
        if network.max_inbound_tcp_connections.is_some() {
            return unsupported("inbound tcp connection limits");
        }
        if network.tcp_accept_queue_size.is_some() {
            return unsupported("TCP accept queue size");
        }
        if network.dns_expiry_grace_secs.is_some() {
            return unsupported("DNS revalidation grace period");
        }
        if network.tcp_nagle == Some(true) {
            return unsupported("network.tcp_nagle");
        }
        if let Some(limit) = network.max_tcp_connections {
            let Some(cap) = limit.cap() else {
                return unsupported("unlimited network connections");
            };
            if cap.get() > 4096 {
                return unsupported("network connection limits above 4096");
            }
            if profile == microsandbox_types::DeploymentProfile::MultiTenant && cap.get() > 256 {
                return unsupported("multi-tenant network connection limits above 256");
            }
        }
        if self.patch < 18
            && network.strict
            && network.policy.rules.iter().any(|rule| {
                rule.action == Action::Allow
                    && matches!(rule.direction, Direction::Egress | Direction::Any)
                    && matches!(
                        rule.destination,
                        Destination::Domain(_) | Destination::DomainSuffix(_)
                    )
            })
        {
            return unsupported("strict network authority");
        }
        if self.patch < 9 && network.rate_limiter.is_some() {
            return unsupported("network rate limits");
        }
        if self.patch < 17 && network.outbound_proxy.is_some() {
            return unsupported("outbound proxy");
        }
        let mut secrets = serde_json::to_value(&network.secrets)?;
        types_compat::v0_5_0::local::secrets::to_previous_version(
            secrets
                .as_object_mut()
                .expect("secret configuration object"),
        )
        .map_err(|reason| MicrosandboxError::InvalidConfig(reason.into()))?;
        Ok(())
    }

    /// Encode a launch for the selected executable without discarding unsupported intent.
    pub(crate) fn encode(self, launch: &LaunchConfig) -> MicrosandboxResult<Value> {
        // Check before the machine fast path: older machine decoders also drop
        // header scopes and would silently substitute secrets in every header.
        #[cfg(feature = "net")]
        if !self.header_fields()
            && launch.network.as_ref().is_some_and(|network| {
                network
                    .config()
                    .secrets
                    .secrets
                    .iter()
                    .any(|secret| !secret.substitution.header_fields.is_empty())
            })
        {
            // Historical contracts drop the nested allowlist and would substitute
            // in every header, silently losing the requested confidentiality scope.
            return unsupported("per-header secret substitution scope");
        }
        #[cfg(feature = "net")]
        if let Some(network) = &launch.network {
            self.validate_network(network.config(), launch.deployment_profile)?;
        }
        if !self.machine {
            return self.to_previous_version(launch);
        }

        let mut value = serde_json::to_value(launch)?;
        if !launch.nested_virt.unwrap_or(false) {
            value
                .as_object_mut()
                .expect("launch config object")
                .remove("nested_virt");
        }
        #[cfg(feature = "net")]
        let value = {
            let mut value = value;
            if let Some(source) = launch
                .network
                .as_ref()
                .map(|network| &network.config().secrets)
            {
                value["network"]["config"]["secrets"] = serde_json::to_value(
                    types_compat::v0_7_0::local::secrets::to_previous_version(source),
                )?;
            }
            value
        };

        Ok(value)
    }

    /// Send default-off policy explicitly when the selected runtime supports it.
    pub(crate) async fn encode_for_runtime(
        self,
        path: &Path,
        launch: &LaunchConfig,
    ) -> MicrosandboxResult<Value> {
        if let Some(recording) = &launch.recording {
            validate_event_capabilities(
                path,
                recording.network.is_some(),
                recording.labels.is_some(),
                recording.structured_logs,
            )
            .await?;
        }

        let mut value = self.encode(launch)?;
        if launch.nested_virt == Some(true) {
            validate_nested_host(capabilities(path).await?.as_ref())?;
        }

        if self.machine && launch.nested_virt != Some(true) {
            let capabilities = capabilities(path).await?;
            if !capabilities.protocols.contains(&2) {
                if launch.nested_virt.is_none() {
                    return Ok(value);
                }
                return Err(MicrosandboxError::Runtime(upgrade_required(
                    "nested virtualization policy",
                )));
            }

            if capabilities.nested_virt.is_some() {
                value["nested_virt"] = false.into();
            }
        }

        Ok(value)
    }

    fn to_previous_version(self, launch: &LaunchConfig) -> MicrosandboxResult<Value> {
        if launch.recording.is_some() {
            return unsupported("structured sandbox recording");
        }
        if launch.nested_virt == Some(true)
            || (launch.nested_virt == Some(false)
                && cfg!(all(target_os = "linux", target_arch = "x86_64")))
        {
            return unsupported("nested virtualization policy");
        }
        if launch.execution != microsandbox_runtime::launch::ExecutionIntent::Boot {
            return unsupported("execution restore");
        }
        if !launch.guest_clock.is_sync() {
            return unsupported("guest clock policy");
        }
        if launch.fs_state_limit_bytes.is_some() {
            return unsupported("filesystem state budget");
        }
        #[cfg(feature = "net")]
        if !launch.multi_tenant.is_default() {
            return unsupported("multi-tenant configuration");
        }
        if !launch.owned_volumes.is_empty() {
            return unsupported("sandbox-owned volumes");
        }
        if self.patch < 16 && !launch.file_mounts.is_empty() {
            return unsupported("isolated file mounts");
        }
        #[cfg(feature = "net")]
        if self.patch >= 16 && u64::from(launch.sandbox_slot) > u64::from(u16::MAX) {
            return unsupported("network slot outside the previous 16-bit range");
        }
        if !launch.rootfs.disk_layers.is_empty() || !launch.rootfs.upper_layers.is_empty() {
            return unsupported("layered execution restore");
        }
        let mut value = serde_json::to_value(launch)?;
        let fields = value.as_object_mut().expect("launch config object");
        for key in [
            "protected_guest_state",
            "execution",
            "checkpoint_restore",
            "memory_cache_dir",
            "nested_virt",
        ] {
            fields.remove(key);
        }
        let rootfs = fields["rootfs"].as_object_mut().expect("rootfs object");
        for key in ["disk_layers", "upper_layers", "disk_runtime_owned"] {
            rootfs.remove(key);
        }
        if self.legacy_env() {
            if self.patch < 9 {
                if launch.cpu_placement != CpuPlacement::Inherit
                    || launch.placement_profile_name.is_some()
                    || launch.placement_profile.is_some()
                {
                    return unsupported("CPU placement");
                }
                if launch.thp != TransparentHugePagePolicy::Madvise {
                    return unsupported("transparent huge-page policy");
                }
                if !launch.vsock.is_empty() {
                    return unsupported("host socket forwarding");
                }
                if launch.rootfs.upper_format.is_some() {
                    return unsupported("custom root-disk format");
                }
                if matches!(
                    launch.bootstrap.block_root,
                    Some(BootstrapBlockRoot::OciErofs {
                        upper: BootstrapBlockRootUpper::Tmpfs { .. },
                        ..
                    })
                ) {
                    return unsupported("RAM-backed root disk");
                }
                #[cfg(feature = "net")]
                if launch.deployment_profile != microsandbox_types::DeploymentProfile::default() {
                    return unsupported("deployment profile");
                }
            }
            let env = legacy_env(&launch.bootstrap)?;
            value["env"] = json!(env);
            value["workdir"] = json!(launch.bootstrap.default_cwd);
            // Keep the typed input too: a compatible future entry point can consume
            // it without reintroducing delimiter constraints into its guest transport.
        }
        #[cfg(feature = "net")]
        if !self.resolved_network() && !value["network"].is_null() {
            if !value["network"]["outbound_proxy"].is_null() {
                return unsupported("outbound proxy");
            }
            value["network"] = value["network"]["config"].take();
        }
        #[cfg(feature = "net")]
        if !value["network"].is_null() {
            // Previous releases used the previous secret-policy field names.
            let network = if self.resolved_network() {
                &mut value["network"]["config"]
            } else {
                &mut value["network"]
            };
            // Explicit UDP limits, accept queue sizes and revalidation grace periods were rejected
            // above; omit the new optional keys entirely when encoding a previous producer's
            // network object.
            if let Some(fields) = network.as_object_mut() {
                fields.remove("max_udp_connections");
                fields.remove("tcp_accept_queue_size");
                fields.remove("dns_expiry_grace_secs");
                fields.remove("tcp_nagle");
            }
            // Pin the previous default at the boundary; omission on the current contract
            // intentionally has a different meaning and must not broaden an old launch.
            if network["max_connections"].is_null() {
                network["max_connections"] = json!(256);
            }
            if let Some(secrets) = network.get_mut("secrets").and_then(Value::as_object_mut) {
                types_compat::v0_5_0::local::secrets::to_previous_version(secrets)
                    .map_err(|reason| MicrosandboxError::InvalidConfig(reason.into()))?;
            }
        }
        Ok(value)
    }

    /// Whether the previous launcher accepts a lifecycle lock descriptor.
    #[cfg(any(unix, test))]
    pub(crate) fn lifecycle_lock_argument(self) -> bool {
        self.patch >= 9
    }
    /// Whether guest settings use the previous environment transport.
    pub(crate) fn legacy_env(self) -> bool {
        self.patch < 10
    }
    /// Check a workdir the way this contract's launch encoder will.
    pub(crate) fn validate_workdir(self, workdir: &str) -> MicrosandboxResult<()> {
        if self.machine || !self.legacy_env() {
            return Ok(());
        }
        legacy_cwd(workdir)
    }
    /// Whether network settings use a resolved envelope.
    pub(crate) fn resolved_network(self) -> bool {
        self.patch >= 17
    }

    /// Validate CPU and memory expansion capacity carried in launch arguments.
    /// Live resizing requires v0.6.4 or a current runtime contract.
    pub(crate) fn validate_capacity(
        self,
        cpus: u8,
        max_cpus: u8,
        memory: u32,
        max_memory: u32,
    ) -> MicrosandboxResult<()> {
        if !self.machine && self.patch < 4 && (max_cpus > cpus || max_memory > memory) {
            return Err(MicrosandboxError::unsupported(
                crate::error::Operation::SandboxStart,
                crate::error::UnsupportedReason::NotAvailable(
                "resource hotplug capacity requires runtime v0.6.4 or newer; use fixed CPU and memory sizes with this runtime".into()),
            ));
        }
        Ok(())
    }

    /// Whether this launch contract supports per-header secret substitution
    /// scopes (`SecretSubstitution.header_fields`).
    pub fn header_fields(self) -> bool {
        self.header_fields
    }

    /// Select the shared machine wire contract independently of package versions.
    fn from_capabilities(
        version: &Version,
        capabilities: &LaunchCapabilities,
    ) -> MicrosandboxResult<Self> {
        if !capabilities.protocols.contains(&2) {
            return Err(MicrosandboxError::Runtime(upgrade_required(
                "launch protocol 2",
            )));
        }
        // Released 0.7.7–0.7.16 and the original 0.8.0 build support header
        // scopes but predate this advertisement. Keep that historical evidence
        // bounded; future versions must advertise support, not inherit it by name.
        let historical_header_fields = version.pre.is_empty()
            && ((version.major == 0 && version.minor == 7 && (7..=16).contains(&version.patch))
                || (version.major == 0 && version.minor == 8 && version.patch == 0));
        Ok(Self {
            patch: 18,
            machine: true,
            header_fields: capabilities
                .header_fields
                .unwrap_or(historical_header_fields),
        })
    }

    fn from_version(version: &Version) -> MicrosandboxResult<Self> {
        if version.major == 0 && version.minor == 6 && version.patch <= 18 && version.pre.is_empty()
        {
            Ok(Self {
                patch: version.patch,
                machine: false,
                header_fields: false,
            })
        } else {
            Err(MicrosandboxError::Runtime(format!(
                "no tested sandbox launch contract for runtime {version}"
            )))
        }
    }

    /// Check SDK launch intent before preparation can replace an existing sandbox.
    pub(crate) fn validate_launch_intent(self, config: &SandboxConfig) -> MicrosandboxResult<()> {
        #[cfg(feature = "net")]
        self.validate_network(
            &config.local_network_config()?,
            config.spec.deployment_profile,
        )?;
        if self.machine {
            return Ok(());
        }
        let resources = &config.spec.resources;

        self.validate_capacity(
            resources.cpus,
            resources.max_cpus,
            resources.memory_mib,
            resources.max_memory_mib,
        )?;
        if config.checkpoint_restore.is_some()
            || config.branch_source.is_some()
            || !config.snapshot_upper_layers.is_empty()
            || !config.snapshot_root_layer_sources.is_empty()
        {
            return Err(MicrosandboxError::Runtime(
                "checkpoint restore, branch, or disk chains require a newer runtime launch contract"
                    .into(),
            ));
        }
        let launch = LaunchConfig {
            bootstrap: crate::runtime::spawn::guest_bootstrap(config),
            cpu_placement: resources.cpu_placement,
            placement_profile_name: resources.placement_profile.clone(),
            thp: resources.thp,
            nested_virt: resources.nested_virt,
            guest_clock: config.spec.runtime.guest_clock.unwrap_or_default(),
            vsock: config.spec.vsock.routes.clone(),
            owned_volumes: config
                .spec
                .mounts
                .iter()
                .filter(|mount| matches!(mount, VolumeMount::Owned { .. }))
                .cloned()
                .collect(),
            #[cfg(feature = "net")]
            deployment_profile: config.spec.deployment_profile,
            ..Default::default()
        };
        if self.patch < 7
            && matches!(
                config.spec.image,
                RootfsSource::Bind {
                    follow_root_symlinks: true,
                    ..
                }
            )
        {
            return Err(MicrosandboxError::Runtime(
                "root symlink traversal requires a newer runtime launch contract".into(),
            ));
        }
        if self.patch < 9
            && let RootfsSource::Oci(oci) = &config.spec.image
            && matches!(
                &oci.root_disk,
                Some(RootDisk::Flat { .. } | RootDisk::Tmpfs { .. } | RootDisk::DiskImage { .. })
            )
        {
            return Err(MicrosandboxError::Runtime(
                "custom root disk requires a newer runtime launch contract".into(),
            ));
        }
        // These mount settings are supplied after host-side mount resolution, so
        // reject unsupported intent before replacement as well as at launch.
        for mount in &config.spec.mounts {
            if self.patch < 16
                && let VolumeMount::Bind { host, .. } = mount
                && host.is_file()
            {
                return unsupported("isolated file mounts");
            }
            let (options, follow_root_symlinks) = match mount {
                VolumeMount::Bind {
                    options,
                    follow_root_symlinks,
                    ..
                }
                | VolumeMount::Named {
                    options,
                    follow_root_symlinks,
                    ..
                } => (options, *follow_root_symlinks),
                VolumeMount::Owned { options, .. }
                | VolumeMount::Tmpfs { options, .. }
                | VolumeMount::DiskImage { options, .. } => (options, false),
            };
            if (self.patch < 7 && follow_root_symlinks)
                || (self.patch < 15
                    && (options.override_uid.is_some() || options.override_gid.is_some()))
            {
                return Err(MicrosandboxError::Runtime(
                    "mount options require a newer runtime launch contract".into(),
                ));
            }
        }
        self.encode(&launch)?;
        Ok(())
    }
}

impl LaunchContract {
    /// Runtimes from v0.6.7 refuse a bind root that goes through a symlink unless
    /// the mount sets `follow_root_symlinks`; earlier ones always follow it.
    pub(crate) fn refuses_symlinked_bind_roots(&self) -> bool {
        self.machine || self.patch >= 7
    }
}

impl FileIdentity {
    fn capture(file: &File) -> std::io::Result<Self> {
        let metadata = file.metadata()?;
        #[cfg(unix)]
        let object = (metadata.dev(), metadata.ino(), 0);
        #[cfg(windows)]
        let object = {
            let mut info = std::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
            // SAFETY: the file owns this handle; the API initializes `info` on success.
            if unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) } == 0 {
                return Err(std::io::Error::last_os_error());
            }
            let info = unsafe { info.assume_init() };
            (
                u64::from(info.dwVolumeSerialNumber),
                u64::from(info.nFileIndexHigh),
                u64::from(info.nFileIndexLow),
            )
        };
        Ok(Self {
            object,
            size: metadata.len(),
            modified: metadata.modified()?,
            #[cfg(unix)]
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        })
    }
}

impl LocalContext {
    /// Check launch intent before create can replace an existing sandbox.
    /// Host paths, named volumes and network slots are checked again in the final encoder.
    pub(crate) async fn validate_runtime_config(
        &self,
        config: &SandboxConfig,
    ) -> MicrosandboxResult<()> {
        let global = self.config();
        let recording_events = self
            .config_sources()
            .event_selectors(config)
            .is_some_and(|selectors| !selectors.is_empty());
        let label_recording = self.config_sources().label_recording_policy().is_some();
        #[cfg(feature = "net")]
        let network = config.local_network_config()?;
        #[cfg(feature = "net")]
        network.secrets.validate().map_err(|error| {
            MicrosandboxError::InvalidConfig(format!("invalid secret configuration: {error}"))
        })?;
        let needs_bindings = !config.deferred_command_bindings.is_empty();
        let needs_guard = needs_bindings || config.retained_exec_limits().is_some();
        let needs_feature_probe =
            needs_guard || recording_events || label_recording || global.logs.structured;
        let runtime = match crate::setup::resolve_runtime(global) {
            Ok(runtime) => runtime,
            #[cfg(feature = "embed-binaries")]
            Err(MicrosandboxError::RuntimeNotInstalled(_))
                if config.spec.resources.nested_virt == Some(true) || needs_feature_probe =>
            {
                // Keep first-use installation working, but discover host support
                // before replacement can remove the existing sandbox.
                crate::setup::ensure_runtime(
                    global,
                    crate::setup::InstallOptions {
                        source: crate::setup::InstallSource::EmbeddedArchive,
                        ..Default::default()
                    },
                )
                .await?
            }
            Err(MicrosandboxError::RuntimeNotInstalled(_))
                if config.spec.resources.nested_virt != Some(true) && !needs_feature_probe =>
            {
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        require_protected_guest_state(&runtime.msb_path).await?;
        if needs_guard {
            let advertisement = capabilities(&runtime.msb_path).await?;
            require_restore_guard(
                &advertisement,
                config.retained_exec_limits().is_some(),
                needs_bindings,
            )?;
        }
        let contract = resolve(&runtime.msb_path).await?;
        validate_nested_virt(&runtime.msb_path, config, contract).await?;
        contract.validate_launch_intent(config)?;
        #[cfg(feature = "net")]
        validate_http_deny_response(&runtime.msb_path, config).await?;
        // Probed here, not only at spawn, so `replace` cannot delete its target first.
        #[cfg(feature = "net")]
        contract
            .require_network_capabilities(&runtime.msb_path, &network)
            .await?;
        validate_event_capabilities(
            &runtime.msb_path,
            recording_events,
            label_recording,
            global.logs.structured,
        )
        .await?;
        validate_exec_limits(&runtime.msb_path, config).await?;
        validate_guest_clock(&runtime.msb_path, config).await?;
        validate_fs_state_limit(&runtime.msb_path, global).await?;
        #[cfg(feature = "net")]
        validate_multi_tenant_config(&runtime.msb_path, config, global).await?;
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Register the running executable's launch advertisement. A launch check of
/// a runtime that is this same file (same canonical path and identity as now)
/// is then answered without spawning `msb __launch-protocol`. The identity is
/// captured here, so call it as early as possible; a file replaced afterwards
/// is probed as usual. Only the first registration counts. For the msb CLI:
/// the advertisement must be what this executable prints to that probe.
#[doc(hidden)]
pub fn register_own_runtime(advertise: fn() -> LaunchCapabilities) -> std::io::Result<()> {
    register_runtime_at(&std::env::current_exe()?, advertise)
}

// Process-wide and first-wins, so at most one test may register a runtime.
fn register_runtime_at(path: &Path, advertise: fn() -> LaunchCapabilities) -> std::io::Result<()> {
    let path = std::fs::canonicalize(path)?;
    let file = File::open(&path)?;
    let identity = FileIdentity::capture(&file)?;
    let _ = OWN_RUNTIME.set(OwnRuntime {
        path,
        identity,
        advertise,
        _file: file,
    });
    Ok(())
}

// Bounded like a probe: the advertisement asks the host hypervisor. A
// detached thread, not `spawn_blocking`: dropping a Tokio runtime waits for
// its blocking tasks, so a stalled query would hang the CLI after the timeout.
async fn bounded_advertise(
    advertise: fn() -> LaunchCapabilities,
    timeout: Duration,
) -> MicrosandboxResult<LaunchCapabilities> {
    let (sender, receiver) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("msb-launch-advertise".into())
        .spawn(move || {
            let _ = sender.send(advertise());
        })?;
    tokio::time::timeout(timeout, receiver)
        .await
        .map_err(|_| MicrosandboxError::Runtime("runtime version probe timed out".into()))?
        .map_err(|_| MicrosandboxError::Runtime("runtime version probe failed".into()))
}

/// Check a workdir against the installed runtime's launch contract, as create's
/// [`LocalContext::validate_runtime_config`] does, without checking the rest of the config.
pub(crate) async fn validate_runtime_workdir(
    workdir: &str,
    global: &GlobalConfig,
) -> MicrosandboxResult<()> {
    let runtime = match crate::setup::resolve_runtime(global) {
        Ok(runtime) => runtime,
        Err(MicrosandboxError::RuntimeNotInstalled(_)) => return Ok(()),
        Err(error) => return Err(error),
    };
    resolve(&runtime.msb_path).await?.validate_workdir(workdir)
}

pub(crate) async fn resolve(path: &Path) -> MicrosandboxResult<LaunchContract> {
    let path = std::fs::canonicalize(path)?;
    // Serialize cold discovery so concurrent starts share one probe. No failed
    // or canceled discovery is cached, and the lock is released on cancellation.
    let mut contracts = CONTRACTS.lock().await;
    let file = File::open(&path)?;
    let identity = FileIdentity::capture(&file)?;
    let mut magic = [0; 2];
    let wrapper = (&file).read(&mut magic)? == 2 && magic == *b"#!";

    if let Some(cached) = contracts
        .get(&path)
        .filter(|cached| !wrapper && cached.identity == identity)
    {
        return Ok(cached.contract);
    }
    let inspect_path = path.clone();
    let embedded = if wrapper {
        None
    } else {
        tokio::task::spawn_blocking(move || crate::setup::resolve_runtime_version(inspect_path))
            .await
            .map_err(|_| {
                MicrosandboxError::Runtime("runtime version inspection task failed".into())
            })??
    };
    let modern = embedded.is_some();
    let version = match embedded {
        Some(version) => version,
        None => probe(&path).await?,
    };
    let contract = if version.major == 0 && version.minor == 6 {
        let mut contract = LaunchContract::from_version(&version)?;
        contract.machine = modern;
        contract
    } else {
        let advertised = capabilities(&path).await?;
        LaunchContract::from_capabilities(&version, &advertised)?
    };
    if FileIdentity::capture(&File::open(&path)?)? != identity
        || FileIdentity::capture(&file)? != identity
    {
        return Err(MicrosandboxError::Runtime(
            "runtime executable changed during launch discovery".into(),
        ));
    }
    // A wrapper can select another binary without changing itself. Keep support
    // for it, but do not cache an identity that says nothing about that target.
    if wrapper {
        return Ok(contract);
    }
    // Bound retained handles in long-running hosts that resolve many executables.
    if contracts.len() >= 64 {
        contracts.clear();
    }
    contracts.insert(
        path,
        CachedContract {
            identity,
            contract,
            _file: file,
        },
    );
    Ok(contract)
}

/// Probe readable denial support only when the caller explicitly requests it.
#[cfg(feature = "net")]
pub(crate) async fn validate_http_deny_response(
    path: &Path,
    config: &SandboxConfig,
) -> MicrosandboxResult<()> {
    select_http_deny_response(path, config).await.map(|_| ())
}

/// Select once before dispatch. Only proven omission permits legacy response formatting;
/// an explicit JSON choice or custom message must never be silently discarded.
#[cfg(feature = "net")]
pub(crate) async fn select_http_deny_response(
    path: &Path,
    config: &SandboxConfig,
) -> MicrosandboxResult<microsandbox_types::HttpConfig> {
    let mut http = config.spec.network.http.clone();
    if !config.spec.network.enabled || !config.spec.network.http.deny_response {
        return Ok(http);
    }
    let capabilities = capabilities(path).await.ok();
    let supported =
        capabilities
            .as_ref()
            .is_some_and(|capabilities| match http.deny_response_format {
                HttpDenyResponseFormat::Text => capabilities.http_deny_message,
                HttpDenyResponseFormat::Json => capabilities.http_deny_json,
            });
    if !supported {
        if config.has_implicit_http_defaults() {
            http.deny_response_format = HttpDenyResponseFormat::Text;
            http.deny_response = capabilities.is_some_and(|value| value.http_deny_message);
            return Ok(http);
        }
        return Err(MicrosandboxError::unsupported(
            crate::error::Operation::SandboxStart,
            crate::error::UnsupportedReason::NotAvailable(upgrade_required(
                "network.http.deny_response",
            )),
        ));
    }
    Ok(http)
}

/// Refuse runtimes that would ignore the requested hardware virtualization policy.
pub(crate) async fn validate_nested_virt(
    path: &Path,
    config: &SandboxConfig,
    contract: LaunchContract,
) -> MicrosandboxResult<()> {
    let enabled = config.spec.resources.nested_virt.unwrap_or(false);
    // Legacy encoding cannot carry an explicit enable, including wrappers around
    // new runtimes. Never infer support from historical VMX exposure.
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) && !enabled {
        return Ok(());
    }

    if let Ok(capabilities) = capabilities(path).await
        && capabilities.protocols.contains(&2)
        && capabilities.nested_virt.is_some()
    {
        if enabled {
            validate_nested_host(&capabilities)?;
        }
        if !contract.machine {
            return unsupported("nested virtualization policy through a legacy runtime or wrapper");
        }
        return Ok(());
    }
    if !enabled
        && contract.machine
        && probe(path)
            .await
            .is_ok_and(|version| version >= Version::new(0, 7, 7))
    {
        // v0.7.7 masks VMX/SVM even without the new toggle; its reader omits false.
        return Ok(());
    }
    Err(MicrosandboxError::Runtime(upgrade_required(
        "nested virtualization policy",
    )))
}

fn validate_nested_host(capabilities: &LaunchCapabilities) -> MicrosandboxResult<()> {
    if !capabilities.protocols.contains(&2) || capabilities.nested_virt.is_none() {
        return Err(MicrosandboxError::Runtime(upgrade_required(
            "nested virtualization policy",
        )));
    }
    match capabilities.nested_virt {
        Some(true) => Ok(()),
        Some(false) => Err(MicrosandboxError::unsupported(
            crate::error::Operation::SandboxStart,
            crate::error::UnsupportedReason::NotAvailable(
                "nested virtualization is unavailable on this host or backend".into(),
            ),
        )),
        None => Err(MicrosandboxError::Runtime(upgrade_required(
            "nested virtualization policy",
        ))),
    }
}

/// A memory snapshot with a captured execution policy needs a runtime that can honor it.
pub(crate) async fn validate_exec_limits(
    path: &Path,
    config: &SandboxConfig,
) -> MicrosandboxResult<()> {
    let captured_policy = config
        .restore_resources
        .agent_ready
        .as_ref()
        .and_then(|ready| ready.exec_limits);
    if captured_policy.is_none() {
        return Ok(());
    }
    require_capability(path, |capabilities| capabilities.exec_limits, "exec").await
}

/// Require support for the requested host recording features.
pub(crate) async fn validate_event_capabilities(
    path: &Path,
    network_events: bool,
    label_recording: bool,
    structured_logs: bool,
) -> MicrosandboxResult<()> {
    if !network_events && !label_recording && !structured_logs {
        return Ok(());
    }

    let advertisement = capabilities(path).await;
    // The earlier recording advertisement used a different launch payload.
    // The label capability also identifies support for the structured handoff.
    if network_events
        && !advertisement.as_ref().is_ok_and(|capabilities| {
            capabilities.network_policy_events && capabilities.label_recording_policy
        })
    {
        return Err(MicrosandboxError::Runtime(upgrade_required(
            "network policy event recording",
        )));
    }
    if (label_recording || structured_logs)
        && !advertisement.is_ok_and(|capabilities| capabilities.label_recording_policy)
    {
        let setting = if label_recording {
            "managed label recording policy"
        } else {
            "logs.structured"
        };
        return Err(MicrosandboxError::Runtime(upgrade_required(setting)));
    }
    Ok(())
}

/// Probe guest clock support only when the caller turns host synchronization off.
/// Runtimes that predate the capability would otherwise reject the launch field late.
pub(crate) async fn validate_guest_clock(
    path: &Path,
    config: &SandboxConfig,
) -> MicrosandboxResult<()> {
    if config
        .spec
        .runtime
        .guest_clock
        .unwrap_or_default()
        .is_sync()
    {
        return Ok(());
    }
    let supported = capabilities(path)
        .await
        .ok()
        .is_some_and(|capabilities| capabilities.guest_clock);
    if !supported {
        return Err(MicrosandboxError::unsupported(
            crate::error::Operation::SandboxStart,
            crate::error::UnsupportedReason::NotAvailable(upgrade_required("runtime.guest_clock")),
        ));
    }
    Ok(())
}

/// Probe operator resolver support only when a multi-tenant sandbox would send them.
/// Runtimes that predate the capability would otherwise use the built-in resolvers silently.
#[cfg(feature = "net")]
pub(crate) async fn validate_multi_tenant_config(
    path: &Path,
    config: &SandboxConfig,
    global: &GlobalConfig,
) -> MicrosandboxResult<()> {
    let profile = global
        .deployment_profile
        .unwrap_or(config.spec.deployment_profile);
    if profile != microsandbox_types::DeploymentProfile::MultiTenant
        || global.dns.nameservers.is_none()
    {
        return Ok(());
    }
    if global.dns.nameservers.as_ref().is_some_and(Vec::is_empty) {
        return Err(MicrosandboxError::InvalidConfig(
            "dns.nameservers must not be empty in multi-tenant mode".into(),
        ));
    }

    let supported = capabilities(path).await.ok().is_some_and(|capabilities| {
        capabilities.protocols.contains(&2) && capabilities.multi_tenant
    });
    if !supported {
        return Err(MicrosandboxError::unsupported(
            crate::error::Operation::SandboxStart,
            crate::error::UnsupportedReason::NotAvailable(upgrade_required("dns.nameservers")),
        ));
    }
    Ok(())
}

/// Probe filesystem state budget support only when the budget differs from the default.
/// Runtimes that predate the capability would otherwise keep the default budget silently.
pub(crate) async fn validate_fs_state_limit(
    path: &Path,
    global: &GlobalConfig,
) -> MicrosandboxResult<()> {
    if global.fs_state_limit_override().is_none() {
        return Ok(());
    }
    let supported = capabilities(path).await.ok().is_some_and(|capabilities| {
        capabilities.protocols.contains(&2) && capabilities.fs_state_limit
    });
    if !supported {
        return Err(MicrosandboxError::unsupported(
            crate::error::Operation::SandboxStart,
            crate::error::UnsupportedReason::NotAvailable(upgrade_required(
                "snapshots.max_filesystem_state_mib",
            )),
        ));
    }
    Ok(())
}

/// Optional evidence support never gates an otherwise-supported operation on an older runtime.
/// Read the existing side-effect-free probe before dispatch; a failed/old probe means no handoff.
pub(crate) async fn supports_configuration_retention(path: &Path) -> bool {
    capabilities(path).await.ok().is_some_and(|capabilities| {
        capabilities.protocols.contains(&2) && capabilities.configuration_retention
    })
}

/// Probe only the new combination. Ordinary starts/restores keep their cached,
/// process-free discovery path, and old runtimes still accept their existing wire.
pub(crate) async fn require_restore_backing(path: &Path) -> MicrosandboxResult<()> {
    require_capability(
        path,
        |capabilities| capabilities.required_restore_backing,
        "relaxed external-object validation with required resource backing",
    )
    .await
}

/// Probe only when an accept queue size is requested. `machine` runtimes that predate the field decode
/// network JSON leniently and would drop it, leaving published ports on mio's 128.
#[cfg(feature = "net")]
async fn require_tcp_accept_queue_size(path: &Path) -> MicrosandboxResult<()> {
    require_capability(
        path,
        |capabilities| capabilities.tcp_accept_queue_size,
        "a configurable TCP accept queue size",
    )
    .await
}

/// Select the default only for runtimes that advertise support. Omission at the runtime
/// boundary means zero grace, so an older SDK dropping an unknown field fails closed.
#[cfg(feature = "net")]
pub(crate) async fn select_dns_expiry_grace(path: &Path, requested: Option<u64>) -> Option<u64> {
    if requested.is_some() {
        return requested;
    }

    let supported = capabilities(path)
        .await
        .ok()
        .is_some_and(|capabilities| capabilities.dns_expiry_grace);
    if supported {
        Some(DEFAULT_DNS_EXPIRY_GRACE_SECS)
    } else {
        None
    }
}

/// Probe only when a grace period is requested. `machine` runtimes that predate the field
/// decode network JSON leniently and would drop it, keeping their previous revalidation rules.
#[cfg(feature = "net")]
async fn require_dns_expiry_grace(path: &Path) -> MicrosandboxResult<()> {
    require_capability(
        path,
        |capabilities| capabilities.dns_expiry_grace,
        "a configurable DNS revalidation grace period",
    )
    .await
}

/// Probe only when Nagle batching is enabled. `machine` runtimes that predate the field decode
/// network JSON leniently and would ignore it.
#[cfg(feature = "net")]
async fn require_tcp_nagle(path: &Path) -> MicrosandboxResult<()> {
    require_capability(
        path,
        |capabilities| capabilities.tcp_nagle,
        "network.tcp_nagle",
    )
    .await
}

/// This is a security prerequisite for every start, rather than an optional feature.
/// Probe failures are refusals too: older executables may not recognize the probe command.
pub(crate) async fn require_protected_guest_state(path: &Path) -> MicrosandboxResult<()> {
    let result = capabilities(path).await;
    let supported = result.as_ref().is_ok_and(|capabilities| {
        capabilities.protocols.contains(&2) && capabilities.protected_guest_state
    });
    if supported {
        return Ok(());
    }
    let detail = result
        .err()
        .map(|error| format!(" Probe failed: {error}."))
        .unwrap_or_default();
    Err(MicrosandboxError::Runtime(format!(
        "upgrade required: selected runtime {} does not advertise protected sandbox state. \
         Update the runtime in the configured home, or select a patched runtime explicitly, \
         then retry. Updating the SDK alone may leave an older installed runtime selected.{detail}",
        path.display()
    )))
}

async fn require_capability(
    path: &Path,
    advertised: impl FnOnce(&LaunchCapabilities) -> bool,
    feature: &str,
) -> MicrosandboxResult<()> {
    let capabilities = capabilities(path).await?;
    let supported = capabilities.protocols.contains(&2) && advertised(&capabilities);
    if !supported {
        return Err(MicrosandboxError::Runtime(upgrade_required(feature)));
    }
    Ok(())
}

pub(crate) async fn require_storage_reader(path: &Path) -> MicrosandboxResult<()> {
    require_capability(
        path,
        |capabilities| capabilities.storage_reader && capabilities.protected_guest_state,
        "the embedded storage recovery reader",
    )
    .await
}

// Cache successful discovery for unchanged native executables. Wrappers can
// switch their target without changing identity.
async fn capabilities(path: &Path) -> MicrosandboxResult<Arc<LaunchCapabilities>> {
    let path = std::fs::canonicalize(path)?;
    let file = File::open(&path)?;
    let identity = FileIdentity::capture(&file)?;
    let mut magic = [0; 2];
    let wrapper = (&file).read(&mut magic)? == 2 && magic == *b"#!";
    if wrapper {
        return Ok(Arc::new(serde_json::from_slice(
            &bounded_probe(&path, "__launch-protocol").await?,
        )?));
    }
    {
        let cached = CAPABILITIES.lock().await;
        if let Some(entry) = cached.get(&path).filter(|entry| entry.identity == identity) {
            return Ok(entry.capabilities.clone());
        }
    }
    let capabilities = if let Some(own) = OWN_RUNTIME
        .get()
        .filter(|own| own.path == path && own.identity == identity)
    {
        Arc::new(bounded_advertise(own.advertise, PROBE_TIMEOUT).await?)
    } else {
        let capabilities = Arc::new(serde_json::from_slice::<LaunchCapabilities>(
            &bounded_probe(&path, "__launch-protocol").await?,
        )?);
        if FileIdentity::capture(&File::open(&path)?)? != identity
            || FileIdentity::capture(&file)? != identity
        {
            return Err(MicrosandboxError::Runtime(
                "runtime executable changed during capability discovery".into(),
            ));
        }
        capabilities
    };
    let mut cached = CAPABILITIES.lock().await;
    if cached.len() >= 64 {
        cached.clear();
    }
    cached.insert(
        path,
        CachedCapabilities {
            identity,
            capabilities: capabilities.clone(),
            _file: file,
        },
    );
    Ok(capabilities)
}

async fn probe(path: &Path) -> MicrosandboxResult<Version> {
    parse_version(&bounded_probe(path, "--version").await?)
}

async fn bounded_probe(path: &Path, argument: &str) -> MicrosandboxResult<Vec<u8>> {
    let mut child = super::child_process::spawn_kill_on_drop(
        Command::new(path)
            .arg(argument)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null()),
    )?;
    let output = child.stdout.take().ok_or_else(|| {
        MicrosandboxError::Runtime("runtime version probe has no output pipe".into())
    })?;
    let mut output = output.take(MAX_VERSION_OUTPUT + 1);
    let mut bytes = Vec::new();
    let outcome = tokio::time::timeout(PROBE_TIMEOUT, async {
        output.read_to_end(&mut bytes).await?;
        if bytes.len() as u64 > MAX_VERSION_OUTPUT {
            return Err(std::io::Error::other(
                "runtime version output exceeds limit",
            ));
        }
        child.wait().await
    })
    .await;
    let status = match outcome {
        Ok(Ok(status)) => status,
        other => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err(MicrosandboxError::Runtime(
                if other.is_err() {
                    "runtime version probe timed out"
                } else {
                    "runtime version probe failed"
                }
                .into(),
            ));
        }
    };
    if !status.success() {
        return Err(MicrosandboxError::Runtime(
            "runtime version probe exited unsuccessfully".into(),
        ));
    }
    Ok(bytes)
}

fn parse_version(bytes: &[u8]) -> MicrosandboxResult<Version> {
    let parsed = std::str::from_utf8(bytes)
        .ok()
        .and_then(|text| text.trim().strip_prefix("msb "))
        .and_then(|value| Version::parse(value).ok());
    parsed.ok_or_else(|| MicrosandboxError::Runtime("unrecognized runtime version response".into()))
}

/// Restored execution limits and deferred command bindings are honored only by
/// runtimes that advertise them; older ones would drop them silently.
fn require_restore_guard(
    advertisement: &LaunchCapabilities,
    needs_limits: bool,
    needs_bindings: bool,
) -> MicrosandboxResult<()> {
    if needs_limits && !advertisement.restored_exec_limits {
        return Err(MicrosandboxError::Runtime(upgrade_required(
            "retained execution limits",
        )));
    }
    if needs_bindings && !advertisement.deferred_command_bindings {
        return Err(MicrosandboxError::Runtime(upgrade_required(
            "deferred command bindings",
        )));
    }
    Ok(())
}

/// A consistent, actionable refusal for features that cannot be downgraded.
fn upgrade_required(feature: &str) -> String {
    format!(
        "selected msb runtime does not support {feature}; \
        upgrade msb in the configured home or select a newer runtime explicitly"
    )
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // Fresh executable scripts can stall in macOS loader startup when many fixtures launch
    // together. Keep these wall-clock-bounded fixtures separate without changing the real
    // probe deadline or retries. Each test still controls its own concurrent discovery calls;
    // real-runtime compatibility tests and production callers do not acquire this mutex.
    #[cfg(unix)]
    static PROBE_FIXTURES: Mutex<()> = Mutex::const_new(());

    #[test]
    fn symlinked_bind_roots_are_only_refused_from_the_enforcing_runtime() {
        let contract = |patch, machine| LaunchContract {
            patch,
            machine,
            header_fields: machine,
        };
        assert!(!contract(0, false).refuses_symlinked_bind_roots());
        assert!(!contract(6, false).refuses_symlinked_bind_roots());
        assert!(contract(7, false).refuses_symlinked_bind_roots());
        assert!(contract(18, false).refuses_symlinked_bind_roots());
        assert!(contract(0, true).refuses_symlinked_bind_roots());
    }

    #[cfg(unix)]
    #[test]
    fn launch_checks_ignore_sdk_only_saved_metadata() {
        let mut config = crate::test_support::fixtures::decode(include_str!(
            "../db/fixtures/config-0.6.18.json"
        ))
        .unwrap();
        config.snapshot_parent = Some("parent-snapshot".into());
        LaunchContract {
            patch: 18,
            machine: false,
            header_fields: false,
        }
        .validate_launch_intent(&config)
        .unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn workdir_check_matches_the_launch_encoder() {
        let mut config = crate::test_support::fixtures::decode(include_str!(
            "../db/fixtures/config-0.6.18.json"
        ))
        .unwrap();
        let mut legacy_checked = false;
        for (patch, machine) in (0..=18).map(|patch| (patch, false)).chain([(18, true)]) {
            let contract = LaunchContract {
                patch,
                machine,
                header_fields: false,
            };
            config.spec.runtime.workdir = Some("/app".into());
            if contract.validate_launch_intent(&config).is_err() {
                continue;
            }
            for workdir in ["/app", "/caf\u{e9}", "/a\"b", "/a\tb"] {
                config.spec.runtime.workdir = Some(workdir.into());
                assert_eq!(
                    contract.validate_workdir(workdir).is_ok(),
                    contract.validate_launch_intent(&config).is_ok(),
                    "patch {patch}, machine {machine}, {workdir:?}"
                );
                if !machine && patch < 10 && workdir != "/app" {
                    assert!(contract.validate_workdir(workdir).is_err());
                    legacy_checked = true;
                }
            }
        }
        assert!(legacy_checked);
    }

    #[cfg(feature = "net")]
    #[test]
    fn launch_checks_preserve_secret_sources_and_reject_unsupported_network_intent() {
        let mut config = crate::test_support::fixtures::decode(include_str!(
            "../db/fixtures/config-0.6.18-secret-default.json"
        ))
        .unwrap();
        config.spec.network.secrets.as_mut().unwrap().secrets[0].source =
            Some(microsandbox_types::SecretSource::Env {
                var: "MSB_PREFLIGHT_DOES_NOT_RESOLVE_THIS_SOURCE".into(),
            });
        let contract = LaunchContract {
            patch: 18,
            machine: false,
            header_fields: false,
        };
        contract.validate_launch_intent(&config).unwrap();
        config.spec.network.max_udp_connections = Some(50);
        assert!(
            contract
                .validate_launch_intent(&config)
                .unwrap_err()
                .to_string()
                .contains("UDP connection limits")
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn protected_state_probe_fails_closed_and_identifies_the_selected_executable() {
        let directory = tempfile::tempdir().unwrap();
        for (name, response) in [
            ("old", "printf '%s' '{\"protocols\":[2,1]}'"),
            (
                "disabled",
                "printf '%s' '{\"protocols\":[2],\"protected_guest_state\":false}'",
            ),
            ("malformed", "printf '%s' 'invalid response'"),
            ("unknown-command", "exit 2"),
        ] {
            let executable = script(directory.path(), name, response);
            let error = require_protected_guest_state(&executable)
                .await
                .unwrap_err()
                .to_string();
            assert!(error.contains("upgrade required"), "{error}");
            assert!(error.contains(&executable.display().to_string()), "{error}");
            assert!(error.contains("Updating the SDK alone"), "{error}");
        }
        let patched = script(
            directory.path(),
            "patched",
            "printf '%s' '{\"protocols\":[2],\"protected_guest_state\":true}'",
        );
        require_protected_guest_state(&patched).await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn required_backing_probe_distinguishes_old_and_capable_runtimes() {
        let _fixture_guard = PROBE_FIXTURES.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let old = script(
            dir.path(),
            "old-capabilities",
            "printf '%s' '{\"protocols\":[2,1]}'",
        );
        let error = require_restore_backing(&old).await.unwrap_err().to_string();
        assert!(error.contains("upgrade msb"));
        assert!(error.contains("required resource backing"));
        let new = script(
            dir.path(),
            "new-capabilities",
            "printf '%s' '{\"protocols\":[2,1],\"required_restore_backing\":true}'",
        );
        require_restore_backing(&new).await.unwrap();
        let malformed = script(
            dir.path(),
            "malformed-capabilities",
            "printf '%s' '{\"protocols\":[2],\"required_restore_backing\":\"true\"}'",
        );
        assert!(require_restore_backing(&malformed).await.is_err());
    }

    #[cfg(all(unix, feature = "net"))]
    #[tokio::test]
    async fn tcp_accept_queue_size_probe_refuses_machine_runtimes_that_would_drop_it() {
        let _fixture_guard = PROBE_FIXTURES.lock().await;
        let dir = tempfile::tempdir().unwrap();
        // v0.7.x: current `machine` entry point, but no accept queue size support to advertise.
        let old = script(
            dir.path(),
            "old-capabilities",
            "printf '%s' '{\"protocols\":[2,1],\"required_restore_backing\":true}'",
        );
        let error = require_tcp_accept_queue_size(&old)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("upgrade msb"));
        assert!(error.contains("TCP accept queue size"));
        let new = script(
            dir.path(),
            "new-capabilities",
            "printf '%s' '{\"protocols\":[2,1],\"required_restore_backing\":true,\"tcp_accept_queue_size\":true}'",
        );
        require_tcp_accept_queue_size(&new).await.unwrap();
        let protocol_1_only = script(
            dir.path(),
            "protocol-1-capabilities",
            "printf '%s' '{\"protocols\":[1],\"tcp_accept_queue_size\":true}'",
        );
        assert!(
            require_tcp_accept_queue_size(&protocol_1_only)
                .await
                .is_err()
        );
    }

    #[cfg(all(unix, feature = "net"))]
    #[tokio::test]
    async fn dns_expiry_grace_probe_refuses_runtimes_that_would_drop_it() {
        let _fixture_guard = PROBE_FIXTURES.lock().await;
        use microsandbox_network::config::NetworkConfig;
        let dir = tempfile::tempdir().unwrap();
        // Current `machine` entry point, but no grace period support to advertise.
        let old = script(
            dir.path(),
            "old-capabilities",
            "printf '%s' '{\"protocols\":[2,1],\"required_restore_backing\":true}'",
        );
        let new = script(
            dir.path(),
            "new-capabilities",
            "printf '%s' '{\"protocols\":[2,1],\"dns_expiry_grace\":true}'",
        );
        // Probing this path fails, so an Ok below proves no probe ran.
        let absent = dir.path().join("absent-msb");
        let machine = LaunchContract {
            patch: 18,
            machine: true,
            header_fields: true,
        };
        let strict: NetworkConfig =
            serde_json::from_value(json!({ "dns_expiry_grace_secs": 0 })).unwrap();

        let error = machine
            .require_network_capabilities(&old, &strict)
            .await
            .unwrap_err()
            .to_string();

        assert!(error.contains("upgrade msb"), "{error}");
        assert!(error.contains("DNS revalidation grace period"), "{error}");
        machine
            .require_network_capabilities(&new, &strict)
            .await
            .unwrap();
        machine
            .require_network_capabilities(&absent, &NetworkConfig::default())
            .await
            .unwrap();

        assert_eq!(select_dns_expiry_grace(&new, None).await, Some(60));
        assert_eq!(select_dns_expiry_grace(&old, None).await, None);
        assert_eq!(select_dns_expiry_grace(&absent, None).await, None);
        assert_eq!(select_dns_expiry_grace(&new, Some(0)).await, Some(0));
    }

    /// Explicit published-port overrides require support; omission leaves runtime defaults alone.
    #[cfg(all(unix, feature = "net"))]
    #[tokio::test]
    async fn published_tcp_overrides_require_advertised_support() {
        let _fixture_guard = PROBE_FIXTURES.lock().await;
        use microsandbox_network::config::NetworkConfig;
        let dir = tempfile::tempdir().unwrap();
        let old = script(dir.path(), "old", "printf '%s' '{\"protocols\":[2,1]}'");
        let machine = LaunchContract {
            patch: 18,
            machine: true,
            header_fields: true,
        };
        machine
            .require_network_capabilities(&dir.path().join("absent"), &NetworkConfig::default())
            .await
            .unwrap();
        for (key, value) in [
            ("max_inbound_tcp_connections", 0),
            ("max_inbound_tcp_connections", 512),
        ] {
            let network: NetworkConfig = serde_json::from_value(json!({key: value})).unwrap();
            let error = machine
                .require_network_capabilities(&old, &network)
                .await
                .unwrap_err()
                .to_string();
            assert!(error.contains("upgrade msb"), "{error}");
            let new = script(
                dir.path(),
                "supported",
                &format!("printf '%s' '{}'", json!({"protocols": [2,1], key: true})),
            );
            machine
                .require_network_capabilities(&new, &network)
                .await
                .unwrap();
            for patch in 0..=18 {
                let legacy = LaunchContract {
                    patch,
                    machine: false,
                    header_fields: false,
                };
                assert!(
                    legacy
                        .validate_network(
                            &network,
                            microsandbox_types::DeploymentProfile::SingleTenant
                        )
                        .is_err()
                );
            }
        }
    }

    /// The check create runs before `replace` touches its target: refuse a v0.7.x-shaped
    /// runtime, and do not probe at all when the key is unset or the contract predates `machine`.
    #[cfg(all(unix, feature = "net"))]
    #[tokio::test]
    async fn network_capabilities_probe_only_machine_runtimes_asked_for_an_accept_queue_size() {
        let _fixture_guard = PROBE_FIXTURES.lock().await;
        use microsandbox_network::config::NetworkConfig;

        let dir = tempfile::tempdir().unwrap();
        let old = script(
            dir.path(),
            "old-capabilities",
            "printf '%s' '{\"protocols\":[2,1],\"required_restore_backing\":true}'",
        );
        // Probing this path fails, so an Ok below proves no probe ran.
        let absent = dir.path().join("absent-msb");
        let machine = LaunchContract {
            patch: 18,
            machine: true,
            header_fields: true,
        };
        let legacy = LaunchContract {
            patch: 18,
            machine: false,
            header_fields: false,
        };
        let tuned: NetworkConfig =
            serde_json::from_value(json!({ "tcp_accept_queue_size": 4096 })).unwrap();
        let unset = NetworkConfig::default();

        let error = machine
            .require_network_capabilities(&old, &tuned)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("TCP accept queue size"), "{error}");
        machine
            .require_network_capabilities(&absent, &unset)
            .await
            .unwrap();
        legacy
            .require_network_capabilities(&absent, &tuned)
            .await
            .unwrap();
    }

    #[cfg(all(unix, feature = "net"))]
    #[tokio::test]
    async fn http_connect_credentials_require_runtime_support_before_launch() {
        use microsandbox_network::config::NetworkConfig;

        let dir = tempfile::tempdir().unwrap();
        let network: NetworkConfig = serde_json::from_value(json!({
            "outbound_proxy": {
                "protocol": "http_connect",
                "address": "127.0.0.1:3128",
                "credentials": {
                    "username": "proxy-user",
                    "password": {"kind": "env", "var": "HTTP_CONNECT_PASSWORD"}
                }
            }
        }))
        .unwrap();
        let machine = LaunchContract {
            patch: 18,
            machine: true,
            header_fields: true,
        };

        // A runtime that supports HTTP CONNECT but not its credentials would drop
        // them and connect unauthenticated, so the launch must be refused.
        for response in [
            r#"printf '%s' '{"protocols":[2,1],"http_connect_proxy":true}'"#,
            r#"printf '%s' '{"protocols":[2,1],"http_connect_proxy":true,"http_connect_proxy_auth":false}'"#,
        ] {
            let old = script(dir.path(), "unsupported-http-connect-auth", response);
            let error = machine
                .require_network_capabilities(&old, &network)
                .await
                .unwrap_err();
            assert!(error.to_string().contains("HTTP CONNECT"), "{error}");
            assert!(error.to_string().contains("upgrade msb"), "{error}");
        }

        let supported = script(
            dir.path(),
            "supported-http-connect-auth",
            r#"printf '%s' '{"protocols":[2,1],"http_connect_proxy":true,"http_connect_proxy_auth":true}'"#,
        );
        machine
            .require_network_capabilities(&supported, &network)
            .await
            .unwrap();

        // An unauthenticated HTTP CONNECT proxy must not require the auth capability.
        let plain: NetworkConfig = serde_json::from_value(json!({
            "outbound_proxy": {"protocol": "http_connect", "address": "127.0.0.1:3128"}
        }))
        .unwrap();
        let without_auth = script(
            dir.path(),
            "http-connect-without-auth",
            r#"printf '%s' '{"protocols":[2,1],"http_connect_proxy":true}'"#,
        );
        machine
            .require_network_capabilities(&without_auth, &plain)
            .await
            .unwrap();
    }

    #[cfg(all(unix, feature = "net"))]
    #[tokio::test]
    async fn http_connect_requires_runtime_support_before_launch() {
        let _fixture_guard = PROBE_FIXTURES.lock().await;
        use microsandbox_network::config::NetworkConfig;

        let dir = tempfile::tempdir().unwrap();
        let network: NetworkConfig = serde_json::from_value(json!({
            "outbound_proxy": {"protocol": "http_connect", "address": "127.0.0.1:3128"}
        }))
        .unwrap();
        let machine = LaunchContract {
            patch: 18,
            machine: true,
            header_fields: true,
        };

        for response in [
            r#"printf '%s' '{"protocols":[2,1]}'"#,
            r#"printf '%s' '{"protocols":[2,1],"http_connect_proxy":false}'"#,
            r#"printf '%s' '{"protocols":[1],"http_connect_proxy":true}'"#,
        ] {
            let old = script(dir.path(), "unsupported-http-connect", response);
            let error = machine
                .require_network_capabilities(&old, &network)
                .await
                .unwrap_err();
            assert!(error.to_string().contains("HTTP CONNECT"), "{error}");
            assert!(error.to_string().contains("upgrade msb"), "{error}");
        }

        let supported = script(
            dir.path(),
            "supported-http-connect",
            r#"printf '%s' '{"protocols":[2,1],"http_connect_proxy":true}'"#,
        );
        machine
            .require_network_capabilities(&supported, &network)
            .await
            .unwrap();

        for patch in [17, 18] {
            let legacy = LaunchContract {
                patch,
                machine: false,
                header_fields: false,
            };
            let error = legacy
                .validate_network(&network, Default::default())
                .unwrap_err();
            assert!(error.to_string().contains("HTTP CONNECT"), "{error}");
        }

        for proxy in [None, Some("socks4"), Some("socks5")] {
            let network: NetworkConfig = serde_json::from_value(json!({
                "outbound_proxy": proxy.map(|protocol| json!({
                    "protocol": protocol,
                    "address": "127.0.0.1:1080"
                }))
            }))
            .unwrap();
            machine
                .require_network_capabilities(&dir.path().join("absent-msb"), &network)
                .await
                .unwrap();
        }
    }

    #[cfg(all(unix, feature = "net"))]
    #[tokio::test]
    async fn http_deny_response_requires_an_explicit_runtime_capability() {
        let _fixture_guard = PROBE_FIXTURES.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let mut config = crate::test_support::fixtures::decode(include_str!(
            "../db/fixtures/config-0.6.18.json"
        ))
        .unwrap();
        // A disabled network needs no response capability, even with the new defaults.
        config.spec.network.enabled = false;
        config.spec.network.http = Default::default();
        validate_http_deny_response(&dir.path().join("no-probe"), &config)
            .await
            .unwrap();
        config.spec.network.enabled = true;
        config.spec.network.http.deny_response = false;
        config.spec.network.http.deny_response_format =
            microsandbox_types::HttpDenyResponseFormat::Text;
        // Disabled responses must avoid probing, including on an old runtime.
        validate_http_deny_response(&dir.path().join("no-probe"), &config)
            .await
            .unwrap();
        config.spec.network.http.network_deny_message = Some("dormant custom message".into());
        config.spec.network.http.secret_deny_message = Some("dormant secret message".into());
        validate_http_deny_response(&dir.path().join("no-probe"), &config)
            .await
            .unwrap();
        config.spec.network.http.deny_response = true;
        let legacy = script(
            dir.path(),
            "legacy-denial",
            r#"printf '%s' '{"protocols":[2,1],"http_deny_message":true}'"#,
        );
        // New SDKs retain the old runtime contract in text mode.
        config.spec.network.http.deny_message = Some("blocked {host}".into());
        validate_http_deny_response(&legacy, &config).await.unwrap();
        config.spec.network.http.deny_response_format =
            microsandbox_types::HttpDenyResponseFormat::Json;
        for response in [
            "exit 1",
            r#"printf '%s' '{"protocols":[2,1]}'"#,
            r#"printf '%s' '{"protocols":[2,1],"http_deny_message":true}'"#,
            r#"printf '%s' '{"protocols":[2,1],"http_deny_json":false}'"#,
            r#"printf '%s' '{"protocols":[2,1],"http_deny_json":"true"}'"#,
        ] {
            let path = script(dir.path(), "unsupported-denial", response);
            for message in [None, Some(""), Some("blocked {host}")] {
                config.spec.network.http.network_deny_message = message.map(str::to_owned);
                let error = validate_http_deny_response(&path, &config)
                    .await
                    .unwrap_err();
                assert!(matches!(error, MicrosandboxError::Unsupported { .. }));
                assert!(error.to_string().contains("network.http.deny_response"));
            }
        }
        let path = script(
            dir.path(),
            "supports-denial",
            r#"printf '%s' '{"protocols":[2,1],"http_deny_message":true,"http_deny_json":true}'"#,
        );
        validate_http_deny_response(&path, &config).await.unwrap();
        config.spec.network.http.deny_response_format =
            microsandbox_types::HttpDenyResponseFormat::Text;
        validate_http_deny_response(&path, &config).await.unwrap();
    }

    #[cfg(all(unix, feature = "net"))]
    #[tokio::test]
    async fn implicit_http_defaults_select_legacy_before_dispatch_but_explicit_json_is_strict() {
        let _fixture_guard = PROBE_FIXTURES.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let mut config = crate::test_support::fixtures::decode(include_str!(
            "../db/fixtures/config-0.6.18.json"
        ))
        .unwrap();
        config.spec.network.enabled = true;
        assert!(config.has_implicit_http_defaults());
        for (name, reply, enabled, format) in [
            ("no-feature", "exit 1", false, HttpDenyResponseFormat::Text),
            (
                "text",
                r#"printf '%s' '{"protocols":[2,1],"http_deny_message":true}'"#,
                true,
                HttpDenyResponseFormat::Text,
            ),
            (
                "json",
                r#"printf '%s' '{"protocols":[2,1],"http_deny_json":true}'"#,
                true,
                HttpDenyResponseFormat::Json,
            ),
        ] {
            let path = script(dir.path(), name, reply);
            let selected = select_http_deny_response(&path, &config).await.unwrap();
            assert_eq!(selected.deny_response, enabled);
            assert_eq!(selected.deny_response_format, format);
        }
        let old = script(dir.path(), "old", "exit 1");
        config.http_defaults_implicit = Some(false);
        assert!(select_http_deny_response(&old, &config).await.is_err());
        config.http_defaults_implicit = Some(true);
        config.spec.network.http.network_deny_message = Some("explicit message".into());
        assert!(select_http_deny_response(&old, &config).await.is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn nested_virt_requires_a_runtime_that_honors_the_setting() {
        let dir = tempfile::tempdir().unwrap();
        let legacy_enabled = cfg!(all(target_os = "linux", target_arch = "x86_64"));
        for version in ["0.6.0", "0.6.18", "0.7.7"] {
            let capabilities = if version == "0.7.7" {
                r#"printf '%s' '{"protocols":[2,1]}'"#
            } else {
                "exit 1"
            };
            let path = script(
                dir.path(),
                version,
                &format!(
                    r#"case "$1" in --version) printf 'msb {version}';; *) {capabilities};; esac"#
                ),
            );
            // Machine runtimes are identified by embedded binary metadata;
            // the shell fixture only models their capability/version responses.
            let contract = if version == "0.7.7" {
                LaunchContract {
                    patch: 18,
                    machine: true,
                    header_fields: true,
                }
            } else {
                resolve(&path).await.unwrap()
            };
            for requested in [None, Some(false), Some(true)] {
                let mut config = crate::test_support::fixtures::decode(include_str!(
                    "../db/fixtures/config-0.6.0.json"
                ))
                .unwrap();
                config.spec.resources.nested_virt = requested;
                let expected = requested != Some(true) && (!legacy_enabled || version == "0.7.7");
                let result = validate_nested_virt(&path, &config, contract).await;
                assert_eq!(result.is_ok(), expected, "{version}: {requested:?}");
                if expected {
                    contract.validate_launch_intent(&config).unwrap();
                    let payload = contract
                        .encode_for_runtime(
                            &path,
                            &LaunchConfig {
                                nested_virt: config.spec.resources.nested_virt,
                                ..Default::default()
                            },
                        )
                        .await
                        .unwrap();
                    assert!(payload.get("nested_virt").is_none());
                    assert!(payload.get("nested_virt_auto").is_none());
                } else {
                    assert!(
                        result
                            .unwrap_err()
                            .to_string()
                            .contains("nested virtualization policy")
                    );
                }
            }
        }

        let path = script(
            dir.path(),
            "nested-supported",
            r#"printf '%s' '{"protocols":[2,1],"nested_virt":true}'"#,
        );
        let contract = LaunchContract {
            patch: 18,
            machine: true,
            header_fields: true,
        };
        for requested in [None, Some(false), Some(true)] {
            let mut config = crate::test_support::fixtures::decode(include_str!(
                "../db/fixtures/config-0.6.0.json"
            ))
            .unwrap();
            config.spec.resources.nested_virt = requested;
            validate_nested_virt(&path, &config, contract)
                .await
                .unwrap();
            let payload = LaunchContract {
                patch: 18,
                machine: true,
                header_fields: true,
            }
            .encode_for_runtime(
                &path,
                &LaunchConfig {
                    nested_virt: requested,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            assert_eq!(
                payload.get("nested_virt"),
                Some(&serde_json::Value::Bool(requested.unwrap_or(false)))
            );
            assert_eq!(payload.get("nested_virt_auto"), None);
        }

        // A capable runtime behind a legacy wrapper still cannot receive a
        // policy that its selected wire contract discards.
        let legacy = LaunchContract {
            machine: false,
            header_fields: false,
            ..contract
        };
        for enabled in [false, true] {
            let mut config = SandboxConfig::default();
            config.spec.resources.nested_virt = Some(enabled);
            let expected = !enabled && !legacy_enabled;

            assert_eq!(
                validate_nested_virt(&path, &config, legacy).await.is_ok(),
                expected,
                "legacy wrapper: {enabled}",
            );
            assert_eq!(
                legacy
                    .encode_for_runtime(
                        &path,
                        &LaunchConfig {
                            nested_virt: Some(enabled),
                            ..Default::default()
                        }
                    )
                    .await
                    .is_ok(),
                expected,
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn explicit_nesting_rejects_unsupported_hosts() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = SandboxConfig::default();
        config.spec.resources.nested_virt = Some(true);
        let contract = LaunchContract {
            patch: 18,
            machine: true,
            header_fields: true,
        };

        for (host_support, expected) in [
            (
                ",\"nested_virt\":false",
                "nested virtualization is unavailable",
            ),
            ("", "nested virtualization policy"),
        ] {
            let path = script(
                dir.path(),
                "unsupported-host",
                &format!(r#"printf '%s' '{{"protocols":[2,1]{host_support}}}'"#),
            );
            let error = validate_nested_virt(&path, &config, contract)
                .await
                .unwrap_err();

            assert!(error.to_string().contains(expected), "{error}");

            // A host without nesting still accepts and receives an explicit disable.
            if !host_support.is_empty() {
                config.spec.resources.nested_virt = Some(false);
                validate_nested_virt(&path, &config, contract)
                    .await
                    .unwrap();
                let payload = contract
                    .encode_for_runtime(&path, &LaunchConfig::default())
                    .await
                    .unwrap();
                assert_eq!(payload["nested_virt"], false);
                config.spec.resources.nested_virt = Some(true);
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn captured_execution_policy_requires_a_capable_runtime() {
        use crate::config::layers::BackendConfig;
        use crate::sandbox::SandboxBuilder;
        use microsandbox_protocol::core::Ready;
        use microsandbox_types::ExecLimits;

        let sources = BackendConfig::new(Default::default(), Default::default())
            .prepare_for_local_backend(Default::default())
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let old = script(
            dir.path(),
            "old-exec",
            r#"printf '%s' '{"protocols":[2,1]}'"#,
        );
        let current = script(
            dir.path(),
            "current-exec",
            r#"printf '%s' '{"protocols":[2,1],"exec_limits":true}'"#,
        );

        let mut config = SandboxBuilder::new("compatibility")
            .image("alpine")
            .finish(Some(&sources), None)
            .unwrap();

        // A cold boot carries only built-in defaults; any released runtime accepts it.
        validate_exec_limits(&old, &config).await.unwrap();
        validate_exec_limits(&current, &config).await.unwrap();

        // A memory restore with a captured policy needs a runtime that can honor it.
        config.restore_resources.agent_ready = Some(Ready {
            exec_limits: Some(ExecLimits::default()),
            ..Default::default()
        });
        let result = validate_exec_limits(&old, &config).await;
        assert!(result.is_err());
        if let Err(error) = result {
            assert!(error.to_string().contains("exec"));
            assert!(error.to_string().contains("upgrade"));
        }
        validate_exec_limits(&current, &config).await.unwrap();

        // A captured guest without an advertised policy keeps the legacy path.
        config.restore_resources.agent_ready = Some(Ready::default());
        validate_exec_limits(&old, &config).await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn guest_clock_off_requires_an_explicit_runtime_capability() {
        let _fixture_guard = PROBE_FIXTURES.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let mut config = crate::test_support::fixtures::decode(include_str!(
            "../db/fixtures/config-0.6.18.json"
        ))
        .unwrap();
        // The default and an explicit sync must avoid probing, including on an old runtime.
        for policy in [None, Some(microsandbox_types::GuestClockPolicy::Sync)] {
            config.spec.runtime.guest_clock = policy;
            validate_guest_clock(&dir.path().join("no-probe"), &config)
                .await
                .unwrap();
        }
        config.spec.runtime.guest_clock = Some(microsandbox_types::GuestClockPolicy::Off);
        for response in [
            "exit 1",
            r#"printf '%s' '{"protocols":[2,1],"http_deny_json":true}'"#,
            r#"printf '%s' '{"protocols":[2,1],"guest_clock":false}'"#,
            r#"printf '%s' '{"protocols":[2,1],"guest_clock":"true"}'"#,
        ] {
            let path = script(dir.path(), "unsupported-clock", response);
            let error = validate_guest_clock(&path, &config).await.unwrap_err();
            assert!(matches!(error, MicrosandboxError::Unsupported { .. }));
            assert!(error.to_string().contains("runtime.guest_clock"));
        }
        let path = script(
            dir.path(),
            "supports-clock",
            r#"printf '%s' '{"protocols":[2,1],"guest_clock":true}'"#,
        );
        validate_guest_clock(&path, &config).await.unwrap();
    }

    #[cfg(all(unix, feature = "net"))]
    #[tokio::test]
    async fn multi_tenant_nameservers_require_an_explicit_runtime_capability() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = SandboxConfig::default();
        let mut global = GlobalConfig::default();
        global.dns.nameservers = Some(vec!["9.9.9.9".parse().unwrap()]);
        // Single-tenant overrides use the existing sandbox DNS launch fields.
        validate_multi_tenant_config(&dir.path().join("no-probe"), &config, &global)
            .await
            .unwrap();
        config.spec.deployment_profile = microsandbox_types::DeploymentProfile::MultiTenant;
        validate_multi_tenant_config(
            &dir.path().join("no-probe"),
            &config,
            &GlobalConfig::default(),
        )
        .await
        .unwrap();

        for response in [
            "exit 1",
            r#"printf '%s' '{"protocols":[2,1],"fs_state_limit":true}'"#,
            r#"printf '%s' '{"protocols":[2,1],"multi_tenant":false}'"#,
            r#"printf '%s' '{"protocols":[2,1],"multi_tenant_nameservers":true}'"#,
            r#"printf '%s' '{"protocols":[1],"multi_tenant":true}'"#,
        ] {
            let path = script(dir.path(), "unsupported-nameservers", response);
            let error = validate_multi_tenant_config(&path, &config, &global)
                .await
                .unwrap_err();
            assert!(matches!(error, MicrosandboxError::Unsupported { .. }));
            assert!(error.to_string().contains("dns.nameservers"));
        }
        let path = script(
            dir.path(),
            "supports-nameservers",
            r#"printf '%s' '{"protocols":[2,1],"multi_tenant":true}'"#,
        );
        validate_multi_tenant_config(&path, &config, &global)
            .await
            .unwrap();

        // A restart preflight must use the current operator profile, not the
        // profile saved in the running sandbox configuration.
        config.spec.deployment_profile = microsandbox_types::DeploymentProfile::SingleTenant;
        global.deployment_profile = Some(microsandbox_types::DeploymentProfile::MultiTenant);
        let error = validate_multi_tenant_config(&dir.path().join("no-probe"), &config, &global)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("dns.nameservers"));

        validate_multi_tenant_config(&path, &config, &global)
            .await
            .unwrap();

        global.dns.nameservers = Some(vec![]);
        let error = validate_multi_tenant_config(&path, &config, &global)
            .await
            .unwrap_err();
        assert!(matches!(error, MicrosandboxError::InvalidConfig(_)));
        assert!(
            error
                .to_string()
                .contains("dns.nameservers must not be empty")
        );

        config.spec.deployment_profile = microsandbox_types::DeploymentProfile::SingleTenant;
        global.deployment_profile = None;
        validate_multi_tenant_config(&dir.path().join("no-probe"), &config, &global)
            .await
            .unwrap();

        config.spec.deployment_profile = microsandbox_types::DeploymentProfile::MultiTenant;
        global.deployment_profile = Some(microsandbox_types::DeploymentProfile::SingleTenant);
        validate_multi_tenant_config(&dir.path().join("no-probe"), &config, &global)
            .await
            .unwrap();
    }

    #[cfg(all(unix, feature = "net"))]
    #[tokio::test]
    async fn tcp_nagle_requires_an_explicit_runtime_capability() {
        use microsandbox_network::config::NetworkConfig;

        let dir = tempfile::tempdir().unwrap();
        let machine = LaunchContract {
            patch: 18,
            machine: true,
            header_fields: true,
        };
        let mut network = NetworkConfig::default();
        // The default avoids probing, including on an older runtime.
        machine
            .require_network_capabilities(&dir.path().join("no-probe"), &network)
            .await
            .unwrap();

        network.tcp_nagle = Some(false);
        machine
            .require_network_capabilities(&dir.path().join("no-probe"), &network)
            .await
            .unwrap();

        network.tcp_nagle = Some(true);
        let probe_fail = script(dir.path(), "probe-fail-tcp-nagle", "exit 1");
        assert!(
            machine
                .require_network_capabilities(&probe_fail, &network)
                .await
                .is_err()
        );
        for response in [
            r#"printf '%s' '{"protocols":[2,1],"multi_tenant":true}'"#,
            r#"printf '%s' '{"protocols":[2,1],"tcp_nagle":false}'"#,
            r#"printf '%s' '{"protocols":[1],"tcp_nagle":true}'"#,
        ] {
            let path = script(dir.path(), "unsupported-tcp-nagle", response);
            let error = machine
                .require_network_capabilities(&path, &network)
                .await
                .unwrap_err();
            assert!(error.to_string().contains("network.tcp_nagle"), "{error}");
        }

        let path = script(
            dir.path(),
            "supports-tcp-nagle",
            r#"printf '%s' '{"protocols":[2,1],"tcp_nagle":true}'"#,
        );
        machine
            .require_network_capabilities(&path, &network)
            .await
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fs_state_limit_requires_an_explicit_runtime_capability() {
        let _fixture_guard = PROBE_FIXTURES.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let mut global = GlobalConfig::default();
        // The default budget must avoid probing, including on an old runtime.
        validate_fs_state_limit(&dir.path().join("no-probe"), &global)
            .await
            .unwrap();
        global.snapshots.max_filesystem_state_mib = 64;
        for response in [
            "exit 1",
            r#"printf '%s' '{"protocols":[2,1],"guest_clock":true}'"#,
            r#"printf '%s' '{"protocols":[2,1],"fs_state_limit":false}'"#,
            r#"printf '%s' '{"protocols":[2,1],"fs_state_limit":"true"}'"#,
            r#"printf '%s' '{"protocols":[1],"fs_state_limit":true}'"#,
        ] {
            let path = script(dir.path(), "unsupported-fs-state", response);
            let error = validate_fs_state_limit(&path, &global).await.unwrap_err();
            assert!(matches!(error, MicrosandboxError::Unsupported { .. }));
            assert!(
                error
                    .to_string()
                    .contains("snapshots.max_filesystem_state_mib")
            );
        }
        let path = script(
            dir.path(),
            "supports-fs-state",
            r#"printf '%s' '{"protocols":[2,1],"fs_state_limit":true}'"#,
        );
        validate_fs_state_limit(&path, &global).await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn retention_handoff_is_optional_and_selected_before_launch() {
        let _fixture_guard = PROBE_FIXTURES.lock().await;
        let dir = tempfile::tempdir().unwrap();
        assert!(!supports_configuration_retention(&dir.path().join("missing")).await);
        for (index, response) in [
            "exit 1",
            r#"printf '%s' '{"protocols":[2,1]}'"#,
            r#"printf '%s' '{"protocols":[2,1],"configuration_retention":false}'"#,
            r#"printf '%s' '{"protocols":[2,1],"configuration_retention":"true"}'"#,
            r#"printf '%s' '{"protocols":[1],"configuration_retention":true}'"#,
        ]
        .into_iter()
        .enumerate()
        {
            let path = script(dir.path(), &format!("old-retention-{index}"), response);
            assert!(!supports_configuration_retention(&path).await);
        }
        let path = script(
            dir.path(),
            "supports-retention",
            r#"test "$1" = __launch-protocol || exit 97; printf '%s' '{"protocols":[2,1],"configuration_retention":true}'"#,
        );
        assert!(supports_configuration_retention(&path).await);
        // Existing strict readers receive no additional property on the unsupported path.
        let value = serde_json::to_value(LaunchConfig::default()).unwrap();
        assert!(value.get("retention_source").is_none());
    }

    static RELEASE_STALLED: (std::sync::Mutex<bool>, std::sync::Condvar) =
        (std::sync::Mutex::new(false), std::sync::Condvar::new());

    fn stalled_advertisement() -> LaunchCapabilities {
        let (released, wake) = &RELEASE_STALLED;
        let _released = wake
            .wait_while(released.lock().unwrap(), |released| !*released)
            .unwrap();
        all_capabilities()
    }

    /// A stalled advertisement times out, and the CLI's runtime still shuts
    /// down at once instead of waiting for the stuck query.
    #[test]
    fn a_stalled_advertisement_times_out_without_blocking_runtime_shutdown() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let outcome = runtime.block_on(bounded_advertise(
            stalled_advertisement,
            Duration::from_millis(50),
        ));
        assert!(outcome.unwrap_err().to_string().contains("timed out"));

        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            drop(runtime);
            let _ = done.send(());
        });
        let shut_down = finished.recv_timeout(Duration::from_secs(5));

        let (released, wake) = &RELEASE_STALLED;
        *released.lock().unwrap() = true;
        wake.notify_all();
        assert!(
            shut_down.is_ok(),
            "runtime shutdown waited for the stalled query"
        );
    }

    /// Removes a runtime's cached advertisement (and its open handle) on drop,
    /// so a failed assertion does not leave the global entry behind.
    struct EvictCapabilities(PathBuf);

    impl Drop for EvictCapabilities {
        fn drop(&mut self) {
            if let Ok(mut cached) = CAPABILITIES.try_lock() {
                cached.remove(&self.0);
            }
        }
    }

    /// An advertisement with every capability the launch checks read.
    fn all_capabilities() -> LaunchCapabilities {
        serde_json::from_value(serde_json::json!({
            "protocols": [2, 1],
            "protected_guest_state": true,
            "storage_reader": true,
            "required_restore_backing": true,
            "tcp_accept_queue_size": true,
            "tcp_nagle": true,
            "dns_expiry_grace": true,
            "http_deny_message": true,
            "http_deny_json": true,
            "guest_clock": true,
            "fs_state_limit": true,
            "configuration_retention": true,
            "multi_tenant": true,
            "deferred_command_bindings": true,
            "restored_exec_limits": true,
        }))
        .unwrap()
    }

    /// Every launch check reads one cached advertisement per unchanged native runtime.
    /// The seeded executable cannot run, so any check that spawns its own probe fails.
    #[tokio::test]
    async fn launch_checks_reuse_the_cached_advertisement_of_an_unchanged_runtime() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir
            .path()
            .join(if cfg!(windows) { "msb.exe" } else { "msb" });
        std::fs::write(&path, b"not an executable").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        assert!(bounded_probe(&path, "__launch-protocol").await.is_err());

        let canonical = std::fs::canonicalize(&path).unwrap();
        let _evict = EvictCapabilities(canonical.clone());
        let file = File::open(&canonical).unwrap();
        CAPABILITIES.lock().await.insert(
            canonical.clone(),
            CachedCapabilities {
                identity: FileIdentity::capture(&file).unwrap(),
                capabilities: Arc::new(all_capabilities()),
                _file: file,
            },
        );

        // Collect every check that spawned its own probe, so a regression names each one.
        let mut probed = Vec::new();
        let mut check = |name: &'static str, ok: bool| {
            if !ok {
                probed.push(name);
            }
        };
        check(
            "require_protected_guest_state",
            require_protected_guest_state(&path).await.is_ok(),
        );
        check(
            "require_restore_backing",
            require_restore_backing(&path).await.is_ok(),
        );
        check(
            "supports_configuration_retention",
            supports_configuration_retention(&path).await,
        );

        let mut config = SandboxConfig::default();
        config.spec.runtime.guest_clock = Some(microsandbox_types::GuestClockPolicy::Off);
        check(
            "validate_guest_clock",
            validate_guest_clock(&path, &config).await.is_ok(),
        );

        let mut global = GlobalConfig::default();
        global.snapshots.max_filesystem_state_mib = 64;
        check(
            "validate_fs_state_limit",
            validate_fs_state_limit(&path, &global).await.is_ok(),
        );
        #[cfg(feature = "net")]
        {
            check(
                "require_tcp_accept_queue_size",
                require_tcp_accept_queue_size(&path).await.is_ok(),
            );
            check("require_tcp_nagle", require_tcp_nagle(&path).await.is_ok());
            check(
                "select_dns_expiry_grace",
                select_dns_expiry_grace(&path, None).await == Some(DEFAULT_DNS_EXPIRY_GRACE_SECS),
            );

            config.spec.network.enabled = true;
            config.spec.network.http.deny_response = true;
            config.spec.network.http.deny_response_format = HttpDenyResponseFormat::Json;
            check(
                "select_http_deny_response",
                select_http_deny_response(&path, &config)
                    .await
                    .is_ok_and(|http| http.deny_response_format == HttpDenyResponseFormat::Json),
            );

            config.spec.deployment_profile = microsandbox_types::DeploymentProfile::MultiTenant;
            global.dns.nameservers = Some(vec!["9.9.9.9".parse().unwrap()]);
            check(
                "validate_multi_tenant_config",
                validate_multi_tenant_config(&path, &config, &global)
                    .await
                    .is_ok(),
            );
        }
        assert!(probed.is_empty(), "checks that probed again: {probed:?}");

        require_restore_guard(&capabilities(&path).await.unwrap(), true, true).unwrap();

        // A changed executable is never answered from the old advertisement.
        std::fs::write(&path, b"still not an executable, but longer").unwrap();
        let error = require_protected_guest_state(&path).await.unwrap_err();
        assert!(error.to_string().contains("Probe failed"), "{error}");
    }

    /// A registered file is answered in-process; the same path after a
    /// replacement, another name of the same file and a copy are probed. The
    /// file is not executable, so every probe of it fails the check that made it.
    #[tokio::test]
    async fn launch_checks_of_the_registered_running_executable_never_probe() {
        let dir = tempfile::tempdir().unwrap();
        let own = dir
            .path()
            .join(if cfg!(windows) { "msb.exe" } else { "msb" });
        std::fs::write(&own, b"not an executable").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&own, std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        assert!(bounded_probe(&own, "__launch-protocol").await.is_err());

        // Linked before registration, so the link cannot change the identity
        // registered below (a Unix identity includes the inode's ctime).
        let link = dir.path().join("linked");
        std::fs::hard_link(&own, &link).unwrap();

        register_runtime_at(&own, all_capabilities).unwrap();
        let _evict = EvictCapabilities(std::fs::canonicalize(&own).unwrap());

        let mut probed = Vec::new();
        let mut check = |name: &'static str, ok: bool| {
            if !ok {
                probed.push(name);
            }
        };
        check(
            "require_protected_guest_state",
            require_protected_guest_state(&own).await.is_ok(),
        );
        check(
            "require_storage_reader",
            require_storage_reader(&own).await.is_ok(),
        );
        check(
            "require_restore_backing",
            require_restore_backing(&own).await.is_ok(),
        );
        check(
            "supports_configuration_retention",
            supports_configuration_retention(&own).await,
        );

        let mut config = SandboxConfig::default();
        config.spec.runtime.guest_clock = Some(microsandbox_types::GuestClockPolicy::Off);
        check(
            "validate_guest_clock",
            validate_guest_clock(&own, &config).await.is_ok(),
        );

        let mut global = GlobalConfig::default();
        global.snapshots.max_filesystem_state_mib = 64;
        check(
            "validate_fs_state_limit",
            validate_fs_state_limit(&own, &global).await.is_ok(),
        );
        check(
            "require_restore_guard",
            capabilities(&own)
                .await
                .is_ok_and(|caps| require_restore_guard(&caps, true, true).is_ok()),
        );
        assert!(probed.is_empty(), "checks that probed: {probed:?}");

        // Another name of the same file is another runtime path: probed.
        assert!(require_protected_guest_state(&link).await.is_err());

        // So is a byte-identical copy.
        let copy = dir.path().join("copy");
        std::fs::copy(&own, &copy).unwrap();
        assert!(require_protected_guest_state(&copy).await.is_err());

        // A replacement at the registered path is not the registered file.
        std::fs::remove_file(&link).unwrap();
        let staged = dir.path().join("staged");
        std::fs::write(&staged, b"not an executable").unwrap();
        std::fs::rename(&staged, &own).unwrap();
        let error = require_protected_guest_state(&own).await.unwrap_err();
        assert!(error.to_string().contains("Probe failed"), "{error}");
    }

    /// Create and restart admission check restore guards and managed event policy
    /// before any later launch check runs.
    #[tokio::test]
    async fn runtime_admission_refuses_unadvertised_restore_and_event_capabilities() {
        let dir = tempfile::tempdir().unwrap();
        let msb = dir
            .path()
            .join(if cfg!(windows) { "msb.exe" } else { "msb" });
        let library = dir.path().join("libkrunfw");
        std::fs::write(&msb, b"not an executable").unwrap();
        std::fs::write(&library, b"not a library").unwrap();

        let canonical = std::fs::canonicalize(&msb).unwrap();
        let _evict = EvictCapabilities(canonical.clone());
        let file = File::open(&canonical).unwrap();
        CONTRACTS.lock().await.insert(
            canonical.clone(),
            CachedContract {
                identity: FileIdentity::capture(&file).unwrap(),
                contract: LaunchContract::from_capabilities(
                    &Version::new(0, 8, 7),
                    &all_capabilities(),
                )
                .unwrap(),
                _file: file,
            },
        );
        let user = dir.path().join("config.json");
        let managed = dir.path().join("managed.json");
        std::fs::write(
            &user,
            serde_json::to_vec(&json!({"paths": {"msb": msb, "libkrunfw": library}})).unwrap(),
        )
        .unwrap();
        let build = || {
            LocalContext::builder()
                .config_path(&user)
                .managed_config_path(&managed)
                .home(dir.path())
                .build()
                .unwrap()
        };
        let local = build();

        std::fs::write(
            &managed,
            r#"{"overrides":{"events":{"exclude_label_prefixes":[]}}}"#,
        )
        .unwrap();
        let with_policy = build();

        let limited = SandboxConfig {
            restored_exec_limits: Some(microsandbox_types::ExecLimits {
                max_executions: 2,
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut bound = SandboxConfig::default();
        bound.deferred_command_bindings.cmd.insert("ARGS".into());

        let ordinary = SandboxConfig::default();
        assert!(!ordinary.records_network_policy_events());

        for (context, field, config, refusal) in [
            (
                &local,
                "restored_exec_limits",
                &limited,
                "retained execution limits",
            ),
            (
                &local,
                "deferred_command_bindings",
                &bound,
                "deferred command bindings",
            ),
            (
                &with_policy,
                "label_recording_policy",
                &ordinary,
                "managed label recording policy",
            ),
        ] {
            for advertised in [false, true] {
                let mut advertisement = serde_json::to_value(all_capabilities()).unwrap();
                advertisement["nested_virt"] = false.into();
                advertisement[field] = advertised.into();
                let file = File::open(&canonical).unwrap();
                CAPABILITIES.lock().await.insert(
                    canonical.clone(),
                    CachedCapabilities {
                        identity: FileIdentity::capture(&file).unwrap(),
                        capabilities: Arc::new(serde_json::from_value(advertisement).unwrap()),
                        _file: file,
                    },
                );

                let result = context.validate_runtime_config(config).await;

                let refused = result
                    .as_ref()
                    .is_err_and(|error| error.to_string().contains(refusal));
                assert_eq!(
                    refused, !advertised,
                    "{field} advertised {advertised}: {result:?}"
                );
            }
        }
        CONTRACTS.lock().await.remove(&canonical);
    }

    #[test]
    fn restore_guard_requires_each_advertised_field() {
        for limits in [None, Some(false), Some(true)] {
            for bindings in [None, Some(false), Some(true)] {
                let mut advertised = serde_json::json!({"protocols": [2, 1]});
                if let Some(limits) = limits {
                    advertised["restored_exec_limits"] = limits.into();
                }
                if let Some(bindings) = bindings {
                    advertised["deferred_command_bindings"] = bindings.into();
                }
                let advertised: LaunchCapabilities = serde_json::from_value(advertised).unwrap();
                for (needs_limits, needs_bindings) in
                    [(false, false), (true, false), (false, true), (true, true)]
                {
                    let cell = format!(
                        "advertised limits {limits:?} bindings {bindings:?}, \
                         needs limits {needs_limits} bindings {needs_bindings}"
                    );
                    let result = require_restore_guard(&advertised, needs_limits, needs_bindings);
                    let refused_limits = needs_limits && limits != Some(true);
                    let refused_bindings = needs_bindings && bindings != Some(true);
                    match result {
                        Ok(()) => assert!(!refused_limits && !refused_bindings, "{cell}"),
                        Err(error) => {
                            let error = error.to_string();
                            if refused_limits {
                                assert!(error.contains("retained execution limits"), "{cell}");
                            } else {
                                assert!(refused_bindings, "{cell}: {error}");
                                assert!(error.contains("deferred command bindings"), "{cell}");
                            }
                        }
                    }
                }
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn managed_label_recording_policy_requires_its_own_capability() {
        let dir = tempfile::tempdir().unwrap();
        let labels_only = script(
            dir.path(),
            "label-policy-only",
            r#"printf '%s' '{"protocols":[2,1],"label_recording_policy":true}'"#,
        );
        let previous = script(
            dir.path(),
            "recording",
            r#"printf '%s' '{"protocols":[2,1],"network_policy_events":true}'"#,
        );
        let current = script(
            dir.path(),
            "recording-with-label-policy",
            r#"printf '%s' '{"protocols":[2,1],"network_policy_events":true,"label_recording_policy":true}'"#,
        );

        validate_event_capabilities(&labels_only, false, true, false)
            .await
            .unwrap();
        let error = validate_event_capabilities(&labels_only, true, true, false)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("network policy event recording"));
        let error = validate_event_capabilities(&previous, true, false, false)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("network policy event recording"));
        validate_event_capabilities(&dir.path().join("missing-runtime"), false, false, false)
            .await
            .unwrap();
        assert!(
            validate_event_capabilities(&previous, false, true, false)
                .await
                .is_err_and(|error| error.to_string().contains("managed label recording policy"))
        );
        let error = validate_event_capabilities(&previous, true, true, false)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("network policy event recording"));
        let error = validate_event_capabilities(&previous, false, false, true)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("logs.structured"));
        validate_event_capabilities(&labels_only, false, false, true)
            .await
            .unwrap();
        validate_event_capabilities(&current, false, true, false)
            .await
            .unwrap();
        validate_event_capabilities(&current, true, false, false)
            .await
            .unwrap();
        validate_event_capabilities(&current, true, true, false)
            .await
            .unwrap();
    }

    #[cfg(unix)]
    fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        // Exercise the fresh script's loader before measuring probe behavior. On macOS,
        // first execution can stall before the shell body starts, even with serial tests.
        // This setup-only argument must not execute fixture side effects or slow bodies.
        let body = format!("if [ \"$1\" = __msb_probe_fixture_ready ]; then exit 0; fi\n{body}");
        // Keep writable script descriptors out of the test process: concurrent
        // forks can inherit them and make Linux exec fail with ETXTBSY.
        let status = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("printf '%s\\n' '#!/bin/sh' \"$1\" > \"$2\"")
            .arg("write-launch-probe-fixture")
            .arg(body)
            .arg(&path)
            .status()
            .unwrap();
        assert!(status.success());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut ready = std::process::Command::new(&path)
            .arg("__msb_probe_fixture_ready")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = ready.try_wait().unwrap() {
                assert!(status.success(), "probe fixture setup failed");
                break;
            }
            if std::time::Instant::now() >= deadline {
                let _ = ready.kill();
                let _ = ready.wait();
                panic!("probe fixture setup timed out before the test started");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        path
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn version_probe_is_bounded_and_never_exposes_output() {
        let _fixture_guard = PROBE_FIXTURES.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let path = script(dir.path(), "valid", "printf 'msb 0.6.4\\n'");
        assert_eq!(probe(&path).await.unwrap(), Version::new(0, 6, 4));
        let path = script(dir.path(), "invalid", "printf secret-marker");
        assert!(
            !probe(&path)
                .await
                .unwrap_err()
                .to_string()
                .contains("secret-marker")
        );
        let path = script(dir.path(), "large", "exec /usr/bin/head -c 8192 /dev/zero");
        assert!(probe(&path).await.is_err());
        let path = script(dir.path(), "slow", "exec /bin/sleep 10");
        let start = std::time::Instant::now();
        assert!(
            probe(&path)
                .await
                .unwrap_err()
                .to_string()
                .contains("timed out")
        );
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn machine_wrapper_reprobes_protocol_and_header_scope_support() {
        let _fixture_guard = PROBE_FIXTURES.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let advertisement = dir.path().join("capabilities.json");
        std::fs::write(&advertisement, r#"{"protocols":[2],"header_fields":true}"#).unwrap();
        let path = script(
            dir.path(),
            "machine-wrapper",
            &format!(
                "if [ \"$1\" = --version ]; then printf 'msb 0.9.0-rc.1\\n'; else exec /bin/cat '{}'; fi",
                advertisement.display()
            ),
        );
        assert!(resolve(&path).await.unwrap().header_fields());
        std::fs::write(&advertisement, r#"{"protocols":[2],"header_fields":false}"#).unwrap();
        assert!(!resolve(&path).await.unwrap().header_fields());
        std::fs::write(&advertisement, r#"{"protocols":[3]}"#).unwrap();
        assert!(
            resolve(&path)
                .await
                .unwrap_err()
                .to_string()
                .contains("launch protocol 2")
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_wrapper_is_reprobed_when_its_target_changes() {
        let _fixture_guard = PROBE_FIXTURES.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let version = dir.path().join("version");
        std::fs::write(&version, "msb 0.6.4").unwrap();
        let path = script(
            dir.path(),
            "wrapper",
            &format!("exec /bin/cat '{}'", version.display()),
        );
        assert_eq!(resolve(&path).await.unwrap().patch, 4);
        std::fs::write(&version, "msb 0.6.9").unwrap();
        assert_eq!(resolve(&path).await.unwrap().patch, 9);
    }

    #[tokio::test]
    #[ignore = "requires an actual unpatched runtime, isolated MSB_HOME, and MSB_LAUNCH_TEST_IMAGE"]
    async fn released_runtime_without_protected_storage_is_refused_before_create() {
        use crate::Sandbox;

        let path =
            PathBuf::from(std::env::var_os("MSB_PATH").expect("explicit historical runtime"));
        let advertised = capabilities(&path).await.unwrap();
        assert!(
            !advertised.protected_guest_state,
            "fixture must lack protected storage"
        );
        let image = std::env::var("MSB_LAUNCH_TEST_IMAGE").expect("explicit preloaded image");
        let name = "cross-version";
        let result = Sandbox::builder(name)
            .image(image)
            .memory(256)
            .create()
            .await;
        // Clean up even if admission regresses, then fail rather than treating a
        // successful launch on an unprotected runtime as compatibility coverage.
        let error = match result {
            Ok(sandbox) => {
                sandbox.destroy().await.unwrap();
                panic!("unprotected runtime was allowed to create a sandbox");
            }
            Err(error) => error,
        };
        assert!(
            error
                .to_string()
                .contains("does not advertise protected sandbox state"),
            "{error}"
        );
        assert!(
            Sandbox::get(name).await.is_err(),
            "refused create left a sandbox record"
        );
    }

    #[cfg(feature = "net")]
    #[tokio::test]
    #[ignore = "requires an isolated MSB_HOME, matching MSB_PATH/firmware/agent, and MSB_LAUNCH_TEST_IMAGE"]
    async fn released_runtime_preserves_lifecycle_data_and_network_policy() {
        use crate::Sandbox;
        use microsandbox_network::policy::NetworkPolicy;

        let image = std::env::var("MSB_LAUNCH_TEST_IMAGE").expect("explicit preloaded image");
        let name = std::env::var("MSB_LAUNCH_TEST_NAME")
            .unwrap_or_else(|_| format!("cross-version-{}", std::process::id()));
        let result: MicrosandboxResult<_> = async {
            let sandbox = Sandbox::builder(&name)
                .image(image)
                .memory(256)
                .max_duration(Duration::from_secs(120))
                .env("COMPAT_MARKER", "retained")
                .workdir("/tmp")
                .network(|network| network.policy(NetworkPolicy::none()))
                .create().await?;
            let before = sandbox.shell(r#"printf '%s' "$COMPAT_MARKER" > /tmp/compat-marker; pwd; cat /tmp/compat-marker"#).await?;
            let denied = sandbox.shell("wget -T 2 -q -O /dev/null http://1.1.1.1").await?;
            sandbox.stop().await?;
            let restarted = Sandbox::start(&name).await?;
            let after = restarted.shell(r#"pwd; cat /tmp/compat-marker; printf '\n%s' "$COMPAT_MARKER""#).await?;
            let denied_after = restarted.shell("wget -T 2 -q -O /dev/null http://1.1.1.1").await?;
            restarted.stop().await?;
            Ok((before, after, denied, denied_after))
        }.await;
        // Cleanup runs before assertions, including failed launch/restart results.
        if let Ok(sandbox) = Sandbox::get(&name).await {
            sandbox.destroy().await.unwrap();
        }
        let (before, after, denied, denied_after) = result.unwrap();
        assert_eq!(before.status().code, 0);
        assert_eq!(before.stdout().unwrap().trim(), "/tmp\nretained");
        assert_eq!(after.status().code, 0);
        assert_eq!(after.stdout().unwrap().trim(), "/tmp\nretained\nretained");
        assert_ne!(denied.status().code, 0, "deny-all policy lost at launch");
        assert_ne!(
            denied_after.status().code,
            0,
            "deny-all policy lost at restart"
        );
        assert!(
            Sandbox::get(&name).await.is_err(),
            "sandbox cleanup incomplete"
        );
    }

    #[tokio::test]
    #[ignore = "requires MSB_LAUNCH_CONTRACT_BINARY naming a real released runtime"]
    async fn released_runtime_contract_and_warm_resolution() {
        let path = PathBuf::from(std::env::var_os("MSB_LAUNCH_CONTRACT_BINARY").unwrap());
        let start = std::time::Instant::now();
        let contract = resolve(&path).await.unwrap();
        let cold = start.elapsed();
        let start = std::time::Instant::now();
        for _ in 0..100 {
            assert_eq!(resolve(&path).await.unwrap(), contract);
        }
        eprintln!(
            "launch contract patch={} cold_us={} warm_mean_us={}",
            contract.patch,
            cold.as_micros(),
            start.elapsed().as_micros() / 100
        );
        assert!(
            CONTRACTS
                .lock()
                .await
                .contains_key(&std::fs::canonicalize(path).unwrap())
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn canceled_discovery_releases_the_cache_and_terminates_its_probe() {
        let _fixture_guard = PROBE_FIXTURES.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let pid_path = dir.path().join("probe.pid");
        let path = script(
            dir.path(),
            "slow",
            &format!("echo $$ > '{}'; exec /bin/sleep 30", pid_path.display()),
        );
        let task = tokio::spawn(async move { resolve(&path).await });
        let pid: i32 = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                // Creation precedes the shell's write, so wait for a complete PID.
                if let Ok(contents) = std::fs::read_to_string(&pid_path)
                    && let Ok(pid) = contents.trim().parse()
                {
                    break pid;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        let valid = script(dir.path(), "valid", "printf 'msb 0.6.4\\n'");
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), resolve(&valid))
                .await
                .unwrap()
                .unwrap()
                .patch,
            4
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            // Signal zero checks existence without sending a signal; only this
            // test's recorded probe PID is inspected.
            while unsafe { libc::kill(pid, 0) } == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires MSB_LAUNCH_CONTRACT_OLD/NEW actual v0.6.4 and v0.6.9 runtime fixtures"]
    async fn released_binary_replacement_invalidates_concurrent_cached_resolution() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir
            .path()
            .join(if cfg!(windows) { "msb.exe" } else { "msb" });
        let replacement = dir.path().join("replacement");
        std::fs::copy(std::env::var_os("MSB_LAUNCH_CONTRACT_OLD").unwrap(), &path).unwrap();
        let (a, b) = tokio::join!(resolve(&path), resolve(&path));
        assert_eq!(a.unwrap().patch, 4);
        assert_eq!(b.unwrap().patch, 4);
        std::fs::copy(
            std::env::var_os("MSB_LAUNCH_CONTRACT_NEW").unwrap(),
            &replacement,
        )
        .unwrap();
        std::fs::rename(replacement, &path).unwrap();
        let (a, b) = tokio::join!(resolve(&path), resolve(&path));
        assert_eq!(a.unwrap().patch, 9);
        assert_eq!(b.unwrap().patch, 9);
        let canonical = std::fs::canonicalize(path).unwrap();
        CONTRACTS.lock().await.remove(&canonical);
    }

    #[test]
    fn machine_contract_uses_protocol_not_package_equality() {
        let advertised: LaunchCapabilities = serde_json::from_value(json!({
            "protocols": [2, 1], "header_fields": true,
        }))
        .unwrap();
        for version in ["0.7.7", "0.7.16", "0.8.0", "0.8.1", "0.9.0-rc.1", "1.0.0"] {
            let contract =
                LaunchContract::from_capabilities(&Version::parse(version).unwrap(), &advertised)
                    .unwrap();
            assert!(contract.machine);
            assert!(contract.header_fields());
        }
        for protocols in [json!([]), json!([1]), json!([3])] {
            let advertised = serde_json::from_value(json!({"protocols": protocols})).unwrap();
            let error =
                LaunchContract::from_capabilities(&Version::new(0, 8, 0), &advertised).unwrap_err();
            assert!(error.to_string().contains("launch protocol 2"));
        }
    }

    #[test]
    fn header_scope_support_uses_advertisement_or_bounded_released_evidence() {
        for (version, historical) in [
            ("0.7.6", false),
            ("0.7.7", true),
            ("0.7.16", true),
            ("0.7.17", false),
            ("0.8.0", true),
            ("0.8.0-rc.1", false),
            ("0.8.1", false),
        ] {
            for advertised in [None, Some(false), Some(true)] {
                let capabilities = serde_json::from_value(json!({
                    "protocols": [2], "header_fields": advertised,
                }))
                .unwrap();
                let contract = LaunchContract::from_capabilities(
                    &Version::parse(version).unwrap(),
                    &capabilities,
                )
                .unwrap();
                assert_eq!(
                    contract.header_fields(),
                    advertised.unwrap_or(historical),
                    "{version}: {advertised:?}"
                );
            }
        }
    }

    #[test]
    fn released_contract_boundaries_are_explicit() {
        for patch in 0..=18 {
            let contract = LaunchContract::from_version(&Version::new(0, 6, patch)).unwrap();
            assert_eq!(contract.legacy_env(), patch < 10);
            assert_eq!(contract.lifecycle_lock_argument(), patch >= 9);
            assert_eq!(contract.resolved_network(), patch >= 17);
        }
        for version in ["0.5.0", "0.7.0", "0.6.19", "0.6.9-preview"] {
            assert!(LaunchContract::from_version(&Version::parse(version).unwrap()).is_err());
        }
        assert_eq!(
            parse_version(b"msb 0.6.4\r\n").unwrap(),
            Version::new(0, 6, 4)
        );
        assert!(parse_version(b"secret invalid").is_err());
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod encoding {
    use super::*;
    use microsandbox_runtime::launch::LaunchConfig;
    use serde_json::{Value, json};

    #[test]
    fn capacity_support_follows_the_selected_contract() {
        for patch in 0..=18 {
            let contract = LaunchContract {
                patch,
                machine: false,
                header_fields: false,
            };
            assert!(contract.validate_capacity(1, 1, 256, 256).is_ok());
            assert_eq!(
                contract.validate_capacity(1, 2, 256, 256).is_ok(),
                patch >= 4
            );
            assert_eq!(
                contract.validate_capacity(1, 1, 256, 512).is_ok(),
                patch >= 4
            );
        }
        let current = LaunchContract {
            patch: 0,
            machine: true,
            header_fields: true,
        };
        assert!(current.validate_capacity(1, 2, 256, 512).is_ok());
    }

    #[cfg(feature = "net")]
    fn saved_secret_policy() -> microsandbox_types::SecretsConfig {
        let config = crate::test_support::fixtures::decode(include_str!(
            "../db/fixtures/config-0.6.18-secret-default.json"
        ))
        .unwrap();
        config.spec.network.secrets.unwrap()
    }

    #[cfg(feature = "net")]
    #[test]
    fn current_launch_projects_legacy_secrets_without_capability_fields() {
        use microsandbox_network::config::{EnvNetworkSecretResolver, NetworkConfig};
        let mut source = saved_secret_policy();
        source.passthrough_hosts = Some(vec![microsandbox_types::HostPattern::Exact(
            "global.example".into(),
        )]);
        let original = serde_json::to_value(&source).unwrap();
        let network: NetworkConfig = serde_json::from_value(json!({"secrets":source})).unwrap();
        let launch = LaunchConfig {
            network: Some(network.resolve(&EnvNetworkSecretResolver).unwrap()),
            ..Default::default()
        };
        let wire = LaunchContract {
            patch: 18,
            machine: true,
            header_fields: true,
        }
        .encode(&launch)
        .unwrap();
        let secrets = &wire["network"]["config"]["secrets"];
        assert!(secrets.get("passthrough_hosts").is_none());
        assert_eq!(
            secrets["secrets"][0]["substitution"]
                .as_object()
                .unwrap()
                .len(),
            3
        );
        let projected: microsandbox_types::SecretsConfig =
            serde_json::from_value(secrets.clone()).unwrap();
        assert!(projected.secrets[0].passthrough_hosts.contains(
            &microsandbox_types::HostPattern::Exact("global.example".into())
        ));
        for allowed in &source.secrets[0].allowed_hosts {
            assert!(!projected.secrets[0].passthrough_hosts.contains(allowed));
        }
        assert_eq!(serde_json::to_value(&source).unwrap(), original);
        // The original global default still applies to a subsequently added entry.
        let mut added = source.secrets[0].clone();
        added.env_var = "ADDED".into();
        added.placeholder = "$ADDED".into();
        source.secrets.push(added);
        assert!(
            types_compat::v0_7_0::local::secrets::to_previous_version(&source).secrets[1]
                .passthrough_hosts
                .contains(&microsandbox_types::HostPattern::Exact(
                    "global.example".into()
                ))
        );
    }

    #[cfg(feature = "net")]
    #[test]
    fn projection_preserves_overrides_and_does_not_share_explicit_passthrough() {
        use microsandbox_types::{HostPattern, SecretViolationAction};
        let mut source = saved_secret_policy();
        source.passthrough_hosts = Some(vec![HostPattern::Exact("global.example".into())]);
        source.secrets[0].passthrough_hosts = vec![HostPattern::Exact("entry.example".into())];
        let mut other = source.secrets[0].clone();
        other.env_var = "OTHER".into();
        other.allowed_hosts = vec![HostPattern::Exact("other.example".into())];
        other.passthrough_hosts.clear();
        other.violation_action = Some(SecretViolationAction::BlockAndTerminate);
        source.secrets.push(other);
        let output = types_compat::v0_7_0::local::secrets::to_previous_version(&source);
        assert!(
            !output.secrets[0]
                .passthrough_hosts
                .contains(&HostPattern::Exact("other.example".into()))
        );
        assert!(
            !output.secrets[1]
                .passthrough_hosts
                .contains(&HostPattern::Exact("global.example".into()))
        );
        assert!(
            !output.secrets[1]
                .passthrough_hosts
                .contains(&HostPattern::Exact("entry.example".into()))
        );
        assert_eq!(
            output.secrets[1].violation_action,
            Some(SecretViolationAction::BlockAndTerminate)
        );
    }

    #[cfg(feature = "net")]
    #[test]
    fn projection_never_invents_wildcard_permission_or_enabled_scopes() {
        use microsandbox_types::HostPattern;
        let mut source = saved_secret_policy();
        source.secrets[0].allowed_hosts = vec![HostPattern::Any];
        source.secrets[0].substitution.headers = false;
        source.secrets[0].substitution.query = false;
        source.secrets[0].substitution.body = false;
        let output = types_compat::v0_7_0::local::secrets::to_previous_version(&source);
        assert!(output.secrets[0].passthrough_hosts.is_empty());
        assert!(!output.secrets[0].substitution.headers);
        assert!(!output.secrets[0].substitution.query);
        assert!(!output.secrets[0].substitution.body);
        source.secrets[0].passthrough_hosts.push(HostPattern::Any);
        assert_eq!(
            types_compat::v0_7_0::local::secrets::to_previous_version(&source).secrets[0]
                .passthrough_hosts,
            vec![HostPattern::Any]
        );
    }

    #[cfg(feature = "net")]
    #[test]
    fn udp_limits_require_current_launch_contract() {
        use microsandbox_network::config::{EnvNetworkSecretResolver, NetworkConfig};

        for requested in [None, Some(0), Some(1), Some(256), Some(4097)] {
            let network: NetworkConfig = serde_json::from_value(json!({
                "max_connections": 8,
                "max_udp_connections": requested,
            }))
            .unwrap();
            let launch = LaunchConfig {
                network: Some(network.resolve(&EnvNetworkSecretResolver).unwrap()),
                ..Default::default()
            };
            let current = LaunchContract {
                patch: 18,
                machine: true,
                header_fields: true,
            }
            .encode(&launch)
            .unwrap();
            assert_eq!(current["network"]["config"]["max_connections"], 8);
            assert_eq!(
                current["network"]["config"]["max_udp_connections"],
                json!(requested)
            );
            assert!(
                current["network"]["config"]
                    .get("max_tcp_connections")
                    .is_none()
            );
            for patch in 0..=18 {
                let result = LaunchContract {
                    patch,
                    machine: false,
                    header_fields: false,
                }
                .encode(&launch);
                if requested.is_some() {
                    assert!(
                        result
                            .unwrap_err()
                            .to_string()
                            .contains("UDP connection limits")
                    );
                } else {
                    let value = result.unwrap();
                    let network = if patch >= 17 {
                        &value["network"]["config"]
                    } else {
                        &value["network"]
                    };
                    assert_eq!(network["max_connections"], 8);
                    assert!(network.get("max_udp_connections").is_none());
                }
            }
        }
    }

    #[cfg(feature = "net")]
    #[test]
    fn tcp_accept_queue_size_requires_current_launch_contract() {
        use microsandbox_network::config::{EnvNetworkSecretResolver, NetworkConfig};

        for requested in [None, Some(1), Some(4096)] {
            let network: NetworkConfig =
                serde_json::from_value(json!({ "tcp_accept_queue_size": requested })).unwrap();
            let launch = LaunchConfig {
                network: Some(network.resolve(&EnvNetworkSecretResolver).unwrap()),
                ..Default::default()
            };
            let current = LaunchContract {
                patch: 18,
                machine: true,
                header_fields: true,
            }
            .encode(&launch)
            .unwrap();
            match requested {
                Some(value) => {
                    assert_eq!(current["network"]["config"]["tcp_accept_queue_size"], value)
                }
                None => assert!(
                    current["network"]["config"]
                        .get("tcp_accept_queue_size")
                        .is_none()
                ),
            }
            for patch in 0..=18 {
                let result = LaunchContract {
                    patch,
                    machine: false,
                    header_fields: false,
                }
                .encode(&launch);
                if requested.is_some() {
                    assert!(
                        result
                            .unwrap_err()
                            .to_string()
                            .contains("TCP accept queue size")
                    );
                } else {
                    let value = result.unwrap();
                    let network = if patch >= 17 {
                        &value["network"]["config"]
                    } else {
                        &value["network"]
                    };
                    assert!(network.get("tcp_accept_queue_size").is_none());
                }
            }
        }
    }

    #[cfg(feature = "net")]
    #[test]
    fn dns_expiry_grace_requires_current_launch_contract() {
        use microsandbox_network::config::{EnvNetworkSecretResolver, NetworkConfig};

        for requested in [None, Some(0), Some(30)] {
            let network: NetworkConfig =
                serde_json::from_value(json!({ "dns_expiry_grace_secs": requested })).unwrap();
            let launch = LaunchConfig {
                network: Some(network.clone().resolve(&EnvNetworkSecretResolver).unwrap()),
                ..Default::default()
            };

            let current = LaunchContract {
                patch: 18,
                machine: true,
                header_fields: true,
            }
            .encode(&launch)
            .unwrap();

            let encoded = current["network"]["config"].get("dns_expiry_grace_secs");
            assert_eq!(encoded.and_then(Value::as_u64), requested);
            for patch in 0..=18 {
                let result = LaunchContract {
                    patch,
                    machine: false,
                    header_fields: false,
                }
                .validate_network(&network, microsandbox_types::DeploymentProfile::default())
                .and_then(|()| {
                    LaunchContract {
                        patch,
                        machine: false,
                        header_fields: false,
                    }
                    .encode(&launch)
                });
                if requested.is_some() {
                    assert!(
                        result
                            .unwrap_err()
                            .to_string()
                            .contains("DNS revalidation grace period")
                    );
                } else {
                    let value = result.unwrap();
                    let network = if patch >= 17 {
                        &value["network"]["config"]
                    } else {
                        &value["network"]
                    };
                    assert!(network.get("dns_expiry_grace_secs").is_none());
                }
            }
        }
    }

    #[cfg(feature = "net")]
    #[test]
    fn dns_expiry_grace_above_the_maximum_is_refused_before_launch() {
        use microsandbox_network::config::NetworkConfig;

        let network: NetworkConfig =
            serde_json::from_value(json!({ "dns_expiry_grace_secs": 3601 })).unwrap();

        let error = LaunchContract {
            patch: 18,
            machine: true,
            header_fields: true,
        }
        .validate_network(&network, microsandbox_types::DeploymentProfile::default())
        .unwrap_err()
        .to_string();

        assert!(error.contains("DNS revalidation grace period"), "{error}");
    }

    #[cfg(feature = "net")]
    #[test]
    fn header_fields_require_a_capable_launch_contract() {
        let network: microsandbox_network::ResolvedNetworkConfig = serde_json::from_value(json!({
            "config": {
                "secrets": {
                    "secrets": [{
                        "env_var": "TOKEN",
                        "value": "secret",
                        "placeholder": "$KEY",
                        "allowed_hosts": [{"exact": "api.example.com"}],
                        "substitution": {"headers": true, "header_fields": ["authorization"]},
                    }],
                },
            },
            "outbound_proxy": null,
        }))
        .unwrap();
        let launch = LaunchConfig {
            network: Some(network),
            ..Default::default()
        };

        // The current contract carries the allowlist as-is.
        assert!(
            LaunchContract {
                patch: 18,
                machine: true,
                header_fields: true,
            }
            .header_fields()
        );
        let current = LaunchContract {
            patch: 18,
            machine: true,
            header_fields: true,
        }
        .encode(&launch)
        .unwrap();
        assert_eq!(
            current["network"]["config"]["secrets"]["secrets"][0]["substitution"]["header_fields"],
            json!(["authorization"])
        );

        let older_machine = LaunchContract {
            patch: 18,
            machine: true,
            header_fields: false,
        };
        assert!(
            older_machine
                .encode(&launch)
                .unwrap_err()
                .to_string()
                .contains("per-header secret substitution scope")
        );
        assert!(
            older_machine
                .validate_network(
                    launch.network.as_ref().unwrap().config(),
                    launch.deployment_profile
                )
                .unwrap_err()
                .to_string()
                .contains("per-header secret substitution scope")
        );

        // Historical runtimes lack the nested allowlist and would fall back to
        // substituting in every header; refuse instead of broadening the scope.
        for patch in 0..=18 {
            assert!(
                !LaunchContract {
                    patch,
                    machine: false,
                    header_fields: false,
                }
                .header_fields()
            );
            let err = LaunchContract {
                patch,
                machine: false,
                header_fields: false,
            }
            .encode(&launch)
            .unwrap_err()
            .to_string();
            assert!(
                err.contains("per-header secret substitution scope"),
                "{err}"
            );
        }
    }

    #[cfg(feature = "net")]
    #[test]
    fn legacy_network_limits_reject_changed_meanings_before_launch() {
        use microsandbox_network::config::{EnvNetworkSecretResolver, NetworkConfig};
        use microsandbox_types::DeploymentProfile;

        for profile in [
            DeploymentProfile::SingleTenant,
            DeploymentProfile::MultiTenant,
        ] {
            for requested in [
                None,
                Some(0),
                Some(1),
                Some(256),
                Some(257),
                Some(4096),
                Some(4097),
            ] {
                let network: NetworkConfig =
                    serde_json::from_value(json!({"max_connections": requested})).unwrap();
                let launch = LaunchConfig {
                    network: Some(network.resolve(&EnvNetworkSecretResolver).unwrap()),
                    deployment_profile: profile,
                    ..Default::default()
                };
                // Current runtimes implement every explicit value, including zero/unlimited.
                assert_eq!(
                    LaunchContract {
                        patch: 18,
                        machine: true,
                        header_fields: true,
                    }
                    .encode(&launch)
                    .unwrap(),
                    serde_json::to_value(&launch).unwrap(),
                );

                for patch in 0..=18 {
                    if profile == DeploymentProfile::MultiTenant && patch < 9 {
                        // Those releases predate deployment profiles entirely.
                        continue;
                    }
                    let result = LaunchContract {
                        patch,
                        machine: false,
                        header_fields: false,
                    }
                    .encode(&launch);
                    let unsupported = requested.is_some_and(|limit| {
                        limit == 0
                            || limit > 4096
                            || (profile == DeploymentProfile::MultiTenant && limit > 256)
                    });
                    if unsupported {
                        let error = result.unwrap_err().to_string();
                        assert!(error.contains("network connection"), "{error}");
                        assert!(error.contains("newer runtime launch contract"), "{error}");
                    } else {
                        let value = result.unwrap();
                        let network = if patch >= 17 {
                            &value["network"]["config"]
                        } else {
                            &value["network"]
                        };
                        // Omission pins the previous default. Representable explicit
                        // budgets must survive the previous launch transformation.
                        assert_eq!(network["max_connections"], json!(requested.unwrap_or(256)));
                    }
                }
            }
        }
    }

    #[test]
    fn owned_storage_is_never_silently_dropped_for_released_runtimes() {
        let launch = LaunchConfig {
            owned_volumes: vec![microsandbox_types::VolumeMount::Owned {
                guest: "/data".into(),
                storage: microsandbox_types::OwnedVolumeStorage::Directory { quota_mib: None },
                options: Default::default(),
                stat_virtualization: microsandbox_types::StatVirtualization::Strict,
                host_permissions: microsandbox_types::HostPermissions::Private,
            }],
            ..Default::default()
        };
        for patch in 0..=18 {
            assert!(
                LaunchContract {
                    patch,
                    machine: false,
                    header_fields: false,
                }
                .encode(&launch)
                .unwrap_err()
                .to_string()
                .contains("sandbox-owned volumes")
            );
        }
        assert_eq!(
            LaunchContract {
                patch: 18,
                machine: true,
                header_fields: true,
            }
            .encode(&launch)
            .unwrap(),
            serde_json::to_value(&launch).unwrap()
        );
    }

    #[test]
    fn legacy_input_retains_guest_root_mounts_environment_and_cwd() {
        let launch = LaunchConfig {
            bootstrap: GuestBootstrap {
                block_root: Some(BootstrapBlockRoot::OciErofs {
                    lower: "/dev/vda".into(),
                    upper: BootstrapBlockRootUpper::Device {
                        device: "/dev/vdb".into(),
                        fstype: "ext4".into(),
                    },
                }),
                dir_mounts: vec![BootstrapDirMount {
                    tag: "work".into(),
                    guest_path: "/work".into(),
                    flags: BootstrapMountFlags {
                        readonly: true,
                        noexec: true,
                        ..Default::default()
                    },
                }],
                default_env: vec![BootstrapEnvVar {
                    key: "APP".into(),
                    value: "value=with spaces".into(),
                }],
                default_cwd: Some("/work".into()),
                security_profile: BootstrapSecurityProfile::Restricted,
                // Real launches always carry the built-in limits; the legacy
                // grammar must encode such a bootstrap by omitting them.
                exec_limits: Some(microsandbox_types::ExecLimits::default()),
                ..Default::default()
            },
            ..Default::default()
        };
        for patch in [0, 4, 8, 9] {
            let value = LaunchContract {
                patch,
                machine: false,
                header_fields: false,
            }
            .encode(&launch)
            .unwrap();
            let env: Vec<String> = serde_json::from_value(value["env"].clone()).unwrap();
            assert!(env.contains(&"MSB_BLOCK_ROOT=kind=oci-erofs,lower=/dev/vda,upper=/dev/vdb,upper_fstype=ext4".into()));
            assert!(env.contains(&"MSB_DIR_MOUNTS=work:/work:ro,noexec".into()));
            assert!(env.contains(&"APP=value=with spaces".into()));
            assert!(env.contains(&"MSB_SECURITY_PROFILE=restricted".into()));
            assert_eq!(value["workdir"], "/work");
        }
    }

    #[test]
    fn typed_values_are_preserved_and_legacy_delimiter_collisions_fail() {
        let mut launch = LaunchConfig::default();
        launch.bootstrap.dir_mounts.push(BootstrapDirMount {
            tag: "x".into(),
            guest_path: "/data:ro;injected:/x".into(),
            flags: Default::default(),
        });
        assert!(
            LaunchContract {
                patch: 4,
                machine: false,
                header_fields: false,
            }
            .encode(&launch)
            .is_err()
        );
        assert_eq!(
            LaunchContract {
                patch: 10,
                machine: false,
                header_fields: false,
            }
            .encode(&launch)
            .unwrap()["bootstrap"],
            serde_json::to_value(&launch.bootstrap).unwrap()
        );
        launch.bootstrap.dir_mounts.clear();
        for value in ["non-ascii-雪", "a\"b", "a\nb"] {
            launch.bootstrap.default_env = vec![BootstrapEnvVar {
                key: "APP".into(),
                value: value.into(),
            }];
            let error = LaunchContract {
                patch: 9,
                machine: false,
                header_fields: false,
            }
            .encode(&launch)
            .unwrap_err()
            .to_string();
            assert!(!error.contains(value));
        }
    }

    #[cfg(feature = "net")]
    #[test]
    fn newer_resolved_network_shape_keeps_the_original_policy() {
        let launch = LaunchConfig {
            network: Some(
                microsandbox_network::config::NetworkConfig::default()
                    .resolve(&microsandbox_network::config::EnvNetworkSecretResolver)
                    .unwrap(),
            ),
            ..Default::default()
        };
        let expected = serde_json::to_value(&launch.network).unwrap();
        for patch in [17, 18] {
            let value = LaunchContract {
                patch,
                machine: false,
                header_fields: false,
            }
            .encode(&launch)
            .unwrap();
            let mut expected = expected.clone();
            expected["config"]["max_connections"] = json!(256);
            expected["config"]
                .as_object_mut()
                .unwrap()
                .remove("max_udp_connections");
            if let Some(secrets) = expected["config"]
                .get_mut("secrets")
                .and_then(Value::as_object_mut)
                && let Some(action) = secrets.remove("violation_action")
            {
                secrets.insert("on_violation".into(), action);
            }
            assert_eq!(value["network"], expected);
            assert!(value["network"]["outbound_proxy"].is_null());
        }
    }
}

#[cfg(test)]
mod protocol {
    use crate::SandboxConfig;
    use crate::runtime::launch_contract::LaunchContract;
    use microsandbox_runtime::compat::launch::decode_legacy;
    use microsandbox_runtime::launch::{ExecutionIntent, LaunchConfig};
    use serde_json::{Value, json};

    const LEGACY: LaunchContract = LaunchContract {
        patch: 18,
        machine: false,
        header_fields: false,
    };

    fn encode_bytes(config: &LaunchConfig, contract: LaunchContract) -> Result<Vec<u8>, String> {
        let value = contract.encode(config).map_err(|error| error.to_string())?;
        serde_json::to_vec(&value).map_err(|error| error.to_string())
    }

    #[test]
    fn sdk_encoder_round_trips_through_runtime_for_every_supported_release() {
        for patch in 0..=18 {
            let mut config = LaunchConfig {
                agent_sock: "/tmp/agent.sock".into(),
                ..Default::default()
            };
            config
                .bootstrap
                .default_env
                .push(microsandbox_protocol::bootstrap::BootstrapEnvVar {
                    key: "APP_MODE".into(),
                    value: "test".into(),
                });
            config.bootstrap.default_cwd = Some("/work".into());
            let bytes = encode_bytes(
                &config,
                LaunchContract {
                    patch,
                    machine: false,
                    header_fields: false,
                },
            )
            .unwrap();
            let decoded =
                decode_legacy(&bytes).unwrap_or_else(|error| panic!("v0.6.{patch}: {error}"));
            assert_eq!(decoded.agent_sock, config.agent_sock, "v0.6.{patch}");
            assert_eq!(
                decoded.bootstrap.default_cwd, config.bootstrap.default_cwd,
                "v0.6.{patch}"
            );
            assert!(
                decoded
                    .bootstrap
                    .default_env
                    .iter()
                    .any(|entry| entry.key == "APP_MODE" && entry.value == "test"),
                "v0.6.{patch}"
            );
        }
    }

    #[test]
    fn legacy_boot_round_trip_keeps_paths_and_startup() {
        let config = LaunchConfig {
            agent_sock: "/tmp/agent.sock".into(),
            ..Default::default()
        };
        let bytes = encode_bytes(&config, LEGACY).unwrap();
        assert!(LaunchConfig::decode(&bytes).is_err());
        assert_eq!(decode_legacy(&bytes).unwrap().agent_sock, config.agent_sock);
        assert!(
            !serde_json::from_slice::<Value>(&bytes)
                .unwrap()
                .as_object()
                .unwrap()
                .contains_key("execution")
        );
    }

    #[test]
    fn modern_payload_cannot_be_reinterpreted_as_legacy() {
        let bytes = serde_json::to_vec(&LaunchConfig::default()).unwrap();
        assert!(decode_legacy(&bytes).unwrap_err().contains("boot-only"));
        let mut value: Value =
            serde_json::from_slice(&encode_bytes(&LaunchConfig::default(), LEGACY).unwrap())
                .unwrap();
        value["checkpoint_restore"] = Value::Null;
        assert!(decode_legacy(&serde_json::to_vec(&value).unwrap()).is_err());
    }

    #[test]
    fn disk_chains_cannot_be_silently_dropped() {
        let mut config = LaunchConfig::default();
        config
            .rootfs
            .disk_layers
            .push(microsandbox_runtime::launch::RootfsUpperLayerConfig {
                path: "/tmp/disk".into(),
                format: "qcow2".into(),
            });
        assert!(
            encode_bytes(&config, LEGACY)
                .unwrap_err()
                .contains("requires a newer runtime launch contract")
        );
    }

    #[test]
    fn legacy_codec_refuses_guest_clock_off() {
        let config = LaunchConfig {
            guest_clock: microsandbox_types::GuestClockPolicy::Off,
            ..Default::default()
        };
        assert!(
            encode_bytes(&config, LEGACY)
                .unwrap_err()
                .contains("requires a newer runtime launch contract")
        );
        let current = LaunchContract {
            patch: 18,
            machine: true,
            header_fields: true,
        };
        assert_eq!(
            serde_json::from_slice::<Value>(&encode_bytes(&config, current).unwrap()).unwrap()["guest_clock"],
            "off"
        );
        // The default is omitted, so launches without the option stay readable by older runtimes.
        let default = encode_bytes(&LaunchConfig::default(), current).unwrap();
        assert!(
            !serde_json::from_slice::<Value>(&default)
                .unwrap()
                .as_object()
                .unwrap()
                .contains_key("guest_clock")
        );
    }

    #[test]
    fn legacy_codec_refuses_a_non_default_filesystem_state_budget() {
        let config = LaunchConfig {
            fs_state_limit_bytes: Some(64 * 1024 * 1024),
            ..Default::default()
        };
        assert!(
            encode_bytes(&config, LEGACY)
                .unwrap_err()
                .contains("requires a newer runtime launch contract")
        );
        let current = LaunchContract {
            patch: 18,
            machine: true,
            header_fields: true,
        };
        assert_eq!(
            serde_json::from_slice::<Value>(&encode_bytes(&config, current).unwrap()).unwrap()["fs_state_limit_bytes"],
            64 * 1024 * 1024
        );
        let default = encode_bytes(&LaunchConfig::default(), current).unwrap();
        assert!(
            !serde_json::from_slice::<Value>(&default)
                .unwrap()
                .as_object()
                .unwrap()
                .contains_key("fs_state_limit_bytes")
        );
    }

    #[cfg(feature = "net")]
    #[test]
    fn legacy_codec_refuses_multi_tenant_settings() {
        use microsandbox_network::config::MultiTenantConfig;

        let config = LaunchConfig {
            multi_tenant: MultiTenantConfig {
                nameservers: Some(vec!["9.9.9.9".parse().unwrap()]),
            },
            ..Default::default()
        };
        assert!(
            encode_bytes(&config, LEGACY)
                .unwrap_err()
                .contains("requires a newer runtime launch contract")
        );
        let current = LaunchContract {
            patch: 18,
            machine: true,
            header_fields: true,
        };
        assert_eq!(
            serde_json::from_slice::<Value>(&encode_bytes(&config, current).unwrap()).unwrap()["multi_tenant"]
                ["nameservers"],
            json!(["9.9.9.9"])
        );
        let default = encode_bytes(&LaunchConfig::default(), current).unwrap();
        assert!(
            !serde_json::from_slice::<Value>(&default)
                .unwrap()
                .as_object()
                .unwrap()
                .contains_key("multi_tenant")
        );
    }

    #[cfg(feature = "net")]
    #[test]
    fn legacy_codec_refuses_tcp_nagle_settings() {
        use microsandbox_network::{ResolvedNetworkConfig, config::NetworkConfig};

        let config = LaunchConfig {
            network: Some(ResolvedNetworkConfig::new(
                NetworkConfig {
                    tcp_nagle: Some(true),
                    ..Default::default()
                },
                None,
            )),
            ..Default::default()
        };
        assert!(
            encode_bytes(&config, LEGACY)
                .unwrap_err()
                .contains("requires a newer runtime launch contract")
        );
        let current = LaunchContract {
            patch: 18,
            machine: true,
            header_fields: true,
        };
        assert_eq!(
            serde_json::from_slice::<Value>(&encode_bytes(&config, current).unwrap()).unwrap()["network"]
                ["config"]["tcp_nagle"],
            json!(true)
        );
        let default = LaunchConfig {
            network: Some(ResolvedNetworkConfig::new(NetworkConfig::default(), None)),
            ..Default::default()
        };
        let encoded_default = encode_bytes(&default, current).unwrap();
        assert!(
            !serde_json::from_slice::<Value>(&encoded_default).unwrap()["network"]["config"]
                .as_object()
                .unwrap()
                .contains_key("tcp_nagle")
        );
    }

    #[test]
    fn legacy_codec_refuses_valid_restore_and_new_file_mount_features() {
        let config = LaunchConfig {
            execution: ExecutionIntent::Restore,
            checkpoint_restore: Some(microsandbox_runtime::launch::CheckpointRestoreConfig {
                closure: "/tmp/checkpoint".into(),
                checkpoint_root: "blake3:root".into(),
                checkpoint_id: "saved".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(
            encode_bytes(&config, LEGACY)
                .unwrap_err()
                .contains("requires a newer runtime launch contract")
        );
        assert!(
            encode_bytes(
                &config,
                LaunchContract {
                    patch: 18,
                    machine: true,
                    header_fields: true,
                }
            )
            .is_ok()
        );
        let config = LaunchConfig {
            file_mounts: vec![microsandbox_runtime::launch::FileMountConfig {
                mount: "tag:/tmp/file".into(),
                filename: "file".into(),
            }],
            ..Default::default()
        };
        let old = LaunchContract {
            patch: 15,
            machine: false,
            header_fields: false,
        };
        assert!(
            encode_bytes(&config, old)
                .unwrap_err()
                .contains("isolated file mounts")
        );
        for patch in 16..=18 {
            let bytes = encode_bytes(
                &config,
                LaunchContract {
                    patch,
                    machine: false,
                    header_fields: false,
                },
            )
            .unwrap();
            let decoded = decode_legacy(&bytes).unwrap();
            assert_eq!(decoded.file_mounts.len(), 1);
            assert_eq!(decoded.file_mounts[0].filename, "file");
        }
    }

    #[cfg(feature = "net")]
    #[test]
    fn migrated_all_disabled_secrets_are_rejected_before_launch() {
        let mut config = SandboxConfig::default();
        let network = serde_json::from_value(json!({"secrets":{"secrets":[{
            "env_var":"KEY", "placeholder":"$KEY", "value":"private-marker",
            "allowed_hosts":[{"exact":"example.com"}],
            "substitution":{"headers":false,"query":false,"body":false}
        }]}}))
        .unwrap();
        config.set_local_network_config(network).unwrap();
        for machine in [false, true] {
            let error = LaunchContract {
                patch: 18,
                machine,
                header_fields: machine,
            }
            .validate_launch_intent(&config)
            .unwrap_err()
            .to_string();
            assert!(
                error.contains("at least one substitution location"),
                "{error}"
            );
            assert!(!error.contains("private-marker"));
        }
    }

    #[cfg(feature = "net")]
    #[test]
    fn strict_hostname_allows_require_a_capable_launch_contract() {
        use microsandbox_network::config::{EnvNetworkSecretResolver, NetworkConfig};
        use microsandbox_network::policy::{Action, Destination, Direction, NetworkPolicy, Rule};

        let encode = |launch: &LaunchConfig, contract: LaunchContract| contract.encode(launch);

        for destination in [
            Destination::Any,
            Destination::Cidr("203.0.113.0/24".parse().unwrap()),
            Destination::Domain("example.com".parse().unwrap()),
            Destination::DomainSuffix("example.com".parse().unwrap()),
        ] {
            for direction in [Direction::Ingress, Direction::Egress, Direction::Any] {
                for action in [Action::Allow, Action::Deny] {
                    for strict in [true, false] {
                        let network = NetworkConfig {
                            strict,
                            policy: NetworkPolicy {
                                rules: vec![Rule {
                                    direction,
                                    action,
                                    ..Rule::allow_egress(destination.clone())
                                }],
                                ..NetworkPolicy::default()
                            },
                            ..NetworkConfig::default()
                        };
                        let launch = LaunchConfig {
                            network: Some(network.resolve(&EnvNetworkSecretResolver).unwrap()),
                            ..Default::default()
                        };
                        let needs_strict = strict
                            && action == Action::Allow
                            && direction != Direction::Ingress
                            && matches!(
                                destination,
                                Destination::Domain(_) | Destination::DomainSuffix(_)
                            );
                        for patch in 0..=18 {
                            let result = encode(
                                &launch,
                                LaunchContract {
                                    patch,
                                    machine: false,
                                    header_fields: false,
                                },
                            );
                            if needs_strict && patch < 18 {
                                assert!(
                                    result
                                        .unwrap_err()
                                        .to_string()
                                        .contains("strict network authority")
                                );
                            } else {
                                let value = result.unwrap();
                                let network = if patch >= 17 {
                                    &value["network"]["config"]
                                } else {
                                    &value["network"]
                                };
                                assert_eq!(network["strict"], strict);
                            }
                        }
                        assert_eq!(
                            encode(
                                &launch,
                                LaunchContract {
                                    patch: 18,
                                    machine: true,
                                    header_fields: true,
                                }
                            )
                            .unwrap(),
                            serde_json::to_value(&launch).unwrap(),
                        );
                    }
                }
            }
        }
    }

    #[cfg(feature = "net")]
    #[test]
    fn flat_network_round_trip_preserves_disabled_network() {
        let mut value = serde_json::to_value(LaunchConfig::default()).unwrap();
        value["network"] = serde_json::json!({"config": {"enabled": false, "strict": false}, "outbound_proxy": null});
        let config: LaunchConfig = serde_json::from_value(value).unwrap();
        let bytes = encode_bytes(
            &config,
            LaunchContract {
                patch: 15,
                machine: false,
                header_fields: false,
            },
        )
        .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap()["network"]["enabled"],
            false
        );
        assert!(
            !decode_legacy(&bytes)
                .unwrap()
                .network
                .unwrap()
                .config()
                .enabled
        );
    }
}
