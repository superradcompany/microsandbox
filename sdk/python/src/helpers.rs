use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

use microsandbox::logs::EventRecordingSelector;
use microsandbox::sandbox::{
    CpuPlacement, DeploymentProfile, MountBuilder, NetworkPolicy, Patch, PullPolicy,
    SandboxBuilder, SecretSource, SecurityProfile, TransparentHugePagePolicy, VolumeMount,
};
use microsandbox::{LogLevel, MicrosandboxError, RegistryAuth, SnapshotReference};
use microsandbox_network::dns::Nameserver;
use microsandbox_network::{OutboundProxyBuilder, OutboundProxyConfig};
use pyo3::prelude::*;
use pyo3::types::{PyByteArray, PyBytes, PyDelta, PyDict, PyInt, PyList, PyModule};

use crate::snapshot::PySnapshot;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Kwargs accepted by `Sandbox.create` / `Sandbox.create_with_progress`.
/// Lifecycle mode is retained on the builder for every creation terminal.
const KNOWN_CREATE_KWARGS: &[&str] = &[
    "image",
    "mode",
    "supervisor_start_policy",
    "memory",
    "cpus",
    "max_memory",
    "max_cpus",
    "cpu_placement",
    "placement_profile",
    "thp",
    "nested_virt",
    "workdir",
    "shell",
    "security",
    "deployment_profile",
    "hostname",
    "user",
    "entrypoint",
    "cmd",
    "init",
    "replace",
    "replace_with_timeout",
    "max_duration",
    "idle_timeout",
    "ephemeral",
    "env",
    "labels",
    "scripts",
    "pull_policy",
    "log_level",
    "record_events",
    "record_event_filters",
    "registry_auth",
    "registry_insecure",
    "registry_ca_certs",
    "volumes",
    "patches",
    "ports",
    "vsock",
    "network",
    "intercept_tls",
    "proxy",
    "secrets",
    "secret_defaults",
    "secret_violation_action",
    "detached",
];

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Anything `apply_mount` can add a volume to.
pub(crate) trait VolumeBuilder: Sized {
    fn volume(
        self,
        guest: impl Into<String>,
        configure: impl FnOnce(MountBuilder) -> MountBuilder,
    ) -> Self;
}

/// Shared parsing vocabulary; restore applies its own resource authorization rules.
pub(crate) trait ResourceBuilder: VolumeBuilder {
    fn port(self, host: u16, guest: u16) -> Self;
    fn port_bind(self, bind: std::net::IpAddr, host: u16, guest: u16) -> Self;
    fn port_udp_bind(self, bind: std::net::IpAddr, host: u16, guest: u16) -> Self;
    fn vsock(self, path: impl AsRef<std::path::Path>, port: u32) -> Self;
    fn vsock_dgram(self, path: impl AsRef<std::path::Path>, port: u32) -> Self;
}

/// Keep proxy authentication parsing identical for ordinary creation and snapshot spawning.
trait ProxyDestination: Sized {
    fn proxy<P: OutboundProxyConfig>(
        self,
        configure: impl FnOnce(OutboundProxyBuilder) -> P,
    ) -> Self;
}

/// Tuple returned by [`parse_init_kwarg`]: `(cmd, args, env)`.
type ParsedInit = (String, Vec<String>, Vec<(String, String)>);

/// `(args, env)` pair extracted from a Python init-options mapping.
type ArgsEnv = (Vec<String>, Vec<(String, String)>);

/// Root disk configuration extracted from an ImageSource's `_root_disk`
/// attribute (an integer shorthand or concrete `RootDiskConfig`).
struct RootDiskSpec {
    kind: String,
    size_mib: Option<u32>,
    path: Option<String>,
    format: Option<microsandbox::sandbox::DiskImageFormat>,
    fstype: Option<String>,
    clone: Option<microsandbox::sandbox::FlatClone>,
}

/// Collects built mounts for a modification patch.
#[derive(Default)]
struct MountPatchBuilder {
    mounts: Vec<VolumeMount>,
    error: Option<MicrosandboxError>,
}

/// Identifies whether port entries came directly from the public kwarg or
/// from the already-validated, serialized contents of a `Network` config.
#[derive(Clone, Copy)]
enum PortBindingSource {
    PublicConfig,
    SerializedNetwork,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl RootDiskSpec {
    /// Apply this spec to an OCI image builder.
    fn apply(
        self,
        image: microsandbox::sandbox::ImageBuilder,
    ) -> microsandbox::sandbox::ImageBuilder {
        image.root_disk_with(|mut d| {
            match self.kind.as_str() {
                "managed" => {}
                "tmpfs" => d = d.tmpfs(),
                // Path presence is validated in `extract_root_disk`.
                "disk-image" => d = d.disk_image(self.path.as_deref().unwrap_or_default()),
                "flat" => d = d.flat(),
                _ => unreachable!("validated root disk kind"),
            }
            if let Some(size_mib) = self.size_mib {
                d = d.size(size_mib);
            }
            if let Some(format) = self.format {
                d = d.format(format);
            }
            if let Some(fstype) = self.fstype {
                d = d.fstype(fstype);
            }
            if let Some(clone) = self.clone {
                d = d.clone_strategy(clone);
            }
            d
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl ProxyDestination for SandboxBuilder {
    fn proxy<P: OutboundProxyConfig>(
        self,
        configure: impl FnOnce(OutboundProxyBuilder) -> P,
    ) -> Self {
        SandboxBuilder::proxy(self, configure)
    }
}

impl ProxyDestination for microsandbox::sandbox::RestoreBuilder {
    fn proxy<P: OutboundProxyConfig>(
        self,
        configure: impl FnOnce(OutboundProxyBuilder) -> P,
    ) -> Self {
        microsandbox::sandbox::RestoreBuilder::proxy(self, configure)
    }
}

impl VolumeBuilder for MountPatchBuilder {
    fn volume(
        mut self,
        guest: impl Into<String>,
        configure: impl FnOnce(MountBuilder) -> MountBuilder,
    ) -> Self {
        match configure(MountBuilder::new(guest)).build() {
            Ok(mount) => self.mounts.push(mount),
            Err(error) => {
                self.error.get_or_insert(error);
            }
        }

        self
    }
}

//--------------------------------------------------------------------------------------------------
// Functions: Python Enums
//--------------------------------------------------------------------------------------------------

/// Extract the wire value from one exact public Python `StrEnum` class.
///
/// Checking the class before reading `.value` is intentional: `StrEnum`
/// members are also strings, so ordinary string extraction would silently
/// preserve the legacy raw-string API.
pub(crate) fn extract_str_enum(value: &Bound<'_, PyAny>, enum_name: &str) -> PyResult<String> {
    let enum_class =
        PyModule::import(value.py(), crate::provider::public_module("types").as_str())?
            .getattr(enum_name)?;
    if !value.is_instance(&enum_class)? {
        return Err(pyo3::exceptions::PyTypeError::new_err(format!(
            "expected {enum_name}, got {}",
            value.get_type().name()?
        )));
    }
    value.getattr("value")?.extract()
}

/// Construct a public Python `StrEnum` member from a trusted wire value.
pub(crate) fn str_enum_member(py: Python<'_>, enum_name: &str, value: &str) -> PyResult<Py<PyAny>> {
    let enum_class = PyModule::import(py, crate::provider::public_module("types").as_str())?
        .getattr(enum_name)?;
    Ok(enum_class.call1((value,))?.unbind())
}

//--------------------------------------------------------------------------------------------------
// Functions: Config Conversion
//--------------------------------------------------------------------------------------------------

/// Parse restore-only options without importing fresh-boot defaults or setters.
pub(crate) fn restore_builder_from_args(
    snapshot: &Bound<'_, PyAny>,
    name: String,
    kwargs: Option<&Bound<'_, PyDict>>,
) -> PyResult<microsandbox::sandbox::RestoreBuilder> {
    restore_builder_with_context(
        microsandbox::context::configured_context(),
        snapshot,
        name,
        kwargs,
    )
}

/// Bind restore before parsing options so deferred progress work cannot change destination.
pub(crate) fn restore_builder_with_context(
    context: std::sync::Arc<dyn microsandbox::Context>,
    snapshot: &Bound<'_, PyAny>,
    name: String,
    kwargs: Option<&Bound<'_, PyDict>>,
) -> PyResult<microsandbox::sandbox::RestoreBuilder> {
    let snapshot = if let Ok(value) = snapshot.extract::<PyRef<'_, PySnapshot>>() {
        value.rust_reference()
    } else if let Ok(value) = snapshot.extract::<String>() {
        SnapshotReference::auto(value)
    } else {
        let path = snapshot
            .call_method0("__fspath__")
            .and_then(|path| path.extract::<String>())
            .map_err(|_| {
                pyo3::exceptions::PyTypeError::new_err(
                    "snapshot must be Snapshot, str, or os.PathLike[str]",
                )
            })?;
        SnapshotReference::path(path)
    };
    restore_builder_from_reference(context, snapshot, name, kwargs)
}

fn parse_pull_policy(value: &Bound<'_, PyAny>) -> PyResult<PullPolicy> {
    let pp = extract_str_enum(value, "PullPolicy")?;
    let policy = match pp.as_str() {
        "always" => PullPolicy::Always,
        "if-missing" => PullPolicy::IfMissing,
        "never" => PullPolicy::Never,
        _ => {
            return Err(pyo3::exceptions::PyValueError::new_err(format!(
                "invalid pull_policy: {pp}. Expected: always, if-missing, never"
            )));
        }
    };
    Ok(policy)
}

fn apply_outbound_proxy<B: ProxyDestination>(
    mut builder: B,
    proxy: &Bound<'_, PyAny>,
) -> PyResult<B> {
    let proxy = config_dict(proxy, "OutboundProxy")?;
    let protocol = extract_required::<String>(&proxy, "protocol")?;
    let address = extract_required::<String>(&proxy, "address")?;
    let credentials = parse_proxy_credentials(&proxy)?;
    builder = match protocol.as_str() {
        "http_connect" => builder.proxy(move |p| {
            let proxy = p.http_connect(address);
            match credentials {
                Some((username, password)) => proxy.credentials(username, password),
                None => proxy,
            }
        }),
        "socks4" => {
            if credentials.is_some() {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "credentials are only supported for SOCKS5 and HTTP CONNECT proxies",
                ));
            }
            let user_id = extract_opt::<String>(&proxy, "user_id")?;
            builder.proxy(move |p| {
                let proxy = p.socks4(address);
                match user_id {
                    Some(user_id) => proxy.user_id(user_id),
                    None => proxy,
                }
            })
        }
        "socks5" => builder.proxy(move |p| {
            let proxy = p.socks5(address);
            match credentials {
                Some((username, password)) => proxy.credentials(username, password),
                None => proxy,
            }
        }),
        _ => {
            return Err(pyo3::exceptions::PyValueError::new_err(format!(
                "unsupported outbound proxy protocol {protocol:?}"
            )));
        }
    };
    Ok(builder)
}

/// Apply destination options without allowing them to replace a receiver-selected source.
pub(crate) fn restore_builder_from_reference(
    context: std::sync::Arc<dyn microsandbox::Context>,
    snapshot: SnapshotReference,
    name: String,
    kwargs: Option<&Bound<'_, PyDict>>,
) -> PyResult<microsandbox::sandbox::RestoreBuilder> {
    let mut builder = context.sandboxes().restore_ref(snapshot).name(name);
    let Some(kwargs) = kwargs else {
        return Ok(builder);
    };
    for (key, _) in kwargs.iter() {
        let key = key.extract::<String>()?;
        if ![
            "cpus",
            "memory",
            "max_cpus",
            "max_memory",
            "labels",
            "workdir",
            "shell",
            "entrypoint",
            "cmd",
            "env",
            "network_policy",
            "network",
            "pull_policy",
            "proxy",
            "max_connections",
            "max_tcp_connections",
            "max_udp_connections",
            "disable_network",
            "security",
            "max_duration",
            "idle_timeout",
            "guest_clock",
            "cow_memory",
            "forked",
            "disk_only",
            "snapshot_base",
            "init",
            "hostname",
            "log_level",
            "record_events",
            "record_event_filters",
            "user",
            "volumes",
            "captured_volumes",
            "ports",
            "tcp_accept_queue_size",
            "max_inbound_tcp_connections",
            "vsock",
            "external_mount_policy",
            "dangerously_inherit_resources",
            "allow_missing_resources",
            "mode",
            "supervisor_start_policy",
        ]
        .contains(&key.as_str())
        {
            return Err(pyo3::exceptions::PyTypeError::new_err(format!(
                "unexpected restore option: {key}"
            )));
        }
    }
    if let Some(cpus) = extract_opt::<u8>(kwargs, "cpus")? {
        builder = builder.cpus(cpus);
    }
    let mode = extract_opt::<String>(kwargs, "mode")?;
    let start_policy = extract_opt::<String>(kwargs, "supervisor_start_policy")?;
    if start_policy
        .as_deref()
        .is_some_and(|value| value != "autostart" && value != "require_running")
    {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "supervisor_start_policy must be autostart or require_running",
        ));
    }
    // Preserve omission for global policy; a start policy explicitly requests supervision.
    if mode.is_some() || start_policy.is_some() {
        builder = match mode.as_deref().unwrap_or("supervised") {
            "direct" if start_policy.is_some() => {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "supervisor_start_policy is only valid in supervised mode",
                ));
            }
            "direct" => builder.mode(|mode| mode.direct()),
            "supervised" => builder.mode(|mode| {
                let supervised = mode.supervised();
                if start_policy.as_deref() == Some("require_running") {
                    supervised.require_running()
                } else {
                    supervised
                }
            }),
            _ => {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "mode must be supervised or direct",
                ));
            }
        };
    }
    if let Some(memory) = extract_memory_mib(kwargs, "memory")? {
        builder = builder.memory(memory);
    }
    if let Some(max_cpus) = extract_opt::<u8>(kwargs, "max_cpus")? {
        builder = builder.max_cpus(max_cpus);
    }
    if let Some(max_memory) = extract_opt::<u32>(kwargs, "max_memory")? {
        builder = builder.max_memory(max_memory);
    }
    if let Some(value) = extract_opt::<HashMap<String, String>>(kwargs, "labels")? {
        builder = builder.labels(value);
    }
    if let Some(value) = extract_opt::<String>(kwargs, "workdir")? {
        builder = builder.workdir(value);
    }
    if let Some(value) = extract_opt::<String>(kwargs, "shell")? {
        builder = builder.shell(value);
    }
    if let Some(value) = extract_opt::<Vec<String>>(kwargs, "entrypoint")? {
        builder = builder.entrypoint(value);
    }
    if let Some(value) = extract_opt::<Vec<String>>(kwargs, "cmd")? {
        builder = builder.cmd(value);
    }
    if let Some(value) = extract_opt::<HashMap<String, String>>(kwargs, "env")? {
        builder = builder.envs(value);
    }
    if let Some(value) = kwargs.get_item("init")?.filter(|v| !v.is_none()) {
        let (cmd, args, env) = parse_init_kwarg(&value)?;
        builder = builder.init_with(cmd, |init| init.args(args).envs(env));
    }
    if let Some(hostname) = extract_opt::<String>(kwargs, "hostname")? {
        builder = builder.hostname(hostname);
    }

    let network_options = match kwargs.get_item("network")?.filter(|v| !v.is_none()) {
        Some(value) => config_dict(&value, "RestoreNetwork")?,
        None => PyDict::new(kwargs.py()),
    };

    // A setting supplied in both places would have ambiguous precedence.
    for (flat, scoped, key) in [
        ("network_policy", "network.policy", "custom_policy"),
        (
            "max_connections",
            "network.max_tcp_connections",
            "max_tcp_connections",
        ),
        (
            "max_tcp_connections",
            "network.max_tcp_connections",
            "max_tcp_connections",
        ),
        (
            "max_udp_connections",
            "network.max_udp_connections",
            "max_udp_connections",
        ),
    ] {
        if network_options.contains(key)? && kwargs.get_item(flat)?.is_some_and(|v| !v.is_none()) {
            return Err(pyo3::exceptions::PyValueError::new_err(format!(
                "{flat} and {scoped} are mutually exclusive"
            )));
        }
    }

    if let Some(value) = kwargs.get_item("network_policy")?.filter(|v| !v.is_none()) {
        // Accept only the existing policy value, not a Network config that could alter bootstrap.
        let policy = config_dict(&value, "NetworkPolicy")?;
        let net = PyDict::new(kwargs.py());
        net.set_item("custom_policy", policy)?;
        if let Some(policy) = parse_network_policy(&net)? {
            builder = builder.network_policy(policy);
        }
    }
    if let Some(proxy) = kwargs.get_item("proxy")?.filter(|v| !v.is_none()) {
        builder = apply_outbound_proxy(builder, &proxy)?;
    }
    if let Some(value) = kwargs.get_item("pull_policy")?.filter(|v| !v.is_none()) {
        builder = builder.pull_policy(parse_pull_policy(&value)?);
    }
    let legacy = extract_opt::<usize>(kwargs, "max_connections")?;
    let tcp = extract_opt::<usize>(kwargs, "max_tcp_connections")?;
    if legacy.is_some() && tcp.is_some() {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "max_connections and max_tcp_connections are mutually exclusive",
        ));
    }
    if legacy.is_some() {
        PyModule::import(kwargs.py(), "warnings")?.call_method1(
            "warn",
            (
                "max_connections is deprecated; use max_tcp_connections",
                kwargs
                    .py()
                    .get_type::<pyo3::exceptions::PyDeprecationWarning>(),
                2,
            ),
        )?;
    }
    // Omission preserves destination defaults; explicit zero requests unlimited sessions.
    if let Some(count) = tcp.or(legacy) {
        builder = builder.max_tcp_connections(count);
    }
    if let Some(count) = extract_opt::<usize>(kwargs, "max_udp_connections")? {
        builder = builder.max_udp_connections(count);
    }

    if !network_options.is_empty() {
        let policy = parse_network_policy(&network_options)?;
        let max_tcp_connections = extract_opt::<usize>(&network_options, "max_tcp_connections")?;
        let max_udp_connections = extract_opt::<usize>(&network_options, "max_udp_connections")?;
        let dns_rebind_protection = extract_opt::<bool>(&network_options, "dns_rebind_protection")?;

        builder = builder.network(|mut network| {
            if let Some(policy) = policy {
                network = network.policy(policy);
            }
            if let Some(count) = max_tcp_connections {
                network = network.max_tcp_connections(count);
            }
            if let Some(count) = max_udp_connections {
                network = network.max_udp_connections(count);
            }
            if let Some(enabled) = dns_rebind_protection {
                network = network.dns_rebind_protection(enabled);
            }
            network
        });
    }

    if extract_opt::<bool>(kwargs, "disable_network")?.unwrap_or(false) {
        builder = builder.disable_network();
    }
    if let Some(value) = kwargs.get_item("security")?.filter(|v| !v.is_none()) {
        let profile = extract_str_enum(&value, "SecurityProfile")?;
        builder = builder.security(match profile.as_str() {
            "default" => SecurityProfile::Default,
            "restricted" => SecurityProfile::Restricted,
            _ => {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "invalid security profile",
                ));
            }
        });
    }
    if let Some(duration) = lifetime_duration(kwargs, "max_duration")? {
        builder = builder.max_duration(duration);
    }
    if let Some(duration) = lifetime_duration(kwargs, "idle_timeout")? {
        builder = builder.idle_timeout(duration);
    }
    if let Some(policy) = extract_opt::<String>(kwargs, "guest_clock")? {
        builder = builder.guest_clock(match policy.as_str() {
            "sync" => microsandbox::sandbox::GuestClockPolicy::Sync,
            "off" => microsandbox::sandbox::GuestClockPolicy::Off,
            _ => {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "guest_clock must be sync or off",
                ));
            }
        });
    }
    let legacy_cow = extract_opt::<bool>(kwargs, "forked")?;
    if legacy_cow.is_some() {
        PyModule::import(kwargs.py(), "warnings")?.call_method1(
            "warn",
            (
                "forked is deprecated; use cow_memory instead",
                kwargs
                    .py()
                    .get_type::<pyo3::exceptions::PyDeprecationWarning>(),
                2,
            ),
        )?;
    }
    // Both spellings enable the same opt-in policy, like the CLI flags.
    if extract_opt::<bool>(kwargs, "cow_memory")?.unwrap_or(false) || legacy_cow.unwrap_or(false) {
        builder = builder.cow_memory();
    }
    if extract_opt::<bool>(kwargs, "disk_only")?.unwrap_or(false) {
        builder = builder.disk_only();
    }
    if extract_opt::<bool>(kwargs, "dangerously_inherit_resources")?.unwrap_or(false) {
        builder = builder.dangerously_inherit_resources();
    }
    if extract_opt::<bool>(kwargs, "allow_missing_resources")?.unwrap_or(false) {
        builder = builder.allow_missing_resources();
    }
    if let Some(base) = extract_opt::<String>(kwargs, "snapshot_base")? {
        builder = builder.snapshot_base(base);
    }
    if let Some(user) = extract_opt::<String>(kwargs, "user")? {
        builder = builder.user(user);
    }
    if let Some(filters) = recording_selectors(kwargs)? {
        builder = builder.record_event_filters(filters);
    }

    if let Some(value) = kwargs.get_item("log_level")?.filter(|v| !v.is_none()) {
        let level = extract_str_enum(&value, "LogLevel")?;
        builder = builder.log_level(match level.as_str() {
            "trace" => LogLevel::Trace,
            "debug" => LogLevel::Debug,
            "info" => LogLevel::Info,
            "warn" => LogLevel::Warn,
            "error" => LogLevel::Error,
            _ => return Err(pyo3::exceptions::PyValueError::new_err("invalid log_level")),
        });
    }
    if let Some(policy) = extract_opt::<String>(kwargs, "external_mount_policy")? {
        builder = builder.external_mount_policy(match policy.as_str() {
            "strict" => microsandbox::sandbox::ExternalMountRestorePolicy::Strict,
            "relaxed" => microsandbox::sandbox::ExternalMountRestorePolicy::Relaxed,
            _ => {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "external_mount_policy must be strict or relaxed",
                ));
            }
        });
    }
    if let Some(volumes) = kwargs.get_item("volumes")?.filter(|v| !v.is_none()) {
        for (guest, mount) in require_mapping_dict(&volumes, "volumes")?.iter() {
            let mount = config_dict(&mount, "MountConfig")?;
            builder = apply_mount(builder, guest.extract()?, &mount)?;
        }
    }
    if let Some(paths) = extract_opt::<Vec<String>>(kwargs, "captured_volumes")? {
        for guest in paths {
            builder = builder.volume(guest, |mount| mount.captured());
        }
    }
    if let Some(ports) = kwargs.get_item("ports")?.filter(|v| !v.is_none()) {
        builder = apply_ports(builder, &ports, PortBindingSource::PublicConfig)?;
    }
    if let Some(value) = extract_opt::<usize>(kwargs, "max_inbound_tcp_connections")? {
        builder = builder.max_inbound_tcp_connections(value);
    }
    if let Some(size) = extract_opt::<u32>(kwargs, "tcp_accept_queue_size")? {
        builder = builder.tcp_accept_queue_size(size);
    }
    if let Some(vsock) = kwargs.get_item("vsock")?.filter(|v| !v.is_none()) {
        builder = apply_vsock_routes(builder, &vsock)?;
    }
    Ok(builder)
}

/// Keep explicit zero, and reject non-finite or negative durations before native conversion.
/// Parse timedelta without converting through floating point, including for multi-day values.
pub(crate) fn duration_input(
    value: &Bound<'_, PyAny>,
    name: &str,
    whole_seconds: bool,
) -> PyResult<Duration> {
    let invalid = || {
        pyo3::exceptions::PyValueError::new_err(format!(
            "{name} must be finite, non-negative, and fit in {}",
            if whole_seconds {
                "seconds"
            } else {
                "a duration"
            }
        ))
    };
    let fractional = || {
        pyo3::exceptions::PyValueError::new_err(format!("{name} must be a whole number of seconds"))
    };
    let duration = if value.is_instance_of::<PyDelta>() {
        value.extract::<Duration>().map_err(|_| invalid())?
    } else if value.is_instance_of::<PyInt>() {
        Duration::from_secs(value.extract::<u64>().map_err(|_| invalid())?)
    } else {
        let seconds = value.extract::<f64>()?;
        if !seconds.is_finite() || seconds < 0.0 {
            return Err(invalid());
        }
        // Check before converting: a positive fraction below nanosecond resolution rounds to zero.
        if whole_seconds && seconds.fract() != 0.0 {
            return Err(fractional());
        }
        Duration::try_from_secs_f64(seconds).map_err(|_| invalid())?
    };
    if whole_seconds && duration.subsec_nanos() != 0 {
        return Err(fractional());
    }
    Ok(duration)
}

pub(crate) fn timeout_input(value: Option<&Bound<'_, PyAny>>) -> PyResult<Option<Duration>> {
    value
        .map(|value| duration_input(value, "timeout", false))
        .transpose()
}

fn lifetime_duration(kwargs: &Bound<'_, PyDict>, name: &str) -> PyResult<Option<Duration>> {
    kwargs
        .get_item(name)?
        .filter(|value| !value.is_none())
        .map(|value| duration_input(&value, name, true))
        .transpose()
}

/// Build a `SandboxBuilder` from the `(name, **kwargs)` form of
/// `Sandbox.create`.
///
/// Sandbox names are limited to 128 UTF-8 bytes by the core builder.
///
/// Returns the builder so the async caller can drive `build().await` or
/// `create().await` itself — the kwarg-extraction phase has to stay sync
/// (PyO3 dict access needs the GIL), but the config materialization step
/// is async because of snapshot manifest I/O.
pub fn sandbox_builder_from_args(
    name: String,
    kwargs: Option<&Bound<'_, PyDict>>,
) -> PyResult<SandboxBuilder> {
    sandbox_builder_with_context(microsandbox::context::configured_context(), name, kwargs)
}

pub(crate) fn sandbox_builder_with_context(
    context: std::sync::Arc<dyn microsandbox::Context>,
    name: String,
    kwargs: Option<&Bound<'_, PyDict>>,
) -> PyResult<SandboxBuilder> {
    let Some(kwargs) = kwargs else {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "image= is required; use Sandbox.restore() for snapshots",
        ));
    };

    reject_unknown_kwargs(kwargs)?;

    let image_present = kwargs
        .get_item("image")?
        .is_some_and(|value| !value.is_none());
    if !image_present {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "image= is required; use Sandbox.restore() for snapshots",
        ));
    }
    let mut builder = microsandbox::Sandbox::ctx(context.as_ref()).builder(name);
    if let Some(detached) = kwargs.get_item("detached")? {
        builder = builder.detached(detached.extract::<bool>()?);
    }
    let mode = extract_opt::<String>(kwargs, "mode")?;
    let start_policy = extract_opt::<String>(kwargs, "supervisor_start_policy")?;
    // Preserve omission for global policy; a start policy explicitly requests supervision.
    if mode.is_some() || start_policy.is_some() {
        builder = match mode.as_deref().unwrap_or("supervised") {
            "direct" if start_policy.is_some() => {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "supervisor_start_policy is only valid in supervised mode",
                ));
            }
            "direct" => builder.mode(|mode| mode.direct()),
            "supervised" => {
                if start_policy
                    .as_deref()
                    .is_some_and(|value| value != "autostart" && value != "require_running")
                {
                    return Err(pyo3::exceptions::PyValueError::new_err(
                        "supervisor_start_policy must be autostart or require_running",
                    ));
                }
                builder.mode(|mode| {
                    let supervised = mode.supervised();
                    if start_policy.as_deref() == Some("require_running") {
                        supervised.require_running()
                    } else {
                        supervised
                    }
                })
            }
            _ => {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "mode must be supervised or direct",
                ));
            }
        };
    }

    {
        let image_obj = kwargs.get_item("image")?.unwrap();
        // Accept an open image reference/path or the concrete ImageSource
        // configuration type. Arbitrary objects with similarly named
        // methods must not bypass ImageSource's enum validation.
        let is_image_source = is_exact_sdk_type(&image_obj, "ImageSource")?;
        let image_str: String = if let Ok(s) = image_obj.extract::<String>() {
            s
        } else if is_image_source {
            image_obj.call_method0("_to_image_str")?.extract()?
        } else if let Ok(fspath) = image_obj.call_method0("__fspath__") {
            fspath.extract()?
        } else {
            return Err(pyo3::exceptions::PyTypeError::new_err(
                "image must be str, os.PathLike, or ImageSource",
            ));
        };

        let fstype = if is_image_source && let Ok(fstype_attr) = image_obj.getattr("_fstype") {
            if fstype_attr.is_none() {
                None
            } else {
                Some(fstype_attr.extract::<String>()?)
            }
        } else {
            None
        };
        let root_disk = if is_image_source {
            extract_root_disk(&image_obj)?
        } else {
            None
        };

        if root_disk.is_some() {
            let image_type = image_obj
                .getattr("_type")
                .ok()
                .and_then(|attr| attr.extract::<String>().ok());
            if image_type.as_deref() != Some("oci") {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "root_disk is only valid for Image.oci(...)",
                ));
            }
        }

        match (fstype, root_disk) {
            (Some(_), Some(_)) => {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "fstype and root_disk cannot be set on the same ImageSource",
                ));
            }
            (Some(fstype), None) => {
                builder = builder.image_with(|i| i.disk(&image_str).fstype(&fstype));
            }
            (None, Some(spec)) => {
                builder = builder.image_with(|i| spec.apply(i.oci(image_str.as_str())));
            }
            (None, None) => {
                builder = builder.image(image_str.as_str());
            }
        };
    }

    if let Some(memory) = extract_memory_mib(kwargs, "memory")? {
        builder = builder.memory(memory);
    }
    if let Some(cpus) = extract_opt::<u8>(kwargs, "cpus")? {
        builder = builder.cpus(cpus);
    }
    if let Some(max_memory) = extract_memory_mib(kwargs, "max_memory")? {
        builder = builder.max_memory(max_memory);
    }
    if let Some(max_cpus) = extract_opt::<u8>(kwargs, "max_cpus")? {
        builder = builder.max_cpus(max_cpus);
    }
    if let Some(cpu_placement) = extract_opt::<String>(kwargs, "cpu_placement")? {
        let policy = cpu_placement
            .parse::<CpuPlacement>()
            .map_err(pyo3::exceptions::PyValueError::new_err)?;
        builder = builder.cpu_placement(policy);
    }
    if let Some(placement_profile) = extract_opt::<String>(kwargs, "placement_profile")? {
        builder = builder.placement_profile(placement_profile);
    }
    if let Some(enabled) = extract_opt::<bool>(kwargs, "nested_virt")? {
        builder = builder.nested_virt(enabled);
    }
    if let Some(thp) = extract_opt::<String>(kwargs, "thp")? {
        let policy = thp
            .parse::<TransparentHugePagePolicy>()
            .map_err(pyo3::exceptions::PyValueError::new_err)?;
        builder = builder.thp(policy);
    }

    if let Some(workdir) = extract_opt::<String>(kwargs, "workdir")? {
        builder = builder.workdir(workdir);
    }
    if let Some(shell) = extract_opt::<String>(kwargs, "shell")? {
        builder = builder.shell(shell);
    }
    if let Some(security_obj) = kwargs.get_item("security")?.filter(|v| !v.is_none()) {
        let security = extract_str_enum(&security_obj, "SecurityProfile")?;
        let profile = match security.as_str() {
            "default" => SecurityProfile::Default,
            "restricted" => SecurityProfile::Restricted,
            _ => {
                return Err(pyo3::exceptions::PyValueError::new_err(format!(
                    "invalid security profile: {security}. Expected: default, restricted"
                )));
            }
        };
        builder = builder.security(profile);
    }
    if let Some(deployment_profile_obj) = kwargs
        .get_item("deployment_profile")?
        .filter(|value| !value.is_none())
    {
        let deployment_profile = extract_str_enum(&deployment_profile_obj, "DeploymentProfile")?;
        let profile = match deployment_profile.as_str() {
            "single-tenant" => DeploymentProfile::SingleTenant,
            "multi-tenant" => DeploymentProfile::MultiTenant,
            _ => {
                return Err(pyo3::exceptions::PyValueError::new_err(format!(
                    "invalid deployment profile: {deployment_profile}. Expected: single-tenant, multi-tenant"
                )));
            }
        };
        builder = builder.deployment_profile(profile);
    }
    if let Some(hostname) = extract_opt::<String>(kwargs, "hostname")? {
        builder = builder.hostname(hostname);
    }
    // `libkrunfw_path` is a process-level concern (one dylib per process
    // address space), not a per-sandbox builder kwarg. Users set it once via
    // `microsandbox.set_libkrunfw_path(...)` or the `MSB_LIBKRUNFW_PATH` env var.
    if let Some(user) = extract_opt::<String>(kwargs, "user")? {
        builder = builder.user(user);
    }
    if let Some(entrypoint) = extract_opt::<Vec<String>>(kwargs, "entrypoint")? {
        builder = builder.entrypoint(entrypoint);
    }
    if let Some(cmd) = extract_opt::<Vec<String>>(kwargs, "cmd")? {
        builder = builder.cmd(cmd);
    }
    if let Some(init_obj) = kwargs.get_item("init")?
        && !init_obj.is_none()
    {
        let (cmd, args, env) = parse_init_kwarg(&init_obj)?;
        builder = builder.init_with(cmd, |i| i.args(args).envs(env));
    }
    if let Some(replace) = extract_opt::<bool>(kwargs, "replace")?
        && replace
    {
        builder = builder.replace();
    }
    if let Some(value) = kwargs
        .get_item("replace_with_timeout")?
        .filter(|value| !value.is_none())
    {
        builder =
            builder.replace_with_timeout(duration_input(&value, "replace_with_timeout", false)?);
    }
    if let Some(duration) = lifetime_duration(kwargs, "max_duration")? {
        builder = builder.max_duration(duration);
    }
    if let Some(duration) = lifetime_duration(kwargs, "idle_timeout")? {
        builder = builder.idle_timeout(duration);
    }
    if let Some(ephemeral) = extract_opt::<bool>(kwargs, "ephemeral")? {
        builder = builder.ephemeral(ephemeral);
    }

    // Environment variables.
    if let Some(env) = kwargs.get_item("env")?.filter(|v| !v.is_none()) {
        let env_dict = require_mapping_dict(&env, "env")?;
        for (k, v) in env_dict.iter() {
            let key: String = k.extract()?;
            let val: String = v.extract()?;
            builder = builder.env(key, val);
        }
    }

    // Labels.
    if let Some(labels) = kwargs.get_item("labels")?.filter(|v| !v.is_none()) {
        let labels_dict = require_mapping_dict(&labels, "labels")?;
        for (k, v) in labels_dict.iter() {
            let key: String = k.extract()?;
            let val: String = v.extract()?;
            builder = builder.label(key, val);
        }
    }

    // Scripts.
    if let Some(scripts) = kwargs.get_item("scripts")?.filter(|v| !v.is_none()) {
        let scripts_dict = require_mapping_dict(&scripts, "scripts")?;
        for (k, v) in scripts_dict.iter() {
            let key: String = k.extract()?;
            let val: String = v.extract()?;
            builder = builder.script(key, val);
        }
    }

    if let Some(value) = kwargs.get_item("pull_policy")?.filter(|v| !v.is_none()) {
        builder = builder.pull_policy(parse_pull_policy(&value)?);
    }

    if let Some(filters) = recording_selectors(kwargs)? {
        builder = builder.record_event_filters(filters);
    }

    // Log level.
    if let Some(ll_obj) = kwargs.get_item("log_level")?.filter(|v| !v.is_none()) {
        let ll = extract_str_enum(&ll_obj, "LogLevel")?;
        let level = match ll.as_str() {
            "trace" => LogLevel::Trace,
            "debug" => LogLevel::Debug,
            "info" => LogLevel::Info,
            "warn" => LogLevel::Warn,
            "error" => LogLevel::Error,
            _ => {
                return Err(pyo3::exceptions::PyValueError::new_err(format!(
                    "invalid log_level: {ll}"
                )));
            }
        };
        builder = builder.log_level(level);
    }

    // Registry overrides: auth, plain-HTTP transport, extra CA roots.
    // `SandboxBuilder::registry` overwrites `insecure` and `ca_certs` on every
    // call, so all three have to be applied through a single closure.
    {
        let auth = parse_registry_auth(kwargs)?;
        let insecure = match kwargs.get_item("registry_insecure")? {
            Some(val) if !val.is_none() => val.extract::<bool>().map_err(|_| {
                pyo3::exceptions::PyTypeError::new_err("registry_insecure must be a bool")
            })?,
            _ => false,
        };
        let ca_certs = parse_registry_ca_certs(kwargs)?;

        if auth.is_some() || insecure || !ca_certs.is_empty() {
            builder = builder.registry(|mut r| {
                if let Some(auth) = auth {
                    r = r.auth(auth);
                }
                if insecure {
                    r = r.insecure();
                }
                for pem in ca_certs {
                    r = r.ca_certs(pem);
                }
                r
            });
        }
    }

    // Volumes.
    if let Some(volumes) = kwargs.get_item("volumes")?.filter(|v| !v.is_none()) {
        let vol_dict = require_mapping_dict(&volumes, "volumes")?;
        for (guest_path_obj, mount_obj) in vol_dict.iter() {
            let guest_path: String = guest_path_obj.extract()?;
            let mount_dict = config_dict(&mount_obj, "MountConfig")?;
            builder = apply_mount(builder, guest_path, &mount_dict)?;
        }
    }

    // Patches.
    if let Some(patches) = kwargs.get_item("patches")?.filter(|v| !v.is_none()) {
        let patches_iter = patches.try_iter().map_err(|_| {
            pyo3::exceptions::PyTypeError::new_err(
                "patches must be a sequence of PatchConfig values",
            )
        })?;
        for patch_obj in patches_iter {
            let patch_obj = patch_obj?;
            let patch_dict = config_dict(&patch_obj, "PatchConfig")?;
            builder = apply_patch(builder, &patch_dict)?;
        }
    }

    // Ports.
    if let Some(ports) = kwargs.get_item("ports")?.filter(|v| !v.is_none()) {
        builder = apply_ports(builder, &ports, PortBindingSource::PublicConfig)?;
    }

    // Guest-to-host vsock routes are independent of IP networking.
    if let Some(vsock) = kwargs.get_item("vsock")?.filter(|v| !v.is_none()) {
        builder = apply_vsock_routes(builder, &vsock)?;
    }

    // Network.
    if let Some(network) = kwargs.get_item("network")?.filter(|v| !v.is_none()) {
        let net_dict = config_dict(&network, "Network")?;
        builder = apply_network(builder, &net_dict)?;
    }

    // The shortcut overlays the supplied network settings without resetting TLS options.
    if extract_opt::<bool>(kwargs, "intercept_tls")?.unwrap_or(false) {
        builder = builder.intercept_tls();
    }

    if let Some(proxy) = kwargs.get_item("proxy")?.filter(|v| !v.is_none()) {
        builder = apply_outbound_proxy(builder, &proxy)?;
    }

    // Secrets.
    if let Some(secrets) = kwargs.get_item("secrets")?.filter(|v| !v.is_none()) {
        let secrets_iter = secrets.try_iter().map_err(|_| {
            pyo3::exceptions::PyTypeError::new_err(
                "secrets must be a sequence of SecretEntry values",
            )
        })?;
        for secret_obj in secrets_iter {
            let secret_obj = secret_obj?;
            let secret_dict = config_dict(&secret_obj, "SecretEntry")?;
            builder = apply_secret(builder, &secret_dict)?;
        }
    }

    // Secret violation action (top-level kwarg). This is applied after
    // `network=` so the explicit shorthand takes precedence when both are set.
    if let Some(violation_obj) = kwargs.get_item("secret_violation_action")?
        && !violation_obj.is_none()
    {
        let action = parse_violation_action_obj(&violation_obj)?;
        builder = builder.network(|n| n.secret_violation_action(action));
    }

    if let Some(defaults) = kwargs.get_item("secret_defaults")?.filter(|v| !v.is_none()) {
        let defaults = config_dict(&defaults, "SecretDefaults")?;
        let hosts: Vec<String> =
            extract_opt(&defaults, "allow_placeholders_for")?.unwrap_or_default();
        let action = defaults
            .get_item("violation_action")?
            .as_ref()
            .map(parse_serialized_violation_action)
            .transpose()?;

        if let Some(action) = action {
            builder = builder.secrets(|s| s.passthrough_hosts(hosts).violation_action(action));
        } else if !hosts.is_empty() {
            builder = builder.secrets(|s| s.passthrough_hosts(hosts));
        }
    }

    Ok(builder)
}

//--------------------------------------------------------------------------------------------------
// Functions: Init
//--------------------------------------------------------------------------------------------------

/// Parse the `init=` kwarg into `(cmd, args, env)`.
///
/// Accepted forms (consistent with how other `Sandbox.create` kwargs
/// take a single value: bare scalar for the simple case, dataclass or
/// dict for the rich case — never a tuple-as-pair):
///
/// - `"/sbin/init"` or `"auto"` — bare string, no args/env
/// - `InitConfig(cmd=..., args=[...], env={...})` — dataclass
/// - `{"cmd": ..., "args": [...], "env": {...}}` — equivalent dict
fn parse_init_kwarg(obj: &Bound<'_, PyAny>) -> PyResult<ParsedInit> {
    // Bare string.
    if let Ok(s) = obj.extract::<String>() {
        return Ok((s, Vec::new(), Vec::new()));
    }

    // Rich form: either the concrete SDK config or the explicitly documented
    // Mapping protocol. Arbitrary objects with a coincidental `_to_dict`
    // method are not configuration values.
    let dict_owned = if is_exact_sdk_type(obj, "InitConfig")? {
        let returned = obj.call_method0("_to_dict")?;
        Some(
            returned
                .cast::<PyDict>()
                .map_err(|_| {
                    pyo3::exceptions::PyTypeError::new_err(
                        "InitConfig._to_dict() must return a dict",
                    )
                })?
                .clone(),
        )
    } else {
        mapping_to_dict(obj)?
    };
    if let Some(dict) = dict_owned {
        let cmd: String = dict
            .get_item("cmd")?
            .ok_or_else(|| pyo3::exceptions::PyValueError::new_err("init dict requires 'cmd'"))?
            .extract()?;
        let (args, env) = parse_args_env(&dict)?;
        return Ok((cmd, args, env));
    }

    Err(pyo3::exceptions::PyTypeError::new_err(
        "init must be str, Mapping with 'cmd', or InitConfig",
    ))
}

/// Pull `args: list[str]` and `env: Mapping[str, str]` from an init dict.
/// Both keys are optional.
fn parse_args_env(dict: &Bound<'_, PyDict>) -> PyResult<ArgsEnv> {
    let args = dict
        .get_item("args")?
        .filter(|v| !v.is_none())
        .map(|v| v.extract::<Vec<String>>())
        .transpose()?
        .unwrap_or_default();
    let env = match dict.get_item("env")? {
        Some(env_obj) if !env_obj.is_none() => {
            let env_dict = require_mapping_dict(&env_obj, "init.env")?;
            env_dict
                .iter()
                .map(|(k, v)| Ok::<_, PyErr>((k.extract::<String>()?, v.extract::<String>()?)))
                .collect::<Result<Vec<_>, _>>()?
        }
        _ => Vec::new(),
    };
    Ok((args, env))
}

//--------------------------------------------------------------------------------------------------
// Functions: Root Disk
//--------------------------------------------------------------------------------------------------

/// Read the `_root_disk` attribute of an ImageSource, falling back to the
/// deprecated `_upper_size_mib` (managed sugar) when absent.
fn extract_root_disk(image_obj: &Bound<'_, PyAny>) -> PyResult<Option<RootDiskSpec>> {
    let root_disk_attr = image_obj
        .getattr("_root_disk")
        .ok()
        .filter(|attr| !attr.is_none());

    let Some(attr) = root_disk_attr else {
        // Legacy dataclass instances constructed with only _upper_size_mib.
        if let Ok(upper_size_attr) = image_obj.getattr("_upper_size_mib")
            && !upper_size_attr.is_none()
        {
            return Ok(Some(RootDiskSpec {
                kind: "managed".to_string(),
                size_mib: Some(upper_size_attr.extract::<u32>()?),
                path: None,
                format: None,
                fstype: None,
                clone: None,
            }));
        }
        return Ok(None);
    };

    // Bare exact int: managed root disk of that size. `bool` and integer
    // subclasses do not satisfy this shorthand even though Python normally
    // treats bool as an integer.
    let int_class = PyModule::import(attr.py(), "builtins")?.getattr("int")?;
    if attr.get_type().as_any().is(&int_class) {
        let size_mib = attr.extract::<u32>()?;
        return Ok(Some(RootDiskSpec {
            kind: "managed".to_string(),
            size_mib: Some(size_mib),
            path: None,
            format: None,
            fstype: None,
            clone: None,
        }));
    }

    let dict = config_dict(&attr, "RootDiskConfig")?;
    let kind = extract_opt::<String>(&dict, "kind")?.unwrap_or_else(|| "managed".to_string());
    let size_mib = extract_opt::<u32>(&dict, "size_mib")?;
    let path = extract_opt::<String>(&dict, "path")?;
    let format = extract_opt::<String>(&dict, "format")?
        .map(|s| {
            s.parse::<microsandbox::sandbox::DiskImageFormat>()
                .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
        })
        .transpose()?;
    let fstype = extract_opt::<String>(&dict, "fstype")?;
    let clone = extract_opt::<String>(&dict, "clone")?
        .map(|value| match value.as_str() {
            "auto" => Ok(microsandbox::sandbox::FlatClone::Auto),
            "copy" => Ok(microsandbox::sandbox::FlatClone::Copy),
            "reflink" => Ok(microsandbox::sandbox::FlatClone::Reflink),
            other => Err(pyo3::exceptions::PyValueError::new_err(format!(
                "unknown flat clone strategy: {other} (expected auto, copy, reflink)"
            ))),
        })
        .transpose()?;

    match kind.as_str() {
        "managed" | "tmpfs" => {
            if path.is_some() || format.is_some() || fstype.is_some() || clone.is_some() {
                return Err(pyo3::exceptions::PyValueError::new_err(format!(
                    "path/format/fstype/clone are not valid for a {kind} root disk"
                )));
            }
        }
        "disk-image" => {
            if path.as_deref().unwrap_or_default().is_empty() {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "disk-image root disk requires path",
                ));
            }
            if clone.is_some() {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "clone is only valid for a flat root disk",
                ));
            }
            if size_mib.is_some() {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "size_mib is not valid for a disk-image root disk; resize the image file itself",
                ));
            }
        }
        "flat" => {
            if path.is_some() || format.is_some() {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "path/format are not valid for a flat root disk",
                ));
            }
        }
        other => {
            return Err(pyo3::exceptions::PyValueError::new_err(format!(
                "unknown root disk kind: {other} (expected managed, tmpfs, disk-image, flat)"
            )));
        }
    }

    Ok(Some(RootDiskSpec {
        kind,
        size_mib,
        path,
        format,
        fstype,
        clone,
    }))
}

//--------------------------------------------------------------------------------------------------
// Functions: Mount
//--------------------------------------------------------------------------------------------------

/// Convert the `mounts=` kwarg of `modify()` into mounts, sorted by guest
/// path for deterministic patch (and plan) ordering. A local backend anchors
/// relative `bind` and `disk` paths here, before the modification runs in the
/// background, so a later working-directory change does not retarget them.
pub(crate) fn parse_mount_patches(
    mounts: Option<&Bound<'_, PyAny>>,
    local: bool,
) -> PyResult<Vec<VolumeMount>> {
    let Some(mounts) = mounts.filter(|mounts| !mounts.is_none()) else {
        return Ok(Vec::new());
    };

    let mut entries = Vec::new();
    for (guest, config) in require_mapping_dict(mounts, "mounts")?.iter() {
        let mount = config_dict(&config, "MountConfig")?;
        let guest = guest.extract::<String>()?;
        reject_omitted_mount_settings(&guest, &config, &mount)?;
        if local {
            anchor_local_host_paths(&mount)?;
        }
        entries.push((guest, mount));
    }
    entries.sort_by(|(a, _), (b, _)| a.cmp(b));

    let mut builder = MountPatchBuilder::default();
    for (guest, mount) in entries {
        reject_named_volume_settings(&guest, &mount)?;
        builder = apply_mount(builder, guest, &mount)?;
    }

    match builder.error {
        Some(error) => Err(crate::error::to_py_err(error)),
        None => Ok(builder.mounts),
    }
}

/// Refuse source and backing settings the serializer skips for the selected mount kind.
fn reject_omitted_mount_settings(
    guest: &str,
    config: &Bound<'_, PyAny>,
    mount: &Bound<'_, PyDict>,
) -> PyResult<()> {
    for field in [
        "bind",
        "named",
        "named_mode",
        "named_kind",
        "quota_mib",
        "size_mib",
        "disk",
        "format",
        "fstype",
    ] {
        if !mount.contains(field)? && !config.getattr(field)?.is_none() {
            let kind = config.getattr("kind")?.extract::<String>()?;
            return Err(pyo3::exceptions::PyValueError::new_err(format!(
                "mount {guest:?}: {field} is not valid for {kind} mounts"
            )));
        }
    }
    Ok(())
}

/// Refuse named-volume creation settings in `modify()`. Modify never provisions volumes,
/// and the shared builder drops these settings for existing volumes, so they would be lost.
fn reject_named_volume_settings(guest: &str, mount: &Bound<'_, PyDict>) -> PyResult<()> {
    if extract_opt::<String>(mount, "named")?.is_none() {
        return Ok(());
    }

    let mode = extract_opt::<String>(mount, "named_mode")?;
    let kind = extract_opt::<String>(mount, "named_kind")?;
    let configures = mode.as_deref() == Some("create")
        || kind.as_deref() == Some("disk")
        || extract_opt::<u32>(mount, "size_mib")?.is_some()
        || extract_opt::<u32>(mount, "quota_mib")?.is_some();
    if configures {
        return Err(pyo3::exceptions::PyValueError::new_err(format!(
            "mount {guest:?}: modify does not create or configure named volumes; create the volume first"
        )));
    }
    Ok(())
}

/// Copy a fork's `Mapping[str, MountConfig]` into one owned dict per guest path.
/// A local backend anchors relative `bind` and `disk` paths here, so later changes
/// to the mapping or the working directory do not affect the fork.
pub(crate) fn prepare_fork_volumes(
    volumes: Option<&Bound<'_, PyAny>>,
    local: bool,
) -> PyResult<Vec<(String, Py<PyDict>)>> {
    let Some(volumes) = volumes.filter(|volumes| !volumes.is_none()) else {
        return Ok(Vec::new());
    };
    require_mapping_dict(volumes, "volumes")?
        .iter()
        .map(|(guest, mount)| {
            let mount = config_dict(&mount, "MountConfig")?;
            if local {
                anchor_local_host_paths(&mount)?;
            }
            Ok((guest.extract()?, mount.unbind()))
        })
        .collect()
}

/// Make a mount config's relative `bind` and `disk` host paths absolute against
/// the current working directory.
fn anchor_local_host_paths(mount: &Bound<'_, PyDict>) -> PyResult<()> {
    for key in ["bind", "disk"] {
        if let Some(path) = extract_opt::<String>(mount, key)? {
            let path = std::path::absolute(path)?;
            let path = path.to_str().ok_or_else(|| {
                pyo3::exceptions::PyValueError::new_err(format!(
                    "cannot encode {key} host path as UTF-8"
                ))
            })?;
            mount.set_item(key, path)?;
        }
    }
    Ok(())
}

/// Apply the mounts from [`prepare_fork_volumes`] to a fork builder.
pub(crate) fn apply_fork_volumes<B: ResourceBuilder>(
    mut builder: B,
    volumes: &[(String, Py<PyDict>)],
) -> PyResult<B> {
    Python::attach(|py| {
        for (guest, mount) in volumes {
            builder = apply_mount(builder, guest.clone(), mount.bind(py))?;
        }
        Ok(builder)
    })
}

fn apply_mount<B: VolumeBuilder>(
    builder: B,
    guest_path: String,
    mount: &Bound<'_, PyDict>,
) -> PyResult<B> {
    let readonly = extract_opt::<bool>(mount, "readonly")?.unwrap_or(false);
    let noexec = extract_opt::<bool>(mount, "noexec")?.unwrap_or(false);
    let nosuid = extract_opt::<bool>(mount, "nosuid")?.unwrap_or(false);
    let nodev = extract_opt::<bool>(mount, "nodev")?.unwrap_or(false);
    let stat_virt = extract_opt::<String>(mount, "stat_virtualization")?
        .map(parse_stat_virt)
        .transpose()?;
    let host_perms = extract_opt::<String>(mount, "host_permissions")?
        .map(parse_host_perms)
        .transpose()?;
    let override_uid = extract_opt::<u32>(mount, "override_uid")?;
    let override_gid = extract_opt::<u32>(mount, "override_gid")?;

    if let Some(kind) = extract_opt::<String>(mount, "owned")? {
        // The selector is exclusive at the native boundary too: callers can
        // invoke the extension directly without using MountConfig._to_dict().
        for key in [
            "bind",
            "named",
            "named_mode",
            "named_kind",
            "tmpfs",
            "disk",
            "format",
            "fstype",
        ] {
            if mount.contains(key)? {
                return Err(pyo3::exceptions::PyValueError::new_err(format!(
                    "owned mount cannot specify {key}"
                )));
            }
        }
        if !matches!(kind.as_str(), "dir" | "disk") {
            return Err(pyo3::exceptions::PyValueError::new_err(format!(
                "invalid owned volume kind: {kind}"
            )));
        }
        if override_uid.is_some() != override_gid.is_some() {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "override_uid and override_gid must be specified together",
            ));
        }
        let size_mib = extract_opt::<u32>(mount, "size_mib")?;
        let quota_mib = extract_opt::<u32>(mount, "quota_mib")?;
        return Ok(builder.volume(&guest_path, |v| {
            let mut m = v.owned_with(|mut owned| {
                owned = if kind == "disk" {
                    owned.disk()
                } else {
                    owned.directory()
                };
                if let Some(size) = size_mib {
                    owned = owned.size(size);
                }
                if let Some(quota) = quota_mib {
                    owned = owned.quota(quota);
                }
                owned
            });
            if readonly {
                m = m.readonly();
            }
            if noexec {
                m = m.noexec();
            }
            if nosuid {
                m = m.nosuid();
            }
            if nodev {
                m = m.nodev();
            }
            if let Some(policy) = stat_virt {
                m = m.stat_virtualization(policy);
            }
            if let Some(policy) = host_perms {
                m = m.host_permissions(policy);
            }
            if let (Some(uid), Some(gid)) = (override_uid, override_gid) {
                m = m.owner(uid, gid);
            }
            m
        }));
    }

    if let Some(bind_path) = extract_opt::<String>(mount, "bind")? {
        let quota_mib = extract_opt::<u32>(mount, "quota_mib")?;
        Ok(builder.volume(&guest_path, |v| {
            let mut m = v.bind(&bind_path);
            if readonly {
                m = m.readonly();
            }
            if noexec {
                m = m.noexec();
            }
            if nosuid {
                m = m.nosuid();
            }
            if nodev {
                m = m.nodev();
            }
            if let Some(p) = stat_virt {
                m = m.stat_virtualization(p);
            }
            if let Some(p) = host_perms {
                m = m.host_permissions(p);
            }
            if let (Some(uid), Some(gid)) = (override_uid, override_gid) {
                m = m.owner(uid, gid);
            }
            if let Some(quota_mib) = quota_mib {
                m = m.quota(quota_mib);
            }
            m
        }))
    } else if let Some(vol_name) = extract_opt::<String>(mount, "named")? {
        let named_mode =
            extract_opt::<String>(mount, "named_mode")?.unwrap_or_else(|| "existing".to_string());
        let named_kind =
            extract_opt::<String>(mount, "named_kind")?.unwrap_or_else(|| "dir".to_string());
        let size_mib = extract_opt::<u32>(mount, "size_mib")?;
        let quota_mib = extract_opt::<u32>(mount, "quota_mib")?;
        if !matches!(named_mode.as_str(), "existing" | "create" | "ensure-exists") {
            return Err(pyo3::exceptions::PyValueError::new_err(format!(
                "invalid named volume mode: {named_mode}"
            )));
        }
        if !matches!(named_kind.as_str(), "dir" | "directory" | "disk") {
            return Err(pyo3::exceptions::PyValueError::new_err(format!(
                "invalid named volume kind: {named_kind}"
            )));
        }
        Ok(builder.volume(&guest_path, |v| {
            let mut m = v.named_with(&vol_name, |mut named| {
                named = match named_mode.as_str() {
                    "existing" => named.existing(),
                    "create" => named.create(),
                    "ensure-exists" => named.ensure_exists(),
                    _ => unreachable!("validated named volume mode"),
                };
                named = match named_kind.as_str() {
                    "dir" | "directory" => named.directory(),
                    "disk" => named.disk(),
                    _ => unreachable!("validated named volume kind"),
                };
                if let Some(size_mib) = size_mib {
                    named = named.size(size_mib);
                }
                if let Some(quota_mib) = quota_mib {
                    named = named.quota(quota_mib);
                }
                named
            });
            if readonly {
                m = m.readonly();
            }
            if noexec {
                m = m.noexec();
            }
            if nosuid {
                m = m.nosuid();
            }
            if nodev {
                m = m.nodev();
            }
            if let Some(p) = stat_virt {
                m = m.stat_virtualization(p);
            }
            if let Some(p) = host_perms {
                m = m.host_permissions(p);
            }
            if let (Some(uid), Some(gid)) = (override_uid, override_gid) {
                m = m.owner(uid, gid);
            }
            m
        }))
    } else if extract_opt::<bool>(mount, "tmpfs")?.unwrap_or(false) {
        let size_mib = extract_opt::<u32>(mount, "size_mib")?;
        Ok(builder.volume(&guest_path, |v| {
            let mut m = v.tmpfs();
            if let Some(size) = size_mib {
                m = m.size(size);
            }
            if readonly {
                m = m.readonly();
            }
            if noexec {
                m = m.noexec();
            }
            if nosuid {
                m = m.nosuid();
            }
            if nodev {
                m = m.nodev();
            }
            m
        }))
    } else if let Some(disk_path) = extract_opt::<String>(mount, "disk")? {
        let format_str = extract_opt::<String>(mount, "format")?;
        let fstype = extract_opt::<String>(mount, "fstype")?;
        let format = format_str
            .as_deref()
            .map(|s| {
                s.parse::<microsandbox::sandbox::DiskImageFormat>()
                    .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
            })
            .transpose()?;
        Ok(builder.volume(&guest_path, |v| {
            let mut m = v.disk(&disk_path);
            if let Some(format) = format {
                m = m.format(format);
            }
            if let Some(fstype) = fstype {
                m = m.fstype(fstype);
            }
            if readonly {
                m = m.readonly();
            }
            if noexec {
                m = m.noexec();
            }
            if nosuid {
                m = m.nosuid();
            }
            if nodev {
                m = m.nodev();
            }
            m
        }))
    } else {
        Err(pyo3::exceptions::PyValueError::new_err(
            "mount must have one of: bind, named, owned, tmpfs, disk",
        ))
    }
}

fn parse_stat_virt(s: String) -> PyResult<microsandbox::sandbox::StatVirtualization> {
    match s.as_str() {
        "strict" => Ok(microsandbox::sandbox::StatVirtualization::Strict),
        "relaxed" => Ok(microsandbox::sandbox::StatVirtualization::Relaxed),
        "off" => Ok(microsandbox::sandbox::StatVirtualization::Off),
        other => Err(pyo3::exceptions::PyValueError::new_err(format!(
            "invalid stat_virtualization {other:?} (expected strict|relaxed|off)"
        ))),
    }
}

fn parse_host_perms(s: String) -> PyResult<microsandbox::sandbox::HostPermissions> {
    match s.as_str() {
        "private" => Ok(microsandbox::sandbox::HostPermissions::Private),
        "mirror" => Ok(microsandbox::sandbox::HostPermissions::Mirror),
        other => Err(pyo3::exceptions::PyValueError::new_err(format!(
            "invalid host_permissions {other:?} (expected private|mirror)"
        ))),
    }
}

//--------------------------------------------------------------------------------------------------
// Functions: Patch
//--------------------------------------------------------------------------------------------------

fn apply_patch(
    builder: microsandbox::sandbox::SandboxBuilder,
    patch: &Bound<'_, PyDict>,
) -> PyResult<microsandbox::sandbox::SandboxBuilder> {
    let kind: String = patch
        .get_item("kind")?
        .ok_or_else(|| pyo3::exceptions::PyValueError::new_err("patch.kind required"))?
        .extract()?;

    let mode = extract_opt::<u32>(patch, "mode")?;
    let replace = extract_opt::<bool>(patch, "replace")?.unwrap_or(false);

    match kind.as_str() {
        "text" => {
            let path: String = extract_required(patch, "path")?;
            let content: String = extract_required(patch, "content")?;
            Ok(builder.add_patch(Patch::Text {
                path,
                content,
                mode,
                replace,
            }))
        }
        "file" => {
            let path: String = extract_required(patch, "path")?;
            let content: Vec<u8> = extract_required(patch, "content")?;
            Ok(builder.add_patch(Patch::File {
                path,
                content,
                mode,
                replace,
            }))
        }
        "append" => {
            let path: String = extract_required(patch, "path")?;
            let content: String = extract_required(patch, "content")?;
            Ok(builder.add_patch(Patch::Append { path, content }))
        }
        "copy_file" => {
            let src: String = extract_required(patch, "src")?;
            let dst: String = extract_required(patch, "dst")?;
            Ok(builder.add_patch(Patch::CopyFile {
                src: src.into(),
                dst,
                mode,
                replace,
            }))
        }
        "copy_dir" => {
            let src: String = extract_required(patch, "src")?;
            let dst: String = extract_required(patch, "dst")?;
            Ok(builder.add_patch(Patch::CopyDir {
                src: src.into(),
                dst,
                replace,
            }))
        }
        "symlink" => {
            let target: String = extract_required(patch, "target")?;
            let link: String = extract_required(patch, "link")?;
            Ok(builder.add_patch(Patch::Symlink {
                target,
                link,
                replace,
            }))
        }
        "mkdir" => {
            let path: String = extract_required(patch, "path")?;
            Ok(builder.add_patch(Patch::Mkdir { path, mode }))
        }
        "remove" => {
            let path: String = extract_required(patch, "path")?;
            Ok(builder.add_patch(Patch::Remove { path }))
        }
        _ => Err(pyo3::exceptions::PyValueError::new_err(format!(
            "unknown patch kind: {kind}"
        ))),
    }
}

//--------------------------------------------------------------------------------------------------
// Functions: Network
//--------------------------------------------------------------------------------------------------

fn parse_network_policy(net: &Bound<'_, PyDict>) -> PyResult<Option<NetworkPolicy>> {
    // Parse bulk deny-Domain rules up-front so PyValueError propagates
    // cleanly rather than being swallowed inside the builder closure.
    let mut bulk_deny_rules: Vec<microsandbox_network::policy::Rule> = Vec::new();

    if let Some(domains) = extract_opt::<Vec<String>>(net, "deny_domains")? {
        for d in domains {
            let domain = d.parse().map_err(|e| {
                pyo3::exceptions::PyValueError::new_err(format!("deny_domains[{d:?}]: {e}"))
            })?;
            bulk_deny_rules.push(microsandbox_network::policy::Rule::deny_egress(
                microsandbox_network::policy::Destination::Domain(domain),
            ));
        }
    }
    if let Some(suffixes) = extract_opt::<Vec<String>>(net, "deny_domain_suffixes")? {
        for s in suffixes {
            let suffix = s.parse().map_err(|e| {
                pyo3::exceptions::PyValueError::new_err(format!("deny_domain_suffixes[{s:?}]: {e}"))
            })?;
            bulk_deny_rules.push(microsandbox_network::policy::Rule::deny_egress(
                microsandbox_network::policy::Destination::DomainSuffix(suffix),
            ));
        }
    }
    if let Some(legacy) = net.get_item("policy")?
        && !legacy.is_none()
    {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "string network policy presets were removed; use Network.from_profiles(...), Network.none(), or Network.allow_all()",
        ));
    }

    // Check for custom policy object.
    if let Some(custom) = net.get_item("custom_policy")?
        && !custom.is_none()
    {
        let cp_dict: Bound<'_, PyDict> = custom.cast::<PyDict>()?.clone();
        let parse_action_field = |field: &str,
                                  default: microsandbox_network::policy::Action|
         -> PyResult<microsandbox_network::policy::Action> {
            let s: Option<String> = extract_opt(&cp_dict, field)?;
            match s.as_deref() {
                None => Ok(default),
                Some("allow") => Ok(microsandbox_network::policy::Action::Allow),
                Some("deny") => Ok(microsandbox_network::policy::Action::Deny),
                Some(other) => Err(pyo3::exceptions::PyValueError::new_err(format!(
                    "unknown {field}: {other}"
                ))),
            }
        };
        // Asymmetric defaults match the rest of the stack: egress falls
        // through to Deny (preserves the default public-profile reachability
        // when paired with an implicit allow-public rule); ingress falls
        // through to Allow (preserves today's unfiltered published-port
        // behavior).
        let default_egress =
            parse_action_field("default_egress", microsandbox_network::policy::Action::Deny)?;
        let default_ingress = parse_action_field(
            "default_ingress",
            microsandbox_network::policy::Action::Allow,
        )?;

        let mut rules: Vec<microsandbox_network::policy::Rule> = Vec::new();
        if let Some(rules_obj) = cp_dict.get_item("rules")?
            && !rules_obj.is_none()
        {
            let rules_list: &Bound<'_, PyList> = rules_obj.cast()?;
            for rule_obj in rules_list.iter() {
                let rd: Bound<'_, PyDict> = rule_obj.cast::<PyDict>()?.clone();
                let action_str: String = extract_required(&rd, "action")?;
                let action = match action_str.as_str() {
                    "allow" => microsandbox_network::policy::Action::Allow,
                    "deny" => microsandbox_network::policy::Action::Deny,
                    _ => {
                        return Err(pyo3::exceptions::PyValueError::new_err(format!(
                            "unknown rule action: {action_str}"
                        )));
                    }
                };
                let direction_str: String =
                    extract_opt(&rd, "direction")?.unwrap_or_else(|| "egress".to_string());
                let direction = match direction_str.as_str() {
                    "egress" => microsandbox_network::policy::Direction::Egress,
                    "ingress" => microsandbox_network::policy::Direction::Ingress,
                    "any" => microsandbox_network::policy::Direction::Any,
                    _ => {
                        return Err(pyo3::exceptions::PyValueError::new_err(format!(
                            "unknown direction: {direction_str}"
                        )));
                    }
                };
                let destination_kind = extract_opt::<String>(&rd, "destination_kind")?;
                let destination_raw = extract_opt::<String>(&rd, "destination")?;
                let destination = parse_network_destination(
                    destination_kind.as_deref(),
                    destination_raw.as_deref(),
                )?;
                let protocols = if let Some(proto_str) = extract_opt::<String>(&rd, "protocol")? {
                    let proto = match proto_str.as_str() {
                        "tcp" => microsandbox_network::policy::Protocol::Tcp,
                        "udp" => microsandbox_network::policy::Protocol::Udp,
                        "icmpv4" => microsandbox_network::policy::Protocol::Icmpv4,
                        "icmpv6" => microsandbox_network::policy::Protocol::Icmpv6,
                        _ => {
                            return Err(pyo3::exceptions::PyValueError::new_err(format!(
                                "unknown protocol: {proto_str}"
                            )));
                        }
                    };
                    vec![proto]
                } else {
                    Vec::new()
                };
                let ports = if let Some(port_val) = extract_opt::<String>(&rd, "port")? {
                    vec![parse_policy_port(&port_val)?]
                } else {
                    Vec::new()
                };
                rules.push(microsandbox_network::policy::Rule {
                    direction,
                    destination,
                    protocols,
                    ports,
                    action,
                });
            }
        }

        let mut combined = bulk_deny_rules.clone();
        combined.extend(rules);
        let policy = NetworkPolicy {
            default_egress,
            default_ingress,
            rules: combined,
        };
        return Ok(Some(policy));
    }

    // No custom policy was specified, but legacy DNS block
    // entries were. Use permissive defaults so the rest of the network
    // keeps working — preserves the legacy "full network minus blocked
    // domains" semantics.
    if !bulk_deny_rules.is_empty() {
        let policy = NetworkPolicy {
            default_egress: microsandbox_network::policy::Action::Allow,
            default_ingress: microsandbox_network::policy::Action::Allow,
            rules: bulk_deny_rules,
        };
        return Ok(Some(policy));
    }
    Ok(None)
}

/// Reject malformed filters instead of turning them into unrestricted ports.
fn parse_policy_port(value: &str) -> PyResult<microsandbox_network::policy::PortRange> {
    let invalid =
        || pyo3::exceptions::PyValueError::new_err(format!("invalid port or port range: {value}"));
    let (start, end) = value.split_once('-').unwrap_or((value, value));
    let start = start.trim().parse::<u16>().map_err(|_| invalid())?;
    let end = end.trim().parse::<u16>().map_err(|_| invalid())?;
    if start > end {
        return Err(invalid());
    }
    Ok(microsandbox_network::policy::PortRange { start, end })
}

fn apply_network(
    mut builder: microsandbox::sandbox::SandboxBuilder,
    net: &Bound<'_, PyDict>,
) -> PyResult<microsandbox::sandbox::SandboxBuilder> {
    if let Some(policy) = parse_network_policy(net)? {
        builder = builder.network(|n| n.policy(policy));
    }

    if let Some(dns) = net.get_item("dns")?
        && !dns.is_none()
    {
        let dns: Bound<'_, PyDict> = dns.cast::<PyDict>()?.clone();

        let rebind = extract_opt::<bool>(&dns, "rebind_protection")?;
        let nameservers_raw = extract_opt::<Vec<String>>(&dns, "nameservers")?;
        let query_timeout_ms = extract_opt::<u64>(&dns, "query_timeout_ms")?;

        let nameservers: Vec<Nameserver> = nameservers_raw
            .unwrap_or_default()
            .iter()
            .map(|s| s.parse::<Nameserver>())
            .collect::<Result<_, _>>()
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;

        builder = builder.network(move |n| {
            n.dns(move |mut d| {
                if let Some(r) = rebind {
                    d = d.rebind_protection(r);
                }
                if !nameservers.is_empty() {
                    d = d.nameservers(nameservers);
                }
                if let Some(ms) = query_timeout_ms {
                    d = d.query_timeout_ms(ms);
                }
                d
            })
        });
    }

    // Max connections.
    let legacy = extract_opt::<usize>(net, "max_connections")?;
    let tcp = extract_opt::<usize>(net, "max_tcp_connections")?;
    if legacy.is_some() && tcp.is_some() {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "max_connections and max_tcp_connections are mutually exclusive",
        ));
    }
    if let Some(max) = tcp.or(legacy) {
        builder = builder.network(|n| n.max_tcp_connections(max));
    }
    if let Some(max) = extract_opt::<usize>(net, "max_udp_connections")? {
        builder = builder.network(|n| n.max_udp_connections(max));
    }
    if let Some(value) = extract_opt::<usize>(net, "max_inbound_tcp_connections")? {
        builder = builder.network(|n| n.max_inbound_tcp_connections(value));
    }
    if let Some(size) = extract_opt::<u32>(net, "tcp_accept_queue_size")? {
        builder = builder.network(|n| n.tcp_accept_queue_size(size));
    }

    // Strict hostname policy.
    if let Some(strict) = extract_opt::<bool>(net, "strict")? {
        builder = builder.network(move |n| n.strict(strict));
    }

    // Rate limiters (egress = guest -> runtime, ingress = runtime -> guest).
    if let Some(rate_limiter) = net.get_item("rate_limiter")?
        && !rate_limiter.is_none()
    {
        let rate_limiter: Bound<'_, PyDict> = rate_limiter.cast::<PyDict>()?.clone();
        let egress = parse_rate_limiter(&rate_limiter, "egress")?;
        let ingress = parse_rate_limiter(&rate_limiter, "ingress")?;
        builder = builder.network(move |n| {
            n.rate_limiter(|mut r| {
                if let Some(limiter) = &egress {
                    r = r.egress(|direction| apply_rate_limiter(direction, limiter));
                }
                if let Some(limiter) = &ingress {
                    r = r.ingress(|direction| apply_rate_limiter(direction, limiter));
                }
                r
            })
        });
    }

    // Guest IPv4 pool.
    if let Some(raw) = extract_opt::<String>(net, "ipv4_pool")? {
        let pool: ipnetwork::Ipv4Network = raw.parse().map_err(|e| {
            pyo3::exceptions::PyValueError::new_err(format!("invalid ipv4_pool {raw:?}: {e}"))
        })?;
        builder = builder.network(|n| n.ipv4_pool(pool));
    }
    if let Some(raw) = extract_opt::<String>(net, "ipv6_pool")? {
        let pool: ipnetwork::Ipv6Network = raw.parse().map_err(|e| {
            pyo3::exceptions::PyValueError::new_err(format!("invalid ipv6_pool {raw:?}: {e}"))
        })?;
        builder = builder.network(|n| n.ipv6_pool(pool));
    }
    for raw in extract_opt::<Vec<String>>(net, "nat64_prefixes")?.unwrap_or_default() {
        let prefix: ipnetwork::Ipv6Network = raw.parse().map_err(|e| {
            pyo3::exceptions::PyValueError::new_err(format!(
                "invalid nat64_prefixes entry {raw:?}: {e}"
            ))
        })?;
        builder = builder.network(|n| n.nat64_prefix(prefix));
    }

    // Host-CA trust (ship host's extra CAs into the guest at boot).
    if let Some(trust) = extract_opt::<bool>(net, "trust_host_cas")? {
        builder = builder.network(move |n| n.trust_host_cas(trust));
    }

    // HTTP denial response settings.
    if let Some(http) = net.get_item("http")?
        && !http.is_none()
    {
        let http = http.cast::<PyDict>()?;
        if let Some(enabled) = extract_opt::<bool>(http, "deny_response")? {
            builder = builder.network(move |n| n.http(|h| h.deny_response(enabled)));
        }
        if let Some(format) = extract_opt::<String>(http, "deny_response_format")? {
            let format = match format.as_str() {
                "text" => microsandbox::sandbox::HttpDenyResponseFormat::Text,
                "json" => microsandbox::sandbox::HttpDenyResponseFormat::Json,
                _ => {
                    return Err(pyo3::exceptions::PyValueError::new_err(
                        "deny_response_format must be text or json",
                    ));
                }
            };
            builder = builder.network(move |n| n.http(|h| h.deny_response_format(format)));
        }
        if let Some(message) = extract_opt::<String>(http, "deny_message")? {
            builder = builder.network(move |n| n.http(|h| h.deny_message(message)));
        }
        if let Some(message) = extract_opt::<String>(http, "network_deny_message")? {
            builder = builder.network(move |n| n.http(|h| h.network_deny_message(message)));
        }
        if let Some(message) = extract_opt::<String>(http, "secret_deny_message")? {
            builder = builder.network(move |n| n.http(|h| h.secret_deny_message(message)));
        }
    }

    if let Some(hosts) = extract_opt::<Vec<String>>(net, "allow_secret_placeholders_for")? {
        builder = builder.secrets(|s| s.passthrough_hosts(hosts));
    }

    // Secret violation action (sandbox-level, not per-secret).
    if let Some(violation_obj) = net.get_item("secret_violation_action")?
        && !violation_obj.is_none()
    {
        let action = parse_serialized_violation_action(&violation_obj)?;
        builder = builder.network(|n| n.secret_violation_action(action));
    }

    // TLS config.
    if let Some(tls) = net.get_item("tls")?
        && !tls.is_none()
    {
        let tls_dict: Bound<'_, PyDict> = tls.cast::<PyDict>()?.clone();
        let bypass: Vec<String> = extract_opt(&tls_dict, "bypass")?.unwrap_or_default();
        let verify_upstream: Option<bool> = extract_opt(&tls_dict, "verify_upstream")?;
        let intercepted_ports: Option<Vec<u16>> = extract_opt(&tls_dict, "intercepted_ports")?;
        let block_quic: Option<bool> = extract_opt(&tls_dict, "block_quic")?;
        let upstream_ca_certs: Vec<String> =
            extract_opt(&tls_dict, "upstream_ca_certs")?.unwrap_or_default();
        let scoped_upstream_ca_certs =
            parse_scoped_upstream_ca_certs(&tls_dict, "scoped_upstream_ca_certs")?;
        let scoped_verify_upstream =
            parse_scoped_verify_upstream(&tls_dict, "scoped_verify_upstream")?;
        let ca_cert: Option<String> = extract_opt(&tls_dict, "ca_cert")?;
        let ca_key: Option<String> = extract_opt(&tls_dict, "ca_key")?;

        builder = builder.network(|n| {
            n.tls(|mut t| {
                for domain in &bypass {
                    t = t.bypass(domain);
                }
                if let Some(v) = verify_upstream {
                    t = t.verify_upstream(v);
                }
                if let Some(ports) = intercepted_ports {
                    t = t.intercepted_ports(ports);
                }
                if let Some(b) = block_quic {
                    t = t.block_quic(b);
                }
                for path in &upstream_ca_certs {
                    t = t.upstream_ca_cert(path);
                }
                for (pattern, path) in &scoped_upstream_ca_certs {
                    t = t.upstream_ca_cert_for(pattern, path);
                }
                for (pattern, verify) in &scoped_verify_upstream {
                    t = t.verify_upstream_for(pattern, *verify);
                }
                if let Some(ref cert) = ca_cert {
                    t = t.intercept_ca_cert(cert);
                }
                if let Some(ref key) = ca_key {
                    t = t.intercept_ca_key(key);
                }
                t
            })
        });
    }

    // Ports inside Network object.
    if let Some(ports) = net.get_item("ports")?
        && !ports.is_none()
    {
        builder = apply_ports(builder, &ports, PortBindingSource::SerializedNetwork)?;
    }

    Ok(builder)
}

fn apply_ports<B: ResourceBuilder>(
    mut builder: B,
    ports: &Bound<'_, PyAny>,
    source: PortBindingSource,
) -> PyResult<B> {
    if let Some(ports_dict) = mapping_to_dict(ports)? {
        for (host_obj, guest_obj) in ports_dict.iter() {
            let host_port: u16 = host_obj.extract()?;
            let guest_port: u16 = guest_obj.extract()?;
            builder = builder.port(host_port, guest_port);
        }
        return Ok(builder);
    }

    let iter = ports.try_iter().map_err(|_| {
        pyo3::exceptions::PyTypeError::new_err(
            "ports must be a mapping of host_port to guest_port or a sequence of PortBinding values",
        )
    })?;

    for item in iter {
        let item = item?;
        let port = match source {
            PortBindingSource::PublicConfig => config_dict(&item, "PortBinding")?,
            PortBindingSource::SerializedNetwork => {
                item.cast::<PyDict>().cloned().map_err(|_| {
                    pyo3::exceptions::PyTypeError::new_err(
                        "Network._to_dict() ports must contain dictionaries",
                    )
                })?
            }
        };
        let host_port: u16 = extract_required(&port, "host_port")?;
        let guest_port: u16 = extract_required(&port, "guest_port")?;
        let bind: String = extract_opt(&port, "bind")?.unwrap_or_else(|| "127.0.0.1".to_string());
        let bind = bind.parse::<std::net::IpAddr>().map_err(|_| {
            pyo3::exceptions::PyValueError::new_err(format!("invalid bind address: {bind}"))
        })?;
        let protocol: Option<String> = extract_opt(&port, "protocol")?;
        builder = match protocol.as_deref().unwrap_or("tcp") {
            "tcp" => builder.port_bind(bind, host_port, guest_port),
            "udp" => builder.port_udp_bind(bind, host_port, guest_port),
            other => {
                return Err(pyo3::exceptions::PyValueError::new_err(format!(
                    "invalid port protocol: {other}"
                )));
            }
        };
    }

    Ok(builder)
}

/// Parse modify's public PortBinding values through the same typed config boundary as create.
pub(crate) fn modify_ports(
    value: Option<&Bound<'_, PyAny>>,
) -> PyResult<Vec<microsandbox::sandbox::PublishedPortSpec>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    if let Some(mapping) = mapping_to_dict(value)? {
        return mapping
            .iter()
            .map(|(host, guest)| {
                Ok(microsandbox::sandbox::PublishedPortSpec {
                    host_port: host.extract()?,
                    guest_port: guest.extract()?,
                    ..Default::default()
                })
            })
            .collect();
    }
    value
        .try_iter()?
        .map(|item| {
            let item = item?;
            let dict = config_dict(&item, "PortBinding")?;
            Ok(microsandbox::sandbox::PublishedPortSpec {
                host_port: extract_required(&dict, "host_port")?,
                guest_port: extract_required(&dict, "guest_port")?,
                host_bind: extract_required(&dict, "bind")?,
                protocol: modify_port_protocol(&dict)?,
            })
        })
        .collect()
}

/// Parse published host endpoints to remove.
pub(crate) fn modify_ports_remove(
    value: Option<&Bound<'_, PyAny>>,
) -> PyResult<Vec<microsandbox::sandbox::PublishedPortKey>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    value
        .try_iter()?
        .map(|item| {
            let item = item?;
            let dict = config_dict(&item, "PortEndpoint")?;
            Ok(microsandbox::sandbox::PublishedPortKey {
                host_port: extract_required(&dict, "host_port")?,
                host_bind: extract_required(&dict, "bind")?,
                protocol: modify_port_protocol(&dict)?,
            })
        })
        .collect()
}

fn modify_port_protocol(dict: &Bound<'_, PyDict>) -> PyResult<microsandbox::sandbox::PortProtocol> {
    match extract_required::<String>(dict, "protocol")?.as_str() {
        "tcp" => Ok(microsandbox::sandbox::PortProtocol::Tcp),
        "udp" => Ok(microsandbox::sandbox::PortProtocol::Udp),
        value => Err(pyo3::exceptions::PyValueError::new_err(format!(
            "invalid port protocol: {value}"
        ))),
    }
}

/// Token bucket values from a Python `TokenBucket` dict.
struct TokenBucketOpts {
    size: u64,
    refill_time_ms: u64,
    one_time_burst: u64,
}

/// Rate limiter values from a Python `RateLimiter` dict.
struct RateLimiterOpts {
    bandwidth: Option<TokenBucketOpts>,
    ops: Option<TokenBucketOpts>,
}

fn parse_rate_limiter(net: &Bound<'_, PyDict>, key: &str) -> PyResult<Option<RateLimiterOpts>> {
    let Some(obj) = net.get_item(key)? else {
        return Ok(None);
    };
    if obj.is_none() {
        return Ok(None);
    }
    let limiter: Bound<'_, PyDict> = obj.cast::<PyDict>()?.clone();
    Ok(Some(RateLimiterOpts {
        bandwidth: parse_token_bucket(&limiter, "bandwidth")?,
        ops: parse_token_bucket(&limiter, "ops")?,
    }))
}

fn parse_token_bucket(limiter: &Bound<'_, PyDict>, key: &str) -> PyResult<Option<TokenBucketOpts>> {
    let Some(obj) = limiter.get_item(key)? else {
        return Ok(None);
    };
    if obj.is_none() {
        return Ok(None);
    }
    let bucket: Bound<'_, PyDict> = obj.cast::<PyDict>()?.clone();
    Ok(Some(TokenBucketOpts {
        size: extract_required(&bucket, "size")?,
        refill_time_ms: extract_required(&bucket, "refill_time_ms")?,
        one_time_burst: extract_opt(&bucket, "one_time_burst")?.unwrap_or(0),
    }))
}

/// Apply parsed rate limiter values to the Rust builder. Validation
/// happens in `NetworkBuilder::build`.
fn apply_rate_limiter(
    mut r: microsandbox_network::builder::RateLimiterBuilder,
    opts: &RateLimiterOpts,
) -> microsandbox_network::builder::RateLimiterBuilder {
    if let Some(bandwidth) = &opts.bandwidth {
        r = r.bandwidth(
            bandwidth.size,
            std::time::Duration::from_millis(bandwidth.refill_time_ms),
        );
        if bandwidth.one_time_burst > 0 {
            r = r.bandwidth_burst(bandwidth.one_time_burst);
        }
    }
    if let Some(ops) = &opts.ops {
        r = r.ops(
            ops.size,
            std::time::Duration::from_millis(ops.refill_time_ms),
        );
        if ops.one_time_burst > 0 {
            r = r.ops_burst(ops.one_time_burst);
        }
    }
    r
}

/// Apply the compact `{host_socket: port}` stream shorthand or a sequence of
/// typed `VsockRoute` values for stream/datagram routes.
fn apply_vsock_routes<B: ResourceBuilder>(
    mut builder: B,
    routes: &Bound<'_, PyAny>,
) -> PyResult<B> {
    if let Some(routes_dict) = mapping_to_dict(routes)? {
        for (host_socket, port) in routes_dict.iter() {
            builder = builder.vsock(host_socket.extract::<String>()?, port.extract::<u32>()?);
        }
        return Ok(builder);
    }

    let iter = routes.try_iter().map_err(|_| {
        pyo3::exceptions::PyTypeError::new_err(
            "vsock must be a mapping of host_socket to port or a sequence of VsockRoute values",
        )
    })?;
    for route in iter {
        let route = config_dict(&route?, "VsockRoute")?;
        let host_socket: String = extract_required(&route, "host_socket")?;
        let port: u32 = extract_required(&route, "port")?;
        let socket_type: String =
            extract_opt(&route, "socket_type")?.unwrap_or_else(|| "stream".to_string());
        builder = match socket_type.as_str() {
            "stream" => builder.vsock(host_socket, port),
            "dgram" => builder.vsock_dgram(host_socket, port),
            other => {
                return Err(pyo3::exceptions::PyValueError::new_err(format!(
                    "invalid vsock socket type: {other}"
                )));
            }
        };
    }

    Ok(builder)
}

//--------------------------------------------------------------------------------------------------
// Functions: Secret
//--------------------------------------------------------------------------------------------------

fn apply_secret(
    builder: microsandbox::sandbox::SandboxBuilder,
    secret: &Bound<'_, PyDict>,
) -> PyResult<microsandbox::sandbox::SandboxBuilder> {
    let env_var: String = extract_required(secret, "env_var")?;
    let value: String = extract_required(secret, "value")?;
    let allow: Vec<String> = extract_opt(secret, "allow")?.unwrap_or_default();
    if allow.is_empty() {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "SecretEntry requires at least one allowed host or allowed host pattern",
        ));
    }
    let violation_action = if let Some(violation_obj) = secret.get_item("violation_action")?
        && !violation_obj.is_none()
    {
        Some(parse_serialized_violation_action(&violation_obj)?)
    } else {
        None
    };

    let placeholder: Option<String> = extract_opt(secret, "placeholder")?;
    let require_tls: Option<bool> = extract_opt(secret, "require_tls_identity")?;
    let passthrough: Vec<String> = extract_opt(secret, "passthrough")?.unwrap_or_default();

    let (substitute_headers, substitute_header_fields, substitute_query, substitute_body) =
        if let Some(substitution_obj) = secret.get_item("substitution")? {
            let substitution: Bound<'_, PyDict> = substitution_obj.cast::<PyDict>()?.clone();
            (
                extract_opt::<bool>(&substitution, "headers")?,
                extract_opt::<Vec<String>>(&substitution, "header_fields")?,
                extract_opt::<bool>(&substitution, "query")?,
                extract_opt::<bool>(&substitution, "body")?,
            )
        } else {
            (None, None, None, None)
        };

    Ok(builder.secret(|s| {
        let mut s = s.env(&env_var).value(value.clone());
        for host in &allow {
            s = if host == "*" {
                s.allow_any_host_dangerous(true)
            } else {
                s.allow(host)
            };
        }
        for host in &passthrough {
            s = s.allow_placeholder_for(host);
        }
        if let Some(action) = violation_action {
            s = s.violation_action(action);
        }
        if let Some(ref ph) = placeholder {
            s = s.placeholder(ph);
        }
        if let Some(req) = require_tls {
            s = s.require_tls_identity(req);
        }
        if let Some(v) = substitute_header_fields {
            s = s.substitute_in_header_fields(v);
        }
        // Apply the explicit enabled/disabled switch after the header list:
        // `substitute_in_header_fields` enables header substitution, so a
        // caller that sets `headers=false` must win regardless of ordering.
        if let Some(v) = substitute_headers {
            s = s.substitute_in_headers(v);
        }
        if let Some(v) = substitute_query {
            s = s.substitute_in_query(v);
        }
        if let Some(v) = substitute_body {
            s = s.substitute_in_body(v);
        }
        s
    }))
}

//--------------------------------------------------------------------------------------------------
// Functions: Extraction Helpers
//--------------------------------------------------------------------------------------------------

/// Reject kwargs that no consumer of `Sandbox.create` recognizes, so a
/// typo (or a removed kwarg like `snapshot=`) fails loudly instead of
/// being silently ignored.
fn reject_unknown_kwargs(kwargs: &Bound<'_, PyDict>) -> PyResult<()> {
    let mut unknown: Vec<String> = Vec::new();
    for key in kwargs.keys() {
        let key: String = key.extract()?;
        if !KNOWN_CREATE_KWARGS.contains(&key.as_str()) {
            unknown.push(key);
        }
    }
    if unknown.is_empty() {
        return Ok(());
    }
    let listed = unknown
        .iter()
        .map(|k| {
            if k == "snapshot" || k == "from_snapshot" {
                format!("'{k}' (use Sandbox.restore() for snapshots)")
            } else {
                format!("'{k}'")
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    let plural = if unknown.len() == 1 { "" } else { "s" };
    Err(pyo3::exceptions::PyTypeError::new_err(format!(
        "unexpected keyword argument{plural} {listed}"
    )))
}

/// Return whether `obj` has exactly the named public SDK type.
pub(crate) fn is_exact_sdk_type(obj: &Bound<'_, PyAny>, type_name: &str) -> PyResult<bool> {
    let class = PyModule::import(obj.py(), crate::provider::public_module("types").as_str())?
        .getattr(type_name)?;
    Ok(obj.get_type().as_any().is(&class))
}

/// Copy a documented Python Mapping into a concrete dictionary.
fn mapping_to_dict<'py>(obj: &Bound<'py, PyAny>) -> PyResult<Option<Bound<'py, PyDict>>> {
    let mapping_class = PyModule::import(obj.py(), "collections.abc")?.getattr("Mapping")?;
    if !obj.is_instance(&mapping_class)? {
        return Ok(None);
    }
    let dict_class = PyModule::import(obj.py(), "builtins")?.getattr("dict")?;
    let converted = dict_class.call1((obj,))?;
    Ok(Some(converted.cast::<PyDict>()?.clone()))
}

/// Copy a required documented Mapping into a concrete dictionary.
fn require_mapping_dict<'py>(
    obj: &Bound<'py, PyAny>,
    argument: &str,
) -> PyResult<Bound<'py, PyDict>> {
    mapping_to_dict(obj)?.ok_or_else(|| {
        pyo3::exceptions::PyTypeError::new_err(format!("{argument} must be a Mapping"))
    })
}

/// Parse the optional nested `credentials` object of an outbound proxy mapping.
///
/// HTTP CONNECT and SOCKS5 share this durable shape. The backend validates the
/// username for the selected protocol and rejects store-backed password sources.
fn parse_proxy_credentials(proxy: &Bound<'_, PyDict>) -> PyResult<Option<(String, SecretSource)>> {
    let Some(credentials) = proxy
        .get_item("credentials")?
        .filter(|value| !value.is_none())
    else {
        return Ok(None);
    };

    let credentials = require_mapping_dict(&credentials, "proxy credentials")?;
    let username = extract_required::<String>(&credentials, "username")?;
    let password = credentials.get_item("password")?.ok_or_else(|| {
        pyo3::exceptions::PyValueError::new_err("proxy credentials requires password")
    })?;

    let source = require_mapping_dict(&password, "proxy password source")?;
    let kind = extract_required::<String>(&source, "kind")?;
    let password = match kind.as_str() {
        "env" => SecretSource::env(extract_required::<String>(&source, "var")?),
        "store" => SecretSource::store(extract_required::<String>(&source, "reference")?),
        _ => {
            return Err(pyo3::exceptions::PyValueError::new_err(format!(
                "unsupported proxy password source {kind:?}; expected env or store"
            )));
        }
    };

    Ok(Some((username, password)))
}

/// Serialize one concrete public SDK configuration object.
///
/// Requiring the declared class before calling `_to_dict` is the boundary
/// that keeps raw dictionaries, duck-typed objects, and unrelated enum
/// classes from bypassing the Python SDK's validation.
fn config_dict<'py>(obj: &Bound<'py, PyAny>, type_name: &str) -> PyResult<Bound<'py, PyDict>> {
    if !is_exact_sdk_type(obj, type_name)? {
        return Err(pyo3::exceptions::PyTypeError::new_err(format!(
            "expected {type_name}, got {}",
            obj.get_type().name()?
        )));
    }
    let result = obj.call_method0("_to_dict")?;
    result.cast::<PyDict>().cloned().map_err(|_| {
        pyo3::exceptions::PyTypeError::new_err(format!("{type_name}._to_dict() must return a dict"))
    })
}

/// Parse the `registry_auth` kwarg into a `RegistryAuth`.
fn parse_registry_auth(kwargs: &Bound<'_, PyDict>) -> PyResult<Option<RegistryAuth>> {
    let Some(auth) = kwargs
        .get_item("registry_auth")?
        .filter(|value| !value.is_none())
    else {
        return Ok(None);
    };
    let auth_dict = config_dict(&auth, "RegistryAuth")?;
    let auth_dict = &auth_dict;
    let username: String = auth_dict
        .get_item("username")?
        .ok_or_else(|| pyo3::exceptions::PyValueError::new_err("registry_auth.username required"))?
        .extract()?;
    let password: String = auth_dict
        .get_item("password")?
        .ok_or_else(|| pyo3::exceptions::PyValueError::new_err("registry_auth.password required"))?
        .extract()?;
    Ok(Some(RegistryAuth::Basic { username, password }))
}

/// Parse the `registry_ca_certs` kwarg into PEM blobs. Every entry is either
/// the PEM data itself (`bytes` / `bytearray`) or the path of a PEM file
/// (`str` / `os.PathLike`), which is read eagerly so a bad path fails at
/// `create()` time rather than mid-pull.
fn parse_registry_ca_certs(kwargs: &Bound<'_, PyDict>) -> PyResult<Vec<Vec<u8>>> {
    let Some(obj) = kwargs.get_item("registry_ca_certs")? else {
        return Ok(Vec::new());
    };
    if obj.is_none() {
        return Ok(Vec::new());
    }

    let entries: &Bound<'_, PyList> = obj.cast()?;
    let mut certs = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        // Check for bytes first: `os.fspath` also accepts bytes paths, so
        // probing for a path up front would read inline PEM data as a filename.
        if let Ok(data) = entry.cast::<PyBytes>() {
            certs.push(data.as_bytes().to_vec());
        } else if let Ok(data) = entry.cast::<PyByteArray>() {
            certs.push(data.to_vec());
        } else if let Ok(path) = entry.extract::<PathBuf>() {
            let data = std::fs::read(&path).map_err(|e| {
                pyo3::exceptions::PyOSError::new_err(format!(
                    "failed to read registry_ca_certs entry `{}`: {e}",
                    path.display()
                ))
            })?;
            certs.push(data);
        } else {
            return Err(pyo3::exceptions::PyTypeError::new_err(format!(
                "registry_ca_certs[{index}] must be PEM bytes or a path to a PEM file"
            )));
        }
    }
    Ok(certs)
}

fn parse_scoped_upstream_ca_certs(
    dict: &Bound<'_, PyDict>,
    key: &str,
) -> PyResult<Vec<(String, String)>> {
    let Some(obj) = dict.get_item(key)? else {
        return Ok(Vec::new());
    };
    if obj.is_none() {
        return Ok(Vec::new());
    }

    let entries: &Bound<'_, PyList> = obj.cast()?;
    let mut scoped = Vec::with_capacity(entries.len());
    for entry in entries.iter() {
        let entry_dict: Bound<'_, PyDict> = entry.cast::<PyDict>()?.clone();
        scoped.push((
            extract_required(&entry_dict, "pattern")?,
            extract_required(&entry_dict, "path")?,
        ));
    }
    Ok(scoped)
}

fn parse_scoped_verify_upstream(
    dict: &Bound<'_, PyDict>,
    key: &str,
) -> PyResult<Vec<(String, bool)>> {
    let Some(obj) = dict.get_item(key)? else {
        return Ok(Vec::new());
    };
    if obj.is_none() {
        return Ok(Vec::new());
    }

    let entries: &Bound<'_, PyList> = obj.cast()?;
    let mut scoped = Vec::with_capacity(entries.len());
    for entry in entries.iter() {
        let entry_dict: Bound<'_, PyDict> = entry.cast::<PyDict>()?.clone();
        scoped.push((
            extract_required(&entry_dict, "pattern")?,
            extract_required(&entry_dict, "verify")?,
        ));
    }
    Ok(scoped)
}

fn parse_network_destination(
    kind: Option<&str>,
    raw: Option<&str>,
) -> PyResult<microsandbox_network::policy::Destination> {
    match kind {
        Some("any") => Ok(microsandbox_network::policy::Destination::Any),
        Some("ip") => parse_ip_destination(required_destination(kind, raw)?),
        Some("cidr") => parse_cidr_destination(required_destination(kind, raw)?),
        Some("domain") => parse_domain_destination(required_destination(kind, raw)?),
        Some("domain_suffix") | Some("domain-suffix") => {
            parse_domain_suffix_destination(required_destination(kind, raw)?)
        }
        Some("group") => parse_group_destination(required_destination(kind, raw)?),
        Some(other) => Err(pyo3::exceptions::PyValueError::new_err(format!(
            "unknown destination kind: {other}"
        ))),
        None => parse_shorthand_destination(raw),
    }
}

fn parse_shorthand_destination(
    raw: Option<&str>,
) -> PyResult<microsandbox_network::policy::Destination> {
    let Some(raw) = raw else {
        return Ok(microsandbox_network::policy::Destination::Any);
    };

    if raw == "*" {
        return Ok(microsandbox_network::policy::Destination::Any);
    }
    if let Some(rest) = raw.strip_prefix("domain=") {
        return parse_domain_destination(rest);
    }
    if let Some(rest) = raw.strip_prefix("suffix=") {
        return parse_domain_suffix_destination(rest);
    }
    if let Some(destination) = maybe_group_destination(raw) {
        return Ok(destination);
    }
    if raw.starts_with('.') {
        return parse_domain_suffix_destination(raw);
    }
    if raw.contains('/') {
        return parse_cidr_destination(raw);
    }
    if raw.parse::<std::net::IpAddr>().is_ok() {
        return parse_ip_destination(raw);
    }
    parse_domain_destination(raw)
}

fn required_destination<'a>(kind: Option<&str>, raw: Option<&'a str>) -> PyResult<&'a str> {
    raw.ok_or_else(|| {
        pyo3::exceptions::PyValueError::new_err(format!(
            "destination is required for destination kind `{}`",
            kind.unwrap_or("unknown")
        ))
    })
}

fn parse_ip_destination(raw: &str) -> PyResult<microsandbox_network::policy::Destination> {
    let ip: std::net::IpAddr = raw.parse().map_err(|e| {
        pyo3::exceptions::PyValueError::new_err(format!("invalid IP address {raw:?}: {e}"))
    })?;
    let prefix = if ip.is_ipv4() { 32 } else { 128 };
    let cidr = ipnetwork::IpNetwork::new(ip, prefix).map_err(|e| {
        pyo3::exceptions::PyValueError::new_err(format!("invalid IP address {raw:?}: {e}"))
    })?;
    Ok(microsandbox_network::policy::Destination::Cidr(cidr))
}

fn parse_cidr_destination(raw: &str) -> PyResult<microsandbox_network::policy::Destination> {
    let cidr: ipnetwork::IpNetwork = raw.parse().map_err(|e| {
        pyo3::exceptions::PyValueError::new_err(format!("invalid CIDR {raw:?}: {e}"))
    })?;
    Ok(microsandbox_network::policy::Destination::Cidr(cidr))
}

fn parse_domain_destination(raw: &str) -> PyResult<microsandbox_network::policy::Destination> {
    let name = raw.parse().map_err(|e| {
        pyo3::exceptions::PyValueError::new_err(format!("invalid domain {raw:?}: {e}"))
    })?;
    Ok(microsandbox_network::policy::Destination::Domain(name))
}

fn parse_domain_suffix_destination(
    raw: &str,
) -> PyResult<microsandbox_network::policy::Destination> {
    let name = raw.parse().map_err(|e| {
        pyo3::exceptions::PyValueError::new_err(format!("invalid domain suffix {raw:?}: {e}"))
    })?;
    Ok(microsandbox_network::policy::Destination::DomainSuffix(
        name,
    ))
}

fn parse_group_destination(raw: &str) -> PyResult<microsandbox_network::policy::Destination> {
    maybe_group_destination(raw).ok_or_else(|| {
        pyo3::exceptions::PyValueError::new_err(format!("unknown destination group: {raw}"))
    })
}

fn maybe_group_destination(raw: &str) -> Option<microsandbox_network::policy::Destination> {
    use microsandbox_network::policy::{Destination, DestinationGroup};

    let group = match raw {
        "public" => DestinationGroup::Public,
        "loopback" => DestinationGroup::Loopback,
        "private" => DestinationGroup::Private,
        "link-local" | "link_local" => DestinationGroup::LinkLocal,
        "metadata" => DestinationGroup::Metadata,
        "multicast" => DestinationGroup::Multicast,
        "host" => DestinationGroup::Host,
        _ => return None,
    };
    Some(Destination::Group(group))
}

fn parse_violation_action(
    s: &str,
) -> PyResult<microsandbox_network::secrets::config::SecretViolationAction> {
    use microsandbox_network::secrets::config::SecretViolationAction;
    match s {
        "block" => Ok(SecretViolationAction::Block),
        "block-and-log" => Ok(SecretViolationAction::BlockAndLog),
        "block-and-terminate" => Ok(SecretViolationAction::BlockAndTerminate),
        _ => Err(pyo3::exceptions::PyValueError::new_err(format!(
            "unknown violation action: {s}"
        ))),
    }
}

pub(crate) fn parse_violation_action_obj(
    obj: &Bound<'_, PyAny>,
) -> PyResult<microsandbox_network::secrets::config::SecretViolationAction> {
    let s = extract_str_enum(obj, "ViolationAction")?;
    parse_violation_action(&s)
}

/// Parse a violation policy after a concrete SDK config has serialized it.
fn parse_serialized_violation_action(
    obj: &Bound<'_, PyAny>,
) -> PyResult<microsandbox_network::secrets::config::SecretViolationAction> {
    let s: String = obj.extract()?;
    parse_violation_action(&s)
}

/// Integer memory inputs remain MiB. Size values must be exactly representable;
/// reject fractional MiB and overflow instead of silently rounding or truncating.
pub(crate) fn memory_mib(value: &Bound<'_, PyAny>) -> PyResult<u32> {
    if value.is_instance_of::<pyo3::types::PyInt>() {
        return value.extract();
    }
    let size = value
        .py()
        .import(crate::provider::public_module("types"))?
        .getattr("Size")?;
    if value.is_instance(&size)? {
        let bytes = value.getattr("bytes")?;
        if bytes.is_instance_of::<pyo3::types::PyBool>() {
            return Err(pyo3::exceptions::PyTypeError::new_err(
                "Size.bytes must be an integer",
            ));
        }
        let bytes: u64 = bytes.extract()?;
        const MIB: u64 = 1024 * 1024;
        if !bytes.is_multiple_of(MIB) {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "memory Size must be a whole number of MiB",
            ));
        }
        u32::try_from(bytes / MIB).map_err(|_| {
            pyo3::exceptions::PyOverflowError::new_err(
                "memory Size exceeds the supported MiB range",
            )
        })
    } else {
        value.extract()
    }
}

fn extract_memory_mib(kwargs: &Bound<'_, PyDict>, key: &str) -> PyResult<Option<u32>> {
    kwargs
        .get_item(key)?
        .filter(|value| !value.is_none())
        .as_ref()
        .map(memory_mib)
        .transpose()
}

fn extract_opt<'py, T: for<'a> FromPyObject<'a, 'py, Error = PyErr>>(
    dict: &Bound<'py, PyDict>,
    key: &str,
) -> PyResult<Option<T>> {
    match dict.get_item(key)? {
        Some(val) if !val.is_none() => Ok(Some(val.extract()?)),
        _ => Ok(None),
    }
}

fn extract_required<'py, T: for<'a> FromPyObject<'a, 'py, Error = PyErr>>(
    dict: &Bound<'py, PyDict>,
    key: &str,
) -> PyResult<T> {
    dict.get_item(key)?
        .ok_or_else(|| pyo3::exceptions::PyValueError::new_err(format!("{key} is required")))?
        .extract()
}

//--------------------------------------------------------------------------------------------------
// Macros
//--------------------------------------------------------------------------------------------------

macro_rules! resource_builder {
    ($builder:ty) => {
        impl VolumeBuilder for $builder {
            fn volume(
                self,
                guest: impl Into<String>,
                configure: impl FnOnce(
                    microsandbox::sandbox::MountBuilder,
                ) -> microsandbox::sandbox::MountBuilder,
            ) -> Self {
                self.volume(guest, configure)
            }
        }
        impl ResourceBuilder for $builder {
            fn port(self, host: u16, guest: u16) -> Self {
                self.port(host, guest)
            }
            fn port_bind(self, bind: std::net::IpAddr, host: u16, guest: u16) -> Self {
                self.port_bind(bind, host, guest)
            }
            fn port_udp_bind(self, bind: std::net::IpAddr, host: u16, guest: u16) -> Self {
                self.port_udp_bind(bind, host, guest)
            }
            fn vsock(self, path: impl AsRef<std::path::Path>, port: u32) -> Self {
                self.vsock(path, port)
            }
            fn vsock_dgram(self, path: impl AsRef<std::path::Path>, port: u32) -> Self {
                self.vsock_dgram(path, port)
            }
        }
    };
}
resource_builder!(SandboxBuilder);
resource_builder!(microsandbox::sandbox::RestoreBuilder);
resource_builder!(microsandbox::sandbox::ForkBuilder);
resource_builder!(microsandbox::sandbox::ForkManyBuilder);

fn recording_selectors(
    kwargs: &Bound<'_, PyDict>,
) -> PyResult<Option<Vec<EventRecordingSelector>>> {
    let categories = extract_opt::<Vec<String>>(kwargs, "record_events")?;
    let filters = extract_opt::<Vec<Bound<'_, PyAny>>>(kwargs, "record_event_filters")?;
    match (categories, filters) {
        (Some(_), Some(_)) => Err(pyo3::exceptions::PyValueError::new_err(
            "record_events and record_event_filters are mutually exclusive",
        )),
        (Some(categories), None) => parse_event_categories(categories).map(|categories| {
            Some(
                categories
                    .into_iter()
                    .map(EventRecordingSelector::Category)
                    .collect(),
            )
        }),
        (None, Some(filters)) => {
            let json = kwargs.py().import("json")?;
            let selectors = filters
                .into_iter()
                .map(|filter| {
                    let payload: String = json.call_method1("dumps", (filter,))?.extract()?;
                    serde_json::from_str(&payload).map_err(|error| {
                        pyo3::exceptions::PyValueError::new_err(format!(
                            "invalid recording filter: {error}"
                        ))
                    })
                })
                .collect::<PyResult<_>>()?;
            Ok(Some(selectors))
        }
        (None, None) => Ok(None),
    }
}

pub(crate) fn parse_event_categories(
    categories: Vec<String>,
) -> PyResult<Vec<microsandbox::logs::EventCategory>> {
    categories
        .iter()
        .map(|category| category.parse().map_err(crate::error::to_py_err))
        .collect()
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
pub(crate) mod tests {
    use std::ffi::CString;

    use super::*;

    // Python imports can release the GIL while another test replaces sys.modules.
    pub(crate) static PYTHON_TYPES_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Load `microsandbox.types` without importing the native extension.
    fn volumes(py: Python<'_>) -> PyResult<Bound<'_, PyDict>> {
        mount_configs(
            py,
            "{'/data': MountConfig(kind=MountKind.DISK, disk='./seed.img')}",
        )
    }

    /// Evaluate `mounts`, a Python mapping of guest paths to mount configs, with
    /// `microsandbox.types` loaded without importing the native extension.
    fn mount_configs<'py>(py: Python<'py>, mounts: &str) -> PyResult<Bound<'py, PyDict>> {
        let package = concat!(env!("CARGO_MANIFEST_DIR"), "/microsandbox");
        let code = format!(
            "import sys, types\n\
             package = types.ModuleType('microsandbox')\n\
             package.__path__ = [{package:?}]\n\
             sys.modules['microsandbox'] = package\n\
             from microsandbox.types import MountConfig, MountKind\n\
             volumes = {mounts}\n"
        );
        let globals = PyDict::new(py);
        py.run(&CString::new(code)?, Some(&globals), None)?;
        Ok(globals.get_item("volumes")?.unwrap().cast_into()?)
    }

    /// Parse `mounts`, written as for [`mount_configs`], as the `mounts=` kwarg of `modify()`.
    fn modify_mounts(mounts: &str, local: bool) -> PyResult<Vec<VolumeMount>> {
        let _guard = PYTHON_TYPES_LOCK.lock().unwrap();
        Python::initialize();
        Python::attach(|py| {
            let mounts = mount_configs(py, mounts)?;
            parse_mount_patches(Some(mounts.as_any()), local)
        })
    }

    #[test]
    fn memory_size_conversion_is_exact_and_checked() {
        let _guard = PYTHON_TYPES_LOCK.lock().unwrap();
        Python::initialize();
        Python::attach(|py| {
            let _ = volumes(py).unwrap();
            let size = py
                .import("microsandbox.types")
                .unwrap()
                .getattr("Size")
                .unwrap();
            let gib = size.call_method1("gib", (1,)).unwrap();
            assert_eq!(memory_mib(&gib).unwrap(), 1024);
            for invalid in [
                -1_i64,
                1,
                1024 * 1024 + 1,
                (u32::MAX as i64 + 1) * 1024 * 1024,
            ] {
                assert!(memory_mib(&size.call1((invalid,)).unwrap()).is_err());
            }
            let kwargs = PyDict::new(py);
            kwargs.set_item("memory", 512).unwrap();
            assert_eq!(extract_memory_mib(&kwargs, "memory").unwrap(), Some(512));
            assert_eq!(extract_memory_mib(&kwargs, "max_memory").unwrap(), None);
        });
    }

    fn disk_of(py: Python<'_>, prepared: &[(String, Py<PyDict>)]) -> String {
        prepared[0]
            .1
            .bind(py)
            .get_item("disk")
            .unwrap()
            .unwrap()
            .extract()
            .unwrap()
    }

    #[test]
    fn fork_volumes_are_copied_and_anchored_for_a_local_backend() {
        let _guard = PYTHON_TYPES_LOCK.lock().unwrap();
        Python::initialize();
        Python::attach(|py| {
            let mapping = volumes(py).unwrap();
            let local = prepare_fork_volumes(Some(mapping.as_any()), true).unwrap();
            let remote = prepare_fork_volumes(Some(mapping.as_any()), false).unwrap();
            mapping.del_item("/data").unwrap();

            let anchored = std::path::absolute("./seed.img").unwrap();
            assert_eq!(local[0].0, "/data");
            assert_eq!(disk_of(py, &local), anchored.to_string_lossy());
            assert_eq!(disk_of(py, &remote), "./seed.img");
        });
    }

    #[test]
    fn mount_configs_parse_into_modify_mounts() {
        let mounts = modify_mounts(
            "{\n\
             '/scratch': MountConfig(kind=MountKind.TMPFS, size_mib=64, noexec=True),\n\
             '/code': MountConfig(kind=MountKind.BIND, bind='/srv/code', readonly=True,\n\
             override_uid=1000, override_gid=1000),\n\
             '/data': MountConfig(kind=MountKind.NAMED, named='shared'),\n\
             '/disk': MountConfig(kind=MountKind.DISK, disk='/srv/data.qcow2', fstype='ext4'),\n\
             }",
            true,
        )
        .unwrap();

        let json = serde_json::to_value(&mounts).unwrap();
        let guests: Vec<_> = json
            .as_array()
            .unwrap()
            .iter()
            .map(|m| &m["guest"])
            .collect();

        assert_eq!(guests, ["/code", "/data", "/disk", "/scratch"]);
        assert_eq!(json[0]["type"], "Bind");
        assert_eq!(json[0]["host"], "/srv/code");
        assert_eq!(json[0]["options"]["readonly"], true);
        assert_eq!(json[0]["options"]["override_uid"], 1000);
        assert_eq!(json[1]["type"], "Named");
        assert_eq!(json[1]["name"], "shared");
        assert_eq!(json[2]["type"], "DiskImage");
        assert_eq!(json[2]["format"], "Qcow2");
        assert_eq!(json[2]["fstype"], "ext4");
        assert_eq!(json[3]["type"], "Tmpfs");
        assert_eq!(json[3]["size_mib"], 64);
        assert_eq!(json[3]["options"]["noexec"], true);
    }

    #[test]
    fn local_modify_mounts_anchor_relative_host_paths_when_parsed() {
        let hosts = |local| -> Vec<PathBuf> {
            let mounts = modify_mounts(
                "{'/code': MountConfig(kind=MountKind.BIND, bind='code'),\n\
                 '/disk': MountConfig(kind=MountKind.DISK, disk='data.raw')}",
                local,
            )
            .unwrap();

            mounts
                .into_iter()
                .map(|mount| match mount {
                    VolumeMount::Bind { host, .. } | VolumeMount::DiskImage { host, .. } => host,
                    _ => panic!("expected a bind or disk mount"),
                })
                .collect()
        };
        let cwd = std::env::current_dir().unwrap();

        // The modification runs later on a background task; the paths must not depend
        // on the working directory at that point.
        assert_eq!(hosts(true), [cwd.join("code"), cwd.join("data.raw")]);
        // Remote backends resolve host paths on their own side.
        assert_eq!(
            hosts(false),
            [PathBuf::from("code"), PathBuf::from("data.raw")]
        );
    }

    #[test]
    fn modify_mounts_refuse_named_volume_settings() {
        for setting in ["size_mib=64", "quota_mib=64"] {
            let mounts =
                format!("{{'/data': MountConfig(kind=MountKind.NAMED, named='data', {setting})}}");

            let error = modify_mounts(&mounts, true).unwrap_err();

            assert!(
                error
                    .to_string()
                    .contains("modify does not create or configure named volumes"),
                "{setting}: {error}"
            );
        }
    }

    #[test]
    fn modify_mounts_refuse_options_omitted_by_the_selected_mount_kind() {
        for (mount, field) in [
            ("kind=MountKind.TMPFS, quota_mib=64", "quota_mib"),
            ("kind=MountKind.BIND, bind='/host', size_mib=64", "size_mib"),
            (
                "kind=MountKind.DISK, disk='image.raw', bind='/host'",
                "bind",
            ),
        ] {
            let mounts = format!("{{'/data': MountConfig({mount})}}");

            let error = modify_mounts(&mounts, true).unwrap_err();

            assert!(
                error
                    .to_string()
                    .contains(&format!("mount \"/data\": {field} is not valid")),
                "{mount}: {error}"
            );
        }
    }

    #[test]
    fn plain_dicts_are_not_accepted_as_modify_mounts() {
        assert!(modify_mounts("{'/scratch': {}}", true).is_err());
    }

    #[test]
    fn policy_ports_preserve_ranges_and_reject_invalid_filters() {
        Python::initialize();
        Python::attach(|py| {
            for (value, start, end) in [
                ("443", 443, 443),
                ("8000-9000", 8000, 9000),
                ("0-65535", 0, 65535),
            ] {
                let network = PyDict::new(py);
                let policy = PyDict::new(py);
                let rule = PyDict::new(py);
                rule.set_item("action", "allow").unwrap();
                rule.set_item("port", value).unwrap();
                policy.set_item("rules", vec![rule]).unwrap();
                network.set_item("custom_policy", policy).unwrap();
                let parsed = parse_network_policy(&network).unwrap().unwrap();
                assert_eq!(parsed.rules[0].ports[0].start, start);
                assert_eq!(parsed.rules[0].ports[0].end, end);
            }
            for value in ["", "typo", "65536", "-1", "1.5", "9000-8000", "1-2-3"] {
                assert!(parse_policy_port(value).is_err(), "{value}");
            }
        });
    }

    #[test]
    fn creation_rejects_invalid_time_limits_before_startup() {
        Python::initialize();
        Python::attach(|py| {
            for name in ["replace_with_timeout", "max_duration", "idle_timeout"] {
                for value in [f64::NAN, f64::INFINITY, -1.0, f64::MAX] {
                    let kwargs = PyDict::new(py);
                    kwargs.set_item("image", "alpine").unwrap();
                    kwargs.set_item(name, value).unwrap();
                    assert!(
                        sandbox_builder_from_args("invalid-duration".into(), Some(&kwargs))
                            .is_err()
                    );
                }
            }
        });
    }

    #[test]
    fn creation_and_restore_lifetime_validation_requires_whole_seconds() {
        Python::initialize();
        Python::attach(|py| {
            let kwargs = PyDict::new(py);
            for name in ["max_duration", "idle_timeout"] {
                for (value, expected) in [(0.0, 0), (2.0, 2)] {
                    kwargs.set_item(name, value).unwrap();
                    assert_eq!(
                        lifetime_duration(&kwargs, name).unwrap(),
                        Some(Duration::from_secs(expected))
                    );
                }
                for value in [
                    0.5,
                    1.1,
                    f64::MIN_POSITIVE,
                    f64::NAN,
                    f64::INFINITY,
                    f64::NEG_INFINITY,
                    -1.0,
                    u64::MAX as f64,
                ] {
                    kwargs.set_item(name, value).unwrap();
                    assert!(lifetime_duration(&kwargs, name).is_err());
                }
            }
        });
    }

    /// Build the proxy argument from the Python SDK type, as `Sandbox.create` receives it.
    ///
    /// The native parser accepts only the exact `microsandbox.types.OutboundProxy`
    /// class, so the module is loaded from the source tree under a package stub.
    fn proxy_from_python<'py>(py: Python<'py>, expression: &str) -> PyResult<Bound<'py, PyAny>> {
        let package = concat!(env!("CARGO_MANIFEST_DIR"), "/microsandbox");
        let code = format!(
            "import sys, types\n\
             package = types.ModuleType('microsandbox')\n\
             package.__path__ = [{package:?}]\n\
             sys.modules['microsandbox'] = package\n\
             from microsandbox.types import OutboundProxy, SecretSource\n\
             proxy = {expression}\n"
        );
        let globals = PyDict::new(py);
        py.run(&CString::new(code)?, Some(&globals), None)?;
        Ok(globals.get_item("proxy")?.unwrap())
    }

    fn proxy_kwargs<'py>(py: Python<'py>, expression: &str) -> PyResult<Bound<'py, PyDict>> {
        let proxy = proxy_from_python(py, expression)?;
        let kwargs = PyDict::new(py);
        kwargs.set_item("image", "alpine")?;
        kwargs.set_item("proxy", proxy)?;
        Ok(kwargs)
    }

    fn build_created_config(builder: SandboxBuilder) -> microsandbox::SandboxConfig {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(builder.build()).unwrap()
    }

    fn build_created_error(builder: SandboxBuilder) -> microsandbox::MicrosandboxError {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        match runtime.block_on(builder.build()) {
            Ok(_) => panic!("expected the sandbox configuration to be rejected"),
            Err(error) => error,
        }
    }

    #[test]
    fn grouped_secret_defaults_preserve_existing_passthrough_hosts() {
        use microsandbox::{HostPattern, SecretViolationAction};

        let _guard = PYTHON_TYPES_LOCK.lock().unwrap();
        Python::initialize();
        let builder = Python::attach(|py| {
            let _ = volumes(py)?;
            let globals = PyDict::new(py);
            py.run(
                c"from microsandbox.types import Network, SecretDefaults, ViolationAction\n\
                  kwargs = dict(\n\
                      image='alpine',\n\
                      network=Network(allow_secret_placeholders_for=['legacy.example'],\n\
                          secret_violation_action=ViolationAction.BLOCK),\n\
                      secret_violation_action=ViolationAction.BLOCK_AND_LOG,\n\
                      secret_defaults=SecretDefaults(allow_placeholders_for=['api.anthropic.com'],\n\
                          violation_action=ViolationAction.BLOCK_AND_TERMINATE))",
                Some(&globals),
                None,
            )?;
            let kwargs = globals.get_item("kwargs")?.unwrap().cast_into::<PyDict>()?;
            sandbox_builder_from_args("secret-defaults".into(), Some(&kwargs))
        })
        .unwrap();

        let config = build_created_config(builder);
        let policy = config.spec.network.secrets.unwrap();
        assert_eq!(
            policy.violation_action,
            SecretViolationAction::BlockAndTerminate
        );
        assert_eq!(
            policy.passthrough_hosts,
            Some(vec![
                HostPattern::Exact("legacy.example".into()),
                HostPattern::Exact("api.anthropic.com".into()),
            ])
        );
    }

    #[test]
    fn http_connect_proxy_credentials_reach_the_builder() {
        let _guard = PYTHON_TYPES_LOCK.lock().unwrap();
        Python::initialize();

        // `Sandbox.create` raises before returning an awaitable outside an event
        // loop, so assert the applied value on the builder the parser returns.
        let builder = Python::attach(|py| {
            let kwargs = proxy_kwargs(
                py,
                "OutboundProxy.http_connect('127.0.0.1:3128').credentials(
                    'sandbox', SecretSource.env('HTTP_CONNECT_PASSWORD'),)",
            )
            .unwrap();
            sandbox_builder_from_args("proxy-parse-probe".into(), Some(&kwargs))
        })
        .unwrap();

        let config = build_created_config(builder);
        let proxy = serde_json::to_value(config.spec.network.outbound_proxy).unwrap();

        assert_eq!(
            proxy,
            serde_json::json!({
                "protocol": "http_connect",
                "address": "127.0.0.1:3128",
                "credentials": {
                    "username": "sandbox",
                    "password": {"kind": "env", "var": "HTTP_CONNECT_PASSWORD"},
                },
            })
        );
    }

    #[test]
    fn socks5_proxy_credentials_reach_the_builder() {
        let _guard = PYTHON_TYPES_LOCK.lock().unwrap();
        Python::initialize();

        let builder = Python::attach(|py| {
            let kwargs = proxy_kwargs(
                py,
                "OutboundProxy.socks5('127.0.0.1:1080').credentials(
                    'sandbox', SecretSource.env('SOCKS5_PASSWORD'),)",
            )
            .unwrap();
            sandbox_builder_from_args("proxy-parse-probe".into(), Some(&kwargs))
        })
        .unwrap();

        let config = build_created_config(builder);
        let proxy = serde_json::to_value(config.spec.network.outbound_proxy).unwrap();

        assert_eq!(
            proxy,
            serde_json::json!({
                "protocol": "socks5",
                "address": "127.0.0.1:1080",
                "credentials": {
                    "username": "sandbox",
                    "password": {"kind": "env", "var": "SOCKS5_PASSWORD"},
                },
            })
        );
    }

    #[test]
    fn http_connect_proxy_credentials_are_validated_after_parsing() {
        let _guard = PYTHON_TYPES_LOCK.lock().unwrap();
        Python::initialize();

        // The Python class stores the username as given; the native parser must
        // apply it so the backend rejects the `:` it does not accept.
        let builder = Python::attach(|py| {
            let kwargs = proxy_kwargs(
                py,
                "OutboundProxy.http_connect('127.0.0.1:3128').credentials(
                    'user:name', SecretSource.env('HTTP_CONNECT_PASSWORD'),)",
            )
            .unwrap();
            sandbox_builder_from_args("proxy-parse-probe".into(), Some(&kwargs))
        })
        .unwrap();

        let error = build_created_error(builder);

        assert!(
            error
                .to_string()
                .contains("invalid HTTP CONNECT credentials"),
            "{error}"
        );
    }
}
