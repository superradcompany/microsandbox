use std::net::IpAddr;
use std::time::Duration;

use napi::bindgen_prelude::*;
use napi_derive::napi;

use microsandbox::sandbox::LogLevel as RustLogLevel;
use microsandbox::sandbox::{
    CpuPlacement as RustCpuPlacement, DeploymentProfile as RustDeploymentProfile,
    OutboundProxy as RustOutboundProxy, PullPolicy as RustPullPolicy, Sandbox as RustSandbox,
    SandboxBuilder as RustSandboxBuilder, SecurityProfile as RustSecurityProfile,
    TransparentHugePagePolicy as RustThpPolicy,
};
use microsandbox::size::Mebibytes;

use crate::dns_builder::JsDnsBuilder;
use crate::error::to_napi_error;
use crate::exec_options_builder::parse_rlimit_resource;
use crate::image_builder::JsImageBuilder;
use crate::init_options_builder::JsInitOptionsBuilder;
use crate::mount_builder::JsMountBuilder;
use crate::network_builder::JsNetworkBuilder;
use crate::outbound_proxy_builder::{
    JsOutboundProxyBuilder, JsSocks4ProxyBuilder, JsSocks5ProxyBuilder, take_selected_proxy,
};
use crate::patch_builder::JsPatchBuilder;
use crate::pull_progress::JsPullProgressStream;
use crate::registry_builder::JsRegistryConfigBuilder;
use crate::root_disk_builder::JsRootDiskBuilder;
use crate::sandbox::Sandbox;
use crate::secret_builder::{JsSecretBuilder, JsSecretsBuilder};
use crate::tls_builder::JsTlsBuilder;

// Hint to the napi codegen so `dns/tls/secret` callbacks below also
// re-emit references to these classes (otherwise they'd appear as
// the Rust struct names in `index.d.ts`).
#[allow(dead_code)]
type _NapiHints = (
    JsDnsBuilder,
    JsTlsBuilder,
    JsSecretBuilder,
    JsSecretsBuilder,
    JsOutboundProxyBuilder,
    JsSocks4ProxyBuilder,
    JsSocks5ProxyBuilder,
);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Fluent builder for a sandbox. Mirrors `microsandbox::sandbox::SandboxBuilder`
/// 1:1; setters mutate in place and return `this`. Closure-style
/// sub-builders (volume / patch / network / secret / secrets / registry / imageWith)
/// receive a fresh napi-wrapped builder, let JS chain on it, and route
/// the result back through the core SDK's closure callback. Sandbox names are
/// limited to 128 UTF-8 bytes.
#[napi(js_name = "SandboxBuilder")]
pub struct JsSandboxBuilder {
    inner: Option<RustSandboxBuilder>,
    outbound_proxy: Option<RustOutboundProxy>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

#[napi]
impl JsSandboxBuilder {
    /// Start building a sandbox. Names are limited to 128 UTF-8 bytes.
    #[napi(constructor)]
    pub fn new(name: String) -> Self {
        let builder = microsandbox::Sandbox::builder(name.clone());
        Self::from_builder(name, builder)
    }

    /// Select daemonless direct lifecycle ownership for this sandbox.
    #[napi]
    pub fn direct(&mut self) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(prev.mode(|mode| mode.direct()));
        self
    }

    /// Select supervised lifecycle ownership, optionally requiring an existing supervisor.
    #[napi]
    pub fn supervised(&mut self, require_running: Option<bool>) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(prev.mode(|mode| {
            let supervised = mode.supervised();
            if require_running.unwrap_or(false) {
                supervised.require_running()
            } else {
                supervised
            }
        }));
        self
    }

    /// Set the rootfs image source. Accepts an OCI reference or a host
    /// path (paths starting with `/`, `./`, `../` resolve as local; disk
    /// image extensions `.qcow2`/`.raw`/`.vmdk` resolve to virtio-blk).
    #[napi]
    pub fn image(&mut self, image: String) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(prev.image(image));
        self
    }

    /// Configure a disk-image rootfs explicitly via a callback.
    #[napi(js_name = "imageWith")]
    pub fn image_with(
        &mut self,
        env: &Env,
        configure: Function<ClassInstance<JsImageBuilder>, ClassInstance<JsImageBuilder>>,
    ) -> Result<&Self> {
        let initial = JsImageBuilder::new().into_instance(env)?;
        let mut returned = configure.call(initial)?;
        let img_builder = returned.take_inner_builder()?;
        let prev = self.take_inner();
        self.inner = Some(prev.image_with(|_default| img_builder));
        Ok(self)
    }

    /// Configure the writable rootfs layer (root disk) for the OCI image.
    ///
    /// Sugar over `imageWith((i) => i.oci(...).rootDisk(...))` — the root
    /// disk lives on the OCI rootfs source, so an OCI image must be set
    /// first. Pass a number of MiB for a managed root disk, or a callback
    /// for the tmpfs, flat, and disk-image kinds:
    ///
    /// ```ts
    /// .image("python").rootDisk(8192)
    /// .image("python").rootDisk((d) => d.tmpfs().size(512))
    /// .image("python").rootDisk((d) => d.flat().size(8192).cloneStrategy("auto"))
    /// .image("python").rootDisk((d) => d.disk("./scratch.img"))
    /// ```
    #[napi(
        js_name = "rootDisk",
        ts_args_type = "sizeMibOrConfigure: number | ((d: RootDiskBuilder) => RootDiskBuilder)"
    )]
    pub fn root_disk(
        &mut self,
        env: &Env,
        size_mib_or_configure: Either<
            f64,
            Function<ClassInstance<JsRootDiskBuilder>, ClassInstance<JsRootDiskBuilder>>,
        >,
    ) -> Result<&Self> {
        let size_mib_or_configure = match size_mib_or_configure {
            Either::A(size) => Either::A(crate::numeric::uint32(size, "sizeMib")?),
            Either::B(configure) => Either::B(configure),
        };
        let prev = self.take_inner();
        match size_mib_or_configure {
            Either::A(size_mib) => {
                self.inner = Some(prev.root_disk(Mebibytes::from(size_mib)));
            }
            Either::B(configure) => {
                let initial = JsRootDiskBuilder::new().into_instance(env)?;
                let mut returned = configure.call(initial)?;
                let disk_builder = returned.take_inner_builder()?;
                self.inner = Some(prev.root_disk_with(|_default| disk_builder));
            }
        }
        Ok(self)
    }

    /// Number of virtual CPUs.
    #[napi]
    pub fn cpus(&mut self, count: f64) -> Result<&Self> {
        let count = crate::numeric::uint32(count, "count")?;
        let n =
            u8::try_from(count).map_err(|_| napi::Error::from_reason("cpus out of u8 range"))?;
        let prev = self.take_inner();
        self.inner = Some(prev.cpus(n));
        Ok(self)
    }

    /// Boot-time maximum possible virtual CPUs.
    #[napi(js_name = "maxCpus")]
    pub fn max_cpus(&mut self, count: f64) -> Result<&Self> {
        let count = crate::numeric::uint32(count, "count")?;
        let n =
            u8::try_from(count).map_err(|_| napi::Error::from_reason("maxCpus out of u8 range"))?;
        let prev = self.take_inner();
        self.inner = Some(prev.max_cpus(n));
        Ok(self)
    }

    /// Host CPU placement policy.
    #[napi(js_name = "cpuPlacement")]
    pub fn cpu_placement(&mut self, policy: String) -> Result<&Self> {
        let policy = policy
            .parse::<RustCpuPlacement>()
            .map_err(napi::Error::from_reason)?;
        let prev = self.take_inner();
        self.inner = Some(prev.cpu_placement(policy));
        Ok(self)
    }

    /// Host-defined placement profile name.
    #[napi(js_name = "placementProfile")]
    pub fn placement_profile(&mut self, profile: String) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(prev.placement_profile(profile));
        self
    }

    /// Guest memory in MiB.
    #[napi]
    pub fn memory(&mut self, mib: f64) -> Result<&Self> {
        let mib = crate::numeric::uint32(mib, "mib")?;
        let prev = self.take_inner();
        self.inner = Some(prev.memory(Mebibytes::from(mib)));
        Ok(self)
    }

    /// Boot-time maximum hotpluggable guest memory in MiB.
    #[napi(js_name = "maxMemory")]
    pub fn max_memory(&mut self, mib: f64) -> Result<&Self> {
        let mib = crate::numeric::uint32(mib, "mib")?;
        let prev = self.take_inner();
        self.inner = Some(prev.max_memory(Mebibytes::from(mib)));
        Ok(self)
    }

    /// Enable or disable nested virtualization for local sandboxes.
    #[napi(js_name = "nestedVirt")]
    pub fn nested_virt(&mut self, enabled: bool) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(prev.nested_virt(enabled));
        self
    }

    /// Guest transparent huge-page policy selected at boot.
    #[napi(ts_args_type = "policy: 'always' | 'madvise' | 'never'")]
    pub fn thp(&mut self, policy: String) -> Result<&Self> {
        let policy = match policy.as_str() {
            "always" => RustThpPolicy::Always,
            "madvise" => RustThpPolicy::Madvise,
            "never" => RustThpPolicy::Never,
            other => {
                return Err(napi::Error::from_reason(format!(
                    "invalid THP policy `{other}`; expected always, madvise, or never"
                )));
            }
        };
        let prev = self.take_inner();
        self.inner = Some(prev.thp(policy));
        Ok(self)
    }

    /// Set the event filters for this sandbox.
    #[napi(
        js_name = "recordEventFilters",
        ts_args_type = r#"filters: readonly ("network" | { category: "network"; kind?: "dns" | "connection" | "secret"; outcomes?: readonly ("allowed" | "denied" | "substituted" | "blocked" | "blocked_and_logged" | "blocked_and_terminated" | "passthrough")[]; directions?: readonly ("ingress" | "egress" | "any")[] })[]"#
    )]
    pub fn record_event_filters(&mut self, filters: serde_json::Value) -> Result<&Self> {
        let filters =
            serde_json::from_value::<Vec<microsandbox::logs::EventRecordingSelector>>(filters)
                .map_err(|error| {
                    Error::new(
                        Status::InvalidArg,
                        format!("invalid recording filters: {error}"),
                    )
                })?;
        let prev = self.take_inner();
        self.inner = Some(prev.record_event_filters(filters));
        Ok(self)
    }

    /// Set the event categories to record.
    #[napi(js_name = "recordEvents")]
    pub fn record_events(&mut self, categories: Vec<String>) -> Result<&Self> {
        let categories = categories
            .iter()
            .map(|category| category.parse())
            .collect::<microsandbox::MicrosandboxResult<Vec<_>>>()
            .map_err(to_napi_error)?;
        let prev = self.take_inner();
        self.inner = Some(prev.record_events(categories));
        Ok(self)
    }

    /// Override log verbosity: `"trace" | "debug" | "info" | "warn" | "error"`.
    #[napi(js_name = "logLevel")]
    pub fn log_level(&mut self, level: String) -> Result<&Self> {
        let l = match level.as_str() {
            "trace" => RustLogLevel::Trace,
            "debug" => RustLogLevel::Debug,
            "info" => RustLogLevel::Info,
            "warn" => RustLogLevel::Warn,
            "error" => RustLogLevel::Error,
            other => {
                return Err(napi::Error::from_reason(format!(
                    "invalid log level `{other}`"
                )));
            }
        };
        let prev = self.take_inner();
        self.inner = Some(prev.log_level(l));
        Ok(self)
    }

    /// Suppress sandbox logs.
    #[napi(js_name = "quietLogs")]
    pub fn quiet_logs(&mut self) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(prev.quiet_logs());
        self
    }

    /// Create the sandbox in detached/background mode when enabled.
    #[napi]
    pub fn detached(&mut self, detached: bool) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(prev.detached(detached));
        self
    }

    /// Mark the sandbox as ephemeral (or persistent).
    ///
    /// Ephemeral sandboxes are removed by the host runtime after the VM
    /// reaches a terminal status. Logs and captured output are removed with
    /// the sandbox directory.
    #[napi]
    pub fn ephemeral(&mut self, ephemeral: bool) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(prev.ephemeral(ephemeral));
        self
    }

    /// Override the metrics sampling interval in milliseconds; pass `0` to disable.
    #[napi(js_name = "metricsSampleIntervalMs")]
    pub fn metrics_sample_interval_ms(&mut self, ms: f64) -> Result<&Self> {
        let ms = crate::numeric::safe_integer(ms, "ms")?;
        let prev = self.take_inner();
        self.inner = Some(prev.metrics_sample_interval(Duration::from_millis(ms)));
        Ok(self)
    }

    /// Force-disable metrics sampling regardless of `metricsSampleIntervalMs`.
    #[napi(js_name = "disableMetricsSample")]
    pub fn disable_metrics_sample(&mut self) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(prev.disable_metrics_sample());
        self
    }

    /// Default working directory for commands.
    #[napi]
    pub fn workdir(&mut self, path: String) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(prev.workdir(path));
        self
    }

    /// Shell binary used by `Sandbox.shell(...)`.
    #[napi]
    pub fn shell(&mut self, shell: String) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(prev.shell(shell));
        self
    }

    /// In-guest security profile (`"default"` or `"restricted"`).
    #[napi]
    pub fn security(&mut self, profile: String) -> Result<&Self> {
        let profile = match profile.as_str() {
            "default" => RustSecurityProfile::Default,
            "restricted" => RustSecurityProfile::Restricted,
            other => {
                return Err(napi::Error::from_reason(format!(
                    "invalid security profile `{other}` (expected default | restricted)"
                )));
            }
        };
        let prev = self.take_inner();
        self.inner = Some(prev.security(profile));
        Ok(self)
    }

    /// Host-runtime deployment profile (`"single-tenant"` or `"multi-tenant"`).
    /// Managed backends may enforce their own profile.
    #[napi(js_name = "deploymentProfile")]
    pub fn deployment_profile(&mut self, profile: String) -> Result<&Self> {
        let profile = match profile.as_str() {
            "single-tenant" | "single_tenant" => RustDeploymentProfile::SingleTenant,
            "multi-tenant" | "multi_tenant" => RustDeploymentProfile::MultiTenant,
            other => {
                return Err(napi::Error::from_reason(format!(
                    "invalid deployment profile `{other}` (expected single-tenant | multi-tenant)"
                )));
            }
        };
        let prev = self.take_inner();
        self.inner = Some(prev.deployment_profile(profile));
        Ok(self)
    }

    /// Configure registry connection settings via a callback.
    #[napi]
    pub fn registry(
        &mut self,
        env: &Env,
        configure: Function<
            ClassInstance<JsRegistryConfigBuilder>,
            ClassInstance<JsRegistryConfigBuilder>,
        >,
    ) -> Result<&Self> {
        let initial = JsRegistryConfigBuilder::new().into_instance(env)?;
        let mut returned = configure.call(initial)?;
        let reg_builder = returned.take_inner_builder()?;
        let prev = self.take_inner();
        self.inner = Some(prev.registry(|_default| reg_builder));
        Ok(self)
    }

    /// Replace any existing sandbox with the same name.
    ///
    /// SIGTERMs the prior instance, waits up to 10 seconds for a
    /// graceful exit, then SIGKILLs. To override the timeout, use
    /// `replaceWithTimeout(ms)`; `replaceWithTimeout(0)` skips SIGTERM
    /// and SIGKILLs immediately.
    #[napi]
    pub fn replace(&mut self) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(prev.replace());
        self
    }

    /// Replace any existing sandbox, overriding the SIGTERM-to-SIGKILL
    /// timeout. Implies `replace` — calling this alone is enough.
    ///
    /// - `timeoutMs > 0`: SIGTERM, wait up to `timeoutMs`, then SIGKILL.
    /// - `timeoutMs == 0`: SIGKILL immediately (skip SIGTERM).
    ///
    /// The default timeout used by `replace` is 10_000 ms. An expired
    /// timeout force-kills the prior sandbox; `create()` still proceeds.
    #[napi]
    pub fn replace_with_timeout(&mut self, timeout_ms: f64) -> Result<&Self> {
        let timeout_ms = crate::numeric::safe_integer(timeout_ms, "timeout_ms")?;
        let prev = self.take_inner();
        self.inner = Some(prev.replace_with_timeout(std::time::Duration::from_millis(timeout_ms)));
        Ok(self)
    }

    /// Override the image entrypoint.
    #[napi]
    pub fn entrypoint(&mut self, cmd: Vec<String>) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(prev.entrypoint(cmd));
        self
    }

    /// Override the image CMD used by default-workload execution.
    #[napi]
    pub fn cmd(&mut self, cmd: Vec<String>) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(prev.cmd(cmd));
        self
    }

    /// Hand off PID 1 to a guest init binary after agentd's setup.
    ///
    /// `cmd` is either an absolute path inside the guest rootfs or
    /// the literal `"auto"`. Auto honors known image ENTRYPOINT inits,
    /// preserves attached init-entrypoint commands, then probes common
    /// guest paths. `args` is the supplemental argv; `argv[0]` is
    /// implicitly `cmd`. For env vars, use `initWith`.
    #[napi]
    pub fn init(&mut self, cmd: String, args: Option<Vec<String>>) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(match args {
            Some(args) if !args.is_empty() => prev.init_with(cmd, |i| i.args(args)),
            _ => prev.init(cmd),
        });
        self
    }

    /// Hand off PID 1 with a closure-builder for argv and env. Mirrors
    /// `imageWith` — the closure is invoked synchronously and returns
    /// the populated `InitOptionsBuilder`.
    #[napi(js_name = "initWith")]
    pub fn init_with(
        &mut self,
        env: &Env,
        cmd: String,
        configure: Function<
            ClassInstance<JsInitOptionsBuilder>,
            ClassInstance<JsInitOptionsBuilder>,
        >,
    ) -> Result<&Self> {
        let initial = JsInitOptionsBuilder::new().into_instance(env)?;
        let mut returned = configure.call(initial)?;
        let init_builder = returned.take_inner_builder()?;
        let prev = self.take_inner();
        self.inner = Some(prev.init_with(cmd, |_default| init_builder));
        Ok(self)
    }

    /// Override the guest hostname.
    #[napi]
    pub fn hostname(&mut self, name: String) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(prev.hostname(name));
        self
    }

    /// Deprecated compatibility setter for older Node SDK callers.
    ///
    /// The libkrunfw path is a process-level concern (one dylib per process
    /// address space), not a per-sandbox builder setting. Keep this chainable
    /// alias so pre-backend-split code still compiles, but route it through the
    /// same process-wide override as `microsandbox.setRuntimeLibkrunfwPath(...)`.
    #[napi(js_name = "libkrunfwPath")]
    pub fn libkrunfw_path(&mut self, path: String) -> Result<&Self> {
        self.inner
            .as_ref()
            .ok_or_else(|| napi::Error::from_reason("SandboxBuilder already consumed"))?;
        microsandbox::config::set_sdk_libkrunfw_path(path);
        Ok(self)
    }

    /// Default running user.
    #[napi]
    pub fn user(&mut self, user: String) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(prev.user(user));
        self
    }

    /// Image pull policy: `"always" | "if-missing" | "never"`.
    #[napi(js_name = "pullPolicy")]
    pub fn pull_policy(&mut self, policy: String) -> Result<&Self> {
        let p = match policy.as_str() {
            "always" => RustPullPolicy::Always,
            "if-missing" => RustPullPolicy::IfMissing,
            "never" => RustPullPolicy::Never,
            other => {
                return Err(napi::Error::from_reason(format!(
                    "invalid pull policy `{other}`"
                )));
            }
        };
        let prev = self.take_inner();
        self.inner = Some(prev.pull_policy(p));
        Ok(self)
    }

    /// Disable networking entirely.
    #[napi(js_name = "disableNetwork")]
    pub fn disable_network(&mut self) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(prev.disable_network());
        self
    }

    /// Enable TLS interception, preserving existing network and TLS settings.
    /// Does not re-enable disabled networking. Later network() callbacks preserve settings unless changed.
    #[napi(js_name = "interceptTls")]
    pub fn intercept_tls(&mut self) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(prev.intercept_tls());
        self
    }

    /// Configure networking via a callback.
    #[napi]
    pub fn network(
        &mut self,
        env: &Env,
        configure: Function<ClassInstance<JsNetworkBuilder>, ClassInstance<JsNetworkBuilder>>,
    ) -> Result<&Self> {
        let prev = self.take_inner();
        let mut callback_error = None;
        let mut next = prev.network(|current| {
            // Seed the callback with the accumulated configuration, and retain it
            // if JavaScript throws so a failed callback cannot discard restrictions.
            let result = (|| {
                let initial = JsNetworkBuilder::from_inner(current.clone()).into_instance(env)?;
                configure.call(initial)?.take_inner_builder()
            })();
            match result {
                Ok(updated) => updated,
                Err(error) => {
                    callback_error = Some(error);
                    current
                }
            }
        });
        if let Some(proxy) = self.outbound_proxy.clone() {
            next = next.proxy(|_| proxy);
        }
        self.inner = Some(next);
        if let Some(error) = callback_error {
            return Err(error);
        }
        Ok(self)
    }

    /// Configure the single proxy used for outbound sandbox connections.
    #[napi(
        ts_args_type = "configure: (arg: OutboundProxyBuilder) => HttpConnectProxyBuilder | Socks4ProxyBuilder | Socks5ProxyBuilder"
    )]
    pub fn proxy(
        &mut self,
        env: &Env,
        configure: Function<ClassInstance<JsOutboundProxyBuilder>, Unknown<'_>>,
    ) -> Result<&Self> {
        let selector = JsOutboundProxyBuilder::new();
        let selection = selector.selection();
        let initial = selector.into_instance(env)?;
        configure.call(initial)?;
        let proxy = take_selected_proxy(&selection)?;
        let prev = self.take_inner();
        self.inner = Some(prev.proxy(|_| proxy.clone()));
        self.outbound_proxy = Some(proxy);
        Ok(self)
    }

    /// Publish a TCP port from host -> guest.
    #[napi]
    pub fn port(&mut self, host_port: f64, guest_port: f64) -> Result<&Self> {
        let host_port = crate::numeric::uint32(host_port, "host_port")?;
        let guest_port = crate::numeric::uint32(guest_port, "guest_port")?;
        let h = u16::try_from(host_port)
            .map_err(|_| napi::Error::from_reason("host port out of range"))?;
        let g = u16::try_from(guest_port)
            .map_err(|_| napi::Error::from_reason("guest port out of range"))?;
        let prev = self.take_inner();
        self.inner = Some(prev.port(h, g));
        Ok(self)
    }

    /// Publish a TCP port from host -> guest on a specific host bind address.
    #[napi(js_name = "portBind")]
    pub fn port_bind(&mut self, bind: String, host_port: f64, guest_port: f64) -> Result<&Self> {
        let host_port = crate::numeric::uint32(host_port, "host_port")?;
        let guest_port = crate::numeric::uint32(guest_port, "guest_port")?;
        let bind = parse_bind_addr(&bind)?;
        let h = u16::try_from(host_port)
            .map_err(|_| napi::Error::from_reason("host port out of range"))?;
        let g = u16::try_from(guest_port)
            .map_err(|_| napi::Error::from_reason("guest port out of range"))?;
        let prev = self.take_inner();
        self.inner = Some(prev.port_bind(bind, h, g));
        Ok(self)
    }

    /// Publish a UDP port from host -> guest.
    #[napi(js_name = "portUdp")]
    pub fn port_udp(&mut self, host_port: f64, guest_port: f64) -> Result<&Self> {
        let host_port = crate::numeric::uint32(host_port, "host_port")?;
        let guest_port = crate::numeric::uint32(guest_port, "guest_port")?;
        let h = u16::try_from(host_port)
            .map_err(|_| napi::Error::from_reason("host port out of range"))?;
        let g = u16::try_from(guest_port)
            .map_err(|_| napi::Error::from_reason("guest port out of range"))?;
        let prev = self.take_inner();
        self.inner = Some(prev.port_udp(h, g));
        Ok(self)
    }

    /// Publish a UDP port from host -> guest on a specific host bind address.
    #[napi(js_name = "portUdpBind")]
    pub fn port_udp_bind(
        &mut self,
        bind: String,
        host_port: f64,
        guest_port: f64,
    ) -> Result<&Self> {
        let host_port = crate::numeric::uint32(host_port, "host_port")?;
        let guest_port = crate::numeric::uint32(guest_port, "guest_port")?;
        let bind = parse_bind_addr(&bind)?;
        let h = u16::try_from(host_port)
            .map_err(|_| napi::Error::from_reason("host port out of range"))?;
        let g = u16::try_from(guest_port)
            .map_err(|_| napi::Error::from_reason("guest port out of range"))?;
        let prev = self.take_inner();
        self.inner = Some(prev.port_udp_bind(bind, h, g));
        Ok(self)
    }

    /// Expose a host Unix stream socket or local Windows named pipe on a guest-to-host vsock port.
    #[napi]
    pub fn vsock(&mut self, host_path: String, port: f64) -> Result<&Self> {
        let port = crate::numeric::uint32(port, "port")?;
        let prev = self.take_inner();
        self.inner = Some(prev.vsock(host_path, port));
        Ok(self)
    }

    /// Expose a host Unix datagram socket on a guest-to-host vsock port.
    #[napi(js_name = "vsockDgram")]
    pub fn vsock_dgram(&mut self, host_path: String, port: f64) -> Result<&Self> {
        let port = crate::numeric::uint32(port, "port")?;
        let prev = self.take_inner();
        self.inner = Some(prev.vsock_dgram(host_path, port));
        Ok(self)
    }

    /// Add a secret via a callback.
    #[napi]
    pub fn secret(
        &mut self,
        env: &Env,
        configure: Function<ClassInstance<JsSecretBuilder>, ClassInstance<JsSecretBuilder>>,
    ) -> Result<&Self> {
        let initial = JsSecretBuilder::new().into_instance(env)?;
        let mut returned = configure.call(initial)?;
        let entry = returned.take_built()?;
        let prev = self.take_inner();
        self.inner = Some(prev.secret_entry(entry));
        Ok(self)
    }

    /// Configure sandbox-wide secret defaults via a callback.
    #[napi]
    pub fn secrets(
        &mut self,
        env: &Env,
        configure: Function<ClassInstance<JsSecretsBuilder>, ClassInstance<JsSecretsBuilder>>,
    ) -> Result<&Self> {
        let initial = JsSecretsBuilder::new().into_instance(env)?;
        let mut returned = configure.call(initial)?;
        let defaults = returned.take_inner_builder()?;
        let previous = self.take_inner();
        self.inner = Some(previous.secrets(|_| defaults));
        Ok(self)
    }

    /// Shorthand: add a secret. Auto-generates the placeholder as
    /// `$MSB_<env_var>` and allows substitution only on `allowed_host`.
    #[napi(js_name = "secretEnv")]
    pub fn secret_env(&mut self, env_var: String, value: String, allowed_host: String) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(prev.secret_env(env_var, value, allowed_host));
        self
    }

    /// Set a single environment variable.
    #[napi]
    pub fn env(&mut self, key: String, value: String) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(prev.env(key, value));
        self
    }

    /// Set environment variables from an object.
    #[napi]
    pub fn envs(&mut self, vars: std::collections::HashMap<String, String>) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(prev.envs(vars));
        self
    }

    /// Attach a single label for metrics attribution.
    #[napi]
    pub fn label(&mut self, key: String, value: String) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(prev.label(key, value));
        self
    }

    /// Attach labels from an object for metrics attribution.
    #[napi]
    pub fn labels(&mut self, labels: std::collections::HashMap<String, String>) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(prev.labels(labels));
        self
    }

    /// Set a hard rlimit (soft = hard).
    #[napi]
    pub fn rlimit(&mut self, resource: String, limit: f64) -> Result<&Self> {
        let limit = crate::numeric::safe_integer(limit, "limit")?;
        let res = parse_rlimit_resource(&resource)?;
        let prev = self.take_inner();
        self.inner = Some(prev.rlimit(res, limit));
        Ok(self)
    }

    /// Set a separate soft and hard rlimit.
    #[napi(js_name = "rlimitRange")]
    pub fn rlimit_range(&mut self, resource: String, soft: f64, hard: f64) -> Result<&Self> {
        let soft = crate::numeric::safe_integer(soft, "soft")?;
        let hard = crate::numeric::safe_integer(hard, "hard")?;
        let res = parse_rlimit_resource(&resource)?;
        let prev = self.take_inner();
        self.inner = Some(prev.rlimit_range(res, soft, hard));
        Ok(self)
    }

    /// Mount a script under `/.msb/scripts/<name>` inside the guest.
    #[napi]
    pub fn script(&mut self, name: String, content: String) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(prev.script(name, content));
        self
    }

    /// Mount many scripts at once.
    #[napi]
    pub fn scripts(&mut self, scripts: std::collections::HashMap<String, String>) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(prev.scripts(scripts));
        self
    }

    /// Auto-stop after `secs` seconds.
    #[napi(js_name = "maxDurationSeconds")]
    pub fn max_duration(&mut self, secs: f64) -> Result<&Self> {
        let secs = crate::numeric::safe_integer(secs, "secs")?;
        let prev = self.take_inner();
        self.inner = Some(prev.max_duration(std::time::Duration::from_secs(secs)));
        Ok(self)
    }

    /// Auto-stop after `secs` seconds of inactivity.
    #[napi(js_name = "idleTimeoutSeconds")]
    pub fn idle_timeout(&mut self, secs: f64) -> Result<&Self> {
        let secs = crate::numeric::safe_integer(secs, "secs")?;
        let prev = self.take_inner();
        self.inner = Some(prev.idle_timeout(std::time::Duration::from_secs(secs)));
        Ok(self)
    }

    /// Configure a volume mount via a callback. The callback receives a
    /// `MountBuilder` already pre-bound to `guestPath`.
    #[napi]
    pub fn volume(
        &mut self,
        env: &Env,
        guest_path: String,
        configure: Function<ClassInstance<JsMountBuilder>, ClassInstance<JsMountBuilder>>,
    ) -> Result<&Self> {
        let initial = JsMountBuilder::new(guest_path.clone()).into_instance(env)?;
        let mut returned = configure.call(initial)?;
        let mount_builder = returned.take_inner_builder()?;
        let prev = self.take_inner();
        // The core's volume() signature is volume(guest_path, FnOnce(MountBuilder) -> MountBuilder).
        // The MountBuilder we hand back already encodes the guest path
        // (we constructed it that way above); the default supplied by
        // the core is discarded.
        self.inner = Some(prev.volume(guest_path, |_default| mount_builder));
        Ok(self)
    }

    /// Add a single rootfs patch built externally.
    #[napi(js_name = "addPatch")]
    pub fn add_patch(&mut self, patch: crate::patch_builder::JsBuiltPatch) -> Result<&Self> {
        let p = crate::patch_builder::js_patch_to_rust(patch)?;
        let prev = self.take_inner();
        self.inner = Some(prev.add_patch(p));
        Ok(self)
    }

    /// Apply rootfs patches via a callback.
    #[napi]
    pub fn patch(
        &mut self,
        env: &Env,
        configure: Function<ClassInstance<JsPatchBuilder>, ClassInstance<JsPatchBuilder>>,
    ) -> Result<&Self> {
        let initial = JsPatchBuilder::new().into_instance(env)?;
        let mut returned = configure.call(initial)?;
        let patches = returned.take_built()?;
        let prev = self.take_inner();
        let mut next = prev;
        for p in patches {
            next = next.add_patch(p);
        }
        self.inner = Some(next);
        Ok(self)
    }

    /// Materialize the built configuration without creating a sandbox.
    /// Returns the JSON-serialized `SandboxConfig` for inspection.
    ///
    /// # Safety
    /// See `create` for the `&mut self` async + `unsafe` rationale.
    #[napi]
    pub async unsafe fn build(&mut self) -> Result<String> {
        let b = self
            .inner
            .take()
            .ok_or_else(|| napi::Error::from_reason("SandboxBuilder already consumed"))?;
        let cfg = b.build().await.map_err(to_napi_error)?;
        serde_json::to_string(&cfg)
            .map_err(|e| napi::Error::from_reason(format!("failed to serialize config: {e}")))
    }

    /// Create and start the sandbox.
    ///
    /// # Safety
    /// `&mut self` async is required because we drain `inner`
    /// synchronously before awaiting; napi-rs requires the `unsafe` tag
    /// regardless. JS callers see `create(): Promise<Sandbox>`.
    #[napi]
    pub async unsafe fn create(&mut self) -> Result<Sandbox> {
        let b = self
            .inner
            .take()
            .ok_or_else(|| napi::Error::from_reason("SandboxBuilder already consumed"))?;
        let inner: RustSandbox = b.create().await.map_err(to_napi_error)?;
        Ok(Sandbox::from_rust(inner))
    }

    /// Connect to the persisted sandbox with this name, or create it.
    ///
    /// # Safety
    /// Same justification as `create`.
    #[napi(js_name = "connectOrCreate")]
    pub async unsafe fn connect_or_create(&mut self) -> Result<Sandbox> {
        let builder = self
            .inner
            .take()
            .ok_or_else(|| napi::Error::from_reason("SandboxBuilder already consumed"))?;
        let inner = builder.connect_or_create().await.map_err(to_napi_error)?;
        Ok(Sandbox::from_rust(inner))
    }

    /// Create the sandbox with image-pull progress reporting. Returns
    /// a `PullProgressStream` of per-layer download/materialization
    /// events. The actual `Sandbox` is awaited via `.awaitSandbox()`
    /// on the returned object — the TS layer wraps this with a
    /// closure-callback API on the public surface.
    ///
    /// # Safety
    /// Same justification as `create`.
    #[napi(js_name = "createWithPullProgress")]
    pub async unsafe fn create_with_pull_progress(&mut self) -> Result<JsPullProgressCreate> {
        let b = self
            .inner
            .take()
            .ok_or_else(|| napi::Error::from_reason("SandboxBuilder already consumed"))?;
        let (handle, task) = b.create_with_pull_progress().map_err(to_napi_error)?;
        Ok(JsPullProgressCreate {
            stream: JsPullProgressStream::from_handle(handle),
            abort: task.abort_handle(),
            task: std::sync::Arc::new(tokio::sync::Mutex::new(Some(task))),
        })
    }

    /// Create with image, snapshot preparation and activation progress.
    ///
    /// # Safety
    /// Same consumed-builder ownership requirement as `create`.
    #[napi(js_name = "createWithProgress")]
    pub async unsafe fn create_with_progress(&mut self) -> Result<JsPullProgressCreate> {
        let builder = self
            .inner
            .take()
            .ok_or_else(|| napi::Error::from_reason("SandboxBuilder already consumed"))?;
        let (handle, task) = builder.create_with_progress().map_err(to_napi_error)?;
        Ok(JsPullProgressCreate {
            stream: JsPullProgressStream::from_creation(handle),
            abort: task.abort_handle(),
            task: std::sync::Arc::new(tokio::sync::Mutex::new(Some(task))),
        })
    }
}

pub(crate) fn parse_bind_addr(bind: &str) -> Result<IpAddr> {
    bind.parse::<IpAddr>()
        .map_err(|_| napi::Error::from_reason(format!("invalid bind address: {bind}")))
}

/// Pair returned by `createWithPullProgress`: the progress event stream
/// plus a method to await the final `Sandbox`.
#[napi(js_name = "PullProgressCreate")]
pub struct JsPullProgressCreate {
    pub(crate) abort: tokio::task::AbortHandle,
    pub(crate) stream: JsPullProgressStream,
    pub(crate) task: std::sync::Arc<
        tokio::sync::Mutex<
            Option<tokio::task::JoinHandle<microsandbox::MicrosandboxResult<RustSandbox>>>,
        >,
    >,
}

#[napi]
impl JsPullProgressCreate {
    /// Cancel creation, independently of whether awaitSandbox is already waiting.
    #[napi]
    pub fn cancel(&self) {
        self.abort.abort();
    }

    /// The progress event stream. Iterate with `for await...of` or
    /// poll with `.recv()`. The stream closes once the pull completes.
    #[napi(getter)]
    pub fn progress(&self) -> JsPullProgressStream {
        self.stream.clone()
    }

    /// Await the sandbox. Resolves once the pull + boot finishes.
    /// Calling more than once errors.
    #[napi(js_name = "awaitSandbox")]
    pub async fn await_sandbox(&self) -> Result<Sandbox> {
        let mut guard = self.task.lock().await;
        let task = guard
            .take()
            .ok_or_else(|| napi::Error::from_reason("awaitSandbox already called"))?;
        let inner = task
            .await
            .map_err(|e| napi::Error::from_reason(format!("create task panicked: {e}")))?
            .map_err(to_napi_error)?;
        Ok(Sandbox::from_rust(inner))
    }
}

impl JsSandboxBuilder {
    fn take_inner(&mut self) -> RustSandboxBuilder {
        self.inner
            .take()
            .expect("SandboxBuilder used after consumption")
    }
}

impl JsSandboxBuilder {
    pub(crate) fn from_builder(
        _name: String,
        builder: microsandbox::sandbox::SandboxBuilder,
    ) -> Self {
        Self {
            inner: Some(builder),
            outbound_proxy: None,
        }
    }
}
