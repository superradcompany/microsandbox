//! `msb modify` command — plan and apply sandbox configuration changes.

#[cfg(feature = "net")]
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(feature = "net")]
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::Args;
use console::style;
#[cfg(feature = "net")]
use ipnetwork::{Ipv4Network, Ipv6Network};
use microsandbox::MicrosandboxError;
use microsandbox::sandbox::{
    ChangeKind, ConfigPlannedChange, ModificationConflict, ModificationDisposition,
    ModificationWarning, PlannedChange, ResizeOperation, ResourceConvergenceState, ResourceKind,
    ResourceResizeStatus, SandboxModificationBuilder, SandboxModificationPlan, SandboxRecord,
    SecretChangeKind, SecretPlannedChange, SecretSource,
};
#[cfg(feature = "net")]
use microsandbox::sandbox::{
    NetworkModification, PortProtocol as SandboxPortProtocol, PublishedPortSpec,
};
#[cfg(feature = "net")]
use microsandbox::{NetworkAction, NetworkRule};
#[cfg(feature = "net")]
use microsandbox_network::OutboundProxy as EngineProxy;
#[cfg(feature = "net")]
use microsandbox_network::config::PortProtocol;
#[cfg(feature = "net")]
use microsandbox_types::{HttpConnectCredentials, OutboundProxy, Socks5Credentials};

use super::common;
#[cfg(feature = "net")]
use crate::sandbox_config::load_network_modification;
use crate::ui::{self, OutputFormat};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const DEFAULT_RESIZE_WAIT_SECS: u64 = 60;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Modify a sandbox configuration.
#[derive(Debug, Args)]
pub struct ModifyArgs {
    /// Sandbox to modify.
    pub name: String,

    /// Compact sealed layers of the root and sandbox-owned data disks without changing snapshots.
    #[arg(long, conflicts_with_all = ["cpus", "max_cpus", "memory", "max_memory", "root_disk", "oci_upper_size", "env", "env_remove", "labels", "label_remove", "workdir", "secrets", "secret_remove", "volume", "volume_remove", "ports", "ports_remove", "next_start", "restart"])]
    pub compact: bool,

    /// Merge up to N oldest sealed physical layers per disk, including the base (minimum 2).
    #[arg(long, requires = "compact", value_name = "N")]
    pub layers: Option<usize>,

    /// Compact only this owned disk's guest mount path (`/` selects the root).
    #[arg(
        long,
        requires = "compact",
        conflicts_with = "root_disk_only",
        value_name = "GUEST"
    )]
    pub disk: Option<String>,

    /// Compact only the root disk.
    #[arg(long, requires = "compact", conflicts_with = "disk")]
    pub root_disk_only: bool,

    /// Desired effective vCPU count.
    #[arg(short = 'c', long)]
    pub cpus: Option<u8>,

    /// Desired boot-time maximum possible vCPU count.
    #[arg(long = "max-cpus")]
    pub max_cpus: Option<u8>,

    /// Desired effective guest memory size, such as `512M` or `4G`.
    #[arg(short, long)]
    pub memory: Option<String>,

    /// Desired boot-time maximum hotpluggable memory, such as `4G` or `16G`.
    #[arg(long = "max-memory")]
    pub max_memory: Option<String>,

    /// Desired root disk size, such as `8G` (managed: grow-only; tmpfs: any
    /// direction, next boot).
    #[arg(long = "root-disk", value_name = "SIZE")]
    pub root_disk: Option<String>,

    /// Deprecated alias for `--root-disk <SIZE>`.
    #[arg(
        long = "oci-upper-size",
        value_name = "SIZE",
        hide = true,
        conflicts_with = "root_disk"
    )]
    pub oci_upper_size: Option<String>,

    /// Set an environment variable for future execs (`KEY=VALUE`).
    #[arg(short, long = "env", value_name = "KEY=VALUE")]
    pub env: Vec<String>,

    /// Remove an environment variable by key.
    #[arg(long = "env-rm", value_name = "KEY")]
    pub env_remove: Vec<String>,

    /// Set a label (`KEY=VALUE`).
    #[arg(long = "label", value_name = "KEY=VALUE")]
    pub labels: Vec<String>,

    /// Remove a label by key.
    #[arg(long = "label-rm", value_name = "KEY")]
    pub label_remove: Vec<String>,

    /// Working directory for future execs.
    #[arg(short, long, value_name = "PATH")]
    pub workdir: Option<String>,

    /// Add or rotate a secret from a host environment variable
    /// (`NAME[:OPTIONS]@HOST[,HOST...]`).
    ///
    /// On a local sandbox, open connections keep the old value after
    /// live rotation. Reconnect to the affected host to use the new value.
    ///
    /// `no-headers`, `headers=`, `query`, or `body` replace the whole
    /// substitution rule; without them the current rule is kept.
    #[arg(long = "secret", value_name = "NAME[:OPTIONS]@HOST[,HOST...]")]
    pub secrets: Vec<String>,

    /// Remove a secret by name.
    #[arg(long = "secret-rm", value_name = "NAME")]
    pub secret_remove: Vec<String>,

    /// Add a mount, replacing any mount at the same guest path (`SOURCE:DEST[:OPTIONS]`).
    /// Needs a restart or the next start.
    #[arg(short = 'v', long = "volume", value_name = "SOURCE:DEST[:OPTIONS]")]
    pub volume: Vec<String>,

    /// Remove the mount at a guest path. Private volumes cannot be removed.
    #[arg(long = "volume-rm", value_name = "GUEST")]
    pub volume_remove: Vec<String>,

    /// Add or update published ports: `[BIND_ADDR:]HOST[-END]:GUEST[-END][/tcp|udp]`.
    #[arg(short = 'p', long = "port", value_name = "MAPPING")]
    pub ports: Vec<String>,

    /// Remove a host endpoint or exact mapping: `[BIND_ADDR:]HOST[:GUEST][/tcp|udp]`.
    #[arg(long = "port-rm", value_name = "ENDPOINT_OR_MAPPING")]
    pub ports_remove: Vec<String>,
    /// Default action for a secret placeholder sent to a disallowed host.
    #[arg(long, value_parser = ["block", "block-and-log", "block-and-terminate"], conflicts_with = "compact")]
    pub secret_violation_action: Option<String>,

    /// Network policy and settings updates from a YAML or JSON file.
    /// Preview with --dry-run to see which changes can apply while the sandbox is running.
    #[arg(long = "net-conf", value_name = "PATH", conflicts_with = "compact")]
    pub net_conf: Option<String>,

    /// Add published ports (`[BIND:]HOST:GUEST[/tcp|udp]`).
    #[arg(long = "port-add", conflicts_with = "compact")]
    pub port_add: Vec<String>,

    /// Append access rules after existing rules (first match wins).
    #[arg(long = "net-rule-add", conflicts_with = "compact")]
    pub net_rule_add: Vec<String>,

    /// Prepend access rules before existing rules, in supplied order.
    #[arg(long = "net-rule-prepend", conflicts_with = "compact")]
    pub net_rule_prepend: Vec<String>,

    /// Remove all structurally matching access rules.
    #[arg(long = "net-rule-rm", conflicts_with = "compact")]
    pub net_rule_remove: Vec<String>,

    /// Replace all rules, preserving unspecified defaults. Empty clears the list.
    #[arg(long = "net-rules", conflicts_with_all = ["compact", "net_rule_add", "net_rule_prepend", "net_rule_remove"])]
    pub net_rules: Option<String>,

    /// Default action for unmatched traffic in both directions.
    #[arg(long = "net-default", value_parser = ["allow", "deny"], conflicts_with_all = ["compact", "net_default_egress", "net_default_ingress"])]
    pub net_default: Option<String>,

    /// Default action for unmatched outbound traffic.
    #[arg(long = "net-default-egress", value_parser = ["allow", "deny"], conflicts_with = "compact")]
    pub net_default_egress: Option<String>,

    /// Default action for unmatched inbound traffic.
    #[arg(long = "net-default-ingress", value_parser = ["allow", "deny"], conflicts_with = "compact")]
    pub net_default_ingress: Option<String>,

    /// Enable or disable the network interface; saved policy is preserved.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact", num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub net_enabled: Option<bool>,

    /// Set the guest interface MAC.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with_all = ["compact", "clear_net_mac"])]
    pub net_mac: Option<String>,

    /// Clear the guest interface MAC override.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact")]
    pub clear_net_mac: bool,

    /// Set the guest interface MTU.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with_all = ["compact", "clear_net_mtu"])]
    pub net_mtu: Option<u16>,

    /// Clear the guest interface MTU override.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact")]
    pub clear_net_mtu: bool,

    /// Set the guest interface IPv4 address.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with_all = ["compact", "clear_net_ipv4_address"])]
    pub net_ipv4_address: Option<Ipv4Addr>,

    /// Clear the guest interface IPv4 address override.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact")]
    pub clear_net_ipv4_address: bool,

    /// Set the guest interface IPv4 pool.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with_all = ["compact", "clear_net_ipv4_pool"])]
    pub net_ipv4_pool: Option<Ipv4Network>,

    /// Clear the guest interface IPv4 pool override.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact")]
    pub clear_net_ipv4_pool: bool,

    /// Set the guest interface IPv6 address.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with_all = ["compact", "clear_net_ipv6_address"])]
    pub net_ipv6_address: Option<Ipv6Addr>,

    /// Clear the guest interface IPv6 address override.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact")]
    pub clear_net_ipv6_address: bool,

    /// Set the guest interface IPv6 pool.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with_all = ["compact", "clear_net_ipv6_pool"])]
    pub net_ipv6_pool: Option<Ipv6Network>,

    /// Clear the guest interface IPv6 pool override.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact")]
    pub clear_net_ipv6_pool: bool,

    /// Enable DNS rebind protection.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact", num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub dns_rebind_protection: Option<bool>,

    /// Replace the DNS nameserver list (repeatable; IP or IP:PORT).
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with_all = ["compact", "clear_dns_nameserver"])]
    pub dns_nameserver: Vec<String>,

    /// Empty the DNS nameserver list.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact")]
    pub clear_dns_nameserver: bool,

    /// Set the DNS query timeout in milliseconds.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact")]
    pub dns_query_timeout_ms: Option<u64>,

    /// Enable TLS interception.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact", num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub tls_intercept: Option<bool>,

    /// Verify upstream TLS certificates.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact", num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub tls_verify_upstream: Option<bool>,

    /// Block QUIC on intercepted ports.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact", num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub tls_block_quic: Option<bool>,

    /// Replace intercepted TCP ports (repeatable).
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with_all = ["compact", "clear_tls_intercept_port"])]
    pub tls_intercept_port: Vec<u16>,

    /// Empty intercepted TCP ports.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact")]
    pub clear_tls_intercept_port: bool,

    /// Replace TLS bypass patterns (repeatable).
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with_all = ["compact", "clear_tls_bypass"])]
    pub tls_bypass: Vec<String>,

    /// Empty TLS bypass patterns.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact")]
    pub clear_tls_bypass: bool,

    /// Replace upstream CA paths (repeatable; relative to the working directory).
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with_all = ["compact", "clear_tls_upstream_ca_cert"])]
    pub tls_upstream_ca_cert: Vec<PathBuf>,

    /// Empty upstream CA paths.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact")]
    pub clear_tls_upstream_ca_cert: bool,

    /// Replace scoped upstream CAs (repeatable PATTERN=PATH).
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with_all = ["compact", "clear_tls_upstream_ca_cert_for"])]
    pub tls_upstream_ca_cert_for: Vec<String>,

    /// Empty scoped upstream CAs.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact")]
    pub clear_tls_upstream_ca_cert_for: bool,

    /// Replace scoped verification settings (repeatable PATTERN=true|false).
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with_all = ["compact", "clear_tls_verify_upstream_for"])]
    pub tls_verify_upstream_for: Vec<String>,

    /// Empty scoped verification settings.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact")]
    pub clear_tls_verify_upstream_for: bool,

    /// Set the interception CA certificate path (relative to the working directory).
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with_all = ["compact", "clear_tls_intercept_ca_cert"])]
    pub tls_intercept_ca_cert: Option<PathBuf>,

    /// Remove the custom interception CA certificate path.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact")]
    pub clear_tls_intercept_ca_cert: bool,

    /// Set the interception CA key path (relative to the working directory).
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with_all = ["compact", "clear_tls_intercept_ca_key"])]
    pub tls_intercept_ca_key: Option<PathBuf>,

    /// Remove the custom interception CA key path.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact")]
    pub clear_tls_intercept_ca_key: bool,

    /// Set the interception certificate cache capacity.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact")]
    pub tls_cache_capacity: Option<usize>,

    /// Set the interception certificate validity in hours.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact")]
    pub tls_cache_validity_hours: Option<u64>,

    /// Return an HTTP denial response for blocked requests.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact", num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub http_deny_response: Option<bool>,

    /// Set the HTTP denial message.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with_all = ["compact", "clear_http_deny_message"])]
    pub http_deny_message: Option<String>,

    /// Clear the HTTP denial message override.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact")]
    pub clear_http_deny_message: bool,

    /// Select the HTTP denial response format.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact", value_parser = ["json", "text"])]
    pub http_deny_response_format: Option<String>,
    /// Set the network denial message.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with_all = ["compact", "clear_http_network_deny_message"])]
    pub http_network_deny_message: Option<String>,

    /// Clear the network denial message override.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact")]
    pub clear_http_network_deny_message: bool,
    /// Set the secret denial message.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with_all = ["compact", "clear_http_secret_deny_message"])]
    pub http_secret_deny_message: Option<String>,

    /// Clear the secret denial message override.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact")]
    pub clear_http_secret_deny_message: bool,

    /// Require inspectable authority for hostname allows.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact", num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub net_strict: Option<bool>,

    /// Set the TCP connection cap; zero means unlimited.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with_all = ["compact", "clear_max_tcp_connections"])]
    pub max_tcp_connections: Option<usize>,

    /// Remove the TCP cap override so the deployment default applies.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact")]
    pub clear_max_tcp_connections: bool,

    /// Set the inbound TCP connection cap; zero means unlimited.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with_all = ["compact", "clear_max_inbound_tcp_connections"])]
    pub max_inbound_tcp_connections: Option<usize>,

    /// Remove the inbound TCP cap override so the runtime default applies.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact")]
    pub clear_max_inbound_tcp_connections: bool,

    /// Set the UDP session cap; zero means unlimited.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with_all = ["compact", "clear_max_udp_connections"])]
    pub max_udp_connections: Option<usize>,

    /// Remove the UDP cap override so the deployment default applies.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact")]
    pub clear_max_udp_connections: bool,

    /// Set the published TCP listener queue size.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with_all = ["compact", "clear_tcp_accept_queue_size"])]
    pub tcp_accept_queue_size: Option<u32>,

    /// Clear the published TCP listener queue size override.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact")]
    pub clear_tcp_accept_queue_size: bool,

    /// Replace NAT64 /96 prefixes (repeatable).
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with_all = ["compact", "clear_net_nat64_prefix"])]
    pub net_nat64_prefix: Vec<ipnetwork::Ipv6Network>,

    /// Empty NAT64 /96 prefixes.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact")]
    pub clear_net_nat64_prefix: bool,

    /// Copy the host trusted root CAs into the guest at boot.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact", num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub trust_host_cas: Option<bool>,

    /// Replace the outbound proxy (http://, socks4://, or socks5://).
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with_all = ["compact", "clear_proxy"])]
    pub proxy: Option<String>,

    /// Remove the outbound proxy.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact")]
    pub clear_proxy: bool,

    /// Set the SOCKS4 user ID.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact", requires = "proxy")]
    pub socks4_user_id: Option<String>,

    /// Set the SOCKS5 username.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact", requires_all = ["proxy", "socks5_password_env"])]
    pub socks5_username: Option<String>,

    /// Read the SOCKS5 password from this host environment variable.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact", requires_all = ["proxy", "socks5_username"])]
    pub socks5_password_env: Option<String>,

    /// Set the HTTP CONNECT username.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact", requires_all = ["proxy", "http_connect_password_env"])]
    pub http_connect_username: Option<String>,

    /// Read the HTTP CONNECT password from this host environment variable.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact", requires_all = ["proxy", "http_connect_username"])]
    pub http_connect_password_env: Option<String>,

    /// Remove all network rate limits.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact")]
    pub clear_net_rate_limiter: bool,

    /// Remove all egress rate limits.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with_all = ["compact", "clear_net_rate_limiter"])]
    pub clear_net_egress: bool,

    /// Set egress bandwidth as SIZE[/DURATION].
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with_all = ["compact", "clear_net_rate_limiter", "clear_net_egress", "clear_net_egress_bandwidth"])]
    pub net_egress_bandwidth: Option<String>,

    /// Set the egress bandwidth startup burst.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact", requires = "net_egress_bandwidth")]
    pub net_egress_bandwidth_burst: Option<String>,

    /// Remove the egress bandwidth limit.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with_all = ["compact", "clear_net_rate_limiter", "clear_net_egress"])]
    pub clear_net_egress_bandwidth: bool,

    /// Set egress ops as COUNT[/DURATION].
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with_all = ["compact", "clear_net_rate_limiter", "clear_net_egress", "clear_net_egress_ops"])]
    pub net_egress_ops: Option<String>,

    /// Set the egress ops startup burst.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact", requires = "net_egress_ops")]
    pub net_egress_ops_burst: Option<u64>,

    /// Remove the egress ops limit.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with_all = ["compact", "clear_net_rate_limiter", "clear_net_egress"])]
    pub clear_net_egress_ops: bool,

    /// Remove all ingress rate limits.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with_all = ["compact", "clear_net_rate_limiter"])]
    pub clear_net_ingress: bool,

    /// Set ingress bandwidth as SIZE[/DURATION].
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with_all = ["compact", "clear_net_rate_limiter", "clear_net_ingress", "clear_net_ingress_bandwidth"])]
    pub net_ingress_bandwidth: Option<String>,

    /// Set the ingress bandwidth startup burst.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact", requires = "net_ingress_bandwidth")]
    pub net_ingress_bandwidth_burst: Option<String>,

    /// Remove the ingress bandwidth limit.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with_all = ["compact", "clear_net_rate_limiter", "clear_net_ingress"])]
    pub clear_net_ingress_bandwidth: bool,

    /// Set ingress ops as COUNT[/DURATION].
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with_all = ["compact", "clear_net_rate_limiter", "clear_net_ingress", "clear_net_ingress_ops"])]
    pub net_ingress_ops: Option<String>,

    /// Set the ingress ops startup burst.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with = "compact", requires = "net_ingress_ops")]
    pub net_ingress_ops_burst: Option<u64>,

    /// Remove the ingress ops limit.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with_all = ["compact", "clear_net_rate_limiter", "clear_net_ingress"])]
    pub clear_net_ingress_ops: bool,

    /// Replace all published ports (repeatable `[BIND:]HOST:GUEST[/tcp|udp]`).
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with_all = ["compact", "clear_ports", "port_add", "ports_remove", "ports"])]
    pub port_replace: Vec<String>,

    /// Remove all published ports.
    #[cfg(feature = "net")]
    #[arg(long, conflicts_with_all = ["compact", "port_replace", "port_add", "ports_remove", "ports"])]
    pub clear_ports: bool,

    /// Show the plan without applying anything.
    #[arg(long)]
    pub dry_run: bool,

    /// Save changes for the next start without mutating a running VM.
    #[arg(long, conflicts_with = "restart")]
    pub next_start: bool,

    /// Restart if needed so restart-required changes become active now.
    #[arg(long)]
    pub restart: bool,

    /// Wait for this command's live resizes, or the current operations when no target is changed.
    #[arg(long, conflicts_with_all = ["dry_run", "next_start", "compact"])]
    pub wait: bool,

    /// Resize wait budget in seconds (default 60; 0 checks once).
    #[arg(short = 't', long, requires = "wait", value_name = "SECS")]
    pub timeout: Option<u64>,

    /// Output format.
    #[arg(long, value_name = "FORMAT", value_enum)]
    pub format: Option<OutputFormat>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl ModifyArgs {
    /// Prepare the request and include configuration conflicts in its plan.
    async fn plan(
        &self,
        handle: &SandboxRecord,
    ) -> anyhow::Result<(SandboxModificationBuilder, SandboxModificationPlan)> {
        let mut builder = handle.modify();
        if self.next_start {
            builder = builder.next_start();
        } else if self.restart {
            builder = builder.restart();
        }
        builder = apply_resource_args(builder, self)?;
        builder = apply_spec_args(builder, self)?;
        builder = apply_mount_args(builder, self)?;
        builder = apply_secret_args(builder, self)?;
        let (builder, conflicts) = apply_network_args(builder, self, handle)?;
        let mut plan = builder.clone().dry_run().await?;
        plan.conflicts.extend(conflicts);
        Ok((builder, plan))
    }
}

#[cfg(feature = "net")]
impl ModifyArgs {
    /// Normalize port flags into exact network edits while retaining -p upserts.
    fn apply_port_settings(
        &self,
        patch: &mut NetworkModification,
        handle: &SandboxRecord,
    ) -> anyhow::Result<Vec<ModificationConflict>> {
        let mut conflicts = Vec::new();
        let mut conflict = |message: String| {
            conflicts.push(ModificationConflict {
                field: "network.ports".into(),
                message,
            })
        };
        let ports = |values: &[String]| -> anyhow::Result<Vec<PublishedPortSpec>> {
            let mut ports = Vec::new();
            for value in values {
                for port in common::parse_port_mapping(value)? {
                    ports.push(PublishedPortSpec {
                        host_port: port.host_port,
                        guest_port: port.guest_port,
                        host_bind: port.host_bind.to_string(),
                        protocol: match port.protocol {
                            PortProtocol::Tcp => SandboxPortProtocol::Tcp,
                            PortProtocol::Udp => SandboxPortProtocol::Udp,
                        },
                    });
                }
            }
            Ok(ports)
        };

        if !self.port_replace.is_empty() {
            patch.ports_replace = Some(ports(&self.port_replace)?);
        }
        if self.clear_ports {
            patch.ports_replace = Some(Vec::new());
        }

        if !self.port_add.is_empty() {
            patch
                .ports_add
                .get_or_insert_with(Vec::new)
                .extend(ports(&self.port_add)?);
        }

        let same_endpoint = |a: &PublishedPortSpec, b: &PublishedPortSpec| {
            a.host_bind.parse::<IpAddr>().ok() == b.host_bind.parse::<IpAddr>().ok()
                && a.host_port == b.host_port
                && a.protocol == b.protocol
        };
        let config = handle.config()?;
        let active = if !self.ports_remove.is_empty()
            && !self.next_start
            && matches!(
                handle.status_snapshot(),
                microsandbox::sandbox::SandboxStatus::Running
                    | microsandbox::sandbox::SandboxStatus::Draining
            ) {
            // Match the planner: an unreadable snapshot is treated as unavailable.
            handle.active_config().ok().flatten()
        } else {
            None
        };
        for value in &self.ports_remove {
            let mappings = if common::parse_port_mapping(value).is_ok() {
                ports(std::slice::from_ref(value))?
            } else {
                let (endpoint, protocol) = value.split_once('/').unwrap_or((value, "tcp"));
                let keys = ports(&[format!("{endpoint}:1/{protocol}")])?;
                let mut mappings = Vec::new();
                for key in keys {
                    let matches: Vec<_> = config
                        .spec
                        .network
                        .ports
                        .iter()
                        .chain(active.iter().flat_map(|config| &config.spec.network.ports))
                        .filter(|port| same_endpoint(port, &key))
                        .cloned()
                        .collect();
                    if matches.is_empty() {
                        conflict(format!(
                            "--port-rm {value}: no published port at this endpoint"
                        ));
                    }
                    mappings.extend(matches);
                }
                mappings
            };
            patch
                .ports_remove
                .get_or_insert_with(Vec::new)
                .extend(mappings);
        }

        // -p keeps its upsert semantics; normalize it to the same exact edits as
        // --port-add and both --port-rm forms before handing the patch to the SDK.
        let mut upserts = Vec::new();
        for port in ports(&self.ports)? {
            if port.host_port == 0 || port.guest_port == 0 {
                conflict(
                    "published ports require an IP address and nonzero host and guest ports".into(),
                );
            }
            upserts.retain(|existing| !same_endpoint(existing, &port));
            upserts.push(port);
        }
        for port in upserts {
            if patch
                .ports_remove
                .iter()
                .flatten()
                .any(|removed| same_endpoint(removed, &port))
            {
                conflict(
                    "--port cannot set an endpoint also removed by --port-rm or --net-conf".into(),
                );
            }
            let previous = config
                .spec
                .network
                .ports
                .iter()
                .filter(|existing| {
                    same_endpoint(existing, &port) && existing.guest_port != port.guest_port
                })
                .cloned();
            patch
                .ports_remove
                .get_or_insert_with(Vec::new)
                .extend(previous);
            patch.ports_add.get_or_insert_with(Vec::new).push(port);
        }
        Ok(conflicts)
    }

    /// Overlay explicit flags on the file patch without replacing omitted sibling settings.
    fn apply_network_settings(&self, patch: &mut NetworkModification) -> anyhow::Result<()> {
        let mut interface = patch.interface.take().unwrap_or_default();
        let mut dns = patch.dns.take().unwrap_or_default();
        let mut tls = patch.tls.take().unwrap_or_default();
        let mut ca = tls.intercept_ca.take().unwrap_or_default();
        let mut cache = tls.cache.take().unwrap_or_default();
        let mut http = patch.http.take().unwrap_or_default();
        if let Some(value) = &self.net_enabled {
            patch.enabled = Some(*value);
        }
        if let Some(value) = &self.net_mac {
            interface.mac = Some(Some(parse_mac(value)?));
        }
        if self.clear_net_mac {
            interface.mac = Some(None);
        }
        if let Some(value) = &self.net_mtu {
            interface.mtu = Some(Some(*value));
        }
        if self.clear_net_mtu {
            interface.mtu = Some(None);
        }
        if let Some(value) = &self.net_ipv4_address {
            interface.ipv4_address = Some(Some(*value));
        }
        if self.clear_net_ipv4_address {
            interface.ipv4_address = Some(None);
        }
        if let Some(value) = &self.net_ipv4_pool {
            interface.ipv4_pool = Some(Some(*value));
        }
        if self.clear_net_ipv4_pool {
            interface.ipv4_pool = Some(None);
        }
        if let Some(value) = &self.net_ipv6_address {
            interface.ipv6_address = Some(Some(*value));
        }
        if self.clear_net_ipv6_address {
            interface.ipv6_address = Some(None);
        }
        if let Some(value) = &self.net_ipv6_pool {
            interface.ipv6_pool = Some(Some(*value));
        }
        if self.clear_net_ipv6_pool {
            interface.ipv6_pool = Some(None);
        }
        if let Some(value) = &self.dns_rebind_protection {
            dns.rebind_protection = Some(*value);
        }
        if !self.dns_nameserver.is_empty() {
            dns.nameservers = Some(self.dns_nameserver.clone());
        }
        if self.clear_dns_nameserver {
            dns.nameservers = Some(Vec::new());
        }
        if let Some(value) = &self.dns_query_timeout_ms {
            dns.query_timeout_ms = Some(*value);
        }
        if let Some(value) = &self.tls_intercept {
            tls.enabled = Some(*value);
        }
        if let Some(value) = &self.tls_verify_upstream {
            tls.verify_upstream = Some(*value);
        }
        if let Some(value) = &self.tls_block_quic {
            tls.block_quic_on_intercept = Some(*value);
        }
        if !self.tls_intercept_port.is_empty() {
            tls.intercepted_ports = Some(self.tls_intercept_port.clone());
        }
        if self.clear_tls_intercept_port {
            tls.intercepted_ports = Some(Vec::new());
        }
        if !self.tls_bypass.is_empty() {
            tls.bypass = Some(self.tls_bypass.clone());
        }
        if self.clear_tls_bypass {
            tls.bypass = Some(Vec::new());
        }
        if !self.tls_upstream_ca_cert.is_empty() {
            tls.upstream_ca_cert = Some(self.tls_upstream_ca_cert.clone());
        }
        if self.clear_tls_upstream_ca_cert {
            tls.upstream_ca_cert = Some(Vec::new());
        }
        if !self.tls_upstream_ca_cert_for.is_empty() {
            tls.scoped_upstream_ca_cert = Some(
                self.tls_upstream_ca_cert_for
                    .iter()
                    .map(|spec| {
                        let (pattern, path) = common::parse_scoped_upstream_ca_cert(spec)?;
                        Ok(microsandbox_types::ScopedUpstreamCaCert { pattern, path })
                    })
                    .collect::<anyhow::Result<Vec<_>>>()?,
            );
        }
        if self.clear_tls_upstream_ca_cert_for {
            tls.scoped_upstream_ca_cert = Some(Vec::new());
        }
        if !self.tls_verify_upstream_for.is_empty() {
            tls.scoped_verify_upstream = Some(
                self.tls_verify_upstream_for
                    .iter()
                    .map(|spec| parse_scoped_verification(spec))
                    .collect::<anyhow::Result<Vec<_>>>()?,
            );
        }
        if self.clear_tls_verify_upstream_for {
            tls.scoped_verify_upstream = Some(Vec::new());
        }
        if let Some(value) = &self.tls_intercept_ca_cert {
            ca.cert_path = Some(Some(value.clone()));
        }
        if self.clear_tls_intercept_ca_cert {
            ca.cert_path = Some(None);
        }
        if let Some(value) = &self.tls_intercept_ca_key {
            ca.key_path = Some(Some(value.clone()));
        }
        if self.clear_tls_intercept_ca_key {
            ca.key_path = Some(None);
        }
        if let Some(value) = &self.tls_cache_capacity {
            cache.capacity = Some(*value);
        }
        if let Some(value) = &self.tls_cache_validity_hours {
            cache.validity_hours = Some(*value);
        }
        if let Some(value) = &self.http_deny_response {
            http.deny_response = Some(*value);
        }
        if let Some(value) = &self.http_deny_message {
            http.deny_message = Some(Some(value.clone()));
        }
        if self.clear_http_deny_message {
            http.deny_message = Some(None);
        }
        if let Some(format) = &self.http_deny_response_format {
            http.deny_response_format = Some(serde_json::from_value(serde_json::Value::String(
                format.clone(),
            ))?);
        }
        if let Some(value) = &self.http_network_deny_message {
            http.network_deny_message = Some(Some(value.clone()));
        }
        if self.clear_http_network_deny_message {
            http.network_deny_message = Some(None);
        }
        if let Some(value) = &self.http_secret_deny_message {
            http.secret_deny_message = Some(Some(value.clone()));
        }
        if self.clear_http_secret_deny_message {
            http.secret_deny_message = Some(None);
        }
        if let Some(value) = &self.net_strict {
            patch.strict = Some(*value);
        }
        if let Some(value) = &self.max_tcp_connections {
            patch.max_tcp_connections = Some(Some(*value));
        }
        if self.clear_max_tcp_connections {
            patch.max_tcp_connections = Some(None);
        }
        if let Some(value) = &self.max_inbound_tcp_connections {
            patch.max_inbound_tcp_connections = Some(Some(*value));
        }
        if self.clear_max_inbound_tcp_connections {
            patch.max_inbound_tcp_connections = Some(None);
        }
        if let Some(value) = &self.max_udp_connections {
            patch.max_udp_connections = Some(Some(*value));
        }
        if self.clear_max_udp_connections {
            patch.max_udp_connections = Some(None);
        }
        if let Some(value) = &self.tcp_accept_queue_size {
            patch.tcp_accept_queue_size = Some(Some(*value));
        }
        if self.clear_tcp_accept_queue_size {
            patch.tcp_accept_queue_size = Some(None);
        }
        if !self.net_nat64_prefix.is_empty() {
            patch.nat64_prefixes = Some(self.net_nat64_prefix.clone());
        }
        if self.clear_net_nat64_prefix {
            patch.nat64_prefixes = Some(Vec::new());
        }
        if let Some(value) = &self.trust_host_cas {
            patch.trust_host_cas = Some(*value);
        }
        if !interface.is_empty() {
            patch.interface = Some(interface);
        }
        if !dns.is_empty() {
            patch.dns = Some(dns);
        }
        if !ca.is_empty() {
            tls.intercept_ca = Some(ca);
        }
        if !cache.is_empty() {
            tls.cache = Some(cache);
        }
        if !tls.is_empty() {
            patch.tls = Some(tls);
        }
        if !http.is_empty() {
            patch.http = Some(http);
        }
        if self.proxy.is_some() {
            let options = common::SandboxOpts {
                proxy: self.proxy.clone(),
                socks4_user_id: self.socks4_user_id.clone(),
                socks5_username: self.socks5_username.clone(),
                socks5_password_env: self.socks5_password_env.clone(),
                http_connect_username: self.http_connect_username.clone(),
                http_connect_password_env: self.http_connect_password_env.clone(),
                ..Default::default()
            };
            patch.outbound_proxy = Some(
                options
                    .build_outbound_proxy()?
                    .map(|proxy| {
                        Ok(match proxy {
                            EngineProxy::HttpConnect { address, .. } => {
                                OutboundProxy::HttpConnect {
                                    address: address.to_string(),
                                    credentials: self
                                        .http_connect_username
                                        .as_ref()
                                        .zip(self.http_connect_password_env.as_ref())
                                        .map(|(username, var)| HttpConnectCredentials {
                                            username: username.clone(),
                                            password: SecretSource::Env { var: var.clone() },
                                        }),
                                }
                            }
                            EngineProxy::Socks4 { address, user_id } => OutboundProxy::Socks4 {
                                address: address.to_string(),
                                user_id,
                            },
                            EngineProxy::Socks5 { address, .. } => OutboundProxy::Socks5 {
                                address: address.to_string(),
                                credentials: self
                                    .socks5_username
                                    .as_ref()
                                    .zip(self.socks5_password_env.as_ref())
                                    .map(|(username, var)| Socks5Credentials {
                                        username: username.clone(),
                                        password: SecretSource::Env { var: var.clone() },
                                    }),
                            },
                            _ => anyhow::bail!("unsupported outbound proxy protocol"),
                        })
                    })
                    .transpose()?,
            );
        }
        if self.clear_proxy {
            patch.outbound_proxy = Some(None);
        }
        if self.clear_net_egress {
            patch
                .rate_limiter
                .get_or_insert_with(Default::default)
                .get_or_insert_with(Default::default)
                .egress = Some(None);
        }
        if let Some(spec) = &self.net_egress_bandwidth {
            let (size, refill) = common::parse_rate("--net-egress-bandwidth", spec, |s| {
                ui::parse_size_bytes(s).map_err(anyhow::Error::msg)
            })?;
            let bucket = microsandbox_types::TokenBucketConfig {
                size,
                refill_time_ms: refill.as_millis().try_into()?,
                one_time_burst: self
                    .net_egress_bandwidth_burst
                    .as_deref()
                    .map(ui::parse_size_bytes)
                    .transpose()
                    .map_err(anyhow::Error::msg)?
                    .unwrap_or(0),
            };
            let limits = patch
                .rate_limiter
                .get_or_insert_with(Default::default)
                .get_or_insert_with(Default::default);
            let direction = limits
                .egress
                .get_or_insert_with(Default::default)
                .get_or_insert_with(Default::default);
            direction.bandwidth = Some(Some(bucket));
        }
        if self.clear_net_egress_bandwidth {
            let limits = patch
                .rate_limiter
                .get_or_insert_with(Default::default)
                .get_or_insert_with(Default::default);
            let direction = limits
                .egress
                .get_or_insert_with(Default::default)
                .get_or_insert_with(Default::default);
            direction.bandwidth = Some(None);
        }
        if let Some(spec) = &self.net_egress_ops {
            let (size, refill) = common::parse_rate("--net-egress-ops", spec, |s| {
                s.parse::<u64>().map_err(anyhow::Error::from)
            })?;
            let bucket = microsandbox_types::TokenBucketConfig {
                size,
                refill_time_ms: refill.as_millis().try_into()?,
                one_time_burst: self.net_egress_ops_burst.unwrap_or(0),
            };
            let limits = patch
                .rate_limiter
                .get_or_insert_with(Default::default)
                .get_or_insert_with(Default::default);
            let direction = limits
                .egress
                .get_or_insert_with(Default::default)
                .get_or_insert_with(Default::default);
            direction.ops = Some(Some(bucket));
        }
        if self.clear_net_egress_ops {
            let limits = patch
                .rate_limiter
                .get_or_insert_with(Default::default)
                .get_or_insert_with(Default::default);
            let direction = limits
                .egress
                .get_or_insert_with(Default::default)
                .get_or_insert_with(Default::default);
            direction.ops = Some(None);
        }
        if self.clear_net_ingress {
            patch
                .rate_limiter
                .get_or_insert_with(Default::default)
                .get_or_insert_with(Default::default)
                .ingress = Some(None);
        }
        if let Some(spec) = &self.net_ingress_bandwidth {
            let (size, refill) = common::parse_rate("--net-ingress-bandwidth", spec, |s| {
                ui::parse_size_bytes(s).map_err(anyhow::Error::msg)
            })?;
            let bucket = microsandbox_types::TokenBucketConfig {
                size,
                refill_time_ms: refill.as_millis().try_into()?,
                one_time_burst: self
                    .net_ingress_bandwidth_burst
                    .as_deref()
                    .map(ui::parse_size_bytes)
                    .transpose()
                    .map_err(anyhow::Error::msg)?
                    .unwrap_or(0),
            };
            let limits = patch
                .rate_limiter
                .get_or_insert_with(Default::default)
                .get_or_insert_with(Default::default);
            let direction = limits
                .ingress
                .get_or_insert_with(Default::default)
                .get_or_insert_with(Default::default);
            direction.bandwidth = Some(Some(bucket));
        }
        if self.clear_net_ingress_bandwidth {
            let limits = patch
                .rate_limiter
                .get_or_insert_with(Default::default)
                .get_or_insert_with(Default::default);
            let direction = limits
                .ingress
                .get_or_insert_with(Default::default)
                .get_or_insert_with(Default::default);
            direction.bandwidth = Some(None);
        }
        if let Some(spec) = &self.net_ingress_ops {
            let (size, refill) = common::parse_rate("--net-ingress-ops", spec, |s| {
                s.parse::<u64>().map_err(anyhow::Error::from)
            })?;
            let bucket = microsandbox_types::TokenBucketConfig {
                size,
                refill_time_ms: refill.as_millis().try_into()?,
                one_time_burst: self.net_ingress_ops_burst.unwrap_or(0),
            };
            let limits = patch
                .rate_limiter
                .get_or_insert_with(Default::default)
                .get_or_insert_with(Default::default);
            let direction = limits
                .ingress
                .get_or_insert_with(Default::default)
                .get_or_insert_with(Default::default);
            direction.ops = Some(Some(bucket));
        }
        if self.clear_net_ingress_ops {
            let limits = patch
                .rate_limiter
                .get_or_insert_with(Default::default)
                .get_or_insert_with(Default::default);
            let direction = limits
                .ingress
                .get_or_insert_with(Default::default)
                .get_or_insert_with(Default::default);
            direction.ops = Some(None);
        }
        if self.clear_net_rate_limiter {
            patch.rate_limiter = Some(None);
        }
        Ok(())
    }

    /// Include network flags when suggesting a restart or next-start retry.
    fn render_network_settings(&self, rendered: &mut Vec<String>) {
        if let Some(value) = &self.net_enabled {
            rendered.push(format!("--net-enabled={}", shell_value(&value.to_string())));
        }
        if let Some(value) = &self.net_mac {
            rendered.push(format!("--net-mac {}", shell_value(&value.to_string())));
        }
        if self.clear_net_mac {
            rendered.push("--clear-net-mac".into());
        }
        if let Some(value) = &self.net_mtu {
            rendered.push(format!("--net-mtu {}", shell_value(&value.to_string())));
        }
        if self.clear_net_mtu {
            rendered.push("--clear-net-mtu".into());
        }
        if let Some(value) = &self.net_ipv4_address {
            rendered.push(format!(
                "--net-ipv4-address {}",
                shell_value(&value.to_string())
            ));
        }
        if self.clear_net_ipv4_address {
            rendered.push("--clear-net-ipv4-address".into());
        }
        if let Some(value) = &self.net_ipv4_pool {
            rendered.push(format!(
                "--net-ipv4-pool {}",
                shell_value(&value.to_string())
            ));
        }
        if self.clear_net_ipv4_pool {
            rendered.push("--clear-net-ipv4-pool".into());
        }
        if let Some(value) = &self.net_ipv6_address {
            rendered.push(format!(
                "--net-ipv6-address {}",
                shell_value(&value.to_string())
            ));
        }
        if self.clear_net_ipv6_address {
            rendered.push("--clear-net-ipv6-address".into());
        }
        if let Some(value) = &self.net_ipv6_pool {
            rendered.push(format!(
                "--net-ipv6-pool {}",
                shell_value(&value.to_string())
            ));
        }
        if self.clear_net_ipv6_pool {
            rendered.push("--clear-net-ipv6-pool".into());
        }
        if let Some(value) = &self.dns_rebind_protection {
            rendered.push(format!(
                "--dns-rebind-protection={}",
                shell_value(&value.to_string())
            ));
        }
        for value in &self.dns_nameserver {
            rendered.push(format!(
                "--dns-nameserver {}",
                shell_value(&value.to_string())
            ));
        }
        if self.clear_dns_nameserver {
            rendered.push("--clear-dns-nameserver".into());
        }
        if let Some(value) = &self.dns_query_timeout_ms {
            rendered.push(format!(
                "--dns-query-timeout-ms {}",
                shell_value(&value.to_string())
            ));
        }
        if let Some(value) = &self.tls_intercept {
            rendered.push(format!(
                "--tls-intercept={}",
                shell_value(&value.to_string())
            ));
        }
        if let Some(value) = &self.tls_verify_upstream {
            rendered.push(format!(
                "--tls-verify-upstream={}",
                shell_value(&value.to_string())
            ));
        }
        if let Some(value) = &self.tls_block_quic {
            rendered.push(format!(
                "--tls-block-quic={}",
                shell_value(&value.to_string())
            ));
        }
        for value in &self.tls_intercept_port {
            rendered.push(format!(
                "--tls-intercept-port {}",
                shell_value(&value.to_string())
            ));
        }
        if self.clear_tls_intercept_port {
            rendered.push("--clear-tls-intercept-port".into());
        }
        for value in &self.tls_bypass {
            rendered.push(format!("--tls-bypass {}", shell_value(&value.to_string())));
        }
        if self.clear_tls_bypass {
            rendered.push("--clear-tls-bypass".into());
        }
        for value in &self.tls_upstream_ca_cert {
            rendered.push(format!(
                "--tls-upstream-ca-cert {}",
                shell_value(&value.display().to_string())
            ));
        }
        if self.clear_tls_upstream_ca_cert {
            rendered.push("--clear-tls-upstream-ca-cert".into());
        }
        for value in &self.tls_upstream_ca_cert_for {
            rendered.push(format!(
                "--tls-upstream-ca-cert-for {}",
                shell_value(&value.to_string())
            ));
        }
        if self.clear_tls_upstream_ca_cert_for {
            rendered.push("--clear-tls-upstream-ca-cert-for".into());
        }
        for value in &self.tls_verify_upstream_for {
            rendered.push(format!(
                "--tls-verify-upstream-for {}",
                shell_value(&value.to_string())
            ));
        }
        if self.clear_tls_verify_upstream_for {
            rendered.push("--clear-tls-verify-upstream-for".into());
        }
        if let Some(value) = &self.tls_intercept_ca_cert {
            rendered.push(format!(
                "--tls-intercept-ca-cert {}",
                shell_value(&value.display().to_string())
            ));
        }
        if self.clear_tls_intercept_ca_cert {
            rendered.push("--clear-tls-intercept-ca-cert".into());
        }
        if let Some(value) = &self.tls_intercept_ca_key {
            rendered.push(format!(
                "--tls-intercept-ca-key {}",
                shell_value(&value.display().to_string())
            ));
        }
        if self.clear_tls_intercept_ca_key {
            rendered.push("--clear-tls-intercept-ca-key".into());
        }
        if let Some(value) = &self.tls_cache_capacity {
            rendered.push(format!(
                "--tls-cache-capacity {}",
                shell_value(&value.to_string())
            ));
        }
        if let Some(value) = &self.tls_cache_validity_hours {
            rendered.push(format!(
                "--tls-cache-validity-hours {}",
                shell_value(&value.to_string())
            ));
        }
        if let Some(value) = &self.http_deny_response {
            rendered.push(format!(
                "--http-deny-response={}",
                shell_value(&value.to_string())
            ));
        }
        if let Some(value) = &self.http_deny_message {
            rendered.push(format!(
                "--http-deny-message {}",
                shell_value(&value.to_string())
            ));
        }
        if self.clear_http_deny_message {
            rendered.push("--clear-http-deny-message".into());
        }
        if let Some(format) = &self.http_deny_response_format {
            rendered.push(format!(
                "--http-deny-response-format {}",
                shell_value(format)
            ));
        }
        if let Some(value) = &self.http_network_deny_message {
            rendered.push(format!(
                "--http-network-deny-message {}",
                shell_value(&value.to_string())
            ));
        }
        if self.clear_http_network_deny_message {
            rendered.push("--clear-http-network-deny-message".into());
        }
        if let Some(value) = &self.http_secret_deny_message {
            rendered.push(format!(
                "--http-secret-deny-message {}",
                shell_value(&value.to_string())
            ));
        }
        if self.clear_http_secret_deny_message {
            rendered.push("--clear-http-secret-deny-message".into());
        }
        if let Some(value) = &self.net_strict {
            rendered.push(format!("--net-strict={}", shell_value(&value.to_string())));
        }
        if let Some(value) = &self.max_tcp_connections {
            rendered.push(format!(
                "--max-tcp-connections {}",
                shell_value(&value.to_string())
            ));
        }
        if self.clear_max_tcp_connections {
            rendered.push("--clear-max-tcp-connections".into());
        }
        if let Some(value) = &self.max_inbound_tcp_connections {
            rendered.push(format!(
                "--max-inbound-tcp-connections {}",
                shell_value(&value.to_string())
            ));
        }
        if self.clear_max_inbound_tcp_connections {
            rendered.push("--clear-max-inbound-tcp-connections".into());
        }
        if let Some(value) = &self.max_udp_connections {
            rendered.push(format!(
                "--max-udp-connections {}",
                shell_value(&value.to_string())
            ));
        }
        if self.clear_max_udp_connections {
            rendered.push("--clear-max-udp-connections".into());
        }
        if let Some(value) = &self.tcp_accept_queue_size {
            rendered.push(format!(
                "--tcp-accept-queue-size {}",
                shell_value(&value.to_string())
            ));
        }
        if self.clear_tcp_accept_queue_size {
            rendered.push("--clear-tcp-accept-queue-size".into());
        }
        for value in &self.net_nat64_prefix {
            rendered.push(format!(
                "--net-nat64-prefix {}",
                shell_value(&value.to_string())
            ));
        }
        if self.clear_net_nat64_prefix {
            rendered.push("--clear-net-nat64-prefix".into());
        }
        if let Some(value) = &self.trust_host_cas {
            rendered.push(format!(
                "--trust-host-cas={}",
                shell_value(&value.to_string())
            ));
        }
        if let Some(value) = &self.proxy {
            rendered.push(format!("--proxy {}", shell_value(&value.to_string())));
        }
        if self.clear_proxy {
            rendered.push("--clear-proxy".into());
        }
        if let Some(value) = &self.socks4_user_id {
            rendered.push(format!(
                "--socks4-user-id {}",
                shell_value(&value.to_string())
            ));
        }
        if let Some(value) = &self.socks5_username {
            rendered.push(format!(
                "--socks5-username {}",
                shell_value(&value.to_string())
            ));
        }
        if let Some(value) = &self.socks5_password_env {
            rendered.push(format!(
                "--socks5-password-env {}",
                shell_value(&value.to_string())
            ));
        }
        if let Some(value) = &self.http_connect_username {
            rendered.push(format!("--http-connect-username {}", shell_value(value)));
        }
        if let Some(value) = &self.http_connect_password_env {
            rendered.push(format!(
                "--http-connect-password-env {}",
                shell_value(value)
            ));
        }
        if self.clear_net_rate_limiter {
            rendered.push("--clear-net-rate-limiter".into());
        }
        if self.clear_net_egress {
            rendered.push("--clear-net-egress".into());
        }
        if let Some(value) = &self.net_egress_bandwidth {
            rendered.push(format!(
                "--net-egress-bandwidth {}",
                shell_value(&value.to_string())
            ));
        }
        if let Some(value) = &self.net_egress_bandwidth_burst {
            rendered.push(format!(
                "--net-egress-bandwidth-burst {}",
                shell_value(&value.to_string())
            ));
        }
        if self.clear_net_egress_bandwidth {
            rendered.push("--clear-net-egress-bandwidth".into());
        }
        if let Some(value) = &self.net_egress_ops {
            rendered.push(format!(
                "--net-egress-ops {}",
                shell_value(&value.to_string())
            ));
        }
        if let Some(value) = &self.net_egress_ops_burst {
            rendered.push(format!(
                "--net-egress-ops-burst {}",
                shell_value(&value.to_string())
            ));
        }
        if self.clear_net_egress_ops {
            rendered.push("--clear-net-egress-ops".into());
        }
        if self.clear_net_ingress {
            rendered.push("--clear-net-ingress".into());
        }
        if let Some(value) = &self.net_ingress_bandwidth {
            rendered.push(format!(
                "--net-ingress-bandwidth {}",
                shell_value(&value.to_string())
            ));
        }
        if let Some(value) = &self.net_ingress_bandwidth_burst {
            rendered.push(format!(
                "--net-ingress-bandwidth-burst {}",
                shell_value(&value.to_string())
            ));
        }
        if self.clear_net_ingress_bandwidth {
            rendered.push("--clear-net-ingress-bandwidth".into());
        }
        if let Some(value) = &self.net_ingress_ops {
            rendered.push(format!(
                "--net-ingress-ops {}",
                shell_value(&value.to_string())
            ));
        }
        if let Some(value) = &self.net_ingress_ops_burst {
            rendered.push(format!(
                "--net-ingress-ops-burst {}",
                shell_value(&value.to_string())
            ));
        }
        if self.clear_net_ingress_ops {
            rendered.push("--clear-net-ingress-ops".into());
        }
        for value in &self.port_replace {
            rendered.push(format!(
                "--port-replace {}",
                shell_value(&value.to_string())
            ));
        }
        if self.clear_ports {
            rendered.push("--clear-ports".into());
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Parse the colon-separated MAC form used by interface flags.
#[cfg(feature = "net")]
fn parse_mac(value: &str) -> anyhow::Result<[u8; 6]> {
    let bytes = value
        .split(':')
        .map(|part| {
            anyhow::ensure!(
                part.len() == 2,
                "--net-mac requires six hexadecimal octets separated by colons"
            );
            u8::from_str_radix(part, 16).map_err(anyhow::Error::from)
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    bytes.try_into().map_err(|_| {
        anyhow::anyhow!("--net-mac requires six hexadecimal octets separated by colons")
    })
}

/// Parse one explicit verification rule without accepting an implicit boolean.
#[cfg(feature = "net")]
fn parse_scoped_verification(
    value: &str,
) -> anyhow::Result<microsandbox_types::ScopedVerifyUpstream> {
    let (pattern, verify) = value
        .rsplit_once('=')
        .ok_or_else(|| anyhow::anyhow!("--tls-verify-upstream-for expects PATTERN=true|false"))?;
    anyhow::ensure!(
        !pattern.is_empty(),
        "TLS verification pattern must not be empty"
    );
    Ok(microsandbox_types::ScopedVerifyUpstream {
        pattern: pattern.into(),
        verify: verify.parse()?,
    })
}

/// Quote one value in a suggested command without shell expansion.
#[cfg(feature = "net")]
fn shell_value(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

/// Execute the `msb modify` command.
pub async fn run(args: ModifyArgs) -> anyhow::Result<()> {
    let handle = crate::commands::common::sandbox_record(&args.name).await?;
    run_with_handle(args, &handle).await
}

async fn run_with_handle(args: ModifyArgs, handle: &SandboxRecord) -> anyhow::Result<()> {
    let json = args.format == Some(OutputFormat::Json);
    if args.compact {
        let mut compact = handle.compact();
        if let Some(layers) = args.layers {
            compact = compact.layers(layers);
        }
        if let Some(disk) = args.disk {
            compact = compact.disk(disk);
        }
        if args.root_disk_only {
            compact = compact.root_disk_only();
        }
        let result = if args.dry_run {
            compact.dry_run().await?
        } else {
            compact.apply().await?
        };
        if json {
            println!("{}", serde_json::to_string_pretty(&result)?);
        } else {
            println!(
                "{}: {} → {} disk layers ({} selected, {} bytes materialized, {:.2} ms paused)",
                if args.dry_run { "Plan" } else { "Compacted" },
                result.input_layers,
                result.output_layers,
                result.selected_layers,
                result.materialized_bytes,
                result.pause_us as f64 / 1000.0
            );
            for disk in &result.disks {
                println!(
                    "  {}: {} → {} layers ({} selected, {} bytes materialized)",
                    disk.guest_path,
                    disk.input_layers,
                    disk.output_layers,
                    disk.selected_layers,
                    disk.materialized_bytes
                );
            }
        }
        return Ok(());
    }
    let (builder, plan) = args.plan(handle).await?;
    if args.dry_run {
        print_plan(&plan, json)?;
        return Ok(());
    }

    if let Some(blocked) = apply_blocker(&args, &plan) {
        if json {
            println!("{}", serde_json::to_string_pretty(&plan)?);
        } else {
            print_apply_blocker(&blocked);
        }
        return Err(ui::AlreadyRenderedError.into());
    }

    let (mut applied, operations) = if args.wait {
        let result = builder.apply_with_resize_tracking().await?;
        (result.plan, result.resize_operations)
    } else {
        (builder.apply().await?, None)
    };
    let mut resized = false;
    if args.wait && !modification_restarted(&applied) {
        let budget = resize_wait_budget(args.timeout);
        let (result, confirmed) = wait_for_resize(
            handle,
            &applied.resize_status,
            operations.as_deref(),
            budget,
        )
        .await;
        resized = confirmed;
        match result {
            Ok(status) => {
                applied.resize_status = status;
            }
            Err(MicrosandboxError::ResizeTimeout {
                timeout, status, ..
            }) => {
                applied.resize_status = merge_resize_status(applied.resize_status, status);
                print_accepted_resize(&applied, json)?;
                print_resize_timeout(&args.name, timeout);
                return Err(ui::AlreadyRenderedError.into());
            }
            Err(MicrosandboxError::ResizeWait(error)) => {
                // Apply already succeeded. Only replace acknowledgements for resources
                // the waiter actually observed, and keep the full error for stderr.
                applied.resize_status =
                    merge_resize_status(applied.resize_status, error.status.clone());
                print_accepted_resize(&applied, json)?;
                return Err(MicrosandboxError::ResizeWait(error).into());
            }
            Err(MicrosandboxError::Unsupported { .. }) => {
                print_accepted_resize(&applied, json)?;
                print_resize_unsupported(&args.name);
                return Err(ui::AlreadyRenderedError.into());
            }
            Err(error) => return Err(error.into()),
        }
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&applied)?);
    } else {
        print_apply_success(&applied, resized);
    }

    Ok(())
}

/// Restart completion is already awaited by apply. A fresh runtime has no live resize
/// operation to confirm; waiting on its empty history would turn success into failure.
fn modification_restarted(plan: &SandboxModificationPlan) -> bool {
    plan.applied
        && plan.policy == microsandbox::sandbox::ModificationPolicy::Restart
        && matches!(plan.status.as_str(), "running" | "draining")
        && plan_has_restart_required(plan)
}

fn resize_wait_budget(timeout_secs: Option<u64>) -> Duration {
    Duration::from_secs(timeout_secs.unwrap_or(DEFAULT_RESIZE_WAIT_SECS))
}

/// Wait for live resize convergence within one budget, returning whether to confirm a resize.
///
/// The SDK owns the single deadline and operation selection, including reconnect checks.
async fn wait_for_resize(
    handle: &SandboxRecord,
    applied: &[ResourceResizeStatus],
    operations: Option<&[ResizeOperation]>,
    budget: Duration,
) -> (Result<Vec<ResourceResizeStatus>, MicrosandboxError>, bool) {
    if !applied.is_empty() {
        let result = match operations {
            Some(operations) => {
                handle
                    .wait_for_resize_operations(operations, Some(budget))
                    .await
            }
            None => Err(MicrosandboxError::unsupported(
                microsandbox::Operation::SandboxModify,
                microsandbox::UnsupportedReason::NotAvailable(
                    "the selected runtime accepted the resize but cannot track its completion"
                        .into(),
                ),
            )),
        };
        return (result, true);
    }

    // No new live resize: the SDK binds the current IDs once. A separate preliminary
    // read followed by a new wait could otherwise switch to a concurrent request.
    (handle.wait_until_resized_with_timeout(budget).await, false)
}

fn print_accepted_resize(plan: &SandboxModificationPlan, json: bool) -> anyhow::Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(plan)?);
    } else {
        ui::success("Modified", &plan.sandbox);
        print_resize_status(&plan.resize_status);
    }
    Ok(())
}

/// Prefer each observed resource, preserving apply acknowledgement for unread resources.
fn merge_resize_status(
    mut applied: Vec<ResourceResizeStatus>,
    observed: Vec<ResourceResizeStatus>,
) -> Vec<ResourceResizeStatus> {
    for status in observed {
        if let Some(previous) = applied
            .iter_mut()
            .find(|entry| entry.resource == status.resource)
        {
            *previous = status;
        } else {
            applied.push(status);
        }
    }
    applied
}

fn print_resize_timeout(name: &str, timeout: Duration) {
    let title = format!(
        "resize did not converge within {}s",
        timeout.as_secs_f64().round() as u64
    );
    let retry = format!(
        "run `msb modify {name} --wait --timeout 600` to wait for the current resize requests"
    );
    ui::error_with_lines(
        &title,
        &[
            ui::ErrorLine::Cause(
                "the requested resize has not been undone; completion is unconfirmed",
            ),
            ui::ErrorLine::Hint("the guest may still converge"),
            ui::ErrorLine::Hint(&retry),
        ],
    );
}

fn print_resize_unsupported(name: &str) {
    let restart = format!("check runtime and guest support for {name} before waiting again");
    ui::error_with_lines(
        "cannot wait for resize: the running sandbox does not report resize status",
        &[
            ui::ErrorLine::Cause("the modification was accepted; guest completion is unconfirmed"),
            ui::ErrorLine::Hint(&restart),
        ],
    );
}

#[cfg(feature = "net")]
fn apply_network_args(
    builder: SandboxModificationBuilder,
    args: &ModifyArgs,
    handle: &SandboxRecord,
) -> anyhow::Result<(SandboxModificationBuilder, Vec<ModificationConflict>)> {
    let parse = |values: &[String]| -> anyhow::Result<Vec<NetworkRule>> {
        let mut rules = Vec::new();
        for value in values {
            if value.is_empty() {
                continue;
            }
            rules.extend(crate::net_rule::parse_rule_list(value)?);
        }
        Ok(rules)
    };
    let action = |value: Option<&String>| {
        value.map(|value| {
            if value == "allow" {
                NetworkAction::Allow
            } else {
                NetworkAction::Deny
            }
        })
    };
    let mut patch: NetworkModification = match &args.net_conf {
        Some(path) => load_network_modification(Path::new(path))?,
        None => Default::default(),
    };
    args.apply_network_settings(&mut patch)?;
    if let Some(action) = common::parse_violation_action(&args.secret_violation_action)? {
        patch.secret_violation_action = Some(action);
    }
    let conflicts = args.apply_port_settings(&mut patch, handle)?;

    let add = parse(&args.net_rule_add)?;
    let prepend = parse(&args.net_rule_prepend)?;
    let remove = parse(&args.net_rule_remove)?;
    let default_egress = action(
        args.net_default_egress
            .as_ref()
            .or(args.net_default.as_ref()),
    );
    let default_ingress = action(
        args.net_default_ingress
            .as_ref()
            .or(args.net_default.as_ref()),
    );

    let replacement = args
        .net_rules
        .as_ref()
        .map(|rules| parse(std::slice::from_ref(rules)))
        .transpose()?;

    if patch.is_empty()
        && replacement.is_none()
        && add.is_empty()
        && prepend.is_empty()
        && remove.is_empty()
        && default_egress.is_none()
        && default_ingress.is_none()
    {
        return Ok((builder, conflicts));
    }

    // Load the file first: scalar/replacement flags override it; edit flags accumulate.
    Ok((
        builder.network(|mut n| {
            n = n.with_patch(patch);
            if let Some(rules) = replacement {
                n = n.replace_rules(rules);
            }
            for rule in add {
                n = n.add_rule(rule);
            }
            for rule in prepend {
                n = n.prepend_rule(rule);
            }
            for rule in remove {
                n = n.remove_rule(rule);
            }
            if let Some(action) = default_egress {
                n = n.default_egress(action);
            }
            if let Some(action) = default_ingress {
                n = n.default_ingress(action);
            }
            n
        }),
        conflicts,
    ))
}

#[cfg(not(feature = "net"))]
fn apply_network_args(
    builder: SandboxModificationBuilder,
    args: &ModifyArgs,
    _handle: &SandboxRecord,
) -> anyhow::Result<(SandboxModificationBuilder, Vec<ModificationConflict>)> {
    anyhow::ensure!(
        args.secret_violation_action.is_none()
            && args.net_conf.is_none()
            && args.port_add.is_empty()
            && args.ports.is_empty()
            && args.ports_remove.is_empty()
            && args.net_rules.is_none()
            && args.net_rule_add.is_empty()
            && args.net_rule_prepend.is_empty()
            && args.net_rule_remove.is_empty()
            && args.net_default.is_none()
            && args.net_default_egress.is_none()
            && args.net_default_ingress.is_none(),
        "network modification requires a build with networking support"
    );
    Ok((builder, Vec::new()))
}

fn apply_resource_args(
    mut builder: SandboxModificationBuilder,
    args: &ModifyArgs,
) -> anyhow::Result<SandboxModificationBuilder> {
    if let Some(cpus) = args.cpus {
        builder = builder.cpus(cpus);
    }
    if let Some(max_cpus) = args.max_cpus {
        builder = builder.max_cpus(max_cpus);
    }
    if let Some(memory) = &args.memory {
        builder = builder.memory(ui::parse_size_mib(memory).map_err(anyhow::Error::msg)?);
    }
    if let Some(max_memory) = &args.max_memory {
        builder = builder.max_memory(ui::parse_size_mib(max_memory).map_err(anyhow::Error::msg)?);
    }
    if let Some(size) = args.root_disk.as_ref().or(args.oci_upper_size.as_ref()) {
        builder = builder.root_disk_size(ui::parse_size_mib(size).map_err(anyhow::Error::msg)?);
    }
    Ok(builder)
}

fn apply_spec_args(
    mut builder: SandboxModificationBuilder,
    args: &ModifyArgs,
) -> anyhow::Result<SandboxModificationBuilder> {
    for entry in &args.env {
        let (key, value) = parse_key_value(entry, "--env")?;
        builder = builder.env(key, value);
    }
    for key in &args.env_remove {
        builder = builder.remove_env(key);
    }
    for entry in &args.labels {
        let (key, value) = parse_key_value(entry, "--label")?;
        builder = builder.label(key, value);
    }
    for key in &args.label_remove {
        builder = builder.remove_label(key);
    }
    if let Some(workdir) = &args.workdir {
        builder = builder.workdir(workdir);
    }
    Ok(builder)
}

fn apply_mount_args(
    mut builder: SandboxModificationBuilder,
    args: &ModifyArgs,
) -> anyhow::Result<SandboxModificationBuilder> {
    // Same parser as create, so `-v` accepts the same spec and options.
    for entry in &args.volume {
        let (_, mount) = common::volume_mount(entry)?;
        builder = builder.mount(mount.build()?);
    }

    for guest in &args.volume_remove {
        builder = builder.remove_mount(guest);
    }

    Ok(builder)
}

fn apply_secret_args(
    mut builder: SandboxModificationBuilder,
    args: &ModifyArgs,
) -> anyhow::Result<SandboxModificationBuilder> {
    for spec in common::merge_secrets(&args.secrets, "modify")? {
        let name = spec.env_var;
        builder = builder.secret(|mut s| {
            s = s.env(&name).source(SecretSource::Env { var: name.clone() });
            // `None` keeps the secret's current rule.
            if let Some(rule) = spec.substitution {
                s = s.substitution(rule);
            }
            for host in spec.allowed_hosts {
                s = s.allow(host);
            }
            for host in spec.passthrough_hosts {
                s = s.allow_placeholder_for(host);
            }
            s
        });
    }

    for name in &args.secret_remove {
        builder = builder.remove_secret(name);
    }

    Ok(builder)
}

fn print_plan(plan: &SandboxModificationPlan, json: bool) -> anyhow::Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(plan)?);
    } else {
        print_human_plan(plan);
    }
    Ok(())
}

fn print_human_plan(plan: &SandboxModificationPlan) {
    let include_effect = plan_includes_effect(plan);
    let headers = if include_effect {
        vec!["FIELD", "CHANGE", "BEFORE", "AFTER", "EFFECT"]
    } else {
        vec!["FIELD", "CHANGE", "BEFORE", "AFTER"]
    };
    let mut table = ui::Table::new(&headers);

    for change in &plan.changes {
        match change {
            PlannedChange::Config(change) => {
                let mut row = config_row(change);
                if include_effect {
                    row.push(ui::format_disposition(disposition_label(
                        change.disposition,
                    )));
                }
                table.add_row(row);
            }
            PlannedChange::Secret(change) => {
                let mut row = secret_row(change);
                if include_effect {
                    row.push(ui::format_disposition(disposition_label(
                        change.disposition,
                    )));
                }
                table.add_row(row);
            }
        }
    }

    table.print();
    for warning in &plan.warnings {
        ui::warn(&warning_line(warning));
    }
    if include_effect {
        ui::notice("Dry run", "nothing applied");
    } else {
        ui::notice("Dry run", "applies on next start · nothing applied");
    }
}

fn warning_line(warning: &ModificationWarning) -> String {
    format!("{}: {}", warning.field, warning.message)
}

fn apply_blocker(args: &ModifyArgs, plan: &SandboxModificationPlan) -> Option<ApplyBlocker> {
    if let Some(conflict) = plan.conflicts.first() {
        return Some(ApplyBlocker {
            title: format!("cannot modify \"{}\"", plan.sandbox),
            lines: vec![
                BlockerLine::cause(conflict.message.clone()),
                BlockerLine::hint("no changes were applied"),
            ],
        });
    }

    let unsupported = unsupported_apply_lines(plan);
    if !unsupported.is_empty() {
        let mut lines = unsupported
            .into_iter()
            .map(BlockerLine::cause)
            .collect::<Vec<_>>();
        lines.push(BlockerLine::hint("no changes were applied"));
        return Some(ApplyBlocker {
            title: format!("cannot apply this modification to \"{}\" yet", plan.sandbox),
            lines,
        });
    }

    let restart_lines = restart_required_lines(plan);
    if restart_lines.is_empty() {
        return None;
    }

    if args.restart {
        return None;
    }

    let mut lines = restart_lines
        .into_iter()
        .map(BlockerLine::cause)
        .collect::<Vec<_>>();
    let [restart, next_start] = restart_commands(args);
    lines.push(BlockerLine::hint("no changes were applied"));
    lines.push(BlockerLine::hint(format!("run `{restart}` to apply now")));
    lines.push(BlockerLine::hint(format!(
        "run `{next_start}` to save for the next start"
    )));

    Some(ApplyBlocker {
        title: format!("cannot modify \"{}\" without a restart", plan.sandbox),
        lines,
    })
}

fn unsupported_apply_lines(plan: &SandboxModificationPlan) -> Vec<String> {
    let mut lines = Vec::new();

    for change in &plan.changes {
        match change {
            PlannedChange::Config(change) => {
                if matches!(change.disposition, ModificationDisposition::Unsupported) {
                    lines.push(format!("{} is unsupported", change.field));
                }
            }
            PlannedChange::Secret(change) => {
                if matches!(change.disposition, ModificationDisposition::Unsupported) {
                    lines.push(match change.reason.as_deref() {
                        Some(reason) => format!("secret {}: {reason}", change.name),
                        None => format!("secret {} is unsupported", change.name),
                    });
                }
            }
        }
    }

    lines
}

fn restart_required_lines(plan: &SandboxModificationPlan) -> Vec<String> {
    plan.changes
        .iter()
        .filter_map(|change| match change {
            PlannedChange::Config(change)
                if matches!(change.disposition, ModificationDisposition::RequiresRestart) =>
            {
                Some(format!(
                    "{} requires restart: {} -> {}",
                    change.field,
                    visible_plain(change.before.as_deref()),
                    visible_plain(change.after.as_deref())
                ))
            }
            PlannedChange::Secret(change)
                if matches!(change.disposition, ModificationDisposition::RequiresRestart) =>
            {
                Some(format!("secret {} requires restart", change.name))
            }
            _ => None,
        })
        .collect()
}

fn print_apply_blocker(blocked: &ApplyBlocker) {
    let lines = blocked
        .lines
        .iter()
        .map(|line| match line.kind {
            BlockerLineKind::Cause => ui::ErrorLine::Cause(line.text.as_str()),
            BlockerLineKind::Hint => ui::ErrorLine::Hint(line.text.as_str()),
        })
        .collect::<Vec<_>>();

    ui::error_with_lines(&blocked.title, &lines);
}

fn print_apply_success(plan: &SandboxModificationPlan, resized: bool) {
    if plan.policy == microsandbox::sandbox::ModificationPolicy::Restart
        && plan_has_restart_required(plan)
    {
        ui::success("Modified", &plan.sandbox);
        ui::success("Restarted", &plan.sandbox);
    } else {
        let target = if plan.policy == microsandbox::sandbox::ModificationPolicy::NextStart
            && !matches!(plan.status.as_str(), "created" | "stopped" | "crashed")
        {
            format!("{} {}", plan.sandbox, style("(next start)").dim())
        } else {
            plan.sandbox.clone()
        };

        ui::success("Modified", &target);
    }

    if resized && !plan.resize_status.is_empty() {
        ui::success("Resized", &plan.sandbox);
    }

    if should_render_resize_status(&plan.resize_status) {
        print_resize_status(&plan.resize_status);
    }
}

/// Live resize is not necessarily instant: surface the convergence table only
/// when some accepted resize has not fully applied yet.
fn should_render_resize_status(resize_status: &[ResourceResizeStatus]) -> bool {
    resize_status
        .iter()
        .any(|status| status.state != ResourceConvergenceState::Applied)
}

fn print_resize_status(resize_status: &[ResourceResizeStatus]) {
    let mut table = ui::Table::new(&["FIELD", "REQUESTED", "ACTUAL", "ENFORCED", "STATE"]);
    for status in resize_status {
        table.add_row(vec![
            resource_label(status.resource).to_string(),
            status.requested.clone(),
            status.actual.clone(),
            status.enforced.clone(),
            convergence_cell(status.state),
        ]);
    }
    table.print();
}

fn resource_label(resource: ResourceKind) -> &'static str {
    match resource {
        ResourceKind::Cpus => "cpus",
        ResourceKind::Memory => "memory",
    }
}

fn convergence_label(state: ResourceConvergenceState) -> &'static str {
    match state {
        ResourceConvergenceState::Accepted => "accepted",
        ResourceConvergenceState::Converging => "converging",
        ResourceConvergenceState::Applied => "applied",
        ResourceConvergenceState::GuestRefused => "guest-refused",
        ResourceConvergenceState::Failed => "failed",
    }
}

fn convergence_cell(state: ResourceConvergenceState) -> String {
    let label = convergence_label(state);
    match state {
        ResourceConvergenceState::Converging => style(label).dim().to_string(),
        ResourceConvergenceState::GuestRefused | ResourceConvergenceState::Failed => {
            style(label).red().bold().to_string()
        }
        ResourceConvergenceState::Accepted | ResourceConvergenceState::Applied => label.to_string(),
    }
}

fn plan_has_restart_required(plan: &SandboxModificationPlan) -> bool {
    plan.changes.iter().any(|change| match change {
        PlannedChange::Config(change) => {
            matches!(change.disposition, ModificationDisposition::RequiresRestart)
        }
        PlannedChange::Secret(change) => {
            matches!(change.disposition, ModificationDisposition::RequiresRestart)
        }
    })
}

fn config_row(change: &ConfigPlannedChange) -> Vec<String> {
    vec![
        display_field(&change.field).to_string(),
        change_kind_label(change.change).to_string(),
        visible_cell(change.before.as_deref()),
        visible_cell(change.after.as_deref()),
    ]
}

fn secret_row(change: &SecretPlannedChange) -> Vec<String> {
    vec![
        display_field(&change.field).to_string(),
        secret_change_label(change.change).to_string(),
        visible_cell(change.before_ref.as_deref()),
        visible_cell(change.after_ref.as_deref()),
    ]
}

fn display_field(field: &str) -> &str {
    match field {
        "max_cpus" => "max CPUs",
        "max_memory" => "max memory",
        "root_disk_size" => "root disk size",
        field => field,
    }
}

fn visible_cell(value: Option<&str>) -> String {
    value
        .filter(|value| !value.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| style("-").dim().to_string())
}

fn visible_plain(value: Option<&str>) -> String {
    value
        .filter(|value| !value.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| "-".to_string())
}

fn plan_includes_effect(plan: &SandboxModificationPlan) -> bool {
    !matches!(plan.status.as_str(), "created" | "stopped" | "crashed")
}

fn change_kind_label(change: ChangeKind) -> &'static str {
    match change {
        ChangeKind::Added => "added",
        ChangeKind::Updated => "updated",
        ChangeKind::Removed => "removed",
    }
}

fn secret_change_label(change: SecretChangeKind) -> &'static str {
    match change {
        SecretChangeKind::Added => "added",
        SecretChangeKind::Rotated => "rotated",
        SecretChangeKind::Removed => "removed",
        SecretChangeKind::Renamed => "renamed",
        SecretChangeKind::HostsUpdated => "hosts updated",
        SecretChangeKind::PlaceholderUpdated => "placeholder updated",
    }
}

fn disposition_label(disposition: ModificationDisposition) -> &'static str {
    match disposition {
        ModificationDisposition::Live => "live",
        ModificationDisposition::NextStart => "next start",
        ModificationDisposition::RequiresRestart => "requires restart",
        ModificationDisposition::Unsupported => "unsupported",
    }
}

fn parse_key_value(entry: &str, flag: &str) -> anyhow::Result<(String, String)> {
    let Some((key, value)) = entry.split_once('=') else {
        anyhow::bail!("{flag} must be KEY=VALUE");
    };
    if key.is_empty() {
        anyhow::bail!("{flag} key must not be empty");
    }
    Ok((key.to_string(), value.to_string()))
}

fn restart_commands(args: &ModifyArgs) -> [String; 2] {
    let replayed = replayed_args(args);
    [
        format!("msb modify {} {replayed}--restart", args.name),
        format!("msb modify {} {replayed}--next-start", args.name),
    ]
}

fn replayed_args(args: &ModifyArgs) -> String {
    let mut rendered = Vec::new();

    if let Some(cpus) = args.cpus {
        rendered.push(format!("--cpus {cpus}"));
    }
    if let Some(max_cpus) = args.max_cpus {
        rendered.push(format!("--max-cpus {max_cpus}"));
    }
    if let Some(memory) = &args.memory {
        rendered.push(format!("--memory {memory}"));
    }
    if let Some(max_memory) = &args.max_memory {
        rendered.push(format!("--max-memory {max_memory}"));
    }
    if let Some(size) = &args.root_disk {
        rendered.push(format!("--root-disk {size}"));
    }
    if let Some(size) = &args.oci_upper_size {
        rendered.push(format!("--oci-upper-size {size}"));
    }
    for entry in &args.env {
        rendered.push(format!("--env {entry}"));
    }
    for key in &args.env_remove {
        rendered.push(format!("--env-rm {key}"));
    }
    for entry in &args.labels {
        rendered.push(format!("--label {entry}"));
    }
    for key in &args.label_remove {
        rendered.push(format!("--label-rm {key}"));
    }
    if let Some(workdir) = &args.workdir {
        rendered.push(format!("--workdir {workdir}"));
    }
    for entry in &args.volume {
        rendered.push(format!("--volume {}", common::hint_quote(entry)));
    }
    for guest in &args.volume_remove {
        rendered.push(format!("--volume-rm {}", common::hint_quote(guest)));
    }
    for secret in &args.secrets {
        // Only accepted flags are echoed; parsing rejects inline values.
        let sanitized = match common::parse_secret(secret, "modify") {
            Ok(_) => common::hint_quote(secret),
            Err(_) => "<secret>".to_string(),
        };
        rendered.push(format!("--secret {sanitized}"));
    }
    for secret in &args.secret_remove {
        rendered.push(format!("--secret-rm {secret}"));
    }

    for port in &args.ports {
        rendered.push(format!("--port {port}"));
    }
    for port in &args.ports_remove {
        rendered.push(format!("--port-rm {port}"));
    }

    for (flag, values) in [
        ("--port-add", &args.port_add),
        ("--net-rule-add", &args.net_rule_add),
        ("--net-rule-prepend", &args.net_rule_prepend),
        ("--net-rule-rm", &args.net_rule_remove),
    ] {
        for value in values {
            rendered.push(format!("{flag} '{}'", value.replace('\'', "'\"'\"'")));
        }
    }
    for (flag, value) in [
        ("--secret-violation-action", &args.secret_violation_action),
        ("--net-conf", &args.net_conf),
        ("--net-rules", &args.net_rules),
        ("--net-default", &args.net_default),
        ("--net-default-egress", &args.net_default_egress),
        ("--net-default-ingress", &args.net_default_ingress),
    ] {
        if let Some(value) = value {
            rendered.push(format!("{flag} '{}'", value.replace('\'', "'\"'\"'")));
        }
    }

    #[cfg(feature = "net")]
    args.render_network_settings(&mut rendered);

    if rendered.is_empty() {
        String::new()
    } else {
        format!("{} ", rendered.join(" "))
    }
}

struct ApplyBlocker {
    title: String,
    lines: Vec<BlockerLine>,
}

struct BlockerLine {
    kind: BlockerLineKind,
    text: String,
}

#[derive(Clone, Copy)]
enum BlockerLineKind {
    Cause,
    Hint,
}

impl BlockerLine {
    fn cause(text: impl Into<String>) -> Self {
        Self {
            kind: BlockerLineKind::Cause,
            text: text.into(),
        }
    }

    fn hint(text: impl Into<String>) -> Self {
        Self {
            kind: BlockerLineKind::Hint,
            text: text.into(),
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[derive(Parser)]
    struct TestCli {
        #[command(flatten)]
        args: ModifyArgs,
    }

    fn parse_modify_args(args: &[&str]) -> ModifyArgs {
        TestCli::parse_from(std::iter::once("msb").chain(args.iter().copied())).args
    }

    #[cfg(feature = "net")]
    #[test]
    fn network_flags_reach_typed_patch_without_filling_omitted_fields() {
        use serde_json::json;
        let args = parse_modify_args(&[
            "api",
            "--net-enabled=false",
            "--net-mac",
            "02:00:00:00:00:01",
            "--net-mtu",
            "1400",
            "--net-ipv4-address",
            "172.20.0.2",
            "--net-ipv4-pool",
            "172.20.0.0/16",
            "--net-ipv6-address",
            "fd00::2",
            "--net-ipv6-pool",
            "fd00::/48",
            "--dns-rebind-protection=false",
            "--dns-nameserver",
            "1.1.1.1",
            "--dns-nameserver",
            "8.8.8.8:53",
            "--dns-query-timeout-ms",
            "7000",
            "--tls-intercept=false",
            "--tls-intercept-port",
            "8443",
            "--tls-bypass",
            "*.internal.example",
            "--tls-verify-upstream=false",
            "--tls-block-quic=false",
            "--tls-upstream-ca-cert",
            "root.pem",
            "--tls-upstream-ca-cert-for",
            "*.example.com=scoped.pem",
            "--tls-verify-upstream-for",
            "*.example.com=true",
            "--tls-intercept-ca-cert",
            "cert.pem",
            "--tls-intercept-ca-key",
            "key.pem",
            "--tls-cache-capacity",
            "128",
            "--tls-cache-validity-hours",
            "12",
            "--http-deny-response=false",
            "--http-deny-message",
            "blocked",
            "--http-deny-response-format",
            "json",
            "--http-network-deny-message",
            "network denied",
            "--http-secret-deny-message",
            "secret denied",
            "--net-strict=false",
            "--max-tcp-connections",
            "100",
            "--max-inbound-tcp-connections",
            "50",
            "--max-udp-connections",
            "200",
            "--tcp-accept-queue-size",
            "512",
            "--net-nat64-prefix",
            "64:ff9b::/96",
            "--trust-host-cas=false",
            "--net-egress-bandwidth",
            "1000/500ms",
            "--net-egress-bandwidth-burst",
            "2000",
            "--net-ingress-ops",
            "50/2s",
            "--net-ingress-ops-burst",
            "10",
            "--proxy",
            "socks5://127.0.0.1:1080",
            "--socks5-username",
            "user",
            "--socks5-password-env",
            "PROXY_PASSWORD",
        ]);
        let mut patch = microsandbox_types::modify::NetworkModification::default();
        args.apply_network_settings(&mut patch).unwrap();
        assert_eq!(
            serde_json::to_value(patch).unwrap(),
            json!({
                "enabled": false,
                "interface": {"mac": [2,0,0,0,0,1], "mtu": 1400, "ipv4_address": "172.20.0.2",
                    "ipv4_pool": "172.20.0.0/16", "ipv6_address": "fd00::2", "ipv6_pool": "fd00::/48"},
                "dns": {"rebind_protection": false, "nameservers": ["1.1.1.1", "8.8.8.8:53"], "query_timeout_ms": 7000},
                "tls": {"enabled": false, "intercepted_ports": [8443], "bypass": ["*.internal.example"],
                    "verify_upstream": false, "block_quic_on_intercept": false,
                    "upstream_ca_cert": ["root.pem"],
                    "scoped_upstream_ca_cert": [{"pattern": "*.example.com", "path": "scoped.pem"}],
                    "scoped_verify_upstream": [{"pattern": "*.example.com", "verify": true}],
                    "intercept_ca": {"cert_path": "cert.pem", "key_path": "key.pem"},
                    "cache": {"capacity": 128, "validity_hours": 12}},
                "http": {"deny_response": false, "deny_message": "blocked", "deny_response_format": "json", "network_deny_message": "network denied", "secret_deny_message": "secret denied"},
                "strict": false, "max_tcp_connections": 100, "max_inbound_tcp_connections": 50, "max_udp_connections": 200,
                "tcp_accept_queue_size": 512, "nat64_prefixes": ["64:ff9b::/96"], "trust_host_cas": false,
                "rate_limiter": {"egress": {"bandwidth": {"size": 1000, "refill_time_ms": 500, "one_time_burst": 2000}},
                    "ingress": {"ops": {"size": 50, "refill_time_ms": 2000, "one_time_burst": 10}}},
                "outbound_proxy": {"protocol": "socks5", "address": "127.0.0.1:1080",
                    "credentials": {"username": "user", "password": {"kind": "env", "var": "PROXY_PASSWORD"}}}
            })
        );
    }

    #[cfg(feature = "net")]
    #[test]
    fn modify_http_proxy_keeps_credential_source() {
        use microsandbox_types::modify::NetworkModification;
        let args = parse_modify_args(&[
            "api",
            "--proxy",
            "http://127.0.0.1:3128",
            "--http-connect-username",
            "user",
            "--http-connect-password-env",
            "HTTP_PROXY_TEST_PASSWORD",
        ]);
        let mut patch = NetworkModification::default();
        args.apply_network_settings(&mut patch).unwrap();
        assert_eq!(
            serde_json::to_value(patch.outbound_proxy).unwrap(),
            serde_json::json!({
                "protocol": "http_connect", "address": "127.0.0.1:3128",
                "credentials": {"username": "user", "password": {"kind": "env", "var": "HTTP_PROXY_TEST_PASSWORD"}}
            })
        );
        let wrong_protocol = parse_modify_args(&[
            "api",
            "--proxy",
            "socks5://127.0.0.1:1080",
            "--http-connect-username",
            "user",
            "--http-connect-password-env",
            "HTTP_PROXY_TEST_PASSWORD",
        ]);
        assert!(
            wrong_protocol
                .apply_network_settings(&mut NetworkModification::default())
                .is_err()
        );
    }

    #[cfg(feature = "net")]
    #[test]
    fn settings_flags_override_file_leaves_and_preserve_file_relative_paths() {
        use serde_json::json;
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("network.json");
        std::fs::write(
            &path,
            serde_json::to_vec(&json!({
                "interface": {"mtu": 1500, "ipv4_pool": "172.20.0.0/16"},
                "dns": {"query_timeout_ms": 5000, "nameservers": ["1.1.1.1"]},
                "tls": {"intercept_ca": {"cert_path": "file-cert.pem", "key_path": "file-key.pem"}},
                "rate_limiter": {"ingress": {"ops": {"size": 30, "refill_time_ms": 1000}}}
            }))
            .unwrap(),
        )
        .unwrap();
        let args = parse_modify_args(&[
            "api",
            "--net-mtu",
            "1400",
            "--clear-dns-nameserver",
            "--tls-intercept-ca-cert",
            "flag-cert.pem",
            "--net-egress-ops",
            "10/1s",
        ]);
        let mut patch = crate::sandbox_config::load_network_modification(&path).unwrap();
        args.apply_network_settings(&mut patch).unwrap();
        let patch = serde_json::to_value(patch).unwrap();
        assert_eq!(
            patch["interface"],
            json!({"mtu": 1400, "ipv4_pool": "172.20.0.0/16"})
        );
        assert_eq!(
            patch["dns"],
            json!({"query_timeout_ms": 5000, "nameservers": []})
        );
        assert_eq!(patch["tls"]["intercept_ca"]["cert_path"], "flag-cert.pem");
        assert_eq!(
            patch["tls"]["intercept_ca"]["key_path"],
            json!(temp.path().canonicalize().unwrap().join("file-key.pem"))
        );
        assert_eq!(patch["rate_limiter"]["ingress"]["ops"]["size"], 30);
        assert_eq!(patch["rate_limiter"]["egress"]["ops"]["size"], 10);
    }

    #[cfg(feature = "net")]
    #[test]
    fn clear_flags_represent_nulls_and_empty_lists_and_reject_conflicting_flags() {
        use serde_json::json;
        let args = parse_modify_args(&[
            "api",
            "--clear-net-mac",
            "--clear-net-mtu",
            "--clear-net-ipv4-address",
            "--clear-net-ipv4-pool",
            "--clear-net-ipv6-address",
            "--clear-net-ipv6-pool",
            "--clear-dns-nameserver",
            "--clear-tls-intercept-port",
            "--clear-tls-bypass",
            "--clear-tls-upstream-ca-cert",
            "--clear-tls-upstream-ca-cert-for",
            "--clear-tls-verify-upstream-for",
            "--clear-tls-intercept-ca-cert",
            "--clear-tls-intercept-ca-key",
            "--clear-http-deny-message",
            "--clear-max-tcp-connections",
            "--clear-max-inbound-tcp-connections",
            "--clear-max-udp-connections",
            "--clear-tcp-accept-queue-size",
            "--clear-net-nat64-prefix",
            "--clear-proxy",
            "--clear-net-egress-bandwidth",
            "--clear-net-ingress",
        ]);
        let mut patch = microsandbox_types::modify::NetworkModification::default();
        args.apply_network_settings(&mut patch).unwrap();
        assert_eq!(
            serde_json::to_value(patch).unwrap(),
            json!({
                "interface": {"mac": null, "mtu": null, "ipv4_address": null, "ipv4_pool": null, "ipv6_address": null, "ipv6_pool": null},
                "dns": {"nameservers": []}, "tls": {"intercepted_ports": [], "bypass": [], "upstream_ca_cert": [],
                    "scoped_upstream_ca_cert": [], "scoped_verify_upstream": [], "intercept_ca": {"cert_path": null, "key_path": null}},
                "http": {"deny_message": null}, "max_tcp_connections": null, "max_inbound_tcp_connections": null, "max_udp_connections": null,
                "tcp_accept_queue_size": null, "nat64_prefixes": [], "outbound_proxy": null,
                "rate_limiter": {"egress": {"bandwidth": null}, "ingress": null}
            })
        );
        for flags in [
            vec!["--net-mtu", "1400", "--clear-net-mtu"],
            vec!["--dns-nameserver", "1.1.1.1", "--clear-dns-nameserver"],
            vec!["--net-egress-ops-burst", "10"],
            vec!["--net-egress-ops", "10", "--clear-net-egress"],
            vec!["--clear-net-rate-limiter", "--net-ingress-bandwidth", "1M"],
            vec!["--proxy", "http://127.0.0.1:3128", "--clear-proxy"],
            vec!["--port-replace", "8080:80", "--port-add", "9090:90"],
            vec!["--port-replace", "8080:80", "-p", "9090:90"],
            vec!["--clear-ports", "-p", "9090:90"],
            vec!["--clear-ports", "--port-rm", "8080:80"],
            vec!["--compact", "--net-enabled=false"],
        ] {
            assert!(TestCli::try_parse_from(["msb", "api"].into_iter().chain(flags)).is_err());
        }
    }

    #[cfg(feature = "net")]
    mod network_precedence {
        use std::{path::Path, sync::Arc};

        use microsandbox::sandbox::{SandboxConfig, SandboxStatus};
        use microsandbox::{Context, LocalContext};
        use microsandbox_db::entity::sandbox;
        use sea_orm::{ActiveModelTrait, EntityTrait, Set};
        use serde_json::{Value, json};

        use super::*;

        fn isolated_backend(root: &Path) -> anyhow::Result<LocalContext> {
            // Managed policy may override even explicit builder paths. Resolve it without
            // opening the catalog, then fail closed before any database or migration writes.
            let backend = LocalContext::builder()
                .config_path(root.join("config.json"))
                .home(root)
                .build()?;
            let config = backend.config();
            for (name, actual, expected) in [
                ("home", config.home(), root.to_path_buf()),
                ("sandboxes", config.sandboxes_dir(), root.join("sandboxes")),
                ("volumes", config.volumes_dir(), root.join("volumes")),
                ("snapshots", config.snapshots_dir(), root.join("snapshots")),
                ("cache", config.cache_dir(), root.join("cache")),
                ("logs", config.logs_dir(), root.join("logs")),
                ("secrets", config.secrets_dir(), root.join("secrets")),
            ] {
                anyhow::ensure!(
                    actual == expected,
                    "test backend {name} escapes its temporary directory"
                );
            }
            Ok(backend)
        }

        #[test]
        fn redirected_storage_is_rejected_before_database_initialization() {
            let temp = tempfile::tempdir().unwrap();
            let external = tempfile::tempdir().unwrap();
            std::fs::write(
                temp.path().join("config.json"),
                serde_json::to_vec(&json!({"paths": {"snapshots": external.path()}})).unwrap(),
            )
            .unwrap();

            let error = isolated_backend(temp.path())
                .err()
                .expect("redirected storage must be rejected");
            assert!(error.to_string().contains("snapshots escapes"), "{error}");
            assert!(!temp.path().join(microsandbox_utils::DB_SUBDIR).exists());
            assert_eq!(std::fs::read_dir(external.path()).unwrap().count(), 0);
        }

        // Exercise argument parsing, file loading, planning, and persistence without a VM.
        async fn apply_file_and_flags(
            file: &str,
            flags: &[&str],
            rules: Value,
        ) -> (anyhow::Result<()>, Value, Value) {
            let temp = tempfile::tempdir().unwrap();
            let backend: Arc<dyn Context> = Arc::new(isolated_backend(temp.path()).unwrap());
            let pools = backend.as_local().unwrap().db().await.unwrap();
            let mut config = SandboxConfig::default();
            config.spec.name = "precedence".into();
            config.spec.network.policy = Some(
                serde_json::from_value(json!({
                    "default_egress": "deny", "default_ingress": "deny", "rules": rules,
                }))
                .unwrap(),
            );
            let before = serde_json::to_value(&config).unwrap();
            let row = sandbox::ActiveModel {
                name: Set(config.spec.name.clone()),
                config: Set(serde_json::to_string(&config).unwrap()),
                status: Set(SandboxStatus::Stopped),
                ephemeral: Set(false),
                ..Default::default()
            }
            .insert(pools.write())
            .await
            .unwrap();
            let path = temp.path().join("network.yaml");
            std::fs::write(&path, file).unwrap();
            let mut argv = vec!["precedence", "--net-conf", path.to_str().unwrap()];
            argv.extend_from_slice(flags);
            let args = parse_modify_args(&argv);

            let result: anyhow::Result<()> = async {
                let handle = backend
                    .sandbox_ops()
                    .get(backend.clone(), "precedence")
                    .await?;
                let (builder, plan) = args.plan(&handle).await?;
                plan.validate_apply_supported()?;
                builder.apply().await?;
                Ok(())
            }
            .await;
            let saved = sandbox::Entity::find_by_id(row.id)
                .one(pools.read())
                .await
                .unwrap()
                .unwrap();
            (result, before, serde_json::from_str(&saved.config).unwrap())
        }

        #[tokio::test]
        async fn port_upserts_retain_validation() {
            for (file, flags, expected) in [
                (
                    "enabled: false",
                    vec!["-p", "8080:80"],
                    "networking to be enabled",
                ),
                (
                    "{}",
                    vec!["-p", "8080:80", "--net-enabled=false"],
                    "networking to be enabled",
                ),
                ("{}", vec!["-p", "0:80"], "nonzero host"),
                (
                    "enabled: false",
                    vec!["--port-add", "8080:80"],
                    "networking to be enabled",
                ),
                (
                    "enabled: false\nports_add: [{host_port: 8080, guest_port: 80}]",
                    vec![],
                    "networking to be enabled",
                ),
            ] {
                let (result, before, after) = apply_file_and_flags(file, &flags, json!([])).await;
                let error = result.expect_err("invalid port upsert must fail");
                assert!(error.to_string().contains(expected), "{error:#}");
                assert_eq!(before, after, "rejected port edit must not persist");
            }
        }

        #[tokio::test]
        async fn unreadable_active_config_does_not_block_modification_planning() {
            let temp = tempfile::tempdir().unwrap();
            let backend: Arc<dyn Context> = Arc::new(isolated_backend(temp.path()).unwrap());
            let pools = backend.as_local().unwrap().db().await.unwrap();
            let mut config = SandboxConfig::default();
            config.spec.name = "old-active".into();
            config.spec.resources.cpus = 1;
            config.spec.resources.max_cpus = 4;
            config
                .spec
                .network
                .ports
                .push(microsandbox_types::PublishedPortSpec {
                    host_port: 8080,
                    guest_port: 80,
                    ..Default::default()
                });
            let row = sandbox::ActiveModel {
                name: Set(config.spec.name.clone()),
                config: Set(serde_json::to_string(&config).unwrap()),
                active_config: Set(Some(r#"{"resources":{"cpus":"old-schema"}}"#.into())),
                status: Set(SandboxStatus::Running),
                ephemeral: Set(false),
                ..Default::default()
            }
            .insert(pools.write())
            .await
            .unwrap();

            async {
                let handle = backend
                    .sandbox_ops()
                    .get(backend.clone(), "old-active")
                    .await?;
                assert!(handle.active_config().is_err());
                for (flags, field) in [
                    (vec!["old-active", "--cpus", "2"], "cpus"),
                    (
                        vec!["old-active", "-p", "8080:3000", "--restart"],
                        "network.ports",
                    ),
                    (
                        vec!["old-active", "--port-rm", "8080", "--restart"],
                        "network.ports",
                    ),
                ] {
                    let args = parse_modify_args(&flags);
                    let (_, plan) = args.plan(&handle).await?;
                    assert!(plan.conflicts.is_empty(), "{:?}", plan.conflicts);
                    if args.restart {
                        assert!(plan.requires_restart());
                        plan.validate_apply_supported()?;
                    }
                    assert!(plan.changes.iter().any(|change| matches!(change,
                        PlannedChange::Config(change) if change.field == field)));
                    if !args.ports.is_empty() {
                        let change = plan
                            .changes
                            .iter()
                            .find_map(|change| match change {
                                PlannedChange::Config(change) if change.field == field => {
                                    Some(change)
                                }
                                _ => None,
                            })
                            .unwrap();
                        assert_eq!(
                            config_row(change),
                            vec![
                                "network.ports",
                                "updated",
                                "127.0.0.1:8080:80/tcp",
                                "127.0.0.1:8080:3000/tcp",
                            ]
                        );
                    }
                }
                for flags in [
                    vec![
                        "old-active",
                        "--port-rm",
                        "9999",
                        "--dry-run",
                        "--format",
                        "json",
                    ],
                    vec![
                        "old-active",
                        "--port-rm",
                        "8080",
                        "-p",
                        "8080:3000",
                        "--dry-run",
                        "--format",
                        "json",
                    ],
                ] {
                    let args = parse_modify_args(&flags);
                    let (_, plan) = args.plan(&handle).await?;
                    assert!(plan.validate_apply_supported().is_err());
                    let json = serde_json::to_value(&plan)?;
                    assert!(!json["conflicts"].as_array().unwrap().is_empty());
                    run_with_handle(args, &handle).await?;
                    let mut args = parse_modify_args(&flags);
                    args.dry_run = false;
                    assert!(
                        run_with_handle(args, &handle).await.is_err(),
                        "conflicts must prevent apply"
                    );
                }
                anyhow::Ok(())
            }
            .await
            .unwrap();

            let saved = sandbox::Entity::find_by_id(row.id)
                .one(pools.read())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(saved.config, row.config);
            assert_eq!(saved.active_config, row.active_config);
            assert_eq!(saved.status, SandboxStatus::Running);
        }

        #[tokio::test]
        async fn port_removal_preserves_endpoint_and_exact_mapping_forms() {
            for (flag, value, retained_guest) in [
                ("--port-rm", "{host}", None),
                ("--port-rm", "127.0.0.1:{host}", None),
                ("--port-rm", "{host}:80", None),
                ("--port-rm", "127.0.0.1:{host}:80", None),
                ("--port-rm", "{host}:81", Some(80)),
                ("-p", "{host}:3000", Some(3000)),
            ] {
                // Keep the simulated running publisher alive; preflight must not rebind it.
                let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let host = listener.local_addr().unwrap().port();
                let value = value.replace("{host}", &host.to_string());
                let temp = tempfile::tempdir().unwrap();
                let backend: Arc<dyn Context> = Arc::new(isolated_backend(temp.path()).unwrap());
                let pools = backend.as_local().unwrap().db().await.unwrap();
                let mut config = SandboxConfig::default();
                config.spec.name = "ports".into();
                config.spec.network.enabled = true;
                config
                    .spec
                    .network
                    .ports
                    .push(microsandbox_types::PublishedPortSpec {
                        host_port: host,
                        guest_port: 80,
                        ..Default::default()
                    });
                let row = sandbox::ActiveModel {
                    name: Set(config.spec.name.clone()),
                    config: Set(serde_json::to_string(&config).unwrap()),
                    active_config: Set(Some(serde_json::to_string(&config).unwrap())),
                    status: Set(SandboxStatus::Running),
                    ephemeral: Set(false),
                    ..Default::default()
                }
                .insert(pools.write())
                .await
                .unwrap();
                let args = parse_modify_args(&[
                    "ports",
                    flag,
                    &value,
                    "--port-add",
                    "0:9090",
                    "--next-start",
                ]);
                async {
                    let handle = backend.sandbox_ops().get(backend.clone(), "ports").await?;
                    let (builder, plan) = args.plan(&handle).await?;
                    plan.validate_apply_supported()?;
                    builder.apply().await?;
                    anyhow::Ok(())
                }
                .await
                .unwrap();
                let saved = sandbox::Entity::find_by_id(row.id)
                    .one(pools.read())
                    .await
                    .unwrap()
                    .unwrap();
                let saved: SandboxConfig = serde_json::from_str(&saved.config).unwrap();
                let mut guests: Vec<_> = saved
                    .spec
                    .network
                    .ports
                    .iter()
                    .map(|port| port.guest_port)
                    .collect();
                guests.sort_unstable();
                let mut expected: Vec<_> = retained_guest.into_iter().chain([9090]).collect();
                expected.sort_unstable();
                assert_eq!(guests, expected, "{flag} {value}");
            }
        }

        #[tokio::test]
        async fn flags_override_file_defaults_and_rule_replacement() {
            let file = r#"
 default_egress: allow
 default_ingress: allow
 dns:
   query_timeout_ms: 7000
 rules_replace:
   - {direction: egress, destination: {domain: file.example}, action: allow}
"#;
            for (flags, egress, ingress, domains) in [
                (vec![], "allow", "allow", vec!["file.example"]),
                (
                    vec![
                        "--net-default-egress",
                        "deny",
                        "--net-rules",
                        "allow@flag.example",
                    ],
                    "deny",
                    "allow",
                    vec!["flag.example"],
                ),
                (
                    vec!["--net-default-ingress", "deny", "--net-rules", ""],
                    "allow",
                    "deny",
                    vec![],
                ),
                (
                    vec!["--net-default", "deny"],
                    "deny",
                    "deny",
                    vec!["file.example"],
                ),
            ] {
                let (result, _, saved) = apply_file_and_flags(file, &flags, json!([])).await;
                result.unwrap();
                let network = &saved["network"];
                assert_eq!(network["policy"]["default_egress"], egress, "{flags:?}");
                assert_eq!(network["policy"]["default_ingress"], ingress, "{flags:?}");
                assert_eq!(network["dns"]["query_timeout_ms"], 7000);
                let actual: Vec<_> = network["policy"]["rules"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|rule| rule["destination"]["domain"].as_str().unwrap())
                    .collect();
                assert_eq!(actual, domains, "{flags:?}");
            }
        }

        #[tokio::test]
        async fn rule_edit_flags_extend_file_edits_in_order() {
            let file = r#"
 rules_remove:
   - {direction: egress, destination: {domain: remove-file.example}, action: allow}
 rules_prepend:
   - {direction: egress, destination: {domain: first-file.example}, action: allow}
 rules_add:
   - {direction: egress, destination: {domain: last-file.example}, action: allow}
"#;
            let rules = json!([
                {"direction": "egress", "destination": {"domain": "remove-file.example"}, "action": "allow"},
                {"direction": "egress", "destination": {"domain": "remove-flag.example"}, "action": "allow"},
                {"direction": "egress", "destination": {"domain": "keep.example"}, "action": "allow"},
            ]);
            let (result, _, saved) = apply_file_and_flags(
                file,
                &[
                    "--net-rule-rm",
                    "allow@remove-flag.example",
                    "--net-rule-prepend",
                    "allow@first-flag.example",
                    "--net-rule-add",
                    "allow@last-flag.example",
                ],
                rules,
            )
            .await;
            result.unwrap();
            let domains: Vec<_> = saved["network"]["policy"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .map(|rule| rule["destination"]["domain"].as_str().unwrap())
                .collect();
            assert_eq!(
                domains,
                [
                    "first-file.example",
                    "first-flag.example",
                    "keep.example",
                    "last-file.example",
                    "last-flag.example"
                ]
            );
        }

        #[tokio::test]
        async fn port_replacement_and_settings_flags_persist_over_file_values() {
            let file = "ports_replace: [{host_port: 8080, guest_port: 80}]\ninterface: {mtu: 1500}\ndns: {query_timeout_ms: 5000}";
            for (flags, ports) in [
                (
                    vec!["--port-replace", "127.0.0.1:9090:90/udp"],
                    json!([{"host_port":9090,"guest_port":90,"host_bind":"127.0.0.1","protocol":"udp"}]),
                ),
                (vec!["--clear-ports"], json!([])),
            ] {
                let mut flags = flags;
                flags.extend(["--net-mtu", "1400", "--dns-query-timeout-ms", "7000"]);
                let (result, _, saved) = apply_file_and_flags(file, &flags, json!([])).await;
                result.unwrap();
                assert_eq!(saved["network"]["ports"], ports);
                assert_eq!(saved["network"]["interface"]["mtu"], 1400);
                assert_eq!(saved["network"]["dns"]["query_timeout_ms"], 7000);
            }
        }

        #[tokio::test]
        async fn conflicting_file_and_flag_edits_leave_config_unchanged() {
            for (file, flags, message) in [
                (
                    "rules_replace: []",
                    vec!["--net-rule-add", "allow@flag.example"],
                    "rule replacement cannot be combined",
                ),
                (
                    "replace: {default_egress: allow, default_ingress: allow, rules: []}",
                    vec!["--net-default", "deny"],
                    "network policy replacement cannot be combined",
                ),
                (
                    "ports_replace: []",
                    vec!["--port-add", "18080:80"],
                    "port replacement cannot be combined",
                ),
                (
                    "ports_add: [{host_port: 8080, guest_port: 80}]",
                    vec!["--clear-ports"],
                    "port replacement cannot be combined",
                ),
            ] {
                let (result, before, saved) = apply_file_and_flags(file, &flags, json!([])).await;
                let error = format!("{:#}", result.unwrap_err());
                assert!(error.contains(message), "{error}");
                assert_eq!(saved, before, "{flags:?}");
            }
        }
    }

    #[test]
    fn replay_preserves_empty_policy_replacement_and_explicit_defaults() {
        let args = parse_modify_args(&["api", "--net-rules", "", "--net-default-ingress", "deny"]);
        assert_eq!(
            replayed_args(&args),
            "--net-rules '' --net-default-ingress 'deny' "
        );
        assert_eq!(replayed_args(&parse_modify_args(&["api"])), "");
        #[cfg(feature = "net")]
        {
            let args = parse_modify_args(&[
                "api",
                "--net-enabled=false",
                "--net-mtu",
                "1400",
                "--clear-dns-nameserver",
                "--http-deny-message",
                "can't connect",
                "--clear-proxy",
            ]);
            assert_eq!(
                replayed_args(&args),
                "--net-enabled='false' --net-mtu '1400' --clear-dns-nameserver --http-deny-message 'can'\"'\"'t connect' --clear-proxy "
            );
        }
    }

    #[test]
    fn parses_resource_dry_run() {
        let args = parse_modify_args(&[
            "api",
            "--cpus",
            "4",
            "--memory",
            "4G",
            "--max-cpus",
            "8",
            "--max-memory",
            "16G",
            "--dry-run",
        ]);

        assert_eq!(args.name, "api");
        assert_eq!(args.cpus, Some(4));
        assert_eq!(args.memory.as_deref(), Some("4G"));
        assert_eq!(args.max_cpus, Some(8));
        assert_eq!(args.max_memory.as_deref(), Some("16G"));
        assert!(args.dry_run);
    }

    #[test]
    fn compaction_is_explicit_and_cannot_mix_config_changes() {
        let args = parse_modify_args(&["api", "--compact", "--layers", "3", "--dry-run"]);
        assert!(args.compact && args.dry_run);
        assert_eq!(args.layers, Some(3));
        assert!(!args.root_disk_only && args.disk.is_none());
        assert_eq!(
            parse_modify_args(&["api", "--compact", "--disk", "/data"])
                .disk
                .as_deref(),
            Some("/data")
        );
        assert!(parse_modify_args(&["api", "--compact", "--root-disk-only"]).root_disk_only);
        for flags in [
            vec!["api", "--layers", "3"],
            vec!["api", "--disk", "/data"],
            vec!["api", "--root-disk-only"],
            vec!["api", "--compact", "--disk", "/", "--root-disk-only"],
            vec!["api", "--compact", "--cpus", "2"],
            vec!["api", "--compact", "--restart"],
        ] {
            assert!(TestCli::try_parse_from(std::iter::once("msb").chain(flags)).is_err());
        }
    }

    #[test]
    fn parses_wait_and_timeout() {
        let args = parse_modify_args(&["api", "--cpus", "4", "--wait", "--timeout", "30"]);
        assert!(args.wait);
        assert_eq!(args.timeout, Some(30));
        assert_eq!(resize_wait_budget(args.timeout), Duration::from_secs(30));
        assert_eq!(
            resize_wait_budget(None),
            Duration::from_secs(DEFAULT_RESIZE_WAIT_SECS)
        );
        assert_eq!(resize_wait_budget(Some(0)), Duration::ZERO);
    }

    #[test]
    fn restart_hints_parse() {
        let args = parse_modify_args(&[
            "api",
            "--cpus",
            "4",
            "--memory",
            "4G",
            "--label",
            "tier=web",
            "--secret",
            "API_KEY@api.example.com",
            "--wait",
            "--timeout",
            "30",
        ]);
        for command in restart_commands(&args) {
            assert!(!command.contains("--wait") && !command.contains("--timeout"));
            let parsed = TestCli::try_parse_from(command.split_whitespace().skip(1))
                .unwrap_or_else(|error| panic!("`{command}` does not parse: {error}"));
            assert_eq!(parsed.args.cpus, Some(4));
        }
    }

    #[test]
    fn timeout_requires_wait() {
        let flags = ["msb", "api", "--cpus", "4", "--timeout", "30"];
        assert!(TestCli::try_parse_from(flags).is_err());
    }

    #[test]
    fn wait_conflicts_with_dry_run() {
        for flags in [
            vec!["msb", "api", "--cpus", "4", "--wait", "--dry-run"],
            vec!["msb", "api", "--cpus", "4", "--wait", "--next-start"],
            vec!["msb", "api", "--compact", "--wait"],
        ] {
            assert!(TestCli::try_parse_from(flags).is_err());
        }
    }

    #[test]
    fn parses_root_disk_flag() {
        let args = parse_modify_args(&["api", "--root-disk", "16G", "--dry-run"]);

        assert_eq!(args.root_disk.as_deref(), Some("16G"));
        assert!(args.dry_run);
        assert_eq!(ui::parse_size_mib("16G").unwrap(), 16 * 1024);
    }

    #[test]
    fn parses_deprecated_oci_upper_size_alias() {
        let args = parse_modify_args(&["api", "--oci-upper-size", "16G", "--dry-run"]);

        assert_eq!(args.oci_upper_size.as_deref(), Some("16G"));
        assert!(args.root_disk.is_none());
    }

    #[test]
    fn parses_env_label_workdir_flags() {
        let args = parse_modify_args(&[
            "api",
            "--env",
            "MODE=prod",
            "--env",
            "NEW=1",
            "--env-rm",
            "EXTRA",
            "--label",
            "team=infra",
            "--label-rm",
            "old",
            "--workdir",
            "/srv",
        ]);

        assert_eq!(args.env, vec!["MODE=prod", "NEW=1"]);
        assert_eq!(args.env_remove, vec!["EXTRA"]);
        assert_eq!(args.labels, vec!["team=infra"]);
        assert_eq!(args.label_remove, vec!["old"]);
        assert_eq!(args.workdir.as_deref(), Some("/srv"));
    }

    #[test]
    fn parses_volume_flags() {
        let args = parse_modify_args(&[
            "worker",
            "-v",
            "/host/apps:/opt/apps:ro",
            "--volume-rm",
            "/opt/old",
            "--next-start",
        ]);

        assert_eq!(args.volume, vec!["/host/apps:/opt/apps:ro"]);
        assert_eq!(args.volume_remove, vec!["/opt/old"]);
        assert!(args.next_start);
    }

    #[test]
    fn volume_flags_conflict_with_compact() {
        for flags in [
            vec!["worker", "--compact", "-v", "/a:/b"],
            vec!["worker", "--compact", "--volume-rm", "/b"],
        ] {
            assert!(
                TestCli::try_parse_from(std::iter::once("msb").chain(flags)).is_err(),
                "--compact must conflict with mount flags"
            );
        }
    }

    #[test]
    fn parses_key_value_entries() {
        assert_eq!(
            parse_key_value("MODE=prod", "--env").unwrap(),
            ("MODE".to_string(), "prod".to_string())
        );
        assert_eq!(
            parse_key_value("URL=http://x?a=b", "--env").unwrap(),
            ("URL".to_string(), "http://x?a=b".to_string())
        );
        assert!(parse_key_value("MODE", "--env").is_err());
        assert!(parse_key_value("=value", "--label").is_err());
    }

    #[test]
    fn rejects_inline_secret_values_loudly() {
        // The old parser silently discarded the inline value; it must be a
        // loud error with the same wording as create's rejection.
        let err = common::parse_secret("API_KEY=secret-value@api.example.com", "modify")
            .unwrap_err()
            .to_string();

        assert!(
            err.contains("inline secret values"),
            "unexpected error: {err}"
        );
        assert!(err.contains("`modify`"), "unexpected error: {err}");
        assert!(err.contains("API_KEY@HOST"), "unexpected error: {err}");
        assert!(
            !err.contains("secret-value"),
            "error must not echo the value: {err}"
        );
    }

    fn merged_secrets(flags: &[&str]) -> Vec<common::ParsedSecret> {
        let flags = flags.iter().map(ToString::to_string).collect::<Vec<_>>();
        common::merge_secrets(&flags, "modify").unwrap()
    }

    /// `(headers, header_fields, query, body)`; `SecretSubstitution` has no `PartialEq`.
    type Rule = (bool, Vec<String>, bool, bool);

    fn sent_rule(spec: &common::ParsedSecret) -> Option<Rule> {
        spec.substitution.as_ref().map(|rule| {
            (
                rule.headers,
                rule.header_fields.clone(),
                rule.query,
                rule.body,
            )
        })
    }

    fn merged_substitution(flags: &[&str]) -> Option<Rule> {
        let specs = merged_secrets(flags);
        assert_eq!(specs.len(), 1);
        sent_rule(&specs[0])
    }

    fn substitution(headers: bool, header_fields: &[&str], query: bool, body: bool) -> Rule {
        (
            headers,
            header_fields.iter().map(ToString::to_string).collect(),
            query,
            body,
        )
    }

    #[test]
    fn secret_without_options_leaves_substitution_unset() {
        assert_eq!(merged_substitution(&["API_KEY@api.example.com"]), None);
    }

    #[test]
    fn secret_with_options_sends_whole_rule() {
        assert_eq!(
            merged_substitution(&["API_KEY:headers=authorization,query@h"]),
            Some(substitution(true, &["authorization"], true, false))
        );
        assert_eq!(
            merged_substitution(&["API_KEY:body@h"]),
            Some(substitution(true, &[], false, true))
        );
        // `headers=*` is a stated rule, not an omission.
        assert_eq!(
            merged_substitution(&["API_KEY:headers=*@h"]),
            Some(substitution(true, &[], false, false))
        );
    }

    #[test]
    fn passthrough_only_option_keeps_substitution_unset() {
        let specs = merged_secrets(&["API_KEY:passthrough=logs.example.com@h"]);
        assert_eq!(sent_rule(&specs[0]), None);
        assert_eq!(specs[0].passthrough_hosts, vec!["logs.example.com"]);
    }

    #[test]
    fn merged_secret_flags_keep_stated_substitution() {
        for (stated, expected) in [
            (
                "API_KEY:headers=authorization@a",
                substitution(true, &["authorization"], false, false),
            ),
            (
                "API_KEY:no-headers,query@a",
                substitution(false, &[], true, false),
            ),
            ("API_KEY:headers=*@a", substitution(true, &[], false, false)),
        ] {
            for flags in [[stated, "API_KEY@b"], ["API_KEY@b", stated]] {
                let specs = merged_secrets(&flags);
                assert_eq!(specs.len(), 1, "{flags:?}");
                assert_eq!(sent_rule(&specs[0]), Some(expected.clone()), "{flags:?}");
                let mut hosts = specs[0].allowed_hosts.clone();
                hosts.sort();
                assert_eq!(hosts, vec!["a", "b"], "{flags:?}");
            }
        }

        for flags in [
            ["API_KEY:passthrough=p@a", "API_KEY@b"],
            ["API_KEY@b", "API_KEY:passthrough=p@a"],
        ] {
            let specs = merged_secrets(&flags);
            assert_eq!(sent_rule(&specs[0]), None, "{flags:?}");
            assert_eq!(specs[0].passthrough_hosts, vec!["p"], "{flags:?}");
        }

        assert_eq!(merged_substitution(&["API_KEY@a", "API_KEY@b"]), None);
    }

    fn restart_blocked_plan() -> SandboxModificationPlan {
        SandboxModificationPlan {
            sandbox: "api".to_string(),
            status: "running".to_string(),
            applied: false,
            policy: microsandbox::sandbox::ModificationPolicy::NoRestart,
            changes: vec![PlannedChange::Secret(SecretPlannedChange {
                field: "secret".to_string(),
                name: "API_KEY".to_string(),
                change: SecretChangeKind::Rotated,
                before_ref: None,
                after_ref: None,
                disposition: ModificationDisposition::RequiresRestart,
                allow_hosts: Vec::new(),
                reason: None,
            })],
            conflicts: Vec::new(),
            warnings: Vec::new(),
            resize_status: Vec::new(),
        }
    }

    #[test]
    fn successful_restart_does_not_wait_for_new_runtime_resize_history() {
        let mut plan = restart_blocked_plan();
        plan.applied = true;
        plan.policy = microsandbox::sandbox::ModificationPolicy::Restart;
        assert!(modification_restarted(&plan));
        plan.status = "draining".into();
        assert!(modification_restarted(&plan));
        plan.status = "stopped".into();
        assert!(!modification_restarted(&plan));
        plan.status = "running".into();
        plan.applied = false;
        assert!(!modification_restarted(&plan));
        plan.applied = true;
        // Merely selecting the restart policy is insufficient: live or unchanged
        // targets still use operation-specific waiting in the original runtime.
        plan.changes.clear();
        assert!(!modification_restarted(&plan));
    }

    fn restart_hints(flags: &[&str]) -> Vec<String> {
        let mut argv = vec!["api"];
        for flag in flags {
            argv.extend(["--secret", flag]);
        }
        let args = parse_modify_args(&argv);
        let blocker = apply_blocker(&args, &restart_blocked_plan()).unwrap();
        blocker
            .lines
            .into_iter()
            .filter(|line| matches!(line.kind, BlockerLineKind::Hint))
            .map(|line| line.text)
            .collect()
    }

    #[test]
    fn restart_hint_replays_secret_options() {
        let hints = restart_hints(&["API_KEY:headers=authorization@h"]);
        assert_eq!(
            hints,
            vec![
                "no changes were applied".to_string(),
                "run `msb modify api --secret API_KEY:headers=authorization@h --restart` to apply now"
                    .to_string(),
                "run `msb modify api --secret API_KEY:headers=authorization@h --next-start` to save for the next start"
                    .to_string(),
            ]
        );

        for (flag, posix, windows) in [
            (
                "API_KEY:headers=[a,b]@h",
                "'API_KEY:headers=[a,b]@h'",
                "\"API_KEY:headers=[a,b]@h\"",
            ),
            (
                "API_KEY:headers=*@h",
                "'API_KEY:headers=*@h'",
                "\"API_KEY:headers=*@h\"",
            ),
            (
                "API_KEY:headers=x$y@h",
                "'API_KEY:headers=x$y@h'",
                "\"API_KEY:headers=x$y@h\"",
            ),
            (
                "API_KEY:headers=x`y@h",
                "'API_KEY:headers=x`y@h'",
                "\"API_KEY:headers=x`y@h\"",
            ),
            (
                "API_KEY:headers=x'y@h",
                r"'API_KEY:headers=x'\''y@h'",
                "\"API_KEY:headers=x'y@h\"",
            ),
            ("API_KEY@a, b", "'API_KEY@a, b'", "\"API_KEY@a, b\""),
        ] {
            let quoted = if cfg!(windows) { windows } else { posix };
            let replayed = format!("--secret {quoted} --restart");
            let hints = restart_hints(&[flag]);
            assert!(
                hints.iter().any(|hint| hint.contains(&replayed)),
                "{flag}: {hints:?}"
            );
        }

        // An inline value fails to parse and is never echoed.
        let hints = restart_hints(&["API_KEY=secret-value@h"]);
        assert!(
            hints
                .iter()
                .any(|hint| hint.contains("--secret <secret> --restart")),
            "{hints:?}"
        );
        assert!(hints.iter().all(|hint| !hint.contains("secret-value")));
    }

    fn resize_entry(
        resource: ResourceKind,
        state: ResourceConvergenceState,
    ) -> ResourceResizeStatus {
        ResourceResizeStatus {
            resource,
            requested: "4".to_string(),
            actual: "2".to_string(),
            enforced: "4".to_string(),
            state,
        }
    }

    #[test]
    fn resize_timeout_keeps_apply_status_without_a_read() {
        let applied = vec![resize_entry(
            ResourceKind::Cpus,
            ResourceConvergenceState::Accepted,
        )];
        let observed = vec![resize_entry(
            ResourceKind::Cpus,
            ResourceConvergenceState::Converging,
        )];
        assert_eq!(merge_resize_status(applied.clone(), Vec::new()), applied);
        assert_eq!(merge_resize_status(applied, observed.clone()), observed);
    }

    #[test]
    fn partial_timeout_preserves_unread_resource_acknowledgement() {
        let cpu = resize_entry(ResourceKind::Cpus, ResourceConvergenceState::Accepted);
        let memory = resize_entry(ResourceKind::Memory, ResourceConvergenceState::Accepted);
        let observed = resize_entry(ResourceKind::Cpus, ResourceConvergenceState::Applied);
        assert_eq!(
            merge_resize_status(vec![cpu, memory.clone()], vec![observed.clone()]),
            vec![observed.clone(), memory]
        );
        assert_eq!(
            merge_resize_status(Vec::new(), vec![observed.clone()]),
            vec![observed]
        );
    }

    #[test]
    fn resize_table_renders_only_when_convergence_is_pending() {
        assert!(!should_render_resize_status(&[]));
        assert!(!should_render_resize_status(&[
            resize_entry(ResourceKind::Cpus, ResourceConvergenceState::Applied),
            resize_entry(ResourceKind::Memory, ResourceConvergenceState::Applied),
        ]));
        assert!(should_render_resize_status(&[
            resize_entry(ResourceKind::Cpus, ResourceConvergenceState::Applied),
            resize_entry(ResourceKind::Memory, ResourceConvergenceState::Converging),
        ]));
        assert!(should_render_resize_status(&[resize_entry(
            ResourceKind::Memory,
            ResourceConvergenceState::GuestRefused
        )]));
        assert!(should_render_resize_status(&[resize_entry(
            ResourceKind::Cpus,
            ResourceConvergenceState::Failed
        )]));
    }

    #[test]
    fn convergence_states_render_plainly() {
        assert_eq!(
            convergence_label(ResourceConvergenceState::Accepted),
            "accepted"
        );
        assert_eq!(
            convergence_label(ResourceConvergenceState::Converging),
            "converging"
        );
        assert_eq!(
            convergence_label(ResourceConvergenceState::Applied),
            "applied"
        );
        assert_eq!(
            convergence_label(ResourceConvergenceState::GuestRefused),
            "guest-refused"
        );
        assert_eq!(
            convergence_label(ResourceConvergenceState::Failed),
            "failed"
        );
    }

    #[test]
    fn warning_lines_use_field_message_shape() {
        let warning = ModificationWarning {
            field: "env".to_string(),
            message:
                "applies to future execs only; running processes keep their current environment"
                    .to_string(),
        };

        assert_eq!(
            warning_line(&warning),
            "env: applies to future execs only; running processes keep their current environment"
        );
    }
}
