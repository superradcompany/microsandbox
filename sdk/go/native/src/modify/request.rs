//! Go modification request conversion and application.

use std::str::FromStr;

use microsandbox::sandbox::{
    ModificationPolicy, SandboxModificationBuilder, SandboxModificationPatch,
};
use serde::Deserialize;

use super::network::NetworkModifyOpts;
use crate::FfiError;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Wire shape for `msb_sandbox_modify` / `msb_sandbox_handle_modify`. The
/// patch is the canonical serde shape of `SandboxModificationPatch`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SandboxModifyOpts {
    #[serde(default)]
    network: Option<NetworkModifyOpts>,
    #[serde(default)]
    pub(crate) patch: SandboxModificationPatch,
    #[serde(default)]
    pub(crate) policy: Option<String>,
    #[serde(default)]
    pub(crate) dry_run: bool,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl SandboxModifyOpts {
    /// Fold top-level `network` options into `patch.network`.
    pub(crate) fn normalize(&mut self) -> Result<(), FfiError> {
        let Some(network) = self.network.take() else {
            return Ok(());
        };
        if self.patch.network.is_some() {
            return Err(FfiError::invalid_argument(
                "network policy modification supplied twice",
            ));
        }

        self.patch.network = Some(network.into_patch()?);
        Ok(())
    }

    /// Validate the requested application policy before resolving a sandbox.
    pub(crate) fn policy(&self) -> Result<ModificationPolicy, FfiError> {
        match self.policy.as_deref().unwrap_or("no_restart") {
            "no_restart" => Ok(ModificationPolicy::NoRestart),
            "next_start" => Ok(ModificationPolicy::NextStart),
            "restart" => Ok(ModificationPolicy::Restart),
            other => Err(FfiError::invalid_argument(format!(
                "unknown modify policy {other:?}; expected \"no_restart\", \"next_start\", or \"restart\""
            ))),
        }
    }

    /// Apply the request patch and policy to a builder.
    pub(crate) fn configure(
        self,
        builder: SandboxModificationBuilder,
        policy: ModificationPolicy,
    ) -> SandboxModificationBuilder {
        let builder = builder.with_patch(self.patch);
        match policy {
            ModificationPolicy::NoRestart => builder,
            ModificationPolicy::NextStart => builder.next_start(),
            ModificationPolicy::Restart => builder.restart(),
        }
    }

    /// Plan or apply this request and serialize the resulting plan.
    pub(crate) async fn run(
        self,
        builder: SandboxModificationBuilder,
        policy: ModificationPolicy,
    ) -> Result<String, FfiError> {
        let dry_run = self.dry_run;
        let builder = self.configure(builder, policy);

        let plan = if dry_run {
            builder.dry_run().await
        } else {
            builder.apply().await
        }
        .map_err(FfiError::from)?;

        serde_json::to_string(&plan)
            .map_err(|e| FfiError::internal(format!("serialize modification plan: {e}")))
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl FromStr for SandboxModifyOpts {
    type Err = FfiError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let mut options: Self = serde_json::from_str(raw)
            .map_err(|e| FfiError::invalid_argument(format!("invalid modify opts JSON: {e}")))?;
        options.normalize()?;
        Ok(options)
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sandbox_modify_opts_parses_secret_specs() {
        use microsandbox::sandbox::SecretSource;

        // Mirrors the wire shape emitted by the Go SDK's buildModifyRequestJSON.
        let opts: SandboxModifyOpts =
            r#"{"patch":{"secrets":[
                {"name":"API_KEY","source":{"kind":"env","var":"HOST_API_KEY"},"placeholder":"$API_KEY","allowed_hosts":["api.example.com"]},
                {"name":"DB_PASS","source":{"kind":"store","reference":"vault://prod/db"}},
                {"name":"STRIPE_KEY","value":"sk_test_123"}
            ],"secrets_remove":["OLD"]}}"#
                .parse()
                .unwrap_or_else(|e: FfiError| panic!("{}", e.message));

        let secrets = &opts.patch.secrets;
        assert_eq!(secrets.len(), 3);

        assert_eq!(secrets[0].name, "API_KEY");
        assert_eq!(
            secrets[0].source,
            Some(SecretSource::Env {
                var: "HOST_API_KEY".to_string()
            })
        );
        assert_eq!(secrets[0].placeholder.as_deref(), Some("$API_KEY"));
        assert_eq!(secrets[0].allowed_hosts, ["api.example.com"]);
        assert!(secrets[0].value.is_empty());

        assert_eq!(secrets[1].name, "DB_PASS");
        assert_eq!(
            secrets[1].source,
            Some(SecretSource::Store {
                reference: "vault://prod/db".to_string()
            })
        );

        assert_eq!(secrets[2].name, "STRIPE_KEY");
        assert!(secrets[2].source.is_none());
        assert!(*secrets[2].value == *"sk_test_123", "value mismatch");

        assert_eq!(opts.patch.secrets_remove, ["OLD"]);

        // Debug output of the patch must redact the raw secret material.
        let debug = format!("{:?}", opts.patch);
        assert!(!debug.contains("sk_test_123"), "debug output leaks value");
    }

    #[test]
    fn network_modification_uses_the_creation_rule_parser() {
        let options: SandboxModifyOpts = r#"{"network":{"rules_add":[{"action":"allow","destination":"dependency.example","protocol":"tcp","port":"443"}],"default_ingress":"deny","dns":{"query_timeout_ms":7000},"max_tcp_connections":null,"max_udp_connections":null,"tcp_accept_queue_size":null,"rate_limiter":null,"outbound_proxy":null,"ports_add":[{"host_port":18080,"guest_port":80}]}}"#
            .parse()
            .unwrap_or_else(|error: FfiError| panic!("{}", error.message));
        let policy = options.patch.network.unwrap();
        assert_eq!(policy.max_tcp_connections, Some(None));
        assert_eq!(policy.max_udp_connections, Some(None));
        assert_eq!(policy.tcp_accept_queue_size, Some(None));
        assert!(matches!(policy.rate_limiter, Some(None)));
        assert!(matches!(policy.outbound_proxy, Some(None)));
        let port = &policy.ports_add.as_ref().unwrap()[0];
        assert_eq!((port.host_port, port.guest_port), (18080, 80));
        assert_eq!(port.host_bind, "127.0.0.1");
        assert_eq!(port.protocol, microsandbox_types::PortProtocol::Tcp);

        assert_eq!(policy.dns.as_ref().unwrap().query_timeout_ms, Some(7000));
        assert!(policy.dns.as_ref().unwrap().nameservers.is_none());
        assert_eq!(policy.rules_add.len(), 1);
        assert_eq!(policy.rules_add[0].ports[0].start, 443);
        assert_eq!(
            policy.default_ingress,
            Some(microsandbox::sandbox::NetworkAccessAction::Deny)
        );
        let clear = r#"{"network":{"rules_replace":[]}}"#
            .parse::<SandboxModifyOpts>()
            .unwrap_or_else(|error| panic!("{}", error.message))
            .patch
            .network
            .unwrap();
        assert_eq!(clear.rules_replace, Some(vec![]));
        assert!(clear.max_tcp_connections.is_none());
        assert!(clear.max_udp_connections.is_none());
        assert!(clear.tcp_accept_queue_size.is_none());
        assert!(clear.rate_limiter.is_none());
        assert!(clear.outbound_proxy.is_none());
        assert!(clear.ports_add.is_none());
        assert!(clear.default_egress.is_none());
        assert!(clear.default_ingress.is_none());
        assert!(
            r#"{"network":{"rules_add":[{"action":"allow","destination":"dependency.example","port":"9000-8000"}]}}"#
                .parse::<SandboxModifyOpts>()
                .is_err()
        );
    }
}
