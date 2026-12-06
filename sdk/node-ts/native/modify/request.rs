//! Sandbox modification inputs and application.

use std::collections::HashMap;

use microsandbox::sandbox::{
    EnvVar, PublishedPortKey, PublishedPortSpec, SandboxModificationBuilder,
    SandboxModificationPatch, SecretModificationPatch, SecretSource, SecretSubstitution,
};
use napi::{Error, Result};
use napi_derive::napi;

use super::network::NetworkModifyOptions;
use crate::error::to_napi_error;
use crate::mount_builder::JsBuiltVolumeMount as VolumeMount;
use crate::resize::run_modify_tracked;
use crate::sandbox::{modify_port_number, modify_port_protocol};
use crate::secret_builder::parse_violation_action;
use crate::types::{ModifyPort, ModifyPortEndpoint};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Options accepted by `Sandbox.modify()` / `SandboxHandle.modify()`.
///
/// `memoryMib` / `maxMemoryMib` / `rootDiskSizeMib` are in MiB. `policy` is `"no_restart"`
/// (default), `"next_start"`, or `"restart"`. With `dryRun: true` the plan
/// is computed without applying anything.
#[napi(object)]
#[derive(Default)]
pub struct SandboxModifyOptions {
    pub cpus: Option<u32>,
    pub max_cpus: Option<u32>,
    pub memory_mib: Option<u32>,
    pub max_memory_mib: Option<u32>,
    pub root_disk_size_mib: Option<u32>,
    pub env: Option<HashMap<String, String>>,
    pub env_remove: Option<Vec<String>>,
    pub labels: Option<HashMap<String, String>>,
    pub labels_remove: Option<Vec<String>>,
    pub workdir: Option<String>,
    pub secrets: Option<HashMap<String, SecretModifySpec>>,
    pub secrets_remove: Option<Vec<String>>,
    /// Mounts to add; each replaces any mount already at its guest path.
    pub mounts: Option<Vec<VolumeMount>>,
    /// Guest paths of the mounts to remove.
    pub mounts_remove: Option<Vec<String>>,
    pub policy: Option<String>,
    pub dry_run: Option<bool>,
    pub network: Option<NetworkModifyOptions>,
    pub ports: Option<Vec<ModifyPort>>,
    pub ports_remove: Option<Vec<ModifyPortEndpoint>>,
}

/// Desired state for one secret in `SandboxModifyOptions.secrets`, keyed by
/// secret name. `env` / `value` / `store` are mutually exclusive ways to
/// provide the secret material; setting more than one is rejected at the
/// boundary. Only `value` may carry raw secret material.
///
/// Omitted policy fields keep the stored setting; a supplied `substitution`
/// replaces the whole rule.
#[napi(object)]
#[derive(Default, Clone)]
pub struct SecretModifySpec {
    pub env: Option<String>,
    pub value: Option<String>,
    pub store: Option<String>,
    pub placeholder: Option<String>,
    pub allowed_hosts: Option<Vec<String>>,
    pub substitution: Option<SecretModifySubstitution>,
    pub violation_action: Option<String>,
    pub require_tls_identity: Option<bool>,
    pub allow_placeholder_for: Option<Vec<String>>,
}

/// Substitution locations in `SecretModifySpec.substitution`. Omitted fields
/// take the create defaults.
#[napi(object)]
#[derive(Default, Clone)]
pub struct SecretModifySubstitution {
    pub headers: Option<bool>,
    pub header_fields: Option<Vec<String>>,
    pub query: Option<bool>,
    pub body: Option<bool>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl SandboxModifyOptions {
    /// Inject the modify options into a core modification builder.
    ///
    /// Map entries are sorted so repeated calls with the same options produce the
    /// same patch (and therefore the same plan ordering).
    fn configure(&self, builder: SandboxModificationBuilder) -> Result<SandboxModificationBuilder> {
        let mut env_pairs: Vec<_> = self.env.clone().unwrap_or_default().into_iter().collect();
        env_pairs.sort();
        let mut label_pairs: Vec<_> = self
            .labels
            .clone()
            .unwrap_or_default()
            .into_iter()
            .collect();
        label_pairs.sort();

        // Secret names are sorted so identical options always produce the same
        // patch (and plan ordering), matching the env/labels handling above.
        let mut secret_entries: Vec<_> = self
            .secrets
            .clone()
            .unwrap_or_default()
            .into_iter()
            .collect();
        secret_entries.sort_by(|(a, _), (b, _)| a.cmp(b));
        let secrets = secret_entries
            .into_iter()
            .map(|(name, spec)| spec.into_patch(name))
            .collect::<Result<Vec<_>>>()?;

        let mounts = self
            .mounts
            .clone()
            .unwrap_or_default()
            .into_iter()
            .map(|mount| mount.into_core())
            .collect::<Result<Vec<_>>>()?;

        let patch = SandboxModificationPatch {
            ports: self
                .ports
                .as_deref()
                .unwrap_or_default()
                .iter()
                .map(|port| {
                    Ok(PublishedPortSpec {
                        host_port: modify_port_number(port.host_port, "hostPort")?,
                        guest_port: modify_port_number(port.guest_port, "guestPort")?,
                        host_bind: port.host_bind.clone().unwrap_or_else(|| "127.0.0.1".into()),
                        protocol: modify_port_protocol(port.protocol.as_deref())?,
                    })
                })
                .collect::<Result<Vec<_>>>()?,
            ports_remove: self
                .ports_remove
                .as_deref()
                .unwrap_or_default()
                .iter()
                .map(|port| {
                    Ok(PublishedPortKey {
                        host_port: modify_port_number(port.host_port, "hostPort")?,
                        host_bind: port.host_bind.clone().unwrap_or_else(|| "127.0.0.1".into()),
                        protocol: modify_port_protocol(port.protocol.as_deref())?,
                    })
                })
                .collect::<Result<Vec<_>>>()?,
            network: self
                .network
                .as_ref()
                .map(NetworkModifyOptions::to_core)
                .transpose()?,
            cpus: self.cpus.map(cpu_count_u8).transpose()?,
            max_cpus: self.max_cpus.map(cpu_count_u8).transpose()?,
            memory_mib: self.memory_mib,
            max_memory_mib: self.max_memory_mib,
            root_disk_size_mib: self.root_disk_size_mib,
            env: env_pairs
                .into_iter()
                .map(|(key, value)| EnvVar::new(key, value))
                .collect(),
            env_remove: self.env_remove.clone().unwrap_or_default(),
            labels: label_pairs,
            labels_remove: self.labels_remove.clone().unwrap_or_default(),
            workdir: self.workdir.clone(),
            secrets,
            secrets_remove: self.secrets_remove.clone().unwrap_or_default(),
            mounts,
            mounts_remove: self.mounts_remove.clone().unwrap_or_default(),
        };

        let builder = builder.with_patch(patch);
        Ok(match self.policy.as_deref().unwrap_or("no_restart") {
            "no_restart" => builder,
            "next_start" => builder.next_start(),
            "restart" => builder.restart(),
            other => {
                return Err(Error::from_reason(format!(
                    "unknown policy {other:?}; expected \"no_restart\", \"next_start\", or \"restart\""
                )));
            }
        })
    }

    /// Whether this request only computes a plan.
    fn is_dry_run(&self) -> bool {
        self.dry_run.unwrap_or(false)
    }

    /// Drive dry-run or apply and serialize the resulting plan to JSON.
    pub(crate) async fn run(&self, builder: SandboxModificationBuilder) -> Result<String> {
        let builder = self.configure(builder)?;
        let plan = if self.is_dry_run() {
            builder.dry_run().await
        } else {
            builder.apply().await
        }
        .map_err(to_napi_error)?;
        serde_json::to_string(&plan).map_err(|e| Error::from_reason(e.to_string()))
    }

    /// Drive dry-run or tracked apply and serialize the resulting `SandboxModificationResult` JSON.
    pub(crate) async fn run_tracked(&self, builder: SandboxModificationBuilder) -> Result<String> {
        let builder = self.configure(builder)?;
        run_modify_tracked(builder, self.is_dry_run()).await
    }
}

impl SecretModifySpec {
    /// Convert one `secrets` entry into the canonical secret patch, rejecting
    /// specs that set more than one of `env` / `value` / `store`. Errors name
    /// only the conflicting fields, never the secret material; the raw value
    /// moves straight into the patch's `Zeroizing` field.
    fn into_patch(self, name: String) -> Result<SecretModificationPatch> {
        let set: Vec<_> = [
            ("env", self.env.is_some()),
            ("value", self.value.is_some()),
            ("store", self.store.is_some()),
        ]
        .into_iter()
        .filter(|(_, present)| *present)
        .map(|(key, _)| format!("{key:?}"))
        .collect();
        if set.len() > 1 {
            return Err(Error::from_reason(format!(
                "secret {name:?}: {} are mutually exclusive; set at most one",
                set.join(" and ")
            )));
        }

        let violation_action = self
            .violation_action
            .as_deref()
            .map(parse_violation_action)
            .transpose()
            .map_err(|error| Error::from_reason(format!("secret {name:?}: {}", error.reason)))?;
        let source = match (self.env, self.store) {
            (Some(var), _) => Some(SecretSource::Env { var }),
            (_, Some(reference)) => Some(SecretSource::Store { reference }),
            _ => None,
        };

        Ok(SecretModificationPatch {
            name,
            source,
            value: self.value.unwrap_or_default().into(),
            placeholder: self.placeholder,
            allowed_hosts: self.allowed_hosts.unwrap_or_default(),
            substitution: self.substitution.map(substitution_from_spec),
            passthrough_hosts: self.allow_placeholder_for.unwrap_or_default(),
            violation_action,
            require_tls_identity: self.require_tls_identity,
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn cpu_count_u8(cpus: u32) -> Result<u8> {
    u8::try_from(cpus).map_err(|_| Error::from_reason(format!("cpu count {cpus} exceeds 255")))
}

fn substitution_from_spec(spec: SecretModifySubstitution) -> SecretSubstitution {
    let defaults = SecretSubstitution::default();
    SecretSubstitution {
        headers: spec.headers.unwrap_or(defaults.headers),
        header_fields: spec.header_fields.unwrap_or(defaults.header_fields),
        query: spec.query.unwrap_or(defaults.query),
        body: spec.body.unwrap_or(defaults.body),
    }
}

#[cfg(test)]
mod tests {
    use microsandbox::sandbox::{SecretSource, SecretSubstitution, SecretViolationAction};

    use super::*;

    fn convert_spec(
        name: String,
        spec: SecretModifySpec,
    ) -> Result<microsandbox::sandbox::SecretModificationPatch> {
        spec.into_patch(name)
    }

    fn spec() -> SecretModifySpec {
        SecretModifySpec::default()
    }

    fn locations(substitution: Option<SecretSubstitution>) -> (bool, Vec<String>, bool, bool) {
        let substitution = substitution.expect("substitution should be set");
        (
            substitution.headers,
            substitution.header_fields,
            substitution.query,
            substitution.body,
        )
    }

    #[test]
    fn partial_substitution_takes_create_defaults() {
        let patch = convert_spec(
            "API_KEY".into(),
            SecretModifySpec {
                substitution: Some(SecretModifySubstitution {
                    header_fields: Some(vec!["authorization".into()]),
                    ..SecretModifySubstitution::default()
                }),
                ..spec()
            },
        )
        .unwrap();
        assert_eq!(
            locations(patch.substitution),
            (true, vec!["authorization".into()], false, false)
        );

        let patch = convert_spec(
            "API_KEY".into(),
            SecretModifySpec {
                substitution: Some(SecretModifySubstitution {
                    query: Some(true),
                    ..SecretModifySubstitution::default()
                }),
                ..spec()
            },
        )
        .unwrap();
        assert_eq!(locations(patch.substitution), (true, vec![], true, false));
    }

    #[test]
    fn omitted_policy_fields_leave_the_stored_policy_alone() {
        let patch = convert_spec("API_KEY".into(), spec()).unwrap();
        assert!(patch.substitution.is_none());
        assert_eq!(patch.violation_action, None);
        assert_eq!(patch.require_tls_identity, None);
        assert!(patch.passthrough_hosts.is_empty());
    }

    #[test]
    fn violation_action_parses_and_rejects_unknown_values() {
        let patch = convert_spec(
            "API_KEY".into(),
            SecretModifySpec {
                violation_action: Some("block-and-terminate".into()),
                ..spec()
            },
        )
        .unwrap();
        assert_eq!(
            patch.violation_action,
            Some(SecretViolationAction::BlockAndTerminate)
        );

        let error = convert_spec(
            "API_KEY".into(),
            SecretModifySpec {
                violation_action: Some("explode".into()),
                ..spec()
            },
        )
        .unwrap_err();
        assert_eq!(
            error.reason,
            "secret \"API_KEY\": invalid secret violation action: explode"
        );
    }

    #[test]
    fn explicit_false_tls_identity_is_kept() {
        let patch = convert_spec(
            "API_KEY".into(),
            SecretModifySpec {
                require_tls_identity: Some(false),
                ..spec()
            },
        )
        .unwrap();
        assert_eq!(patch.require_tls_identity, Some(false));
    }

    #[test]
    fn allow_placeholder_for_maps_to_passthrough_hosts() {
        let patch = convert_spec(
            "API_KEY".into(),
            SecretModifySpec {
                allow_placeholder_for: Some(vec!["api.anthropic.com".into()]),
                ..spec()
            },
        )
        .unwrap();
        assert_eq!(patch.passthrough_hosts, vec!["api.anthropic.com"]);
    }

    #[test]
    fn secret_sources_stay_mutually_exclusive() {
        let error = convert_spec(
            "API_KEY".into(),
            SecretModifySpec {
                env: Some("HOST_KEY".into()),
                value: Some("dummy".into()),
                substitution: Some(SecretModifySubstitution::default()),
                ..spec()
            },
        )
        .unwrap_err();
        assert_eq!(
            error.reason,
            "secret \"API_KEY\": \"env\" and \"value\" are mutually exclusive; set at most one"
        );

        let patch = convert_spec(
            "API_KEY".into(),
            SecretModifySpec {
                env: Some("HOST_KEY".into()),
                ..spec()
            },
        )
        .unwrap();
        assert_eq!(
            patch.source,
            Some(SecretSource::Env {
                var: "HOST_KEY".into()
            })
        );
    }
}
