//! Collection, diffing, and input verification for `msb-managed/` secret references.

use std::collections::BTreeSet;

use microsandbox_types::{OutboundProxy, SandboxModificationPatch, SecretSource};
use serde_json::Value;

use super::backend::SecretStore;
use crate::{MicrosandboxError, MicrosandboxResult, sandbox::SandboxConfig};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Set of SDK-managed `msb-managed/` references owned by a sandbox or row snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ManagedSecretRefs {
    references: BTreeSet<String>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl ManagedSecretRefs {
    /// Collect all `msb-managed/` references present in a parsed [`SandboxConfig`].
    pub(crate) fn from_config(config: &SandboxConfig) -> Self {
        let mut refs = Self::default();
        refs.extend_from_config(config);
        refs
    }

    /// Collect all `msb-managed/` references from serialized sandbox config or overrides JSON.
    ///
    /// Malformed JSON yields an empty set so cleanup never blocks sandbox removal.
    pub(crate) fn from_json(raw: &str) -> Self {
        let Ok(value) = serde_json::from_str::<Value>(raw) else {
            return Self::default();
        };

        let mut references = BTreeSet::new();
        collect_from_value(&value, &mut references);
        Self { references }
    }

    /// Collect all `msb-managed/` references across optional JSON columns of a sandbox row.
    pub(crate) fn from_row(
        config: Option<&str>,
        active_config: Option<&str>,
        caller_config_overrides: Option<&str>,
    ) -> Self {
        let mut references = BTreeSet::new();
        for raw in [config, active_config, caller_config_overrides]
            .into_iter()
            .flatten()
        {
            references.extend(Self::from_json(raw).references);
        }

        Self { references }
    }

    /// Collect `msb-managed/` references present in `active_config` that are no longer referenced by
    /// `config` or `caller_config_overrides`.
    pub(crate) fn superseded_active(
        config: &str,
        active_config: Option<&str>,
        caller_config_overrides: Option<&str>,
    ) -> Self {
        let Some(active_json) = active_config else {
            return Self::default();
        };

        let active = Self::from_json(active_json);
        if active.is_empty() {
            return Self::default();
        }

        let retained = Self::from_row(Some(config), None, caller_config_overrides);
        active.difference(&retained)
    }

    /// Verify caller-supplied secret inputs for a local create, restore, or branch before any
    /// staging or catalog mutation.
    pub(crate) fn verify_create_inputs(
        config: &SandboxConfig,
        is_branch: bool,
    ) -> MicrosandboxResult<()> {
        if !is_branch {
            verify_no_caller_managed_refs(config)?;
        }

        let Some(secrets) = &config.spec.network.secrets else {
            return Ok(());
        };

        for entry in &secrets.secrets {
            if !entry.value.is_empty() && entry.source.is_some() {
                return Err(MicrosandboxError::InvalidConfig(format!(
                    "secret {}: value and source are mutually exclusive",
                    entry.env_var
                )));
            }
        }

        Ok(())
    }

    /// Verify that a sandbox modification patch does not supply reserved `msb-managed/` references.
    pub(crate) fn verify_patch(patch: &SandboxModificationPatch) -> MicrosandboxResult<()> {
        for spec in &patch.secrets {
            if let Some(SecretSource::Store { reference }) = &spec.source {
                SecretStore::verify_user_reference(reference)?;
            }
        }

        Ok(())
    }

    /// Whether this set contains no managed references.
    pub(crate) fn is_empty(&self) -> bool {
        self.references.is_empty()
    }

    /// Add all `msb-managed/` references from `config` into this set.
    pub(crate) fn extend_from_config(&mut self, config: &SandboxConfig) {
        if let Some(secrets) = &config.spec.network.secrets {
            for entry in &secrets.secrets {
                if let Some(SecretSource::Store { reference }) = &entry.source
                    && SecretStore::is_managed_reference(reference)
                {
                    self.references.insert(reference.clone());
                }
            }
        }

        if let Some(overrides) = &config.caller_config_overrides
            && let Some(entries) = overrides
                .spec
                .network
                .secrets
                .as_ref()
                .and_then(|secrets| secrets.get_secrets())
        {
            for entry in entries {
                if let Some(SecretSource::Store { reference }) = &entry.source
                    && SecretStore::is_managed_reference(reference)
                {
                    self.references.insert(reference.clone());
                }
            }
        }
    }

    /// Return references present in `self` that are not in `retained`.
    pub(crate) fn difference(&self, retained: &Self) -> Self {
        let references = self
            .references
            .difference(&retained.references)
            .cloned()
            .collect();
        Self { references }
    }

    /// Consume this set into a `Vec<String>` for store cleanup.
    pub(crate) fn into_vec(self) -> Vec<String> {
        self.references.into_iter().collect()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.references.len()
    }

    #[cfg(test)]
    pub(crate) fn contains(&self, reference: &str) -> bool {
        self.references.contains(reference)
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl From<Vec<String>> for ManagedSecretRefs {
    fn from(references: Vec<String>) -> Self {
        Self {
            references: references.into_iter().collect(),
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn verify_no_caller_managed_refs(config: &SandboxConfig) -> MicrosandboxResult<()> {
    if let Some(secrets) = &config.spec.network.secrets {
        for entry in &secrets.secrets {
            if let Some(SecretSource::Store { reference }) = &entry.source {
                SecretStore::verify_user_reference(reference)?;
            }
        }
    }

    if let Some(proxy) = &config.spec.network.outbound_proxy {
        verify_proxy_not_managed(proxy)?;
    }

    if let Some(overrides) = &config.caller_config_overrides {
        if let Some(entries) = overrides
            .spec
            .network
            .secrets
            .as_ref()
            .and_then(|secrets| secrets.get_secrets())
        {
            for entry in entries {
                if let Some(SecretSource::Store { reference }) = &entry.source {
                    SecretStore::verify_user_reference(reference)?;
                }
            }
        }

        if let Some(Some(proxy)) = &overrides.spec.network.outbound_proxy {
            verify_proxy_not_managed(proxy)?;
        }
    }

    Ok(())
}

fn verify_proxy_not_managed(proxy: &OutboundProxy) -> MicrosandboxResult<()> {
    let password = match proxy {
        OutboundProxy::HttpConnect {
            credentials: Some(credentials),
            ..
        } => Some(&credentials.password),
        OutboundProxy::Socks5 {
            credentials: Some(credentials),
            ..
        } => Some(&credentials.password),
        OutboundProxy::HttpConnect {
            credentials: None, ..
        }
        | OutboundProxy::Socks5 {
            credentials: None, ..
        }
        | _ => None,
    };

    if let Some(SecretSource::Store { reference }) = password {
        SecretStore::verify_user_reference(reference)?;
    }

    Ok(())
}

fn collect_from_value(value: &Value, refs: &mut BTreeSet<String>) {
    match value {
        Value::Object(map) => {
            if map.get("kind").and_then(Value::as_str) == Some("store")
                && let Some(reference) = map.get("reference").and_then(Value::as_str)
                && SecretStore::is_managed_reference(reference)
            {
                refs.insert(reference.to_owned());
            }

            for child in map.values() {
                collect_from_value(child, refs);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_from_value(item, refs);
            }
        }
        _ => {}
    }
}
