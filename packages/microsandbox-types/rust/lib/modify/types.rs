//! Sandbox modification contract shared by the SDKs, the CLI, and future backends.
//!
//! These are the serializable request/response types behind `sandbox.modify()`:
//! the patch a caller submits, and the plan that classifies each change. The
//! builder lives in the SDK and secret classification in the shared
//! `secret_plan` module. This module owns the shared data, plan checks, and
//! secret-material validation and resolution so every backend and language
//! binding speaks the same contract.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use super::network::NetworkModification;

use crate::domain::{
    EnvVar, HostPattern, PortProtocol, PublishedPortSpec, SecretEntry, SecretSubstitution,
    SecretViolationAction, SecretsConfig, VolumeMount,
};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// A requested sandbox modification.
///
/// This type is serializable so SDKs and the CLI can share one canonical
/// contract. The only field that may carry raw secret material is the
/// per-secret `value` inside [`SecretModificationPatch`]; plans derived from
/// a patch are always value-free.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct SandboxModificationPatch {
    /// Tenant network access rules to change. Omission leaves the policy unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<NetworkModification>,
    /// Desired effective vCPU count.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpus: Option<u8>,

    /// Desired boot-time maximum possible vCPU count.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_cpus: Option<u8>,

    /// Desired effective guest memory in MiB.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u32>,

    /// Desired boot-time maximum hotpluggable memory in MiB.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_memory_mib: Option<u32>,

    /// Desired root disk size in MiB. Managed kind: grow-only (the upper is a real ext4 image,
    /// so shrinking risks data loss and is rejected). Tmpfs kind: any direction, effective next
    /// boot. Disk-image kind: rejected (user-owned file). Accepts the legacy
    /// `oci_upper_size_mib` wire spelling.
    #[serde(alias = "oci_upper_size_mib", skip_serializing_if = "Option::is_none")]
    pub root_disk_size_mib: Option<u32>,

    /// Environment variables to set for future execs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<EnvVar>,

    /// Environment variable keys to remove.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env_remove: Vec<String>,

    /// Labels to set.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<(String, String)>,

    /// Label keys to remove.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels_remove: Vec<String>,

    /// Published ports to add or update, keyed by host address, port, and protocol.
    /// Omitted mappings remain unchanged; removal is explicit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<PublishedPortSpec>,

    /// Published host endpoints to remove.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports_remove: Vec<PublishedPortKey>,

    /// Desired working directory for future execs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workdir: Option<String>,

    /// Desired secret specs, keyed by secret name. The planner diffs each
    /// spec against the existing config to infer what changes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<SecretModificationPatch>,

    /// Secret names to remove. Removal is explicit: absence of a name from
    /// `secrets` never means removal.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets_remove: Vec<String>,

    /// Volume mounts to add. A mount at a guest path that already has one
    /// replaces it. Mounts are fixed when the VM boots, so a change needs a
    /// restart or the next start. Sandbox-owned volumes are created with the
    /// sandbox and are rejected here.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mounts: Vec<VolumeMount>,

    /// Guest paths whose mounts are removed. A path with no mount, or with a
    /// sandbox-owned volume, is a conflict.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mounts_remove: Vec<String>,
}

/// Host endpoint identifying a published port independently of its guest destination.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct PublishedPortKey {
    /// Host address to unpublish, such as `127.0.0.1`.
    pub host_bind: String,
    /// Host-side port.
    pub host_port: u16,
    /// Transport protocol; defaults to TCP.
    #[serde(default)]
    pub protocol: PortProtocol,
}

/// Policy selected for applying or planning a modification.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum ModificationPolicy {
    /// Apply only changes that can complete without restarting the running sandbox.
    #[default]
    NoRestart,

    /// Persist the desired config for the next start and leave any running VM unchanged.
    NextStart,

    /// Persist the patch and restart the sandbox if restart-required changes are present.
    Restart,
}

/// A desired secret spec inside a modification patch.
///
/// The spec is declarative: it states the target state for one secret (source
/// or value, placeholder, allowed hosts) and the planner infers the concrete
/// change — added, rotated, hosts updated, placeholder updated — by diffing
/// the spec against the existing config. Removal is explicit through
/// [`SandboxModificationPatch::secrets_remove`].
///
/// Only `value` may carry secret material, and only in-process: it is
/// [`Zeroizing`]-wrapped, redacted from `Debug` output, skipped by serde when
/// empty, and never copied into the plan.
#[derive(Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct SecretModificationPatch {
    /// Stable secret identity, usually the environment variable name.
    pub name: String,

    /// Host-side source reference to resolve the value from. Mutually
    /// exclusive with `value`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<SecretSource>,

    /// Raw secret value supplied by the caller, for embedders that hold only
    /// a value (e.g. from their own vault). Mutually exclusive with `source`.
    /// A value-based apply persists the value into the durable config until a
    /// later source-based rotate migrates the entry to a reference.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    #[cfg_attr(feature = "ts", ts(type = "string"))]
    pub value: Zeroizing<String>,

    /// Guest-visible placeholder/reference, if explicitly requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub placeholder: Option<String>,

    /// Desired allowed host patterns. Empty means "leave unchanged" for an
    /// existing secret; a new secret needs at least one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_hosts: Vec<String>,

    /// Desired substitution locations. `None` leaves an existing policy unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub substitution: Option<SecretSubstitution>,

    /// Desired hosts allowed to receive the placeholder unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub passthrough_hosts: Vec<String>,

    /// Per-secret blocking action. `None` leaves an existing policy unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub violation_action: Option<SecretViolationAction>,

    /// Whether substitution requires verified TLS identity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub require_tls_identity: Option<bool>,
}

/// Host-side source for secret material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SecretSource {
    /// Read the value from a host environment variable at apply time.
    Env {
        /// Host environment variable name.
        var: String,
    },

    /// Read the value from a host-side secret store reference.
    Store {
        /// Store-specific secret reference.
        reference: String,
    },
}

/// Serializable dry-run or apply plan for a sandbox modification.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct SandboxModificationPlan {
    /// Sandbox being modified.
    pub sandbox: String,

    /// Sandbox status used for classification.
    pub status: String,

    /// Whether the changes were applied.
    pub applied: bool,

    /// Modification policy used to produce the plan.
    pub policy: ModificationPolicy,

    /// Planned changes.
    pub changes: Vec<PlannedChange>,

    /// Conflicts that must be resolved before the patch can apply.
    pub conflicts: Vec<ModificationConflict>,

    /// Non-fatal warnings about the patch or current runtime capabilities.
    pub warnings: Vec<ModificationWarning>,

    /// Live resource resize outcomes, populated by apply when a live change ran.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resize_status: Vec<ResourceResizeStatus>,
}

/// One planned modification entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PlannedChange {
    /// Ordinary config change.
    Config(ConfigPlannedChange),

    /// Secret change. Values are omitted by construction.
    Secret(SecretPlannedChange),
}

/// Planned config change.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct ConfigPlannedChange {
    /// Config field being changed.
    pub field: String,

    /// Natural change type for table rendering.
    pub change: ChangeKind,

    /// Previous safe visible state.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<String>,

    /// New safe visible state.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,

    /// When or whether the change can take effect.
    pub disposition: ModificationDisposition,

    /// Human-readable reason for this classification, when useful.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Planned secret change.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct SecretPlannedChange {
    /// Table field name. This is always `secret`.
    pub field: String,

    /// Stable secret identity, usually the environment variable name.
    pub name: String,

    /// Natural change type for table rendering.
    pub change: SecretChangeKind,

    /// Previous guest-visible reference or placeholder.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before_ref: Option<String>,

    /// New guest-visible reference or placeholder.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after_ref: Option<String>,

    /// When or whether the change can take effect.
    pub disposition: ModificationDisposition,

    /// Allowed hosts after the requested change.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_hosts: Vec<String>,

    /// Human-readable reason for this classification, when useful.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Natural config change type for human output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "lowercase")]
pub enum ChangeKind {
    /// A field is being added.
    Added,

    /// A field is being updated.
    Updated,

    /// A field is being removed.
    Removed,
}

/// Natural secret change type for human output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub enum SecretChangeKind {
    /// A secret placeholder is being added.
    #[serde(rename = "added")]
    Added,

    /// A secret value is being rotated.
    #[serde(rename = "rotated")]
    Rotated,

    /// A secret is being removed.
    #[serde(rename = "removed")]
    Removed,

    /// A secret is being renamed.
    #[serde(rename = "renamed")]
    Renamed,

    /// Allowed hosts are being updated.
    #[serde(rename = "hosts updated")]
    HostsUpdated,

    /// The guest-visible placeholder is being updated.
    #[serde(rename = "placeholder updated")]
    PlaceholderUpdated,
}

/// When or whether a planned change can take effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub enum ModificationDisposition {
    /// Applies to the running VM now.
    #[serde(rename = "live")]
    Live,

    /// Persists to desired config and applies the next time the sandbox starts.
    #[serde(rename = "next start")]
    NextStart,

    /// Needs a restart before it can take effect.
    #[serde(rename = "requires restart")]
    RequiresRestart,

    /// Cannot be changed by `modify`.
    #[serde(rename = "unsupported")]
    Unsupported,
}

/// Conflict that blocks applying a modification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct ModificationConflict {
    /// Field with the conflict.
    pub field: String,

    /// Human-readable conflict description.
    pub message: String,
}

/// Warning emitted while planning a modification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct ModificationWarning {
    /// Field associated with the warning.
    pub field: String,

    /// Human-readable warning description.
    pub message: String,
}

/// Resource kind used by live resize convergence reporting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    /// vCPU count.
    Cpus,

    /// Guest memory.
    Memory,
}

/// Runtime convergence state for an accepted resource resize.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "kebab-case")]
pub enum ResourceConvergenceState {
    /// The runtime accepted the request.
    Accepted,

    /// The guest and VMM are still converging on the requested state.
    Converging,

    /// Desired, actual, and enforced state match; for a shrink, the guest has
    /// released the capacity.
    Applied,

    /// The guest refused or failed to cooperate.
    GuestRefused,

    /// The resize failed.
    Failed,
}

/// Status for a live resource resize.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct ResourceResizeStatus {
    /// Resource being resized.
    pub resource: ResourceKind,

    /// Requested value.
    pub requested: String,

    /// Actual value observed in the guest/runtime.
    pub actual: String,

    /// Host/VMM-enforced value.
    pub enforced: String,

    /// Convergence state.
    pub state: ResourceConvergenceState,
}

/// A conflict or disposition that prevents applying a modification plan.
#[derive(Debug, Error)]
#[error("{0}")]
pub struct ModificationPlanError(String);

/// Failure to validate or resolve secret material. Errors never contain secret values.
#[derive(Debug, Error)]
pub enum SecretModificationError {
    /// Adding a secret requires an inline value or source reference.
    #[error("secret {name} needs a host-side source or value to add")]
    MissingMaterialForAdd {
        /// Secret identity.
        name: String,
    },
    /// Both a raw value and a source reference were supplied.
    #[error("secret {name}: value and source are mutually exclusive")]
    ConflictingMaterial {
        /// Secret identity.
        name: String,
    },
    /// Store references cannot currently be resolved.
    #[error("secret {name}: store-backed secret sources are not supported yet")]
    UnsupportedStore {
        /// Secret identity.
        name: String,
    },
    /// Rotation has neither an inline value nor a source reference.
    #[error("secret {name} needs a host-side source or value to rotate")]
    MissingMaterial {
        /// Secret identity.
        name: String,
    },
    /// The environment variable is missing or cannot be read as Unicode.
    #[error("secret {name}: host environment variable {var} is not set")]
    MissingEnvironmentVariable {
        /// Secret identity.
        name: String,
        /// Host environment variable name.
        var: String,
    },
    /// The environment variable contains an empty value.
    #[error("secret {name}: host environment variable {var} is empty")]
    EmptyEnvironmentVariable {
        /// Secret identity.
        name: String,
        /// Host environment variable name.
        var: String,
    },
}

/// Secret material carried by one spec: a raw value or a source reference.
enum SecretMaterial {
    Value(zeroize::Zeroizing<String>),
    Source(SecretSource),
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl SecretsConfig {
    /// Apply one secret patch, preserving fields omitted from the patch.
    pub fn apply_modification(
        &mut self,
        spec: &SecretModificationPatch,
    ) -> Result<(), SecretModificationError> {
        let material = SecretMaterial::from_patch(spec)?;
        if let Some(entry) = self
            .secrets
            .iter_mut()
            .find(|entry| entry.env_var == spec.name)
        {
            match material {
                Some(SecretMaterial::Value(value)) => {
                    entry.value = value;
                    entry.source = None;
                }
                Some(SecretMaterial::Source(source)) => {
                    entry.value = zeroize::Zeroizing::new(String::new());
                    entry.source = Some(source);
                }
                None => {}
            }
            if let Some(placeholder) = &spec.placeholder {
                entry.placeholder = placeholder.clone();
            }
            if !spec.allowed_hosts.is_empty() {
                entry.allowed_hosts = parse_host_patterns(&spec.allowed_hosts);
            }
            if let Some(substitution) = &spec.substitution {
                entry.substitution = substitution.clone();
            }
            if !spec.passthrough_hosts.is_empty() {
                entry.passthrough_hosts = parse_host_patterns(&spec.passthrough_hosts);
            }
            if let Some(action) = &spec.violation_action {
                entry.violation_action = Some(action.clone());
            }
            if let Some(required) = spec.require_tls_identity {
                entry.require_tls_identity = required;
            }
        } else {
            let (value, source) = match material {
                Some(SecretMaterial::Value(value)) => (value, None),
                Some(SecretMaterial::Source(source)) => {
                    (zeroize::Zeroizing::new(String::new()), Some(source))
                }
                None => {
                    return Err(SecretModificationError::MissingMaterialForAdd {
                        name: spec.name.clone(),
                    });
                }
            };
            self.secrets.push(SecretEntry {
                env_var: spec.name.clone(),
                value,
                source,
                placeholder: spec
                    .placeholder
                    .clone()
                    .unwrap_or_else(|| format!("$MSB_{}", spec.name)),
                allowed_hosts: parse_host_patterns(&spec.allowed_hosts),
                substitution: spec.substitution.clone().unwrap_or_default(),
                passthrough_hosts: parse_host_patterns(&spec.passthrough_hosts),
                violation_action: spec.violation_action.clone(),
                require_tls_identity: spec.require_tls_identity.unwrap_or(true),
            });
        }
        Ok(())
    }
}

impl SecretModificationPatch {
    /// Validate material exclusivity and supported source kinds without resolving a value.
    /// A patch with no material is valid for edits to metadata or policy alone.
    pub fn validate_material(&self) -> Result<(), SecretModificationError> {
        if !self.value.is_empty() && self.source.is_some() {
            return Err(SecretModificationError::ConflictingMaterial {
                name: self.name.clone(),
            });
        }
        if matches!(self.source, Some(SecretSource::Store { .. })) {
            return Err(SecretModificationError::UnsupportedStore {
                name: self.name.clone(),
            });
        }
        Ok(())
    }

    /// Resolve rotation material in the calling process at apply time.
    /// A nonempty inline value wins; otherwise the source is resolved. Call
    /// `validate_material` separately to reject conflicting material inputs.
    pub fn resolve_value(&self) -> Result<String, SecretModificationError> {
        if !self.value.is_empty() {
            return Ok(self.value.as_str().to_owned());
        }
        let source =
            self.source
                .as_ref()
                .ok_or_else(|| SecretModificationError::MissingMaterial {
                    name: self.name.clone(),
                })?;
        source.resolve_value(&self.name)
    }
}

impl SecretSource {
    /// Creates a host environment-variable source.
    pub fn env(var: impl Into<String>) -> Self {
        Self::Env { var: var.into() }
    }

    /// Creates a host secret-store source.
    pub fn store(reference: impl Into<String>) -> Self {
        Self::Store {
            reference: reference.into(),
        }
    }

    /// Resolve this reference in the calling process. Errors identify the secret and
    /// environment variable, never the resolved value or a store reference.
    pub fn resolve_value(&self, name: &str) -> Result<String, SecretModificationError> {
        match self {
            Self::Env { var } => {
                let value = std::env::var(var).map_err(|_| {
                    SecretModificationError::MissingEnvironmentVariable {
                        name: name.to_owned(),
                        var: var.clone(),
                    }
                })?;
                if value.is_empty() {
                    return Err(SecretModificationError::EmptyEnvironmentVariable {
                        name: name.to_owned(),
                        var: var.clone(),
                    });
                }
                Ok(value)
            }
            Self::Store { .. } => Err(SecretModificationError::UnsupportedStore {
                name: name.to_owned(),
            }),
        }
    }
}

impl SandboxModificationPlan {
    /// The live CPU target, when the plan classified the `cpus` change as live.
    pub fn live_cpu_target(&self, patch: &SandboxModificationPatch) -> Option<u8> {
        let live_cpus = self.changes.iter().any(|change| {
            matches!(
                change,
                PlannedChange::Config(change)
                    if change.field == "cpus"
                        && matches!(change.disposition, ModificationDisposition::Live)
            )
        });
        if live_cpus { patch.cpus } else { None }
    }

    /// The live memory target in MiB, when the plan classified `memory` as live.
    pub fn live_memory_target(&self, patch: &SandboxModificationPatch) -> Option<u32> {
        let live_memory = self.changes.iter().any(|change| {
            matches!(
                change,
                PlannedChange::Config(change)
                    if change.field == "memory"
                        && matches!(change.disposition, ModificationDisposition::Live)
            )
        });
        if live_memory { patch.memory_mib } else { None }
    }

    /// Reject conflicts, unsupported changes, and unapproved restart requirements.
    pub fn validate_apply_supported(&self) -> Result<(), ModificationPlanError> {
        if let Some(conflict) = self.conflicts.first() {
            return Err(ModificationPlanError(format!(
                "cannot apply modification: {}",
                conflict.message
            )));
        }

        for change in &self.changes {
            match change {
                PlannedChange::Config(change) => {
                    if matches!(change.disposition, ModificationDisposition::Unsupported) {
                        return Err(ModificationPlanError(format!(
                            "cannot apply modification: {} is unsupported",
                            change.field
                        )));
                    }
                    if matches!(change.disposition, ModificationDisposition::RequiresRestart) {
                        if self.policy == ModificationPolicy::Restart {
                            continue;
                        }
                        return Err(ModificationPlanError(format!(
                            "cannot apply modification: {} requires restart",
                            change.field
                        )));
                    }
                }
                PlannedChange::Secret(change) => {
                    if matches!(change.disposition, ModificationDisposition::Unsupported) {
                        let reason = change
                            .reason
                            .as_deref()
                            .map(|reason| format!(" ({reason})"))
                            .unwrap_or_default();
                        return Err(ModificationPlanError(format!(
                            "cannot apply modification: secret {} is unsupported{reason}",
                            change.name
                        )));
                    }
                    if matches!(change.disposition, ModificationDisposition::RequiresRestart) {
                        if self.policy == ModificationPolicy::Restart {
                            continue;
                        }
                        return Err(ModificationPlanError(format!(
                            "cannot apply modification: secret {} requires restart",
                            change.name
                        )));
                    }
                }
            }
        }

        Ok(())
    }

    /// Whether any planned change requires a sandbox restart.
    pub fn requires_restart(&self) -> bool {
        self.changes.iter().any(|change| match change {
            PlannedChange::Config(change) => {
                matches!(change.disposition, ModificationDisposition::RequiresRestart)
            }
            PlannedChange::Secret(change) => {
                matches!(change.disposition, ModificationDisposition::RequiresRestart)
            }
        })
    }
}

impl SecretMaterial {
    /// Extract the material from a spec, enforcing the value/source exclusivity
    /// and the store-source gap. Errors carry the secret name only.
    fn from_patch(spec: &SecretModificationPatch) -> Result<Option<Self>, SecretModificationError> {
        spec.validate_material()?;
        if !spec.value.is_empty() {
            return Ok(Some(Self::Value(spec.value.clone())));
        }
        Ok(spec.source.clone().map(Self::Source))
    }
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl ResourceConvergenceState {
    /// Whether the state can no longer change without a new request.
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Applied | Self::GuestRefused | Self::Failed)
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl std::fmt::Debug for SecretModificationPatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretModificationPatch")
            .field("name", &self.name)
            .field("source", &self.source)
            .field("value", &"[REDACTED]")
            .field("placeholder", &self.placeholder)
            .field("allowed_hosts", &self.allowed_hosts)
            .finish()
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn parse_host_patterns(hosts: &[String]) -> Vec<HostPattern> {
    hosts.iter().map(|host| HostPattern::parse(host)).collect()
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn convergence_terminality() {
        assert!(!ResourceConvergenceState::Accepted.is_terminal());
        assert!(!ResourceConvergenceState::Converging.is_terminal());
        assert!(ResourceConvergenceState::Applied.is_terminal());
        assert!(ResourceConvergenceState::GuestRefused.is_terminal());
        assert!(ResourceConvergenceState::Failed.is_terminal());
    }
}
