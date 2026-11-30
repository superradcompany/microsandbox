//! Operation inputs, deliberately separate from the persisted sandbox configuration.

use microsandbox_types::{ExternalMountRestorePolicy, SandboxSpec, SandboxSpecPatch};
use serde::{Deserialize, Serialize};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Caller-authorized resource choices. Captured handles, leases and inspected metadata are
/// intentionally absent: the supervisor must acquire and validate those itself.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreResourceChoices {
    /// Explicit permission to restore without unavailable external backing.
    pub allow_missing: bool,
    /// Explicit permission to inherit validated source-local resource bindings.
    pub inherit: bool,
    /// Guest paths selecting captured disk contents.
    pub captured: Vec<String>,
    /// Guest paths explicitly remapped by the caller.
    pub mapped: Vec<String>,
}

/// An already classified source. Paths are absolute in the supervisor's host namespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RestoreSource {
    /// Named store selector, distinct from an immutable snapshot ID or filesystem path.
    Selector {
        /// Store selector such as `group:name`.
        value: String,
    },
    /// Catalog identifier; must never be reinterpreted as a file in another cwd.
    Id {
        /// Identifier in the selected home.
        value: String,
    },
    /// Local artifact or archive.
    Path {
        /// Absolute host path, without canonicalizing through symlinks.
        value: String,
    },
}

/// Restore intent survives transport; materialization and source leases do not cross it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreConstruction {
    /// Exact source selected by the caller.
    pub source: RestoreSource,
    /// Cold boot captured disk state instead of resuming execution.
    pub disk_only: bool,
    /// Restore memory through private copy-on-write mappings.
    pub cow_memory: bool,
    /// Explicit base required by a dependent archive.
    pub base: Option<String>,
}

/// Initial workload intent is not inferred from a persisted image CMD.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum InitialWorkload {
    /// Boot an idle sandbox.
    #[default]
    None,
    /// The caller owns foreground execution after readiness.
    Foreground {
        /// Optional one-shot command override.
        command: Option<Vec<String>>,
    },
    /// Launch the resolved command before detached creation completes.
    Background,
}

/// Whether a one-shot workload temporarily overrode the durable command.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum OriginalCommand {
    /// No override was applied.
    #[default]
    Unchanged,
    /// Restore this command after the one-shot launch; `None` is an explicit original absence.
    Restore {
        /// Original image command.
        command: Option<Vec<String>>,
    },
}

/// Typed construction document for create, restore and fork. Do not flatten the spec: serde's
/// flattened intermediate loses the binary/non-human-readable context of IP addresses.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxConstruction {
    /// Resolved backend-neutral values, using the existing domain contract.
    pub spec: SandboxSpec,
    /// Preserve omission versus explicit clears during backend configuration layering.
    pub caller: Option<SandboxSpecPatch>,
    /// Only explicit resource authorizations, never captured state or process-local leases.
    pub resources: RestoreResourceChoices,
    /// Explicit validation policy, separate from permission to access external resources.
    pub external_mount_policy: ExternalMountRestorePolicy,
    /// Required source and restore mode, absent only for a fresh create or live fork.
    pub restore: Option<RestoreConstruction>,
    /// Requested initial workload.
    pub workload: InitialWorkload,
    /// Original durable command when the workload supplied a temporary override.
    pub original_command: OriginalCommand,
    /// Whether PID 1 init routing owns the requested workload.
    pub init_owns_workload: bool,
    /// Number of operation-only workload arguments appended to init.
    pub init_workload_arg_count: u32,
}
