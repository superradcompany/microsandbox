//! The local modification engine: it plans a patch against the persisted
//! config and applies it live, to the persisted config, or through a restart.

#[cfg(feature = "net")]
use std::collections::HashMap;
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io, mem,
    sync::Arc,
    time::Duration,
};

use microsandbox_control_client::{
    ControlClientError, Delivery, GrowRootDisk, SecretsResult, SetCpuTarget, SetMemoryTarget,
    UpdateSecrets,
};
use microsandbox_protocol::control::{ErrorEffect, SecretChange, SecretInstallBatch};
use microsandbox_protocol::resize::ResizeTarget;
use microsandbox_runtime::control::{SecretLiveChange, SecretValue};
use microsandbox_types::secret_plan::{
    self, DesiredSecret, RunningSecret, SecretPlanCapability, SecretPlanInput, SecretPlanStatus,
    SecretSettings,
};
use microsandbox_types::{
    EnvVar, HostPermissions, MountOptions, NamedVolumeCreate, NamedVolumeMode, OwnedVolumeStorage,
    RootDisk, RootfsSource, StatVirtualization, VolumeKind, VolumeMount,
    canonical_guest_mount_path,
};
use microsandbox_utils::process_lock;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, Set, sea_query::Expr};
use sha2::{Digest, Sha256};
use tokio::task::JoinHandle;

#[cfg(feature = "local")]
use crate::context::local::control::LabelUpdateOwner;
#[cfg(feature = "local")]
use crate::context::local::creation::{self, CreationStorage};
use crate::context::local::volume::lock_named_volume_mounts;
use crate::context::local::{SandboxStartOptions, host_paths};
use crate::context::{
    Context, ControlSession,
    sandbox::{SandboxIdentity, SandboxInner},
};
use crate::db::entity::{
    sandbox as sandbox_entity, sandbox_label as sandbox_label_entity, volume as volume_entity,
};
use crate::error::{Operation, UnsupportedReason};
use crate::runtime::SpawnMode;
use crate::runtime::launch_contract::{validate_runtime_config, validate_runtime_workdir};
use crate::runtime::spawn::{
    DiskReservations, probe_added_disks, reserve_added_disks, validate_disk_attachments,
};
use crate::sandbox::resize;
#[cfg(feature = "net")]
use crate::secret_store::LocalSecretResolver;
use crate::secret_store::{ManagedSecretRefs, SecretStore, StagedManagedSecrets};
use crate::volume::{lock_volume_name, validate_volume_name};
use crate::{LocalContext, MicrosandboxError, MicrosandboxResult};

use super::{
    ChangeKind, ConfigPlannedChange, ModificationConflict, ModificationDisposition,
    ModificationPolicy, ModificationWarning, PlannedChange, ResourceConvergenceState, ResourceKind,
    ResourceResizeStatus, SandboxModificationBuilder, SandboxModificationPatch,
    SandboxModificationPlan, SandboxModificationResult, SecretChangeKind, SecretModificationPatch,
    SecretSource,
};
use crate::sandbox::{
    Sandbox, SandboxConfig, SandboxRecord, SandboxStatus, validate_volume_mounts,
};

use super::{network, ports};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Bound on waiting for the sandbox transition guard while named-volume locks are held:
/// a concurrent lifecycle operation can hold the guard while waiting for those locks.
const RESTART_TRANSITION_TIMEOUT: Duration = Duration::from_secs(5);
const LIVE_RESIZE_UNAVAILABLE: &str =
    "live CPU and memory resize are not available in this runtime yet";
const EXEC_DEFAULTS_APPLY_BY_RESTART: &str =
    "the restart policy restarts the sandbox, so PID 1 and the startup command get it too";
const LIVE_EXEC_DEFAULT_UPDATE_NEEDS_ACTIVE_CONFIG: &str =
    "live env and workdir updates need an active configuration snapshot; restart to apply them";
const LIVE_ENV_REMOVAL_NEEDS_NEWER_AGENT: &str =
    "the running guest agent keeps removed variables until restart; restart to apply it";
const LIVE_LABEL_UPDATE_NEEDS_ACTIVE_CONFIG: &str =
    "live label updates need an active configuration snapshot; restart the sandbox to apply them";
const LIVE_MOUNT_UPDATE_UNAVAILABLE: &str =
    "mounts are fixed when the VM boots; adding or removing one needs a restart";
const UPPER_LIVE_RESIZE_UNAVAILABLE: &str =
    "the mounted upper filesystem cannot be resized while the sandbox is running";
const UPPER_GROWS_ON_NEXT_START: &str =
    "the upper.ext4 file grows during the next start's pre-boot preparation";
const FUTURE_EXECS_ONLY: &str =
    "applies to future execs only; running processes keep their current environment";
const LIVE_EXEC_DEFAULTS_NEW_COMMANDS_ONLY: &str = "applies to commands started from now on; running processes, PID 1 and its services, and the startup command keep their current values";
const NEXT_START_EXEC_DEFAULTS: &str =
    "applies from the next start; commands started before then keep the current values";
const TLS_FIELD: &str = "tls";
const TLS_INTERCEPTION_REQUIRES_RESTART: &str =
    "TLS-identity secrets require interception, which cannot be enabled on a running sandbox";
const ROOT_DISK_FIELD: &str = "root_disk_size";
const ENV_FIELD: &str = "env";
const LABEL_FIELD: &str = "label";
const WORKDIR_FIELD: &str = "workdir";
const MOUNT_FIELD: &str = "mount";
const RUNTIME_FIELD: &str = "runtime";

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

struct DesiredResources {
    max_cpus: u8,
    max_memory_mib: u32,
}

/// One planned mount change, with the guest path as its identity.
struct MountDelta {
    kind: ChangeKind,
    before: Option<String>,
    after: Option<String>,
}

/// The lifecycle state required by a desired-configuration save.
#[derive(Clone, Copy)]
enum ExpectedSandboxState<'a> {
    /// This apply stopped the sandbox for a restart, so it must still be stopped.
    StoppedForRestart,

    /// The sandbox is in the planned lifecycle phase with the same active configuration.
    AsPlanned {
        status: SandboxStatus,
        active_config_json: Option<&'a str>,
    },
}

/// Compare the saved configuration and, when needed, the lifecycle state in the write.
struct ConfigWriteGuard<'a> {
    expected_config: &'a str,
    // None skips the comparison. Some(None) requires a SQL NULL.
    expected_caller_overrides: Option<Option<&'a str>>,
    expected_state: Option<ExpectedSandboxState<'a>>,
}

/// Cross-process advisory lock serializing read-plan-mutate-persist cycles for one sandbox name.
struct LiveModifyLock(File);

/// A compare-guarded replacement of the sandbox row's `active_config`.
struct ActiveConfigUpdate {
    /// The `active_config` value the write expects to find.
    expected_json: String,
    /// The `active_config` value to store.
    active_config_json: String,
}

/// Live-control operations the running sandbox process actually serves,
/// discovered through the control socket's `capabilities` op.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct LiveControl {
    /// Host understands root growth; the runtime separately preflights its guest.
    pub(super) root_disk_grow: bool,
    /// CPU and memory resize targets are served.
    pub(super) cpu_resize: bool,
    pub(super) memory_resize: bool,

    /// Secret rotation, removal, and allowed-host updates are served.
    pub(super) secrets: bool,
    /// `control.network.modify` is served: policy, published ports, and live settings.
    pub(super) network: bool,
    /// The running guest can also change what it trusts: TLS interception and host CAs.
    pub(super) guest_trust: bool,
    /// The runtime commits new proxy bindings and guest placeholders together.
    pub(super) secrets_install: bool,
}

/// Shared planning state for port and network rules.
pub(super) struct ModificationPlanner<'a> {
    #[cfg(test)]
    pub(super) name: String,
    pub(super) status: SandboxStatus,
    pub(super) config: &'a SandboxConfig,
    pub(super) active: Option<&'a SandboxConfig>,
    pub(super) live: LiveControl,
    pub(super) patch: &'a SandboxModificationPatch,
    pub(super) policy: ModificationPolicy,
    pub(super) changes: Vec<PlannedChange>,
    pub(super) conflicts: Vec<ModificationConflict>,
    pub(super) warnings: Vec<ModificationWarning>,
}

impl<'a> ModificationPlanner<'a> {
    #[cfg(test)]
    pub(super) fn new(
        name: String,
        status: SandboxStatus,
        config: &'a SandboxConfig,
        active: Option<&'a SandboxConfig>,
        live: LiveControl,
        patch: &'a SandboxModificationPatch,
        policy: ModificationPolicy,
    ) -> Self {
        Self {
            name,
            status,
            config,
            active,
            live,
            patch,
            policy,
            changes: Vec::new(),
            conflicts: Vec::new(),
            warnings: Vec::new(),
        }
    }

    #[cfg(test)]
    pub(super) fn build(self) -> SandboxModificationPlan {
        build_plan(
            self.name,
            self.status,
            self.config,
            self.active,
            self.live,
            false,
            self.patch.clone(),
            self.policy,
        )
    }

    pub(super) fn is_running(&self) -> bool {
        running_status(self.status)
    }

    pub(super) fn spec_change(
        &self,
        field: &str,
        kind: ChangeKind,
        before: Option<String>,
        after: Option<String>,
        reason: &str,
    ) -> PlannedChange {
        spec_change(field, kind, before, after, self.status, self.policy, reason)
    }
}

/// Owned catalog identity and CAS guard extracted from a [`SandboxRecord`] so cancellation-safe
/// commit tasks can own the write without borrowing the record.
struct PersistTarget {
    name: String,
    db_id: i32,
    expected_config: String,
    expected_caller_overrides: Option<String>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl SandboxConfig {
    /// Apply planned settings to this config and update the saved caller overrides.
    ///
    /// Only changed fields are recorded, so unrelated inherited defaults remain
    /// free to change on rebuild. Secret changes are applied separately. This
    /// updates configuration in memory; it does not persist it or change the VM.
    pub(super) fn apply_modification(&mut self, patch: &SandboxModificationPatch) {
        let config_patch = self.config_patch_for_modification(patch);
        config_patch.clone().apply_to(self);

        // Effective resource targets must fit even when their maximum is inherited.
        self.spec.resources.max_cpus = self.spec.resources.max_cpus.max(self.spec.resources.cpus);
        self.spec.resources.max_memory_mib = self
            .spec
            .resources
            .max_memory_mib
            .max(self.spec.resources.memory_mib);

        self.caller_config_overrides
            .get_or_insert_with(Default::default)
            .overlay_mut(config_patch);
    }

    /// Translate modification operations into values that can be applied and saved.
    ///
    /// Resolve removals and dependent settings against the current config. Keep
    /// this destructuring exhaustive so adding a modification field requires handling it
    /// here, or explicitly delegating it to a separate path such as secrets.
    fn config_patch_for_modification(
        &self,
        patch: &SandboxModificationPatch,
    ) -> crate::sandbox::SandboxConfigPatch {
        let SandboxModificationPatch {
            // Network policy and settings are applied by network.rs.
            network: _,
            cpus,
            max_cpus,
            memory_mib,
            max_memory_mib,
            root_disk_size_mib,
            env,
            env_remove,
            labels,
            labels_remove,
            ports,
            ports_remove,
            workdir,
            // Secrets are validated and recorded by update_secrets.
            secrets: _,
            secrets_remove: _,
            // Mounts are validated and recorded by apply_mount_patch_to_config.
            mounts: _,
            mounts_remove: _,
        } = patch;

        let mut result = crate::sandbox::SandboxConfigPatch::new();
        let spec = &mut result.spec;
        spec.resources.cpus = *cpus;
        spec.resources.memory_mib = *memory_mib;
        spec.runtime.workdir = workdir.clone().map(Some);

        // Keep a previously explicit maximum in sync when resizing raises it.
        // Otherwise leave inherited capacity out of the saved caller overrides.
        let saved = self.caller_config_overrides.as_deref();
        spec.resources.max_cpus = max_cpus
            .or_else(|| {
                cpus.and_then(|_| {
                    saved
                        .and_then(|saved| saved.spec.resources.max_cpus)
                        .map(|_| self.spec.resources.max_cpus)
                })
            })
            .map(|maximum| maximum.max(cpus.unwrap_or(self.spec.resources.cpus)));
        spec.resources.max_memory_mib = max_memory_mib
            .or_else(|| {
                memory_mib.and_then(|_| {
                    saved
                        .and_then(|saved| saved.spec.resources.max_memory_mib)
                        .map(|_| self.spec.resources.max_memory_mib)
                })
            })
            .map(|maximum| maximum.max(memory_mib.unwrap_or(self.spec.resources.memory_mib)));

        if let Some(size_mib) = root_disk_size_mib {
            let mut image = self.spec.image.clone();
            if let RootfsSource::Oci(oci) = &mut image {
                match &mut oci.root_disk {
                    Some(RootDisk::Managed { size_mib: size })
                    | Some(RootDisk::Tmpfs { size_mib: size })
                    | Some(RootDisk::Flat { size_mib: size, .. }) => *size = Some(*size_mib),
                    // The planner rejects resizing user-owned disk images.
                    Some(RootDisk::DiskImage { .. }) => {}
                    None => {
                        oci.root_disk = Some(RootDisk::Managed {
                            size_mib: Some(*size_mib),
                        })
                    }
                }
            }
            spec.image = Some(image);
        }

        if !env.is_empty() || !env_remove.is_empty() {
            let mut environment = self.spec.env.clone();
            for var in patched_env(patch) {
                let Some(last) = environment.iter().rposition(|entry| entry.key == var.key) else {
                    environment.push(var.clone());
                    continue;
                };
                // Preserve duplicates for unchanged values; otherwise update the
                // last entry (the one commands see) and remove earlier copies.
                if environment[last].value == var.value {
                    continue;
                }
                let mut rest = environment.split_off(last);
                rest[0].value = var.value.clone();
                environment.retain(|entry| entry.key != var.key);
                environment.append(&mut rest);
            }
            environment.retain(|entry| !env_remove.contains(&entry.key));
            spec.replace_env_mut(environment);
        }

        if !labels.is_empty() || !labels_remove.is_empty() {
            let mut updated = self.spec.labels.clone();
            updated.extend(labels.iter().cloned());
            updated.retain(|key, _| !labels_remove.contains(key));
            spec.replace_labels_mut(updated);
        }

        if !ports.is_empty() || !ports_remove.is_empty() {
            // The planner validated the complete resulting set before mutation.
            spec.network.ports = Some(self.modified_ports(patch));
        }

        result
    }

    /// Update env, labels, and workdir in this config without recording overrides or persisting it.
    ///
    /// Used for the running config when these settings are applied live; the full
    /// modification path records caller overrides on the desired config.
    fn update_live_settings(&mut self, patch: &SandboxModificationPatch) {
        let live = SandboxModificationPatch {
            env: patch.env.clone(),
            env_remove: patch.env_remove.clone(),
            labels: patch.labels.clone(),
            labels_remove: patch.labels_remove.clone(),
            workdir: patch.workdir.clone(),
            ..Default::default()
        };
        self.config_patch_for_modification(&live).apply_to(self);
        if let Some(origin) = &mut self.environment_provenance {
            origin.retain_matching(&self.spec.env, self.spec.init.as_ref());
        }
    }

    /// Validate and apply secret changes, then record the resulting secret and TLS overrides.
    /// This updates configuration in memory; persistence and live delivery are separate.
    ///
    /// A source-based spec records the host-side reference and drops any previously inlined raw
    /// value; the value is resolved from the source at spawn time. Local `apply` stages new
    /// literal secret inputs into the host secret store as `msb-managed/` references before
    /// calling this method so durable rows never store new plaintext.
    #[cfg(feature = "net")]
    pub(super) fn update_secrets(
        &mut self,
        patch: &SandboxModificationPatch,
    ) -> MicrosandboxResult<()> {
        if patch.secrets.is_empty() && patch.secrets_remove.is_empty() {
            return Ok(());
        }

        let mut network = self.local_network_config()?;
        for spec in &patch.secrets {
            apply_secret_spec(&mut network.secrets, spec)?;
        }
        network
            .secrets
            .secrets
            .retain(|entry| !patch.secrets_remove.contains(&entry.env_var));

        // TLS-identity secrets require interception; deliberate plain-HTTP
        // secrets do not. This is one-way because TLS may have been enabled for
        // independent reasons.
        if !network.tls.enabled && network.secrets.has_tls_identity_secrets() {
            network.tls.enabled = true;
        }

        // Enforce env-var and placeholder shape rules before anything persists;
        // validation errors carry entry indexes and sizes, never values.
        network.secrets.validate().map_err(|err| {
            crate::MicrosandboxError::InvalidConfig(format!("invalid secret configuration: {err}"))
        })?;

        self.set_local_network_config(network)?;

        let caller_overrides = self
            .caller_config_overrides
            .get_or_insert_with(Default::default);
        caller_overrides.spec.network.secrets = self
            .spec
            .network
            .secrets
            .clone()
            .map(microsandbox_types::SecretsConfigPatch::from_present_fields);
        caller_overrides.spec.network.tls = self
            .spec
            .network
            .tls
            .clone()
            .map(microsandbox_types::TlsConfigPatch::from_present_fields);
        Ok(())
    }

    /// Accept an unchanged secret configuration; reject secret edits without networking support.
    #[cfg(not(feature = "net"))]
    pub(super) fn update_secrets(
        &mut self,
        patch: &SandboxModificationPatch,
    ) -> MicrosandboxResult<()> {
        if patch.secrets.is_empty() && patch.secrets_remove.is_empty() {
            return Ok(());
        }
        Err(crate::MicrosandboxError::unsupported(
            Operation::SandboxModify,
            UnsupportedReason::RequiresCrateFeature("net"),
        ))
    }
}

impl PersistTarget {
    fn from_record(handle: &SandboxRecord) -> MicrosandboxResult<Self> {
        let local = handle
            .local_state()
            .ok_or_else(|| MicrosandboxError::local_only(Operation::SandboxModify))?;
        Ok(Self {
            name: handle.name().to_owned(),
            db_id: local.db_id,
            expected_config: handle.config_json().to_owned(),
            expected_caller_overrides: local.caller_config_overrides_json.clone(),
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl From<LiveControl> for SecretPlanCapability {
    /// Local delivers rotation, allowed-host updates and removal together when
    /// the runtime serves live secret updates, and can always restart.
    fn from(live: LiveControl) -> Self {
        Self {
            supported: cfg!(feature = "net"),
            live: live.secrets,
            restart: true,
        }
    }
}

impl Drop for LiveModifyLock {
    fn drop(&mut self) {
        let _ = process_lock::unlock(&self.0);
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Verify that `handle` is still the same local sandbox the builder was taken from.
fn check_bound_identity(
    builder: &SandboxModificationBuilder,
    handle: &SandboxRecord,
) -> MicrosandboxResult<()> {
    if let (Some(expected), Some(local_state)) = (builder.expected_local_id, handle.local_state())
        && expected != local_state.db_id
    {
        return Err(MicrosandboxError::SandboxReplaced {
            name: builder.name.clone(),
            expected: expected.to_string(),
            actual: local_state.db_id.to_string(),
        });
    }
    Ok(())
}

/// Plan `builder`'s patch against a local sandbox without applying anything.
pub(super) async fn dry_run(
    mut builder: SandboxModificationBuilder,
) -> MicrosandboxResult<SandboxModificationPlan> {
    if builder.backend.as_local().is_some() {
        resolve_patch_mount_paths(&mut builder.patch)?;
        builder.resolve_network_paths()?;
    }

    let handle = builder
        .backend
        .sandbox_ops()
        .get(builder.backend.clone(), &builder.name)
        .await?;
    check_bound_identity(&builder, &handle)?;
    let status = handle.status_snapshot();
    let config = handle.config()?;
    let active = handle.active_config().ok().flatten();
    let (live, session) = live_control(
        &builder.backend,
        &handle,
        &builder.name,
        status,
        &builder.patch,
        builder.policy,
    )
    .await?;
    let needs_removal = active.as_ref().is_some_and(|config| {
        builder
            .patch
            .env_remove
            .iter()
            .any(|key| env_entry(config, key).is_some())
    });
    let env_removal = if needs_removal && builder.policy == ModificationPolicy::NoRestart {
        label_update_owner(session.as_ref())
            .await?
            .is_some_and(|owner| owner.supports_guest_exec_defaults())
    } else {
        false
    };
    let mut plan = build_plan(
        builder.name.clone(),
        status,
        &config,
        active.as_ref(),
        live,
        env_removal,
        builder.patch.clone(),
        builder.policy,
    );
    let restart_required =
        preflight_mount_changes(&mut builder, &mut plan, status, &config, active.as_ref()).await?;
    if plan.conflicts.is_empty()
        && let Err(error) = builder.preflight_ports(&config, active.as_ref(), status)
    {
        plan.conflicts.push(ModificationConflict {
            field: "port".into(),
            message: error.to_string(),
        });
    }
    if plan.conflicts.is_empty()
        && let Err(error) =
            workdir_preflight(&builder.backend, &handle, status, &plan, &builder.patch).await
    {
        plan.conflicts.push(ModificationConflict {
            field: WORKDIR_FIELD.into(),
            message: error.to_string(),
        });
    }

    // Run apply's pre-mutation checks under its conditions, reporting refusals
    // as conflicts. Apply refuses unsupported plans before reaching them.
    let Some(local) = builder.backend.as_local() else {
        return Ok(plan);
    };
    if validate_apply_supported(&plan).is_err() {
        return Ok(plan);
    }

    if let Err(MicrosandboxError::InvalidConfig(message)) =
        ManagedSecretRefs::verify_patch(&builder.patch)
    {
        plan.conflicts.push(ModificationConflict {
            field: secret_plan::SECRET_FIELD.to_string(),
            message,
        });
        return Ok(plan);
    }

    let prospective = match build_prospective_config(&config, &builder.patch) {
        Ok(prospective) => prospective,
        Err((Some(field), MicrosandboxError::InvalidConfig(message))) => {
            plan.conflicts.push(ModificationConflict {
                field: field.to_string(),
                message,
            });
            return Ok(plan);
        }
        Err((_, error)) => return Err(error),
    };

    let runtime_refusal =
        match validate_prospective_runtime(local, &prospective, &builder.patch, restart_required)
            .await
        {
            Ok(()) => None,
            Err(
                error @ (MicrosandboxError::Runtime(_)
                | MicrosandboxError::Unsupported { .. }
                | MicrosandboxError::InvalidConfig(_)),
            ) => Some(error.to_string()),
            Err(error) => return Err(error),
        };
    if let Some(message) = runtime_refusal {
        plan.conflicts.push(ModificationConflict {
            field: RUNTIME_FIELD.to_string(),
            message,
        });
        return Ok(plan);
    }

    // Only apply reserves disks through the restart. Deferred changes validate
    // attachment identities and access without probing for contention.
    let backing_check = if restart_required {
        let running = active.as_ref().unwrap_or(&config);
        probe_added_disks(local, running, &prospective).await
    } else if adds_disk_or_named_mount(&builder.patch) {
        validate_disk_attachments(local, &prospective).await
    } else {
        Ok(())
    };
    match backing_check {
        Ok(()) => {}
        Err(MicrosandboxError::InvalidConfig(message)) => {
            plan.conflicts.push(ModificationConflict {
                field: MOUNT_FIELD.to_string(),
                message,
            });
        }
        Err(error @ MicrosandboxError::VolumeNotFound(_)) => {
            plan.conflicts.push(ModificationConflict {
                field: MOUNT_FIELD.to_string(),
                message: error.to_string(),
            });
        }
        Err(error) => return Err(error),
    }

    Ok(plan)
}

/// Apply `builder`'s patch to a local sandbox: live changes first, then the
/// persisted config, then a restart when the policy asks for one.
pub(super) async fn apply(
    mut builder: SandboxModificationBuilder,
    track_resize: bool,
) -> MicrosandboxResult<SandboxModificationResult> {
    if builder.backend.as_local().is_some() {
        resolve_patch_mount_paths(&mut builder.patch)?;
        builder.resolve_network_paths()?;
    }

    // Applies through this sandbox and its clones run one at a time, so each reads the
    // config the previous one saved and the last config stored is the newest one.
    let _modify_guard = match &builder.refresh {
        Some(refresh) => Some(refresh.binding.lock_modify().await),
        None => None,
    };

    // Serialize read -> plan -> mutate -> persist across independent handles and processes
    // for the same sandbox name so concurrent callers cannot overwrite each other's live policy.
    let _live_modify_lock = match builder.backend.as_local() {
        Some(local) => Some(acquire_live_modify_lock(local, &builder.name).await?),
        None => None,
    };

    let handle = builder
        .backend
        .sandbox_ops()
        .get(builder.backend.clone(), &builder.name)
        .await?;
    check_bound_identity(&builder, &handle)?;

    #[cfg(feature = "local")]
    if let (Some(local), Some(state)) = (builder.backend.as_local(), handle.local_state()) {
        creation::require_complete(local.db().await?.read(), state.db_id, &builder.name).await?;
    }

    let status = handle.status_snapshot();
    let mut config = handle.config()?;
    // A failed restore can still own staged immutable lower layers. Do not let
    // offline disk growth or a restart-backed modification bypass its launch gate.
    crate::LocalContext::validate_completed_restore(&config)?;
    let mut active = handle.active_config().ok().flatten();
    let mut active_json = handle.active_config_json().map(str::to_owned);
    let (live, session) = live_control(
        &builder.backend,
        &handle,
        &builder.name,
        status,
        &builder.patch,
        builder.policy,
    )
    .await?;
    let label_owner = if active.is_some()
        && (!builder.patch.labels.is_empty()
            || !builder.patch.labels_remove.is_empty()
            || !builder.patch.env.is_empty()
            || !builder.patch.env_remove.is_empty()
            || builder.patch.workdir.is_some())
    {
        label_update_owner(session.as_ref()).await?
    } else {
        None
    };
    let env_removal = label_owner
        .as_ref()
        .is_some_and(LabelUpdateOwner::supports_guest_exec_defaults);
    let mut plan = build_plan(
        builder.name.clone(),
        status,
        &config,
        active.as_ref(),
        live,
        env_removal,
        builder.patch.clone(),
        builder.policy,
    );
    let restart_required =
        preflight_mount_changes(&mut builder, &mut plan, status, &config, active.as_ref()).await?;

    validate_apply_supported(&plan)?;
    builder.preflight_ports(&config, active.as_ref(), status)?;
    let expected_saved = handle.config_json().to_owned();
    let network_planned = plan.changes.iter().any(|change| {
        matches!(change, PlannedChange::Config(change) if change.field == "network.policy")
    });
    let network_target = if network_planned {
        builder
            .patch
            .network
            .as_ref()
            .map(|patch| config.resolve_network_policy(patch))
            .transpose()?
    } else {
        None
    };
    // Assemble the single live network request, including the caller-resolved proxy
    // password, before stopping a VM or issuing any control mutation.
    let live_network = if restart_required {
        None
    } else {
        network::LiveNetworkRequest::from_plan(
            &plan,
            &builder.patch,
            &config,
            network_target.as_ref(),
        )?
    };
    enum LiveSpecCommit {
        DesiredOnly,
        Catalog,
        Runtime {
            owner: crate::context::local::control::LabelUpdateOwner,
            include_exec_defaults: bool,
        },
    }

    // Removal must also update guest exec defaults. Older runtimes only
    // support the original proxy update and cannot retract placeholders.
    let install_secrets = !restart_required
        && live.secrets_install
        && active.is_some()
        && plan.changes.iter().any(|row| {
            matches!(
                row,
                PlannedChange::Secret(change)
                    if matches!(change.change, SecretChangeKind::Added | SecretChangeKind::Removed)
                        && change.disposition == ModificationDisposition::Live
            )
        });
    let label_owner = if install_secrets && label_owner.is_none() {
        label_update_owner(session.as_ref()).await?
    } else {
        label_owner
    };
    if install_secrets
        && !label_owner
            .as_ref()
            .is_some_and(LabelUpdateOwner::supports_guest_exec_defaults)
    {
        return Err(MicrosandboxError::ControlStateChanged);
    }
    let live_spec_commit = if restart_required || (!has_live_spec_change(&plan) && !install_secrets)
    {
        LiveSpecCommit::DesiredOnly
    } else {
        let include_exec_defaults = has_live_exec_default_change(&plan);
        match label_owner.filter(|owner| !include_exec_defaults || owner.supports_exec_defaults()) {
            Some(owner) => LiveSpecCommit::Runtime {
                owner,
                include_exec_defaults,
            },
            None => LiveSpecCommit::Catalog,
        }
    };
    if running_status(status)
        && !restart_required
        && builder.policy == ModificationPolicy::NoRestart
        && root_disk_grow_target(&plan, &builder.patch, &config).is_some()
        && let Some(local) = builder.backend.as_local()
    {
        // Refuse before any earlier CPU, memory, network, or persisted changes in this plan.
        crate::runtime::protected_state::require_running(local, &builder.name)?;
    }

    // Validate the prospective configuration and the guest workdir before taking locks.
    // The workdir check can do a name lookup, including recovery that needs volume locks.
    let local = builder.backend.as_local();
    let prospective = if let Some(local) = local {
        let prospective = prospective_config(&config, &builder.patch)?;
        validate_prospective_runtime(local, &prospective, &builder.patch, restart_required).await?;
        Some(prospective)
    } else {
        None
    };
    workdir_preflight(&builder.backend, &handle, status, &plan, &builder.patch).await?;

    let refresh = builder
        .refresh
        .as_ref()
        .filter(|refresh| handle.identity() == refresh.identity);
    // Prepare and shutdown can wait for a transition that itself needs a named volume.
    // Take preparation first and retain it through publication of the replacement run.
    let _preparation = match (restart_required, refresh) {
        (true, Some(refresh)) => Some(refresh.binding.preparation.lock().await),
        _ => None,
    };

    let adds_named = builder
        .patch
        .mounts
        .iter()
        .any(|mount| matches!(mount, VolumeMount::Named { .. }));

    let mut named_volume_locks = None;
    let mut disk_reservations = DiskReservations::default();
    if let (Some(local), Some(prospective)) = (local, prospective.as_ref()) {
        // Named-volume locks span persistence and any stop/start; bounded transition
        // acquisition breaks the inverse lock order with create. A restart also locks the
        // volumes of the configuration a failed start falls back to.
        if restart_required {
            if named_volumes(&prospective.spec.mounts)
                .chain(named_volumes(&config.spec.mounts))
                .next()
                .is_some()
            {
                named_volume_locks =
                    Some(lock_named_volumes(local, prospective, Some(&config)).await?);
            }
        } else if adds_named {
            named_volume_locks = Some(lock_named_volumes(local, prospective, None).await?);
        }

        // Disks another sandbox holds would fail the start after the stop, so take
        // the disks the running sandbox does not hold now, including ones staged by an
        // earlier next-start modification, and hand those same locks to the start.
        if restart_required {
            let running = active.as_ref().unwrap_or(&config);
            disk_reservations = reserve_added_disks(local, running, prospective).await?;
        } else if adds_disk_or_named_mount(&builder.patch) {
            validate_disk_attachments(local, prospective).await?;
        }
    }
    let transition_timeout = named_volume_locks
        .as_ref()
        .map(|_| RESTART_TRANSITION_TIMEOUT);
    let cpu = live_cpu_target(&plan, &builder.patch);
    let memory = live_memory_target(&plan, &builder.patch);
    let paired_targets = cpu.zip(memory);
    let tracking = if !restart_required
        && (paired_targets.is_some() || track_resize && (cpu.is_some() || memory.is_some()))
    {
        resize::begin_tracking(control_session(&session)?).await?
    } else {
        None
    };
    let mut resize_operations = tracking
        .as_ref()
        .filter(|_| track_resize)
        .map(|_| Vec::new());
    let mut before_managed_refs = ManagedSecretRefs::from_config(&config);
    if let Some(active) = active.as_ref() {
        before_managed_refs.extend_from_config(active);
    }
    let mut staged_secrets = if let Some(local) = local {
        local
            .managed_secrets()
            .stage_modify(&config, active.as_ref(), &mut builder.patch)
            .await?
    } else {
        StagedManagedSecrets::empty()
    };
    let newly_staged_refs = staged_secrets.references().to_vec();
    let mut staged_committed_to_db = false;
    let mut restart_restored_previous = false;
    let mut restart_mode = SpawnMode::Detached;
    let mut applied_live: Vec<&'static str> = Vec::new();
    let mut persisted_live: Vec<&'static str> = Vec::new();
    let mutation = Box::pin(async {
    let secret_install = if install_secrets {
        let store = local.map(LocalContext::secret_store).transpose()?;
        Some(resolve_secret_install(&plan, &builder.patch, store.as_ref()).await?)
    } else {
        None
    };
    if restart_required {
        if let (Some(local), SandboxIdentity::Local(id)) =
            (builder.backend.as_local(), handle.identity())
        {
            let expected_run = LocalContext::load_latest_run(local.db().await?.read(), id)
                .await?
                .map(|run| run.id);
            if let Some(session) = refresh.and_then(|refresh| refresh.binding.current())
                && let SandboxInner::Local(state) = &session.inner
                && state.owned_run_id.is_some()
                && state.owned_run_id == expected_run
                && state.cleanup.as_ref().is_some_and(|cleanup| cleanup.is_armed())
            {
                restart_mode = SpawnMode::Attached;
            }

            local.stop_complete_generation_with_timeout(
                handle.name(),
                id,
                config.spec.lifecycle.ephemeral,
                expected_run,
                transition_timeout,
            )
            .await
        } else {
            handle.stop().await
        }
        .map_err(|error| {
            stop_for_restart_error(error, |detail| {
                format!(
                    "requested changes were not saved; shutdown may already have been requested: {detail}. Inspect sandbox {} before retrying",
                    builder.name
                )
            })
        })?;
    }
    let paired = if let (Some((cpus, memory_mib)), Some(tracking)) = (
        paired_targets,
        tracking.as_ref().filter(|t| t.paired_targets),
    ) {
        let [cpu, memory] = resize::apply_pair(
            control_session(&session)?,
            tracking,
            u32::from(cpus),
            u64::from(memory_mib),
        )
        .await?;
        let (ResizeTarget::Cpus { online }, ResizeTarget::Memory { total_mib }) =
            (&cpu.accepted_target, &memory.accepted_target)
        else {
            unreachable!("validated paired response")
        };
        applied_live.push("cpus");
        applied_live.push("memory");
        if let Some(active) = active.as_mut() {
            active.spec.resources.cpus = u8::try_from(*online).map_err(|_| {
                MicrosandboxError::Runtime("accepted CPU target exceeds SDK range".into())
            })?;
            active.spec.resources.memory_mib = u32::try_from(*total_mib).map_err(|_| {
                MicrosandboxError::Runtime("accepted memory target exceeds SDK range".into())
            })?;
            let (Some(local_ctx), Some(lock)) = (local, _live_modify_lock.as_ref()) else {
                return Err(MicrosandboxError::local_only(Operation::SandboxModify));
            };
            persist_active_config_locked(
                local_ctx,
                lock,
                control_session(&session)?,
                &mut active_json,
                active,
            )
            .await?;
            persisted_live.push("cpus");
            persisted_live.push("memory");
        }
        plan.resize_status
            .extend([cpu.status.clone(), memory.status.clone()]);
        if let Some(operations) = &mut resize_operations {
            operations.extend([cpu, memory]);
        }
        true
    } else {
        false
    };
    if !restart_required
        && !paired
        && let Some(target) = cpu
    {
        let accepted = if let Some(tracking) = tracking.as_ref().filter(|_| track_resize) {
            let operation = resize::apply_target(
                control_session(&session)?,
                tracking,
                ResizeTarget::Cpus {
                    online: u32::from(target),
                },
            )
            .await?;
            let ResizeTarget::Cpus { online } = operation.accepted_target else {
                unreachable!("validated CPU response")
            };
            let accepted = u8::try_from(online).map_err(|_| {
                MicrosandboxError::Runtime(
                    "resize was accepted but its CPU target cannot be represented by this SDK"
                        .into(),
                )
            })?;
            plan.resize_status.push(operation.status.clone());
            resize_operations.as_mut().unwrap().push(operation);
            accepted
        } else {
            let state = control_session(&session)?
                .request(&SetCpuTarget::new(u32::from(target)))
                .await
                .map_err(MicrosandboxError::ControlClient)?;
            plan.resize_status.push(ResourceResizeStatus {
                resource: ResourceKind::Cpus,
                requested: target.to_string(),
                actual: state.actual_online.to_string(),
                enforced: state.enforced.to_string(),
                // A target acknowledgement is not operation-bound guest completion.
                state: ResourceConvergenceState::Accepted,
            });
            target
        };
        applied_live.push("cpus");
        // The running VM changed: refresh the active snapshot with the
        // enforced target so inspect does not report the already-live
        // change as pending. The guest driver converges asynchronously;
        // enforcement applies immediately either way.
        if let Some(active) = active.as_mut() {
            active.spec.resources.cpus = accepted;
            let (Some(local_ctx), Some(lock)) = (local, _live_modify_lock.as_ref()) else {
                return Err(MicrosandboxError::local_only(Operation::SandboxModify));
            };
            persist_active_config_locked(
                local_ctx,
                lock,
                control_session(&session)?,
                &mut active_json,
                active,
            )
            .await?;
            persisted_live.push("cpus");
        }
    }
    if !restart_required
        && !paired
        && let Some(target_mib) = memory
    {
        let accepted = if let Some(tracking) = tracking.as_ref().filter(|_| track_resize) {
            let operation = resize::apply_target(
                control_session(&session)?,
                tracking,
                ResizeTarget::Memory {
                    total_mib: u64::from(target_mib),
                },
            )
            .await?;
            let ResizeTarget::Memory { total_mib } = operation.accepted_target else {
                unreachable!("validated memory response")
            };
            let accepted = u32::try_from(total_mib).map_err(|_| {
                MicrosandboxError::Runtime(
                    "resize was accepted but its memory target cannot be represented by this SDK"
                        .into(),
                )
            })?;
            plan.resize_status.push(operation.status.clone());
            resize_operations.as_mut().unwrap().push(operation);
            accepted
        } else {
            let state = control_session(&session)?
                .request(&SetMemoryTarget {
                    total_mib: u64::from(target_mib),
                })
                .await
                .map_err(MicrosandboxError::ControlClient)?;
            plan.resize_status.push(ResourceResizeStatus {
                resource: ResourceKind::Memory,
                requested: format_mib(target_mib),
                actual: format_mib(state.current_mib as u32),
                enforced: format_mib(state.target_mib as u32),
                // Plugged capacity alone does not establish guest-ready completion.
                state: ResourceConvergenceState::Accepted,
            });
            state.target_mib as u32
        };
        applied_live.push("memory");
        // Refresh the active snapshot with the accepted target so inspect
        // does not report the already-live change as pending. Convergence
        // (plugging blocks) continues asynchronously in the guest.
        if let Some(active) = active.as_mut() {
            active.spec.resources.memory_mib = accepted;
            let (Some(local_ctx), Some(lock)) = (local, _live_modify_lock.as_ref()) else {
                return Err(MicrosandboxError::local_only(Operation::SandboxModify));
            };
            persist_active_config_locked(
                local_ctx,
                lock,
                control_session(&session)?,
                &mut active_json,
                active,
            )
            .await?;
            persisted_live.push("memory");
        }
    }
    if !restart_required && !install_secrets {
        let secret_store = local.map(LocalContext::secret_store).transpose()?;
        let updates =
            live_secret_updates_with_store(&plan, &builder.patch, secret_store.as_ref()).await?;
        if !updates.is_empty() {
            control_secrets_update(control_session(&session)?, updates).await?;
            applied_live.push("secrets");
            // The running network layer changed: mirror the secret patch
            // into the active snapshot so inspect does not report the
            // already-live change as pending.
            if let Some(active) = active.as_mut() {
                active.update_secrets(&builder.patch)?;
                let staged = mem::replace(&mut staged_secrets, StagedManagedSecrets::empty());
                let backend = builder.backend.clone();
                let session_clone = control_session(&session)?.clone();
                let expected_active = active_json.clone();
                let active_clone = active.clone();
                let persisted = staged
                    .commit_with(
                        async move {
                            let local_backend = backend
                                .as_local()
                                .ok_or_else(|| MicrosandboxError::local_only(Operation::SandboxModify))?;
                            session_clone
                                .persist_active_config(
                                    local_backend.db().await?.write(),
                                    expected_active.as_deref(),
                                    &active_clone,
                                )
                                .await
                        },
                        |result| result.is_ok(),
                    )
                    .await?;
                active_json = Some(persisted);
                persisted_live.push("secrets");
                staged_committed_to_db = true;
            }
        }
    }
    if running_status(status)
        && !restart_required
        && builder.policy == ModificationPolicy::NoRestart
        && let Some(target_mib) = root_disk_grow_target(&plan, &builder.patch, &config)
    {
        let size_bytes = u64::from(target_mib) * 1024 * 1024;
        let observed = control_session(&session)?
            .request(&GrowRootDisk(
                microsandbox_protocol::control::RootDiskGrow { size_bytes },
            ))
            .await
            .map_err(crate::MicrosandboxError::ControlClient)?;
        if observed.filesystem_bytes != size_bytes || observed.device_bytes < size_bytes {
            return Err(crate::MicrosandboxError::Runtime(
                "root growth did not confirm usable capacity".into(),
            ));
        }
        applied_live.push("root_disk");
        if let Some(active) = active.as_mut() {
            let disk_patch = SandboxModificationPatch {
                root_disk_size_mib: Some(target_mib),
                ..Default::default()
            };
            active.apply_modification(&disk_patch);
            let (Some(local_ctx), Some(lock)) = (local, _live_modify_lock.as_ref()) else {
                return Err(MicrosandboxError::local_only(Operation::SandboxModify));
            };
            persist_active_config_locked(
                local_ctx,
                lock,
                control_session(&session)?,
                &mut active_json,
                active,
            )
            .await?;
            persisted_live.push("root_disk");
        }
    }
    // Grow the real upper.ext4 before persisting the new desired size:
    // the persisted value may only ever claim capacity the file actually
    // has. A running sandbox under `--next-start` keeps its mounted upper
    // untouched; the pre-boot preparation step grows it on the next start.
    if let Some(target_mib) = root_disk_grow_target(&plan, &builder.patch, &config)
        && (stopped_status(status) || restart_required)
    {
        grow_root_disk_now(
            &builder.backend,
            &builder.name,
            handle
                .local_state()
                .ok_or_else(|| MicrosandboxError::local_only(Operation::SandboxModify))?
                .db_id,
            &config,
            target_mib,
            transition_timeout,
        )
        .await?;
    }
    let mut saved_config_json = handle.config_json().to_owned();
    if !plan.changes.is_empty() {
        let saved_mounts = config.spec.mounts.clone();
        config.apply_modification(&builder.patch);
        config.update_secrets(&builder.patch)?;
        config.apply_network_settings(&builder.patch)?;
        if let Some(policy) = &network_target {
            config.spec.network.policy = Some(policy.clone());
            config
                .caller_config_overrides
                .get_or_insert_with(Default::default)
                .spec
                .network
                .policy = Some(policy.clone());
        }
        apply_mount_patch_to_config(&mut config, &builder.patch)?;
        if let Some(live_network) = live_network {
            let control = control_session(&session)?;
            let active_ref = active
                .as_mut()
                .ok_or(MicrosandboxError::ControlStateChanged)?;

            // The runtime refuses to disable interception while a TLS-bound
            // secret is still in the proxy. Withdraw those bindings first.
            // The installation transaction below also clears guest defaults
            // and commits the removal against the recorded active config.
            if let Some(batch) = &secret_install
                && let Some(secrets) = &active_ref.spec.network.secrets
                && builder.patch.network.as_ref()
                    .and_then(|network| network.tls.as_ref())
                    .and_then(|tls| tls.enabled) == Some(false)
            {
                let mut removals = Vec::new();
                for change in &batch.changes {
                    if let SecretChange::Remove { name } = change
                        && secrets.secrets.iter().any(|entry| {
                            entry.env_var == *name && entry.require_tls_identity
                        })
                    {
                        removals.push(SecretLiveChange::Remove { name: name.clone() });
                    }
                }
                if !removals.is_empty() {
                    control_secrets_update(control, removals).await?;
                    applied_live.push("secrets");
                }
            }

            // The runtime applies policy, ports, and settings together or not at all.
            live_network.send(control, active_ref).await?;
            applied_live.push("network");

            if matches!(live_spec_commit, LiveSpecCommit::DesiredOnly) {
                let staged = mem::replace(&mut staged_secrets, StagedManagedSecrets::empty());
                let control_clone = control.clone();
                let backend = builder.backend.clone();
                let active_json_clone = active_json.clone();
                let expected_saved_clone = expected_saved.clone();
                let active_clone = active_ref.clone();
                let config_clone = config.clone();
                staged
                    .commit_with(
                        async move {
                            let local = backend
                                .as_local()
                                .ok_or(MicrosandboxError::ControlStateChanged)?;
                            let db = local.db().await?;
                            control_clone
                                .persist_network_config(
                                    db.write(),
                                    active_json_clone.as_deref(),
                                    &expected_saved_clone,
                                    &active_clone,
                                    &config_clone,
                                )
                                .await
                                .map_err(|error| {
                                    MicrosandboxError::Runtime(format!(
                                        "network changes are live but could not be saved: {error}; replace the complete live settings to reconcile them, or restart to use the saved configuration"
                                    ))
                                })
                        },
                        |result| result.is_ok(),
                    )
                    .await?;
                saved_config_json = serde_json::to_string(&config)?;
                active_json = Some(serde_json::to_string(active_ref)?);
                persisted_live.push("network");
                staged_committed_to_db = true;
            } else {
                let (Some(local), Some(lock)) =
                    (builder.backend.as_local(), _live_modify_lock.as_ref())
                else {
                    return Err(MicrosandboxError::local_only(Operation::SandboxModify));
                };
                persist_active_config_locked(local, lock, control, &mut active_json, active_ref)
                    .await
                    .map_err(|error| {
                        MicrosandboxError::Runtime(format!(
                            "network changes are live but could not be saved: {error}; replace the complete live settings to reconcile them, or restart to use the saved configuration"
                        ))
                    })?;
                persisted_live.push("network");
            }
        }
        let network_saved_directly = !restart_required
            && matches!(live_spec_commit, LiveSpecCommit::DesiredOnly)
            && plan.changes.iter().any(|change| {
                matches!(
                    change,
                    PlannedChange::Config(change)
                        if change.disposition == ModificationDisposition::Live
                            && (change.field == "port" || change.field.starts_with("network."))
                )
            });
        if !network_saved_directly {
            match live_spec_commit {
                LiveSpecCommit::Runtime {
                    owner,
                    include_exec_defaults,
                } => {
                    let (Some(active), Some(expected_json)) =
                        (active.as_mut(), active_json.clone())
                    else {
                        return Err(MicrosandboxError::ControlStateChanged);
                    };
                    if install_secrets {
                        active.update_secrets(&builder.patch)?;
                    }
                    active.update_live_settings(&builder.patch);
                    let exec_defaults = include_exec_defaults.then(|| {
                        microsandbox_protocol::labels::ExecDefaultsUpdate {
                            env_set: patched_env(&builder.patch)
                                .filter(|var| !builder.patch.env_remove.contains(&var.key))
                                .cloned()
                                .collect(),
                            env_remove: builder.patch.env_remove.clone(),
                            workdir: builder.patch.workdir.clone().map(|path| {
                                microsandbox_protocol::labels::WorkdirUpdate::Set { path }
                            }),
                        }
                    });
                    let staged = mem::replace(&mut staged_secrets, StagedManagedSecrets::empty());
                    let session_clone = control_session(&session)?.clone();
                    let stored_state = handle
                        .local_state()
                        .ok_or(MicrosandboxError::ControlStateChanged)?
                        .clone();
                    let config_clone = config.clone();
                    let active_patch = crate::context::local::control::ActiveSpecPatch {
                        labels_set: builder.patch.labels.iter().cloned().collect(),
                        labels_remove: builder.patch.labels_remove.clone(),
                        exec_defaults,
                        secrets: secret_install,
                    };
                    staged
                        .commit_with(
                            async move {
                                session_clone
                                    .update_metadata(
                                        owner,
                                        &expected_json,
                                        &stored_state,
                                        &config_clone,
                                        active_patch,
                                    )
                                    .await
                                    .map_err(MicrosandboxError::ControlClient)
                            },
                            |result| match result {
                                Ok(()) => true,
                                Err(error) => should_preserve_staged_after_control_error(error),
                            },
                        )
                        .await?;
                    staged_committed_to_db = true;
                }
                LiveSpecCommit::Catalog => {
                    let (Some(active), Some(expected_json)) =
                        (active.as_mut(), active_json.clone())
                    else {
                        return Err(MicrosandboxError::ControlStateChanged);
                    };
                    active.update_live_settings(&builder.patch);
                    let active_update = Some(ActiveConfigUpdate {
                        expected_json,
                        active_config_json: serde_json::to_string(active)?,
                    });
                    let staged = mem::replace(&mut staged_secrets, StagedManagedSecrets::empty());
                    let backend = builder.backend.clone();
                    let target = PersistTarget::from_record(&handle)?;
                    let config_clone = config.clone();
                    staged
                        .commit_with(
                            async move {
                                persist_config_target(
                                    &backend,
                                    &target,
                                    &config_clone,
                                    active_update,
                                    None,
                                )
                                .await
                            },
                            |result| result.is_ok(),
                        )
                        .await?;
                    staged_committed_to_db = true;
                }
                LiveSpecCommit::DesiredOnly => {
                    let staged = mem::replace(&mut staged_secrets, StagedManagedSecrets::empty());
                    let backend = builder.backend.clone();
                    let target = PersistTarget::from_record(&handle)?;
                    let config_clone = config.clone();
                    let saved_mounts_clone = saved_mounts.clone();
                    let active_json_clone = active_json.clone();
                    saved_config_json = staged
                        .commit_with(
                            async move {
                                let expected_state = if restart_required {
                                    ExpectedSandboxState::StoppedForRestart
                                } else {
                                    ExpectedSandboxState::AsPlanned {
                                        status,
                                        active_config_json: active_json_clone.as_deref(),
                                    }
                                };
                                persist_desired_config_target(
                                    &backend,
                                    &target,
                                    &config_clone,
                                    &saved_mounts_clone,
                                    expected_state,
                                    transition_timeout,
                                )
                                .await
                            },
                            |result| result.is_ok(),
                        )
                        .await?;
                    staged_committed_to_db = true;
                }
            }
        }
    }
    if restart_required {
        let backend = &builder.backend;
        let handle = &handle;
        Box::pin(start_or_restore_inner(
            backend,
            handle,
            saved_config_json,
            disk_reservations,
            transition_timeout,
            Some(&mut restart_restored_previous),
            |reservations, expected_config| async move {
                let sandbox = Box::pin(start_after_modify(
                    backend,
                    handle,
                    restart_mode,
                    SandboxStartOptions {
                        transition_timeout,
                        disk_reservations: reservations,
                        expected_config: Some(&expected_config),
                    },
                ))
                .await?;
                // Both the requested start and a successful rollback replace the stopped run.
                if let Some(refresh) = refresh {
                    refresh.binding.publish(sandbox.prepared_runtime()?);
                }
                Ok(())
            },
        ))
        .await?;
    } else {
        drop(named_volume_locks);
        if let Some(refresh) = refresh {
            refresh
                .binding
                .refresh_local_config(|session_run_id| {
                    reload_session_config(&builder.backend, &handle, session_run_id)
                })
                .await;
        }
    }
    Ok::<_, MicrosandboxError>(())
    })
    .await;

    if let Err(error) = mutation {
        if !staged_committed_to_db {
            staged_secrets.rollback().await;
        } else if restart_restored_previous {
            if let Some(local) = local {
                local
                    .managed_secrets()
                    .cleanup(ManagedSecretRefs::from(newly_staged_refs))
                    .await;
            }
        } else if restart_required
            && let Some(local) = local
            && !before_managed_refs.is_empty()
        {
            // Desired config stayed on the new refs while the sandbox is stopped and active_config
            // is cleared; reclaim superseded previous refs so they do not leak.
            let retained = ManagedSecretRefs::from_config(&config);
            let stale = before_managed_refs.difference(&retained);
            local.managed_secrets().cleanup(stale).await;
        }
        if !applied_live.is_empty() {
            return Err(partial_live_effect_error(
                &applied_live,
                &persisted_live,
                error,
            ));
        }
        return Err(error);
    }

    staged_secrets.disarm();
    if let Some(local) = local
        && !before_managed_refs.is_empty()
    {
        let mut retained_managed_refs = ManagedSecretRefs::from_config(&config);
        if !stopped_status(status)
            && !restart_required
            && let Some(active) = active.as_ref()
        {
            retained_managed_refs.extend_from_config(active);
        }
        let stale_refs = before_managed_refs.difference(&retained_managed_refs);
        local.managed_secrets().cleanup(stale_refs).await;
    }

    plan.applied = true;
    Ok(SandboxModificationResult {
        plan,
        resize_operations,
    })
}

async fn reload_session_config(
    backend: &Arc<dyn Context>,
    handle: &SandboxRecord,
    session_run_id: Option<i32>,
) -> Option<SandboxConfig> {
    let local = backend.as_local()?;
    let db_id = handle.local_state()?.db_id;
    let refreshed = handle.refresh().await.ok()?;
    let latest_run_id = crate::LocalContext::load_latest_run(local.db().await.ok()?.read(), db_id)
        .await
        .ok()?
        .map(|run| run.id);
    if latest_run_id != session_run_id {
        return None;
    }
    let active = refreshed
        .active_config()
        .ok()
        .flatten()
        .filter(|_| !stopped_status(refreshed.status_snapshot()));
    let saved = refreshed.config().ok()?;
    Some(SandboxConfig::running_or_saved(active, saved))
}

/// Classify requested changes as live, deferred, or conflicting without applying them.
/// Uses both desired and running settings, plus the runtime's available controls.
#[allow(clippy::too_many_arguments)]
fn build_plan(
    name: String,
    status: SandboxStatus,
    config: &SandboxConfig,
    active: Option<&SandboxConfig>,
    live: LiveControl,
    live_env_removal: bool,
    patch: SandboxModificationPatch,
    policy: ModificationPolicy,
) -> SandboxModificationPlan {
    let mut changes = Vec::new();
    let mut conflicts = Vec::new();
    let mut warnings = Vec::new();

    push_resource_changes(
        status,
        config,
        active,
        live,
        &patch,
        policy,
        &mut changes,
        &mut warnings,
    );
    push_root_disk_size_change(status, config, &patch, policy, &mut changes);
    if live.root_disk_grow
        && running_status(status)
        && policy == ModificationPolicy::NoRestart
        && matches!(
            root_disk_size_state(config),
            Some(RootDiskSizeState::Managed { .. })
        )
    {
        for change in &mut changes {
            if let PlannedChange::Config(change) = change
                && change.field == ROOT_DISK_FIELD
            {
                change.disposition = ModificationDisposition::Live;
                change.reason = None;
            }
        }
    }
    push_spec_changes(
        status,
        config,
        active,
        live_env_removal,
        &patch,
        policy,
        &mut changes,
        &mut warnings,
    );
    push_mount_changes(
        status,
        config,
        active,
        &patch,
        policy,
        &mut changes,
        &mut conflicts,
    );
    let mut planner = ModificationPlanner {
        #[cfg(test)]
        name: name.clone(),
        status,
        config,
        active,
        live,
        patch: &patch,
        policy,
        changes,
        conflicts,
        warnings,
    };
    planner.push_port_changes();
    let saved = secret_settings(config);
    let running_secrets: Option<BTreeMap<String, RunningSecret>> = active.map(|active| {
        secret_settings(active)
            .into_iter()
            .map(|secret| (secret.name.clone(), RunningSecret::Known(secret)))
            .collect()
    });
    let desired: Vec<DesiredSecret> = patch.secrets.iter().map(DesiredSecret::from).collect();
    let secrets = secret_plan::plan(&SecretPlanInput {
        status: plan_status(status),
        policy,
        capability: live.into(),
        saved: &saved,
        running: running_secrets.as_ref(),
        secrets: &desired,
        secrets_remove: &patch.secrets_remove,
    });
    // Only local runtimes with an active snapshot can install a brand-new binding.
    // A removal cannot retract a placeholder from a running process, even
    // when the removal and addition are part of the same modification.
    let explicit_tls_change = patch
        .network
        .as_ref()
        .and_then(|network| network.tls.as_ref())
        .is_some_and(|tls| !tls.is_empty());
    let has_additions = secrets.changes.iter().any(|change| {
        matches!(change, PlannedChange::Secret(secret) if secret.change == SecretChangeKind::Added)
    });
    let needs_tls = secret_patch_requires_tls_enable(config, &patch)
        || (has_additions
            && policy != ModificationPolicy::NextStart
            && active.is_some_and(|running| secret_patch_requires_tls_enable(running, &patch)));
    let install = has_additions
        && cfg!(feature = "net")
        && live.secrets_install
        && status == SandboxStatus::Running
        && policy != ModificationPolicy::NextStart
        && active.is_some_and(|running| running.spec.network.enabled)
        && (!needs_tls || live.guest_trust)
        && secrets.changes.iter().all(|change| match change {
            PlannedChange::Secret(secret) if secret.change == SecretChangeKind::Added => {
                running_secrets.as_ref().is_some_and(|entries| {
                    !entries.contains_key(&secret.name)
                        && !entries.values().any(|entry| {
                            matches!(entry, RunningSecret::Known(old)
                                if Some(&old.placeholder) == secret.after_ref.as_ref())
                        })
                })
            }
            PlannedChange::Secret(secret) => secret.disposition == ModificationDisposition::Live,
            PlannedChange::Config(_) => false,
        });
    for mut change in secrets.changes {
        if install
            && let PlannedChange::Secret(secret) = &mut change
            && secret.change == SecretChangeKind::Added
        {
            // SDK commands send the sandbox environment after guest defaults.
            // Never silently replace a configured value or hide a new binding.
            let override_env = patched_env(&patch)
                .find(|var| var.key == secret.name)
                .or_else(|| active.and_then(|running| env_entry(running, &secret.name)));
            if !patch.env_remove.contains(&secret.name)
                && override_env.is_some_and(|var| Some(&var.value) != secret.after_ref.as_ref())
            {
                planner.conflicts.push(ModificationConflict {
                    field: ENV_FIELD.into(),
                    message: format!(
                        "environment variable {} would hide the new secret placeholder; remove the variable or choose another secret name",
                        secret.name
                    ),
                });
            }
            secret.disposition = ModificationDisposition::Live;
            secret.reason = None;
        }
        planner.changes.push(change);
    }
    if install {
        planner.warnings.push(ModificationWarning {
            field: secret_plan::SECRET_FIELD.to_string(),
            message: "New commands receive secret placeholders. Existing processes keep their environment.".into(),
        });
    }
    planner.warnings.extend(secrets.warnings);
    if needs_tls && !explicit_tls_change {
        let mut tls = spec_change(
            TLS_FIELD,
            ChangeKind::Updated,
            Some("interception disabled".to_string()),
            Some("interception enabled".to_string()),
            status,
            policy,
            TLS_INTERCEPTION_REQUIRES_RESTART,
        );
        if install && let PlannedChange::Config(change) = &mut tls {
            change.disposition = ModificationDisposition::Live;
            change.reason = None;
        }
        planner.changes.push(tls);
    }
    planner.push_network_changes();
    if policy == ModificationPolicy::Restart
        && planner.changes.iter().any(|change| match change {
            PlannedChange::Config(change) => {
                change.disposition == ModificationDisposition::RequiresRestart
            }
            PlannedChange::Secret(change) => {
                change.disposition == ModificationDisposition::RequiresRestart
            }
        })
    {
        for change in &mut planner.changes {
            // Network edits apply as one unit, so a restart carries all of them.
            if let PlannedChange::Config(change) = change
                && (change.field == "port" || change.field.starts_with("network."))
                && change.disposition == ModificationDisposition::Live
            {
                change.disposition = ModificationDisposition::RequiresRestart;
                change.reason = Some(
                    "applied when the sandbox restarts; existing TCP connections will close".into(),
                );
            }
        }
    }
    let changes = planner.changes;
    let mut conflicts = planner.conflicts;
    let warnings = planner.warnings;
    push_resource_conflicts(config, &patch, &mut conflicts);
    push_root_disk_size_conflicts(config, &patch, &mut conflicts);
    push_spec_conflicts(&patch, &mut conflicts);
    conflicts.extend(secrets.conflicts);

    if config.spec.lifecycle.ephemeral
        && !stopped_status(status)
        && changes.iter().any(|change| {
            let disposition = match change {
                PlannedChange::Config(change) => change.disposition,
                PlannedChange::Secret(change) => change.disposition,
            };
            matches!(
                disposition,
                ModificationDisposition::RequiresRestart | ModificationDisposition::NextStart
            )
        })
    {
        conflicts.push(ModificationConflict {
            field: "lifecycle".into(),
            message: "changes that need a new start cannot be applied to a running ephemeral sandbox; stopping it removes its storage".into(),
        });
    }

    SandboxModificationPlan {
        sandbox: name,
        status: status_name(status).to_string(),
        applied: false,
        policy,
        changes,
        conflicts,
        warnings,
        resize_status: Vec::new(),
    }
}

/// The live CPU target, when the plan classified the `cpus` change as live.
fn live_cpu_target(plan: &SandboxModificationPlan, patch: &SandboxModificationPatch) -> Option<u8> {
    let live_cpus = plan.changes.iter().any(|change| {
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
fn live_memory_target(
    plan: &SandboxModificationPlan,
    patch: &SandboxModificationPatch,
) -> Option<u32> {
    let live_memory = plan.changes.iter().any(|change| {
        matches!(
            change,
            PlannedChange::Config(change)
                if change.field == "memory"
                    && matches!(change.disposition, ModificationDisposition::Live)
        )
    });
    if live_memory { patch.memory_mib } else { None }
}

/// The host-side grow target in MiB, when the plan carries a root disk size
/// change for the managed kind. Tmpfs sizes are config-only (the guest
/// assembles the tmpfs at boot) and disk-image sizes never plan a change, so
/// neither ever grows a host file.
fn root_disk_grow_target(
    plan: &SandboxModificationPlan,
    patch: &SandboxModificationPatch,
    config: &SandboxConfig,
) -> Option<u32> {
    if field_changes(plan, ROOT_DISK_FIELD).next().is_some()
        && matches!(
            root_disk_size_state(config),
            Some(RootDiskSizeState::Managed { .. })
        )
    {
        patch.root_disk_size_mib
    } else {
        None
    }
}

/// Grow the sandbox-owned layered upper or flat root disk while it is stopped.
///
/// `transition_timeout` bounds only the wait for the sandbox transition guard; `None`
/// waits indefinitely.
async fn grow_root_disk_now(
    backend: &Arc<dyn Context>,
    name: &str,
    expected_id: i32,
    config: &SandboxConfig,
    target_mib: u32,
    transition_timeout: Option<Duration>,
) -> MicrosandboxResult<()> {
    queue_stopped_root_growth(
        backend,
        name,
        expected_id,
        config,
        target_mib,
        transition_timeout,
    )
    .await?
    .await
    .map_err(|error| MicrosandboxError::Runtime(format!("disk growth task failed: {error}")))?
}

async fn queue_stopped_root_growth(
    backend: &Arc<dyn Context>,
    name: &str,
    expected_id: i32,
    config: &SandboxConfig,
    target_mib: u32,
    transition_timeout: Option<Duration>,
) -> MicrosandboxResult<JoinHandle<MicrosandboxResult<()>>> {
    let local_backend = backend.as_local().ok_or_else(|| {
        crate::MicrosandboxError::unsupported(
            Operation::SandboxModify,
            UnsupportedReason::LocalOnly,
        )
    })?;
    let transition = LocalContext::acquire_sandbox_transition_guard_with_timeout(
        &local_backend.config().run_dir(),
        name,
        transition_timeout,
    )
    .await?;
    let lineage =
        crate::snapshot::lineage::lock_source(&local_backend.config().run_dir(), name).await?;
    // Planning does not own the VM namespace: another caller may have started or replaced it.
    // Revalidate under runtime ownership before migrating or changing any disk bytes.
    let guard = crate::runtime::acquire_sandbox_lifecycle_guard(
        &local_backend.config().run_dir(),
        name,
        std::time::Duration::from_secs(5),
    )
    .await?;
    let current = sandbox_entity::Entity::find()
        .filter(sandbox_entity::Column::Name.eq(name))
        .one(local_backend.db().await?.read())
        .await?
        .ok_or_else(|| MicrosandboxError::SandboxNotFound(name.into()))?;
    let current_config =
        SandboxConfig::from_stored(&current.config, current.caller_config_overrides.as_deref())?;
    if current.id != expected_id
        || !stopped_status(current.status)
        || serde_json::to_value(&current_config)? != serde_json::to_value(config)?
    {
        return Err(MicrosandboxError::InvalidConfig(
            "sandbox changed while acquiring disk ownership; retry growth".into(),
        ));
    }
    creation::require_complete(local_backend.db().await?.read(), current.id, name).await?;
    let sandbox_dir = CreationStorage::acquire(local_backend, name)?;
    crate::runtime::protected_state::prepare(local_backend, config, &sandbox_dir).await?;
    let config = config.clone();
    let runtime_dir = sandbox_dir.join("runtime");
    let worker = tokio::task::spawn_blocking(move || {
        // Keep ownership in the worker, including across the asynchronous fallback helpers.
        // Canceling the caller or shutting down its executor must not release a live writer's lock.
        let _guard = guard;
        let _transition = transition;
        let _lineage = lineage;
        let handled = microsandbox_runtime::checkpoint::grow_stopped_root(
            &runtime_dir,
            u64::from(target_mib) * 1024 * 1024,
        )
        .map_err(MicrosandboxError::Runtime)?;
        if handled {
            return Ok(());
        }
        if !config.snapshot_upper_layers.is_empty() {
            return Err(crate::MicrosandboxError::Runtime(
            "start this restored sandbox once to initialize its owned root chain before resizing"
                .into(),
        ));
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(async {
            if matches!(
                &config.spec.image,
                RootfsSource::Oci(oci) if matches!(&oci.root_disk, Some(RootDisk::Flat { .. }))
            ) {
                return crate::sandbox::flat_rootfs::grow_private_flat_rootfs(
                    &sandbox_dir
                        .at(sandbox_dir.join(crate::sandbox::flat_rootfs::FLAT_ROOTFS_FILENAME)),
                    target_mib,
                )
                .await;
            }
            crate::sandbox::upper::grow_upper_to_mib(
                &sandbox_dir.at(sandbox_dir.join("upper.ext4")),
                target_mib,
            )
            .await
        })
    });
    Ok(worker)
}

/// Discover which live-control operations the running sandbox serves.
async fn live_control(
    backend: &Arc<dyn Context>,
    handle: &SandboxRecord,
    name: &str,
    status: SandboxStatus,
    patch: &SandboxModificationPatch,
    policy: ModificationPolicy,
) -> MicrosandboxResult<(LiveControl, Option<ControlSession>)> {
    let needs_control = !patch.labels.is_empty()
        || !patch.labels_remove.is_empty()
        || !patch.env.is_empty()
        || !patch.env_remove.is_empty()
        || patch.workdir.is_some()
        || ports::requested(patch)
        || patch.root_disk_size_mib.is_some()
        || patch.cpus.is_some()
        || patch.memory_mib.is_some()
        || !patch.secrets.is_empty()
        || !patch.secrets_remove.is_empty()
        || patch
            .network
            .as_ref()
            .is_some_and(|network| network.has_policy_changes() || network.has_settings_changes());
    if !running_status(status) || !needs_control || policy == ModificationPolicy::NextStart {
        return Ok((LiveControl::default(), None));
    }
    let Some(local) = backend.as_local() else {
        return Ok((LiveControl::default(), None));
    };
    let Some(selected) = handle.local_state() else {
        return Ok((LiveControl::default(), None));
    };
    let Some(session) = local.control_session(name).await? else {
        return Ok((LiveControl::default(), None));
    };
    let run = local.control_run_identity(name, selected.db_id).await?;
    if !session.matches_run(run) {
        return Err(crate::MicrosandboxError::ControlClient(Arc::new(
            microsandbox_control_client::ControlClientError::RuntimeChanged,
        )));
    }
    let caps = session.capabilities();
    let secrets_install = (!patch.secrets.is_empty() || !patch.secrets_remove.is_empty())
        && session
            .supports_secret_install()
            .await
            .map_err(MicrosandboxError::ControlClient)?;
    Ok((
        LiveControl {
            root_disk_grow: caps.root_disk_grow,
            cpu_resize: caps.cpu_resize,
            memory_resize: caps.memory_resize,
            secrets: caps.secrets_update,
            network: caps.network_modify,
            guest_trust: caps.network_modify && caps.network_guest_trust,
            secrets_install,
        },
        Some(session),
    ))
}

async fn label_update_owner(
    session: Option<&ControlSession>,
) -> MicrosandboxResult<Option<LabelUpdateOwner>> {
    match session {
        Some(session) => session
            .label_update_owner()
            .await
            .map_err(MicrosandboxError::ControlClient),
        None => Ok(None),
    }
}

/// Acquire the per-sandbox advisory lock that serializes concurrent local modify
/// read-plan-mutate-persist cycles across independent handles and OS processes.
async fn acquire_live_modify_lock(
    local: &LocalContext,
    name: &str,
) -> MicrosandboxResult<LiveModifyLock> {
    let digest = Sha256::digest(name.as_bytes());
    let path = local
        .config()
        .run_dir()
        .join("modify-locks")
        .join(format!("{}.lock", hex::encode(&digest[..16])));
    let file = tokio::task::spawn_blocking(move || -> io::Result<File> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = process_lock::open_lock_file(&path)?;
        process_lock::lock_exclusive(&file)?;
        Ok(file)
    })
    .await
    .map_err(|cause| {
        MicrosandboxError::Runtime(format!("live modify lock task failed: {cause}"))
    })??;
    Ok(LiveModifyLock(file))
}

/// Returns true when the failing control operation may already have committed
/// desired or active configuration before reporting an error.
fn persistence_outcome_uncertain(error: &MicrosandboxError) -> bool {
    match error {
        MicrosandboxError::ControlClient(err) => match err.as_ref() {
            ControlClientError::Client(client) => client.delivery != Delivery::NotSent,
            ControlClientError::Wire(_)
            | ControlClientError::UnsupportedMode
            | ControlClientError::RuntimeChanged => false,
            ControlClientError::Peer { error, .. } => {
                error.effect == ErrorEffect::Unknown
                    || error.code == "configuration_outcome_unknown"
                    || error.code == "network_enforcement_unknown"
            }
            ControlClientError::InvalidResponse { .. }
            | ControlClientError::LegacyRemote { .. }
            | ControlClientError::InvalidJsonResponse { .. } => true,
        },
        _ => false,
    }
}

/// Annotate a late failure when earlier live operations already mutated the running sandbox.
fn partial_live_effect_error(
    applied_live: &[&str],
    persisted_live: &[&str],
    error: MicrosandboxError,
) -> MicrosandboxError {
    if applied_live == ["network"]
        && persisted_live.is_empty()
        && error
            .to_string()
            .contains("network changes are live but could not be saved")
    {
        return error;
    }
    let unpersisted: Vec<&str> = applied_live
        .iter()
        .copied()
        .filter(|effect| !persisted_live.contains(effect))
        .collect();
    let uncertain = persistence_outcome_uncertain(&error);
    let persisted = if persisted_live.is_empty() {
        if uncertain {
            "recorded configuration state is uncertain".to_string()
        } else {
            "recorded configuration was not saved".to_string()
        }
    } else if unpersisted.is_empty() {
        if uncertain {
            "active_config reflects the applied live changes, and desired config persistence is uncertain"
                .to_string()
        } else {
            "active_config reflects the applied live changes, but desired config was not saved"
                .to_string()
        }
    } else if uncertain {
        format!(
            "active_config reflects ({}) only; persistence of ({}) and desired config is uncertain",
            persisted_live.join(", "),
            unpersisted.join(", "),
        )
    } else {
        format!(
            "active_config reflects ({}) only; ({}) and desired config were not saved",
            persisted_live.join(", "),
            unpersisted.join(", "),
        )
    };
    MicrosandboxError::Runtime(format!(
        "modification failed after live changes already took effect ({}; {persisted}): {error}",
        applied_live.join(", "),
    ))
}

fn control_session(session: &Option<ControlSession>) -> MicrosandboxResult<&ControlSession> {
    session.as_ref().ok_or_else(|| {
        crate::MicrosandboxError::ControlClient(Arc::new(
            microsandbox_control_client::ControlClientError::RuntimeChanged,
        ))
    })
}

/// Resolve the entire batch before any live mutation. Only references enter configuration.
async fn resolve_secret_install(
    plan: &SandboxModificationPlan,
    patch: &SandboxModificationPatch,
    store: Option<&SecretStore>,
) -> MicrosandboxResult<SecretInstallBatch> {
    let changes = live_secret_updates_with_store(plan, patch, store).await?;
    let mut additions = BTreeMap::new();
    for row in &plan.changes {
        let PlannedChange::Secret(change) = row else {
            continue;
        };
        if change.change != SecretChangeKind::Added {
            continue;
        }
        let spec = patch
            .secrets
            .iter()
            .find(|spec| spec.name == change.name)
            .ok_or(MicrosandboxError::ControlStateChanged)?;
        let value = resolve_secret_value(spec, store).await?;
        additions.insert(spec.name.clone(), SecretValue(value));
    }

    Ok(SecretInstallBatch {
        additions,
        changes: control_secret_changes(changes),
    })
}

fn control_secret_changes(changes: Vec<SecretLiveChange>) -> Vec<SecretChange> {
    changes
        .into_iter()
        .map(|change| match change {
            SecretLiveChange::Rotate { name, value } => SecretChange::Rotate { name, value },
            SecretLiveChange::Remove { name } => SecretChange::Remove { name },
            SecretLiveChange::SetAllowedHosts { name, hosts } => {
                SecretChange::SetAllowedHosts { name, hosts }
            }
        })
        .collect()
}

/// Send the value-bearing live secret batch to the sandbox process. The
/// request travels only over the private per-sandbox control endpoint and is
/// never logged; failures surface the runtime's error, which carries secret
/// names only.
async fn control_secrets_update(
    session: &ControlSession,
    changes: Vec<microsandbox_runtime::control::SecretLiveChange>,
) -> MicrosandboxResult<()> {
    let changes = control_secret_changes(changes);
    match session
        .request(&UpdateSecrets::new(changes))
        .await
        .map_err(crate::MicrosandboxError::ControlClient)?
    {
        SecretsResult::Complete { .. } => Ok(()),
        SecretsResult::Failed {
            applied_count,
            failed_index,
            error,
        } => Err(crate::MicrosandboxError::ControlSecretBatch {
            applied_count,
            failed_index,
            error,
        }),
    }
}

/// Refuse a plan Local cannot apply. Local can always restart, so its live
/// flags do not change the answer.
fn validate_apply_supported(plan: &SandboxModificationPlan) -> MicrosandboxResult<()> {
    match secret_plan::refusal_reason(plan, LiveControl::default().into()) {
        Some(message) => Err(crate::MicrosandboxError::Custom(message)),
        None => Ok(()),
    }
}

/// Build the config an apply would persist, checking that it serializes.
fn prospective_config(
    config: &SandboxConfig,
    patch: &SandboxModificationPatch,
) -> MicrosandboxResult<SandboxConfig> {
    build_prospective_config(config, patch).map_err(|(_, error)| error)
}

/// Build the prospective config, naming the patch field whose application failed
/// so dry runs can report it as a conflict on that field.
fn build_prospective_config(
    config: &SandboxConfig,
    patch: &SandboxModificationPatch,
) -> Result<SandboxConfig, (Option<&'static str>, MicrosandboxError)> {
    let mut prospective = config.clone();

    prospective.apply_modification(patch);
    prospective
        .update_secrets(patch)
        .map_err(|error| (Some(secret_plan::SECRET_FIELD), error))?;
    prospective
        .apply_network_settings(patch)
        .map_err(|error| (Some("network"), error))?;
    if let Some(network) = &patch.network {
        if network.has_policy_changes() {
            let policy = config
                .resolve_network_policy(network)
                .map_err(|error| (Some("network.policy"), error))?;
            prospective.spec.network.policy = Some(policy);
        }
        if network.has_settings_changes() {
            prospective
                .validate_network_settings()
                .map_err(|error| (Some("network"), error))?;
        }
    }
    apply_mount_patch_to_config(&mut prospective, patch)
        .map_err(|error| (Some(MOUNT_FIELD), error))?;

    serde_json::to_string(&prospective).map_err(|error| (None, error.into()))?;

    Ok(prospective)
}

/// Whether the patch introduces an attachment that can need a disk lock.
fn adds_disk_or_named_mount(patch: &SandboxModificationPatch) -> bool {
    patch.mounts.iter().any(|mount| {
        matches!(
            mount,
            VolumeMount::DiskImage { .. } | VolumeMount::Named { .. }
        )
    })
}

/// Whether the installed runtime must accept the prospective config: a restart
/// launches it, and mount changes are checked even when persisted for later.
fn runtime_check_required(patch: &SandboxModificationPatch, restart_required: bool) -> bool {
    restart_required || !patch.mounts.is_empty()
}

/// Check that the installed runtime can launch the prospective config. Apply
/// and dry runs share this so a clean plan cannot hide a runtime refusal.
async fn validate_prospective_runtime(
    local: &LocalContext,
    prospective: &SandboxConfig,
    patch: &SandboxModificationPatch,
    restart_required: bool,
) -> MicrosandboxResult<()> {
    if !runtime_check_required(patch, restart_required) {
        return Ok(());
    }

    validate_runtime_config(prospective, local.config()).await
}

fn plan_requires_restart(plan: &SandboxModificationPlan) -> bool {
    plan.changes.iter().any(|change| match change {
        PlannedChange::Config(change) => {
            matches!(change.disposition, ModificationDisposition::RequiresRestart)
        }
        PlannedChange::Secret(change) => {
            matches!(change.disposition, ModificationDisposition::RequiresRestart)
        }
    })
}

/// Whether the plan applies a label change live.
fn has_live_label_change(plan: &SandboxModificationPlan) -> bool {
    field_changes(plan, LABEL_FIELD)
        .any(|change| change.disposition == ModificationDisposition::Live)
}

/// Whether the plan applies an env or workdir change live.
fn has_live_exec_default_change(plan: &SandboxModificationPlan) -> bool {
    [ENV_FIELD, WORKDIR_FIELD].into_iter().any(|field| {
        field_changes(plan, field).any(|change| change.disposition == ModificationDisposition::Live)
    })
}

/// Whether the plan applies a label, env, or workdir change live. Those
/// changes reach the running sandbox only through `active_config`.
fn has_live_spec_change(plan: &SandboxModificationPlan) -> bool {
    has_live_label_change(plan) || has_live_exec_default_change(plan)
}

/// The plan's config changes to `field`, in plan order. Some fields, such as env
/// and labels, carry one change per key.
fn field_changes<'a>(
    plan: &'a SandboxModificationPlan,
    field: &str,
) -> impl Iterator<Item = &'a ConfigPlannedChange> {
    plan.changes.iter().filter_map(move |change| match change {
        PlannedChange::Config(change) if change.field == field => Some(change),
        PlannedChange::Config(_) | PlannedChange::Secret(_) => None,
    })
}

/// Secret material carried by one spec: a raw value or a source reference.
#[cfg(feature = "net")]
enum SecretMaterial {
    Value(zeroize::Zeroizing<String>),
    Source(SecretSource),
}

/// Extract the material from a spec, enforcing value/source exclusivity.
#[cfg(feature = "net")]
fn secret_material(spec: &SecretModificationPatch) -> MicrosandboxResult<Option<SecretMaterial>> {
    if !spec.value.is_empty() {
        if spec.source.is_some() {
            return Err(crate::MicrosandboxError::Custom(format!(
                "secret {}: value and source are mutually exclusive",
                spec.name
            )));
        }
        return Ok(Some(SecretMaterial::Value(spec.value.clone())));
    }
    Ok(spec.source.clone().map(SecretMaterial::Source))
}

#[cfg(feature = "net")]
fn apply_secret_spec(
    secrets: &mut microsandbox_network::secrets::config::SecretsConfig,
    spec: &SecretModificationPatch,
) -> MicrosandboxResult<()> {
    use microsandbox_network::secrets::config::SecretEntry;

    let material = secret_material(spec)?;
    if let Some(entry) = secrets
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
                return Err(crate::MicrosandboxError::Custom(format!(
                    "secret {} needs a host-side source or value to add",
                    spec.name
                )));
            }
        };
        secrets.secrets.push(SecretEntry {
            env_var: spec.name.clone(),
            value,
            source,
            placeholder: spec
                .placeholder
                .clone()
                .unwrap_or_else(|| microsandbox_utils::secret::default_placeholder(&spec.name)),
            allowed_hosts: parse_host_patterns(&spec.allowed_hosts),
            substitution: spec.substitution.clone().unwrap_or_default(),
            passthrough_hosts: parse_host_patterns(&spec.passthrough_hosts),
            violation_action: spec.violation_action.clone(),
            require_tls_identity: spec.require_tls_identity.unwrap_or(true),
        });
    }
    Ok(())
}

#[cfg(feature = "net")]
fn parse_host_patterns(
    hosts: &[String],
) -> Vec<microsandbox_network::secrets::config::HostPattern> {
    hosts
        .iter()
        .map(|host| microsandbox_network::secrets::config::HostPattern::parse(host))
        .collect()
}

/// Build the value-bearing live batch for secret changes the plan classified
/// as live. Rotation material resolves here, in the caller's process: a
/// caller-supplied value is passed through as-is, a source reference is
/// resolved host-side. Either way the value goes straight to the control
/// socket and never into the plan or logs.
#[cfg(test)]
async fn live_secret_updates(
    plan: &SandboxModificationPlan,
    patch: &SandboxModificationPatch,
) -> MicrosandboxResult<Vec<SecretLiveChange>> {
    live_secret_updates_with_store(plan, patch, None).await
}

async fn live_secret_updates_with_store(
    plan: &SandboxModificationPlan,
    patch: &SandboxModificationPatch,
    store: Option<&SecretStore>,
) -> MicrosandboxResult<Vec<SecretLiveChange>> {
    let spec_for = |name: &str| {
        patch
            .secrets
            .iter()
            .find(|spec| spec.name == name)
            .ok_or_else(|| {
                crate::MicrosandboxError::Runtime(format!(
                    "planned secret change for {name} has no matching patch spec"
                ))
            })
    };

    let mut updates = Vec::new();
    for change in &plan.changes {
        let PlannedChange::Secret(planned) = change else {
            continue;
        };
        if !matches!(planned.disposition, ModificationDisposition::Live) {
            continue;
        }
        match planned.change {
            SecretChangeKind::Rotated => {
                let spec = spec_for(&planned.name)?;
                let value = resolve_secret_value(spec, store).await?;
                updates.push(SecretLiveChange::Rotate {
                    name: spec.name.clone(),
                    value: SecretValue(value),
                });
                // A rotate request may carry new hosts (for example
                // `--secret NAME@HOST[,HOST...]` on an existing secret);
                // apply them in the same batch.
                if !spec.allowed_hosts.is_empty() {
                    updates.push(SecretLiveChange::SetAllowedHosts {
                        name: spec.name.clone(),
                        hosts: spec.allowed_hosts.clone(),
                    });
                }
            }
            SecretChangeKind::Removed => {
                updates.push(SecretLiveChange::Remove {
                    name: planned.name.clone(),
                });
            }
            SecretChangeKind::HostsUpdated => {
                let spec = spec_for(&planned.name)?;
                updates.push(SecretLiveChange::SetAllowedHosts {
                    name: spec.name.clone(),
                    hosts: spec.allowed_hosts.clone(),
                });
            }
            // Additions travel with the runtime-owned configuration transaction.
            SecretChangeKind::Added
            | SecretChangeKind::Renamed
            | SecretChangeKind::PlaceholderUpdated => {}
        }
    }
    Ok(updates)
}

/// Resolve a spec's material into the value sent over the control socket.
/// A caller-supplied value wins; otherwise the source reference resolves
/// host-side. Errors name the secret and the source reference only.
async fn resolve_secret_value(
    spec: &SecretModificationPatch,
    store: Option<&SecretStore>,
) -> MicrosandboxResult<String> {
    if !spec.value.is_empty() {
        return Ok(spec.value.as_str().to_owned());
    }
    resolve_secret_source_value_with_store(&spec.name, spec.source.as_ref(), store).await
}

/// Resolve a secret source into its value at apply time. Errors name the
/// secret and the source reference; they never carry values.
#[cfg(test)]
async fn resolve_secret_source_value(
    name: &str,
    source: Option<&SecretSource>,
) -> MicrosandboxResult<String> {
    resolve_secret_source_value_with_store(name, source, None).await
}

async fn resolve_secret_source_value_with_store(
    name: &str,
    source: Option<&SecretSource>,
    store: Option<&SecretStore>,
) -> MicrosandboxResult<String> {
    match source {
        #[cfg(feature = "net")]
        Some(source) => {
            let store = match store {
                Some(store) => store.clone(),
                None => SecretStore::from_ambient()?,
            };
            LocalSecretResolver::new(store)
                .resolve_source(source)
                .await
                .map(|value| value.as_str().to_owned())
                .map_err(|error| {
                    MicrosandboxError::InvalidConfig(format!("secret {name}: {error}"))
                })
        }
        #[cfg(not(feature = "net"))]
        Some(_) => {
            let _ = store;
            Err(MicrosandboxError::unsupported(
                Operation::SandboxModify,
                UnsupportedReason::RequiresCrateFeature("net"),
            ))
        }
        None => Err(MicrosandboxError::Custom(format!(
            "secret {name} needs a host-side source or value to rotate"
        ))),
    }
}

/// Save the desired config without replacing the active config.
///
/// At the write, check that the sandbox is still in the lifecycle phase the plan expected.
/// A save that drops the last saved reference to a named volume lets that volume be
/// removed, so it runs under the sandbox transition guard and only while the sandbox is
/// still in `expected_state`: a start that raced the plan would otherwise keep the volume
/// mounted in a guest that no saved reference protects. The guard is released on return,
/// before any start. `transition_timeout` bounds only the wait for it.
#[cfg(test)]
async fn persist_desired_config(
    backend: &Arc<dyn Context>,
    handle: &SandboxRecord,
    config: &SandboxConfig,
    saved_mounts: &[VolumeMount],
    expected_state: ExpectedSandboxState<'_>,
    transition_timeout: Option<Duration>,
) -> MicrosandboxResult<String> {
    let target = PersistTarget::from_record(handle)?;
    persist_desired_config_target(
        backend,
        &target,
        config,
        saved_mounts,
        expected_state,
        transition_timeout,
    )
    .await
}

async fn persist_desired_config_target(
    backend: &Arc<dyn Context>,
    target: &PersistTarget,
    config: &SandboxConfig,
    saved_mounts: &[VolumeMount],
    expected_state: ExpectedSandboxState<'_>,
    transition_timeout: Option<Duration>,
) -> MicrosandboxResult<String> {
    let needs_transition = matches!(expected_state, ExpectedSandboxState::StoppedForRestart)
        || drops_named_volume_reference(saved_mounts, &config.spec.mounts);
    let _transition = match backend.as_local() {
        Some(local) if needs_transition => Some(
            LocalContext::acquire_sandbox_transition_guard_with_timeout(
                &local.config().run_dir(),
                &target.name,
                transition_timeout,
            )
            .await?,
        ),
        _ => None,
    };

    persist_config_target(backend, target, config, None, Some(expected_state)).await
}

/// Save the desired config, its caller overrides, and searchable labels in one transaction.
///
/// With `active_update`, also replace `active_config`; see [`persist_config_json`].
#[cfg(test)]
async fn persist_config(
    backend: &Arc<dyn Context>,
    handle: &SandboxRecord,
    config: &SandboxConfig,
    active_update: Option<ActiveConfigUpdate>,
    expected_state: Option<ExpectedSandboxState<'_>>,
) -> MicrosandboxResult<String> {
    let target = PersistTarget::from_record(handle)?;
    persist_config_target(backend, &target, config, active_update, expected_state).await
}

async fn persist_config_target(
    backend: &Arc<dyn Context>,
    target: &PersistTarget,
    config: &SandboxConfig,
    active_update: Option<ActiveConfigUpdate>,
    expected_state: Option<ExpectedSandboxState<'_>>,
) -> MicrosandboxResult<String> {
    let config_json = serde_json::to_string(config)?;
    let caller_config_overrides_json = config.caller_config_overrides_json(&config_json)?;
    let saved = persist_config_json_target(
        backend,
        target,
        config_json.clone(),
        caller_config_overrides_json,
        config.spec.labels.clone(),
        ConfigWriteGuard {
            expected_config: &target.expected_config,
            expected_caller_overrides: Some(target.expected_caller_overrides.as_deref()),
            expected_state,
        },
        active_update,
    )
    .await?;
    if !saved {
        return Err(MicrosandboxError::ControlStateChanged);
    }

    Ok(config_json)
}

/// Save configuration, overrides, and labels if the catalog still matches the write guard.
///
/// With `active_update`, also replace `active_config`, but only while the
/// sandbox is running or draining and `active_config` still equals
/// `expected_json`; otherwise the transaction rolls back and returns
/// [`MicrosandboxError::ControlStateChanged`].
async fn persist_config_json(
    backend: &Arc<dyn Context>,
    handle: &SandboxRecord,
    config_json: String,
    caller_config_overrides_json: Option<String>,
    labels: BTreeMap<String, String>,
    guard: ConfigWriteGuard<'_>,
    active_update: Option<ActiveConfigUpdate>,
) -> MicrosandboxResult<bool> {
    let target = PersistTarget::from_record(handle)?;
    persist_config_json_target(
        backend,
        &target,
        config_json,
        caller_config_overrides_json,
        labels,
        guard,
        active_update,
    )
    .await
}

async fn persist_config_json_target(
    backend: &Arc<dyn Context>,
    target: &PersistTarget,
    config_json: String,
    caller_config_overrides_json: Option<String>,
    labels: BTreeMap<String, String>,
    guard: ConfigWriteGuard<'_>,
    active_update: Option<ActiveConfigUpdate>,
) -> MicrosandboxResult<bool> {
    let local_backend = backend
        .as_local()
        .ok_or_else(|| crate::MicrosandboxError::local_only(Operation::SandboxModify))?;

    let write_db = local_backend.db().await?.write();

    write_db
        .transaction(|txn| {
            let config_json = config_json.clone();
            let labels = labels.clone();
            let guard = &guard;
            let active_update = active_update.as_ref();
            let caller_config_overrides_json = caller_config_overrides_json.clone();

            async move {
                // Check ownership in the write transaction. Parking can reserve the name
                // before changing any fields on the sandbox row.
                if LocalContext::has_pending_replacement(&txn, &target.name).await? {
                    return Ok((txn, false));
                }

                let mut update = sandbox_entity::Entity::update_many()
                    .col_expr(sandbox_entity::Column::Config, Expr::value(config_json))
                    .col_expr(
                        sandbox_entity::Column::CallerConfigOverrides,
                        Expr::value(caller_config_overrides_json),
                    )
                    .col_expr(
                        sandbox_entity::Column::UpdatedAt,
                        Expr::value(chrono::Utc::now().naive_utc()),
                    )
                    .filter(sandbox_entity::Column::Id.eq(target.db_id))
                    .filter(sandbox_entity::Column::Name.eq(&target.name))
                    .filter(sandbox_entity::Column::Config.eq(guard.expected_config));
                if let Some(expected) = guard.expected_caller_overrides {
                    let overrides = match expected {
                        Some(json) => sandbox_entity::Column::CallerConfigOverrides.eq(json),
                        None => sandbox_entity::Column::CallerConfigOverrides.is_null(),
                    };
                    update = update.filter(overrides);
                }
                let stopped = [
                    SandboxStatus::Created,
                    SandboxStatus::Stopped,
                    SandboxStatus::Crashed,
                ];
                match guard.expected_state {
                    Some(ExpectedSandboxState::StoppedForRestart) => {
                        update = update.filter(sandbox_entity::Column::Status.is_in(stopped));
                    }
                    Some(ExpectedSandboxState::AsPlanned {
                        status,
                        active_config_json,
                    }) => {
                        let status = if stopped_status(status) {
                            sandbox_entity::Column::Status.is_in(stopped)
                        } else if status == SandboxStatus::Starting {
                            // An edit planned during startup already targets a later boot.
                            sandbox_entity::Column::Status.eq(SandboxStatus::Starting)
                        } else {
                            // Paused is a runtime observation and can be stored as Running.
                            sandbox_entity::Column::Status.is_in([
                                SandboxStatus::Running,
                                SandboxStatus::Draining,
                                SandboxStatus::Paused,
                            ])
                        };
                        let active = match active_config_json {
                            Some(json) => sandbox_entity::Column::ActiveConfig.eq(json),
                            None => sandbox_entity::Column::ActiveConfig.is_null(),
                        };
                        update = update.filter(status).filter(active);
                    }
                    None => {}
                }
                if update.exec(&txn).await?.rows_affected == 0 {
                    return Ok((txn, false));
                }

                sandbox_label_entity::Entity::delete_many()
                    .filter(sandbox_label_entity::Column::SandboxId.eq(target.db_id))
                    .exec(&txn)
                    .await?;
                if !labels.is_empty() {
                    sandbox_label_entity::Entity::insert_many(labels.into_iter().map(
                        |(key, value)| sandbox_label_entity::ActiveModel {
                            sandbox_id: Set(target.db_id),
                            key: Set(key),
                            value: Set(value),
                        },
                    ))
                    .exec(&txn)
                    .await?;
                }

                if let Some(active_update) = active_update {
                    let result = sandbox_entity::Entity::update_many()
                        .col_expr(
                            sandbox_entity::Column::ActiveConfig,
                            Expr::value(active_update.active_config_json.clone()),
                        )
                        .col_expr(
                            sandbox_entity::Column::UpdatedAt,
                            Expr::value(chrono::Utc::now().naive_utc()),
                        )
                        .filter(sandbox_entity::Column::Id.eq(target.db_id))
                        .filter(
                            sandbox_entity::Column::Status
                                .is_in([SandboxStatus::Running, SandboxStatus::Draining]),
                        )
                        .filter(
                            sandbox_entity::Column::ActiveConfig
                                .eq(active_update.expected_json.clone()),
                        )
                        .exec(&txn)
                        .await?;
                    if result.rows_affected != 1 {
                        return Err(MicrosandboxError::ControlStateChanged);
                    }
                }

                Ok((txn, true))
            }
        })
        .await
}

/// Save the running config while the caller already holds [`LiveModifyLock`],
/// advancing the expected active-config JSON snapshot.
async fn persist_active_config_locked(
    local_backend: &LocalContext,
    _lock: &LiveModifyLock,
    session: &ControlSession,
    expected: &mut Option<String>,
    active: &SandboxConfig,
) -> MicrosandboxResult<()> {
    let json = session
        .persist_active_config(
            local_backend.db().await?.write(),
            expected.as_deref(),
            active,
        )
        .await?;
    *expected = Some(json);
    Ok(())
}

/// Returns true when a control-client error leaves commit outcome ambiguous (e.g., transport drop,
/// timeout, `configuration_outcome_unknown`, or any unknown future peer error code), so staged
/// credentials must be preserved rather than deleted. Only explicit pre-commit rejections allow
/// rollback.
fn should_preserve_staged_after_control_error(error: &MicrosandboxError) -> bool {
    let MicrosandboxError::ControlClient(err) = error else {
        return false;
    };
    if let ControlClientError::Peer { error, .. } = err.as_ref() {
        return error.effect != ErrorEffect::None
            || !matches!(
                error.code.as_str(),
                "invalid_request"
                    | "runtime_changed"
                    | "configuration_not_applied"
                    | "unsupported_feature"
                    | "runtime_busy"
                    | "guest_trust_failed"
            );
    }
    err.delivery() != Delivery::NotSent
}

/// Check a planned workdir change before anything is saved: against the
/// installed runtime's launch transport, which the next boot uses, and, when
/// the change reaches a running sandbox (live or by `restart`), against the
/// guest directory, as create does. The guest check is a point in time; the
/// directory can still be removed later.
async fn workdir_preflight(
    backend: &Arc<dyn Context>,
    handle: &SandboxRecord,
    status: SandboxStatus,
    plan: &SandboxModificationPlan,
    patch: &SandboxModificationPatch,
) -> MicrosandboxResult<()> {
    let Some(workdir) = patch.workdir.as_deref() else {
        return Ok(());
    };
    let Some(local) = backend.as_local() else {
        return Ok(());
    };
    let Some(change) = field_changes(plan, WORKDIR_FIELD).next() else {
        return Ok(());
    };
    validate_runtime_workdir(workdir, local.config()).await?;
    let applies_now = change.disposition == ModificationDisposition::Live;
    if running_status(status) && (applies_now || plan.policy == ModificationPolicy::Restart) {
        let sandbox = handle.connect().await.map_err(|cause| {
            MicrosandboxError::InvalidConfig(format!(
                "could not validate workdir in guest {workdir:?}: {cause}"
            ))
        })?;
        crate::sandbox::validate_guest_workdir(&sandbox, workdir).await?;
    }
    Ok(())
}

/// Start the sandbox after a restart-backed apply. The local start attaches the disks
/// in `disk_reservations` with their reserved locks.
async fn start_after_modify(
    backend: &Arc<dyn Context>,
    handle: &SandboxRecord,
    mode: SpawnMode,
    options: SandboxStartOptions<'_>,
) -> MicrosandboxResult<Sandbox> {
    match (backend.as_local(), handle.identity()) {
        (Some(local), SandboxIdentity::Local(id)) => {
            local
                .start_sandbox_with_options(backend.clone(), handle.name(), Some(id), mode, options)
                .await
        }
        _ => handle.refresh().await?.start_detached().await,
    }
}

/// Start the sandbox with its new configuration through `start`. If that fails, save the
/// configuration `handle` was loaded with and start the sandbox again, so a configuration
/// that cannot boot never stays saved. The previous configuration is saved back only while
/// `saved_config_json`, the configuration this apply saved, is still the saved one and the
/// sandbox is not starting or running: a change another operation saved meanwhile is kept, a
/// start another operation claimed meanwhile keeps its configuration, and the sandbox is not
/// started again.
///
/// `start` returns a plain future rather than being an async closure, so the apply future
/// stays `Send` for the language bindings that spawn it.
#[cfg(test)]
async fn start_or_restore<Start, Started, T>(
    backend: &Arc<dyn Context>,
    handle: &SandboxRecord,
    saved_config_json: String,
    disk_reservations: DiskReservations,
    transition_timeout: Option<Duration>,
    start: Start,
) -> MicrosandboxResult<T>
where
    Start: FnMut(DiskReservations, String) -> Started,
    Started: Future<Output = MicrosandboxResult<T>>,
{
    start_or_restore_inner(
        backend,
        handle,
        saved_config_json,
        disk_reservations,
        transition_timeout,
        None,
        start,
    )
    .await
}

async fn start_or_restore_inner<Start, Started, T>(
    backend: &Arc<dyn Context>,
    handle: &SandboxRecord,
    saved_config_json: String,
    disk_reservations: DiskReservations,
    transition_timeout: Option<Duration>,
    restored_previous: Option<&mut bool>,
    mut start: Start,
) -> MicrosandboxResult<T>
where
    Start: FnMut(DiskReservations, String) -> Started,
    Started: Future<Output = MicrosandboxResult<T>>,
{
    let error = match start(disk_reservations, saved_config_json.clone()).await {
        Ok(started) => return Ok(started),
        Err(
            error @ (MicrosandboxError::ControlStateChanged
            | MicrosandboxError::SandboxReplaced { .. }),
        ) => {
            return Err(error);
        }
        Err(error) => error,
    };

    // `handle` was loaded before this apply, so it still holds the previous configuration.
    // A root disk grown for this apply stays grown: saving the smaller previous size is safe
    // because a start only grows the disk up to the saved size and never shrinks it.
    let previous_config_json = handle.config_json().to_owned();
    if previous_config_json == saved_config_json {
        return Err(restart_outcome_error(error, |detail| {
            format!("the restart failed: {detail}; the previous saved configuration is identical")
        }));
    }
    let previous_caller_config_overrides_json = handle
        .local_state()
        .and_then(|local| local.caller_config_overrides_json.clone());
    let previous_labels = handle.config()?.spec.labels;
    // A start reads the saved configuration before claiming the sandbox, both under the
    // transition guard. Restore under it too, so a start that read the changes has claimed
    // the sandbox and the restore is refused. The guard is released before the start below.
    let restore = async {
        let _transition = match backend.as_local() {
            Some(local) => Some(
                LocalContext::acquire_sandbox_transition_guard_with_timeout(
                    &local.config().run_dir(),
                    handle.name(),
                    transition_timeout,
                )
                .await?,
            ),
            None => None,
        };
        persist_config_json(
            backend,
            handle,
            previous_config_json,
            previous_caller_config_overrides_json,
            previous_labels,
            ConfigWriteGuard {
                expected_config: &saved_config_json,
                expected_caller_overrides: None,
                expected_state: Some(ExpectedSandboxState::StoppedForRestart),
            },
            None,
        )
        .await
    }
    .await;
    match restore {
        Ok(true) => {
            if let Some(restored) = restored_previous {
                *restored = true;
            }
        }
        Ok(false) => {
            return Err(restart_outcome_error(error, |detail| {
                format!(
                    "the restart with the requested changes failed: {detail}; the sandbox or its configuration changed concurrently, so the previous configuration was not restored and the sandbox was not restarted"
                )
            }));
        }
        Err(restore_error) => {
            return Err(restart_outcome_error(error, |detail| {
                format!(
                    "requested changes are saved, but the restart with them failed: {detail}; restoring the previous configuration also failed: {restore_error}"
                )
            }));
        }
    }

    // The reservations went to the first start and cover only disks the changes add; the
    // previous configuration locks its own disks as any start does.
    let previous_start = start(DiskReservations::default(), handle.config_json().to_owned()).await;

    match previous_start {
        Ok(_) => Err(restart_outcome_error(error, |detail| {
            format!(
                "requested changes were not applied; the previous configuration was restored and the sandbox restarted. The restart with the changes failed: {detail}"
            )
        })),
        Err(rollback_error) => Err(restart_outcome_error(error, |detail| {
            format!(
                "requested changes were not applied; the previous configuration is saved, but the sandbox did not restart with it: {rollback_error}. The restart with the changes failed: {detail}"
            )
        })),
    }
}

/// Add context to a runtime error from the stop phase of a restart.
fn stop_for_restart_error(
    error: MicrosandboxError,
    message: impl FnOnce(String) -> String,
) -> MicrosandboxError {
    match error {
        MicrosandboxError::Runtime(detail) => MicrosandboxError::Runtime(message(detail)),
        other => other,
    }
}

/// Rewrite a failed start's detail with `message`, the outcome of the restart and its
/// rollback. Errors that carry a free-form detail keep their type, so callers can still branch
/// on it; a boot failure keeps its stage and errno. Any other error has no detail to rewrite and
/// becomes a runtime error built from its full text, so the outcome `message` describes always
/// reaches the caller.
fn restart_outcome_error(
    error: MicrosandboxError,
    message: impl FnOnce(String) -> String,
) -> MicrosandboxError {
    match error {
        MicrosandboxError::Runtime(detail) => MicrosandboxError::Runtime(message(detail)),
        MicrosandboxError::InvalidConfig(detail) => {
            MicrosandboxError::InvalidConfig(message(detail))
        }
        MicrosandboxError::RuntimeNotInstalled(detail) => {
            MicrosandboxError::RuntimeNotInstalled(message(detail))
        }
        MicrosandboxError::RuntimeIncomplete(detail) => {
            MicrosandboxError::RuntimeIncomplete(message(detail))
        }
        MicrosandboxError::Custom(detail) => MicrosandboxError::Custom(message(detail)),
        MicrosandboxError::BootStart { name, mut err } => {
            err.message = message(err.message);
            MicrosandboxError::BootStart { name, err }
        }
        other => MicrosandboxError::Runtime(message(other.to_string())),
    }
}

#[allow(clippy::too_many_arguments)]
fn push_resource_changes(
    status: SandboxStatus,
    config: &SandboxConfig,
    active: Option<&SandboxConfig>,
    live_control: LiveControl,
    patch: &SandboxModificationPatch,
    policy: ModificationPolicy,
    changes: &mut Vec<PlannedChange>,
    warnings: &mut Vec<ModificationWarning>,
) {
    let resources = &config.spec.resources;
    let desired = desired_resources(config, patch);

    if let Some(cpus) = patch.cpus
        && cpus != resources.cpus
    {
        // CPUs change live when the target fits inside the capacity the running
        // VM actually booted with. The active config snapshot is the authority;
        // older runtimes without one classify as restart-required.
        let active_max_cpus = active.map(|active| active.spec.resources.max_cpus);
        let live = live_control.cpu_resize && active_max_cpus.is_some_and(|max| cpus <= max);
        let reason = match (resource_disposition(status, policy, live), active_max_cpus) {
            (ModificationDisposition::RequiresRestart, Some(max)) if cpus > max => Some(format!(
                "cpus {cpus} exceeds the active max capacity {max}; restart with a larger max_cpus"
            )),
            _ => resource_reason(status, policy, live),
        };
        changes.push(PlannedChange::Config(ConfigPlannedChange {
            field: "cpus".to_string(),
            change: ChangeKind::Updated,
            before: Some(resources.cpus.to_string()),
            after: Some(cpus.to_string()),
            disposition: resource_disposition(status, policy, live),
            reason,
        }));
        push_live_resize_warning("cpus", status, policy, live, warnings);
    }

    if desired.max_cpus != resources.max_cpus
        && (patch.max_cpus.is_some() || desired.max_cpus > resources.max_cpus)
    {
        changes.push(PlannedChange::Config(ConfigPlannedChange {
            field: "max_cpus".to_string(),
            change: ChangeKind::Updated,
            before: Some(resources.max_cpus.to_string()),
            after: Some(desired.max_cpus.to_string()),
            disposition: boot_capacity_disposition(status, policy),
            reason: boot_capacity_reason(status, policy, "max_cpus"),
        }));
    }

    if let Some(memory_mib) = patch.memory_mib
        && memory_mib != resources.memory_mib
    {
        // Memory changes live through virtio-mem when the target fits inside
        // the active hotpluggable capacity AND the running sandbox exposes a
        // runtime control capability for memory resize.
        let active_max_memory = active.map(|active| active.spec.resources.max_memory_mib);
        let live =
            live_control.memory_resize && active_max_memory.is_some_and(|max| memory_mib <= max);
        let reason = match (
            resource_disposition(status, policy, live),
            active_max_memory,
        ) {
            (ModificationDisposition::RequiresRestart, Some(max)) if memory_mib > max => {
                Some(format!(
                    "memory {} exceeds the active max capacity {}; restart with a larger max_memory",
                    format_mib(memory_mib),
                    format_mib(max)
                ))
            }
            _ => resource_reason(status, policy, live),
        };
        changes.push(PlannedChange::Config(ConfigPlannedChange {
            field: "memory".to_string(),
            change: ChangeKind::Updated,
            before: Some(format_mib(resources.memory_mib)),
            after: Some(format_mib(memory_mib)),
            disposition: resource_disposition(status, policy, live),
            reason,
        }));
        push_live_resize_warning("memory", status, policy, live, warnings);
    }

    if desired.max_memory_mib != resources.max_memory_mib
        && (patch.max_memory_mib.is_some() || desired.max_memory_mib > resources.max_memory_mib)
    {
        changes.push(PlannedChange::Config(ConfigPlannedChange {
            field: "max_memory".to_string(),
            change: ChangeKind::Updated,
            before: Some(format_mib(resources.max_memory_mib)),
            after: Some(format_mib(desired.max_memory_mib)),
            disposition: boot_capacity_disposition(status, policy),
            reason: boot_capacity_reason(status, policy, "max_memory"),
        }));
    }
}

/// Plan the OCI upper grow. The persisted size is only the desired state; the
/// real state is the `upper.ext4` file, so apply grows the file before
/// persisting (stopped or restart-backed), and a running `--next-start`
/// request defers the grow to the pre-boot preparation step. Never live: the
/// upper is mounted by overlayfs while the sandbox runs.
fn push_root_disk_size_change(
    status: SandboxStatus,
    config: &SandboxConfig,
    patch: &SandboxModificationPatch,
    policy: ModificationPolicy,
    changes: &mut Vec<PlannedChange>,
) {
    let Some(target_mib) = patch.root_disk_size_mib else {
        return;
    };
    let (before, after) = match root_disk_size_state(config) {
        // Non-OCI rootfs and user-owned disk images surface as conflicts,
        // not changes.
        None | Some(RootDiskSizeState::DiskImage) => return,
        Some(RootDiskSizeState::Managed { current_mib }) => {
            // Shrink and same-size requests are conflicts, pushed separately.
            if target_mib <= current_mib {
                return;
            }
            (Some(format_mib(current_mib)), format_mib(target_mib))
        }
        Some(RootDiskSizeState::Tmpfs { current_mib }) => {
            // Ephemeral content: any size change is fine, applied next boot.
            // Same-size and over-memory requests are conflicts, pushed
            // separately.
            if current_mib == Some(target_mib)
                || target_mib > patch.memory_mib.unwrap_or(config.spec.resources.memory_mib)
            {
                return;
            }
            (current_mib.map(format_mib), format_mib(target_mib))
        }
    };
    changes.push(PlannedChange::Config(ConfigPlannedChange {
        field: ROOT_DISK_FIELD.to_string(),
        change: ChangeKind::Updated,
        before,
        after: Some(after),
        disposition: boot_capacity_disposition(status, policy),
        reason: upper_size_reason(status, policy),
    }));
}

fn upper_size_reason(status: SandboxStatus, policy: ModificationPolicy) -> Option<String> {
    match boot_capacity_disposition(status, policy) {
        ModificationDisposition::RequiresRestart => Some(UPPER_LIVE_RESIZE_UNAVAILABLE.to_string()),
        ModificationDisposition::NextStart if running_status(status) => {
            Some(UPPER_GROWS_ON_NEXT_START.to_string())
        }
        ModificationDisposition::Unsupported => Some(format!(
            "cannot modify while sandbox is {}",
            status_name(status)
        )),
        _ => None,
    }
}

/// Reject root disk size requests that can never apply: a non-OCI rootfs has
/// no root disk; a disk-image root disk is user-owned; managed shrink (or
/// same-size) is unsupported in v1 because the upper is a real filesystem
/// image where shrinking risks data loss; and a tmpfs size must fit in guest
/// memory.
fn push_root_disk_size_conflicts(
    config: &SandboxConfig,
    patch: &SandboxModificationPatch,
    conflicts: &mut Vec<ModificationConflict>,
) {
    let Some(target_mib) = patch.root_disk_size_mib else {
        return;
    };
    match root_disk_size_state(config) {
        None => {
            conflicts.push(ModificationConflict {
                field: ROOT_DISK_FIELD.to_string(),
                message: "root disk size requires an OCI rootfs".to_string(),
            });
        }
        Some(RootDiskSizeState::DiskImage) => {
            conflicts.push(ModificationConflict {
                field: ROOT_DISK_FIELD.to_string(),
                message:
                    "the root disk is a user-supplied disk image; its size is determined by the image file"
                        .to_string(),
            });
        }
        Some(RootDiskSizeState::Managed { current_mib }) => {
            if target_mib < current_mib {
                conflicts.push(ModificationConflict {
                    field: ROOT_DISK_FIELD.to_string(),
                    message: format!(
                        "root disk size {} is smaller than the current {}; shrink is not supported (recreate the sandbox instead)",
                        format_mib(target_mib),
                        format_mib(current_mib)
                    ),
                });
            } else if target_mib == current_mib {
                conflicts.push(ModificationConflict {
                    field: ROOT_DISK_FIELD.to_string(),
                    message: format!(
                        "root disk size is already {}; only grow is supported",
                        format_mib(current_mib)
                    ),
                });
            }
        }
        Some(RootDiskSizeState::Tmpfs { current_mib }) => {
            // Compare against the desired end-state memory when the same
            // patch also resizes memory.
            let memory_mib = patch.memory_mib.unwrap_or(config.spec.resources.memory_mib);
            if target_mib > memory_mib {
                conflicts.push(ModificationConflict {
                    field: ROOT_DISK_FIELD.to_string(),
                    message: format!(
                        "tmpfs root disk size {} must not exceed sandbox memory ({})",
                        format_mib(target_mib),
                        format_mib(memory_mib)
                    ),
                });
            } else if current_mib == Some(target_mib) {
                conflicts.push(ModificationConflict {
                    field: ROOT_DISK_FIELD.to_string(),
                    message: format!("root disk size is already {}", format_mib(target_mib)),
                });
            }
        }
    }
}

/// Size-relevant view of the configured root disk for an OCI rootfs.
enum RootDiskSizeState {
    /// Managed upper with its effective size (persisted value, or the
    /// create-time default for configs that predate materialized defaults).
    Managed { current_mib: u32 },
    /// Tmpfs upper with its persisted size, if any.
    Tmpfs { current_mib: Option<u32> },
    /// User-supplied disk image: not sizable through modify.
    DiskImage,
}

fn root_disk_size_state(config: &SandboxConfig) -> Option<RootDiskSizeState> {
    let RootfsSource::Oci(oci) = &config.spec.image else {
        return None;
    };
    Some(match &oci.root_disk {
        None => RootDiskSizeState::Managed {
            current_mib: crate::sandbox::config::DEFAULT_OCI_UPPER_SIZE_MIB,
        },
        Some(RootDisk::Managed { size_mib }) => RootDiskSizeState::Managed {
            current_mib: size_mib.unwrap_or(crate::sandbox::config::DEFAULT_OCI_UPPER_SIZE_MIB),
        },
        Some(RootDisk::Flat { size_mib, .. }) => RootDiskSizeState::Managed {
            current_mib: size_mib.unwrap_or(crate::sandbox::config::DEFAULT_OCI_UPPER_SIZE_MIB),
        },
        Some(RootDisk::Tmpfs { size_mib }) => RootDiskSizeState::Tmpfs {
            current_mib: *size_mib,
        },
        Some(RootDisk::DiskImage { .. }) => RootDiskSizeState::DiskImage,
    })
}

/// Plan env, label, and workdir changes.
///
/// On a running or draining sandbox with an active configuration, labels go live
/// unless the policy is `next_start`, and env and workdir go live under the
/// default policy; `restart` still restarts for them, since only a restart
/// reaches PID 1, its services, and the startup command.
/// [`exec_default_blocker`] covers the other cases.
#[allow(clippy::too_many_arguments)]
fn push_spec_changes(
    status: SandboxStatus,
    config: &SandboxConfig,
    active: Option<&SandboxConfig>,
    live_env_removal: bool,
    patch: &SandboxModificationPatch,
    policy: ModificationPolicy,
    changes: &mut Vec<PlannedChange>,
    warnings: &mut Vec<ModificationWarning>,
) {
    // The active configuration requested changes are also compared against:
    // present for a running sandbox unless the policy is `next_start`.
    let reconcile =
        active.filter(|_| running_status(status) && policy != ModificationPolicy::NextStart);

    for var in patched_env(patch) {
        let saved = env_entry(config, &var.key);
        let running = reconcile.and_then(|active_config| env_entry(active_config, &var.key));
        let running_stale =
            reconcile.is_some() && running.map(|entry| &entry.value) != Some(&var.value);
        if saved.is_some_and(|entry| entry.value == var.value) && !running_stale {
            continue;
        }
        let existing = if running_stale { running } else { saved };
        push_exec_default_change(
            ENV_FIELD,
            change_kind_for(existing.is_some()),
            existing.map(format_env_var),
            Some(format_env_var(var)),
            status,
            policy,
            exec_default_blocker(policy, active, false),
            changes,
            warnings,
        );
    }

    for key in &patch.env_remove {
        let saved = env_entry(config, key);
        let running = reconcile.and_then(|active_config| env_entry(active_config, key));
        let Some(existing) = running.or(saved) else {
            continue;
        };
        // A key the running copy no longer has is already absent from new
        // commands, so only removing one it still has needs the guest agent.
        let guest_cannot_remove = running.is_some() && !live_env_removal;
        push_exec_default_change(
            ENV_FIELD,
            ChangeKind::Removed,
            Some(format_env_var(existing)),
            None,
            status,
            policy,
            exec_default_blocker(policy, active, guest_cannot_remove),
            changes,
            warnings,
        );
    }

    for (key, value) in &patch.labels {
        let saved = config.spec.labels.get(key);
        let running = reconcile.and_then(|active_config| active_config.spec.labels.get(key));
        let running_stale = reconcile.is_some() && running != Some(value);
        if saved == Some(value) && !running_stale {
            continue;
        }
        let existing = if running_stale { running } else { saved };
        changes.push(label_change(
            change_kind_for(existing.is_some()),
            existing.map(|current| format!("{key}={current}")),
            Some(format!("{key}={value}")),
            status,
            policy,
            active,
        ));
    }

    for key in &patch.labels_remove {
        let saved = config.spec.labels.get(key);
        let running = reconcile.and_then(|active_config| active_config.spec.labels.get(key));
        let Some(existing) = running.or(saved) else {
            continue;
        };
        changes.push(label_change(
            ChangeKind::Removed,
            Some(format!("{key}={existing}")),
            None,
            status,
            policy,
            active,
        ));
    }

    if let Some(workdir) = &patch.workdir {
        let saved = config.spec.runtime.workdir.as_deref();
        let running =
            reconcile.and_then(|active_config| active_config.spec.runtime.workdir.as_deref());
        let running_stale = reconcile.is_some() && running != Some(workdir.as_str());
        if saved != Some(workdir.as_str()) || running_stale {
            let existing = if running_stale { running } else { saved };
            push_exec_default_change(
                WORKDIR_FIELD,
                change_kind_for(existing.is_some()),
                existing.map(str::to_string),
                Some(workdir.clone()),
                status,
                policy,
                exec_default_blocker(policy, active, false),
                changes,
                warnings,
            );
        }
    }
}

/// The env entry commands see for `key`: entries apply in order, so the last one.
fn env_entry<'a>(config: &'a SandboxConfig, key: &str) -> Option<&'a EnvVar> {
    config.spec.env.iter().rfind(|entry| entry.key == key)
}

/// Return the validated, ordered mounts and their effective changes. Guest paths identify
/// mounts; identical additions produce no change.
fn resolve_mount_patch(
    current: &[VolumeMount],
    patch: &SandboxModificationPatch,
) -> Result<(Vec<VolumeMount>, Vec<MountDelta>), String> {
    let mut mounts = with_canonical_guests(current);
    let mut deltas = Vec::new();
    let mut requested_guests = Vec::new();

    let canonical =
        |guest: &str| canonical_guest_mount_path(guest).map_err(|error| error.to_string());
    let removal_targets = mount_removal_targets(patch)?;

    for requested in &patch.mounts {
        let mut mount = requested.clone();
        let guest = canonical(mount.guest())?;

        if let VolumeMount::Named { create, .. } = &mut mount {
            // Modify never provisions named volumes; the volume must already exist,
            // which `mount_source_conflicts` checks before anything is stopped.
            // Dropping creation settings would lose them silently, so only the
            // default intent that plain named mounts carry is accepted.
            if create
                .as_ref()
                .is_some_and(|create| !only_ensures_volume_exists(create))
            {
                return Err(format!(
                    "{guest}: modify does not create or configure named volumes; create the volume first"
                ));
            }
            *create = None;
        }

        if matches!(mount, VolumeMount::Owned { .. }) {
            return Err(format!(
                "{guest} cannot be an owned volume: owned volumes are created with the sandbox"
            ));
        }
        if requested_guests.contains(&guest) {
            return Err(format!("mount {guest} is set more than once"));
        }
        if removal_targets.contains(&guest) {
            return Err(format!(
                "mount {guest} is both set and removed in the same modification"
            ));
        }

        *guest_of(&mut mount) = guest.clone();
        requested_guests.push(guest.clone());

        match mounts.iter().position(|existing| existing.guest() == guest) {
            Some(index) => {
                if matches!(mounts[index], VolumeMount::Owned { .. }) {
                    return Err(format!(
                        "{guest} is an owned volume and cannot be replaced: that would orphan its data"
                    ));
                }
                if mount_json(&mounts[index]) == mount_json(&mount) {
                    continue;
                }

                deltas.push(MountDelta {
                    kind: ChangeKind::Updated,
                    before: Some(format_mount(&mounts[index])),
                    after: Some(format_mount(&mount)),
                });
                mounts[index] = mount;
            }
            None => {
                deltas.push(MountDelta {
                    kind: ChangeKind::Added,
                    before: None,
                    after: Some(format_mount(&mount)),
                });
                mounts.push(mount);
            }
        }
    }

    for guest in removal_targets {
        let Some(index) = mounts.iter().position(|mount| mount.guest() == guest) else {
            return Err(format!("no mount at {guest} to remove"));
        };
        if matches!(mounts[index], VolumeMount::Owned { .. }) {
            return Err(format!(
                "{guest} is an owned volume and cannot be removed: that would delete its data"
            ));
        }

        deltas.push(MountDelta {
            kind: ChangeKind::Removed,
            before: Some(format_mount(&mounts[index])),
            after: None,
        });
        mounts.remove(index);
    }

    if !deltas.is_empty() {
        validate_volume_mounts(&mut mounts).map_err(|error| error.to_string())?;
    }

    Ok((mounts, deltas))
}

/// Normalize requested guest paths and reject duplicate removals.
fn mount_removal_targets(patch: &SandboxModificationPatch) -> Result<Vec<String>, String> {
    let mut targets = Vec::new();
    for guest in &patch.mounts_remove {
        let guest = canonical_guest_mount_path(guest).map_err(|error| error.to_string())?;
        if targets.contains(&guest) {
            return Err(format!("mount {guest} is removed more than once"));
        }
        targets.push(guest);
    }
    Ok(targets)
}

/// Copy `mounts` with canonical guest paths. Older releases saved them as given, such as
/// `/data/`; paths that cannot be canonicalized are kept for validation to report.
fn with_canonical_guests(mounts: &[VolumeMount]) -> Vec<VolumeMount> {
    let mut mounts = mounts.to_vec();
    for mount in &mut mounts {
        if let Ok(guest) = canonical_guest_mount_path(mount.guest()) {
            *guest_of(mount) = guest;
        }
    }
    mounts
}

/// Whether `create` only asks for the volume to exist, with no settings of its own. The CLI
/// attaches this to every named volume mount it parses.
fn only_ensures_volume_exists(create: &NamedVolumeCreate) -> bool {
    create.mode == NamedVolumeMode::EnsureExists
        && create.kind == VolumeKind::Directory
        && create.quota_mib.is_none()
        && create.capacity_mib.is_none()
        && create.labels.is_empty()
}

fn guest_of(mount: &mut VolumeMount) -> &mut String {
    match mount {
        VolumeMount::Bind { guest, .. }
        | VolumeMount::Owned { guest, .. }
        | VolumeMount::Named { guest, .. }
        | VolumeMount::Tmpfs { guest, .. }
        | VolumeMount::DiskImage { guest, .. } => guest,
    }
}

fn mount_json(mount: &VolumeMount) -> Option<serde_json::Value> {
    serde_json::to_value(mount).ok()
}

/// Render a mount on one line with every setting it is compared by, so a replacement
/// that changes any option shows different before and after text. Access and disk
/// format are always shown; other settings only when they differ from their default.
fn format_mount(mount: &VolumeMount) -> String {
    let (source, settings) = match mount {
        VolumeMount::Bind {
            host,
            options,
            stat_virtualization,
            host_permissions,
            follow_root_symlinks,
            quota_mib,
            ..
        } => {
            let mut settings = mount_option_settings(options);
            push_policy_settings(
                &mut settings,
                *stat_virtualization,
                *host_permissions,
                *follow_root_symlinks,
            );
            if let Some(quota_mib) = quota_mib {
                settings.push(format!("quota={quota_mib}MiB"));
            }
            (format!("bind {}", host.display()), settings)
        }
        VolumeMount::Named {
            name,
            options,
            stat_virtualization,
            host_permissions,
            follow_root_symlinks,
            ..
        } => {
            let mut settings = mount_option_settings(options);
            push_policy_settings(
                &mut settings,
                *stat_virtualization,
                *host_permissions,
                *follow_root_symlinks,
            );
            (format!("named {name}"), settings)
        }
        VolumeMount::DiskImage {
            host,
            format,
            fstype,
            options,
            ..
        } => {
            let mut settings = mount_option_settings(options);
            settings.push(format!("format={}", format.as_str()));
            if let Some(fstype) = fstype {
                settings.push(format!("fstype={fstype}"));
            }
            (format!("disk {}", host.display()), settings)
        }
        VolumeMount::Tmpfs {
            size_mib, options, ..
        } => {
            let mut settings = mount_option_settings(options);
            if let Some(size_mib) = size_mib {
                settings.push(format!("size={size_mib}MiB"));
            }
            ("tmpfs".to_string(), settings)
        }
        VolumeMount::Owned {
            storage,
            options,
            stat_virtualization,
            host_permissions,
            ..
        } => {
            let mut settings = mount_option_settings(options);
            push_policy_settings(
                &mut settings,
                *stat_virtualization,
                *host_permissions,
                false,
            );
            match storage {
                OwnedVolumeStorage::Directory { quota_mib } => {
                    if let Some(quota_mib) = quota_mib {
                        settings.push(format!("quota={quota_mib}MiB"));
                    }
                    ("owned directory".to_string(), settings)
                }
                OwnedVolumeStorage::Disk { capacity_mib } => {
                    settings.push(format!("capacity={capacity_mib}MiB"));
                    ("owned disk".to_string(), settings)
                }
            }
        }
    };

    format!("{}: {source} ({})", mount.guest(), settings.join(","))
}

/// Access and ownership settings every mount kind carries, in mount option spelling.
fn mount_option_settings(options: &MountOptions) -> Vec<String> {
    let access = if options.readonly { "ro" } else { "rw" };
    let mut settings = vec![access.to_string()];

    if options.noexec {
        settings.push("noexec".to_string());
    }
    if options.nosuid {
        settings.push("nosuid".to_string());
    }
    if options.nodev {
        settings.push("nodev".to_string());
    }
    if let Some(uid) = options.override_uid {
        settings.push(format!("uid={uid}"));
    }
    if let Some(gid) = options.override_gid {
        settings.push(format!("gid={gid}"));
    }
    settings
}

/// Append the directory-backed policy settings that differ from their defaults.
fn push_policy_settings(
    settings: &mut Vec<String>,
    stat_virtualization: StatVirtualization,
    host_permissions: HostPermissions,
    follow_root_symlinks: bool,
) {
    match stat_virtualization {
        StatVirtualization::Strict => {}
        StatVirtualization::Relaxed => settings.push("stat-virt=relaxed".to_string()),
        StatVirtualization::Off => settings.push("stat-virt=off".to_string()),
    }
    if host_permissions == HostPermissions::Mirror {
        settings.push("host-perms=mirror".to_string());
    }
    if follow_root_symlinks {
        settings.push("follow-root-symlinks".to_string());
    }
}

fn push_mount_changes(
    status: SandboxStatus,
    config: &SandboxConfig,
    active: Option<&SandboxConfig>,
    patch: &SandboxModificationPatch,
    policy: ModificationPolicy,
    changes: &mut Vec<PlannedChange>,
    conflicts: &mut Vec<ModificationConflict>,
) {
    if patch.mounts.is_empty() && patch.mounts_remove.is_empty() {
        return;
    }

    // Removals staged earlier are already gone from the saved mounts; a restart still
    // has to drop them from the running sandbox.
    let staged_removals = staged_mount_removals(status, config, active, patch, policy);
    let mut effective = Cow::Borrowed(patch);
    if !staged_removals.is_empty() {
        effective
            .to_mut()
            .mounts_remove
            .retain(|guest| !staged_removals.contains(guest));
    }

    match resolve_mount_patch(&config.spec.mounts, &effective) {
        Ok((mounts, mut deltas)) => {
            // Restart must activate a previously staged mount change too. Next-start
            // compares only desired state so repeated saves remain no-ops.
            if policy != ModificationPolicy::NextStart
                && running_status(status)
                && let Some(active) = active
            {
                deltas.extend(staged_mount_deltas(config, active, &mounts, patch));
                for guest in &staged_removals {
                    let running = canonical_guest_mount_path(guest)
                        .ok()
                        .and_then(|guest| mount_at(&active.spec.mounts, &guest));
                    deltas.push(MountDelta {
                        kind: ChangeKind::Removed,
                        before: running.map(format_mount),
                        after: None,
                    });
                }
            }

            // A guest can use its named volumes during startup and while paused.
            // Without an active config, only the saved config records its mounts.
            if !stopped_status(status)
                && policy == ModificationPolicy::NextStart
                && active.is_none()
                && drops_named_volume_reference(&config.spec.mounts, &mounts)
            {
                conflicts.push(ModificationConflict {
                    field: MOUNT_FIELD.to_string(),
                    message: "cannot stage removal of a named-volume reference without an active configuration; apply with a restart or stop the sandbox first".to_string(),
                });
            }

            for delta in deltas {
                changes.push(spec_change(
                    MOUNT_FIELD,
                    delta.kind,
                    delta.before,
                    delta.after,
                    status,
                    policy,
                    LIVE_MOUNT_UPDATE_UNAVAILABLE,
                ));
            }
        }
        Err(message) => conflicts.push(ModificationConflict {
            field: MOUNT_FIELD.to_string(),
            message,
        }),
    }
}

/// Requested removals (as given) of mounts a restart-backed modification of a running
/// sandbox still has to drop: absent from the saved configuration, for example after an
/// earlier next-start removal, but present in the running one.
fn staged_mount_removals(
    status: SandboxStatus,
    config: &SandboxConfig,
    active: Option<&SandboxConfig>,
    patch: &SandboxModificationPatch,
    policy: ModificationPolicy,
) -> Vec<String> {
    let Some(active) =
        active.filter(|_| policy != ModificationPolicy::NextStart && running_status(status))
    else {
        return Vec::new();
    };
    // Let normal patch validation report repeated or invalid paths before filtering.
    let Ok(targets) = mount_removal_targets(patch) else {
        return Vec::new();
    };
    // A path that is also set stays in the patch, so planning refuses the overlap.
    let set: Vec<String> = patch
        .mounts
        .iter()
        .filter_map(|mount| canonical_guest_mount_path(mount.guest()).ok())
        .collect();
    patch
        .mounts_remove
        .iter()
        .zip(targets)
        .filter(|(_, guest)| {
            !set.contains(guest)
                && mount_at(&config.spec.mounts, guest).is_none()
                && mount_at(&active.spec.mounts, guest).is_some()
        })
        .map(|(original, _)| original.clone())
        .collect()
}

/// Changes the running sandbox still lacks for requested mounts that already match the
/// saved configuration, such as a mount staged by an earlier next-start modification.
/// Requested mounts that differ from the saved configuration already have a delta.
fn staged_mount_deltas(
    config: &SandboxConfig,
    active: &SandboxConfig,
    mounts: &[VolumeMount],
    patch: &SandboxModificationPatch,
) -> Vec<MountDelta> {
    let saved = with_canonical_guests(&config.spec.mounts);
    let active = with_canonical_guests(&active.spec.mounts);
    let mut deltas = Vec::new();
    for requested in &patch.mounts {
        let Ok(guest) = canonical_guest_mount_path(requested.guest()) else {
            continue;
        };
        let Some(desired) = mount_at(mounts, &guest) else {
            continue;
        };
        let running = mount_at(&active, &guest);
        if mount_at(&saved, &guest).and_then(mount_json) != mount_json(desired)
            || running.and_then(mount_json) == mount_json(desired)
        {
            continue;
        }
        deltas.push(MountDelta {
            kind: if running.is_some() {
                ChangeKind::Updated
            } else {
                ChangeKind::Added
            },
            before: running.map(format_mount),
            after: Some(format_mount(desired)),
        });
    }
    deltas
}

/// Look up a canonical request path in mounts stored by any supported release.
fn mount_at<'a>(mounts: &'a [VolumeMount], guest: &str) -> Option<&'a VolumeMount> {
    mounts.iter().find(|mount| {
        mount.guest() == guest
            || canonical_guest_mount_path(mount.guest()).is_ok_and(|path| path == guest)
    })
}

fn named_volumes(mounts: &[VolumeMount]) -> impl Iterator<Item = &str> {
    mounts.iter().filter_map(|mount| match mount {
        VolumeMount::Named { name, .. } => Some(name.as_str()),
        _ => None,
    })
}

/// Whether `next` no longer mounts a named volume that `saved` mounts.
fn drops_named_volume_reference(saved: &[VolumeMount], next: &[VolumeMount]) -> bool {
    let kept: Vec<&str> = named_volumes(next).collect();
    named_volumes(saved).any(|name| !kept.contains(&name))
}

/// Make relative host paths in new mounts absolute against the caller's working
/// directory, once, before the patch is planned or persisted.
fn resolve_patch_mount_paths(patch: &mut SandboxModificationPatch) -> MicrosandboxResult<()> {
    if patch.mounts.is_empty() {
        return Ok(());
    }

    let mut config = SandboxConfig::default();
    config.spec.mounts = std::mem::take(&mut patch.mounts);
    let result = host_paths::resolve_host_paths(&mut config);
    patch.mounts = config.spec.mounts;
    result
}

/// Lock the prospective mounts and any volumes a rollback would need, without provisioning.
async fn lock_named_volumes(
    local: &LocalContext,
    prospective: &SandboxConfig,
    previous: Option<&SandboxConfig>,
) -> MicrosandboxResult<Vec<Arc<std::fs::File>>> {
    let mut lock_scope = prospective.clone();
    if let Some(previous) = previous {
        for mount in &previous.spec.mounts {
            if let VolumeMount::Named { name, .. } = mount
                && validate_volume_name(name).is_ok()
            {
                let mut mount = mount.clone();
                if let VolumeMount::Named { create, .. } = &mut mount {
                    *create = None;
                }
                lock_scope.spec.mounts.push(mount);
            }
        }
    }

    let locks = lock_named_volume_mounts(&lock_scope, |name| async move {
        lock_volume_name(local, &name).await
    })
    .await?;
    // A missing or invalid volume in the old config must not prevent removing it.
    local.resolve_named_volumes(prospective).await?;

    Ok(locks)
}

/// Check planned mounts and remove already-staged removals from the persisted patch.
async fn preflight_mount_changes(
    builder: &mut SandboxModificationBuilder,
    plan: &mut SandboxModificationPlan,
    status: SandboxStatus,
    saved: &SandboxConfig,
    active: Option<&SandboxConfig>,
) -> MicrosandboxResult<bool> {
    let restart_required = running_status(status) && plan_requires_restart(plan);
    let staged_removals =
        staged_mount_removals(status, saved, active, &builder.patch, builder.policy);
    builder
        .patch
        .mounts_remove
        .retain(|guest| !staged_removals.contains(guest));

    let running_mounts = active
        .filter(|_| restart_required)
        .map(|config| config.spec.mounts.as_slice());
    let conflicts = mount_source_conflicts(
        &builder.backend,
        &saved.spec.mounts,
        running_mounts,
        &builder.patch,
    )
    .await?;
    plan.conflicts.extend(conflicts);

    if !stopped_status(status)
        && builder.policy == ModificationPolicy::NextStart
        && (!builder.patch.mounts.is_empty() || !builder.patch.mounts_remove.is_empty())
        && let (Some(local), Some(active)) = (builder.backend.as_local(), active)
        && let Ok((mounts, _)) = resolve_mount_patch(&saved.spec.mounts, &builder.patch)
    {
        let conflicts = staged_named_volume_conflicts(local, saved, active, &mounts).await?;
        plan.conflicts.extend(conflicts);
    }

    Ok(restart_required)
}

/// Older removers consult only the saved configuration. Keep a saved reference to any
/// named volume the guest still mounts unless older tools can rely on the runtime disk lock.
/// Planning already refuses to drop any named volume while the active configuration is unknown.
async fn staged_named_volume_conflicts(
    local: &LocalContext,
    saved: &SandboxConfig,
    active: &SandboxConfig,
    prospective: &[VolumeMount],
) -> MicrosandboxResult<Vec<ModificationConflict>> {
    let kept: Vec<_> = named_volumes(prospective).collect();
    let mounted: Vec<_> = named_volumes(&active.spec.mounts).collect();
    let dropped: BTreeSet<_> = named_volumes(&saved.spec.mounts)
        .filter(|name| mounted.contains(name) && !kept.contains(name))
        .collect();

    let mut conflicts = Vec::new();
    for name in dropped {
        let db = local.db().await?;
        let volume = volume_entity::Entity::find()
            .filter(volume_entity::Column::Name.eq(name))
            .one(db.read())
            .await?;
        let disk = volume
            .is_some_and(|volume| VolumeKind::from_db_value(&volume.kind) == VolumeKind::Disk);
        if !(disk && cfg!(unix)) {
            let kind = if disk { "disk" } else { "directory" };
            conflicts.push(ModificationConflict {
                field: MOUNT_FIELD.to_string(),
                message: format!(
                    "{kind} volume {name:?} is still mounted; apply with a restart or stop the sandbox before removing its last saved mount"
                ),
            });
        }
    }

    Ok(conflicts)
}

/// Reject added mounts whose source is already missing, or whose bind root goes
/// through a symlink the runtime would refuse, so a restart-backed apply does not
/// stop the VM only to fail its start. Bind paths and disk images the host changes
/// later are an inherent race; named volumes are locked separately. Local backend only.
async fn mount_source_conflicts(
    backend: &Arc<dyn Context>,
    current: &[VolumeMount],
    running: Option<&[VolumeMount]>,
    patch: &SandboxModificationPatch,
) -> MicrosandboxResult<Vec<ModificationConflict>> {
    let mut conflicts = Vec::new();
    let Some(local) = backend.as_local() else {
        return Ok(conflicts);
    };

    let changed_binds = changed_bind_mounts(current, running, patch);
    let staged_binds = changed_binds.iter().filter(|mount| {
        !patch.mounts.iter().any(|requested| {
            canonical_guest_mount_path(requested.guest()).is_ok_and(|guest| guest == mount.guest())
        })
    });
    for mount in patch.mounts.iter().chain(staged_binds) {
        let guest = mount.guest();
        let problem = match mount {
            VolumeMount::Bind { host, .. } => {
                let metadata = tokio::fs::metadata(host).await;
                metadata
                    .err()
                    .map(|error| format!("{guest}: host path {}: {error}", host.display()))
            }
            VolumeMount::DiskImage { host, .. } => match tokio::fs::metadata(host).await {
                Ok(metadata) if metadata.is_file() => None,
                Ok(_) => Some(format!(
                    "{guest}: disk image {} is not a file",
                    host.display()
                )),
                Err(error) => Some(format!("{guest}: disk image {}: {error}", host.display())),
            },
            VolumeMount::Named { name, .. } => {
                let db = local.db().await?;
                let volume = volume_entity::Entity::find()
                    .filter(volume_entity::Column::Name.eq(name.as_str()))
                    .one(db.read())
                    .await?;
                volume
                    .is_none()
                    .then(|| format!("{guest}: volume {name} does not exist; create it first"))
            }
            VolumeMount::Tmpfs { .. } | VolumeMount::Owned { .. } => None,
        };

        if let Some(message) = problem {
            conflicts.push(ModificationConflict {
                field: MOUNT_FIELD.to_string(),
                message,
            });
        }
    }

    if changed_binds.is_empty()
        || !host_paths::runtime_refuses_symlinked_bind_roots(local.config()).await?
    {
        return Ok(conflicts);
    }

    for mount in changed_binds {
        let guest = mount.guest().to_string();
        let mut config = SandboxConfig::default();
        config.spec.mounts = vec![mount];

        match host_paths::check_bind_roots_do_not_follow_symlinks(&config) {
            Ok(()) => {}
            Err(MicrosandboxError::InvalidConfig(message)) => {
                conflicts.push(ModificationConflict {
                    field: MOUNT_FIELD.to_string(),
                    message: format!("{guest}: {message}"),
                });
            }
            Err(error) => return Err(error),
        }
    }

    Ok(conflicts)
}

/// Compare with running mounts for a restart so the preflight covers any staged binds
/// that will become active. Otherwise check only changes to the saved mounts.
fn changed_bind_mounts(
    current: &[VolumeMount],
    running: Option<&[VolumeMount]>,
    patch: &SandboxModificationPatch,
) -> Vec<VolumeMount> {
    let Ok((mounts, _)) = resolve_mount_patch(current, patch) else {
        return Vec::new();
    };
    // Resolved mounts carry canonical guest paths, so compare them with the same form.
    let current_forms: Vec<_> = with_canonical_guests(running.unwrap_or(current))
        .iter()
        .map(mount_json)
        .collect();

    let mut changed = Vec::new();
    for mount in mounts {
        let is_bind = matches!(mount, VolumeMount::Bind { .. });
        if is_bind && !current_forms.contains(&mount_json(&mount)) {
            changed.push(mount);
        }
    }
    changed
}

/// Apply mount additions and removals to the desired configuration and record the
/// resulting mounts as a caller override, so a rebuild keeps them.
fn apply_mount_patch_to_config(
    config: &mut SandboxConfig,
    patch: &SandboxModificationPatch,
) -> MicrosandboxResult<()> {
    if patch.mounts.is_empty() && patch.mounts_remove.is_empty() {
        return Ok(());
    }

    let (mounts, deltas) = resolve_mount_patch(&config.spec.mounts, patch)
        .map_err(MicrosandboxError::InvalidConfig)?;
    if deltas.is_empty() {
        return Ok(());
    }

    config.spec.mounts = mounts;
    config
        .caller_config_overrides
        .get_or_insert_with(Default::default)
        .spec
        .mounts = Some(config.spec.mounts.clone());
    Ok(())
}

/// The env entries `patch` sets, one per key: a key set twice takes its last value.
fn patched_env(patch: &SandboxModificationPatch) -> impl Iterator<Item = &EnvVar> {
    patch
        .env
        .iter()
        .enumerate()
        .filter(|(index, var)| {
            !patch.env[index + 1..]
                .iter()
                .any(|later| later.key == var.key)
        })
        .map(|(_, var)| var)
}

fn push_spec_conflicts(
    patch: &SandboxModificationPatch,
    conflicts: &mut Vec<ModificationConflict>,
) {
    for var in &patch.env {
        // Apply create's env rules to the entries being set; removals stay allowed.
        if let Err(crate::MicrosandboxError::InvalidConfig(message)) =
            crate::sandbox::validate_env(std::slice::from_ref(var))
        {
            conflicts.push(ModificationConflict {
                field: ENV_FIELD.to_string(),
                message,
            });
        }
        if patch.env_remove.contains(&var.key) {
            conflicts.push(ModificationConflict {
                field: ENV_FIELD.to_string(),
                message: format!(
                    "env {} is both set and removed in the same modification",
                    var.key
                ),
            });
        }
    }
    for key in &patch.env_remove {
        if key.is_empty() {
            conflicts.push(ModificationConflict {
                field: ENV_FIELD.to_string(),
                message: "environment variable key must not be empty".to_string(),
            });
        }
    }
    for (key, _) in &patch.labels {
        // Same key rules as create. Removal is not checked, so a sandbox that
        // already holds such a key can be repaired.
        if let Err(crate::MicrosandboxError::InvalidConfig(message)) =
            crate::sandbox::validate_labels(&BTreeMap::from([(key.clone(), String::new())]))
        {
            conflicts.push(ModificationConflict {
                field: LABEL_FIELD.to_string(),
                message,
            });
        }
        if patch.labels_remove.contains(key) {
            conflicts.push(ModificationConflict {
                field: LABEL_FIELD.to_string(),
                message: format!("label {key} is both set and removed in the same modification"),
            });
        }
    }
    // Same rules as create; the next boot can refuse these values.
    if let Err(crate::MicrosandboxError::InvalidConfig(message)) =
        crate::sandbox::validate_workdir(patch.workdir.as_deref())
    {
        conflicts.push(ModificationConflict {
            field: WORKDIR_FIELD.to_string(),
            message,
        });
    }
}

fn push_resource_conflicts(
    config: &SandboxConfig,
    patch: &SandboxModificationPatch,
    conflicts: &mut Vec<ModificationConflict>,
) {
    if matches!(patch.cpus, Some(0)) {
        conflicts.push(ModificationConflict {
            field: "cpus".to_string(),
            message: "cpus must be greater than 0".to_string(),
        });
    }
    if matches!(patch.memory_mib, Some(0)) {
        conflicts.push(ModificationConflict {
            field: "memory".to_string(),
            message: "memory must be greater than 0".to_string(),
        });
    }
    if matches!(patch.max_cpus, Some(0)) {
        conflicts.push(ModificationConflict {
            field: "max_cpus".to_string(),
            message: "max_cpus must be greater than 0".to_string(),
        });
    }
    if matches!(patch.max_memory_mib, Some(0)) {
        conflicts.push(ModificationConflict {
            field: "max_memory".to_string(),
            message: "max_memory must be greater than 0".to_string(),
        });
    }

    let desired_cpus = patch.cpus.unwrap_or(config.spec.resources.cpus);
    if let Some(max_cpus) = patch.max_cpus
        && max_cpus < desired_cpus
    {
        conflicts.push(ModificationConflict {
            field: "max_cpus".to_string(),
            message: format!("max_cpus {max_cpus} is lower than requested cpus {desired_cpus}"),
        });
    }

    let desired_memory_mib = patch.memory_mib.unwrap_or(config.spec.resources.memory_mib);
    if let Some(max_memory_mib) = patch.max_memory_mib
        && max_memory_mib < desired_memory_mib
    {
        conflicts.push(ModificationConflict {
            field: "max_memory".to_string(),
            message: format!(
                "max_memory {} is lower than requested memory {}",
                format_mib(max_memory_mib),
                format_mib(desired_memory_mib)
            ),
        });
    }
}

fn desired_resources(config: &SandboxConfig, patch: &SandboxModificationPatch) -> DesiredResources {
    let resources = &config.spec.resources;
    let cpus = patch.cpus.unwrap_or(resources.cpus);
    let memory_mib = patch.memory_mib.unwrap_or(resources.memory_mib);
    let max_cpus = patch.max_cpus.unwrap_or(resources.max_cpus).max(cpus);
    let max_memory_mib = patch
        .max_memory_mib
        .unwrap_or(resources.max_memory_mib)
        .max(memory_mib);

    DesiredResources {
        max_cpus,
        max_memory_mib,
    }
}

fn resource_disposition(
    status: SandboxStatus,
    policy: ModificationPolicy,
    live_resize_supported: bool,
) -> ModificationDisposition {
    if policy == ModificationPolicy::NextStart || stopped_status(status) {
        return ModificationDisposition::NextStart;
    }
    if transitional_status(status) {
        return ModificationDisposition::Unsupported;
    }
    if running_status(status) && live_resize_supported {
        return ModificationDisposition::Live;
    }
    ModificationDisposition::RequiresRestart
}

fn resource_reason(
    status: SandboxStatus,
    policy: ModificationPolicy,
    live_resize_supported: bool,
) -> Option<String> {
    match resource_disposition(status, policy, live_resize_supported) {
        ModificationDisposition::RequiresRestart if running_status(status) => {
            Some(LIVE_RESIZE_UNAVAILABLE.to_string())
        }
        ModificationDisposition::Unsupported => Some(format!(
            "cannot modify while sandbox is {}",
            status_name(status)
        )),
        _ => None,
    }
}

fn boot_capacity_disposition(
    status: SandboxStatus,
    policy: ModificationPolicy,
) -> ModificationDisposition {
    if policy == ModificationPolicy::NextStart || stopped_status(status) {
        return ModificationDisposition::NextStart;
    }
    if transitional_status(status) {
        return ModificationDisposition::Unsupported;
    }
    ModificationDisposition::RequiresRestart
}

fn boot_capacity_reason(
    status: SandboxStatus,
    policy: ModificationPolicy,
    field: &str,
) -> Option<String> {
    match boot_capacity_disposition(status, policy) {
        ModificationDisposition::RequiresRestart => Some(format!(
            "{field} defines boot-time capacity and cannot be raised live"
        )),
        ModificationDisposition::Unsupported => Some(format!(
            "cannot modify while sandbox is {}",
            status_name(status)
        )),
        _ => None,
    }
}

fn spec_change(
    field: &str,
    change: ChangeKind,
    before: Option<String>,
    after: Option<String>,
    status: SandboxStatus,
    policy: ModificationPolicy,
    running_reason: &str,
) -> PlannedChange {
    secret_plan::config_change(
        field,
        change,
        before,
        after,
        plan_status(status),
        policy,
        running_reason,
    )
}

/// A label change: live on a running sandbox with an active configuration
/// unless the policy is `next_start`, otherwise classified like `spec_change`.
fn label_change(
    change: ChangeKind,
    before: Option<String>,
    after: Option<String>,
    status: SandboxStatus,
    policy: ModificationPolicy,
    active: Option<&SandboxConfig>,
) -> PlannedChange {
    if running_status(status) && policy != ModificationPolicy::NextStart && active.is_some() {
        return PlannedChange::Config(ConfigPlannedChange {
            field: LABEL_FIELD.to_string(),
            change,
            before,
            after,
            disposition: ModificationDisposition::Live,
            reason: None,
        });
    }
    spec_change(
        LABEL_FIELD,
        change,
        before,
        after,
        status,
        policy,
        LIVE_LABEL_UPDATE_NEEDS_ACTIVE_CONFIG,
    )
}

/// Plan one env or workdir change. `blocker` is why a running sandbox cannot
/// take it live, if anything.
#[allow(clippy::too_many_arguments)]
fn push_exec_default_change(
    field: &str,
    change: ChangeKind,
    before: Option<String>,
    after: Option<String>,
    status: SandboxStatus,
    policy: ModificationPolicy,
    blocker: Option<&str>,
    changes: &mut Vec<PlannedChange>,
    warnings: &mut Vec<ModificationWarning>,
) {
    let planned =
        if running_status(status) && policy != ModificationPolicy::NextStart && blocker.is_none() {
            PlannedChange::Config(ConfigPlannedChange {
                field: field.to_string(),
                change,
                before,
                after,
                disposition: ModificationDisposition::Live,
                reason: None,
            })
        } else {
            spec_change(
                field,
                change,
                before,
                after,
                status,
                policy,
                blocker.unwrap_or_default(),
            )
        };
    let disposition = match &planned {
        PlannedChange::Config(config) => config.disposition,
        PlannedChange::Secret(secret) => secret.disposition,
    };
    changes.push(planned);
    push_future_exec_warning(field, status, policy, disposition, warnings);
}

/// Why an env or workdir change on a running sandbox cannot apply live under
/// `policy`, or `None` when it can.
fn exec_default_blocker(
    policy: ModificationPolicy,
    active: Option<&SandboxConfig>,
    guest_cannot_remove: bool,
) -> Option<&'static str> {
    match policy {
        ModificationPolicy::Restart => Some(EXEC_DEFAULTS_APPLY_BY_RESTART),
        // Planned for the next start before any live path is considered.
        ModificationPolicy::NextStart => None,
        ModificationPolicy::NoRestart if active.is_none() => {
            Some(LIVE_EXEC_DEFAULT_UPDATE_NEEDS_ACTIVE_CONFIG)
        }
        ModificationPolicy::NoRestart if guest_cannot_remove => {
            Some(LIVE_ENV_REMOVAL_NEEDS_NEWER_AGENT)
        }
        ModificationPolicy::NoRestart => None,
    }
}

fn change_kind_for(existing: bool) -> ChangeKind {
    if existing {
        ChangeKind::Updated
    } else {
        ChangeKind::Added
    }
}

fn format_env_var(var: &EnvVar) -> String {
    format!("{}={}", var.key, var.value)
}

/// Value-free settings of every secret a config holds.
#[cfg(feature = "net")]
fn secret_settings(config: &SandboxConfig) -> Vec<SecretSettings> {
    config
        .local_network_config()
        .map(|network| {
            network
                .secrets
                .secrets
                .iter()
                .map(SecretSettings::from)
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(not(feature = "net"))]
fn secret_settings(_config: &SandboxConfig) -> Vec<SecretSettings> {
    Vec::new()
}

/// Whether the post-patch secret set requires enabling TLS interception.
///
/// Existing entries retain their `require_tls_identity` setting unless the
/// patch overrides it; new entries use the TLS-identity default unless they
/// explicitly opt out. Removals are evaluated last, just like persistence,
/// without copying or resolving any secret material.
/// Without `net`, secret changes are already unsupported and this returns
/// `false` rather than adding a second planned change.
fn secret_patch_requires_tls_enable(
    config: &SandboxConfig,
    patch: &SandboxModificationPatch,
) -> bool {
    #[cfg(not(feature = "net"))]
    {
        let _ = (config, patch);
        false
    }

    #[cfg(feature = "net")]
    {
        if patch.secrets.is_empty() && patch.secrets_remove.is_empty() {
            return false;
        }
        let Ok(network) = config.local_network_config() else {
            return false;
        };
        if network.tls.enabled {
            return false;
        }

        let mut tls_identity_by_name: HashMap<&str, bool> = network
            .secrets
            .secrets
            .iter()
            .map(|entry| (entry.env_var.as_str(), entry.require_tls_identity))
            .collect();
        for spec in &patch.secrets {
            let required = spec
                .require_tls_identity
                .or_else(|| tls_identity_by_name.get(spec.name.as_str()).copied())
                .unwrap_or(true);
            tls_identity_by_name.insert(spec.name.as_str(), required);
        }
        for name in &patch.secrets_remove {
            tls_identity_by_name.remove(name.as_str());
        }

        tls_identity_by_name.values().any(|required| *required)
    }
}

fn push_live_resize_warning(
    field: &str,
    status: SandboxStatus,
    policy: ModificationPolicy,
    live_resize_supported: bool,
    warnings: &mut Vec<ModificationWarning>,
) {
    if running_status(status) && policy != ModificationPolicy::NextStart && !live_resize_supported {
        warnings.push(ModificationWarning {
            field: field.to_string(),
            message: LIVE_RESIZE_UNAVAILABLE.to_string(),
        });
    }
}

/// Warn which processes a running-sandbox exec-default change (env, workdir)
/// does not reach, by its disposition.
fn push_future_exec_warning(
    field: &str,
    status: SandboxStatus,
    policy: ModificationPolicy,
    disposition: ModificationDisposition,
    warnings: &mut Vec<ModificationWarning>,
) {
    if !running_status(status) {
        return;
    }
    let message = match disposition {
        ModificationDisposition::Live => LIVE_EXEC_DEFAULTS_NEW_COMMANDS_ONLY,
        ModificationDisposition::NextStart => NEXT_START_EXEC_DEFAULTS,
        ModificationDisposition::RequiresRestart if policy == ModificationPolicy::Restart => {
            FUTURE_EXECS_ONLY
        }
        ModificationDisposition::RequiresRestart | ModificationDisposition::Unsupported => return,
    };
    if warnings
        .iter()
        .any(|warning| warning.field == field && warning.message == message)
    {
        return;
    }
    warnings.push(ModificationWarning {
        field: field.to_string(),
        message: message.to_string(),
    });
}

fn stopped_status(status: SandboxStatus) -> bool {
    matches!(
        status,
        SandboxStatus::Created | SandboxStatus::Stopped | SandboxStatus::Crashed
    )
}

fn running_status(status: SandboxStatus) -> bool {
    matches!(status, SandboxStatus::Running | SandboxStatus::Draining)
}

fn transitional_status(status: SandboxStatus) -> bool {
    matches!(status, SandboxStatus::Starting | SandboxStatus::Paused)
}

/// The shared planner's class of a Local status.
fn plan_status(status: SandboxStatus) -> SecretPlanStatus {
    if stopped_status(status) {
        SecretPlanStatus::Stopped
    } else if running_status(status) {
        SecretPlanStatus::Running
    } else {
        SecretPlanStatus::Transitional {
            name: status_name(status),
        }
    }
}

fn status_name(status: SandboxStatus) -> &'static str {
    match status {
        SandboxStatus::Created => "created",
        SandboxStatus::Starting => "starting",
        SandboxStatus::Running => "running",
        SandboxStatus::Draining => "draining",
        SandboxStatus::Paused => "paused",
        SandboxStatus::Stopped => "stopped",
        SandboxStatus::Crashed => "crashed",
    }
}

fn format_mib(mib: u32) -> String {
    if mib >= 1024 && mib.is_multiple_of(1024) {
        format!("{} GiB", mib / 1024)
    } else {
        format!("{mib} MiB")
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::cell::RefCell;
    #[cfg(unix)]
    use std::fs::{File, Permissions};
    #[cfg(unix)]
    use std::future;
    #[cfg(unix)]
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::Path;
    #[cfg(unix)]
    use std::path::PathBuf;
    #[cfg(unix)]
    use std::time::Duration;
    use std::time::Instant;

    use microsandbox_control_client::{Message, RawFrame};
    use microsandbox_protocol::{
        control::{ControlError, ErrorEffect},
        wire::Envelope,
    };
    use microsandbox_runtime::boot_error::{BootError, BootErrorStage};
    #[cfg(unix)]
    use microsandbox_runtime::control::control_socket_path_for;
    use microsandbox_types::DiskImageFormat;
    use sea_orm::{ActiveModelTrait, ConnectionTrait, DatabaseBackend, Statement};
    use tempfile::tempdir;
    #[cfg(unix)]
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    use microsandbox_types::secret_plan::{
        LIVE_SECRET_RECONFIGURE_UNAVAILABLE, SECRET_FIELD, SecretAspect,
    };
    use microsandbox_types::{SecretSubstitution, SecretViolationAction};

    use super::super::SecretPatchBuilder;
    use super::*;
    #[cfg(unix)]
    use crate::config::{GlobalConfig, PathsConfig};
    use crate::context::LocalContext;
    use crate::db::entity::run;
    use crate::sandbox::types::NamedVolumeBuilder;
    use crate::sandbox::{MountBuilder, SandboxBuilder, SandboxConfigPatch};
    use crate::size::SizeExt;
    use crate::test_support;

    async fn stopped_growth_fixture() -> (tempfile::TempDir, Arc<LocalContext>, SandboxConfig, i32)
    {
        let home = tempdir().unwrap();
        let local = Arc::new(
            crate::test_support::local_backend_builder(home.path())
                .build()
                .unwrap(),
        );
        let mut config = SandboxConfig::default();
        config.spec.name = "growth".into();
        config.spec.image = RootfsSource::oci("alpine:3.21");
        let model = sandbox_entity::ActiveModel {
            name: Set(config.spec.name.clone()),
            config: Set(serde_json::to_string(&config).unwrap()),
            status: Set(SandboxStatus::Stopped),
            ephemeral: Set(false),
            ..Default::default()
        }
        .insert(local.db().await.unwrap().write())
        .await
        .unwrap();
        let sandbox = local.sandboxes_dir().join("growth");
        std::fs::create_dir_all(sandbox.join("runtime")).unwrap();
        std::fs::File::create(sandbox.join("upper.ext4"))
            .unwrap()
            .set_len(1024 * 1024)
            .unwrap();
        // A real modify request receives the decoded catalog config, including historical
        // omission evidence. Use that same baseline when checking for a concurrent edit.
        let config =
            SandboxConfig::from_stored(&model.config, model.caller_config_overrides.as_deref())
                .unwrap();
        (home, local, config, model.id)
    }

    #[tokio::test]
    async fn stopped_growth_rechecks_state_after_waiting_for_lifecycle_ownership() {
        for change in ["status", "identity", "config"] {
            let (_home, local, config, id) = stopped_growth_fixture().await;
            let run_dir = local.config().run_dir();
            let owner = microsandbox_runtime::ipc::try_acquire_lifecycle_guard(&run_dir, "growth")
                .unwrap()
                .unwrap();
            let backend: Arc<dyn Context> = local.clone();
            let expected_id = if change == "identity" { id + 1 } else { id };
            let mut growth = Box::pin(grow_root_disk_now(
                &backend,
                "growth",
                expected_id,
                &config,
                2,
                None,
            ));
            assert!(futures::poll!(growth.as_mut()).is_pending());
            // Simulate another start or configuration update completing after planning.
            if change == "status" {
                local
                    .db()
                    .await
                    .unwrap()
                    .write()
                    .execute_unprepared("UPDATE sandbox SET status='Running' WHERE name='growth'")
                    .await
                    .unwrap();
            } else if change == "config" {
                let mut changed = config.clone();
                changed.spec.resources.memory_mib += 1;
                local
                    .db()
                    .await
                    .unwrap()
                    .write()
                    .execute_raw(Statement::from_sql_and_values(
                        DatabaseBackend::Sqlite,
                        "UPDATE sandbox SET config=? WHERE name='growth'",
                        [serde_json::to_string(&changed).unwrap().into()],
                    ))
                    .await
                    .unwrap();
            }
            drop(owner);
            let error = growth.await.unwrap_err();
            assert!(
                error.to_string().contains("retry growth"),
                "{change}: {error}"
            );
            let sandbox = local.sandboxes_dir().join("growth");
            assert!(!sandbox.join("state-layout.json").exists());
            assert!(!sandbox.join("root-disk.json").exists());
            assert_eq!(
                std::fs::metadata(sandbox.join("upper.ext4")).unwrap().len(),
                1024 * 1024
            );
        }
    }

    #[test]
    fn cancelled_stopped_growth_keeps_lifecycle_and_storage_until_worker_finishes() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let (_home, local, config, id) = stopped_growth_fixture().await;
            let runtime_dir = local.sandboxes_dir().join("growth/runtime");
            microsandbox_runtime::checkpoint::layout::initialize_new(&runtime_dir).unwrap();
            // Let asynchronous lock-directory setup finish before blocking the worker pool.
            // Lifecycle ownership keeps growth parked until the capture queue is controlled.
            let run_dir = local.config().run_dir();
            let lifecycle =
                microsandbox_runtime::ipc::try_acquire_lifecycle_guard(&run_dir, "growth")
                    .unwrap()
                    .unwrap();
            let backend: Arc<dyn Context> = local.clone();
            let (queued, submitted) = tokio::sync::oneshot::channel();
            let pending = tokio::spawn(async move {
                let worker = queue_stopped_root_growth(&backend, "growth", id, &config, 1, None)
                    .await
                    .unwrap();
                queued.send(worker.abort_handle()).unwrap();
                worker.await.unwrap()
            });
            let lineage_path =
                microsandbox_runtime::ipc::snapshot_lineage_lock_path(&run_dir, "growth");
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                while !lineage_path.is_file() {
                    assert!(
                        !pending.is_finished(),
                        "growth ended before opening the lineage lock"
                    );
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            let (started, ready) = tokio::sync::oneshot::channel();
            let (release, blocked) = std::sync::mpsc::channel();
            let blocker = tokio::task::spawn_blocking(move || {
                let _ = started.send(());
                let _ = blocked.recv();
            });
            ready.await.unwrap();
            drop(lifecycle);

            // Lock contention alone cannot show that the blocking worker owns the guards.
            let worker = tokio::time::timeout(std::time::Duration::from_secs(5), submitted)
                .await
                .expect("growth did not queue its blocking worker")
                .expect("growth ended before queuing its blocking worker");
            pending.abort();
            assert!(pending.await.unwrap_err().is_cancelled());
            assert!(CreationStorage::acquire(&local, "growth").is_err());
            assert!(
                microsandbox_runtime::ipc::try_acquire_lifecycle_guard(
                    &local.config().run_dir(),
                    "growth"
                )
                .unwrap()
                .is_none()
            );
            release.send(()).unwrap();
            blocker.await.unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                while !worker.is_finished() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the detached growth worker did not finish");
            assert!(
                microsandbox_runtime::ipc::try_acquire_lifecycle_guard(&run_dir, "growth")
                    .unwrap()
                    .is_some()
            );
            CreationStorage::acquire(&local, "growth").unwrap();
        });
    }

    #[test]
    fn guest_flush_capability_never_silently_weakens_capture() {
        use microsandbox_types::GuestFlush::{Auto, Required, Skip};
        let old = microsandbox_protocol::control::RuntimeCapabilities::default();
        let new = microsandbox_protocol::control::RuntimeCapabilities {
            guest_flush_policy: true,
            ..old
        };
        for capabilities in [None, Some(old)] {
            assert_eq!(
                ControlSession::capture_flush_policy(capabilities, Auto, false).unwrap(),
                None
            );
            for policy in [Auto, Required, Skip] {
                assert!(ControlSession::capture_flush_policy(capabilities, policy, true).is_err());
                if policy != Auto {
                    assert!(
                        ControlSession::capture_flush_policy(capabilities, policy, false).is_err()
                    );
                }
            }
        }
        for disk in [true, false] {
            for policy in [Auto, Required, Skip] {
                assert_eq!(
                    ControlSession::capture_flush_policy(Some(new), policy, disk).unwrap(),
                    Some(policy)
                );
            }
        }
    }

    #[tokio::test]
    async fn restored_fixed_cpu_counts_do_not_require_a_hotplug_controller() {
        let home = tempfile::tempdir().unwrap();
        let local = crate::test_support::local_backend_builder(home.path())
            .build()
            .unwrap();
        // No runtime/control endpoint exists: fixed geometry needs no query.
        for cpus in [1, 2, 4] {
            let mut config = config(cpus, 256);
            config.spec.resources.max_cpus = cpus;
            config.spec.resources.max_memory_mib = 256;
            local
                .restore_requested_resources(&mut config)
                .await
                .unwrap();
            assert_eq!(config.spec.resources.cpus, cpus);
            assert_eq!(config.spec.resources.memory_mib, 256);
        }
    }

    /// A checkpoint restore reads the restored CPU target before the creator publishes the
    /// sandbox as `Running`; ordinary control sessions still refuse a sandbox that is `Starting`.
    #[cfg(unix)]
    #[tokio::test]
    async fn restored_cpu_target_is_read_while_the_sandbox_is_still_starting() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let home = tempfile::tempdir_in("/tmp").unwrap();
        let local = crate::test_support::local_backend_builder(home.path())
            .build()
            .unwrap();
        seed_control_run_with_status(&local, "api", SandboxStatus::Starting).await;
        let agent = local.agent_socket_paths("api").remove(0);
        let path = microsandbox_runtime::control::control_socket_path_for(&agent);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let listener = tokio::net::UnixListener::bind(path).unwrap();
        // An ordinary session does not own a sandbox that has not been published yet.
        assert!(matches!(
            local.control_session("api").await,
            Err(crate::MicrosandboxError::ControlClient(error))
                if matches!(&*error, microsandbox_control_client::ControlClientError::RuntimeChanged)
        ));
        let server = tokio::spawn(async move {
            for (op, reply) in [
                (
                    "capabilities",
                    "{\"ok\":true,\"capabilities\":{\"cpu_resize\":true,\"memory_resize\":true,\"secrets_update\":false}}",
                ),
                (
                    "cpu_state",
                    "{\"ok\":true,\"cpu\":{\"possible\":4,\"requested_online\":2,\"actual_online\":2,\"enforced\":2}}",
                ),
            ] {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(stream);
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                assert_eq!(
                    serde_json::from_str::<serde_json::Value>(&line).unwrap()["op"],
                    op
                );
                stream
                    .get_mut()
                    .write_all(format!("{reply}\n").as_bytes())
                    .await
                    .unwrap();
            }
        });
        let mut config = config(1, 256);
        config.spec.resources.max_cpus = 4;
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            local.restore_requested_resources(&mut config),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(config.spec.resources.cpus, 2);
        server.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn restored_hotplug_cpu_state_still_rejects_invalid_targets() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let home = tempfile::tempdir_in("/tmp").unwrap();
        let local = crate::test_support::local_backend_builder(home.path())
            .build()
            .unwrap();
        seed_control_run(&local, "api").await;
        let agent = local.agent_socket_paths("api").remove(0);
        let path = microsandbox_runtime::control::control_socket_path_for(&agent);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let listener = tokio::net::UnixListener::bind(path).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&line).unwrap()["op"],
                "capabilities"
            );
            stream
                .get_mut()
                .write_all(b"{\"ok\":true,\"capabilities\":{\"cpu_resize\":true,\"memory_resize\":true,\"secrets_update\":false}}\n")
                .await
                .unwrap();
            for (possible, requested) in [(3, 2), (4, 0), (4, 5)] {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(stream);
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                assert_eq!(
                    serde_json::from_str::<serde_json::Value>(&line).unwrap()["op"],
                    "cpu_state"
                );
                let response = serde_json::json!({"ok":true,"cpu":{
                    "possible":possible,"requested_online":requested,"actual_online":1,"enforced":1
                }});
                stream
                    .get_mut()
                    .write_all(format!("{response}\n").as_bytes())
                    .await
                    .unwrap();
            }
        });
        for _ in 0..3 {
            let mut config = config(1, 256);
            config.spec.resources.max_cpus = 4;
            let error = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                local.restore_requested_resources(&mut config),
            )
            .await
            .unwrap()
            .unwrap_err();
            assert!(error.to_string().contains("outside captured capacity"));
            assert_eq!(config.spec.resources.cpus, 1);
        }
        server.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn restored_targets_use_complete_frames_and_requested_not_actual_sizes() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let home = tempfile::tempdir_in("/tmp").unwrap();
        let local = crate::test_support::local_backend_builder(home.path())
            .build()
            .unwrap();
        seed_control_run(&local, "api").await;
        let agent = local.agent_socket_paths("api").remove(0);
        let path = microsandbox_runtime::control::control_socket_path_for(&agent);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let listener = tokio::net::UnixListener::bind(path).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&line).unwrap()["op"],
                "capabilities"
            );
            stream
                .get_mut()
                .write_all(b"{\"ok\":true,\"capabilities\":{\"cpu_resize\":true,\"memory_resize\":true,\"secrets_update\":false}}\n")
                .await
                .unwrap();
            for (op, response) in [
                (
                    "cpu_state",
                    serde_json::json!({"ok":true,"cpu":{"possible":4,"requested_online":2,"actual_online":3,"enforced":2}}),
                ),
                (
                    "memory_state",
                    serde_json::json!({"ok":true,"memory":{"boot_mib":256,"max_mib":1024,"target_mib":768,"current_mib":512}}),
                ),
            ] {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(stream);
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                assert!(line.ends_with('\n'));
                assert_eq!(
                    serde_json::from_str::<serde_json::Value>(&line).unwrap()["op"],
                    op
                );
                stream
                    .get_mut()
                    .write_all(format!("{response}\n").as_bytes())
                    .await
                    .unwrap();
            }
        });
        let mut config = config(1, 256);
        config.spec.resources.max_cpus = 4;
        config.spec.resources.max_memory_mib = 1024;
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            local.restore_requested_resources(&mut config),
        )
        .await
        .unwrap()
        .unwrap();
        server.await.unwrap();
        assert_eq!(config.spec.resources.cpus, 2);
        assert_eq!(config.spec.resources.memory_mib, 768);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn compaction_uses_selected_backend_for_discovery_and_mutation() {
        use microsandbox_types::DiskCompactionTarget;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let first_home = tempfile::tempdir_in("/tmp").unwrap();
        let second_home = tempfile::tempdir_in("/tmp").unwrap();
        let first = crate::test_support::local_backend_builder(first_home.path())
            .build()
            .unwrap();
        let second = crate::test_support::local_backend_builder(second_home.path())
            .build()
            .unwrap();
        seed_control_run(&first, "worker").await;
        seed_control_run(&second, "worker").await;
        let mut servers = Vec::new();
        for (local, marker, target) in [
            (&first, 1, DiskCompactionTarget::All),
            (
                &second,
                2,
                DiskCompactionTarget::Disk {
                    guest_path: "/data".into(),
                },
            ),
        ] {
            let agent = local.agent_socket_paths("worker").remove(0);
            let path = microsandbox_runtime::control::control_socket_path_for(&agent);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let listener = tokio::net::UnixListener::bind(path).unwrap();
            servers.push(tokio::spawn(async move {
                for request_index in 0..2 {
                    let (stream, _) = listener.accept().await.unwrap();
                    let mut stream = BufReader::new(stream);
                    let mut line = String::new();
                    stream.read_line(&mut line).await.unwrap();
                    let request: serde_json::Value = serde_json::from_str(&line).unwrap();
                    let response = if request_index == 0 {
                        assert_eq!(request["op"], "capabilities");
                        serde_json::json!({"ok": true, "capabilities": {
                            "disk_compact_owned": true, "cpu_resize": false,
                            "memory_resize": false, "secrets_update": false
                        }})
                    } else {
                        assert_eq!(request["op"], "disk_compact");
                        assert_eq!(request["target"], serde_json::to_value(target.clone()).unwrap());
                        assert_eq!(request["layers"], 999);
                        assert_eq!(request["dry_run"], true);
                        serde_json::json!({"ok": true, "compaction": microsandbox_types::DiskCompactionResult {
                            dry_run: true, total_us: marker, ..Default::default()
                        }})
                    };
                    stream.get_mut().write_all(format!("{response}\n").as_bytes()).await.unwrap();
                }
            }));
        }
        for (local, marker, target) in [
            (&first, 1, DiskCompactionTarget::All),
            (
                &second,
                2,
                DiskCompactionTarget::Disk {
                    guest_path: "/data".into(),
                },
            ),
        ] {
            let result = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                local
                    .require_control_session("worker")
                    .await?
                    .compact_disks(target, Some(999), true)
                    .await
            })
            .await
            .unwrap()
            .unwrap();
            assert_eq!(result.total_us, marker);
        }
        for server in servers {
            server.await.unwrap();
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn full_checkpoint_uses_selected_backend_and_retains_post_publish_failure() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let first_home = tempfile::tempdir_in("/tmp").unwrap();
        let second_home = tempfile::tempdir_in("/tmp").unwrap();
        let first = crate::test_support::local_backend_builder(first_home.path())
            .build()
            .unwrap();
        let second = crate::test_support::local_backend_builder(second_home.path())
            .build()
            .unwrap();
        seed_control_run(&first, "worker").await;
        seed_control_run(&second, "worker").await;
        let mut servers = Vec::new();
        for (local, label, resume_ok) in [(&first, "first", true), (&second, "second", false)] {
            let agent = local.agent_socket_paths("worker").remove(0);
            let path = microsandbox_runtime::control::control_socket_path_for(&agent);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let listener = tokio::net::UnixListener::bind(path).unwrap();
            servers.push(tokio::spawn(async move {
                for request_index in 0..2 {
                    let (stream, _) = listener.accept().await.unwrap();
                    let mut stream = BufReader::new(stream);
                    let mut line = String::new();
                    stream.read_line(&mut line).await.unwrap();
                    let request: serde_json::Value = serde_json::from_str(&line).unwrap();
                    let response = if request_index == 0 {
                        assert_eq!(request["op"], "capabilities");
                        serde_json::json!({"ok":true,"capabilities":{"optional_disk_integrity":true,"checkpoint_create":true,"cpu_resize":false,"memory_resize":false,"secrets_update":false}})
                    } else {
                        assert_eq!(request["op"], "checkpoint_create");
                        assert_eq!(request["record_integrity"], label == "second");
                        if label == "first" {
                            // A valid capture can outlast the short control-operation deadline.
                            // Start virtual time only after real socket and database setup.
                            tokio::time::pause();
                            tokio::time::sleep(std::time::Duration::from_secs(31)).await;
                            tokio::time::resume();
                        }
                        serde_json::json!({"ok":resume_ok,"error":"source resume failed","checkpoint":{
                            "checkpoint_id":request["checkpoint_id"], "checkpoint_root":format!("sha256:{}", "a".repeat(64)),
                            "path":format!("/capture/{label}"), "memory_mode":"full", "memory_logical_bytes":4096, "memory_emitted_bytes":4096
                        }})
                    };
                    stream.get_mut().write_all(format!("{response}\n").as_bytes()).await.unwrap();
                }
            }));
        }
        let first_capture = first
            .require_control_session("worker")
            .await
            .unwrap()
            .create_checkpoint(
                "first-checkpoint".into(),
                false,
                microsandbox_types::GuestFlush::Auto,
                false,
            )
            .await
            .unwrap();
        let second_capture = second
            .require_control_session("worker")
            .await
            .unwrap()
            .create_checkpoint(
                "second-checkpoint".into(),
                true,
                microsandbox_types::GuestFlush::Auto,
                false,
            )
            .await
            .unwrap();
        assert_eq!(
            first_capture.checkpoint.path,
            std::path::Path::new("/capture/first")
        );
        assert!(first_capture.recovery_error.is_none());
        assert_eq!(
            second_capture.checkpoint.path,
            std::path::Path::new("/capture/second")
        );
        assert_eq!(
            second_capture.recovery_error.as_deref(),
            Some("source resume failed")
        );
        for server in servers {
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn size_setters_accept_bare_mib_and_typed_sizes() {
        let temp = tempdir().unwrap();
        let backend: Arc<dyn Context> = Arc::new(
            crate::test_support::local_backend_builder(temp.path())
                .build()
                .unwrap(),
        );
        let plain = SandboxModificationBuilder::new(backend.clone(), "size-api")
            .memory(1024)
            .max_memory(8192)
            .root_disk_size(4096);
        let typed = SandboxModificationBuilder::new(backend, "size-api")
            .memory(1.gib())
            .max_memory(8.gib())
            .root_disk_size(4.gib());
        for patch in [&plain.patch, &typed.patch] {
            assert_eq!(patch.memory_mib, Some(1024));
            assert_eq!(patch.max_memory_mib, Some(8192));
            assert_eq!(patch.root_disk_size_mib, Some(4096));
        }
    }

    fn config(cpus: u8, memory_mib: u32) -> SandboxConfig {
        let mut config = SandboxConfig::default();
        config.spec.name = "api".to_string();
        config.spec.resources.cpus = cpus;
        config.spec.resources.memory_mib = memory_mib;
        config.spec.resources.max_cpus = cpus;
        config.spec.resources.max_memory_mib = memory_mib;
        config
    }

    async fn seed_control_run(local: &LocalContext, name: &str) {
        seed_control_run_with_status(local, name, SandboxStatus::Running).await;
    }

    async fn seed_control_run_with_status(local: &LocalContext, name: &str, status: SandboxStatus) {
        use crate::db::entity::{run, sandbox};

        let db = local.db().await.unwrap();
        let sandbox_id = sandbox::Entity::insert(sandbox::ActiveModel {
            name: Set(name.into()),
            config: Set("{}".into()),
            status: Set(status),
            ephemeral: Set(false),
            ..Default::default()
        })
        .exec(db.write())
        .await
        .unwrap()
        .last_insert_id;
        run::Entity::insert(run::ActiveModel {
            sandbox_id: Set(sandbox_id),
            pid: Set(Some(std::process::id() as i32)),
            status: Set(run::RunStatus::Running),
            ..Default::default()
        })
        .exec(db.write())
        .await
        .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn accepted_resize_never_infers_guest_completion_from_legacy_setter_quantities() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        // Pending shrink, equal plugged target, and pending growth are all acceptance
        // acknowledgements. Even equality cannot attest to online guest memory pages.
        for (current_mib, track) in [512_u64, 256, 128]
            .into_iter()
            .flat_map(|mib| [(mib, false), (mib, true)])
        {
            let home = tempfile::tempdir_in("/tmp").unwrap();
            let local = crate::test_support::local_backend_builder(home.path())
                .build()
                .unwrap();
            seed_control_run(&local, "api").await;
            let _lifecycle_guard = microsandbox_runtime::ipc::try_acquire_lifecycle_guard(
                &local.config().run_dir(),
                "api",
            )
            .unwrap()
            .unwrap();
            let mut active = config(1, if current_mib == 128 { 128 } else { 512 });
            active.spec.resources.max_cpus = 4;
            active.spec.resources.max_memory_mib = 1024;
            let json = serde_json::to_string(&active).unwrap();
            sandbox_entity::Entity::update_many()
                .col_expr(sandbox_entity::Column::Config, Expr::value(json.clone()))
                .col_expr(sandbox_entity::Column::ActiveConfig, Expr::value(json))
                .filter(sandbox_entity::Column::Name.eq("api"))
                .exec(local.db().await.unwrap().write())
                .await
                .unwrap();

            let agent = local.agent_socket_paths("api").remove(0);
            let path = microsandbox_runtime::control::control_socket_path_for(&agent);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let listener = tokio::net::UnixListener::bind(path).unwrap();
            let server = tokio::spawn(async move {
                let mut operations = Vec::new();
                for index in 0..5 {
                    let (stream, _) = listener.accept().await.unwrap();
                    let mut stream = BufReader::new(stream);
                    let mut line = String::new();
                    stream.read_line(&mut line).await.unwrap();
                    let request: serde_json::Value = serde_json::from_str(&line).unwrap();
                    operations.push(request["op"].as_str().unwrap().to_owned());
                    let response = match index {
                        0 => serde_json::json!({"ok": true, "capabilities": {
                            "cpu_resize": true, "memory_resize": true, "secrets_update": false
                        }}),
                        1 | 4 => serde_json::json!({"ok": true, "pause": {
                            "paused": false, "recovery_required": false
                        }}),
                        2 => {
                            assert_eq!(request["online"], 2, "unexpected request: {request}");
                            serde_json::json!({"ok": true, "cpu": {
                                "possible": 4, "requested_online": 2,
                                "actual_online": 2, "enforced": 2
                            }})
                        }
                        _ => {
                            assert_eq!(request["total_mib"], 256);
                            serde_json::json!({"ok": true, "memory": {
                                "boot_mib": 128, "target_mib": 256,
                                "current_mib": current_mib, "max_mib": 1024
                            }})
                        }
                    };
                    stream
                        .get_mut()
                        .write_all(format!("{response}\n").as_bytes())
                        .await
                        .unwrap();
                }
                operations
            });
            let backend: Arc<dyn Context> = Arc::new(local);
            let plan = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                let builder = SandboxModificationBuilder::new(backend.clone(), "api")
                    .cpus(2)
                    .memory(256_u32)
                    // Saving labels must use the snapshot refreshed by both setters.
                    .label("resize", "accepted");
                if track {
                    let result = builder.apply_with_resize_tracking().await?;
                    assert!(result.resize_operations.is_none());
                    Ok(result.plan)
                } else {
                    builder.apply().await
                }
            })
            .await
            .unwrap()
            .unwrap();
            assert!(plan.applied);
            assert_eq!(plan.resize_status.len(), 2);
            for status in &plan.resize_status {
                assert_eq!(status.state, ResourceConvergenceState::Accepted);
            }
            assert_eq!(plan.resize_status[0].actual, "2");
            assert_eq!(plan.resize_status[1].actual, format_mib(current_mib as u32));
            assert_eq!(plan.resize_status[1].enforced, format_mib(256));
            // Supported legacy mutations still update both desired and active settings;
            // only the existing pause-state projection accompanies the target requests.
            let handle = backend
                .sandbox_ops()
                .get(backend.clone(), "api")
                .await
                .unwrap();
            assert_eq!(handle.config().unwrap().spec.resources.memory_mib, 256);
            assert_eq!(handle.config().unwrap().spec.labels["resize"], "accepted");
            assert_eq!(
                handle.active_config().unwrap().unwrap().spec.labels["resize"],
                "accepted"
            );
            assert_eq!(
                handle.active_config().unwrap().unwrap().spec.resources.cpus,
                2
            );
            assert_eq!(
                server.await.unwrap(),
                [
                    "capabilities",
                    "pause_state",
                    "cpu_target",
                    "memory_target",
                    "pause_state"
                ]
            );
        }
    }

    async fn label_backend(home: &std::path::Path) -> (Arc<LocalContext>, Arc<dyn Context>) {
        let builder = crate::test_support::local_backend_builder(home);
        let local = Arc::new(builder.build().unwrap());
        let backend = local.clone();
        (local, backend)
    }

    async fn seed_running_labeled(
        local: &LocalContext,
        saved: &SandboxConfig,
        active: &SandboxConfig,
    ) -> i32 {
        let pools = local.db().await.unwrap();
        let sandbox_id = sandbox_entity::Entity::insert(sandbox_entity::ActiveModel {
            name: Set(saved.spec.name.clone()),
            config: Set(serde_json::to_string(saved).unwrap()),
            active_config: Set(Some(serde_json::to_string(active).unwrap())),
            status: Set(SandboxStatus::Running),
            ephemeral: Set(false),
            ..Default::default()
        })
        .exec(pools.write())
        .await
        .unwrap()
        .last_insert_id;
        if !saved.spec.labels.is_empty() {
            sandbox_label_entity::Entity::insert_many(saved.spec.labels.iter().map(
                |(key, value)| sandbox_label_entity::ActiveModel {
                    sandbox_id: Set(sandbox_id),
                    key: Set(key.clone()),
                    value: Set(value.clone()),
                },
            ))
            .exec(pools.write())
            .await
            .unwrap();
        }
        sandbox_id
    }

    async fn label_copies(
        local: &LocalContext,
        sandbox_id: i32,
    ) -> (
        BTreeMap<String, String>,
        Option<BTreeMap<String, String>>,
        Vec<(String, String)>,
    ) {
        let pools = local.db().await.unwrap();
        let row = sandbox_entity::Entity::find_by_id(sandbox_id)
            .one(pools.read())
            .await
            .unwrap()
            .unwrap();
        let labels = |json: &str| {
            serde_json::from_str::<SandboxConfig>(json)
                .unwrap()
                .spec
                .labels
        };
        let desired = labels(&row.config);
        let active = row.active_config.as_deref().map(labels);
        let mut projection = sandbox_label_entity::Entity::find()
            .filter(sandbox_label_entity::Column::SandboxId.eq(sandbox_id))
            .all(pools.read())
            .await
            .unwrap()
            .into_iter()
            .map(|label| (label.key, label.value))
            .collect::<Vec<_>>();
        projection.sort();
        (desired, active, projection)
    }

    #[tokio::test]
    async fn persist_config_replaces_labels_and_preserves_caller_config_overrides() {
        let temp = tempdir().unwrap();
        let backend: Arc<dyn Context> = Arc::new(
            LocalContext::builder()
                .config_path(temp.path().join("config.json"))
                .managed_config_path(temp.path().join("managed.json"))
                .home(temp.path())
                .build()
                .unwrap(),
        );
        let pools = backend.as_local().unwrap().db().await.unwrap();
        let mut current = config(2, 1024);
        current.spec.image = RootfsSource::oci("alpine");
        let mut options = SandboxConfigPatch::new();
        options.spec.runtime.workdir = Some(None);
        options.spec.runtime.cmd = Some(Vec::new());
        current.caller_config_overrides = Some(Box::new(options));
        current.spec.labels.insert("team".into(), "stale".into());
        current.spec.labels.insert("removed".into(), "ghost".into());
        let model = sandbox_entity::ActiveModel {
            name: Set(current.spec.name.clone()),
            config: Set(serde_json::to_string(&current).unwrap()),
            active_config: Set(None),
            status: Set(SandboxStatus::Stopped),
            ephemeral: Set(false),
            created_at: Set(None),
            updated_at: Set(None),
            ..Default::default()
        }
        .insert(pools.write())
        .await
        .unwrap();
        let sandbox_id = model.id;
        for (key, value) in [("team", "stale"), ("removed", "ghost")] {
            sandbox_label_entity::ActiveModel {
                sandbox_id: Set(sandbox_id),
                key: Set(key.into()),
                value: Set(value.into()),
            }
            .insert(pools.write())
            .await
            .unwrap();
        }

        let mut updated = current;
        updated.apply_modification(&SandboxModificationPatch {
            labels: [
                ("team".into(), "metrics".into()),
                ("tier".into(), "gold".into()),
            ]
            .into(),
            labels_remove: vec!["removed".into()],
            ..Default::default()
        });
        let handle = backend
            .sandbox_ops()
            .get(backend.clone(), &updated.spec.name)
            .await
            .unwrap();

        persist_config(&backend, &handle, &updated, None, None)
            .await
            .unwrap();

        let mut rows = sandbox_label_entity::Entity::find()
            .filter(sandbox_label_entity::Column::SandboxId.eq(sandbox_id))
            .all(pools.read())
            .await
            .unwrap();
        rows.sort_by(|left, right| left.key.cmp(&right.key));
        assert_eq!(
            rows.into_iter()
                .map(|row| (row.key, row.value))
                .collect::<Vec<_>>(),
            vec![
                ("team".into(), "metrics".into()),
                ("tier".into(), "gold".into()),
            ]
        );
        let stored = sandbox_entity::Entity::find_by_id(sandbox_id)
            .one(pools.read())
            .await
            .unwrap()
            .unwrap();
        let stored =
            SandboxConfig::from_stored(&stored.config, stored.caller_config_overrides.as_deref())
                .unwrap();
        assert_eq!(stored.spec.labels, updated.spec.labels);

        // Reload through the real handle boundary before rebuilding with new defaults.
        let reloaded_handle = backend
            .sandbox_ops()
            .get(backend.clone(), &updated.spec.name)
            .await
            .unwrap();
        let reloaded = reloaded_handle.config().unwrap();
        let intent = reloaded.caller_config_overrides.as_ref().unwrap();
        assert_eq!(intent.spec.runtime.workdir, Some(None));
        assert_eq!(intent.spec.runtime.cmd, Some(Vec::new()));
        assert!(intent.spec.resources.cpus.is_none());
        assert!(intent.spec.init.is_none());
        let defaults = crate::config::layers::BackendConfig::new(
            serde_json::from_str(r#"{"sandbox_defaults":{"workdir":"/new-default"}}"#).unwrap(),
            Default::default(),
        );
        let rebuilt = SandboxBuilder::from(reloaded)
            .finish(Some(&defaults), None)
            .unwrap();
        assert_eq!(rebuilt.spec.runtime.workdir, None);
        assert_eq!(rebuilt.spec.runtime.cmd, Some(Vec::new()));

        let mut without_labels = updated;
        without_labels.spec.labels.clear();
        persist_config(&backend, &reloaded_handle, &without_labels, None, None)
            .await
            .unwrap();

        let rows = sandbox_label_entity::Entity::find()
            .filter(sandbox_label_entity::Column::SandboxId.eq(sandbox_id))
            .all(pools.read())
            .await
            .unwrap();
        assert!(rows.is_empty());
        let stored = sandbox_entity::Entity::find_by_id(sandbox_id)
            .one(pools.read())
            .await
            .unwrap()
            .unwrap();
        let stored: SandboxConfig = serde_json::from_str(&stored.config).unwrap();
        assert!(stored.spec.labels.is_empty());
    }

    /// An agent client whose relay answers the handshake and nothing else.
    async fn idle_agent_client() -> (crate::agent::AgentClient, tokio::io::DuplexStream) {
        use microsandbox_protocol::{
            codec,
            core::Ready,
            message::{Message, MessageType},
        };
        use tokio::io::AsyncWriteExt;

        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let handshake = tokio::spawn(async move {
            server_io.write_all(&1u32.to_be_bytes()).await.unwrap();
            server_io.write_all(&1024u32.to_be_bytes()).await.unwrap();
            let ready = Message::with_payload(MessageType::Ready, 0, &Ready::default()).unwrap();
            codec::write_message(&mut server_io, &ready).await.unwrap();
            server_io
        });
        let client = crate::agent::AgentClient::connect_stream_with_timeout(
            client_io,
            std::time::Duration::from_secs(1),
        )
        .await
        .unwrap();
        (client, handshake.await.unwrap())
    }

    /// Insert a running run row for a seeded running sandbox so `connect` and
    /// `prepare_runtime` observe a current run generation.
    async fn seed_running_run(local: &LocalContext, sandbox_id: i32) -> i32 {
        run::ActiveModel {
            sandbox_id: Set(sandbox_id),
            pid: Set(Some(std::process::id() as i32)),
            status: Set(run::RunStatus::Running),
            ..Default::default()
        }
        .insert(local.db().await.unwrap().write())
        .await
        .unwrap()
        .id
    }

    /// Insert a stopped sandbox row and return a live `Sandbox` object bound to it.
    async fn stopped_sandbox_object(
        backend: &Arc<dyn Context>,
        config: SandboxConfig,
    ) -> (crate::sandbox::Sandbox, tokio::io::DuplexStream) {
        let pools = backend.as_local().unwrap().db().await.unwrap();
        let model = sandbox_entity::ActiveModel {
            name: Set(config.spec.name.clone()),
            config: Set(serde_json::to_string(&config).unwrap()),
            active_config: Set(None),
            status: Set(SandboxStatus::Stopped),
            ephemeral: Set(false),
            ..Default::default()
        }
        .insert(pools.write())
        .await
        .unwrap();
        let (client, server_io) = idle_agent_client().await;
        let sandbox = crate::sandbox::Sandbox::from_local(
            backend.clone(),
            crate::context::SandboxLocalState {
                db_id: model.id,
                run_id: None,
                handle: None,
                cleanup: None,
                owned_run_id: None,
                client: Arc::new(client),
            },
            config,
        );
        (sandbox, server_io)
    }

    #[tokio::test]
    async fn sandbox_reflects_saved_config_after_its_own_modify() {
        let temp = tempdir().unwrap();
        let (_, backend) = label_backend(temp.path()).await;
        let backend: Arc<dyn Context> = backend;
        let mut current = config(2, 1024);
        current.spec.env = vec![EnvVar::new("MODE", "dev"), EnvVar::new("KEEP", "1")];
        current.spec.runtime.workdir = Some("/old".into());
        let (sandbox, _relay) = stopped_sandbox_object(&backend, current).await;
        // Bindings clone the object per call; the refresh must reach the clone they keep.
        let kept = sandbox.clone();

        sandbox
            .modify()
            .env("MODE", "prod")
            .env("ADDED", "1")
            .remove_env("KEEP")
            .workdir("/app")
            .apply()
            .await
            .unwrap();

        let saved = backend
            .sandbox_ops()
            .get(backend.clone(), "api")
            .await
            .unwrap()
            .config()
            .unwrap();
        for object in [&sandbox, &kept] {
            let runtime_config = object.prepared_runtime().unwrap().config.clone();
            assert_eq!(
                serde_json::to_value(&runtime_config).unwrap(),
                serde_json::to_value(&saved).unwrap()
            );
            let request = crate::sandbox::build_exec_request(
                &runtime_config,
                "env".into(),
                Vec::new(),
                None,
                None,
                &[],
                &[],
                false,
                0,
                0,
            );
            assert_eq!(request.cwd.as_deref(), Some("/app"));
            assert_eq!(request.env, vec!["MODE=prod", "ADDED=1"]);
        }

        // A rejected modify leaves the object on the saved config.
        sandbox
            .modify()
            .env("MSB_X", "1")
            .apply()
            .await
            .unwrap_err();
        assert_eq!(
            kept.prepared_runtime()
                .unwrap()
                .config
                .spec
                .runtime
                .workdir
                .as_deref(),
            Some("/app")
        );
    }

    #[tokio::test]
    async fn concurrent_modifies_of_one_sandbox_leave_it_on_the_saved_config() {
        let temp = tempdir().unwrap();
        let (_, backend) = label_backend(temp.path()).await;
        let backend: Arc<dyn Context> = backend;
        let (sandbox, _relay) = stopped_sandbox_object(&backend, config(2, 1024)).await;
        let clone = sandbox.clone();

        let (first, second) = tokio::join!(
            sandbox.modify().env("FIRST", "1").apply(),
            clone.modify().env("SECOND", "2").apply(),
        );
        first.unwrap();
        second.unwrap();

        let saved = backend
            .sandbox_ops()
            .get(backend.clone(), "api")
            .await
            .unwrap()
            .config()
            .unwrap();
        let keys: Vec<_> = saved.spec.env.iter().map(|var| var.key.as_str()).collect();
        assert_eq!(keys, vec!["FIRST", "SECOND"]);
        for object in [&sandbox, &clone] {
            assert_eq!(
                serde_json::to_value(&object.prepared_runtime().unwrap().config).unwrap(),
                serde_json::to_value(&saved).unwrap()
            );
        }
    }

    #[tokio::test]
    async fn sandbox_keeps_its_config_when_its_name_was_reused() {
        let temp = tempdir().unwrap();
        let (_, backend) = label_backend(temp.path()).await;
        let backend: Arc<dyn Context> = backend;
        let mut original = config(2, 1024);
        original.spec.runtime.workdir = Some("/old".into());
        let (stale, _relay) = stopped_sandbox_object(&backend, original).await;
        let pools = backend.as_local().unwrap().db().await.unwrap();
        sandbox_entity::Entity::delete_many()
            .filter(sandbox_entity::Column::Name.eq("api"))
            .exec(pools.write())
            .await
            .unwrap();
        let (_replacement, _replacement_relay) =
            stopped_sandbox_object(&backend, config(2, 1024)).await;

        // Whatever apply does to the replacement, its config must not land in this object.
        let _ = stale.modify().workdir("/app").apply().await;

        assert_eq!(
            stale
                .prepared_runtime()
                .unwrap()
                .config
                .spec
                .runtime
                .workdir
                .as_deref(),
            Some("/old")
        );
    }

    #[tokio::test]
    async fn modify_rejects_invalid_workdir_and_saves_nothing() {
        let temp = tempdir().unwrap();
        let (local, backend) = label_backend(temp.path()).await;
        let mut current = config(2, 1024);
        current.spec.runtime.workdir = Some("/app".into());
        let model = sandbox_entity::ActiveModel {
            name: Set(current.spec.name.clone()),
            config: Set(serde_json::to_string(&current).unwrap()),
            active_config: Set(None),
            status: Set(SandboxStatus::Stopped),
            ephemeral: Set(false),
            ..Default::default()
        }
        .insert(local.db().await.unwrap().write())
        .await
        .unwrap();
        let before = row_configs(&local, model.id).await;

        // The builder tests cover each workdir rule; modify shares the same check.
        let plan = SandboxModificationBuilder::new(backend.clone(), "api")
            .workdir("srv")
            .dry_run()
            .await
            .unwrap();
        assert_eq!(plan.conflicts.len(), 1);
        assert_eq!(plan.conflicts[0].field, WORKDIR_FIELD);
        assert!(
            plan.conflicts[0]
                .message
                .contains("workdir must be an absolute guest path"),
            "{}",
            plan.conflicts[0].message
        );

        let error = SandboxModificationBuilder::new(backend, "api")
            .workdir("srv")
            .apply()
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("workdir must be an absolute guest path"),
            "{error}"
        );
        assert_eq!(row_configs(&local, model.id).await, before);
    }

    #[tokio::test]
    async fn restart_checks_new_workdir_in_guest_before_stopping() {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        let (local, backend) = label_backend(temp.path()).await;
        let current = config(2, 1024);
        let sandbox_id = seed_running_labeled(&local, &current, &current).await;
        let before = row_configs(&local, sandbox_id).await;

        // No guest agent answers, so the new workdir cannot be checked. The
        // modification must fail before it stops the sandbox or saves anything.
        let error = SandboxModificationBuilder::new(backend, "api")
            .workdir("/srv")
            .restart()
            .apply()
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("could not validate workdir in guest"),
            "{error}"
        );
        assert_eq!(row_configs(&local, sandbox_id).await, before);
        let stored = sandbox_entity::Entity::find_by_id(sandbox_id)
            .one(local.db().await.unwrap().read())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.status, SandboxStatus::Running);
    }

    #[tokio::test]
    async fn modify_rejects_incomplete_creation_without_saving_changes() {
        for creation_state in ["preparing", "prepared"] {
            let temp = tempdir().unwrap();
            let local = Arc::new(
                crate::test_support::local_backend_builder(temp.path())
                    .build()
                    .unwrap(),
            );
            let current = config(2, 1024);
            let stored_before = serde_json::to_string(&current).unwrap();
            let pools = local.db().await.unwrap();
            pools.write().execute_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "INSERT INTO sandbox (name, config, status, ephemeral, creation_state) VALUES ('api', ?, 'Stopped', 0, ?)",
                [stored_before.clone().into(), creation_state.into()],
            )).await.unwrap();

            let error = SandboxModificationBuilder::new(local.clone(), "api")
                .label("team", "new")
                .apply()
                .await
                .expect_err("unfinished sandboxes must not accept modifications");

            assert!(error.to_string().contains("incomplete creation"), "{error}");
            let stored = sandbox_entity::Entity::find()
                .filter(sandbox_entity::Column::Name.eq("api"))
                .one(pools.read())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(stored.config, stored_before);
            assert!(
                sandbox_label_entity::Entity::find()
                    .all(pools.read())
                    .await
                    .unwrap()
                    .is_empty()
            );
        }
    }

    #[tokio::test]
    async fn modify_rejects_invalid_env_and_saves_nothing() {
        let temp = tempdir().unwrap();
        let backend: Arc<dyn Context> = Arc::new(
            LocalContext::builder()
                .config_path(temp.path().join("config.json"))
                .managed_config_path(temp.path().join("managed.json"))
                .home(temp.path())
                .build()
                .unwrap(),
        );
        let pools = backend.as_local().unwrap().db().await.unwrap();
        let mut current = config(2, 1024);
        current.spec.env = vec![EnvVar::new("MODE", "dev"), EnvVar::new("MSB_LEGACY", "1")];
        let stored_before = serde_json::to_string(&current).unwrap();
        let model = sandbox_entity::ActiveModel {
            name: Set(current.spec.name.clone()),
            config: Set(stored_before.clone()),
            active_config: Set(None),
            status: Set(SandboxStatus::Stopped),
            ephemeral: Set(false),
            ..Default::default()
        }
        .insert(pools.write())
        .await
        .unwrap();
        let stored_config = || async {
            sandbox_entity::Entity::find_by_id(model.id)
                .one(pools.read())
                .await
                .unwrap()
                .unwrap()
                .config
        };

        let plan = SandboxModificationBuilder::new(backend.clone(), "api")
            .env("MSB_X", "1")
            .env("OK", "1")
            .dry_run()
            .await
            .unwrap();
        assert_eq!(plan.conflicts.len(), 1);
        assert_eq!(plan.conflicts[0].field, ENV_FIELD);
        assert!(plan.conflicts[0].message.contains("reserved MSB_ prefix"));

        let error = SandboxModificationBuilder::new(backend.clone(), "api")
            .env("MSB_X", "1")
            .env("OK", "1")
            .apply()
            .await
            .unwrap_err();
        assert!(error.to_string().contains("reserved MSB_ prefix"));
        assert_eq!(stored_config().await, stored_before);

        let plan = SandboxModificationBuilder::new(backend.clone(), "api")
            .env("A=B", "1")
            .dry_run()
            .await
            .unwrap();
        assert_eq!(plan.conflicts.len(), 1);
        assert!(plan.conflicts[0].message.contains("must not contain '='"));

        // Removing a reserved key that older state already holds stays allowed.
        let plan = SandboxModificationBuilder::new(backend.clone(), "api")
            .remove_env("MSB_LEGACY")
            .apply()
            .await
            .unwrap();
        assert!(plan.applied);
        let saved: SandboxConfig = serde_json::from_str(&stored_config().await).unwrap();
        assert_eq!(saved.spec.env, vec![EnvVar::new("MODE", "dev")]);
    }

    #[test]
    fn running_resource_changes_require_restart_until_live_resize_lands() {
        let patch = SandboxModificationPatch {
            cpus: Some(4),
            memory_mib: Some(4096),
            ..SandboxModificationPatch::default()
        };

        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Running,
            &config(2, 1024),
            None,
            LiveControl::default(),
            false,
            patch,
            ModificationPolicy::NoRestart,
        );

        assert_eq!(plan.changes.len(), 4);
        for change in plan.changes {
            let PlannedChange::Config(change) = change else {
                panic!("expected config change");
            };
            assert_eq!(change.disposition, ModificationDisposition::RequiresRestart);
            match change.field.as_str() {
                "cpus" | "memory" => {
                    assert_eq!(change.reason.as_deref(), Some(LIVE_RESIZE_UNAVAILABLE));
                }
                "max_cpus" | "max_memory" => {
                    assert!(
                        change
                            .reason
                            .as_deref()
                            .is_some_and(|reason| { reason.contains("boot-time capacity") })
                    );
                }
                field => panic!("unexpected field {field}"),
            }
        }
    }

    #[test]
    fn running_cpus_within_active_capacity_classify_live() {
        // The sandbox booted with reserved capacity: desired and active agree
        // on max_cpus 8 while only 2 CPUs are online.
        let mut desired = config(2, 1024);
        desired.spec.resources.max_cpus = 8;
        let active = desired.clone();
        let patch = SandboxModificationPatch {
            cpus: Some(4),
            ..SandboxModificationPatch::default()
        };

        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Running,
            &desired,
            Some(&active),
            LiveControl {
                root_disk_grow: false,
                cpu_resize: true,
                memory_resize: true,
                secrets: false,
                ..Default::default()
            },
            false,
            patch.clone(),
            ModificationPolicy::NoRestart,
        );

        let PlannedChange::Config(change) = &plan.changes[0] else {
            panic!("expected config change");
        };
        assert_eq!(change.field, "cpus");
        assert_eq!(change.disposition, ModificationDisposition::Live);
        assert!(change.reason.is_none());
        assert!(validate_apply_supported(&plan).is_ok());
        assert_eq!(live_cpu_target(&plan, &patch), Some(4));
    }

    #[tokio::test]
    async fn spec_guard_rolls_back_all_copies() {
        for (name, active_changed) in [("active config changed", true), ("sandbox stopped", false)]
        {
            let temp = tempdir().unwrap();
            let (local, backend) = label_backend(temp.path()).await;
            let mut current = config(2, 1024);
            current.spec.labels.insert("team".into(), "old".into());
            let sandbox_id = seed_running_labeled(&local, &current, &current).await;
            let pools = local.db().await.unwrap();
            let current_json = serde_json::to_string(&current).unwrap();
            let (active_json, status) = if active_changed {
                let mut changed = current.clone();
                changed
                    .spec
                    .labels
                    .insert("team".into(), "concurrent".into());
                (
                    serde_json::to_string(&changed).unwrap(),
                    SandboxStatus::Running,
                )
            } else {
                (current_json.clone(), SandboxStatus::Stopped)
            };
            sandbox_entity::Entity::update_many()
                .col_expr(
                    sandbox_entity::Column::ActiveConfig,
                    Expr::value(active_json),
                )
                .col_expr(sandbox_entity::Column::Status, Expr::value(status))
                .filter(sandbox_entity::Column::Id.eq(sandbox_id))
                .exec(pools.write())
                .await
                .unwrap();
            let before = label_copies(&local, sandbox_id).await;
            let rows_before = row_configs(&local, sandbox_id).await;
            let handle = backend
                .sandbox_ops()
                .get(backend.clone(), &current.spec.name)
                .await
                .unwrap();
            let mut updated = current.clone();
            updated.spec.labels.insert("team".into(), "new".into());
            updated.spec.env.push(EnvVar::new("MODE", "prod"));
            updated.spec.runtime.workdir = Some("/srv".into());

            let error = persist_config(
                &backend,
                &handle,
                &updated,
                Some(ActiveConfigUpdate {
                    expected_json: current_json,
                    active_config_json: serde_json::to_string(&updated).unwrap(),
                }),
                None,
            )
            .await
            .expect_err("spec guard accepted stale state");

            assert!(
                matches!(&error, MicrosandboxError::ControlStateChanged),
                "{name}: unexpected error: {error}"
            );
            assert_eq!(label_copies(&local, sandbox_id).await, before, "{name}");
            assert_eq!(row_configs(&local, sandbox_id).await, rows_before, "{name}");
        }
    }

    #[tokio::test]
    async fn label_only_apply_is_live_under_default_and_restart_policies() {
        let temp = tempdir().unwrap();
        let (local, backend) = label_backend(temp.path()).await;

        for (name, restart, diverged) in [
            ("default-saved-and-active-diverged", false, true),
            ("restart-in-sync", true, false),
        ] {
            let mut current = config(2, 1024);
            current.spec.name = name.into();
            let saved_team = if diverged { "new" } else { "old" };
            current.spec.labels.insert("team".into(), saved_team.into());
            if !diverged {
                current.spec.labels.insert("stale".into(), "remove".into());
            }
            let mut active = current.clone();
            active.spec.labels.insert("team".into(), "old".into());
            if diverged {
                active.spec.labels.insert("stale".into(), "remove".into());
            }
            let sandbox_id = seed_running_labeled(&local, &current, &active).await;
            let modify = SandboxModificationBuilder::new(backend.clone(), name)
                .label("team", "new")
                .label("tier", "web")
                .remove_label("stale");

            let plan = if restart { modify.restart() } else { modify }
                .apply()
                .await
                .unwrap();
            assert!(plan.applied, "{name}");
            assert!(
                plan.changes.iter().all(|change| matches!(
                    change,
                    PlannedChange::Config(change)
                        if change.disposition == ModificationDisposition::Live
                )),
                "{name}"
            );
            let expected = BTreeMap::from([
                ("team".to_string(), "new".to_string()),
                ("tier".to_string(), "web".to_string()),
            ]);
            let (desired, active, projection) = label_copies(&local, sandbox_id).await;
            assert_eq!(desired, expected, "{name}");
            assert_eq!(active.as_ref(), Some(&expected), "{name}");
            assert_eq!(
                projection,
                expected.into_iter().collect::<Vec<_>>(),
                "{name}"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn live_cpu_then_label_apply_uses_the_refreshed_active_snapshot() {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        let (local, backend) = label_backend(temp.path()).await;
        let mut current = config(1, 1024);
        current.spec.name = "cpu-label-live".into();
        current.spec.resources.max_cpus = 4;
        current.spec.labels.insert("team".into(), "old".into());
        let sandbox_id = seed_running_labeled(&local, &current, &current).await;
        let _lifecycle_guard = microsandbox_runtime::ipc::try_acquire_lifecycle_guard(
            &local.config().run_dir(),
            &current.spec.name,
        )
        .unwrap()
        .unwrap();
        run::ActiveModel {
            sandbox_id: Set(sandbox_id),
            pid: Set(Some(std::process::id() as i32)),
            status: Set(run::RunStatus::Running),
            ..Default::default()
        }
        .insert(local.db().await.unwrap().write())
        .await
        .unwrap();
        let agent = local.agent_socket_paths(&current.spec.name).remove(0);
        let path = control_socket_path_for(&agent);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let listener = tokio::net::UnixListener::bind(path).unwrap();
        let server = tokio::spawn(async move {
            for (op, reply) in [
                (
                    "capabilities",
                    "{\"ok\":true,\"capabilities\":{\"cpu_resize\":true,\"memory_resize\":true,\"secrets_update\":false}}",
                ),
                (
                    "pause_state",
                    "{\"ok\":true,\"pause\":{\"paused\":false,\"recovery_required\":false}}",
                ),
                (
                    "cpu_target",
                    "{\"ok\":true,\"cpu\":{\"possible\":4,\"requested_online\":2,\"actual_online\":2,\"enforced\":2}}",
                ),
            ] {
                let (stream, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
                let mut stream = BufReader::new(stream);
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                assert_eq!(
                    serde_json::from_str::<serde_json::Value>(&line).unwrap()["op"],
                    op
                );
                stream
                    .get_mut()
                    .write_all(format!("{reply}\n").as_bytes())
                    .await
                    .unwrap();
            }
        });

        let (apply_result, server_result) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(
                SandboxModificationBuilder::new(backend, &current.spec.name)
                    .cpus(2)
                    .label("team", "new")
                    .env("MODE", "prod")
                    .apply(),
                server
            )
        })
        .await
        .expect("live modify and fake control peer timed out");
        server_result.expect("fake control peer task panicked");
        apply_result.expect("live CPU and label modification failed");
        let row = sandbox_entity::Entity::find_by_id(sandbox_id)
            .one(local.db().await.unwrap().read())
            .await
            .unwrap()
            .unwrap();
        let active: SandboxConfig = serde_json::from_str(&row.active_config.unwrap()).unwrap();
        assert_eq!(active.spec.resources.cpus, 2);
        assert_eq!(active.spec.env, vec![EnvVar::new("MODE", "prod")]);
        let saved: SandboxConfig = serde_json::from_str(&row.config).unwrap();
        assert_eq!(saved.spec.env, vec![EnvVar::new("MODE", "prod")]);
        let expected = BTreeMap::from([("team".to_string(), "new".to_string())]);
        let (desired, active, projection) = label_copies(&local, sandbox_id).await;
        assert_eq!(desired, expected);
        assert_eq!(active.as_ref(), Some(&expected));
        assert_eq!(projection, expected.into_iter().collect::<Vec<_>>());
    }

    #[tokio::test]
    async fn running_next_start_label_apply_leaves_active_config_unchanged() {
        let temp = tempdir().unwrap();
        let (local, backend) = label_backend(temp.path()).await;
        let mut current = config(2, 1024);
        current.spec.labels.insert("team".into(), "old".into());
        let sandbox_id = seed_running_labeled(&local, &current, &current).await;

        let plan = SandboxModificationBuilder::new(backend, &current.spec.name)
            .label("team", "queued")
            .next_start()
            .apply()
            .await
            .unwrap();

        let PlannedChange::Config(change) = &plan.changes[0] else {
            panic!("expected config change");
        };
        assert_eq!(change.disposition, ModificationDisposition::NextStart);
        let expected = BTreeMap::from([("team".to_string(), "queued".to_string())]);
        let (desired, active, projection) = label_copies(&local, sandbox_id).await;
        assert_eq!(desired, expected);
        assert_eq!(active.as_ref(), Some(&current.spec.labels));
        assert_eq!(projection, expected.into_iter().collect::<Vec<_>>());
    }

    /// How the fake guest agent answers a filesystem stat.
    #[cfg(unix)]
    #[derive(Clone, Copy)]
    enum FakeStat {
        Directory,
        File,
        Missing,
    }

    /// Serve the sandbox's agent socket: every connection gets the relay handshake
    /// and `ready`, and a filesystem stat request gets `stat`.
    #[cfg(unix)]
    fn serve_fake_agent(
        local: &LocalContext,
        name: &str,
        ready: microsandbox_protocol::core::Ready,
        stat: FakeStat,
    ) -> tokio::task::JoinHandle<()> {
        serve_fake_agent_with_version(
            local,
            name,
            microsandbox_protocol::message::PROTOCOL_VERSION,
            ready,
            stat,
        )
    }

    #[cfg(unix)]
    fn serve_fake_agent_with_version(
        local: &LocalContext,
        name: &str,
        protocol_version: u8,
        ready: microsandbox_protocol::core::Ready,
        stat: FakeStat,
    ) -> tokio::task::JoinHandle<()> {
        use microsandbox_protocol::{
            codec,
            fs::{FsEntryInfo, FsResponse, FsResponseData},
            message::{Message, MessageType},
        };

        let path = local.agent_socket_paths(name).remove(0);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let listener = tokio::net::UnixListener::bind(path).unwrap();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let ready = ready.clone();
                tokio::spawn(async move {
                    stream.write_all(&1u32.to_be_bytes()).await.unwrap();
                    stream.write_all(&1024u32.to_be_bytes()).await.unwrap();
                    let mut frame = Message::with_payload(MessageType::Ready, 0, &ready).unwrap();
                    frame.v = protocol_version;
                    codec::write_message(&mut stream, &frame).await.unwrap();
                    while let Ok(request) = codec::read_message(&mut stream).await {
                        if request.t != MessageType::FsRequest {
                            continue;
                        }
                        let info = |kind: &str| FsEntryInfo {
                            path: String::new(),
                            kind: kind.into(),
                            size: 0,
                            mode: 0o755,
                            modified: None,
                            uid: 0,
                            gid: 0,
                            atime: None,
                            mtime: None,
                        };
                        let response = match stat {
                            FakeStat::Directory => FsResponse {
                                ok: true,
                                error: None,
                                data: Some(FsResponseData::Stat(info("dir"))),
                            },
                            FakeStat::File => FsResponse {
                                ok: true,
                                error: None,
                                data: Some(FsResponseData::Stat(info("file"))),
                            },
                            FakeStat::Missing => FsResponse {
                                ok: false,
                                error: Some("No such file or directory".into()),
                                data: None,
                            },
                        };
                        let reply =
                            Message::with_payload(MessageType::FsResponse, request.id, &response)
                                .unwrap();
                        codec::write_message(&mut stream, &reply).await.unwrap();
                    }
                });
            }
        })
    }

    /// The saved and active config of one sandbox row.
    async fn row_configs(local: &LocalContext, sandbox_id: i32) -> (String, Option<String>) {
        let row = sandbox_entity::Entity::find_by_id(sandbox_id)
            .one(local.db().await.unwrap().read())
            .await
            .unwrap()
            .unwrap();
        (row.config, row.active_config)
    }

    async fn saved_and_active(
        local: &LocalContext,
        sandbox_id: i32,
    ) -> (SandboxConfig, Option<SandboxConfig>) {
        let (config, active) = row_configs(local, sandbox_id).await;
        (
            serde_json::from_str(&config).unwrap(),
            active.map(|json| serde_json::from_str(&json).unwrap()),
        )
    }

    fn exec_default_config() -> SandboxConfig {
        let mut current = config(2, 1024);
        current.spec.env = vec![EnvVar::new("MODE", "dev"), EnvVar::new("KEEP", "1")];
        current.spec.runtime.workdir = Some("/app".into());
        current
    }

    #[test]
    fn exec_default_dispositions_by_status_policy_and_snapshot() {
        let current = exec_default_config();
        let patch = SandboxModificationPatch {
            env: vec![EnvVar::new("MODE", "prod"), EnvVar::new("NEW", "1")],
            env_remove: vec!["KEEP".into()],
            workdir: Some("/srv".into()),
            ..Default::default()
        };
        let running = SandboxStatus::Running;
        let draining = SandboxStatus::Draining;
        let default = ModificationPolicy::NoRestart;
        let restart = ModificationPolicy::Restart;
        let next = ModificationPolicy::NextStart;
        let live = ModificationDisposition::Live;
        let requires_restart = ModificationDisposition::RequiresRestart;
        let next_start = ModificationDisposition::NextStart;
        let unsupported = ModificationDisposition::Unsupported;
        #[rustfmt::skip]
        let cases = [
            ("running default",     running,                 default, true,  live,             None,                         true,  false),
            ("draining default",    draining,                default, true,  live,             None,                         true,  false),
            ("running restart",     running,                 restart, true,  requires_restart, Some("restart"),              true,  true),
            ("no snapshot default", running,                 default, false, requires_restart, Some("active configuration"), false, true),
            ("no snapshot restart", running,                 restart, false, requires_restart, Some("restart"),              true,  true),
            ("next start",          running,                 next,    true,  next_start,       None,                         true,  false),
            ("stopped default",     SandboxStatus::Stopped,  default, false, next_start,       None,                         true,  false),
            ("starting",            SandboxStatus::Starting, default, true,  unsupported,      Some("starting"),             false, false),
            ("paused",              SandboxStatus::Paused,   default, true,  unsupported,      Some("paused"),               false, false),
        ];

        for (name, status, policy, has_active, disposition, reason, apply_ok, restarts) in cases {
            let plan = build_plan(
                "api".into(),
                status,
                &current,
                has_active.then_some(&current),
                LiveControl::default(),
                true,
                patch.clone(),
                policy,
            );

            assert_eq!(plan.changes.len(), 4, "{name}");
            for change in &plan.changes {
                let PlannedChange::Config(change) = change else {
                    panic!("{name}: expected config change");
                };
                assert_eq!(change.disposition, disposition, "{name}: {}", change.field);
                match reason {
                    Some(text) => assert!(
                        change
                            .reason
                            .as_deref()
                            .is_some_and(|got| got.contains(text)),
                        "{name}: {:?}",
                        change.reason
                    ),
                    None => assert!(change.reason.is_none(), "{name}: {:?}", change.reason),
                }
            }
            assert_eq!(validate_apply_supported(&plan).is_ok(), apply_ok, "{name}");
            assert_eq!(
                plan_requires_restart(&plan) && running_status(status),
                restarts,
                "{name}"
            );
        }
    }

    #[test]
    fn exec_default_plan_reconciles_saved_and_active() {
        #[rustfmt::skip]
        let cases = [
            ("env set saved only",                    "env", false, (Some("saved"), None),           Some(ChangeKind::Added),   None),
            ("env set active only",                   "env", false, (None, Some("old")),             Some(ChangeKind::Updated), Some("KEY=old")),
            ("env set saved matches, active differs", "env", false, (Some("x"), Some("old")),        Some(ChangeKind::Updated), Some("KEY=old")),
            ("env set active matches, saved differs", "env", false, (Some("saved"), Some("x")),      Some(ChangeKind::Updated), Some("KEY=saved")),
            ("env set both equal",                    "env", false, (Some("x"), Some("x")),          None,                      None),
            ("env remove saved only",                 "env", true,  (Some("saved"), None),           Some(ChangeKind::Removed), Some("KEY=saved")),
            ("env remove active only",                "env", true,  (None, Some("active")),          Some(ChangeKind::Removed), Some("KEY=active")),
            ("env remove both absent",                "env", true,  (None, None),                    None,                      None),
            ("workdir saved only",                    "workdir", false, (Some("/x"), None),          Some(ChangeKind::Added),   None),
            ("workdir saved matches, active differs", "workdir", false, (Some("/x"), Some("/old")),  Some(ChangeKind::Updated), Some("/old")),
            ("workdir active matches, saved differs", "workdir", false, (Some("/saved"), Some("/x")), Some(ChangeKind::Updated), Some("/saved")),
            ("workdir both equal",                    "workdir", false, (Some("/x"), Some("/x")),    None,                      None),
        ];
        for (name, field, remove, (saved, active), kind, before) in cases {
            let mut desired = config(2, 1024);
            let mut active_config = config(2, 1024);
            let mut patch = SandboxModificationPatch::default();
            if field == ENV_FIELD {
                if let Some(value) = saved {
                    desired.spec.env.push(EnvVar::new("KEY", value));
                }
                if let Some(value) = active {
                    active_config.spec.env.push(EnvVar::new("KEY", value));
                }
                if remove {
                    patch.env_remove.push("KEY".into());
                } else {
                    patch.env.push(EnvVar::new("KEY", "x"));
                }
            } else {
                desired.spec.runtime.workdir = saved.map(str::to_string);
                active_config.spec.runtime.workdir = active.map(str::to_string);
                patch.workdir = Some("/x".into());
            }

            let plan = build_plan(
                "api".into(),
                SandboxStatus::Running,
                &desired,
                Some(&active_config),
                LiveControl::default(),
                true,
                patch,
                ModificationPolicy::NoRestart,
            );

            let Some(kind) = kind else {
                assert!(plan.changes.is_empty(), "{name}");
                continue;
            };
            let [PlannedChange::Config(change)] = plan.changes.as_slice() else {
                panic!("{name}: expected one config change");
            };
            assert_eq!(change.change, kind, "{name}");
            assert_eq!(change.before.as_deref(), before, "{name}");
            assert_eq!(change.disposition, ModificationDisposition::Live, "{name}");
        }
    }

    #[test]
    fn a_repeated_env_key_plans_and_applies_live_against_its_last_entry() {
        let mut current = config(2, 1024);
        current.spec.env = vec![
            EnvVar::new("KEY", "first"),
            EnvVar::new("OTHER", "1"),
            EnvVar::new("KEY", "second"),
        ];
        let plan = |value: &str| {
            build_plan(
                "api".into(),
                SandboxStatus::Running,
                &current,
                Some(&current),
                LiveControl::default(),
                true,
                SandboxModificationPatch {
                    env: vec![EnvVar::new("KEY", value)],
                    ..Default::default()
                },
                ModificationPolicy::NoRestart,
            )
        };

        // Commands see the last entry, so a value only an earlier entry holds still changes.
        assert!(plan("second").changes.is_empty());
        let plan = plan("first");
        let [PlannedChange::Config(change)] = plan.changes.as_slice() else {
            panic!("expected one config change");
        };
        assert_eq!(change.before.as_deref(), Some("KEY=second"));
        assert_eq!(change.disposition, ModificationDisposition::Live);

        let mut active = current.clone();
        active.update_live_settings(&SandboxModificationPatch {
            env: vec![EnvVar::new("KEY", "third")],
            ..Default::default()
        });
        assert_eq!(
            active.spec.env,
            vec![EnvVar::new("OTHER", "1"), EnvVar::new("KEY", "third")]
        );
    }

    #[test]
    fn running_env_removal_requires_restart_when_the_guest_agent_keeps_keys() {
        let current = exec_default_config();
        let patch = SandboxModificationPatch {
            env: vec![EnvVar::new("MODE", "prod")],
            env_remove: vec!["KEEP".into()],
            ..Default::default()
        };

        let plan = build_plan(
            "api".into(),
            SandboxStatus::Running,
            &current,
            Some(&current),
            LiveControl::default(),
            false,
            patch,
            ModificationPolicy::NoRestart,
        );

        let changes = plan
            .changes
            .iter()
            .map(|change| match change {
                PlannedChange::Config(change) => (
                    change.change,
                    change.disposition,
                    change.reason.clone().unwrap_or_default(),
                ),
                PlannedChange::Secret(_) => panic!("expected config change"),
            })
            .collect::<Vec<_>>();
        let [
            (ChangeKind::Updated, set, set_reason),
            (ChangeKind::Removed, removal, reason),
        ] = changes.as_slice()
        else {
            panic!("unexpected changes: {changes:?}");
        };
        // Setting and changing a key never needs the guest agent.
        assert_eq!(*set, ModificationDisposition::Live);
        assert!(set_reason.is_empty());
        assert_eq!(*removal, ModificationDisposition::RequiresRestart);
        assert!(reason.contains("guest agent"), "{reason}");
        assert!(validate_apply_supported(&plan).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn live_workdir_is_checked_in_the_guest_before_it_is_saved() {
        for (stat, expected) in [
            (
                FakeStat::Missing,
                Err("could not validate workdir in guest"),
            ),
            (FakeStat::File, Err("not a directory in guest")),
            (FakeStat::Directory, Ok(())),
        ] {
            let temp = tempfile::tempdir_in("/tmp").unwrap();
            let (local, backend) = label_backend(temp.path()).await;
            let current = exec_default_config();
            let sandbox_id = seed_running_labeled(&local, &current, &current).await;
            seed_running_run(&local, sandbox_id).await;
            let agent = serve_fake_agent(&local, &current.spec.name, Default::default(), stat);
            let before = row_configs(&local, sandbox_id).await;

            let result = SandboxModificationBuilder::new(backend, &current.spec.name)
                .workdir("/srv")
                .apply()
                .await;
            agent.abort();

            match expected {
                Err(message) => {
                    let error = result.unwrap_err();
                    assert!(
                        matches!(error, MicrosandboxError::InvalidWorkdir { .. }),
                        "expected typed InvalidWorkdir, got {error:?}"
                    );
                    assert!(error.to_string().contains(message), "{error}");
                    assert_eq!(row_configs(&local, sandbox_id).await, before);
                }
                Ok(()) => {
                    let plan = result.unwrap();
                    let PlannedChange::Config(change) = &plan.changes[0] else {
                        panic!("expected config change");
                    };
                    assert_eq!(change.disposition, ModificationDisposition::Live);
                    let (saved, active) = saved_and_active(&local, sandbox_id).await;
                    assert_eq!(saved.spec.runtime.workdir.as_deref(), Some("/srv"));
                    assert_eq!(
                        active.unwrap().spec.runtime.workdir.as_deref(),
                        Some("/srv")
                    );
                }
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn live_env_and_workdir_survive_a_reload_of_the_saved_and_running_configs() {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        let (local, backend) = label_backend(temp.path()).await;
        let mut current = exec_default_config();
        current.spec.image = RootfsSource::oci("alpine");
        // The caller chose the old env and workdir at create time.
        let mut chosen = SandboxConfigPatch::new();
        chosen.spec.replace_env_mut(current.spec.env.clone());
        chosen.spec.runtime.workdir = Some(Some("/app".into()));
        current.caller_config_overrides = Some(Box::new(chosen));
        let sandbox_id = seed_running_labeled(&local, &current, &current).await;
        let _lifecycle_guard = microsandbox_runtime::ipc::try_acquire_lifecycle_guard(
            &local.config().run_dir(),
            &current.spec.name,
        )
        .unwrap()
        .unwrap();
        seed_running_run(&local, sandbox_id).await;
        save_caller_overrides(&local, sandbox_id, &current).await;
        let agent = serve_fake_agent(
            &local,
            &current.spec.name,
            Default::default(),
            FakeStat::Directory,
        );

        let plan = SandboxModificationBuilder::new(backend.clone(), &current.spec.name)
            .env("MODE", "prod")
            .workdir("/srv")
            .apply()
            .await
            .unwrap();
        agent.abort();
        assert!(plan.changes.iter().all(|change| matches!(
            change,
            PlannedChange::Config(change) if change.disposition == ModificationDisposition::Live
        )));

        let expected_env = vec![EnvVar::new("MODE", "prod"), EnvVar::new("KEEP", "1")];
        let handle = backend
            .sandbox_ops()
            .get(backend.clone(), &current.spec.name)
            .await
            .unwrap();
        let active = handle.active_config().unwrap().unwrap();
        assert_eq!(active.spec.env, expected_env);
        assert_eq!(active.spec.runtime.workdir.as_deref(), Some("/srv"));

        // Rebuilding replays the saved caller overrides over new defaults, so the
        // live change must be recorded there, not only in the saved values.
        let saved = handle.config().unwrap();
        assert_eq!(saved.spec.env, expected_env);
        assert_eq!(saved.spec.runtime.workdir.as_deref(), Some("/srv"));
        assert!(saved.caller_config_overrides.is_some());
        let defaults = crate::config::layers::BackendConfig::new(
            serde_json::from_str(r#"{"sandbox_defaults":{"workdir":"/new-default"}}"#).unwrap(),
            Default::default(),
        );
        let rebuilt = SandboxBuilder::from(saved)
            .finish(Some(&defaults), None)
            .unwrap();
        assert_eq!(rebuilt.spec.env, expected_env);
        assert_eq!(rebuilt.spec.runtime.workdir.as_deref(), Some("/srv"));
    }

    #[tokio::test]
    async fn env_removal_requires_runtime_that_can_settle_guest_defaults() {
        let temp = tempfile::tempdir().unwrap();
        let (local, backend) = label_backend(temp.path()).await;
        let current = exec_default_config();
        let id = seed_running_labeled(&local, &current, &current).await;
        let before = row_configs(&local, id).await;

        let error = SandboxModificationBuilder::new(backend, &current.spec.name)
            .remove_env("KEEP")
            .apply()
            .await
            .unwrap_err();

        assert!(
            error.to_string().contains("env requires restart"),
            "{error}"
        );
        assert_eq!(row_configs(&local, id).await, before);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn connect_builds_the_sandbox_from_the_running_config() {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        let (local, backend) = label_backend(temp.path()).await;
        let running = exec_default_config();
        let mut saved = running.clone();
        saved.spec.env[0] = EnvVar::new("MODE", "queued");
        saved.spec.runtime.workdir = Some("/next".into());
        let sandbox_id = seed_running_labeled(&local, &saved, &running).await;
        seed_running_run(&local, sandbox_id).await;
        let agent = serve_fake_agent(
            &local,
            &running.spec.name,
            Default::default(),
            FakeStat::Directory,
        );

        let handle = backend
            .sandbox_ops()
            .get(backend.clone(), &running.spec.name)
            .await
            .unwrap();
        let sandbox = handle.connect().await.unwrap();
        agent.abort();

        let runtime_config = &sandbox.prepared_runtime().unwrap().config;
        assert_eq!(runtime_config.spec.env, running.spec.env);
        assert_eq!(runtime_config.spec.runtime.workdir.as_deref(), Some("/app"));
        // The handle keeps reporting the saved config.
        assert_eq!(handle.config().unwrap().spec.env, saved.spec.env);
    }

    /// Record `saved`'s caller overrides on its row, as create does.
    async fn save_caller_overrides(local: &LocalContext, sandbox_id: i32, saved: &SandboxConfig) {
        let saved_json = serde_json::to_string(saved).unwrap();
        sandbox_entity::Entity::update_many()
            .col_expr(
                sandbox_entity::Column::CallerConfigOverrides,
                Expr::value(saved.caller_config_overrides_json(&saved_json).unwrap()),
            )
            .filter(sandbox_entity::Column::Id.eq(sandbox_id))
            .exec(local.db().await.unwrap().write())
            .await
            .unwrap();
    }

    /// A config whose caller cleared the workdir at create time.
    fn workdir_cleared_by_caller() -> SandboxConfig {
        let mut config = exec_default_config();
        config.spec.image = RootfsSource::oci("alpine");
        config.spec.runtime.workdir = None;
        let mut chosen = SandboxConfigPatch::new();
        chosen.spec.runtime.workdir = Some(None);
        config.caller_config_overrides = Some(Box::new(chosen));
        config
    }

    /// Rebuild `config` over a default workdir, which a cleared workdir must not take.
    fn rebuilt_workdir(config: &SandboxConfig) -> Option<String> {
        let defaults = crate::config::layers::BackendConfig::new(
            serde_json::from_str(r#"{"sandbox_defaults":{"workdir":"/new-default"}}"#).unwrap(),
            Default::default(),
        );
        SandboxBuilder::from(config.clone())
            .finish(Some(&defaults), None)
            .unwrap()
            .spec
            .runtime
            .workdir
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn connect_keeps_the_saved_caller_overrides_on_the_running_config() {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        let (local, backend) = label_backend(temp.path()).await;
        let saved = workdir_cleared_by_caller();
        let mut running = saved.clone();
        running.spec.env.push(EnvVar::new("ADDED", "1"));
        let sandbox_id = seed_running_labeled(&local, &saved, &running).await;
        seed_running_run(&local, sandbox_id).await;
        save_caller_overrides(&local, sandbox_id, &saved).await;
        let agent = serve_fake_agent(
            &local,
            &saved.spec.name,
            Default::default(),
            FakeStat::Directory,
        );

        let sandbox = backend
            .sandbox_ops()
            .get(backend.clone(), &saved.spec.name)
            .await
            .unwrap()
            .connect()
            .await
            .unwrap();
        agent.abort();

        let runtime_config = &sandbox.prepared_runtime().unwrap().config;
        assert_eq!(runtime_config.spec.env, running.spec.env);
        assert_eq!(rebuilt_workdir(runtime_config), None);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn connect_takes_the_running_config_recorded_by_the_handshake() {
        use microsandbox_protocol::{
            codec,
            message::{Message, MessageType},
        };

        let temp = tempfile::tempdir_in("/tmp").unwrap();
        let (local, backend) = label_backend(temp.path()).await;
        let before = exec_default_config();
        let sandbox_id = seed_running_labeled(&local, &before, &before).await;
        let _lifecycle_guard = microsandbox_runtime::ipc::try_acquire_lifecycle_guard(
            &local.config().run_dir(),
            &before.spec.name,
        )
        .unwrap()
        .unwrap();
        seed_running_run(&local, sandbox_id).await;
        let mut during = before.clone();
        during.spec.env.push(EnvVar::new("ADDED", "1"));
        during.spec.runtime.workdir = Some("/srv".into());
        let during_json = serde_json::to_string(&during).unwrap();
        let path = local.agent_socket_paths(&before.spec.name).remove(0);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let listener = tokio::net::UnixListener::bind(path).unwrap();
        let agent_local = local.clone();
        // A live modify lands after connect first reads the row, before the handshake ends.
        let agent = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            sandbox_entity::Entity::update_many()
                .col_expr(
                    sandbox_entity::Column::ActiveConfig,
                    Expr::value(during_json),
                )
                .filter(sandbox_entity::Column::Id.eq(sandbox_id))
                .exec(agent_local.db().await.unwrap().write())
                .await
                .unwrap();
            stream.write_all(&1u32.to_be_bytes()).await.unwrap();
            stream.write_all(&1024u32.to_be_bytes()).await.unwrap();
            let ready = microsandbox_protocol::core::Ready::default();
            let ready = Message::with_payload(MessageType::Ready, 0, &ready).unwrap();
            codec::write_message(&mut stream, &ready).await.unwrap();
            while codec::read_message(&mut stream).await.is_ok() {}
        });

        let handle = backend
            .sandbox_ops()
            .get(backend.clone(), &before.spec.name)
            .await
            .unwrap();
        let sandbox = handle.connect().await.unwrap();
        agent.abort();

        let runtime_config = &sandbox.prepared_runtime().unwrap().config;
        assert_eq!(runtime_config.spec.env, during.spec.env);
        assert_eq!(runtime_config.spec.runtime.workdir.as_deref(), Some("/srv"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn removing_a_key_only_saved_for_the_next_start_needs_no_newer_agent() {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        let (local, backend) = label_backend(temp.path()).await;
        let running = exec_default_config();
        let mut saved = running.clone();
        saved.spec.env.push(EnvVar::new("QUEUED", "1"));
        let sandbox_id = seed_running_labeled(&local, &saved, &running).await;
        // This agent cannot drop a default from new execs (gen 12).
        let agent = serve_fake_agent_with_version(
            &local,
            &running.spec.name,
            12,
            Default::default(),
            FakeStat::Directory,
        );

        let plan = SandboxModificationBuilder::new(backend, &running.spec.name)
            .remove_env("QUEUED")
            .apply()
            .await;
        agent.abort();

        // The guest never had the key, so there is nothing for its agent to drop.
        let plan = plan.unwrap();
        assert!(plan.changes.iter().all(|change| matches!(
            change,
            PlannedChange::Config(change)
                if change.disposition == ModificationDisposition::Live
        )));
        let (saved, active) = saved_and_active(&local, sandbox_id).await;
        assert_eq!(saved.spec.env, running.spec.env);
        assert_eq!(active.unwrap().spec.env, running.spec.env);
    }

    #[tokio::test]
    async fn persist_config_rejects_stale_desired_config_when_desired_only() {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        let (local, backend) = label_backend(temp.path()).await;
        let current = exec_default_config();
        let sandbox_id = seed_running_labeled(&local, &current, &current).await;
        let stale_handle = backend
            .sandbox_ops()
            .get(backend.clone(), &current.spec.name)
            .await
            .unwrap();

        // Advance desired config independently via NextStart (DesiredOnly path).
        SandboxModificationBuilder::new(backend.clone(), &current.spec.name)
            .next_start()
            .env("MODE", "next-a")
            .apply()
            .await
            .unwrap();

        let mut competing = current.clone();
        competing.spec.env.push(EnvVar::new("OTHER", "stale"));
        let err = persist_config(&backend, &stale_handle, &competing, None, None)
            .await
            .expect_err("stale DesiredOnly write must fail closed");
        assert!(matches!(err, MicrosandboxError::ControlStateChanged));

        let (saved, _) = saved_and_active(&local, sandbox_id).await;
        assert_eq!(env_entry(&saved, "MODE").unwrap().value, "next-a");
        assert!(env_entry(&saved, "OTHER").is_none());
    }

    /// Insert a running sandbox row and return a live `Sandbox` object bound to it.
    async fn running_sandbox_object(
        backend: &Arc<dyn Context>,
        config: SandboxConfig,
    ) -> (
        crate::sandbox::Sandbox,
        tokio::io::DuplexStream,
        i32,
        microsandbox_runtime::ipc::SandboxLifecycleGuard,
    ) {
        let local = backend.as_local().unwrap();
        let lifecycle_guard = microsandbox_runtime::ipc::try_acquire_lifecycle_guard(
            &local.config().run_dir(),
            &config.spec.name,
        )
        .unwrap()
        .unwrap();
        let sandbox_id = seed_running_labeled(local, &config, &config).await;
        let run_id = seed_running_run(local, sandbox_id).await;
        let (client, server_io) = idle_agent_client().await;
        let sandbox = crate::sandbox::Sandbox::from_local(
            backend.clone(),
            crate::context::SandboxLocalState {
                db_id: sandbox_id,
                run_id: Some(run_id),
                handle: None,
                cleanup: None,
                owned_run_id: None,
                client: Arc::new(client),
            },
            config,
        );
        (sandbox, server_io, sandbox_id, lifecycle_guard)
    }

    #[tokio::test]
    async fn running_sandbox_object_follows_the_running_config_after_its_own_modify() {
        let temp = tempdir().unwrap();
        let (_, backend) = label_backend(temp.path()).await;
        let backend: Arc<dyn Context> = backend;
        let current = exec_default_config();
        let (sandbox, _relay, _, _guard) = running_sandbox_object(&backend, current.clone()).await;
        let kept = sandbox.clone();

        sandbox
            .modify()
            .env("MODE", "queued")
            .next_start()
            .apply()
            .await
            .unwrap();
        // Saved for the next start only: later execs keep the running values.
        assert_eq!(
            kept.prepared_runtime().unwrap().config.spec.env,
            current.spec.env
        );

        sandbox.modify().env("NEW", "1").apply().await.unwrap();
        let running = vec![
            EnvVar::new("MODE", "dev"),
            EnvVar::new("KEEP", "1"),
            EnvVar::new("NEW", "1"),
        ];
        assert_eq!(kept.prepared_runtime().unwrap().config.spec.env, running);
    }

    #[tokio::test]
    async fn running_sandbox_object_keeps_the_saved_caller_overrides_after_its_own_modify() {
        let temp = tempdir().unwrap();
        let (local, backend) = label_backend(temp.path()).await;
        let backend: Arc<dyn Context> = backend;
        let saved = workdir_cleared_by_caller();
        let (sandbox, _relay, sandbox_id, _guard) =
            running_sandbox_object(&backend, saved.clone()).await;
        save_caller_overrides(&local, sandbox_id, &saved).await;

        sandbox.modify().env("NEW", "1").apply().await.unwrap();

        let runtime_config = &sandbox.prepared_runtime().unwrap().config;
        assert!(runtime_config.spec.env.contains(&EnvVar::new("NEW", "1")));
        assert_eq!(rebuilt_workdir(runtime_config), None);
    }

    #[tokio::test]
    async fn modify_during_first_preparation_replaces_published_session_config() {
        let temp = tempdir().unwrap();
        let (local, backend) = label_backend(temp.path()).await;
        let backend: Arc<dyn Context> = backend;
        let old_config = exec_default_config();
        let _lifecycle_guard = microsandbox_runtime::ipc::try_acquire_lifecycle_guard(
            &local.config().run_dir(),
            &old_config.spec.name,
        )
        .unwrap()
        .unwrap();
        let json = serde_json::to_string(&old_config).unwrap();
        let pools = local.db().await.unwrap();
        let model = sandbox_entity::ActiveModel {
            name: Set(old_config.spec.name.clone()),
            config: Set(json.clone()),
            active_config: Set(Some(json)),
            status: Set(SandboxStatus::Running),
            ephemeral: Set(false),
            ..Default::default()
        }
        .insert(pools.write())
        .await
        .unwrap();
        let run_id = seed_running_run(&local, model.id).await;

        let sandbox = crate::sandbox::Sandbox::from_record(
            backend
                .sandbox_ops()
                .get(backend.clone(), &old_config.spec.name)
                .await
                .unwrap(),
        );
        assert!(sandbox.prepared_runtime().is_err());

        let preparing = sandbox.binding.preparation.lock().await;
        let apply = tokio::spawn({
            let sandbox = sandbox.clone();
            async move { sandbox.modify().env("MODE", "live").apply().await }
        });

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let row = sandbox_entity::Entity::find_by_id(model.id)
                .one(pools.read())
                .await
                .unwrap()
                .unwrap();
            if row
                .active_config
                .as_deref()
                .is_some_and(|s| s.contains("\"live\""))
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "modify did not persist active_config in time"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        tokio::task::yield_now().await;
        assert!(!apply.is_finished());

        let (client, _relay) = idle_agent_client().await;
        sandbox
            .binding
            .publish(Arc::new(crate::sandbox::state::RuntimeSession::new(
                crate::context::SandboxInner::Local(Arc::new(crate::context::SandboxLocalState {
                    db_id: model.id,
                    run_id: Some(run_id),
                    handle: None,
                    cleanup: None,
                    owned_run_id: None,
                    client: Arc::new(client),
                })),
                old_config,
            )));
        drop(preparing);

        apply.await.unwrap().unwrap();

        let runtime_config = &sandbox.prepared_runtime().unwrap().config;
        assert!(
            runtime_config
                .spec
                .env
                .contains(&EnvVar::new("MODE", "live"))
        );
        assert!(
            !runtime_config
                .spec
                .env
                .contains(&EnvVar::new("MODE", "dev"))
        );
    }

    #[tokio::test]
    async fn next_start_modify_does_not_overwrite_newer_run_published_during_preparation() {
        let temp = tempdir().unwrap();
        let (local, backend) = label_backend(temp.path()).await;
        let backend: Arc<dyn Context> = backend;
        let old_config = exec_default_config();
        let old_json = serde_json::to_string(&old_config).unwrap();
        let pools = local.db().await.unwrap();
        let model = sandbox_entity::ActiveModel {
            name: Set(old_config.spec.name.clone()),
            config: Set(old_json.clone()),
            active_config: Set(Some(old_json)),
            status: Set(SandboxStatus::Running),
            ephemeral: Set(false),
            ..Default::default()
        }
        .insert(pools.write())
        .await
        .unwrap();
        let _old_run_id = seed_running_run(&local, model.id).await;

        let sandbox = crate::sandbox::Sandbox::from_record(
            backend
                .sandbox_ops()
                .get(backend.clone(), &old_config.spec.name)
                .await
                .unwrap(),
        );
        let preparing = sandbox.binding.preparation.lock().await;
        let apply = tokio::spawn({
            let sandbox = sandbox.clone();
            async move {
                sandbox
                    .modify()
                    .env("MODE", "new")
                    .next_start()
                    .apply()
                    .await
            }
        });

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let row = sandbox_entity::Entity::find_by_id(model.id)
                .one(pools.read())
                .await
                .unwrap()
                .unwrap();
            if row.config.contains("\"new\"") {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "next_start modify did not persist desired config in time"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        tokio::task::yield_now().await;
        assert!(!apply.is_finished());

        let mut new_config = old_config.clone();
        new_config.spec.env = vec![EnvVar::new("MODE", "new"), EnvVar::new("KEEP", "1")];
        let new_json = serde_json::to_string(&new_config).unwrap();
        sandbox_entity::Entity::update_many()
            .col_expr(
                sandbox_entity::Column::ActiveConfig,
                Expr::value(Some(new_json)),
            )
            .filter(sandbox_entity::Column::Id.eq(model.id))
            .exec(pools.write())
            .await
            .unwrap();
        let new_run_id = seed_running_run(&local, model.id).await;

        let (client, _relay) = idle_agent_client().await;
        sandbox
            .binding
            .publish(Arc::new(crate::sandbox::state::RuntimeSession::new(
                crate::context::SandboxInner::Local(Arc::new(crate::context::SandboxLocalState {
                    db_id: model.id,
                    run_id: Some(new_run_id),
                    handle: None,
                    cleanup: None,
                    owned_run_id: None,
                    client: Arc::new(client),
                })),
                new_config,
            )));
        drop(preparing);

        apply.await.unwrap().unwrap();

        let runtime_config = &sandbox.prepared_runtime().unwrap().config;
        assert!(
            runtime_config
                .spec
                .env
                .contains(&EnvVar::new("MODE", "new"))
        );
        assert!(
            !runtime_config
                .spec
                .env
                .contains(&EnvVar::new("MODE", "dev"))
        );
    }

    #[tokio::test]
    async fn modify_does_not_overwrite_stale_run_with_newer_run_config() {
        let temp = tempdir().unwrap();
        let (local, backend) = label_backend(temp.path()).await;
        let backend: Arc<dyn Context> = backend;
        let old_config = exec_default_config();
        let (sandbox, _relay, sandbox_id, _guard) =
            running_sandbox_object(&backend, old_config.clone()).await;

        let preparing = sandbox.binding.preparation.lock().await;
        let apply = tokio::spawn({
            let sandbox = sandbox.clone();
            async move {
                sandbox
                    .modify()
                    .env("MODE", "new")
                    .next_start()
                    .apply()
                    .await
            }
        });

        let pools = local.db().await.unwrap();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let row = sandbox_entity::Entity::find_by_id(sandbox_id)
                .one(pools.read())
                .await
                .unwrap()
                .unwrap();
            if row.config.contains("\"new\"") {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "next_start modify did not persist desired config in time"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        tokio::task::yield_now().await;
        assert!(!apply.is_finished());

        let mut new_config = old_config.clone();
        new_config.spec.env = vec![EnvVar::new("MODE", "new"), EnvVar::new("KEEP", "1")];
        sandbox_entity::Entity::update_many()
            .col_expr(
                sandbox_entity::Column::ActiveConfig,
                Expr::value(Some(serde_json::to_string(&new_config).unwrap())),
            )
            .filter(sandbox_entity::Column::Id.eq(sandbox_id))
            .exec(pools.write())
            .await
            .unwrap();
        let _new_run_id = seed_running_run(&local, sandbox_id).await;
        drop(preparing);

        apply.await.unwrap().unwrap();

        let runtime_config = &sandbox.prepared_runtime().unwrap().config;
        assert!(
            runtime_config
                .spec
                .env
                .contains(&EnvVar::new("MODE", "dev"))
        );
        assert!(
            !runtime_config
                .spec
                .env
                .contains(&EnvVar::new("MODE", "new"))
        );
    }

    #[tokio::test]
    async fn mixed_live_label_and_env_persists_both_into_active_config() {
        let temp = tempdir().unwrap();
        let (local, backend) = label_backend(temp.path()).await;
        let backend: Arc<dyn Context> = backend;
        let mut current = exec_default_config();
        current.spec.labels.insert("team".into(), "old".into());
        let (sandbox, _relay, sandbox_id, _guard) = running_sandbox_object(&backend, current).await;

        let plan = sandbox
            .modify()
            .label("team", "new")
            .env("MODE", "prod")
            .apply()
            .await
            .unwrap();
        assert!(plan.changes.iter().all(|change| matches!(
            change,
            PlannedChange::Config(change) if change.disposition == ModificationDisposition::Live
        )));

        let (saved, active) = saved_and_active(&local, sandbox_id).await;
        let active = active.unwrap();
        assert_eq!(
            saved.spec.labels.get("team").map(String::as_str),
            Some("new")
        );
        assert_eq!(
            active.spec.labels.get("team").map(String::as_str),
            Some("new")
        );
        assert_eq!(
            env_entry(&saved, "MODE").map(|v| v.value.as_str()),
            Some("prod")
        );
        assert_eq!(
            env_entry(&active, "MODE").map(|v| v.value.as_str()),
            Some("prod")
        );

        let runtime_config = &sandbox.prepared_runtime().unwrap().config;
        assert_eq!(
            runtime_config.spec.labels.get("team").map(String::as_str),
            Some("new")
        );
        assert_eq!(
            env_entry(runtime_config, "MODE").map(|v| v.value.as_str()),
            Some("prod")
        );
    }

    #[test]
    fn running_memory_within_capacity_classifies_live_only_with_control_socket() {
        let mut desired = config(2, 512);
        desired.spec.resources.max_memory_mib = 2048;
        let active = desired.clone();
        let patch = SandboxModificationPatch {
            memory_mib: Some(1024),
            ..SandboxModificationPatch::default()
        };

        for (live_memory_supported, expected) in [
            (true, ModificationDisposition::Live),
            (false, ModificationDisposition::RequiresRestart),
        ] {
            let plan = build_plan(
                "api".to_string(),
                SandboxStatus::Running,
                &desired,
                Some(&active),
                LiveControl {
                    root_disk_grow: false,
                    cpu_resize: live_memory_supported,
                    memory_resize: live_memory_supported,
                    secrets: false,
                    ..Default::default()
                },
                false,
                patch.clone(),
                ModificationPolicy::NoRestart,
            );
            let PlannedChange::Config(change) = &plan.changes[0] else {
                panic!("expected config change");
            };
            assert_eq!(change.field, "memory");
            assert_eq!(change.disposition, expected);
            if live_memory_supported {
                assert_eq!(live_memory_target(&plan, &patch), Some(1024));
            } else {
                assert_eq!(live_memory_target(&plan, &patch), None);
            }
        }
    }

    #[test]
    fn cpu_and_memory_capabilities_are_independent() {
        let mut active = config(1, 256);
        active.spec.resources.max_cpus = 2;
        active.spec.resources.max_memory_mib = 512;
        for (cpu_resize, memory_resize) in [(true, false), (false, true)] {
            let plan = build_plan(
                "api".into(),
                SandboxStatus::Running,
                &active,
                Some(&active),
                LiveControl {
                    root_disk_grow: false,
                    cpu_resize,
                    memory_resize,
                    secrets: false,
                    ..Default::default()
                },
                false,
                SandboxModificationPatch {
                    cpus: Some(2),
                    memory_mib: Some(512),
                    ..Default::default()
                },
                ModificationPolicy::NoRestart,
            );
            for (field, supported) in [("cpus", cpu_resize), ("memory", memory_resize)] {
                let change = field_changes(&plan, field).next().unwrap();
                assert_eq!(
                    change.disposition,
                    if supported {
                        ModificationDisposition::Live
                    } else {
                        ModificationDisposition::RequiresRestart
                    }
                );
            }
        }
    }

    #[test]
    fn running_cpus_above_active_capacity_require_restart() {
        let mut active = config(2, 1024);
        active.spec.resources.max_cpus = 8;
        let patch = SandboxModificationPatch {
            cpus: Some(12),
            ..SandboxModificationPatch::default()
        };

        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Running,
            &config(2, 1024),
            Some(&active),
            LiveControl {
                root_disk_grow: false,
                cpu_resize: true,
                memory_resize: true,
                secrets: false,
                ..Default::default()
            },
            false,
            patch.clone(),
            ModificationPolicy::NoRestart,
        );

        let PlannedChange::Config(change) = &plan.changes[0] else {
            panic!("expected config change");
        };
        assert_eq!(change.field, "cpus");
        assert_eq!(change.disposition, ModificationDisposition::RequiresRestart);
        assert!(
            change
                .reason
                .as_deref()
                .is_some_and(|reason| reason.contains("exceeds the active max capacity 8"))
        );
        assert_eq!(live_cpu_target(&plan, &patch), None);
    }

    #[test]
    fn restart_policy_allows_restart_required_resource_apply() {
        let patch = SandboxModificationPatch {
            cpus: Some(4),
            memory_mib: Some(4096),
            ..SandboxModificationPatch::default()
        };

        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Running,
            &config(2, 1024),
            None,
            LiveControl::default(),
            false,
            patch,
            ModificationPolicy::Restart,
        );

        assert!(validate_apply_supported(&plan).is_ok());
    }

    #[test]
    fn no_restart_policy_rejects_restart_required_resource_apply() {
        let patch = SandboxModificationPatch {
            cpus: Some(4),
            memory_mib: Some(4096),
            ..SandboxModificationPatch::default()
        };

        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Running,
            &config(2, 1024),
            None,
            LiveControl::default(),
            false,
            patch,
            ModificationPolicy::NoRestart,
        );

        assert!(validate_apply_supported(&plan).is_err());
    }

    #[test]
    fn stopped_resource_changes_are_next_start() {
        let patch = SandboxModificationPatch {
            cpus: Some(4),
            memory_mib: Some(4096),
            ..SandboxModificationPatch::default()
        };

        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Stopped,
            &config(2, 1024),
            None,
            LiveControl::default(),
            false,
            patch,
            ModificationPolicy::NoRestart,
        );

        assert_eq!(plan.changes.len(), 4);
        for change in plan.changes {
            let PlannedChange::Config(change) = change else {
                panic!("expected config change");
            };
            assert_eq!(change.disposition, ModificationDisposition::NextStart);
            assert!(change.reason.is_none());
        }
    }

    #[test]
    fn max_capacity_conflicts_with_requested_effective_value() {
        let patch = SandboxModificationPatch {
            cpus: Some(8),
            max_cpus: Some(4),
            memory_mib: Some(8192),
            max_memory_mib: Some(4096),
            ..SandboxModificationPatch::default()
        };

        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Stopped,
            &config(2, 1024),
            None,
            LiveControl::default(),
            false,
            patch,
            ModificationPolicy::NoRestart,
        );

        assert_eq!(plan.conflicts.len(), 2);
        assert_eq!(plan.conflicts[0].field, "max_cpus");
        assert_eq!(plan.conflicts[1].field, "max_memory");
    }

    #[test]
    fn zero_resource_values_are_conflicts() {
        let patch = SandboxModificationPatch {
            cpus: Some(0),
            max_cpus: Some(0),
            memory_mib: Some(0),
            max_memory_mib: Some(0),
            ..SandboxModificationPatch::default()
        };

        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Stopped,
            &config(2, 1024),
            None,
            LiveControl::default(),
            false,
            patch,
            ModificationPolicy::NoRestart,
        );

        assert!(
            plan.conflicts
                .iter()
                .any(|conflict| conflict.field == "cpus")
        );
        assert!(
            plan.conflicts
                .iter()
                .any(|conflict| conflict.field == "memory")
        );
        assert!(
            plan.conflicts
                .iter()
                .any(|conflict| conflict.field == "max_cpus")
        );
        assert!(
            plan.conflicts
                .iter()
                .any(|conflict| conflict.field == "max_memory")
        );
    }

    #[test]
    fn applying_effective_resource_change_raises_capacity_when_needed() {
        let mut config = config(2, 1024);
        config.spec.image = RootfsSource::oci("alpine");
        let mut options = SandboxConfigPatch::new();
        options.spec.resources.max_cpus = Some(2);
        options.spec.resources.max_memory_mib = Some(1024);
        config.caller_config_overrides = Some(Box::new(options));
        let patch = SandboxModificationPatch {
            cpus: Some(4),
            memory_mib: Some(4096),
            ..SandboxModificationPatch::default()
        };

        config.apply_modification(&patch);

        assert_eq!(config.spec.resources.cpus, 4);
        assert_eq!(config.spec.resources.max_cpus, 4);
        assert_eq!(config.spec.resources.memory_mib, 4096);
        assert_eq!(config.spec.resources.max_memory_mib, 4096);

        // A previous explicit capacity must not reappear after modify raises it.
        let resolved = serde_json::to_string(&config).unwrap();
        let stored = config
            .caller_config_overrides_json(&resolved)
            .unwrap()
            .unwrap();
        let config = SandboxConfig::from_stored(&resolved, Some(&stored)).unwrap();
        let rebuilt = SandboxBuilder::from(config).finish(None, None).unwrap();
        assert_eq!(rebuilt.spec.resources.max_cpus, 4);
        assert_eq!(rebuilt.spec.resources.max_memory_mib, 4096);
    }

    #[test]
    fn resize_preserves_effective_capacity_when_saved_overrides_differ() {
        let mut config = config(2, 1024);
        config.spec.resources.max_cpus = 8;
        config.spec.resources.max_memory_mib = 8192;
        let mut saved = SandboxConfigPatch::new();
        saved.spec.resources.max_cpus = Some(2);
        saved.spec.resources.max_memory_mib = Some(1024);
        config.caller_config_overrides = Some(Box::new(saved));

        config.apply_modification(&SandboxModificationPatch {
            cpus: Some(4),
            memory_mib: Some(4096),
            ..Default::default()
        });

        assert_eq!(config.spec.resources.max_cpus, 8);
        assert_eq!(config.spec.resources.max_memory_mib, 8192);
        let saved = config.caller_config_overrides.unwrap();
        assert_eq!(saved.spec.resources.max_cpus, Some(8));
        assert_eq!(saved.spec.resources.max_memory_mib, Some(8192));
    }

    fn oci_config_with_upper(upper_mib: u32) -> SandboxConfig {
        let mut config = config(2, 1024);
        config.spec.image = RootfsSource::Oci(microsandbox_types::OciRootfsSource {
            reference: "python".to_string(),
            root_disk: Some(RootDisk::managed(upper_mib)),
        });
        config
    }

    fn oci_config_with_root_disk(root_disk: RootDisk) -> SandboxConfig {
        let mut config = config(2, 1024);
        config.spec.image = RootfsSource::Oci(microsandbox_types::OciRootfsSource {
            reference: "python".to_string(),
            root_disk: Some(root_disk),
        });
        config
    }

    #[test]
    fn stopped_upper_grow_classifies_next_start() {
        let patch = SandboxModificationPatch {
            root_disk_size_mib: Some(8192),
            ..SandboxModificationPatch::default()
        };

        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Stopped,
            &oci_config_with_upper(4096),
            None,
            LiveControl::default(),
            false,
            patch.clone(),
            ModificationPolicy::NoRestart,
        );

        assert!(plan.conflicts.is_empty());
        assert_eq!(plan.changes.len(), 1);
        let PlannedChange::Config(change) = &plan.changes[0] else {
            panic!("expected config change");
        };
        assert_eq!(change.field, "root_disk_size");
        assert_eq!(change.change, ChangeKind::Updated);
        assert_eq!(change.before.as_deref(), Some("4 GiB"));
        assert_eq!(change.after.as_deref(), Some("8 GiB"));
        assert_eq!(change.disposition, ModificationDisposition::NextStart);
        assert!(change.reason.is_none());
        assert!(validate_apply_supported(&plan).is_ok());
        assert_eq!(
            root_disk_grow_target(&plan, &patch, &oci_config_with_upper(4096)),
            Some(8192)
        );
    }

    #[test]
    fn invalid_checkpoint_backed_root_grow_does_not_mutate_the_sealed_base() {
        let sandbox = tempdir().unwrap();
        let runtime = sandbox.path().join("runtime");
        std::fs::create_dir(&runtime).unwrap();
        let base = sandbox.path().join("rootfs.raw");
        let head = sandbox.path().join("root-active.qcow2");
        std::fs::write(&base, vec![0; 4096]).unwrap();
        // Checkpoint chains can grow here; malformed heads must still fail before any write.
        std::fs::write(&head, b"qcow").unwrap();
        let head_before = std::fs::read(&head).unwrap();
        let state = serde_json::json!({
            "schema": "microsandbox.runtime-root-disk/1",
            "volume_id": "vol_00000000000000000000000000000000",
            "device_id": "vda",
            "layout": "flat-root",
            "published_generation": 1,
            "layers": [
                {
                    "layer_id": "layer_00000000000000000000000000000001",
                    "path": base,
                    "format": "raw",
                    "integrity_root": microsandbox_image::checkpoint::sparse_file_integrity(&base).unwrap().root
                },
                {
                    "layer_id": "layer_00000000000000000000000000000002",
                    "path": head,
                    "format": "qcow2",
                    "integrity_root": null
                }
            ]
        });
        std::fs::write(
            runtime.parent().unwrap().join("root-disk.json"),
            serde_json::to_vec(&state).unwrap(),
        )
        .unwrap();

        let error =
            microsandbox_runtime::checkpoint::grow_stopped_root(&runtime, 8192).unwrap_err();
        let expected = microsandbox_image::checkpoint::layer_capacities(vec![
            microsandbox_image::checkpoint::CompactLayer {
                path: head.clone(),
                qcow2: true,
            },
        ])
        .unwrap_err();
        assert_eq!(error, expected.to_string());
        assert_eq!(std::fs::read(&base).unwrap(), vec![0; 4096]);
        assert_eq!(std::fs::read(&head).unwrap(), head_before);
        assert_eq!(
            std::fs::read(runtime.parent().unwrap().join("root-disk.json")).unwrap(),
            serde_json::to_vec(&state).unwrap()
        );
    }

    #[test]
    fn old_runtime_upper_grow_requires_explicit_restart() {
        let patch = SandboxModificationPatch {
            root_disk_size_mib: Some(8192),
            ..SandboxModificationPatch::default()
        };

        // CPU/memory resize capability alone does not advertise root growth.
        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Running,
            &oci_config_with_upper(4096),
            None,
            LiveControl {
                root_disk_grow: false,
                cpu_resize: true,
                memory_resize: true,
                secrets: true,
                ..Default::default()
            },
            false,
            patch.clone(),
            ModificationPolicy::NoRestart,
        );

        let PlannedChange::Config(change) = &plan.changes[0] else {
            panic!("expected config change");
        };
        assert_eq!(change.field, "root_disk_size");
        assert_eq!(change.disposition, ModificationDisposition::RequiresRestart);
        assert_eq!(
            change.reason.as_deref(),
            Some(UPPER_LIVE_RESIZE_UNAVAILABLE)
        );
        assert!(validate_apply_supported(&plan).is_err());

        // The restart policy makes the same change applicable.
        let restart_plan = build_plan(
            "api".to_string(),
            SandboxStatus::Running,
            &oci_config_with_upper(4096),
            None,
            LiveControl::default(),
            false,
            patch,
            ModificationPolicy::Restart,
        );
        assert!(validate_apply_supported(&restart_plan).is_ok());
        assert!(plan_requires_restart(&restart_plan));
    }

    #[test]
    fn owned_root_growth_uses_live_capability_but_respects_explicit_policies() {
        for root in [RootDisk::managed(512), RootDisk::flat(512)] {
            let config = oci_config_with_root_disk(root);
            for (policy, expected) in [
                (ModificationPolicy::NoRestart, ModificationDisposition::Live),
                (
                    ModificationPolicy::NextStart,
                    ModificationDisposition::NextStart,
                ),
                (
                    ModificationPolicy::Restart,
                    ModificationDisposition::RequiresRestart,
                ),
            ] {
                let plan = build_plan(
                    "grow".into(),
                    SandboxStatus::Running,
                    &config,
                    None,
                    LiveControl {
                        root_disk_grow: true,
                        cpu_resize: false,
                        memory_resize: false,
                        secrets: false,
                        ..Default::default()
                    },
                    false,
                    SandboxModificationPatch {
                        root_disk_size_mib: Some(1024),
                        ..Default::default()
                    },
                    policy,
                );
                assert!(plan.conflicts.is_empty());
                let PlannedChange::Config(change) = &plan.changes[0] else {
                    panic!("expected disk change")
                };
                assert_eq!(change.disposition, expected);
                assert!(validate_apply_supported(&plan).is_ok());
            }
        }
    }

    #[test]
    fn running_upper_grow_under_next_start_persists_desired_only() {
        let patch = SandboxModificationPatch {
            root_disk_size_mib: Some(8192),
            ..SandboxModificationPatch::default()
        };

        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Running,
            &oci_config_with_upper(4096),
            None,
            LiveControl::default(),
            false,
            patch,
            ModificationPolicy::NextStart,
        );

        let PlannedChange::Config(change) = &plan.changes[0] else {
            panic!("expected config change");
        };
        assert_eq!(change.disposition, ModificationDisposition::NextStart);
        assert_eq!(change.reason.as_deref(), Some(UPPER_GROWS_ON_NEXT_START));
        assert!(validate_apply_supported(&plan).is_ok());
    }

    #[test]
    fn upper_shrink_and_same_size_requests_conflict() {
        for (target_mib, expected) in [
            (2048, "shrink is not supported"),
            (4096, "only grow is supported"),
        ] {
            let patch = SandboxModificationPatch {
                root_disk_size_mib: Some(target_mib),
                ..SandboxModificationPatch::default()
            };

            let plan = build_plan(
                "api".to_string(),
                SandboxStatus::Stopped,
                &oci_config_with_upper(4096),
                None,
                LiveControl::default(),
                false,
                patch,
                ModificationPolicy::NoRestart,
            );

            assert!(plan.changes.is_empty());
            assert_eq!(plan.conflicts.len(), 1);
            assert_eq!(plan.conflicts[0].field, "root_disk_size");
            assert!(
                plan.conflicts[0].message.contains(expected),
                "unexpected conflict for {target_mib}: {}",
                plan.conflicts[0].message
            );
            assert!(validate_apply_supported(&plan).is_err());
        }
    }

    #[test]
    fn non_oci_rootfs_upper_change_conflicts() {
        let mut current = config(2, 1024);
        current.spec.image = RootfsSource::Bind {
            path: "/srv/rootfs".into(),
            follow_root_symlinks: false,
        };
        let patch = SandboxModificationPatch {
            root_disk_size_mib: Some(8192),
            ..SandboxModificationPatch::default()
        };

        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Stopped,
            &current,
            None,
            LiveControl::default(),
            false,
            patch.clone(),
            ModificationPolicy::NoRestart,
        );

        assert!(plan.changes.is_empty());
        assert_eq!(plan.conflicts.len(), 1);
        assert_eq!(plan.conflicts[0].field, "root_disk_size");
        assert!(plan.conflicts[0].message.contains("requires an OCI rootfs"));
        assert_eq!(root_disk_grow_target(&plan, &patch, &current), None);
    }

    #[test]
    fn unmaterialized_upper_default_compares_against_create_default() {
        // Configs that predate materialized defaults store no upper size; the
        // effective current size is the create-time default (4 GiB).
        let patch = SandboxModificationPatch {
            root_disk_size_mib: Some(2048),
            ..SandboxModificationPatch::default()
        };

        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Stopped,
            &config(2, 1024),
            None,
            LiveControl::default(),
            false,
            patch,
            ModificationPolicy::NoRestart,
        );

        assert_eq!(plan.conflicts.len(), 1);
        assert!(
            plan.conflicts[0]
                .message
                .contains("shrink is not supported")
        );
    }

    #[test]
    fn applying_upper_patch_updates_oci_config() {
        let mut config = oci_config_with_upper(4096);
        let patch = SandboxModificationPatch {
            root_disk_size_mib: Some(8192),
            ..SandboxModificationPatch::default()
        };

        config.apply_modification(&patch);

        assert_eq!(
            config.spec.image.oci_root_disk(),
            Some(&RootDisk::managed(8192))
        );
    }

    #[test]
    fn tmpfs_root_disk_resizes_any_direction_without_host_grow() {
        let current = oci_config_with_root_disk(RootDisk::tmpfs(1024));
        // Shrink is fine for tmpfs: the content is ephemeral.
        let patch = SandboxModificationPatch {
            root_disk_size_mib: Some(512),
            ..SandboxModificationPatch::default()
        };

        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Stopped,
            &current,
            None,
            LiveControl::default(),
            false,
            patch.clone(),
            ModificationPolicy::NoRestart,
        );

        assert!(plan.conflicts.is_empty());
        assert_eq!(plan.changes.len(), 1);
        let PlannedChange::Config(change) = &plan.changes[0] else {
            panic!("expected config change");
        };
        assert_eq!(change.field, "root_disk_size");
        // No host file to grow for a tmpfs root disk.
        assert_eq!(root_disk_grow_target(&plan, &patch, &current), None);
    }

    #[test]
    fn tmpfs_root_disk_resize_over_memory_conflicts() {
        // config() allocates 1024 MiB of guest memory.
        let current = oci_config_with_root_disk(RootDisk::tmpfs(512));
        let patch = SandboxModificationPatch {
            root_disk_size_mib: Some(2048),
            ..SandboxModificationPatch::default()
        };

        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Stopped,
            &current,
            None,
            LiveControl::default(),
            false,
            patch,
            ModificationPolicy::NoRestart,
        );

        assert!(plan.changes.is_empty());
        assert_eq!(plan.conflicts.len(), 1);
        assert!(
            plan.conflicts[0]
                .message
                .contains("must not exceed sandbox memory")
        );
    }

    #[test]
    fn disk_image_root_disk_resize_conflicts() {
        let current = oci_config_with_root_disk(RootDisk::DiskImage {
            path: "./scratch.img".into(),
            format: microsandbox_types::DiskImageFormat::Raw,
            fstype: None,
        });
        let patch = SandboxModificationPatch {
            root_disk_size_mib: Some(8192),
            ..SandboxModificationPatch::default()
        };

        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Stopped,
            &current,
            None,
            LiveControl::default(),
            false,
            patch,
            ModificationPolicy::NoRestart,
        );

        assert!(plan.changes.is_empty());
        assert_eq!(plan.conflicts.len(), 1);
        assert!(
            plan.conflicts[0]
                .message
                .contains("user-supplied disk image")
        );
    }

    #[test]
    fn label_dispositions_by_status_policy_and_snapshot() {
        let mut current = config(2, 1024);
        current.spec.labels.insert("team".into(), "old".into());
        let patch = SandboxModificationPatch {
            labels: vec![("team".into(), "new".into())],
            ..Default::default()
        };
        let running = SandboxStatus::Running;
        let draining = SandboxStatus::Draining;
        let default = ModificationPolicy::NoRestart;
        let restart = ModificationPolicy::Restart;
        let live = ModificationDisposition::Live;
        let requires_restart = ModificationDisposition::RequiresRestart;
        let next_start = ModificationDisposition::NextStart;
        let unsupported = ModificationDisposition::Unsupported;
        #[rustfmt::skip]
        let cases = [
            ("running default",     running,                 default,                       true,  live,             None,                                              true),
            ("running restart",     running,                 restart,                       true,  live,             None,                                              true),
            ("draining default",    draining,                default,                       true,  live,             None,                                              true),
            ("draining restart",    draining,                restart,                       true,  live,             None,                                              true),
            ("running no snapshot", running,                 default,                       false, requires_restart, Some(LIVE_LABEL_UPDATE_NEEDS_ACTIVE_CONFIG),      false),
            ("no snapshot restart", running,                 restart,                       false, requires_restart, Some(LIVE_LABEL_UPDATE_NEEDS_ACTIVE_CONFIG),      true),
            ("next start",          running,                 ModificationPolicy::NextStart, true,  next_start,       None,                                              true),
            ("starting",            SandboxStatus::Starting, default,                       true,  unsupported,      Some("cannot modify while sandbox is starting"), false),
            ("paused",              SandboxStatus::Paused,   default,                       true,  unsupported,      Some("cannot modify while sandbox is paused"),   false),
        ];

        for (name, status, policy, has_active, disposition, reason, apply_ok) in cases {
            let plan = build_plan(
                "api".into(),
                status,
                &current,
                has_active.then_some(&current),
                LiveControl::default(),
                false,
                patch.clone(),
                policy,
            );

            let PlannedChange::Config(change) = &plan.changes[0] else {
                panic!("{name}: expected config change");
            };
            assert_eq!(change.disposition, disposition, "{name}");
            assert_eq!(change.reason.as_deref(), reason, "{name}");
            assert_eq!(validate_apply_supported(&plan).is_ok(), apply_ok, "{name}");
        }
    }

    #[test]
    fn label_plan_reconciles_saved_and_active() {
        #[rustfmt::skip]
        let cases = [
            ("set saved only",                    false, (Some("saved"), None),           Some(ChangeKind::Added),   None),
            ("set active only",                   false, (None, Some("old")),             Some(ChangeKind::Updated), Some("key=old")),
            ("set both differing",                false, (Some("saved"), Some("old")),    Some(ChangeKind::Updated), Some("key=old")),
            ("set saved matches, active differs", false, (Some("x"), Some("old")),        Some(ChangeKind::Updated), Some("key=old")),
            ("set active matches, saved differs", false, (Some("saved"), Some("x")),      Some(ChangeKind::Updated), Some("key=saved")),
            ("set both equal",                    false, (Some("x"), Some("x")),          None,                      None),
            ("remove saved only",                 true,  (Some("saved"), None),           Some(ChangeKind::Removed), Some("key=saved")),
            ("remove active only",                true,  (None, Some("active")),          Some(ChangeKind::Removed), Some("key=active")),
            ("remove both differing",             true,  (Some("saved"), Some("active")), Some(ChangeKind::Removed), Some("key=active")),
            ("remove both absent",                true,  (None, None),                    None,                      None),
        ];
        for (name, remove, (saved, active), kind, before) in cases {
            let mut desired = config(2, 1024);
            if let Some(value) = saved {
                desired.spec.labels.insert("key".into(), value.into());
            }
            let mut active_config = config(2, 1024);
            if let Some(value) = active {
                active_config.spec.labels.insert("key".into(), value.into());
            }
            let mut patch = SandboxModificationPatch::default();
            if remove {
                patch.labels_remove.push("key".into());
            } else {
                patch.labels.push(("key".into(), "x".into()));
            }

            let plan = build_plan(
                "api".into(),
                SandboxStatus::Running,
                &desired,
                Some(&active_config),
                LiveControl::default(),
                false,
                patch,
                ModificationPolicy::NoRestart,
            );

            let Some(kind) = kind else {
                assert!(plan.changes.is_empty(), "{name}");
                continue;
            };
            let [PlannedChange::Config(change)] = plan.changes.as_slice() else {
                panic!("{name}: expected one config change");
            };
            assert_eq!(change.change, kind, "{name}");
            assert_eq!(change.before.as_deref(), before, "{name}");
            let after = (!remove).then_some("key=x");
            assert_eq!(change.after.as_deref(), after, "{name}");
        }
    }

    #[test]
    fn mixed_label_and_env_changes_follow_patch_policy() {
        let current = config(2, 1024);
        let patch = SandboxModificationPatch {
            env: vec![EnvVar::new("MODE", "prod")],
            labels: vec![("team".into(), "new".into())],
            ..Default::default()
        };

        for (policy, env, label, apply_allowed, restart) in [
            (
                ModificationPolicy::NoRestart,
                ModificationDisposition::Live,
                ModificationDisposition::Live,
                true,
                false,
            ),
            (
                ModificationPolicy::Restart,
                ModificationDisposition::RequiresRestart,
                ModificationDisposition::Live,
                true,
                true,
            ),
            (
                ModificationPolicy::NextStart,
                ModificationDisposition::NextStart,
                ModificationDisposition::NextStart,
                true,
                false,
            ),
        ] {
            let plan = build_plan(
                "api".into(),
                SandboxStatus::Running,
                &current,
                Some(&current),
                LiveControl::default(),
                false,
                patch.clone(),
                policy,
            );
            let dispositions = plan
                .changes
                .iter()
                .map(|change| match change {
                    PlannedChange::Config(change) => (change.field.as_str(), change.disposition),
                    PlannedChange::Secret(_) => panic!("expected config change"),
                })
                .collect::<Vec<_>>();

            assert_eq!(dispositions, vec![(ENV_FIELD, env), (LABEL_FIELD, label)]);
            assert_eq!(validate_apply_supported(&plan).is_ok(), apply_allowed);
            assert_eq!(plan_requires_restart(&plan), restart);
        }
    }

    #[test]
    fn stopped_env_label_workdir_changes_are_next_start() {
        let patch = SandboxModificationPatch {
            env: vec![EnvVar::new("MODE", "prod")],
            env_remove: vec!["EXTRA".to_string()],
            labels: vec![("team".to_string(), "infra".to_string())],
            labels_remove: vec!["old".to_string()],
            workdir: Some("/srv".to_string()),
            ..SandboxModificationPatch::default()
        };

        let mut current = config(2, 1024);
        current.spec.env.push(EnvVar::new("EXTRA", "1"));
        current
            .spec
            .labels
            .insert("old".to_string(), "x".to_string());

        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Stopped,
            &current,
            None,
            LiveControl::default(),
            false,
            patch,
            ModificationPolicy::NoRestart,
        );

        assert_eq!(plan.changes.len(), 5);
        assert!(plan.conflicts.is_empty());
        for change in plan.changes {
            let PlannedChange::Config(change) = change else {
                panic!("expected config change");
            };
            assert_eq!(change.disposition, ModificationDisposition::NextStart);
            assert!(change.reason.is_none());
        }
    }

    #[test]
    fn spec_change_kinds_follow_current_config() {
        let mut current = config(2, 1024);
        current.spec.env = vec![EnvVar::new("MODE", "dev"), EnvVar::new("EXTRA", "1")];
        current
            .spec
            .labels
            .insert("team".to_string(), "infra".to_string());
        current.spec.runtime.workdir = Some("/app".to_string());

        let patch = SandboxModificationPatch {
            env: vec![EnvVar::new("MODE", "prod"), EnvVar::new("NEW", "1")],
            env_remove: vec!["EXTRA".to_string(), "MISSING".to_string()],
            labels: vec![("tier".to_string(), "gold".to_string())],
            labels_remove: vec!["team".to_string()],
            workdir: Some("/srv".to_string()),
            ..SandboxModificationPatch::default()
        };

        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Stopped,
            &current,
            None,
            LiveControl::default(),
            false,
            patch,
            ModificationPolicy::NoRestart,
        );

        let rows: Vec<(&str, ChangeKind, Option<&str>, Option<&str>)> = plan
            .changes
            .iter()
            .map(|change| {
                let PlannedChange::Config(change) = change else {
                    panic!("expected config change");
                };
                (
                    change.field.as_str(),
                    change.change,
                    change.before.as_deref(),
                    change.after.as_deref(),
                )
            })
            .collect();

        assert_eq!(
            rows,
            vec![
                (
                    "env",
                    ChangeKind::Updated,
                    Some("MODE=dev"),
                    Some("MODE=prod")
                ),
                ("env", ChangeKind::Added, None, Some("NEW=1")),
                ("env", ChangeKind::Removed, Some("EXTRA=1"), None),
                ("label", ChangeKind::Added, None, Some("tier=gold")),
                ("label", ChangeKind::Removed, Some("team=infra"), None),
                ("workdir", ChangeKind::Updated, Some("/app"), Some("/srv")),
            ]
        );
    }

    #[test]
    fn running_spec_changes_warn_once_per_exec_default_field_by_policy() {
        let current = config(2, 1024);
        let patch = SandboxModificationPatch {
            env: vec![EnvVar::new("MODE", "prod"), EnvVar::new("NEW", "1")],
            workdir: Some("/srv".to_string()),
            labels: vec![("tier".to_string(), "gold".to_string())],
            ..SandboxModificationPatch::default()
        };

        for (policy, message) in [
            (
                ModificationPolicy::NoRestart,
                LIVE_EXEC_DEFAULTS_NEW_COMMANDS_ONLY,
            ),
            (ModificationPolicy::Restart, FUTURE_EXECS_ONLY),
            (ModificationPolicy::NextStart, NEXT_START_EXEC_DEFAULTS),
        ] {
            let plan = build_plan(
                "api".to_string(),
                SandboxStatus::Running,
                &current,
                Some(&current),
                LiveControl::default(),
                false,
                patch.clone(),
                policy,
            );

            let warnings: Vec<(&str, &str)> = plan
                .warnings
                .iter()
                .map(|warning| (warning.field.as_str(), warning.message.as_str()))
                .collect();
            // One warning per field: env is deduplicated, labels are excluded.
            assert_eq!(
                warnings,
                vec![(ENV_FIELD, message), (WORKDIR_FIELD, message)],
                "{policy:?}"
            );
        }
    }

    #[test]
    fn future_exec_warning_skips_stopped_sandboxes_and_refused_changes() {
        let current = config(2, 1024);
        let patch = SandboxModificationPatch {
            env: vec![EnvVar::new("MODE", "prod")],
            workdir: Some("/srv".to_string()),
            ..SandboxModificationPatch::default()
        };

        let cases = [
            (SandboxStatus::Stopped, ModificationPolicy::NextStart),
            (SandboxStatus::Stopped, ModificationPolicy::Restart),
            // Without an active configuration the default policy refuses them.
            (SandboxStatus::Running, ModificationPolicy::NoRestart),
        ];
        for (status, policy) in cases {
            let plan = build_plan(
                "api".to_string(),
                status,
                &current,
                None,
                LiveControl::default(),
                false,
                patch.clone(),
                policy,
            );

            assert!(
                plan.warnings.is_empty(),
                "unexpected future-exec warning for {status:?} under {policy:?}"
            );
        }
    }

    #[test]
    fn applying_env_label_workdir_patch_mutates_config() {
        let mut current = config(2, 1024);
        current.spec.env = vec![EnvVar::new("MODE", "dev"), EnvVar::new("EXTRA", "1")];
        current
            .spec
            .labels
            .insert("team".to_string(), "infra".to_string());
        let patch = SandboxModificationPatch {
            env: vec![EnvVar::new("MODE", "prod"), EnvVar::new("NEW", "1")],
            env_remove: vec!["EXTRA".to_string()],
            labels: vec![("tier".to_string(), "gold".to_string())],
            labels_remove: vec!["team".to_string()],
            workdir: Some("/srv".to_string()),
            ..SandboxModificationPatch::default()
        };

        current.apply_modification(&patch);

        assert_eq!(
            current.spec.env,
            vec![EnvVar::new("MODE", "prod"), EnvVar::new("NEW", "1")]
        );
        assert_eq!(
            current.spec.labels.get("tier").map(String::as_str),
            Some("gold")
        );
        assert!(!current.spec.labels.contains_key("team"));
        assert_eq!(current.spec.runtime.workdir.as_deref(), Some("/srv"));
    }

    fn bind_mount(guest: &str, host: &str, readonly: bool) -> VolumeMount {
        let mut mount = MountBuilder::new(guest).bind(host);
        if readonly {
            mount = mount.readonly();
        }
        mount.build().unwrap()
    }

    fn owned_mount(guest: &str) -> VolumeMount {
        MountBuilder::new(guest).owned().build().unwrap()
    }

    fn config_with_mounts(mounts: Vec<VolumeMount>) -> SandboxConfig {
        let mut config = config(2, 1024);
        config.spec.mounts = mounts;
        config
    }

    fn mount_plan(
        status: SandboxStatus,
        policy: ModificationPolicy,
        config: &SandboxConfig,
        patch: SandboxModificationPatch,
    ) -> SandboxModificationPlan {
        build_plan(
            "api".to_string(),
            status,
            config,
            None,
            LiveControl::default(),
            false,
            patch,
            policy,
        )
    }

    fn mount_guests(config: &SandboxConfig) -> Vec<&str> {
        config.spec.mounts.iter().map(VolumeMount::guest).collect()
    }

    #[test]
    fn mount_changes_follow_the_restart_required_policy_matrix() {
        let config = config_with_mounts(vec![bind_mount("/opt/old", "/host/old", false)]);
        let patch = SandboxModificationPatch {
            mounts: vec![bind_mount("/opt/apps", "/host/apps", true)],
            mounts_remove: vec!["/opt/old".to_string()],
            ..SandboxModificationPatch::default()
        };

        for (status, policy, expected) in [
            (
                SandboxStatus::Running,
                ModificationPolicy::NoRestart,
                ModificationDisposition::RequiresRestart,
            ),
            (
                SandboxStatus::Running,
                ModificationPolicy::Restart,
                ModificationDisposition::RequiresRestart,
            ),
            (
                SandboxStatus::Running,
                ModificationPolicy::NextStart,
                ModificationDisposition::NextStart,
            ),
            (
                SandboxStatus::Stopped,
                ModificationPolicy::NoRestart,
                ModificationDisposition::NextStart,
            ),
        ] {
            let plan = mount_plan(status, policy, &config, patch.clone());

            assert!(plan.conflicts.is_empty(), "{:?}", plan.conflicts);
            assert_eq!(plan.changes.len(), 2);
            for change in &plan.changes {
                let PlannedChange::Config(change) = change else {
                    panic!("expected config change");
                };
                assert_eq!(change.field, "mount");
                assert_eq!(change.disposition, expected);
            }
            // A running sandbox under the default policy rejects the whole patch.
            assert_eq!(
                validate_apply_supported(&plan).is_err(),
                expected == ModificationDisposition::RequiresRestart
                    && policy == ModificationPolicy::NoRestart
            );
        }
    }

    #[test]
    fn restart_activates_mounts_staged_for_the_next_start() {
        // An earlier next-start modification saved these mounts; the VM still runs the old ones.
        let mut running = config_with_mounts(vec![bind_mount("/opt/data", "/host/data", false)]);
        *guest_of(&mut running.spec.mounts[0]) = "/opt/data/".into();
        let mut saved = config_with_mounts(vec![
            bind_mount("/opt/data", "/host/data", true),
            bind_mount("/opt/apps", "/host/apps", false),
        ]);
        *guest_of(&mut saved.spec.mounts[0]) = "/opt/data/".into();
        let patch = SandboxModificationPatch {
            mounts: vec![
                bind_mount("/opt/data", "/host/data", true),
                bind_mount("/opt/apps/", "/host/apps", false),
            ],
            ..SandboxModificationPatch::default()
        };
        let plan = |status, policy, active: &SandboxConfig| {
            build_plan(
                "api".to_string(),
                status,
                &saved,
                Some(active),
                LiveControl::default(),
                false,
                patch.clone(),
                policy,
            )
        };

        let restart = plan(
            SandboxStatus::Running,
            ModificationPolicy::Restart,
            &running,
        );
        let staged = plan(
            SandboxStatus::Running,
            ModificationPolicy::NextStart,
            &running,
        );
        let stopped = plan(
            SandboxStatus::Stopped,
            ModificationPolicy::Restart,
            &running,
        );
        let active = plan(SandboxStatus::Running, ModificationPolicy::Restart, &saved);

        assert!(restart.conflicts.is_empty(), "{:?}", restart.conflicts);
        let changes: Vec<_> = restart
            .changes
            .iter()
            .map(|change| {
                let PlannedChange::Config(change) = change else {
                    panic!("expected config change");
                };
                assert_eq!(change.disposition, ModificationDisposition::RequiresRestart);
                (change.change, change.before.clone(), change.after.clone())
            })
            .collect();
        assert_eq!(
            changes,
            [
                (
                    ChangeKind::Updated,
                    Some("/opt/data: bind /host/data (rw)".into()),
                    Some("/opt/data: bind /host/data (ro)".into()),
                ),
                (
                    ChangeKind::Added,
                    None,
                    Some(format_mount(&saved.spec.mounts[1])),
                ),
            ]
        );
        assert!(plan_requires_restart(&restart));
        // Repeated next-start saves, stopped sandboxes, and a VM already running the
        // mounts have nothing to activate.
        for plan in [staged, stopped, active] {
            assert!(plan.changes.is_empty(), "{:?}", plan.changes);
        }
    }

    #[test]
    fn restart_activates_mount_removals_staged_for_the_next_start() {
        // An earlier next-start modification removed `/opt/old`; the VM still mounts it.
        let mut running = config_with_mounts(vec![bind_mount("/opt/old", "/host/old", false)]);
        *guest_of(&mut running.spec.mounts[0]) = "/opt/old/".into();
        let saved = config_with_mounts(Vec::new());
        let patch = SandboxModificationPatch {
            mounts_remove: vec!["/opt/old/".to_string()],
            ..SandboxModificationPatch::default()
        };
        let plan = |status, policy, active: &SandboxConfig| {
            build_plan(
                "api".to_string(),
                status,
                &saved,
                Some(active),
                LiveControl::default(),
                false,
                patch.clone(),
                policy,
            )
        };

        let restart = plan(
            SandboxStatus::Running,
            ModificationPolicy::Restart,
            &running,
        );

        assert!(restart.conflicts.is_empty(), "{:?}", restart.conflicts);
        let [PlannedChange::Config(change)] = restart.changes.as_slice() else {
            panic!("expected one config change: {:?}", restart.changes);
        };
        assert_eq!(change.change, ChangeKind::Removed);
        assert_eq!(
            change.before.as_deref(),
            Some(format_mount(&running.spec.mounts[0]).as_str())
        );
        assert_eq!(change.disposition, ModificationDisposition::RequiresRestart);
        // Setting the same path is still refused as an overlap.
        let mut overlapping = patch.clone();
        overlapping.mounts = vec![bind_mount("/opt/old", "/host/new", false)];
        let overlap = build_plan(
            "api".to_string(),
            SandboxStatus::Running,
            &saved,
            Some(&running),
            LiveControl::default(),
            false,
            overlapping.clone(),
            ModificationPolicy::Restart,
        );
        assert!(
            overlap.conflicts[0]
                .message
                .contains("both set and removed"),
            "{:?}",
            overlap.conflicts
        );
        assert!(
            staged_mount_removals(
                SandboxStatus::Running,
                &saved,
                Some(&running),
                &overlapping,
                ModificationPolicy::Restart,
            )
            .is_empty()
        );
        let duplicate = SandboxModificationPatch {
            mounts_remove: vec!["/opt/old".into(), "/opt/old/".into()],
            ..Default::default()
        };
        for saved in [&running, &saved] {
            let plan = build_plan(
                "api".into(),
                SandboxStatus::Running,
                saved,
                Some(&running),
                LiveControl::default(),
                false,
                duplicate.clone(),
                ModificationPolicy::Restart,
            );
            assert!(plan.changes.is_empty(), "{:?}", plan.changes);
            let [conflict] = plan.conflicts.as_slice() else {
                panic!("expected one mount conflict: {:?}", plan.conflicts);
            };
            assert!(conflict.message.contains("removed more than once"));
        }

        // Without a restart of the running VM there is nothing left to remove.
        for plan in [
            plan(
                SandboxStatus::Running,
                ModificationPolicy::NextStart,
                &running,
            ),
            plan(
                SandboxStatus::Stopped,
                ModificationPolicy::Restart,
                &running,
            ),
            plan(SandboxStatus::Running, ModificationPolicy::Restart, &saved),
        ] {
            assert!(plan.changes.is_empty(), "{:?}", plan.changes);
            assert!(
                plan.conflicts[0].message.contains("no mount at /opt/old"),
                "{:?}",
                plan.conflicts
            );
        }
    }

    #[test]
    fn mount_plans_show_every_changed_option() {
        let bind = || MountBuilder::new("/data").bind("/host/data");
        let tmpfs = || MountBuilder::new("/scratch").tmpfs();
        let disk = || {
            MountBuilder::new("/disk")
                .disk("/host/data.img")
                .format(DiskImageFormat::Raw)
        };
        let config = config_with_mounts(vec![
            bind().build().unwrap(),
            tmpfs().build().unwrap(),
            disk().build().unwrap(),
        ]);
        let replacements = [
            bind().noexec(),
            bind().nosuid(),
            bind().nodev(),
            bind().owner(1000, 1000),
            bind().quota(64),
            bind().stat_virtualization(StatVirtualization::Relaxed),
            bind().host_permissions(HostPermissions::Mirror),
            bind().follow_root_symlinks(true),
            tmpfs().size(64),
            disk().format(DiskImageFormat::Qcow2),
            disk().fstype("ext4"),
        ];

        for replacement in replacements {
            let replacement = replacement.build().unwrap();
            let rendered = format_mount(&replacement);
            let patch = SandboxModificationPatch {
                mounts: vec![replacement],
                ..SandboxModificationPatch::default()
            };

            let plan = mount_plan(
                SandboxStatus::Stopped,
                ModificationPolicy::NextStart,
                &config,
                patch,
            );

            assert!(
                plan.conflicts.is_empty(),
                "{rendered}: {:?}",
                plan.conflicts
            );
            let [PlannedChange::Config(change)] = plan.changes.as_slice() else {
                panic!("{rendered}: expected one config change");
            };
            assert_eq!(change.change, ChangeKind::Updated, "{rendered}");
            assert_ne!(change.before, change.after, "{rendered}");
        }
    }

    #[test]
    fn mount_plans_render_every_setting_on_one_line() {
        let mount = MountBuilder::new("/data")
            .bind("/host/data")
            .readonly()
            .noexec()
            .nosuid()
            .nodev()
            .owner(1000, 1001)
            .stat_virtualization(StatVirtualization::Relaxed)
            .host_permissions(HostPermissions::Mirror)
            .follow_root_symlinks(true)
            .quota(64)
            .build()
            .unwrap();

        let rendered = format_mount(&mount);
        let plain = format_mount(&bind_mount("/data", "/host/data", false));

        assert_eq!(
            rendered,
            "/data: bind /host/data (ro,noexec,nosuid,nodev,uid=1000,gid=1001,stat-virt=relaxed,host-perms=mirror,follow-root-symlinks,quota=64MiB)"
        );
        assert_eq!(plain, "/data: bind /host/data (rw)");
    }

    #[test]
    fn applying_mount_patch_adds_replaces_and_removes_by_guest_path() {
        let mut config = config_with_mounts(vec![
            bind_mount("/opt/keep", "/host/keep", false),
            bind_mount("/opt/replace", "/host/before", false),
            bind_mount("/opt/drop", "/host/drop", false),
        ]);
        let patch = SandboxModificationPatch {
            mounts: vec![
                bind_mount("/opt/replace/", "/host/after", true),
                bind_mount("/opt/new", "/host/new", false),
            ],
            mounts_remove: vec!["/opt/drop".to_string()],
            ..SandboxModificationPatch::default()
        };

        let plan = mount_plan(
            SandboxStatus::Stopped,
            ModificationPolicy::NoRestart,
            &config,
            patch.clone(),
        );
        let kinds: Vec<_> = plan
            .changes
            .iter()
            .map(|change| match change {
                PlannedChange::Config(change) => change.change,
                PlannedChange::Secret(_) => panic!("unexpected secret change"),
            })
            .collect();

        assert_eq!(
            kinds,
            vec![ChangeKind::Updated, ChangeKind::Added, ChangeKind::Removed]
        );

        apply_mount_patch_to_config(&mut config, &patch).unwrap();
        let replaced = config
            .spec
            .mounts
            .iter()
            .find(|mount| mount.guest() == "/opt/replace")
            .unwrap();

        assert_eq!(
            mount_guests(&config),
            vec!["/opt/keep", "/opt/new", "/opt/replace"]
        );
        assert!(matches!(
            replaced,
            VolumeMount::Bind { host, options, .. }
                if host == Path::new("/host/after") && options.readonly
        ));
    }

    #[test]
    fn modified_mounts_survive_a_rebuild_from_saved_overrides() {
        let mut config = config_with_mounts(vec![bind_mount("/opt/old", "/host/old", false)]);
        config.spec.image = RootfsSource::oci("alpine");
        let mut options = SandboxConfigPatch::new();
        options.spec.mounts = Some(config.spec.mounts.clone());
        config.caller_config_overrides = Some(Box::new(options));
        let patch = SandboxModificationPatch {
            mounts: vec![bind_mount("/opt/new", "/host/new", false)],
            mounts_remove: vec!["/opt/old".to_string()],
            ..SandboxModificationPatch::default()
        };

        apply_mount_patch_to_config(&mut config, &patch).unwrap();
        let resolved = serde_json::to_string(&config).unwrap();
        let stored = config
            .caller_config_overrides_json(&resolved)
            .unwrap()
            .unwrap();
        let config = SandboxConfig::from_stored(&resolved, Some(&stored)).unwrap();
        let rebuilt = SandboxBuilder::from(config).finish(None, None).unwrap();

        assert_eq!(mount_guests(&rebuilt), vec!["/opt/new"]);
    }

    #[test]
    fn saved_binds_with_non_canonical_guest_paths_are_not_reported_as_changed() {
        let mut saved = bind_mount("/data", "/host/data", false);
        *guest_of(&mut saved) = "/data/".to_string();
        let unrelated = SandboxModificationPatch {
            env: vec![EnvVar::new("MODE", "test")],
            ..SandboxModificationPatch::default()
        };
        let added = SandboxModificationPatch {
            mounts: vec![bind_mount("/new", "/host/new", false)],
            ..SandboxModificationPatch::default()
        };

        let unrelated_changes = changed_bind_mounts(std::slice::from_ref(&saved), None, &unrelated);
        let added_changes = changed_bind_mounts(std::slice::from_ref(&saved), None, &added);

        assert!(unrelated_changes.is_empty(), "{unrelated_changes:?}");
        assert_eq!(
            added_changes
                .iter()
                .map(VolumeMount::guest)
                .collect::<Vec<_>>(),
            vec!["/new"]
        );
    }

    #[test]
    fn saved_mounts_with_non_canonical_guest_paths_can_be_replaced_or_removed() {
        let mut saved = bind_mount("/data", "/host/before", false);
        *guest_of(&mut saved) = "/data/".to_string();
        let config = config_with_mounts(vec![saved]);
        let cases = [
            (
                SandboxModificationPatch {
                    mounts: vec![bind_mount("/data", "/host/after", false)],
                    ..SandboxModificationPatch::default()
                },
                ChangeKind::Updated,
                vec!["/data"],
            ),
            (
                SandboxModificationPatch {
                    mounts_remove: vec!["/data".to_string()],
                    ..SandboxModificationPatch::default()
                },
                ChangeKind::Removed,
                vec![],
            ),
        ];

        for (patch, kind, guests) in cases {
            let plan = mount_plan(
                SandboxStatus::Stopped,
                ModificationPolicy::NoRestart,
                &config,
                patch.clone(),
            );
            let mut applied = config.clone();
            apply_mount_patch_to_config(&mut applied, &patch).unwrap();

            assert!(plan.conflicts.is_empty(), "{:?}", plan.conflicts);
            assert!(matches!(
                plan.changes.as_slice(),
                [PlannedChange::Config(change)] if change.change == kind
            ));
            assert_eq!(mount_guests(&applied), guests);
        }

        let mut unchanged = config;
        let patch = SandboxModificationPatch {
            mounts: vec![bind_mount("/data", "/host/before", false)],
            env: vec![EnvVar::new("MODE", "production")],
            ..Default::default()
        };

        unchanged.apply_modification(&patch);
        apply_mount_patch_to_config(&mut unchanged, &patch).unwrap();

        assert_eq!(mount_guests(&unchanged), ["/data/"]);
        assert!(
            unchanged
                .caller_config_overrides
                .as_ref()
                .is_none_or(|overrides| overrides.spec.mounts.is_none())
        );
    }

    #[test]
    fn owned_volumes_cannot_be_added_replaced_or_removed() {
        let config = config_with_mounts(vec![owned_mount("/data")]);
        let cases = [
            (
                SandboxModificationPatch {
                    mounts: vec![owned_mount("/scratch")],
                    ..SandboxModificationPatch::default()
                },
                "owned volumes are created with the sandbox",
            ),
            (
                SandboxModificationPatch {
                    mounts: vec![bind_mount("/data", "/host/data", false)],
                    ..SandboxModificationPatch::default()
                },
                "cannot be replaced",
            ),
            (
                SandboxModificationPatch {
                    mounts_remove: vec!["/data".to_string()],
                    ..SandboxModificationPatch::default()
                },
                "cannot be removed",
            ),
        ];

        for (patch, expected) in cases {
            let plan = mount_plan(
                SandboxStatus::Stopped,
                ModificationPolicy::NoRestart,
                &config,
                patch.clone(),
            );
            let mut applied = config.clone();
            let applied_result = apply_mount_patch_to_config(&mut applied, &patch);

            assert!(plan.changes.is_empty());
            assert_eq!(plan.conflicts.len(), 1);
            assert!(
                plan.conflicts[0].message.contains(expected),
                "{}",
                plan.conflicts[0].message
            );
            assert!(applied_result.is_err());
            assert_eq!(mount_guests(&applied), vec!["/data"]);
        }
    }

    #[test]
    fn mount_patch_is_validated_like_create() {
        let config = config_with_mounts(vec![bind_mount("/opt/apps", "/host/apps", true)]);
        let cases = [
            (
                SandboxModificationPatch {
                    mounts: vec![VolumeMount::Tmpfs {
                        guest: "opt/relative".to_string(),
                        size_mib: None,
                        options: Default::default(),
                    }],
                    ..SandboxModificationPatch::default()
                },
                "must be absolute",
            ),
            (
                SandboxModificationPatch {
                    mounts: vec![
                        bind_mount("/opt/new", "/host/a", false),
                        bind_mount("/opt/new/", "/host/b", false),
                    ],
                    ..SandboxModificationPatch::default()
                },
                "set more than once",
            ),
            (
                SandboxModificationPatch {
                    mounts: vec![bind_mount("/opt/new", "/host/a", false)],
                    mounts_remove: vec!["/opt/new".to_string()],
                    ..SandboxModificationPatch::default()
                },
                "both set and removed",
            ),
            (
                SandboxModificationPatch {
                    mounts_remove: vec!["/opt/nothing".to_string()],
                    ..SandboxModificationPatch::default()
                },
                "no mount at /opt/nothing",
            ),
        ];

        for (patch, expected) in cases {
            let plan = mount_plan(
                SandboxStatus::Stopped,
                ModificationPolicy::NoRestart,
                &config,
                patch,
            );

            assert_eq!(plan.conflicts.len(), 1, "{expected}");
            assert_eq!(plan.conflicts[0].field, "mount");
            assert!(
                plan.conflicts[0].message.contains(expected),
                "{}",
                plan.conflicts[0].message
            );
            assert!(plan.changes.is_empty());
            assert!(validate_apply_supported(&plan).is_err());
        }

        // An identical mount is a no-op, not a change.
        let noop = mount_plan(
            SandboxStatus::Running,
            ModificationPolicy::NoRestart,
            &config,
            SandboxModificationPatch {
                mounts: vec![bind_mount("/opt/apps", "/host/apps", true)],
                ..SandboxModificationPatch::default()
            },
        );

        assert!(noop.changes.is_empty() && noop.conflicts.is_empty());
    }

    #[tokio::test]
    async fn apply_refuses_missing_mount_sources_and_keeps_the_config() {
        let temp = tempdir().unwrap();
        let local = LocalContext::builder()
            .config_path(temp.path().join("home").join("config.json"))
            .managed_config_path(temp.path().join("home").join("managed.json"))
            .home(temp.path().join("home"))
            .build()
            .unwrap();
        let backend: Arc<dyn Context> = Arc::new(local);
        let current = config(2, 1024);
        insert_stopped_sandbox(&backend, &current).await;
        let named = MountBuilder::new("/vol").named("nope").build().unwrap();
        let missing = temp.path().join("missing");
        let patch = SandboxModificationPatch {
            mounts: vec![named, bind_mount("/gone", missing.to_str().unwrap(), false)],
            ..SandboxModificationPatch::default()
        };

        let name = current.spec.name.clone();
        let builder = || {
            SandboxModificationBuilder::new(backend.clone(), name.clone())
                .next_start()
                .with_patch(patch.clone())
        };
        let plan = builder().dry_run().await.unwrap();
        let error = builder().apply().await.unwrap_err().to_string();
        let handle = backend
            .sandbox_ops()
            .get(backend.clone(), &name)
            .await
            .unwrap();

        assert_eq!(plan.conflicts.len(), 2, "{:?}", plan.conflicts);
        assert!(error.contains("volume nope does not exist"), "{error}");
        assert!(handle.config().unwrap().spec.mounts.is_empty());
    }

    #[tokio::test]
    async fn restart_apply_named_volume_guard_blocks_volume_removal() {
        let temp = tempdir().unwrap();
        let local = LocalContext::builder()
            .config_path(temp.path().join("home").join("config.json"))
            .managed_config_path(temp.path().join("home").join("managed.json"))
            .home(temp.path().join("home"))
            .build()
            .unwrap();
        let backend: Arc<dyn Context> = Arc::new(local);
        let local = backend.as_local().unwrap();
        insert_directory_volume(local, "data").await;
        let mut target = config(2, 1024);
        target.spec.mounts = vec![MountBuilder::new("/vol").named("data").build().unwrap()];

        let guard = lock_named_volumes(local, &target, None).await.unwrap();
        let mut removal = Box::pin(crate::volume::remove_local(backend.clone(), "data"));
        let blocked_removal =
            tokio::time::timeout(Duration::from_millis(100), removal.as_mut()).await;

        assert!(
            blocked_removal.is_err(),
            "volume removal ran while the restart held the volume lock"
        );

        // Releasing the guard allows the pending removal to finish.
        drop(guard);
        tokio::time::timeout(Duration::from_secs(2), removal)
            .await
            .expect("removal did not resume after the guard dropped")
            .unwrap();

        // Lock acquisition fails after the volume has been removed.
        assert!(lock_named_volumes(local, &target, None).await.is_err());
    }

    #[tokio::test]
    async fn restart_named_volume_guard_covers_the_previous_config() {
        let temp = tempdir().unwrap();
        let local = LocalContext::builder()
            .config_path(temp.path().join("home").join("config.json"))
            .managed_config_path(temp.path().join("home").join("managed.json"))
            .home(temp.path().join("home"))
            .build()
            .unwrap();
        let backend: Arc<dyn Context> = Arc::new(local);
        let local = backend.as_local().unwrap();
        for name in ["data", "logs"] {
            insert_directory_volume(local, name).await;
        }

        // The change replaces the mount of `data` with one of `logs`.
        let mut previous = config(2, 1024);
        previous.spec.mounts = vec![MountBuilder::new("/vol").named("data").build().unwrap()];
        let mut prospective = config(2, 1024);
        prospective.spec.mounts = vec![MountBuilder::new("/vol").named("logs").build().unwrap()];

        let guard = lock_named_volumes(local, &prospective, Some(&previous))
            .await
            .unwrap();
        let mut previous_removal = Box::pin(crate::volume::remove_local(backend.clone(), "data"));
        let mut prospective_removal =
            Box::pin(crate::volume::remove_local(backend.clone(), "logs"));
        let blocked_previous =
            tokio::time::timeout(Duration::from_millis(100), previous_removal.as_mut()).await;
        let blocked_prospective =
            tokio::time::timeout(Duration::from_millis(100), prospective_removal.as_mut()).await;

        assert!(
            blocked_previous.is_err(),
            "the previous config's volume was removed during the restart"
        );
        assert!(
            blocked_prospective.is_err(),
            "the new config's volume was removed during the restart"
        );

        // Releasing the guard allows both pending removals to finish.
        drop(guard);
        tokio::time::timeout(Duration::from_secs(2), previous_removal)
            .await
            .expect("removal did not resume after the guard dropped")
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), prospective_removal)
            .await
            .expect("removal did not resume after the guard dropped")
            .unwrap();
    }

    #[tokio::test]
    async fn restart_apply_refuses_within_the_bound_when_the_transition_guard_is_held() {
        let temp = tempdir().unwrap();
        let local = LocalContext::builder()
            .config_path(temp.path().join("home").join("config.json"))
            .managed_config_path(temp.path().join("home").join("managed.json"))
            .home(temp.path().join("home"))
            .build()
            .unwrap();
        let backend: Arc<dyn Context> = Arc::new(local);
        let local = backend.as_local().unwrap();
        insert_directory_volume(local, "data").await;
        let current = config(2, 1024);
        let name = current.spec.name.clone();
        insert_sandbox(&backend, &current, SandboxStatus::Running).await;
        let named = MountBuilder::new("/vol").named("data").build().unwrap();
        let record = backend
            .sandbox_ops()
            .get(backend.clone(), &name)
            .await
            .unwrap();
        let binding = Arc::new(crate::sandbox::state::SandboxBinding::default());
        let preparation = binding.preparation.lock().await;

        let transition =
            LocalContext::acquire_sandbox_transition_guard(&local.config().run_dir(), &name)
                .await
                .unwrap();
        let mut apply = Box::pin(
            SandboxModificationBuilder::new(backend.clone(), name.clone())
                .refreshing(record.identity(), binding.clone())
                .restart()
                .with_patch(SandboxModificationPatch {
                    mounts: vec![named],
                    ..SandboxModificationPatch::default()
                })
                .apply(),
        );
        assert!(
            tokio::time::timeout(Duration::from_secs(1), apply.as_mut())
                .await
                .is_err()
        );

        // A creator holding the transition guard can still acquire the volume while
        // the restart waits for another operation on the same binding to finish.
        let volume = tokio::time::timeout(Duration::from_secs(2), lock_volume_name(local, "data"))
            .await
            .expect("restart held the volume while waiting for preparation")
            .unwrap();
        drop(volume);
        drop(preparation);

        let started = Instant::now();
        let error = apply.await.unwrap_err().to_string();
        let elapsed = started.elapsed();

        assert!(error.contains("concurrent lifecycle operation"), "{error}");
        assert!(
            elapsed < RESTART_TRANSITION_TIMEOUT + Duration::from_secs(5),
            "refusal was not bounded: {elapsed:?}"
        );

        // A refused apply must release its volume lock.
        tokio::time::timeout(
            Duration::from_secs(2),
            crate::volume::remove_local(backend.clone(), "data"),
        )
        .await
        .expect("volume lock was still held after the refused apply")
        .unwrap();
        drop(transition);
    }

    #[tokio::test]
    async fn bounded_transition_acquisition_times_out_and_unbounded_waits() {
        let temp = tempdir().unwrap();
        let run_dir = temp.path().join("run");
        let held = LocalContext::acquire_sandbox_transition_guard(&run_dir, "busy")
            .await
            .unwrap();
        let error = LocalContext::acquire_sandbox_transition_guard_with_timeout(
            &run_dir,
            "busy",
            Some(Duration::from_millis(50)),
        )
        .await
        .err()
        .expect("held guard must time out")
        .to_string();

        assert!(error.contains("concurrent lifecycle operation"), "{error}");

        drop(held);
        LocalContext::acquire_sandbox_transition_guard_with_timeout(
            &run_dir,
            "busy",
            Some(Duration::from_millis(50)),
        )
        .await
        .unwrap();
    }

    fn named_mount(guest: &str, volume: &str) -> VolumeMount {
        MountBuilder::new(guest).named(volume).build().unwrap()
    }

    #[test]
    fn named_mounts_accept_only_the_default_creation_intent() {
        let config = config_with_mounts(Vec::new());
        let named_with = |configure: fn(NamedVolumeBuilder) -> NamedVolumeBuilder| {
            MountBuilder::new("/vol")
                .named_with("data", configure)
                .build()
                .unwrap()
        };
        let plain = [
            named_mount("/vol", "data"),
            named_with(|volume| volume.ensure_exists()),
        ];
        let configured = [
            named_with(|volume| volume.create()),
            named_with(|volume| volume.ensure_exists().quota(64)),
            named_with(|volume| volume.ensure_exists().disk().size(64)),
            named_with(|volume| volume.ensure_exists().label("team", "data")),
        ];

        for mount in plain {
            let patch = SandboxModificationPatch {
                mounts: vec![mount],
                ..SandboxModificationPatch::default()
            };

            let plan = mount_plan(
                SandboxStatus::Stopped,
                ModificationPolicy::NextStart,
                &config,
                patch,
            );

            assert!(plan.conflicts.is_empty(), "{:?}", plan.conflicts);
            assert_eq!(plan.changes.len(), 1);
        }
        for mount in configured {
            let patch = SandboxModificationPatch {
                mounts: vec![mount],
                ..SandboxModificationPatch::default()
            };

            let plan = mount_plan(
                SandboxStatus::Stopped,
                ModificationPolicy::NextStart,
                &config,
                patch,
            );

            assert_eq!(plan.conflicts.len(), 1, "{:?}", plan.conflicts);
            assert_eq!(
                plan.conflicts[0].message,
                "/vol: modify does not create or configure named volumes; create the volume first"
            );
        }
    }

    #[test]
    fn staged_named_volume_removal_needs_an_active_configuration() {
        let config = config_with_mounts(vec![named_mount("/vol", "data")]);
        let patch = SandboxModificationPatch {
            mounts_remove: vec!["/vol".to_string()],
            ..SandboxModificationPatch::default()
        };
        let plan = |status, policy, active: Option<&SandboxConfig>| {
            build_plan(
                "api".to_string(),
                status,
                &config,
                active,
                LiveControl::default(),
                false,
                patch.clone(),
                policy,
            )
        };

        let unknown = plan(SandboxStatus::Running, ModificationPolicy::NextStart, None);
        let known = plan(
            SandboxStatus::Running,
            ModificationPolicy::NextStart,
            Some(&config),
        );
        let stopped = plan(SandboxStatus::Stopped, ModificationPolicy::NextStart, None);
        let replaced = build_plan(
            "api".to_string(),
            SandboxStatus::Running,
            &config,
            None,
            LiveControl::default(),
            false,
            SandboxModificationPatch {
                mounts: vec![bind_mount("/vol", "/host/vol", false)],
                ..SandboxModificationPatch::default()
            },
            ModificationPolicy::NextStart,
        );

        assert_eq!(unknown.conflicts.len(), 1);
        assert!(
            unknown.conflicts[0]
                .message
                .contains("without an active configuration")
        );
        assert!(known.conflicts.is_empty());
        assert!(stopped.conflicts.is_empty());
        assert_eq!(replaced.conflicts.len(), 1);
    }

    #[test]
    fn stop_errors_rewrite_only_runtime_details() {
        let timeout = Duration::from_secs(5);
        let stop_failures = vec![
            MicrosandboxError::StopTimeout {
                name: "api".into(),
                identity: "sandbox-1".into(),
                timeout,
            },
            MicrosandboxError::SandboxStillRunning("api".into()),
            MicrosandboxError::SandboxReplaced {
                name: "api".into(),
                expected: "sandbox-1".into(),
                actual: "sandbox-2".into(),
            },
            MicrosandboxError::InvalidConfig("bad".into()),
        ];
        let expected_texts: Vec<_> = stop_failures.iter().map(ToString::to_string).collect();

        let wrapped = stop_for_restart_error(MicrosandboxError::Runtime("boom".into()), |detail| {
            format!("wrapped: {detail}")
        });
        let mut kept = Vec::new();
        for error in stop_failures {
            kept.push(stop_for_restart_error(error, |_| unreachable!()));
        }

        assert_eq!(wrapped.to_string(), "runtime error: wrapped: boom");
        assert!(matches!(kept[0], MicrosandboxError::StopTimeout { .. }));
        assert!(matches!(kept[1], MicrosandboxError::SandboxStillRunning(_)));
        assert!(matches!(kept[2], MicrosandboxError::SandboxReplaced { .. }));
        assert!(matches!(kept[3], MicrosandboxError::InvalidConfig(_)));
        let kept_texts: Vec<_> = kept.iter().map(ToString::to_string).collect();
        assert_eq!(kept_texts, expected_texts);
    }

    #[test]
    fn restart_outcome_errors_rewrite_details_and_keep_their_type() {
        let wrapped = restart_outcome_error(MicrosandboxError::Runtime("boom".into()), |detail| {
            format!("wrapped: {detail}")
        });
        let wrapped_config =
            restart_outcome_error(MicrosandboxError::InvalidConfig("bad".into()), |detail| {
                format!("wrapped: {detail}")
            });
        let wrapped_custom =
            restart_outcome_error(MicrosandboxError::Custom("odd".into()), |detail| {
                format!("wrapped: {detail}")
            });

        assert_eq!(wrapped.to_string(), "runtime error: wrapped: boom");
        assert_eq!(wrapped_config.to_string(), "invalid config: wrapped: bad");
        assert!(matches!(wrapped_custom, MicrosandboxError::Custom(_)));
        assert_eq!(wrapped_custom.to_string(), "wrapped: odd");
    }

    #[test]
    fn restart_outcome_errors_rewrite_boot_failures_and_keep_their_record() {
        let boot_failure = MicrosandboxError::BootStart {
            name: "api".into(),
            err: BootError {
                t: "2026-10-08T00:00:00Z".into(),
                stage: BootErrorStage::Mount,
                errno: Some(2),
                reason: None,
                message: "mount data: No such file or directory (os error 2)".into(),
            },
        };

        let wrapped = restart_outcome_error(boot_failure, |detail| format!("wrapped: {detail}"));

        let MicrosandboxError::BootStart { name, err } = wrapped else {
            panic!("the boot failure changed type: {wrapped:?}");
        };
        assert_eq!(name, "api");
        assert_eq!(err.stage, BootErrorStage::Mount);
        assert_eq!(err.errno, Some(2));
        assert_eq!(
            err.message,
            "wrapped: mount data: No such file or directory (os error 2)"
        );
    }

    #[test]
    fn restart_outcome_errors_without_a_detail_become_runtime_errors() {
        let wrapped = restart_outcome_error(
            MicrosandboxError::SandboxStillRunning("api".into()),
            |detail| format!("wrapped: {detail}"),
        );

        let MicrosandboxError::Runtime(message) = wrapped else {
            panic!("the error was not wrapped: {wrapped:?}");
        };
        assert_eq!(message, "wrapped: sandbox still running: api");
    }

    #[tokio::test]
    async fn next_start_named_addition_releases_the_volume_before_refreshing_the_binding() {
        let temp = tempdir().unwrap();
        let local = LocalContext::builder()
            .config_path(temp.path().join("home").join("config.json"))
            .managed_config_path(temp.path().join("home").join("managed.json"))
            .home(temp.path().join("home"))
            .build()
            .unwrap();
        let backend: Arc<dyn Context> = Arc::new(local);
        let local = backend.as_local().unwrap();
        insert_directory_volume(local, "data").await;
        let current = config(2, 1024);
        let name = current.spec.name.clone();
        insert_stopped_sandbox(&backend, &current).await;

        let record = backend
            .sandbox_ops()
            .get(backend.clone(), &name)
            .await
            .unwrap();
        let binding = Arc::new(crate::sandbox::state::SandboxBinding::default());
        let preparation = binding.preparation.lock().await;
        let held = lock_volume_name(local, "data").await.unwrap();
        let mut apply = Box::pin(
            SandboxModificationBuilder::new(backend.clone(), name.clone())
                .refreshing(record.identity(), binding.clone())
                .next_start()
                .with_patch(SandboxModificationPatch {
                    mounts: vec![named_mount("/vol", "data")],
                    ..SandboxModificationPatch::default()
                })
                .apply(),
        );
        let blocked_apply = tokio::time::timeout(Duration::from_millis(200), apply.as_mut()).await;

        assert!(
            blocked_apply.is_err(),
            "apply did not wait for the named volume lock"
        );

        drop(held);
        let persisted = async {
            while saved_mount_guests(&backend, &name).await.is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            // A lifecycle operation that holds preparation must be able to acquire the volume.
            lock_volume_name(local, "data").await.unwrap()
        };
        let volume_lock = tokio::select! {
            result = apply.as_mut() => panic!("apply finished while preparation was held: {result:?}"),
            result = tokio::time::timeout(Duration::from_secs(5), persisted) => {
                result.expect("the saved mount must release the volume lock before waiting for preparation")
            }
        };
        drop(preparation);
        tokio::time::timeout(Duration::from_secs(5), apply)
            .await
            .expect("apply did not finish after preparation was released")
            .unwrap();

        assert_eq!(saved_mount_guests(&backend, &name).await, ["/vol"]);
        drop(volume_lock);
    }

    // Linux x86_64 refuses a v0.6 runtime earlier, for its nested virtualization policy.
    // The next test covers that refusal.
    #[cfg(all(unix, not(all(target_os = "linux", target_arch = "x86_64"))))]
    #[tokio::test]
    async fn restart_apply_refuses_a_file_mount_runtime_0_6_15_cannot_launch_before_stopping() {
        let error = refused_restart_file_mount(15).await;

        assert!(error.contains("isolated file mounts"), "{error}");
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[tokio::test]
    async fn restart_apply_refuses_a_legacy_runtime_for_nested_virtualization_before_stopping() {
        for legacy_patch in [15, 16] {
            let error = refused_restart_file_mount(legacy_patch).await;

            assert!(error.contains("nested virtualization policy"), "{error}");
        }
    }

    /// Apply a file mount with a restart through a v0.6 runtime fixture. Returns the
    /// refusal, after checking that the sandbox was neither stopped nor changed.
    #[cfg(unix)]
    async fn refused_restart_file_mount(legacy_patch: u8) -> String {
        let temp = tempdir().unwrap();
        let backend = backend_with_runtime(temp.path(), Some(legacy_patch)).await;
        let file = temp.path().join("secret.txt");
        std::fs::write(&file, "x").unwrap();
        let current = config(2, 1024);
        let name = current.spec.name.clone();
        insert_sandbox(&backend, &current, SandboxStatus::Running).await;

        let error = SandboxModificationBuilder::new(backend.clone(), name.clone())
            .restart()
            .with_patch(SandboxModificationPatch {
                mounts: vec![bind_mount("/file", file.to_str().unwrap(), false)],
                ..SandboxModificationPatch::default()
            })
            .apply()
            .await
            .unwrap_err()
            .to_string();
        let handle = backend
            .sandbox_ops()
            .get(backend.clone(), &name)
            .await
            .unwrap();

        assert_eq!(handle.status_snapshot(), SandboxStatus::Running);
        assert!(handle.config().unwrap().spec.mounts.is_empty());

        error
    }

    /// Build a backend whose runtime fixture reports this crate's version and launch
    /// contract, or a v0.6 patch release. Any attempt to launch the fixture fails.
    #[cfg(unix)]
    async fn backend_with_runtime(root: &Path, legacy_patch: Option<u8>) -> Arc<dyn Context> {
        let msb = root.join("msb");
        let version = match legacy_patch {
            Some(patch) => format!("0.6.{patch}"),
            None => env!("CARGO_PKG_VERSION").to_owned(),
        };
        let mut capabilities = serde_json::json!({
            "protocols": [2, 1],
            "http_deny_message": true,
            "http_deny_json": true,
            "protected_guest_state": true,
        });
        if legacy_patch.is_none() {
            capabilities["nested_virt"] = false.into();
        }
        let script = format!(
            "#!/bin/sh\ncase \"$1\" in\n\
             --version) echo 'msb {version}' ;;\n\
             __launch-protocol) printf '%s' '{capabilities}' ;;\n\
             *) exit 99 ;;\nesac\n"
        );
        std::fs::write(&msb, script).unwrap();
        std::fs::set_permissions(&msb, Permissions::from_mode(0o700)).unwrap();
        let firmware = root.join("firmware");
        std::fs::write(&firmware, b"not launched").unwrap();

        let local = test_support::local_backend(GlobalConfig {
            home: Some(root.join("home")),
            paths: PathsConfig {
                msb: Some(msb),
                libkrunfw: Some(firmware),
                ..Default::default()
            },
            ..Default::default()
        });
        local.db().await.unwrap();
        Arc::new(local)
    }

    async fn insert_stopped_sandbox(backend: &Arc<dyn Context>, config: &SandboxConfig) {
        insert_sandbox(backend, config, SandboxStatus::Stopped).await;
    }

    async fn insert_sandbox(
        backend: &Arc<dyn Context>,
        config: &SandboxConfig,
        status: SandboxStatus,
    ) {
        let pools = backend.as_local().unwrap().db().await.unwrap();
        sandbox_entity::ActiveModel {
            name: Set(config.spec.name.clone()),
            config: Set(serde_json::to_string(config).unwrap()),
            active_config: Set(None),
            status: Set(status),
            ephemeral: Set(false),
            created_at: Set(None),
            updated_at: Set(None),
            ..Default::default()
        }
        .insert(pools.write())
        .await
        .unwrap();
    }

    async fn insert_directory_volume(local: &LocalContext, name: &str) {
        insert_volume(local, name, VolumeKind::Directory).await;
    }

    /// Insert a raw disk volume and create its disk file. Returns the path of that file.
    #[cfg(unix)]
    async fn insert_raw_disk_volume(local: &LocalContext, name: &str) -> PathBuf {
        insert_volume(local, name, VolumeKind::Disk).await;
        let volume_dir = local.volume_path(name);
        std::fs::create_dir_all(&volume_dir).unwrap();
        let disk = volume_dir.join("disk.raw");
        std::fs::write(&disk, b"disk").unwrap();

        disk
    }

    async fn insert_volume(local: &LocalContext, name: &str, kind: VolumeKind) {
        let disk_format = (kind == VolumeKind::Disk).then(|| "raw".to_string());
        let now = chrono::Utc::now().naive_utc();
        volume_entity::ActiveModel {
            name: Set(name.to_string()),
            kind: Set(kind.as_str().to_string()),
            disk_format: Set(disk_format),
            created_at: Set(Some(now)),
            updated_at: Set(Some(now)),
            ..Default::default()
        }
        .insert(local.db().await.unwrap().write())
        .await
        .unwrap();
    }

    /// Replace the stored status and active configuration of the sandbox `config` names.
    async fn set_sandbox_state(
        local: &LocalContext,
        config: &SandboxConfig,
        status: SandboxStatus,
        active: Option<&SandboxConfig>,
    ) {
        let active_json = active.map(|active| serde_json::to_string(active).unwrap());
        sandbox_entity::Entity::update_many()
            .col_expr(sandbox_entity::Column::Status, Expr::value(status))
            .col_expr(
                sandbox_entity::Column::ActiveConfig,
                Expr::value(active_json),
            )
            .filter(sandbox_entity::Column::Name.eq(&config.spec.name))
            .exec(local.db().await.unwrap().write())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn running_ephemeral_mount_change_is_refused_without_stopping() {
        let temp = tempdir().unwrap();
        let backend: Arc<dyn Context> = Arc::new(
            test_support::local_backend_builder(temp.path().join("home"))
                .build()
                .unwrap(),
        );
        let mut current = config_with_mounts(Vec::new());
        current.spec.lifecycle.ephemeral = true;
        insert_sandbox(&backend, &current, SandboxStatus::Running).await;
        for policy in [ModificationPolicy::Restart, ModificationPolicy::NextStart] {
            let builder = || {
                let builder = SandboxModificationBuilder::new(backend.clone(), &current.spec.name)
                    .mount(MountBuilder::new("/scratch").tmpfs().build().unwrap());
                if policy == ModificationPolicy::Restart {
                    builder.restart()
                } else {
                    builder.next_start()
                }
            };

            let plan = builder().dry_run().await.unwrap();
            let error = builder().apply().await.unwrap_err();
            let handle = backend
                .sandbox_ops()
                .get(backend.clone(), &current.spec.name)
                .await
                .unwrap();

            assert!(
                conflict_messages(&plan)
                    .iter()
                    .any(|message| message.contains("ephemeral"))
            );
            assert!(error.to_string().contains("ephemeral"), "{error}");
            assert_eq!(handle.status_snapshot(), SandboxStatus::Running);
            assert!(handle.config().unwrap().spec.mounts.is_empty());
        }
    }

    #[tokio::test]
    async fn next_start_removal_keeps_the_last_saved_mount_of_a_mounted_directory_volume() {
        let temp = tempdir().unwrap();
        let backend: Arc<dyn Context> = Arc::new(
            test_support::local_backend_builder(temp.path().join("home"))
                .build()
                .unwrap(),
        );
        let local = backend.as_local().unwrap();
        insert_directory_volume(local, "data").await;
        insert_volume(local, "scratch", VolumeKind::Disk).await;
        let current = config_with_mounts(vec![
            named_mount("/data", "data"),
            named_mount("/scratch", "scratch"),
        ]);
        insert_sandbox(&backend, &current, SandboxStatus::Running).await;
        let dry_run = |guest: &str| {
            SandboxModificationBuilder::new(backend.clone(), current.spec.name.clone())
                .next_start()
                .with_patch(SandboxModificationPatch {
                    mounts_remove: vec![guest.to_string()],
                    ..SandboxModificationPatch::default()
                })
                .dry_run()
        };

        // The guest mounts both volumes. A disk volume is protected by its lock.
        set_sandbox_state(local, &current, SandboxStatus::Running, Some(&current)).await;
        let mounted_directory = dry_run("/data").await.unwrap();
        let mounted_disk = dry_run("/scratch").await.unwrap();

        set_sandbox_state(local, &current, SandboxStatus::Paused, Some(&current)).await;
        let paused_directory = dry_run("/data").await.unwrap();

        // The guest booted before either mount was staged.
        let booted_without = config_with_mounts(Vec::new());
        set_sandbox_state(
            local,
            &current,
            SandboxStatus::Running,
            Some(&booted_without),
        )
        .await;
        let staged_directory = dry_run("/data").await.unwrap();

        for plan in [mounted_directory, paused_directory] {
            assert_eq!(
                conflict_messages(&plan),
                [
                    "directory volume \"data\" is still mounted; apply with a restart or stop the sandbox before removing its last saved mount"
                ]
            );
        }
        if cfg!(unix) {
            assert!(
                mounted_disk.conflicts.is_empty(),
                "{:?}",
                mounted_disk.conflicts
            );
        } else {
            assert_eq!(
                conflict_messages(&mounted_disk),
                [
                    "disk volume \"scratch\" is still mounted; apply with a restart or stop the sandbox before removing its last saved mount"
                ]
            );
        }
        assert!(
            staged_directory.conflicts.is_empty(),
            "{:?}",
            staged_directory.conflicts
        );
    }

    #[tokio::test]
    async fn next_start_removal_without_an_active_configuration_reports_one_conflict() {
        let temp = tempdir().unwrap();
        let backend: Arc<dyn Context> = Arc::new(
            test_support::local_backend_builder(temp.path().join("home"))
                .build()
                .unwrap(),
        );
        let local = backend.as_local().unwrap();
        insert_directory_volume(local, "data").await;
        let current = config_with_mounts(vec![named_mount("/data", "data")]);
        insert_sandbox(&backend, &current, SandboxStatus::Running).await;
        let builder = || {
            SandboxModificationBuilder::new(backend.clone(), current.spec.name.clone())
                .next_start()
                .with_patch(SandboxModificationPatch {
                    mounts_remove: vec!["/data".to_string()],
                    ..SandboxModificationPatch::default()
                })
        };

        let plan = builder().dry_run().await.unwrap();
        let error = builder().apply().await.unwrap_err().to_string();
        let handle = backend
            .sandbox_ops()
            .get(backend.clone(), &current.spec.name)
            .await
            .unwrap();

        let conflicts = conflict_messages(&plan);
        assert_eq!(conflicts.len(), 1, "{conflicts:?}");
        assert!(
            conflicts[0].contains("without an active configuration"),
            "{conflicts:?}"
        );
        assert!(error.contains("without an active configuration"), "{error}");
        assert_eq!(mount_guests(&handle.config().unwrap()), vec!["/data"]);
    }

    /// A stopped sandbox that mounts the directory volume `data`, the handle planning
    /// loaded it with, and the configuration that drops the mount.
    async fn volume_release_fixture(
        home: &Path,
    ) -> (
        Arc<dyn Context>,
        SandboxConfig,
        SandboxRecord,
        SandboxConfig,
    ) {
        let backend: Arc<dyn Context> =
            Arc::new(test_support::local_backend_builder(home).build().unwrap());
        insert_directory_volume(backend.as_local().unwrap(), "data").await;
        let saved = config_with_mounts(vec![named_mount("/data", "data")]);
        insert_stopped_sandbox(&backend, &saved).await;
        let handle = backend
            .sandbox_ops()
            .get(backend.clone(), &saved.spec.name)
            .await
            .unwrap();
        let released = config_with_mounts(Vec::new());

        (backend, saved, handle, released)
    }

    async fn saved_mount_guests(backend: &Arc<dyn Context>, name: &str) -> Vec<String> {
        let handle = backend
            .sandbox_ops()
            .get(backend.clone(), name)
            .await
            .unwrap();
        let config = handle.config().unwrap();

        mount_guests(&config)
            .into_iter()
            .map(str::to_string)
            .collect()
    }

    #[tokio::test]
    async fn dropping_a_named_volume_is_refused_after_a_start_that_raced_the_plan() {
        let planned = ExpectedSandboxState::AsPlanned {
            status: SandboxStatus::Stopped,
            active_config_json: None,
        };
        for started_status in [SandboxStatus::Starting, SandboxStatus::Running] {
            let temp = tempdir().unwrap();
            let (backend, saved, handle, released) = volume_release_fixture(temp.path()).await;
            let local = backend.as_local().unwrap();

            // Another start claimed the sandbox after planning; its guest mounts the volume.
            set_sandbox_state(local, &saved, started_status, Some(&saved)).await;
            let error = persist_desired_config(
                &backend,
                &handle,
                &released,
                &saved.spec.mounts,
                planned,
                None,
            )
            .await
            .unwrap_err();

            assert!(
                matches!(error, MicrosandboxError::ControlStateChanged),
                "{error:?}"
            );
            assert_eq!(saved_mount_guests(&backend, "api").await, ["/data"]);
        }
    }

    #[tokio::test]
    async fn deferred_mount_addition_requires_the_planned_lifecycle_phase() {
        for (planned, current, accepted) in [
            (SandboxStatus::Stopped, SandboxStatus::Starting, false),
            (SandboxStatus::Running, SandboxStatus::Starting, false),
            (SandboxStatus::Paused, SandboxStatus::Stopped, false),
            (SandboxStatus::Starting, SandboxStatus::Starting, true),
        ] {
            let temp = tempdir().unwrap();
            let (backend, saved, _, _) = volume_release_fixture(temp.path()).await;
            let local = backend.as_local().unwrap();
            insert_directory_volume(local, "new-data").await;
            set_sandbox_state(local, &saved, planned, None).await;

            // A live lifecycle owner keeps the fixture lookup from reconciling the
            // in-flight status just because there is no guest process in this test.
            let _transition =
                LocalContext::acquire_sandbox_transition_guard(&local.config().run_dir(), "api")
                    .await
                    .unwrap();
            let volume = lock_volume_name(local, "new-data").await.unwrap();
            let mut apply = Box::pin(
                SandboxModificationBuilder::new(backend.clone(), "api")
                    .next_start()
                    .mount(named_mount("/new", "new-data"))
                    .apply(),
            );
            assert!(
                tokio::time::timeout(Duration::from_millis(400), apply.as_mut())
                    .await
                    .is_err()
            );

            // Change only the status, as a start claim does before publishing its active config.
            set_sandbox_state(local, &saved, current, None).await;
            drop(volume);
            let result = tokio::time::timeout(Duration::from_secs(5), apply)
                .await
                .unwrap();

            if accepted {
                assert!(result.unwrap().applied);
                assert_eq!(saved_mount_guests(&backend, "api").await, ["/data", "/new"]);
            } else {
                assert!(
                    matches!(result, Err(MicrosandboxError::ControlStateChanged)),
                    "{planned:?} -> {current:?}: {result:?}"
                );
                assert_eq!(saved_mount_guests(&backend, "api").await, ["/data"]);
            }
        }
    }

    #[tokio::test]
    async fn dropping_a_named_volume_is_refused_when_the_running_config_changed() {
        let temp = tempdir().unwrap();
        let (backend, saved, _, released) = volume_release_fixture(temp.path()).await;
        let local = backend.as_local().unwrap();

        // Planning saw a guest that booted before the mount was staged.
        let booted_without = config_with_mounts(Vec::new());
        set_sandbox_state(local, &saved, SandboxStatus::Running, Some(&booted_without)).await;
        let handle = backend
            .sandbox_ops()
            .get(backend.clone(), "api")
            .await
            .unwrap();
        let planned = ExpectedSandboxState::AsPlanned {
            status: handle.status_snapshot(),
            active_config_json: handle.active_config_json(),
        };

        // The sandbox restarted since, so its guest now mounts the volume.
        set_sandbox_state(local, &saved, SandboxStatus::Running, Some(&saved)).await;
        let error = persist_desired_config(
            &backend,
            &handle,
            &released,
            &saved.spec.mounts,
            planned,
            None,
        )
        .await
        .unwrap_err();

        assert!(
            matches!(error, MicrosandboxError::ControlStateChanged),
            "{error:?}"
        );
        assert_eq!(saved_mount_guests(&backend, "api").await, ["/data"]);
    }

    #[tokio::test]
    async fn stale_catalog_writes_preserve_the_saved_mount_change() {
        let temp = tempdir().unwrap();
        let (backend, saved, handle, released) = volume_release_fixture(temp.path()).await;
        let mut concurrent = saved.clone();
        concurrent
            .spec
            .mounts
            .push(bind_mount("/new", "/srv/new", false));
        persist_config(&backend, &handle, &concurrent, None, None)
            .await
            .unwrap();

        let mut relabeled = saved.clone();
        relabeled.spec.labels.insert("team".into(), "stale".into());
        let mut replaced = saved.clone();
        replaced
            .spec
            .mounts
            .push(bind_mount("/other", "/srv/other", false));
        let planned = ExpectedSandboxState::AsPlanned {
            status: SandboxStatus::Stopped,
            active_config_json: None,
        };
        for stale in [&relabeled, &replaced, &released] {
            let error =
                persist_desired_config(&backend, &handle, stale, &saved.spec.mounts, planned, None)
                    .await
                    .unwrap_err();

            assert!(
                matches!(error, MicrosandboxError::ControlStateChanged),
                "{error}"
            );
        }

        assert_eq!(saved_mount_guests(&backend, "api").await, ["/data", "/new"]);
    }

    #[tokio::test]
    async fn restart_save_requires_a_stopped_sandbox() {
        // A crashed run can leave its active configuration behind; only a start matters.
        for (status, saves) in [
            (SandboxStatus::Stopped, true),
            (SandboxStatus::Crashed, true),
            (SandboxStatus::Starting, false),
            (SandboxStatus::Running, false),
        ] {
            let temp = tempdir().unwrap();
            let (backend, saved, handle, _) = volume_release_fixture(temp.path()).await;
            set_sandbox_state(backend.as_local().unwrap(), &saved, status, Some(&saved)).await;

            let mut changed = saved.clone();
            changed
                .spec
                .mounts
                .push(bind_mount("/new", "/srv/new", false));
            let result = persist_desired_config(
                &backend,
                &handle,
                &changed,
                &saved.spec.mounts,
                ExpectedSandboxState::StoppedForRestart,
                None,
            )
            .await;

            assert_eq!(result.is_ok(), saves, "{status:?}: {result:?}");
            let expected_guests: &[&str] = if saves {
                &["/data", "/new"]
            } else {
                &["/data"]
            };
            assert_eq!(saved_mount_guests(&backend, "api").await, expected_guests);
        }
    }

    #[tokio::test]
    async fn only_a_save_that_drops_a_named_volume_waits_for_the_transition_guard() {
        let temp = tempdir().unwrap();
        let (backend, saved, handle, released) = volume_release_fixture(temp.path()).await;
        let run_dir = backend.as_local().unwrap().config().run_dir();
        let planned = ExpectedSandboxState::AsPlanned {
            status: SandboxStatus::Stopped,
            active_config_json: None,
        };
        let mut relabeled = saved.clone();
        relabeled.spec.labels.insert("team".into(), "web".into());

        let transition = LocalContext::acquire_sandbox_transition_guard(&run_dir, "api")
            .await
            .unwrap();
        let blocked = persist_desired_config(
            &backend,
            &handle,
            &released,
            &saved.spec.mounts,
            planned,
            Some(std::time::Duration::from_millis(50)),
        )
        .await
        .unwrap_err()
        .to_string();
        let guests_while_blocked = saved_mount_guests(&backend, "api").await;
        persist_desired_config(
            &backend,
            &handle,
            &relabeled,
            &saved.spec.mounts,
            planned,
            Some(std::time::Duration::from_millis(50)),
        )
        .await
        .unwrap();
        drop(transition);

        assert!(
            blocked.contains("concurrent lifecycle operation"),
            "{blocked}"
        );
        assert_eq!(guests_while_blocked, ["/data"]);
    }

    #[tokio::test]
    async fn stopped_apply_drops_a_named_volume_and_releases_the_transition_guard() {
        let temp = tempdir().unwrap();
        let (backend, _, _, _) = volume_release_fixture(temp.path()).await;
        let run_dir = backend.as_local().unwrap().config().run_dir();

        SandboxModificationBuilder::new(backend.clone(), "api")
            .next_start()
            .with_patch(SandboxModificationPatch {
                mounts_remove: vec!["/data".to_string()],
                ..SandboxModificationPatch::default()
            })
            .apply()
            .await
            .unwrap();
        let transition = LocalContext::acquire_sandbox_transition_guard_with_timeout(
            &run_dir,
            "api",
            Some(std::time::Duration::from_millis(50)),
        )
        .await;

        assert!(saved_mount_guests(&backend, "api").await.is_empty());
        assert!(transition.is_ok(), "the apply kept the transition guard");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bind_roots_through_symlinks_are_refused_and_keep_the_config() {
        let temp = tempdir().unwrap();
        // macOS temp directories sit under the symlinked /var: start from the resolved path.
        let base = temp.path().canonicalize().unwrap();
        let real = base.join("real");
        std::fs::create_dir_all(real.join("child")).unwrap();
        let link = base.join("link");
        symlink(&real, &link).unwrap();
        let backend = backend_with_runtime(&base, None).await;
        let current = config(2, 1024);
        insert_stopped_sandbox(&backend, &current).await;
        let patch = SandboxModificationPatch {
            mounts: vec![
                bind_mount("/root", link.to_str().unwrap(), false),
                bind_mount("/parent", link.join("child").to_str().unwrap(), false),
            ],
            ..SandboxModificationPatch::default()
        };
        let builder = || {
            SandboxModificationBuilder::new(backend.clone(), current.spec.name.clone())
                .next_start()
                .with_patch(patch.clone())
        };

        let plan = builder().dry_run().await.unwrap();
        let error = builder().apply().await.unwrap_err().to_string();
        let handle = backend
            .sandbox_ops()
            .get(backend.clone(), &current.spec.name)
            .await
            .unwrap();

        let messages: Vec<_> = plan
            .conflicts
            .iter()
            .map(|conflict| conflict.message.as_str())
            .collect();
        assert_eq!(messages.len(), 2, "{messages:?}");
        assert!(
            messages.iter().any(|message| {
                message.starts_with("/parent: ") && message.contains("goes through symlink")
            }),
            "{messages:?}"
        );
        assert!(
            messages.iter().any(|message| {
                message.starts_with("/root: ") && message.contains("is a symlink")
            }),
            "{messages:?}"
        );
        assert!(error.contains("goes through symlink"), "{error}");
        assert!(handle.config().unwrap().spec.mounts.is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dry_run_admits_file_mounts_on_the_current_runtime() {
        let conflicts = file_mount_dry_run_conflicts(None).await;

        assert!(conflicts.is_empty(), "{conflicts:?}");
    }

    // Linux x86_64 refuses a v0.6 runtime earlier, for its nested virtualization policy.
    // The next test covers that refusal.
    #[cfg(all(unix, not(all(target_os = "linux", target_arch = "x86_64"))))]
    #[tokio::test]
    async fn dry_run_admits_file_mounts_from_runtime_0_6_16() {
        let refused = file_mount_dry_run_conflicts(Some(15)).await;
        let admitted = file_mount_dry_run_conflicts(Some(16)).await;

        assert_eq!(refused.len(), 1, "{refused:?}");
        assert_eq!(refused[0].field, RUNTIME_FIELD);
        assert!(
            refused[0].message.contains("isolated file mounts"),
            "{refused:?}"
        );
        assert!(admitted.is_empty(), "{admitted:?}");
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[tokio::test]
    async fn dry_run_reports_legacy_runtimes_refused_for_nested_virtualization() {
        for legacy_patch in [15, 16] {
            let conflicts = file_mount_dry_run_conflicts(Some(legacy_patch)).await;

            assert_eq!(conflicts.len(), 1, "{conflicts:?}");
            assert_eq!(conflicts[0].field, RUNTIME_FIELD);
            assert!(
                conflicts[0]
                    .message
                    .contains("nested virtualization policy"),
                "{conflicts:?}"
            );
        }
    }

    /// Plan a next-start file mount on a stopped sandbox through a runtime fixture and
    /// return the conflicts the plan reports.
    #[cfg(unix)]
    async fn file_mount_dry_run_conflicts(legacy_patch: Option<u8>) -> Vec<ModificationConflict> {
        let temp = tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let file = base.join("secret.txt");
        std::fs::write(&file, "x").unwrap();
        let backend = backend_with_runtime(&base, legacy_patch).await;
        let current = config(2, 1024);
        insert_stopped_sandbox(&backend, &current).await;

        let plan = SandboxModificationBuilder::new(backend.clone(), current.spec.name.clone())
            .next_start()
            .with_patch(SandboxModificationPatch {
                mounts: vec![bind_mount("/secret.txt", file.to_str().unwrap(), false)],
                ..SandboxModificationPatch::default()
            })
            .dry_run()
            .await
            .unwrap();

        plan.conflicts
    }

    #[cfg(all(unix, feature = "net"))]
    #[tokio::test]
    async fn dry_run_reports_invalid_secrets_alongside_mount_changes() {
        let temp = tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let dir = base.join("data");
        std::fs::create_dir_all(&dir).unwrap();
        let backend = backend_with_runtime(&base, None).await;
        let current = config(2, 1024);
        insert_stopped_sandbox(&backend, &current).await;
        let mut spec = source_spec("API_KEY", &["api.example.com"]);
        spec.placeholder = Some(String::new());
        let secret_only = patch_with_specs(vec![spec]);
        let with_mount = SandboxModificationPatch {
            mounts: vec![bind_mount("/data", dir.to_str().unwrap(), false)],
            ..secret_only.clone()
        };

        let mut conflicts = Vec::new();
        for patch in [secret_only, with_mount] {
            let plan = SandboxModificationBuilder::new(backend.clone(), current.spec.name.clone())
                .with_patch(patch)
                .dry_run()
                .await
                .unwrap();
            conflicts.push(plan.conflicts);
        }

        assert_eq!(conflicts[0], conflicts[1]);
        assert_eq!(conflicts[0].len(), 1, "{conflicts:?}");
        assert_eq!(conflicts[0][0].field, SECRET_FIELD);
        assert!(
            conflicts[0][0]
                .message
                .contains("placeholder must not be empty"),
            "{conflicts:?}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bind_roots_that_avoid_or_opt_into_symlinks_are_accepted() {
        let temp = tempdir().unwrap();
        // macOS temp directories sit under the symlinked /var: start from the resolved path.
        let base = temp.path().canonicalize().unwrap();
        let real = base.join("real");
        std::fs::create_dir_all(&real).unwrap();
        let link = base.join("link");
        symlink(&real, &link).unwrap();
        let backend = backend_with_runtime(&base, None).await;
        // A saved mount is not checked again when the patch repeats it unchanged.
        let saved = bind_mount("/saved", link.to_str().unwrap(), false);
        let current = config_with_mounts(vec![saved.clone()]);
        insert_stopped_sandbox(&backend, &current).await;
        let follow = MountBuilder::new("/follow")
            .bind(&link)
            .follow_root_symlinks(true)
            .build()
            .unwrap();
        let resolved = bind_mount("/resolved", real.to_str().unwrap(), false);
        let patch = SandboxModificationPatch {
            mounts: vec![saved, follow, resolved],
            ..SandboxModificationPatch::default()
        };
        let builder = || {
            SandboxModificationBuilder::new(backend.clone(), current.spec.name.clone())
                .next_start()
                .with_patch(patch.clone())
        };

        let plan = builder().dry_run().await.unwrap();
        builder().apply().await.unwrap();
        let handle = backend
            .sandbox_ops()
            .get(backend.clone(), &current.spec.name)
            .await
            .unwrap();
        let persisted = handle.config().unwrap();
        let mut guests = mount_guests(&persisted);
        guests.sort();

        assert!(plan.conflicts.is_empty(), "{:?}", plan.conflicts);
        assert_eq!(guests, vec!["/follow", "/resolved", "/saved"]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn restart_apply_refuses_busy_disks_before_stopping() {
        let temp = tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let backend = backend_with_runtime(&base, None).await;
        let current = config(2, 1024);
        insert_sandbox(&backend, &current, SandboxStatus::Running).await;

        let disk = base.join("busy.raw");
        std::fs::write(&disk, b"disk").unwrap();
        // Another sandbox attached the disk read-write.
        let holder = File::options().read(true).write(true).open(&disk).unwrap();
        holder.lock().unwrap();

        let patch = SandboxModificationPatch {
            mounts: vec![MountBuilder::new("/busy").disk(&disk).build().unwrap()],
            ..SandboxModificationPatch::default()
        };
        let builder = || {
            SandboxModificationBuilder::new(backend.clone(), current.spec.name.clone())
                .restart()
                .with_patch(patch.clone())
        };

        let plan = builder().dry_run().await.unwrap();
        let error = builder().apply().await.unwrap_err().to_string();
        let handle = backend
            .sandbox_ops()
            .get(backend.clone(), &current.spec.name)
            .await
            .unwrap();

        assert_eq!(plan.conflicts.len(), 1, "{:?}", plan.conflicts);
        assert!(
            plan.conflicts[0].message.contains("already attached"),
            "{:?}",
            plan.conflicts
        );
        assert!(error.contains("already attached"), "{error}");
        assert_eq!(handle.status_snapshot(), SandboxStatus::Running);
        assert!(handle.config().unwrap().spec.mounts.is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn next_start_plans_check_named_disk_volume_options() {
        let temp = tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let backend = backend_with_runtime(&base, None).await;
        let local = backend.as_local().unwrap();
        let current = config(2, 1024);
        insert_stopped_sandbox(&backend, &current).await;

        insert_raw_disk_volume(local, "shared").await;

        // A mount owner is only valid for directory-backed volumes.
        let owned_by_user = MountBuilder::new("/shared")
            .named("shared")
            .owner(1000, 1000)
            .build()
            .unwrap();
        let builder = || {
            SandboxModificationBuilder::new(backend.clone(), current.spec.name.clone())
                .next_start()
                .with_patch(SandboxModificationPatch {
                    mounts: vec![owned_by_user.clone()],
                    ..SandboxModificationPatch::default()
                })
        };

        let plan = builder().dry_run().await.unwrap();
        let error = builder().apply().await.unwrap_err().to_string();

        assert_eq!(plan.conflicts.len(), 1, "{:?}", plan.conflicts);
        assert_eq!(plan.conflicts[0].field, MOUNT_FIELD, "{:?}", plan.conflicts);
        assert!(
            plan.conflicts[0]
                .message
                .contains("mount owner is only valid for directory named volumes"),
            "{:?}",
            plan.conflicts
        );
        assert!(
            error.contains("mount owner is only valid for directory named volumes"),
            "{error}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn restart_plans_check_named_disk_volumes_by_mode() {
        let temp = tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let backend = backend_with_runtime(&base, None).await;
        let local = backend.as_local().unwrap();
        let current = config(2, 1024);
        insert_sandbox(&backend, &current, SandboxStatus::Running).await;

        let disk = insert_raw_disk_volume(local, "shared").await;

        let reader = MountBuilder::new("/shared")
            .named("shared")
            .readonly()
            .build()
            .unwrap();
        let builder = || {
            SandboxModificationBuilder::new(backend.clone(), current.spec.name.clone())
                .restart()
                .with_patch(SandboxModificationPatch {
                    mounts: vec![reader.clone()],
                    ..SandboxModificationPatch::default()
                })
        };

        // Another sandbox reads the volume: a read-only attachment can share it.
        let holder = File::open(&disk).unwrap();
        holder.lock_shared().unwrap();
        let shared_plan = builder().dry_run().await.unwrap();
        drop(holder);

        // Another sandbox writes the volume: nothing else may attach it.
        let holder = File::options().read(true).write(true).open(&disk).unwrap();
        holder.lock().unwrap();
        let exclusive_plan = builder().dry_run().await.unwrap();

        assert!(
            shared_plan.conflicts.is_empty(),
            "{:?}",
            shared_plan.conflicts
        );
        assert_eq!(exclusive_plan.conflicts.len(), 1);
        assert!(
            exclusive_plan.conflicts[0]
                .message
                .contains("volume \"shared\" is already attached"),
            "{:?}",
            exclusive_plan.conflicts
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn restart_plans_leave_named_disks_held_when_mounted_by_path() {
        let temp = tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let backend = backend_with_runtime(&base, None).await;
        let local = backend.as_local().unwrap();

        let disk = insert_raw_disk_volume(local, "shared").await;

        let by_name = MountBuilder::new("/data").named("shared").build().unwrap();
        let current = config_with_mounts(vec![by_name]);
        insert_sandbox(&backend, &current, SandboxStatus::Running).await;

        // The running sandbox itself holds the volume's disk read-write.
        let holder = File::options().read(true).write(true).open(&disk).unwrap();
        holder.lock().unwrap();

        let by_path = MountBuilder::new("/data").disk(&disk).build().unwrap();

        let plan = SandboxModificationBuilder::new(backend.clone(), current.spec.name.clone())
            .restart()
            .with_patch(SandboxModificationPatch {
                mounts: vec![by_path],
                ..SandboxModificationPatch::default()
            })
            .dry_run()
            .await
            .unwrap();

        assert!(plan.conflicts.is_empty(), "{:?}", plan.conflicts);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn restart_reserves_disks_staged_for_the_next_start() {
        let temp = tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let backend = backend_with_runtime(&base, None).await;
        let disk = base.join("staged.raw");
        std::fs::write(&disk, b"disk").unwrap();

        // An earlier next-start modification staged the disk; the VM booted without it.
        let staged = MountBuilder::new("/staged").disk(&disk).build().unwrap();
        let current = config_with_mounts(vec![staged]);
        insert_sandbox(&backend, &current, SandboxStatus::Running).await;
        let running_json = serde_json::to_string(&config(2, 1024)).unwrap();
        sandbox_entity::Entity::update_many()
            .col_expr(
                sandbox_entity::Column::ActiveConfig,
                Expr::value(running_json),
            )
            .filter(sandbox_entity::Column::Name.eq(&current.spec.name))
            .exec(backend.as_local().unwrap().db().await.unwrap().write())
            .await
            .unwrap();

        // Another sandbox attached the disk read-write.
        let holder = File::options().read(true).write(true).open(&disk).unwrap();
        holder.lock().unwrap();

        // The restart changes no mount, yet its start attaches the staged disk.
        let builder = || {
            SandboxModificationBuilder::new(backend.clone(), current.spec.name.clone())
                .restart()
                .with_patch(SandboxModificationPatch {
                    max_cpus: Some(4),
                    ..SandboxModificationPatch::default()
                })
        };

        let plan = builder().dry_run().await.unwrap();
        let error = builder().apply().await.unwrap_err().to_string();
        let handle = backend
            .sandbox_ops()
            .get(backend.clone(), &current.spec.name)
            .await
            .unwrap();

        assert_eq!(plan.conflicts.len(), 1, "{:?}", plan.conflicts);
        assert!(
            plan.conflicts[0].message.contains("already attached"),
            "{:?}",
            plan.conflicts
        );
        assert!(error.contains("already attached"), "{error}");
        assert_eq!(handle.status_snapshot(), SandboxStatus::Running);
        assert_eq!(
            handle.config_json(),
            serde_json::to_string(&current).unwrap()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn restart_dry_run_plans_mount_removals_staged_for_the_next_start() {
        let temp = tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let backend = backend_with_runtime(&base, None).await;
        let host = base.join("old");
        std::fs::create_dir(&host).unwrap();

        // An earlier next-start modification removed the mount; the VM booted with it.
        let current = config(2, 1024);
        insert_sandbox(&backend, &current, SandboxStatus::Running).await;
        let running = config_with_mounts(vec![bind_mount("/old", host.to_str().unwrap(), false)]);
        sandbox_entity::Entity::update_many()
            .col_expr(
                sandbox_entity::Column::ActiveConfig,
                Expr::value(serde_json::to_string(&running).unwrap()),
            )
            .filter(sandbox_entity::Column::Name.eq(&current.spec.name))
            .exec(backend.as_local().unwrap().db().await.unwrap().write())
            .await
            .unwrap();

        let plan = SandboxModificationBuilder::new(backend.clone(), current.spec.name.clone())
            .restart()
            .with_patch(SandboxModificationPatch {
                mounts_remove: vec!["/old".to_string()],
                ..SandboxModificationPatch::default()
            })
            .dry_run()
            .await
            .unwrap();

        assert!(plan.conflicts.is_empty(), "{:?}", plan.conflicts);
        assert!(plan_requires_restart(&plan));
        let [PlannedChange::Config(change)] = plan.changes.as_slice() else {
            panic!("expected one config change: {:?}", plan.changes);
        };
        assert_eq!(
            (change.field.as_str(), change.change),
            ("mount", ChangeKind::Removed)
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn restart_plans_leave_held_disks_and_refuse_aliases() {
        let temp = tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let backend = backend_with_runtime(&base, None).await;
        let disk = base.join("held.raw");
        std::fs::write(&disk, b"disk").unwrap();
        let alias = base.join("alias.raw");
        symlink(&disk, &alias).unwrap();

        let held = MountBuilder::new("/held").disk(&disk).build().unwrap();
        let current = config_with_mounts(vec![held]);
        insert_sandbox(&backend, &current, SandboxStatus::Running).await;

        // The running sandbox itself holds its disk read-write.
        let holder = File::options().read(true).write(true).open(&disk).unwrap();
        holder.lock().unwrap();

        let reopened = MountBuilder::new("/held")
            .disk(&disk)
            .readonly()
            .build()
            .unwrap();
        let aliased = MountBuilder::new("/alias").disk(&alias).build().unwrap();

        let plan = |mount: VolumeMount| {
            SandboxModificationBuilder::new(backend.clone(), current.spec.name.clone())
                .restart()
                .with_patch(SandboxModificationPatch {
                    mounts: vec![mount],
                    ..SandboxModificationPatch::default()
                })
                .dry_run()
        };

        let reopened_plan = plan(reopened).await.unwrap();
        let aliased_plan = plan(aliased).await.unwrap();

        assert!(
            reopened_plan.conflicts.is_empty(),
            "{:?}",
            reopened_plan.conflicts
        );
        assert_eq!(aliased_plan.conflicts.len(), 1);
        assert!(
            aliased_plan.conflicts[0]
                .message
                .contains("attached more than once"),
            "{:?}",
            aliased_plan.conflicts
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_failed_restart_does_not_boot_the_same_saved_config_twice() {
        let temp = tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let backend = backend_with_runtime(&base, None).await;
        let saved = config(2, 1024);
        let saved_json = saved_previous_config(&backend, &saved).await;
        let handle = backend
            .sandbox_ops()
            .get(backend.clone(), "api")
            .await
            .unwrap();
        let calls = std::cell::Cell::new(0);
        let start = |_, _| {
            calls.set(calls.get() + 1);
            std::future::ready(Err::<(), _>(MicrosandboxError::Runtime(
                "boot failed".into(),
            )))
        };

        let error = start_or_restore(
            &backend,
            &handle,
            saved_json,
            DiskReservations::default(),
            None,
            start,
        )
        .await
        .unwrap_err();

        assert_eq!(calls.get(), 1);
        assert!(error.to_string().contains("boot failed"), "{error}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn restart_plan_can_remove_a_missing_named_volume() {
        let temp = tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let backend = backend_with_runtime(&base, None).await;
        let current = config_with_mounts(vec![named_mount("/old", "missing")]);
        insert_sandbox(&backend, &current, SandboxStatus::Running).await;
        set_sandbox_state(
            backend.as_local().unwrap(),
            &current,
            SandboxStatus::Running,
            Some(&current),
        )
        .await;

        let plan = SandboxModificationBuilder::new(backend.clone(), &current.spec.name)
            .restart()
            .remove_mount("/old")
            .dry_run()
            .await
            .unwrap();
        let replacement = config_with_mounts(Vec::new());
        let _locks = lock_named_volumes(backend.as_local().unwrap(), &replacement, Some(&current))
            .await
            .unwrap();

        assert!(plan.conflicts.is_empty(), "{:?}", plan.conflicts);
        assert!(plan_requires_restart(&plan));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn deferred_disk_dry_run_reports_a_missing_saved_volume_as_a_mount_conflict() {
        let temp = tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let disk = base.join("disk.raw");
        std::fs::write(&disk, b"fixture").unwrap();
        let backend = backend_with_runtime(&base, None).await;
        let current = config_with_mounts(vec![named_mount("/old", "missing")]);
        insert_stopped_sandbox(&backend, &current).await;

        let plan = SandboxModificationBuilder::new(backend.clone(), &current.spec.name)
            .mount(MountBuilder::new("/disk").disk(disk).build().unwrap())
            .next_start()
            .dry_run()
            .await
            .unwrap();

        assert!(
            plan.conflicts
                .iter()
                .any(|conflict| conflict.field == MOUNT_FIELD
                    && conflict.message.contains("missing")),
            "{:?}",
            plan.conflicts
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn failed_restart_restores_the_previous_config_and_starts_it() {
        let temp = tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let backend = backend_with_runtime(&base, None).await;
        let mut previous = config(2, 1024);
        previous.spec.labels.insert("team".into(), "infra".into());
        let previous_json = saved_previous_config(&backend, &previous).await;

        let handle = backend
            .sandbox_ops()
            .get(backend.clone(), "api")
            .await
            .unwrap();
        let mut changed = config_with_mounts(vec![bind_mount("/data", "/srv/data", false)]);
        changed.spec.labels.insert("team".into(), "data".into());
        let changed_json = persist_config(&backend, &handle, &changed, None, None)
            .await
            .unwrap();

        let started_configs = RefCell::new(Vec::new());
        let guest_mount_failure = MicrosandboxError::BootStart {
            name: "api".into(),
            err: BootError {
                t: "2026-10-08T00:00:00Z".into(),
                stage: BootErrorStage::Mount,
                errno: Some(13),
                reason: None,
                message: "guest mount failed".into(),
            },
        };
        let mut results = vec![Err(guest_mount_failure), Ok(())].into_iter();
        let start = |_: DiskReservations, _: String| {
            let result = results.next().unwrap();
            let backend = &backend;
            let started_configs = &started_configs;
            async move {
                let saved = backend.sandbox_ops().get(backend.clone(), "api").await?;
                started_configs
                    .borrow_mut()
                    .push(saved.config_json().to_owned());
                result
            }
        };

        let error = start_or_restore(
            &backend,
            &handle,
            changed_json.clone(),
            DiskReservations::default(),
            None,
            start,
        )
        .await
        .unwrap_err();
        let label_rows = sandbox_label_entity::Entity::find()
            .all(backend.as_local().unwrap().db().await.unwrap().read())
            .await
            .unwrap();
        let labels: Vec<_> = label_rows
            .into_iter()
            .map(|row| (row.key, row.value))
            .collect();

        let MicrosandboxError::BootStart { err, .. } = error else {
            panic!("the boot failure changed type: {error:?}");
        };
        let message = err.message;
        assert!(
            message.contains("previous configuration was restored and the sandbox restarted"),
            "{message}"
        );
        assert!(message.contains("guest mount failed"), "{message}");
        assert_eq!(err.stage, BootErrorStage::Mount);
        assert_eq!(
            started_configs.into_inner(),
            vec![changed_json, previous_json]
        );
        assert_eq!(labels, vec![("team".to_string(), "infra".to_string())]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn failed_restore_start_reports_both_failures() {
        let temp = tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let backend = backend_with_runtime(&base, None).await;
        let previous = config(2, 1024);
        let previous_json = saved_previous_config(&backend, &previous).await;

        let handle = backend
            .sandbox_ops()
            .get(backend.clone(), "api")
            .await
            .unwrap();
        let changed = config_with_mounts(vec![bind_mount("/data", "/srv/data", false)]);
        let changed_json = persist_config(&backend, &handle, &changed, None, None)
            .await
            .unwrap();

        let mut results = vec![
            Err::<(), _>(MicrosandboxError::InvalidConfig("disk is busy".into())),
            Err(MicrosandboxError::Runtime("runtime exited".into())),
        ]
        .into_iter();
        let start = |_: DiskReservations, _: String| future::ready(results.next().unwrap());

        let error = start_or_restore(
            &backend,
            &handle,
            changed_json,
            DiskReservations::default(),
            None,
            start,
        )
        .await
        .unwrap_err();
        let saved = backend
            .sandbox_ops()
            .get(backend.clone(), "api")
            .await
            .unwrap();

        let MicrosandboxError::InvalidConfig(message) = error else {
            panic!("the configuration error changed type: {error:?}");
        };
        assert!(
            message.contains("previous configuration is saved, but the sandbox did not restart"),
            "{message}"
        );
        assert!(message.contains("runtime exited"), "{message}");
        assert!(message.contains("disk is busy"), "{message}");
        assert_eq!(saved.config_json(), previous_json);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn failed_restart_keeps_a_config_saved_concurrently() {
        let temp = tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let backend = backend_with_runtime(&base, None).await;
        let previous = config(2, 1024);
        saved_previous_config(&backend, &previous).await;

        let handle = backend
            .sandbox_ops()
            .get(backend.clone(), "api")
            .await
            .unwrap();
        let changed = config_with_mounts(vec![bind_mount("/data", "/srv/data", false)]);
        let changed_json = persist_config(&backend, &handle, &changed, None, None)
            .await
            .unwrap();

        // Another modification saves its own change while the first start fails.
        let mut concurrent = config(4, 2048);
        concurrent.spec.labels.insert("team".into(), "web".into());
        let concurrent_json = serde_json::to_string(&concurrent).unwrap();
        let start_count = RefCell::new(0);
        let start = |_: DiskReservations, _: String| {
            let backend = &backend;
            let concurrent = &concurrent;
            let start_count = &start_count;
            async move {
                *start_count.borrow_mut() += 1;
                let latest = backend.sandbox_ops().get(backend.clone(), "api").await?;
                persist_config(backend, &latest, concurrent, None, None).await?;
                Err::<(), _>(MicrosandboxError::Runtime("runtime exited".into()))
            }
        };

        let error = start_or_restore(
            &backend,
            &handle,
            changed_json,
            DiskReservations::default(),
            None,
            start,
        )
        .await
        .unwrap_err();
        let saved = backend
            .sandbox_ops()
            .get(backend.clone(), "api")
            .await
            .unwrap();

        let MicrosandboxError::Runtime(message) = error else {
            panic!("the runtime error changed type: {error:?}");
        };
        assert!(
            message.contains("the sandbox or its configuration changed concurrently"),
            "{message}"
        );
        assert!(message.contains("runtime exited"), "{message}");
        assert_eq!(start_count.into_inner(), 1);
        assert_eq!(saved.config_json(), concurrent_json);
        assert_eq!(saved.config().unwrap().spec.labels, concurrent.spec.labels);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn concurrent_start_waiting_for_named_volume_does_not_block_restart_rollback() {
        let temp = tempfile::Builder::new()
            .prefix("msb-start-rollback")
            .tempdir_in("/tmp")
            .unwrap();
        let backend = backend_with_runtime(temp.path(), None).await;
        let local = backend.as_local().unwrap();
        let rootfs = temp.path().join("rootfs");
        std::fs::create_dir_all(&rootfs).unwrap();
        std::fs::create_dir_all(local.sandboxes_dir().join("api")).unwrap();
        std::fs::create_dir_all(local.volume_path("data")).unwrap();
        insert_directory_volume(local, "data").await;

        let previous = SandboxBuilder::new("api")
            .image(rootfs.to_str().unwrap())
            .volume("/data", |mount| mount.named("data"))
            .build()
            .await
            .unwrap();
        insert_stopped_sandbox(&backend, &previous).await;
        let handle = backend
            .sandbox_ops()
            .get(backend.clone(), "api")
            .await
            .unwrap();
        let mut changed = previous.clone();
        changed
            .spec
            .labels
            .insert("team".into(), "requested".into());
        let locks = lock_named_volumes(local, &changed, Some(&previous))
            .await
            .unwrap();
        let saved_json = persist_config(&backend, &handle, &changed, None, None)
            .await
            .unwrap();

        // The competing start arrives after modify saves the requested configuration.
        let mut competing = Box::pin(backend.sandbox_ops().start_detached(backend.clone(), "api"));
        assert!(
            tokio::time::timeout(Duration::from_millis(250), competing.as_mut())
                .await
                .is_err()
        );

        let transition_timeout = Some(Duration::from_secs(1));
        let attempts = std::cell::Cell::new(0);
        let restart = start_or_restore(
            &backend,
            &handle,
            saved_json,
            DiskReservations::default(),
            transition_timeout,
            |disk_reservations, expected_config| {
                attempts.set(attempts.get() + 1);
                let backend = &backend;
                let handle = &handle;
                async move {
                    start_after_modify(
                        backend,
                        handle,
                        SpawnMode::Detached,
                        SandboxStartOptions {
                            transition_timeout,
                            disk_reservations,
                            expected_config: Some(&expected_config),
                        },
                    )
                    .await
                }
            },
        )
        .await;
        assert_eq!(attempts.get(), 2, "rollback should reach its start attempt");
        let Err(error) = restart else {
            panic!("the test runtime should fail to start");
        };
        assert!(
            error
                .to_string()
                .contains("previous configuration is saved"),
            "{error}"
        );
        let current = backend
            .sandbox_ops()
            .get(backend.clone(), "api")
            .await
            .unwrap();
        assert_eq!(current.config_json(), handle.config_json());
        assert_eq!(current.status_snapshot(), SandboxStatus::Stopped);

        drop(locks);
        let result = tokio::time::timeout(Duration::from_secs(5), competing)
            .await
            .expect("the competing start should resume after rollback");
        assert!(result.is_err(), "the test runtime should fail to start");
    }

    #[tokio::test]
    async fn restart_does_not_restore_over_a_pending_replacement() {
        for replacement_before_start in [true, false] {
            let temp = tempdir().unwrap();
            let (backend, saved, handle, _) = volume_release_fixture(temp.path()).await;
            let local = backend.as_local().unwrap();
            let db = local.db().await.unwrap().write();
            let sandbox_id = handle.local_state().unwrap().db_id;
            let mut changed = saved.clone();
            changed.spec.labels.insert("team".into(), "saved".into());
            let changed_json = persist_config(&backend, &handle, &changed, None, None)
                .await
                .unwrap();

            db.execute_unprepared(include_str!(
                "../../context/local/sandbox/create/replacement.sql"
            ))
            .await
            .unwrap();
            // Exercise interruption both before and after the original has been parked.
            db.execute_unprepared(
                "INSERT INTO sandbox_replacement_storage(name, token) VALUES ('api', 'saved-test')",
            )
            .await
            .unwrap();
            if replacement_before_start {
                db.execute_unprepared(
                    "UPDATE sandbox SET name = '.msb-retained-' || id WHERE name = 'api';
                     INSERT INTO sandbox_replacement(name, original, token, had_directory)
                     SELECT 'api', id, 'saved-test', 0 FROM sandbox WHERE name = '.msb-retained-' || id;",
                )
                .await
                .unwrap();
            }

            let volume = lock_volume_name(local, "data").await.unwrap();
            let calls = std::cell::Cell::new(0);
            let start = |disk_reservations, expected_config: String| {
                calls.set(calls.get() + 1);
                let backend = &backend;
                let handle = &handle;
                async move {
                    if replacement_before_start {
                        start_after_modify(
                            backend,
                            handle,
                            SpawnMode::Detached,
                            SandboxStartOptions {
                                disk_reservations,
                                expected_config: Some(&expected_config),
                                ..Default::default()
                            },
                        )
                        .await
                        .map(|_| ())
                    } else {
                        Err(MicrosandboxError::Runtime("boot failed".into()))
                    }
                }
            };
            let error = start_or_restore(
                &backend,
                &handle,
                changed_json.clone(),
                DiskReservations::default(),
                Some(std::time::Duration::from_secs(2)),
                start,
            )
            .await
            .unwrap_err();
            drop(volume);

            if replacement_before_start {
                assert!(
                    matches!(error, MicrosandboxError::ControlStateChanged),
                    "{error:?}"
                );
            } else {
                assert!(error.to_string().contains("boot failed"), "{error}");
            }
            assert_eq!(calls.get(), 1);
            assert!(
                LocalContext::has_pending_replacement(db, "api")
                    .await
                    .unwrap()
            );
            let row = sandbox_entity::Entity::find_by_id(sandbox_id)
                .one(db)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(row.config, changed_json);
            assert_eq!(row.status, SandboxStatus::Stopped);
            let labels = sandbox_label_entity::Entity::find()
                .filter(sandbox_label_entity::Column::SandboxId.eq(sandbox_id))
                .all(db)
                .await
                .unwrap();
            assert_eq!(labels.len(), 1);
            assert_eq!(labels[0].value, "saved");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn failed_restart_waits_for_a_start_that_read_the_changes_before_restoring() {
        let temp = tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let backend = backend_with_runtime(&base, None).await;
        let previous = config(2, 1024);
        saved_previous_config(&backend, &previous).await;

        let handle = backend
            .sandbox_ops()
            .get(backend.clone(), "api")
            .await
            .unwrap();
        let changed = config_with_mounts(vec![bind_mount("/data", "/srv/data", false)]);
        let changed_json = persist_config(&backend, &handle, &changed, None, None)
            .await
            .unwrap();
        let run_dir = backend.as_local().unwrap().config().run_dir();

        // Another start holds the transition guard, has read the saved changes, and claims the
        // sandbox only after the first start fails.
        let start_count = RefCell::new(0);
        let start = |_: DiskReservations, _: String| {
            let backend = backend.clone();
            let run_dir = run_dir.clone();
            let start_count = &start_count;
            async move {
                *start_count.borrow_mut() += 1;
                let transition = LocalContext::acquire_sandbox_transition_guard(&run_dir, "api")
                    .await
                    .unwrap();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    sandbox_entity::Entity::update_many()
                        .col_expr(
                            sandbox_entity::Column::Status,
                            Expr::value(SandboxStatus::Starting),
                        )
                        .filter(sandbox_entity::Column::Name.eq("api"))
                        .exec(backend.as_local().unwrap().db().await.unwrap().write())
                        .await
                        .unwrap();
                    drop(transition);
                });
                Err::<(), _>(MicrosandboxError::Runtime("runtime exited".into()))
            }
        };

        let error = start_or_restore(
            &backend,
            &handle,
            changed_json.clone(),
            DiskReservations::default(),
            None,
            start,
        )
        .await
        .unwrap_err();
        let saved = backend
            .sandbox_ops()
            .get(backend.clone(), "api")
            .await
            .unwrap();

        assert!(
            error
                .to_string()
                .contains("the sandbox or its configuration changed concurrently"),
            "{error}"
        );
        assert_eq!(start_count.into_inner(), 1);
        assert_eq!(saved.config_json(), changed_json);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn failed_restart_keeps_the_config_a_competing_start_claimed() {
        for competing_status in [SandboxStatus::Starting, SandboxStatus::Running] {
            let temp = tempdir().unwrap();
            let base = temp.path().canonicalize().unwrap();
            let backend = backend_with_runtime(&base, None).await;
            let mut previous = config(2, 1024);
            previous.spec.labels.insert("team".into(), "infra".into());
            saved_previous_config(&backend, &previous).await;

            let handle = backend
                .sandbox_ops()
                .get(backend.clone(), "api")
                .await
                .unwrap();
            let mut changed = config_with_mounts(vec![bind_mount("/data", "/srv/data", false)]);
            changed.spec.labels.insert("team".into(), "data".into());
            let changed_json = persist_config(&backend, &handle, &changed, None, None)
                .await
                .unwrap();

            // Another start claims the sandbox with the saved changes while the first start fails.
            let start_count = RefCell::new(0);
            let start = |_: DiskReservations, _: String| {
                let backend = &backend;
                let start_count = &start_count;
                async move {
                    *start_count.borrow_mut() += 1;
                    sandbox_entity::Entity::update_many()
                        .col_expr(
                            sandbox_entity::Column::Status,
                            Expr::value(competing_status),
                        )
                        .filter(sandbox_entity::Column::Name.eq("api"))
                        .exec(backend.as_local().unwrap().db().await?.write())
                        .await?;
                    Err::<(), _>(MicrosandboxError::Runtime("runtime exited".into()))
                }
            };

            let error = start_or_restore(
                &backend,
                &handle,
                changed_json.clone(),
                DiskReservations::default(),
                None,
                start,
            )
            .await
            .unwrap_err();
            let saved = backend
                .sandbox_ops()
                .get(backend.clone(), "api")
                .await
                .unwrap();

            let MicrosandboxError::Runtime(message) = error else {
                panic!("the runtime error changed type: {error:?}");
            };
            assert!(
                message.contains("the sandbox or its configuration changed concurrently"),
                "{message}"
            );
            assert_eq!(start_count.into_inner(), 1);
            assert_eq!(saved.config_json(), changed_json);
            assert_eq!(saved.config().unwrap().spec.labels, changed.spec.labels);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn restart_apply_that_cannot_start_keeps_the_previous_config() {
        let temp = tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let backend = backend_with_runtime(&base, None).await;
        let current = config(2, 1024);
        insert_sandbox(&backend, &current, SandboxStatus::Running).await;
        // Starts reach the runtime launch only when the sandbox directory exists.
        let sandbox_dir = backend.as_local().unwrap().sandboxes_dir().join("api");
        std::fs::create_dir_all(&sandbox_dir).unwrap();
        let data = base.join("data");
        std::fs::create_dir_all(&data).unwrap();
        let previous_json = serde_json::to_string(&current).unwrap();

        // The stale running record stops cleanly, but the fake runtime never starts.
        let error = SandboxModificationBuilder::new(backend.clone(), "api")
            .restart()
            .with_patch(SandboxModificationPatch {
                mounts: vec![bind_mount("/data", data.to_str().unwrap(), false)],
                ..SandboxModificationPatch::default()
            })
            .apply()
            .await
            .unwrap_err()
            .to_string();
        let handle = backend
            .sandbox_ops()
            .get(backend.clone(), "api")
            .await
            .unwrap();

        assert!(
            error.contains("previous configuration is saved, but the sandbox did not restart"),
            "{error}"
        );
        assert_eq!(handle.config_json(), previous_json);
        assert!(
            !matches!(
                handle.status_snapshot(),
                SandboxStatus::Running | SandboxStatus::Starting
            ),
            "{:?}",
            handle.status_snapshot()
        );
    }

    /// Insert a stopped sandbox whose saved configuration is pretty-printed, which
    /// re-serializing it would not reproduce. Returns the saved text.
    #[cfg(unix)]
    async fn saved_previous_config(backend: &Arc<dyn Context>, previous: &SandboxConfig) -> String {
        insert_stopped_sandbox(backend, previous).await;
        let handle = backend
            .sandbox_ops()
            .get(backend.clone(), "api")
            .await
            .unwrap();
        let previous_json = serde_json::to_string_pretty(previous).unwrap();

        persist_config_json(
            backend,
            &handle,
            previous_json.clone(),
            None,
            previous.spec.labels.clone(),
            ConfigWriteGuard {
                expected_config: handle.config_json(),
                expected_caller_overrides: None,
                expected_state: None,
            },
            None,
        )
        .await
        .unwrap();

        previous_json
    }

    #[test]
    fn a_repeated_env_key_plans_once_against_its_last_entry() {
        // Commands see the last entry for a key.
        let mut current = config(2, 1024);
        current.spec.env = vec![
            EnvVar::new("KEY", "a"),
            EnvVar::new("OTHER", "1"),
            EnvVar::new("KEY", "b"),
        ];
        let rows = |patch: SandboxModificationPatch| -> Vec<(Option<String>, Option<String>)> {
            build_plan(
                "api".to_string(),
                SandboxStatus::Stopped,
                &current,
                None,
                LiveControl::default(),
                false,
                patch,
                ModificationPolicy::NoRestart,
            )
            .changes
            .into_iter()
            .map(|change| {
                let PlannedChange::Config(change) = change else {
                    panic!("expected config change");
                };
                (change.before, change.after)
            })
            .collect()
        };
        let set = |env: Vec<EnvVar>| SandboxModificationPatch {
            env,
            ..SandboxModificationPatch::default()
        };
        let row = |before: &str, after: Option<&str>| {
            (Some(before.to_string()), after.map(str::to_string))
        };

        assert_eq!(
            rows(set(vec![EnvVar::new("KEY", "v")])),
            vec![row("KEY=b", Some("KEY=v"))]
        );
        assert_eq!(
            rows(set(vec![EnvVar::new("KEY", "a")])),
            vec![row("KEY=b", Some("KEY=a"))]
        );
        assert_eq!(
            rows(set(vec![EnvVar::new("KEY", "x"), EnvVar::new("KEY", "y")])),
            vec![row("KEY=b", Some("KEY=y"))]
        );
        assert!(rows(set(vec![EnvVar::new("KEY", "x"), EnvVar::new("KEY", "b")])).is_empty());
        assert_eq!(
            rows(SandboxModificationPatch {
                env_remove: vec!["KEY".to_string()],
                ..SandboxModificationPatch::default()
            }),
            vec![row("KEY=b", None)]
        );
    }

    #[test]
    fn applying_a_repeated_env_key_keeps_one_entry_with_the_new_value() {
        let mut current = config(2, 1024);
        current.spec.env = vec![
            EnvVar::new("KEY", "a"),
            EnvVar::new("OTHER", "1"),
            EnvVar::new("KEY", "b"),
            EnvVar::new("LAST", "1"),
        ];
        let patch = SandboxModificationPatch {
            env: vec![EnvVar::new("KEY", "x"), EnvVar::new("KEY", "y")],
            ..SandboxModificationPatch::default()
        };

        let mut changed = current.clone();
        changed.apply_modification(&patch);
        assert_eq!(
            changed.spec.env,
            vec![
                EnvVar::new("OTHER", "1"),
                EnvVar::new("KEY", "y"),
                EnvVar::new("LAST", "1"),
            ]
        );

        // A key already at its value plans no change, so apply leaves its entries.
        for env in [
            vec![EnvVar::new("KEY", "b")],
            vec![EnvVar::new("KEY", "x"), EnvVar::new("KEY", "b")],
        ] {
            let mut unchanged = current.clone();
            let patch = SandboxModificationPatch {
                env,
                labels: vec![("team".to_string(), "infra".to_string())],
                ..SandboxModificationPatch::default()
            };
            unchanged.apply_modification(&patch);
            assert_eq!(unchanged.spec.env, current.spec.env);
        }
    }

    #[test]
    fn setting_and_removing_the_same_key_is_a_conflict() {
        let patch = SandboxModificationPatch {
            env: vec![EnvVar::new("MODE", "prod")],
            env_remove: vec!["MODE".to_string()],
            labels: vec![("team".to_string(), "infra".to_string())],
            labels_remove: vec!["team".to_string()],
            ..SandboxModificationPatch::default()
        };

        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Stopped,
            &config(2, 1024),
            None,
            LiveControl::default(),
            false,
            patch,
            ModificationPolicy::NoRestart,
        );

        assert_eq!(plan.conflicts.len(), 2);
        assert_eq!(plan.conflicts[0].field, "env");
        assert!(plan.conflicts[0].message.contains("MODE"));
        assert_eq!(plan.conflicts[1].field, "label");
        assert!(plan.conflicts[1].message.contains("team"));
        assert!(validate_apply_supported(&plan).is_err());
    }

    #[tokio::test]
    async fn setting_an_invalid_label_key_is_refused_and_nothing_is_saved() {
        let temp = tempdir().unwrap();
        let backend: Arc<dyn Context> = Arc::new(
            LocalContext::builder()
                .config_path(temp.path().join("config.json"))
                .managed_config_path(temp.path().join("managed.json"))
                .home(temp.path())
                .build()
                .unwrap(),
        );
        let pools = backend.as_local().unwrap().db().await.unwrap();
        // `sandbox.legacy` stands in for a key saved before modify checked keys.
        let mut current = config(2, 1024);
        current.spec.labels.insert("team".into(), "infra".into());
        current
            .spec
            .labels
            .insert("sandbox.legacy".into(), "old".into());
        let stored_json = serde_json::to_string(&current).unwrap();
        let model = sandbox_entity::ActiveModel {
            name: Set(current.spec.name.clone()),
            config: Set(stored_json.clone()),
            active_config: Set(None),
            status: Set(SandboxStatus::Stopped),
            ephemeral: Set(false),
            ..Default::default()
        }
        .insert(pools.write())
        .await
        .unwrap();
        let stored_config = || async {
            sandbox_entity::Entity::find_by_id(model.id)
                .one(pools.read())
                .await
                .unwrap()
                .unwrap()
                .config
        };

        for key in ["", "sandbox.id"] {
            let plan = SandboxModificationBuilder::new(backend.clone(), "api")
                .label(key, "x")
                .dry_run()
                .await
                .unwrap();
            assert_eq!(plan.conflicts.len(), 1, "key {key:?}");
            assert_eq!(plan.conflicts[0].field, LABEL_FIELD);

            let error = SandboxModificationBuilder::new(backend.clone(), "api")
                .label(key, "x")
                .apply()
                .await
                .expect_err(&format!("key {key:?} was applied"));
            assert!(error.to_string().contains("label key"), "{error}");
            assert_eq!(stored_config().await, stored_json);
        }

        let plan = SandboxModificationBuilder::new(backend.clone(), "api")
            .remove_label("sandbox.legacy")
            .apply()
            .await
            .unwrap();
        assert!(plan.applied);
        let saved: SandboxConfig = serde_json::from_str(&stored_config().await).unwrap();
        assert_eq!(
            saved.spec.labels.into_iter().collect::<Vec<_>>(),
            vec![("team".to_string(), "infra".to_string())]
        );
    }

    #[test]
    fn secret_plan_never_contains_secret_values() {
        const VALUE_SENTINEL: &str = "modify-plan-secret-sentinel";

        // Put real material into the input: an empty value would make the
        // absence assertion pass even if planning accidentally copied it.
        let patch = SandboxModificationPatch {
            secrets: vec![SecretModificationPatch {
                name: "API_KEY".to_string(),
                source: None,
                value: zeroize::Zeroizing::new(VALUE_SENTINEL.to_string()),
                placeholder: None,
                allowed_hosts: vec!["api.example.com".to_string()],
                ..SecretModificationPatch::default()
            }],
            ..SandboxModificationPatch::default()
        };

        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Running,
            &config(2, 1024),
            None,
            LiveControl::default(),
            false,
            patch,
            ModificationPolicy::NoRestart,
        );
        let json = serde_json::to_string(&plan).unwrap();

        assert!(json.contains("$MSB_API_KEY"));
        assert!(json.contains("api.example.com"));
        assert!(!json.contains(VALUE_SENTINEL));
        assert!(!format!("{plan:?}").contains(VALUE_SENTINEL));
        assert_eq!(plan.sandbox, "api");

        let PlannedChange::Secret(change) = &plan.changes[0] else {
            panic!("expected secret change");
        };
        assert_eq!(change.field, SECRET_FIELD);
        assert_eq!(change.change, SecretChangeKind::Added);
        #[cfg(feature = "net")]
        assert_eq!(change.disposition, ModificationDisposition::RequiresRestart);
        // A build without network support must still redact a refused secret plan.
        #[cfg(not(feature = "net"))]
        assert_eq!(change.disposition, ModificationDisposition::Unsupported);
    }

    //----------------------------------------------------------------------------------------------
    // Tests: Secrets
    //----------------------------------------------------------------------------------------------

    #[cfg(feature = "net")]
    const SECRET_SENTINEL: &str = "sentinel-secret-value";

    #[cfg(feature = "net")]
    fn config_with_secret(name: &str, value: &str) -> SandboxConfig {
        use microsandbox_network::secrets::config::{HostPattern, SecretEntry, SecretSubstitution};

        let mut config = config(2, 1024);
        let mut network = config.local_network_config().unwrap();
        network.secrets.secrets.push(SecretEntry {
            env_var: name.to_string(),
            value: zeroize::Zeroizing::new(value.to_string()),
            source: None,
            placeholder: format!("$MSB_{name}"),
            allowed_hosts: vec![HostPattern::Exact("api.example.com".into())],
            substitution: SecretSubstitution::default(),
            passthrough_hosts: Vec::new(),
            violation_action: None,
            require_tls_identity: true,
        });
        // Mirror the top-level sandbox builder's create-time policy.
        crate::sandbox::config::ensure_tls_for_secrets(&mut network);
        config.set_local_network_config(network).unwrap();
        config
    }

    /// The pre-fix shape this bug used to persist: a secret with TLS off.
    #[cfg(feature = "net")]
    fn config_with_secret_and_tls_disabled(name: &str, value: &str) -> SandboxConfig {
        let mut config = config_with_secret(name, value);
        let mut network = config.local_network_config().unwrap();
        network.tls.enabled = false;
        config.set_local_network_config(network).unwrap();
        config
    }

    /// A deliberate plain-HTTP secret configuration: substitution is allowed
    /// without TLS identity, so interception stays off.
    #[cfg(feature = "net")]
    fn config_with_plain_http_secret_and_tls_disabled(name: &str, value: &str) -> SandboxConfig {
        let mut config = config_with_secret_and_tls_disabled(name, value);
        let mut network = config.local_network_config().unwrap();
        network.secrets.secrets[0].require_tls_identity = false;
        config.set_local_network_config(network).unwrap();
        config
    }

    /// A source-based spec for `name`, resolving from the same-named host
    /// environment variable.
    #[cfg(feature = "net")]
    fn source_spec(name: &str, hosts: &[&str]) -> SecretModificationPatch {
        SecretModificationPatch {
            name: name.to_string(),
            source: Some(SecretSource::Env {
                var: name.to_string(),
            }),
            allowed_hosts: hosts.iter().map(ToString::to_string).collect(),
            ..SecretModificationPatch::default()
        }
    }

    /// A material-free spec for `name` (hosts and/or placeholder only).
    #[cfg(feature = "net")]
    fn bare_spec(name: &str, hosts: &[&str]) -> SecretModificationPatch {
        SecretModificationPatch {
            name: name.to_string(),
            allowed_hosts: hosts.iter().map(ToString::to_string).collect(),
            ..SecretModificationPatch::default()
        }
    }

    #[cfg(feature = "net")]
    fn patch_with_specs(specs: Vec<SecretModificationPatch>) -> SandboxModificationPatch {
        SandboxModificationPatch {
            secrets: specs,
            ..SandboxModificationPatch::default()
        }
    }

    /// The shared planner's output for `patch` against a stopped sandbox with `saved`.
    #[cfg(feature = "net")]
    fn stopped_secret_plan(
        saved: &[SecretSettings],
        patch: &SandboxModificationPatch,
    ) -> secret_plan::SecretPlanOutput {
        let desired: Vec<DesiredSecret> = patch.secrets.iter().map(DesiredSecret::from).collect();
        secret_plan::plan(&SecretPlanInput {
            status: SecretPlanStatus::Stopped,
            policy: ModificationPolicy::NoRestart,
            capability: LiveControl::default().into(),
            saved,
            running: None,
            secrets: &desired,
            secrets_remove: &patch.secrets_remove,
        })
    }

    /// The secret conflicts the shared planner raises for `patch` against `config`.
    #[cfg(feature = "net")]
    fn planned_conflicts(
        config: &SandboxConfig,
        patch: &SandboxModificationPatch,
    ) -> Vec<ModificationConflict> {
        stopped_secret_plan(&secret_settings(config), patch).conflicts
    }

    /// The saved settings of the secret `name` in `config`.
    #[cfg(feature = "net")]
    fn saved_secret(config: &SandboxConfig, name: &str) -> Option<SecretSettings> {
        secret_settings(config)
            .into_iter()
            .find(|secret| secret.name == name)
    }

    /// Whether the shared planner sees a policy change of `spec` against `saved`.
    #[cfg(feature = "net")]
    fn plans_policy_change(spec: &SecretModificationPatch, saved: Option<&SecretSettings>) -> bool {
        let saved: Vec<SecretSettings> = saved.into_iter().cloned().collect();
        let patch = patch_with_specs(vec![spec.clone()]);
        stopped_secret_plan(&saved, &patch)
            .aspects
            .get(&spec.name)
            .is_some_and(|aspects| aspects.contains(&SecretAspect::PolicyUpdated))
    }

    #[cfg(feature = "net")]
    fn format_host_pattern(host: microsandbox_network::secrets::config::HostPattern) -> String {
        match host {
            microsandbox_network::secrets::config::HostPattern::Exact(host)
            | microsandbox_network::secrets::config::HostPattern::Wildcard(host) => host,
            microsandbox_network::secrets::config::HostPattern::Any => "*".to_string(),
        }
    }

    #[cfg(feature = "net")]
    fn secret_policy_specs() -> Vec<SecretModificationPatch> {
        vec![
            SecretModificationPatch {
                substitution: Some(SecretSubstitution {
                    headers: false,
                    header_fields: Vec::new(),
                    query: true,
                    body: true,
                }),
                ..bare_spec("API_KEY", &[])
            },
            SecretModificationPatch {
                violation_action: Some(SecretViolationAction::BlockAndTerminate),
                ..bare_spec("API_KEY", &[])
            },
            SecretModificationPatch {
                require_tls_identity: Some(false),
                ..bare_spec("API_KEY", &[])
            },
            SecretModificationPatch {
                passthrough_hosts: vec!["logs.example.com".into()],
                ..bare_spec("API_KEY", &[])
            },
            SecretModificationPatch {
                substitution: Some(SecretSubstitution {
                    header_fields: vec!["authorization".into(), "x-api-key".into()],
                    ..SecretSubstitution::default()
                }),
                ..bare_spec("API_KEY", &[])
            },
        ]
    }

    #[cfg(feature = "net")]
    #[tokio::test]
    async fn secret_policy_edits_are_planned_and_never_sent_live() {
        let config = config_with_secret("API_KEY", SECRET_SENTINEL);
        for spec in secret_policy_specs() {
            for (status, policy, expected, apply_allowed) in [
                (
                    SandboxStatus::Running,
                    ModificationPolicy::NoRestart,
                    ModificationDisposition::RequiresRestart,
                    false,
                ),
                (
                    SandboxStatus::Running,
                    ModificationPolicy::Restart,
                    ModificationDisposition::RequiresRestart,
                    true,
                ),
                (
                    SandboxStatus::Running,
                    ModificationPolicy::NextStart,
                    ModificationDisposition::NextStart,
                    true,
                ),
                (
                    SandboxStatus::Stopped,
                    ModificationPolicy::NoRestart,
                    ModificationDisposition::NextStart,
                    true,
                ),
                (
                    SandboxStatus::Stopped,
                    ModificationPolicy::Restart,
                    ModificationDisposition::NextStart,
                    true,
                ),
                (
                    SandboxStatus::Stopped,
                    ModificationPolicy::NextStart,
                    ModificationDisposition::NextStart,
                    true,
                ),
                (
                    SandboxStatus::Paused,
                    ModificationPolicy::NoRestart,
                    ModificationDisposition::Unsupported,
                    false,
                ),
                (
                    SandboxStatus::Paused,
                    ModificationPolicy::Restart,
                    ModificationDisposition::Unsupported,
                    false,
                ),
                (
                    SandboxStatus::Paused,
                    ModificationPolicy::NextStart,
                    ModificationDisposition::NextStart,
                    true,
                ),
            ] {
                for supported in [false, true] {
                    for combined_change in 0..3 {
                        let mut spec = spec.clone();
                        match combined_change {
                            1 => spec.allowed_hosts = vec!["other.example.com".into()],
                            2 => spec.value = SECRET_SENTINEL.to_string().into(),
                            _ => {}
                        }
                        let patch = patch_with_specs(vec![spec]);
                        let plan = build_plan(
                            "api".into(),
                            status,
                            &config,
                            Some(&config),
                            LiveControl {
                                secrets: supported,
                                ..Default::default()
                            },
                            false,
                            patch.clone(),
                            policy,
                        );
                        assert_eq!(plan.changes.len(), 1);
                        match &plan.changes[0] {
                            PlannedChange::Config(change) => {
                                assert_eq!(change.field, "secret.API_KEY.policy");
                                assert_eq!(change.change, ChangeKind::Updated);
                                assert_eq!(change.disposition, expected);
                            }
                            PlannedChange::Secret(change) => {
                                assert_ne!(combined_change, 0);
                                assert_eq!(change.disposition, expected);
                            }
                        }
                        assert!(live_secret_updates(&plan, &patch).await.unwrap().is_empty());
                        assert_eq!(validate_apply_supported(&plan).is_ok(), apply_allowed,);
                        assert_eq!(
                            plan_requires_restart(&plan),
                            expected == ModificationDisposition::RequiresRestart
                        );
                        assert!(
                            !serde_json::to_string(&plan)
                                .unwrap()
                                .contains(SECRET_SENTINEL)
                        );
                        assert!(plan.warnings.is_empty());
                    }
                }
            }
        }
    }

    #[cfg(feature = "net")]
    #[tokio::test]
    async fn secret_policy_comparison_preserves_noops_and_checks_active_rules() {
        let original = config_with_secret("API_KEY", SECRET_SENTINEL);
        for spec in secret_policy_specs() {
            let patch = patch_with_specs(vec![spec]);
            let mut desired = original.clone();
            desired.update_secrets(&patch).unwrap();
            let plan = build_plan(
                "api".into(),
                SandboxStatus::Running,
                &desired,
                Some(&desired),
                LiveControl {
                    secrets: true,
                    ..Default::default()
                },
                false,
                patch.clone(),
                ModificationPolicy::NoRestart,
            );
            assert!(
                plan.changes.is_empty(),
                "identical explicit policies are no-ops"
            );

            let pending = build_plan(
                "api".into(),
                SandboxStatus::Running,
                &desired,
                Some(&original),
                LiveControl {
                    secrets: true,
                    ..Default::default()
                },
                false,
                patch.clone(),
                ModificationPolicy::NoRestart,
            );
            assert!(plan_requires_restart(&pending));
            assert!(validate_apply_supported(&pending).is_err());
            assert!(
                live_secret_updates(&pending, &patch)
                    .await
                    .unwrap()
                    .is_empty()
            );

            let omitted = patch_with_specs(vec![bare_spec("API_KEY", &[])]);
            let unchanged = build_plan(
                "api".into(),
                SandboxStatus::Running,
                &desired,
                Some(&desired),
                LiveControl {
                    secrets: true,
                    ..Default::default()
                },
                false,
                omitted,
                ModificationPolicy::NoRestart,
            );
            assert!(
                unchanged.changes.is_empty(),
                "omitted fields preserve existing policies"
            );
        }
    }

    #[cfg(feature = "net")]
    #[tokio::test]
    async fn applying_stopped_secret_policy_edits_persists_each_option() {
        let temp = tempdir().unwrap();
        let backend: Arc<dyn Context> = Arc::new(
            LocalContext::builder()
                .config_path(temp.path().join("config.json"))
                .managed_config_path(temp.path().join("managed.json"))
                .home(temp.path())
                .build()
                .unwrap(),
        );
        let pools = backend.as_local().unwrap().db().await.unwrap();
        for (index, spec) in secret_policy_specs().into_iter().enumerate() {
            let mut current = config_with_secret("API_KEY", SECRET_SENTINEL);
            current.spec.name = format!("policy-{index}");
            let model = sandbox_entity::ActiveModel {
                name: Set(current.spec.name.clone()),
                config: Set(serde_json::to_string(&current).unwrap()),
                active_config: Set(None),
                status: Set(SandboxStatus::Stopped),
                ephemeral: Set(false),
                ..Default::default()
            }
            .insert(pools.write())
            .await
            .unwrap();
            let patch = patch_with_specs(vec![spec]);
            let plan = SandboxModificationBuilder::new(backend.clone(), &current.spec.name)
                .with_patch(patch.clone())
                .apply()
                .await
                .unwrap();
            assert!(plan.applied);
            assert_eq!(plan.changes.len(), 1);
            let row = sandbox_entity::Entity::find_by_id(model.id)
                .one(pools.read())
                .await
                .unwrap()
                .unwrap();
            assert!(row.active_config.is_none());
            let saved: SandboxConfig = serde_json::from_str(&row.config).unwrap();
            let network = saved.local_network_config().unwrap();
            let entry = &network.secrets.secrets[0];
            match index {
                0 => {
                    assert!(!entry.substitution.headers);
                    assert!(entry.substitution.query);
                    assert!(entry.substitution.body);
                }
                1 => assert_eq!(
                    entry.violation_action,
                    Some(SecretViolationAction::BlockAndTerminate)
                ),
                2 => assert!(!entry.require_tls_identity),
                3 => assert_eq!(
                    entry
                        .passthrough_hosts
                        .iter()
                        .cloned()
                        .map(format_host_pattern)
                        .collect::<Vec<_>>(),
                    vec!["logs.example.com"]
                ),
                4 => assert_eq!(
                    entry.substitution.header_fields,
                    vec!["authorization", "x-api-key"]
                ),
                _ => unreachable!(),
            }
            assert!(!plans_policy_change(
                &patch.secrets[0],
                saved_secret(&saved, "API_KEY").as_ref()
            ));
            assert_eq!(
                &*saved.local_network_config().unwrap().secrets.secrets[0].value,
                SECRET_SENTINEL
            );
            let repeat = SandboxModificationBuilder::new(backend.clone(), &current.spec.name)
                .with_patch(patch)
                .apply()
                .await
                .unwrap();
            assert!(repeat.changes.is_empty());
        }
    }

    /// A restart-backed modification must refuse a prospective configuration the
    /// selected runtime cannot launch before stopping the VM. Regression: the
    /// capability check used to run only in the start that followed `stop`, which
    /// left the workload down with the rejected change persisted.
    #[cfg(all(unix, feature = "net"))]
    #[tokio::test]
    async fn restart_preflight_leaves_a_running_sandbox_untouched() {
        use std::os::unix::fs::PermissionsExt;

        use crate::config::{GlobalConfig, PathsConfig};

        // Keep the home path short: the restart sequence derives Unix socket paths
        // from it, and a long macOS temporary directory can exceed the socket limit.
        let temp = tempfile::Builder::new()
            .prefix("msb-restart-preflight-")
            .tempdir_in("/tmp")
            .unwrap();
        let home = temp.path().join("home");
        std::fs::create_dir_all(&home).unwrap();

        // A `#!` wrapper has no embedded version metadata, so it resolves as a
        // legacy launch contract and the pre-stop validation refuses the proxy at
        // the legacy network gate. The auth-specific capability gate needs a real
        // executable that also answers the capability probe, which a unit test
        // cannot fake; `http_connect_credentials_require_runtime_support_before_launch`
        // covers that gate, and this test covers where the gate runs.
        let msb = temp.path().join("msb");
        std::fs::write(
            &msb,
            "#!/bin/sh\n\
             case \"$1\" in\n\
             --version) printf 'msb 0.6.18\\n' ;;\n\
             __launch-protocol) printf '%s' '{\"protocols\":[2,1],\"http_connect_proxy\":true}' ;;\n\
             *) exit 1 ;;\n\
             esac\n",
        )
        .unwrap();
        std::fs::set_permissions(&msb, std::fs::Permissions::from_mode(0o700)).unwrap();
        let library = temp
            .path()
            .join(microsandbox_utils::libkrunfw_filename(std::env::consts::OS));
        std::fs::write(&library, b"").unwrap();

        let backend: Arc<dyn Context> =
            Arc::new(crate::test_support::local_backend(GlobalConfig {
                home: Some(home),
                paths: PathsConfig {
                    msb: Some(msb),
                    libkrunfw: Some(library),
                    ..Default::default()
                },
                ..Default::default()
            }));

        let mut config = config(2, 1024);
        config.spec.name = "restart-preflight".to_string();
        let mut network = config.local_network_config().unwrap();
        network.outbound_proxy = Some(
            serde_json::from_value(serde_json::json!({
                "protocol": "http_connect",
                "address": "127.0.0.1:3128",
                "credentials": {
                    "username": "proxy-user",
                    "password": {"kind": "env", "var": "HTTP_CONNECT_PASSWORD"}
                }
            }))
            .unwrap(),
        );
        config.set_local_network_config(network).unwrap();

        // The row has no recorded runtime, so `stop` converges the stale `Running`
        // status instead of failing. That keeps the pre-fix ordering observable: the
        // stop, the persisted change, and the failed start all happen for real.
        let local = backend.as_local().unwrap();
        let db = local.db().await.unwrap();
        let row = sandbox_entity::ActiveModel {
            name: Set(config.spec.name.clone()),
            config: Set(serde_json::to_string(&config).unwrap()),
            active_config: Set(None),
            status: Set(SandboxStatus::Running),
            ephemeral: Set(false),
            ..Default::default()
        }
        .insert(db.write())
        .await
        .unwrap();

        let result = SandboxModificationBuilder::new(backend.clone(), &config.spec.name)
            .workdir("/srv")
            .restart()
            .apply()
            .await;

        // The workload and the durable configuration are the regression signal: a
        // preflight that runs after the stop leaves the sandbox terminal and the
        // rejected change already persisted, whatever the start then reports.
        let saved = sandbox_entity::Entity::find_by_id(row.id)
            .one(db.read())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            saved.status,
            SandboxStatus::Running,
            "the restart preflight must fail before stopping the workload"
        );

        let persisted: SandboxConfig = serde_json::from_str(&saved.config).unwrap();
        assert_eq!(
            persisted.spec.runtime.workdir, config.spec.runtime.workdir,
            "the rejected change must not be persisted"
        );
        assert_eq!(
            persisted.local_network_config().unwrap().outbound_proxy,
            config.local_network_config().unwrap().outbound_proxy,
            "the durable network configuration must be unchanged"
        );

        // The security-capability refusal must happen before stopping or persisting changes.
        let error = result.expect_err("an unsupported runtime must refuse the restart");
        assert!(
            error.to_string().contains("upgrade required")
                && error.to_string().contains("protected sandbox state"),
            "unexpected error: {error}"
        );
    }

    /// The `tls` change a secret patch emits when it must turn interception on.
    #[cfg(feature = "net")]
    fn tls_plan_change(plan: &SandboxModificationPlan) -> Option<&ConfigPlannedChange> {
        field_changes(plan, TLS_FIELD).next()
    }

    #[cfg(feature = "net")]
    fn secret_plan_dispositions(plan: &SandboxModificationPlan) -> Vec<ModificationDisposition> {
        plan.changes
            .iter()
            .map(|change| match change {
                PlannedChange::Secret(change) => change.disposition,
                PlannedChange::Config(_) => panic!("expected secret change"),
            })
            .collect()
    }

    #[cfg(feature = "net")]
    fn secret_plan_kinds(plan: &SandboxModificationPlan) -> Vec<SecretChangeKind> {
        plan.changes
            .iter()
            .map(|change| match change {
                PlannedChange::Secret(change) => change.change,
                PlannedChange::Config(_) => panic!("expected secret change"),
            })
            .collect()
    }

    #[cfg(feature = "net")]
    #[test]
    fn running_secret_rotate_remove_hosts_classify_live_with_runtime_support() {
        let mut config = config_with_secret("API_KEY", SECRET_SENTINEL);
        let mut network = config.local_network_config().unwrap();
        let mut other = network.secrets.secrets[0].clone();
        other.env_var = "OTHER_KEY".to_string();
        other.placeholder = "$MSB_OTHER_KEY".to_string();
        network.secrets.secrets.push(other);
        config.set_local_network_config(network).unwrap();

        let patch = patch_with_specs(vec![
            source_spec("API_KEY", &[]),
            bare_spec("OTHER_KEY", &["*.example.org"]),
        ]);
        let removal_patch = SandboxModificationPatch {
            secrets_remove: vec!["API_KEY".to_string()],
            ..SandboxModificationPatch::default()
        };

        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Running,
            &config,
            None,
            LiveControl {
                root_disk_grow: false,
                cpu_resize: false,
                memory_resize: false,
                secrets: true,
                ..Default::default()
            },
            false,
            patch,
            ModificationPolicy::NoRestart,
        );

        assert_eq!(
            secret_plan_kinds(&plan),
            vec![SecretChangeKind::Rotated, SecretChangeKind::HostsUpdated]
        );
        assert_eq!(
            secret_plan_dispositions(&plan),
            vec![ModificationDisposition::Live; 2]
        );
        assert!(plan.conflicts.is_empty());
        assert!(plan.warnings.is_empty());
        assert!(validate_apply_supported(&plan).is_ok());

        let removal_plan = build_plan(
            "api".to_string(),
            SandboxStatus::Running,
            &config,
            None,
            LiveControl {
                root_disk_grow: false,
                cpu_resize: false,
                memory_resize: false,
                secrets: true,
                ..Default::default()
            },
            false,
            removal_patch,
            ModificationPolicy::NoRestart,
        );
        assert_eq!(
            secret_plan_kinds(&removal_plan),
            vec![SecretChangeKind::Removed]
        );
        assert_eq!(
            secret_plan_dispositions(&removal_plan),
            vec![ModificationDisposition::Live]
        );
    }

    #[cfg(feature = "net")]
    #[test]
    fn running_secret_add_and_placeholder_change_require_restart_even_with_live_support() {
        let config = config_with_secret("API_KEY", SECRET_SENTINEL);
        let mut patch = patch_with_specs(vec![source_spec("NEW_KEY", &["api.new.test"])]);
        let mut placeholder_spec = bare_spec("API_KEY", &[]);
        placeholder_spec.placeholder = Some("$ROTATED_REF".to_string());
        patch.secrets.push(placeholder_spec);

        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Running,
            &config,
            None,
            LiveControl {
                root_disk_grow: false,
                cpu_resize: false,
                memory_resize: false,
                secrets: true,
                ..Default::default()
            },
            false,
            patch,
            ModificationPolicy::NoRestart,
        );

        assert_eq!(
            secret_plan_kinds(&plan),
            vec![
                SecretChangeKind::Added,
                SecretChangeKind::PlaceholderUpdated
            ]
        );
        assert_eq!(
            secret_plan_dispositions(&plan),
            vec![ModificationDisposition::RequiresRestart; 2]
        );
        assert!(validate_apply_supported(&plan).is_err());
    }

    #[cfg(feature = "net")]
    #[test]
    fn running_rotate_with_placeholder_change_requires_restart_even_with_live_support() {
        let config = config_with_secret("API_KEY", SECRET_SENTINEL);
        let mut spec = source_spec("API_KEY", &[]);
        spec.placeholder = Some("$NEW_REF".to_string());
        let patch = patch_with_specs(vec![spec]);

        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Running,
            &config,
            None,
            LiveControl {
                root_disk_grow: false,
                cpu_resize: false,
                memory_resize: false,
                secrets: true,
                ..Default::default()
            },
            false,
            patch,
            ModificationPolicy::NoRestart,
        );

        let PlannedChange::Secret(change) = &plan.changes[0] else {
            panic!("expected secret change");
        };
        assert_eq!(change.change, SecretChangeKind::Rotated);
        assert_eq!(change.disposition, ModificationDisposition::RequiresRestart);
        assert!(
            change
                .reason
                .as_deref()
                .is_some_and(|reason| reason.contains("placeholder"))
        );
        // No live-support warning: the restart is forced by the placeholder,
        // not by a runtime gap.
        assert!(plan.warnings.is_empty());
    }

    #[cfg(feature = "net")]
    #[test]
    fn running_secret_rotate_requires_restart_without_runtime_support() {
        let config = config_with_secret("API_KEY", SECRET_SENTINEL);
        let patch = patch_with_specs(vec![source_spec("API_KEY", &[])]);

        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Running,
            &config,
            None,
            LiveControl::default(),
            false,
            patch,
            ModificationPolicy::NoRestart,
        );

        let PlannedChange::Secret(change) = &plan.changes[0] else {
            panic!("expected secret change");
        };
        assert_eq!(change.disposition, ModificationDisposition::RequiresRestart);
        assert_eq!(
            change.reason.as_deref(),
            Some(LIVE_SECRET_RECONFIGURE_UNAVAILABLE)
        );
        assert!(
            plan.warnings
                .iter()
                .any(|warning| warning.field == SECRET_FIELD)
        );
        assert!(validate_apply_supported(&plan).is_err());
        // The restart policy unblocks the same plan shape.
        let restart_plan = SandboxModificationPlan {
            policy: ModificationPolicy::Restart,
            ..plan
        };
        assert!(validate_apply_supported(&restart_plan).is_ok());
    }

    #[cfg(feature = "net")]
    #[test]
    fn stopped_secret_changes_are_next_start_and_apply_supported() {
        let config = config_with_secret("API_KEY", SECRET_SENTINEL);
        let patch = patch_with_specs(vec![source_spec("API_KEY", &[])]);

        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Stopped,
            &config,
            None,
            LiveControl::default(),
            false,
            patch,
            ModificationPolicy::NoRestart,
        );

        assert_eq!(
            secret_plan_dispositions(&plan),
            vec![ModificationDisposition::NextStart]
        );
        assert!(validate_apply_supported(&plan).is_ok());
    }

    #[cfg(feature = "net")]
    #[test]
    fn planner_infers_change_kinds_from_spec_diffs() {
        let config = config_with_secret("API_KEY", SECRET_SENTINEL);

        // Material on an existing secret: rotated (source or value alike).
        let mut value_spec = bare_spec("API_KEY", &[]);
        value_spec.value = zeroize::Zeroizing::new("new-material".to_string());
        for spec in [source_spec("API_KEY", &[]), value_spec] {
            let plan = build_plan(
                "api".to_string(),
                SandboxStatus::Stopped,
                &config,
                None,
                LiveControl::default(),
                false,
                patch_with_specs(vec![spec]),
                ModificationPolicy::NoRestart,
            );
            assert_eq!(secret_plan_kinds(&plan), vec![SecretChangeKind::Rotated]);
            assert!(plan.conflicts.is_empty());
        }

        // Material for an unknown name: added.
        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Stopped,
            &config,
            None,
            LiveControl::default(),
            false,
            patch_with_specs(vec![source_spec("NEW_KEY", &["api.new.test"])]),
            ModificationPolicy::NoRestart,
        );
        assert_eq!(secret_plan_kinds(&plan), vec![SecretChangeKind::Added]);
        assert!(plan.conflicts.is_empty());

        // Hosts-only diff: hosts updated.
        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Stopped,
            &config,
            None,
            LiveControl::default(),
            false,
            patch_with_specs(vec![bare_spec("API_KEY", &["*.example.org"])]),
            ModificationPolicy::NoRestart,
        );
        assert_eq!(
            secret_plan_kinds(&plan),
            vec![SecretChangeKind::HostsUpdated]
        );

        // Placeholder-only diff: placeholder updated.
        let mut spec = bare_spec("API_KEY", &[]);
        spec.placeholder = Some("$NEW_REF".to_string());
        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Stopped,
            &config,
            None,
            LiveControl::default(),
            false,
            patch_with_specs(vec![spec]),
            ModificationPolicy::NoRestart,
        );
        assert_eq!(
            secret_plan_kinds(&plan),
            vec![SecretChangeKind::PlaceholderUpdated]
        );
    }

    #[cfg(feature = "net")]
    #[test]
    fn spec_matching_current_state_is_a_declarative_noop() {
        let config = config_with_secret("API_KEY", SECRET_SENTINEL);

        // Same hosts, same placeholder, no material: nothing to change.
        let mut spec = bare_spec("API_KEY", &["api.example.com"]);
        spec.placeholder = Some("$MSB_API_KEY".to_string());
        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Stopped,
            &config,
            None,
            LiveControl::default(),
            false,
            patch_with_specs(vec![spec]),
            ModificationPolicy::NoRestart,
        );
        assert!(plan.changes.is_empty());
        assert!(plan.conflicts.is_empty());

        // Removing a secret that does not exist is also a no-op.
        let patch = SandboxModificationPatch {
            secrets_remove: vec!["MISSING".to_string()],
            ..SandboxModificationPatch::default()
        };
        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Stopped,
            &config,
            None,
            LiveControl::default(),
            false,
            patch,
            ModificationPolicy::NoRestart,
        );
        assert!(plan.changes.is_empty());
    }

    #[cfg(feature = "net")]
    #[test]
    fn secret_conflicts_reject_impossible_patches() {
        let config = config_with_secret("API_KEY", SECRET_SENTINEL);

        // Adding a new secret without any allowed host.
        let patch = patch_with_specs(vec![source_spec("NEW_KEY", &[])]);
        let conflicts = planned_conflicts(&config, &patch);
        assert!(conflicts[0].message.contains("allowed host"));

        // A new secret needs material (source or value).
        let patch = patch_with_specs(vec![bare_spec("MISSING", &["api.example.com"])]);
        let conflicts = planned_conflicts(&config, &patch);
        assert!(conflicts[0].message.contains("source or value"));

        // Value and source together are ambiguous.
        let mut spec = source_spec("API_KEY", &[]);
        spec.value = zeroize::Zeroizing::new("inline-material".to_string());
        let patch = patch_with_specs(vec![spec]);
        let conflicts = planned_conflicts(&config, &patch);
        assert!(conflicts[0].message.contains("mutually exclusive"));

        // Store-backed sources are valid durable references.
        let mut spec = source_spec("API_KEY", &[]);
        spec.source = Some(SecretSource::store("team/api-key"));
        let patch = patch_with_specs(vec![spec]);
        let conflicts = planned_conflicts(&config, &patch);
        assert!(conflicts.is_empty());

        // Configuring and removing the same secret in one patch.
        let mut patch = patch_with_specs(vec![source_spec("API_KEY", &[])]);
        patch.secrets_remove.push("API_KEY".to_string());
        let conflicts = planned_conflicts(&config, &patch);
        assert!(conflicts[0].message.contains("both configured and removed"));

        // A spec without a name cannot target anything.
        let patch = patch_with_specs(vec![SecretModificationPatch::default()]);
        let conflicts = planned_conflicts(&config, &patch);
        assert!(conflicts[0].message.contains("needs a name"));
    }

    /// Regression for #1422: the first secret left `tls.enabled` false, so the
    /// placeholder reached the upstream unsubstituted.
    #[cfg(feature = "net")]
    #[test]
    fn adding_first_secret_enables_tls_in_durable_config() {
        let mut config = config(2, 1024);
        assert!(!config.local_network_config().unwrap().tls.enabled);

        let patch = patch_with_specs(vec![source_spec("API_KEY", &["api.example.com"])]);
        config.update_secrets(&patch).unwrap();

        let network = config.local_network_config().unwrap();
        assert_eq!(network.secrets.secrets.len(), 1);
        assert!(network.tls.enabled);
    }

    #[cfg(feature = "net")]
    #[test]
    fn first_secret_on_ephemeral_sandbox_needs_live_install_and_trust() {
        let mut config = config(2, 1024);
        config.spec.lifecycle.ephemeral = true;
        config.spec.network.enabled = true;
        let mut spec = source_spec("TOKEN", &["service.example"]);
        spec.placeholder = Some("custom-token".into());
        let patch = patch_with_specs(vec![spec]);
        let preview = |secrets_install, guest_trust| {
            build_plan(
                "worker".into(),
                SandboxStatus::Running,
                &config,
                Some(&config),
                LiveControl {
                    secrets_install,
                    guest_trust,
                    network: true,
                    ..Default::default()
                },
                false,
                patch.clone(),
                ModificationPolicy::NoRestart,
            )
        };
        let plan = preview(true, true);
        assert!(validate_apply_supported(&plan).is_ok(), "{plan:?}");
        assert_eq!(plan.changes.len(), 2);
        assert!(plan.changes.iter().any(|change| matches!(
            change, PlannedChange::Secret(secret)
                if secret.change == SecretChangeKind::Added
                    && secret.disposition == ModificationDisposition::Live
        )));
        assert_eq!(
            tls_plan_change(&plan).unwrap().disposition,
            ModificationDisposition::Live
        );
        for plan in [preview(true, false), preview(false, true)] {
            assert!(validate_apply_supported(&plan).is_err());
        }
    }

    #[cfg(feature = "net")]
    #[test]
    fn live_add_uses_existing_tls_and_preserves_deferred_removals() {
        let config = config_with_secret("TOKEN", SECRET_SENTINEL);
        let patch = patch_with_specs(vec![source_spec("SECOND", &["service.example"])]);
        let plan = |active: &SandboxConfig, policy| {
            build_plan(
                "worker".into(),
                SandboxStatus::Running,
                &config,
                Some(active),
                LiveControl {
                    secrets_install: true,
                    ..Default::default()
                },
                false,
                patch.clone(),
                policy,
            )
        };
        assert_eq!(
            secret_plan_dispositions(&plan(&config, ModificationPolicy::NoRestart)),
            [ModificationDisposition::Live]
        );
        assert_eq!(
            secret_plan_dispositions(&plan(&config, ModificationPolicy::NextStart)),
            [ModificationDisposition::NextStart]
        );
        let active = config_with_secret("SECOND", SECRET_SENTINEL);
        assert!(plan_requires_restart(&plan(
            &active,
            ModificationPolicy::NoRestart
        )));

        let mut active = config_with_secret("OLD", SECRET_SENTINEL);
        let mut network = active.local_network_config().unwrap();
        network.secrets.secrets[0].placeholder = "$MSB_SECOND".into();
        active.set_local_network_config(network).unwrap();
        for policy in [ModificationPolicy::NoRestart, ModificationPolicy::Restart] {
            let pending = plan(&active, policy);
            assert!(plan_requires_restart(&pending));
            assert_eq!(
                validate_apply_supported(&pending).is_ok(),
                policy == ModificationPolicy::Restart
            );
        }
    }

    #[cfg(feature = "net")]
    #[test]
    fn live_removal_cannot_transfer_a_placeholder_to_another_secret() {
        let config = config_with_secret("OLD", SECRET_SENTINEL);
        let mut replacement = source_spec("NEW", &["service.example"]);
        replacement.placeholder = Some("$MSB_OLD".into());
        let mut patch = patch_with_specs(vec![replacement]);
        patch.secrets_remove.push("OLD".into());
        let preview = |patch: &SandboxModificationPatch, policy| {
            build_plan(
                "worker".into(),
                SandboxStatus::Running,
                &config,
                Some(&config),
                LiveControl {
                    secrets: true,
                    secrets_install: true,
                    ..Default::default()
                },
                false,
                patch.clone(),
                policy,
            )
        };

        let live = preview(&patch, ModificationPolicy::NoRestart);
        assert!(plan_requires_restart(&live));
        assert!(validate_apply_supported(&live).is_err());

        let restart = preview(&patch, ModificationPolicy::Restart);
        assert!(plan_requires_restart(&restart));
        assert!(validate_apply_supported(&restart).is_ok());

        patch.secrets[0].placeholder = None;
        let distinct = preview(&patch, ModificationPolicy::NoRestart);
        assert!(validate_apply_supported(&distinct).is_ok());
        assert_eq!(
            secret_plan_dispositions(&distinct),
            [ModificationDisposition::Live; 2]
        );
    }

    #[cfg(feature = "net")]
    #[test]
    fn live_secret_addition_checks_the_resulting_command_environment() {
        let mut config = config_with_secret("TOKEN", SECRET_SENTINEL);
        let mut patch = patch_with_specs(vec![source_spec("SECOND", &["service.example"])]);
        let preview = |config: &SandboxConfig, patch: &SandboxModificationPatch| {
            build_plan(
                "worker".into(),
                SandboxStatus::Running,
                config,
                Some(config),
                LiveControl {
                    secrets_install: true,
                    ..Default::default()
                },
                true,
                patch.clone(),
                ModificationPolicy::NoRestart,
            )
        };

        patch.env.push(EnvVar::new("SECOND", "override"));
        assert!(
            preview(&config, &patch)
                .conflicts
                .iter()
                .any(|c| c.message.contains("would hide"))
        );

        config.spec.env = std::mem::take(&mut patch.env);
        assert!(
            preview(&config, &patch)
                .conflicts
                .iter()
                .any(|c| c.message.contains("would hide"))
        );

        patch.env_remove.push("SECOND".into());
        let plan = preview(&config, &patch);
        assert!(validate_apply_supported(&plan).is_ok(), "{plan:?}");
        assert!(has_live_exec_default_change(&plan));
        assert!(plan.changes.iter().any(|change| matches!(
            change, PlannedChange::Secret(secret)
                if secret.name == "SECOND" && secret.disposition == ModificationDisposition::Live
        )));
    }

    /// Older runtimes need a restart to install the placeholder and enable TLS.
    #[cfg(feature = "net")]
    #[test]
    fn first_secret_plans_tls_change_and_restart_on_older_runtimes() {
        let config = config(2, 1024);
        let patch = patch_with_specs(vec![source_spec("API_KEY", &["api.example.com"])]);

        // Stopped: lands on the next start.
        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Stopped,
            &config,
            None,
            LiveControl::default(),
            false,
            patch.clone(),
            ModificationPolicy::NoRestart,
        );
        let tls = tls_plan_change(&plan).expect("expected a tls change");
        assert_eq!(tls.change, ChangeKind::Updated);
        assert_eq!(tls.disposition, ModificationDisposition::NextStart);
        assert!(validate_apply_supported(&plan).is_ok());

        // Running under the default policy: an explicit error.
        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Running,
            &config,
            None,
            LiveControl {
                secrets: true,
                ..LiveControl::default()
            },
            false,
            patch.clone(),
            ModificationPolicy::NoRestart,
        );
        assert_eq!(
            tls_plan_change(&plan).unwrap().disposition,
            ModificationDisposition::RequiresRestart
        );
        assert!(validate_apply_supported(&plan).is_err());

        // Restart opted in: the restart rebuilds active from the durable config.
        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Running,
            &config,
            None,
            LiveControl {
                secrets: true,
                ..LiveControl::default()
            },
            false,
            patch,
            ModificationPolicy::Restart,
        );
        assert!(validate_apply_supported(&plan).is_ok());
        assert!(plan_requires_restart(&plan));
    }

    /// Rotating a secret on a legacy TLS-off config classifies as live, and
    /// mirroring it would claim TLS the running proxy does not have.
    #[cfg(feature = "net")]
    #[test]
    fn live_secret_change_on_tls_disabled_config_requires_restart() {
        let config = config_with_secret_and_tls_disabled("API_KEY", SECRET_SENTINEL);
        let patch = patch_with_specs(vec![source_spec("API_KEY", &[])]);

        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Running,
            &config,
            None,
            LiveControl {
                secrets: true,
                ..LiveControl::default()
            },
            false,
            patch,
            ModificationPolicy::NoRestart,
        );

        // The rotate itself is live-applicable, so tls is the only blocker.
        let secret_dispositions: Vec<_> = plan
            .changes
            .iter()
            .filter_map(|change| match change {
                PlannedChange::Secret(change) => Some(change.disposition),
                PlannedChange::Config(_) => None,
            })
            .collect();
        assert_eq!(secret_dispositions, vec![ModificationDisposition::Live]);
        assert_eq!(
            tls_plan_change(&plan).unwrap().disposition,
            ModificationDisposition::RequiresRestart
        );
        let err = validate_apply_supported(&plan).unwrap_err().to_string();
        assert_eq!(err, "cannot apply modification: tls requires restart");
    }

    /// Plain-HTTP substitution is an intentional TLS-off configuration, so a
    /// live rotation must not enable interception or force a restart.
    #[cfg(feature = "net")]
    #[test]
    fn live_plain_http_secret_rotation_does_not_enable_tls() {
        let mut config = config_with_plain_http_secret_and_tls_disabled("API_KEY", SECRET_SENTINEL);
        let patch = patch_with_specs(vec![source_spec("API_KEY", &[])]);

        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Running,
            &config,
            None,
            LiveControl {
                secrets: true,
                ..LiveControl::default()
            },
            false,
            patch.clone(),
            ModificationPolicy::NoRestart,
        );

        assert!(tls_plan_change(&plan).is_none());
        assert_eq!(
            secret_plan_dispositions(&plan),
            vec![ModificationDisposition::Live]
        );
        assert!(validate_apply_supported(&plan).is_ok());

        config.update_secrets(&patch).unwrap();
        let network = config.local_network_config().unwrap();
        assert!(!network.tls.enabled);
        assert!(!network.secrets.secrets[0].require_tls_identity);
    }

    /// Enabling TLS identity on an existing plain-HTTP secret must plan the
    /// interception restart that persistence will require.
    #[cfg(feature = "net")]
    #[test]
    fn enabling_tls_identity_on_existing_secret_plans_tls_restart() {
        let mut config = config_with_plain_http_secret_and_tls_disabled("API_KEY", SECRET_SENTINEL);
        let mut spec = source_spec("API_KEY", &[]);
        spec.require_tls_identity = Some(true);
        let patch = patch_with_specs(vec![spec]);

        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Running,
            &config,
            None,
            LiveControl {
                secrets: true,
                ..LiveControl::default()
            },
            false,
            patch.clone(),
            ModificationPolicy::NoRestart,
        );

        assert_eq!(
            tls_plan_change(&plan).unwrap().disposition,
            ModificationDisposition::RequiresRestart
        );
        assert!(validate_apply_supported(&plan).is_err());

        config.update_secrets(&patch).unwrap();
        let network = config.local_network_config().unwrap();
        assert!(network.tls.enabled);
        assert!(network.secrets.secrets[0].require_tls_identity);
    }

    /// A new secret can explicitly opt out of TLS identity, so persistence
    /// and planning must both leave interception disabled.
    #[cfg(feature = "net")]
    #[test]
    fn adding_plain_http_secret_does_not_plan_tls_enable() {
        let mut config = config(2, 1024);
        let mut spec = source_spec("API_KEY", &["api.example.com"]);
        spec.require_tls_identity = Some(false);
        let patch = patch_with_specs(vec![spec]);

        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Running,
            &config,
            None,
            LiveControl {
                secrets: true,
                ..LiveControl::default()
            },
            false,
            patch.clone(),
            ModificationPolicy::NoRestart,
        );

        assert!(tls_plan_change(&plan).is_none());

        config.update_secrets(&patch).unwrap();
        let network = config.local_network_config().unwrap();
        assert!(!network.tls.enabled);
        assert!(!network.secrets.secrets[0].require_tls_identity);
    }

    /// A removal-only patch can leave another TLS-dependent secret behind.
    /// Planning and persistence must both surface the implied TLS enable.
    #[cfg(feature = "net")]
    #[test]
    fn removing_one_legacy_secret_plans_tls_for_the_remaining_secret() {
        let mut config = config_with_secret_and_tls_disabled("KEEP", SECRET_SENTINEL);
        let mut network = config.local_network_config().unwrap();
        let mut removed = network.secrets.secrets[0].clone();
        removed.env_var = "REMOVE".to_string();
        removed.placeholder = "$MSB_REMOVE".to_string();
        network.secrets.secrets.push(removed);
        config.set_local_network_config(network).unwrap();
        let patch = SandboxModificationPatch {
            secrets_remove: vec!["REMOVE".to_string()],
            ..SandboxModificationPatch::default()
        };

        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Running,
            &config,
            None,
            LiveControl {
                secrets: true,
                ..LiveControl::default()
            },
            false,
            patch.clone(),
            ModificationPolicy::NoRestart,
        );

        assert_eq!(
            tls_plan_change(&plan).unwrap().disposition,
            ModificationDisposition::RequiresRestart
        );
        assert!(validate_apply_supported(&plan).is_err());

        config.update_secrets(&patch).unwrap();
        let network = config.local_network_config().unwrap();
        assert_eq!(network.secrets.secrets.len(), 1);
        assert_eq!(network.secrets.secrets[0].env_var, "KEEP");
        assert!(network.tls.enabled);
    }

    /// Removal-only patches that leave only plain-HTTP secrets remain live and
    /// keep interception disabled.
    #[cfg(feature = "net")]
    #[test]
    fn removing_one_plain_http_secret_keeps_tls_disabled() {
        let mut config = config_with_plain_http_secret_and_tls_disabled("KEEP", SECRET_SENTINEL);
        let mut network = config.local_network_config().unwrap();
        let mut removed = network.secrets.secrets[0].clone();
        removed.env_var = "REMOVE".to_string();
        removed.placeholder = "$MSB_REMOVE".to_string();
        network.secrets.secrets.push(removed);
        config.set_local_network_config(network).unwrap();
        let patch = SandboxModificationPatch {
            secrets_remove: vec!["REMOVE".to_string()],
            ..SandboxModificationPatch::default()
        };

        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Running,
            &config,
            None,
            LiveControl {
                secrets: true,
                ..LiveControl::default()
            },
            false,
            patch.clone(),
            ModificationPolicy::NoRestart,
        );

        assert!(tls_plan_change(&plan).is_none());
        assert!(validate_apply_supported(&plan).is_ok());

        config.update_secrets(&patch).unwrap();
        let network = config.local_network_config().unwrap();
        assert_eq!(network.secrets.secrets.len(), 1);
        assert_eq!(network.secrets.secrets[0].env_var, "KEEP");
        assert!(!network.tls.enabled);
    }

    /// One-way: emptying the secret set must not turn interception off.
    #[cfg(feature = "net")]
    #[test]
    fn removing_last_secret_keeps_tls_enabled() {
        let mut config = config_with_secret("API_KEY", SECRET_SENTINEL);
        let patch = SandboxModificationPatch {
            secrets_remove: vec!["API_KEY".to_string()],
            ..SandboxModificationPatch::default()
        };

        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Stopped,
            &config,
            None,
            LiveControl::default(),
            false,
            patch.clone(),
            ModificationPolicy::NoRestart,
        );
        assert!(tls_plan_change(&plan).is_none());

        config.update_secrets(&patch).unwrap();

        let network = config.local_network_config().unwrap();
        assert!(network.secrets.secrets.is_empty());
        assert!(network.tls.enabled);
    }

    /// Interception already on: nothing to enable, so no extra plan noise.
    #[cfg(feature = "net")]
    #[test]
    fn secret_change_with_tls_already_enabled_plans_no_tls_change() {
        let config = config_with_secret("API_KEY", SECRET_SENTINEL);
        let patch = patch_with_specs(vec![source_spec("API_KEY", &[])]);

        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Stopped,
            &config,
            None,
            LiveControl::default(),
            false,
            patch,
            ModificationPolicy::NoRestart,
        );

        assert!(tls_plan_change(&plan).is_none());
    }
    #[cfg(feature = "net")]
    #[test]
    fn applying_new_source_spec_uses_create_placeholder_default() {
        use microsandbox_network::secrets::config::HostPattern;

        let mut config = config(2, 1024);
        let patch = patch_with_specs(vec![source_spec("API_KEY", &["api.example.com"])]);

        config.update_secrets(&patch).unwrap();

        let network = config.local_network_config().unwrap();
        let entry = &network.secrets.secrets[0];
        assert_eq!(entry.env_var, "API_KEY");
        assert!(entry.value.is_empty());
        assert_eq!(
            entry.source,
            Some(SecretSource::Env {
                var: "API_KEY".into()
            })
        );
        assert_eq!(entry.placeholder, "$MSB_API_KEY");
        assert_eq!(
            entry.allowed_hosts,
            vec![HostPattern::Exact("api.example.com".into())]
        );
        assert!(entry.require_tls_identity);
    }

    #[cfg(feature = "net")]
    #[test]
    fn applying_source_rotate_drops_inlined_value_and_keeps_placeholder() {
        let mut config = config_with_secret("API_KEY", SECRET_SENTINEL);
        let patch = patch_with_specs(vec![source_spec("API_KEY", &[])]);

        config.update_secrets(&patch).unwrap();

        let network = config.local_network_config().unwrap();
        let entry = &network.secrets.secrets[0];
        assert!(entry.value.is_empty());
        assert_eq!(
            entry.source,
            Some(SecretSource::Env {
                var: "API_KEY".into()
            })
        );
        // Rotation keeps the guest-visible placeholder and host allow-list.
        assert_eq!(entry.placeholder, "$MSB_API_KEY");
        assert_eq!(entry.allowed_hosts.len(), 1);
    }

    #[cfg(feature = "net")]
    #[test]
    fn applying_value_spec_persists_value_and_clears_reference() {
        let mut config = config_with_secret("API_KEY", SECRET_SENTINEL);
        // Give the entry a stale source reference to prove the value clears it.
        let mut network = config.local_network_config().unwrap();
        network.secrets.secrets[0].source = Some(SecretSource::Env {
            var: "API_KEY".into(),
        });
        config.set_local_network_config(network).unwrap();

        let mut spec = bare_spec("API_KEY", &[]);
        spec.value = zeroize::Zeroizing::new("caller-held-value".to_string());
        let patch = patch_with_specs(vec![spec]);

        config.update_secrets(&patch).unwrap();

        // The value persists at rest (documented secret_env-style property)
        // and the entry is no longer reference-backed.
        let network = config.local_network_config().unwrap();
        let entry = &network.secrets.secrets[0];
        assert_eq!(entry.value.as_str(), "caller-held-value");
        assert_eq!(entry.source, None);
        assert_eq!(entry.placeholder, "$MSB_API_KEY");
    }

    #[cfg(feature = "net")]
    #[test]
    fn applying_secret_remove_deletes_entry() {
        let mut config = config_with_secret("API_KEY", SECRET_SENTINEL);
        let patch = SandboxModificationPatch {
            secrets_remove: vec!["API_KEY".to_string()],
            ..SandboxModificationPatch::default()
        };

        config.update_secrets(&patch).unwrap();

        let network = config.local_network_config().unwrap();
        assert!(network.secrets.secrets.is_empty());
    }

    #[cfg(feature = "net")]
    #[test]
    fn applying_hosts_only_spec_replaces_allow_list() {
        use microsandbox_network::secrets::config::HostPattern;

        let mut config = config_with_secret("API_KEY", SECRET_SENTINEL);
        let patch = patch_with_specs(vec![bare_spec("API_KEY", &["*.example.org", "*"])]);

        config.update_secrets(&patch).unwrap();

        let network = config.local_network_config().unwrap();
        assert_eq!(
            network.secrets.secrets[0].allowed_hosts,
            vec![
                HostPattern::Wildcard("*.example.org".into()),
                HostPattern::Any,
            ]
        );
    }

    #[cfg(feature = "net")]
    #[test]
    fn applying_placeholder_only_spec_renames_guest_reference() {
        let mut config = config_with_secret("API_KEY", SECRET_SENTINEL);
        let mut spec = bare_spec("API_KEY", &[]);
        spec.placeholder = Some("$NEW_REF".to_string());
        let patch = patch_with_specs(vec![spec]);

        config.update_secrets(&patch).unwrap();

        let network = config.local_network_config().unwrap();
        assert_eq!(network.secrets.secrets[0].placeholder, "$NEW_REF");
    }

    #[cfg(feature = "net")]
    #[test]
    fn rotate_flow_never_leaks_the_value_into_plans_configs_or_errors() {
        let mut config = config_with_secret("API_KEY", SECRET_SENTINEL);
        let patch = patch_with_specs(vec![source_spec("API_KEY", &[])]);

        // The plan for a live rotate is value-free even though the current
        // config carries an inlined value.
        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Running,
            &config,
            None,
            LiveControl {
                root_disk_grow: false,
                cpu_resize: false,
                memory_resize: false,
                secrets: true,
                ..Default::default()
            },
            false,
            patch.clone(),
            ModificationPolicy::NoRestart,
        );
        let plan_json = serde_json::to_string(&plan).unwrap();
        assert!(!plan_json.contains(SECRET_SENTINEL));

        // The persisted config drops the inlined value in favor of the
        // source reference.
        config.update_secrets(&patch).unwrap();
        let config_json = serde_json::to_string(&config).unwrap();
        assert!(!config_json.contains(SECRET_SENTINEL));
        assert!(config_json.contains("\"var\":\"API_KEY\""));

        // The live control batch carries the value only for socket transport;
        // any Debug-logged form of the request shows [redacted] instead.
        let rotated_value = format!("{SECRET_SENTINEL}-rotated");
        let _env_guard = crate::test_support::lock_env();
        // SAFETY: every environment-mutating SDK unit test holds the shared lock.
        unsafe { std::env::set_var("API_KEY_MODIFY_LEAK_TEST", &rotated_value) };
        let mut live_patch = patch.clone();
        live_patch.secrets[0].source = Some(SecretSource::Env {
            var: "API_KEY_MODIFY_LEAK_TEST".to_string(),
        });
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let updates = runtime
            .block_on(live_secret_updates(&plan, &live_patch))
            .unwrap();
        assert!(!updates.is_empty());
        let request =
            microsandbox_runtime::control::ControlRequest::SecretsUpdate { changes: updates };
        assert!(!format!("{request:?}").contains(SECRET_SENTINEL));
        unsafe { std::env::remove_var("API_KEY_MODIFY_LEAK_TEST") };

        // Resolution failures name the variable, never a value.
        let error = runtime
            .block_on(resolve_secret_source_value(
                "API_KEY",
                Some(&SecretSource::Env {
                    var: "API_KEY_MODIFY_LEAK_TEST_MISSING".to_string(),
                }),
            ))
            .unwrap_err();
        let message = error.to_string();
        assert!(message.contains("API_KEY_MODIFY_LEAK_TEST_MISSING"));
        assert!(!message.contains(SECRET_SENTINEL));
    }

    #[cfg(feature = "net")]
    #[tokio::test]
    async fn value_bearing_patch_never_leaks_into_plans_debug_or_live_request_debug() {
        const VALUE_SENTINEL: &str = "value-sentinel-material";

        let config = config_with_secret("API_KEY", SECRET_SENTINEL);
        let mut spec = bare_spec("API_KEY", &[]);
        spec.value = zeroize::Zeroizing::new(VALUE_SENTINEL.to_string());
        let patch = patch_with_specs(vec![spec]);

        // Debug output of the patch redacts the value.
        let debug = format!("{patch:?}");
        assert!(!debug.contains(VALUE_SENTINEL));
        assert!(debug.contains("[REDACTED]"));

        // The plan is value-free.
        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Running,
            &config,
            None,
            LiveControl {
                root_disk_grow: false,
                cpu_resize: false,
                memory_resize: false,
                secrets: true,
                ..Default::default()
            },
            false,
            patch.clone(),
            ModificationPolicy::NoRestart,
        );
        assert_eq!(secret_plan_kinds(&plan), vec![SecretChangeKind::Rotated]);
        assert_eq!(
            secret_plan_dispositions(&plan),
            vec![ModificationDisposition::Live]
        );
        let plan_json = serde_json::to_string(&plan).unwrap();
        assert!(!plan_json.contains(VALUE_SENTINEL));

        // The live rotate uses the caller value without touching the host
        // environment, and the request's Debug form stays redacted.
        let updates = live_secret_updates(&plan, &patch).await.unwrap();
        assert_eq!(updates.len(), 1);
        let request =
            microsandbox_runtime::control::ControlRequest::SecretsUpdate { changes: updates };
        assert!(!format!("{request:?}").contains(VALUE_SENTINEL));

        // Material-free rotate errors name the secret only.
        let error = resolve_secret_value(&bare_spec("API_KEY", &[]), None)
            .await
            .unwrap_err();
        let message = error.to_string();
        assert!(message.contains("API_KEY"));
        assert!(!message.contains(VALUE_SENTINEL));
    }

    #[cfg(feature = "net")]
    #[tokio::test]
    async fn live_secret_updates_cover_only_live_dispositions() {
        use microsandbox_runtime::control::SecretLiveChange;

        let config = config_with_secret("API_KEY", SECRET_SENTINEL);
        let patch = SandboxModificationPatch {
            secrets: vec![bare_spec("API_KEY", &["api.example.com", "*.example.org"])],
            ..SandboxModificationPatch::default()
        };
        let removal_patch = SandboxModificationPatch {
            secrets_remove: vec!["API_KEY".to_string()],
            ..SandboxModificationPatch::default()
        };

        let live_plan = build_plan(
            "api".to_string(),
            SandboxStatus::Running,
            &config,
            None,
            LiveControl {
                root_disk_grow: false,
                cpu_resize: false,
                memory_resize: false,
                secrets: true,
                ..Default::default()
            },
            false,
            patch.clone(),
            ModificationPolicy::NoRestart,
        );
        let updates = live_secret_updates(&live_plan, &patch).await.unwrap();
        assert_eq!(updates.len(), 1);
        assert!(matches!(
            &updates[0],
            SecretLiveChange::SetAllowedHosts { name, hosts }
                if name == "API_KEY" && hosts.len() == 2
        ));

        let removal_plan = build_plan(
            "api".to_string(),
            SandboxStatus::Running,
            &config,
            None,
            LiveControl {
                root_disk_grow: false,
                cpu_resize: false,
                memory_resize: false,
                secrets: true,
                ..Default::default()
            },
            false,
            removal_patch.clone(),
            ModificationPolicy::NoRestart,
        );
        let updates = live_secret_updates(&removal_plan, &removal_patch)
            .await
            .unwrap();
        assert_eq!(updates.len(), 1);
        assert!(matches!(&updates[0], SecretLiveChange::Remove { name } if name == "API_KEY"));

        // Next-start plans produce no live updates.
        let stopped_plan = build_plan(
            "api".to_string(),
            SandboxStatus::Stopped,
            &config,
            None,
            LiveControl::default(),
            false,
            patch.clone(),
            ModificationPolicy::NoRestart,
        );
        assert!(
            live_secret_updates(&stopped_plan, &patch)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[cfg(feature = "net")]
    #[test]
    #[allow(deprecated)] // Both spellings must produce the existing modification contract.
    fn secret_patch_builder_builds_declarative_specs() {
        let spec = SecretPatchBuilder::new()
            .env("API_KEY")
            .source(SecretSource::Env {
                var: "HOST_API_KEY".to_string(),
            })
            .placeholder("$REF")
            .allow("api.example.com")
            .allow("*.example.org")
            .allow_placeholder_for("api.anthropic.com")
            .allow_passthrough_for("*.anthropic.com")
            .build();

        assert_eq!(spec.name, "API_KEY");
        assert_eq!(
            spec.source,
            Some(SecretSource::Env {
                var: "HOST_API_KEY".to_string()
            })
        );
        assert!(spec.value.is_empty());
        assert_eq!(spec.placeholder.as_deref(), Some("$REF"));
        assert_eq!(spec.allowed_hosts, vec!["api.example.com", "*.example.org"]);
        assert_eq!(
            spec.passthrough_hosts,
            vec!["api.anthropic.com", "*.anthropic.com"]
        );
        let wire = serde_json::to_value(&spec).unwrap();
        assert_eq!(
            wire["passthrough_hosts"],
            serde_json::json!(["api.anthropic.com", "*.anthropic.com"])
        );
        assert!(wire.get("allow_placeholder_for").is_none());

        let spec = SecretPatchBuilder::new()
            .env("API_KEY")
            .value("caller-held")
            .build();
        assert_eq!(spec.value.as_str(), "caller-held");
        assert_eq!(spec.source, None);
    }

    //----------------------------------------------------------------------------------------------
    // Tests: Shared Planner
    //----------------------------------------------------------------------------------------------

    #[test]
    fn local_capability_from_live_control() {
        for secrets in [false, true] {
            let capability = SecretPlanCapability::from(LiveControl {
                secrets,
                ..Default::default()
            });
            assert_eq!(
                capability,
                SecretPlanCapability {
                    supported: cfg!(feature = "net"),
                    live: secrets,
                    restart: true,
                }
            );
        }
    }

    #[test]
    fn plan_status_follows_the_status_classes() {
        for status in [
            SandboxStatus::Created,
            SandboxStatus::Starting,
            SandboxStatus::Running,
            SandboxStatus::Draining,
            SandboxStatus::Paused,
            SandboxStatus::Stopped,
            SandboxStatus::Crashed,
        ] {
            let expected = if stopped_status(status) {
                SecretPlanStatus::Stopped
            } else if running_status(status) {
                SecretPlanStatus::Running
            } else {
                assert!(transitional_status(status));
                SecretPlanStatus::Transitional {
                    name: status_name(status),
                }
            };
            assert_eq!(plan_status(status), expected);
        }
    }

    /// A `next_start` change saved while running, then the same change under
    /// `no_restart`: the running sandbox still differs from the saved config.
    #[cfg(feature = "net")]
    fn next_start_then_no_restart(
        patch: &SandboxModificationPatch,
    ) -> (SandboxModificationPlan, SandboxModificationPlan) {
        let running = config_with_secret("API_KEY", SECRET_SENTINEL);
        let live = LiveControl {
            secrets: true,
            ..Default::default()
        };
        let saved_plan = build_plan(
            "api".into(),
            SandboxStatus::Running,
            &running,
            Some(&running),
            live,
            false,
            patch.clone(),
            ModificationPolicy::NextStart,
        );
        let mut saved = running.clone();
        saved.update_secrets(patch).unwrap();
        let plan = build_plan(
            "api".into(),
            SandboxStatus::Running,
            &saved,
            Some(&running),
            live,
            false,
            patch.clone(),
            ModificationPolicy::NoRestart,
        );
        (saved_plan, plan)
    }

    #[cfg(feature = "net")]
    #[tokio::test]
    async fn next_start_hosts_then_same_change_no_restart_is_live() {
        use microsandbox_runtime::control::SecretLiveChange;

        let patch = patch_with_specs(vec![bare_spec("API_KEY", &["*.example.org"])]);
        let (saved_plan, plan) = next_start_then_no_restart(&patch);
        assert_eq!(
            secret_plan_kinds(&saved_plan),
            vec![SecretChangeKind::HostsUpdated]
        );
        assert_eq!(
            secret_plan_dispositions(&saved_plan),
            vec![ModificationDisposition::NextStart]
        );

        assert_eq!(
            secret_plan_kinds(&plan),
            vec![SecretChangeKind::HostsUpdated]
        );
        assert_eq!(
            secret_plan_dispositions(&plan),
            vec![ModificationDisposition::Live]
        );
        assert!(validate_apply_supported(&plan).is_ok());
        let updates = live_secret_updates(&plan, &patch).await.unwrap();
        assert!(matches!(
            updates.as_slice(),
            [SecretLiveChange::SetAllowedHosts { name, hosts }]
                if name == "API_KEY" && hosts == &["*.example.org"]
        ));
    }

    #[cfg(feature = "net")]
    #[tokio::test]
    async fn next_start_placeholder_then_same_change_no_restart_requires_restart() {
        let patch = patch_with_specs(vec![SecretModificationPatch {
            placeholder: Some("$NEW".into()),
            ..bare_spec("API_KEY", &["*.example.org"])
        }]);
        let (saved_plan, plan) = next_start_then_no_restart(&patch);
        assert_eq!(
            secret_plan_kinds(&saved_plan),
            vec![SecretChangeKind::PlaceholderUpdated]
        );
        assert_eq!(
            secret_plan_dispositions(&saved_plan),
            vec![ModificationDisposition::NextStart]
        );

        assert_eq!(
            secret_plan_kinds(&plan),
            vec![SecretChangeKind::PlaceholderUpdated]
        );
        assert_eq!(
            secret_plan_dispositions(&plan),
            vec![ModificationDisposition::RequiresRestart]
        );
        assert!(validate_apply_supported(&plan).is_err());

        // Apply mirrors the patch into the active snapshot only after a live
        // update. None is sent, so the snapshot keeps the running placeholder.
        let updates = live_secret_updates(&plan, &patch).await.unwrap();
        assert!(updates.is_empty());
        let mut active = config_with_secret("API_KEY", SECRET_SENTINEL);
        if !updates.is_empty() {
            active.update_secrets(&patch).unwrap();
        }
        let network = active.local_network_config().unwrap();
        assert_eq!(network.secrets.secrets[0].placeholder, "$MSB_API_KEY");
    }

    #[cfg(feature = "net")]
    #[tokio::test]
    async fn next_start_removal_then_same_change_no_restart_is_live() {
        use microsandbox_runtime::control::SecretLiveChange;

        let patch = SandboxModificationPatch {
            secrets_remove: vec!["API_KEY".to_string()],
            ..SandboxModificationPatch::default()
        };
        let (saved_plan, plan) = next_start_then_no_restart(&patch);
        assert_eq!(
            secret_plan_kinds(&saved_plan),
            vec![SecretChangeKind::Removed]
        );
        assert_eq!(
            secret_plan_dispositions(&saved_plan),
            vec![ModificationDisposition::NextStart]
        );

        assert_eq!(secret_plan_kinds(&plan), vec![SecretChangeKind::Removed]);
        assert_eq!(
            secret_plan_dispositions(&plan),
            vec![ModificationDisposition::Live]
        );
        let PlannedChange::Secret(change) = &plan.changes[0] else {
            panic!("expected secret change");
        };
        assert_eq!(change.before_ref.as_deref(), Some("$MSB_API_KEY"));
        assert_eq!(change.allow_hosts, vec!["api.example.com"]);
        assert!(validate_apply_supported(&plan).is_ok());
        let updates = live_secret_updates(&plan, &patch).await.unwrap();
        assert!(matches!(
            updates.as_slice(),
            [SecretLiveChange::Remove { name }] if name == "API_KEY"
        ));
    }

    fn conflict_messages(plan: &SandboxModificationPlan) -> Vec<&str> {
        plan.conflicts
            .iter()
            .map(|conflict| conflict.message.as_str())
            .collect()
    }

    #[cfg(feature = "net")]
    #[tokio::test]
    async fn duplicate_secret_names_through_with_patch_are_refused() {
        let temp = tempdir().unwrap();
        let backend: Arc<dyn Context> = Arc::new(
            LocalContext::builder()
                .config_path(temp.path().join("config.json"))
                .managed_config_path(temp.path().join("managed.json"))
                .home(temp.path())
                .build()
                .unwrap(),
        );
        let pools = backend.as_local().unwrap().db().await.unwrap();
        let mut current = config_with_secret("API_KEY", SECRET_SENTINEL);
        current.spec.name = "dupes".to_string();
        let model = sandbox_entity::ActiveModel {
            name: Set(current.spec.name.clone()),
            config: Set(serde_json::to_string(&current).unwrap()),
            active_config: Set(None),
            status: Set(SandboxStatus::Stopped),
            ephemeral: Set(false),
            ..Default::default()
        }
        .insert(pools.write())
        .await
        .unwrap();

        let configured = patch_with_specs(vec![
            source_spec("API_KEY", &[]),
            source_spec("API_KEY", &["*.example.org"]),
        ]);
        let removed = SandboxModificationPatch {
            secrets_remove: vec!["API_KEY".to_string(), "API_KEY".to_string()],
            ..SandboxModificationPatch::default()
        };
        for (patch, message) in [
            (
                configured,
                "secret API_KEY is configured more than once in the same modification",
            ),
            (
                removed,
                "secret API_KEY is removed more than once in the same modification",
            ),
        ] {
            let plan = SandboxModificationBuilder::new(backend.clone(), "dupes")
                .with_patch(patch.clone())
                .dry_run()
                .await
                .unwrap();
            assert_eq!(conflict_messages(&plan), [message]);
            assert!(plan.changes.is_empty());

            let error = SandboxModificationBuilder::new(backend.clone(), "dupes")
                .with_patch(patch)
                .apply()
                .await
                .unwrap_err();
            assert!(
                matches!(
                    &error,
                    MicrosandboxError::Custom(text)
                        if *text == format!("cannot apply modification: {message}")
                ),
                "{error}"
            );
        }
        let row = sandbox_entity::Entity::find_by_id(model.id)
            .one(pools.read())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.config, serde_json::to_string(&current).unwrap());

        // The fluent setter replaces a same-name spec; removals push every call.
        let builder = SandboxModificationBuilder::new(backend.clone(), "dupes")
            .secret(|secret| secret.env("API_KEY").allow("a.example.com"))
            .secret(|secret| secret.env("API_KEY").allow("b.example.com"))
            .remove_secret("OLD_KEY")
            .remove_secret("OLD_KEY");
        assert_eq!(builder.patch.secrets.len(), 1);
        assert_eq!(builder.patch.secrets[0].allowed_hosts, ["b.example.com"]);
        assert_eq!(builder.patch.secrets_remove, ["OLD_KEY", "OLD_KEY"]);
    }

    #[cfg(feature = "net")]
    #[test]
    fn shared_placeholder_is_refused_when_touched() {
        let config = config_with_secret("API_KEY", SECRET_SENTINEL);
        let mut spec = source_spec("NEW_KEY", &["api.new.test"]);
        spec.placeholder = Some("$MSB_API_KEY".to_string());
        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Stopped,
            &config,
            None,
            LiveControl::default(),
            false,
            patch_with_specs(vec![spec]),
            ModificationPolicy::NoRestart,
        );
        assert_eq!(
            conflict_messages(&plan),
            [
                "secrets API_KEY and NEW_KEY use the same placeholder $MSB_API_KEY; each secret \
              needs its own"
            ]
        );
        assert!(validate_apply_supported(&plan).is_err());
    }

    #[cfg(feature = "net")]
    #[test]
    fn existing_shared_placeholder_is_not_refused() {
        let mut config = config_with_secret("API_KEY", SECRET_SENTINEL);
        let mut network = config.local_network_config().unwrap();
        let mut other = network.secrets.secrets[0].clone();
        other.env_var = "OTHER_KEY".to_string();
        network.secrets.secrets.push(other);
        config.set_local_network_config(network).unwrap();

        let plan = build_plan(
            "api".to_string(),
            SandboxStatus::Stopped,
            &config,
            None,
            LiveControl::default(),
            false,
            patch_with_specs(vec![
                source_spec("API_KEY", &[]),
                bare_spec("OTHER_KEY", &["*.example.org"]),
            ]),
            ModificationPolicy::NoRestart,
        );
        assert!(plan.conflicts.is_empty());
        assert_eq!(
            secret_plan_kinds(&plan),
            vec![SecretChangeKind::Rotated, SecretChangeKind::HostsUpdated]
        );
        assert!(validate_apply_supported(&plan).is_ok());
    }

    #[test]
    fn control_peer_error_preserves_staged_secrets_when_outcome_is_unknown() {
        let peer_error = |code: &str| {
            MicrosandboxError::ControlClient(Arc::new(ControlClientError::Peer {
                error: ControlError {
                    code: code.into(),
                    message: "detail".into(),
                    effect: ErrorEffect::None,
                },
                response: Box::new(Message::new(
                    RawFrame {
                        id: 1,
                        flags: 0,
                        body: Vec::new(),
                    },
                    Envelope {
                        v: 2,
                        t: "control.error".into(),
                        p: Vec::new(),
                    },
                )),
            }))
        };

        assert!(should_preserve_staged_after_control_error(&peer_error(
            "configuration_outcome_unknown"
        )));
        assert!(should_preserve_staged_after_control_error(&peer_error(
            "future_ambiguous_code"
        )));
        for code in ["unsupported_feature", "runtime_busy", "guest_trust_failed"] {
            assert!(!should_preserve_staged_after_control_error(&peer_error(
                code
            )));
        }
        assert!(!should_preserve_staged_after_control_error(&peer_error(
            "configuration_not_applied"
        )));
        assert!(!should_preserve_staged_after_control_error(&peer_error(
            "invalid_request"
        )));
        assert!(!should_preserve_staged_after_control_error(&peer_error(
            "runtime_changed"
        )));
        assert!(!should_preserve_staged_after_control_error(
            &MicrosandboxError::ControlClient(Arc::new(ControlClientError::UnsupportedMode))
        ));
    }

    #[cfg(feature = "net")]
    #[test]
    fn nested_network_edits_accumulate_and_preserve_existing_rules() {
        use crate::{NetworkAction, NetworkRule};

        let mut config = SandboxConfig::default();
        let existing = microsandbox_types::Rule {
            direction: microsandbox_types::Direction::Egress,
            destination: microsandbox_types::Destination::Domain("existing.example".into()),
            protocols: vec![],
            ports: vec![],
            action: microsandbox_types::Action::Allow,
        };
        config.spec.network.policy = Some(microsandbox_types::NetworkPolicy {
            rules: vec![existing.clone()],
            default_egress: microsandbox_types::Action::Allow,
            default_ingress: microsandbox_types::Action::Deny,
        });

        let temp = tempdir().unwrap();
        let backend: Arc<dyn Context> = Arc::new(
            crate::test_support::local_backend_builder(temp.path())
                .build()
                .unwrap(),
        );
        let builder = SandboxModificationBuilder::new(backend, "test")
            .network(|n| n.default_egress(NetworkAction::Deny))
            .network(|n| n.add_rule(NetworkRule::allow_dns()));
        let policy = config
            .resolve_network_policy(builder.patch.network.as_ref().unwrap())
            .unwrap();

        assert_eq!(policy.default_egress, microsandbox_types::Action::Deny);
        assert_eq!(policy.default_ingress, microsandbox_types::Action::Deny);
        assert_eq!(
            policy.rules,
            vec![existing, NetworkRule::allow_dns().into()]
        );
    }

    #[cfg(feature = "net")]
    #[test]
    fn network_policy_uses_restart_for_old_runtimes_and_combined_changes() {
        let config = SandboxConfig::default();
        for (live_policy, other_restart_change) in [(true, true), (false, false)] {
            let plan = build_plan(
                "api".into(),
                SandboxStatus::Running,
                &config,
                Some(&config),
                LiveControl {
                    network: live_policy,
                    ..Default::default()
                },
                false,
                SandboxModificationPatch {
                    max_cpus: other_restart_change.then_some(config.spec.resources.max_cpus + 1),
                    network: Some(microsandbox_types::modify::NetworkModification {
                        default_ingress: Some(microsandbox_types::Action::Deny),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                ModificationPolicy::Restart,
            );
            assert!(plan.conflicts.is_empty());
            validate_apply_supported(&plan)
                .expect("explicit restart should allow the policy change");
            assert!(plan_requires_restart(&plan));
            let network = plan
                .changes
                .iter()
                .find_map(|change| match change {
                    PlannedChange::Config(change) if change.field == "network.policy" => {
                        Some(change)
                    }
                    _ => None,
                })
                .unwrap();
            assert_eq!(
                network.disposition,
                ModificationDisposition::RequiresRestart
            );
        }
    }

    #[cfg(feature = "net")]
    #[test]
    fn network_policy_restart_preserves_pending_rules_without_an_active_match() {
        let active = SandboxConfig::default();
        let mut saved = active.clone();
        let pending: microsandbox_types::Rule = serde_json::from_value(serde_json::json!({
            "direction": "egress", "destination": {"domain": "a.example"},
            "protocols": [], "ports": [], "action": "allow"
        }))
        .unwrap();
        let added: microsandbox_types::Rule = serde_json::from_value(serde_json::json!({
            "direction": "egress", "destination": {"domain": "b.example"},
            "protocols": [], "ports": [], "action": "allow"
        }))
        .unwrap();
        let mut saved_policy = saved.effective_network_policy().unwrap();
        saved_policy.rules.push(pending.clone());
        saved.spec.network.policy = Some(saved_policy.clone());

        for recorded in [Some(&active), None] {
            for live in [false, true] {
                for additions in [vec![added.clone()], Vec::new()] {
                    let mut expected = saved_policy.clone();
                    expected.rules.extend(additions.clone());
                    for mode in [ModificationPolicy::Restart, ModificationPolicy::NoRestart] {
                        let plan = build_plan(
                            "api".into(),
                            SandboxStatus::Running,
                            &saved,
                            recorded,
                            LiveControl {
                                network: live,
                                ..Default::default()
                            },
                            false,
                            SandboxModificationPatch {
                                network: Some(microsandbox_types::modify::NetworkModification {
                                    rules_add: additions.clone(),
                                    default_ingress: Some(saved_policy.default_ingress),
                                    ..Default::default()
                                }),
                                ..Default::default()
                            },
                            mode,
                        );
                        if mode == ModificationPolicy::NoRestart {
                            assert!(validate_apply_supported(&plan).is_err());
                            continue;
                        }
                        validate_apply_supported(&plan)
                            .expect("restart must accept saved policy edits");
                        assert!(plan_requires_restart(&plan));
                        let change = plan
                            .changes
                            .iter()
                            .find_map(|change| match change {
                                PlannedChange::Config(change)
                                    if change.field == "network.policy" =>
                                {
                                    Some(change)
                                }
                                _ => None,
                            })
                            .unwrap();
                        let after: microsandbox_types::NetworkPolicy =
                            serde_json::from_str(change.after.as_deref().unwrap()).unwrap();
                        assert_eq!(after, expected);
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn network_settings_preserve_omissions_and_reject_invalid_updates_before_persisting() {
        let temp = tempdir().unwrap();
        let backend: Arc<dyn Context> = Arc::new(
            LocalContext::builder()
                .config_path(temp.path().join("config.json"))
                .managed_config_path(temp.path().join("managed.json"))
                .home(temp.path())
                .build()
                .unwrap(),
        );
        let pools = backend.as_local().unwrap().db().await.unwrap();
        let mut current = SandboxConfig::default();
        current.spec.name = "network-settings".into();
        current.spec.network.ports = serde_json::from_value(serde_json::json!([
            {"host_port": 18080, "guest_port": 80, "host_bind": "127.0.0.1", "protocol": "tcp"}
        ]))
        .unwrap();
        current.spec.network.dns = Some(microsandbox_types::DnsConfig {
            nameservers: vec!["1.1.1.1".into()],
            rebind_protection: false,
            query_timeout_ms: 5000,
        });
        current.spec.network.interface = Some(microsandbox_types::InterfaceOverrides {
            mtu: Some(1400),
            mac: Some([2, 0, 0, 0, 0, 1]),
            ..Default::default()
        });
        current.spec.network.max_tcp_connections = Some(40);
        current.spec.network.http.deny_message = Some("old message".into());
        current.caller_config_overrides = Some(Box::new(
            crate::SandboxConfigPatch::from_present_fields(current.clone()),
        ));
        let model = sandbox_entity::ActiveModel {
            name: Set(current.spec.name.clone()),
            config: Set(serde_json::to_string(&current).unwrap()),
            caller_config_overrides: Set(current
                .caller_config_overrides_json(&serde_json::to_string(&current).unwrap())
                .unwrap()),
            active_config: Set(None),
            status: Set(SandboxStatus::Stopped),
            ephemeral: Set(false),
            ..Default::default()
        }
        .insert(pools.write())
        .await
        .unwrap();
        let patch: SandboxModificationPatch = serde_json::from_value(serde_json::json!({
            "network": {"enabled": false, "default_egress": "allow", "dns": {"query_timeout_ms": 7000}, "max_tcp_connections": null,
                "http": {"deny_message": null}}
        }))
        .unwrap();
        let plan = SandboxModificationBuilder::new(backend.clone(), &current.spec.name)
            .with_patch(patch)
            .network(|network| network.interface(|interface| interface.clear_mtu()))
            .apply()
            .await
            .unwrap();
        assert!(plan.applied);
        assert!(
            plan.changes
                .iter()
                .all(|change| matches!(change, PlannedChange::Config(change)
                    if change.disposition == ModificationDisposition::NextStart))
        );
        let row = sandbox_entity::Entity::find_by_id(model.id)
            .one(pools.read())
            .await
            .unwrap()
            .unwrap();
        let saved: SandboxConfig = serde_json::from_str(&row.config).unwrap();
        assert!(!saved.spec.network.enabled);
        assert_eq!(
            saved.effective_network_policy().unwrap().default_egress,
            microsandbox_types::Action::Allow
        );
        let dns = saved.spec.network.dns.as_ref().unwrap();
        assert_eq!(dns.query_timeout_ms, 7000);
        assert_eq!(dns.nameservers, ["1.1.1.1"]);
        assert!(!dns.rebind_protection);
        assert!(saved.spec.network.max_tcp_connections.is_none());
        let interface = saved.spec.network.interface.as_ref().unwrap();
        assert!(interface.mtu.is_none());
        assert_eq!(interface.mac, Some([2, 0, 0, 0, 0, 1]));
        assert!(saved.spec.network.http.deny_message.is_none());
        let reloaded =
            SandboxConfig::from_stored(&row.config, row.caller_config_overrides.as_deref())
                .unwrap();
        let overrides = &reloaded
            .caller_config_overrides
            .as_ref()
            .unwrap()
            .spec
            .network;
        assert_eq!(overrides.dns.as_ref().unwrap().query_timeout_ms, Some(7000));
        assert!(overrides.max_tcp_connections.is_none());
        assert!(overrides.interface.as_ref().unwrap().mtu.is_none());
        assert!(overrides.http.deny_message.is_none());
        assert_eq!(saved.spec.network.ports[0].host_port, 18080);
        assert!(row.active_config.is_none());

        for network in [
            serde_json::json!({"enabled": true, "ports_add": [{"host_port": 18080, "guest_port": 81, "host_bind": "127.0.0.1"}]}),
            serde_json::json!({"enabled": true, "ports_add": [{"host_port": 18080, "guest_port": 81, "host_bind": "0.0.0.0"}]}),
            serde_json::json!({"nat64_prefixes": ["64:ff9b::/64"]}),
            serde_json::json!({"interface": {"ipv4_pool": "10.0.0.0/31"}}),
            serde_json::json!({"tcp_accept_queue_size": 0}),
            serde_json::json!({"outbound_proxy": {"protocol": "socks5", "address": "127.0.0.1:1080", "credentials": {"username": "", "password": {"kind": "env", "var": "PROXY_PASSWORD"}}}}),
            serde_json::json!({"rate_limiter": {"egress": {"bandwidth": {"size": 0, "refill_time_ms": 1000}}}}),
            serde_json::json!({"ports_replace": [], "ports_add": []}),
            serde_json::json!({"ports_remove": [{"host_port": 80, "guest_port": 80, "host_bind": "not-an-address"}]}),
        ] {
            let patch = serde_json::from_value(serde_json::json!({"network": network})).unwrap();
            assert!(
                SandboxModificationBuilder::new(backend.clone(), &current.spec.name)
                    .with_patch(patch)
                    .apply()
                    .await
                    .is_err()
            );
            let unchanged = sandbox_entity::Entity::find_by_id(model.id)
                .one(pools.read())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(unchanged.config, row.config);
        }
    }

    #[cfg(feature = "net")]
    #[test]
    fn network_settings_use_boot_dispositions_and_preserve_live_policy_behavior() {
        let saved = SandboxConfig::default();
        let noop: SandboxModificationPatch =
            serde_json::from_value(serde_json::json!({"network": {
                "dns": {"query_timeout_ms": 5000}, "tls": {"cache": {}},
                "rate_limiter": {"egress": {}}, "interface": {}
            }}))
            .unwrap();
        let plan = build_plan(
            "test".into(),
            SandboxStatus::Running,
            &saved,
            Some(&saved),
            LiveControl::default(),
            false,
            noop,
            ModificationPolicy::NoRestart,
        );
        assert!(plan.conflicts.is_empty(), "{:?}", plan.conflicts);
        assert!(plan.changes.is_empty(), "{:?}", plan.changes);
        let clear_absent: SandboxModificationPatch =
            serde_json::from_value(serde_json::json!({"network": {
                "rate_limiter": {"egress": {"bandwidth": null}}
            }}))
            .unwrap();
        let plan = build_plan(
            "test".into(),
            SandboxStatus::Running,
            &saved,
            Some(&saved),
            LiveControl::default(),
            false,
            clear_absent,
            ModificationPolicy::NoRestart,
        );
        assert!(plan.conflicts.is_empty(), "{:?}", plan.conflicts);
        assert!(plan.changes.is_empty(), "{:?}", plan.changes);
        let rate_patch: SandboxModificationPatch = serde_json::from_value(serde_json::json!({"network": {
            "rate_limiter": {"egress": {"bandwidth": {"size": 1024, "refill_time_ms": 1000}}, "ingress": {}}
        }}))
        .unwrap();
        let plan = build_plan(
            "test".into(),
            SandboxStatus::Stopped,
            &saved,
            None,
            LiveControl::default(),
            false,
            rate_patch,
            ModificationPolicy::NoRestart,
        );
        assert!(
            plan.conflicts.is_empty(),
            "empty sibling patch must be ignored: {:?}",
            plan.conflicts
        );
        let secret_config = config_with_secret("API_KEY", SECRET_SENTINEL);
        let disable_tls: SandboxModificationPatch =
            serde_json::from_value(serde_json::json!({"network": {"tls": {"enabled": false}}}))
                .unwrap();
        let plan = build_plan(
            "test".into(),
            SandboxStatus::Running,
            &secret_config,
            Some(&secret_config),
            LiveControl::default(),
            false,
            disable_tls,
            ModificationPolicy::Restart,
        );
        assert!(!plan.conflicts.is_empty());
        assert!(
            !serde_json::to_string(&plan)
                .unwrap()
                .contains(SECRET_SENTINEL)
        );

        // DNS applies in place on a running sandbox; enabling or disabling the NIC restarts.
        use ModificationDisposition::{Live, NextStart, RequiresRestart, Unsupported};
        for (status, policy, dns, enabled) in [
            (
                SandboxStatus::Stopped,
                ModificationPolicy::NoRestart,
                NextStart,
                NextStart,
            ),
            (
                SandboxStatus::Running,
                ModificationPolicy::NextStart,
                NextStart,
                NextStart,
            ),
            (
                SandboxStatus::Running,
                ModificationPolicy::Restart,
                Live,
                RequiresRestart,
            ),
            (
                SandboxStatus::Running,
                ModificationPolicy::NoRestart,
                Live,
                RequiresRestart,
            ),
            (
                SandboxStatus::Starting,
                ModificationPolicy::Restart,
                Unsupported,
                Unsupported,
            ),
        ] {
            for (field, disposition, network) in [
                (
                    "network.dns",
                    dns,
                    serde_json::json!({"dns": {"query_timeout_ms": 1234}, "default_egress": "allow"}),
                ),
                (
                    "network.enabled",
                    enabled,
                    serde_json::json!({"enabled": false, "default_egress": "allow"}),
                ),
            ] {
                let patch: SandboxModificationPatch =
                    serde_json::from_value(serde_json::json!({"network": network})).unwrap();
                let plan = build_plan(
                    "test".into(),
                    status,
                    &saved,
                    Some(&saved),
                    LiveControl {
                        network: true,
                        ..Default::default()
                    },
                    false,
                    patch,
                    policy,
                );
                assert!(plan.conflicts.is_empty(), "{:?}", plan.conflicts);
                assert!(
                    plan.changes
                        .iter()
                        .any(|change| matches!(change, PlannedChange::Config(change)
                            if change.field == field && change.disposition == disposition)),
                    "{field} under {status:?}/{policy:?}: {:?}",
                    plan.changes
                );
                // A restart carries every network edit; nothing is half-applied live.
                if disposition == RequiresRestart && policy == ModificationPolicy::Restart {
                    assert!(
                        !plan
                            .changes
                            .iter()
                            .any(|change| matches!(change, PlannedChange::Config(change)
                                if change.disposition == Live))
                    );
                }
                assert_eq!(
                    validate_apply_supported(&plan).is_ok(),
                    match disposition {
                        NextStart | Live => true,
                        RequiresRestart => policy == ModificationPolicy::Restart,
                        _ => false,
                    }
                );
            }
        }
    }

    #[cfg(feature = "net")]
    #[test]
    fn multi_tenant_plans_reject_host_owned_network_edits() {
        let mut sandbox = SandboxConfig::default();
        sandbox.spec.deployment_profile = microsandbox_types::DeploymentProfile::MultiTenant;
        for edit in [
            serde_json::json!({"tls":{"upstream_ca_cert":["host.pem"]}}),
            serde_json::json!({"tls":{"intercept_ca":{"key_path":"host.key"}}}),
            serde_json::json!({"tls":{"scoped_upstream_ca_cert":[{"pattern":"example.org","path":"host.pem"}]}}),
            serde_json::json!({"dns":{"rebind_protection":false}}),
            serde_json::json!({"nat64_prefixes":["fd00::/96"]}),
            serde_json::json!({"trust_host_cas":true}),
        ] {
            let patch: SandboxModificationPatch =
                serde_json::from_value(serde_json::json!({"network": edit})).unwrap();
            for policy in [ModificationPolicy::NoRestart, ModificationPolicy::NextStart] {
                let plan = build_plan(
                    "test".into(),
                    SandboxStatus::Running,
                    &sandbox,
                    Some(&sandbox),
                    LiveControl {
                        network: true,
                        guest_trust: true,
                        ..Default::default()
                    },
                    false,
                    patch.clone(),
                    policy,
                );
                assert!(
                    validate_apply_supported(&plan).is_err(),
                    "{edit}: {policy:?}"
                );
            }
        }
    }

    #[cfg(feature = "net")]
    #[test]
    fn live_dns_edit_leaves_deferred_ports_and_mtu_pending() {
        let active = SandboxConfig::default();
        let mut saved = active.clone();
        let deferred: SandboxModificationPatch = serde_json::from_value(serde_json::json!({"network": {
            "interface": {"mtu": 1400}, "ports_replace": [
                {"host_port": 8080, "guest_port": 80, "host_bind": "127.0.0.1", "protocol": "tcp"}
            ]
        }}))
        .unwrap();
        saved.apply_network_settings(&deferred).unwrap();
        let edit: SandboxModificationPatch = serde_json::from_value(
            serde_json::json!({"network":{"dns":{"query_timeout_ms": 7000}}}),
        )
        .unwrap();
        let plan = build_plan(
            "test".into(),
            SandboxStatus::Running,
            &saved,
            Some(&active),
            LiveControl {
                network: true,
                ..Default::default()
            },
            false,
            edit,
            ModificationPolicy::NoRestart,
        );
        assert!(plan.conflicts.is_empty());
        assert!(
            matches!(plan.changes.as_slice(), [PlannedChange::Config(change)]
                if change.field == "network.dns" && change.disposition == ModificationDisposition::Live),
            "{:?}",
            plan.changes
        );
    }

    #[cfg(feature = "net")]
    #[test]
    fn pending_network_settings_can_be_activated_without_changing_saved_values() {
        let mut active = SandboxConfig::default();
        active.spec.network.ports = serde_json::from_value(serde_json::json!([
            {"host_port": 8080, "guest_port": 80, "host_bind": "127.0.0.1", "protocol": "tcp"},
            {"host_port": 8081, "guest_port": 81, "host_bind": "127.0.0.1", "protocol": "tcp"}
        ]))
        .unwrap();
        for network in [
            serde_json::json!({"dns": {"query_timeout_ms": 7000}}),
            serde_json::json!({"ports_replace": [
                {"host_port": 8080, "guest_port": 3000, "host_bind": "127.0.0.1", "protocol": "tcp"},
                {"host_port": 8082, "guest_port": 82, "host_bind": "127.0.0.1", "protocol": "tcp"}
            ]}),
        ] {
            let patch: SandboxModificationPatch =
                serde_json::from_value(serde_json::json!({"network": network})).unwrap();
            let mut saved = active.clone();
            saved.apply_network_settings(&patch).unwrap();

            for policy in [
                ModificationPolicy::Restart,
                ModificationPolicy::NoRestart,
                ModificationPolicy::NextStart,
            ] {
                let plan = build_plan(
                    "pending-settings".into(),
                    SandboxStatus::Running,
                    &saved,
                    Some(&active),
                    LiveControl::default(),
                    false,
                    patch.clone(),
                    policy,
                );
                assert!(plan.conflicts.is_empty(), "{:?}", plan.conflicts);
                if policy == ModificationPolicy::NextStart {
                    assert!(plan.changes.is_empty(), "repeated saves should be no-ops");
                    continue;
                }
                assert!(
                    plan_requires_restart(&plan),
                    "pending settings must activate under {policy:?}"
                );
                assert_eq!(
                    validate_apply_supported(&plan).is_ok(),
                    policy == ModificationPolicy::Restart
                );
                if network.get("ports_replace").is_some() {
                    let rows: Vec<_> = plan
                        .changes
                        .iter()
                        .filter_map(|change| match change {
                            PlannedChange::Config(change) if change.field == "network.ports" => {
                                Some((
                                    change.change,
                                    change.before.as_deref(),
                                    change.after.as_deref(),
                                ))
                            }
                            _ => None,
                        })
                        .collect();
                    assert_eq!(
                        rows,
                        vec![
                            (
                                ChangeKind::Updated,
                                Some("127.0.0.1:8080:80/tcp"),
                                Some("127.0.0.1:8080:3000/tcp")
                            ),
                            (ChangeKind::Added, None, Some("127.0.0.1:8082:82/tcp")),
                            (ChangeKind::Removed, Some("127.0.0.1:8081:81/tcp"), None),
                        ]
                    );
                }
            }
        }
    }

    #[cfg(feature = "net")]
    #[test]
    fn network_settings_report_the_combined_target_and_reject_unknown_fields() {
        for network in [
            serde_json::json!({"dns_typo": {}}),
            serde_json::json!({"dns": {"timeout_typo": 1}}),
        ] {
            assert!(
                serde_json::from_value::<SandboxModificationPatch>(
                    serde_json::json!({"network": network})
                )
                .is_err()
            );
        }
        let saved = config_with_plain_http_secret_and_tls_disabled("API_KEY", SECRET_SENTINEL);
        let patch: SandboxModificationPatch = serde_json::from_value(serde_json::json!({
            "network": {"tls": {"bypass": ["example.com"]}},
            "secrets": [{"name": "API_KEY", "require_tls_identity": true}]
        }))
        .unwrap();
        let plan = build_plan(
            "test".into(),
            SandboxStatus::Stopped,
            &saved,
            None,
            LiveControl::default(),
            false,
            patch,
            ModificationPolicy::NoRestart,
        );
        assert!(plan.conflicts.is_empty(), "{:?}", plan.conflicts);
        let tls: Vec<_> = plan
            .changes
            .iter()
            .filter_map(|change| match change {
                PlannedChange::Config(change) if change.field == "network.tls" => Some(change),
                _ => None,
            })
            .collect();
        assert_eq!(tls.len(), 1);
        let after: serde_json::Value =
            serde_json::from_str(tls[0].after.as_ref().unwrap()).unwrap();
        assert_eq!(after["enabled"], true);
        assert_eq!(after["bypass"], serde_json::json!(["example.com"]));
        assert!(
            !serde_json::to_string(&plan)
                .unwrap()
                .contains(SECRET_SENTINEL)
        );
    }

    #[cfg(all(feature = "net", unix))]
    #[test]
    fn network_modification_pins_only_new_tls_paths() {
        const CHILD: &str = "MSB_MODIFY_TLS_PATHS_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "sandbox::modify::local::tests::network_modification_pins_only_new_tls_paths",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let temp = tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let created = base.join("created");
        let modified = base.join("modified");
        let consumed = base.join("consumed");
        for dir in [&created, &modified, &consumed] {
            std::fs::create_dir(dir).unwrap();
        }
        std::fs::create_dir_all(modified.join("actual/child")).unwrap();
        std::os::unix::fs::symlink(modified.join("actual/child"), modified.join("link")).unwrap();
        std::env::set_current_dir(&created).unwrap();
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let backend: Arc<dyn Context> = Arc::new(
                LocalContext::builder()
                    .home(base.join("home"))
                    .config_path(base.join("config.json"))
                    .managed_config_path(base.join("managed.json"))
                    .build()
                    .unwrap(),
            );
            let pools = backend.as_local().unwrap().db().await.unwrap();
            let mut current = SandboxConfig::default();
            current.spec.name = "tls-paths".into();
            let mut tls = microsandbox_types::TlsConfig::default();
            tls.intercept_ca.cert_path = Some("legacy-cert.pem".into());
            tls.intercept_ca.key_path = Some("legacy-key.pem".into());
            current.spec.network.tls = Some(tls);
            let model = sandbox_entity::ActiveModel {
                name: Set(current.spec.name.clone()),
                config: Set(serde_json::to_string(&current).unwrap()),
                status: Set(SandboxStatus::Stopped),
                ephemeral: Set(false),
                ..Default::default()
            }
            .insert(pools.write())
            .await
            .unwrap();
            std::env::set_current_dir(&modified).unwrap();
            let patch: SandboxModificationPatch = serde_json::from_value(serde_json::json!({"network": {"tls": {
                "intercept_ca": {"cert_path": "link/../missing-cert.pem"},
                "upstream_ca_cert": ["missing-upstream.pem"],
                "scoped_upstream_ca_cert": [{"pattern": "example.com", "path": "missing-scoped.pem"}]
            }}}))
            .unwrap();
            let builder =
                SandboxModificationBuilder::new(backend.clone(), &current.spec.name)
                    .with_patch(patch);
            let plan = builder.clone().dry_run().await.unwrap();
            let after = plan
                .changes
                .iter()
                .find_map(|change| match change {
                    PlannedChange::Config(change) if change.field == "network.tls" => {
                        change.after.as_ref()
                    }
                    _ => None,
                })
                .unwrap();
            let after: serde_json::Value = serde_json::from_str(after).unwrap();
            assert_eq!(
                after["intercept_ca"]["cert_path"],
                modified.join("link/../missing-cert.pem").to_str().unwrap()
            );
            builder.apply().await.unwrap();
            std::env::set_current_dir(&consumed).unwrap();
            let row = sandbox_entity::Entity::find_by_id(model.id)
                .one(pools.read())
                .await
                .unwrap()
                .unwrap();
            let saved: SandboxConfig = serde_json::from_str(&row.config).unwrap();
            let tls = saved.spec.network.tls.unwrap();
            assert_eq!(
                tls.intercept_ca.cert_path.unwrap().as_os_str(),
                modified.join("link/../missing-cert.pem").as_os_str()
            );
            assert_eq!(
                tls.intercept_ca.key_path.unwrap().as_os_str(),
                "legacy-key.pem"
            );
            assert_eq!(
                tls.upstream_ca_cert,
                [modified.join("missing-upstream.pem")]
            );
            assert_eq!(
                tls.scoped_upstream_ca_cert[0].path,
                modified.join("missing-scoped.pem")
            );
        });
        std::env::set_current_dir(&base).unwrap();
    }

    #[test]
    fn network_edits_survive_config_rebuild() {
        for (edit, expected) in [
            (
                serde_json::json!({"ports_replace": []}),
                serde_json::json!({"ports": []}),
            ),
            (
                serde_json::json!({"secret_violation_action": "block"}),
                serde_json::json!({"secrets": {"violation_action": "block"}}),
            ),
            (
                serde_json::json!({"outbound_proxy": null}),
                serde_json::json!({"outbound_proxy": null}),
            ),
        ] {
            let mut current = config(2, 1024);
            current.spec.image = RootfsSource::oci("alpine");
            current.spec.network.ports = serde_json::from_value(serde_json::json!([
                {"host_port": 18080, "guest_port": 80, "host_bind": "127.0.0.1", "protocol": "tcp"}
            ]))
            .unwrap();
            current.spec.network.outbound_proxy =
                Some(microsandbox_types::OutboundProxy::HttpConnect {
                    address: "127.0.0.1:3128".into(),
                    credentials: None,
                });
            current.spec.network.secrets = Some(Default::default());
            current.caller_config_overrides = Some(Box::new(
                crate::SandboxConfigPatch::from_present_fields(current.clone()),
            ));
            let patch = serde_json::from_value(serde_json::json!({"network": edit})).unwrap();
            current.apply_network_settings(&patch).unwrap();
            let resolved = serde_json::to_string(&current).unwrap();
            let overrides = current
                .caller_config_overrides_json(&resolved)
                .unwrap()
                .unwrap();
            let loaded = SandboxConfig::from_stored(&resolved, Some(&overrides)).unwrap();
            let defaults = crate::config::layers::BackendConfig::new(
                serde_json::from_value(serde_json::json!({"sandbox_defaults": {
                    "outbound_proxy": {"protocol": "http_connect", "address": "127.0.0.1:8080"}
                }}))
                .unwrap(),
                Default::default(),
            );
            let rebuilt = crate::sandbox::SandboxBuilder::from(loaded)
                .finish(Some(&defaults), None)
                .unwrap();
            let actual = serde_json::to_value(&rebuilt.spec.network).unwrap();
            for (key, value) in expected.as_object().unwrap() {
                if key == "secrets" {
                    assert_eq!(
                        actual[key]["violation_action"], value["violation_action"],
                        "{edit}"
                    );
                } else {
                    assert_eq!(&actual[key], value, "{edit}");
                }
            }
        }
    }

    #[tokio::test]
    async fn stale_modify_handle_cannot_plan_or_change_a_replacement() {
        let temp = tempdir().unwrap();
        let backend: Arc<dyn Context> = Arc::new(
            LocalContext::builder()
                .config_path(temp.path().join("config.json"))
                .managed_config_path(temp.path().join("managed.json"))
                .home(temp.path().join("home"))
                .build()
                .unwrap(),
        );
        let pools = backend.as_local().unwrap().db().await.unwrap();
        let config = config(1, 512);
        let json = serde_json::to_string(&config).unwrap();
        let original = sandbox_entity::ActiveModel {
            name: Set(config.spec.name.clone()),
            config: Set(json.clone()),
            status: Set(SandboxStatus::Stopped),
            ephemeral: Set(false),
            ..Default::default()
        }
        .insert(pools.write())
        .await
        .unwrap();
        let old = backend.sandboxes().get(&config.spec.name).await.unwrap();
        let prepared = old.modify().label("owner", "stale");
        sandbox_entity::Entity::delete_by_id(original.id)
            .exec(pools.write())
            .await
            .unwrap();
        let replacement = sandbox_entity::ActiveModel {
            id: Set(original.id + 1),
            name: Set(config.spec.name.clone()),
            config: Set(json.clone()),
            status: Set(SandboxStatus::Stopped),
            ephemeral: Set(false),
            ..Default::default()
        }
        .insert(pools.write())
        .await
        .unwrap();

        for result in [
            prepared.clone().dry_run().await,
            prepared.apply().await,
            old.modify().label("owner", "stale").apply().await,
        ] {
            assert!(
                matches!(
                    result,
                    Err(crate::MicrosandboxError::SandboxReplaced { .. })
                ),
                "{result:?}"
            );
        }
        let unchanged = sandbox_entity::Entity::find_by_id(replacement.id)
            .one(pools.read())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(unchanged.config, json);

        let current = backend.sandboxes().get(&config.spec.name).await.unwrap();
        current
            .modify()
            .label("owner", "current")
            .apply()
            .await
            .unwrap();
        let updated = sandbox_entity::Entity::find_by_id(replacement.id)
            .one(pools.read())
            .await
            .unwrap()
            .unwrap();
        let updated: SandboxConfig = serde_json::from_str(&updated.config).unwrap();
        assert_eq!(
            updated.spec.labels.get("owner").map(String::as_str),
            Some("current")
        );
    }

    #[cfg(all(feature = "net", unix))]
    fn spawn_live_network_control_server(
        listener: tokio::net::UnixListener,
        fail_labels: bool,
        delay: Option<Duration>,
        applied_policies: Arc<tokio::sync::Mutex<Vec<microsandbox_types::NetworkPolicy>>>,
        handled_network: Arc<std::sync::atomic::AtomicBool>,
    ) -> tokio::task::JoinHandle<()> {
        use microsandbox_protocol::codec::{encode_raw_to_buf, read_raw_frame};
        use microsandbox_protocol::control::{
            CONTROL_HANDSHAKE_GENERATION, CONTROL_PROTOCOL, ControlError, ControlHello,
            ControlWelcome, NetworkModify, NetworkModifyResult, PauseState, RuntimeCapabilities,
        };
        use microsandbox_protocol::labels::{LabelsRequest, LabelsResponse};
        use microsandbox_protocol::wire::Envelope;

        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let applied = Arc::clone(&applied_policies);
                let handled = Arc::clone(&handled_network);
                tokio::spawn(async move {
                    let mut reader = BufReader::new(stream);
                    let first = match reader.fill_buf().await {
                        Ok(buf) if !buf.is_empty() => buf[0],
                        _ => return,
                    };
                    if first == b'{' {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.is_ok() {
                            let _ = reader
                                .get_mut()
                                .write_all(
                                    b"{\"ok\":true,\"control_protocols\":[\"cbor\"],\"capabilities\":{\"network_modify\":true,\"network_guest_trust\":true,\"cpu_resize\":false,\"memory_resize\":false,\"secrets_update\":false}}\n",
                                )
                                .await;
                        }
                        return;
                    }

                    let mut negotiated_gen = 3u8;
                    while let Ok(frame) = read_raw_frame(&mut reader).await {
                        let env = Envelope::decode(&frame.body).unwrap();
                        let reply_env = match env.t.as_str() {
                            "control.hello" => {
                                let hello: ControlHello = env.payload().unwrap();
                                negotiated_gen = hello.max_generation.min(3);
                                let welcome = ControlWelcome {
                                    protocol: CONTROL_PROTOCOL.into(),
                                    generation: negotiated_gen,
                                    max_frame_size: hello.max_frame_size,
                                    max_in_flight: hello.max_in_flight,
                                };
                                Envelope::new(
                                    CONTROL_HANDSHAKE_GENERATION,
                                    "control.welcome",
                                    &welcome,
                                )
                                .unwrap()
                            }
                            "control.capabilities" => {
                                let caps = RuntimeCapabilities {
                                    network_modify: true,
                                    network_guest_trust: true,
                                    ..Default::default()
                                };
                                Envelope::new(negotiated_gen, "control.capabilities.result", &caps)
                                    .unwrap()
                            }
                            "control.pause.state" => {
                                let state = PauseState {
                                    paused: false,
                                    recovery_required: false,
                                    capture_unavailable: None,
                                };
                                Envelope::new(negotiated_gen, "control.pause.state", &state)
                                    .unwrap()
                            }
                            "control.labels" => {
                                if !fail_labels {
                                    let error = ControlError::rejected(
                                        "unsupported_operation",
                                        "runtime does not serve control.labels",
                                    );
                                    Envelope::new(negotiated_gen, "control.error", &error).unwrap()
                                } else {
                                    let req: LabelsRequest = env.payload().unwrap();
                                    match req {
                                        LabelsRequest::Hello => Envelope::new(
                                            negotiated_gen,
                                            "control.labels.result",
                                            &LabelsResponse::Supported {
                                                runtime_boot_id: "boot-1".into(),
                                                config_delta: true,
                                                caller_overrides_delta: true,
                                                exec_defaults: true,
                                                guest_exec_defaults: true,
                                            },
                                        )
                                        .unwrap(),
                                        _ => Envelope::new(
                                            negotiated_gen,
                                            "control.error",
                                            &ControlError::rejected(
                                                "label_apply_failed",
                                                "simulated label update failure",
                                            ),
                                        )
                                        .unwrap(),
                                    }
                                }
                            }
                            "control.network.modify" => {
                                let req: NetworkModify = env.payload().unwrap();
                                handled.store(true, std::sync::atomic::Ordering::SeqCst);
                                if let Some(delay) = delay {
                                    tokio::time::sleep(delay).await;
                                }
                                if let Some(policy) = &req.modification.replace {
                                    applied.lock().await.push(policy.clone());
                                }
                                let settings = req.modification.has_settings_changes();
                                let res = NetworkModifyResult {
                                    policy: req.modification.replace,
                                    ports: req.modification.ports_replace,
                                    settings,
                                };
                                Envelope::new(negotiated_gen, "control.network.modify.result", &res)
                                    .unwrap()
                            }
                            other => panic!("unexpected framed control op: {other}"),
                        };
                        let reply_frame = reply_env.frame(frame.id, 1).unwrap();
                        let mut buf = Vec::new();
                        encode_raw_to_buf(&reply_frame, &mut buf).unwrap();
                        if reader.get_mut().write_all(&buf).await.is_err() {
                            break;
                        }
                    }
                });
            }
        })
    }

    #[cfg(all(feature = "net", unix))]
    #[tokio::test]
    async fn combined_live_network_and_label_modify_completes_without_deadlock() {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        let (local, backend) = label_backend(temp.path()).await;
        let mut current = config(1, 1024);
        current.spec.name = "net-label-live".into();
        current.spec.network.enabled = true;
        current.spec.network.strict = false;
        current.spec.labels.insert("team".into(), "old".into());
        let sandbox_id = seed_running_labeled(&local, &current, &current).await;
        let _lifecycle_guard = microsandbox_runtime::ipc::try_acquire_lifecycle_guard(
            &local.config().run_dir(),
            &current.spec.name,
        )
        .unwrap()
        .unwrap();
        seed_running_run(&local, sandbox_id).await;

        let agent = local.agent_socket_paths(&current.spec.name).remove(0);
        let path = control_socket_path_for(&agent);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let listener = tokio::net::UnixListener::bind(path).unwrap();

        let handled_network = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let server = spawn_live_network_control_server(
            listener,
            false,
            None,
            Arc::new(tokio::sync::Mutex::new(Vec::new())),
            Arc::clone(&handled_network),
        );

        let apply_result = tokio::time::timeout(
            Duration::from_secs(5),
            SandboxModificationBuilder::new(backend, &current.spec.name)
                .label("team", "new")
                .network(|n| n.strict(true))
                .apply(),
        )
        .await
        .expect("combined live network + label modify deadlocked");

        server.abort();
        let plan = apply_result.expect("combined live network + label modify failed");
        assert!(plan.applied, "{plan:?}");
        assert!(
            handled_network.load(std::sync::atomic::Ordering::SeqCst),
            "expected live control.network.modify call: {plan:?}"
        );

        let (saved, active) = saved_and_active(&local, sandbox_id).await;
        let active = active.expect("active config persisted");
        assert!(saved.spec.network.strict);
        assert!(active.spec.network.strict);
        assert_eq!(
            saved.spec.labels.get("team").map(String::as_str),
            Some("new")
        );
        assert_eq!(
            active.spec.labels.get("team").map(String::as_str),
            Some("new")
        );
    }

    #[cfg(all(feature = "net", unix))]
    #[tokio::test]
    async fn concurrent_independent_network_modifies_serialize_and_preserve_both_rules() {
        use microsandbox_types::{Action, Destination, NetworkPolicy};

        let temp = tempfile::tempdir_in("/tmp").unwrap();
        let (local, backend) = label_backend(temp.path()).await;
        let mut current = config(1, 1024);
        current.spec.name = "concurrent-net-modify".into();
        current.spec.network.enabled = true;
        current.spec.network.policy = Some(NetworkPolicy {
            rules: Vec::new(),
            default_egress: Action::Deny,
            default_ingress: Action::Deny,
        });
        let sandbox_id = seed_running_labeled(&local, &current, &current).await;
        let _lifecycle_guard = microsandbox_runtime::ipc::try_acquire_lifecycle_guard(
            &local.config().run_dir(),
            &current.spec.name,
        )
        .unwrap()
        .unwrap();
        seed_running_run(&local, sandbox_id).await;

        let agent = local.agent_socket_paths(&current.spec.name).remove(0);
        let path = control_socket_path_for(&agent);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let listener = tokio::net::UnixListener::bind(path).unwrap();

        let applied_policies = Arc::new(tokio::sync::Mutex::new(Vec::<NetworkPolicy>::new()));
        let server = spawn_live_network_control_server(
            listener,
            false,
            Some(Duration::from_millis(40)),
            Arc::clone(&applied_policies),
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
        );

        let allow_rule = |domain: &str| microsandbox_network::policy::Rule {
            direction: microsandbox_network::policy::Direction::Egress,
            destination: microsandbox_network::policy::Destination::Domain(domain.parse().unwrap()),
            protocols: Vec::new(),
            ports: Vec::new(),
            action: microsandbox_network::policy::Action::Allow,
        };

        let caller_a = SandboxModificationBuilder::new(Arc::clone(&backend), &current.spec.name)
            .network(|n| n.add_rule(allow_rule("a.example.com")))
            .apply();
        let caller_b = SandboxModificationBuilder::new(Arc::clone(&backend), &current.spec.name)
            .network(|n| n.add_rule(allow_rule("b.example.com")))
            .apply();

        let (res_a, res_b) = tokio::join!(caller_a, caller_b);
        server.abort();
        res_a.expect("caller A must succeed");
        res_b.expect("caller B must succeed");

        let applied = applied_policies.lock().await;
        assert_eq!(applied.len(), 2, "both live network updates must run");
        let domains_of = |policy: &NetworkPolicy| -> BTreeSet<String> {
            policy
                .rules
                .iter()
                .filter_map(|r| match &r.destination {
                    Destination::Domain(domain) => Some(domain.clone()),
                    _ => None,
                })
                .collect()
        };
        let last_runtime_domains = domains_of(applied.last().unwrap());
        assert_eq!(
            last_runtime_domains,
            BTreeSet::from(["a.example.com".to_string(), "b.example.com".to_string()]),
            "second caller must build on first caller's saved policy instead of overwriting it"
        );

        let (saved, active) = saved_and_active(&local, sandbox_id).await;
        assert_eq!(
            domains_of(saved.spec.network.policy.as_ref().unwrap()),
            last_runtime_domains
        );
        assert_eq!(
            domains_of(active.unwrap().spec.network.policy.as_ref().unwrap()),
            last_runtime_domains
        );
    }

    #[cfg(all(feature = "net", unix))]
    #[tokio::test]
    async fn combined_live_network_and_failed_label_update_discloses_partial_effect() {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        let (local, backend) = label_backend(temp.path()).await;
        let mut current = config(1, 1024);
        current.spec.name = "net-label-partial".into();
        current.spec.network.enabled = true;
        current.spec.network.strict = false;
        current.spec.labels.insert("team".into(), "old".into());
        let sandbox_id = seed_running_labeled(&local, &current, &current).await;
        let _lifecycle_guard = microsandbox_runtime::ipc::try_acquire_lifecycle_guard(
            &local.config().run_dir(),
            &current.spec.name,
        )
        .unwrap()
        .unwrap();
        seed_running_run(&local, sandbox_id).await;

        let agent = local.agent_socket_paths(&current.spec.name).remove(0);
        let path = control_socket_path_for(&agent);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let listener = tokio::net::UnixListener::bind(path).unwrap();

        let server = spawn_live_network_control_server(
            listener,
            true,
            None,
            Arc::new(tokio::sync::Mutex::new(Vec::new())),
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
        );

        let err = SandboxModificationBuilder::new(backend, &current.spec.name)
            .label("team", "new")
            .network(|n| n.strict(true))
            .apply()
            .await
            .expect_err("label failure must fail the combined apply");
        server.abort();

        let message = err.to_string();
        assert!(
            message.contains("live changes already took effect (network; active_config reflects the applied live changes, but desired config was not saved)"),
            "expected explicit partial-effect disclosure, got: {message}"
        );
        assert!(
            message.contains("simulated label update failure"),
            "expected underlying cause, got: {message}"
        );

        let (saved, active) = saved_and_active(&local, sandbox_id).await;
        assert!(!saved.spec.network.strict);
        assert_eq!(
            saved.spec.labels.get("team").map(String::as_str),
            Some("old")
        );
        assert!(active.unwrap().spec.network.strict);
    }

    #[test]
    fn partial_live_effect_error_distinguishes_persisted_and_unpersisted_live_effects() {
        let none_persisted = partial_live_effect_error(
            &["cpus"],
            &[],
            MicrosandboxError::Runtime("save failed".into()),
        )
        .to_string();
        assert!(none_persisted.contains("(cpus; recorded configuration was not saved)"));

        let subset_persisted = partial_live_effect_error(
            &["cpus", "network"],
            &["cpus"],
            MicrosandboxError::Runtime("network save failed".into()),
        )
        .to_string();
        assert!(
            subset_persisted.contains(
                "(cpus, network; active_config reflects (cpus) only; (network) and desired config were not saved)"
            ),
            "unexpected subset message: {subset_persisted}"
        );
        assert!(
            !subset_persisted.contains("active_config reflects the applied live changes"),
            "must not overstate persistence when a later live effect failed to save"
        );

        let all_persisted = partial_live_effect_error(
            &["cpus", "network"],
            &["cpus", "network"],
            MicrosandboxError::Runtime("desired save failed".into()),
        )
        .to_string();
        assert!(
            all_persisted.contains(
                "(cpus, network; active_config reflects the applied live changes, but desired config was not saved)"
            )
        );

        let unknown_peer = MicrosandboxError::ControlClient(Arc::new(ControlClientError::Peer {
            error: ControlError::rejected(
                "configuration_outcome_unknown",
                "exec defaults were saved but guest application is unconfirmed",
            ),
            response: Box::new(Message::new(
                RawFrame {
                    id: 1,
                    flags: 0,
                    body: Vec::new(),
                },
                Envelope {
                    v: 3,
                    t: "control.error".into(),
                    p: Vec::new(),
                },
            )),
        }));
        let uncertain_message =
            partial_live_effect_error(&["network"], &["network"], unknown_peer).to_string();
        assert!(
            uncertain_message.contains(
                "(network; active_config reflects the applied live changes, and desired config persistence is uncertain)"
            ),
            "must preserve uncertainty for configuration_outcome_unknown, got: {uncertain_message}"
        );
        assert!(
            !uncertain_message.contains("desired config was not saved"),
            "must not claim desired config was not saved on unknown outcome: {uncertain_message}"
        );
    }
}
