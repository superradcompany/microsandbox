//! The local modification engine: it plans a patch against the persisted
//! config and applies it live, to the persisted config, or through a restart.

use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
};

use microsandbox_control_client::{
    GrowRootDisk, SecretsResult, SetCpuTarget, SetMemoryTarget, UpdateSecrets,
};
use microsandbox_protocol::core::CoreError;
use microsandbox_protocol::exec::ExecDefaultsUpdateRequest;
use microsandbox_protocol::message::MessageType;
use microsandbox_protocol::resize::ResizeTarget;
use microsandbox_types::secret_plan::{
    self, DesiredSecret, RunningSecret, SecretPlanCapability, SecretPlanInput, SecretPlanStatus,
    SecretSettings,
};
use microsandbox_types::{EnvVar, RootDisk, RootfsSource};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, Set, sea_query::Expr};

#[cfg(feature = "local")]
use crate::context::local::creation::{self, CreationStorage};
use crate::context::{Context, ControlSession};
use crate::db::entity::{sandbox as sandbox_entity, sandbox_label as sandbox_label_entity};
use crate::error::{Operation, UnsupportedReason};
use crate::sandbox::resize;
use crate::{MicrosandboxError, MicrosandboxResult};

use super::{
    ChangeKind, ConfigPlannedChange, ModificationConflict, ModificationDisposition,
    ModificationPolicy, ModificationWarning, PlannedChange, ResourceConvergenceState, ResourceKind,
    ResourceResizeStatus, SandboxModificationBuilder, SandboxModificationPatch,
    SandboxModificationPlan, SandboxModificationResult, SecretChangeKind, SecretModificationPatch,
    SecretSource,
};
use crate::sandbox::{SandboxConfig, SandboxRecord, SandboxStatus};

#[path = "modify_ports.rs"]
mod ports;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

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

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

struct DesiredResources {
    max_cpus: u8,
    max_memory_mib: u32,
}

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
struct LiveControl {
    /// Host understands root growth; the runtime separately preflights its guest.
    root_disk_grow: bool,
    /// CPU and memory resize targets are served.
    cpu_resize: bool,
    memory_resize: bool,

    /// Secret rotation, removal, and allowed-host updates are served.
    secrets: bool,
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
    fn apply_modification(&mut self, patch: &SandboxModificationPatch) {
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
            spec.network.ports = Some(ports::desired(self, patch));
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
    /// A source-based spec records the host-side reference and drops any
    /// previously inlined raw value; the value is resolved from the source at
    /// spawn time. A value-based spec persists the value into the entry — the
    /// documented at-rest property shared with create's `secret_env` — until a
    /// later source-based rotate migrates the entry to a reference.
    #[cfg(feature = "net")]
    fn update_secrets(&mut self, patch: &SandboxModificationPatch) -> MicrosandboxResult<()> {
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
    fn update_secrets(&mut self, patch: &SandboxModificationPatch) -> MicrosandboxResult<()> {
        if patch.secrets.is_empty() && patch.secrets_remove.is_empty() {
            return Ok(());
        }
        Err(crate::MicrosandboxError::unsupported(
            Operation::SandboxModify,
            UnsupportedReason::RequiresCrateFeature("net"),
        ))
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

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Plan `builder`'s patch against a local sandbox without applying anything.
pub(super) async fn dry_run(
    builder: SandboxModificationBuilder,
) -> MicrosandboxResult<SandboxModificationPlan> {
    let handle = builder
        .backend
        .sandbox_ops()
        .get(builder.backend.clone(), &builder.name)
        .await?;
    let status = handle.status_snapshot();
    let config = handle.config()?;
    let active = handle.active_config().ok().flatten();
    let (live, _) = live_control(
        &builder.backend,
        &builder.name,
        status,
        &builder.patch,
        builder.policy,
    )
    .await?;
    let env_removal = live_env_removal(
        &builder.backend,
        &builder.name,
        status,
        active.as_ref(),
        &builder.patch,
        builder.policy,
    )
    .await?;
    let mut plan = build_plan(
        builder.name,
        status,
        &config,
        active.as_ref(),
        live,
        env_removal,
        builder.patch.clone(),
        builder.policy,
    );
    if ports::requested(&builder.patch) && plan.conflicts.is_empty() {
        if handle.local_state().is_none() {
            return Err(MicrosandboxError::local_only(Operation::SandboxModify));
        }
        if let Err(error) = ports::preflight(&config, active.as_ref(), &builder.patch, status) {
            plan.conflicts.push(ModificationConflict {
                field: "port".into(),
                message: error.to_string(),
            });
        }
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
    Ok(plan)
}

/// Apply `builder`'s patch to a local sandbox: live changes first, then the
/// persisted config, then a restart when the policy asks for one.
pub(super) async fn apply(
    builder: SandboxModificationBuilder,
    track_resize: bool,
) -> MicrosandboxResult<SandboxModificationResult> {
    // Applies through this sandbox and its clones run one at a time, so each reads the
    // config the previous one saved and the last config stored is the newest one.
    let _modify_guard = match &builder.refresh {
        Some(refresh) => Some(refresh.binding.lock_modify().await),
        None => None,
    };
    let handle = builder
        .backend
        .sandbox_ops()
        .get(builder.backend.clone(), &builder.name)
        .await?;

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
        &builder.name,
        status,
        &builder.patch,
        builder.policy,
    )
    .await?;
    let env_removal = live_env_removal(
        &builder.backend,
        &builder.name,
        status,
        active.as_ref(),
        &builder.patch,
        builder.policy,
    )
    .await?;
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

    validate_apply_supported(&plan)?;
    if ports::requested(&builder.patch) {
        if handle.local_state().is_none() {
            return Err(MicrosandboxError::local_only(Operation::SandboxModify));
        }
        ports::preflight(&config, active.as_ref(), &builder.patch, status)?;
    }
    enum LiveSpecCommit {
        DesiredOnly,
        Catalog,
        Runtime {
            owner: crate::context::local::control::LabelUpdateOwner,
            include_exec_defaults: bool,
        },
    }

    let restart_required = plan_requires_restart(&plan) && running_status(status);
    let live_spec_commit = if restart_required || !has_live_spec_change(&plan) {
        LiveSpecCommit::DesiredOnly
    } else {
        let include_exec_defaults = has_live_exec_default_change(&plan);
        let owner = match &session {
            Some(session) => session
                .label_update_owner()
                .await
                .map_err(MicrosandboxError::ControlClient)?
                .filter(|owner| !include_exec_defaults || owner.supports_exec_defaults()),
            None => None,
        };
        match owner {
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

    if handle.local_state().is_some() {
        // Validate configuration serialization before stopping a VM,
        // growing a disk, or issuing any live control mutation.
        let mut prospective = config.clone();
        prospective.apply_modification(&builder.patch);
        prospective.update_secrets(&builder.patch)?;
        serde_json::to_string(&prospective)?;

        // A restart-backed modification must be launchable on the selected
        // runtime before the VM is stopped. Otherwise a capability gap (for
        // example HTTP CONNECT proxy authentication) is only discovered by
        // the start that follows `stop`, which leaves the workload down and
        // the rejected change already persisted.
        if restart_required && let Some(local) = builder.backend.as_local() {
            crate::runtime::launch_contract::validate_runtime_config(&prospective, local.config())
                .await?;
        }
    }
    workdir_preflight(&builder.backend, &handle, status, &plan, &builder.patch).await?;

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
    if restart_required {
        handle.stop().await?;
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
        if let Some(active) = active.as_mut() {
            active.spec.resources.cpus = u8::try_from(*online).map_err(|_| {
                MicrosandboxError::Runtime("accepted CPU target exceeds SDK range".into())
            })?;
            active.spec.resources.memory_mib = u32::try_from(*total_mib).map_err(|_| {
                MicrosandboxError::Runtime("accepted memory target exceeds SDK range".into())
            })?;
            persist_active_config(
                &builder.backend,
                control_session(&session)?,
                &mut active_json,
                active,
            )
            .await?;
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
        // The running VM changed: refresh the active snapshot with the
        // enforced target so inspect does not report the already-live
        // change as pending. The guest driver converges asynchronously;
        // enforcement applies immediately either way.
        if let Some(active) = active.as_mut() {
            active.spec.resources.cpus = accepted;
            persist_active_config(
                &builder.backend,
                control_session(&session)?,
                &mut active_json,
                active,
            )
            .await?;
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
        // Refresh the active snapshot with the accepted target so inspect
        // does not report the already-live change as pending. Convergence
        // (plugging blocks) continues asynchronously in the guest.
        if let Some(active) = active.as_mut() {
            active.spec.resources.memory_mib = accepted;
            persist_active_config(
                &builder.backend,
                control_session(&session)?,
                &mut active_json,
                active,
            )
            .await?;
        }
    }
    if !restart_required {
        let updates = live_secret_updates(&plan, &builder.patch)?;
        if !updates.is_empty() {
            control_secrets_update(control_session(&session)?, updates).await?;
            // The running network layer changed: mirror the secret patch
            // into the active snapshot so inspect does not report the
            // already-live change as pending.
            if let Some(active) = active.as_mut() {
                active.update_secrets(&builder.patch)?;
                persist_active_config(
                    &builder.backend,
                    control_session(&session)?,
                    &mut active_json,
                    active,
                )
                .await?;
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
        if let Some(active) = active.as_mut() {
            let disk_patch = SandboxModificationPatch {
                root_disk_size_mib: Some(target_mib),
                ..Default::default()
            };
            active.apply_modification(&disk_patch);
            persist_active_config(
                &builder.backend,
                control_session(&session)?,
                &mut active_json,
                active,
            )
            .await?;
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
        )
        .await?;
    }
    if !plan.changes.is_empty() {
        // Serialize all catalog/runtime spec commits (including DesiredOnly) and
        // guest exec-defaults RPCs across independent handles and processes for
        // the same sandbox, and re-verify the saved catalog row and active run
        // session before mutating the guest so a stale caller fails closed
        // without leaving unpersisted values live in `agentd`.
        let _live_modify_lock = match builder.backend.as_local() {
            Some(local) => Some(acquire_live_modify_lock(local, &builder.name).await?),
            None => None,
        };
        if running_status(status) && !restart_required && has_live_exec_default_change(&plan) {
            if let (Some(local), Some(stored)) = (builder.backend.as_local(), handle.local_state())
            {
                verify_live_config_unchanged(
                    local,
                    stored,
                    active_json.as_deref(),
                    session.as_ref(),
                )
                .await?;
            }
            apply_live_exec_defaults_to_guest(
                &builder.backend,
                &builder.name,
                active.as_ref(),
                &builder.patch,
            )
            .await?;
        }
        config.apply_modification(&builder.patch);
        config.update_secrets(&builder.patch)?;
        match live_spec_commit {
            LiveSpecCommit::Runtime {
                owner,
                include_exec_defaults,
            } => {
                let (Some(active), Some(expected_json)) = (active.as_mut(), active_json.clone())
                else {
                    return Err(MicrosandboxError::ControlStateChanged);
                };
                active.update_live_settings(&builder.patch);
                let exec_defaults =
                    include_exec_defaults.then(|| {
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
                control_session(&session)?
                    .update_labels(
                        owner,
                        &expected_json,
                        handle
                            .local_state()
                            .ok_or(MicrosandboxError::ControlStateChanged)?,
                        &config,
                        crate::context::local::control::ActiveSpecPatch {
                            labels_set: builder.patch.labels.iter().cloned().collect(),
                            labels_remove: builder.patch.labels_remove.clone(),
                            exec_defaults,
                        },
                    )
                    .await
                    .map_err(MicrosandboxError::ControlClient)?;
            }
            LiveSpecCommit::Catalog => {
                let (Some(active), Some(expected_json)) = (active.as_mut(), active_json.clone())
                else {
                    return Err(MicrosandboxError::ControlStateChanged);
                };
                active.update_live_settings(&builder.patch);
                let active_update = Some(ActiveConfigUpdate {
                    expected_json,
                    active_config_json: serde_json::to_string(active)?,
                });
                persist_config(&builder.backend, &handle, &config, active_update).await?;
            }
            LiveSpecCommit::DesiredOnly => {
                persist_config(&builder.backend, &handle, &config, None).await?;
            }
        }
    }
    if let Some(refresh) = builder.refresh
        && handle.identity() == refresh.identity
    {
        refresh
            .binding
            .refresh_local_config(|session_run_id| {
                reload_session_config(&builder.backend, &handle, session_run_id)
            })
            .await;
    }
    if restart_required {
        start_after_modify(&handle).await?;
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
    ports::plan(
        status,
        config,
        active,
        &patch,
        policy,
        &mut changes,
        &mut conflicts,
    );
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
    changes.extend(secrets.changes);
    warnings.extend(secrets.warnings);
    // Surface the implied TLS enable as its own change rather than flipping
    // a config field invisibly: it keeps the dry-run honest and routes the
    // patch through the restart path, the only way interception can start.
    // Check the post-patch secret set so removals, TLS-identity opt-outs, and
    // mixed secret sets cannot make the plan disagree with persisted state.
    if secret_patch_requires_tls_enable(config, &patch) {
        changes.push(spec_change(
            TLS_FIELD,
            ChangeKind::Updated,
            Some("interception disabled".to_string()),
            Some("interception enabled".to_string()),
            status,
            policy,
            TLS_INTERCEPTION_REQUIRES_RESTART,
        ));
    }
    push_resource_conflicts(config, &patch, &mut conflicts);
    push_root_disk_size_conflicts(config, &patch, &mut conflicts);
    push_spec_conflicts(&patch, &mut conflicts);
    conflicts.extend(secrets.conflicts);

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
async fn grow_root_disk_now(
    backend: &Arc<dyn Context>,
    name: &str,
    expected_id: i32,
    config: &SandboxConfig,
    target_mib: u32,
) -> MicrosandboxResult<()> {
    let local_backend = backend.as_local().ok_or_else(|| {
        crate::MicrosandboxError::unsupported(
            Operation::SandboxModify,
            UnsupportedReason::LocalOnly,
        )
    })?;
    let transition = crate::LocalContext::acquire_sandbox_transition_guard(
        &local_backend.config().run_dir(),
        name,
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
    tokio::task::spawn_blocking(move || {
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
    })
    .await
    .map_err(|error| MicrosandboxError::Runtime(format!("disk growth task failed: {error}")))?
}

/// Discover which live-control operations the running sandbox serves.
async fn live_control(
    backend: &Arc<dyn Context>,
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
        || patch.root_disk_size_mib.is_some()
        || patch.cpus.is_some()
        || patch.memory_mib.is_some()
        || !patch.secrets.is_empty()
        || !patch.secrets_remove.is_empty();
    if !running_status(status) || !needs_control || policy == ModificationPolicy::NextStart {
        return Ok((LiveControl::default(), None));
    }
    let Some(local) = backend.as_local() else {
        return Ok((LiveControl::default(), None));
    };
    let Some(session) = local.control_session(name).await? else {
        return Ok((LiveControl::default(), None));
    };
    let caps = session.capabilities();
    Ok((
        LiveControl {
            root_disk_grow: caps.root_disk_grow,
            cpu_resize: caps.cpu_resize,
            memory_resize: caps.memory_resize,
            secrets: caps.secrets_update,
        },
        Some(session),
    ))
}

/// Whether the running guest agent supports live exec default updates (including removing
/// env defaults for future execs). Holds for this run: the agent changes only on restart,
/// which rewrites the active configuration.
async fn live_env_removal(
    backend: &Arc<dyn Context>,
    name: &str,
    status: SandboxStatus,
    active: Option<&SandboxConfig>,
    patch: &SandboxModificationPatch,
    policy: ModificationPolicy,
) -> MicrosandboxResult<bool> {
    if patch.env_remove.is_empty()
        || active.is_none()
        || !running_status(status)
        || policy != ModificationPolicy::NoRestart
        || backend.as_local().is_none()
    {
        return Ok(false);
    }
    let client = crate::sandbox::fs::agent::connect_agent(backend.as_ref(), name)
        .await
        .map_err(|cause| {
            MicrosandboxError::InvalidConfig(format!(
                "could not ask the guest agent whether it can remove env variables: {cause}"
            ))
        })?;
    Ok(client.supports(MessageType::ExecDefaultsUpdate))
}

/// Cross-process advisory lock serializing live spec commits and guest
/// `core.exec.defaults.update` RPCs for one sandbox name.
struct LiveModifyLock(std::fs::File);

impl Drop for LiveModifyLock {
    fn drop(&mut self) {
        let _ = microsandbox_utils::process_lock::unlock(&self.0);
    }
}

async fn acquire_live_modify_lock(
    local: &crate::LocalContext,
    name: &str,
) -> MicrosandboxResult<LiveModifyLock> {
    use sha2::{Digest, Sha256};

    let digest = Sha256::digest(name.as_bytes());
    let path = local
        .config()
        .run_dir()
        .join("modify-locks")
        .join(format!("{}.lock", hex::encode(&digest[..16])));
    let file = tokio::task::spawn_blocking(move || -> std::io::Result<std::fs::File> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = microsandbox_utils::process_lock::open_lock_file(&path)?;
        microsandbox_utils::process_lock::lock_exclusive(&file)?;
        Ok(file)
    })
    .await
    .map_err(|cause| {
        MicrosandboxError::Runtime(format!("live modify lock task failed: {cause}"))
    })??;
    Ok(LiveModifyLock(file))
}

/// Confirm the catalog row and active run session still match the snapshot this
/// call planned against before sending a live mutation to the guest agent.
async fn verify_live_config_unchanged(
    local: &crate::LocalContext,
    stored: &crate::context::SandboxRecordLocalState,
    expected_active: Option<&str>,
    session: Option<&ControlSession>,
) -> MicrosandboxResult<()> {
    let Some(expected_active) = expected_active else {
        return Err(MicrosandboxError::ControlStateChanged);
    };
    let read_db = local.db().await?.read();
    if let Some(session) = session {
        session.verify_still_current(read_db).await?;
    }
    let row = sandbox_entity::Entity::find_by_id(stored.db_id)
        .one(read_db)
        .await?
        .ok_or(MicrosandboxError::ControlStateChanged)?;
    if !matches!(row.status, SandboxStatus::Running | SandboxStatus::Draining) {
        return Err(MicrosandboxError::ControlStateChanged);
    }
    if row.active_config.as_deref() != Some(expected_active)
        || row.config != stored.config_json
        || row.caller_config_overrides != stored.caller_config_overrides_json
    {
        return Err(MicrosandboxError::ControlStateChanged);
    }
    Ok(())
}

/// Push live exec default changes (env sets/removals, workdir) to a running gen-13+ guest agent.
///
/// When an active env variable is being removed (including clearing a plain override over a
/// secret key to restore its boot placeholder), the guest must support and accept
/// `core.exec.defaults.update` before host config is persisted. When only setting env vars or
/// updating workdir (which `ExecRequest` also carries per command), older `< gen 13` guests and
/// offline test stubs without an agent socket are skipped, while a reachable gen-13+ guest still
/// updates its defaults atomically.
async fn apply_live_exec_defaults_to_guest(
    backend: &Arc<dyn Context>,
    name: &str,
    active: Option<&SandboxConfig>,
    patch: &SandboxModificationPatch,
) -> MicrosandboxResult<()> {
    let Some(local) = backend.as_local() else {
        return Ok(());
    };
    let mut env_set: Vec<String> = patched_env(patch)
        .filter(|var| !patch.env_remove.contains(&var.key))
        .map(|var| format!("{}={}", var.key, var.value))
        .collect();
    let secret_placeholders: std::collections::HashMap<String, String> = active
        .filter(|cfg| cfg.spec.network.enabled)
        .and_then(|cfg| cfg.spec.network.secrets.as_ref())
        .map(|secrets| {
            secrets
                .secrets
                .iter()
                .map(|entry| (entry.env_var.clone(), entry.placeholder.clone()))
                .collect()
        })
        .unwrap_or_default();
    let mut env_remove = Vec::new();
    let mut seen_removed = std::collections::HashSet::new();
    let mut restored_secret_override = false;
    for key in &patch.env_remove {
        if !seen_removed.insert(key.as_str())
            || !active.is_some_and(|cfg| env_entry(cfg, key).is_some())
        {
            continue;
        }
        if let Some(placeholder) = secret_placeholders.get(key.as_str()) {
            // Removing a plain env override for a secret key must clear the live
            // override in `agentd` while restoring the boot secret placeholder.
            env_set.push(format!("{key}={placeholder}"));
            restored_secret_override = true;
        } else {
            env_remove.push(key.clone());
        }
    }
    let cwd = patch.workdir.clone();

    if env_set.is_empty() && env_remove.is_empty() && cwd.is_none() {
        return Ok(());
    }

    let require_guest_update = !env_remove.is_empty() || restored_secret_override;
    if !require_guest_update
        && cfg!(unix)
        && !local
            .agent_socket_paths(name)
            .iter()
            .any(|path| path.exists())
    {
        return Ok(());
    }

    let client = match crate::sandbox::fs::agent::connect_agent(backend.as_ref(), name).await {
        Ok(client) => client,
        Err(cause) if require_guest_update => {
            return Err(MicrosandboxError::InvalidConfig(format!(
                "could not update exec defaults in guest agent: {cause}"
            )));
        }
        Err(_) => return Ok(()),
    };
    if !client.supports(MessageType::ExecDefaultsUpdate) {
        if require_guest_update {
            return Err(MicrosandboxError::InvalidConfig(
                "guest agent does not support live exec default updates".into(),
            ));
        }
        return Ok(());
    }

    let request = ExecDefaultsUpdateRequest {
        env_set,
        env_remove,
        cwd,
    };
    let reply = client
        .request(MessageType::ExecDefaultsUpdate, &request)
        .await
        .map_err(|cause| {
            MicrosandboxError::InvalidConfig(format!(
                "could not update exec defaults in guest agent: {cause}"
            ))
        })?;
    match reply.t {
        MessageType::ExecDefaultsUpdated => Ok(()),
        MessageType::CoreError => {
            let message = reply
                .payload::<CoreError>()
                .map(|err| err.message)
                .unwrap_or_else(|_| "unknown guest error".into());
            Err(MicrosandboxError::InvalidConfig(format!(
                "guest agent rejected exec default update: {message}"
            )))
        }
        other => Err(MicrosandboxError::InvalidConfig(format!(
            "unexpected guest response to exec default update: {}",
            other.as_str()
        ))),
    }
}

fn control_session(session: &Option<ControlSession>) -> MicrosandboxResult<&ControlSession> {
    session.as_ref().ok_or_else(|| {
        crate::MicrosandboxError::ControlClient(Arc::new(
            microsandbox_control_client::ControlClientError::RuntimeChanged,
        ))
    })
}

/// Send the value-bearing live secret batch to the sandbox process. The
/// request travels only over the private per-sandbox control endpoint and is
/// never logged; failures surface the runtime's error, which carries secret
/// names only.
async fn control_secrets_update(
    session: &ControlSession,
    changes: Vec<microsandbox_runtime::control::SecretLiveChange>,
) -> MicrosandboxResult<()> {
    let changes = changes
        .into_iter()
        .map(|change| match change {
            microsandbox_runtime::control::SecretLiveChange::Rotate { name, value } => {
                microsandbox_protocol::control::SecretChange::Rotate {
                    name,
                    value: microsandbox_protocol::control::SecretValue(value.0.clone()),
                }
            }
            microsandbox_runtime::control::SecretLiveChange::Remove { name } => {
                microsandbox_protocol::control::SecretChange::Remove { name }
            }
            microsandbox_runtime::control::SecretLiveChange::SetAllowedHosts { name, hosts } => {
                microsandbox_protocol::control::SecretChange::SetAllowedHosts { name, hosts }
            }
        })
        .collect();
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

/// Extract the material from a spec, enforcing the value/source exclusivity
/// and the store-source gap. Errors carry the secret name only.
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
    match &spec.source {
        Some(source @ SecretSource::Env { .. }) => Ok(Some(SecretMaterial::Source(source.clone()))),
        Some(SecretSource::Store { .. }) => Err(crate::MicrosandboxError::Custom(format!(
            "secret {}: store-backed secret sources are not supported yet",
            spec.name
        ))),
        None => Ok(None),
    }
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
fn live_secret_updates(
    plan: &SandboxModificationPlan,
    patch: &SandboxModificationPatch,
) -> MicrosandboxResult<Vec<microsandbox_runtime::control::SecretLiveChange>> {
    use microsandbox_runtime::control::{SecretLiveChange, SecretValue};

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
                let value = resolve_secret_value(spec)?;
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
            // Added, renamed, and placeholder changes never classify live.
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
fn resolve_secret_value(spec: &SecretModificationPatch) -> MicrosandboxResult<String> {
    if !spec.value.is_empty() {
        return Ok(spec.value.as_str().to_owned());
    }
    resolve_secret_source_value(&spec.name, spec.source.as_ref())
}

/// Resolve a secret source into its value at apply time. Errors name the
/// secret and the source reference; they never carry values.
fn resolve_secret_source_value(
    name: &str,
    source: Option<&SecretSource>,
) -> MicrosandboxResult<String> {
    match source {
        Some(SecretSource::Env { var }) => {
            let value = std::env::var(var).map_err(|_| {
                crate::MicrosandboxError::InvalidConfig(format!(
                    "secret {name}: host environment variable {var} is not set"
                ))
            })?;
            if value.is_empty() {
                return Err(crate::MicrosandboxError::InvalidConfig(format!(
                    "secret {name}: host environment variable {var} is empty"
                )));
            }
            Ok(value)
        }
        Some(SecretSource::Store { .. }) => Err(crate::MicrosandboxError::Custom(format!(
            "secret {name}: store-backed secret sources are not supported yet"
        ))),
        None => Err(crate::MicrosandboxError::Custom(format!(
            "secret {name} needs a host-side source or value to rotate"
        ))),
    }
}

/// Save the desired config, its caller overrides, and searchable labels in one transaction.
///
/// The update checks that `config` and `caller_config_overrides` still match the
/// snapshot observed when `handle` was loaded. With `active_update`, it also
/// replaces `active_config`, only while the sandbox is running or draining and
/// `active_config` still equals `expected_json`; otherwise the transaction rolls
/// back and returns [`MicrosandboxError::ControlStateChanged`].
async fn persist_config(
    backend: &Arc<dyn Context>,
    handle: &crate::sandbox::SandboxRecord,
    config: &SandboxConfig,
    active_update: Option<ActiveConfigUpdate>,
) -> MicrosandboxResult<()> {
    let local = handle
        .local_state()
        .ok_or_else(|| crate::MicrosandboxError::local_only(Operation::SandboxModify))?;
    let local_backend = backend
        .as_local()
        .ok_or_else(|| crate::MicrosandboxError::local_only(Operation::SandboxModify))?;

    let labels = config.spec.labels.clone();
    let write_db = local_backend.db().await?.write();
    let config_json = serde_json::to_string(config)?;
    let caller_config_overrides_json = config.caller_config_overrides_json(&config_json)?;
    let expected_config_json = local.config_json.clone();
    let expected_caller_overrides_json = local.caller_config_overrides_json.clone();

    write_db
        .transaction(|txn| {
            let config_json = config_json.clone();
            let labels = labels.clone();
            let active_update = active_update.as_ref();
            let caller_config_overrides_json = caller_config_overrides_json.clone();
            let expected_config_json = expected_config_json.clone();
            let expected_caller_overrides_json = expected_caller_overrides_json.clone();

            async move {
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
                    .filter(sandbox_entity::Column::Id.eq(local.db_id))
                    .filter(sandbox_entity::Column::Config.eq(expected_config_json))
                    .filter(match expected_caller_overrides_json {
                        Some(expected) => {
                            sandbox_entity::Column::CallerConfigOverrides.eq(expected)
                        }
                        None => sandbox_entity::Column::CallerConfigOverrides.is_null(),
                    });
                if let Some(active_update) = active_update {
                    update = update
                        .col_expr(
                            sandbox_entity::Column::ActiveConfig,
                            Expr::value(active_update.active_config_json.clone()),
                        )
                        .filter(
                            sandbox_entity::Column::Status
                                .is_in([SandboxStatus::Running, SandboxStatus::Draining]),
                        )
                        .filter(
                            sandbox_entity::Column::ActiveConfig
                                .eq(active_update.expected_json.clone()),
                        );
                }
                let result = update.exec(&txn).await?;
                if result.rows_affected != 1 {
                    return Err(MicrosandboxError::ControlStateChanged);
                }

                sandbox_label_entity::Entity::delete_many()
                    .filter(sandbox_label_entity::Column::SandboxId.eq(local.db_id))
                    .exec(&txn)
                    .await?;
                if !labels.is_empty() {
                    sandbox_label_entity::Entity::insert_many(labels.into_iter().map(
                        |(key, value)| sandbox_label_entity::ActiveModel {
                            sandbox_id: Set(local.db_id),
                            key: Set(key),
                            value: Set(value),
                        },
                    ))
                    .exec(&txn)
                    .await?;
                }

                Ok((txn, ()))
            }
        })
        .await
}

/// Save the running config through its control session and advance the expected JSON.
/// The session checks that the run and previously observed config still match.
async fn persist_active_config(
    backend: &Arc<dyn Context>,
    session: &ControlSession,
    expected: &mut Option<String>,
    active: &SandboxConfig,
) -> MicrosandboxResult<()> {
    let local_backend = backend
        .as_local()
        .ok_or_else(|| crate::MicrosandboxError::local_only(Operation::SandboxModify))?;
    let _live_modify_lock = acquire_live_modify_lock(local_backend, &active.spec.name).await?;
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

/// Check a planned workdir change before anything is saved: against the
/// installed runtime's launch transport, which the next boot uses, and, when
/// the change reaches a running sandbox (live or by `restart`), against the
/// guest directory, as create does. The guest check is a point in time; the
/// directory can still be removed later.
async fn workdir_preflight(
    backend: &Arc<dyn Context>,
    handle: &crate::sandbox::SandboxRecord,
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
    crate::runtime::launch_contract::validate_runtime_workdir(workdir, local.config()).await?;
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

async fn start_after_modify(handle: &crate::sandbox::SandboxRecord) -> MicrosandboxResult<()> {
    let sandbox = handle.refresh().await?.start_detached().await?;
    sandbox.detach().await?;
    Ok(())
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
    use std::time::Duration;

    #[cfg(unix)]
    use microsandbox_runtime::control::control_socket_path_for;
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
    use crate::context::LocalContext;
    use crate::db::entity::run;
    use crate::size::SizeExt;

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
            let mut pending = tokio::spawn(async move {
                grow_root_disk_now(&backend, "growth", id, &config, 1).await
            });
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                while let Some(lineage) =
                    microsandbox_runtime::ipc::try_acquire_snapshot_lineage_guard(
                        &run_dir, "growth",
                    )
                    .unwrap()
                {
                    drop(lineage);
                    assert!(
                        !pending.is_finished(),
                        "growth ended before acquiring lineage"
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
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                loop {
                    match CreationStorage::acquire(&local, "growth") {
                        Ok(storage) => drop(storage),
                        Err(error) => {
                            assert!(error.to_string().contains("retry"), "{error}");
                            break;
                        }
                    }
                    if pending.is_finished() {
                        panic!(
                            "growth ended before reserving storage: {:?}",
                            (&mut pending).await
                        );
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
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
                loop {
                    if let Some(owner) = microsandbox_runtime::ipc::try_acquire_lifecycle_guard(
                        &local.config().run_dir(),
                        "growth",
                    )
                    .unwrap()
                    {
                        drop(owner);
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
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
        let mut options = crate::SandboxConfigPatch::new();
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

        persist_config(&backend, &handle, &updated, None)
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
        let rebuilt = crate::sandbox::SandboxBuilder::from(reloaded)
            .finish(Some(&defaults), None)
            .unwrap();
        assert_eq!(rebuilt.spec.runtime.workdir, None);
        assert_eq!(rebuilt.spec.runtime.cmd, Some(Vec::new()));

        let mut without_labels = updated;
        without_labels.spec.labels.clear();
        persist_config(&backend, &reloaded_handle, &without_labels, None)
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
            None,
            None,
        )
    }

    #[cfg(unix)]
    fn serve_fake_agent_with_version(
        local: &LocalContext,
        name: &str,
        protocol_version: u8,
        ready: microsandbox_protocol::core::Ready,
        stat: FakeStat,
        received_exec_defaults: Option<Arc<std::sync::Mutex<Vec<ExecDefaultsUpdateRequest>>>>,
        reject_exec_defaults: Option<String>,
    ) -> tokio::task::JoinHandle<()> {
        use microsandbox_protocol::{
            codec,
            core::{CoreError, CoreErrorKind},
            exec::ExecDefaultsUpdated,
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
                let received_exec_defaults = received_exec_defaults.clone();
                let reject_exec_defaults = reject_exec_defaults.clone();
                tokio::spawn(async move {
                    stream.write_all(&1u32.to_be_bytes()).await.unwrap();
                    stream.write_all(&1024u32.to_be_bytes()).await.unwrap();
                    let mut frame = Message::with_payload(MessageType::Ready, 0, &ready).unwrap();
                    frame.v = protocol_version;
                    codec::write_message(&mut stream, &frame).await.unwrap();
                    while let Ok(request) = codec::read_message(&mut stream).await {
                        if request.t == MessageType::ExecDefaultsUpdate {
                            let payload: ExecDefaultsUpdateRequest = request.payload().unwrap();
                            if let Some(log) = &received_exec_defaults {
                                log.lock().unwrap().push(payload);
                            }
                            let mut reply = if let Some(message) = &reject_exec_defaults {
                                Message::with_payload(
                                    MessageType::CoreError,
                                    request.id,
                                    &CoreError {
                                        kind: CoreErrorKind::InvalidSession,
                                        message: message.clone(),
                                        offending_type: Some(
                                            MessageType::ExecDefaultsUpdate.as_str().into(),
                                        ),
                                        init_failure: None,
                                        workload_failure: None,
                                    },
                                )
                                .unwrap()
                            } else {
                                Message::with_payload(
                                    MessageType::ExecDefaultsUpdated,
                                    request.id,
                                    &ExecDefaultsUpdated {},
                                )
                                .unwrap()
                            };
                            reply.v = request.v;
                            codec::write_message(&mut stream, &reply).await.unwrap();
                            continue;
                        }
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
        let mut chosen = crate::SandboxConfigPatch::new();
        chosen.spec.replace_env_mut(current.spec.env.clone());
        chosen.spec.runtime.workdir = Some(Some("/app".into()));
        current.caller_config_overrides = Some(Box::new(chosen));
        let sandbox_id = seed_running_labeled(&local, &current, &current).await;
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
        let rebuilt = crate::sandbox::SandboxBuilder::from(saved)
            .finish(Some(&defaults), None)
            .unwrap();
        assert_eq!(rebuilt.spec.env, expected_env);
        assert_eq!(rebuilt.spec.runtime.workdir.as_deref(), Some("/srv"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn env_removal_asks_the_running_guest_agent_at_plan_time() {
        for supported in [true, false] {
            let temp = tempfile::tempdir_in("/tmp").unwrap();
            let (local, backend) = label_backend(temp.path()).await;
            let current = exec_default_config();
            let sandbox_id = seed_running_labeled(&local, &current, &current).await;
            let updates = Arc::new(std::sync::Mutex::new(Vec::new()));
            let protocol_version = if supported {
                microsandbox_protocol::message::PROTOCOL_VERSION
            } else {
                12
            };
            let agent = serve_fake_agent_with_version(
                &local,
                &current.spec.name,
                protocol_version,
                Default::default(),
                FakeStat::Directory,
                Some(updates.clone()),
                None,
            );
            let before = row_configs(&local, sandbox_id).await;

            let result = SandboxModificationBuilder::new(backend, &current.spec.name)
                .env("MODE", "prod")
                .remove_env("KEEP")
                .apply()
                .await;
            agent.abort();

            if supported {
                let plan = result.unwrap();
                assert!(plan.changes.iter().all(|change| matches!(
                    change,
                    PlannedChange::Config(change)
                        if change.disposition == ModificationDisposition::Live
                )));
                assert_eq!(
                    updates.lock().unwrap().as_slice(),
                    &[ExecDefaultsUpdateRequest {
                        env_set: vec!["MODE=prod".into()],
                        env_remove: vec!["KEEP".into()],
                        cwd: None,
                    }]
                );
                let expected = vec![EnvVar::new("MODE", "prod")];
                let (saved, active) = saved_and_active(&local, sandbox_id).await;
                assert_eq!(saved.spec.env, expected);
                assert_eq!(active.unwrap().spec.env, expected);
            } else {
                // An older agent would keep the removed key, so nothing is saved.
                let error = result.unwrap_err();
                assert!(
                    error.to_string().contains("env requires restart"),
                    "{error}"
                );
                assert!(updates.lock().unwrap().is_empty());
                assert_eq!(row_configs(&local, sandbox_id).await, before);
            }
        }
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
        let mut chosen = crate::SandboxConfigPatch::new();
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
        crate::sandbox::SandboxBuilder::from(config.clone())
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
            None,
            None,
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

    #[cfg(unix)]
    #[tokio::test]
    async fn live_exec_defaults_update_surfaces_guest_rejection_and_saves_nothing() {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        let (local, backend) = label_backend(temp.path()).await;
        let current = exec_default_config();
        let sandbox_id = seed_running_labeled(&local, &current, &current).await;
        seed_running_run(&local, sandbox_id).await;
        let updates = Arc::new(std::sync::Mutex::new(Vec::new()));
        let agent = serve_fake_agent_with_version(
            &local,
            &current.spec.name,
            microsandbox_protocol::message::PROTOCOL_VERSION,
            Default::default(),
            FakeStat::Directory,
            Some(updates.clone()),
            Some("workload is paused".into()),
        );
        let before = row_configs(&local, sandbox_id).await;

        let error = SandboxModificationBuilder::new(backend, &current.spec.name)
            .env("MODE", "prod")
            .remove_env("KEEP")
            .workdir("/srv")
            .apply()
            .await
            .unwrap_err();
        agent.abort();

        assert!(
            error.to_string().contains("workload is paused"),
            "unexpected error: {error}"
        );
        assert_eq!(
            updates.lock().unwrap().as_slice(),
            &[ExecDefaultsUpdateRequest {
                env_set: vec!["MODE=prod".into()],
                env_remove: vec!["KEEP".into()],
                cwd: Some("/srv".into()),
            }]
        );
        assert_eq!(row_configs(&local, sandbox_id).await, before);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn removing_plain_env_override_for_secret_key_restores_placeholder_in_guest() {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        let (local, backend) = label_backend(temp.path()).await;
        let mut current = exec_default_config();
        current.spec.network.enabled = true;
        current.spec.env.push(EnvVar::new("API_KEY", "temporary"));
        current.spec.network.secrets = Some(microsandbox_types::SecretsConfig {
            secrets: vec![microsandbox_types::SecretEntry {
                env_var: "API_KEY".into(),
                value: "real-secret-value".to_string().into(),
                source: None,
                placeholder: "$MSB_API_KEY".into(),
                allowed_hosts: vec![microsandbox_types::HostPattern::Exact(
                    "api.example.com".into(),
                )],
                substitution: Default::default(),
                passthrough_hosts: Vec::new(),
                violation_action: None,
                require_tls_identity: false,
            }],
            ..Default::default()
        });
        let sandbox_id = seed_running_labeled(&local, &current, &current).await;
        seed_running_run(&local, sandbox_id).await;
        let updates = Arc::new(std::sync::Mutex::new(Vec::new()));
        let agent = serve_fake_agent_with_version(
            &local,
            &current.spec.name,
            microsandbox_protocol::message::PROTOCOL_VERSION,
            Default::default(),
            FakeStat::Directory,
            Some(updates.clone()),
            None,
        );

        let plan = SandboxModificationBuilder::new(backend, &current.spec.name)
            .remove_env("API_KEY")
            .apply()
            .await
            .unwrap();
        agent.abort();

        assert!(plan.changes.iter().all(|change| matches!(
            change,
            PlannedChange::Config(change)
                if change.disposition == ModificationDisposition::Live
        )));
        assert_eq!(
            updates.lock().unwrap().as_slice(),
            &[ExecDefaultsUpdateRequest {
                env_set: vec!["API_KEY=$MSB_API_KEY".into()],
                env_remove: vec![],
                cwd: None,
            }]
        );
        let (saved, active) = saved_and_active(&local, sandbox_id).await;
        assert!(saved.spec.env.iter().all(|var| var.key != "API_KEY"));
        assert!(
            active
                .unwrap()
                .spec
                .env
                .iter()
                .all(|var| var.key != "API_KEY")
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn removing_plain_env_for_secret_key_with_network_disabled_removes_var_without_placeholder()
     {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        let (local, backend) = label_backend(temp.path()).await;
        let mut current = exec_default_config();
        current.spec.network.enabled = false;
        current.spec.env.push(EnvVar::new("API_KEY", "temporary"));
        current.spec.network.secrets = Some(microsandbox_types::SecretsConfig {
            secrets: vec![microsandbox_types::SecretEntry {
                env_var: "API_KEY".into(),
                value: "real-secret-value".to_string().into(),
                source: None,
                placeholder: "$MSB_API_KEY".into(),
                allowed_hosts: vec![microsandbox_types::HostPattern::Exact(
                    "api.example.com".into(),
                )],
                substitution: Default::default(),
                passthrough_hosts: Vec::new(),
                violation_action: None,
                require_tls_identity: false,
            }],
            ..Default::default()
        });
        let sandbox_id = seed_running_labeled(&local, &current, &current).await;
        seed_running_run(&local, sandbox_id).await;
        let updates = Arc::new(std::sync::Mutex::new(Vec::new()));
        let agent = serve_fake_agent_with_version(
            &local,
            &current.spec.name,
            microsandbox_protocol::message::PROTOCOL_VERSION,
            Default::default(),
            FakeStat::Directory,
            Some(updates.clone()),
            None,
        );

        SandboxModificationBuilder::new(backend, &current.spec.name)
            .remove_env("API_KEY")
            .apply()
            .await
            .unwrap();
        agent.abort();

        assert_eq!(
            updates.lock().unwrap().as_slice(),
            &[ExecDefaultsUpdateRequest {
                env_set: vec![],
                env_remove: vec!["API_KEY".into()],
                cwd: None,
            }]
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn concurrent_independent_live_exec_defaults_modify_does_not_leave_failed_change_live_in_guest()
     {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use microsandbox_protocol::{
            codec,
            exec::ExecDefaultsUpdated,
            message::{Message, MessageType},
        };

        let temp = tempfile::tempdir_in("/tmp").unwrap();
        let (local, backend) = label_backend(temp.path()).await;
        let current = exec_default_config();
        let sandbox_id = seed_running_labeled(&local, &current, &current).await;
        seed_running_run(&local, sandbox_id).await;

        let updates = Arc::new(std::sync::Mutex::new(Vec::new()));
        let first_arrived = Arc::new(tokio::sync::Notify::new());
        let second_checked_in = Arc::new(tokio::sync::Notify::new());
        let release_first = Arc::new(tokio::sync::Notify::new());
        let accepted_connections = Arc::new(AtomicUsize::new(0));

        let path = local.agent_socket_paths(&current.spec.name).remove(0);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let listener = tokio::net::UnixListener::bind(path).unwrap();
        let updates_srv = updates.clone();
        let arrived_srv = first_arrived.clone();
        let second_srv = second_checked_in.clone();
        let release_srv = release_first.clone();
        let conns_srv = accepted_connections.clone();
        let agent = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let conn_index = conns_srv.fetch_add(1, Ordering::SeqCst);
                let updates = updates_srv.clone();
                let arrived = arrived_srv.clone();
                let second = second_srv.clone();
                let release = release_srv.clone();
                tokio::spawn(async move {
                    stream.write_all(&1u32.to_be_bytes()).await.unwrap();
                    stream.write_all(&1024u32.to_be_bytes()).await.unwrap();
                    let ready = microsandbox_protocol::core::Ready::default();
                    let mut frame = Message::with_payload(MessageType::Ready, 0, &ready).unwrap();
                    frame.v = microsandbox_protocol::message::PROTOCOL_VERSION;
                    codec::write_message(&mut stream, &frame).await.unwrap();
                    if conn_index == 1 {
                        // Connection #2 comes from Caller B's `live_env_removal` probe,
                        // which runs strictly after Caller B reads the pre-commit DB row
                        // and before Caller B acquires `LiveModifyLock`.
                        second.notify_one();
                    }
                    while let Ok(request) = codec::read_message(&mut stream).await {
                        if request.t != MessageType::ExecDefaultsUpdate {
                            continue;
                        }
                        let payload: ExecDefaultsUpdateRequest = request.payload().unwrap();
                        let is_first = {
                            let mut log = updates.lock().unwrap();
                            log.push(payload);
                            log.len() == 1
                        };
                        if is_first {
                            arrived.notify_one();
                            release.notified().await;
                        }
                        let mut reply = Message::with_payload(
                            MessageType::ExecDefaultsUpdated,
                            request.id,
                            &ExecDefaultsUpdated {},
                        )
                        .unwrap();
                        reply.v = request.v;
                        codec::write_message(&mut stream, &reply).await.unwrap();
                    }
                });
            }
        });

        let name_a = current.spec.name.clone();
        let backend_a = backend.clone();
        let caller_a = tokio::spawn(async move {
            SandboxModificationBuilder::new(backend_a, &name_a)
                .env("MODE", "caller-a")
                .apply()
                .await
        });

        // Wait until Caller A holds the live modify lock and is in flight to `agentd`.
        first_arrived.notified().await;

        // Caller B independently reads the same pre-commit `active_config`, probes the
        // fake agent for `remove_env("KEEP")`, and then contends for `LiveModifyLock`.
        let name_b = current.spec.name.clone();
        let backend_b = backend.clone();
        let caller_b = tokio::spawn(async move {
            SandboxModificationBuilder::new(backend_b, &name_b)
                .env("MODE", "caller-b")
                .remove_env("KEEP")
                .apply()
                .await
        });

        second_checked_in.notified().await;
        release_first.notify_one();

        let result_a = caller_a.await.unwrap();
        let result_b = caller_b.await.unwrap();
        agent.abort();

        assert!(result_a.is_ok(), "caller A should succeed: {result_a:?}");
        assert!(
            matches!(result_b, Err(MicrosandboxError::ControlStateChanged)),
            "caller B should fail with ControlStateChanged, got: {result_b:?}"
        );
        assert_eq!(
            updates.lock().unwrap().as_slice(),
            &[ExecDefaultsUpdateRequest {
                env_set: vec!["MODE=caller-a".into()],
                env_remove: vec![],
                cwd: None,
            }],
            "failed caller B must not mutate the live guest agent"
        );
        let (saved, active) = saved_and_active(&local, sandbox_id).await;
        assert_eq!(env_entry(&saved, "MODE").unwrap().value, "caller-a");
        assert_eq!(
            env_entry(active.as_ref().unwrap(), "MODE").unwrap().value,
            "caller-a"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn empty_env_remove_key_is_rejected_before_mutating_guest() {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        let (local, backend) = label_backend(temp.path()).await;
        let current = exec_default_config();
        let sandbox_id = seed_running_labeled(&local, &current, &current).await;
        seed_running_run(&local, sandbox_id).await;
        let updates = Arc::new(std::sync::Mutex::new(Vec::new()));
        let agent = serve_fake_agent_with_version(
            &local,
            &current.spec.name,
            microsandbox_protocol::message::PROTOCOL_VERSION,
            Default::default(),
            FakeStat::Directory,
            Some(updates.clone()),
            None,
        );

        let err = SandboxModificationBuilder::new(backend, &current.spec.name)
            .env("MODE", "prod")
            .remove_env("")
            .apply()
            .await
            .expect_err("empty remove_env key must be rejected");
        agent.abort();

        assert!(
            err.to_string()
                .contains("environment variable key must not be empty"),
            "unexpected error: {err}"
        );
        assert!(
            updates.lock().unwrap().is_empty(),
            "rejected empty remove_env must not mutate guest"
        );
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
        let err = persist_config(&backend, &stale_handle, &competing, None)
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
    ) -> (crate::sandbox::Sandbox, tokio::io::DuplexStream, i32) {
        let local = backend.as_local().unwrap();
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
        (sandbox, server_io, sandbox_id)
    }

    #[tokio::test]
    async fn running_sandbox_object_follows_the_running_config_after_its_own_modify() {
        let temp = tempdir().unwrap();
        let (_, backend) = label_backend(temp.path()).await;
        let backend: Arc<dyn Context> = backend;
        let current = exec_default_config();
        let (sandbox, _relay, _) = running_sandbox_object(&backend, current.clone()).await;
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
        let (sandbox, _relay, sandbox_id) = running_sandbox_object(&backend, saved.clone()).await;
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
        let (sandbox, _relay, sandbox_id) =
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
        let (sandbox, _relay, sandbox_id) = running_sandbox_object(&backend, current).await;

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
        let mut options = crate::SandboxConfigPatch::new();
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
        let rebuilt = crate::sandbox::SandboxBuilder::from(config)
            .finish(None, None)
            .unwrap();
        assert_eq!(rebuilt.spec.resources.max_cpus, 4);
        assert_eq!(rebuilt.spec.resources.max_memory_mib, 4096);
    }

    #[test]
    fn resize_preserves_effective_capacity_when_saved_overrides_differ() {
        let mut config = config(2, 1024);
        config.spec.resources.max_cpus = 8;
        config.spec.resources.max_memory_mib = 8192;
        let mut saved = crate::SandboxConfigPatch::new();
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
    #[test]
    fn secret_policy_edits_are_planned_and_never_sent_live() {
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
                        assert!(live_secret_updates(&plan, &patch).unwrap().is_empty());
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
    #[test]
    fn secret_policy_comparison_preserves_noops_and_checks_active_rules() {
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
            assert!(live_secret_updates(&pending, &patch).unwrap().is_empty());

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

        // Store-backed sources are not implemented yet.
        let mut spec = source_spec("API_KEY", &[]);
        spec.source = Some(SecretSource::Store {
            reference: "vault://team/api-key".to_string(),
        });
        let patch = patch_with_specs(vec![spec]);
        let conflicts = planned_conflicts(&config, &patch);
        assert!(conflicts[0].message.contains("store-backed"));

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

    /// Interception is restart-backed, so the first secret must show up in the
    /// plan and drive the restart rather than flip silently under a running VM.
    #[cfg(feature = "net")]
    #[test]
    fn first_secret_plans_tls_change_and_forces_restart() {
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
        let updates = live_secret_updates(&plan, &live_patch).unwrap();
        assert!(!updates.is_empty());
        let request =
            microsandbox_runtime::control::ControlRequest::SecretsUpdate { changes: updates };
        assert!(!format!("{request:?}").contains(SECRET_SENTINEL));
        unsafe { std::env::remove_var("API_KEY_MODIFY_LEAK_TEST") };

        // Resolution failures name the variable, never a value.
        let error = resolve_secret_source_value(
            "API_KEY",
            Some(&SecretSource::Env {
                var: "API_KEY_MODIFY_LEAK_TEST_MISSING".to_string(),
            }),
        )
        .unwrap_err();
        let message = error.to_string();
        assert!(message.contains("API_KEY_MODIFY_LEAK_TEST_MISSING"));
        assert!(!message.contains(SECRET_SENTINEL));
    }

    #[cfg(feature = "net")]
    #[test]
    fn value_bearing_patch_never_leaks_into_plans_debug_or_live_request_debug() {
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
        let updates = live_secret_updates(&plan, &patch).unwrap();
        assert_eq!(updates.len(), 1);
        let request =
            microsandbox_runtime::control::ControlRequest::SecretsUpdate { changes: updates };
        assert!(!format!("{request:?}").contains(VALUE_SENTINEL));

        // Material-free rotate errors name the secret only.
        let error = resolve_secret_value(&bare_spec("API_KEY", &[])).unwrap_err();
        let message = error.to_string();
        assert!(message.contains("API_KEY"));
        assert!(!message.contains(VALUE_SENTINEL));
    }

    #[cfg(feature = "net")]
    #[test]
    fn live_secret_updates_cover_only_live_dispositions() {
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
            },
            false,
            patch.clone(),
            ModificationPolicy::NoRestart,
        );
        let updates = live_secret_updates(&live_plan, &patch).unwrap();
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
            },
            false,
            removal_patch.clone(),
            ModificationPolicy::NoRestart,
        );
        let updates = live_secret_updates(&removal_plan, &removal_patch).unwrap();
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
    #[test]
    fn next_start_hosts_then_same_change_no_restart_is_live() {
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
        let updates = live_secret_updates(&plan, &patch).unwrap();
        assert!(matches!(
            updates.as_slice(),
            [SecretLiveChange::SetAllowedHosts { name, hosts }]
                if name == "API_KEY" && hosts == &["*.example.org"]
        ));
    }

    #[cfg(feature = "net")]
    #[test]
    fn next_start_placeholder_then_same_change_no_restart_requires_restart() {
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
        let updates = live_secret_updates(&plan, &patch).unwrap();
        assert!(updates.is_empty());
        let mut active = config_with_secret("API_KEY", SECRET_SENTINEL);
        if !updates.is_empty() {
            active.update_secrets(&patch).unwrap();
        }
        let network = active.local_network_config().unwrap();
        assert_eq!(network.secrets.secrets[0].placeholder, "$MSB_API_KEY");
    }

    #[cfg(feature = "net")]
    #[test]
    fn next_start_removal_then_same_change_no_restart_is_live() {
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
        let updates = live_secret_updates(&plan, &patch).unwrap();
        assert!(matches!(
            updates.as_slice(),
            [SecretLiveChange::Remove { name }] if name == "API_KEY"
        ));
    }

    #[cfg(feature = "net")]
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
}
