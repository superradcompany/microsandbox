//! `msb inspect` command — show detailed sandbox information.

use clap::Args;
use console::style;
use microsandbox::logs::EventRecordingSelector;
use microsandbox::sandbox::{
    DeploymentProfile, HostPermissions, MountOptions, SandboxConfig, SandboxStatus,
    SecurityProfile, StatVirtualization, VolumeMount,
};
use serde::Serialize;

use crate::ui::{self, OutputFormat};

/// Render a non-default mount policy suffix for `msb inspect` output.
///
/// Returns an empty string when every policy is at its conservative default
/// (`Strict` + `Private` + no-follow root), so common mounts stay terse.
fn mount_policy_suffix(
    sv: StatVirtualization,
    hp: HostPermissions,
    follow_root_symlinks: bool,
) -> String {
    let mut tokens = Vec::new();
    match sv {
        StatVirtualization::Strict => {}
        StatVirtualization::Relaxed => tokens.push("stat-virt=relaxed"),
        StatVirtualization::Off => tokens.push("stat-virt=off"),
    }
    match hp {
        HostPermissions::Private => {}
        HostPermissions::Mirror => tokens.push("host-perms=mirror"),
    }
    if follow_root_symlinks {
        tokens.push("follow-root-symlinks");
    }
    if tokens.is_empty() {
        String::new()
    } else {
        format!(" [{}]", tokens.join(","))
    }
}

/// Render mount access and execution flags for `msb inspect` output.
fn mount_flags_suffix(options: MountOptions) -> String {
    let mut flags = vec![if options.readonly { "ro" } else { "rw" }];
    if options.noexec {
        flags.push("noexec");
    }
    if options.nosuid {
        flags.push("nosuid");
    }
    if options.nodev {
        flags.push("nodev");
    }
    format!(" ({})", flags.join(","))
}

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Show detailed sandbox configuration and status.
#[derive(Debug, Args)]
pub struct InspectArgs {
    /// Sandbox to inspect.
    pub name: String,

    /// Inspect a managed job instead of the sandbox.
    #[arg(long)]
    pub job: Option<String>,

    /// Output format (json).
    #[arg(long, value_name = "FORMAT", value_enum)]
    pub format: Option<OutputFormat>,
}

#[derive(Debug, Serialize)]
struct PendingConfigChange {
    field: &'static str,
    /// The environment variable an `env` change is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    key: Option<String>,
    active: String,
    desired: String,
    effect: &'static str,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Execute the `msb inspect` command.
pub async fn run(args: InspectArgs) -> anyhow::Result<()> {
    if let Some(job) = &args.job {
        return super::jobs::inspect(&args.name, job, args.format == Some(OutputFormat::Json))
            .await;
    }
    let context = crate::commands::common::selected_context()?;
    let handle = context
        .sandbox_ops()
        .get(context.clone(), &args.name)
        .await?;
    let desired_config = handle.config().ok();
    let active_config = handle.active_config().ok().flatten();
    let managed_selectors = context
        .as_local()
        .and_then(|local| local.managed_event_selectors());
    let pause_state = if matches!(
        handle.status_snapshot(),
        SandboxStatus::Running | SandboxStatus::Paused
    ) {
        tokio::time::timeout(std::time::Duration::from_millis(250), handle.pause_state())
            .await
            .ok()
            .and_then(Result::ok)
    } else {
        None
    };
    let pending_changes = pending_config_changes(
        handle.status_snapshot(),
        desired_config.as_ref(),
        active_config.as_ref(),
        managed_selectors,
    );
    let storage = handle.storage_usage().await;

    if args.format == Some(OutputFormat::Json) {
        let config: serde_json::Value =
            serde_json::from_str(handle.config_json()).unwrap_or(serde_json::Value::Null);
        let mut json = serde_json::json!({
            "name": handle.name(),
            "status": format!("{:?}", handle.status_snapshot()),
            "pause": pause_state,
            "config": config,
            "created_at": handle.created_at().map(|dt| ui::format_json_datetime(&dt)),
            "updated_at": handle.updated_at().map(|dt| ui::format_json_datetime(&dt)),
        });
        let active_config_json = handle
            .active_config_json()
            .map(|json| serde_json::from_str(json).unwrap_or(serde_json::Value::Null))
            .unwrap_or(serde_json::Value::Null);
        json["active_config"] = active_config_json;
        json["pending_changes"] = serde_json::to_value(&pending_changes)?;
        json["storage"] = match &storage {
            Ok(usage) => serde_json::to_value(usage)?,
            Err(error) => serde_json::json!({ "unavailable_reason": error.to_string() }),
        };
        println!("{}", serde_json::to_string_pretty(&json)?);
        return Ok(());
    }

    let status = format!("{:?}", handle.status_snapshot());

    ui::detail_kv("Name", handle.name());
    ui::detail_kv("Status", &ui::format_status(&status));
    if let Some(state) = &pause_state {
        if state.recovery_required {
            ui::detail_kv("Recovery", "Required; ordinary resume is fenced");
        }
        if let Some(reason) = &state.capture_unavailable {
            ui::detail_kv("Full snapshot", reason);
        }
    }

    if let Some(dt) = handle.created_at() {
        ui::detail_kv("Created", &ui::format_datetime(&dt));
    }
    if let Some(dt) = handle.updated_at() {
        ui::detail_kv("Updated", &ui::format_datetime(&dt));
    }

    // Parse and display config details.
    if let Some(config) = desired_config {
        let image = match &config.spec.image {
            microsandbox::sandbox::RootfsSource::Oci(oci) => oci.reference.clone(),
            microsandbox::sandbox::RootfsSource::Bind { path, .. } => path.display().to_string(),
            microsandbox::sandbox::RootfsSource::DiskImage { path, .. } => {
                path.display().to_string()
            }
        };
        ui::detail_kv("Image", &image);
        match config.spec.image.oci_root_disk() {
            Some(microsandbox::sandbox::RootDisk::Managed { size_mib }) => {
                let size = size_mib.map_or("default".to_string(), |mib| format!("{mib} MiB"));
                ui::detail_kv("Root Disk", &format!("{size} (managed, ext4)"));
            }
            Some(microsandbox::sandbox::RootDisk::Tmpfs { size_mib }) => {
                let size = size_mib.map_or("default".to_string(), |mib| format!("{mib} MiB"));
                ui::detail_kv("Root Disk", &format!("{size} (tmpfs)"));
            }
            Some(microsandbox::sandbox::RootDisk::DiskImage {
                path,
                format,
                fstype,
            }) => {
                ui::detail_kv(
                    "Root Disk",
                    &format!(
                        "{} (disk-image, {}, {})",
                        path.display(),
                        format.as_str(),
                        fstype.as_deref().unwrap_or("ext4")
                    ),
                );
            }
            Some(microsandbox::sandbox::RootDisk::Flat {
                size_mib,
                fstype,
                clone,
            }) => {
                let size = size_mib.map_or("default".to_string(), |mib| format!("{mib} MiB"));
                ui::detail_kv(
                    "Root Disk",
                    &format!(
                        "{size} (flat, {}, clone={})",
                        fstype.as_deref().unwrap_or("ext4"),
                        clone.as_str()
                    ),
                );
            }
            None => {}
        }

        let change_for = |field: &str| pending_changes.iter().find(|c| c.field == field);
        ui::detail_header("Resources");
        ui::detail_kv_indent(
            "CPUs",
            &resource_value(&config.spec.resources.cpus.to_string(), change_for("cpus")),
        );
        ui::detail_kv_indent(
            "Max CPUs",
            &resource_value(
                &config.spec.resources.max_cpus.to_string(),
                change_for("max_cpus"),
            ),
        );
        ui::detail_kv_indent(
            "CPU Placement",
            &config.spec.resources.cpu_placement.to_string(),
        );
        ui::detail_kv_indent(
            "Memory",
            &resource_value(
                &format!("{} MiB", config.spec.resources.memory_mib),
                change_for("memory"),
            ),
        );
        ui::detail_kv_indent(
            "Max Memory",
            &resource_value(
                &format!("{} MiB", config.spec.resources.max_memory_mib),
                change_for("max_memory"),
            ),
        );
        ui::detail_kv_indent("THP", config.spec.resources.thp.as_str());
        ui::detail_kv(
            "Guest Clock",
            config.spec.runtime.guest_clock.unwrap_or_default().as_str(),
        );

        let security = match config.spec.security_profile {
            SecurityProfile::Default => "default",
            SecurityProfile::Restricted => "restricted",
        };
        ui::detail_kv("Security", security);

        let deployment_profile = match config.spec.deployment_profile {
            DeploymentProfile::SingleTenant => "single-tenant",
            DeploymentProfile::MultiTenant => "multi-tenant",
        };
        ui::detail_kv("Deployment Profile", deployment_profile);
        let event_change = change_for("events.record");
        let selectors = managed_selectors.or(config.spec.events.record.as_deref());
        if selectors.is_some() || event_change.is_some() {
            ui::detail_kv(
                "Event Recording",
                &resource_value(&event_recording_value(selectors), event_change),
            );
        }

        let workdir_change = change_for("workdir");
        if config.spec.runtime.workdir.is_some() || workdir_change.is_some() {
            ui::detail_kv(
                "Workdir",
                &resource_value(&workdir_value(&config), workdir_change),
            );
        }
        if let Some(ref shell) = config.spec.runtime.shell {
            ui::detail_kv("Shell", shell);
        }

        let env_change = |key: &str| {
            pending_changes
                .iter()
                .find(|change| change.field == "env" && change.key.as_deref() == Some(key))
        };
        let removed_env: Vec<_> = pending_changes
            .iter()
            .filter(|change| {
                change.field == "env"
                    && !config
                        .spec
                        .env
                        .iter()
                        .any(|var| change.key.as_deref() == Some(var.key.as_str()))
            })
            .collect();
        if !config.spec.env.is_empty() || !removed_env.is_empty() {
            ui::detail_header("Environment");
            for var in &config.spec.env {
                let line = format!("{}={}", var.key, var.value);
                println!("  {}", resource_value(&line, env_change(&var.key)));
            }
            for change in removed_env {
                println!("  {}", resource_value(&change.desired, Some(change)));
            }
        }

        if !config.spec.labels.is_empty() {
            ui::detail_header("Labels");
            let mut labels: Vec<_> = config.spec.labels.iter().collect();
            labels.sort_by(|a, b| a.0.cmp(b.0));
            for (k, v) in labels {
                println!("  {k}={v}");
            }
        }

        if !config.spec.mounts.is_empty() {
            ui::detail_header("Mounts");
            for mount in &config.spec.mounts {
                match mount {
                    VolumeMount::Owned {
                        guest,
                        storage,
                        options,
                        stat_virtualization,
                        host_permissions,
                    } => {
                        let flags = mount_flags_suffix(*options);
                        let detail = match storage {
                            microsandbox::sandbox::OwnedVolumeStorage::Directory { quota_mib } => {
                                let quota = quota_mib
                                    .map(|mib| format!(" [quota={mib}MiB]"))
                                    .unwrap_or_default();
                                format!(
                                    "directory{}{quota}",
                                    mount_policy_suffix(
                                        *stat_virtualization,
                                        *host_permissions,
                                        false
                                    )
                                )
                            }
                            microsandbox::sandbox::OwnedVolumeStorage::Disk { capacity_mib } => {
                                format!("ext4 disk ({capacity_mib} MiB)")
                            }
                        };
                        println!("  {guest:<16}\u{2192} owned {detail}{flags}");
                    }
                    VolumeMount::Bind {
                        host,
                        guest,
                        options,
                        stat_virtualization,
                        host_permissions,
                        follow_root_symlinks,
                        quota_mib,
                    } => {
                        let flags = mount_flags_suffix(*options);
                        let suffix = mount_policy_suffix(
                            *stat_virtualization,
                            *host_permissions,
                            *follow_root_symlinks,
                        );
                        let quota = quota_mib
                            .map(|mib| format!(" [quota={mib}MiB]"))
                            .unwrap_or_default();
                        println!(
                            "  {guest:<16}\u{2192} {}{flags}{suffix}{quota}",
                            host.display()
                        );
                    }
                    VolumeMount::Named {
                        name,
                        guest,
                        options,
                        stat_virtualization,
                        host_permissions,
                        follow_root_symlinks,
                        ..
                    } => {
                        let flags = mount_flags_suffix(*options);
                        let suffix = mount_policy_suffix(
                            *stat_virtualization,
                            *host_permissions,
                            *follow_root_symlinks,
                        );
                        println!("  {guest:<16}\u{2192} volume:{name}{flags}{suffix}");
                    }
                    VolumeMount::Tmpfs {
                        guest,
                        size_mib,
                        options,
                    } => {
                        let size = size_mib.map(|s| format!(" ({s} MiB)")).unwrap_or_default();
                        let flags = mount_flags_suffix(*options);
                        println!("  {guest:<16}\u{2192} tmpfs{size}{flags}");
                    }
                    VolumeMount::DiskImage {
                        host,
                        guest,
                        format,
                        fstype,
                        options,
                    } => {
                        let flags = mount_flags_suffix(*options);
                        let fstype = fstype.as_deref().unwrap_or("auto");
                        println!(
                            "  {guest:<16}\u{2192} disk:{} ({}) [{fstype}]{flags}",
                            host.display(),
                            format.as_str()
                        );
                    }
                }
            }
        }
    }

    match storage {
        Ok(usage) => super::storage::display_item(&usage),
        Err(error) => {
            ui::detail_header("Storage");
            ui::detail_kv_indent("Unavailable", &error.to_string());
        }
    }
    Ok(())
}

fn pending_config_changes(
    status: SandboxStatus,
    desired: Option<&SandboxConfig>,
    active: Option<&SandboxConfig>,
    managed_selectors: Option<&[EventRecordingSelector]>,
) -> Vec<PendingConfigChange> {
    if !status_has_active_config(status) {
        return Vec::new();
    }

    let (Some(desired), Some(active)) = (desired, active) else {
        return Vec::new();
    };

    let mut changes = Vec::new();
    let desired_selectors = managed_selectors.or(desired.spec.events.record.as_deref());
    let active_selectors = active.spec.events.record.as_deref();
    if desired_selectors.unwrap_or_default() != active_selectors.unwrap_or_default() {
        changes.push(PendingConfigChange {
            field: "events.record",
            key: None,
            active: event_recording_value(active_selectors),
            desired: event_recording_value(desired_selectors),
            effect: "requires restart",
        });
    }

    if desired.spec.resources.cpus != active.spec.resources.cpus {
        changes.push(PendingConfigChange {
            field: "cpus",
            key: None,
            active: active.spec.resources.cpus.to_string(),
            desired: desired.spec.resources.cpus.to_string(),
            effect: "requires restart",
        });
    }
    if desired.spec.resources.max_cpus != active.spec.resources.max_cpus {
        changes.push(PendingConfigChange {
            field: "max_cpus",
            key: None,
            active: active.spec.resources.max_cpus.to_string(),
            desired: desired.spec.resources.max_cpus.to_string(),
            effect: "requires restart",
        });
    }
    if desired.spec.resources.memory_mib != active.spec.resources.memory_mib {
        changes.push(PendingConfigChange {
            field: "memory",
            key: None,
            active: format_mib(active.spec.resources.memory_mib),
            desired: format_mib(desired.spec.resources.memory_mib),
            effect: "requires restart",
        });
    }
    if desired.spec.resources.max_memory_mib != active.spec.resources.max_memory_mib {
        changes.push(PendingConfigChange {
            field: "max_memory",
            key: None,
            active: format_mib(active.spec.resources.max_memory_mib),
            desired: format_mib(desired.spec.resources.max_memory_mib),
            effect: "requires restart",
        });
    }
    if desired.spec.runtime.workdir != active.spec.runtime.workdir {
        changes.push(PendingConfigChange {
            field: "workdir",
            key: None,
            active: workdir_value(active),
            desired: workdir_value(desired),
            effect: "next start",
        });
    }
    let mut env_keys: Vec<&str> = Vec::new();
    for var in desired.spec.env.iter().chain(&active.spec.env) {
        if !env_keys.contains(&var.key.as_str()) {
            env_keys.push(&var.key);
        }
    }
    for key in env_keys {
        let active_value = env_value(active, key);
        let desired_value = env_value(desired, key);
        if active_value != desired_value {
            changes.push(PendingConfigChange {
                field: "env",
                key: Some(key.to_string()),
                active: active_value,
                desired: desired_value,
                effect: "next start",
            });
        }
    }

    changes
}

fn workdir_value(config: &SandboxConfig) -> String {
    config
        .spec
        .runtime
        .workdir
        .clone()
        .unwrap_or_else(|| "(none)".to_string())
}

/// `KEY=VALUE` for the last entry with `key`, the one commands see, or `KEY (unset)`.
fn env_value(config: &SandboxConfig, key: &str) -> String {
    match config.spec.env.iter().rev().find(|var| var.key == key) {
        Some(var) => format!("{}={}", var.key, var.value),
        None => format!("{key} (unset)"),
    }
}

fn event_recording_value(selectors: Option<&[EventRecordingSelector]>) -> String {
    selectors
        .and_then(|selectors| serde_json::to_string(selectors).ok())
        .unwrap_or_else(|| "off".to_owned())
}

fn status_has_active_config(status: SandboxStatus) -> bool {
    matches!(
        status,
        SandboxStatus::Running | SandboxStatus::Draining | SandboxStatus::Paused
    )
}

fn format_mib(mib: u32) -> String {
    if mib >= 1024 && mib.is_multiple_of(1024) {
        format!("{} GiB", mib / 1024)
    } else {
        format!("{mib} MiB")
    }
}

/// Render a resource row value, inlining any pending next-start divergence.
///
/// With no pending change the plain (desired) value is shown as-is. With one, the ACTIVE value leads and a dim `→ <desired> next start` suffix flags the divergence.
fn resource_value(plain: &str, change: Option<&PendingConfigChange>) -> String {
    match change {
        Some(change) => format!(
            "{}{}",
            change.active,
            style(format!(" \u{2192} {} next start", change.desired)).dim()
        ),
        None => plain.to_string(),
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use microsandbox::logs::EventCategory;
    use microsandbox::sandbox::EnvVar;

    use super::*;

    fn config(cpus: u8, memory_mib: u32) -> SandboxConfig {
        let mut config = SandboxConfig::default();
        config.spec.resources.cpus = cpus;
        config.spec.resources.memory_mib = memory_mib;
        config.spec.resources.max_cpus = cpus;
        config.spec.resources.max_memory_mib = memory_mib;
        config
    }

    #[test]
    fn pending_config_changes_compare_running_active_and_desired_resources() {
        let desired = config(4, 4096);
        let active = config(2, 1024);

        let changes =
            pending_config_changes(SandboxStatus::Running, Some(&desired), Some(&active), None);

        assert_eq!(changes.len(), 4);
        assert_eq!(changes[0].field, "cpus");
        assert_eq!(changes[0].active, "2");
        assert_eq!(changes[0].desired, "4");
        assert_eq!(changes[1].field, "max_cpus");
        assert_eq!(changes[1].active, "2");
        assert_eq!(changes[1].desired, "4");
        assert_eq!(changes[2].field, "memory");
        assert_eq!(changes[2].active, "1 GiB");
        assert_eq!(changes[2].desired, "4 GiB");
        assert_eq!(changes[3].field, "max_memory");
        assert_eq!(changes[3].active, "1 GiB");
        assert_eq!(changes[3].desired, "4 GiB");
    }

    #[test]
    fn pending_event_recording_changes_compare_effective_selectors() {
        let mut active = config(2, 1024);
        let mut desired = active.clone();
        desired.spec.events.record = Some(Vec::new());

        let changes =
            pending_config_changes(SandboxStatus::Running, Some(&desired), Some(&active), None);

        assert!(changes.is_empty());

        active.spec.events.record = Some(vec![EventCategory::Network.into()]);

        let changes =
            pending_config_changes(SandboxStatus::Running, Some(&desired), Some(&active), None);

        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].field, "events.record");
        assert_eq!(changes[0].active, r#"["network"]"#);
        assert_eq!(changes[0].desired, "[]");
        assert_eq!(changes[0].effect, "requires restart");

        let managed = [EventCategory::Network.into()];
        let changes = pending_config_changes(
            SandboxStatus::Running,
            Some(&desired),
            Some(&active),
            Some(&managed),
        );
        assert!(changes.is_empty());

        active.spec.events.record = Some(Vec::new());
        let changes = pending_config_changes(
            SandboxStatus::Running,
            Some(&desired),
            Some(&active),
            Some(&managed),
        );
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].active, "[]");
        assert_eq!(changes[0].desired, r#"["network"]"#);
        assert_eq!(changes[0].effect, "requires restart");
    }

    #[test]
    fn resource_value_inlines_pending_divergence() {
        let change = PendingConfigChange {
            field: "memory",
            key: None,
            active: "1 GiB".to_string(),
            desired: "4 GiB".to_string(),
            effect: "requires restart",
        };

        assert_eq!(resource_value("4096 MiB", None), "4096 MiB");

        let rendered = resource_value("4096 MiB", Some(&change));
        let plain = console::strip_ansi_codes(&rendered).to_string();
        assert_eq!(plain, "1 GiB \u{2192} 4 GiB next start");
        assert!(rendered.starts_with("1 GiB"));
    }

    #[test]
    fn pending_config_changes_show_env_and_workdir_saved_for_the_next_start() {
        let mut active = config(2, 1024);
        active.spec.env = vec![
            EnvVar::new("MODE", "dev"),
            EnvVar::new("KEEP", "1"),
            EnvVar::new("GONE", "x"),
        ];
        active.spec.runtime.workdir = Some("/app".to_string());
        let mut desired = active.clone();
        desired.spec.env = vec![
            EnvVar::new("MODE", "prod"),
            EnvVar::new("KEEP", "1"),
            EnvVar::new("NEW", "1"),
        ];
        desired.spec.runtime.workdir = Some("/srv".to_string());

        let changes =
            pending_config_changes(SandboxStatus::Running, Some(&desired), Some(&active), None);

        let rows: Vec<_> = changes
            .iter()
            .map(|change| {
                (
                    change.field,
                    change.key.as_deref(),
                    change.active.as_str(),
                    change.desired.as_str(),
                )
            })
            .collect();
        assert_eq!(
            rows,
            vec![
                ("workdir", None, "/app", "/srv"),
                ("env", Some("MODE"), "MODE=dev", "MODE=prod"),
                ("env", Some("NEW"), "NEW (unset)", "NEW=1"),
                ("env", Some("GONE"), "GONE=x", "GONE (unset)"),
            ]
        );
    }

    #[test]
    fn pending_env_changes_compare_the_last_entry_for_a_key() {
        let mut active = config(2, 1024);
        active.spec.env = vec![EnvVar::new("KEY", "first"), EnvVar::new("KEY", "second")];
        let mut desired = active.clone();
        desired.spec.env = vec![EnvVar::new("KEY", "first"), EnvVar::new("KEY", "third")];

        let changes =
            pending_config_changes(SandboxStatus::Running, Some(&desired), Some(&active), None);

        let rows: Vec<_> = changes
            .iter()
            .map(|change| (change.active.as_str(), change.desired.as_str()))
            .collect();
        assert_eq!(rows, vec![("KEY=second", "KEY=third")]);
    }

    #[test]
    fn pending_config_changes_ignore_stopped_sandboxes() {
        let desired = config(4, 4096);
        let active = config(2, 1024);

        let changes =
            pending_config_changes(SandboxStatus::Stopped, Some(&desired), Some(&active), None);

        assert!(changes.is_empty());
    }
}
