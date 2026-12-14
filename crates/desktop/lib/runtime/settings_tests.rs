//! Persistence contracts for global desktop defaults; no VMs are started.

use super::*;
use crate::app::{App, Dialog, Message};
use crate::runtime::Logging;
use microsandbox::sandbox::{CpuPlacement, FlatClone, RootDisk, TransparentHugePagePolicy};

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[test]
fn settings_save_preserves_other_keys_and_prefills_creation_from_reloaded_defaults() -> Result<()> {
    let home = tempfile::tempdir()?;
    let path = home.path().join("config.json");
    let original = json!({
        "version": 1,
        "future_setting": {"keep": true},
        "sandbox_defaults": {"cpus": 2, "memory_mib": 1024, "shell": "/bin/bash"},
        "paths": {"logs": "./custom-logs"},
        "registries": {"hosts": {"example.com": {"auth": {"username": "fixture", "password": "not-a-real-secret"}}}}
    });
    fs::write(&path, serde_json::to_vec(&original)?)?;
    let (local, settings) = load_settings(home.path())?;
    let runtime = Runtime {
        backend: Arc::new(local),
        home: home.path().to_path_buf(),
        settings,
    };
    let values = SettingsValues {
        cpus: 3,
        memory: 1536,
        metrics_ms: 2500,
        logging: Logging::Warn,
        cpu_placement: CpuPlacement::Spread,
        huge_pages: TransparentHugePagePolicy::Never,
        root_disk: Some(RootDisk::Flat {
            size_mib: Some(8192),
            fstype: Some("ext4".into()),
            clone: FlatClone::Copy,
        }),
        ssh_timeout: 60,
        connections: 3,
        acquire_timeout: 12,
        busy_timeout: 8,
        ..runtime.settings.values.clone()
    };
    let saved = runtime.save_settings(values.clone())?;
    let reopened = saved.reload_settings()?;
    assert_eq!(reopened.settings.values, values);
    assert_eq!(runtime.settings.values.cpus, 2);
    assert_eq!(
        reopened.backend.as_local().unwrap().config().logs_dir(),
        home.path().join("custom-logs")
    );

    let persisted: Value = serde_json::from_slice(&fs::read(&path)?)?;
    for key in ["future_setting", "registries", "paths"] {
        assert_eq!(persisted[key], original[key]);
    }
    assert_eq!(persisted["sandbox_defaults"]["shell"], "/bin/bash");
    assert!(persisted["sandbox_defaults"].get("workdir").is_none());

    let (mut app, _) = App::session(false);
    let _ = app.update(Message::Connected(Ok(reopened)));
    app.busy = false;
    let _ = app.update(Message::Setting(Setting::Cpus, "7".into()));
    let _ = app.update(Message::Show(Dialog::Recipe));
    // Unsubmitted settings must never leak into a sandbox's creation defaults.
    assert_eq!((app.cpus, app.memory), (3, 1536));
    assert_eq!(app.settings.cpus, "7");
    Ok(())
}

#[test]
fn settings_reject_invalid_values_and_external_edits_without_overwriting_config() -> Result<()> {
    let home = tempfile::tempdir()?;
    let path = home.path().join("config.json");
    let (local, settings) = load_settings(home.path())?;
    let runtime = Runtime {
        backend: Arc::new(local),
        home: home.path().to_path_buf(),
        settings,
    };
    let mut values = runtime.settings.values.clone();
    values.cpus = 0;
    assert!(
        runtime
            .save_settings(values.clone())
            .unwrap_err()
            .to_string()
            .contains("CPU")
    );
    assert!(!path.exists());

    values.cpus = 4;
    values.metrics_ms = 0;
    let saved = runtime.save_settings(values.clone())?;
    assert_eq!(saved.reload_settings()?.settings.values.metrics_ms, 0);
    let persisted: Value = serde_json::from_slice(&fs::read(&path)?)?;
    assert!(persisted.get("log_level").is_none());
    assert!(persisted["sandbox_defaults"].get("memory_mib").is_none());

    let external = b"{\"version\":1,\"sandbox_defaults\":{\"cpus\":6}}";
    fs::write(&path, external)?;
    assert!(
        saved
            .save_settings(values)
            .unwrap_err()
            .to_string()
            .contains("outside")
    );
    assert_eq!(fs::read(&path)?, external);
    assert_eq!(saved.reload_settings()?.settings.values.cpus, 6);

    fs::write(&path, b"{\"version\":99}")?;
    assert!(saved.reload_settings().is_err());
    assert_eq!(fs::read(&path)?, b"{\"version\":99}");
    Ok(())
}

#[test]
fn managed_ownership_blocks_ui_edits_even_for_equal_values_and_nulls() -> Result<()> {
    let home = tempfile::tempdir()?;
    let (local, mut settings) = load_settings(home.path())?;
    let policy: GlobalConfigPatch = serde_json::from_value(json!({
        "sandbox_defaults": {"cpus": 1, "disable_metrics_sample": true, "oci": {"root_disk": null}},
        "log_level": null
    }))?;
    settings.origins = crate::runtime::settings_fields::origins(
        &json!({"sandbox_defaults":{"cpus":1}}),
        &serde_json::to_value(policy)?,
    );
    assert_eq!(settings.origins[&Setting::Cpus], SettingOrigin::Managed);
    assert_eq!(settings.origins[&Setting::Logging], SettingOrigin::Managed);
    assert_eq!(settings.origins[&Setting::DiskSize], SettingOrigin::Managed);
    assert_eq!(settings.origins[&Setting::Metrics], SettingOrigin::Managed);
    assert_eq!(settings.origins[&Setting::Memory], SettingOrigin::Default);
    let cleared_dependencies = crate::runtime::settings_fields::origins(
        &json!({"sandbox_defaults":{"disable_metrics_sample":true,"oci":{"upper_size_mib":2048}}}),
        &json!({"sandbox_defaults":{"disable_metrics_sample":false,"oci":{"upper_size_mib":null}}}),
    );
    assert_eq!(
        cleared_dependencies[&Setting::Metrics],
        SettingOrigin::Default
    );
    assert_eq!(
        cleared_dependencies[&Setting::DiskMode],
        SettingOrigin::Default
    );
    let runtime = Runtime {
        backend: Arc::new(local),
        home: home.path().into(),
        settings,
    };
    let (mut app, _) = App::session(false);
    let _ = app.update(Message::Connected(Ok(runtime.clone())));
    app.busy = false;
    let _ = app.update(Message::Setting(Setting::Cpus, "8".into()));
    let _ = app.update(Message::SettingsLogging(Logging::Trace));
    let _ = app.update(Message::Setting(Setting::DiskMode, "Flat".into()));
    let _ = app.update(Message::Setting(Setting::Metrics, "2000".into()));
    assert!(!app.settings.dirty());
    let _ = app.update(Message::Show(Dialog::Recipe));
    let _ = app.update(Message::Cpus(8));
    assert_eq!(app.cpus, 1);
    let _ = app.update(Message::Setting(Setting::Memory, "1024".into()));

    // A newly locked value supersedes its draft; unrelated edits remain intact.
    let mut updated = runtime;
    updated.settings.values.cpus = 2;
    let generation = app.catalog_generation;
    let _ = app.update(Message::SettingsObserved(generation, Ok(Some(updated))));
    assert_eq!(app.cpus, 2);
    assert_eq!(app.settings.cpus, "2");
    assert_eq!(app.settings.memory, "1024");
    let _ = app.update(Message::SettingsObserved(0, Err("stale read".into())));
    assert!(app.settings_policy_error.is_none());
    let generation = app.catalog_generation;
    let _ = app.update(Message::SettingsObserved(
        generation,
        Err("invalid policy".into()),
    ));
    let _ = app.update(Message::Setting(Setting::Memory, "2048".into()));
    assert_eq!(app.settings.memory, "1024");
    assert!(app.setting_locked(Setting::Memory));
    Ok(())
}

#[test]
fn changing_disk_capacity_preserves_unexposed_flat_disk_options() {
    let (mut app, _) = App::session(true);
    app.settings = crate::app::SettingsDraft::new(SettingsValues {
        root_disk: Some(RootDisk::Flat {
            size_mib: Some(4096),
            fstype: Some("ext4".into()),
            clone: FlatClone::Copy,
        }),
        ..Default::default()
    });
    let _ = app.update(Message::Setting(Setting::DiskSize, "8192".into()));
    let _ = app.update(Message::SaveSettings);
    assert_eq!(
        app.settings.saved_values().root_disk,
        Some(RootDisk::Flat {
            size_mib: Some(8192),
            fstype: Some("ext4".into()),
            clone: FlatClone::Copy
        })
    );
}
