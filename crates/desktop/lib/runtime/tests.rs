//! Persistence and opt-in VM tests through the desktop service.

use std::path::PathBuf;

use super::*;
use crate::domain::{Status, VolumeContents, VolumeEntryKind, VolumeTarget};

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

/// Creating a volume persists in the selected catalog; failed retries preserve its contents.
#[tokio::test]
async fn volumes_persist_and_rejected_creations_preserve_existing_storage() -> Result<()> {
    let home = tempfile::tempdir()?;
    let (local, settings) = crate::runtime::settings::load_settings(home.path())?;
    let volume_path = local.volume_path("package-cache");
    let runtime = Runtime {
        backend: Arc::new(local),
        home: home.path().to_path_buf(),
        settings,
    };

    let created = runtime
        .execute(Command::CreateVolume("package-cache".into()))
        .await?;
    assert_eq!(created.volumes.len(), 1);
    assert_eq!(created.volumes[0].name, "package-cache");
    assert_eq!(created.volumes[0].storage, VolumeStorage::Directory);
    assert_eq!(created.volumes[0].capacity_bytes, None);
    assert!(volume_path.is_dir());
    std::fs::write(volume_path.join("keep.txt"), "saved data")?;

    std::fs::create_dir(volume_path.join("nested"))?;
    std::fs::write(volume_path.join("nested/notes.txt"), "nested contents")?;
    let root = runtime
        .browse_volume("package-cache".into(), VolumeTarget::Folder("/".into()))
        .await?;
    let VolumeContents::Folder(entries) = root else {
        panic!("expected folder listing")
    };
    assert_eq!(entries[0].path, "/nested");
    assert_eq!(entries[0].kind, VolumeEntryKind::Folder);
    assert!(entries.iter().any(|entry| entry.path == "/keep.txt"));
    let nested = runtime
        .browse_volume(
            "package-cache".into(),
            VolumeTarget::Folder("/nested".into()),
        )
        .await?;
    let VolumeContents::Folder(entries) = nested else {
        panic!("expected nested listing")
    };
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].path, "/nested/notes.txt");
    let text = runtime
        .browse_volume(
            "package-cache".into(),
            VolumeTarget::File(entries[0].path.clone()),
        )
        .await?;
    let VolumeContents::Text(text) = text else {
        panic!("expected text preview")
    };
    assert_eq!(text, "nested contents");

    std::fs::write(home.path().join("outside.txt"), "outside volume")?;
    let escaped = runtime
        .browse_volume(
            "package-cache".into(),
            VolumeTarget::File("/../outside.txt".into()),
        )
        .await
        .unwrap_err();
    assert!(escaped.to_string().contains("Invalid volume path"));
    std::fs::write(volume_path.join("binary.bin"), [0, 255])?;
    let binary = runtime
        .browse_volume(
            "package-cache".into(),
            VolumeTarget::File("/binary.bin".into()),
        )
        .await
        .unwrap_err();
    assert!(binary.to_string().contains("not a text file"));
    let large = std::fs::File::create(volume_path.join("large.txt"))?;
    large.set_len(1024 * 1024 + 1)?;
    let oversized = runtime
        .browse_volume(
            "package-cache".into(),
            VolumeTarget::File("/large.txt".into()),
        )
        .await
        .unwrap_err();
    assert!(oversized.to_string().contains("limited to 1 MiB"));
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(
            home.path().join("outside.txt"),
            volume_path.join("external-link"),
        )?;
        let linked = runtime
            .browse_volume(
                "package-cache".into(),
                VolumeTarget::File("/external-link".into()),
            )
            .await
            .unwrap_err();
        assert!(linked.to_string().contains("Only regular files"));
    }

    // Downloads preserve arbitrary bytes and do not inherit the text viewer's size limit.
    let downloads = tempfile::tempdir()?;
    let source = crate::domain::DownloadSource::Volume("package-cache".into());
    let binary_download = runtime
        .download_file(&source, "/binary.bin", downloads.path())
        .await?;
    assert_eq!(std::fs::read(&binary_download)?, [0, 255]);
    let again = runtime
        .download_file(&source, "/binary.bin", downloads.path())
        .await?;
    assert_ne!(binary_download, again);
    assert_eq!(std::fs::read(&binary_download)?, [0, 255]);
    assert_eq!(std::fs::read(&again)?, [0, 255]);
    let large_download = runtime
        .download_file(&source, "/large.txt", downloads.path())
        .await?;
    assert_eq!(std::fs::metadata(large_download)?.len(), 1024 * 1024 + 1);
    for path in ["/../outside.txt", "/nested", "/missing.bin"] {
        assert!(
            runtime
                .download_file(&source, path, downloads.path())
                .await
                .is_err()
        );
    }
    #[cfg(unix)]
    assert!(
        runtime
            .download_file(&source, "/external-link", downloads.path())
            .await
            .is_err()
    );
    // Failed reads must not leave temporary or apparently complete files behind.
    assert_eq!(std::fs::read_dir(downloads.path())?.count(), 3);

    let reopened = runtime.reload_settings()?;
    let duplicate = reopened
        .execute(Command::CreateVolume("package-cache".into()))
        .await
        .unwrap_err();
    assert!(format!("{duplicate:#}").contains("already exists"));
    for name in ["", "../escape", "nested/volume"] {
        let invalid = reopened
            .execute(Command::CreateVolume(name.into()))
            .await
            .unwrap_err();
        assert!(format!("{invalid:#}").contains("volume name"));
    }

    let refreshed = reopened.execute(Command::Refresh).await?;
    assert_eq!(refreshed.volumes.len(), 1);
    assert_eq!(refreshed.volumes[0].name, "package-cache");
    assert_eq!(
        std::fs::read_to_string(volume_path.join("keep.txt"))?,
        "saved data"
    );
    Ok(())
}

/// Prove guest execution, persistent files, lifecycle, capture, restore, and catalog reopening.
/// A temporary catalog and explicit runtime pair are required; no user sandboxes are touched.
#[tokio::test]
#[ignore = "requires a signed matching runtime and an isolated MSB_DESKTOP_HOME"]
async fn real_desktop_workflows() -> Result<()> {
    let home = std::env::var("MSB_DESKTOP_HOME").context("Set an isolated MSB_DESKTOP_HOME")?;
    ensure!(
        PathBuf::from(&home)
            .file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with("msb-desktop-e2e-")),
        "Use a fresh msb-desktop-e2e-* directory"
    );
    let runtime = Runtime::connect().await?;
    ensure!(
        runtime.execute(Command::Refresh).await?.boxes.is_empty(),
        "E2E catalog must be empty"
    );

    let result = exercise(&runtime).await;
    let cleanup = with_backend(runtime.backend.clone(), async {
        for name in [
            "desktop-fork",
            "desktop-restored",
            "desktop-e2e",
            "desktop-selected",
            "desktop-offline",
        ] {
            if let Ok(handle) = Sandbox::get(name).await {
                handle.stop().await?;
                handle.remove().await?;
            }
        }
        if let Ok(snapshot) = Snapshot::get("desktop-e2e:desktop-checkpoint").await {
            snapshot.remove(false).await?;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await;
    result?;
    cleanup?;
    Ok(())
}

/// Exercise observable results rather than comparing adapter requests with themselves.
async fn exercise(runtime: &Runtime) -> Result<()> {
    let configured = runtime.save_settings(crate::runtime::SettingsValues {
        cpus: 2,
        memory: 768,
        metrics_ms: 2500,
        logging: crate::runtime::Logging::Warn,
        ..Default::default()
    })?;
    let runtime = &configured;
    let name = "desktop-e2e".to_owned();
    let image = "alpine:3.22".to_owned();
    let (pulled, progress) = observed(runtime, Command::PullImage(image.clone())).await?;
    ensure!(
        !progress.is_empty(),
        "The real image pull did not publish progress"
    );
    ensure!(
        progress.iter().any(|event| event.fraction.is_some()),
        "Download byte totals never reached the desktop observer"
    );
    ensure!(
        pulled.images.iter().any(|entry| entry.0 == image),
        "Pull did not populate the desktop catalog"
    );
    let removed = runtime.execute(Command::RemoveImage(image.clone())).await?;
    ensure!(
        !removed.images.iter().any(|entry| entry.0 == image),
        "Unused image remained in the catalog after deletion"
    );
    ensure!(
        runtime
            .execute(Command::PullImage("not an image".into()))
            .await
            .is_err(),
        "Invalid image reference was accepted"
    );

    let (created, progress) = observed(
        runtime,
        Command::Create(Creation {
            name: name.clone(),
            image: "alpine:3.22".into(),
            cpus: runtime.settings.values.cpus,
            memory: runtime.settings.values.memory,
            network: Network::Public,
            domains: vec![],
        }),
    )
    .await?;
    ensure!(
        !progress.is_empty(),
        "Sandbox creation did not report SDK progress"
    );
    ensure!(
        created
            .boxes
            .iter()
            .any(|b| b.name == name && b.status == Status::Running),
        "Creation did not reach Running"
    );
    with_backend(runtime.backend.clone(), async {
        let config = Sandbox::get(&name)
            .await?
            .active_config()?
            .context("Missing active config")?;
        ensure!(
            config.spec.resources.cpus == 2 && config.spec.resources.memory_mib == 768,
            "Saved resources did not reach the VM"
        );
        ensure!(
            config.spec.runtime.metrics_sample_interval_ms == Some(2500)
                && config.spec.runtime.log_level == Some(microsandbox::LogLevel::Warn),
            "Saved diagnostics did not reach the VM"
        );
        Ok::<_, anyhow::Error>(())
    })
    .await?;
    let boot_before = runtime
        .execute(Command::Exec(
            name.clone(),
            "cat /proc/sys/kernel/random/boot_id".into(),
        ))
        .await?
        .output;
    let reconfigured = runtime.save_settings(crate::runtime::SettingsValues {
        cpus: 1,
        memory: 512,
        metrics_ms: 0,
        logging: crate::runtime::Logging::Off,
        ..Default::default()
    })?;
    let runtime = &reconfigured;
    let boot_after = runtime
        .execute(Command::Exec(
            name.clone(),
            "cat /proc/sys/kernel/random/boot_id".into(),
        ))
        .await?
        .output;
    ensure!(
        boot_before.is_some() && boot_before == boot_after,
        "Saving settings restarted the running guest"
    );
    let deletion = runtime.execute(Command::RemoveImage(image)).await;
    ensure!(
        matches!(
            deletion
                .as_ref()
                .err()
                .and_then(|error| error.downcast_ref::<microsandbox::MicrosandboxError>()),
            Some(microsandbox::MicrosandboxError::ImageInUse(_))
        ),
        "Deleting an image used by a sandbox must report ImageInUse: {deletion:?}"
    );

    let exec = runtime
        .execute(Command::Exec(
            name.clone(),
            "printf 'real-guest:'; uname -s; pwd".into(),
        ))
        .await?;
    let output = exec.output.context("Missing console result")?.1;
    ensure!(
        output.contains("real-guest:Linux") && output.contains("/workspace"),
        "Command did not run in guest: {output}"
    );

    runtime
        .execute(Command::Write(
            name.clone(),
            "notes.txt".into(),
            String::new(),
            true,
        ))
        .await?;
    runtime
        .execute(Command::Write(
            name.clone(),
            "notes.txt".into(),
            "persistent marker\n".into(),
            false,
        ))
        .await?;
    ensure!(
        runtime
            .execute(Command::Write(
                name.clone(),
                "notes.txt".into(),
                String::new(),
                true
            ))
            .await
            .is_err(),
        "New file overwrote an existing file"
    );
    ensure!(
        runtime
            .execute(Command::Write(
                name.clone(),
                "../escape".into(),
                String::new(),
                true
            ))
            .await
            .is_err(),
        "Filename escaped workspace"
    );
    let files = runtime
        .execute(Command::Files(name.clone()))
        .await?
        .files
        .context("Missing listing")?
        .1;
    ensure!(
        files.iter().any(|f| f.0 == "notes.txt"),
        "Guest file missing from listing"
    );
    let exec = runtime
        .execute(Command::Exec(
            name.clone(),
            "cat /workspace/notes.txt; exit 7".into(),
        ))
        .await?;
    let output = exec.output.context("Missing command output")?.1;
    ensure!(
        output.contains("persistent marker") && output.contains("Exit 7"),
        "File or exit status lost: {output}"
    );

    let paused = runtime.execute(Command::Pause(name.clone())).await?;
    ensure!(
        paused.boxes[0].status == Status::Paused,
        "Pause was not persisted"
    );
    runtime.execute(Command::Start(name.clone())).await?;
    runtime
        .execute(Command::Snapshot(name.clone(), "desktop-checkpoint".into()))
        .await?;
    runtime
        .execute(Command::Write(
            name.clone(),
            "notes.txt".into(),
            "after checkpoint".into(),
            false,
        ))
        .await?;
    runtime
        .execute(Command::Restore(
            "desktop-e2e:desktop-checkpoint".into(),
            "desktop-restored".into(),
        ))
        .await?;
    let restored = runtime
        .execute(Command::Read("desktop-restored".into(), "notes.txt".into()))
        .await?;
    ensure!(
        restored.text.context("Missing restored file")?.2 == "persistent marker\n",
        "Restore lost checkpoint contents"
    );
    runtime
        .execute(Command::Fork(name.clone(), "desktop-fork".into()))
        .await?;
    let forked = runtime
        .execute(Command::Read("desktop-fork".into(), "notes.txt".into()))
        .await?;
    ensure!(
        forked.text.context("Missing fork file")?.2 == "after checkpoint",
        "Fork did not preserve live state"
    );

    runtime.execute(Command::Stop(name.clone())).await?;
    runtime.execute(Command::Start(name.clone())).await?;
    let reopened = Runtime::connect().await?;
    let persisted = reopened
        .execute(Command::Read(name, "notes.txt".into()))
        .await?;
    ensure!(
        persisted.text.context("Missing reopened file")?.2 == "after checkpoint",
        "File did not survive stop/start and catalog reopen"
    );
    for (sandbox, network) in [
        ("desktop-selected", Network::Selected),
        ("desktop-offline", Network::None),
    ] {
        runtime
            .execute(Command::Create(Creation {
                name: sandbox.into(),
                image: "alpine:3.22".into(),
                cpus: 1,
                memory: 512,
                network,
                domains: vec!["example.com".into()],
            }))
            .await?;
        let probe = runtime
            .execute(Command::Exec(
                sandbox.into(),
                "wget -T 8 -qO- https://example.com >/dev/null".into(),
            ))
            .await?
            .output
            .context("Missing network probe")?
            .1;
        if network == Network::Selected {
            ensure!(
                probe.contains("Exit 0"),
                "Allowed HTTPS site failed: {probe}"
            );
            let denied = runtime
                .execute(Command::Exec(
                    sandbox.into(),
                    "wget -T 5 -qO- https://example.org >/dev/null".into(),
                ))
                .await?
                .output
                .context("Missing denial probe")?
                .1;
            ensure!(
                !denied.contains("Exit 0"),
                "Unlisted HTTPS site was allowed"
            );
        } else {
            ensure!(
                !probe.contains("Exit 0"),
                "Offline sandbox reached the internet"
            );
        }
        runtime.execute(Command::Stop(sandbox.into())).await?;
    }
    let bounded = runtime
        .execute(Command::Exec("desktop-e2e".into(), "yes output".into()))
        .await?
        .output
        .context("Missing bounded command result")?
        .1;
    ensure!(
        bounded.contains("Output limit reached") && bounded.len() < 300_000,
        "Unbounded output was retained"
    );
    Ok(())
}

/// Exercise the same observed service used by the UI with real producer events.
async fn observed(
    runtime: &Runtime,
    command: Command,
) -> Result<(Outcome, Vec<crate::runtime::OperationProgress>)> {
    let (sender, mut receiver) =
        tokio::sync::watch::channel(crate::runtime::OperationProgress::waiting("initial"));
    let operation = runtime.execute_with_progress(command, Some(sender));
    tokio::pin!(operation);
    let mut events = Vec::new();
    let mut listening = true;
    loop {
        tokio::select! {
            result = &mut operation => return Ok((result?, events)),
            changed = receiver.changed(), if listening => {
                if changed.is_err() { listening = false; continue; }
                let event = receiver.borrow_and_update().clone();
                ensure!(event.fraction.is_none_or(|value| value.is_finite() && (0.0..=1.0).contains(&value)), "Invalid measured progress");
                events.push(event);
            }
        }
    }
}
