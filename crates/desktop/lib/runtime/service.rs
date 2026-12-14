//! Runtime discovery, version checks, and real sandbox operations.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use microsandbox::sandbox::{SandboxFsOps, SandboxStatus};
use microsandbox::{
    Backend, Image, NetworkPolicy, NetworkProfile, Sandbox, Snapshot, Volume, with_backend,
};

use super::console::console;
use super::progress::{ProgressSender, creation_result};
use super::{Command, Creation, Outcome};
use crate::domain::{Network, VolumeStorage, VolumeSummary};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Maximum UTF-8 file size opened by the simple editor.
const EDIT_LIMIT: u64 = 1024 * 1024;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Shared local backend; its catalog and runtime pair are chosen explicitly.
#[derive(Clone)]
pub(crate) struct Runtime {
    /// Backend captured by every SDK operation.
    pub(super) backend: Arc<dyn Backend>,
    /// Desktop-owned data directory, displayed in device details.
    pub home: std::path::PathBuf,
    /// Persisted defaults captured with this backend.
    pub settings: super::SettingsSnapshot,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl Runtime {
    /// Execute a request without blocking the UI thread or changing global SDK defaults.
    pub async fn execute(&self, command: Command) -> Result<Outcome> {
        self.execute_with_progress(command, None).await
    }

    /// Execute a request while publishing measured SDK stages to a nonblocking observer.
    pub async fn execute_with_progress(
        &self,
        command: Command,
        progress: Option<ProgressSender>,
    ) -> Result<Outcome> {
        let bounded = matches!(
            &command,
            Command::Files(_) | Command::Read(..) | Command::Write(..)
        );
        let activity = match &command {
            Command::Create(draft) => Some((draft.name.clone(), "Sandbox created".into())),
            Command::Pause(name) => Some((name.clone(), "Sandbox paused".into())),
            Command::Start(name) => Some((name.clone(), "Sandbox started or resumed".into())),
            Command::Stop(name) => Some((name.clone(), "Sandbox stopped".into())),
            Command::Snapshot(name, checkpoint) => {
                Some((name.clone(), format!("Saved checkpoint {checkpoint}")))
            }
            Command::Fork(_, name) | Command::Restore(_, name) => {
                Some((name.clone(), "Created an independent copy".into()))
            }
            Command::Write(name, file, _, _) => Some((name.clone(), format!("Saved {file}"))),
            _ => None,
        };
        let operation = with_backend(self.backend.clone(), async {
            let mut outcome = Outcome {
                boxes: vec![],
                images: vec![],
                volumes: vec![],
                selected: None,
                files: None,
                text: None,
                output: None,
                activity,
            };
            match command {
                Command::Refresh => {}
                Command::CreateVolume(name) => {
                    Volume::builder(name).directory().create().await?;
                }
                Command::PullImage(reference) => {
                    self.pull_image(&reference, progress.as_ref()).await?
                }
                Command::RemoveImage(reference) => Image::remove(&reference, false).await?,
                Command::Snapshot(source, name) => {
                    ensure!(
                        super::valid_checkpoint_name(&name),
                        "Use a portable checkpoint name: letters, numbers, hyphens, underscores, or dots."
                    );
                    ensure!(
                        Sandbox::get(&source).await?.status_snapshot() == SandboxStatus::Running,
                        "Start or resume the sandbox before saving a full checkpoint."
                    );
                    ensure!(
                        !Snapshot::list()
                            .await?
                            .iter()
                            .any(|s| s.group() == Some(source.as_str())
                                && s.name() == Some(name.as_str())),
                        "A checkpoint with this name already exists."
                    );
                    Snapshot::builder(name)
                        .from_sandbox(source)
                        .full()
                        .create()
                        .await?;
                }
                Command::Restore(snapshot, name) => {
                    creation_result(
                        Sandbox::restore_ref(Snapshot::get(&snapshot).await?.reference())
                            .name(&name)
                            .restore_with_progress()?,
                        progress.as_ref(),
                    )
                    .await?
                    .detach()
                    .await;
                    outcome.selected = Some(name);
                }
                Command::Fork(source, name) => {
                    creation_result(
                        Sandbox::get(&source)
                            .await?
                            .fork(&name)
                            .fork_with_progress()?,
                        progress.as_ref(),
                    )
                    .await?
                    .detach()
                    .await;
                    outcome.selected = Some(name);
                }
                Command::Create(draft) => {
                    let mut network = microsandbox::NetworkSpecPatch::new()
                        .policy(serde_json::from_value(serde_json::to_value(policy(
                            &draft,
                        )?)?)?)
                        .strict(true);
                    if draft.network == Network::Selected {
                        network = network.tls(microsandbox::TlsConfigPatch::new().enabled(true));
                    }
                    let patch = microsandbox::SandboxConfigPatch::new()
                        .spec(microsandbox::SandboxSpecPatch::new().network(network));
                    let creation = Sandbox::builder(&draft.name)
                        .image_with(|image| image.oci(draft.image))
                        .cpus(draft.cpus)
                        .memory(draft.memory)
                        .workdir("/workspace")
                        .patch(|p| p.mkdir("/workspace", Some(0o755)))
                        .label("desktop.network", draft.network.to_string())
                        .label("desktop.domains", draft.domains.join(","))
                        .overlay(patch)
                        .create_detached_with_progress()?;
                    let sandbox = creation_result(creation, progress.as_ref()).await?;
                    // A detached VM survives closing the window. Release the creator's guard.
                    sandbox.detach().await;
                    outcome.selected = Some(draft.name);
                }
                Command::Pause(name) => Sandbox::get(&name).await?.pause().await?,
                Command::Start(name) => {
                    let handle = Sandbox::get(&name).await?;
                    if handle.status_snapshot() == SandboxStatus::Paused {
                        handle.resume().await?;
                    } else {
                        handle.start_detached().await?.detach().await;
                    }
                }
                Command::Stop(name) => Sandbox::get(&name).await?.stop().await?,
                Command::Exec(name, command) => {
                    let sandbox = Sandbox::get(&name).await?.connect().await?;
                    outcome.output = Some((name, console(&sandbox, &command).await?));
                }
                Command::Files(name) => {
                    outcome.files = Some((name.clone(), self.files(&name).await?))
                }
                Command::Read(name, file) => {
                    let path = guest_file(&file)?;
                    let fs = SandboxFsOps::with_backend(self.backend.clone(), &name);
                    let metadata = fs.stat(&path).await?;
                    ensure!(
                        matches!(metadata.kind, microsandbox::sandbox::fs::FsEntryKind::File),
                        "Only regular text files can be opened in the editor."
                    );
                    ensure!(
                        metadata.size <= EDIT_LIMIT,
                        "This file is too large for the editor (1 MiB maximum)."
                    );
                    let mut stream = fs.read_stream(&path).await?;
                    let mut bytes = Vec::new();
                    while let Some(chunk) = stream.recv().await? {
                        ensure!(
                            bytes.len() + chunk.len() <= EDIT_LIMIT as usize,
                            "This file grew beyond the editor's 1 MiB limit."
                        );
                        bytes.extend_from_slice(&chunk);
                    }
                    let text = String::from_utf8(bytes)
                        .context("The editor only supports UTF-8 text files")?;
                    outcome.text = Some((name, file, text));
                }
                Command::Write(name, file, content, new) => {
                    let path = guest_file(&file)?;
                    let fs = SandboxFsOps::with_backend(self.backend.clone(), &name);
                    ensure!(
                        content.len() as u64 <= EDIT_LIMIT,
                        "This file exceeds the editor's 1 MiB limit."
                    );
                    if new {
                        // Guest noclobber makes creation atomic even if another guest process races us.
                        let sandbox = Sandbox::get(&name).await?.connect().await?;
                        let result = sandbox
                            .exec(
                                "/bin/sh",
                                ["-c", "set -C; : > \"$1\"", "desktop-create", &path],
                            )
                            .await?;
                        ensure!(
                            result.status().success,
                            "Cannot create file: {}",
                            String::from_utf8_lossy(result.stderr_bytes())
                        );
                    } else {
                        fs.write(&path, content).await?;
                    }
                    outcome.files = Some((name.clone(), self.files(&name).await?));
                }
            }
            outcome.boxes = self.catalog().await?;
            outcome.images = Image::list()
                .await?
                .into_iter()
                .map(|image| {
                    (
                        image.reference().to_owned(),
                        format!(
                            "{} · {}",
                            image.os().unwrap_or("Unknown OS"),
                            image.architecture().unwrap_or("Unknown architecture")
                        ),
                        image
                            .size_bytes()
                            .map(|bytes| format!("{} MiB", bytes / (1024 * 1024)))
                            .unwrap_or_else(|| "Size unavailable".into()),
                    )
                })
                .collect();
            outcome.volumes = Volume::list()
                .await?
                .into_iter()
                .map(|v| VolumeSummary {
                    name: v.name().to_owned(),
                    used_bytes: v.used_bytes(),
                    storage: match v.kind() {
                        microsandbox::VolumeKind::Directory => VolumeStorage::Directory,
                        microsandbox::VolumeKind::Disk => VolumeStorage::Disk,
                    },
                    capacity_bytes: v.capacity_bytes(),
                })
                .collect();
            Ok(outcome)
        });
        if bounded {
            tokio::time::timeout(Duration::from_secs(20), operation).await
                .context("File operation timed out. Refresh the sandbox before retrying; a write may already have completed.")?
        } else {
            operation.await
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl std::fmt::Debug for Runtime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Runtime")
            .field("home", &self.home)
            .finish_non_exhaustive()
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Reject paths that escape the one-directory workspace editor.
fn guest_file(file: &str) -> Result<String> {
    if file.is_empty()
        || matches!(file, "." | "..")
        || file.contains(['/', '\\'])
        || file.chars().any(char::is_control)
    {
        bail!("Choose a filename without slashes or control characters.");
    }
    Ok(format!("/workspace/{file}"))
}

/// Build ordered policies that keep host, private, and metadata destinations blocked.
pub(super) fn policy(draft: &Creation) -> Result<NetworkPolicy> {
    Ok(match draft.network {
        Network::Public => NetworkPolicy::from_profiles([NetworkProfile::Public]),
        Network::Selected => NetworkPolicy::builder()
            .default_deny()
            .egress(|r| r.udp().tcp().port(53).allow_host())
            .egress(|r| r.deny_local())
            .egress(|r| r.deny_meta())
            .egress(|r| r.allow_domains(&draft.domains))
            .build()?,
        Network::None => NetworkPolicy::none(),
        Network::Custom => bail!("Choose a supported network preset."),
    })
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
