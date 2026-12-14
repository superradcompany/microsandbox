//! Read-only, capability-scoped browsing of local directory volumes.

use std::time::Duration;

use anyhow::{Context, Result, ensure};
use microsandbox::sandbox::FsEntryKind;
use microsandbox::{Volume, VolumeKind, with_backend};

use super::Runtime;
use crate::domain::{VolumeContents, VolumeEntry, VolumeEntryKind, VolumeTarget};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Maximum bytes accepted by a text preview, also enforced while streaming.
const PREVIEW_LIMIT: usize = 1024 * 1024;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl Runtime {
    /// Read inside the named volume through the SDK; never resolve paths against the host.
    pub(crate) async fn browse_volume(
        &self,
        name: String,
        target: VolumeTarget,
    ) -> Result<VolumeContents> {
        let operation = with_backend(self.backend.clone(), async {
            let path = target.path();
            ensure!(
                path.starts_with('/')
                    && !path.contains(['\\', '\0'])
                    && !path.split('/').any(|part| matches!(part, "." | "..")),
                "Invalid volume path."
            );
            let volume = Volume::get(&name).await?;
            ensure!(
                volume.kind() == VolumeKind::Directory,
                "Browse disk volume files from a sandbox where this volume is mounted."
            );
            let fs = volume.fs();
            match &target {
                VolumeTarget::Folder(_) => {
                    let mut entries: Vec<_> = fs
                        .list(path)
                        .await?
                        .into_iter()
                        .map(|entry| VolumeEntry {
                            path: entry.path,
                            size: entry.size,
                            kind: match entry.kind {
                                FsEntryKind::Directory => VolumeEntryKind::Folder,
                                FsEntryKind::File => VolumeEntryKind::File,
                                FsEntryKind::Symlink => VolumeEntryKind::Link,
                                FsEntryKind::Other => VolumeEntryKind::Other,
                            },
                        })
                        .collect();
                    entries.sort_by(|a, b| {
                        (a.kind != VolumeEntryKind::Folder, &a.path)
                            .cmp(&(b.kind != VolumeEntryKind::Folder, &b.path))
                    });
                    Ok(VolumeContents::Folder(entries))
                }
                VolumeTarget::File(_) => {
                    let metadata = fs.stat(path).await?;
                    ensure!(
                        metadata.kind == FsEntryKind::File,
                        "Only regular files can be previewed."
                    );
                    ensure!(
                        metadata.size <= PREVIEW_LIMIT as u64,
                        "Text previews are limited to 1 MiB."
                    );
                    let mut stream = fs.read_stream(path).await?;
                    let mut bytes = Vec::new();
                    while let Some(chunk) = stream.recv().await? {
                        ensure!(
                            bytes.len() + chunk.len() <= PREVIEW_LIMIT,
                            "Text previews are limited to 1 MiB."
                        );
                        bytes.extend_from_slice(&chunk);
                    }
                    ensure!(
                        !bytes.contains(&0),
                        "This file is not a text file and cannot be previewed."
                    );
                    let text = String::from_utf8(bytes)
                        .context("Only UTF-8 text files can be previewed")?;
                    Ok(VolumeContents::Text(text))
                }
            }
        });
        tokio::time::timeout(Duration::from_secs(10), operation)
            .await
            .context("Volume read timed out. Try refreshing the folder.")?
    }
}
