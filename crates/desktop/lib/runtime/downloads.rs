//! Stream downloads into private temporary files and publish without overwriting existing files.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use microsandbox::sandbox::{FsEntryKind, SandboxFsOps};
use microsandbox::{Volume, VolumeKind, with_backend};
use tokio::io::AsyncWriteExt;

use super::Runtime;
use crate::domain::DownloadSource;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl Runtime {
    /// Download one regular file without buffering it or applying the text-preview size limit.
    pub(crate) async fn download_file(
        &self,
        source: &DownloadSource,
        path: &str,
        destination: &Path,
    ) -> Result<PathBuf> {
        let filename = download_filename(path)?;
        with_backend(self.backend.clone(), async {
            let mut volume_stream;
            let mut sandbox_stream;
            let mut stream = match source {
                DownloadSource::Volume(name) => {
                    let volume = Volume::get(name).await?;
                    ensure!(
                        volume.kind() == VolumeKind::Directory,
                        "Download disk volume files from a sandbox where it is mounted."
                    );
                    let fs = volume.fs();
                    ensure!(
                        fs.stat(path).await?.kind == FsEntryKind::File,
                        "Only regular files can be downloaded."
                    );
                    volume_stream = fs.read_stream(path).await?;
                    (Some(&mut volume_stream), None)
                }
                DownloadSource::Sandbox(name) => {
                    ensure!(
                        path.starts_with("/workspace/"),
                        "Choose a file inside /workspace."
                    );
                    let fs = SandboxFsOps::with_backend(self.backend.clone(), name);
                    ensure!(
                        fs.stat(path).await?.kind == FsEntryKind::File,
                        "Only regular files can be downloaded."
                    );
                    sandbox_stream = fs.read_stream(path).await?;
                    (None, Some(&mut sandbox_stream))
                }
            };
            let temporary = tempfile::NamedTempFile::new_in(destination)?;
            let mut output = tokio::fs::File::from_std(temporary.reopen()?);
            loop {
                let next = async {
                    match &mut stream {
                        (Some(reader), _) => reader.recv().await,
                        (_, Some(reader)) => reader.recv().await,
                        _ => unreachable!(),
                    }
                };
                let Some(chunk) = tokio::time::timeout(Duration::from_secs(30), next)
                    .await
                    .context("Download stalled for 30 seconds")??
                else {
                    break;
                };
                output.write_all(&chunk).await?;
            }
            output.flush().await?;
            output.sync_all().await?;
            drop(output);
            publish_download(temporary, destination, filename)
        })
        .await
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Validate a source path and its eventual device filename on every supported platform.
pub(crate) fn download_filename(path: &str) -> Result<&str> {
    ensure!(
        path.starts_with('/')
            && !path.contains('\\')
            && !path.chars().any(char::is_control)
            && !path.split('/').any(|part| matches!(part, "." | "..")),
        "Invalid download path."
    );
    let filename = path.rsplit('/').next().unwrap_or_default();
    ensure!(
        !filename.is_empty() && !filename.contains([':', '*', '?', '"', '<', '>', '|']),
        "This filename cannot be saved on this device."
    );
    Ok(filename)
}

/// Publish complete bytes atomically; repeated downloads receive a numbered filename.
fn publish_download(
    mut temporary: tempfile::NamedTempFile,
    destination: &Path,
    filename: &str,
) -> Result<PathBuf> {
    let path = Path::new(filename);
    let stem = path.file_stem().unwrap_or_default().to_string_lossy();
    let extension = path
        .extension()
        .map(|value| format!(".{}", value.to_string_lossy()))
        .unwrap_or_default();
    for number in 0..10_000 {
        let name = if number == 0 {
            filename.to_owned()
        } else {
            format!("{stem} ({number}){extension}")
        };
        let target = destination.join(name);
        match temporary.persist_noclobber(&target) {
            Ok(_) => return Ok(target),
            Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {
                temporary = error.file
            }
            Err(error) => return Err(error.error.into()),
        }
    }
    bail!("Too many downloads with this filename.")
}
