//! Reveal configured storage directories without interpreting paths as commands.

use std::path::PathBuf;

use anyhow::{Context, Result, ensure};
use iced::Task;

use super::{App, Message};

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Resolve the selected location from the runtime snapshot and open it asynchronously.
    pub(crate) fn open_storage_folder(&self, index: usize) -> Task<Message> {
        let Some(folder) = self
            .runtime
            .as_ref()
            .and_then(|runtime| runtime.settings.folders.get(index))
        else {
            return Task::none();
        };
        let path = folder.path.clone();
        Task::perform(
            async move {
                open_folder(path)
                    .await
                    .map_err(|error| format!("{error:#}"))
            },
            Message::StorageFolderOpened,
        )
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Launch the platform file manager for an existing directory, without creating storage.
async fn open_folder(path: PathBuf) -> Result<()> {
    let path = tokio::fs::canonicalize(&path)
        .await
        .with_context(|| format!("Cannot open folder {}", path.display()))?;
    ensure!(
        tokio::fs::metadata(&path).await?.is_dir(),
        "{} is not a folder",
        path.display()
    );

    #[cfg(target_os = "macos")]
    let program = "open";
    #[cfg(target_os = "windows")]
    let program = "explorer.exe";
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let program = "xdg-open";

    let status = tokio::process::Command::new(program)
        .arg(&path)
        .status()
        .await
        .with_context(|| format!("Could not launch the file manager for {}", path.display()))?;
    ensure!(status.success(), "Could not open folder {}", path.display());
    Ok(())
}
