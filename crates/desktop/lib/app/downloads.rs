//! Explicit downloads capture the source before asynchronous work starts.

use iced::{Task, futures::SinkExt};

use super::{App, Message};
use crate::domain::DownloadSource;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Save one file or the immediate files in a folder, preserving completed downloads on failure.
    pub(crate) fn download(&mut self, source: DownloadSource, paths: Vec<String>) -> Task<Message> {
        if self.downloading.is_some() || paths.is_empty() {
            return Task::none();
        }
        if self.preview {
            self.notice = "Downloads are available when connected to the local runtime.".into();
            return Task::none();
        }
        let Some(runtime) = self.runtime.clone() else {
            return Task::none();
        };
        let Some(destination) = dirs::download_dir() else {
            self.notice = "Your device does not have a Downloads folder configured.".into();
            return Task::none();
        };
        self.downloading = Some((0, paths.len()));
        self.notice.clear();
        Task::run(
            iced::stream::channel(8, async move |mut output| {
                let mut completed = 0;
                let operation = async {
                    tokio::fs::create_dir_all(&destination).await?;
                    for path in &paths {
                        tokio::time::timeout(
                            std::time::Duration::from_secs(1800),
                            runtime.download_file(&source, path, &destination),
                        )
                        .await
                        .map_err(anyhow::Error::from)??;
                        completed += 1;
                        let _ = output
                            .send(Message::DownloadProgress(completed, paths.len()))
                            .await;
                    }
                    Ok::<_, anyhow::Error>(format!(
                        "Saved {} {} to Downloads.",
                        completed,
                        if completed == 1 { "file" } else { "files" }
                    ))
                }
                .await;
                let result = operation.map_err(|error| {
                    format!(
                        "Download failed: {error:#}. {completed} of {} files saved to Downloads.",
                        paths.len()
                    )
                });
                let _ = output.send(Message::Downloaded(result)).await;
            }),
            |message| message,
        )
    }
}
