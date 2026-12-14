//! Explicit web-link activation from rendered documents.

use iced::Task;

use super::{App, Message};

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Open only a user-clicked HTTP(S) link; never execute file or application URL schemes.
    pub(crate) fn open_preview_link(&mut self, url: String) -> Task<Message> {
        if !(url.starts_with("https://") || url.starts_with("http://"))
            || url.chars().any(char::is_control)
        {
            self.notice = "Only web links can be opened from the document preview.".into();
            return Task::none();
        }
        Task::perform(
            async move {
                #[cfg(target_os = "macos")]
                let mut command = tokio::process::Command::new("open");
                #[cfg(target_os = "windows")]
                let mut command = {
                    let mut command = tokio::process::Command::new("rundll32.exe");
                    command.arg("url.dll,FileProtocolHandler");
                    command
                };
                #[cfg(not(any(target_os = "macos", target_os = "windows")))]
                let mut command = tokio::process::Command::new("xdg-open");
                let status = command
                    .arg(url)
                    .status()
                    .await
                    .map_err(|error| format!("Could not open link: {error}"))?;
                if status.success() {
                    Ok(())
                } else {
                    Err("Could not open the web browser.".into())
                }
            },
            Message::PreviewLinkOpened,
        )
    }
}
