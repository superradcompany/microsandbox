//! Volume navigation and independently loaded, read-only filesystem content.

use iced::Task;

use super::{App, Message, Page};
use crate::domain::{VolumeContents, VolumeTarget};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// One browser location and its latest load state.
pub(crate) struct VolumeBrowser {
    /// Selected catalog name, independent of sandbox selection.
    pub name: String,
    /// Folder or file currently requested.
    pub target: VolumeTarget,
    /// Content from the latest successful request only.
    pub contents: Option<VolumeContents>,
    /// Cached document or source presentation for the loaded file.
    pub preview: Option<crate::components::FilePreview>,
    /// Latest request error, shown inline in the browser.
    pub error: Option<String>,
    /// Whether a read is in flight.
    pub loading: bool,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Open a volume from the current catalog without requiring a running sandbox.
    pub(crate) fn open_volume(&mut self, name: String) -> Task<Message> {
        if !self.volumes.iter().any(|volume| volume.name == name) {
            return Task::none();
        }
        self.page = Page::Volumes;
        self.dialog = None;
        self.notice.clear();
        self.volume_browser = Some(VolumeBrowser {
            name,
            target: VolumeTarget::Folder("/".into()),
            contents: None,
            preview: None,
            error: None,
            loading: false,
        });
        self.browse_volume(VolumeTarget::Folder("/".into()))
    }

    /// Start a new read, clearing old content and invalidating any earlier response.
    pub(crate) fn browse_volume(&mut self, target: VolumeTarget) -> Task<Message> {
        let Some(browser) = &mut self.volume_browser else {
            return Task::none();
        };
        self.volume_generation += 1;
        let generation = self.volume_generation;
        browser.target = target.clone();
        browser.contents = None;
        browser.preview = None;
        browser.error = None;
        browser.loading = true;
        let name = browser.name.clone();
        if self.preview {
            self.volume_loaded(generation, crate::preview::volume_contents(&name, &target));
            return Task::none();
        }
        let Some(runtime) = self.runtime.clone() else {
            self.volume_loaded(
                generation,
                Err("Connect the local runtime to browse this volume.".into()),
            );
            return Task::none();
        };
        Task::perform(
            async move {
                runtime
                    .browse_volume(name, target)
                    .await
                    .map_err(|error| format!("{error:#}"))
            },
            move |result| Message::VolumeLoaded(generation, result),
        )
    }

    /// Ignore late results after navigation so another folder never shows stale content.
    pub(crate) fn volume_loaded(
        &mut self,
        generation: u64,
        result: Result<VolumeContents, String>,
    ) {
        if generation != self.volume_generation || self.page != Page::Volumes {
            return;
        }
        if let Some(browser) = &mut self.volume_browser {
            browser.loading = false;
            match result {
                Ok(contents) => {
                    if let VolumeContents::Text(text) = &contents {
                        browser.preview = Some(crate::components::FilePreview::new(
                            browser.target.path(),
                            text,
                        ));
                    }
                    browser.contents = Some(contents);
                }
                Err(error) => browser.error = Some(error),
            }
        }
    }
}
