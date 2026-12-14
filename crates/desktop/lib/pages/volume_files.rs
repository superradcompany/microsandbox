//! Full-page volume folder navigation and read-only file previews.

use iced::widget::{Space, button, column, container, row, scrollable, text};
use iced::{Fill, alignment};

use crate::app::{App, Message, Page};
use crate::components::{
    ButtonKind, View, btn, icon, icon_button, muted, push, strong, table_body, table_frame,
    table_header, table_row, txt,
};
use crate::domain::{DownloadSource, VolumeContents, VolumeEntryKind, VolumeTarget, storage_size};
use crate::theme::{Colors, MONO_FONT};

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Browse inside one volume with a persistent path toolbar and independently scrolling content.
    pub(crate) fn volume_files(&self, c: Colors) -> View<'_> {
        let browser = self
            .volume_browser
            .as_ref()
            .expect("volume browser is open");
        let mut toolbar = row![
            icon_button(
                "Back to folder",
                "arrow-left",
                (browser.target.path() != "/")
                    .then(|| Message::BrowseVolume(browser.target.parent())),
                ButtonKind::Quiet,
                c
            ),
            txt(browser.target.path(), 12)
                .font(MONO_FONT)
                .wrapping(text::Wrapping::WordOrGlyph)
                .width(Fill),
        ]
        .spacing(10)
        .align_y(alignment::Vertical::Center);
        let downloads: Vec<String> = match &browser.target {
            VolumeTarget::File(path) => vec![path.clone()],
            VolumeTarget::Folder(_) => match &browser.contents {
                Some(VolumeContents::Folder(entries)) => entries
                    .iter()
                    .filter(|entry| entry.kind == VolumeEntryKind::File)
                    .map(|entry| entry.path.clone())
                    .collect(),
                _ => vec![],
            },
        };
        toolbar = toolbar.push(icon_button(
            if matches!(browser.target, VolumeTarget::File(_)) {
                "Download file"
            } else {
                "Download all files in this folder"
            },
            "download",
            (!downloads.is_empty() && self.downloading.is_none()).then(|| {
                Message::Download(DownloadSource::Volume(browser.name.clone()), downloads)
            }),
            ButtonKind::Quiet,
            c,
        ));
        toolbar = toolbar.push(icon_button(
            "Refresh",
            "rotate-ccw",
            (!browser.loading).then(|| Message::BrowseVolume(browser.target.clone())),
            ButtonKind::Quiet,
            c,
        ));
        let body: View<'_> = if browser.loading {
            container(muted("Loading…", 12, c))
                .padding(14)
                .width(Fill)
                .height(Fill)
                .into()
        } else if let Some(error) = &browser.error {
            container(muted(error, 12, c))
                .padding(14)
                .width(Fill)
                .height(Fill)
                .into()
        } else if let Some(preview) = &browser.preview {
            preview.view(c)
        } else {
            let header = table_header([
                muted("Name", 11, c).width(Fill).into(),
                muted("Kind", 11, c).width(100).into(),
                muted("Size", 11, c).width(100).into(),
                Space::new().width(32).into(),
            ]);
            let mut rows = Vec::new();
            if let Some(VolumeContents::Folder(entries)) = &browser.contents {
                for entry in entries {
                    let target = match entry.kind {
                        VolumeEntryKind::Folder => Some(VolumeTarget::Folder(entry.path.clone())),
                        VolumeEntryKind::File => Some(VolumeTarget::File(entry.path.clone())),
                        VolumeEntryKind::Link | VolumeEntryKind::Other => None,
                    };
                    let action: View<'_> = if entry.kind == VolumeEntryKind::File {
                        icon_button(
                            "Download file",
                            "download",
                            self.downloading.is_none().then(|| {
                                Message::Download(
                                    DownloadSource::Volume(browser.name.clone()),
                                    vec![entry.path.clone()],
                                )
                            }),
                            ButtonKind::Quiet,
                            c,
                        )
                    } else if target.is_some() {
                        container(icon("chevron-right", c.muted, 16))
                            .center_x(32)
                            .into()
                    } else {
                        Space::new().width(32).into()
                    };
                    rows.push(table_row(
                        [
                            button(
                                row![
                                    icon(
                                        if entry.kind == VolumeEntryKind::Folder {
                                            "folder"
                                        } else {
                                            "file-text"
                                        },
                                        c.muted,
                                        16
                                    ),
                                    txt(entry.path.rsplit('/').next().unwrap_or(&entry.path), 13)
                                        .wrapping(text::Wrapping::WordOrGlyph)
                                ]
                                .spacing(10)
                                .width(Fill)
                                .align_y(alignment::Vertical::Center),
                            )
                            .padding(0)
                            .width(Fill)
                            .on_press_maybe(target.map(Message::BrowseVolume))
                            .style(move |_, state| {
                                crate::components::button_style(c, ButtonKind::Link, state)
                            })
                            .into(),
                            muted(entry.kind.title(), 12, c).width(100).into(),
                            txt(
                                if entry.kind == VolumeEntryKind::File {
                                    storage_size(entry.size)
                                } else {
                                    "—".into()
                                },
                                12,
                            )
                            .width(100)
                            .into(),
                            action,
                        ],
                        None,
                        c,
                    ));
                }
            }
            table_frame(
                header,
                scrollable(table_body(rows, "This folder is empty.", c))
                    .id("volume-files")
                    .width(Fill)
                    .height(Fill)
                    .direction(scrollable::Direction::Vertical(
                        scrollable::Scrollbar::new()
                            .width(6)
                            .scroller_width(6)
                            .margin(3),
                    ))
                    .into(),
                c,
            )
        };
        column![
            row![
                btn(
                    "Volumes",
                    "arrow-left",
                    Some(Message::Page(Page::Volumes)),
                    ButtonKind::Link,
                    c
                ),
                push()
            ],
            strong(&browser.name, 22).wrapping(text::Wrapping::WordOrGlyph),
            toolbar,
            body
        ]
        .spacing(16)
        .height(Fill)
        .into()
    }
}
