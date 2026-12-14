//! Cached, read-only file presentation with native Markdown and syntax highlighting.

use iced::widget::{column, container, markdown, rich_text, row, scrollable, text_editor};
use iced::{Border, Fill, alignment};

use super::{ButtonKind, View, btn, icon, line, muted, push};
use crate::app::Message;
use crate::theme::{Colors, FONT, MONO_FONT, rgb, text_size, theme};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Parsed presentation retained across redraws; editor actions cannot change its contents.
pub(crate) struct FilePreview {
    /// Selectable source text and its cursor/scroll state.
    pub source: text_editor::Content,
    /// Parsed Markdown, present only for Markdown files.
    markdown: Option<Vec<markdown::Item>>,
    /// Highlighter token for recognized source formats.
    syntax: Option<&'static str>,
    /// Human-readable format label.
    label: &'static str,
    /// Whether Markdown is showing its source instead of the rendered document.
    show_source: bool,
}

/// Keep fenced code legible in either theme without fetching Markdown images.
struct DocumentViewer;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl FilePreview {
    /// Detect the file format and parse Markdown once when a file is loaded.
    pub(crate) fn new(path: &str, text: &str) -> Self {
        let (label, syntax) = format_for(path);
        let markdown = (syntax == Some("md")).then(|| markdown::parse(text).collect());
        Self {
            source: text_editor::Content::with_text(text),
            markdown,
            syntax,
            label,
            show_source: false,
        }
    }

    /// Accept selection, cursor, and scrolling actions while rejecting every edit operation.
    pub(crate) fn interact(&mut self, action: text_editor::Action) {
        if !action.is_edit() {
            self.source.perform(action);
        }
    }

    /// Switch Markdown between rendered and source views without changing the underlying text.
    pub(crate) fn show_source(&mut self, source: bool) {
        self.show_source = source;
    }

    /// Present an enclosed file surface, with explicit type and read-only state.
    pub(crate) fn view(&self, c: Colors) -> View<'_> {
        let mut header = row![
            icon("file-text", c.muted, 16),
            muted(self.label, 12, c),
            push()
        ]
        .spacing(10)
        .align_y(alignment::Vertical::Center);
        if self.markdown.is_some() {
            for (label, source) in [("Preview", false), ("Source", true)] {
                header = header.push(btn(
                    label,
                    "",
                    Some(Message::PreviewSource(source)),
                    if self.show_source == source {
                        ButtonKind::Selected
                    } else {
                        ButtonKind::Quiet
                    },
                    c,
                ));
            }
        }
        header = header.push(muted("Read-only", 11, c));
        let body: View<'_> = if let Some(items) = &self.markdown
            && !self.show_source
        {
            let mut settings =
                markdown::Settings::with_text_size(text_size(13), theme(c.bg.r < 0.2));
            settings.style.font = FONT;
            settings.style.inline_code_font = MONO_FONT;
            settings.style.code_block_font = MONO_FONT;
            settings.style.inline_code_color = c.ink;
            settings.style.inline_code_highlight.background = c.sel.into();
            settings.style.link_color = c.accent;
            settings.code_size = text_size(12).into();
            settings.h1_size = text_size(24).into();
            settings.h2_size = text_size(20).into();
            settings.h3_size = text_size(17).into();
            let document = markdown::view_with(items, settings, &DocumentViewer);
            scrollable(container(container(document).padding(24).max_width(860)).center_x(Fill))
                .id("file-document")
                .width(Fill)
                .height(Fill)
                .into()
        } else {
            let editor = text_editor(&self.source)
                .on_action(Message::PreviewAction)
                .font(MONO_FONT)
                .size(text_size(12))
                .padding(18)
                .height(Fill)
                .style(move |_, _| text_editor::Style {
                    background: c.soft.into(),
                    border: Border::default(),
                    placeholder: c.muted,
                    value: c.ink,
                    selection: c.tint,
                });
            if let Some(syntax) = self.syntax {
                editor
                    .highlight(
                        syntax,
                        if c.bg.r < 0.2 {
                            iced::highlighter::Theme::Base16Ocean
                        } else {
                            iced::highlighter::Theme::InspiredGitHub
                        },
                    )
                    .into()
            } else {
                editor.into()
            }
        };
        container(column![container(header).padding([10, 14]), line(c), body])
            .width(Fill)
            .height(Fill)
            .style(move |_| container::Style {
                background: Some(c.soft.into()),
                text_color: Some(c.ink),
                border: Border {
                    color: c.line,
                    width: 1.0,
                    radius: 8.0.into(),
                },
                ..Default::default()
            })
            .into()
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl<'a> markdown::Viewer<'a, Message> for DocumentViewer {
    fn on_link_click(url: markdown::Uri) -> Message {
        Message::OpenPreviewLink(url)
    }

    fn code_block(
        &self,
        settings: markdown::Settings,
        _language: Option<&'a str>,
        _code: &'a str,
        lines: &'a [markdown::Text],
    ) -> View<'a> {
        let content = column(lines.iter().map(|line| {
            rich_text(line.spans(settings.style))
                .font(MONO_FONT)
                .size(settings.code_size)
                .on_link_click(Message::OpenPreviewLink)
                .into()
        }));
        container(scrollable(container(content).padding(14)).direction(
            scrollable::Direction::Horizontal(scrollable::Scrollbar::new().width(5)),
        ))
        .width(Fill)
        .style(|_| container::Style {
            background: Some(rgb(0x20242b).into()),
            text_color: Some(rgb(0xd8dee9)),
            border: Border {
                radius: 6.0.into(),
                ..Default::default()
            },
            ..Default::default()
        })
        .into()
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Map common extensions and special filenames to highlighter tokens; unknown formats stay plain.
fn format_for(path: &str) -> (&'static str, Option<&'static str>) {
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    match name.as_str() {
        "dockerfile" => return ("Dockerfile", Some("Dockerfile")),
        "makefile" | "gnumakefile" => return ("Makefile", Some("Makefile")),
        _ => {}
    }
    match name.rsplit_once('.').map(|(_, extension)| extension) {
        Some("md" | "markdown" | "mdown") => ("Markdown", Some("md")),
        Some("rs") => ("Rust", Some("rs")),
        Some("py" | "pyi") => ("Python", Some("py")),
        Some("js" | "mjs" | "cjs" | "jsx") => ("JavaScript", Some("js")),
        Some("ts" | "tsx") => ("TypeScript", Some("ts")),
        Some("json" | "jsonc") => ("JSON", Some("json")),
        Some("yaml" | "yml") => ("YAML", Some("yaml")),
        Some("toml") => ("TOML", Some("toml")),
        Some("sh" | "bash" | "zsh") => ("Shell", Some("sh")),
        Some("html" | "htm") => ("HTML", Some("html")),
        Some("css" | "scss") => ("CSS", Some("css")),
        Some("sql") => ("SQL", Some("sql")),
        Some("go") => ("Go", Some("go")),
        Some("c" | "h") => ("C", Some("c")),
        Some("cpp" | "hpp" | "cc") => ("C++", Some("cpp")),
        Some("java") => ("Java", Some("java")),
        Some("rb") => ("Ruby", Some("rb")),
        Some("xml" | "svg") => ("XML", Some("xml")),
        _ => ("Plain text", None),
    }
}
