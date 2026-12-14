//! Background runtime observation and reconciliation without interrupting user drafts.

use iced::{Task, widget::text_editor};

use super::{App, Dialog, Message, Page};
use crate::runtime::{Command, Outcome};

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Read authoritative state independently of foreground work, with only one read in flight.
    pub(super) fn poll_catalog(&mut self) -> Task<Message> {
        let Some(runtime) = self.runtime.clone() else {
            return Task::none();
        };
        if self.polling {
            return Task::none();
        }
        self.polling = true;
        let generation = self.catalog_generation;
        Task::perform(
            async move {
                match tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    runtime.execute(Command::Refresh),
                )
                .await
                {
                    Ok(result) => result.map_err(|e| format!("{e:#}")),
                    Err(_) => Err("Runtime status check timed out.".into()),
                }
            },
            move |result| Message::Polled(generation, Box::new(result)),
        )
    }

    /// Merge fresh runtime state while preserving only session-local transcripts and file listings.
    pub(super) fn reconcile(&mut self, mut outcome: Outcome, background: bool) {
        let previous = self.boxes.get(self.selected).map(|b| b.name.clone());
        let checkpoint = if let Some(Dialog::Restore(i)) = self.dialog {
            self.boxes
                .get(self.selected)
                .and_then(|b| b.checkpoints.get(i))
                .map(|c| c.reference.clone())
        } else {
            None
        };
        for b in &mut outcome.boxes {
            if let Some(old) = self.boxes.iter().find(|old| old.name == b.name) {
                b.output = old.output.clone();
                b.events = old.events.clone();
                b.files = old.files.clone();
            }
        }
        if let Some((name, files)) = outcome.files
            && let Some(b) = outcome.boxes.iter_mut().find(|b| b.name == name)
        {
            b.files = files;
        }
        if let Some((name, output)) = outcome.output
            && let Some(b) = outcome.boxes.iter_mut().find(|b| b.name == name)
        {
            b.output.push(output);
            if b.output.len() > 40 {
                b.output.drain(..b.output.len() - 40);
            }
        }
        if let Some((name, activity)) = outcome.activity
            && let Some(b) = outcome.boxes.iter_mut().find(|b| b.name == name)
        {
            b.events.insert(0, activity);
            b.events.truncate(100);
        }
        let select = outcome.selected.as_ref().or(previous.as_ref());
        self.selected = outcome
            .boxes
            .iter()
            .position(|b| Some(&b.name) == select)
            .unwrap_or(0);
        self.boxes = outcome.boxes;
        self.images = outcome.images;
        self.volumes = outcome.volumes;
        if !background {
            self.dialog = None;
        } else if previous.is_some()
            && !self
                .boxes
                .iter()
                .any(|b| Some(&b.name) == previous.as_ref())
        {
            self.dialog = None;
            self.page = Page::Sandboxes;
        } else if let Some(reference) = checkpoint {
            self.dialog = self
                .sandbox()
                .checkpoints
                .iter()
                .position(|c| c.reference == reference)
                .map(Dialog::Restore);
        }
        if !self.guest_available() {
            self.command.clear();
            if self.dialog == Some(Dialog::Connect) {
                self.dialog = None;
            }
        }
        if outcome.selected.is_some() {
            self.page = Page::Overview;
        }
        if self.boxes.is_empty() && !self.page.library() {
            self.page = Page::Sandboxes;
        }
        if let Some((name, file, content)) = outcome.text
            && self
                .boxes
                .get(self.selected)
                .is_some_and(|b| b.name == name)
            && let Some(i) = self.sandbox().files.iter().position(|f| f.0 == file)
        {
            self.editor = text_editor::Content::with_text(&content);
            self.dialog = Some(Dialog::File(i));
        }
        if !background {
            self.notice.clear();
        }
    }
}
