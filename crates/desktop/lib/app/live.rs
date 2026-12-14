//! Asynchronous runtime dispatch and authoritative result reconciliation.

use iced::{Task, futures::SinkExt};

use super::{App, Dialog, Message, Page};
use crate::domain::Status;
use crate::runtime::{Command, Creation, OperationProgress};

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Intercept runtime-backed actions before the design preview reducer can handle them.
    pub(crate) fn update_live(&mut self, message: &Message) -> Option<Task<Message>> {
        match message {
            Message::VolumeLoaded(generation, result) => {
                self.volume_loaded(*generation, result.clone());
                return Some(Task::none());
            }
            Message::Progress(progress) => {
                if self.busy {
                    self.progress = Some(progress.clone());
                }
                return Some(Task::none());
            }
            Message::ProgressTick => {
                self.progress_tick = (self.progress_tick + 1) % 80;
                return Some(Task::none());
            }
            Message::Poll => return Some(self.poll_catalog()),
            Message::Polled(generation, result) => {
                self.polling = false;
                if *generation == self.catalog_generation {
                    match result.as_ref() {
                        Ok(outcome) => {
                            let was_available = self.guest_available();
                            self.catalog_error = None;
                            self.reconcile(outcome.clone(), true);
                            if !was_available
                                && self.guest_available()
                                && self.page == Page::Files
                                && self.dialog.is_none()
                                && !self.busy
                            {
                                return Some(
                                    self.dispatch(Command::Files(self.sandbox().name.clone())),
                                );
                            }
                        }
                        Err(error) => self.catalog_error = Some(error.clone()),
                    }
                }
                return Some(Task::none());
            }
            Message::Connected(result) => {
                self.busy = false;
                match result {
                    Ok(runtime) => {
                        self.connection = format!("Local runtime {}", env!("CARGO_PKG_VERSION"));
                        self.settings = super::SettingsDraft::new(runtime.settings.values.clone());
                        self.runtime = Some(runtime.clone());
                        return Some(self.dispatch(Command::Refresh));
                    }
                    Err(error) => self.connection = error.clone(),
                }
                return Some(Task::none());
            }
            Message::ObserveSettings => return Some(self.observe_settings()),
            Message::SettingsObserved(generation, result) => {
                self.settings_observing = false;
                if *generation != self.catalog_generation || self.busy {
                    return Some(Task::none());
                }
                match result {
                    Ok(updated) => {
                        self.settings_policy_error = None;
                        if let Some(runtime) = updated {
                            if matches!(self.dialog, Some(Dialog::Recipe | Dialog::Configure)) {
                                let previous = self.settings.saved_values();
                                if self.cpus == u32::from(previous.cpus)
                                    || runtime.settings.origins[&crate::runtime::Setting::Cpus]
                                        == crate::runtime::SettingOrigin::Managed
                                {
                                    self.cpus = u32::from(runtime.settings.values.cpus);
                                }
                                if self.memory == previous.memory
                                    || runtime.settings.origins[&crate::runtime::Setting::Memory]
                                        == crate::runtime::SettingOrigin::Managed
                                {
                                    self.memory = runtime.settings.values.memory;
                                }
                            }
                            self.settings.reconcile(&runtime.settings);
                            self.catalog_generation += 1;
                            self.runtime = Some(runtime.clone());
                        }
                    }
                    Err(error) => self.settings_policy_error = Some(error.clone()),
                }
                return Some(Task::none());
            }
            Message::SettingsLoaded(saved, result) => {
                self.busy = false;
                self.catalog_generation += 1;
                match result {
                    Ok(runtime) => {
                        self.settings_policy_error = None;
                        self.settings = super::SettingsDraft::new(runtime.settings.values.clone());
                        self.settings.feedback = if *saved { "Saved" } else { "Reloaded" }.into();
                        self.runtime = Some(runtime.clone());
                    }
                    Err(error) => {
                        self.settings.feedback = error.clone();
                        return Some(self.observe_settings());
                    }
                }
                return Some(self.poll_catalog());
            }
            Message::Completed(result) => {
                self.busy = false;
                self.progress = None;
                self.catalog_generation += 1;
                match result.as_ref() {
                    Ok(outcome) => {
                        self.catalog_error = None;
                        self.reconcile(outcome.clone(), false);
                        if self.page == Page::Files
                            && self.dialog.is_none()
                            && self.guest_available()
                            && outcome.files.is_none()
                        {
                            return Some(
                                self.dispatch(Command::Files(self.sandbox().name.clone())),
                            );
                        }
                    }
                    Err(error) => {
                        self.error = error.clone();
                        self.notice = error.clone();
                        return Some(self.poll_catalog());
                    }
                }
                return Some(Task::none());
            }
            _ if self.busy => return None,
            Message::Page(Page::Settings) if !self.settings.dirty() && self.runtime.is_some() => {
                self.page = Page::Settings;
                self.dialog = None;
                return Some(self.change_settings(false));
            }
            Message::Refresh => {
                if self.runtime.is_none() {
                    self.busy = true;
                    self.connection = "Connecting to local runtime…".into();
                    return Some(Task::perform(
                        async {
                            crate::runtime::Runtime::connect()
                                .await
                                .map_err(|e| format!("{e:#}"))
                        },
                        Message::Connected,
                    ));
                }
                return Some(self.dispatch(Command::Refresh));
            }
            Message::Pause | Message::Start | Message::Stop | Message::Run => {
                let b = self.boxes.get(self.selected)?;
                let allowed = self.catalog_error.is_none()
                    && match message {
                        Message::Run | Message::Pause => b.status == Status::Running,
                        Message::Start => {
                            matches!(b.status, Status::Stopped | Status::Paused | Status::Crashed)
                        }
                        Message::Stop => matches!(b.status, Status::Running | Status::Paused),
                        _ => false,
                    };
                if !allowed {
                    return Some(self.poll_catalog());
                }
                let name = b.name.clone();
                let command = match message {
                    Message::Pause => Command::Pause(name),
                    Message::Start => Command::Start(name),
                    Message::Stop => Command::Stop(name),
                    _ => {
                        let input = self.command.trim().to_owned();
                        if input.is_empty() {
                            return Some(Task::none());
                        }
                        if input == "clear" {
                            self.boxes[self.selected].output.clear();
                            self.command.clear();
                            return Some(Task::none());
                        }
                        self.boxes[self.selected].output.push(format!("$ {input}"));
                        self.command.clear();
                        Command::Exec(name, input)
                    }
                };
                return Some(self.dispatch(command));
            }
            Message::Page(Page::Files) if !self.boxes.is_empty() => {
                self.page = Page::Files;
                self.dialog = None;
                if !self.guest_available() {
                    self.notice.clear();
                    return Some(Task::none());
                }
                return Some(self.dispatch(Command::Files(self.sandbox().name.clone())));
            }
            Message::Show(Dialog::NewFile | Dialog::File(_)) if !self.guest_available() => {
                self.notice = "Start or resume the sandbox to edit files.".into();
                return Some(Task::none());
            }
            Message::Show(Dialog::File(i)) => {
                let b = self.boxes.get(self.selected)?;
                let file = b.files.get(*i)?;
                return Some(self.dispatch(Command::Read(b.name.clone(), file.0.clone())));
            }
            Message::Show(Dialog::EditAccess | Dialog::Port) => {
                self.notice = "Network rules, shared folders, and ports are set when a sandbox is created. Editing them in place is not supported by this runtime yet.".into();
                return Some(Task::none());
            }
            Message::Show(Dialog::Connect | Dialog::Save | Dialog::Fork)
                if !self.guest_available() =>
            {
                return Some(Task::none());
            }
            Message::Apply => {
                let command = match self.live_draft() {
                    Ok(Some(command)) => command,
                    Ok(None) => return Some(Task::none()),
                    Err(error) => {
                        self.error = error;
                        return Some(Task::none());
                    }
                };
                return Some(self.dispatch(command));
            }
            _ => {}
        }
        None
    }

    /// Validate dialog input without optimistically changing persisted sandbox state.
    fn live_draft(&self) -> Result<Option<Command>, String> {
        if matches!(
            self.dialog,
            Some(Dialog::NewFile | Dialog::File(_) | Dialog::Save | Dialog::Fork)
        ) && !self.guest_available()
        {
            return Err("Start or resume the sandbox before applying these changes. Your draft has been kept.".into());
        }
        let name = self.name.trim().to_owned();
        match self.dialog {
            Some(Dialog::NewVolume) => {
                self.validate_volume_name(&name)?;
                Ok(Some(Command::CreateVolume(name)))
            }
            Some(Dialog::Image) => {
                if name.is_empty() {
                    return Err("Enter an image reference.".into());
                }
                Ok(Some(Command::PullImage(name)))
            }
            Some(Dialog::RemoveImage) => Ok(Some(Command::RemoveImage(name))),
            Some(Dialog::Configure) => {
                if let Some(error) = &self.settings_policy_error {
                    return Err(format!("Cannot verify current configuration: {error}"));
                }
                if !self.valid_name(&name) {
                    return Err("Choose a unique sandbox name using letters, numbers, hyphens, or underscores.".into());
                }
                if self.image.trim().is_empty() {
                    return Err("Enter an image reference.".into());
                }
                if !self.startup.trim().is_empty() {
                    return Err("Startup commands are not supported yet. Run your command in Terminal after creation.".into());
                }
                let domains = self
                    .parsed_domains()
                    .ok_or("Add valid hostnames, separated by commas.")?;
                Ok(Some(Command::Create(Creation {
                    name,
                    image: self.image.trim().into(),
                    cpus: u8::try_from(self.cpus).map_err(|_| "Too many CPUs")?,
                    memory: self.memory,
                    network: self.network,
                    domains,
                })))
            }
            Some(Dialog::Save) => {
                if !self.guest_available() {
                    return Err("Start or resume the sandbox before saving a checkpoint.".into());
                }
                if !crate::runtime::valid_checkpoint_name(&name)
                    || self.sandbox().checkpoints.iter().any(|c| c.name == name)
                {
                    return Err("Choose a unique checkpoint name using letters, numbers, hyphens, underscores, or dots; start with a letter or number and do not end with a dot.".into());
                }
                Ok(Some(Command::Snapshot(self.sandbox().name.clone(), name)))
            }
            Some(Dialog::Fork | Dialog::Restore(_)) => {
                if !self.valid_name(&name) {
                    return Err("Choose a unique sandbox name.".into());
                }
                Ok(Some(if let Some(Dialog::Restore(i)) = self.dialog {
                    Command::Restore(self.sandbox().checkpoints[i].reference.clone(), name)
                } else {
                    Command::Fork(self.sandbox().name.clone(), name)
                }))
            }
            Some(Dialog::NewFile) => Ok(Some(Command::Write(
                self.sandbox().name.clone(),
                name,
                String::new(),
                true,
            ))),
            Some(Dialog::File(i)) => Ok(Some(Command::Write(
                self.sandbox().name.clone(),
                self.sandbox().files[i].0.clone(),
                self.editor.text(),
                false,
            ))),
            _ => Ok(None),
        }
    }

    /// Capture an owned request and serialize mutations while leaving rendering responsive.
    pub(crate) fn dispatch(&mut self, command: Command) -> Task<Message> {
        let Some(runtime) = self.runtime.clone() else {
            self.error = self.connection.clone();
            self.notice = self.connection.clone();
            return Task::none();
        };
        self.busy = true;
        self.catalog_generation += 1;
        self.error.clear();
        self.notice = match &command {
            Command::PullImage(reference) => format!("Pulling {reference}…"),
            Command::RemoveImage(reference) => format!("Deleting {reference}…"),
            Command::CreateVolume(_) => "Creating volume…".into(),
            Command::Create(_) => "Preparing sandbox…".into(),
            Command::Snapshot(..) => "Saving checkpoint…".into(),
            Command::Restore(..) => "Restoring checkpoint…".into(),
            Command::Fork(..) => "Forking sandbox…".into(),
            Command::Start(_) => "Starting sandbox…".into(),
            Command::Stop(_) => "Stopping sandbox…".into(),
            Command::Pause(_) => "Pausing sandbox…".into(),
            Command::Exec(..) => "Running command…".into(),
            Command::Refresh => "Refreshing…".into(),
            Command::Files(_) | Command::Read(..) => "Reading files…".into(),
            Command::Write(..) => "Saving file…".into(),
        };
        let initial = OperationProgress::waiting(self.notice.clone());
        self.progress = Some(initial.clone());
        self.progress_tick = 0;
        Task::run(
            iced::stream::channel(8, async move |mut output| {
                let (sender, mut receiver) = tokio::sync::watch::channel(initial);
                let operation = runtime.execute_with_progress(command, Some(sender));
                tokio::pin!(operation);
                let mut listening = true;
                loop {
                    tokio::select! {
                        result = &mut operation => {
                            let _ = output.send(Message::Completed(Box::new(result.map_err(|e| format!("{e:#}"))))).await;
                            break;
                        }
                        changed = receiver.changed(), if listening => {
                            if changed.is_err() { listening = false; continue; }
                            let progress = receiver.borrow_and_update().clone();
                            if output.send(Message::Progress(progress)).await.is_err() { break; }
                        }
                    }
                }
            }),
            |message| message,
        )
    }
}
