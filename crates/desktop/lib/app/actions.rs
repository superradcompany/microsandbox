//! Apply validated dialog actions to the in-memory preview.

use super::{App, Dialog, Page};
use crate::domain::{Checkpoint, Sandbox, Status, VolumeStorage, VolumeSummary};
use crate::preview::sample_files;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Validate and apply the active dialog to the in-memory model.
    ///
    /// Validation failures keep the dialog open and set `error`; successful changes
    /// close it and clear the error. Dialogs without an apply action are ignored.
    pub(crate) fn apply(&mut self) {
        let name = self.name.trim().to_owned();
        match self.dialog {
            Some(Dialog::Configure) => {
                if !self.valid_name(&name) {
                    self.error =
                        "Use a unique name with letters, numbers, hyphens, or underscores.".into();
                    return;
                }
                if self.image.trim().is_empty() {
                    self.error = "Enter an image reference.".into();
                    return;
                }
                let Some(domains) = self.parsed_domains() else {
                    self.error = "Add valid hostnames, separated by commas.".into();
                    return;
                };
                if self.allocated() + self.memory > 6144 {
                    self.error = "Not enough memory. Use less or stop another sandbox.".into();
                    return;
                }
                self.boxes.push(Sandbox {
                    name,
                    image: self.image.trim().into(),
                    status: Status::Running,
                    cpus: self.cpus,
                    memory: self.memory,
                    network: self.network,
                    domains,
                    shared: false,
                    secret: false,
                    ports: vec![],
                    files: sample_files(),
                    checkpoints: vec![],
                    output: vec!["Sandbox ready. Your workspace is /workspace.".into()],
                    events: vec!["Sandbox created".into()],
                });
                self.selected = self.boxes.len() - 1;
                self.page = Page::Overview;
            }
            Some(Dialog::Save) => {
                if name.is_empty() || self.sandbox().checkpoints.iter().any(|c| c.name == name) {
                    self.error = "Give this checkpoint a unique name.".into();
                    return;
                }
                let b = &mut self.boxes[self.selected];
                b.checkpoints.insert(
                    0,
                    Checkpoint {
                        reference: String::new(),
                        name: name.clone(),
                        time: "Just now".into(),
                        files: b.files.clone(),
                    },
                );
                b.events.insert(0, format!("Saved checkpoint “{name}”"));
                self.page = Page::Checkpoints;
            }
            Some(Dialog::Fork | Dialog::Restore(_)) => {
                if !self.valid_name(&name) {
                    self.error = "Choose a unique sandbox name.".into();
                    return;
                }
                if self.allocated() + self.sandbox().memory > 6144 {
                    self.error = "Not enough memory. Stop another sandbox first.".into();
                    return;
                }
                let mut b = self.sandbox().clone();
                if let Some(Dialog::Restore(i)) = self.dialog {
                    b.files = b.checkpoints[i].files.clone();
                }
                b.name = name;
                b.status = Status::Running;
                b.ports.clear();
                b.shared = false;
                b.secret = false;
                b.checkpoints.clear();
                b.events = vec!["Created an independent copy".into()];
                self.boxes.push(b);
                self.selected = self.boxes.len() - 1;
                self.page = Page::Overview;
            }
            Some(Dialog::EditAccess) => {
                let Some(domains) = self.parsed_domains() else {
                    self.error = "Add valid hostnames, separated by commas.".into();
                    return;
                };
                let b = &mut self.boxes[self.selected];
                b.network = self.network;
                b.domains = domains;
                b.shared = self.shared;
                b.secret = self.secret;
                b.events.insert(0, "Updated access settings".into());
            }
            Some(Dialog::File(i)) => self.boxes[self.selected].files[i].1 = self.editor.text(),
            Some(Dialog::NewFile) => {
                if name.is_empty()
                    || matches!(name.as_str(), "." | "..")
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
                    || self.sandbox().files.iter().any(|f| f.0 == name)
                {
                    self.error = "Choose a new filename without slashes or spaces.".into();
                    return;
                }
                self.boxes[self.selected].files.push((name, String::new()));
            }
            Some(Dialog::Port) => {
                let Ok(port) = name.parse::<u16>() else {
                    self.error = "Enter a port from 1 to 65535.".into();
                    return;
                };
                let port = port.to_string();
                if port == "0" || self.boxes.iter().any(|b| b.ports.contains(&port)) {
                    self.error = "Choose an unused port from 1 to 65535.".into();
                    return;
                }
                self.boxes[self.selected].ports.push(port);
            }
            Some(Dialog::NewVolume) => {
                if let Err(error) = self.validate_volume_name(&name) {
                    self.error = error;
                    return;
                }
                self.volumes.push(VolumeSummary {
                    name,
                    used_bytes: 0,
                    storage: VolumeStorage::Directory,
                    capacity_bytes: None,
                });
            }
            Some(Dialog::RemoveImage) => {
                self.images.retain(|(reference, _, _)| reference != &name);
            }
            Some(Dialog::Image) => {
                if name.is_empty() {
                    self.error = "Enter an image reference.".into();
                    return;
                }
                self.images
                    .push((name, "Custom OCI image".into(), "Not downloaded".into()));
            }
            _ => return,
        }
        self.dialog = None;
        self.error.clear();
    }
}
