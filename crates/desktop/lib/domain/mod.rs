//! Domain types, independent of the renderer.

mod download;
mod sandbox;

pub(crate) use download::DownloadSource;
mod volume;

pub(crate) use sandbox::{Checkpoint, Network, Sandbox, Status, StatusFilter};

pub(crate) use volume::{
    VolumeContents, VolumeEntry, VolumeEntryKind, VolumeStorage, VolumeSummary, VolumeTarget,
    storage_size,
};
