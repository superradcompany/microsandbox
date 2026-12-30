//! Docker archive load/save support.

mod docker;
mod tar_ext;

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

pub use docker::{
    ImageArchiveFormat, ImageLoadOptions, ImageSaveConfig, ImageSaveLayer, ImageSaveRequest,
    LoadedImage, load_archive, load_archive_into, load_archive_with,
    load_archive_with_cancellation, load_archive_with_materialization, save_archive,
    save_docker_archive,
};

pub(crate) use docker::{StagedLayerGuard, cancellable_layer_work_path};
