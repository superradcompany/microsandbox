#[cfg(feature = "local")]
use microsandbox::image as msb_image;
#[cfg(feature = "local")]
use microsandbox::image::{ImageDetail, ImageHandle, ImagePruneOptions, ImagePruneReport};
use napi::bindgen_prelude::*;
use napi_derive::napi;

use crate::error::to_napi_error;
use crate::types::*;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// A lightweight handle to a cached image.
#[napi(js_name = "ImageHandle")]
pub struct JsImageHandle {
    #[cfg(feature = "local")]
    inner: ImageHandle,
}

/// OCI config fields extracted from the database.
#[napi(object)]
pub struct ImageConfigDetail {
    pub digest: String,
    pub env: Vec<String>,
    pub cmd: Option<Vec<String>>,
    pub entrypoint: Option<Vec<String>>,
    pub working_dir: Option<String>,
    pub user: Option<String>,
    pub labels_json: Option<String>,
    pub stop_signal: Option<String>,
}

/// Metadata for a single layer.
#[napi(object)]
pub struct ImageLayerDetail {
    pub diff_id: String,
    pub blob_digest: String,
    pub media_type: Option<String>,
    pub compressed_size_bytes: Option<f64>,
    pub erofs_size_bytes: Option<f64>,
    pub position: i32,
}

/// Full image detail (config + layers + handle metadata).
#[napi(object)]
pub struct ImageDetailJs {
    pub reference: String,
    pub manifest_digest: Option<String>,
    pub architecture: Option<String>,
    pub os: Option<String>,
    pub layer_count: f64,
    pub size_bytes: Option<f64>,
    pub created_at: Option<f64>,
    pub last_used_at: Option<f64>,
    pub config: Option<ImageConfigDetail>,
    pub layers: Vec<ImageLayerDetail>,
}

/// Lightweight image info as returned by `imageList`.
#[napi(object)]
pub struct ImageInfo {
    pub reference: String,
    pub manifest_digest: Option<String>,
    pub architecture: Option<String>,
    pub os: Option<String>,
    pub layer_count: f64,
    pub size_bytes: Option<f64>,
    pub created_at: Option<f64>,
    pub last_used_at: Option<f64>,
}

/// Summary of artifacts removed by `imagePrune`.
#[napi(object)]
pub struct ImagePruneReportJs {
    pub image_refs_removed: u32,
    pub manifests_removed: u32,
    pub layers_removed: u32,
    pub fsmeta_removed: u32,
    pub vmdk_removed: u32,
    pub flat_refs_removed: u32,
    pub flat_blobs_removed: u32,
    pub skipped_in_use: u32,
    pub bytes_reclaimed: Option<f64>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

#[cfg(feature = "local")]
#[napi]
impl JsImageHandle {
    #[napi(getter)]
    pub fn reference(&self) -> String {
        self.inner.reference().to_string()
    }

    #[napi(getter)]
    pub fn size_bytes(&self) -> Option<f64> {
        self.inner.size_bytes().map(|n| n as f64)
    }

    #[napi(getter)]
    pub fn manifest_digest(&self) -> Option<String> {
        self.inner.manifest_digest().map(str::to_string)
    }

    #[napi(getter)]
    pub fn architecture(&self) -> Option<String> {
        self.inner.architecture().map(str::to_string)
    }

    #[napi(getter)]
    pub fn os(&self) -> Option<String> {
        self.inner.os().map(str::to_string)
    }

    #[napi(getter)]
    pub fn layer_count(&self) -> f64 {
        self.inner.layer_count() as f64
    }

    #[napi(getter)]
    pub fn last_used_at(&self) -> Option<f64> {
        opt_datetime_to_ms(&self.inner.last_used_at())
    }

    #[napi(getter)]
    pub fn created_at(&self) -> Option<f64> {
        opt_datetime_to_ms(&self.inner.created_at())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

#[cfg(feature = "local")]
fn resolve_local() -> Result<std::sync::Arc<dyn microsandbox::Context>> {
    let backend = microsandbox::context::configured_context();
    if backend.as_local().is_none() {
        return Err(napi::Error::from_reason(
            "image ops require a local backend".to_string(),
        ));
    }
    Ok(backend)
}

/// Look up a cached image by reference.
#[napi(js_name = "imageGet")]
pub async fn image_get(reference: String) -> Result<JsImageHandle> {
    #[cfg(not(feature = "local"))]
    {
        Err(to_napi_error(microsandbox::MicrosandboxError::local_only(
            microsandbox::Operation::ImageGet,
        )))
    }
    #[cfg(feature = "local")]
    {
        let backend = resolve_local()?;
        let local = backend.as_local().expect("checked above");
        let inner = msb_image::Image::get_local(local, &reference)
            .await
            .map_err(to_napi_error)?;
        Ok(JsImageHandle { inner })
    }
}

/// List all cached images.
#[napi(js_name = "imageList")]
pub async fn image_list() -> Result<Vec<ImageInfo>> {
    #[cfg(not(feature = "local"))]
    {
        Err(to_napi_error(microsandbox::MicrosandboxError::local_only(
            microsandbox::Operation::ImageList,
        )))
    }
    #[cfg(feature = "local")]
    {
        let backend = resolve_local()?;
        let local = backend.as_local().expect("checked above");
        let handles = msb_image::Image::list_local(local)
            .await
            .map_err(to_napi_error)?;
        Ok(handles.iter().map(image_handle_to_info).collect())
    }
}

/// Full inspect (config + layers).
#[napi(js_name = "imageInspect")]
pub async fn image_inspect(reference: String) -> Result<ImageDetailJs> {
    #[cfg(not(feature = "local"))]
    {
        Err(to_napi_error(microsandbox::MicrosandboxError::local_only(
            microsandbox::Operation::ImageInspect,
        )))
    }
    #[cfg(feature = "local")]
    {
        let backend = resolve_local()?;
        let local = backend.as_local().expect("checked above");
        let detail = msb_image::Image::inspect_local(local, &reference)
            .await
            .map_err(to_napi_error)?;
        Ok(image_detail_to_js(detail))
    }
}

/// Remove an image reference. Force permits untagging dependencies while retaining
/// their backing; active storage operations are never bypassed.
#[napi(js_name = "imageRemove")]
pub async fn image_remove(reference: String, force: Option<bool>) -> Result<()> {
    #[cfg(not(feature = "local"))]
    {
        Err(to_napi_error(microsandbox::MicrosandboxError::local_only(
            microsandbox::Operation::ImageRemove,
        )))
    }
    #[cfg(feature = "local")]
    {
        let backend = resolve_local()?;
        let local = backend.as_local().expect("checked above");
        msb_image::Image::remove_local(local, &reference, force.unwrap_or(false))
            .await
            .map_err(to_napi_error)
    }
}

/// Whether this native library supports dangling-only image prune.
#[napi(js_name = "supportsDanglingOnlyImagePrune")]
pub fn supports_dangling_only_image_prune() -> bool {
    true
}

/// Whether this native library supports isolated `cacheDir` image prune.
#[napi(js_name = "supportsCacheDirImagePrune")]
pub fn supports_cache_dir_image_prune() -> bool {
    true
}

/// Remove cached image data that is not used by any sandbox or indexed snapshot.
/// `danglingOnly` removes only manifests with no image reference or pin, and
/// never removes an image reference. `cacheDir` targets an isolated OCI image
/// cache directory instead of the default global cache.
#[napi(js_name = "imagePrune")]
pub async fn image_prune(
    dangling_only: Option<bool>,
    cache_dir: Option<String>,
) -> Result<ImagePruneReportJs> {
    #[cfg(not(feature = "local"))]
    {
        let _ = (dangling_only, cache_dir);
        Err(to_napi_error(microsandbox::MicrosandboxError::local_only(
            microsandbox::Operation::ImagePrune,
        )))
    }
    #[cfg(feature = "local")]
    {
        let cache_dir = match cache_dir.map(std::path::PathBuf::from) {
            Some(path) if path.as_os_str().is_empty() => {
                return Err(to_napi_error(
                    microsandbox::MicrosandboxError::InvalidConfig(
                        "image cache directory must not be empty".into(),
                    ),
                ));
            }
            Some(path) => Some(
                std::path::absolute(&path)
                    .map_err(|e| to_napi_error(microsandbox::MicrosandboxError::Io(e)))?,
            ),
            None => None,
        };
        let backend = resolve_local()?;
        let local = backend.as_local().expect("checked above");
        let options = ImagePruneOptions {
            dangling_only: dangling_only.unwrap_or(false),
            cache_dir,
            ..Default::default()
        };
        msb_image::Image::prune_local_with_options(local, &options)
            .await
            .map(image_prune_report_to_js)
            .map_err(to_napi_error)
    }
}

/// Load images from a local archive (`docker save` tarball or OCI Image
/// Layout) into the image cache. `tag` applies an extra reference to the
/// first image in the archive.
#[napi(js_name = "imageLoad")]
pub fn image_load<'env>(
    env: &'env Env,
    input_path: String,
    tag: Option<String>,
) -> Result<PromiseRaw<'env, Vec<ImageInfo>>> {
    #[cfg(not(feature = "local"))]
    {
        let _ = (input_path, tag);
        env.spawn_future(async move {
            Err(to_napi_error(microsandbox::MicrosandboxError::local_only(
                microsandbox::Operation::ImageLoad,
            )))
        })
    }
    #[cfg(feature = "local")]
    {
        let input_path = crate::path::anchor_local_host_path(&input_path);
        let tags: Vec<String> = tag.into_iter().collect();
        env.spawn_future(async move {
            let input_path = input_path?;
            let backend = resolve_local()?;
            let local = backend.as_local().expect("checked above");
            let handles = msb_image::Image::load_local(local, &input_path, tags)
                .await
                .map_err(to_napi_error)?;
            Ok(handles.iter().map(image_handle_to_info).collect())
        })
    }
}

/// Save cached images to an archive file. `format` selects the layout:
/// `"docker"` (default, loadable with `docker load`) or `"oci"`.
#[napi(js_name = "imageSave")]
pub fn image_save<'env>(
    env: &'env Env,
    references: Vec<String>,
    output_path: String,
    format: Option<String>,
) -> Result<PromiseRaw<'env, ()>> {
    #[cfg(not(feature = "local"))]
    {
        let _ = (references, output_path, format);
        env.spawn_future(async move {
            Err(to_napi_error(microsandbox::MicrosandboxError::local_only(
                microsandbox::Operation::ImageSave,
            )))
        })
    }
    #[cfg(feature = "local")]
    {
        let output_path = crate::path::anchor_local_host_path(&output_path);
        env.spawn_future(async move {
            let output_path = output_path?;
            let format = match format.as_deref().unwrap_or("docker") {
                "docker" => microsandbox::ImageArchiveFormat::Docker,
                "oci" => microsandbox::ImageArchiveFormat::Oci,
                other => {
                    return Err(napi::Error::from_reason(format!(
                        "invalid archive format '{other}': expected 'docker' or 'oci'"
                    )));
                }
            };
            if references.is_empty() {
                return Err(napi::Error::from_reason(
                    "at least one image reference is required".to_string(),
                ));
            }
            let backend = resolve_local()?;
            let local = backend.as_local().expect("checked above");
            msb_image::Image::save_local(local, &references, &output_path, format)
                .await
                .map_err(to_napi_error)
        })
    }
}

#[cfg(feature = "local")]
fn image_handle_to_info(h: &ImageHandle) -> ImageInfo {
    ImageInfo {
        reference: h.reference().to_string(),
        manifest_digest: h.manifest_digest().map(str::to_string),
        architecture: h.architecture().map(str::to_string),
        os: h.os().map(str::to_string),
        layer_count: h.layer_count() as f64,
        size_bytes: h.size_bytes().map(|n| n as f64),
        created_at: opt_datetime_to_ms(&h.created_at()),
        last_used_at: opt_datetime_to_ms(&h.last_used_at()),
    }
}

#[cfg(feature = "local")]
fn image_detail_to_js(d: ImageDetail) -> ImageDetailJs {
    let h = &d.handle;
    let config = d.config.as_ref().map(|c| ImageConfigDetail {
        digest: c.digest.clone(),
        env: c.env.clone(),
        cmd: c.cmd.clone(),
        entrypoint: c.entrypoint.clone(),
        working_dir: c.working_dir.clone(),
        user: c.user.clone(),
        labels_json: c.labels.as_ref().map(|v| v.to_string()),
        stop_signal: c.stop_signal.clone(),
    });
    let layers = d
        .layers
        .iter()
        .map(|l| ImageLayerDetail {
            diff_id: l.diff_id.clone(),
            blob_digest: l.blob_digest.clone(),
            media_type: l.media_type.clone(),
            compressed_size_bytes: l.compressed_size_bytes.map(|n| n as f64),
            erofs_size_bytes: l.erofs_size_bytes.map(|n| n as f64),
            position: l.position,
        })
        .collect();
    ImageDetailJs {
        reference: h.reference().to_string(),
        manifest_digest: h.manifest_digest().map(str::to_string),
        architecture: h.architecture().map(str::to_string),
        os: h.os().map(str::to_string),
        layer_count: h.layer_count() as f64,
        size_bytes: h.size_bytes().map(|n| n as f64),
        created_at: opt_datetime_to_ms(&h.created_at()),
        last_used_at: opt_datetime_to_ms(&h.last_used_at()),
        config,
        layers,
    }
}

#[cfg(feature = "local")]
fn image_prune_report_to_js(report: ImagePruneReport) -> ImagePruneReportJs {
    ImagePruneReportJs {
        image_refs_removed: report.image_refs_removed,
        manifests_removed: report.manifests_removed,
        layers_removed: report.layers_removed,
        fsmeta_removed: report.fsmeta_removed,
        vmdk_removed: report.vmdk_removed,
        flat_refs_removed: report.flat_refs_removed,
        flat_blobs_removed: report.flat_blobs_removed,
        skipped_in_use: report.skipped_in_use,
        bytes_reclaimed: report.bytes_reclaimed.map(|n| n as f64),
    }
}
