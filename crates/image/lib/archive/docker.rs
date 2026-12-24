//! Container image archive import/export.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};

use crate::{
    CacheAuthProvenance, CachedImageMetadata, CachedLayerMetadata, Digest, GlobalCache,
    ImageConfig, ImageError, ImageResult, Platform, Reference, Registry, RootfsMaterialization,
    cache::lock::CacheLockGuard,
    erofs::{ErofsEntryKind, ErofsReader},
    path_bytes::{os_str_bytes, os_string_from_vec, path_bytes},
    tar::Compression,
};

use super::tar_ext::TarBuilderExt;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const OCI_CONFIG_MEDIA_TYPE: &str = "application/vnd.oci.image.config.v1+json";
const OCI_MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
const OCI_INDEX_MEDIA_TYPE: &str = "application/vnd.oci.image.index.v1+json";
const OCI_LAYER_MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar";
const OCI_LAYER_GZIP_MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
const OCI_LAYER_ZSTD_MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar+zstd";
const OCI_REF_NAME_ANNOTATION: &str = "org.opencontainers.image.ref.name";
const ARCHIVE_METADATA_MAX_BYTES: u64 = 16 * 1024 * 1024;
const ARCHIVE_LAYER_MAX_BYTES: u64 = 10 * 1024 * 1024 * 1024;
const ARCHIVE_MAX_ENTRY_COUNT: u64 = 1_000_000;
const OCI_INDEX_MAX_DEPTH: usize = 32;
const OCI_INDEX_MAX_COUNT: usize = 1_024;
const CANCELLABLE_LAYER_WORK_PREFIX: &str = "load-layer-";
static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Options for importing image archives.
#[derive(Debug, Clone, Default)]
pub struct ImageLoadOptions {
    /// Extra tags to apply to the first image in the archive.
    pub tags: Vec<String>,
    /// Optional sink for materialization progress events. `None` stays silent.
    pub progress: Option<crate::progress::PullProgressSender>,
}

/// Archive format to use when saving images.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ImageArchiveFormat {
    /// Docker `docker save` compatible archive.
    #[default]
    Docker,
    /// OCI Image Layout archive.
    Oci,
}

/// One loaded image reference and its cached metadata.
#[derive(Debug, Clone)]
pub struct LoadedImage {
    /// Image reference imported into the local cache.
    pub reference: String,
    /// Cached image metadata to persist in the database.
    pub metadata: CachedImageMetadata,
}

/// Image data needed to export a Docker archive.
#[derive(Debug, Clone)]
pub struct ImageSaveRequest {
    /// Image reference to write as a Docker `RepoTags` entry.
    pub reference: String,
    /// Image config fields.
    pub config: ImageSaveConfig,
    /// Raw image config JSON to preserve non-runtime metadata on export.
    pub raw_config_json: String,
    /// Ordered layer list, bottom-to-top.
    pub layers: Vec<ImageSaveLayer>,
}

/// Config fields used when synthesizing an exported Docker image config.
#[derive(Debug, Clone, Default)]
pub struct ImageSaveConfig {
    /// Target architecture.
    pub architecture: Option<String>,
    /// Target OS.
    pub os: Option<String>,
    /// Environment variables.
    pub env: Vec<String>,
    /// Entrypoint.
    pub entrypoint: Option<Vec<String>>,
    /// Command.
    pub cmd: Option<Vec<String>>,
    /// Working directory.
    pub working_dir: Option<String>,
    /// User.
    pub user: Option<String>,
    /// Labels.
    pub labels: BTreeMap<String, String>,
}

/// Layer data used when exporting an image.
#[derive(Debug, Clone)]
pub struct ImageSaveLayer {
    /// Original cached layer diff ID.
    pub diff_id: String,
}

#[derive(Debug)]
struct PreparedLoadedImage {
    warm: bool,
    reference: String,
    metadata: CachedImageMetadata,
}

#[derive(Debug)]
struct PreparedArchiveLoad {
    images: Vec<PreparedLoadedImage>,
    staged_layers: Arc<StagedLayerGuard>,
}

#[derive(Debug)]
struct OciManifestCandidate {
    descriptor: oci_spec::image::Descriptor,
    reference: Option<String>,
    /// Position of this descriptor within the index tree, one entry per level:
    /// the index into `index.json` followed by the index into each nested image
    /// index traversed to reach it. Sorting candidates by `tree_path` restores the
    /// original depth-first order regardless of the level they were resolved at.
    tree_path: Vec<usize>,
}

#[derive(Debug)]
pub(crate) struct StagedLayerGuard {
    paths: HashMap<String, PathBuf>,
    cleanup_on_drop: bool,
}

#[derive(Debug)]
struct LayerBlobInfo {
    digest: String,
    media_type: String,
    size_bytes: u64,
    path: PathBuf,
}

#[derive(Debug, Deserialize)]
struct DockerManifestEntry {
    #[serde(rename = "Config")]
    config: String,
    #[serde(rename = "RepoTags")]
    repo_tags: Option<Vec<String>>,
    #[serde(rename = "Layers")]
    layers: Vec<String>,
}

#[derive(Debug, Serialize)]
struct DockerManifestOut {
    #[serde(rename = "Config")]
    config: String,
    #[serde(rename = "RepoTags")]
    repo_tags: Vec<String>,
    #[serde(rename = "Layers")]
    layers: Vec<String>,
}

#[derive(Debug)]
struct GeneratedLayer {
    diff_id: String,
    hex: String,
    path: PathBuf,
    size: u64,
}

struct DigestingWriter<W> {
    inner: W,
    hasher: Sha256,
    written: u64,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl<W> DigestingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            written: 0,
        }
    }

    fn finish(self) -> (W, String, u64) {
        (
            self.inner,
            hex::encode(self.hasher.finalize()),
            self.written,
        )
    }
}

impl ImageSaveRequest {
    /// Build a save request for `reference` from its cached metadata.
    ///
    /// Extracts `architecture`/`os` from the raw config JSON and carries the
    /// runtime config fields and ordered layer diff IDs over verbatim.
    pub fn from_cached(reference: impl Into<String>, metadata: CachedImageMetadata) -> Self {
        let (architecture, os) = raw_config_platform(&metadata.raw_config_json);

        let layers = metadata
            .layers
            .iter()
            .map(|layer| ImageSaveLayer {
                diff_id: layer.diff_id.clone(),
            })
            .collect();

        let config = metadata.config;
        Self {
            reference: reference.into(),
            config: ImageSaveConfig {
                architecture,
                os,
                env: config.env,
                entrypoint: config.entrypoint,
                cmd: config.cmd,
                working_dir: config.working_dir,
                user: config.user,
                labels: config.labels.into_iter().collect(),
            },
            raw_config_json: metadata.raw_config_json,
            layers,
        }
    }
}

impl StagedLayerGuard {
    fn new() -> Self {
        Self {
            paths: HashMap::new(),
            cleanup_on_drop: true,
        }
    }

    fn track(&mut self, digest: String, path: PathBuf) -> PathBuf {
        if let Some(existing_path) = self.paths.get(&digest) {
            let _ = std::fs::remove_file(&path);
            return existing_path.clone();
        }

        self.paths.insert(digest, path.clone());
        path
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl<W: Write> Write for DigestingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(buf)?;
        self.hasher.update(&buf[..written]);
        self.written += written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl std::ops::Deref for StagedLayerGuard {
    type Target = HashMap<String, PathBuf>;
    fn deref(&self) -> &Self::Target {
        &self.paths
    }
}

impl Drop for StagedLayerGuard {
    fn drop(&mut self) {
        if !self.cleanup_on_drop {
            return;
        }

        for path in self.paths.values() {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl Drop for GeneratedLayer {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Extract `architecture` and `os` from a raw OCI config JSON document.
fn raw_config_platform(raw_config_json: &str) -> (Option<String>, Option<String>) {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(raw_config_json) else {
        return (None, None);
    };

    let architecture = value
        .get("architecture")
        .and_then(serde_json::Value::as_str)
        .map(ToOwned::to_owned);
    let os = value
        .get("os")
        .and_then(serde_json::Value::as_str)
        .map(ToOwned::to_owned);

    (architecture, os)
}

/// Load a Docker image archive into the microsandbox image cache.
///
/// Leases protect the import itself, not the returned [`LoadedImage`] values. For a
/// prune-safe handoff to durable catalog ownership, use [`load_archive_with`] to publish
/// each image before its leases are released, or [`load_archive_into`] with a retained
/// [`GlobalCache::operation`] scope.
pub async fn load_archive(
    cache_dir: &Path,
    input: &Path,
    options: ImageLoadOptions,
) -> ImageResult<Vec<LoadedImage>> {
    let cache = GlobalCache::new_async(cache_dir).await?;
    load_archive_into(&cache, input, options).await
}

/// Import using a caller-owned operation scope, retained through catalog publication.
///
/// Pass a [`GlobalCache::operation`] scope and keep it alive through durable publication.
/// If `cache` is not scoped, the temporary import scope is released when this call returns.
pub async fn load_archive_into(
    cache: &GlobalCache,
    input: &Path,
    options: ImageLoadOptions,
) -> ImageResult<Vec<LoadedImage>> {
    let operation = cache.operation_or_new();
    load_archive_with(&operation, input, options, |_| async { Ok(()) }).await
}

/// Import one reference at a time and await durable publication before releasing its pins.
/// Completed references remain installed if a later reference fails. A caller-supplied
/// operation scope still retains all pins when a larger ownership handoff requires it.
pub async fn load_archive_with<F, Fut>(
    cache: &GlobalCache,
    input: &Path,
    options: ImageLoadOptions,
    publish: F,
) -> ImageResult<Vec<LoadedImage>>
where
    F: FnMut(LoadedImage) -> Fut,
    Fut: std::future::Future<Output = ImageResult<()>>,
{
    load_archive_with_materialization(
        cache,
        input,
        options,
        RootfsMaterialization::Layered,
        publish,
    )
    .await
}

/// Import an archive and prepare the requested rootfs representations before publishing each reference.
/// Uses the same per-reference cache protection as [`load_archive_with`].
pub async fn load_archive_with_materialization<F, Fut>(
    cache: &GlobalCache,
    input: &Path,
    options: ImageLoadOptions,
    materialization: RootfsMaterialization,
    publish: F,
) -> ImageResult<Vec<LoadedImage>>
where
    F: FnMut(LoadedImage) -> Fut,
    Fut: std::future::Future<Output = ImageResult<()>>,
{
    load_archive_with_cancellation(cache, input, options, materialization, None, publish).await
}

/// Import an archive with an optional cancellation flag and a per-image publication callback.
///
/// Setting the flag stops staging at the next layer read and cancels queued layer work.
/// References already published remain installed. A blocking write that has started may finish
/// after cancellation, holding its layer lock until its temporary files are cleaned up.
pub async fn load_archive_with_cancellation<F, Fut>(
    cache: &GlobalCache,
    input: &Path,
    options: ImageLoadOptions,
    materialization: RootfsMaterialization,
    cancel: Option<Arc<AtomicBool>>,
    mut publish: F,
) -> ImageResult<Vec<LoadedImage>>
where
    F: FnMut(LoadedImage) -> Fut,
    Fut: std::future::Future<Output = ImageResult<()>>,
{
    let cache_dir = cache
        .layers_dir()
        .parent()
        .expect("cache layers have a parent")
        .to_path_buf();
    let input = input.to_path_buf();
    let progress = options.progress.clone();
    let worker_cache = cache.clone();
    let worker_dir = cache_dir.clone();
    let worker_input = input.clone();
    let worker_options = options.clone();
    let worker_cancel = cancel.clone();
    let prepared = tokio::task::spawn_blocking(move || {
        sweep_stale_load_files(&worker_cache);
        prepare_archive(
            &worker_dir,
            &worker_input,
            worker_options,
            true,
            worker_cancel.as_deref(),
        )
    })
    .await
    .map_err(std::io::Error::other)??;
    let PreparedArchiveLoad {
        images,
        mut staged_layers,
    } = prepared;
    let mut refreshed = HashMap::new();
    let mut loaded = Vec::with_capacity(images.len());
    for mut image in images {
        let operation = cache.operation_or_new();
        if let Some(metadata) = refreshed.remove(&image.reference) {
            image.metadata = metadata;
            image.warm = false;
        }
        let reference: Reference = image.reference.parse().map_err(|error| {
            ImageError::ManifestParse(format!("invalid image reference: {error}"))
        })?;
        let mut paths = operation.metadata_paths(&image.metadata)?;
        paths.push(operation.image_metadata_path(&reference));
        operation.lease_paths_async(paths).await?;
        // Warm preparation is optimistic. Once admitted, a cache miss must restage the
        // supplied archive, never turn an offline import into a registry download.
        let missing = image.metadata.layers.iter().any(|layer| {
            !staged_layers.contains_key(&layer.digest)
                && layer
                    .diff_id
                    .parse()
                    .is_ok_and(|id| !operation.is_layer_materialized(&id))
        });
        if missing {
            let directory = cache_dir.clone();
            let source = input.clone();
            let retry_options = options.clone();
            let retry_cancel = cancel.clone();
            let prepared = tokio::task::spawn_blocking(move || {
                prepare_archive(
                    &directory,
                    &source,
                    retry_options,
                    false,
                    retry_cancel.as_deref(),
                )
            })
            .await
            .map_err(std::io::Error::other)??;
            staged_layers = prepared.staged_layers;
            refreshed = prepared
                .images
                .into_iter()
                .map(|image| (image.reference, image.metadata))
                .collect();
            image.warm = false;
            image.metadata = refreshed
                .remove(&image.reference)
                .ok_or_else(|| ImageError::ManifestParse("archive changed during import".into()))?;
            operation
                .lease_paths_async(operation.metadata_paths(&image.metadata)?)
                .await?;
        }
        let registry = Registry::new(Platform::host_linux(), operation.clone())?;
        registry
            .materialize_cached_rootfs(
                &reference,
                &image.metadata,
                false,
                materialization,
                Some(staged_layers.clone()),
                progress.clone(),
                cancel.clone(),
            )
            .await?;
        if !image.warm {
            operation
                .write_image_metadata_with_provenance_async(
                    &reference,
                    &image.metadata,
                    CacheAuthProvenance::LocalArchive,
                )
                .await?;
        }
        let image = LoadedImage {
            reference: image.reference,
            metadata: image.metadata,
        };
        publish(image.clone()).await?;
        loaded.push(image);
    }
    Ok(loaded)
}

/// Save images as a Docker-compatible image archive.
pub fn save_docker_archive(
    cache: &GlobalCache,
    output: &Path,
    images: &[ImageSaveRequest],
) -> ImageResult<()> {
    save_archive(cache, output, images, ImageArchiveFormat::Docker)
}

/// Save images as a container image archive.
pub fn save_archive(
    cache: &GlobalCache,
    output: &Path,
    images: &[ImageSaveRequest],
    format: ImageArchiveFormat,
) -> ImageResult<()> {
    let mut paths = Vec::new();
    for image in images {
        paths.push(
            cache.image_metadata_path(
                &image
                    .reference
                    .parse::<Reference>()
                    .map_err(|error| ImageError::ManifestParse(error.to_string()))?,
            ),
        );
        for layer in &image.layers {
            paths.push(cache.layer_erofs_path(&layer.diff_id.parse()?));
        }
    }
    let _leases = cache.lease_paths(paths)?;
    match format {
        ImageArchiveFormat::Docker => save_docker_archive_inner(cache, output, images),
        ImageArchiveFormat::Oci => save_oci_archive_inner(cache, output, images),
    }
}

fn save_docker_archive_inner(
    cache: &GlobalCache,
    output: &Path,
    images: &[ImageSaveRequest],
) -> ImageResult<()> {
    if images.is_empty() {
        return Err(ImageError::ManifestParse(
            "at least one image reference is required".into(),
        ));
    }

    let mut generated_layers: HashMap<String, GeneratedLayer> = HashMap::new();
    let mut appended_layers: HashSet<String> = HashSet::new();
    let mut manifest_entries = Vec::with_capacity(images.len());
    let mut config_entries = Vec::with_capacity(images.len());

    for image in images {
        let mut layer_paths = Vec::with_capacity(image.layers.len());
        let mut regenerated_diff_ids = Vec::with_capacity(image.layers.len());

        for layer in &image.layers {
            let generated = match generated_layers.get(&layer.diff_id) {
                Some(generated) => generated,
                None => {
                    let generated = generate_layer_tar(cache, layer)?;
                    generated_layers.insert(layer.diff_id.clone(), generated);
                    generated_layers.get(&layer.diff_id).unwrap()
                }
            };

            regenerated_diff_ids.push(generated.diff_id.clone());
            layer_paths.push(format!("{}/layer.tar", generated.hex));
        }

        let config_bytes =
            docker_config_json(&image.config, &image.raw_config_json, &regenerated_diff_ids)?;
        let config_hex = sha256_hex(&config_bytes);
        let config_name = format!("{config_hex}.json");

        config_entries.push((config_name.clone(), config_bytes));

        manifest_entries.push(DockerManifestOut {
            config: config_name,
            repo_tags: vec![image.reference.clone()],
            layers: layer_paths,
        });
    }

    let manifest_bytes = serde_json::to_vec_pretty(&manifest_entries)
        .map_err(|e| ImageError::ConfigParse(format!("serialize docker manifest: {e}")))?;

    // Stage every generated layer before creating the destination so a missing or
    // corrupt cache entry cannot truncate an existing archive.
    let result = (|| -> ImageResult<()> {
        let output_file = File::create(output).map_err(|e| ImageError::Cache {
            path: output.to_path_buf(),
            source: e,
        })?;
        let mut archive = tar::Builder::new(BufWriter::new(output_file));
        append_bytes(&mut archive, "manifest.json", &manifest_bytes)?;

        for (config_name, config_bytes) in config_entries {
            append_bytes(&mut archive, &config_name, &config_bytes)?;
        }

        for image in images {
            for layer in &image.layers {
                let generated = generated_layers.get(&layer.diff_id).ok_or_else(|| {
                    ImageError::ManifestParse(format!("missing generated layer {}", layer.diff_id))
                })?;
                if appended_layers.insert(generated.hex.clone()) {
                    append_layer_entries(&mut archive, generated)?;
                }
            }
        }

        archive.finish().map_err(ImageError::Io)?;
        Ok(())
    })();

    result
}

fn save_oci_archive_inner(
    cache: &GlobalCache,
    output: &Path,
    images: &[ImageSaveRequest],
) -> ImageResult<()> {
    if images.is_empty() {
        return Err(ImageError::ManifestParse(
            "at least one image reference is required".into(),
        ));
    }

    let mut generated_layers: HashMap<String, GeneratedLayer> = HashMap::new();
    let mut appended_metadata_blobs: HashSet<String> = HashSet::new();
    let mut appended_layer_blobs: HashSet<String> = HashSet::new();
    let mut layer_blob_order = Vec::new();
    let mut metadata_blobs = Vec::new();
    let mut index_manifests = Vec::with_capacity(images.len());

    for image in images {
        let mut layer_descriptors = Vec::with_capacity(image.layers.len());
        let mut regenerated_diff_ids = Vec::with_capacity(image.layers.len());

        for layer in &image.layers {
            let generated = match generated_layers.get(&layer.diff_id) {
                Some(generated) => generated,
                None => {
                    let generated = generate_layer_tar(cache, layer)?;
                    generated_layers.insert(layer.diff_id.clone(), generated);
                    generated_layers.get(&layer.diff_id).unwrap()
                }
            };

            regenerated_diff_ids.push(generated.diff_id.clone());
            if appended_layer_blobs.insert(generated.hex.clone()) {
                layer_blob_order.push(layer.diff_id.clone());
            }
            layer_descriptors.push(serde_json::json!({
                "mediaType": OCI_LAYER_MEDIA_TYPE,
                "digest": generated.diff_id,
                "size": generated.size,
            }));
        }

        let config_bytes =
            docker_config_json(&image.config, &image.raw_config_json, &regenerated_diff_ids)?;
        let config_hex = sha256_hex(&config_bytes);
        if appended_metadata_blobs.insert(config_hex.clone()) {
            metadata_blobs.push((config_hex.clone(), config_bytes.clone()));
        }

        let manifest_bytes = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST_MEDIA_TYPE,
            "config": {
                "mediaType": OCI_CONFIG_MEDIA_TYPE,
                "digest": format!("sha256:{config_hex}"),
                "size": config_bytes.len(),
            },
            "layers": layer_descriptors,
        }))
        .map_err(|e| ImageError::ManifestParse(format!("serialize OCI manifest: {e}")))?;
        let manifest_hex = sha256_hex(&manifest_bytes);
        if appended_metadata_blobs.insert(manifest_hex.clone()) {
            metadata_blobs.push((manifest_hex.clone(), manifest_bytes.clone()));
        }

        index_manifests.push(serde_json::json!({
            "mediaType": OCI_MANIFEST_MEDIA_TYPE,
            "digest": format!("sha256:{manifest_hex}"),
            "size": manifest_bytes.len(),
            "platform": {
                "architecture": image.config.architecture.as_deref().unwrap_or("amd64"),
                "os": image.config.os.as_deref().unwrap_or("linux"),
            },
            "annotations": {
                (OCI_REF_NAME_ANNOTATION): image.reference.clone(),
            },
        }));
    }

    let index_bytes = serde_json::to_vec_pretty(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": OCI_INDEX_MEDIA_TYPE,
        "manifests": index_manifests,
    }))
    .map_err(|e| ImageError::ManifestParse(format!("serialize OCI index: {e}")))?;

    // Stage every generated layer before creating the destination so a missing or
    // corrupt cache entry cannot truncate an existing archive.
    let result = (|| -> ImageResult<()> {
        let output_file = File::create(output).map_err(|e| ImageError::Cache {
            path: output.to_path_buf(),
            source: e,
        })?;
        let mut archive = tar::Builder::new(BufWriter::new(output_file));
        append_bytes(
            &mut archive,
            "oci-layout",
            br#"{"imageLayoutVersion":"1.0.0"}"#,
        )?;
        append_bytes(&mut archive, "index.json", &index_bytes)?;
        append_directory(&mut archive, "blobs")?;
        append_directory(&mut archive, "blobs/sha256")?;

        for (hex, bytes) in metadata_blobs {
            append_blob_bytes(&mut archive, &hex, &bytes)?;
        }

        for diff_id in layer_blob_order {
            let generated = generated_layers.get(&diff_id).ok_or_else(|| {
                ImageError::ManifestParse(format!("missing generated layer {diff_id}"))
            })?;
            append_blob_file(
                &mut archive,
                &generated.hex,
                &generated.path,
                generated.size,
            )?;
        }

        archive.finish().map_err(ImageError::Io)?;
        Ok(())
    })();

    result
}

#[cfg(test)]
fn load_archive_blocking(
    cache_dir: &Path,
    input: &Path,
    options: ImageLoadOptions,
) -> ImageResult<PreparedArchiveLoad> {
    prepare_archive(cache_dir, input, options, true, None)
}

fn prepare_archive(
    cache_dir: &Path,
    input: &Path,
    options: ImageLoadOptions,
    use_cache: bool,
    cancel: Option<&AtomicBool>,
) -> ImageResult<PreparedArchiveLoad> {
    // A `docker save` archive carries a `manifest.json` (and often an `oci-layout` compat shim). Prefer the Docker path when `manifest.json` is present: it derives the image
    // name from `RepoTags` and handles the layer layout that `docker save` actually writes. The OCI path is for archives that ship only an OCI layout.
    if let Some(manifest_json) = read_archive_entry(input, "manifest.json")? {
        let manifest: Vec<DockerManifestEntry> = serde_json::from_slice(&manifest_json)
            .map_err(|e| ImageError::ManifestParse(format!("docker manifest.json: {e}")))?;
        return prepare_docker_archive(cache_dir, input, options, manifest, use_cache, cancel);
    }

    if read_archive_entry(input, "oci-layout")?.is_some() {
        return prepare_oci_archive(cache_dir, input, options, use_cache, cancel);
    }

    Err(ImageError::ManifestParse(
        "archive missing manifest.json or oci-layout".into(),
    ))
}

fn prepare_docker_archive(
    cache_dir: &Path,
    input: &Path,
    options: ImageLoadOptions,
    manifest: Vec<DockerManifestEntry>,
    use_cache: bool,
    cancel: Option<&AtomicBool>,
) -> ImageResult<PreparedArchiveLoad> {
    let cache = GlobalCache::new(cache_dir)?;
    if manifest.is_empty() {
        return Err(ImageError::ManifestParse(
            "docker archive manifest is empty".into(),
        ));
    }

    let required_configs = manifest
        .iter()
        .map(|image| image.config.clone())
        .collect::<HashSet<_>>();
    let required_layers = manifest
        .iter()
        .flat_map(|image| image.layers.iter().cloned())
        .collect::<HashSet<_>>();

    // A known reference with matching config and ordered diff IDs can reuse its verified
    // EROFS layers. The materializer builds any missing outputs for the requested layout.
    'early_gate: {
        if !use_cache {
            break 'early_gate;
        }
        let config_blobs = read_archive_entries(input, &required_configs)?;
        let mut early_images = Vec::new();
        for (image_index, image) in manifest.iter().enumerate() {
            let Some(config_bytes) = config_blobs.get(&image.config) else {
                break 'early_gate;
            };
            let (_, diff_ids) = ImageConfig::parse(config_bytes)?;
            if diff_ids.len() != image.layers.len() {
                break 'early_gate;
            }
            let config_digest = format!("sha256:{}", sha256_hex(config_bytes));

            let mut refs = image
                .repo_tags
                .clone()
                .unwrap_or_default()
                .into_iter()
                .filter(|tag| tag != "<none>:<none>")
                .collect::<Vec<_>>();
            if image_index == 0 {
                refs.extend(options.tags.iter().cloned());
            }
            refs.sort();
            refs.dedup();
            if refs.is_empty() {
                break 'early_gate;
            }

            // Every target must already be reusable and describe the same image.
            let mut cached = Vec::<PreparedLoadedImage>::new();
            for reference in &refs {
                let Ok(parsed) = reference.parse::<Reference>() else {
                    break 'early_gate;
                };
                let Some(metadata) = cache.read_image_entry(&parsed)? else {
                    break 'early_gate;
                };
                if !metadata.pull_auth.allows_unauthenticated_cache_hit()
                    || metadata.metadata.config_digest != config_digest
                    || !metadata
                        .metadata
                        .layers
                        .iter()
                        .map(|layer| &layer.diff_id)
                        .eq(&diff_ids)
                    || cached.first().is_some_and(|first| {
                        first.metadata.manifest_digest != metadata.metadata.manifest_digest
                    })
                {
                    break 'early_gate;
                }
                cached.push(PreparedLoadedImage {
                    reference: reference.clone(),
                    metadata: metadata.metadata,
                    warm: true,
                });
            }
            if cached[0]
                .metadata
                .manifest_digest
                .parse::<Digest>()
                .is_err()
            {
                break 'early_gate;
            }
            let mut layers_present = true;
            for diff_id_str in &diff_ids {
                let Ok(diff_id) = diff_id_str.parse::<crate::Digest>() else {
                    layers_present = false;
                    break;
                };
                if !crate::cache::is_valid_erofs_artifact(&cache.layer_erofs_path(&diff_id)) {
                    layers_present = false;
                    break;
                }
            }
            if !layers_present {
                break 'early_gate;
            }

            early_images.extend(cached);
        }
        if !archive_contains_entries(input, &required_layers)? {
            break 'early_gate;
        }
        return Ok(PreparedArchiveLoad {
            images: early_images,
            staged_layers: Arc::new(StagedLayerGuard::new()),
        });
    }

    let file = File::open(input).map_err(|e| ImageError::Cache {
        path: input.to_path_buf(),
        source: e,
    })?;
    let mut archive = tar::Archive::new(file);
    let mut configs: HashMap<String, Vec<u8>> = HashMap::new();
    let mut layers: HashMap<String, LayerBlobInfo> = HashMap::new();
    let mut staged_layers = StagedLayerGuard::new();
    let mut temp_counter = 0u64;
    let mut entry_count = 0u64;

    for entry in archive.entries().map_err(ImageError::Io)? {
        let mut entry = entry.map_err(ImageError::Io)?;
        entry_count += 1;
        enforce_archive_entry_count(entry_count)?;
        let path = normalized_archive_path(&entry)?;

        if required_configs.contains(&path) {
            let data = read_entry_to_vec(&mut entry, &path, ARCHIVE_METADATA_MAX_BYTES)?;
            configs.insert(path, data);
            continue;
        }

        if required_layers.contains(&path) {
            let mut info = extract_layer_blob(&cache, &path, &mut entry, temp_counter, cancel)?;
            temp_counter += 1;
            info.path = staged_layers.track(info.digest.clone(), info.path);
            verify_docker_layer_path_digest(&path, &info.digest)?;
            layers.insert(path, info);
            continue;
        }
    }

    let mut loaded = Vec::new();
    for (image_index, image) in manifest.into_iter().enumerate() {
        let config_bytes = configs.get(&image.config).ok_or_else(|| {
            ImageError::ConfigParse(format!("docker archive missing config {}", image.config))
        })?;
        let (config, diff_ids) = ImageConfig::parse(config_bytes)?;

        if diff_ids.len() != image.layers.len() {
            return Err(ImageError::ManifestParse(format!(
                "layer count mismatch: config has {} diff_ids but archive manifest has {} layers",
                diff_ids.len(),
                image.layers.len()
            )));
        }

        let config_digest = format!("sha256:{}", sha256_hex(config_bytes));
        let mut layer_metadata = Vec::with_capacity(image.layers.len());
        let mut manifest_layers = Vec::with_capacity(image.layers.len());

        for (position, layer_path) in image.layers.iter().enumerate() {
            let layer = layers.get(layer_path).ok_or_else(|| {
                ImageError::ManifestParse(format!("docker archive missing layer {layer_path}"))
            })?;
            let diff_id = diff_ids[position].clone();
            layer_metadata.push(CachedLayerMetadata {
                digest: layer.digest.clone(),
                media_type: Some(layer.media_type.clone()),
                size_bytes: Some(layer.size_bytes),
                diff_id,
            });
            manifest_layers.push(serde_json::json!({
                "mediaType": layer.media_type,
                "digest": layer.digest,
                "size": layer.size_bytes,
            }));
        }

        let manifest_bytes = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST_MEDIA_TYPE,
            "config": {
                "mediaType": OCI_CONFIG_MEDIA_TYPE,
                "digest": config_digest,
                "size": config_bytes.len(),
            },
            "layers": manifest_layers,
        }))
        .map_err(|e| ImageError::ManifestParse(format!("serialize manifest: {e}")))?;
        let manifest_digest = format!("sha256:{}", sha256_hex(&manifest_bytes));

        let metadata = CachedImageMetadata {
            manifest_digest,
            config_digest,
            raw_manifest_json: json_bytes_to_string(&manifest_bytes, "docker manifest")?,
            raw_config_json: json_bytes_to_string(config_bytes, "docker config")?,
            config,
            layers: layer_metadata,
        };

        let mut refs = image
            .repo_tags
            .unwrap_or_default()
            .into_iter()
            .filter(|tag| tag != "<none>:<none>")
            .collect::<Vec<_>>();

        if image_index == 0 {
            refs.extend(options.tags.iter().cloned());
        }

        refs.sort();
        refs.dedup();

        if refs.is_empty() {
            return Err(ImageError::ManifestParse(
                "docker archive image has no tags; pass --tag to name it".into(),
            ));
        }

        for reference in refs {
            let _: Reference = reference.parse().map_err(|e| {
                ImageError::ManifestParse(format!("invalid image reference {reference}: {e}"))
            })?;
            loaded.push(PreparedLoadedImage {
                reference,
                metadata: metadata.clone(),
                warm: false,
            });
        }
    }

    Ok(PreparedArchiveLoad {
        images: loaded,
        staged_layers: Arc::new(staged_layers),
    })
}

#[cfg(test)]
fn load_oci_archive_blocking(
    cache_dir: &Path,
    input: &Path,
    options: ImageLoadOptions,
) -> ImageResult<PreparedArchiveLoad> {
    prepare_oci_archive(cache_dir, input, options, true, None)
}

fn prepare_oci_archive(
    cache_dir: &Path,
    input: &Path,
    options: ImageLoadOptions,
    use_cache: bool,
    cancel: Option<&AtomicBool>,
) -> ImageResult<PreparedArchiveLoad> {
    let cache = GlobalCache::new(cache_dir)?;
    let layout_json = read_archive_entry(input, "oci-layout")?
        .ok_or_else(|| ImageError::ManifestParse("OCI layout missing oci-layout".into()))?;
    serde_json::from_slice::<oci_spec::image::OciLayout>(&layout_json)
        .map_err(|e| ImageError::ManifestParse(format!("oci-layout: {e}")))?;

    let index_json = read_archive_entry(input, "index.json")?
        .ok_or_else(|| ImageError::ManifestParse("OCI layout missing index.json".into()))?;
    let index: oci_spec::image::ImageIndex = serde_json::from_slice(&index_json)
        .map_err(|e| ImageError::ManifestParse(format!("OCI index.json: {e}")))?;
    let manifest_candidates = resolve_oci_manifest_candidates(input, index.manifests())?;
    if manifest_candidates.is_empty() {
        return Err(ImageError::ManifestParse(
            "OCI layout contains no image manifests for the host platform".into(),
        ));
    }

    let manifest_paths = manifest_candidates
        .iter()
        .map(|candidate| blob_path_from_digest(candidate.descriptor.digest().as_ref()))
        .collect::<ImageResult<HashSet<_>>>()?;
    let manifest_blobs = read_archive_entries(input, &manifest_paths)?;
    let mut manifests = Vec::with_capacity(manifest_candidates.len());
    let mut required_configs = HashSet::new();
    let mut required_layers = HashSet::new();

    for candidate in manifest_candidates {
        let descriptor = &candidate.descriptor;
        let manifest_path = blob_path_from_digest(descriptor.digest().as_ref())?;
        let manifest_bytes = manifest_blobs.get(&manifest_path).ok_or_else(|| {
            ImageError::ManifestParse(format!("OCI layout missing manifest blob {manifest_path}"))
        })?;
        verify_descriptor_blob(descriptor, manifest_bytes)?;
        let manifest: oci_spec::image::ImageManifest = serde_json::from_slice(manifest_bytes)
            .map_err(|e| ImageError::ManifestParse(format!("OCI image manifest: {e}")))?;

        required_configs.insert(blob_path_from_digest(manifest.config().digest().as_ref())?);
        for layer in manifest.layers() {
            required_layers.insert(blob_path_from_digest(layer.digest().as_ref())?);
        }
        manifests.push((candidate, manifest, manifest_bytes.clone()));
    }

    // Skip staging layer blobs when the verified EROFS inputs are already cached.
    //
    // A warm load only reuses already accessible references. Check the small
    // manifest and config blobs and leave existing metadata and provenance intact.
    // A new reference or any cache miss requires the full archive payload.
    'early_gate: {
        if !use_cache {
            break 'early_gate;
        }
        let config_blobs = read_archive_entries(input, &required_configs)?;
        let mut early_images = Vec::new();
        for (image_index, (candidate, manifest, manifest_bytes)) in manifests.iter().enumerate() {
            let config_path = blob_path_from_digest(manifest.config().digest().as_ref())?;
            let Some(config_bytes) = config_blobs.get(&config_path) else {
                break 'early_gate;
            };
            verify_descriptor_blob(manifest.config(), config_bytes)?;
            let (_, diff_ids) = ImageConfig::parse(config_bytes)?;
            if diff_ids.len() != manifest.layers().len() {
                break 'early_gate;
            }
            let manifest_digest_str = format!("sha256:{}", sha256_hex(manifest_bytes));
            for diff_id in diff_ids {
                let Ok(diff_id) = diff_id.parse::<Digest>() else {
                    break 'early_gate;
                };
                if !cache.is_layer_materialized(&diff_id) {
                    break 'early_gate;
                }
            }

            let mut refs = candidate.reference.clone().into_iter().collect::<Vec<_>>();
            if image_index == 0 {
                refs.extend(options.tags.iter().cloned());
            }
            refs.sort();
            refs.dedup();
            if refs.is_empty() {
                break 'early_gate;
            }
            for reference in refs {
                let Ok(parsed_ref) = reference.parse::<Reference>() else {
                    break 'early_gate;
                };
                let Some(metadata) = cache.read_image_entry(&parsed_ref)? else {
                    break 'early_gate;
                };
                if metadata.metadata.manifest_digest != manifest_digest_str
                    || !metadata.pull_auth.allows_unauthenticated_cache_hit()
                {
                    break 'early_gate;
                }
                early_images.push(PreparedLoadedImage {
                    reference,
                    metadata: metadata.metadata,
                    warm: true,
                });
            }
        }
        if !archive_contains_entries(input, &required_layers)? {
            break 'early_gate;
        }
        return Ok(PreparedArchiveLoad {
            images: early_images,
            staged_layers: Arc::new(StagedLayerGuard::new()),
        });
    }

    // Full path: some layer (or fsmeta/VMDK) is missing — stage every layer blob so
    // the materialize step can build what isn't cached.
    let file = File::open(input).map_err(|e| ImageError::Cache {
        path: input.to_path_buf(),
        source: e,
    })?;
    let mut archive = tar::Archive::new(file);
    let mut configs: HashMap<String, Vec<u8>> = HashMap::new();
    let mut layers: HashMap<String, LayerBlobInfo> = HashMap::new();
    let mut staged_layers = StagedLayerGuard::new();
    let mut temp_counter = 0u64;
    let mut entry_count = 0u64;

    for entry in archive.entries().map_err(ImageError::Io)? {
        let mut entry = entry.map_err(ImageError::Io)?;
        entry_count += 1;
        enforce_archive_entry_count(entry_count)?;
        let path = normalized_archive_path(&entry)?;

        if required_configs.contains(&path) {
            let data = read_entry_to_vec(&mut entry, &path, ARCHIVE_METADATA_MAX_BYTES)?;
            configs.insert(path, data);
            continue;
        }

        if required_layers.contains(&path) {
            let mut info = extract_layer_blob(&cache, &path, &mut entry, temp_counter, cancel)?;
            temp_counter += 1;
            info.path = staged_layers.track(info.digest.clone(), info.path);
            layers.insert(path, info);
            continue;
        }
    }

    let mut loaded = Vec::new();
    for (image_index, (candidate, manifest, manifest_bytes)) in manifests.into_iter().enumerate() {
        let config_path = blob_path_from_digest(manifest.config().digest().as_ref())?;
        let config_bytes = configs.get(&config_path).ok_or_else(|| {
            ImageError::ConfigParse(format!("OCI layout missing config blob {config_path}"))
        })?;
        verify_descriptor_blob(manifest.config(), config_bytes)?;
        let (config, diff_ids) = ImageConfig::parse(config_bytes)?;

        if diff_ids.len() != manifest.layers().len() {
            return Err(ImageError::ManifestParse(format!(
                "layer count mismatch: config has {} diff_ids but OCI manifest has {} layers",
                diff_ids.len(),
                manifest.layers().len()
            )));
        }

        let mut layer_metadata = Vec::with_capacity(manifest.layers().len());
        for (position, layer_descriptor) in manifest.layers().iter().enumerate() {
            let layer_path = blob_path_from_digest(layer_descriptor.digest().as_ref())?;
            let layer = layers.get(&layer_path).ok_or_else(|| {
                ImageError::ManifestParse(format!("OCI layout missing layer blob {layer_path}"))
            })?;
            verify_layer_descriptor(layer_descriptor, layer)?;
            layer_metadata.push(CachedLayerMetadata {
                digest: layer.digest.clone(),
                media_type: Some(layer.media_type.clone()),
                size_bytes: Some(layer.size_bytes),
                diff_id: diff_ids[position].clone(),
            });
        }

        let metadata = CachedImageMetadata {
            manifest_digest: format!("sha256:{}", sha256_hex(&manifest_bytes)),
            config_digest: manifest.config().digest().to_string(),
            raw_manifest_json: json_bytes_to_string(&manifest_bytes, "OCI manifest")?,
            raw_config_json: json_bytes_to_string(config_bytes, "OCI config")?,
            config,
            layers: layer_metadata,
        };

        let mut refs = candidate.reference.into_iter().collect::<Vec<_>>();

        if image_index == 0 {
            refs.extend(options.tags.iter().cloned());
        }

        refs.sort();
        refs.dedup();

        if refs.is_empty() {
            return Err(ImageError::ManifestParse(
                "OCI layout image has no ref.name annotation; pass --tag to name it".into(),
            ));
        }

        for reference in refs {
            let _: Reference = reference.parse().map_err(|e| {
                ImageError::ManifestParse(format!("invalid image reference {reference}: {e}"))
            })?;
            loaded.push(PreparedLoadedImage {
                reference,
                metadata: metadata.clone(),
                warm: false,
            });
        }
    }

    Ok(PreparedArchiveLoad {
        images: loaded,
        staged_layers: Arc::new(staged_layers),
    })
}

fn read_archive_entry(input: &Path, wanted_path: &str) -> ImageResult<Option<Vec<u8>>> {
    let file = File::open(input).map_err(|e| ImageError::Cache {
        path: input.to_path_buf(),
        source: e,
    })?;
    let mut archive = tar::Archive::new(file);
    let mut entry_count = 0u64;

    // `entries_with_seek` skips over each entry's data via the header size field instead of reading through it. In an OCI `docker save` tar the metadata sits at the tail
    // (after the blobs), so this reaches it in O(headers) rather than a full read of every layer blob.
    for entry in archive.entries_with_seek().map_err(ImageError::Io)? {
        let mut entry = entry.map_err(ImageError::Io)?;
        entry_count += 1;
        enforce_archive_entry_count(entry_count)?;
        let path = normalized_archive_path(&entry)?;
        if path != wanted_path {
            continue;
        }

        let data = read_entry_to_vec(&mut entry, &path, ARCHIVE_METADATA_MAX_BYTES)?;
        return Ok(Some(data));
    }

    Ok(None)
}

fn read_archive_entries(
    input: &Path,
    wanted_paths: &HashSet<String>,
) -> ImageResult<HashMap<String, Vec<u8>>> {
    let file = File::open(input).map_err(|e| ImageError::Cache {
        path: input.to_path_buf(),
        source: e,
    })?;
    let mut archive = tar::Archive::new(file);
    let mut entries = HashMap::new();
    let mut entry_count = 0u64;

    // Seek past unwanted entry data (see `read_archive_entry`).
    for entry in archive.entries_with_seek().map_err(ImageError::Io)? {
        let mut entry = entry.map_err(ImageError::Io)?;
        entry_count += 1;
        enforce_archive_entry_count(entry_count)?;
        let path = normalized_archive_path(&entry)?;
        if !wanted_paths.contains(&path) {
            continue;
        }

        let data = read_entry_to_vec(&mut entry, &path, ARCHIVE_METADATA_MAX_BYTES)?;
        entries.insert(path, data);
        if entries.len() == wanted_paths.len() {
            break;
        }
    }

    Ok(entries)
}

fn archive_contains_entries(input: &Path, wanted_paths: &HashSet<String>) -> ImageResult<bool> {
    if wanted_paths.is_empty() {
        return Ok(true);
    }

    let file = File::open(input).map_err(|e| ImageError::Cache {
        path: input.to_path_buf(),
        source: e,
    })?;
    let mut archive = tar::Archive::new(file);
    let mut entries = HashSet::new();
    let mut entry_count = 0u64;

    // The warm gate trusts cached layer EROFS contents, but the archive still needs
    // to contain the layer members it advertises. Header-only scanning preserves the
    // warm path's main win: layer bytes are seeked over, not read or re-hashed.
    for entry in archive.entries_with_seek().map_err(ImageError::Io)? {
        let entry = entry.map_err(ImageError::Io)?;
        entry_count += 1;
        enforce_archive_entry_count(entry_count)?;
        let path = normalized_archive_path(&entry)?;
        if wanted_paths.contains(&path) {
            entries.insert(path);
            if entries.len() == wanted_paths.len() {
                return Ok(true);
            }
        }
    }

    Ok(false)
}

fn resolve_oci_manifest_candidates(
    input: &Path,
    descriptors: &[oci_spec::image::Descriptor],
) -> ImageResult<Vec<OciManifestCandidate>> {
    let host = Platform::host_linux();
    let mut pending = descriptors
        .iter()
        .cloned()
        .enumerate()
        .map(|(index, descriptor)| OciManifestCandidate {
            reference: descriptor
                .annotations()
                .as_ref()
                .and_then(|annotations| annotations.get(OCI_REF_NAME_ANNOTATION))
                .cloned(),
            descriptor,
            tree_path: vec![index],
        })
        .collect::<Vec<_>>();

    // Every candidate in a given pass sits at the same nesting depth, so a single
    // counter tracks the level being expanded (top-level descriptors are depth 0).
    let mut depth = 0usize;
    let mut index_count = 0usize;
    let mut resolved = Vec::new();

    while !pending.is_empty() {
        // Classify every pending candidate once for this level: drop
        // platform-incompatible and unknown media types, keep image manifests as
        // resolved, and collect image indexes to expand into the next level.
        let mut indexes = Vec::new();
        for candidate in pending {
            if !descriptor_matches_platform(&candidate.descriptor, &host) {
                continue;
            }

            if is_oci_image_manifest_descriptor(&candidate.descriptor) {
                resolved.push(candidate);
            } else if is_oci_image_index_descriptor(&candidate.descriptor) {
                indexes.push(candidate);
            }
        }

        if indexes.is_empty() {
            break;
        }

        // Enforce both nesting and total-index limits before reading any blobs.
        if depth >= OCI_INDEX_MAX_DEPTH {
            return Err(ImageError::ManifestParse(format!(
                "OCI image index nesting exceeds {OCI_INDEX_MAX_DEPTH} levels"
            )));
        }

        index_count = index_count.saturating_add(indexes.len());
        if index_count > OCI_INDEX_MAX_COUNT {
            return Err(ImageError::ManifestParse(format!(
                "OCI layout contains more than {OCI_INDEX_MAX_COUNT} nested image indexes"
            )));
        }

        // Batch-read every image index blob for this level in a single archive pass.
        let index_paths = indexes
            .iter()
            .map(|candidate| blob_path_from_digest(candidate.descriptor.digest().as_ref()))
            .collect::<ImageResult<HashSet<_>>>()?;
        let index_blobs = read_archive_entries(input, &index_paths)?;
        let mut next = Vec::new();

        for candidate in indexes {
            let index_path = blob_path_from_digest(candidate.descriptor.digest().as_ref())?;
            let index_bytes = index_blobs.get(&index_path).ok_or_else(|| {
                ImageError::ManifestParse(format!(
                    "OCI layout missing image index blob {index_path}"
                ))
            })?;
            verify_descriptor_blob(&candidate.descriptor, index_bytes)?;
            let index: oci_spec::image::ImageIndex = serde_json::from_slice(index_bytes)
                .map_err(|e| ImageError::ManifestParse(format!("OCI image index: {e}")))?;

            for (child_index, descriptor) in index.manifests().iter().cloned().enumerate() {
                let mut tree_path = candidate.tree_path.clone();
                tree_path.push(child_index);
                next.push(OciManifestCandidate {
                    descriptor,
                    reference: candidate.reference.clone(),
                    tree_path,
                });
            }
        }

        pending = next;
        depth += 1;
    }

    resolved.sort_by(|left, right| left.tree_path.cmp(&right.tree_path));

    Ok(resolved)
}

fn is_oci_image_manifest_descriptor(descriptor: &oci_spec::image::Descriptor) -> bool {
    matches!(
        descriptor.media_type(),
        oci_spec::image::MediaType::ImageManifest
    ) || descriptor.media_type().to_string()
        == "application/vnd.docker.distribution.manifest.v2+json"
}

fn is_oci_image_index_descriptor(descriptor: &oci_spec::image::Descriptor) -> bool {
    matches!(
        descriptor.media_type(),
        oci_spec::image::MediaType::ImageIndex
    ) || descriptor.media_type().to_string()
        == "application/vnd.docker.distribution.manifest.list.v2+json"
}

fn descriptor_matches_platform(descriptor: &oci_spec::image::Descriptor, host: &Platform) -> bool {
    let Some(platform) = descriptor.platform() else {
        return true;
    };

    if *platform.os() != host.os || *platform.architecture() != host.arch {
        return false;
    }

    match (&host.variant, platform.variant()) {
        (Some(host_variant), Some(descriptor_variant)) => host_variant == descriptor_variant,
        (Some(_), None) => false,
        (None, _) => true,
    }
}

fn blob_path_from_digest(digest: &str) -> ImageResult<String> {
    let digest: Digest = digest.parse()?;
    Ok(format!("blobs/{}/{}", digest.algorithm(), digest.hex()))
}

fn verify_descriptor_blob(
    descriptor: &oci_spec::image::Descriptor,
    bytes: &[u8],
) -> ImageResult<()> {
    if descriptor.size() != bytes.len() as u64 {
        return Err(ImageError::ManifestParse(format!(
            "OCI blob {} size mismatch: descriptor has {}, archive has {}",
            descriptor.digest(),
            descriptor.size(),
            bytes.len()
        )));
    }

    verify_digest_bytes(descriptor.digest().as_ref(), bytes)
}

fn verify_layer_descriptor(
    descriptor: &oci_spec::image::Descriptor,
    layer: &LayerBlobInfo,
) -> ImageResult<()> {
    if descriptor.size() != layer.size_bytes {
        return Err(ImageError::ManifestParse(format!(
            "OCI layer {} size mismatch: descriptor has {}, archive has {}",
            descriptor.digest(),
            descriptor.size(),
            layer.size_bytes
        )));
    }

    if descriptor.digest().to_string() != layer.digest {
        return Err(ImageError::ManifestParse(format!(
            "OCI layer digest mismatch: descriptor has {}, archive has {}",
            descriptor.digest(),
            layer.digest
        )));
    }

    Ok(())
}

fn verify_digest_bytes(digest: &str, bytes: &[u8]) -> ImageResult<()> {
    let digest: Digest = digest.parse()?;
    if digest.algorithm() != "sha256" {
        return Err(ImageError::ManifestParse(format!(
            "unsupported OCI digest algorithm: {}",
            digest.algorithm()
        )));
    }

    let actual = sha256_hex(bytes);
    if actual != digest.hex() {
        return Err(ImageError::ManifestParse(format!(
            "OCI blob digest mismatch: expected {}, got sha256:{actual}",
            digest
        )));
    }

    Ok(())
}

fn verify_docker_layer_path_digest(path: &str, digest: &str) -> ImageResult<()> {
    let Some(hex) = path.strip_prefix("blobs/sha256/") else {
        return Ok(());
    };
    if hex.contains('/') {
        return Ok(());
    }

    let expected = format!("sha256:{hex}");
    if expected != digest {
        return Err(ImageError::ManifestParse(format!(
            "docker archive layer path {path} digest mismatch: expected {expected}, got {digest}"
        )));
    }

    Ok(())
}

fn create_unique_temp_file(dir: &Path, prefix: &str, suffix: &str) -> ImageResult<(File, PathBuf)> {
    for _ in 0..128 {
        let id = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!("{prefix}-{}-{id}{suffix}", std::process::id()));
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => return Ok((file, path)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(ImageError::Cache { path, source: e });
            }
        }
    }

    Err(ImageError::Cache {
        path: dir.to_path_buf(),
        source: io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate a unique temporary image archive file",
        ),
    })
}

/// Extract the owning pid from a `load-<n>-<pid>-<id>.blob` staging file name.
fn load_blob_owner_pid(name: &str) -> Option<i32> {
    let stem = name.strip_prefix("load-")?.strip_suffix(".blob")?;
    let mut parts = stem.split('-');
    let _counter: u64 = parts.next()?.parse().ok()?;
    let pid: i32 = parts.next()?.parse().ok()?;
    let _id: u64 = parts.next()?.parse().ok()?;
    parts.next().is_none().then_some(pid)
}

/// Keep recoverable layer work distinct from older writers' scratch files. Some older
/// writers keep the lock in the async caller, which can drop it before the write completes.
pub(crate) fn cancellable_layer_work_path(
    tmp_dir: &Path,
    diff_id: &Digest,
    suffix: &str,
) -> PathBuf {
    tmp_dir.join(format!(
        "{CANCELLABLE_LAYER_WORK_PREFIX}{}@{}.{suffix}",
        diff_id.algorithm(),
        diff_id.hex()
    ))
}

fn cancellable_layer_work_digest(name: &str) -> Option<Digest> {
    let stem = name.strip_prefix(CANCELLABLE_LAYER_WORK_PREFIX)?;
    let digest = stem
        .strip_suffix(".spool")
        .or_else(|| stem.strip_suffix(".erofs.part"))?;
    let (algorithm, encoded) = digest.split_once('@')?;

    format!("{algorithm}:{encoded}").parse().ok()
}

fn sweep_stale_load_files(cache: &GlobalCache) {
    let Ok(entries) = std::fs::read_dir(cache.tmp_dir()) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
            continue;
        }

        if let Some(pid) = load_blob_owner_pid(name) {
            if !microsandbox_utils::process::pid_is_alive(pid) {
                remove_stale_load_file(&entry.path());
            }
        } else if let Some(diff_id) = cancellable_layer_work_digest(name) {
            let lock_path = cache.layer_erofs_lock_path(&diff_id);
            match CacheLockGuard::try_acquire(&lock_path) {
                Ok(Some(_guard)) => remove_stale_load_file(&entry.path()),
                Ok(None) => {}
                Err(error) => tracing::debug!(
                    path = %lock_path.display(), %error, "could not check load scratch ownership"
                ),
            }
        }
    }
}

fn remove_stale_load_file(path: &Path) {
    match std::fs::remove_file(path) {
        Ok(()) => tracing::debug!(path = %path.display(), "removed stale load file"),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "failed to remove stale load file")
        }
    }
}

fn extract_layer_blob(
    cache: &GlobalCache,
    path: &str,
    entry: &mut tar::Entry<'_, File>,
    counter: u64,
    cancel: Option<&AtomicBool>,
) -> ImageResult<LayerBlobInfo> {
    let declared_size = entry.header().size().map_err(ImageError::Io)?;
    if declared_size > ARCHIVE_LAYER_MAX_BYTES {
        return Err(ImageError::ManifestParse(format!(
            "archive layer {path} is {declared_size} bytes; max is {ARCHIVE_LAYER_MAX_BYTES}"
        )));
    }

    let (mut temp, temp_path) =
        create_unique_temp_file(cache.tmp_dir(), &format!("load-{counter}"), ".blob")?;
    let result = (|| {
        let mut hasher = Sha256::new();
        let mut size = 0u64;
        let mut magic = Vec::with_capacity(4);
        let mut buf = [0u8; 64 * 1024];

        loop {
            if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
                return Err(ImageError::Io(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "image load cancelled",
                )));
            }
            let read = entry.read(&mut buf).map_err(ImageError::Io)?;
            if read == 0 {
                break;
            }
            if magic.len() < 4 {
                let take = (4 - magic.len()).min(read);
                magic.extend_from_slice(&buf[..take]);
            }
            hasher.update(&buf[..read]);
            temp.write_all(&buf[..read])
                .map_err(|e| ImageError::Cache {
                    path: temp_path.clone(),
                    source: e,
                })?;
            size += read as u64;
            if size > ARCHIVE_LAYER_MAX_BYTES {
                return Err(ImageError::ManifestParse(format!(
                    "archive layer {path} exceeds {ARCHIVE_LAYER_MAX_BYTES} bytes"
                )));
            }
        }
        temp.flush().map_err(|e| ImageError::Cache {
            path: temp_path.clone(),
            source: e,
        })?;
        drop(temp);

        let digest = Digest::new("sha256", hex::encode(hasher.finalize()));
        let staged_path = temp_path.clone();

        let media_type = match Compression::detect(&magic) {
            Compression::None => OCI_LAYER_MEDIA_TYPE,
            Compression::Gzip => OCI_LAYER_GZIP_MEDIA_TYPE,
            Compression::Zstd => OCI_LAYER_ZSTD_MEDIA_TYPE,
        };

        tracing::debug!(path, digest = %digest, size, "loaded layer blob from docker archive");

        Ok(LayerBlobInfo {
            digest: digest.to_string(),
            media_type: media_type.to_string(),
            size_bytes: size,
            path: staged_path,
        })
    })();

    if result.is_err() {
        let _ = std::fs::remove_file(&temp_path);
    }

    result
}

fn generate_layer_tar(cache: &GlobalCache, layer: &ImageSaveLayer) -> ImageResult<GeneratedLayer> {
    let diff_id: Digest = layer.diff_id.parse()?;
    let erofs_path = cache.layer_erofs_path(&diff_id);
    let file = File::open(&erofs_path).map_err(|e| ImageError::Cache {
        path: erofs_path.clone(),
        source: e,
    })?;
    let mut reader = ErofsReader::new(file).map_err(ImageError::Io)?;
    let (temp_file, temp_path) = create_unique_temp_file(cache.tmp_dir(), "save", ".layer.tar")?;
    let result = (|| {
        let digesting = DigestingWriter::new(BufWriter::new(temp_file));
        let mut builder = tar::Builder::new(digesting);
        let mut hardlinks: HashMap<u32, PathBuf> = HashMap::new();

        reader.walk_entries::<ImageError, _>(|reader, entry| {
            if entry.path.as_os_str().is_empty() {
                return Ok(());
            }

            if entry.kind == ErofsEntryKind::CharDevice && entry.rdev == Some((0, 0)) {
                append_whiteout(&mut builder, &entry)?;
                return Ok(());
            }

            append_erofs_entry(&mut builder, reader, &entry, &mut hardlinks)?;

            if entry.kind == ErofsEntryKind::Directory && entry.is_opaque() {
                append_opaque_marker(&mut builder, &entry)?;
            }
            Ok(())
        })?;

        let digesting = builder.into_inner().map_err(ImageError::Io)?;
        let (mut file, hex, size) = digesting.finish();
        file.flush().map_err(|e| ImageError::Cache {
            path: temp_path.clone(),
            source: e,
        })?;

        Ok(GeneratedLayer {
            diff_id: format!("sha256:{hex}"),
            hex,
            path: temp_path.clone(),
            size,
        })
    })();

    if result.is_err() {
        let _ = std::fs::remove_file(&temp_path);
    }

    result
}

fn append_erofs_entry<W: Write>(
    builder: &mut tar::Builder<DigestingWriter<W>>,
    reader: &mut ErofsReader,
    entry: &crate::erofs::ErofsTreeEntry,
    hardlinks: &mut HashMap<u32, PathBuf>,
) -> ImageResult<()> {
    let mut header = tar::Header::new_gnu();
    apply_header_metadata(&mut header, entry);

    match entry.kind {
        ErofsEntryKind::RegularFile => {
            if let Some(first_path) = hardlinks.get(&entry.nid) {
                header.set_entry_type(tar::EntryType::Link);
                header.set_size(0);
                builder
                    .append_link(&mut header, &entry.path, first_path)
                    .map_err(ImageError::Io)?;
                return Ok(());
            }

            hardlinks.insert(entry.nid, entry.path.clone());
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(entry.size);
            header.set_cksum();
            let mut data = reader.file_data_reader(entry.nid).map_err(ImageError::Io)?;
            builder
                .append_data(&mut header, &entry.path, &mut data)
                .map_err(ImageError::Io)?;
        }
        ErofsEntryKind::Directory => {
            header.set_entry_type(tar::EntryType::Directory);
            header.set_size(0);
            header.set_cksum();
            builder
                .append_data(&mut header, &entry.path, io::empty())
                .map_err(ImageError::Io)?;
        }
        ErofsEntryKind::Symlink => {
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            let target = reader.read_link_by_nid(entry.nid).map_err(ImageError::Io)?;
            builder.append_link_literal(&mut header, &entry.path, &target)?;
        }
        ErofsEntryKind::CharDevice | ErofsEntryKind::BlockDevice => {
            header.set_entry_type(if entry.kind == ErofsEntryKind::CharDevice {
                tar::EntryType::Char
            } else {
                tar::EntryType::Block
            });
            header.set_size(0);
            if let Some((major, minor)) = entry.rdev {
                header.set_device_major(major).map_err(ImageError::Io)?;
                header.set_device_minor(minor).map_err(ImageError::Io)?;
            }
            header.set_cksum();
            builder
                .append_data(&mut header, &entry.path, io::empty())
                .map_err(ImageError::Io)?;
        }
        ErofsEntryKind::Fifo => {
            header.set_entry_type(tar::EntryType::Fifo);
            header.set_size(0);
            header.set_cksum();
            builder
                .append_data(&mut header, &entry.path, io::empty())
                .map_err(ImageError::Io)?;
        }
        ErofsEntryKind::Socket => {
            header.set_entry_type(tar::EntryType::new(0o140));
            header.set_size(0);
            header.set_cksum();
            builder
                .append_data(&mut header, &entry.path, io::empty())
                .map_err(ImageError::Io)?;
        }
    }

    Ok(())
}

fn append_whiteout<W: Write>(
    builder: &mut tar::Builder<DigestingWriter<W>>,
    entry: &crate::erofs::ErofsTreeEntry,
) -> ImageResult<()> {
    let Some(file_name) = entry.path.file_name() else {
        return Ok(());
    };
    let mut path = entry.path.clone();
    let mut whiteout_name = b".wh.".to_vec();
    whiteout_name.extend_from_slice(os_str_bytes(file_name));
    path.set_file_name(os_string_from_vec(whiteout_name).map_err(ImageError::Io)?);
    append_empty_file(builder, &path, entry)
}

fn append_opaque_marker<W: Write>(
    builder: &mut tar::Builder<DigestingWriter<W>>,
    entry: &crate::erofs::ErofsTreeEntry,
) -> ImageResult<()> {
    let path = entry.path.join(".wh..wh..opq");
    append_empty_file(builder, &path, entry)
}

fn append_empty_file<W: Write>(
    builder: &mut tar::Builder<DigestingWriter<W>>,
    path: &Path,
    entry: &crate::erofs::ErofsTreeEntry,
) -> ImageResult<()> {
    let mut header = tar::Header::new_gnu();
    apply_header_metadata(&mut header, entry);
    header.set_mode(0o000);
    header.set_entry_type(tar::EntryType::Regular);
    header.set_size(0);
    header.set_cksum();
    builder
        .append_data(&mut header, path, io::empty())
        .map_err(ImageError::Io)
}

fn append_layer_entries<W: Write>(
    archive: &mut tar::Builder<W>,
    layer: &GeneratedLayer,
) -> ImageResult<()> {
    append_bytes(archive, &format!("{}/VERSION", layer.hex), b"1.0\n")?;
    append_bytes(archive, &format!("{}/json", layer.hex), b"{}")?;

    let mut file = File::open(&layer.path).map_err(|e| ImageError::Cache {
        path: layer.path.clone(),
        source: e,
    })?;
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_mode(0o644);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    header.set_size(layer.size);
    header.set_cksum();
    archive
        .append_data(&mut header, format!("{}/layer.tar", layer.hex), &mut file)
        .map_err(ImageError::Io)
}

fn append_blob_file<W: Write>(
    archive: &mut tar::Builder<W>,
    hex: &str,
    path: &Path,
    size: u64,
) -> ImageResult<()> {
    let mut file = File::open(path).map_err(|e| ImageError::Cache {
        path: path.to_path_buf(),
        source: e,
    })?;
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_mode(0o644);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    header.set_size(size);
    header.set_cksum();
    archive
        .append_data(&mut header, format!("blobs/sha256/{hex}"), &mut file)
        .map_err(ImageError::Io)
}

fn append_blob_bytes<W: Write>(
    archive: &mut tar::Builder<W>,
    hex: &str,
    bytes: &[u8],
) -> ImageResult<()> {
    append_bytes(archive, &format!("blobs/sha256/{hex}"), bytes)
}

fn append_directory<W: Write>(archive: &mut tar::Builder<W>, path: &str) -> ImageResult<()> {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Directory);
    header.set_mode(0o755);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    header.set_size(0);
    header.set_cksum();
    archive
        .append_data(&mut header, path, io::empty())
        .map_err(ImageError::Io)
}

fn append_bytes<W: Write>(
    archive: &mut tar::Builder<W>,
    path: &str,
    bytes: &[u8],
) -> ImageResult<()> {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_mode(0o644);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    header.set_size(bytes.len() as u64);
    header.set_cksum();
    archive
        .append_data(&mut header, path, bytes)
        .map_err(ImageError::Io)
}

fn enforce_archive_entry_count(count: u64) -> ImageResult<()> {
    if count > ARCHIVE_MAX_ENTRY_COUNT {
        return Err(ImageError::ManifestParse(format!(
            "archive has more than {ARCHIVE_MAX_ENTRY_COUNT} entries"
        )));
    }

    Ok(())
}

fn read_entry_to_vec(
    entry: &mut tar::Entry<'_, File>,
    path: &str,
    max_bytes: u64,
) -> ImageResult<Vec<u8>> {
    let declared_size = entry.header().size().map_err(ImageError::Io)?;
    if declared_size > max_bytes {
        return Err(ImageError::ManifestParse(format!(
            "archive metadata entry {path} is {declared_size} bytes; max is {max_bytes}"
        )));
    }

    let mut data = Vec::with_capacity(declared_size as usize);
    entry.read_to_end(&mut data).map_err(ImageError::Io)?;
    Ok(data)
}

fn json_bytes_to_string(bytes: &[u8], context: &str) -> ImageResult<String> {
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|e| ImageError::ConfigParse(format!("{context} is not UTF-8 JSON: {e}")))
}

fn docker_config_json(
    config: &ImageSaveConfig,
    raw_config_json: &str,
    diff_ids: &[String],
) -> ImageResult<Vec<u8>> {
    if !raw_config_json.is_empty() {
        let mut config_json: serde_json::Value = serde_json::from_str(raw_config_json)
            .map_err(|e| ImageError::ConfigParse(format!("parse raw image config: {e}")))?;
        let Some(object) = config_json.as_object_mut() else {
            return Err(ImageError::ConfigParse(
                "raw image config JSON is not an object".into(),
            ));
        };
        object.insert(
            "rootfs".into(),
            serde_json::json!({
                "type": "layers",
                "diff_ids": diff_ids,
            }),
        );
        object.entry("architecture").or_insert_with(|| {
            serde_json::json!(config.architecture.as_deref().unwrap_or("amd64"))
        });
        object
            .entry("os")
            .or_insert_with(|| serde_json::json!(config.os.as_deref().unwrap_or("linux")));
        return serde_json::to_vec(&config_json)
            .map_err(|e| ImageError::ConfigParse(format!("serialize image config: {e}")));
    }

    let config_json = serde_json::json!({
        "architecture": config.architecture.as_deref().unwrap_or("amd64"),
        "os": config.os.as_deref().unwrap_or("linux"),
        "config": {
            "Env": config.env,
            "Entrypoint": config.entrypoint,
            "Cmd": config.cmd,
            "WorkingDir": config.working_dir,
            "User": config.user,
            "Labels": if config.labels.is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::to_value(&config.labels)
                    .map_err(|e| ImageError::ConfigParse(format!("serialize labels: {e}")))?
            },
        },
        "rootfs": {
            "type": "layers",
            "diff_ids": diff_ids,
        },
        "history": diff_ids
            .iter()
            .map(|_| serde_json::json!({"created_by": "microsandbox image save"}))
            .collect::<Vec<_>>(),
    });

    serde_json::to_vec(&config_json)
        .map_err(|e| ImageError::ConfigParse(format!("serialize image config: {e}")))
}

fn apply_header_metadata(header: &mut tar::Header, entry: &crate::erofs::ErofsTreeEntry) {
    header.set_mode((entry.metadata.mode & 0o7777) as u32);
    header.set_uid(entry.metadata.uid as u64);
    header.set_gid(entry.metadata.gid as u64);
    header.set_mtime(entry.metadata.mtime);
}

fn normalized_archive_path(entry: &tar::Entry<'_, File>) -> ImageResult<String> {
    let path = entry.path().map_err(ImageError::Io)?;
    let bytes = path_bytes(path.as_ref());
    let normalized = if let Some(stripped) = bytes.strip_prefix(b"./") {
        stripped
    } else {
        bytes
    };
    String::from_utf8(normalized.to_vec())
        .map_err(|_| ImageError::ManifestParse("archive path is not valid UTF-8".into()))
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::Cursor;

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn sweep_removes_only_blobs_of_dead_processes() {
        let dir = tempdir().unwrap();
        let cache = GlobalCache::new(dir.path()).unwrap();
        let tmp = cache.tmp_dir();
        let live = std::process::id();
        let dead = i32::MAX; // far above any real pid_max
        let stale = tmp.join(format!("load-0-{dead}-0.blob"));
        let mine = tmp.join(format!("load-1-{live}-1.blob"));
        let other = tmp.join("save-1-2147483647-3.layer.tar");
        let odd = tmp.join("load-x-y.blob");
        for p in [&stale, &mine, &other, &odd] {
            std::fs::write(p, b"x").unwrap();
        }

        sweep_stale_load_files(&cache);

        assert!(!stale.exists());
        assert!(mine.exists());
        assert!(other.exists());
        assert!(odd.exists());
    }

    #[test]
    fn sweep_preserves_layer_work_until_its_writer_releases_the_lock() {
        let dir = tempdir().unwrap();
        let cache = GlobalCache::new(dir.path()).unwrap();
        let diff_id = Digest::new("sha256", "a".repeat(64));
        let spool = cancellable_layer_work_path(cache.tmp_dir(), &diff_id, "spool");
        let part = cancellable_layer_work_path(cache.tmp_dir(), &diff_id, "erofs.part");
        let legacy_spool = cache
            .tmp_dir()
            .join(format!("{}.spool", diff_id.to_path_safe()));
        let complete = cache.layer_erofs_path(&diff_id);
        let lock_path = cache.layer_erofs_lock_path(&diff_id);
        let writer = CacheLockGuard::acquire(&lock_path).unwrap();
        for path in [&spool, &part, &legacy_spool, &complete] {
            std::fs::write(path, b"data").unwrap();
        }

        sweep_stale_load_files(&cache);

        assert!(spool.exists());
        assert!(part.exists());
        drop(writer);

        sweep_stale_load_files(&cache);

        assert!(!spool.exists());
        assert!(!part.exists());
        assert_eq!(std::fs::read(legacy_spool).unwrap(), b"data");
        assert_eq!(std::fs::read(complete).unwrap(), b"data");
    }

    #[tokio::test]
    async fn cancelled_load_leaves_no_staging_files() {
        let temp = tempdir().unwrap();
        let input = temp.path().join("image.tar");
        write_test_docker_archive(&input, "cancel:dev");
        let directory = tempdir().unwrap();
        let cache = GlobalCache::new(directory.path()).unwrap();

        let result = load_archive_with_cancellation(
            &cache,
            &input,
            ImageLoadOptions::default(),
            RootfsMaterialization::Layered,
            Some(Arc::new(AtomicBool::new(true))),
            |_| async { Ok(()) },
        )
        .await;

        match result {
            Err(ImageError::Io(e)) => assert_eq!(e.kind(), io::ErrorKind::Interrupted),
            other => panic!("expected interrupted error, got {other:?}"),
        }
        let leftovers: Vec<_> = std::fs::read_dir(cache.tmp_dir())
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert!(
            leftovers.is_empty(),
            "leftover staging files: {leftovers:?}"
        );
    }

    #[tokio::test]
    async fn archive_load_prepares_requested_roots_for_offline_use() {
        use crate::RootfsMaterialization::{All, Flat, Layered};
        use crate::{PullOptions, PullPolicy};

        let temp = tempdir().unwrap();
        let tag = "flatrepro:dev";
        let reference: Reference = tag.parse().unwrap();
        for format in [ImageArchiveFormat::Docker, ImageArchiveFormat::Oci] {
            let input = temp.path().join("image.tar");
            match format {
                ImageArchiveFormat::Docker => write_test_docker_archive(&input, tag),
                ImageArchiveFormat::Oci => {
                    write_test_oci_archive_from_layer(&input, tag, simple_layer_tar());
                }
            }

            for first_mode in [Layered, Flat, All] {
                let directory = tempdir().unwrap();
                let cache = GlobalCache::new(directory.path()).unwrap();
                let registry = Registry::new(Platform::host_linux(), cache.clone()).unwrap();
                // A second load can add the missing layout using only the same archive and cache.
                for mode in [first_mode, All] {
                    load_archive_with_materialization(
                        &cache,
                        &input,
                        ImageLoadOptions::default(),
                        mode,
                        |_| async { Ok(()) },
                    )
                    .await
                    .unwrap();

                    for (layout, expected) in [
                        (Flat, mode.includes_flat()),
                        (Layered, mode.includes_layered()),
                    ] {
                        let result = registry
                            .pull(
                                &reference,
                                &PullOptions {
                                    materialization: layout,
                                    pull_policy: PullPolicy::Never,
                                    ..Default::default()
                                },
                            )
                            .await;
                        if expected {
                            assert!(result.unwrap().cached);
                        } else {
                            assert!(matches!(result, Err(ImageError::NotCached { .. })));
                        }
                    }

                    // Flat-only loads have no fsmeta/VMDK, but still have reusable EROFS inputs.
                    let prepared = load_archive_blocking(
                        directory.path(),
                        &input,
                        ImageLoadOptions::default(),
                    )
                    .unwrap();
                    assert!(prepared.staged_layers.is_empty());
                }
            }
        }
    }

    #[tokio::test]
    async fn warm_import_restages_evicted_layers_from_the_archive() {
        let temp = tempdir().unwrap();
        let cache = GlobalCache::new(&temp.path().join("cache")).unwrap();
        let first = temp.path().join("first.tar");
        let second = temp.path().join("second.tar");
        write_test_docker_archive_from_layer(
            &first,
            "example.invalid/first:latest",
            simple_layer_tar(),
        );
        write_test_docker_archive_from_layer(
            &second,
            "example.invalid/second:latest",
            complex_layer_tar(),
        );
        let mut images = load_archive_into(&cache, &first, ImageLoadOptions::default())
            .await
            .unwrap();
        images.extend(
            load_archive_into(&cache, &second, ImageLoadOptions::default())
                .await
                .unwrap(),
        );
        let archive = temp.path().join("both.tar");
        let requests = images
            .iter()
            .map(save_request_from_loaded)
            .collect::<Vec<_>>();
        save_docker_archive(&cache, &archive, &requests).unwrap();
        let warmed = load_archive_into(&cache, &archive, ImageLoadOptions::default())
            .await
            .unwrap();
        let evicted = cache.metadata_paths(&warmed[1].metadata).unwrap();
        assert!(
            load_archive_blocking(
                cache.layers_dir().parent().unwrap(),
                &archive,
                ImageLoadOptions::default()
            )
            .unwrap()
            .staged_layers
            .is_empty()
        );
        // The callback runs after archive preparation and the first image's admission,
        // exactly where prune used to invalidate an unprotected warm hit for image two.
        let imported = load_archive_with(&cache, &archive, ImageLoadOptions::default(), |image| {
            let evicted = evicted.clone();
            async move {
                if image.reference == "example.invalid/first:latest" {
                    for path in evicted {
                        std::fs::remove_file(path)?;
                    }
                }
                Ok(())
            }
        })
        .await
        .unwrap();
        assert_eq!(imported.len(), 2);
        for layer in &imported[1].metadata.layers {
            assert!(cache.is_layer_materialized(&layer.diff_id.parse().unwrap()));
        }
    }

    #[test]
    fn docker_archive_load_save_load_roundtrip() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let temp = tempdir().unwrap();
        let input = temp.path().join("image.tar");
        write_test_docker_archive(&input, "tiny:latest");

        let first_cache = temp.path().join("cache-1");
        let loaded = runtime
            .block_on(load_archive(
                &first_cache,
                &input,
                ImageLoadOptions::default(),
            ))
            .unwrap();

        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].reference, "tiny:latest");

        let saved = temp.path().join("saved.tar");
        let request = save_request_from_loaded(&loaded[0]);
        let cache = GlobalCache::new(&first_cache).unwrap();
        save_docker_archive(&cache, &saved, &[request]).unwrap();

        let second_cache = temp.path().join("cache-2");
        let reloaded = runtime
            .block_on(load_archive(
                &second_cache,
                &saved,
                ImageLoadOptions::default(),
            ))
            .unwrap();

        assert_eq!(reloaded.len(), 1);
        assert_eq!(reloaded[0].reference, "tiny:latest");
        assert_eq!(
            reloaded[0].metadata.config.cmd,
            Some(vec!["cat".into(), "/hello.txt".into()])
        );
    }

    #[test]
    fn save_failure_preserves_existing_output() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let temp = tempdir().unwrap();
        let input = temp.path().join("source.tar");
        write_test_docker_archive(&input, "preserve:latest");
        let cache_dir = temp.path().join("cache");
        let loaded = runtime
            .block_on(load_archive(
                &cache_dir,
                &input,
                ImageLoadOptions::default(),
            ))
            .unwrap();
        let cache = GlobalCache::new(&cache_dir).unwrap();
        let layer_path =
            cache.layer_erofs_path(&loaded[0].metadata.layers[0].diff_id.parse().unwrap());
        std::fs::write(&layer_path, b"corrupt erofs").unwrap();

        for (name, format) in [
            ("docker", ImageArchiveFormat::Docker),
            ("oci", ImageArchiveFormat::Oci),
        ] {
            let output = temp.path().join(format!("existing-{name}.tar"));
            std::fs::write(&output, b"existing archive").unwrap();
            let request = save_request_from_loaded(&loaded[0]);
            save_archive(&cache, &output, &[request], format).unwrap_err();
            assert_eq!(
                std::fs::read(&output).unwrap(),
                b"existing archive",
                "{name} save failure replaced the existing output"
            );
        }
    }

    #[test]
    fn docker_archive_loads_manifest_blob_paths() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let temp = tempdir().unwrap();
        let input = temp.path().join("blob-paths.tar");
        write_test_docker_blob_archive_from_layer(&input, "blob-paths:latest", simple_layer_tar());

        let loaded = runtime
            .block_on(load_archive(
                &temp.path().join("cache"),
                &input,
                ImageLoadOptions::default(),
            ))
            .unwrap();

        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].reference, "blob-paths:latest");
        assert_eq!(
            loaded[0].metadata.config.cmd,
            Some(vec!["cat".into(), "/hello.txt".into()])
        );
    }

    #[test]
    fn docker_archive_rejects_mismatched_blob_layer_path() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let temp = tempdir().unwrap();
        let input = temp.path().join("bad-blob-path.tar");
        let layer_bytes = simple_layer_tar();
        let diff_id = format!("sha256:{}", sha256_hex(&layer_bytes));
        let config_bytes = test_config_bytes(&diff_id);
        let config_name = format!("blobs/sha256/{}", sha256_hex(&config_bytes));
        let layer_name = format!("blobs/sha256/{:064x}", 1u8);

        write_test_docker_archive_entries(
            &input,
            "bad-blob-path:latest",
            config_name,
            layer_name,
            config_bytes,
            layer_bytes,
        );

        let err = runtime
            .block_on(load_archive(
                &temp.path().join("cache"),
                &input,
                ImageLoadOptions::default(),
            ))
            .unwrap_err();

        assert!(err.to_string().contains("digest mismatch"));
    }

    #[test]
    fn oci_layout_archive_load_save_load_roundtrip() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let temp = tempdir().unwrap();
        let input = temp.path().join("oci-layout.tar");
        write_test_oci_archive_from_layer(&input, "oci-layout:latest", simple_layer_tar());

        let first_cache = temp.path().join("cache-1");
        let loaded = runtime
            .block_on(load_archive(
                &first_cache,
                &input,
                ImageLoadOptions::default(),
            ))
            .unwrap();

        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].reference, "oci-layout:latest");

        let saved = temp.path().join("saved-oci-layout.tar");
        let request = save_request_from_loaded(&loaded[0]);
        let cache = GlobalCache::new(&first_cache).unwrap();
        save_archive(&cache, &saved, &[request], ImageArchiveFormat::Oci).unwrap();

        let index_bytes = read_archive_entry(&saved, "index.json").unwrap().unwrap();
        let index: oci_spec::image::ImageIndex = serde_json::from_slice(&index_bytes).unwrap();
        assert_eq!(index.manifests().len(), 1);
        assert_eq!(
            index.manifests()[0]
                .annotations()
                .as_ref()
                .unwrap()
                .get(OCI_REF_NAME_ANNOTATION),
            Some(&"oci-layout:latest".to_string())
        );

        let second_cache = temp.path().join("cache-2");
        let reloaded = runtime
            .block_on(load_archive(
                &second_cache,
                &saved,
                ImageLoadOptions::default(),
            ))
            .unwrap();

        assert_eq!(reloaded.len(), 1);
        assert_eq!(reloaded[0].reference, "oci-layout:latest");
    }

    #[test]
    fn oci_layout_archive_loads_nested_indexes() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let temp = tempdir().unwrap();
        let input = temp.path().join("nested-oci-layout.tar");
        write_test_nested_oci_archive(&input, Some("nested:latest"), simple_layer_tar(), 2);

        let loaded = runtime
            .block_on(load_archive(
                &temp.path().join("cache"),
                &input,
                ImageLoadOptions::default(),
            ))
            .unwrap();

        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].reference, "nested:latest");
        assert_eq!(
            loaded[0].metadata.config.cmd,
            Some(vec!["cat".into(), "/hello.txt".into()])
        );
    }

    #[test]
    fn oci_layout_nested_index_without_reference_uses_explicit_tag() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let temp = tempdir().unwrap();
        let input = temp.path().join("untagged-nested-oci-layout.tar");
        write_test_nested_oci_archive(&input, None, simple_layer_tar(), 1);

        let loaded = runtime
            .block_on(load_archive(
                &temp.path().join("cache"),
                &input,
                ImageLoadOptions {
                    tags: vec!["explicit:latest".into()],
                    ..ImageLoadOptions::default()
                },
            ))
            .unwrap();

        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].reference, "explicit:latest");
    }

    #[test]
    fn oci_layout_nested_index_skips_incompatible_and_unknown_siblings() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let temp = tempdir().unwrap();
        let input = temp.path().join("mixed-nested-oci-layout.tar");
        // The nested index level holds three siblings: a host-compatible image
        // index that resolves to a valid manifest, an incompatible-platform image
        // index, and an unknown media type. The latter two point at blobs left out
        // of the archive, so a successful load proves neither branch was traversed.
        write_test_mixed_nested_oci_archive(&input, "mixed-nested:latest", simple_layer_tar());

        let loaded = runtime
            .block_on(load_archive(
                &temp.path().join("cache"),
                &input,
                ImageLoadOptions::default(),
            ))
            .unwrap();

        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].reference, "mixed-nested:latest");
        assert_eq!(
            loaded[0].metadata.config.cmd,
            Some(vec!["cat".into(), "/hello.txt".into()])
        );
    }

    #[test]
    fn docker_archive_save_preserves_layer_semantics() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let temp = tempdir().unwrap();
        let input = temp.path().join("complex.tar");
        let layer_bytes = complex_layer_tar();
        write_test_docker_archive_from_layer(&input, "complex:latest", layer_bytes);

        let first_cache = temp.path().join("cache-1");
        let loaded = runtime
            .block_on(load_archive(
                &first_cache,
                &input,
                ImageLoadOptions::default(),
            ))
            .unwrap();

        let saved = temp.path().join("saved-complex.tar");
        let request = save_request_from_loaded(&loaded[0]);
        let cache = GlobalCache::new(&first_cache).unwrap();
        save_docker_archive(&cache, &saved, &[request]).unwrap();

        let entries = saved_layer_entries(&saved);
        let config_entry = entries.get("etc/config.txt").unwrap();
        let config_link_entry = entries.get("etc/config.link").unwrap();
        let regular_config_paths = [
            ("etc/config.txt", config_entry),
            ("etc/config.link", config_link_entry),
        ]
        .into_iter()
        .filter(|(_, entry)| entry.entry_type == tar::EntryType::Regular)
        .collect::<Vec<_>>();
        let hardlink_config_paths = [
            ("etc/config.txt", config_entry),
            ("etc/config.link", config_link_entry),
        ]
        .into_iter()
        .filter(|(_, entry)| entry.entry_type == tar::EntryType::Link)
        .collect::<Vec<_>>();

        assert_eq!(regular_config_paths.len(), 1);
        assert_eq!(hardlink_config_paths.len(), 1);
        assert_eq!(regular_config_paths[0].1.data, b"shared config\n");
        assert_eq!(
            hardlink_config_paths[0].1.link_name.as_deref(),
            Some(regular_config_paths[0].0)
        );
        assert_eq!(regular_config_paths[0].1.mode, 0o640);
        assert_eq!(regular_config_paths[0].1.uid, 1000);
        assert_eq!(regular_config_paths[0].1.gid, 1001);
        assert_eq!(regular_config_paths[0].1.mtime, 42);

        let symlink_entry = entries.get("bin/config").unwrap();
        assert_eq!(symlink_entry.entry_type, tar::EntryType::Symlink);
        assert_eq!(
            symlink_entry.link_name.as_deref(),
            Some("../etc/config.txt")
        );

        let whiteout_entry = entries.get("var/.wh.deleted").unwrap();
        assert_eq!(whiteout_entry.entry_type, tar::EntryType::Regular);
        assert!(whiteout_entry.data.is_empty());

        let opaque_entry = entries.get("cache/.wh..wh..opq").unwrap();
        assert_eq!(opaque_entry.entry_type, tar::EntryType::Regular);
        assert!(opaque_entry.data.is_empty());

        let second_cache = temp.path().join("cache-2");
        let reloaded = runtime
            .block_on(load_archive(
                &second_cache,
                &saved,
                ImageLoadOptions::default(),
            ))
            .unwrap();

        assert_eq!(reloaded.len(), 1);
        assert_eq!(reloaded[0].reference, "complex:latest");
    }

    #[test]
    fn docker_archive_save_preserves_long_link_targets() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let temp = tempdir().unwrap();
        let input = temp.path().join("long-links.tar");
        let long_target = format!("deep/{}config.txt", "component/".repeat(12));
        let long_symlink_path = format!("links/{}link", "component/".repeat(12));
        let relative_symlink_target = "../../etc/passwd";
        let short_symlink_target = r"..\..\etc\passwd";
        let long_symlink_target = format!(r"..\{}..\etc\passwd", "component\\".repeat(12));
        let mut layer_bytes = Vec::new();
        {
            let mut layer = tar::Builder::new(&mut layer_bytes);
            append_test_file(&mut layer, &long_target, b"shared config\n", 0o644, 0, 0, 1);
            append_test_hardlink(&mut layer, "zz-hardlink", &long_target);
            append_test_symlink(&mut layer, "zz-relative-symlink", relative_symlink_target);
            append_test_symlink(&mut layer, "zz-short-symlink", short_symlink_target);
            append_test_symlink(&mut layer, &long_symlink_path, &long_symlink_target);
            layer.finish().unwrap();
        }
        write_test_docker_archive_from_layer(&input, "long-links:latest", layer_bytes);

        let first_cache = temp.path().join("cache-1");
        let loaded = runtime
            .block_on(load_archive(
                &first_cache,
                &input,
                ImageLoadOptions::default(),
            ))
            .unwrap();

        let saved = temp.path().join("saved-long-links.tar");
        let request = save_request_from_loaded(&loaded[0]);
        let cache = GlobalCache::new(&first_cache).unwrap();
        save_docker_archive(&cache, &saved, &[request]).unwrap();

        let entries = saved_layer_entries(&saved);
        assert_eq!(
            entries.get("zz-hardlink").unwrap().link_name.as_deref(),
            Some(long_target.as_str())
        );
        assert_eq!(
            entries
                .get("zz-short-symlink")
                .unwrap()
                .link_name
                .as_deref(),
            Some(short_symlink_target)
        );
        assert_eq!(
            entries
                .get("zz-relative-symlink")
                .unwrap()
                .link_name
                .as_deref(),
            Some(relative_symlink_target)
        );
        assert_eq!(
            entries
                .get(&long_symlink_path)
                .unwrap()
                .link_name
                .as_deref(),
            Some(long_symlink_target.as_str())
        );

        let second_cache = temp.path().join("cache-2");
        let reloaded = runtime
            .block_on(load_archive(
                &second_cache,
                &saved,
                ImageLoadOptions::default(),
            ))
            .unwrap();
        assert_eq!(reloaded[0].reference, "long-links:latest");
    }

    #[test]
    fn docker_archive_save_preserves_raw_config_fields() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let temp = tempdir().unwrap();
        let input = temp.path().join("config-fidelity.tar");
        let layer_bytes = simple_layer_tar();
        let diff_id = format!("sha256:{}", sha256_hex(&layer_bytes));
        let config_bytes = serde_json::to_vec(&serde_json::json!({
            "architecture": "arm64",
            "os": "linux",
            "author": "microsandbox-test",
            "config": {
                "Env": ["PATH=/usr/bin"],
                "Cmd": ["cat", "/hello.txt"],
            },
            "rootfs": {
                "type": "layers",
                "diff_ids": [diff_id],
            },
            "history": [{
                "created_by": "fixture",
                "comment": "keep me",
            }],
        }))
        .unwrap();
        let config_name = format!("{}.json", sha256_hex(&config_bytes));

        write_test_docker_archive_entries(
            &input,
            "config-fidelity:latest",
            config_name,
            "layer/layer.tar".into(),
            config_bytes,
            layer_bytes,
        );

        let first_cache = temp.path().join("cache-1");
        let loaded = runtime
            .block_on(load_archive(
                &first_cache,
                &input,
                ImageLoadOptions::default(),
            ))
            .unwrap();
        let saved = temp.path().join("saved-config-fidelity.tar");
        let request = save_request_from_loaded(&loaded[0]);
        let cache = GlobalCache::new(&first_cache).unwrap();
        save_docker_archive(&cache, &saved, &[request]).unwrap();

        let manifest_bytes = read_archive_entry(&saved, "manifest.json")
            .unwrap()
            .unwrap();
        let manifest: Vec<DockerManifestEntry> = serde_json::from_slice(&manifest_bytes).unwrap();
        let saved_config = read_archive_entry(&saved, &manifest[0].config)
            .unwrap()
            .unwrap();
        let saved_config: serde_json::Value = serde_json::from_slice(&saved_config).unwrap();

        assert_eq!(saved_config["author"], "microsandbox-test");
        assert_eq!(saved_config["history"][0]["comment"], "keep me");
    }

    #[tokio::test]
    async fn warm_archives_must_verify_payloads_for_new_or_unknown_tags() {
        let temp = tempdir().unwrap();
        let cache_dir = temp.path().join("cache");
        let cache = GlobalCache::new(&cache_dir).unwrap();
        let original = temp.path().join("valid.tar");
        let invalid = temp.path().join("invalid.tar");
        let layer = simple_layer_tar();
        let corrupted = vec![0x7a; layer.len()];

        for (reference, oci) in [("warm-oci:latest", true), ("warm-docker:latest", false)] {
            if oci {
                write_test_oci_archive_from_layer(&original, reference, layer.clone());
            } else {
                write_test_docker_archive_from_layer(&original, reference, layer.clone());
            }
            let loaded = load_archive(&cache_dir, &original, ImageLoadOptions::default())
                .await
                .unwrap();
            let mut reader = tar::Archive::new(File::open(&original).unwrap());
            let mut writer = tar::Builder::new(File::create(&invalid).unwrap());
            for entry in reader.entries().unwrap() {
                let mut entry = entry.unwrap();
                let mut bytes = Vec::new();
                entry.read_to_end(&mut bytes).unwrap();
                if bytes == layer {
                    bytes.clone_from(&corrupted);
                }
                append_bytes(&mut writer, entry.path().unwrap().to_str().unwrap(), &bytes).unwrap();
            }
            writer.into_inner().unwrap();

            let existing: Reference = reference.parse().unwrap();
            let new_tag = format!("{reference}-new");
            let result = load_archive(
                &cache_dir,
                &invalid,
                ImageLoadOptions {
                    tags: vec![new_tag.clone()],
                    ..Default::default()
                },
            )
            .await;
            assert!(result.is_err(), "unverified new tag {new_tag}");
            assert!(
                cache
                    .read_image_metadata(&new_tag.parse().unwrap())
                    .unwrap()
                    .is_none()
            );

            cache
                .write_image_metadata_async(&existing, &loaded[0].metadata)
                .await
                .unwrap();
            let result = load_archive(&cache_dir, &invalid, ImageLoadOptions::default()).await;
            assert!(result.is_err(), "unverified legacy tag {reference}");
            let entry = cache.read_image_entry(&existing).unwrap().unwrap();
            assert_eq!(entry.pull_auth, CacheAuthProvenance::Unknown);
        }
    }

    #[tokio::test]
    async fn oci_archive_verifies_diff_id_before_reusing_an_erofs_layer() {
        let temp = tempdir().unwrap();
        let cache_dir = temp.path().join("cache");
        let valid = temp.path().join("valid.tar");
        let invalid = temp.path().join("invalid.tar");
        let layer = simple_layer_tar();
        let diff_id = format!("sha256:{}", sha256_hex(&layer));
        write_test_oci_archive_from_layer(&valid, "cached:latest", layer);
        load_archive(&cache_dir, &valid, ImageLoadOptions::default())
            .await
            .unwrap();

        // This blob matches the OCI manifest's compressed digest and size. Its
        // decompressed bytes do not match the diff ID recorded in the config.
        let different_tar = vec![0; 1024];
        write_test_oci_archive_with_diff_id(&invalid, "different:latest", different_tar, &diff_id);
        let error = load_archive(&cache_dir, &invalid, ImageLoadOptions::default())
            .await
            .unwrap_err();
        assert!(
            matches!(error, ImageError::DigestMismatch { expected, .. } if expected == diff_id)
        );
    }

    #[test]
    fn oci_load_hits_early_cache_gate_when_materialized() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let temp = tempdir().unwrap();
        let input = temp.path().join("gate.tar");
        write_test_oci_archive_from_layer(&input, "gate:latest", simple_layer_tar());
        let cache = temp.path().join("cache");

        // First load materializes the image (layer EROFS + fsmeta + VMDK).
        let loaded = runtime
            .block_on(load_archive(&cache, &input, ImageLoadOptions::default()))
            .unwrap();
        assert_eq!(loaded.len(), 1);

        // A second load must take the early cache gate: the metadata is rebuilt from the manifest + config blobs alone, and no layer blob is staged.
        let prepared =
            load_oci_archive_blocking(&cache, &input, ImageLoadOptions::default()).unwrap();
        assert!(
            prepared.staged_layers.is_empty(),
            "early cache gate should skip staging layer blobs on a warm cache"
        );
        assert_eq!(prepared.images.len(), 1);
        assert_eq!(prepared.images[0].reference, "gate:latest");
        assert_eq!(
            prepared.images[0].metadata.manifest_digest,
            loaded[0].metadata.manifest_digest,
        );
    }

    #[test]
    fn docker_load_hits_early_cache_gate_when_materialized() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let temp = tempdir().unwrap();
        let input = temp.path().join("gate.tar");
        write_test_docker_archive(&input, "gate-docker:latest");
        let cache = temp.path().join("cache");

        // First load materializes the image and records its metadata by reference.
        let loaded = runtime
            .block_on(load_archive(&cache, &input, ImageLoadOptions::default()))
            .unwrap();
        assert_eq!(loaded.len(), 1);

        // A second load must take the early cache gate: the cached metadata is found by reference (RepoTags) and no layer blob is staged.
        let prepared = load_archive_blocking(&cache, &input, ImageLoadOptions::default()).unwrap();
        assert!(
            prepared.staged_layers.is_empty(),
            "early cache gate should skip staging layer blobs on a warm cache"
        );
        assert_eq!(prepared.images.len(), 1);
        assert_eq!(prepared.images[0].reference, "gate-docker:latest");
        assert_eq!(
            prepared.images[0].metadata.manifest_digest,
            loaded[0].metadata.manifest_digest,
        );
    }

    #[test]
    fn docker_load_misses_gate_after_content_change() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let temp = tempdir().unwrap();
        let cache = temp.path().join("cache");

        // Materialize `app:latest` from one layer, recording metadata under that ref.
        let first = temp.path().join("first.tar");
        write_test_docker_archive_from_layer(&first, "app:latest", simple_layer_tar());
        runtime
            .block_on(load_archive(&cache, &first, ImageLoadOptions::default()))
            .unwrap();

        // Rebuild `app:latest` with different content (a new layer) and reload. The diff_ids no longer match the cached metadata, so the gate must fall through to
        // staging rather than reuse the stale image.
        let second = temp.path().join("second.tar");
        write_test_docker_archive_from_layer(&second, "app:latest", complex_layer_tar());
        let prepared = load_archive_blocking(&cache, &second, ImageLoadOptions::default()).unwrap();
        assert!(
            !prepared.staged_layers.is_empty(),
            "a rebuilt tag with new content must not hit the gate"
        );
    }

    #[test]
    fn docker_load_misses_gate_after_config_change() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let temp = tempdir().unwrap();
        let cache = temp.path().join("cache");
        let layer_bytes = simple_layer_tar();
        let diff_id = format!("sha256:{}", sha256_hex(&layer_bytes));

        // Materialize the first image under `app:latest`.
        let first = temp.path().join("first.tar");
        write_test_docker_archive_from_layer(&first, "app:latest", layer_bytes.clone());
        runtime
            .block_on(load_archive(&cache, &first, ImageLoadOptions::default()))
            .unwrap();

        // Rebuild the same filesystem layer with a different image config. Diff IDs
        // alone would hit the old gate, but the config digest must force a miss.
        let second = temp.path().join("second.tar");
        let config_bytes = test_config_bytes_with_cmd(&diff_id, &["sh", "-c", "echo changed"]);
        write_test_docker_archive_entries(
            &second,
            "app:latest",
            format!("{}.json", sha256_hex(&config_bytes)),
            "layer/layer.tar".into(),
            config_bytes,
            layer_bytes,
        );

        let prepared = load_archive_blocking(&cache, &second, ImageLoadOptions::default()).unwrap();
        assert!(
            !prepared.staged_layers.is_empty(),
            "a config-only rebuild must not reuse stale cached metadata"
        );
        let expected_cmd = vec!["sh".into(), "-c".into(), "echo changed".into()];
        assert_eq!(
            prepared.images[0].metadata.config.cmd.as_ref(),
            Some(&expected_cmd)
        );
    }

    #[test]
    fn docker_load_rejects_warm_archive_missing_layer_entry() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let temp = tempdir().unwrap();
        let cache = temp.path().join("cache");
        let layer_bytes = simple_layer_tar();

        let valid = temp.path().join("valid.tar");
        write_test_docker_archive_from_layer(&valid, "app:latest", layer_bytes.clone());
        runtime
            .block_on(load_archive(&cache, &valid, ImageLoadOptions::default()))
            .unwrap();

        let missing_layer = temp.path().join("missing-layer.tar");
        write_test_docker_archive_without_layer(&missing_layer, "app:latest", layer_bytes);
        let err =
            load_archive_blocking(&cache, &missing_layer, ImageLoadOptions::default()).unwrap_err();
        match err {
            ImageError::ManifestParse(message) => {
                assert!(message.contains("docker archive missing layer layer/layer.tar"));
            }
            other => panic!("expected missing layer error, got {other:?}"),
        }
    }

    #[test]
    fn oci_load_rejects_warm_archive_missing_layer_entry() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let temp = tempdir().unwrap();
        let cache = temp.path().join("cache");
        let layer_bytes = simple_layer_tar();

        let valid = temp.path().join("valid.tar");
        write_test_oci_archive_from_layer(&valid, "app:latest", layer_bytes.clone());
        runtime
            .block_on(load_archive(&cache, &valid, ImageLoadOptions::default()))
            .unwrap();

        let missing_layer = temp.path().join("missing-layer.tar");
        write_test_oci_archive_without_layer(&missing_layer, "app:latest", layer_bytes);
        let err = load_oci_archive_blocking(&cache, &missing_layer, ImageLoadOptions::default())
            .unwrap_err();
        match err {
            ImageError::ManifestParse(message) => {
                assert!(message.contains("OCI layout missing layer blob"));
            }
            other => panic!("expected missing layer error, got {other:?}"),
        }
    }

    #[test]
    fn oci_load_rejects_warm_archive_with_mismatched_config_blob() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let temp = tempdir().unwrap();
        let cache = temp.path().join("cache");
        let layer_bytes = simple_layer_tar();
        let diff_id = format!("sha256:{}", sha256_hex(&layer_bytes));

        let valid = temp.path().join("valid.tar");
        write_test_oci_archive_from_layer(&valid, "app:latest", layer_bytes.clone());
        runtime
            .block_on(load_archive(&cache, &valid, ImageLoadOptions::default()))
            .unwrap();

        let bad_config = test_config_bytes_with_cmd(&diff_id, &["sh", "-c", "echo changed"]);
        let corrupt = temp.path().join("corrupt-config.tar");
        write_test_oci_archive_with_config_blob(&corrupt, "app:latest", layer_bytes, bad_config);
        let err =
            load_oci_archive_blocking(&cache, &corrupt, ImageLoadOptions::default()).unwrap_err();
        match err {
            ImageError::ManifestParse(message) => {
                assert!(message.contains("OCI blob sha256:"));
            }
            other => panic!("expected config descriptor error, got {other:?}"),
        }
    }

    fn write_test_docker_archive(path: &Path, reference: &str) {
        write_test_docker_archive_from_layer(path, reference, simple_layer_tar());
    }

    fn write_test_docker_archive_from_layer(path: &Path, reference: &str, layer_bytes: Vec<u8>) {
        let diff_id = format!("sha256:{}", sha256_hex(&layer_bytes));
        let config_bytes = test_config_bytes(&diff_id);
        let config_name = format!("{}.json", sha256_hex(&config_bytes));

        write_test_docker_archive_entries(
            path,
            reference,
            config_name,
            "layer/layer.tar".into(),
            config_bytes,
            layer_bytes,
        );
    }

    fn write_test_docker_archive_without_layer(path: &Path, reference: &str, layer_bytes: Vec<u8>) {
        let diff_id = format!("sha256:{}", sha256_hex(&layer_bytes));
        let config_bytes = test_config_bytes(&diff_id);
        let config_name = format!("{}.json", sha256_hex(&config_bytes));
        let layer_name = "layer/layer.tar".to_string();
        let manifest_bytes = serde_json::to_vec(&vec![DockerManifestOut {
            config: config_name.clone(),
            repo_tags: vec![reference.into()],
            layers: vec![layer_name],
        }])
        .unwrap();

        let file = File::create(path).unwrap();
        let mut archive = tar::Builder::new(file);
        append_bytes(&mut archive, &config_name, &config_bytes).unwrap();
        append_bytes(&mut archive, "manifest.json", &manifest_bytes).unwrap();
        archive.finish().unwrap();
    }

    fn write_test_docker_blob_archive_from_layer(
        path: &Path,
        reference: &str,
        layer_bytes: Vec<u8>,
    ) {
        let diff_id = format!("sha256:{}", sha256_hex(&layer_bytes));
        let config_bytes = test_config_bytes(&diff_id);
        let config_name = format!("blobs/sha256/{}", sha256_hex(&config_bytes));
        let layer_name = format!("blobs/sha256/{}", sha256_hex(&layer_bytes));

        write_test_docker_archive_entries(
            path,
            reference,
            config_name,
            layer_name,
            config_bytes,
            layer_bytes,
        );
    }

    fn write_test_nested_oci_archive(
        path: &Path,
        reference: Option<&str>,
        layer_bytes: Vec<u8>,
        index_depth: usize,
    ) {
        assert!(index_depth > 0);

        let diff_id = format!("sha256:{}", sha256_hex(&layer_bytes));
        let config_bytes = test_config_bytes(&diff_id);
        let config_hex = sha256_hex(&config_bytes);
        let layer_hex = sha256_hex(&layer_bytes);
        let manifest_bytes = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST_MEDIA_TYPE,
            "config": {
                "mediaType": OCI_CONFIG_MEDIA_TYPE,
                "digest": format!("sha256:{config_hex}"),
                "size": config_bytes.len(),
            },
            "layers": [{
                "mediaType": OCI_LAYER_MEDIA_TYPE,
                "digest": format!("sha256:{layer_hex}"),
                "size": layer_bytes.len(),
            }],
        }))
        .unwrap();
        let manifest_hex = sha256_hex(&manifest_bytes);
        let host = Platform::host_linux();
        let mut target_descriptor = serde_json::json!({
            "mediaType": OCI_MANIFEST_MEDIA_TYPE,
            "digest": format!("sha256:{manifest_hex}"),
            "size": manifest_bytes.len(),
            "platform": {
                "architecture": host.arch.to_string(),
                "os": host.os.to_string(),
            },
        });
        let mut metadata_blobs = vec![(manifest_hex, manifest_bytes)];

        for _ in 0..index_depth {
            let index_bytes = serde_json::to_vec(&serde_json::json!({
                "schemaVersion": 2,
                "mediaType": OCI_INDEX_MEDIA_TYPE,
                "manifests": [target_descriptor],
            }))
            .unwrap();
            let index_hex = sha256_hex(&index_bytes);
            target_descriptor = serde_json::json!({
                "mediaType": OCI_INDEX_MEDIA_TYPE,
                "digest": format!("sha256:{index_hex}"),
                "size": index_bytes.len(),
            });
            metadata_blobs.push((index_hex, index_bytes));
        }

        if let Some(reference) = reference {
            target_descriptor["annotations"] = serde_json::json!({
                (OCI_REF_NAME_ANNOTATION): reference,
            });
        }
        let root_index_bytes = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": OCI_INDEX_MEDIA_TYPE,
            "manifests": [target_descriptor],
        }))
        .unwrap();

        let file = File::create(path).unwrap();
        let mut archive = tar::Builder::new(file);
        append_bytes(
            &mut archive,
            "oci-layout",
            br#"{"imageLayoutVersion":"1.0.0"}"#,
        )
        .unwrap();
        append_bytes(&mut archive, "index.json", &root_index_bytes).unwrap();
        append_bytes(
            &mut archive,
            &format!("blobs/sha256/{config_hex}"),
            &config_bytes,
        )
        .unwrap();
        for (hex, bytes) in metadata_blobs {
            append_bytes(&mut archive, &format!("blobs/sha256/{hex}"), &bytes).unwrap();
        }
        append_bytes(
            &mut archive,
            &format!("blobs/sha256/{layer_hex}"),
            &layer_bytes,
        )
        .unwrap();
        archive.finish().unwrap();
    }

    /// Builds an OCI layout whose nested index level mixes a resolvable
    /// host-compatible image index with two branches that must never be read:
    /// an incompatible-platform image index and an unknown media type. Both of
    /// those descriptors reference blobs that are intentionally omitted from the
    /// archive, so the load only succeeds if their branches are skipped.
    fn write_test_mixed_nested_oci_archive(path: &Path, reference: &str, layer_bytes: Vec<u8>) {
        let host = Platform::host_linux();
        let diff_id = format!("sha256:{}", sha256_hex(&layer_bytes));
        let config_bytes = test_config_bytes(&diff_id);
        let config_hex = sha256_hex(&config_bytes);
        let layer_hex = sha256_hex(&layer_bytes);

        let manifest_bytes = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST_MEDIA_TYPE,
            "config": {
                "mediaType": OCI_CONFIG_MEDIA_TYPE,
                "digest": format!("sha256:{config_hex}"),
                "size": config_bytes.len(),
            },
            "layers": [{
                "mediaType": OCI_LAYER_MEDIA_TYPE,
                "digest": format!("sha256:{layer_hex}"),
                "size": layer_bytes.len(),
            }],
        }))
        .unwrap();
        let manifest_hex = sha256_hex(&manifest_bytes);

        // Host-compatible branch: an image index that resolves to the manifest.
        let inner_index_bytes = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": OCI_INDEX_MEDIA_TYPE,
            "manifests": [{
                "mediaType": OCI_MANIFEST_MEDIA_TYPE,
                "digest": format!("sha256:{manifest_hex}"),
                "size": manifest_bytes.len(),
                "platform": {
                    "architecture": host.arch.to_string(),
                    "os": host.os.to_string(),
                },
            }],
        }))
        .unwrap();
        let inner_index_hex = sha256_hex(&inner_index_bytes);

        // Digests for descriptors whose blobs are deliberately absent from the
        // archive: reaching either branch would fail the load.
        let absent_incompatible_hex = sha256_hex(b"absent-incompatible-platform-index");
        let absent_unknown_hex = sha256_hex(b"absent-unknown-media-type");

        // Nested index level holding the three siblings under test.
        let mixed_index_bytes = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": OCI_INDEX_MEDIA_TYPE,
            "manifests": [
                {
                    "mediaType": OCI_INDEX_MEDIA_TYPE,
                    "digest": format!("sha256:{inner_index_hex}"),
                    "size": inner_index_bytes.len(),
                },
                {
                    "mediaType": OCI_INDEX_MEDIA_TYPE,
                    "digest": format!("sha256:{absent_incompatible_hex}"),
                    "size": 0,
                    "platform": {
                        "architecture": "sparc64",
                        "os": "solaris",
                    },
                },
                {
                    "mediaType": "application/vnd.example.unknown.v1+json",
                    "digest": format!("sha256:{absent_unknown_hex}"),
                    "size": 0,
                },
            ],
        }))
        .unwrap();
        let mixed_index_hex = sha256_hex(&mixed_index_bytes);

        // Root index nests the mixed level one level below index.json and carries
        // the reference annotation so it propagates to the resolved manifest.
        let root_index_bytes = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": OCI_INDEX_MEDIA_TYPE,
            "manifests": [{
                "mediaType": OCI_INDEX_MEDIA_TYPE,
                "digest": format!("sha256:{mixed_index_hex}"),
                "size": mixed_index_bytes.len(),
                "annotations": {
                    (OCI_REF_NAME_ANNOTATION): reference,
                },
            }],
        }))
        .unwrap();

        let file = File::create(path).unwrap();
        let mut archive = tar::Builder::new(file);
        append_bytes(
            &mut archive,
            "oci-layout",
            br#"{"imageLayoutVersion":"1.0.0"}"#,
        )
        .unwrap();
        append_bytes(&mut archive, "index.json", &root_index_bytes).unwrap();
        for (hex, bytes) in [
            (config_hex, config_bytes),
            (manifest_hex, manifest_bytes),
            (inner_index_hex, inner_index_bytes),
            (mixed_index_hex, mixed_index_bytes),
        ] {
            append_bytes(&mut archive, &format!("blobs/sha256/{hex}"), &bytes).unwrap();
        }
        append_bytes(
            &mut archive,
            &format!("blobs/sha256/{layer_hex}"),
            &layer_bytes,
        )
        .unwrap();
        archive.finish().unwrap();
    }

    fn write_test_oci_archive_from_layer(path: &Path, reference: &str, layer_bytes: Vec<u8>) {
        let diff_id = format!("sha256:{}", sha256_hex(&layer_bytes));
        write_test_oci_archive_with_diff_id(path, reference, layer_bytes, &diff_id);
    }

    fn write_test_oci_archive_with_diff_id(
        path: &Path,
        reference: &str,
        layer_bytes: Vec<u8>,
        diff_id: &str,
    ) {
        let config_bytes = test_config_bytes(diff_id);
        let config_hex = sha256_hex(&config_bytes);
        let layer_hex = sha256_hex(&layer_bytes);
        let manifest_bytes = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST_MEDIA_TYPE,
            "config": {
                "mediaType": OCI_CONFIG_MEDIA_TYPE,
                "digest": format!("sha256:{config_hex}"),
                "size": config_bytes.len(),
            },
            "layers": [{
                "mediaType": OCI_LAYER_MEDIA_TYPE,
                "digest": format!("sha256:{layer_hex}"),
                "size": layer_bytes.len(),
            }],
        }))
        .unwrap();
        let manifest_hex = sha256_hex(&manifest_bytes);
        let host = Platform::host_linux();
        let index_bytes = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": OCI_INDEX_MEDIA_TYPE,
            "manifests": [{
                "mediaType": OCI_MANIFEST_MEDIA_TYPE,
                "digest": format!("sha256:{manifest_hex}"),
                "size": manifest_bytes.len(),
                "platform": {
                    "architecture": host.arch.to_string(),
                    "os": host.os.to_string(),
                },
                "annotations": {
                    (OCI_REF_NAME_ANNOTATION): reference,
                },
            }],
        }))
        .unwrap();

        let file = File::create(path).unwrap();
        let mut archive = tar::Builder::new(file);
        append_bytes(
            &mut archive,
            "oci-layout",
            br#"{"imageLayoutVersion":"1.0.0"}"#,
        )
        .unwrap();
        append_bytes(&mut archive, "index.json", &index_bytes).unwrap();
        append_bytes(
            &mut archive,
            &format!("blobs/sha256/{config_hex}"),
            &config_bytes,
        )
        .unwrap();
        append_bytes(
            &mut archive,
            &format!("blobs/sha256/{manifest_hex}"),
            &manifest_bytes,
        )
        .unwrap();
        append_bytes(
            &mut archive,
            &format!("blobs/sha256/{layer_hex}"),
            &layer_bytes,
        )
        .unwrap();
        archive.finish().unwrap();
    }

    fn write_test_oci_archive_without_layer(path: &Path, reference: &str, layer_bytes: Vec<u8>) {
        let diff_id = format!("sha256:{}", sha256_hex(&layer_bytes));
        let config_bytes = test_config_bytes(&diff_id);
        let config_hex = sha256_hex(&config_bytes);
        let layer_hex = sha256_hex(&layer_bytes);
        let manifest_bytes = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST_MEDIA_TYPE,
            "config": {
                "mediaType": OCI_CONFIG_MEDIA_TYPE,
                "digest": format!("sha256:{config_hex}"),
                "size": config_bytes.len(),
            },
            "layers": [{
                "mediaType": OCI_LAYER_MEDIA_TYPE,
                "digest": format!("sha256:{layer_hex}"),
                "size": layer_bytes.len(),
            }],
        }))
        .unwrap();
        let manifest_hex = sha256_hex(&manifest_bytes);
        let index_bytes = test_oci_index_bytes(reference, &manifest_hex, manifest_bytes.len());

        let file = File::create(path).unwrap();
        let mut archive = tar::Builder::new(file);
        append_bytes(
            &mut archive,
            "oci-layout",
            br#"{"imageLayoutVersion":"1.0.0"}"#,
        )
        .unwrap();
        append_bytes(&mut archive, "index.json", &index_bytes).unwrap();
        append_bytes(
            &mut archive,
            &format!("blobs/sha256/{config_hex}"),
            &config_bytes,
        )
        .unwrap();
        append_bytes(
            &mut archive,
            &format!("blobs/sha256/{manifest_hex}"),
            &manifest_bytes,
        )
        .unwrap();
        archive.finish().unwrap();
    }

    fn write_test_oci_archive_with_config_blob(
        path: &Path,
        reference: &str,
        layer_bytes: Vec<u8>,
        stored_config_bytes: Vec<u8>,
    ) {
        let diff_id = format!("sha256:{}", sha256_hex(&layer_bytes));
        let manifest_config_bytes = test_config_bytes(&diff_id);
        let config_hex = sha256_hex(&manifest_config_bytes);
        let layer_hex = sha256_hex(&layer_bytes);
        let manifest_bytes = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST_MEDIA_TYPE,
            "config": {
                "mediaType": OCI_CONFIG_MEDIA_TYPE,
                "digest": format!("sha256:{config_hex}"),
                "size": manifest_config_bytes.len(),
            },
            "layers": [{
                "mediaType": OCI_LAYER_MEDIA_TYPE,
                "digest": format!("sha256:{layer_hex}"),
                "size": layer_bytes.len(),
            }],
        }))
        .unwrap();
        let manifest_hex = sha256_hex(&manifest_bytes);
        let index_bytes = test_oci_index_bytes(reference, &manifest_hex, manifest_bytes.len());

        let file = File::create(path).unwrap();
        let mut archive = tar::Builder::new(file);
        append_bytes(
            &mut archive,
            "oci-layout",
            br#"{"imageLayoutVersion":"1.0.0"}"#,
        )
        .unwrap();
        append_bytes(&mut archive, "index.json", &index_bytes).unwrap();
        append_bytes(
            &mut archive,
            &format!("blobs/sha256/{config_hex}"),
            &stored_config_bytes,
        )
        .unwrap();
        append_bytes(
            &mut archive,
            &format!("blobs/sha256/{manifest_hex}"),
            &manifest_bytes,
        )
        .unwrap();
        append_bytes(
            &mut archive,
            &format!("blobs/sha256/{layer_hex}"),
            &layer_bytes,
        )
        .unwrap();
        archive.finish().unwrap();
    }

    fn simple_layer_tar() -> Vec<u8> {
        let mut layer_bytes = Vec::new();
        {
            let mut layer = tar::Builder::new(&mut layer_bytes);
            let data = b"hello from archive\n";
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_mode(0o644);
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(0);
            header.set_size(data.len() as u64);
            header.set_cksum();
            layer
                .append_data(&mut header, "hello.txt", Cursor::new(data))
                .unwrap();
            layer.finish().unwrap();
        }

        layer_bytes
    }

    fn test_config_bytes(diff_id: &str) -> Vec<u8> {
        test_config_bytes_with_cmd(diff_id, &["cat", "/hello.txt"])
    }

    fn test_config_bytes_with_cmd(diff_id: &str, cmd: &[&str]) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "architecture": "arm64",
            "os": "linux",
            "config": {
                "Env": ["PATH=/usr/bin"],
                "Cmd": cmd,
            },
            "rootfs": {
                "type": "layers",
                "diff_ids": [diff_id],
            },
        }))
        .unwrap()
    }

    fn test_oci_index_bytes(reference: &str, manifest_hex: &str, manifest_len: usize) -> Vec<u8> {
        let host = Platform::host_linux();
        serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": OCI_INDEX_MEDIA_TYPE,
            "manifests": [{
                "mediaType": OCI_MANIFEST_MEDIA_TYPE,
                "digest": format!("sha256:{manifest_hex}"),
                "size": manifest_len,
                "platform": {
                    "architecture": host.arch.to_string(),
                    "os": host.os.to_string(),
                },
                "annotations": {
                    (OCI_REF_NAME_ANNOTATION): reference,
                },
            }],
        }))
        .unwrap()
    }

    fn write_test_docker_archive_entries(
        path: &Path,
        reference: &str,
        config_name: String,
        layer_name: String,
        config_bytes: Vec<u8>,
        layer_bytes: Vec<u8>,
    ) {
        let manifest_bytes = serde_json::to_vec(&vec![DockerManifestOut {
            config: config_name.clone(),
            repo_tags: vec![reference.into()],
            layers: vec![layer_name.clone()],
        }])
        .unwrap();

        let file = File::create(path).unwrap();
        let mut archive = tar::Builder::new(file);
        append_bytes(&mut archive, &config_name, &config_bytes).unwrap();
        append_bytes(&mut archive, "manifest.json", &manifest_bytes).unwrap();

        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_size(layer_bytes.len() as u64);
        header.set_cksum();
        archive
            .append_data(&mut header, layer_name, Cursor::new(layer_bytes))
            .unwrap();
        archive.finish().unwrap();
    }

    fn complex_layer_tar() -> Vec<u8> {
        let mut layer_bytes = Vec::new();
        {
            let mut layer = tar::Builder::new(&mut layer_bytes);
            append_test_dir(&mut layer, "bin", 0o755, 0, 0, 1);
            append_test_dir(&mut layer, "cache", 0o755, 0, 0, 1);
            append_test_dir(&mut layer, "etc", 0o755, 0, 0, 1);
            append_test_dir(&mut layer, "var", 0o755, 0, 0, 1);
            append_test_file(
                &mut layer,
                "etc/config.txt",
                b"shared config\n",
                0o640,
                1000,
                1001,
                42,
            );
            append_test_hardlink(&mut layer, "etc/config.link", "etc/config.txt");
            append_test_symlink(&mut layer, "bin/config", "../etc/config.txt");
            append_test_file(&mut layer, "var/.wh.deleted", b"", 0o000, 0, 0, 1);
            append_test_file(&mut layer, "cache/.wh..wh..opq", b"", 0o000, 0, 0, 1);
            layer.finish().unwrap();
        }
        layer_bytes
    }

    fn append_test_dir(
        layer: &mut tar::Builder<&mut Vec<u8>>,
        path: &str,
        mode: u32,
        uid: u64,
        gid: u64,
        mtime: u64,
    ) {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Directory);
        header.set_mode(mode);
        header.set_uid(uid);
        header.set_gid(gid);
        header.set_mtime(mtime);
        header.set_size(0);
        header.set_cksum();
        layer.append_data(&mut header, path, io::empty()).unwrap();
    }

    fn append_test_file(
        layer: &mut tar::Builder<&mut Vec<u8>>,
        path: &str,
        data: &[u8],
        mode: u32,
        uid: u64,
        gid: u64,
        mtime: u64,
    ) {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_mode(mode);
        header.set_uid(uid);
        header.set_gid(gid);
        header.set_mtime(mtime);
        header.set_size(data.len() as u64);
        header.set_cksum();
        layer
            .append_data(&mut header, path, Cursor::new(data))
            .unwrap();
    }

    fn append_test_hardlink(layer: &mut tar::Builder<&mut Vec<u8>>, path: &str, target: &str) {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Link);
        header.set_size(0);
        layer.append_link(&mut header, path, target).unwrap();
    }

    fn append_test_symlink(layer: &mut tar::Builder<&mut Vec<u8>>, path: &str, target: &str) {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_mode(0o777);
        header.set_size(0);
        layer
            .append_link_literal(&mut header, Path::new(path), target.as_bytes())
            .unwrap();
    }

    #[derive(Debug)]
    struct SavedLayerEntry {
        entry_type: tar::EntryType,
        link_name: Option<String>,
        mode: u32,
        uid: u64,
        gid: u64,
        mtime: u64,
        data: Vec<u8>,
    }

    fn saved_layer_entries(path: &Path) -> BTreeMap<String, SavedLayerEntry> {
        let file = File::open(path).unwrap();
        let mut archive = tar::Archive::new(file);
        let mut layer_bytes = None;

        for entry in archive.entries().unwrap() {
            let mut entry = entry.unwrap();
            let entry_path = entry.path().unwrap().to_string_lossy().into_owned();
            if entry_path.ends_with("/layer.tar") {
                assert!(layer_bytes.is_none());
                let mut data = Vec::new();
                entry.read_to_end(&mut data).unwrap();
                layer_bytes = Some(data);
            }
        }

        let layer_bytes = layer_bytes.unwrap();
        let mut layer = tar::Archive::new(Cursor::new(layer_bytes));
        let mut entries = BTreeMap::new();

        for entry in layer.entries().unwrap() {
            let mut entry = entry.unwrap();
            let path = entry.path().unwrap().to_string_lossy().into_owned();
            let header = entry.header();
            let entry_type = header.entry_type();
            let mode = header.mode().unwrap();
            let uid = header.uid().unwrap();
            let gid = header.gid().unwrap();
            let mtime = header.mtime().unwrap();
            let link_name = if matches!(entry_type, tar::EntryType::Link | tar::EntryType::Symlink)
            {
                Some(String::from_utf8_lossy(entry.link_name_bytes().unwrap().as_ref()).into())
            } else {
                None
            };
            let mut data = Vec::new();
            entry.read_to_end(&mut data).unwrap();

            entries.insert(
                path,
                SavedLayerEntry {
                    entry_type,
                    link_name,
                    mode,
                    uid,
                    gid,
                    mtime,
                    data,
                },
            );
        }

        entries
    }

    fn save_request_from_loaded(image: &LoadedImage) -> ImageSaveRequest {
        let host = Platform::host_linux();
        ImageSaveRequest {
            reference: image.reference.clone(),
            config: ImageSaveConfig {
                architecture: Some(host.arch.to_string()),
                os: Some(host.os.to_string()),
                env: image.metadata.config.env.clone(),
                entrypoint: image.metadata.config.entrypoint.clone(),
                cmd: image.metadata.config.cmd.clone(),
                working_dir: image.metadata.config.working_dir.clone(),
                user: image.metadata.config.user.clone(),
                labels: image
                    .metadata
                    .config
                    .labels
                    .iter()
                    .map(|(key, value)| (key.clone(), value.clone()))
                    .collect(),
            },
            raw_config_json: image.metadata.raw_config_json.clone(),
            layers: image
                .metadata
                .layers
                .iter()
                .map(|layer| ImageSaveLayer {
                    diff_id: layer.diff_id.clone(),
                })
                .collect(),
        }
    }
}
