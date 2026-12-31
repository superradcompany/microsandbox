//! Go volume adapters share the Rust directory capability and retain Go filesystem semantics.

use std::{
    collections::HashMap,
    io::Write,
    os::raw::{c_char, c_uchar},
    path::Path,
    sync::{
        Arc, OnceLock, RwLock,
        atomic::{AtomicU64, Ordering},
    },
};

use base64::Engine;
#[cfg(feature = "local")]
use cap_std::fs::Metadata;
#[cfg(windows)]
use cap_std::fs::MetadataExt;
use cap_std::fs::{DirBuilder, OpenOptions};
#[cfg(unix)]
use cap_std::fs::{DirBuilderExt, OpenOptionsExt};
#[cfg(feature = "local")]
use microsandbox::sandbox::fs::{FsEntry, FsEntryKind, FsMetadata};
#[cfg(feature = "local")]
use microsandbox::volume::fs::RootedVolumeFs;
use microsandbox::{
    MicrosandboxError, MicrosandboxResult, configured_context,
    volume::{VolumeFs, VolumeFsReadStream, VolumeFsWriteSink},
};
use serde_json::{Value, json};
#[cfg(feature = "local")]
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[cfg(feature = "local")]
use crate::fs_metadata::fs_entry_metadata_json;
use crate::fs_metadata::{fs_list_metadata_json, fs_metadata_json};
use crate::{FfiError, Handle, cstr, run, run_c};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

#[cfg(windows)]
const ERROR_PATH_NOT_FOUND: i32 = 3;

#[cfg(feature = "local")]
const STREAM_CHUNK_SIZE: usize = 64 * 1024;

static NEXT_VOLUME_READ_HANDLE: AtomicU64 = AtomicU64::new(1);
static NEXT_VOLUME_WRITE_HANDLE: AtomicU64 = AtomicU64::new(1);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[cfg(feature = "local")]
struct LocalOperationError {
    error: MicrosandboxError,
    volume_path: Option<String>,
}

enum VolumeReadStreamState {
    #[cfg(feature = "local")]
    Local {
        file: tokio::fs::File,
        buf: Vec<u8>,
    },
    Cloud(VolumeFsReadStream),
}

enum VolumeWriteStreamState {
    #[cfg(feature = "local")]
    Local(tokio::fs::File),
    Cloud(VolumeFsWriteSink),
}

type VolumeReadEntry = Arc<tokio::sync::Mutex<VolumeReadStreamState>>;
type VolumeWriteEntry = Arc<tokio::sync::Mutex<Option<VolumeWriteStreamState>>>;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl VolumeReadStreamState {
    async fn recv(&mut self) -> Result<Option<Vec<u8>>, FfiError> {
        match self {
            #[cfg(feature = "local")]
            Self::Local { file, buf } => {
                let read = file
                    .read(buf)
                    .await
                    .map_err(|error| local_error(MicrosandboxError::from(error)))?;
                if read == 0 {
                    Ok(None)
                } else {
                    Ok(Some(buf[..read].to_vec()))
                }
            }
            Self::Cloud(stream) => stream
                .recv()
                .await
                .map_err(FfiError::from)
                .map(|chunk| chunk.map(|bytes| bytes.to_vec())),
        }
    }
}

impl VolumeWriteStreamState {
    async fn write(&mut self, data: &[u8]) -> Result<(), FfiError> {
        match self {
            #[cfg(feature = "local")]
            Self::Local(file) => {
                file.write_all(data)
                    .await
                    .map_err(|error| local_error(MicrosandboxError::from(error)))?;
                file.flush()
                    .await
                    .map_err(|error| local_error(MicrosandboxError::from(error)))
            }
            Self::Cloud(sink) => sink.write(data).await.map_err(FfiError::from),
        }
    }

    async fn close(self) -> Result<(), FfiError> {
        match self {
            #[cfg(feature = "local")]
            Self::Local(mut file) => file
                .flush()
                .await
                .map_err(|error| local_error(MicrosandboxError::from(error))),
            Self::Cloud(sink) => sink.close().await.map_err(FfiError::from),
        }
    }
}

#[cfg(feature = "local")]
impl LocalOperationError {
    fn at(error: MicrosandboxError, path: &str) -> Self {
        Self {
            error,
            volume_path: Some(path.to_owned()),
        }
    }

    fn from_io(error: std::io::Error, path: &str) -> Self {
        Self::at(MicrosandboxError::from(error), path)
    }

    fn into_ffi(self) -> FfiError {
        let mut native = local_error(self.error);
        native.set_volume_path(self.volume_path);
        native
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

#[cfg(feature = "local")]
impl From<MicrosandboxError> for LocalOperationError {
    fn from(error: MicrosandboxError) -> Self {
        Self {
            error,
            volume_path: None,
        }
    }
}

#[cfg(feature = "local")]
impl From<std::io::Error> for LocalOperationError {
    fn from(error: std::io::Error) -> Self {
        Self {
            error: MicrosandboxError::from(error),
            volume_path: None,
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

pub(crate) async fn dispatch(target: &str, op: &str, args: &Value) -> Result<String, FfiError> {
    let _path = args["path"]
        .as_str()
        .ok_or_else(|| FfiError::invalid_argument("missing volume fs path"))?;
    if let Some(op) = op.strip_prefix("local_") {
        // The explicit root is retained by the Go handle. Never resolve it through
        // the process's current default backend or volume name.
        if !Path::new(target).is_absolute() {
            return Err(FfiError::invalid_argument(
                "local volume root must be absolute",
            ));
        }
        let target = target.to_owned();
        let op = op.to_owned();
        let args = args.clone();
        return tokio::task::spawn_blocking(move || local_dispatch(&target, &op, &args))
            .await
            .map_err(|error| {
                FfiError::internal(format!("volume filesystem task failed: {error}"))
            })?;
    }

    // Keep the existing cloud request shape and immutable cloud-id target intact.
    let fs = VolumeFs::with_backend(configured_context(), target);
    dispatch_fs(fs, op, args).await
}

async fn dispatch_fs(fs: VolumeFs<'_>, op: &str, args: &Value) -> Result<String, FfiError> {
    let path = args["path"]
        .as_str()
        .ok_or_else(|| FfiError::invalid_argument("missing volume fs path"))?;
    match op {
        "read" => Ok(
            json!({"data_b64": base64::engine::general_purpose::STANDARD.encode(
                fs.read(path).await.map_err(FfiError::from)?
            )})
            .to_string(),
        ),
        "write" => {
            fs.write(path, decode_data(args)?)
                .await
                .map_err(FfiError::from)?;
            Ok(json!({"ok": true}).to_string())
        }
        "mkdir" => {
            fs.mkdir(path).await.map_err(FfiError::from)?;
            Ok(json!({"ok": true}).to_string())
        }
        "remove" => {
            if args["recursive"].as_bool().unwrap_or(false) {
                fs.remove_dir(path).await.map_err(FfiError::from)?;
            } else {
                fs.remove(path).await.map_err(FfiError::from)?;
            }
            Ok(json!({"ok": true}).to_string())
        }
        "exists" => {
            Ok(json!({"exists": fs.exists(path).await.map_err(FfiError::from)?}).to_string())
        }
        "list" => {
            let entries = fs.list(path).await.map_err(FfiError::from)?;
            fs_list_metadata_json(&entries)
        }
        "stat" => {
            let metadata = fs.stat(path).await.map_err(FfiError::from)?;
            Ok(fs_metadata_json(&metadata).to_string())
        }
        "copy" => {
            let dst = args["dst"]
                .as_str()
                .ok_or_else(|| FfiError::invalid_argument("missing volume fs destination"))?;
            fs.copy(path, dst).await.map_err(FfiError::from)?;
            Ok(json!({"ok": true}).to_string())
        }
        "rename" => {
            let dst = args["dst"]
                .as_str()
                .ok_or_else(|| FfiError::invalid_argument("missing volume fs destination"))?;
            fs.rename(path, dst).await.map_err(FfiError::from)?;
            Ok(json!({"ok": true}).to_string())
        }
        _ => Err(FfiError::invalid_argument("unknown volume fs operation")),
    }
}

fn local_dispatch(target: &str, op: &str, args: &Value) -> Result<String, FfiError> {
    #[cfg(not(feature = "local"))]
    {
        Err(FfiError::from(MicrosandboxError::local_only(
            microsandbox::Operation::VolumeFsRead,
        )))
    }
    #[cfg(feature = "local")]
    {
        let data = if op == "write" {
            Some(decode_data(args)?)
        } else {
            None
        };
        let operation = || -> Result<Value, LocalOperationError> {
            let opened = if op == "mkdir" {
                RootedVolumeFs::open_or_create(Path::new(target))
            } else {
                RootedVolumeFs::open(Path::new(target))
            };
            let root = match opened {
                Ok(root) => root,
                Err(MicrosandboxError::Io(error))
                    if op == "exists" && error.kind() == std::io::ErrorKind::NotFound =>
                {
                    return Ok(json!({"exists": false}));
                }
                Err(MicrosandboxError::Io(error))
                    if op == "remove"
                        && args["recursive"].as_bool().unwrap_or(false)
                        && error.kind() == std::io::ErrorKind::NotFound =>
                {
                    return Ok(json!({"ok": true}));
                }
                Err(error) => return Err(error.into()),
            };
            local_operation(root, op, args, data)
        };
        operation()
            .map(|value| value.to_string())
            .map_err(LocalOperationError::into_ffi)
    }
}

/// Dispatch against the retained resource, including local identity validation under its name lock.
pub(crate) async fn dispatch_volume(
    volume: &microsandbox::Volume,
    op: &str,
    args: &Value,
) -> Result<String, FfiError> {
    #[cfg(feature = "local")]
    if volume.local_state().is_some() {
        let data = if op == "write" {
            Some(decode_data(args)?)
        } else {
            None
        };
        let op = op.to_owned();
        let args = args.clone();
        let outcome = volume
            .fs()
            .with_local_root(
                move |root| -> MicrosandboxResult<Result<Value, LocalOperationError>> {
                    Ok(local_operation(root, &op, &args, data))
                },
            )
            .await;
        return match outcome {
            Ok(Ok(value)) => Ok(value.to_string()),
            Ok(Err(error)) => Err(error.into_ffi()),
            Err(error) => Err(local_error(error)),
        };
    }
    dispatch_fs(volume.fs(), op, args).await
}

fn volume_read_registry() -> &'static RwLock<HashMap<Handle, VolumeReadEntry>> {
    static REG: OnceLock<RwLock<HashMap<Handle, VolumeReadEntry>>> = OnceLock::new();
    REG.get_or_init(|| RwLock::new(HashMap::new()))
}

fn volume_write_registry() -> &'static RwLock<HashMap<Handle, VolumeWriteEntry>> {
    static REG: OnceLock<RwLock<HashMap<Handle, VolumeWriteEntry>>> = OnceLock::new();
    REG.get_or_init(|| RwLock::new(HashMap::new()))
}

fn register_volume_read_stream(stream: VolumeReadStreamState) -> Result<Handle, FfiError> {
    let handle = NEXT_VOLUME_READ_HANDLE.fetch_add(1, Ordering::Relaxed);
    volume_read_registry()
        .write()
        .map_err(|_| FfiError::internal("volume_read registry poisoned"))?
        .insert(handle, Arc::new(tokio::sync::Mutex::new(stream)));
    Ok(handle)
}

fn get_volume_read_stream(handle: Handle) -> Result<VolumeReadEntry, FfiError> {
    volume_read_registry()
        .read()
        .map_err(|_| FfiError::internal("volume_read registry poisoned"))?
        .get(&handle)
        .cloned()
        .ok_or_else(|| FfiError::invalid_handle(handle))
}

fn remove_volume_read_stream(handle: Handle) -> Option<VolumeReadEntry> {
    volume_read_registry()
        .write()
        .ok()
        .and_then(|mut registry| registry.remove(&handle))
}

fn register_volume_write_stream(stream: VolumeWriteStreamState) -> Result<Handle, FfiError> {
    let handle = NEXT_VOLUME_WRITE_HANDLE.fetch_add(1, Ordering::Relaxed);
    volume_write_registry()
        .write()
        .map_err(|_| FfiError::internal("volume_write registry poisoned"))?
        .insert(handle, Arc::new(tokio::sync::Mutex::new(Some(stream))));
    Ok(handle)
}

fn get_volume_write_stream(handle: Handle) -> Result<VolumeWriteEntry, FfiError> {
    volume_write_registry()
        .read()
        .map_err(|_| FfiError::internal("volume_write registry poisoned"))?
        .get(&handle)
        .cloned()
        .ok_or_else(|| FfiError::invalid_handle(handle))
}

fn take_volume_write_stream(handle: Handle) -> Result<VolumeWriteEntry, FfiError> {
    volume_write_registry()
        .write()
        .map_err(|_| FfiError::internal("volume_write registry poisoned"))?
        .remove(&handle)
        .ok_or_else(|| FfiError::invalid_handle(handle))
}

async fn open_volume_read_stream(
    volume: &microsandbox::Volume,
    path: String,
    clean_path: String,
) -> Result<VolumeReadStreamState, FfiError> {
    #[cfg(feature = "local")]
    if volume.local_state().is_some() {
        let local_path = path.clone();
        let local_clean_path = clean_path.clone();
        let file = volume
            .fs()
            .with_local_root(move |root| {
                let resolved = checked_local_path(&root, "read", &local_path, &local_clean_path)?;
                Ok(root.dir.open(resolved)?.into_std())
            })
            .await
            .map_err(local_error)?;
        return Ok(VolumeReadStreamState::Local {
            file: tokio::fs::File::from_std(file),
            buf: vec![0u8; STREAM_CHUNK_SIZE],
        });
    }
    let stream = volume
        .fs()
        .read_stream(&path)
        .await
        .map_err(FfiError::from)?;
    Ok(VolumeReadStreamState::Cloud(stream))
}

async fn open_volume_write_stream(
    volume: &microsandbox::Volume,
    path: String,
    clean_path: String,
) -> Result<VolumeWriteStreamState, FfiError> {
    #[cfg(feature = "local")]
    if volume.local_state().is_some() {
        let local_path = path.clone();
        let local_clean_path = clean_path.clone();
        let file = volume
            .fs()
            .with_local_root(move |root| {
                let resolved = checked_local_path(&root, "write", &local_path, &local_clean_path)?;
                root.ensure_parent(&resolved)?;
                Ok(root.dir.create(resolved)?.into_std())
            })
            .await
            .map_err(local_error)?;
        return Ok(VolumeWriteStreamState::Local(tokio::fs::File::from_std(
            file,
        )));
    }
    let sink = volume
        .fs()
        .write_stream(&path)
        .await
        .map_err(FfiError::from)?;
    Ok(VolumeWriteStreamState::Cloud(sink))
}

#[cfg(feature = "local")]
async fn open_local_root_read_stream(
    target: &str,
    path: &str,
    clean_path: &str,
) -> Result<VolumeReadStreamState, FfiError> {
    let target = target.to_owned();
    let path = path.to_owned();
    let clean_path = clean_path.to_owned();
    let file = tokio::task::spawn_blocking(move || -> MicrosandboxResult<std::fs::File> {
        let root = RootedVolumeFs::open(Path::new(&target))?;
        let resolved = checked_local_path(&root, "read", &path, &clean_path)?;
        Ok(root.dir.open(resolved)?.into_std())
    })
    .await
    .map_err(|error| FfiError::internal(format!("volume filesystem task failed: {error}")))?
    .map_err(local_error)?;
    Ok(VolumeReadStreamState::Local {
        file: tokio::fs::File::from_std(file),
        buf: vec![0u8; STREAM_CHUNK_SIZE],
    })
}

#[cfg(not(feature = "local"))]
async fn open_local_root_read_stream(
    _target: &str,
    _path: &str,
    _clean_path: &str,
) -> Result<VolumeReadStreamState, FfiError> {
    Err(FfiError::from(MicrosandboxError::local_only(
        microsandbox::Operation::VolumeFsReadStream,
    )))
}

#[cfg(feature = "local")]
async fn open_local_root_write_stream(
    target: &str,
    path: &str,
    clean_path: &str,
) -> Result<VolumeWriteStreamState, FfiError> {
    let target = target.to_owned();
    let path = path.to_owned();
    let clean_path = clean_path.to_owned();
    let file = tokio::task::spawn_blocking(move || -> MicrosandboxResult<std::fs::File> {
        let root = RootedVolumeFs::open(Path::new(&target))?;
        let resolved = checked_local_path(&root, "write", &path, &clean_path)?;
        root.ensure_parent(&resolved)?;
        Ok(root.dir.create(resolved)?.into_std())
    })
    .await
    .map_err(|error| FfiError::internal(format!("volume filesystem task failed: {error}")))?
    .map_err(local_error)?;
    Ok(VolumeWriteStreamState::Local(tokio::fs::File::from_std(
        file,
    )))
}

#[cfg(not(feature = "local"))]
async fn open_local_root_write_stream(
    _target: &str,
    _path: &str,
    _clean_path: &str,
) -> Result<VolumeWriteStreamState, FfiError> {
    Err(FfiError::from(MicrosandboxError::local_only(
        microsandbox::Operation::VolumeFsWriteStream,
    )))
}

async fn open_target_read_stream(
    target: &str,
    path: String,
    clean_path: String,
) -> Result<VolumeReadStreamState, FfiError> {
    if Path::new(target).is_absolute() {
        return open_local_root_read_stream(target, &path, &clean_path).await;
    }
    let stream = VolumeFs::with_backend(configured_context(), target)
        .read_stream(&path)
        .await
        .map_err(FfiError::from)?;
    Ok(VolumeReadStreamState::Cloud(stream))
}

async fn open_target_write_stream(
    target: &str,
    path: String,
    clean_path: String,
) -> Result<VolumeWriteStreamState, FfiError> {
    if Path::new(target).is_absolute() {
        return open_local_root_write_stream(target, &path, &clean_path).await;
    }
    let sink = VolumeFs::with_backend(configured_context(), target)
        .write_stream(&path)
        .await
        .map_err(FfiError::from)?;
    Ok(VolumeWriteStreamState::Cloud(sink))
}

/// Open a streaming read from a volume file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_volume_fs_read_stream(
    cancel_id: u64,
    resource_handle: Handle,
    name: *const c_char,
    path: *const c_char,
    clean_path: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let target = if resource_handle == 0 {
            Some(unsafe { cstr(name) }?)
        } else {
            None
        };
        let path = unsafe { cstr(path) }?;
        let clean_path = unsafe { cstr(clean_path) }?;
        Ok(Box::pin(async move {
            let state = if let Some(target) = target {
                open_target_read_stream(&target, path, clean_path).await?
            } else {
                let volume = crate::persistent_resource::volume(resource_handle)?;
                open_volume_read_stream(&volume, path, clean_path).await?
            };
            let stream_handle = register_volume_read_stream(state)?;
            Ok(format!(r#"{{"stream_handle":{stream_handle}}}"#))
        }))
    })
}

/// Receive the next chunk from a volume read stream.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_volume_fs_read_stream_recv(
    cancel_id: u64,
    stream_handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let entry = get_volume_read_stream(stream_handle)?;
        Ok(Box::pin(async move {
            let mut stream = entry.lock().await;
            match stream.recv().await? {
                None => Ok(r#"{"done":true}"#.to_string()),
                Some(chunk) => {
                    let encoded = base64::engine::general_purpose::STANDARD.encode(&chunk);
                    Ok(format!(r#"{{"chunk_b64":"{encoded}"}}"#))
                }
            }
        }))
    })
}

/// Close a volume read stream, dropping the file and removing its id.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_volume_fs_read_stream_close(
    stream_handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run(buf, buf_len, || {
        drop(remove_volume_read_stream(stream_handle));
        Ok(r#"{"ok":true}"#.to_string())
    })
}

/// Open a streaming write to a volume file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_volume_fs_write_stream(
    cancel_id: u64,
    resource_handle: Handle,
    name: *const c_char,
    path: *const c_char,
    clean_path: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let target = if resource_handle == 0 {
            Some(unsafe { cstr(name) }?)
        } else {
            None
        };
        let path = unsafe { cstr(path) }?;
        let clean_path = unsafe { cstr(clean_path) }?;
        Ok(Box::pin(async move {
            let state = if let Some(target) = target {
                open_target_write_stream(&target, path, clean_path).await?
            } else {
                let volume = crate::persistent_resource::volume(resource_handle)?;
                open_volume_write_stream(&volume, path, clean_path).await?
            };
            let stream_handle = register_volume_write_stream(state)?;
            Ok(format!(r#"{{"stream_handle":{stream_handle}}}"#))
        }))
    })
}

/// Write a base64-encoded chunk to a volume write stream.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_volume_fs_write_stream_write(
    cancel_id: u64,
    stream_handle: Handle,
    data_b64: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let encoded = unsafe { cstr(data_b64) }?;
        let data = base64::engine::general_purpose::STANDARD
            .decode(encoded.as_bytes())
            .map_err(|error| FfiError::invalid_argument(format!("base64 decode: {error}")))?;
        let entry = get_volume_write_stream(stream_handle)?;
        Ok(Box::pin(async move {
            let mut guard = entry.lock().await;
            let sink = guard
                .as_mut()
                .ok_or_else(|| FfiError::invalid_handle(stream_handle))?;
            sink.write(&data).await?;
            Ok(r#"{"ok":true}"#.to_string())
        }))
    })
}

/// Close a volume write stream, waiting for upload completion.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_volume_fs_write_stream_close(
    cancel_id: u64,
    stream_handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let entry = take_volume_write_stream(stream_handle)?;
        Ok(Box::pin(async move {
            let mut guard = entry.lock().await;
            let sink = guard
                .take()
                .ok_or_else(|| FfiError::invalid_handle(stream_handle))?;
            drop(guard);
            sink.close().await?;
            Ok(r#"{"ok":true}"#.to_string())
        }))
    })
}

#[cfg(feature = "local")]
fn local_operation(
    root: RootedVolumeFs,
    op: &str,
    args: &Value,
    data: Option<Vec<u8>>,
) -> Result<Value, LocalOperationError> {
    let path = args["path"]
        .as_str()
        .ok_or_else(|| MicrosandboxError::InvalidConfig("missing volume fs path".into()))?;
    if matches!(op, "copy" | "rename") {
        let dst = args["dst"].as_str().ok_or_else(|| {
            MicrosandboxError::InvalidConfig("missing volume fs destination".into())
        })?;
        let clean_path = args["clean_path"].as_str().unwrap_or(path);
        let clean_dst = args["clean_dst"].as_str().unwrap_or(dst);
        let source = checked_local_path(&root, op, path, clean_path)
            .map_err(|error| LocalOperationError::at(error, path))?;
        let destination = checked_local_path(&root, op, dst, clean_dst)
            .map_err(|error| LocalOperationError::at(error, dst))?;
        if op == "rename" {
            ensure_not_volume_root(&source, "rename")
                .map_err(|error| LocalOperationError::at(error, path))?;
            ensure_not_volume_root(&destination, "rename")
                .map_err(|error| LocalOperationError::at(error, dst))?;
        }
        // Attribute a missing source before creating parents or touching either side.
        if let Err(error) = root.dir.symlink_metadata(&source) {
            let error = go_io_error(&root, &source, error, false);
            return Err(LocalOperationError::from_io(error, path));
        }
        root.ensure_parent(&destination).map_err(|error| {
            LocalOperationError::at(local_side_error(&root, &destination, error, true), dst)
        })?;
        if op == "copy" {
            root.dir
                .copy(&source, &root.dir, &destination)
                .map_err(|error| {
                    LocalOperationError::from_io(go_io_error(&root, &destination, error, true), dst)
                })?;
        } else {
            root.dir
                .rename(&source, &root.dir, &destination)
                .map_err(|error| {
                    LocalOperationError::from_io(
                        go_io_error(&root, &destination, error, false),
                        dst,
                    )
                })?;
        }
        return Ok(json!({"ok": true}));
    }

    let request_path = path;
    let clean = args["clean_path"].as_str().unwrap_or(path);
    // Go previously used filepath.Clean before entering the filesystem.
    // Never silently switch an ambiguous symlink/.. operation to another file.
    let path = checked_local_path(&root, op, path, clean)?;
    if op == "remove" {
        if clean == "." {
            if args["recursive"].as_bool().unwrap_or(false) {
                root.remove_root()?;
            } else {
                root.remove_empty_root()?;
            }
            return Ok(json!({"ok": true}));
        }
        return remove(&root, clean, args["recursive"].as_bool().unwrap_or(false))
            .map_err(LocalOperationError::from);
    }
    match op {
        "read" => Ok(
            json!({"data_b64": base64::engine::general_purpose::STANDARD.encode(
                root.dir.read(&path).map_err(|error| go_io_error(&root, &path, error, false))?
            )}),
        ),
        "write" => {
            // Go WriteFile creates the file, but does not create missing parents
            // or change permissions on an existing file.
            let mut options = OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            options.mode(0o644);
            root.dir
                .open_with(&path, &options)
                .map_err(|error| go_io_error(&root, &path, error, true))?
                .write_all(data.as_ref().expect("decoded write data"))?;
            Ok(json!({"ok": true}))
        }
        "mkdir" => {
            // Go MkdirAll reports ENOTDIR when the final entry exists as a
            // file; create_dir_all would otherwise report EEXIST instead.
            if root
                .dir
                .metadata(&path)
                .is_ok_and(|metadata| !metadata.is_dir())
            {
                return Err(std::io::Error::from(std::io::ErrorKind::NotADirectory).into());
            }
            let mut options = DirBuilder::new();
            options.recursive(true);
            #[cfg(unix)]
            options.mode(0o755);
            root.dir.create_dir_with(path, &options)?;
            Ok(json!({"ok": true}))
        }
        "exists" => Ok(json!({"exists": root.dir.try_exists(path)?})),
        "list" => {
            let base = normalize_slash_path(request_path);
            let dir = root
                .dir
                .read_dir(&path)
                .map_err(|error| go_io_error(&root, &path, error, false))?;
            let mut entries = Vec::new();
            for entry in dir {
                let entry = entry.map_err(|error| go_io_error(&root, &path, error, false))?;
                let entry_name = entry.file_name();
                let entry_path = if base == "/" {
                    format!("/{}", entry_name.to_string_lossy())
                } else {
                    format!("{base}/{}", entry_name.to_string_lossy())
                };
                match entry.metadata() {
                    Ok(metadata) => entries.push(metadata_to_entry(&entry_path, &metadata)),
                    Err(_) => entries.push(FsEntry {
                        path: entry_path,
                        kind: FsEntryKind::Other,
                        size: 0,
                        mode: 0,
                        uid: 0,
                        gid: 0,
                        accessed: None,
                        modified: None,
                    }),
                }
            }
            Ok(Value::Array(
                entries.iter().map(fs_entry_metadata_json).collect(),
            ))
        }
        "stat" => {
            let metadata = root
                .dir
                .symlink_metadata(&path)
                .map_err(|error| go_io_error(&root, &path, error, false))?;
            Ok(fs_metadata_json(&std_metadata_to_fs(&metadata)))
        }
        _ => {
            Err(MicrosandboxError::InvalidConfig("unknown local volume fs operation".into()).into())
        }
    }
}

#[cfg(feature = "local")]
fn resolve_local_path(
    root: &RootedVolumeFs,
    op: &str,
    path: &str,
) -> MicrosandboxResult<std::path::PathBuf> {
    match op {
        "remove" | "stat" | "rename" => root.resolve_entry(path),
        _ => root.resolve(path),
    }
}

#[cfg(feature = "local")]
fn local_side_error(
    root: &RootedVolumeFs,
    path: &Path,
    error: MicrosandboxError,
    writing: bool,
) -> MicrosandboxError {
    match error {
        MicrosandboxError::Io(error) => {
            MicrosandboxError::Io(go_io_error(root, path, error, writing))
        }
        error => error,
    }
}

#[cfg(feature = "local")]
fn checked_local_path(
    root: &RootedVolumeFs,
    op: &str,
    path: &str,
    clean: &str,
) -> MicrosandboxResult<std::path::PathBuf> {
    let resolved = resolve_local_path(root, op, path)
        .map_err(|error| local_side_error(root, Path::new(path), error, false))?;
    let cleaned = resolve_local_path(root, op, clean)
        .map_err(|error| local_side_error(root, Path::new(clean), error, false))?;
    if lexical_destination(&resolved) != lexical_destination(&cleaned)
        && Path::new(path)
            .components()
            .any(|part| part == std::path::Component::ParentDir)
    {
        return Err(MicrosandboxError::InvalidConfig(
            "ambiguous symlink/.. volume path; use an explicit destination".into(),
        ));
    }
    Ok(cleaned)
}

#[cfg(feature = "local")]
fn normalize_slash_path(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            segment => parts.push(segment),
        }
    }
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
}

#[cfg(feature = "local")]
fn ensure_not_volume_root(path: &Path, operation: &str) -> MicrosandboxResult<()> {
    let mut depth = 0usize;
    for component in path.components() {
        match component {
            std::path::Component::Normal(_) => depth += 1,
            std::path::Component::ParentDir => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    if depth == 0 {
        return Err(MicrosandboxError::SandboxFsOps(format!(
            "{operation} cannot target the volume root"
        )));
    }
    Ok(())
}

#[cfg(feature = "local")]
fn std_kind(metadata: &Metadata) -> FsEntryKind {
    if metadata.is_file() {
        FsEntryKind::File
    } else if metadata.is_dir() {
        FsEntryKind::Directory
    } else if metadata.is_symlink() {
        FsEntryKind::Symlink
    } else {
        FsEntryKind::Other
    }
}

#[cfg(feature = "local")]
fn std_modified(metadata: &Metadata) -> Option<chrono::DateTime<chrono::Utc>> {
    metadata
        .modified()
        .ok()
        .and_then(|time| time.into_std().duration_since(std::time::UNIX_EPOCH).ok())
        .map(|duration| {
            chrono::DateTime::from_timestamp(duration.as_secs() as i64, 0).unwrap_or_default()
        })
}

#[cfg(feature = "local")]
fn std_accessed(metadata: &Metadata) -> Option<chrono::DateTime<chrono::Utc>> {
    metadata
        .accessed()
        .ok()
        .and_then(|time| time.into_std().duration_since(std::time::UNIX_EPOCH).ok())
        .map(|duration| {
            chrono::DateTime::from_timestamp(duration.as_secs() as i64, 0).unwrap_or_default()
        })
}

#[cfg(feature = "local")]
fn std_created(metadata: &Metadata) -> Option<chrono::DateTime<chrono::Utc>> {
    metadata
        .created()
        .ok()
        .and_then(|time| time.into_std().duration_since(std::time::UNIX_EPOCH).ok())
        .map(|duration| {
            chrono::DateTime::from_timestamp(duration.as_secs() as i64, 0).unwrap_or_default()
        })
}

#[cfg(feature = "local")]
fn metadata_to_entry(path: &str, metadata: &Metadata) -> FsEntry {
    FsEntry {
        path: path.to_string(),
        kind: std_kind(metadata),
        size: metadata.len(),
        mode: metadata_mode(metadata),
        uid: metadata_uid(metadata),
        gid: metadata_gid(metadata),
        accessed: std_accessed(metadata),
        modified: std_modified(metadata),
    }
}

#[cfg(feature = "local")]
fn std_metadata_to_fs(metadata: &Metadata) -> FsMetadata {
    FsMetadata {
        kind: std_kind(metadata),
        size: metadata.len(),
        mode: metadata_mode(metadata),
        uid: metadata_uid(metadata),
        gid: metadata_gid(metadata),
        readonly: metadata.permissions().readonly(),
        accessed: std_accessed(metadata),
        modified: std_modified(metadata),
        created: std_created(metadata),
    }
}

#[cfg(all(feature = "local", unix))]
fn metadata_mode(metadata: &Metadata) -> u32 {
    use cap_std::fs::MetadataExt;

    metadata.mode()
}

#[cfg(all(feature = "local", unix))]
fn metadata_uid(metadata: &Metadata) -> u32 {
    use cap_std::fs::MetadataExt;

    metadata.uid()
}

#[cfg(all(feature = "local", unix))]
fn metadata_gid(metadata: &Metadata) -> u32 {
    use cap_std::fs::MetadataExt;

    metadata.gid()
}

#[cfg(all(feature = "local", windows))]
fn metadata_mode(metadata: &Metadata) -> u32 {
    match (metadata.is_dir(), metadata.permissions().readonly()) {
        (true, true) => 0o555,
        (true, false) => 0o755,
        (false, true) => 0o444,
        (false, false) => 0o644,
    }
}

#[cfg(all(feature = "local", windows))]
fn metadata_uid(_metadata: &Metadata) -> u32 {
    0
}

#[cfg(all(feature = "local", windows))]
fn metadata_gid(_metadata: &Metadata) -> u32 {
    0
}

// Compare destinations after resolution; missing/.. without a symlink is still
// the old, unambiguous Go lexical path and must remain supported.
fn lexical_destination(path: &Path) -> std::path::PathBuf {
    let mut result = std::path::PathBuf::new();
    for part in path.components() {
        match part {
            std::path::Component::ParentDir => {
                result.pop();
            }
            std::path::Component::CurDir => {}
            _ => result.push(part),
        }
    }
    result
}

/// Match Go's Windows error interpretation without reopening an ambient path.
#[cfg(feature = "local")]
fn go_io_error(
    _root: &RootedVolumeFs,
    _path: &Path,
    error: std::io::Error,
    _writing: bool,
) -> std::io::Error {
    #[cfg(windows)]
    {
        // Capability traversal can report FILE_NOT_FOUND for a missing parent;
        // Go's full-path open/remove reports PATH_NOT_FOUND in that case.
        if error.kind() == std::io::ErrorKind::NotFound
            && let Some(parent) = _path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
            && _root
                .dir
                .metadata(parent)
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            return std::io::Error::from_raw_os_error(ERROR_PATH_NOT_FOUND);
        }
        // Go translates a denied write-open of a directory to its synthetic
        // EISDIR errno. Inspect through the same capability only after failure,
        // so this diagnostic check never authorizes or redirects an operation.
        if _writing
            && error.kind() == std::io::ErrorKind::PermissionDenied
            && _root.dir.metadata(_path).is_ok_and(|entry| entry.is_dir())
        {
            return std::io::ErrorKind::IsADirectory.into();
        }
    }
    error
}

#[cfg(feature = "local")]
fn remove(root: &RootedVolumeFs, path: &str, recursive: bool) -> MicrosandboxResult<Value> {
    let path = Path::new(path);
    let name = path.file_name().ok_or_else(|| {
        MicrosandboxError::SandboxFsOps("remove cannot target the volume root".into())
    })?;
    // Resolve only the parent: Go Remove/RemoveAll unlink a final symlink instead
    // of deleting its target. Capability operations still constrain the parent.
    let parent = path.parent().unwrap_or_else(|| Path::new(""));
    let parent = root.resolve(
        parent
            .to_str()
            .ok_or_else(|| MicrosandboxError::SandboxFsOps("invalid volume path".into()))?,
    )?;
    let path = parent.join(name);
    let metadata = match root
        .dir
        .symlink_metadata(&path)
        .map_err(|error| go_io_error(root, &path, error, false))
    {
        Ok(metadata) => metadata,
        Err(error) if recursive && error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(json!({"ok": true}));
        }
        Err(error) => return Err(error.into()),
    };
    #[cfg(windows)]
    // FILE_ATTRIBUTE_DIRECTORY remains set on a directory reparse point even
    // when its target is missing; querying the target would break dangling links.
    let directory_link = metadata.is_symlink() && metadata.file_attributes() & 0x10 != 0;
    #[cfg(not(windows))]
    let directory_link = false;
    let result = if directory_link {
        // Windows removes directory symlinks with RemoveDirectory, even when
        // their targets are missing. Unlink only: never recurse into the target.
        root.dir.remove_dir(path).map_err(MicrosandboxError::from)
    } else if metadata.is_dir() {
        if recursive {
            root.remove_dir_all(&path).map_err(MicrosandboxError::from)
        } else {
            root.dir.remove_dir(path).map_err(MicrosandboxError::from)
        }
    } else {
        root.dir.remove_file(path).map_err(MicrosandboxError::from)
    };
    match result {
        Ok(()) => Ok(json!({"ok": true})),
        Err(MicrosandboxError::Io(error))
            if recursive && error.kind() == std::io::ErrorKind::NotFound =>
        {
            Ok(json!({"ok": true}))
        }
        Err(error) => Err(error),
    }
}

fn decode_data(args: &Value) -> Result<Vec<u8>, FfiError> {
    let encoded = args["data_b64"]
        .as_str()
        .ok_or_else(|| FfiError::invalid_argument("missing volume fs data"))?;
    base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|error| FfiError::invalid_argument(format!("invalid base64 data: {error}")))
}

fn local_error(error: MicrosandboxError) -> FfiError {
    let escape = match &error {
        MicrosandboxError::SandboxFsOps(message) => message == "path traversal outside volume root",
        MicrosandboxError::Io(error) => {
            error.kind() == std::io::ErrorKind::PermissionDenied
                && error.to_string() == "a path led outside of the filesystem"
        }
        _ => false,
    };
    if let MicrosandboxError::Io(io) = &error {
        let kind = match io.kind() {
            std::io::ErrorKind::NotFound => Some("volume_path_not_found"),
            std::io::ErrorKind::AlreadyExists => Some("volume_path_exists"),
            std::io::ErrorKind::PermissionDenied if !escape => Some("volume_path_permission"),
            std::io::ErrorKind::NotADirectory => Some("volume_path_not_directory"),
            std::io::ErrorKind::IsADirectory => Some("volume_path_is_directory"),
            _ => None,
        };
        if !escape {
            let mut native = FfiError::new(kind.unwrap_or("io"), error.to_string());
            // This library runs in the Go process on the same OS. Preserve the
            // numeric error so syscall.Errno and errors.Is retain their identity.
            native.set_os_error(io.raw_os_error());
            return native;
        }
    }
    if escape {
        FfiError::new("volume_path_escape", error.to_string())
    } else {
        FfiError::from(error)
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::{CStr, CString};

    #[cfg(feature = "local")]
    fn local_root() -> (tempfile::TempDir, std::path::PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("volume");
        std::fs::create_dir(&root).unwrap();
        (temp, root)
    }

    #[cfg(feature = "local")]
    fn snapshot(root: &Path) -> Vec<String> {
        fn walk(dir: &Path, base: &Path, out: &mut Vec<String>) {
            let mut entries: Vec<_> = std::fs::read_dir(dir)
                .unwrap()
                .map(|entry| entry.unwrap())
                .collect();
            entries.sort_by_key(|entry| entry.file_name());
            for entry in entries {
                let path = entry.path();
                let relative = path
                    .strip_prefix(base)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                let metadata = std::fs::symlink_metadata(&path).unwrap();
                if metadata.file_type().is_symlink() {
                    out.push(format!(
                        "link:{relative}:{}",
                        std::fs::read_link(&path).unwrap().to_string_lossy()
                    ));
                } else if metadata.is_dir() {
                    out.push(format!("dir:{relative}"));
                    walk(&path, base, out);
                } else {
                    out.push(format!(
                        "file:{relative}:{}",
                        String::from_utf8_lossy(&std::fs::read(&path).unwrap())
                    ));
                }
            }
        }

        let mut out = Vec::new();
        walk(root, root, &mut out);
        out
    }

    #[cfg(feature = "local")]
    async fn dispatch_ok(target: &str, op: &str, args: &Value) -> String {
        match dispatch(target, op, args).await {
            Ok(output) => output,
            Err(error) => panic!("{op} failed: {}", error.message),
        }
    }

    #[cfg(feature = "local")]
    #[tokio::test]
    async fn local_volume_fs_list_stat_copy_rename() {
        let (_temp, root) = local_root();
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("file.txt"), b"data").unwrap();
        std::fs::write(root.join("sub/inner.txt"), b"inner").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("file.txt", root.join("link")).unwrap();

        let target = root.to_str().unwrap();
        let listed = dispatch_ok(
            target,
            "local_list",
            &json!({"path": ".", "clean_path": "."}),
        )
        .await;
        let entries: Vec<Value> = serde_json::from_str(&listed).unwrap();
        let mut paths: Vec<_> = entries
            .iter()
            .map(|entry| entry["path"].as_str().unwrap().to_owned())
            .collect();
        paths.sort();
        #[cfg(unix)]
        assert_eq!(paths, ["/file.txt", "/link", "/sub"]);
        #[cfg(not(unix))]
        assert_eq!(paths, ["/file.txt", "/sub"]);

        let file_entry = entries
            .iter()
            .find(|entry| entry["path"] == "/file.txt")
            .unwrap();
        assert_eq!(file_entry["kind"], "file");
        assert_eq!(file_entry["size"], 4);
        for key in [
            "path",
            "kind",
            "size",
            "mode",
            "uid",
            "gid",
            "accessed_unix",
            "modified_unix",
        ] {
            assert!(
                file_entry.get(key).is_some(),
                "missing metadata key {key}: {file_entry}"
            );
        }
        assert!(file_entry["uid"].is_u64());
        assert!(file_entry["gid"].is_u64());
        assert!(file_entry["accessed_unix"].as_i64().is_some());
        assert!(file_entry["modified_unix"].as_i64().is_some());

        let dir_entry = entries
            .iter()
            .find(|entry| entry["path"] == "/sub")
            .unwrap();
        assert_eq!(dir_entry["kind"], "directory");

        let stat = dispatch_ok(
            target,
            "local_stat",
            &json!({"path": "file.txt", "clean_path": "file.txt"}),
        )
        .await;
        let stat: Value = serde_json::from_str(&stat).unwrap();
        assert_eq!(stat["kind"], "file");
        assert_eq!(stat["size"], 4);
        for key in [
            "kind",
            "size",
            "mode",
            "uid",
            "gid",
            "readonly",
            "accessed_unix",
            "modified_unix",
            "created_unix",
        ] {
            assert!(stat.get(key).is_some(), "missing stat key {key}: {stat}");
        }
        assert_eq!(stat["readonly"], false);

        #[cfg(unix)]
        {
            let link_entry = entries
                .iter()
                .find(|entry| entry["path"] == "/link")
                .unwrap();
            assert_eq!(link_entry["kind"], "symlink");
            let link_stat = dispatch_ok(
                target,
                "local_stat",
                &json!({"path": "link", "clean_path": "link"}),
            )
            .await;
            let link_stat: Value = serde_json::from_str(&link_stat).unwrap();
            assert_eq!(link_stat["kind"], "symlink");
        }

        dispatch_ok(
            target,
            "local_copy",
            &json!({
                "path": "file.txt",
                "dst": "nested/dir/copied.txt",
                "clean_path": "file.txt",
                "clean_dst": "nested/dir/copied.txt",
            }),
        )
        .await;
        assert_eq!(
            std::fs::read(root.join("nested/dir/copied.txt")).unwrap(),
            b"data"
        );
        std::fs::write(root.join("nested/dir/copied.txt"), b"old").unwrap();
        dispatch_ok(
            target,
            "local_copy",
            &json!({
                "path": "file.txt",
                "dst": "nested/dir/copied.txt",
                "clean_path": "file.txt",
                "clean_dst": "nested/dir/copied.txt",
            }),
        )
        .await;
        assert_eq!(
            std::fs::read(root.join("nested/dir/copied.txt")).unwrap(),
            b"data"
        );
        assert!(
            dispatch(
                target,
                "local_copy",
                &json!({
                    "path": "sub",
                    "dst": "copied-dir",
                    "clean_path": "sub",
                    "clean_dst": "copied-dir",
                }),
            )
            .await
            .is_err()
        );

        std::fs::write(root.join("move.txt"), b"move").unwrap();
        dispatch_ok(
            target,
            "local_rename",
            &json!({
                "path": "move.txt",
                "dst": "moved/file.txt",
                "clean_path": "move.txt",
                "clean_dst": "moved/file.txt",
            }),
        )
        .await;
        assert!(!root.join("move.txt").exists());
        assert_eq!(std::fs::read(root.join("moved/file.txt")).unwrap(), b"move");

        dispatch_ok(
            target,
            "local_rename",
            &json!({
                "path": "sub",
                "dst": "moved/sub",
                "clean_path": "sub",
                "clean_dst": "moved/sub",
            }),
        )
        .await;
        assert!(!root.join("sub").exists());
        assert_eq!(
            std::fs::read(root.join("moved/sub/inner.txt")).unwrap(),
            b"inner"
        );

        let root_source = dispatch(
            target,
            "local_rename",
            &json!({
                "path": ".",
                "dst": "x",
                "clean_path": ".",
                "clean_dst": "x",
            }),
        )
        .await
        .unwrap_err();
        assert!(
            root_source.message.contains("volume root"),
            "{}",
            root_source.message
        );
        assert!(!root.join("x").exists());

        let root_destination = dispatch(
            target,
            "local_rename",
            &json!({
                "path": "moved/file.txt",
                "dst": "nested/..",
                "clean_path": "moved/file.txt",
                "clean_dst": ".",
            }),
        )
        .await
        .unwrap_err();
        assert!(
            root_destination.message.contains("volume root"),
            "{}",
            root_destination.message
        );
        assert!(root.join("moved/file.txt").exists());
    }

    #[cfg(feature = "local")]
    #[tokio::test]
    async fn local_volume_fs_copy_rename_reject_second_escape_before_mutation() {
        let (_temp, root) = local_root();
        std::fs::create_dir_all(root.join("nested/deep")).unwrap();
        std::fs::write(root.join("source.txt"), b"source").unwrap();
        std::fs::write(root.join("config"), b"A").unwrap();
        std::fs::write(root.join("nested/config"), b"B").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("nested/deep", root.join("link")).unwrap();

        let target = root.to_str().unwrap();
        let before = snapshot(&root);
        for op in ["local_copy", "local_rename"] {
            let escape = dispatch(
                target,
                op,
                &json!({
                    "path": "source.txt",
                    "dst": "../escape",
                    "clean_path": "source.txt",
                    "clean_dst": "../escape",
                }),
            )
            .await
            .unwrap_err();
            assert_eq!(
                escape.kind, "volume_path_escape",
                "{op}: {}",
                escape.message
            );
            assert_eq!(snapshot(&root), before, "{op} escape mutated the root");

            #[cfg(unix)]
            {
                let ambiguous = dispatch(
                    target,
                    op,
                    &json!({
                        "path": "source.txt",
                        "dst": "link/../config",
                        "clean_path": "source.txt",
                        "clean_dst": "config",
                    }),
                )
                .await
                .unwrap_err();
                assert_eq!(
                    ambiguous.kind, "invalid_config",
                    "{op}: {}",
                    ambiguous.message
                );
                assert!(
                    ambiguous
                        .message
                        .contains("ambiguous symlink/.. volume path"),
                    "{op}: {}",
                    ambiguous.message
                );
                assert_eq!(snapshot(&root), before, "{op} ambiguity mutated the root");
            }
        }
    }

    #[cfg(feature = "local")]
    #[test]
    fn msb_volume_fs_op_owned_handles_over_1_mib_and_frees() {
        let (_temp, root) = local_root();
        let name = "a".repeat(200);
        for index in 0..4000 {
            std::fs::File::create(root.join(format!("{name}-{index:05}"))).unwrap();
        }

        let target = CString::new(root.to_str().unwrap()).unwrap();
        let op = CString::new("local_list").unwrap();
        let args = CString::new(r#"{"path":".","clean_path":"."}"#).unwrap();
        let cancel = unsafe { crate::msb_cancel_alloc() };
        let mut out = std::ptr::null_mut();
        let mut length = 0usize;
        let failure = unsafe {
            crate::msb_volume_fs_op_owned(
                cancel,
                0,
                target.as_ptr(),
                op.as_ptr(),
                args.as_ptr(),
                &mut out,
                &mut length,
            )
        };

        assert!(failure.is_null(), "owned list failed");
        assert!(length > 1 << 20, "expected > 1 MiB, got {length}");
        let entries: Vec<Value> =
            unsafe { serde_json::from_slice(std::slice::from_raw_parts(out, length)) }.unwrap();
        assert_eq!(entries.len(), 4000);
        assert_eq!(entries[0]["kind"], "file");
        unsafe { crate::msb_agent_free_bytes(out, length) };
    }

    #[cfg(feature = "local")]
    fn call_stream_ffi(
        call: impl FnOnce(*mut u8, usize) -> *mut std::os::raw::c_char,
    ) -> Result<Value, Value> {
        let mut buf = vec![0u8; 256 * 1024];
        let failure = call(buf.as_mut_ptr(), buf.len());
        if failure.is_null() {
            let len = buf
                .iter()
                .position(|&byte| byte == 0)
                .expect("NUL-terminated response");
            Ok(serde_json::from_slice(&buf[..len]).unwrap())
        } else {
            let message = unsafe { CStr::from_ptr(failure) }
                .to_str()
                .unwrap()
                .to_owned();
            unsafe { crate::msb_free_string(failure) };
            Err(serde_json::from_str(&message).unwrap())
        }
    }

    #[cfg(feature = "local")]
    fn open_local_read_stream(root: &Path, path: &str, clean_path: &str) -> Result<u64, Value> {
        let name = CString::new(root.to_str().unwrap()).unwrap();
        let path = CString::new(path).unwrap();
        let clean_path = CString::new(clean_path).unwrap();
        let cancel = unsafe { crate::msb_cancel_alloc() };
        let value = call_stream_ffi(|buf, len| unsafe {
            msb_volume_fs_read_stream(
                cancel,
                0,
                name.as_ptr(),
                path.as_ptr(),
                clean_path.as_ptr(),
                buf,
                len,
            )
        })?;
        Ok(value["stream_handle"].as_u64().unwrap())
    }

    #[cfg(feature = "local")]
    fn open_local_write_stream(root: &Path, path: &str, clean_path: &str) -> Result<u64, Value> {
        let name = CString::new(root.to_str().unwrap()).unwrap();
        let path = CString::new(path).unwrap();
        let clean_path = CString::new(clean_path).unwrap();
        let cancel = unsafe { crate::msb_cancel_alloc() };
        let value = call_stream_ffi(|buf, len| unsafe {
            msb_volume_fs_write_stream(
                cancel,
                0,
                name.as_ptr(),
                path.as_ptr(),
                clean_path.as_ptr(),
                buf,
                len,
            )
        })?;
        Ok(value["stream_handle"].as_u64().unwrap())
    }

    #[cfg(feature = "local")]
    fn recv_local_read_stream(handle: u64) -> Result<Value, Value> {
        let cancel = unsafe { crate::msb_cancel_alloc() };
        call_stream_ffi(|buf, len| unsafe {
            msb_volume_fs_read_stream_recv(cancel, handle, buf, len)
        })
    }

    #[cfg(feature = "local")]
    fn close_local_read_stream(handle: u64) -> Result<Value, Value> {
        call_stream_ffi(|buf, len| unsafe { msb_volume_fs_read_stream_close(handle, buf, len) })
    }

    #[cfg(feature = "local")]
    fn write_local_write_stream(handle: u64, data: &[u8]) -> Result<Value, Value> {
        let encoded = base64::engine::general_purpose::STANDARD.encode(data);
        let data = CString::new(encoded).unwrap();
        let cancel = unsafe { crate::msb_cancel_alloc() };
        call_stream_ffi(|buf, len| unsafe {
            msb_volume_fs_write_stream_write(cancel, handle, data.as_ptr(), buf, len)
        })
    }

    #[cfg(feature = "local")]
    fn close_local_write_stream(handle: u64) -> Result<Value, Value> {
        let cancel = unsafe { crate::msb_cancel_alloc() };
        call_stream_ffi(|buf, len| unsafe {
            msb_volume_fs_write_stream_close(cancel, handle, buf, len)
        })
    }

    #[cfg(feature = "local")]
    #[test]
    fn local_volume_stream_round_trip_large_file() {
        let (_temp, root) = local_root();
        let expected: Vec<u8> = (0..150_000u32).map(|index| (index % 251) as u8).collect();
        let write_handle =
            open_local_write_stream(&root, "nested/data.bin", "nested/data.bin").unwrap();
        for chunk in expected.chunks(40_000) {
            assert_eq!(
                write_local_write_stream(write_handle, chunk).unwrap(),
                json!({"ok": true})
            );
        }
        assert_eq!(
            std::fs::read(root.join("nested/data.bin")).unwrap(),
            expected
        );
        assert_eq!(
            close_local_write_stream(write_handle).unwrap(),
            json!({"ok": true})
        );

        let read_handle =
            open_local_read_stream(&root, "nested/data.bin", "nested/data.bin").unwrap();
        let mut received = Vec::new();
        loop {
            let response = recv_local_read_stream(read_handle).unwrap();
            if response == json!({"done": true}) {
                break;
            }
            let encoded = response["chunk_b64"].as_str().unwrap();
            let chunk = base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .unwrap();
            assert!(
                chunk.len() <= 64 * 1024,
                "local chunk exceeded 64 KiB: {}",
                chunk.len()
            );
            assert!(!chunk.is_empty());
            received.extend_from_slice(&chunk);
        }
        assert_eq!(received, expected);
        assert_eq!(
            close_local_read_stream(read_handle).unwrap(),
            json!({"ok": true})
        );
    }

    #[cfg(feature = "local")]
    #[test]
    fn local_volume_stream_close_semantics() {
        let (_temp, root) = local_root();
        std::fs::write(root.join("file.txt"), b"content").unwrap();

        let read_handle = open_local_read_stream(&root, "file.txt", "file.txt").unwrap();
        assert_eq!(
            close_local_read_stream(read_handle).unwrap(),
            json!({"ok": true})
        );
        assert_eq!(
            close_local_read_stream(read_handle).unwrap(),
            json!({"ok": true})
        );
        assert_eq!(
            recv_local_read_stream(read_handle).unwrap_err()["kind"],
            "invalid_handle"
        );

        let write_handle = open_local_write_stream(&root, "out.txt", "out.txt").unwrap();
        assert_eq!(
            close_local_write_stream(write_handle).unwrap(),
            json!({"ok": true})
        );
        assert_eq!(
            close_local_write_stream(write_handle).unwrap_err()["kind"],
            "invalid_handle"
        );
        assert_eq!(
            write_local_write_stream(write_handle, b"late").unwrap_err()["kind"],
            "invalid_handle"
        );
    }

    #[cfg(feature = "local")]
    #[test]
    fn local_volume_stream_rejects_missing_path() {
        let (_temp, root) = local_root();

        let error = open_local_read_stream(&root, "missing.txt", "missing.txt").unwrap_err();
        assert_eq!(error["kind"], "volume_path_not_found");
        assert!(error["os_error"].as_i64().is_some());
        assert!(!error["message"].as_str().unwrap().is_empty());

        let write_handle =
            open_local_write_stream(&root, "new/nested/file.txt", "new/nested/file.txt").unwrap();
        write_local_write_stream(write_handle, b"created").unwrap();
        close_local_write_stream(write_handle).unwrap();
        assert_eq!(
            std::fs::read(root.join("new/nested/file.txt")).unwrap(),
            b"created"
        );

        std::fs::write(root.join("existing.txt"), b"longer content").unwrap();
        let write_handle = open_local_write_stream(&root, "existing.txt", "existing.txt").unwrap();
        write_local_write_stream(write_handle, b"short").unwrap();
        close_local_write_stream(write_handle).unwrap();
        assert_eq!(std::fs::read(root.join("existing.txt")).unwrap(), b"short");
    }

    #[cfg(all(feature = "local", unix))]
    #[test]
    fn local_volume_stream_rejects_ambiguous_symlink_parent_path() {
        let (_temp, root) = local_root();
        std::fs::create_dir_all(root.join("nested/deep")).unwrap();
        std::fs::write(root.join("nested/config"), b"keep").unwrap();
        std::os::unix::fs::symlink("nested/deep", root.join("link")).unwrap();

        let before = snapshot(&root);
        let read_error = open_local_read_stream(&root, "link/../config", "config").unwrap_err();
        assert_eq!(read_error["kind"], "invalid_config");
        assert!(
            read_error["message"]
                .as_str()
                .unwrap()
                .contains("ambiguous symlink/.. volume path")
        );
        let write_error = open_local_write_stream(&root, "link/../config", "config").unwrap_err();
        assert_eq!(write_error["kind"], "invalid_config");
        assert!(
            write_error["message"]
                .as_str()
                .unwrap()
                .contains("ambiguous symlink/.. volume path")
        );
        assert_eq!(snapshot(&root), before);
        assert_eq!(std::fs::read(root.join("nested/config")).unwrap(), b"keep");

        let write_handle =
            open_local_write_stream(&root, "nested/../nested/file", "nested/file").unwrap();
        write_local_write_stream(write_handle, b"clear").unwrap();
        close_local_write_stream(write_handle).unwrap();
        assert_eq!(std::fs::read(root.join("nested/file")).unwrap(), b"clear");

        let read_handle =
            open_local_read_stream(&root, "nested/../nested/file", "nested/file").unwrap();
        let response = recv_local_read_stream(read_handle).unwrap();
        let chunk = base64::engine::general_purpose::STANDARD
            .decode(response["chunk_b64"].as_str().unwrap())
            .unwrap();
        assert_eq!(chunk, b"clear");
        close_local_read_stream(read_handle).unwrap();
    }

    #[test]
    fn owned_response_rejects_unknown_operation() {
        let cancel = unsafe { crate::msb_cancel_alloc() };
        let target = CString::new("unused").unwrap();
        let op = CString::new("remove").unwrap();
        let args = CString::new(r#"{"path":"x"}"#).unwrap();
        let mut out = std::ptr::null_mut();
        let mut length = 0usize;
        let failure = unsafe {
            crate::msb_volume_fs_op_owned(
                cancel,
                0,
                target.as_ptr(),
                op.as_ptr(),
                args.as_ptr(),
                &mut out,
                &mut length,
            )
        };

        assert!(!failure.is_null());
        let message = unsafe { CStr::from_ptr(failure) }
            .to_str()
            .unwrap()
            .to_owned();
        unsafe { crate::msb_free_string(failure) };
        let error: Value = serde_json::from_str(&message).unwrap();
        assert_eq!(error["kind"], "invalid_argument");
        assert_eq!(error["message"], "unknown volume fs operation");
        assert!(out.is_null());
        assert_eq!(length, 0);
    }
}
