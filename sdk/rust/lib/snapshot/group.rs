//! Group-oriented history and capture APIs. Immutable artifacts are `Checkpoint` values.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::context::Context;
use crate::{MicrosandboxError, MicrosandboxResult, Sandbox};

use super::{
    Checkpoint, GuestFlush, HeadUpdate, SnapshotConfig, SnapshotId, SnapshotImportOptions,
    SnapshotReference,
};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// A named checkpoint history. Opening a group does not freeze its mutable head.
#[derive(Clone)]
pub struct Snapshot {
    pub(crate) backend: Arc<dyn Context>,
    pub(crate) name: String,
    pub(crate) reference: SnapshotReference,
}

/// The newly created group and the exact checkpoint produced by its initial capture.
#[derive(Debug, Clone)]
pub struct SnapshotCreateResult {
    /// Created history, bound to the source sandbox's stable identity.
    pub snapshot: Snapshot,
    /// Initial immutable member, even if another capture has since advanced the head.
    pub checkpoint: Checkpoint,
    /// Head outcome recorded by this capture operation.
    pub head_update: HeadUpdate,
}

/// One capture's artifact and head outcome; no second mutable-head lookup is performed.
#[derive(Debug, Clone)]
pub struct CheckpointCaptureResult {
    /// The exact captured member.
    pub checkpoint: Checkpoint,
    /// Whether and why this operation advanced the head.
    pub head_update: HeadUpdate,
}

/// The committed result of one atomic archive batch, independent of subsequent head changes.
#[derive(Debug, Clone)]
pub struct SnapshotImportResult {
    /// Identifier for this import attempt, also carried by structured import errors.
    pub operation_id: String,
    /// Destination history, including when it has no selected head.
    pub snapshot: Snapshot,
    /// Every unique member supplied by the batch, including bundled dependencies, in ID order.
    pub checkpoints: Vec<Checkpoint>,
    /// Members newly installed by this operation, in ID order.
    pub added: Vec<SnapshotId>,
    /// Identical members already installed at commit time, in ID order.
    pub reused: Vec<SnapshotId>,
    /// Head decision made by this operation, including ambiguous headless imports.
    pub head_update: HeadUpdate,
    /// Cleanup still needed after a confirmed successful commit.
    pub warnings: Vec<String>,
}

/// Capture controls shared by initial group creation and subsequent checkpoint capture.
/// The receiver selects the source; options cannot silently rebind an existing group.
#[derive(Debug, Clone)]
pub struct SnapshotCaptureOptions {
    pub(crate) name: String,
    pub(crate) destination: Option<PathBuf>,
    pub(crate) labels: Vec<(String, String)>,
    pub(crate) full: bool,
    pub(crate) record_integrity: bool,
    pub(crate) guest_flush: GuestFlush,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl Snapshot {
    /// Provider that owns this history.
    pub fn context(&self) -> &dyn Context {
        self.backend.as_ref()
    }

    /// Inspect group metadata and the exact saved source association without capturing.
    pub async fn inspect(&self) -> MicrosandboxResult<super::SnapshotGroupInfo> {
        self.backend
            .snapshot_ops()
            .inspect_group(&self.reference)
            .await
    }

    /// Remove this whole history, refusing surviving external dependents and active readers.
    ///
    /// On Unix, removal retains two file descriptors per checkpoint plus catalog and
    /// operation overhead to protect concurrent readers, including older clients. If
    /// the open-file limit prevents acquiring those locks, removal fails before publication.
    /// Increase the process/system limit or close other open files before retrying.
    pub async fn remove(&self) -> MicrosandboxResult<super::SnapshotRemoveResult> {
        self.backend
            .snapshot_ops()
            .remove_group(&self.reference)
            .await
    }

    /// Verify every member, including a headless history. Shared physical payloads are hashed
    /// once per algorithm. Corruption returns an error containing the complete group report.
    pub async fn verify(&self) -> MicrosandboxResult<super::SnapshotGroupVerifyReport> {
        self.backend
            .snapshot_ops()
            .verify_group(&self.reference)
            .await
    }

    /// Open a local history directory, including one outside the default store.
    ///
    /// Relative paths are anchored when this method is called, before its future is
    /// polled. Symlinks and parent components keep their filesystem meaning. This
    /// never falls back to a same-named group in the default store.
    pub fn open(
        path: impl AsRef<Path>,
    ) -> impl std::future::Future<Output = MicrosandboxResult<Self>> + Send {
        // Resolve before suspension: bindings may queue this future on another thread.
        let directory = if path.as_ref().as_os_str().is_empty() {
            Err(MicrosandboxError::InvalidConfig(
                "snapshot group path cannot be empty".into(),
            ))
        } else {
            std::path::absolute(path).map_err(MicrosandboxError::from)
        };
        let backend = crate::context::configured_context();
        async move {
            backend
                .snapshot_ops()
                .open_group(backend.clone(), &directory?)
                .await
        }
    }

    /// Reopen a named history through the active backend, including a headless history.
    pub async fn get(name: impl AsRef<str>) -> MicrosandboxResult<Self> {
        let backend = crate::context::configured_context_async().await;
        backend
            .snapshot_ops()
            .get_group(backend.clone(), name.as_ref())
            .await
    }

    /// List installed groups. Standalone artifacts are not invented into groups.
    pub async fn list() -> MicrosandboxResult<Vec<Self>> {
        let backend = crate::context::configured_context_async().await;
        backend.snapshot_ops().list_groups(backend.clone()).await
    }

    /// Atomically import an archive set into a named history, resolving dependencies together.
    pub async fn load(
        group: impl AsRef<str>,
        files: &[PathBuf],
    ) -> MicrosandboxResult<SnapshotImportResult> {
        Self::load_with(group, files, |options| options).await
    }

    /// Configure archive dependencies, destination, and head policy for one atomic import.
    pub async fn load_with(
        group: impl AsRef<str>,
        files: &[PathBuf],
        configure: impl FnOnce(SnapshotImportOptions) -> SnapshotImportOptions,
    ) -> MicrosandboxResult<SnapshotImportResult> {
        let backend = crate::context::configured_context_async().await;
        backend
            .snapshot_ops()
            .load_group(
                backend.clone(),
                group.as_ref(),
                files,
                configure(SnapshotImportOptions::default()).into_load_opts(),
            )
            .await
    }

    /// Authenticate an encrypted archive set before publishing it to a local history.
    #[cfg(feature = "local")]
    pub async fn load_encrypted(
        group: &str,
        files: &[PathBuf],
        identity: &Path,
        configure: impl FnOnce(SnapshotImportOptions) -> SnapshotImportOptions,
    ) -> MicrosandboxResult<SnapshotImportResult> {
        let backend = crate::context::configured_context_async().await;
        let local = backend.as_local().ok_or_else(|| {
            MicrosandboxError::InvalidConfig("encrypted archives require the local backend".into())
        })?;
        local
            .import_encrypted(
                backend.clone(),
                group,
                files,
                configure(SnapshotImportOptions::default()).into_load_opts(),
                identity,
            )
            .await
    }

    /// Local history name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Read the selected checkpoint once. An explicitly cleared head returns `None`.
    pub async fn head(&self) -> MicrosandboxResult<Option<Checkpoint>> {
        self.backend
            .snapshot_ops()
            .read_head(self.backend.clone(), &self.reference)
            .await
    }

    /// Select one existing member. Selecting the current head is an explicit no-op.
    pub async fn set_head(&self, member: impl AsRef<str>) -> MicrosandboxResult<HeadUpdate> {
        self.backend
            .snapshot_ops()
            .change_head(&self.reference, Some(member.as_ref()))
            .await
    }

    /// Clear head selection while preserving all members. Clearing again is a no-op.
    pub async fn clear_head(&self) -> MicrosandboxResult<HeadUpdate> {
        self.backend
            .snapshot_ops()
            .change_head(&self.reference, None)
            .await
    }

    /// List immutable members in stable ID order.
    pub async fn checkpoints(&self) -> MicrosandboxResult<Vec<Checkpoint>> {
        self.backend
            .snapshot_ops()
            .group_members(self.backend.clone(), &self.reference)
            .await
    }

    /// Open one member by its group-local name or stable ID, without changing the head.
    pub async fn get_checkpoint(&self, member: impl AsRef<str>) -> MicrosandboxResult<Checkpoint> {
        self.backend
            .snapshot_ops()
            .get_checkpoint(self.backend.clone(), &self.reference, member.as_ref())
            .await
    }

    /// Capture the bound source using a generated member name and default disk-only policy.
    pub async fn checkpoint(&self) -> MicrosandboxResult<CheckpointCaptureResult> {
        self.checkpoint_with(|options| options).await
    }

    /// Capture the bound source. Imported and orphaned groups refuse capture before guest work.
    pub async fn checkpoint_with(
        &self,
        configure: impl FnOnce(SnapshotCaptureOptions) -> SnapshotCaptureOptions,
    ) -> MicrosandboxResult<CheckpointCaptureResult> {
        let options = configure(SnapshotCaptureOptions::default());
        // Keep a non-default store attached to the receiver across later cwd changes.
        let destination = match &self.reference {
            SnapshotReference::Path(path) => {
                let directory = Path::new(path);
                // Capture takes (store root, group name). A path ending in ".."
                // has no lexical filename; its lexical parent is inside the group.
                // Resolve that spelling through the filesystem before splitting it.
                let resolved;
                let directory = if directory.file_name().is_none() {
                    #[cfg(any(feature = "local", feature = "cloud"))]
                    {
                        resolved = tokio::fs::canonicalize(directory).await?;
                    }
                    #[cfg(not(any(feature = "local", feature = "cloud")))]
                    {
                        resolved = std::fs::canonicalize(directory)?;
                    }
                    resolved.as_path()
                } else {
                    directory
                };
                if directory.file_name() != Some(self.name.as_ref()) {
                    return Err(MicrosandboxError::InvalidConfig(
                        "capture path no longer resolves to the opened group name".into(),
                    ));
                }
                directory.parent().map(PathBuf::from)
            }
            _ => None,
        };
        if options.destination.is_some() {
            return Err(MicrosandboxError::InvalidConfig(
                "an existing group's capture destination is fixed by the receiver".into(),
            ));
        }
        let mut config = options.into_config(self.name.clone(), String::new());
        config.dest_dir = destination;
        let checkpoint = self
            .backend
            .snapshot_ops()
            .checkpoint_group(self.backend.clone(), &self.reference, config)
            .await?;
        let head_update = captured_head(&checkpoint)?;
        Ok(CheckpointCaptureResult {
            checkpoint,
            head_update,
        })
    }

    /// Spawn a persistent sandbox from the head selected at the start of this call.
    pub async fn spawn_sandbox(&self) -> MicrosandboxResult<Sandbox> {
        self.spawn_sandbox_with(|options| options).await
    }

    /// Configure the destination while keeping source selection on this group receiver.
    pub async fn spawn_sandbox_with(
        &self,
        configure: impl FnOnce(crate::sandbox::RestoreBuilder) -> crate::sandbox::RestoreBuilder,
    ) -> MicrosandboxResult<Sandbox> {
        let checkpoint = self.head().await?.ok_or_else(|| {
            MicrosandboxError::InvalidConfig(format!(
                "snapshot group '{}' has no selected head",
                self.name
            ))
        })?;
        checkpoint.spawn_sandbox_with(configure).await
    }

    /// Spawn the selected head with default destination options and progress.
    pub async fn spawn_sandbox_with_progress(
        &self,
    ) -> MicrosandboxResult<(
        crate::CreationProgressHandle,
        tokio::task::JoinHandle<MicrosandboxResult<Sandbox>>,
    )> {
        self.spawn_sandbox_with_progress_with(|options| options)
            .await
    }

    /// Select the head once and report preparation and activation progress for that member.
    pub async fn spawn_sandbox_with_progress_with(
        &self,
        configure: impl FnOnce(crate::sandbox::RestoreBuilder) -> crate::sandbox::RestoreBuilder,
    ) -> MicrosandboxResult<(
        crate::CreationProgressHandle,
        tokio::task::JoinHandle<MicrosandboxResult<Sandbox>>,
    )> {
        let checkpoint = self.head().await?.ok_or_else(|| {
            MicrosandboxError::InvalidConfig(format!(
                "snapshot group '{}' has no selected head",
                self.name
            ))
        })?;
        checkpoint.spawn_sandbox_with_progress_with(configure).await
    }

    /// Retained read/select wrapper for the released `group[:member]` syntax.
    #[deprecated(note = "use Snapshot::get(group), then head() or set_head(member)")]
    pub async fn group_head(selector: &str) -> MicrosandboxResult<HeadUpdate> {
        crate::context::configured_context_async()
            .await
            .snapshot_ops()
            .group_head_selector(selector)
            .await
    }

    pub(crate) async fn create_for(
        backend: Arc<dyn Context>,
        source: &str,
        source_id: crate::sandbox::SandboxId,
        name: &str,
        options: SnapshotCaptureOptions,
    ) -> MicrosandboxResult<SnapshotCreateResult> {
        let config = options.into_config(name.into(), source.into());
        let checkpoint = backend
            .snapshot_ops()
            .create_group(backend.clone(), config, source_id)
            .await?;
        let head_update = captured_head(&checkpoint)?;
        let reference = match checkpoint.reference() {
            SnapshotReference::Path(path) => SnapshotReference::Path(
                std::path::Path::new(&path)
                    .parent()
                    .ok_or_else(|| {
                        MicrosandboxError::InvalidConfig(
                            "captured checkpoint has no group directory".into(),
                        )
                    })?
                    .to_string_lossy()
                    .into_owned(),
            ),
            _ => match checkpoint.group_id.clone() {
                Some(group_id) if !group_id.is_empty() => SnapshotReference::Id(group_id),
                _ => SnapshotReference::Auto(name.into()),
            },
        };
        let snapshot = Self {
            backend,
            name: name.into(),
            reference,
        };
        Ok(SnapshotCreateResult {
            snapshot,
            checkpoint,
            head_update,
        })
    }
}

impl SnapshotCaptureOptions {
    /// Choose the first member's local name. Omit it for a generated name.
    pub fn initial_checkpoint(self, name: impl Into<String>) -> Self {
        self.name(name)
    }
    /// Choose a subsequent member's local name.
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }
    /// Capture full execution state rather than disk only.
    pub fn full(mut self) -> Self {
        self.full = true;
        self
    }
    /// Record persistent payload integrity evidence.
    pub fn record_integrity(mut self) -> Self {
        self.record_integrity = true;
        self
    }
    /// Choose guest writeback behavior.
    pub fn guest_flush(mut self, policy: GuestFlush) -> Self {
        self.guest_flush = policy;
        self
    }
    /// Add a label to the captured member.
    pub fn label(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.labels.push((key.into(), value.into()));
        self
    }
    /// Select the store root for a newly created group.
    pub fn dest_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.destination = Some(path.into());
        self
    }

    fn into_config(self, group: String, source_sandbox: String) -> SnapshotConfig {
        SnapshotConfig {
            name: self.name,
            group: Some(group),
            source_sandbox,
            dest_dir: self.destination,
            labels: self.labels,
            full: self.full,
            record_integrity: self.record_integrity,
            guest_flush: self.guest_flush,
            force: false,
        }
    }
}

impl Checkpoint {
    /// Spawn a persistent sandbox from this exact immutable member on its owning backend.
    pub async fn spawn_sandbox(&self) -> MicrosandboxResult<Sandbox> {
        self.spawn_sandbox_with(|options| options).await
    }

    /// Configure a new destination without resolving the group's mutable head again.
    pub async fn spawn_sandbox_with(
        &self,
        configure: impl FnOnce(crate::sandbox::RestoreBuilder) -> crate::sandbox::RestoreBuilder,
    ) -> MicrosandboxResult<Sandbox> {
        let builder = self.spawn_builder(configure)?;
        builder.restore().await
    }

    /// Spawn this member with default destination options and progress.
    pub async fn spawn_sandbox_with_progress(
        &self,
    ) -> MicrosandboxResult<(
        crate::CreationProgressHandle,
        tokio::task::JoinHandle<MicrosandboxResult<Sandbox>>,
    )> {
        self.spawn_sandbox_with_progress_with(|options| options)
            .await
    }

    /// Spawn this member with preparation and activation progress on its owning backend.
    pub async fn spawn_sandbox_with_progress_with(
        &self,
        configure: impl FnOnce(crate::sandbox::RestoreBuilder) -> crate::sandbox::RestoreBuilder,
    ) -> MicrosandboxResult<(
        crate::CreationProgressHandle,
        tokio::task::JoinHandle<MicrosandboxResult<Sandbox>>,
    )> {
        let builder = self.spawn_builder(configure)?;
        builder.restore_with_progress()
    }

    fn spawn_builder(
        &self,
        configure: impl FnOnce(crate::sandbox::RestoreBuilder) -> crate::sandbox::RestoreBuilder,
    ) -> MicrosandboxResult<crate::sandbox::RestoreBuilder> {
        // Remote path restore accepts only a path. Even a digest check here would race
        // with a replacement between that check and the provider opening the disk.
        if self.backend.kind() == crate::ContextKind::Remote
            && !matches!(self.reference(), SnapshotReference::Id(_))
        {
            return Err(MicrosandboxError::unsupported(
                crate::Operation::SnapshotOps,
                crate::error::UnsupportedReason::NotAvailable(
                    "exact checkpoint spawn requires a managed remote snapshot ID; use explicit path restore to select the current contents".into(),
                ),
            ));
        }
        let mut builder = configure(self.backend.sandboxes().restore_ref(self.reference()));
        // A callback can return a completely different builder. The receiver still owns
        // source selection; only destination choices may be taken from that builder.
        builder.inner = builder.inner.for_retained_checkpoint(self);
        #[cfg(feature = "local")]
        if self.backend.as_local().is_some() {
            // Opening a receiver reads metadata but does not keep a lifetime lease.
            // Bind deferred preparation to that descriptor, even if the callback
            // supplied another builder or the path was reused before spawn began.
            builder.inner.config.snapshot_expected_digest = Some(self.digest.clone());
        }
        if builder
            .inner
            .config
            .spec
            .name
            .as_deref()
            .is_none_or(str::is_empty)
        {
            // Keep generated names within the ordinary destination reservation path:
            // even an unlikely collision must refuse, never replace an existing sandbox.
            builder = builder.name(format!("msb-{:032x}", rand::random::<u128>()));
        }
        Ok(builder)
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Default for SnapshotCaptureOptions {
    fn default() -> Self {
        Self {
            name: String::new(),
            destination: None,
            labels: Vec::new(),
            full: false,
            record_integrity: false,
            guest_flush: GuestFlush::Auto,
        }
    }
}

impl fmt::Debug for Snapshot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Snapshot")
            .field("name", &self.name)
            .field("reference", &self.reference)
            .finish_non_exhaustive()
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn captured_head(checkpoint: &Checkpoint) -> MicrosandboxResult<HeadUpdate> {
    checkpoint.head_update().cloned().ok_or_else(|| {
        MicrosandboxError::SnapshotIntegrity(
            "capture completed without an operation-specific head outcome".into(),
        )
    })
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(all(test, feature = "local"))]
mod tests {
    use std::sync::Arc;

    use crate::MicrosandboxError;
    use crate::context::Context;
    use crate::snapshot::{DESCRIPTOR_FILENAME, SnapshotReference};

    #[tokio::test]
    async fn retained_checkpoint_spawn_refuses_replaced_descriptor() {
        let temp = tempfile::tempdir().unwrap();
        let backend: Arc<dyn Context> = Arc::new(
            crate::test_support::local_backend_builder(temp.path().join("home"))
                .build()
                .unwrap(),
        );
        let directory = temp.path().join("artifact");
        std::fs::create_dir(&directory).unwrap();
        let wire = microsandbox_types::snapshot::cloud_manifest::Manifest::from_bytes(
            br#"{"schema":1,"artifact":"snapshot","scope":"disk","created_at":"2026-05-01T12:00:00Z","parent":null,"image":{"ref":"docker.io/library/python:3.12","manifest_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"source_sandbox":"source","state":{"kind":"file","format":"raw","fstype":"ext4","upper":{"file":"upper.ext4","size_bytes":512,"integrity":null}},"labels":{},"extensions":{},"requires":[]}"#,
        )
        .unwrap();
        let mut manifest = microsandbox_types::snapshot::legacy::project_cloud_descriptor(
            &wire,
            &wire.digest().unwrap(),
        )
        .unwrap();
        let descriptor = directory.join(DESCRIPTOR_FILENAME);
        std::fs::write(&descriptor, manifest.to_canonical_bytes().unwrap()).unwrap();
        std::fs::write(directory.join("upper.ext4"), [42; 512]).unwrap();
        let reference = SnapshotReference::path(directory.to_string_lossy());

        async {
            let selected = backend
                .checkpoints()
                .open_ref(reference.clone())
                .await
                .unwrap();
            // Exercise the actual spawn preparation without booting a guest. Successful
            // preparation must retain a reader lease until child materialization finishes.
            let prepared = selected
                .spawn_builder(|options| options.name("child"))
                .unwrap()
                .inner
                .build()
                .await
                .unwrap();
            assert!(prepared.snapshot_lease.is_some());
            let serialized = serde_json::to_value(&prepared).unwrap();
            assert!(serialized.get("snapshot_expected_digest").is_none());
            assert!(
                serde_json::from_value::<crate::SandboxConfig>(serialized)
                    .unwrap()
                    .snapshot_expected_digest
                    .is_none()
            );
            drop(prepared);

            // The immutable ID alone is insufficient: a removed/replaced directory can
            // contain a different descriptor at the same address before spawn starts.
            manifest.image.reference = "replacement:latest".into();
            std::fs::write(&descriptor, manifest.to_canonical_bytes().unwrap()).unwrap();
            let outcome = selected
                .spawn_builder(|_| backend.sandboxes().restore("different").name("child"))
                .unwrap()
                .inner
                .build()
                .await;
            assert!(
                matches!(
                    &outcome,
                    Err(MicrosandboxError::SnapshotIntegrity(message))
                        if message.contains("replaced since this handle was opened")
                ),
                "replacement outcome: {:?}",
                outcome.as_ref().map(|config| &config.spec.image)
            );

            // Legacy reference-based restoration intentionally selects what is currently
            // stored at that reference; it must not inherit a stale receiver's constraint.
            let current = backend
                .sandboxes()
                .restore_ref(reference.clone())
                .name("current")
                .inner
                .build()
                .await
                .unwrap();
            assert!(current.snapshot_lease.is_some());
            drop(current);

            let fresh = backend
                .checkpoints()
                .open_ref(reference.clone())
                .await
                .unwrap();
            let prepared = fresh
                .spawn_builder(|options| options.name("fresh"))
                .unwrap()
                .inner
                .build()
                .await
                .unwrap();
            assert!(prepared.snapshot_lease.is_some());
            drop(prepared);

            // Replacing the directory by a regular file must not bypass the digest
            // guard by taking the legacy deferred archive-materialization path.
            std::fs::remove_dir_all(&directory).unwrap();
            std::fs::write(&directory, b"not an archive").unwrap();
            let outcome = fresh
                .spawn_builder(|options| options.name("file-replacement"))
                .unwrap()
                .inner
                .build()
                .await;
            assert!(matches!(
                outcome,
                Err(MicrosandboxError::SnapshotIntegrity(message))
                    if message.contains("replaced since this handle was opened")
            ));
        }
        .await;
    }
}
