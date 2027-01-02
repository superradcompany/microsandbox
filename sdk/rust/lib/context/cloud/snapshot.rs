//! Cloud snapshot lifecycle and host-volume artifact access.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::future::BoxFuture;
use microsandbox_types::snapshot::{
    cloud_manifest, legacy::project_cloud_descriptor, parse_snapshot_group_member,
    validate_cloud_snapshot_group_name, validate_cloud_snapshot_member_name,
};
use microsandbox_types::{
    CloudCheckpointRemoveResult, CloudCreateSnapshotRequest, CloudHeadUpdate,
    CloudHeadUpdateReason, CloudPaginated, CloudSnapshot, CloudSnapshotDetails,
    CloudSnapshotGroupInfo, CloudSnapshotGroupRemoveResult, CloudSnapshotGroupTarget,
    CloudSnapshotLocation, CloudSnapshotOperation, CloudSnapshotOperationStatus,
    CloudSnapshotSourceStatus, CloudSnapshotSpec, CloudUpdateSnapshotGroupRequest,
};
use serde::Serialize;

use super::RemoteContext;
use super::http::{cloud_io_error, decode_json, ensure_success, urlencoding};
use crate::context::{Context, SnapshotOps};
use crate::sandbox::{FsEntryKind, SandboxConfig, SandboxId};
use crate::snapshot::{
    Checkpoint as Snapshot, CheckpointRemoveOptions, CheckpointRemoveResult, DESCRIPTOR_FILENAME,
    HeadUpdate, HeadUpdateReason, Manifest, SaveOpts, SnapshotConfig, SnapshotGroupInfo,
    SnapshotId, SnapshotReference, SnapshotRemoveResult, SnapshotSourceBinding,
    SnapshotSourceStatus, SnapshotVerifyReport,
};
use crate::{MicrosandboxError, MicrosandboxResult, Operation, UnsupportedReason};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const SNAPSHOT_OPERATION_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const SNAPSHOT_OPERATION_INITIAL_POLL_INTERVAL: Duration = Duration::from_millis(250);
const SNAPSHOT_OPERATION_MAX_POLL_INTERVAL: Duration = Duration::from_secs(5);
const SNAPSHOT_LIST_PAGE_SIZE: u32 = 100;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[derive(Serialize)]
struct SnapshotListQuery<'a> {
    limit: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    cursor: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    group_id: Option<&'a str>,
}

#[derive(Serialize)]
struct SnapshotGroupIdQuery<'a> {
    group_id: &'a str,
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl SnapshotOps for RemoteContext {
    fn inspect_group<'a>(
        &'a self,
        reference: &'a SnapshotReference,
    ) -> BoxFuture<'a, MicrosandboxResult<SnapshotGroupInfo>> {
        Box::pin(async move {
            let info = self.resolve_snapshot_group_ref(reference).await?;
            cloud_group_info_to_sdk(info)
        })
    }

    fn remove_group<'a>(
        &'a self,
        reference: &'a SnapshotReference,
    ) -> BoxFuture<'a, MicrosandboxResult<SnapshotRemoveResult>> {
        Box::pin(async move {
            let result = match reference {
                SnapshotReference::Id(group_id) if !group_id.is_empty() => {
                    self.delete_snapshot_group_by_id(group_id).await?
                }
                SnapshotReference::Auto(group) if !group.is_empty() => {
                    if looks_like_uuid(group) {
                        match self.delete_snapshot_group_by_id(group).await {
                            Err(error) if is_snapshot_not_found(&error) => {
                                self.delete_snapshot_group_by_name(group).await?
                            }
                            other => other?,
                        }
                    } else {
                        self.delete_snapshot_group_by_name(group).await?
                    }
                }
                SnapshotReference::Path(_) => {
                    return Err(MicrosandboxError::local_only(Operation::SnapshotOps));
                }
                SnapshotReference::Id(_) | SnapshotReference::Auto(_) => {
                    return Err(MicrosandboxError::InvalidConfig(
                        "snapshot group name cannot be empty".into(),
                    ));
                }
            };
            cloud_group_remove_to_sdk(result)
        })
    }

    fn remove_checkpoint<'a>(
        &'a self,
        checkpoint: &'a Snapshot,
        options: CheckpointRemoveOptions,
    ) -> BoxFuture<'a, MicrosandboxResult<CheckpointRemoveResult>> {
        Box::pin(async move {
            let CheckpointRemoveOptions { force: _ } = options;

            if let Some(group) = checkpoint.group() {
                let result = match checkpoint.reference() {
                    SnapshotReference::Id(id) if looks_like_uuid(&id) => {
                        self.delete_snapshot_by_id_with_result(&id).await?
                    }
                    SnapshotReference::Id(member) | SnapshotReference::Auto(member) => {
                        let info = self.resolve_snapshot_group(group).await?;
                        let target = self
                            .resolve_group_checkpoint(&info.id, &info.name, &member)
                            .await?;
                        let snapshot_id = managed_snapshot_id(&target)?;
                        self.delete_snapshot_by_id_with_result(&snapshot_id).await?
                    }
                    SnapshotReference::Path(_) => {
                        let info = self.resolve_snapshot_group(group).await?;
                        let target = self
                            .resolve_group_checkpoint(&info.id, &info.name, checkpoint.id())
                            .await?;
                        let snapshot_id = managed_snapshot_id(&target)?;
                        self.delete_snapshot_by_id_with_result(&snapshot_id).await?
                    }
                };
                return cloud_checkpoint_remove_to_sdk(result, checkpoint.id());
            }

            let SnapshotReference::Id(id) = checkpoint.reference() else {
                return Err(MicrosandboxError::unsupported(
                    Operation::SnapshotOps,
                    UnsupportedReason::NotAvailable(
                        "identity-bound removal of remote path snapshots requires managed storage"
                            .into(),
                    ),
                ));
            };
            self.delete_snapshot_by_id(&id).await?;
            let snapshot_id = SnapshotId::new(checkpoint.id())?;
            Ok(CheckpointRemoveResult {
                id: snapshot_id,
                head_update: None,
                warnings: Vec::new(),
            })
        })
    }

    fn change_head<'a>(
        &'a self,
        group: &'a SnapshotReference,
        member: Option<&'a str>,
    ) -> BoxFuture<'a, MicrosandboxResult<HeadUpdate>> {
        Box::pin(async move {
            let info = self.resolve_snapshot_group_ref(group).await?;
            let head_snapshot_id = match member {
                None => None,
                Some(selector) => {
                    let target = self
                        .resolve_group_checkpoint(&info.id, &info.name, selector)
                        .await?;
                    Some(managed_snapshot_id(&target)?)
                }
            };
            let update = self
                .set_snapshot_group_head(
                    &info.id,
                    &CloudUpdateSnapshotGroupRequest { head_snapshot_id },
                )
                .await?;
            Ok(cloud_head_update_to_sdk(update))
        })
    }

    fn get_group<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        name: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<crate::Snapshot>> {
        Box::pin(async move {
            let info = self.resolve_snapshot_group(name).await?;
            Ok(group_handle(backend, info.id, info.name))
        })
    }

    fn list_groups<'a>(
        &'a self,
        backend: Arc<dyn Context>,
    ) -> BoxFuture<'a, MicrosandboxResult<Vec<crate::Snapshot>>> {
        Box::pin(async move {
            let groups = self.list_all_snapshot_groups().await?;
            Ok(groups
                .into_iter()
                .map(|group| group_handle(backend.clone(), group.id, group.name))
                .collect())
        })
    }

    fn read_head<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        group: &'a SnapshotReference,
    ) -> BoxFuture<'a, MicrosandboxResult<Option<Snapshot>>> {
        Box::pin(async move {
            let info = self.resolve_snapshot_group_ref(group).await?;
            let Some(head_id) = info.head_snapshot_id else {
                return Ok(None);
            };
            let snapshot = self.find_snapshot_by_id(&head_id).await?;
            Ok(Some(snapshot_from_cloud(backend, snapshot, None)?))
        })
    }

    fn group_members<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        group: &'a SnapshotReference,
    ) -> BoxFuture<'a, MicrosandboxResult<Vec<Snapshot>>> {
        Box::pin(async move {
            let info = self.resolve_snapshot_group_ref(group).await?;
            let members = self.list_all_group_checkpoints(&info.id).await?;
            let mut checkpoints = members
                .into_iter()
                .map(|snapshot| snapshot_from_cloud(backend.clone(), snapshot, None))
                .collect::<MicrosandboxResult<Vec<_>>>()?;
            checkpoints.sort_by(|left, right| left.id().cmp(right.id()));
            Ok(checkpoints)
        })
    }

    fn get_checkpoint<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        group: &'a SnapshotReference,
        member: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<Snapshot>> {
        Box::pin(async move {
            let info = self.resolve_snapshot_group_ref(group).await?;
            let snapshot = self
                .resolve_group_checkpoint(&info.id, &info.name, member)
                .await?;
            snapshot_from_cloud(backend, snapshot, None)
        })
    }

    fn create_group<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        config: SnapshotConfig,
        source_id: SandboxId,
    ) -> BoxFuture<'a, MicrosandboxResult<Snapshot>> {
        Box::pin(async move {
            validate_cloud_group_capture(&config)?;
            let group = config.group.clone().ok_or_else(|| {
                MicrosandboxError::InvalidConfig("snapshot group name is required".into())
            })?;
            validate_cloud_snapshot_group_name(&group).map_err(MicrosandboxError::InvalidConfig)?;
            if !config.name.is_empty() {
                validate_cloud_snapshot_member_name(&config.name)
                    .map_err(MicrosandboxError::InvalidConfig)?;
            }
            let sandbox_id = cloud_sandbox_id(&source_id)?.to_string();
            let request = CloudCreateSnapshotRequest::Disk {
                snapshot: CloudSnapshotSpec {
                    sandbox_id: Some(sandbox_id),
                    name: config.name,
                    group: Some(CloudSnapshotGroupTarget::Create { name: group }),
                    dest_dir: None,
                    labels: config.labels.into_iter().collect(),
                    force: false,
                    record_integrity: config.record_integrity,
                },
            };
            let operation = self.create_snapshot(&request).await?;
            let (snapshot, head_update) = self.wait_for_snapshot_with_head(operation).await?;
            snapshot_from_cloud(backend, snapshot, head_update)
        })
    }

    fn checkpoint<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        config: SnapshotConfig,
    ) -> BoxFuture<'a, MicrosandboxResult<Snapshot>> {
        Box::pin(async move {
            validate_cloud_append_config(&config)?;
            let explicit_sandbox_id = if config.source_sandbox.is_empty() {
                None
            } else {
                Some(self.get_sandbox(&config.source_sandbox).await?.id)
            };
            let group_id = match config.group.as_deref() {
                Some(group) => self.resolve_snapshot_group(group).await?.id,
                None => {
                    let Some(sandbox_id) = explicit_sandbox_id.as_deref() else {
                        return Err(MicrosandboxError::InvalidConfig(
                            "checkpoint capture requires a snapshot group or source sandbox".into(),
                        ));
                    };
                    self.resolve_unique_group_for_sandbox(sandbox_id, &config.source_sandbox)
                        .await?
                }
            };
            self.append_group_checkpoint(backend, config, group_id, explicit_sandbox_id)
                .await
        })
    }

    fn checkpoint_group<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        reference: &'a SnapshotReference,
        config: SnapshotConfig,
    ) -> BoxFuture<'a, MicrosandboxResult<Snapshot>> {
        Box::pin(async move {
            validate_cloud_append_config(&config)?;
            match reference {
                SnapshotReference::Id(group_id) if !group_id.is_empty() => {
                    self.append_group_checkpoint(backend, config, group_id.clone(), None)
                        .await
                }
                SnapshotReference::Auto(_) => self.checkpoint(backend, config).await,
                SnapshotReference::Path(_) => {
                    Err(MicrosandboxError::local_only(Operation::SnapshotOps))
                }
                SnapshotReference::Id(_) => Err(MicrosandboxError::InvalidConfig(
                    "snapshot group name cannot be empty".into(),
                )),
            }
        })
    }

    fn group_head<'a>(
        &'a self,
        group: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<Option<SnapshotId>>> {
        Box::pin(async move {
            let info = self.resolve_snapshot_group(group).await?;
            info.head_digest
                .as_deref()
                .map(portable_snapshot_id)
                .transpose()
        })
    }

    fn set_group_head<'a>(
        &'a self,
        group: &'a str,
        id: &'a SnapshotId,
    ) -> BoxFuture<'a, MicrosandboxResult<HeadUpdate>> {
        Box::pin(async move {
            let info = self.resolve_snapshot_group(group).await?;
            let target = self
                .resolve_group_checkpoint(&info.id, &info.name, id.as_str())
                .await?;
            let update = self
                .set_snapshot_group_head(
                    &info.id,
                    &CloudUpdateSnapshotGroupRequest {
                        head_snapshot_id: Some(managed_snapshot_id(&target)?),
                    },
                )
                .await?;
            Ok(cloud_head_update_to_sdk(update))
        })
    }

    fn group_head_selector<'a>(
        &'a self,
        selector: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<HeadUpdate>> {
        Box::pin(async move {
            if selector.contains(':') {
                let Some((group, member)) = parse_snapshot_group_member(selector) else {
                    return Err(MicrosandboxError::InvalidConfig(format!(
                        "invalid snapshot head selector: {selector}"
                    )));
                };
                let info = self.resolve_snapshot_group(group).await?;
                let target = self
                    .resolve_group_checkpoint(&info.id, &info.name, member)
                    .await?;
                let update = self
                    .set_snapshot_group_head(
                        &info.id,
                        &CloudUpdateSnapshotGroupRequest {
                            head_snapshot_id: Some(managed_snapshot_id(&target)?),
                        },
                    )
                    .await?;
                return Ok(cloud_head_update_to_sdk(update));
            }
            let info = self.resolve_snapshot_group(selector).await?;
            Ok(HeadUpdate {
                group: info.name,
                previous: info.head_snapshot_id.clone(),
                head: info.head_snapshot_id,
                reason: HeadUpdateReason::Unchanged,
                changed: false,
            })
        })
    }

    fn create<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        config: SnapshotConfig,
    ) -> BoxFuture<'a, MicrosandboxResult<Snapshot>> {
        Box::pin(async move {
            validate_cloud_disk_capture(&config)?;

            if config.group.is_some() {
                return Err(MicrosandboxError::local_only(Operation::SnapshotOps));
            }

            let source = self.get_sandbox(&config.source_sandbox).await?;
            let request = cloud_snapshot_request(source.id, config);
            let operation = self.create_snapshot(&request).await?;
            let snapshot = self.wait_for_snapshot(operation).await?;

            snapshot_from_cloud(backend, snapshot, None)
        })
    }

    fn create_from<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        config: SnapshotConfig,
        expected: &'a crate::sandbox::SandboxId,
    ) -> BoxFuture<'a, MicrosandboxResult<Snapshot>> {
        Box::pin(async move {
            validate_cloud_disk_capture(&config)?;

            if config.group.is_some() {
                return Err(MicrosandboxError::local_only(Operation::SnapshotOps));
            }

            let source = self.get_sandbox(&config.source_sandbox).await?;
            if crate::sandbox::SandboxId::cloud(&source.id) != *expected {
                return Err(MicrosandboxError::SandboxReplaced {
                    name: config.source_sandbox,
                    expected: expected.to_string(),
                    actual: crate::sandbox::SandboxId::cloud(&source.id).to_string(),
                });
            }
            let request = cloud_snapshot_request(source.id, config);
            let operation = self.create_snapshot(&request).await?;
            let snapshot = self.wait_for_snapshot(operation).await?;

            snapshot_from_cloud(backend, snapshot, None)
        })
    }

    fn open<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        reference: SnapshotReference,
    ) -> BoxFuture<'a, MicrosandboxResult<Snapshot>> {
        Box::pin(async move {
            let snapshot = match reference {
                SnapshotReference::Id(id) => self.find_snapshot_by_id(&id).await?,
                SnapshotReference::Path(path) => self.open_host_volume_snapshot(path).await?,
                SnapshotReference::Auto(reference) if looks_like_path(&reference) => {
                    self.open_host_volume_snapshot(reference).await?
                }
                SnapshotReference::Auto(identifier) => self.find_snapshot(&identifier).await?,
            };

            snapshot_from_cloud(backend, snapshot, None)
        })
    }

    fn get<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        identifier: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<Snapshot>> {
        Box::pin(async move {
            let snapshot = self.find_snapshot(identifier).await?;
            snapshot_from_cloud(backend, snapshot, None)
        })
    }

    fn list(&self, backend: Arc<dyn Context>) -> BoxFuture<'_, MicrosandboxResult<Vec<Snapshot>>> {
        Box::pin(async move {
            self.list_all_snapshots()
                .await?
                .into_iter()
                .map(|snapshot| snapshot_from_cloud(backend.clone(), snapshot, None))
                .collect()
        })
    }

    fn remove<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        reference: SnapshotReference,
        _force: bool,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        Box::pin(async move {
            match reference {
                SnapshotReference::Id(id) => self.delete_snapshot_by_id(&id).await,
                SnapshotReference::Path(path) => self.volume_ops().fs_remove("", &path, true).await,
                SnapshotReference::Auto(reference) if looks_like_path(&reference) => {
                    self.volume_ops().fs_remove("", &reference, true).await
                }
                SnapshotReference::Auto(identifier) => self.delete_snapshot(&identifier).await,
            }
        })
    }

    fn destroy<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        reference: SnapshotReference,
        _expected_digest: &'a str,
        _force: bool,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        Box::pin(async move {
            match reference {
                SnapshotReference::Id(id) => self.delete_snapshot_by_id(&id).await,
                // A read/check followed by a path DELETE would still race with replacement.
                // Do not send a mutation until the provider has conditional deletion support.
                SnapshotReference::Path(_) | SnapshotReference::Auto(_) => {
                    Err(MicrosandboxError::unsupported(
                        Operation::SnapshotOps,
                        crate::error::UnsupportedReason::NotAvailable(
                            "identity-bound deletion of remote path snapshots requires provider conditional deletion support; use explicit path-selected remove only when intended".into(),
                        ),
                    ))
                }
            }
        })
    }

    fn prepare_restore<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        config: &'a mut SandboxConfig,
        reference: SnapshotReference,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        Box::pin(async move {
            config.snapshot_reference = Some(self.resolve_restore_reference(reference).await?);
            Ok(())
        })
    }

    fn path<'a>(&self, _reference: &'a SnapshotReference) -> MicrosandboxResult<&'a Path> {
        Err(MicrosandboxError::local_only(Operation::SnapshotOps))
    }

    fn verify<'a>(
        &'a self,
        _snapshot: &'a Snapshot,
    ) -> BoxFuture<'a, MicrosandboxResult<SnapshotVerifyReport>> {
        Box::pin(async move { Err(MicrosandboxError::local_only(Operation::SnapshotOps)) })
    }

    fn copy<'a>(
        &'a self,
        _snapshot: &'a Snapshot,
        _output_archive_path: &'a Path,
        _labels: BTreeMap<String, String>,
        _record_integrity: bool,
    ) -> BoxFuture<'a, MicrosandboxResult<Manifest>> {
        Box::pin(async move { Err(MicrosandboxError::local_only(Operation::SnapshotOps)) })
    }

    fn list_dir(
        &self,
        _backend: Arc<dyn Context>,
        _dir: PathBuf,
    ) -> BoxFuture<'_, MicrosandboxResult<Vec<Snapshot>>> {
        Box::pin(async move { Err(MicrosandboxError::local_only(Operation::SnapshotOps)) })
    }

    fn reindex(&self, _dir: Option<PathBuf>) -> BoxFuture<'_, MicrosandboxResult<usize>> {
        Box::pin(async move { Err(MicrosandboxError::local_only(Operation::SnapshotOps)) })
    }

    fn save<'a>(
        &'a self,
        _reference: SnapshotReference,
        _out: &'a Path,
        _opts: SaveOpts,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        Box::pin(async move { Err(MicrosandboxError::local_only(Operation::SnapshotOps)) })
    }

    fn load<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        _archive: &'a Path,
        _dest: Option<&'a Path>,
    ) -> BoxFuture<'a, MicrosandboxResult<Snapshot>> {
        Box::pin(async move { Err(MicrosandboxError::local_only(Operation::SnapshotOps)) })
    }
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl RemoteContext {
    async fn create_snapshot(
        &self,
        request: &CloudCreateSnapshotRequest,
    ) -> MicrosandboxResult<CloudSnapshotOperation> {
        let url = format!("{}/v1/snapshots", self.inner.url);
        let response = self
            .request(reqwest::Method::POST, &url)
            .json(request)
            .send()
            .await
            .map_err(|error| cloud_io_error("POST /v1/snapshots", error))?;
        decode_json(response, "POST /v1/snapshots").await
    }

    async fn get_snapshot_operation(&self, id: &str) -> MicrosandboxResult<CloudSnapshotOperation> {
        let url = format!(
            "{}/v1/snapshot-operations/{}",
            self.inner.url,
            urlencoding(id)
        );
        let response = self
            .request(reqwest::Method::GET, &url)
            .send()
            .await
            .map_err(|error| cloud_io_error("GET /v1/snapshot-operations/:id", error))?;
        decode_json(response, "GET /v1/snapshot-operations/:id").await
    }

    async fn wait_for_snapshot(
        &self,
        operation: CloudSnapshotOperation,
    ) -> MicrosandboxResult<CloudSnapshot> {
        let (snapshot, _) = self.wait_for_snapshot_with_head(operation).await?;
        Ok(snapshot)
    }

    async fn append_group_checkpoint(
        &self,
        backend: Arc<dyn Context>,
        config: SnapshotConfig,
        group_id: String,
        explicit_sandbox_id: Option<String>,
    ) -> MicrosandboxResult<Snapshot> {
        let request = CloudCreateSnapshotRequest::Disk {
            snapshot: CloudSnapshotSpec {
                sandbox_id: explicit_sandbox_id,
                name: config.name,
                group: Some(CloudSnapshotGroupTarget::Append { group_id }),
                dest_dir: None,
                labels: config.labels.into_iter().collect(),
                force: false,
                record_integrity: config.record_integrity,
            },
        };
        let operation = self.create_snapshot(&request).await?;
        let (snapshot, head_update) = self.wait_for_snapshot_with_head(operation).await?;
        snapshot_from_cloud(backend, snapshot, head_update)
    }

    async fn wait_for_snapshot_with_head(
        &self,
        mut operation: CloudSnapshotOperation,
    ) -> MicrosandboxResult<(CloudSnapshot, Option<CloudHeadUpdate>)> {
        let started = Instant::now();
        let mut poll_interval = SNAPSHOT_OPERATION_INITIAL_POLL_INTERVAL;
        loop {
            match operation.status {
                CloudSnapshotOperationStatus::Succeeded => {
                    let snapshot = operation.result.ok_or_else(|| {
                        MicrosandboxError::Runtime(format!(
                            "snapshot operation {} succeeded without a result",
                            operation.id
                        ))
                    })?;
                    return Ok((snapshot, operation.head_update));
                }
                CloudSnapshotOperationStatus::Failed => {
                    let detail =
                        operation
                            .error
                            .and_then(|error| match (error.code, error.message) {
                                (Some(code), Some(message)) => Some(format!("{code}: {message}")),
                                (Some(code), None) => Some(code),
                                (None, Some(message)) => Some(message),
                                (None, None) => None,
                            });
                    return Err(MicrosandboxError::Runtime(format!(
                        "snapshot operation {} failed{}",
                        operation.id,
                        detail
                            .map(|detail| format!(": {detail}"))
                            .unwrap_or_default()
                    )));
                }
                CloudSnapshotOperationStatus::Queued | CloudSnapshotOperationStatus::InProgress => {
                }
            }

            if started.elapsed() >= SNAPSHOT_OPERATION_TIMEOUT {
                return Err(MicrosandboxError::Runtime(format!(
                    "snapshot operation {} did not finish within {:?}; server-side work may still be continuing",
                    operation.id, SNAPSHOT_OPERATION_TIMEOUT,
                )));
            }

            tokio::time::sleep(poll_interval).await;
            operation = self.get_snapshot_operation(&operation.id).await?;
            poll_interval = poll_interval
                .saturating_mul(2)
                .min(SNAPSHOT_OPERATION_MAX_POLL_INTERVAL);
        }
    }

    async fn resolve_snapshot_group_ref(
        &self,
        reference: &SnapshotReference,
    ) -> MicrosandboxResult<CloudSnapshotGroupInfo> {
        match reference {
            SnapshotReference::Id(group_id) if !group_id.is_empty() => {
                self.get_snapshot_group_by_id(group_id).await
            }
            SnapshotReference::Auto(group) if !group.is_empty() => {
                self.resolve_snapshot_group(group).await
            }
            SnapshotReference::Path(_) => {
                Err(MicrosandboxError::local_only(Operation::SnapshotOps))
            }
            SnapshotReference::Id(_) | SnapshotReference::Auto(_) => Err(
                MicrosandboxError::InvalidConfig("snapshot group name cannot be empty".into()),
            ),
        }
    }

    async fn resolve_snapshot_group(
        &self,
        group: &str,
    ) -> MicrosandboxResult<CloudSnapshotGroupInfo> {
        if looks_like_uuid(group) {
            match self.get_snapshot_group_by_id(group).await {
                Err(error) if is_snapshot_not_found(&error) => {}
                result => return result,
            }
        }
        self.get_snapshot_group_by_name(group).await
    }

    async fn get_snapshot_group_by_id(
        &self,
        group_id: &str,
    ) -> MicrosandboxResult<CloudSnapshotGroupInfo> {
        let url = format!(
            "{}/v1/snapshot-groups/{}",
            self.inner.url,
            urlencoding(group_id)
        );
        let response = self
            .request(reqwest::Method::GET, &url)
            .send()
            .await
            .map_err(|error| cloud_io_error("GET /v1/snapshot-groups/:group_id", error))?;
        decode_json(response, "GET /v1/snapshot-groups/:group_id").await
    }

    async fn get_snapshot_group_by_name(
        &self,
        name: &str,
    ) -> MicrosandboxResult<CloudSnapshotGroupInfo> {
        let url = format!(
            "{}/v1/snapshot-groups/by-name/{}",
            self.inner.url,
            urlencoding(name)
        );
        let response = self
            .request(reqwest::Method::GET, &url)
            .send()
            .await
            .map_err(|error| cloud_io_error("GET /v1/snapshot-groups/by-name/:name", error))?;
        decode_json(response, "GET /v1/snapshot-groups/by-name/:name").await
    }

    async fn list_all_snapshot_groups(&self) -> MicrosandboxResult<Vec<CloudSnapshotGroupInfo>> {
        let mut groups = Vec::new();
        let mut cursor: Option<String> = None;

        loop {
            let url = format!("{}/v1/snapshot-groups", self.inner.url);
            let query = SnapshotListQuery {
                limit: SNAPSHOT_LIST_PAGE_SIZE,
                cursor: cursor.as_deref(),
                group_id: None,
            };
            let response = self
                .request(reqwest::Method::GET, &url)
                .query(&query)
                .send()
                .await
                .map_err(|error| cloud_io_error("GET /v1/snapshot-groups", error))?;
            let page: CloudPaginated<CloudSnapshotGroupInfo> =
                decode_json(response, "GET /v1/snapshot-groups").await?;
            groups.extend(page.data);

            let Some(next) = page.next_cursor else {
                return Ok(groups);
            };
            cursor = Some(next);
        }
    }

    async fn list_all_group_checkpoints(
        &self,
        group_id: &str,
    ) -> MicrosandboxResult<Vec<CloudSnapshot>> {
        let mut members = Vec::new();
        let mut cursor: Option<String> = None;

        loop {
            let url = format!("{}/v1/snapshots", self.inner.url);
            let query = SnapshotListQuery {
                limit: SNAPSHOT_LIST_PAGE_SIZE,
                cursor: cursor.as_deref(),
                group_id: Some(group_id),
            };
            let response = self
                .request(reqwest::Method::GET, &url)
                .query(&query)
                .send()
                .await
                .map_err(|error| cloud_io_error("GET /v1/snapshots?group_id=:group_id", error))?;
            let page: CloudPaginated<CloudSnapshot> =
                decode_json(response, "GET /v1/snapshots?group_id=:group_id").await?;
            members.extend(page.data);

            let Some(next) = page.next_cursor else {
                return Ok(members);
            };
            cursor = Some(next);
        }
    }

    async fn get_group_checkpoint_by_name(
        &self,
        group_id: &str,
        name: &str,
    ) -> MicrosandboxResult<CloudSnapshot> {
        let url = format!(
            "{}/v1/snapshots/by-name/{}",
            self.inner.url,
            urlencoding(name)
        );
        let response = self
            .request(reqwest::Method::GET, &url)
            .query(&SnapshotGroupIdQuery { group_id })
            .send()
            .await
            .map_err(|error| {
                cloud_io_error("GET /v1/snapshots/by-name/:name?group_id=:group_id", error)
            })?;
        decode_json(
            response,
            "GET /v1/snapshots/by-name/:name?group_id=:group_id",
        )
        .await
    }

    async fn resolve_group_checkpoint(
        &self,
        group_id: &str,
        group_name: &str,
        member: &str,
    ) -> MicrosandboxResult<CloudSnapshot> {
        if looks_like_uuid(member) {
            match self.find_snapshot_by_id(member).await {
                Ok(snapshot) if snapshot.details().group.as_deref() == Some(group_name) => {
                    return Ok(snapshot);
                }
                Ok(_) => {}
                Err(error) if is_snapshot_not_found(&error) => {}
                Err(error) => return Err(error),
            }
            return self.get_group_checkpoint_by_name(group_id, member).await;
        }
        if SnapshotId::new(member).is_ok() || member.starts_with("sha256:") {
            let mut matches: Vec<CloudSnapshot> = self
                .list_all_group_checkpoints(group_id)
                .await?
                .into_iter()
                .filter(|snapshot| {
                    let digest = &snapshot.details().digest;
                    digest == member
                        || portable_snapshot_id(digest)
                            .is_ok_and(|portable| portable.as_str() == member)
                })
                .collect();
            return match matches.len() {
                0 => Err(MicrosandboxError::SnapshotNotFound(format!(
                    "checkpoint '{member}' not found in snapshot group '{group_name}'"
                ))),
                1 => Ok(matches.remove(0)),
                _ => Err(MicrosandboxError::InvalidConfig(format!(
                    "multiple checkpoints in snapshot group '{group_name}' match '{member}'; use the checkpoint name or UUID"
                ))),
            };
        }
        self.get_group_checkpoint_by_name(group_id, member).await
    }

    async fn set_snapshot_group_head(
        &self,
        group_id: &str,
        request: &CloudUpdateSnapshotGroupRequest,
    ) -> MicrosandboxResult<CloudHeadUpdate> {
        let url = format!(
            "{}/v1/snapshot-groups/{}",
            self.inner.url,
            urlencoding(group_id)
        );
        let response = self
            .request(reqwest::Method::PATCH, &url)
            .json(request)
            .send()
            .await
            .map_err(|error| cloud_io_error("PATCH /v1/snapshot-groups/:group_id", error))?;
        decode_json(response, "PATCH /v1/snapshot-groups/:group_id").await
    }

    async fn delete_snapshot_group_by_id(
        &self,
        group_id: &str,
    ) -> MicrosandboxResult<CloudSnapshotGroupRemoveResult> {
        let url = format!(
            "{}/v1/snapshot-groups/{}",
            self.inner.url,
            urlencoding(group_id)
        );
        let response = self
            .request(reqwest::Method::DELETE, &url)
            .send()
            .await
            .map_err(|error| cloud_io_error("DELETE /v1/snapshot-groups/:group_id", error))?;
        decode_json(response, "DELETE /v1/snapshot-groups/:group_id").await
    }

    async fn delete_snapshot_group_by_name(
        &self,
        name: &str,
    ) -> MicrosandboxResult<CloudSnapshotGroupRemoveResult> {
        let url = format!(
            "{}/v1/snapshot-groups/by-name/{}",
            self.inner.url,
            urlencoding(name)
        );
        let response = self
            .request(reqwest::Method::DELETE, &url)
            .send()
            .await
            .map_err(|error| cloud_io_error("DELETE /v1/snapshot-groups/by-name/:name", error))?;
        decode_json(response, "DELETE /v1/snapshot-groups/by-name/:name").await
    }

    async fn delete_snapshot_by_id_with_result(
        &self,
        id: &str,
    ) -> MicrosandboxResult<CloudCheckpointRemoveResult> {
        let url = format!("{}/v1/snapshots/{}", self.inner.url, urlencoding(id));
        let response = self
            .request(reqwest::Method::DELETE, &url)
            .send()
            .await
            .map_err(|error| cloud_io_error("DELETE /v1/snapshots/:snapshot_id", error))?;
        decode_json(response, "DELETE /v1/snapshots/:snapshot_id").await
    }

    async fn resolve_unique_group_for_sandbox(
        &self,
        sandbox_id: &str,
        sandbox_label: &str,
    ) -> MicrosandboxResult<String> {
        let matches: Vec<(String, String)> = self
            .list_all_snapshot_groups()
            .await?
            .into_iter()
            .filter(|group| {
                group
                    .source
                    .as_ref()
                    .is_some_and(|source| source.sandbox_id.as_deref() == Some(sandbox_id))
            })
            .map(|group| (group.id, group.name))
            .collect();
        match matches.as_slice() {
            [(only_id, _)] => Ok(only_id.clone()),
            [] => Err(MicrosandboxError::SnapshotNotFound(format!(
                "no snapshot group is bound to sandbox '{sandbox_label}'"
            ))),
            _ => {
                let names: Vec<&str> = matches.iter().map(|(_, name)| name.as_str()).collect();
                Err(MicrosandboxError::InvalidConfig(format!(
                    "multiple snapshot groups are bound to sandbox '{sandbox_label}' ({}); specify the group name",
                    names.join(", ")
                )))
            }
        }
    }

    pub(super) async fn resolve_restore_reference(
        &self,
        reference: SnapshotReference,
    ) -> MicrosandboxResult<SnapshotReference> {
        let SnapshotReference::Auto(selector) = reference else {
            return Ok(reference);
        };
        if looks_like_path(&selector)
            || looks_like_uuid(&selector)
            || SnapshotId::new(&selector).is_ok()
        {
            return Ok(SnapshotReference::Auto(selector));
        }
        if let Some((group, member)) = parse_snapshot_group_member(&selector) {
            let info = self.resolve_snapshot_group(group).await?;
            let snapshot = self
                .resolve_group_checkpoint(&info.id, &info.name, member)
                .await?;
            return Ok(reference_from_cloud_location(
                snapshot.into_details().location,
            ));
        }
        if validate_cloud_snapshot_group_name(&selector).is_ok() {
            match self.find_snapshot_by_name(&selector).await {
                Ok(snapshot) => {
                    return Ok(reference_from_cloud_location(
                        snapshot.into_details().location,
                    ));
                }
                Err(error) if is_snapshot_not_found(&error) => {}
                Err(error) => return Err(error),
            }
            match self.get_snapshot_group_by_name(&selector).await {
                Ok(info) => return Ok(SnapshotReference::Id(head_snapshot_uuid(&info)?)),
                Err(error) if is_snapshot_group_probe_miss(&error) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(SnapshotReference::Auto(selector))
    }

    async fn find_snapshot(&self, identifier: &str) -> MicrosandboxResult<CloudSnapshot> {
        if let Some((group, member)) = parse_snapshot_group_member(identifier) {
            let info = self.resolve_snapshot_group(group).await?;
            return self
                .resolve_group_checkpoint(&info.id, &info.name, member)
                .await;
        }
        if looks_like_uuid(identifier) {
            match self.find_snapshot_by_id(identifier).await {
                Err(error) if is_snapshot_not_found(&error) => {}
                result => return result,
            }
        }
        match self.find_snapshot_by_name(identifier).await {
            Ok(snapshot) => Ok(snapshot),
            Err(standalone_err)
                if is_snapshot_not_found(&standalone_err)
                    && validate_cloud_snapshot_group_name(identifier).is_ok() =>
            {
                match self.get_snapshot_group_by_name(identifier).await {
                    Ok(info) => {
                        let head_id = head_snapshot_uuid(&info)?;
                        self.find_snapshot_by_id(&head_id).await
                    }
                    Err(error) if is_snapshot_group_probe_miss(&error) => Err(standalone_err),
                    Err(error) => Err(error),
                }
            }
            Err(standalone_err) => Err(standalone_err),
        }
    }

    async fn find_snapshot_by_id(&self, id: &str) -> MicrosandboxResult<CloudSnapshot> {
        let route = format!("/v1/snapshots/{}", urlencoding(id));
        self.find_snapshot_at(&route).await
    }

    async fn find_snapshot_by_name(&self, name: &str) -> MicrosandboxResult<CloudSnapshot> {
        let route = format!("/v1/snapshots/by-name/{}", urlencoding(name));
        self.find_snapshot_at(&route).await
    }

    async fn find_snapshot_at(&self, route: &str) -> MicrosandboxResult<CloudSnapshot> {
        let url = format!("{}{}", self.inner.url, route);
        let response = self
            .request(reqwest::Method::GET, &url)
            .send()
            .await
            .map_err(|error| cloud_io_error("GET /v1/snapshots/:identifier", error))?;
        decode_json(response, "GET /v1/snapshots/:identifier").await
    }

    async fn list_all_snapshots(&self) -> MicrosandboxResult<Vec<CloudSnapshot>> {
        let mut snapshots = Vec::new();
        let mut cursor: Option<String> = None;

        loop {
            let url = format!("{}/v1/snapshots", self.inner.url);
            let query = SnapshotListQuery {
                limit: SNAPSHOT_LIST_PAGE_SIZE,
                cursor: cursor.as_deref(),
                group_id: None,
            };
            let response = self
                .request(reqwest::Method::GET, &url)
                .query(&query)
                .send()
                .await
                .map_err(|error| cloud_io_error("GET /v1/snapshots", error))?;
            let page: CloudPaginated<CloudSnapshot> =
                decode_json(response, "GET /v1/snapshots").await?;
            snapshots.extend(page.data);

            let Some(next) = page.next_cursor else {
                return Ok(snapshots);
            };
            cursor = Some(next);
        }
    }

    async fn delete_snapshot(&self, identifier: &str) -> MicrosandboxResult<()> {
        if let Some((group, member)) = parse_snapshot_group_member(identifier) {
            let info = self.resolve_snapshot_group(group).await?;
            let target = self
                .resolve_group_checkpoint(&info.id, &info.name, member)
                .await?;
            let snapshot_id = managed_snapshot_id(&target)?;
            return self.delete_snapshot_by_id(&snapshot_id).await;
        }
        if looks_like_uuid(identifier) {
            match self.delete_snapshot_by_id(identifier).await {
                Err(error) if is_snapshot_not_found(&error) => {}
                result => return result,
            }
        }
        self.delete_snapshot_by_name(identifier).await
    }

    async fn delete_snapshot_by_id(&self, id: &str) -> MicrosandboxResult<()> {
        let route = format!("/v1/snapshots/{}", urlencoding(id));
        self.delete_snapshot_at(&route).await
    }

    async fn delete_snapshot_by_name(&self, name: &str) -> MicrosandboxResult<()> {
        let route = format!("/v1/snapshots/by-name/{}", urlencoding(name));
        self.delete_snapshot_at(&route).await
    }

    async fn delete_snapshot_at(&self, route: &str) -> MicrosandboxResult<()> {
        let url = format!("{}{}", self.inner.url, route);
        let response = self
            .request(reqwest::Method::DELETE, &url)
            .send()
            .await
            .map_err(|error| cloud_io_error("DELETE /v1/snapshots/:identifier", error))?;
        ensure_success(response, "DELETE /v1/snapshots/:identifier").await?;
        Ok(())
    }

    async fn open_host_volume_snapshot(&self, path: String) -> MicrosandboxResult<CloudSnapshot> {
        let descriptor_path = format!("{}/{DESCRIPTOR_FILENAME}", path.trim_end_matches('/'));
        let descriptor = self
            .volume_ops()
            .fs_read_to_string("", &descriptor_path)
            .await?;
        let manifest =
            cloud_manifest::Manifest::from_bytes(descriptor.as_bytes()).map_err(|error| {
                MicrosandboxError::SnapshotIntegrity(format!(
                    "invalid host-volume snapshot descriptor at {path}: {error}"
                ))
            })?;
        let digest = manifest.digest().map_err(|error| {
            MicrosandboxError::SnapshotIntegrity(format!(
                "could not identify host-volume snapshot at {path}: {error}"
            ))
        })?;
        if let cloud_manifest::SnapshotState::File(state) = &manifest.state {
            let upper_path = format!(
                "{}/{}",
                path.trim_end_matches('/'),
                state.upper.file.trim_start_matches('/')
            );
            let metadata = self.volume_ops().fs_stat("", &upper_path).await?;
            if metadata.kind != FsEntryKind::File {
                return Err(MicrosandboxError::SnapshotIntegrity(format!(
                    "host-volume snapshot payload at {upper_path} is not a regular file"
                )));
            }
            if metadata.size != state.upper.size_bytes {
                return Err(MicrosandboxError::SnapshotIntegrity(format!(
                    "host-volume snapshot payload at {upper_path} has size {}, expected {}",
                    metadata.size, state.upper.size_bytes
                )));
            }
        }
        let created_at = chrono::DateTime::parse_from_rfc3339(&manifest.created_at)
            .map_err(|error| {
                MicrosandboxError::SnapshotIntegrity(format!(
                    "invalid host-volume snapshot timestamp at {path}: {error}"
                ))
            })?
            .with_timezone(&chrono::Utc);
        let size_bytes = match &manifest.state {
            cloud_manifest::SnapshotState::File(state) => state.upper.size_bytes,
            cloud_manifest::SnapshotState::Checkpoint(_) => 0,
        };
        let name = Path::new(&path)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(&path)
            .to_string();

        let snapshot = CloudSnapshotDetails {
            name,
            location: CloudSnapshotLocation::HostVolume { path },
            sandbox_id: None,
            group: None,
            digest,
            size_bytes,
            labels: manifest.labels.clone(),
            created_at,
            manifest,
        };

        match snapshot.manifest.scope {
            cloud_manifest::SnapshotScope::Disk => Ok(CloudSnapshot::Disk { snapshot }),
            cloud_manifest::SnapshotScope::Resumable => Err(MicrosandboxError::unsupported(
                Operation::SnapshotOps,
                UnsupportedReason::NotAvailable(
                    "full snapshots are not supported by the cloud backend".into(),
                ),
            )),
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn cloud_snapshot_request(
    sandbox_id: String,
    config: SnapshotConfig,
) -> CloudCreateSnapshotRequest {
    let snapshot = CloudSnapshotSpec {
        sandbox_id: Some(sandbox_id),
        name: config.name,
        group: None,
        dest_dir: config.dest_dir,
        labels: config.labels.into_iter().collect::<BTreeMap<_, _>>(),
        force: config.force,
        record_integrity: config.record_integrity,
    };

    CloudCreateSnapshotRequest::Disk { snapshot }
}

pub(super) fn cloud_reference(
    reference: SnapshotReference,
) -> MicrosandboxResult<CloudSnapshotLocation> {
    match reference {
        SnapshotReference::Id(id) => Ok(CloudSnapshotLocation::Managed { id }),
        SnapshotReference::Path(path) => Ok(CloudSnapshotLocation::HostVolume { path }),
        SnapshotReference::Auto(reference) => {
            if reference.contains(['/', '\\'])
                || reference.starts_with('.')
                || reference.starts_with('~')
            {
                return Ok(CloudSnapshotLocation::HostVolume { path: reference });
            }
            Ok(CloudSnapshotLocation::Managed { id: reference })
        }
    }
}

fn validate_cloud_disk_capture(config: &SnapshotConfig) -> MicrosandboxResult<()> {
    if config.guest_flush != microsandbox_types::GuestFlush::Auto {
        return Err(MicrosandboxError::local_only(Operation::SnapshotOps));
    }
    if config.full {
        return Err(MicrosandboxError::unsupported(
            Operation::SnapshotOps,
            UnsupportedReason::NotAvailable(
                "full snapshots are not supported by the cloud backend".into(),
            ),
        ));
    }
    Ok(())
}

fn validate_cloud_group_capture(config: &SnapshotConfig) -> MicrosandboxResult<()> {
    validate_cloud_disk_capture(config)?;
    if config.dest_dir.is_some() {
        return Err(MicrosandboxError::unsupported(
            Operation::SnapshotOps,
            UnsupportedReason::NotAvailable(
                "snapshot groups do not support a destination directory".into(),
            ),
        ));
    }
    Ok(())
}

fn validate_cloud_append_config(config: &SnapshotConfig) -> MicrosandboxResult<()> {
    validate_cloud_group_capture(config)?;
    if !config.name.is_empty() {
        validate_cloud_snapshot_member_name(&config.name)
            .map_err(MicrosandboxError::InvalidConfig)?;
    }
    Ok(())
}

fn head_snapshot_uuid(info: &CloudSnapshotGroupInfo) -> MicrosandboxResult<String> {
    info.head_snapshot_id.clone().ok_or_else(|| {
        MicrosandboxError::InvalidConfig(format!(
            "snapshot group '{}' has no selected head",
            info.name
        ))
    })
}

fn cloud_sandbox_id(source_id: &SandboxId) -> MicrosandboxResult<&str> {
    source_id
        .as_str()
        .strip_prefix("cloud:")
        .filter(|id| !id.is_empty())
        .ok_or_else(|| {
            MicrosandboxError::InvalidConfig(format!(
                "expected cloud sandbox identity, got '{}'",
                source_id.as_str()
            ))
        })
}

fn group_handle(backend: Arc<dyn Context>, id: String, name: String) -> crate::Snapshot {
    crate::Snapshot {
        backend,
        name,
        reference: SnapshotReference::id(id),
    }
}

fn managed_snapshot_id(snapshot: &CloudSnapshot) -> MicrosandboxResult<String> {
    match &snapshot.details().location {
        CloudSnapshotLocation::Managed { id } => Ok(id.clone()),
        CloudSnapshotLocation::HostVolume { .. } => Err(MicrosandboxError::InvalidConfig(
            "expected managed cloud snapshot".into(),
        )),
    }
}

fn portable_snapshot_id(digest: &str) -> MicrosandboxResult<SnapshotId> {
    microsandbox_types::snapshot::legacy::snapshot_id(digest).map_err(MicrosandboxError::from)
}

fn cloud_head_update_to_sdk(update: CloudHeadUpdate) -> HeadUpdate {
    HeadUpdate {
        group: update.group,
        previous: update.previous_snapshot_id,
        head: update.head_snapshot_id,
        reason: match update.reason {
            CloudHeadUpdateReason::Initialized => HeadUpdateReason::Initialized,
            CloudHeadUpdateReason::FastForwarded => HeadUpdateReason::FastForwarded,
            CloudHeadUpdateReason::Selected => HeadUpdateReason::Selected,
            CloudHeadUpdateReason::Unchanged => HeadUpdateReason::Unchanged,
            CloudHeadUpdateReason::Cleared => HeadUpdateReason::Cleared,
            CloudHeadUpdateReason::ParentSelected => HeadUpdateReason::ParentSelected,
        },
        changed: update.changed,
    }
}

fn cloud_group_info_to_sdk(info: CloudSnapshotGroupInfo) -> MicrosandboxResult<SnapshotGroupInfo> {
    let head = info
        .head_digest
        .as_deref()
        .map(portable_snapshot_id)
        .transpose()?;
    let source = info.source.map(|binding| SnapshotSourceBinding {
        database_uuid: None,
        sandbox_id: binding.sandbox_id,
        recorded_name: binding.recorded_name,
        current_name: binding.current_name,
        status: match binding.status {
            CloudSnapshotSourceStatus::Available => SnapshotSourceStatus::Available,
            CloudSnapshotSourceStatus::MissingSandbox => SnapshotSourceStatus::MissingSandbox,
        },
    });
    Ok(SnapshotGroupInfo {
        name: info.name,
        path: None,
        head,
        checkpoint_count: info.checkpoint_count,
        source,
    })
}

fn cloud_group_remove_to_sdk(
    result: CloudSnapshotGroupRemoveResult,
) -> MicrosandboxResult<SnapshotRemoveResult> {
    let removed = result
        .removed
        .iter()
        .map(|entry| portable_snapshot_id(&entry.digest))
        .collect::<MicrosandboxResult<Vec<_>>>()?;
    Ok(SnapshotRemoveResult {
        group: result.group,
        removed,
        head_update: cloud_head_update_to_sdk(result.head_update),
        warnings: result.warnings,
    })
}

fn cloud_checkpoint_remove_to_sdk(
    result: CloudCheckpointRemoveResult,
    fallback_portable_id: &str,
) -> MicrosandboxResult<CheckpointRemoveResult> {
    let id = match result.digest.as_deref() {
        Some(digest) => portable_snapshot_id(digest)?,
        None => SnapshotId::new(fallback_portable_id)?,
    };
    Ok(CheckpointRemoveResult {
        id,
        head_update: result.head_update.map(cloud_head_update_to_sdk),
        warnings: result.warnings,
    })
}

fn snapshot_from_cloud(
    backend: Arc<dyn Context>,
    snapshot: CloudSnapshot,
    head_update: Option<CloudHeadUpdate>,
) -> MicrosandboxResult<Snapshot> {
    let snapshot = snapshot.into_details();
    // Verify the wire codec before projecting it. Never hash the normalized SDK view as a wire digest.
    let manifest = project_cloud_descriptor(&snapshot.manifest, &snapshot.digest)?;
    let mut resource = Snapshot::from_descriptor(
        backend,
        reference_from_cloud_location(snapshot.location),
        snapshot.digest,
        manifest,
        snapshot.labels,
        Some(snapshot.size_bytes),
    )?;
    resource.name = Some(snapshot.name);
    resource.group = snapshot.group;
    resource.group_id = head_update.as_ref().map(|update| update.group_id.clone());
    resource.head_update = head_update.map(cloud_head_update_to_sdk);
    Ok(resource)
}

fn reference_from_cloud_location(location: CloudSnapshotLocation) -> SnapshotReference {
    match location {
        CloudSnapshotLocation::Managed { id } => SnapshotReference::id(id),
        CloudSnapshotLocation::HostVolume { path } => SnapshotReference::path(path),
    }
}

fn looks_like_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

fn looks_like_path(reference: &str) -> bool {
    reference.contains(['/', '\\']) || reference.starts_with('.') || reference.starts_with('~')
}

fn is_snapshot_not_found(error: &MicrosandboxError) -> bool {
    matches!(
        error,
        MicrosandboxError::SnapshotNotFound(_) | MicrosandboxError::CloudHttp { status: 404, .. }
    )
}

/// Older servers and servers with snapshot groups disabled answer group probes with 404, 405, 422, or 501.
fn is_snapshot_group_probe_miss(error: &MicrosandboxError) -> bool {
    is_snapshot_not_found(error)
        || matches!(
            error,
            MicrosandboxError::InvalidConfig(message)
                if message.to_ascii_lowercase().contains("snapshot groups")
                    || message.to_ascii_lowercase().contains("incremental checkpoints")
        )
        || matches!(
            error,
            MicrosandboxError::CloudHttp {
                status: 405 | 422 | 501,
                ..
            }
        )
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use microsandbox_types::CloudSnapshotKind;

    use super::*;

    #[tokio::test]
    async fn snapshot_routes_use_derived_auth_even_with_custom_client() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let mut routes = Vec::new();
            for _ in 0..5 {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(stream);
                let mut route = String::new();
                stream.read_line(&mut route).await.unwrap();
                routes.push(route);
                let mut auth = false;
                let mut length = 0usize;
                loop {
                    let mut line = String::new();
                    stream.read_line(&mut line).await.unwrap();
                    if line == "\r\n" {
                        break;
                    }
                    let lower = line.to_ascii_lowercase();
                    if lower.starts_with("authorization:") {
                        assert_eq!(lower.trim(), "authorization: bearer derived-key");
                        auth = true;
                    }
                    if let Some(value) = lower.strip_prefix("content-length:") {
                        length = value.trim().parse().unwrap();
                    }
                }
                assert!(auth, "snapshot request omitted context authentication");
                let mut body = vec![0; length];
                stream.read_exact(&mut body).await.unwrap();
                stream.get_mut().write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").await.unwrap();
            }
            routes
        });
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            reqwest::header::AUTHORIZATION,
            reqwest::header::HeaderValue::from_static("Bearer wrong-client-key"),
        );
        let original = RemoteContext::builder()
            .url(url)
            .api_key("original-key")
            .client(
                reqwest::Client::builder()
                    .default_headers(headers)
                    .build()
                    .unwrap(),
            )
            .config_sources(crate::config::layers::BackendConfig::new(
                Default::default(),
                Default::default(),
            ))
            .build()
            .unwrap();
        let derived = original
            .to_builder()
            .api_key("derived-key")
            .build()
            .unwrap();
        assert!(
            derived
                .create_snapshot(&cloud_snapshot_request(
                    "source-id".into(),
                    snapshot_config()
                ))
                .await
                .is_err()
        );
        assert!(derived.get_snapshot_operation("op").await.is_err());
        assert!(derived.find_snapshot_by_id("id").await.is_err());
        assert!(derived.list_all_snapshots().await.is_err());
        assert!(derived.delete_snapshot_by_id("id").await.is_err());
        let routes = tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(routes.len(), 5);
    }

    fn assert_unsupported(result: MicrosandboxResult<impl Sized>) {
        assert!(matches!(result, Err(MicrosandboxError::Unsupported { .. })));
    }

    fn snapshot_config() -> SnapshotConfig {
        SnapshotConfig {
            guest_flush: microsandbox_types::GuestFlush::Auto,
            name: "checkpoint".into(),
            dest_dir: None,
            source_sandbox: "source".into(),
            labels: Vec::new(),
            force: false,
            record_integrity: false,
            full: false,
            group: None,
        }
    }

    fn wire_manifest() -> cloud_manifest::Manifest {
        cloud_manifest::Manifest::from_bytes(br#"{"schema":1,"artifact":"snapshot","scope":"disk","created_at":"2026-05-01T12:00:00Z","parent":null,"image":{"ref":"docker.io/library/python:3.12","manifest_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"source_sandbox":"build-1","state":{"kind":"file","format":"raw","fstype":"ext4","upper":{"file":"upper.ext4","size_bytes":4096,"integrity":null}},"labels":{"owner":"alice"},"extensions":{},"requires":[]}"#).unwrap()
    }

    #[tokio::test]
    async fn cloud_projection_retains_source_digest_and_actual_backend_reference() {
        let cloud =
            crate::test_support::cloud_backend("https://example.invalid", "test-key").unwrap();
        let backend: Arc<dyn Context> = Arc::new(cloud);
        let wire = wire_manifest();
        let source_bytes = wire.to_canonical_bytes().unwrap();
        let digest = wire.digest().unwrap();
        let projected = project_cloud_descriptor(&wire, &digest).unwrap();
        for location in [
            CloudSnapshotLocation::Managed {
                id: "managed-resource-id".into(),
            },
            CloudSnapshotLocation::HostVolume {
                path: "snapshots/base".into(),
            },
        ] {
            let reference = reference_from_cloud_location(location.clone());
            let details = CloudSnapshotDetails {
                name: "base".into(),
                location,
                sandbox_id: None,
                group: None,
                digest: digest.clone(),
                size_bytes: 4096,
                labels: wire.labels.clone(),
                created_at: chrono::DateTime::parse_from_rfc3339(&wire.created_at)
                    .unwrap()
                    .with_timezone(&chrono::Utc),
                manifest: wire.clone(),
            };
            let snapshot = snapshot_from_cloud(
                backend.clone(),
                CloudSnapshot::Disk {
                    snapshot: details.clone(),
                },
                None,
            )
            .unwrap();
            assert_eq!(snapshot.reference(), reference);
            assert_eq!(snapshot.digest(), digest);
            assert_eq!(snapshot.loaded_manifest().unwrap(), &projected);
            assert_eq!(
                snapshot.id(),
                microsandbox_types::snapshot::legacy::snapshot_id(&digest)
                    .unwrap()
                    .as_str()
            );
            assert_ne!(
                snapshot.loaded_manifest().unwrap().digest().unwrap(),
                digest
            );
            let handle = snapshot_from_cloud(
                backend.clone(),
                CloudSnapshot::Disk {
                    snapshot: details.clone(),
                },
                None,
            )
            .unwrap();
            assert_eq!(handle.reference(), reference);
            assert_eq!(handle.id(), snapshot.id());
            if matches!(reference, SnapshotReference::Path(_)) {
                let result = handle
                    .spawn_sandbox_with(|_| panic!("mutable path reached launch configuration"))
                    .await;
                assert!(matches!(result, Err(MicrosandboxError::Unsupported { .. })));
                // The progress entry point must preserve the same exact-source guard
                // in remote-only builds before invoking user configuration or I/O.
                let result = handle
                    .spawn_sandbox_with_progress_with(|_| {
                        panic!("mutable path reached progress launch configuration")
                    })
                    .await;
                assert!(matches!(result, Err(MicrosandboxError::Unsupported { .. })));
            }
            assert_eq!(handle.digest(), digest);
            if matches!(reference, SnapshotReference::Path(_)) {
                for force in [false, true] {
                    // The invalid endpoint proves refusal happens before any provider I/O.
                    assert!(matches!(
                        snapshot.destroy(force).await,
                        Err(MicrosandboxError::Unsupported { .. })
                    ));
                    assert!(matches!(
                        handle.destroy(force).await,
                        Err(MicrosandboxError::Unsupported { .. })
                    ));
                }
            }
            // A read-side SDK projection must never mutate the DTO used on the wire.
            assert_eq!(details.manifest.to_canonical_bytes().unwrap(), source_bytes);
            assert!(snapshot.path().is_err());
        }
    }

    #[cfg(all(feature = "local", feature = "net"))]
    #[tokio::test]
    async fn remote_checkpoint_rejects_local_builder_dns_override() {
        let remote = crate::test_support::cloud_backend("http://127.0.0.1:1", "test-key").unwrap();
        let home = tempfile::tempdir().unwrap();
        let local = crate::test_support::local_backend_builder(home.path())
            .build()
            .unwrap();
        let manifest = wire_manifest();
        let digest = manifest.digest().unwrap();
        let checkpoint = Snapshot::from_descriptor(
            Arc::new(remote),
            SnapshotReference::id("managed-resource-id"),
            digest.clone(),
            project_cloud_descriptor(&manifest, &digest).unwrap(),
            Default::default(),
            None,
        )
        .unwrap();

        for enabled in [true, false] {
            let options = || {
                crate::Sandbox::ctx(&local)
                    .restore("unused")
                    .name("destination")
                    .network(|network| network.dns_rebind_protection(enabled))
            };
            let direct = checkpoint.spawn_sandbox_with(|_| options()).await;
            let with_progress = match checkpoint
                .spawn_sandbox_with_progress_with(|_| options())
                .await
            {
                Ok((_progress, task)) => task.await.unwrap(),
                Err(error) => Err(error),
            };
            for result in [direct.map(|_| ()), with_progress.map(|_| ())] {
                assert!(
                    matches!(
                        result,
                        Err(MicrosandboxError::Unsupported {
                            reason: crate::error::UnsupportedReason::ConfigField(
                                "restore network.dns.rebind_protection (local-only)"
                            ),
                            ..
                        })
                    ),
                    "{result:?}"
                );
            }
        }
    }

    #[test]
    fn cloud_projection_rejects_a_mismatched_wire_digest() {
        let wire = wire_manifest();
        assert!(project_cloud_descriptor(&wire, &format!("sha256:{}", "0".repeat(64))).is_err());
    }

    #[tokio::test]
    async fn full_capture_and_local_group_requests_reject_before_network_access() {
        let cloud =
            crate::test_support::cloud_backend("https://example.invalid", "test-key").unwrap();
        let backend: Arc<dyn Context> = Arc::new(cloud.clone());
        for policy in [
            microsandbox_types::GuestFlush::Required,
            microsandbox_types::GuestFlush::Skip,
        ] {
            let mut config = snapshot_config();
            config.guest_flush = policy;
            assert_unsupported(SnapshotOps::create(&cloud, backend.clone(), config).await);
        }
        let mut full = snapshot_config();
        full.full = true;
        assert_unsupported(SnapshotOps::create(&cloud, backend.clone(), full).await);
        let mut grouped = snapshot_config();
        grouped.group = Some("local-group".into());
        assert_unsupported(SnapshotOps::create(&cloud, backend, grouped).await);
    }

    #[test]
    fn cloud_snapshot_request_is_disk_kind() {
        let disk = cloud_snapshot_request("sandbox-id".into(), snapshot_config());
        assert_eq!(disk.kind(), CloudSnapshotKind::Disk);
    }

    #[test]
    fn auto_references_preserve_managed_and_host_volume_meaning() {
        assert_eq!(
            cloud_reference(SnapshotReference::auto("snapshot-id")).unwrap(),
            CloudSnapshotLocation::Managed {
                id: "snapshot-id".into()
            }
        );
        assert_eq!(
            cloud_reference(SnapshotReference::auto("snapshots/base")).unwrap(),
            CloudSnapshotLocation::HostVolume {
                path: "snapshots/base".into()
            }
        );
    }

    #[test]
    fn typed_references_map_to_cloud_storage_modes() {
        assert_eq!(
            cloud_reference(SnapshotReference::id("snapshot-id")).unwrap(),
            CloudSnapshotLocation::Managed {
                id: "snapshot-id".into()
            }
        );
        assert_eq!(
            cloud_reference(SnapshotReference::path("snapshots/base")).unwrap(),
            CloudSnapshotLocation::HostVolume {
                path: "snapshots/base".into()
            }
        );
    }

    #[test]
    fn uuid_detection_does_not_treat_names_as_ids() {
        assert!(looks_like_uuid("00000000-0000-0000-0000-000000000003"));
        assert!(!looks_like_uuid("nightly"));
        assert!(!looks_like_uuid("00000000-0000-0000-0000-00000000000z"));
    }

    #[test]
    fn typed_snapshot_not_found_allows_uuid_name_fallback() {
        assert!(is_snapshot_not_found(&MicrosandboxError::SnapshotNotFound(
            "missing id".into()
        )));
        assert!(is_snapshot_not_found(&MicrosandboxError::CloudHttp {
            status: 404,
            code: None,
            message: "missing id".into(),
        }));
        assert!(!is_snapshot_not_found(
            &MicrosandboxError::SnapshotAlreadyExists("conflict".into())
        ));
    }

    #[tokio::test]
    async fn artifact_file_operations_return_typed_unsupported_errors() {
        let cloud =
            crate::test_support::cloud_backend("https://example.invalid", "test-key").unwrap();
        let backend: Arc<dyn Context> = Arc::new(cloud.clone());

        assert_unsupported(SnapshotOps::path(
            &cloud,
            &SnapshotReference::path("snapshots/base"),
        ));

        assert_unsupported(
            SnapshotOps::list_dir(&cloud, backend.clone(), PathBuf::from("snapshots")).await,
        );
        assert_unsupported(SnapshotOps::reindex(&cloud, None).await);
        assert_unsupported(
            SnapshotOps::save(
                &cloud,
                SnapshotReference::id("snapshot-id"),
                Path::new("snapshot.tar.zst"),
                SaveOpts::default(),
            )
            .await,
        );
        assert_unsupported(
            SnapshotOps::load(&cloud, backend, Path::new("snapshot.tar.zst"), None).await,
        );
    }

    #[tokio::test]
    async fn destroy_managed_snapshot_addresses_only_captured_id() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let context: Arc<dyn Context> = Arc::new(
            crate::test_support::cloud_backend(
                format!("http://{}", listener.local_addr().unwrap()),
                "test-key",
            )
            .unwrap(),
        );
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            let mut request = String::new();
            stream.read_line(&mut request).await.unwrap();
            assert_eq!(request, "DELETE /v1/snapshots/captured-id HTTP/1.1\r\n");
            loop {
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
            }
            stream
                .get_mut()
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        });
        context
            .snapshot_ops()
            .destroy(
                context.clone(),
                SnapshotReference::id("captured-id"),
                "captured-digest",
                false,
            )
            .await
            .unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn cloud_snapshot_group_lifecycle_and_standalone_checkpoint_remove() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

        let wire = wire_manifest();
        let digest = wire.digest().unwrap();
        let snap_id = microsandbox_types::snapshot::legacy::snapshot_id(&digest)
            .unwrap()
            .to_string();

        let group_uuid = "00000000-0000-0000-0000-000000000303";
        let grouped_uuid = "00000000-0000-0000-0000-000000000101";
        let grouped_snapshot = CloudSnapshot::Disk {
            snapshot: CloudSnapshotDetails {
                name: "v1".into(),
                location: CloudSnapshotLocation::Managed {
                    id: grouped_uuid.into(),
                },
                sandbox_id: Some("00000000-0000-0000-0000-000000000010".into()),
                group: Some("app".into()),
                digest: digest.clone(),
                size_bytes: 4096,
                manifest: wire.clone(),
                labels: BTreeMap::new(),
                created_at: chrono::Utc::now(),
            },
        };
        let standalone_snapshot = CloudSnapshot::Disk {
            snapshot: CloudSnapshotDetails {
                name: "flat-1".into(),
                location: CloudSnapshotLocation::Managed {
                    id: "00000000-0000-0000-0000-000000000202".into(),
                },
                sandbox_id: Some("00000000-0000-0000-0000-000000000010".into()),
                group: None,
                digest: digest.clone(),
                size_bytes: 4096,
                manifest: wire,
                labels: BTreeMap::new(),
                created_at: chrono::Utc::now(),
            },
        };
        let head_init = CloudHeadUpdate {
            group_id: group_uuid.into(),
            group: "app".into(),
            previous_snapshot_id: None,
            head_snapshot_id: Some(grouped_uuid.into()),
            head_name: Some("v1".into()),
            reason: CloudHeadUpdateReason::Initialized,
            changed: true,
        };
        let group_info = CloudSnapshotGroupInfo {
            id: group_uuid.into(),
            name: "app".into(),
            head_snapshot_id: Some(grouped_uuid.into()),
            head_name: Some("v1".into()),
            head_digest: Some(digest.clone()),
            checkpoint_count: 1,
            storage_bytes: Some(512),
            source: Some(microsandbox_types::CloudSnapshotSourceBinding {
                sandbox_id: Some("00000000-0000-0000-0000-000000000010".into()),
                recorded_name: "web-1".into(),
                current_name: Some("web-1".into()),
                status: CloudSnapshotSourceStatus::Available,
            }),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };
        let create_op = CloudSnapshotOperation {
            id: "op-1".into(),
            kind: CloudSnapshotKind::Disk,
            status: CloudSnapshotOperationStatus::Succeeded,
            result: Some(grouped_snapshot.clone()),
            head_update: Some(head_init.clone()),
            error: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            completed_at: Some(chrono::Utc::now()),
        };
        let clear_update = CloudHeadUpdate {
            group_id: group_uuid.into(),
            group: "app".into(),
            previous_snapshot_id: Some(grouped_uuid.into()),
            head_snapshot_id: None,
            head_name: None,
            reason: CloudHeadUpdateReason::Cleared,
            changed: true,
        };
        let remove_ckpt = CloudCheckpointRemoveResult {
            message: Some("Snapshot deleted".into()),
            id: grouped_uuid.into(),
            digest: Some(digest.clone()),
            head_update: Some(clear_update.clone()),
            warnings: Vec::new(),
        };

        let responses = vec![
            (
                "POST /v1/snapshots HTTP/1.1",
                "202 Accepted",
                serde_json::to_string(&create_op).unwrap(),
            ),
            (
                "GET /v1/snapshot-groups/00000000-0000-0000-0000-000000000303 HTTP/1.1",
                "200 OK",
                serde_json::to_string(&group_info).unwrap(),
            ),
            (
                "GET /v1/snapshot-groups/00000000-0000-0000-0000-000000000303 HTTP/1.1",
                "200 OK",
                serde_json::to_string(&group_info).unwrap(),
            ),
            (
                "PATCH /v1/snapshot-groups/00000000-0000-0000-0000-000000000303 HTTP/1.1",
                "200 OK",
                serde_json::to_string(&clear_update).unwrap(),
            ),
            (
                "DELETE /v1/snapshots/00000000-0000-0000-0000-000000000101 HTTP/1.1",
                "200 OK",
                serde_json::to_string(&remove_ckpt).unwrap(),
            ),
            (
                "DELETE /v1/snapshots/00000000-0000-0000-0000-000000000202 HTTP/1.1",
                "204 No Content",
                String::new(),
            ),
        ];

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let context: Arc<dyn Context> = Arc::new(
            crate::test_support::cloud_backend(
                format!("http://{}", listener.local_addr().unwrap()),
                "test-key",
            )
            .unwrap(),
        );
        let server = tokio::spawn(async move {
            for (expected_line, status, body) in responses {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(stream);
                let mut req_line = String::new();
                stream.read_line(&mut req_line).await.unwrap();
                assert_eq!(req_line.trim_end(), expected_line);
                let mut length = 0usize;
                loop {
                    let mut line = String::new();
                    stream.read_line(&mut line).await.unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = v.trim().parse().unwrap();
                    }
                }
                if length > 0 {
                    let mut buf = vec![0u8; length];
                    stream.read_exact(&mut buf).await.unwrap();
                }
                let reply = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.get_mut().write_all(reply.as_bytes()).await.unwrap();
            }
        });

        let mut cfg = snapshot_config();
        cfg.name = "v1".into();
        cfg.source_sandbox = "web-1".into();
        cfg.group = Some("app".into());
        let created = context
            .snapshot_ops()
            .create_group(
                context.clone(),
                cfg,
                SandboxId::cloud("00000000-0000-0000-0000-000000000010"),
            )
            .await
            .unwrap();
        assert_eq!(created.group(), Some("app"));
        assert_eq!(
            created.head_update().unwrap().reason,
            HeadUpdateReason::Initialized
        );

        let info = context
            .snapshot_ops()
            .inspect_group(&SnapshotReference::id(group_uuid))
            .await
            .unwrap();
        assert!(info.path.is_none());
        let source = info.source.unwrap();
        assert!(source.database_uuid.is_none());
        assert_eq!(
            source.sandbox_id.as_deref(),
            Some("00000000-0000-0000-0000-000000000010")
        );
        assert_eq!(source.status, SnapshotSourceStatus::Available);

        let cleared = context
            .snapshot_ops()
            .change_head(&SnapshotReference::id(group_uuid), None)
            .await
            .unwrap();
        assert_eq!(cleared.reason, HeadUpdateReason::Cleared);
        assert!(cleared.head.is_none());

        let removed_grouped = created.remove_with(|o| o.force()).await.unwrap();
        assert_eq!(removed_grouped.id.as_str(), snap_id);
        assert_eq!(
            removed_grouped.head_update.unwrap().reason,
            HeadUpdateReason::Cleared
        );

        let standalone = snapshot_from_cloud(context.clone(), standalone_snapshot, None).unwrap();
        let removed_standalone = standalone.remove().await.unwrap();
        assert_eq!(removed_standalone.id.as_str(), snap_id);
        assert!(removed_standalone.head_update.is_none());

        server.await.unwrap();
    }

    #[test]
    fn cloud_group_info_preserves_missing_sandbox_null_source_id() {
        let info = CloudSnapshotGroupInfo {
            id: "00000000-0000-0000-0000-000000000303".into(),
            name: "app".into(),
            head_snapshot_id: None,
            head_name: None,
            head_digest: None,
            checkpoint_count: 0,
            storage_bytes: Some(0),
            source: Some(microsandbox_types::CloudSnapshotSourceBinding {
                sandbox_id: None,
                recorded_name: "web-1".into(),
                current_name: None,
                status: CloudSnapshotSourceStatus::MissingSandbox,
            }),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };
        let sdk = cloud_group_info_to_sdk(info).unwrap();
        let source = sdk.source.unwrap();
        assert_eq!(source.sandbox_id, None);
        assert_eq!(source.recorded_name, "web-1");
        assert_eq!(source.current_name, None);
        assert_eq!(source.status, SnapshotSourceStatus::MissingSandbox);
    }

    #[tokio::test]
    async fn group_members_returns_checkpoints_in_stable_id_order() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let wire_a = wire_manifest();
        let mut wire_b = wire_manifest();
        wire_b.created_at = "2026-05-02T12:00:00Z".into();
        let digest_a = wire_a.digest().unwrap();
        let digest_b = wire_b.digest().unwrap();
        let id_a = microsandbox_types::snapshot::legacy::snapshot_id(&digest_a)
            .unwrap()
            .to_string();
        let id_b = microsandbox_types::snapshot::legacy::snapshot_id(&digest_b)
            .unwrap()
            .to_string();
        assert_ne!(id_a, id_b);

        let ((hi_id, hi_digest, hi_wire), (lo_id, lo_digest, lo_wire)) = if id_a > id_b {
            ((id_a, digest_a, wire_a), (id_b, digest_b, wire_b))
        } else {
            ((id_b, digest_b, wire_b), (id_a, digest_a, wire_a))
        };

        let group_uuid = "00000000-0000-0000-0000-000000000399";
        let group_info = CloudSnapshotGroupInfo {
            id: group_uuid.into(),
            name: "app".into(),
            head_snapshot_id: Some("00000000-0000-0000-0000-000000000202".into()),
            head_name: Some("newest".into()),
            head_digest: Some(hi_digest.clone()),
            checkpoint_count: 2,
            storage_bytes: Some(1024),
            source: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };
        let group_body = serde_json::to_string(&group_info).unwrap();

        let snap_hi = CloudSnapshot::Disk {
            snapshot: CloudSnapshotDetails {
                name: "newest".into(),
                location: CloudSnapshotLocation::Managed {
                    id: "00000000-0000-0000-0000-000000000202".into(),
                },
                sandbox_id: Some("00000000-0000-0000-0000-000000000010".into()),
                group: Some("app".into()),
                digest: hi_digest,
                size_bytes: 512,
                manifest: hi_wire,
                labels: BTreeMap::new(),
                created_at: chrono::Utc::now(),
            },
        };
        let snap_lo = CloudSnapshot::Disk {
            snapshot: CloudSnapshotDetails {
                name: "oldest".into(),
                location: CloudSnapshotLocation::Managed {
                    id: "00000000-0000-0000-0000-000000000201".into(),
                },
                sandbox_id: Some("00000000-0000-0000-0000-000000000010".into()),
                group: Some("app".into()),
                digest: lo_digest,
                size_bytes: 512,
                manifest: lo_wire,
                labels: BTreeMap::new(),
                created_at: chrono::Utc::now() - chrono::Duration::seconds(60),
            },
        };
        let body = serde_json::to_string(&CloudPaginated {
            data: vec![snap_hi, snap_lo],
            next_cursor: None,
        })
        .unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let context: Arc<dyn Context> = Arc::new(
            crate::test_support::cloud_backend(
                format!("http://{}", listener.local_addr().unwrap()),
                "test-key",
            )
            .unwrap(),
        );
        let server = tokio::spawn(async move {
            for (expected, resp_body) in [
                (
                    "GET /v1/snapshot-groups/00000000-0000-0000-0000-000000000399 HTTP/1.1",
                    group_body,
                ),
                (
                    "GET /v1/snapshots?limit=100&group_id=00000000-0000-0000-0000-000000000399 HTTP/1.1",
                    body,
                ),
            ] {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(stream);
                let mut req_line = String::new();
                stream.read_line(&mut req_line).await.unwrap();
                assert_eq!(req_line.trim_end(), expected);
                loop {
                    let mut line = String::new();
                    stream.read_line(&mut line).await.unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                }
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                stream.get_mut().write_all(reply.as_bytes()).await.unwrap();
            }
        });

        let members = context
            .snapshot_ops()
            .group_members(
                context.clone(),
                &SnapshotReference::id("00000000-0000-0000-0000-000000000399"),
            )
            .await
            .unwrap();
        server.await.unwrap();

        assert_eq!(members.len(), 2);
        assert_eq!(members[0].id(), lo_id);
        assert_eq!(members[1].id(), hi_id);
    }

    #[tokio::test]
    async fn restore_and_lookup_resolve_group_head_and_group_member_selectors() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let wire = wire_manifest();
        let digest = wire.digest().unwrap();
        let head_uuid = "00000000-0000-0000-0000-000000000301";
        let member_uuid = "00000000-0000-0000-0000-000000000302";
        let group_uuid = "00000000-0000-0000-0000-000000000401";

        let member_snap = CloudSnapshot::Disk {
            snapshot: CloudSnapshotDetails {
                name: "v1".into(),
                location: CloudSnapshotLocation::Managed {
                    id: member_uuid.into(),
                },
                sandbox_id: Some("00000000-0000-0000-0000-000000000010".into()),
                group: Some("app".into()),
                digest: digest.clone(),
                size_bytes: 512,
                manifest: wire.clone(),
                labels: BTreeMap::new(),
                created_at: chrono::Utc::now(),
            },
        };
        let group_with_head = CloudSnapshotGroupInfo {
            id: group_uuid.into(),
            name: "app".into(),
            head_snapshot_id: Some(head_uuid.into()),
            head_name: Some("v2".into()),
            head_digest: Some(digest.clone()),
            checkpoint_count: 2,
            storage_bytes: Some(1024),
            source: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };
        let headless_group = CloudSnapshotGroupInfo {
            id: "00000000-0000-0000-0000-000000000402".into(),
            name: "headless".into(),
            head_snapshot_id: None,
            head_name: None,
            head_digest: None,
            checkpoint_count: 1,
            storage_bytes: Some(512),
            source: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };

        let member_body = serde_json::to_string(&member_snap).unwrap();
        let group_body = serde_json::to_string(&group_with_head).unwrap();
        let headless_body = serde_json::to_string(&headless_group).unwrap();
        let not_found_body = r#"{"error":"not_found","message":"not found"}"#.to_string();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote = crate::test_support::cloud_backend(
            format!("http://{}", listener.local_addr().unwrap()),
            "test-key",
        )
        .unwrap();

        let server = tokio::spawn(async move {
            for _ in 0..13 {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(stream);
                let mut req_line = String::new();
                stream.read_line(&mut req_line).await.unwrap();
                loop {
                    let mut line = String::new();
                    stream.read_line(&mut line).await.unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                }
                let (status, body) = match req_line.trim_end() {
                    "GET /v1/snapshots/by-name/app HTTP/1.1"
                    | "GET /v1/snapshots/by-name/headless HTTP/1.1"
                    | "GET /v1/snapshots/by-name/legacy-snap HTTP/1.1" => {
                        ("404 Not Found", not_found_body.as_str())
                    }
                    "GET /v1/snapshot-groups/by-name/app HTTP/1.1" => {
                        ("200 OK", group_body.as_str())
                    }
                    "GET /v1/snapshots/00000000-0000-0000-0000-000000000301 HTTP/1.1" => {
                        ("200 OK", member_body.as_str())
                    }
                    "GET /v1/snapshots/by-name/v1?group_id=00000000-0000-0000-0000-000000000401 HTTP/1.1" => {
                        ("200 OK", member_body.as_str())
                    }
                    "GET /v1/snapshot-groups/by-name/headless HTTP/1.1" => {
                        ("200 OK", headless_body.as_str())
                    }
                    "GET /v1/snapshot-groups/by-name/legacy-snap HTTP/1.1" => {
                        ("404 Not Found", not_found_body.as_str())
                    }
                    other => panic!("unexpected request: {other}"),
                };
                let reply = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.get_mut().write_all(reply.as_bytes()).await.unwrap();
            }
        });

        assert_eq!(
            remote
                .resolve_restore_reference(SnapshotReference::auto("app"))
                .await
                .unwrap(),
            SnapshotReference::id(head_uuid)
        );
        assert_eq!(
            remote
                .resolve_restore_reference(SnapshotReference::auto("app:v1"))
                .await
                .unwrap(),
            SnapshotReference::id(member_uuid)
        );
        let headless_err = remote
            .resolve_restore_reference(SnapshotReference::auto("headless"))
            .await
            .unwrap_err();
        assert!(
            matches!(headless_err, MicrosandboxError::InvalidConfig(ref m) if m.contains("no selected head")),
            "expected headless group error, got {headless_err:?}"
        );
        assert_eq!(
            remote
                .resolve_restore_reference(SnapshotReference::auto("legacy-snap"))
                .await
                .unwrap(),
            SnapshotReference::auto("legacy-snap")
        );
        let found_head = remote.find_snapshot("app").await.unwrap();
        assert_eq!(
            found_head.details().location,
            CloudSnapshotLocation::Managed {
                id: member_uuid.into(),
            }
        );
        let found = remote.find_snapshot("app:v1").await.unwrap();
        assert_eq!(
            found.details().location,
            CloudSnapshotLocation::Managed {
                id: member_uuid.into(),
            }
        );
        assert_eq!(
            remote
                .resolve_restore_reference(SnapshotReference::auto("dir/snap"))
                .await
                .unwrap(),
            SnapshotReference::auto("dir/snap")
        );
        assert_eq!(
            remote
                .resolve_restore_reference(SnapshotReference::auto(head_uuid))
                .await
                .unwrap(),
            SnapshotReference::auto(head_uuid)
        );
        assert_eq!(
            remote
                .resolve_restore_reference(SnapshotReference::auto(digest.clone()))
                .await
                .unwrap(),
            SnapshotReference::auto(digest)
        );

        server.await.unwrap();
    }

    #[tokio::test]
    async fn standalone_takes_precedence_over_groups_and_disabled_groups_return_not_found() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let wire = wire_manifest();
        let digest = wire.digest().unwrap();
        let standalone_id = "00000000-0000-0000-0000-000000000511";
        let standalone_body = serde_json::to_string(&CloudSnapshot::Disk {
            snapshot: CloudSnapshotDetails {
                name: "nightly".into(),
                location: CloudSnapshotLocation::Managed {
                    id: standalone_id.into(),
                },
                sandbox_id: None,
                group: None,
                digest,
                size_bytes: 1024,
                manifest: wire,
                labels: BTreeMap::new(),
                created_at: chrono::Utc::now(),
            },
        })
        .unwrap();
        let not_found_body = serde_json::json!({
            "error": { "code": "snapshot_not_found", "message": "snapshot not found" }
        })
        .to_string();
        let disabled_body = serde_json::json!({
            "error": {
                "code": "invalid_request",
                "message": "snapshot groups require incremental checkpoints to be enabled"
            }
        })
        .to_string();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let remote = RemoteContext::with_url(format!("http://{addr}"), "test-key").unwrap();

        let server = tokio::spawn(async move {
            for _ in 0..6 {
                let (socket, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(socket);
                let mut request_line = String::new();
                stream.read_line(&mut request_line).await.unwrap();
                let mut line = String::new();
                loop {
                    line.clear();
                    stream.read_line(&mut line).await.unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                }
                let (status, body) = match request_line.trim() {
                    "GET /v1/snapshots/by-name/nightly HTTP/1.1" => {
                        ("200 OK", standalone_body.as_str())
                    }
                    "GET /v1/snapshots/by-name/missing HTTP/1.1" => {
                        ("404 Not Found", not_found_body.as_str())
                    }
                    "GET /v1/snapshot-groups/by-name/missing HTTP/1.1" => {
                        ("422 Unprocessable Entity", disabled_body.as_str())
                    }
                    other => panic!("unexpected request: {other}"),
                };
                let reply = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.get_mut().write_all(reply.as_bytes()).await.unwrap();
            }
        });

        let found = remote.find_snapshot("nightly").await.unwrap();
        assert_eq!(
            found.details().location,
            CloudSnapshotLocation::Managed {
                id: standalone_id.into()
            }
        );
        let restored = remote
            .resolve_restore_reference(SnapshotReference::auto("nightly"))
            .await
            .unwrap();
        assert_eq!(restored, SnapshotReference::id(standalone_id));

        let missing_err = remote.find_snapshot("missing").await.unwrap_err();
        assert!(
            matches!(missing_err, MicrosandboxError::SnapshotNotFound(_)),
            "expected SnapshotNotFound, got {missing_err:?}"
        );
        let missing_restore = remote
            .resolve_restore_reference(SnapshotReference::auto("missing"))
            .await
            .unwrap();
        assert_eq!(missing_restore, SnapshotReference::auto("missing"));

        server.await.unwrap();
    }

    #[tokio::test]
    async fn group_and_member_uuid_selectors_resolve_and_fallback_cleanly() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let wire = wire_manifest();
        let digest = wire.digest().unwrap();
        let group_name = "app";
        let group_row_id = "00000000-0000-0000-0000-000000000601";
        let member_row_id = "00000000-0000-0000-0000-000000000602";

        let group_body = serde_json::to_string(&CloudSnapshotGroupInfo {
            id: group_row_id.into(),
            name: group_name.into(),
            head_snapshot_id: Some(member_row_id.into()),
            head_name: Some("v1".into()),
            head_digest: Some(digest.clone()),
            checkpoint_count: 1,
            storage_bytes: Some(4096),
            source: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        })
        .unwrap();
        let member_body = serde_json::to_string(&CloudSnapshot::Disk {
            snapshot: CloudSnapshotDetails {
                name: "v1".into(),
                location: CloudSnapshotLocation::Managed {
                    id: member_row_id.into(),
                },
                sandbox_id: None,
                group: Some(group_name.into()),
                digest: digest.clone(),
                size_bytes: 4096,
                manifest: wire,
                labels: BTreeMap::new(),
                created_at: chrono::Utc::now(),
            },
        })
        .unwrap();
        let remove_body = serde_json::to_string(&CloudSnapshotGroupRemoveResult {
            group_id: group_row_id.into(),
            group: group_name.into(),
            removed: vec![microsandbox_types::CloudRemovedCheckpoint {
                id: member_row_id.into(),
                name: "v1".into(),
                digest: digest.clone(),
            }],
            head_update: CloudHeadUpdate {
                group_id: group_row_id.into(),
                group: group_name.into(),
                previous_snapshot_id: Some(member_row_id.into()),
                head_snapshot_id: None,
                head_name: None,
                reason: CloudHeadUpdateReason::Cleared,
                changed: true,
            },
            warnings: vec![],
        })
        .unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let remote = RemoteContext::with_url(format!("http://{addr}"), "test-key").unwrap();

        let server = tokio::spawn(async move {
            for _ in 0..3 {
                let (socket, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(socket);
                let mut request_line = String::new();
                stream.read_line(&mut request_line).await.unwrap();
                let mut line = String::new();
                loop {
                    line.clear();
                    stream.read_line(&mut line).await.unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                }
                let (status, body) = match request_line.trim() {
                    "GET /v1/snapshot-groups/by-name/app HTTP/1.1" => {
                        ("200 OK", group_body.as_str())
                    }
                    "GET /v1/snapshots/00000000-0000-0000-0000-000000000602 HTTP/1.1" => {
                        ("200 OK", member_body.as_str())
                    }
                    "DELETE /v1/snapshot-groups/00000000-0000-0000-0000-000000000601 HTTP/1.1" => {
                        ("200 OK", remove_body.as_str())
                    }
                    other => panic!("unexpected request: {other}"),
                };
                let reply = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.get_mut().write_all(reply.as_bytes()).await.unwrap();
            }
        });

        let found_member = remote
            .find_snapshot(&format!("{group_name}:{member_row_id}"))
            .await
            .unwrap();
        assert_eq!(
            found_member.details().location,
            CloudSnapshotLocation::Managed {
                id: member_row_id.into()
            }
        );

        let removed = SnapshotOps::remove_group(&remote, &SnapshotReference::auto(group_row_id))
            .await
            .unwrap();
        assert_eq!(removed.group, group_name);
        assert_eq!(removed.removed.len(), 1);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn cloud_group_capture_rejects_uuid_names_before_network_access() {
        let cloud =
            crate::test_support::cloud_backend("https://example.invalid", "test-key").unwrap();
        let backend: Arc<dyn Context> = Arc::new(cloud.clone());
        let uuid = "11111111-2222-3333-4444-555555555555";

        let mut bad_group = snapshot_config();
        bad_group.group = Some(uuid.into());
        bad_group.name = "v1".into();
        let err = SnapshotOps::create_group(
            &cloud,
            backend.clone(),
            bad_group,
            SandboxId::cloud("00000000-0000-0000-0000-000000000010"),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, MicrosandboxError::InvalidConfig(_)),
            "{err:?}"
        );

        let mut bad_member = snapshot_config();
        bad_member.group = Some("app".into());
        bad_member.name = uuid.into();
        let err = SnapshotOps::create_group(
            &cloud,
            backend.clone(),
            bad_member.clone(),
            SandboxId::cloud("00000000-0000-0000-0000-000000000010"),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, MicrosandboxError::InvalidConfig(_)),
            "{err:?}"
        );

        let err = SnapshotOps::checkpoint(&cloud, backend, bad_member)
            .await
            .unwrap_err();
        assert!(
            matches!(err, MicrosandboxError::InvalidConfig(_)),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn remove_auto_group_member_selector_deletes_resolved_snapshot_uuid() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let wire = wire_manifest();
        let digest = wire.digest().unwrap();
        let group_id = "00000000-0000-0000-0000-000000000701";
        let member_id = "00000000-0000-0000-0000-000000000702";

        let group_body = serde_json::to_string(&CloudSnapshotGroupInfo {
            id: group_id.into(),
            name: "app".into(),
            head_snapshot_id: Some(member_id.into()),
            head_name: Some("v1".into()),
            head_digest: Some(digest.clone()),
            checkpoint_count: 1,
            storage_bytes: Some(4096),
            source: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        })
        .unwrap();
        let member_body = serde_json::to_string(&CloudSnapshot::Disk {
            snapshot: CloudSnapshotDetails {
                name: "v1".into(),
                location: CloudSnapshotLocation::Managed {
                    id: member_id.into(),
                },
                sandbox_id: None,
                group: Some("app".into()),
                digest,
                size_bytes: 4096,
                manifest: wire,
                labels: BTreeMap::new(),
                created_at: chrono::Utc::now(),
            },
        })
        .unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let remote = RemoteContext::with_url(format!("http://{addr}"), "test-key").unwrap();
        let backend: Arc<dyn Context> = Arc::new(remote.clone());

        let server = tokio::spawn(async move {
            for (expected, status, body) in [
                (
                    "GET /v1/snapshot-groups/by-name/app HTTP/1.1",
                    "200 OK",
                    group_body,
                ),
                (
                    "GET /v1/snapshots/by-name/v1?group_id=00000000-0000-0000-0000-000000000701 HTTP/1.1",
                    "200 OK",
                    member_body,
                ),
                (
                    "DELETE /v1/snapshots/00000000-0000-0000-0000-000000000702 HTTP/1.1",
                    "204 No Content",
                    String::new(),
                ),
            ] {
                let (socket, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(socket);
                let mut request_line = String::new();
                stream.read_line(&mut request_line).await.unwrap();
                assert_eq!(request_line.trim(), expected);
                let mut line = String::new();
                loop {
                    line.clear();
                    stream.read_line(&mut line).await.unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                }
                let reply = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.get_mut().write_all(reply.as_bytes()).await.unwrap();
            }
        });

        SnapshotOps::remove(&remote, backend, SnapshotReference::auto("app:v1"), false)
            .await
            .unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn retained_cloud_group_handles_stay_bound_to_captured_group_uuid() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

        let wire = wire_manifest();
        let digest = wire.digest().unwrap();
        let group_id = "00000000-0000-0000-0000-000000000801";
        let snap_id = "00000000-0000-0000-0000-000000000802";
        let now = chrono::Utc::now();

        let group_info = CloudSnapshotGroupInfo {
            id: group_id.into(),
            name: "app".into(),
            head_snapshot_id: Some(snap_id.into()),
            head_name: Some("v1".into()),
            head_digest: Some(digest.clone()),
            checkpoint_count: 1,
            storage_bytes: Some(4096),
            source: None,
            created_at: now,
            updated_at: now,
        };
        let list_page = CloudPaginated {
            data: vec![group_info.clone()],
            next_cursor: None,
        };
        let create_op = CloudSnapshotOperation {
            id: "00000000-0000-0000-0000-000000000803".into(),
            kind: CloudSnapshotKind::Disk,
            status: CloudSnapshotOperationStatus::Succeeded,
            result: Some(CloudSnapshot::Disk {
                snapshot: CloudSnapshotDetails {
                    name: "v1".into(),
                    location: CloudSnapshotLocation::Managed { id: snap_id.into() },
                    sandbox_id: Some("00000000-0000-0000-0000-000000000010".into()),
                    group: Some("app".into()),
                    digest: digest.clone(),
                    size_bytes: 4096,
                    manifest: wire.clone(),
                    labels: BTreeMap::new(),
                    created_at: now,
                },
            }),
            head_update: Some(CloudHeadUpdate {
                group_id: group_id.into(),
                group: "app".into(),
                previous_snapshot_id: None,
                head_snapshot_id: Some(snap_id.into()),
                head_name: Some("v1".into()),
                reason: CloudHeadUpdateReason::Initialized,
                changed: true,
            }),
            error: None,
            created_at: now,
            updated_at: now,
            completed_at: Some(now),
        };
        let not_found_body = r#"{"code":"not_found","message":"snapshot group not found"}"#;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let remote = RemoteContext::with_url(format!("http://{addr}"), "test-key").unwrap();
        let backend: Arc<dyn Context> = Arc::new(remote.clone());

        let server = tokio::spawn(async move {
            let mut seen_append_body = None;
            let scripted = vec![
                (
                    "GET /v1/snapshot-groups/by-name/app HTTP/1.1",
                    "200 OK",
                    serde_json::to_string(&group_info).unwrap(),
                ),
                (
                    "GET /v1/snapshot-groups?limit=100 HTTP/1.1",
                    "200 OK",
                    serde_json::to_string(&list_page).unwrap(),
                ),
                (
                    "POST /v1/snapshots HTTP/1.1",
                    "202 Accepted",
                    serde_json::to_string(&create_op).unwrap(),
                ),
                // Simulate the original group being deleted and replaced by a new group named "app".
                (
                    "DELETE /v1/snapshot-groups/00000000-0000-0000-0000-000000000801 HTTP/1.1",
                    "404 Not Found",
                    not_found_body.to_string(),
                ),
                (
                    "DELETE /v1/snapshot-groups/00000000-0000-0000-0000-000000000801 HTTP/1.1",
                    "404 Not Found",
                    not_found_body.to_string(),
                ),
                (
                    "POST /v1/snapshots HTTP/1.1",
                    "404 Not Found",
                    not_found_body.to_string(),
                ),
                (
                    "GET /v1/snapshot-groups/00000000-0000-0000-0000-000000000801 HTTP/1.1",
                    "404 Not Found",
                    not_found_body.to_string(),
                ),
            ];

            for (index, (expected_line, status, body)) in scripted.into_iter().enumerate() {
                let (socket, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(socket);
                let mut req_line = String::new();
                stream.read_line(&mut req_line).await.unwrap();
                assert_eq!(req_line.trim_end(), expected_line, "step {index}");
                let mut length = 0usize;
                let mut line = String::new();
                loop {
                    line.clear();
                    stream.read_line(&mut line).await.unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = v.trim().parse().unwrap();
                    }
                }
                if length > 0 {
                    let mut buf = vec![0u8; length];
                    stream.read_exact(&mut buf).await.unwrap();
                    if index == 5 {
                        seen_append_body = Some(String::from_utf8(buf).unwrap());
                    }
                }
                let reply = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.get_mut().write_all(reply.as_bytes()).await.unwrap();
            }

            let append_json: serde_json::Value =
                serde_json::from_str(seen_append_body.as_deref().unwrap()).unwrap();
            assert_eq!(append_json["group"]["mode"], "append");
            assert_eq!(append_json["group"]["group_id"], group_id);
        });

        let from_get = SnapshotOps::get_group(&remote, backend.clone(), "app")
            .await
            .unwrap();
        let from_list = SnapshotOps::list_groups(&remote, backend.clone())
            .await
            .unwrap()
            .pop()
            .unwrap();
        let from_create = crate::Snapshot::create_for(
            backend,
            "web-1",
            SandboxId::cloud("00000000-0000-0000-0000-000000000010"),
            "app",
            crate::SnapshotCaptureOptions::default().initial_checkpoint("v1"),
        )
        .await
        .unwrap()
        .snapshot;

        assert_eq!(from_get.name(), "app");
        assert_eq!(from_list.name(), "app");
        assert_eq!(from_create.name(), "app");

        assert!(is_snapshot_not_found(&from_get.remove().await.unwrap_err()));
        assert!(is_snapshot_not_found(
            &from_list.remove().await.unwrap_err()
        ));
        assert!(is_snapshot_not_found(
            &from_create
                .checkpoint_with(|o| o.name("v2"))
                .await
                .unwrap_err()
        ));
        assert!(is_snapshot_not_found(
            &from_create.inspect().await.unwrap_err()
        ));

        server.await.unwrap();
    }
}
