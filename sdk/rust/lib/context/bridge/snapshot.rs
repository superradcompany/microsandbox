//! [`SnapshotOps`] and [`ServiceOps`] implementations for [`BridgeContext`].

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use futures::future::BoxFuture;
use microsandbox_types::{CloudCreateServiceRequest, CloudUpdateServiceRequest};
use serde_json::json;

use super::context::{BridgeContext, RPC_SNAPSHOT_REMOVE};
use crate::context::{Context, ServiceOps, SnapshotOps};
use crate::error::{Operation, UnsupportedReason};
use crate::sandbox::SandboxConfig;
use crate::service::{Service, ServiceListBuilder, ServicePage};
use crate::snapshot::{
    Checkpoint as Snapshot, HeadUpdate, Manifest, SaveOpts, SnapshotConfig, SnapshotId,
    SnapshotReference, SnapshotVerifyReport,
};
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl SnapshotOps for BridgeContext {
    fn group_head<'a>(
        &'a self,
        _group: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<Option<SnapshotId>>> {
        unsupported_snapshot()
    }

    fn set_group_head<'a>(
        &'a self,
        _group: &'a str,
        _id: &'a SnapshotId,
    ) -> BoxFuture<'a, MicrosandboxResult<HeadUpdate>> {
        unsupported_snapshot()
    }

    fn create<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        _config: SnapshotConfig,
    ) -> BoxFuture<'a, MicrosandboxResult<Snapshot>> {
        unsupported_snapshot()
    }

    fn open<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        _reference: SnapshotReference,
    ) -> BoxFuture<'a, MicrosandboxResult<Snapshot>> {
        unsupported_snapshot()
    }

    fn get<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        _identifier: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<Snapshot>> {
        unsupported_snapshot()
    }

    fn list(&self, _backend: Arc<dyn Context>) -> BoxFuture<'_, MicrosandboxResult<Vec<Snapshot>>> {
        unsupported_snapshot()
    }

    fn remove<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        reference: SnapshotReference,
        _force: bool,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        let transport = Arc::clone(self.transport());
        let name = reference.value().to_owned();
        Box::pin(async move {
            let _ = transport
                .call(RPC_SNAPSHOT_REMOVE, json!({ "name": name }))
                .await?;
            Ok(())
        })
    }

    fn destroy<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        reference: SnapshotReference,
        _expected_digest: &'a str,
        force: bool,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        SnapshotOps::remove(self, backend, reference, force)
    }

    fn prepare_restore<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        _config: &'a mut SandboxConfig,
        _reference: SnapshotReference,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        Box::pin(async { Ok(()) })
    }

    fn path<'a>(&self, _reference: &'a SnapshotReference) -> MicrosandboxResult<&'a Path> {
        Err(MicrosandboxError::local_only(Operation::SnapshotOps))
    }

    fn verify<'a>(
        &'a self,
        _snapshot: &'a Snapshot,
    ) -> BoxFuture<'a, MicrosandboxResult<SnapshotVerifyReport>> {
        unsupported_snapshot()
    }

    fn copy<'a>(
        &'a self,
        _snapshot: &'a Snapshot,
        _output_archive_path: &'a Path,
        _labels: BTreeMap<String, String>,
        _record_integrity: bool,
    ) -> BoxFuture<'a, MicrosandboxResult<Manifest>> {
        unsupported_snapshot()
    }

    fn list_dir(
        &self,
        _backend: Arc<dyn Context>,
        _dir: PathBuf,
    ) -> BoxFuture<'_, MicrosandboxResult<Vec<Snapshot>>> {
        unsupported_snapshot()
    }

    fn reindex(&self, _dir: Option<PathBuf>) -> BoxFuture<'_, MicrosandboxResult<usize>> {
        unsupported_snapshot()
    }

    fn save<'a>(
        &'a self,
        _reference: SnapshotReference,
        _out: &'a Path,
        _opts: SaveOpts,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        unsupported_snapshot()
    }

    fn load<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        _archive: &'a Path,
        _dest: Option<&'a Path>,
    ) -> BoxFuture<'a, MicrosandboxResult<Snapshot>> {
        unsupported_snapshot()
    }
}

impl ServiceOps for BridgeContext {
    fn create<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        _request: CloudCreateServiceRequest,
    ) -> BoxFuture<'a, MicrosandboxResult<Service>> {
        unsupported_service()
    }

    fn get<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        _slug: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<Service>> {
        unsupported_service()
    }

    fn list<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        _query: ServiceListBuilder,
    ) -> BoxFuture<'a, MicrosandboxResult<ServicePage>> {
        unsupported_service()
    }

    fn update<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        _slug: &'a str,
        _request: CloudUpdateServiceRequest,
    ) -> BoxFuture<'a, MicrosandboxResult<Service>> {
        unsupported_service()
    }

    fn enable<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        _slug: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<Service>> {
        unsupported_service()
    }

    fn disable<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        _slug: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<Service>> {
        unsupported_service()
    }

    fn remove<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        _slug: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        unsupported_service()
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn unsupported_snapshot<T: Send + 'static>() -> BoxFuture<'static, MicrosandboxResult<T>> {
    Box::pin(async { Err(MicrosandboxError::local_only(Operation::SnapshotOps)) })
}

fn unsupported_service<T: Send + 'static>() -> BoxFuture<'static, MicrosandboxResult<T>> {
    Box::pin(async {
        Err(MicrosandboxError::Unsupported {
            op: Operation::ServiceGet,
            reason: UnsupportedReason::CloudOnly,
        })
    })
}
