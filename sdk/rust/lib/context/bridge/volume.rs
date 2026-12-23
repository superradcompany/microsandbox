//! [`VolumeOps`] implementation for [`BridgeContext`].

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use bytes::Bytes;
use futures::future::BoxFuture;
use serde_json::{Value, json};

use super::context::{
    BridgeContext, RPC_VOLUME_CREATE, RPC_VOLUME_GET, RPC_VOLUME_LIST, RPC_VOLUME_REMOVE,
    parse_timestamp,
};
use crate::context::{Context, VolumeLocalState, VolumeOps};
use crate::error::{Operation, UnsupportedReason};
use crate::sandbox::fs::{FsEntry, FsMetadata};
use crate::volume::{Volume, VolumeConfig, VolumeFsReadStream, VolumeFsWriteSink, VolumeKind};
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl VolumeOps for BridgeContext {
    fn create<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        config: VolumeConfig,
    ) -> BoxFuture<'a, MicrosandboxResult<Volume>> {
        let transport = Arc::clone(self.transport());
        Box::pin(async move {
            let labels: BTreeMap<String, String> = config.labels.into_iter().collect();
            let reply = transport
                .call(
                    RPC_VOLUME_CREATE,
                    json!({
                        "name": config.name,
                        "kind": match config.kind {
                            VolumeKind::Directory => "dir",
                            VolumeKind::Disk => "disk",
                        },
                        "quotaMib": config.quota_mib,
                        "labels": labels,
                    }),
                )
                .await?;
            Ok(volume_from_json(backend, &config.name, &reply))
        })
    }

    fn get<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        name: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<Volume>> {
        let transport = Arc::clone(self.transport());
        let name = name.to_owned();
        Box::pin(async move {
            let reply = transport
                .call(RPC_VOLUME_GET, json!({ "name": name }))
                .await?;
            Ok(volume_from_json(backend, &name, &reply))
        })
    }

    fn get_default(&self, _backend: Arc<dyn Context>) -> BoxFuture<'_, MicrosandboxResult<Volume>> {
        Box::pin(async {
            Err(MicrosandboxError::Unsupported {
                op: Operation::VolumeGet,
                reason: UnsupportedReason::CloudOnly,
            })
        })
    }

    fn list<'a>(
        &'a self,
        backend: Arc<dyn Context>,
    ) -> BoxFuture<'a, MicrosandboxResult<Vec<Volume>>> {
        let transport = Arc::clone(self.transport());
        Box::pin(async move {
            let reply = transport.call(RPC_VOLUME_LIST, json!({})).await?;
            let items = reply
                .get("items")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            Ok(items
                .iter()
                .map(|item| {
                    let name = item.get("name").and_then(Value::as_str).unwrap_or("volume");
                    volume_from_json(Arc::clone(&backend), name, item)
                })
                .collect())
        })
    }

    fn remove<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        name: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        let transport = Arc::clone(self.transport());
        let name = name.to_owned();
        Box::pin(async move {
            let _ = transport
                .call(RPC_VOLUME_REMOVE, json!({ "name": name }))
                .await?;
            Ok(())
        })
    }

    fn destroy<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        target: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        let name = target.rsplit(':').next().unwrap_or(target);
        VolumeOps::remove(self, backend, name)
    }

    fn fs_read<'a>(
        &'a self,
        _name: &'a str,
        _path: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<Bytes>> {
        unsupported_volume_fs()
    }

    fn fs_read_to_string<'a>(
        &'a self,
        _name: &'a str,
        _path: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<String>> {
        unsupported_volume_fs()
    }

    fn fs_write<'a>(
        &'a self,
        _name: &'a str,
        _path: &'a str,
        _data: Vec<u8>,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        unsupported_volume_fs()
    }

    fn fs_list<'a>(
        &'a self,
        _name: &'a str,
        _path: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<Vec<FsEntry>>> {
        unsupported_volume_fs()
    }

    fn fs_stat<'a>(
        &'a self,
        _name: &'a str,
        _path: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<FsMetadata>> {
        unsupported_volume_fs()
    }

    fn fs_mkdir<'a>(
        &'a self,
        _name: &'a str,
        _path: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        unsupported_volume_fs()
    }

    fn fs_remove<'a>(
        &'a self,
        _name: &'a str,
        _path: &'a str,
        _recursive: bool,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        unsupported_volume_fs()
    }

    fn fs_copy<'a>(
        &'a self,
        _name: &'a str,
        _from: &'a str,
        _to: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        unsupported_volume_fs()
    }

    fn fs_rename<'a>(
        &'a self,
        _name: &'a str,
        _from: &'a str,
        _to: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        unsupported_volume_fs()
    }

    fn fs_exists<'a>(
        &'a self,
        _name: &'a str,
        _path: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<bool>> {
        unsupported_volume_fs()
    }

    fn fs_read_stream<'a>(
        &'a self,
        _name: &'a str,
        _path: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<VolumeFsReadStream>> {
        unsupported_volume_fs()
    }

    fn fs_write_stream<'a>(
        &'a self,
        _name: &'a str,
        _path: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<VolumeFsWriteSink>> {
        unsupported_volume_fs()
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn volume_from_json(backend: Arc<dyn Context>, default_name: &str, value: &Value) -> Volume {
    let name = value
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(default_name)
        .to_owned();
    let id = value
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or(&name)
        .to_owned();
    let kind = match value.get("kind").and_then(Value::as_str) {
        Some("disk") => VolumeKind::Disk,
        _ => VolumeKind::Directory,
    };
    let quota_mib = value
        .get("quotaMib")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok());
    let used_bytes = value.get("usedBytes").and_then(Value::as_u64);
    let capacity_bytes = value.get("capacityBytes").and_then(Value::as_u64);

    let mut labels = Vec::new();
    if let Some(obj) = value.get("labels").and_then(Value::as_object) {
        for (k, v) in obj {
            if let Some(val) = v.as_str() {
                labels.push((k.clone(), val.to_owned()));
            }
        }
    } else if let Some(arr) = value.get("labels").and_then(Value::as_array) {
        for pair in arr {
            if let Some(items) = pair.as_array()
                && items.len() == 2
                && let (Some(k), Some(v)) = (items[0].as_str(), items[1].as_str())
            {
                labels.push((k.to_owned(), v.to_owned()));
            }
        }
    }

    let created_at = parse_timestamp(value.get("createdAt"));
    let local = VolumeLocalState {
        db_id: 0,
        path: PathBuf::new(),
        quota_mib,
        kind,
        used_bytes,
        capacity_bytes,
        disk_format: None,
        disk_fstype: None,
        labels,
        created_at,
    };

    Volume::from_bridge(backend, id, name, local)
}

fn unsupported_volume_fs<T: Send + 'static>() -> BoxFuture<'static, MicrosandboxResult<T>> {
    Box::pin(async {
        Err(MicrosandboxError::Unsupported {
            op: Operation::VolumeGet,
            reason: UnsupportedReason::LocalOnly,
        })
    })
}
