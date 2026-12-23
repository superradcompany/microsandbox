//! Guest filesystem operations exposed through [`NativeBridgeClient`].

use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde_json::{Value, json};

use crate::error::NativeBridgeError;

use super::NativeBridgeClient;
use super::serialize::fs_kind_wire;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl NativeBridgeClient {
    pub(super) async fn fs_read_inner(
        &self,
        name: &str,
        path: &str,
    ) -> Result<String, NativeBridgeError> {
        let sandbox = self.resolve_sandbox(name).await?;
        let bytes = sandbox
            .fs()
            .read(path)
            .await
            .map_err(NativeBridgeError::from)?;
        Ok(json!({
            "dataBase64": BASE64_STANDARD.encode(&bytes),
        })
        .to_string())
    }

    pub(super) async fn fs_write_inner(
        &self,
        name: &str,
        path: &str,
        data_base64: &str,
    ) -> Result<(), NativeBridgeError> {
        let sandbox = self.resolve_sandbox(name).await?;
        let bytes =
            BASE64_STANDARD
                .decode(data_base64)
                .map_err(|e| NativeBridgeError::InvalidConfig {
                    detail: format!("invalid base64 payload: {e}"),
                })?;
        sandbox
            .fs()
            .write(path, bytes)
            .await
            .map_err(NativeBridgeError::from)
    }

    pub(super) async fn fs_list_inner(
        &self,
        name: &str,
        path: &str,
    ) -> Result<String, NativeBridgeError> {
        let sandbox = self.resolve_sandbox(name).await?;
        let entries = sandbox
            .fs()
            .list(path)
            .await
            .map_err(NativeBridgeError::from)?;
        let out: Vec<Value> = entries
            .into_iter()
            .map(|entry| {
                json!({
                    "path": entry.path,
                    "kind": fs_kind_wire(entry.kind),
                    "size": entry.size,
                    "mode": entry.mode,
                    "uid": entry.uid,
                    "gid": entry.gid,
                    "modifiedMs": entry.modified.map(|dt| dt.timestamp_millis()),
                })
            })
            .collect();
        Ok(Value::Array(out).to_string())
    }

    pub(super) async fn fs_mkdir_inner(
        &self,
        name: &str,
        path: &str,
    ) -> Result<(), NativeBridgeError> {
        let sandbox = self.resolve_sandbox(name).await?;
        sandbox
            .fs()
            .mkdir(path)
            .await
            .map_err(NativeBridgeError::from)
    }

    pub(super) async fn fs_remove_inner(
        &self,
        name: &str,
        path: &str,
    ) -> Result<(), NativeBridgeError> {
        let sandbox = self.resolve_sandbox(name).await?;
        sandbox
            .fs()
            .remove(path)
            .await
            .map_err(NativeBridgeError::from)
    }

    pub(super) async fn fs_remove_dir_inner(
        &self,
        name: &str,
        path: &str,
    ) -> Result<(), NativeBridgeError> {
        let sandbox = self.resolve_sandbox(name).await?;
        sandbox
            .fs()
            .remove_dir(path)
            .await
            .map_err(NativeBridgeError::from)
    }

    pub(super) async fn fs_copy_inner(
        &self,
        name: &str,
        from: &str,
        to: &str,
    ) -> Result<(), NativeBridgeError> {
        let sandbox = self.resolve_sandbox(name).await?;
        sandbox
            .fs()
            .copy(from, to)
            .await
            .map_err(NativeBridgeError::from)
    }

    pub(super) async fn fs_rename_inner(
        &self,
        name: &str,
        from: &str,
        to: &str,
    ) -> Result<(), NativeBridgeError> {
        let sandbox = self.resolve_sandbox(name).await?;
        sandbox
            .fs()
            .rename(from, to)
            .await
            .map_err(NativeBridgeError::from)
    }

    pub(super) async fn fs_stat_inner(
        &self,
        name: &str,
        path: &str,
    ) -> Result<String, NativeBridgeError> {
        let sandbox = self.resolve_sandbox(name).await?;
        let meta = sandbox
            .fs()
            .stat(path)
            .await
            .map_err(NativeBridgeError::from)?;
        Ok(json!({
            "kind": fs_kind_wire(meta.kind),
            "size": meta.size,
            "mode": meta.mode,
            "uid": meta.uid,
            "gid": meta.gid,
            "modifiedMs": meta.modified.map(|dt| dt.timestamp_millis()),
        })
        .to_string())
    }

    pub(super) async fn fs_exists_inner(
        &self,
        name: &str,
        path: &str,
    ) -> Result<bool, NativeBridgeError> {
        let sandbox = self.resolve_sandbox(name).await?;
        sandbox
            .fs()
            .exists(path)
            .await
            .map_err(NativeBridgeError::from)
    }

    pub(super) async fn fs_copy_from_host_inner(
        &self,
        name: &str,
        host_path: &str,
        guest_path: &str,
    ) -> Result<(), NativeBridgeError> {
        let sandbox = self.resolve_sandbox(name).await?;
        sandbox
            .fs()
            .copy_from_host(Path::new(host_path), guest_path)
            .await
            .map_err(NativeBridgeError::from)
    }

    pub(super) async fn fs_copy_to_host_inner(
        &self,
        name: &str,
        guest_path: &str,
        host_path: &str,
    ) -> Result<(), NativeBridgeError> {
        let sandbox = self.resolve_sandbox(name).await?;
        sandbox
            .fs()
            .copy_to_host(guest_path, Path::new(host_path))
            .await
            .map_err(NativeBridgeError::from)
    }
}
