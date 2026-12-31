//! JSON serialization of filesystem entry and metadata values for the Go SDK.
//!
//! Timestamps are emitted as Unix seconds under `*_unix` keys, and an absent
//! timestamp is emitted as JSON `null` so the Go side can distinguish it from
//! the Unix epoch.

use std::os::raw::{c_char, c_uchar};

use microsandbox::sandbox::fs::{FsEntry, FsEntryKind, FsMetadata};

use crate::{FfiError, cstr, get, owned_response::run_c_owned};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Serialize the compact directory entry returned by `msb_fs_list`.
///
/// Older Go SDKs decode this fixed-buffer response, so it retains only the
/// original fields and stays small enough to fit their 1 MiB buffer.
pub(crate) fn fs_entry_json(entry: &FsEntry) -> serde_json::Value {
    serde_json::json!({
        "path": entry.path,
        "kind": kind_str(entry.kind),
        "size": entry.size,
        "mode": entry.mode,
    })
}

/// Serialize a directory entry with its full metadata for `msb_fs_list_owned`.
pub(crate) fn fs_entry_metadata_json(entry: &FsEntry) -> serde_json::Value {
    serde_json::json!({
        "path": entry.path,
        "kind": kind_str(entry.kind),
        "size": entry.size,
        "mode": entry.mode,
        "uid": entry.uid,
        "gid": entry.gid,
        "accessed_unix": entry.accessed.map(|t| t.timestamp()),
        "modified_unix": entry.modified.map(|t| t.timestamp()),
    })
}

/// Serialize the metadata returned by `msb_fs_stat`.
pub(crate) fn fs_metadata_json(meta: &FsMetadata) -> serde_json::Value {
    serde_json::json!({
        "kind": kind_str(meta.kind),
        "size": meta.size,
        "mode": meta.mode,
        "uid": meta.uid,
        "gid": meta.gid,
        "readonly": meta.readonly,
        "accessed_unix": meta.accessed.map(|t| t.timestamp()),
        "modified_unix": meta.modified.map(|t| t.timestamp()),
        "created_unix": meta.created.map(|t| t.timestamp()),
    })
}

/// Wire name for an entry kind, shared by every filesystem payload.
pub(crate) fn kind_str(kind: FsEntryKind) -> &'static str {
    match kind {
        FsEntryKind::File => "file",
        FsEntryKind::Directory => "directory",
        FsEntryKind::Symlink => "symlink",
        FsEntryKind::Other => "other",
    }
}

/// List a guest directory and transfer an exact-size JSON response.
///
/// Older native bundles do not export this symbol. Go selects the compact
/// fixed-buffer `msb_fs_list` path instead, so this owned response can include
/// metadata without shrinking the legacy entry's 1 MiB reach.
///
/// # Safety
/// `path` must point to a readable NUL-terminated string. `out_ptr` and
/// `out_len` must point to writable slots that do not alias each other or any
/// input. Free successful output with `msb_agent_free_bytes`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_fs_list_owned(
    cancel_id: u64,
    handle: u64,
    path: *const c_char,
    out_ptr: *mut *mut c_uchar,
    out_len: *mut usize,
) -> *mut c_char {
    run_c_owned(cancel_id, out_ptr, out_len, || {
        let sb = get(handle)?;
        let path = unsafe { cstr(path) }?;
        Ok(Box::pin(async move {
            let entries = sb.fs().list(&path).await.map_err(FfiError::from)?;
            fs_list_metadata_json(&entries)
        }))
    })
}

/// Serialize the full metadata list. An empty directory always yields `[]`.
pub(crate) fn fs_list_metadata_json(entries: &[FsEntry]) -> Result<String, FfiError> {
    let out: Vec<_> = entries.iter().map(fs_entry_metadata_json).collect();
    serde_json::to_string(&out)
        .map_err(|error| FfiError::internal(format!("serialize fs entries response: {error}")))
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use chrono::TimeZone;
    use microsandbox::sandbox::fs::{FsEntry, FsEntryKind, FsMetadata};

    use super::*;

    fn at(seconds: i64) -> chrono::DateTime<chrono::Utc> {
        chrono::Utc.timestamp_opt(seconds, 0).unwrap()
    }

    #[test]
    fn compact_entry_json_has_only_legacy_fields() {
        let entry = FsEntry {
            path: "/tmp/a".into(),
            kind: FsEntryKind::File,
            size: 12,
            mode: 0o644,
            uid: 1000,
            gid: 1001,
            accessed: Some(at(1_760_000_000)),
            modified: Some(at(1_760_000_001)),
        };

        let json = fs_entry_json(&entry);
        assert_eq!(json["path"], "/tmp/a");
        assert_eq!(json["kind"], "file");
        assert_eq!(json["size"], 12);
        assert_eq!(json["mode"], 0o644);

        let mut keys: Vec<_> = json
            .as_object()
            .expect("entry JSON is an object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(keys, ["kind", "mode", "path", "size"]);
    }

    #[test]
    fn metadata_entry_json_includes_every_metadata_field() {
        let entry = FsEntry {
            path: "/tmp/a".into(),
            kind: FsEntryKind::File,
            size: 12,
            mode: 0o644,
            uid: 1000,
            gid: 1001,
            accessed: Some(at(1_760_000_000)),
            modified: Some(at(1_760_000_001)),
        };

        let json = fs_entry_metadata_json(&entry);
        assert_eq!(json["path"], "/tmp/a");
        assert_eq!(json["kind"], "file");
        assert_eq!(json["size"], 12);
        assert_eq!(json["mode"], 0o644);
        assert_eq!(json["uid"], 1000);
        assert_eq!(json["gid"], 1001);
        assert_eq!(json["accessed_unix"], 1_760_000_000);
        assert_eq!(json["modified_unix"], 1_760_000_001);
        assert_eq!(json.as_object().expect("entry JSON is an object").len(), 8);
    }

    #[test]
    fn metadata_entry_json_serializes_absent_times_as_null() {
        let entry = FsEntry {
            path: "/tmp/a".into(),
            kind: FsEntryKind::Other,
            size: 0,
            mode: 0,
            uid: 0,
            gid: 0,
            accessed: None,
            modified: None,
        };

        let json = fs_entry_metadata_json(&entry);
        assert!(json["accessed_unix"].is_null());
        assert!(json["modified_unix"].is_null());
        assert_eq!(json["kind"], "other");
    }

    #[test]
    fn empty_directory_serializes_as_empty_array() {
        assert_eq!(
            fs_list_metadata_json(&[]).unwrap_or_else(|error| panic!("{}", error.message)),
            "[]"
        );
    }

    #[test]
    fn metadata_list_serializes_every_entry_with_all_fields() {
        let entry = FsEntry {
            path: "/tmp/a".into(),
            kind: FsEntryKind::File,
            size: 12,
            mode: 0o644,
            uid: 1000,
            gid: 1001,
            accessed: Some(at(1_760_000_000)),
            modified: Some(at(1_760_000_001)),
        };

        let payload =
            fs_list_metadata_json(&[entry]).unwrap_or_else(|error| panic!("{}", error.message));
        let entries: Vec<serde_json::Value> = serde_json::from_str(&payload).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].as_object().unwrap().len(), 8);
        assert_eq!(entries[0]["uid"], 1000);
    }

    #[test]
    fn metadata_json_includes_readonly_and_created() {
        let meta = FsMetadata {
            kind: FsEntryKind::Directory,
            size: 4096,
            mode: 0o555,
            uid: 0,
            gid: 0,
            readonly: true,
            accessed: Some(at(1_760_000_000)),
            modified: Some(at(1_760_000_001)),
            created: Some(at(1_760_000_002)),
        };

        let json = fs_metadata_json(&meta);
        assert_eq!(json["kind"], "directory");
        assert_eq!(json["size"], 4096);
        assert_eq!(json["mode"], 0o555);
        assert_eq!(json["uid"], 0);
        assert_eq!(json["gid"], 0);
        assert_eq!(json["readonly"], true);
        assert_eq!(json["accessed_unix"], 1_760_000_000);
        assert_eq!(json["modified_unix"], 1_760_000_001);
        assert_eq!(json["created_unix"], 1_760_000_002);
    }

    #[test]
    fn metadata_json_serializes_absent_created_as_null() {
        let meta = FsMetadata {
            kind: FsEntryKind::File,
            size: 1,
            mode: 0o644,
            uid: 0,
            gid: 0,
            readonly: false,
            accessed: None,
            modified: None,
            created: None,
        };

        let json = fs_metadata_json(&meta);
        assert!(json["accessed_unix"].is_null());
        assert!(json["modified_unix"].is_null());
        assert!(json["created_unix"].is_null());
    }

    #[test]
    fn kind_str_maps_every_variant() {
        assert_eq!(kind_str(FsEntryKind::File), "file");
        assert_eq!(kind_str(FsEntryKind::Directory), "directory");
        assert_eq!(kind_str(FsEntryKind::Symlink), "symlink");
        assert_eq!(kind_str(FsEntryKind::Other), "other");
    }
}
