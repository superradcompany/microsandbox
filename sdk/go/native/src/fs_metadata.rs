//! JSON serialization of filesystem entry and metadata values for the Go SDK.
//!
//! Timestamps are emitted as Unix seconds under `*_unix` keys, and an absent
//! timestamp is emitted as JSON `null` so the Go side can distinguish it from
//! the Unix epoch.

use microsandbox::sandbox::fs::{FsEntry, FsEntryKind, FsMetadata};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Serialize a directory entry returned by `msb_fs_list`.
pub(crate) fn fs_entry_json(entry: &FsEntry) -> serde_json::Value {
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
    fn entry_json_includes_every_metadata_field() {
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
        assert_eq!(json["uid"], 1000);
        assert_eq!(json["gid"], 1001);
        assert_eq!(json["accessed_unix"], 1_760_000_000);
        assert_eq!(json["modified_unix"], 1_760_000_001);
    }

    #[test]
    fn entry_json_serializes_absent_times_as_null() {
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

        let json = fs_entry_json(&entry);
        assert!(json["accessed_unix"].is_null());
        assert!(json["modified_unix"].is_null());
        assert_eq!(json["kind"], "other");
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
