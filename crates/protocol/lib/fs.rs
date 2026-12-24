//! Filesystem-related protocol message payloads.

use serde::{Deserialize, Serialize};

use crate::bulk::BulkOffer;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Maximum chunk size for streaming file data (3 MiB).
///
/// This stays safely under the 4 MiB frame limit after CBOR envelope overhead.
pub const FS_CHUNK_SIZE: usize = 3 * 1024 * 1024;

/// Maximum byte payload accepted by single-RPC inline filesystem operations
/// (`core.fs.read_file` and `core.fs.write_file`).
pub const FS_INLINE_MAX_BYTES: usize = 256 * 1024;

/// Guest capability version for safe path `SetStat` resizes when
/// `follow_symlink` is false.
///
/// Version 1 opens the path with `O_NOFOLLOW`, so a symlink target cannot be
/// resized and a path swap cannot turn a regular-file resize into a symlink
/// follow.
pub const FS_SET_STAT_NO_FOLLOW_RESIZE_VERSION: u8 = 1;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// A filesystem operation requested by the host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum FsOp {
    /// Resolve a path to its canonical absolute form.
    RealPath {
        /// Guest path to resolve.
        path: String,
    },

    /// Get metadata for a path.
    Stat {
        /// Guest path to stat.
        path: String,

        /// Whether to follow symlinks.
        follow_symlink: bool,
    },

    /// Update metadata for a path.
    SetStat {
        /// Guest path to update.
        path: String,

        /// Whether to follow symlinks.
        follow_symlink: bool,

        /// Attributes to update.
        attrs: FsSetAttrs,
    },

    /// List directory contents.
    List {
        /// Guest directory path to list.
        path: String,
    },

    /// Read a symlink target.
    ReadLink {
        /// Guest symlink path to read.
        path: String,
    },

    /// Create a symlink.
    Symlink {
        /// Symlink target.
        target: String,

        /// Symlink path to create.
        link_path: String,

        /// Guest user (`user[:group]`) to create the symlink as. `None` uses root.
        #[serde(default)]
        user: Option<String>,
    },

    /// Create a directory (and parents).
    Mkdir {
        /// Guest directory path to create.
        path: String,

        /// Permission bits to set on creation (e.g. 0o755).
        #[serde(default)]
        mode: Option<u32>,

        /// Guest user (`user[:group]`) to create the directories as. `None` uses root.
        #[serde(default)]
        user: Option<String>,
    },

    /// Remove a file.
    Remove {
        /// Guest file path to remove.
        path: String,
    },

    /// Remove a directory.
    RemoveDir {
        /// Guest directory path to remove.
        path: String,

        /// Whether to remove recursively.
        recursive: bool,
    },

    /// Copy a file or directory within the guest.
    Copy {
        /// Source path in guest.
        src: String,
        /// Destination path in guest.
        dst: String,
    },

    /// Rename/move a file or directory.
    Rename {
        /// Source path in guest.
        src: String,
        /// Destination path in guest.
        dst: String,
    },

    /// Open a file and allocate an agentd-side handle.
    OpenFile {
        /// Guest file path to open.
        path: String,

        /// File open options.
        options: FsOpenOptions,
    },

    /// Open a directory and allocate an agentd-side handle.
    OpenDir {
        /// Guest directory path to open.
        path: String,
    },

    /// Close a file or directory handle.
    CloseHandle {
        /// Agentd-side handle.
        handle: u64,
    },

    /// Read from an open file handle.
    Read {
        /// Agentd-side file handle.
        handle: u64,

        /// Byte offset to read from.
        offset: u64,

        /// Maximum bytes to read. `None` means read to EOF.
        len: Option<u64>,
    },

    /// Write to an open file handle.
    Write {
        /// Agentd-side file handle.
        handle: u64,

        /// Byte offset to write at.
        offset: u64,

        /// Expected byte count. `None` disables count validation.
        len: Option<u64>,
    },

    /// Read the next batch of entries from an open directory handle.
    ReadDir {
        /// Agentd-side directory handle.
        handle: u64,

        /// Maximum entries to return. `None` uses the agent default.
        limit: Option<u32>,
    },

    /// Get metadata for an open file or directory handle.
    FStat {
        /// Agentd-side handle.
        handle: u64,
    },

    /// Update metadata for an open file handle.
    FSetStat {
        /// Agentd-side handle.
        handle: u64,

        /// Attributes to update.
        attrs: FsSetAttrs,
    },
}

/// Request payload for `core.fs.read_file` in generation 12.
///
/// Reads an entire small file in one round trip. Replies with
/// [`FsResponseData::Data`] or [`FsResponseData::TooLarge`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsReadFileRequest {
    /// Guest file path to read.
    pub path: String,

    /// Maximum number of bytes to return inline.
    pub max_bytes: u64,
}

/// Request payload for `core.fs.write_file` in generation 12.
///
/// Creates or truncates and writes an entire small file in one round trip.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsWriteFileRequest {
    /// Guest file path to write.
    pub path: String,

    /// Complete file contents to write.
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
}

/// Attributes accepted by setstat-style filesystem operations.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FsSetAttrs {
    /// Unix permission bits.
    pub mode: Option<u32>,

    /// Owner user ID.
    pub uid: Option<u32>,

    /// Owner group ID.
    pub gid: Option<u32>,

    /// File size.
    pub size: Option<u64>,

    /// Access time as Unix timestamp seconds.
    pub atime: Option<i64>,

    /// Modification time as Unix timestamp seconds.
    pub mtime: Option<i64>,
}

/// Options used when opening a file handle.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FsOpenOptions {
    /// Open for reading.
    pub read: bool,

    /// Open for writing.
    pub write: bool,

    /// Append writes to the end.
    pub append: bool,

    /// Create the file if it is missing.
    pub create: bool,

    /// Truncate the file after opening.
    pub truncate: bool,

    /// Create a new file and fail if it already exists.
    pub create_new: bool,

    /// Permission bits to set on creation.
    pub mode: Option<u32>,

    /// Guest user (`user[:group]`) to open the file as. `None` uses root.
    #[serde(default)]
    pub user: Option<String>,
}

/// Request to perform a filesystem operation in the guest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsRequest {
    /// The operation to perform.
    pub op: FsOp,

    /// Generation-8 raw-bulk offer for streaming reads and writes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bulk: Option<BulkOffer>,
}

/// Metadata about a filesystem entry (wire format).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsEntryInfo {
    /// Path of the entry.
    pub path: String,

    /// Kind of entry: `"file"`, `"dir"`, `"symlink"`, or `"other"`.
    pub kind: String,

    /// Size in bytes.
    pub size: u64,

    /// Unix permission bits.
    pub mode: u32,

    /// Last modification time as Unix timestamp (seconds since epoch).
    pub modified: Option<i64>,

    /// Owner user ID.
    pub uid: u32,

    /// Owner group ID.
    pub gid: u32,

    /// Last access time as Unix timestamp (seconds since epoch).
    pub atime: Option<i64>,

    /// Last modification time as Unix timestamp (seconds since epoch).
    pub mtime: Option<i64>,
}

/// Data variants that can be included in a filesystem response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum FsResponseData {
    /// Stat result.
    Stat(FsEntryInfo),

    /// Directory listing result.
    List(Vec<FsEntryInfo>),

    /// Open handle.
    Handle(u64),

    /// Resolved path or symlink target.
    Path(String),

    /// Complete file contents returned by `core.fs.read_file`.
    Data(#[serde(with = "serde_bytes")] Vec<u8>),

    /// File exceeded `max_bytes` or is not suitable for inline read; caller falls back to streaming.
    TooLarge {
        /// Observed file size in bytes when known from metadata.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        size: Option<u64>,
    },
}

/// Terminal response for a filesystem operation.
///
/// This is always the last message sent for a given correlation ID.
/// For streaming reads, it follows the `FsData` chunks.
/// For simple operations, it carries the result directly.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsResponse {
    /// Whether the operation succeeded.
    pub ok: bool,

    /// Error message if `ok` is false.
    #[serde(default)]
    pub error: Option<String>,

    /// Optional result data (for stat/list operations).
    #[serde(default)]
    pub data: Option<FsResponseData>,
}

/// A chunk of file data for streaming read/write operations.
///
/// An empty `data` field signals EOF (like `ExecStdin` with empty data).
#[derive(Debug, Serialize, Deserialize)]
pub struct FsData {
    /// The raw file data.
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        codec,
        message::{Message, MessageType},
    };

    #[test]
    fn inline_fs_payloads_roundtrip_cbor() {
        let read_req = FsReadFileRequest {
            path: "/tmp/small.txt".into(),
            max_bytes: FS_INLINE_MAX_BYTES as u64,
        };
        let mut bytes = Vec::new();
        ciborium::into_writer(&read_req, &mut bytes).unwrap();
        let decoded: FsReadFileRequest = ciborium::from_reader(bytes.as_slice()).unwrap();
        assert_eq!(decoded.path, "/tmp/small.txt");
        assert_eq!(decoded.max_bytes, FS_INLINE_MAX_BYTES as u64);

        let write_req = FsWriteFileRequest {
            path: "/tmp/out.bin".into(),
            data: vec![0, 1, 2, 255],
        };
        bytes.clear();
        ciborium::into_writer(&write_req, &mut bytes).unwrap();
        let decoded: FsWriteFileRequest = ciborium::from_reader(bytes.as_slice()).unwrap();
        assert_eq!(decoded.path, "/tmp/out.bin");
        assert_eq!(decoded.data, [0, 1, 2, 255]);

        let data_resp = FsResponse {
            ok: true,
            error: None,
            data: Some(FsResponseData::Data(b"hello".to_vec())),
        };
        bytes.clear();
        ciborium::into_writer(&data_resp, &mut bytes).unwrap();
        let decoded: FsResponse = ciborium::from_reader(bytes.as_slice()).unwrap();
        assert!(matches!(decoded.data, Some(FsResponseData::Data(d)) if d == b"hello"));

        let too_large = FsResponse {
            ok: true,
            error: None,
            data: Some(FsResponseData::TooLarge {
                size: Some(512 * 1024),
            }),
        };
        bytes.clear();
        ciborium::into_writer(&too_large, &mut bytes).unwrap();
        let decoded: FsResponse = ciborium::from_reader(bytes.as_slice()).unwrap();
        assert!(matches!(
            decoded.data,
            Some(FsResponseData::TooLarge {
                size: Some(524_288)
            })
        ));
    }

    #[test]
    fn max_inline_payloads_encode_as_compact_cbor_bytes_within_frame_limit() {
        let payload = vec![0xA5; FS_INLINE_MAX_BYTES];

        let write_req = FsWriteFileRequest {
            path: "/tmp/max.bin".into(),
            data: payload.clone(),
        };
        let write_msg = Message::with_payload(MessageType::FsWriteFile, 1, &write_req).unwrap();
        let mut write_frame = Vec::new();
        codec::encode_to_buf(&write_msg, &mut write_frame).unwrap();
        assert!(write_frame.len() < FS_INLINE_MAX_BYTES + 1024);
        assert!(write_frame.len() <= codec::MAX_FRAME_SIZE as usize);

        let read_resp = FsResponse {
            ok: true,
            error: None,
            data: Some(FsResponseData::Data(payload)),
        };
        let read_msg = Message::with_payload(MessageType::FsResponse, 1, &read_resp).unwrap();
        let mut read_frame = Vec::new();
        codec::encode_to_buf(&read_msg, &mut read_frame).unwrap();
        assert!(read_frame.len() < FS_INLINE_MAX_BYTES + 1024);
        assert!(read_frame.len() <= codec::MAX_FRAME_SIZE as usize);
    }

    #[test]
    fn inline_fs_payloads_match_golden_cbor() {
        let mut bytes = Vec::new();

        let read_req = FsReadFileRequest {
            path: "/a".into(),
            max_bytes: 256,
        };
        ciborium::into_writer(&read_req, &mut bytes).unwrap();
        assert_eq!(bytes, b"\xa2\x64path\x62/a\x69max_bytes\x19\x01\x00");

        bytes.clear();
        let write_req = FsWriteFileRequest {
            path: "/a".into(),
            data: vec![0x00, 0x01, 0x02, 0xff],
        };
        ciborium::into_writer(&write_req, &mut bytes).unwrap();
        assert_eq!(bytes, b"\xa2\x64path\x62/a\x64data\x44\x00\x01\x02\xff");

        bytes.clear();
        let data_variant = FsResponseData::Data(b"hi".to_vec());
        ciborium::into_writer(&data_variant, &mut bytes).unwrap();
        assert_eq!(bytes, b"\xa1\x64Data\x42hi");

        bytes.clear();
        let too_large_sized = FsResponseData::TooLarge { size: Some(512) };
        ciborium::into_writer(&too_large_sized, &mut bytes).unwrap();
        assert_eq!(bytes, b"\xa1\x68TooLarge\xa1\x64size\x19\x02\x00");

        bytes.clear();
        let too_large_unsized = FsResponseData::TooLarge { size: None };
        ciborium::into_writer(&too_large_unsized, &mut bytes).unwrap();
        assert_eq!(bytes, b"\xa1\x68TooLarge\xa0");
    }
}
