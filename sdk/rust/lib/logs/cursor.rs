//! The opaque per-source resume handle, [`LogCursor`], plus its
//! string encoding (`Display` + `FromStr`) and parse error type.
//!
//! The cursor is variable-length: it carries one [`FilePosition`]
//! per log file the stream is configured to read. Each position is
//! a `(generation, offset)` pair. The set of files (and thus the
//! cursor's length) is determined at stream-creation time by the
//! caller's requested sources and the `LogFileConfig` list passed
//! to [`super::log_stream`].

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Bytes per on-disk position: a generation and an offset, both u64 LE.
const POSITION_BYTES: usize = 16;

/// The legacy reader only accepts standard base64. The prefix makes it
/// reject a cursor that requires reading a rotated runtime log.
const ROTATED_RUNTIME_PREFIX: &str = "v2:";

/// Mark local Windows file IDs on disk in both active and rotated cursors.
/// A pre-upgrade reader must reject them before seeking in the wrong file.
const WINDOWS_FILE_ID_PREFIX: &str = "win1:";

/// Index of runtime.log in streams that include system logs.
const RUNTIME_POSITION_INDEX: usize = 1;

//--------------------------------------------------------------------------------------------------
// FilePosition
//--------------------------------------------------------------------------------------------------

/// Position of one log file within a [`LogCursor`]. `generation`
/// identifies the file's underlying inode (or platform-equivalent);
/// `offset` is the byte position just after the most-recent entry
/// observed in that file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub(super) struct FilePosition {
    pub(super) generation: u64,
    pub(super) offset: u64,
    pub(super) rotated_runtime: bool,
}

impl FilePosition {
    pub(super) fn new(generation: u64, offset: u64) -> Self {
        Self {
            generation,
            offset,
            rotated_runtime: false,
        }
    }
}

//--------------------------------------------------------------------------------------------------
// LogCursor
//--------------------------------------------------------------------------------------------------

/// Opaque per-source resume handle returned on every
/// [`LogEntry`](super::LogEntry) and accepted by
/// [`LogStreamStart::From`](super::LogStreamStart::From).
///
/// Carries one position per log file the stream is reading. The
/// order matches the file order configured at stream creation.
/// Treat the inner data as opaque; round-trip the value via
/// [`Display`](std::fmt::Display) (or
/// [`to_string`](std::string::ToString::to_string)) and
/// [`str::parse`] for persistence or transport. A cursor into a
/// rotated runtime log requires an SDK that supports runtime log rotation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct LogCursor {
    pub(super) positions: Vec<FilePosition>,
    pub(super) windows_file_ids: bool,
}

impl LogCursor {
    pub(super) fn local(positions: Vec<FilePosition>) -> Self {
        // Parsing and re-serializing a Cloud cursor must preserve its origin.
        let windows_file_ids = cfg!(windows) && Self::has_file_position(&positions);
        Self {
            positions,
            windows_file_ids,
        }
    }

    // exec.log and runtime.log use file IDs. The kernel position does not.
    pub(super) fn has_file_position(positions: &[FilePosition]) -> bool {
        positions
            .iter()
            .take(RUNTIME_POSITION_INDEX + 1)
            .any(|position| *position != FilePosition::default())
    }

    /// Empty cursor — used as the initial state for a stream that
    /// has not emitted anything yet, and as the cursor on entries
    /// before the stream layer stamps them.
    pub fn empty() -> Self {
        Self::default()
    }

    #[allow(dead_code)] // used by SDK bindings.
    pub(crate) fn exec(&self) -> (u64, u64) {
        self.positions
            .first()
            .map(|p| (p.generation, p.offset))
            .unwrap_or((0, 0))
    }

    #[allow(dead_code)] // used by SDK bindings.
    pub(crate) fn runtime(&self) -> u64 {
        self.positions
            .get(RUNTIME_POSITION_INDEX)
            .map(|p| p.offset)
            .unwrap_or(0)
    }

    #[allow(dead_code)] // used by SDK bindings.
    pub(crate) fn kernel(&self) -> u64 {
        self.positions.get(2).map(|p| p.offset).unwrap_or(0)
    }
}

impl std::fmt::Display for LogCursor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.positions.len();
        let mut buf = vec![0u8; 1 + count * POSITION_BYTES];
        buf[0] = count as u8;
        for (i, pos) in self.positions.iter().enumerate() {
            let off = 1 + i * POSITION_BYTES;
            buf[off..off + 8].copy_from_slice(&pos.generation.to_le_bytes());
            buf[off + 8..off + 16].copy_from_slice(&pos.offset.to_le_bytes());
        }
        if self
            .positions
            .get(RUNTIME_POSITION_INDEX)
            .is_some_and(|position| position.rotated_runtime)
        {
            f.write_str(ROTATED_RUNTIME_PREFIX)?;
        }
        if self.windows_file_ids {
            f.write_str(WINDOWS_FILE_ID_PREFIX)?;
        }
        f.write_str(&BASE64.encode(buf))
    }
}

impl std::str::FromStr for LogCursor {
    type Err = LogCursorParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let rotated_runtime = s.strip_prefix(ROTATED_RUNTIME_PREFIX);
        let encoded = rotated_runtime.unwrap_or(s);
        let windows = encoded.strip_prefix(WINDOWS_FILE_ID_PREFIX);
        let encoded = windows.unwrap_or(encoded);
        let bytes = BASE64
            .decode(encoded.as_bytes())
            .map_err(|_| LogCursorParseError::BadBase64)?;
        if bytes.is_empty() {
            return Err(LogCursorParseError::WrongLength(0));
        }
        let count = bytes[0] as usize;
        let expected = 1 + count * POSITION_BYTES;
        if bytes.len() != expected {
            return Err(LogCursorParseError::WrongLength(bytes.len()));
        }
        let mut positions = Vec::with_capacity(count);
        for i in 0..count {
            let off = 1 + i * POSITION_BYTES;
            positions.push(FilePosition::new(
                u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap()),
                u64::from_le_bytes(bytes[off + 8..off + 16].try_into().unwrap()),
            ));
        }
        if rotated_runtime.is_some() {
            let position = positions
                .get_mut(RUNTIME_POSITION_INDEX)
                .ok_or(LogCursorParseError::WrongLength(bytes.len()))?;
            position.rotated_runtime = true;
        }
        Ok(Self {
            positions,
            windows_file_ids: windows.is_some(),
        })
    }
}

//--------------------------------------------------------------------------------------------------
// LogCursorParseError
//--------------------------------------------------------------------------------------------------

/// Error returned when parsing a [`LogCursor`] from a string.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LogCursorParseError {
    /// The string is not valid base64 in the standard alphabet.
    #[error("cursor is not valid base64")]
    BadBase64,
    /// The decoded payload length doesn't match the count byte
    /// (`1 + count * 16`).
    #[error("cursor payload has unexpected length ({0} bytes)")]
    WrongLength(usize),
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_three_positions() {
        let c = LogCursor {
            windows_file_ids: false,
            positions: vec![
                FilePosition::new(0xdead_beef_1234_5678, 42),
                FilePosition::new(0, 100),
                FilePosition::new(0, 200),
            ],
        };
        let s = c.to_string();
        let parsed: LogCursor = s.parse().unwrap();
        assert_eq!(parsed, c);
    }

    #[test]
    fn windows_ids_are_explicit_even_for_active_and_output_only_cursors() {
        for count in [1, 3] {
            let mut positions = vec![FilePosition::new(42, 100); count];
            if count == 3 {
                positions[1].rotated_runtime = true;
            }
            let cursor = LogCursor {
                positions,
                windows_file_ids: true,
            };
            let saved = cursor.to_string();
            let payload = saved.strip_prefix(ROTATED_RUNTIME_PREFIX).unwrap_or(&saved);
            assert!(payload.starts_with(WINDOWS_FILE_ID_PREFIX));
            assert!(BASE64.decode(payload).is_err());
            assert_eq!(saved.parse::<LogCursor>().unwrap(), cursor);
        }
        assert_eq!(LogCursor::local(Vec::new()), LogCursor::empty());
    }

    #[test]
    fn round_trip_empty() {
        let c = LogCursor::empty();
        let s = c.to_string();
        let parsed: LogCursor = s.parse().unwrap();
        assert_eq!(parsed, c);
    }

    #[test]
    fn round_trip_single_position() {
        let c = LogCursor {
            windows_file_ids: false,
            positions: vec![FilePosition::new(42, 100)],
        };
        let s = c.to_string();
        let parsed: LogCursor = s.parse().unwrap();
        assert_eq!(parsed, c);
    }

    #[test]
    fn parse_rejects_wrong_length() {
        let mut payload = vec![0u8; 6];
        payload[0] = 2;
        let s = BASE64.encode(&payload);
        assert!(matches!(
            s.parse::<LogCursor>(),
            Err(LogCursorParseError::WrongLength(6))
        ));
    }

    #[test]
    fn parse_rejects_garbage() {
        assert!(matches!(
            "not-base64!".parse::<LogCursor>(),
            Err(LogCursorParseError::BadBase64)
        ));
    }

    #[test]
    fn sdk_accessors_handle_short_cursors() {
        let c = LogCursor::empty();
        assert_eq!(c.exec(), (0, 0));
        assert_eq!(c.runtime(), 0);
        assert_eq!(c.kernel(), 0);

        let c = LogCursor {
            windows_file_ids: false,
            positions: vec![FilePosition::new(5, 9)],
        };
        assert_eq!(c.exec(), (5, 9));
        assert_eq!(c.runtime(), 0);
        assert_eq!(c.kernel(), 0);
    }
}
