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
const EVENT_JOURNAL_PREFIX: &str = "event-v1:";
const EVENT_MIXED_PREFIX: &str = "event-v2:";
const EVENT_JOURNAL_BYTES: usize = 32;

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
    pub(super) journal: Option<JournalPosition>,
    pub(super) combined: Option<CombinedEventCursor>,
}

/// Resume state shared by the two policy event sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct CombinedEventCursor {
    pub(super) since_ms: Option<i64>,
    pub(super) anchor: Option<CombinedEventAnchor>,
}

/// The boundary used to cross from an older single-source event cursor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum CombinedEventAnchor {
    Runtime(Option<i32>, i64),
    Journal(i32, i64),
}

/// Position in one append-only journal segment, keyed by the unique boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct JournalPosition {
    boot: u128,
    segment: u64,
    offset: u64,
}

impl LogCursor {
    /// Empty cursor — used as the initial state for a stream that
    /// has not emitted anything yet, and as the cursor on entries
    /// before the stream layer stamps them.
    pub fn empty() -> Self {
        Self::default()
    }

    #[cfg(all(unix, feature = "local"))]
    pub(super) fn for_journal(boot_id: &str, segment: u64, offset: u64) -> Self {
        let boot = u128::from_str_radix(boot_id.trim_start_matches("boot_"), 16)
            .expect("validated journal boot ID");
        Self {
            positions: Vec::new(),
            combined: None,
            journal: Some(JournalPosition {
                boot,
                segment,
                offset,
            }),
        }
    }

    #[cfg(all(unix, feature = "local"))]
    pub(super) fn journal_position(&self) -> Option<(String, u64, u64)> {
        self.journal.map(|position| {
            (
                format!("boot_{:032x}", position.boot),
                position.segment,
                position.offset,
            )
        })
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
        if let Some(combined) = self.combined {
            let journal = self.journal.map_or_else(String::new, |position| {
                Self {
                    journal: Some(position),
                    ..Self::default()
                }
                .to_string()
            });
            let log = Self {
                positions: self.positions.clone(),
                ..Self::default()
            };
            write!(f, "{EVENT_MIXED_PREFIX}{journal}.{log}")?;
            if let Some(since_ms) = combined.since_ms {
                write!(f, ".{since_ms}")?;
            } else if combined.anchor.is_some() {
                f.write_str(".")?;
            }
            match combined.anchor {
                Some(CombinedEventAnchor::Runtime(Some(run), timestamp)) => {
                    write!(f, ".r.{run}.{timestamp}")?;
                }
                Some(CombinedEventAnchor::Runtime(None, timestamp)) => {
                    write!(f, ".r..{timestamp}")?;
                }
                Some(CombinedEventAnchor::Journal(run, timestamp)) => {
                    write!(f, ".j.{run}.{timestamp}")?;
                }
                None => {}
            }
            return Ok(());
        }
        if let Some(position) = self.journal {
            let mut bytes = [0; EVENT_JOURNAL_BYTES];
            bytes[..16].copy_from_slice(&position.boot.to_le_bytes());
            bytes[16..24].copy_from_slice(&position.segment.to_le_bytes());
            bytes[24..].copy_from_slice(&position.offset.to_le_bytes());
            return write!(f, "{EVENT_JOURNAL_PREFIX}{}", BASE64.encode(bytes));
        }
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
        f.write_str(&BASE64.encode(buf))
    }
}

impl std::str::FromStr for LogCursor {
    type Err = LogCursorParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Some(payload) = s.strip_prefix(EVENT_MIXED_PREFIX) {
            let Some((journal, runtime)) = payload.split_once('.') else {
                return Err(LogCursorParseError::WrongLength(payload.len()));
            };
            let malformed = || LogCursorParseError::WrongLength(payload.len());
            let mut fields = runtime.splitn(3, '.');
            let log = fields.next().ok_or_else(malformed)?;
            let since_ms = fields
                .next()
                .filter(|since| !since.is_empty())
                .map(str::parse)
                .transpose()
                .map_err(|_| malformed())?;
            let anchor = fields
                .next()
                .map(|anchor| {
                    let mut fields = anchor.splitn(3, '.');
                    let kind = fields.next().ok_or_else(malformed)?;
                    let run = fields.next().ok_or_else(malformed)?;
                    let timestamp = fields
                        .next()
                        .ok_or_else(malformed)?
                        .parse()
                        .map_err(|_| malformed())?;
                    let run = if run.is_empty() {
                        None
                    } else {
                        Some(run.parse().map_err(|_| malformed())?)
                    };
                    match (kind, run) {
                        ("r", run) => Ok(CombinedEventAnchor::Runtime(run, timestamp)),
                        ("j", Some(run)) => Ok(CombinedEventAnchor::Journal(run, timestamp)),
                        _ => Err(malformed()),
                    }
                })
                .transpose()?;
            if !(journal.is_empty() || journal.starts_with(EVENT_JOURNAL_PREFIX))
                || log.contains(':')
            {
                return Err(LogCursorParseError::WrongLength(payload.len()));
            }
            let mut cursor: Self = log.parse()?;
            if cursor.positions.len() > 1 {
                return Err(LogCursorParseError::WrongLength(payload.len()));
            }
            if !journal.is_empty() {
                cursor.journal = journal.parse::<Self>()?.journal;
            }
            cursor.combined = Some(CombinedEventCursor { since_ms, anchor });
            return Ok(cursor);
        }
        if let Some(encoded) = s.strip_prefix(EVENT_JOURNAL_PREFIX) {
            let bytes = BASE64
                .decode(encoded)
                .map_err(|_| LogCursorParseError::BadBase64)?;
            if bytes.len() != EVENT_JOURNAL_BYTES {
                return Err(LogCursorParseError::WrongLength(bytes.len()));
            }
            let position = JournalPosition {
                boot: u128::from_le_bytes(bytes[..16].try_into().unwrap()),
                segment: u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
                offset: u64::from_le_bytes(bytes[24..].try_into().unwrap()),
            };
            return Ok(Self {
                positions: Vec::new(),
                journal: Some(position),
                combined: None,
            });
        }
        let rotated_runtime = s.strip_prefix(ROTATED_RUNTIME_PREFIX);
        let encoded = rotated_runtime.unwrap_or(s);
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
            journal: None,
            combined: None,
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
            journal: None,
            combined: None,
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
    fn round_trip_empty() {
        let c = LogCursor::empty();
        let s = c.to_string();
        let parsed: LogCursor = s.parse().unwrap();
        assert_eq!(parsed, c);
    }

    #[test]
    fn round_trip_single_position() {
        let c = LogCursor {
            journal: None,
            combined: None,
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
            journal: None,
            combined: None,
            positions: vec![FilePosition::new(5, 9)],
        };
        assert_eq!(c.exec(), (5, 9));
        assert_eq!(c.runtime(), 0);
        assert_eq!(c.kernel(), 0);
    }
}
