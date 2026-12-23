//! Resume positions for retained sandbox events.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;

use super::cursor::{FilePosition, LogCursor, LogCursorParseError};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const EVENT_JOURNAL_PREFIX: &str = "event-v1:";
const EVENT_MIXED_PREFIX: &str = "event-v2:";
const EVENT_JOURNAL_BYTES: usize = 32;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Opaque resume position returned on a [sandbox event](super::SandboxEvent).
///
/// Save the string form and parse it back to resume the same sandbox's event stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct EventCursor {
    pub(super) runtime: Option<FilePosition>,
    pub(super) journal: Option<JournalPosition>,
    pub(super) combined: Option<CombinedEventCursor>,
}

/// Error returned when parsing an event cursor string.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EventCursorParseError {
    /// The runtime-log position or journal bytes could not be decoded.
    #[error(transparent)]
    Encoding(#[from] LogCursorParseError),
    /// An event cursor can carry at most one runtime-log position.
    #[error("event cursor contains multiple log positions")]
    MultipleLogPositions,
    /// The journal position has an unexpected encoded size.
    #[error("event journal cursor payload has unexpected length ({0} bytes)")]
    InvalidJournalLength(usize),
    /// The combined position or replay boundary was malformed.
    #[error("invalid combined event cursor")]
    InvalidCombined,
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

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl EventCursor {
    fn parse_runtime(token: &str) -> Result<Self, EventCursorParseError> {
        let log: LogCursor = token.parse()?;
        if log.positions.len() > 1 {
            return Err(EventCursorParseError::MultipleLogPositions);
        }
        Ok(Self::for_runtime(log.positions.first().copied()))
    }

    pub(super) fn for_runtime(position: Option<FilePosition>) -> Self {
        Self {
            runtime: position
                .map(|position| FilePosition::new(position.generation, position.offset)),
            ..Self::default()
        }
    }

    pub(super) fn runtime_log_cursor(&self) -> LogCursor {
        LogCursor {
            positions: self.runtime.into_iter().collect(),
        }
    }

    #[cfg(all(unix, feature = "local"))]
    pub(super) fn for_journal(boot_id: &str, segment: u64, offset: u64) -> Self {
        let boot = u128::from_str_radix(boot_id.trim_start_matches("boot_"), 16)
            .expect("validated journal boot ID");
        Self {
            runtime: None,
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
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl std::fmt::Display for EventCursor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(combined) = self.combined {
            let journal = self.journal.map_or_else(String::new, |position| {
                Self {
                    journal: Some(position),
                    ..Self::default()
                }
                .to_string()
            });
            let log = self.runtime_log_cursor();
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
        self.runtime_log_cursor().fmt(f)
    }
}

impl std::str::FromStr for EventCursor {
    type Err = EventCursorParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Some(payload) = s.strip_prefix(EVENT_MIXED_PREFIX) {
            let Some((journal, runtime)) = payload.split_once('.') else {
                return Err(EventCursorParseError::InvalidCombined);
            };
            let malformed = || EventCursorParseError::InvalidCombined;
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
                return Err(EventCursorParseError::InvalidCombined);
            }
            let mut cursor = Self::parse_runtime(log)?;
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
                return Err(EventCursorParseError::InvalidJournalLength(bytes.len()));
            }
            let position = JournalPosition {
                boot: u128::from_le_bytes(bytes[..16].try_into().unwrap()),
                segment: u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
                offset: u64::from_le_bytes(bytes[24..].try_into().unwrap()),
            };
            return Ok(Self {
                runtime: None,
                journal: Some(position),
                combined: None,
            });
        }
        Self::parse_runtime(s)
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_existing_event_cursor_tokens() {
        let runtime = Some(FilePosition::new(42, 100));
        let journal = Some(JournalPosition {
            boot: 1,
            segment: 2,
            offset: 3,
        });

        for (token, cursor) in [
            (
                "ASoAAAAAAAAAZAAAAAAAAAA=",
                EventCursor::for_runtime(runtime),
            ),
            (
                "event-v1:AQAAAAAAAAAAAAAAAAAAAAIAAAAAAAAAAwAAAAAAAAA=",
                EventCursor {
                    journal,
                    ..EventCursor::default()
                },
            ),
            (
                "event-v2:event-v1:AQAAAAAAAAAAAAAAAAAAAAIAAAAAAAAAAwAAAAAAAAA=.ASoAAAAAAAAAZAAAAAAAAAA=.15000.r..16000",
                EventCursor {
                    runtime,
                    journal,
                    combined: Some(CombinedEventCursor {
                        since_ms: Some(15000),
                        anchor: Some(CombinedEventAnchor::Runtime(None, 16000)),
                    }),
                },
            ),
        ] {
            assert_eq!(token.parse::<EventCursor>().unwrap(), cursor);
            assert_eq!(cursor.to_string(), token);
        }
    }
}
