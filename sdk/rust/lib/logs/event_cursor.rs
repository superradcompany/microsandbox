//! Resume positions for retained sandbox events.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const PREFIX: &str = "event-v1:";
const PAYLOAD_BYTES: usize = 40;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Opaque resume position returned on a [sandbox event](super::SandboxEvent).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EventCursor {
    boot: u128,
    segment: u64,
    offset: u64,
    since_ms: i64,
}

/// The token was not a supported event cursor.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid event cursor")]
pub struct EventCursorParseError;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

#[cfg(all(unix, feature = "local"))]
impl EventCursor {
    pub(super) fn for_position(
        boot_id: &str,
        segment: u64,
        offset: u64,
        since_ms: Option<i64>,
    ) -> Self {
        let boot = u128::from_str_radix(boot_id.trim_start_matches("boot_"), 16)
            .expect("validated run boot ID");

        Self {
            boot,
            segment,
            offset,
            since_ms: since_ms.unwrap_or(i64::MIN),
        }
    }

    pub(super) fn position(&self) -> (String, u64, u64) {
        (
            format!("boot_{:032x}", self.boot),
            self.segment,
            self.offset,
        )
    }

    pub(super) fn since_ms(&self) -> Option<i64> {
        (self.since_ms != i64::MIN).then_some(self.since_ms)
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl std::fmt::Display for EventCursor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut bytes = [0; PAYLOAD_BYTES];
        bytes[..16].copy_from_slice(&self.boot.to_le_bytes());
        bytes[16..24].copy_from_slice(&self.segment.to_le_bytes());
        bytes[24..32].copy_from_slice(&self.offset.to_le_bytes());
        bytes[32..].copy_from_slice(&self.since_ms.to_le_bytes());
        write!(f, "{PREFIX}{}", BASE64.encode(bytes))
    }
}

impl std::str::FromStr for EventCursor {
    type Err = EventCursorParseError;

    fn from_str(token: &str) -> Result<Self, Self::Err> {
        let payload = token.strip_prefix(PREFIX).ok_or(EventCursorParseError)?;
        let mut bytes = [0; PAYLOAD_BYTES];
        let size = BASE64
            .decode_slice(payload, &mut bytes)
            .map_err(|_| EventCursorParseError)?;
        if size != PAYLOAD_BYTES {
            return Err(EventCursorParseError);
        }

        let cursor = Self {
            boot: u128::from_le_bytes(bytes[..16].try_into().unwrap()),
            segment: u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
            offset: u64::from_le_bytes(bytes[24..32].try_into().unwrap()),
            since_ms: i64::from_le_bytes(bytes[32..].try_into().unwrap()),
        };
        if cursor.segment == 0 || cursor.offset == 0 {
            return Err(EventCursorParseError);
        }

        Ok(cursor)
    }
}
