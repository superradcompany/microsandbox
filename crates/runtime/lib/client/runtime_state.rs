//! Validation of one supervised runtime's append-only control journal.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

use crate::control::{ControlEnvelopeResponse, RuntimeLifecycle};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const JOURNAL_MAGIC: &[u8; 4] = b"MSBJ";
const FORMAT_VERSION: u16 = 1;
const JOURNAL_HEADER_BYTES: usize = 88;
const MAX_PAYLOAD_BYTES: usize = 256 * 1024;
const MAX_JOURNAL_BYTES: u64 = 64 * 1024 * 1024;
const RECORD_DIGEST_DOMAIN: &[u8] = b"microsandbox-runtime-journal-v1\0";
const PROJECTION_MAGIC: &[u8; 4] = b"MSBP";
const PROJECTION_HEADER_BYTES: usize = 64;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// One validated decisive record from a supervised runtime.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RuntimeJournalRecord {
    /// Stable record family.
    pub record_kind: RuntimeJournalRecordKind,
    /// Logical sandbox identity bound at launch.
    pub sandbox_lineage_id: [u8; 16],
    /// Exact process-boot identity bound at launch.
    pub runtime_boot_id: String,
    /// Monotonic journal sequence, starting at one.
    pub sequence: u64,
    /// Runtime mutation revision at this boundary.
    pub runtime_revision: u64,
    /// Diagnostic wall-clock context; ordering comes only from `sequence`.
    pub timestamp_unix_millis: u64,
    /// Typed record-specific evidence.
    pub typed_body: RuntimeJournalBody,
}

/// Decisive record families understood by this runtime generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeJournalRecordKind {
    /// A fenced command was durably admitted before external mutation.
    ControlRequestAccepted,
    /// The exact fenced command response was durably recorded.
    ControlRequestResult,
    /// The runtime reached an orderly terminal boundary before process exit.
    TerminalRuntimeDisposition,
    /// Ordinary record capacity crossed the durable warning threshold.
    CapacityWarning,
}

/// Typed evidence carried by one journal record.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeJournalBody {
    /// Pre-effect admission evidence.
    ControlAccepted {
        /// Stable control idempotency key.
        request_id: String,
        /// Owning supervisor operation, when present.
        operation_id: Option<String>,
        /// SHA-256 of the exact deterministic request envelope.
        command_digest: [u8; 32],
    },
    /// Post-effect terminal evidence.
    ControlResult {
        /// Stable control idempotency key.
        request_id: String,
        /// SHA-256 of the exact deterministic request envelope.
        command_digest: [u8; 32],
        /// Exact response returned by the runtime executor. Boxed so ordinary journal scans do not
        /// carry the largest possible control reply in every enum slot.
        response: Box<ControlEnvelopeResponse>,
    },
    /// Synchronized terminal evidence written by the VM exit observer.
    TerminalDisposition {
        /// Runtime-owned termination category.
        disposition: String,
        /// Process exit code observed by the VMM.
        exit_code: i32,
    },
    /// Durable warning before ordinary mutations reach their hard boundary.
    CapacityWarning {
        /// Logical bytes used when the threshold was crossed.
        journal_bytes: u64,
        /// Boundary after which ordinary records are rejected.
        ordinary_limit_bytes: u64,
    },
}

/// Valid prefix and crash-tail disposition from one journal scan.
#[derive(Clone, Debug)]
pub struct RuntimeJournalScan {
    /// Fully validated records in sequence order.
    pub records: Vec<RuntimeJournalRecord>,
    /// True only when recovery ignored a final incomplete header or payload.
    pub discarded_incomplete_tail: bool,
    /// Digest of the last complete record, or all zeroes for an empty journal.
    pub last_record_digest: [u8; 32],
}

/// One validated current-state projection selected from the two durable slots.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RuntimeProjection {
    /// Logical sandbox identity bound at launch.
    pub sandbox_lineage_id: [u8; 16],
    /// Exact process-boot identity bound at launch.
    pub runtime_boot_id: String,
    /// Journal sequence covered by this projection.
    pub journal_sequence: u64,
    /// Runtime mutation revision at publication.
    pub runtime_revision: u64,
    /// Runtime lifecycle at publication.
    pub lifecycle: RuntimeLifecycle,
    /// Last exact fenced response included for fast recovery.
    pub last_response: ControlEnvelopeResponse,
}

/// Journal authority plus its newest valid replaceable projection.
#[derive(Clone, Debug)]
pub struct RuntimeStateScan {
    /// Validated append-only authority.
    pub journal: RuntimeJournalScan,
    /// Newest valid projection, when any result has been published.
    pub projection: Option<RuntimeProjection>,
}

/// Fail-closed validation errors for durable runtime evidence.
#[derive(Debug, Error)]
pub enum RuntimeJournalError {
    /// Reading or seeking the supplied capability failed.
    #[error("runtime journal I/O failed: {0}")]
    Io(#[from] std::io::Error),
    /// The file exceeds the fixed v1 reserve.
    #[error("runtime journal exceeds the 64 MiB v1 limit")]
    TooLarge,
    /// A complete record is incompatible, corrupt, reordered, or identity-mismatched.
    #[error("runtime journal is corrupt: {0}")]
    Corrupt(&'static str),
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn read_state_bytes(
    file: &mut File,
    maximum: usize,
) -> Result<(Vec<u8>, bool), RuntimeJournalError> {
    if let Some(committed) = super::bounded_state::read_committed(file, maximum)? {
        return Ok(committed);
    }
    // Preserve the existing journal bytes written by non-Linux and earlier
    // private runtimes. A recognized but malformed mapped container never gets
    // retried as this legacy format.
    let length = file.metadata()?.len();
    if length > maximum as u64 {
        return Err(RuntimeJournalError::TooLarge);
    }
    file.seek(SeekFrom::Start(0))?;
    let mut bytes = Vec::with_capacity(length as usize);
    file.take(maximum as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > maximum {
        return Err(RuntimeJournalError::TooLarge);
    }
    Ok((bytes, false))
}

/// Validate the complete record chain while tolerating only a final incomplete crash tail.
pub fn scan_runtime_journal(
    file: &mut File,
    expected_lineage_id: [u8; 16],
    expected_runtime_boot_id: &str,
) -> Result<RuntimeJournalScan, RuntimeJournalError> {
    let (bytes, mut discarded_incomplete_tail) =
        read_state_bytes(file, MAX_JOURNAL_BYTES as usize)?;

    let mut offset = 0_usize;
    let mut next_sequence = 1_u64;
    let mut previous_digest = [0_u8; 32];
    let mut records = Vec::new();
    while offset < bytes.len() {
        if bytes.len() - offset < JOURNAL_HEADER_BYTES {
            discarded_incomplete_tail = true;
            break;
        }
        let header: &[u8; JOURNAL_HEADER_BYTES] = bytes[offset..offset + JOURNAL_HEADER_BYTES]
            .try_into()
            .expect("fixed journal header slice");
        if &header[0..4] != JOURNAL_MAGIC {
            return Err(RuntimeJournalError::Corrupt("invalid record magic"));
        }
        if u16::from_be_bytes(header[4..6].try_into().unwrap()) != FORMAT_VERSION {
            return Err(RuntimeJournalError::Corrupt("unsupported record version"));
        }
        if u16::from_be_bytes(header[6..8].try_into().unwrap()) != 0 {
            return Err(RuntimeJournalError::Corrupt("unknown record flags"));
        }
        let payload_len = u32::from_be_bytes(header[8..12].try_into().unwrap()) as usize;
        if payload_len > MAX_PAYLOAD_BYTES {
            return Err(RuntimeJournalError::Corrupt("payload length exceeds limit"));
        }
        let record_end = offset + JOURNAL_HEADER_BYTES + payload_len;
        if record_end > bytes.len() {
            discarded_incomplete_tail = true;
            break;
        }
        let sequence = u64::from_be_bytes(header[12..20].try_into().unwrap());
        if sequence != next_sequence {
            return Err(RuntimeJournalError::Corrupt(
                "record sequence is not contiguous",
            ));
        }
        if header[20..52] != previous_digest {
            return Err(RuntimeJournalError::Corrupt(
                "previous-record digest mismatch",
            ));
        }
        let payload = &bytes[offset + JOURNAL_HEADER_BYTES..record_end];
        let payload_digest: [u8; 32] = Sha256::digest(payload).into();
        if header[52..84] != payload_digest {
            return Err(RuntimeJournalError::Corrupt("payload digest mismatch"));
        }
        let mut zero_crc_header = *header;
        zero_crc_header[84..88].fill(0);
        let expected_crc = u32::from_be_bytes(header[84..88].try_into().unwrap());
        if crc32c_parts(&[&zero_crc_header, payload]) != expected_crc {
            return Err(RuntimeJournalError::Corrupt("record CRC32C mismatch"));
        }
        let record = microsandbox_protocol::wire::decode_record::<RuntimeJournalRecord>(payload)
            .map_err(|_| RuntimeJournalError::Corrupt("invalid typed payload"))?;
        if !matches!(
            (&record.record_kind, &record.typed_body),
            (
                RuntimeJournalRecordKind::ControlRequestAccepted,
                RuntimeJournalBody::ControlAccepted { .. }
            ) | (
                RuntimeJournalRecordKind::ControlRequestResult,
                RuntimeJournalBody::ControlResult { .. }
            ) | (
                RuntimeJournalRecordKind::TerminalRuntimeDisposition,
                RuntimeJournalBody::TerminalDisposition { .. }
            ) | (
                RuntimeJournalRecordKind::CapacityWarning,
                RuntimeJournalBody::CapacityWarning { .. }
            )
        ) {
            return Err(RuntimeJournalError::Corrupt(
                "record kind and typed body disagree",
            ));
        }
        if record.sequence != sequence
            || record.sandbox_lineage_id != expected_lineage_id
            || record.runtime_boot_id != expected_runtime_boot_id
        {
            return Err(RuntimeJournalError::Corrupt(
                "record identity binding mismatch",
            ));
        }

        let mut digest = Sha256::new();
        digest.update(RECORD_DIGEST_DOMAIN);
        digest.update(zero_crc_header);
        digest.update(payload);
        previous_digest = digest.finalize().into();
        records.push(record);
        next_sequence = next_sequence
            .checked_add(1)
            .ok_or(RuntimeJournalError::Corrupt("record sequence exhausted"))?;
        offset = record_end;
    }

    Ok(RuntimeJournalScan {
        records,
        discarded_incomplete_tail,
        last_record_digest: previous_digest,
    })
}

/// Validate both projection slots and select the newest slot covered by the journal authority.
pub fn scan_runtime_projection_slots(
    projection_a: &mut File,
    projection_b: &mut File,
    expected_lineage_id: [u8; 16],
    expected_runtime_boot_id: &str,
    last_journal_sequence: u64,
) -> Result<Option<RuntimeProjection>, RuntimeJournalError> {
    let a = tolerate_invalid_projection(read_projection_slot(
        projection_a,
        0,
        expected_lineage_id,
        expected_runtime_boot_id,
        last_journal_sequence,
    ))?;
    let b = tolerate_invalid_projection(read_projection_slot(
        projection_b,
        1,
        expected_lineage_id,
        expected_runtime_boot_id,
        last_journal_sequence,
    ))?;
    match (a, b) {
        (None, None) => Ok(None),
        (Some((_, projection)), None) | (None, Some((_, projection))) => Ok(Some(projection)),
        (Some((a_generation, a)), Some((b_generation, _))) if a_generation > b_generation => {
            Ok(Some(a))
        }
        (Some((a_generation, _)), Some((b_generation, b))) if b_generation > a_generation => {
            Ok(Some(b))
        }
        (Some((_, a)), Some((_, b))) => {
            let a = microsandbox_protocol::wire::encode(&a)
                .map_err(|_| RuntimeJournalError::Corrupt("projection cannot be re-encoded"))?;
            let b = microsandbox_protocol::wire::encode(&b)
                .map_err(|_| RuntimeJournalError::Corrupt("projection cannot be re-encoded"))?;
            if a != b {
                return Err(RuntimeJournalError::Corrupt(
                    "equal-generation projection slots disagree",
                ));
            }
            microsandbox_protocol::wire::decode_record(&a)
                .map(Some)
                .map_err(|_| RuntimeJournalError::Corrupt("projection cannot be decoded"))
        }
    }
}

fn tolerate_invalid_projection(
    result: Result<Option<(u64, RuntimeProjection)>, RuntimeJournalError>,
) -> Result<Option<(u64, RuntimeProjection)>, RuntimeJournalError> {
    match result {
        Ok(slot) => Ok(slot),
        // A projection is replaceable and may tear independently. The journal remains authority;
        // only an I/O failure prevents recovery from determining whether another slot is valid.
        Err(RuntimeJournalError::Corrupt(_)) => Ok(None),
        Err(error) => Err(error),
    }
}

fn read_projection_slot(
    file: &mut File,
    expected_slot: u8,
    expected_lineage_id: [u8; 16],
    expected_runtime_boot_id: &str,
    last_journal_sequence: u64,
) -> Result<Option<(u64, RuntimeProjection)>, RuntimeJournalError> {
    let (bytes, incomplete) = read_state_bytes(file, PROJECTION_HEADER_BYTES + MAX_PAYLOAD_BYTES)
        .map_err(|error| {
        // Projections are replaceable hints, unlike the journal authority.
        // Preserve fallback to the other slot when one bounded container
        // is malformed/torn; real storage I/O errors still propagate.
        match error {
            RuntimeJournalError::TooLarge => {
                RuntimeJournalError::Corrupt("projection exceeds size limit")
            }
            RuntimeJournalError::Io(ref io)
                if matches!(
                    io.kind(),
                    std::io::ErrorKind::InvalidData | std::io::ErrorKind::UnexpectedEof
                ) =>
            {
                RuntimeJournalError::Corrupt("invalid bounded projection")
            }
            other => other,
        }
    })?;
    if incomplete {
        return Err(RuntimeJournalError::Corrupt(
            "projection publication is incomplete",
        ));
    }
    if bytes.is_empty() {
        return Ok(None);
    }
    if bytes.len() < PROJECTION_HEADER_BYTES {
        return Err(RuntimeJournalError::Corrupt(
            "projection header is incomplete",
        ));
    }
    let header: &[u8; PROJECTION_HEADER_BYTES] = bytes[..PROJECTION_HEADER_BYTES]
        .try_into()
        .expect("fixed projection header slice");
    if &header[0..4] != PROJECTION_MAGIC
        || u16::from_be_bytes(header[4..6].try_into().unwrap()) != FORMAT_VERSION
        || header[6] != expected_slot
        || header[7] != 0
    {
        return Err(RuntimeJournalError::Corrupt(
            "invalid projection header identity",
        ));
    }
    let generation = u64::from_be_bytes(header[8..16].try_into().unwrap());
    let journal_sequence = u64::from_be_bytes(header[16..24].try_into().unwrap());
    let payload_len = u32::from_be_bytes(header[24..28].try_into().unwrap()) as usize;
    if payload_len > MAX_PAYLOAD_BYTES
        || bytes.len() != PROJECTION_HEADER_BYTES.saturating_add(payload_len)
    {
        return Err(RuntimeJournalError::Corrupt(
            "projection payload length mismatch",
        ));
    }
    let payload = &bytes[PROJECTION_HEADER_BYTES..];
    let payload_digest: [u8; 32] = Sha256::digest(payload).into();
    if header[28..60] != payload_digest {
        return Err(RuntimeJournalError::Corrupt(
            "projection payload digest mismatch",
        ));
    }
    let mut zero_crc_header = *header;
    zero_crc_header[60..64].fill(0);
    let expected_crc = u32::from_be_bytes(header[60..64].try_into().unwrap());
    if crc32c_parts(&[&zero_crc_header, payload]) != expected_crc {
        return Err(RuntimeJournalError::Corrupt("projection CRC32C mismatch"));
    }
    let projection = microsandbox_protocol::wire::decode_record::<RuntimeProjection>(payload)
        .map_err(|_| RuntimeJournalError::Corrupt("invalid typed projection"))?;
    if projection.sandbox_lineage_id != expected_lineage_id
        || projection.runtime_boot_id != expected_runtime_boot_id
        || projection.journal_sequence != journal_sequence
        || journal_sequence > last_journal_sequence
    {
        return Err(RuntimeJournalError::Corrupt(
            "projection identity or journal binding mismatch",
        ));
    }
    Ok(Some((generation, projection)))
}

fn crc32c_parts(parts: &[&[u8]]) -> u32 {
    let mut crc = !0_u32;
    for part in parts {
        for byte in *part {
            crc ^= u32::from(*byte);
            for _ in 0..8 {
                let mask = 0_u32.wrapping_sub(crc & 1);
                crc = (crc >> 1) ^ (0x82f6_3b78 & mask);
            }
        }
    }
    !crc
}
