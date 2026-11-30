//! Crash-detectable state owned by one supervised runtime boot.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use sha2::{Digest as _, Sha256};

use crate::control::{ControlEnvelopeResponse, RuntimeLifecycle};
use crate::launch::RuntimeSupervisionConfig;
use crate::vm::RuntimeStateFiles;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const JOURNAL_MAGIC: &[u8; 4] = b"MSBJ";
const PROJECTION_MAGIC: &[u8; 4] = b"MSBP";
const FORMAT_VERSION: u16 = 1;
const JOURNAL_HEADER_BYTES: usize = 88;
const PROJECTION_HEADER_BYTES: usize = 64;
const MAX_PAYLOAD_BYTES: usize = 256 * 1024;
const JOURNAL_RESERVE_BYTES: u64 = 64 * 1024 * 1024;
const JOURNAL_ORDINARY_LIMIT_BYTES: u64 = 63 * 1024 * 1024;
const JOURNAL_WARNING_BYTES: u64 = JOURNAL_RESERVE_BYTES * 80 / 100;
const RECORD_DIGEST_DOMAIN: &[u8] = b"microsandbox-runtime-journal-v1\0";

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Synchronized append state for the three pre-opened files of one runtime boot.
pub(super) struct RuntimeDurableState {
    journal: File,
    projections: [File; 2],
    identity: RuntimeSupervisionConfig,
    runtime_boot_id: String,
    journal_bytes: u64,
    sequence: u64,
    previous_digest: [u8; 32],
    projection_generation: u64,
    next_projection_slot: usize,
    capacity_warning_written: bool,
    // Only small identities and receipts remain resident. Exact responses stay in the bounded
    // journal, so evicting the executor's hot response cache never permits a second mutation.
    results: BTreeMap<String, ([u8; 32], JournalReceipt)>,
}

struct JournalReceipt {
    payload_offset: u64,
    payload_bytes: usize,
    payload_digest: [u8; 32],
}

pub(super) enum ReplayLookup {
    Missing,
    Conflict,
    Result(Box<ControlEnvelopeResponse>),
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum JournalRecordKind {
    ControlRequestAccepted,
    ControlRequestResult,
    TerminalRuntimeDisposition,
    CapacityWarning,
}

#[derive(Debug, Serialize)]
struct JournalPayload<'a> {
    record_kind: JournalRecordKind,
    sandbox_lineage_id: [u8; 16],
    runtime_boot_id: &'a str,
    sequence: u64,
    runtime_revision: u64,
    timestamp_unix_millis: u64,
    typed_body: JournalBody<'a>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum JournalBody<'a> {
    ControlAccepted {
        request_id: &'a str,
        operation_id: Option<&'a str>,
        command_digest: [u8; 32],
    },
    ControlResult {
        request_id: &'a str,
        command_digest: [u8; 32],
        response: &'a ControlEnvelopeResponse,
    },
    TerminalDisposition {
        disposition: &'a str,
        exit_code: i32,
    },
    CapacityWarning {
        journal_bytes: u64,
        ordinary_limit_bytes: u64,
    },
}

#[derive(Debug, Serialize)]
struct ProjectionPayload<'a> {
    sandbox_lineage_id: [u8; 16],
    runtime_boot_id: &'a str,
    journal_sequence: u64,
    runtime_revision: u64,
    lifecycle: RuntimeLifecycle,
    last_response: &'a ControlEnvelopeResponse,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl RuntimeDurableState {
    /// Adopt a fresh state set. Existing bytes indicate capability reuse and fail closed.
    pub(super) fn new(
        files: RuntimeStateFiles,
        identity: RuntimeSupervisionConfig,
        runtime_boot_id: String,
    ) -> Result<Self, String> {
        crate::runtime_capability::validate_runtime_state_files([
            &files.journal,
            &files.projection_a,
            &files.projection_b,
        ])
        .map_err(|error| error.to_string())?;
        reserve_journal(&files.journal)?;
        Ok(Self {
            journal: files.journal,
            projections: [files.projection_a, files.projection_b],
            identity,
            runtime_boot_id,
            journal_bytes: 0,
            sequence: 0,
            previous_digest: [0; 32],
            projection_generation: 0,
            next_projection_slot: 0,
            capacity_warning_written: false,
            results: BTreeMap::new(),
        })
    }

    /// Persist admission before the command is allowed to reach the VM or its backing state.
    pub(super) fn record_accepted(
        &mut self,
        request_id: &str,
        operation_id: Option<&str>,
        command_digest: [u8; 32],
        runtime_revision: u64,
    ) -> Result<(), String> {
        self.append(
            JournalRecordKind::ControlRequestAccepted,
            runtime_revision,
            JournalBody::ControlAccepted {
                request_id,
                operation_id,
                command_digest,
            },
            false,
        )
        .map(|_| ())
    }

    /// Persist the exact terminal response, then publish a replaceable current-state projection.
    pub(super) fn record_result(
        &mut self,
        command_digest: [u8; 32],
        response: &ControlEnvelopeResponse,
    ) -> Result<(), String> {
        let receipt = self.append(
            JournalRecordKind::ControlRequestResult,
            response.runtime.revision,
            JournalBody::ControlResult {
                request_id: &response.request_id,
                command_digest,
                response,
            },
            false,
        )?;
        self.results
            .insert(response.request_id.clone(), (command_digest, receipt));
        self.publish_projection(response)
    }

    /// Recover an exact response evicted from the hot cache without issuing its command again.
    ///
    /// The index exists only for this still-running boot and is bounded by journal admission.
    /// A replacement runtime never opens this writer; supervisor recovery owns old-boot scans.
    pub(super) fn replay(
        &mut self,
        request_id: &str,
        command_digest: [u8; 32],
    ) -> Result<ReplayLookup, String> {
        let Some((stored_digest, receipt)) = self.results.get(request_id) else {
            return Ok(ReplayLookup::Missing);
        };
        if *stored_digest != command_digest {
            return Ok(ReplayLookup::Conflict);
        }
        let mut bytes = vec![0; receipt.payload_bytes];
        self.journal
            .seek(SeekFrom::Start(receipt.payload_offset))
            .map_err(io_error)?;
        self.journal.read_exact(&mut bytes).map_err(io_error)?;
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        if digest != receipt.payload_digest {
            return Err("runtime replay evidence is corrupt".into());
        }
        let record: crate::runtime_state::RuntimeJournalRecord =
            microsandbox_protocol::wire::decode_record(&bytes)
                .map_err(|_| "runtime replay evidence is invalid".to_string())?;
        match record.typed_body {
            crate::runtime_state::RuntimeJournalBody::ControlResult { response, .. } => {
                Ok(ReplayLookup::Result(response))
            }
            _ => Err("runtime replay evidence is not a result".into()),
        }
    }

    /// Use the reserved tail for one orderly terminal disposition before `_exit()`.
    pub(super) fn record_terminal(
        &mut self,
        runtime_revision: u64,
        disposition: &str,
        exit_code: i32,
    ) -> Result<(), String> {
        self.append(
            JournalRecordKind::TerminalRuntimeDisposition,
            runtime_revision,
            JournalBody::TerminalDisposition {
                disposition,
                exit_code,
            },
            true,
        )
        .map(|_| ())
    }

    fn append(
        &mut self,
        record_kind: JournalRecordKind,
        runtime_revision: u64,
        typed_body: JournalBody<'_>,
        safety_record: bool,
    ) -> Result<JournalReceipt, String> {
        let sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| "runtime journal sequence is exhausted".to_string())?;
        let payload = microsandbox_protocol::wire::encode(&JournalPayload {
            record_kind,
            sandbox_lineage_id: self.identity.sandbox_lineage_id,
            runtime_boot_id: &self.runtime_boot_id,
            sequence,
            runtime_revision,
            timestamp_unix_millis: unix_millis(),
            typed_body,
        })
        .map_err(|_| "runtime journal payload could not be encoded".to_string())?;
        if payload.len() > MAX_PAYLOAD_BYTES {
            return Err("runtime journal payload exceeds 256 KiB".into());
        }
        let record_len = JOURNAL_HEADER_BYTES as u64 + payload.len() as u64;
        let limit = if safety_record {
            JOURNAL_RESERVE_BYTES
        } else {
            JOURNAL_ORDINARY_LIMIT_BYTES
        };
        if self.journal_bytes.saturating_add(record_len) > limit {
            return Err("runtime_state_capacity_exhausted".into());
        }

        let payload_digest: [u8; 32] = Sha256::digest(&payload).into();
        let mut header = [0_u8; JOURNAL_HEADER_BYTES];
        header[0..4].copy_from_slice(JOURNAL_MAGIC);
        header[4..6].copy_from_slice(&FORMAT_VERSION.to_be_bytes());
        header[8..12].copy_from_slice(&(payload.len() as u32).to_be_bytes());
        header[12..20].copy_from_slice(&sequence.to_be_bytes());
        header[20..52].copy_from_slice(&self.previous_digest);
        header[52..84].copy_from_slice(&payload_digest);
        let crc = crc32c_parts(&[&header, &payload]);
        header[84..88].copy_from_slice(&crc.to_be_bytes());

        let record_offset = self.journal.seek(SeekFrom::End(0)).map_err(io_error)?;
        self.journal.write_all(&header).map_err(io_error)?;
        self.journal.write_all(&payload).map_err(io_error)?;
        self.journal.sync_data().map_err(io_error)?;

        let mut digest_header = header;
        digest_header[84..88].fill(0);
        let mut digest = Sha256::new();
        digest.update(RECORD_DIGEST_DOMAIN);
        digest.update(digest_header);
        digest.update(&payload);
        self.previous_digest = digest.finalize().into();
        self.sequence = sequence;
        self.journal_bytes += record_len;
        if !safety_record
            && !self.capacity_warning_written
            && self.journal_bytes >= JOURNAL_WARNING_BYTES
        {
            // Mark before recursing so a warning-write failure degrades durability without
            // repeatedly trying to consume the reserved terminal region.
            self.capacity_warning_written = true;
            let journal_bytes = self.journal_bytes;
            self.append(
                JournalRecordKind::CapacityWarning,
                runtime_revision,
                JournalBody::CapacityWarning {
                    journal_bytes,
                    ordinary_limit_bytes: JOURNAL_ORDINARY_LIMIT_BYTES,
                },
                true,
            )?;
        }
        Ok(JournalReceipt {
            payload_offset: record_offset + JOURNAL_HEADER_BYTES as u64,
            payload_bytes: payload.len(),
            payload_digest,
        })
    }

    fn publish_projection(&mut self, response: &ControlEnvelopeResponse) -> Result<(), String> {
        let generation = self
            .projection_generation
            .checked_add(1)
            .ok_or_else(|| "runtime projection generation is exhausted".to_string())?;
        let payload = microsandbox_protocol::wire::encode(&ProjectionPayload {
            sandbox_lineage_id: self.identity.sandbox_lineage_id,
            runtime_boot_id: &self.runtime_boot_id,
            journal_sequence: self.sequence,
            runtime_revision: response.runtime.revision,
            lifecycle: response.runtime.lifecycle,
            last_response: response,
        })
        .map_err(|_| "runtime projection could not be encoded".to_string())?;
        if payload.len() > MAX_PAYLOAD_BYTES {
            return Err("runtime projection exceeds 256 KiB".into());
        }

        let mut header = [0_u8; PROJECTION_HEADER_BYTES];
        let slot = self.next_projection_slot;
        header[0..4].copy_from_slice(PROJECTION_MAGIC);
        header[4..6].copy_from_slice(&FORMAT_VERSION.to_be_bytes());
        header[6] = slot as u8;
        header[8..16].copy_from_slice(&generation.to_be_bytes());
        header[16..24].copy_from_slice(&self.sequence.to_be_bytes());
        header[24..28].copy_from_slice(&(payload.len() as u32).to_be_bytes());
        header[28..60].copy_from_slice(&Sha256::digest(&payload));
        let crc = crc32c_parts(&[&header, &payload]);
        header[60..64].copy_from_slice(&crc.to_be_bytes());

        let file = &mut self.projections[slot];
        file.seek(SeekFrom::Start(0)).map_err(io_error)?;
        file.write_all(&header).map_err(io_error)?;
        file.write_all(&payload).map_err(io_error)?;
        file.set_len((PROJECTION_HEADER_BYTES + payload.len()) as u64)
            .map_err(io_error)?;
        file.sync_data().map_err(io_error)?;
        self.projection_generation = generation;
        self.next_projection_slot ^= 1;
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

fn io_error(error: std::io::Error) -> String {
    format!("runtime durable state I/O failed: {error}")
}

#[cfg(target_os = "linux")]
fn reserve_journal(file: &File) -> Result<(), String> {
    use std::os::fd::AsRawFd;

    let result = unsafe {
        libc::fallocate(
            file.as_raw_fd(),
            libc::FALLOC_FL_KEEP_SIZE,
            0,
            JOURNAL_RESERVE_BYTES as libc::off_t,
        )
    };
    if result == 0 {
        return Ok(());
    }
    let error = std::io::Error::last_os_error();
    // Filesystems without fallocate still preserve the logical format; capacity enforcement remains
    // active and actual writes surface ENOSPC before any success is acknowledged.
    if matches!(
        error.raw_os_error(),
        Some(libc::EOPNOTSUPP | libc::ENOSYS | libc::EINVAL)
    ) {
        return Ok(());
    }
    Err(io_error(error))
}

#[cfg(not(target_os = "linux"))]
fn reserve_journal(_file: &File) -> Result<(), String> {
    Ok(())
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

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::io::{Read, Seek, SeekFrom, Write};

    use crate::control::{ControlResponse, RuntimeControlState};

    #[test]
    fn crc32c_matches_the_castagnoli_check_value() {
        assert_eq!(crc32c_parts(&[b"123456789"]), 0xe306_9283);
    }

    #[test]
    #[cfg(any(unix, windows))]
    fn journal_replays_results_beyond_the_hot_cache_without_reissuing_or_appending() {
        let directory = tempfile::tempdir().unwrap();
        #[cfg(windows)]
        microsandbox_utils::private_file::harden_existing_directory(directory.path()).unwrap();
        let open = |name: &str| {
            let mut options = std::fs::OpenOptions::new();
            options.read(true).write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            options.open(directory.path().join(name)).unwrap()
        };
        let boot = format!("boot_{}", hex::encode([0x22; 16]));
        let mut durable = RuntimeDurableState::new(
            RuntimeStateFiles {
                journal: open("runtime.journal"),
                projection_a: open("runtime.projection.a"),
                projection_b: open("runtime.projection.b"),
            },
            RuntimeSupervisionConfig {
                sandbox_lineage_id: [0x11; 16],
                runtime_boot_id: [0x22; 16],
            },
            boot.clone(),
        )
        .unwrap();
        let response = |revision| ControlEnvelopeResponse {
            request_id: format!("request-{revision}"),
            runtime: RuntimeControlState {
                runtime_boot_id: boot.clone(),
                revision,
                lifecycle: RuntimeLifecycle::Running,
            },
            response: ControlResponse {
                ok: true,
                ..Default::default()
            },
        };
        for revision in 1..=300_u64 {
            let response = response(revision);
            let digest = Sha256::digest(revision.to_be_bytes()).into();
            durable
                .record_accepted(&response.request_id, None, digest, revision - 1)
                .unwrap();
            durable.record_result(digest, &response).unwrap();
        }
        let before = durable.journal_bytes;
        let ReplayLookup::Result(replayed) = durable
            .replay("request-1", Sha256::digest(1_u64.to_be_bytes()).into())
            .unwrap()
        else {
            panic!("the first request must remain replayable after 300 results");
        };
        assert_eq!(
            microsandbox_protocol::wire::encode(&*replayed).unwrap(),
            microsandbox_protocol::wire::encode(&response(1)).unwrap()
        );
        assert!(matches!(
            durable.replay("request-1", [0x77; 32]).unwrap(),
            ReplayLookup::Conflict
        ));
        assert!(matches!(
            durable.replay("unknown", [0x77; 32]).unwrap(),
            ReplayLookup::Missing
        ));
        assert_eq!(durable.journal_bytes, before);
        assert_eq!(durable.journal.metadata().unwrap().len(), before);
        // Replay seeks into the journal; the next append must still go to its end.
        durable.record_terminal(300, "completed", 0).unwrap();
        let scan =
            crate::runtime_state::scan_runtime_journal(&mut durable.journal, [0x11; 16], &boot)
                .unwrap();
        assert_eq!(scan.records.len(), 601);
        assert_eq!(
            scan.records.last().unwrap().record_kind,
            crate::runtime_state::RuntimeJournalRecordKind::TerminalRuntimeDisposition
        );

        let offset = durable.results.get("request-1").unwrap().1.payload_offset;
        durable.journal.seek(SeekFrom::Start(offset)).unwrap();
        durable.journal.write_all(&[0]).unwrap();
        assert!(
            durable
                .replay("request-1", Sha256::digest(1_u64.to_be_bytes()).into())
                .is_err()
        );
    }

    #[test]
    #[cfg(any(unix, windows))]
    fn accepted_and_result_records_are_synced_before_projection_publication() {
        let directory = tempfile::tempdir().unwrap();
        #[cfg(windows)]
        microsandbox_utils::private_file::harden_existing_directory(directory.path()).unwrap();
        let open = |name: &str| {
            let mut options = std::fs::OpenOptions::new();
            options.read(true).write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            options.open(directory.path().join(name)).unwrap()
        };
        let files = RuntimeStateFiles {
            journal: open("runtime.journal"),
            projection_a: open("runtime.projection.a"),
            projection_b: open("runtime.projection.b"),
        };
        let mut durable = RuntimeDurableState::new(
            files,
            RuntimeSupervisionConfig {
                sandbox_lineage_id: [0x11; 16],
                runtime_boot_id: [0x22; 16],
            },
            format!("boot_{}", hex::encode([0x22; 16])),
        )
        .unwrap();
        let command_digest = [0x33; 32];
        durable
            .record_accepted("request-1", Some("operation-1"), command_digest, 0)
            .unwrap();
        let response = ControlEnvelopeResponse {
            request_id: "request-1".into(),
            runtime: RuntimeControlState {
                runtime_boot_id: format!("boot_{}", hex::encode([0x22; 16])),
                revision: 1,
                lifecycle: RuntimeLifecycle::Running,
            },
            response: ControlResponse {
                ok: true,
                ..Default::default()
            },
        };
        durable.record_result(command_digest, &response).unwrap();
        durable.record_terminal(1, "completed", 0).unwrap();
        drop(durable);

        let mut journal = Vec::new();
        File::open(directory.path().join("runtime.journal"))
            .unwrap()
            .read_to_end(&mut journal)
            .unwrap();
        assert_eq!(&journal[0..4], JOURNAL_MAGIC);
        assert_eq!(u64::from_be_bytes(journal[12..20].try_into().unwrap()), 1);
        let first_payload = u32::from_be_bytes(journal[8..12].try_into().unwrap()) as usize;
        let second = JOURNAL_HEADER_BYTES + first_payload;
        assert_eq!(&journal[second..second + 4], JOURNAL_MAGIC);
        assert_eq!(
            u64::from_be_bytes(journal[second + 12..second + 20].try_into().unwrap()),
            2
        );

        let projection = std::fs::read(directory.path().join("runtime.projection.a")).unwrap();
        assert_eq!(&projection[0..4], PROJECTION_MAGIC);
        assert_eq!(projection[6], 0);
        assert_eq!(u64::from_be_bytes(projection[8..16].try_into().unwrap()), 1);
        assert_eq!(
            u64::from_be_bytes(projection[16..24].try_into().unwrap()),
            2
        );
        assert!(
            directory
                .path()
                .join("runtime.projection.b")
                .metadata()
                .unwrap()
                .len()
                == 0
        );

        let mut projection_a = File::open(directory.path().join("runtime.projection.a")).unwrap();
        let mut projection_b = File::open(directory.path().join("runtime.projection.b")).unwrap();
        let current = crate::runtime_state::scan_runtime_projection_slots(
            &mut projection_a,
            &mut projection_b,
            [0x11; 16],
            &format!("boot_{}", hex::encode([0x22; 16])),
            3,
        )
        .unwrap()
        .unwrap();
        assert_eq!(current.runtime_revision, 1);
        assert_eq!(current.last_response.request_id, "request-1");

        let mut journal_file = File::open(directory.path().join("runtime.journal")).unwrap();
        let scan = crate::runtime_state::scan_runtime_journal(
            &mut journal_file,
            [0x11; 16],
            &format!("boot_{}", hex::encode([0x22; 16])),
        )
        .unwrap();
        assert_eq!(scan.records.len(), 3);
        assert!(!scan.discarded_incomplete_tail);
        assert_ne!(scan.last_record_digest, [0; 32]);

        let journal_path = directory.path().join("runtime.journal");
        OpenOptions::new()
            .append(true)
            .open(&journal_path)
            .unwrap()
            .write_all(b"partial")
            .unwrap();
        let mut journal_file = File::open(&journal_path).unwrap();
        assert!(
            crate::runtime_state::scan_runtime_journal(
                &mut journal_file,
                [0x11; 16],
                &format!("boot_{}", hex::encode([0x22; 16])),
            )
            .unwrap()
            .discarded_incomplete_tail
        );

        let mut corrupt = OpenOptions::new().write(true).open(&journal_path).unwrap();
        corrupt
            .seek(SeekFrom::Start(JOURNAL_HEADER_BYTES as u64))
            .unwrap();
        corrupt.write_all(&[0]).unwrap();
        let mut journal_file = File::open(&journal_path).unwrap();
        assert!(
            crate::runtime_state::scan_runtime_journal(
                &mut journal_file,
                [0x11; 16],
                &format!("boot_{}", hex::encode([0x22; 16])),
            )
            .is_err()
        );
    }
}
