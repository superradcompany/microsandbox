//! Crash-detectable state owned by one supervised runtime boot.

use std::collections::BTreeMap;
#[cfg(not(target_os = "linux"))]
use std::fs::File;
#[cfg(not(target_os = "linux"))]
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
const MAX_RECORD_BYTES: u64 = (JOURNAL_HEADER_BYTES + MAX_PAYLOAD_BYTES) as u64;
const JOURNAL_RESERVE_BYTES: u64 = 64 * 1024 * 1024;
const JOURNAL_ORDINARY_LIMIT_BYTES: u64 = 63 * 1024 * 1024;
const JOURNAL_WARNING_BYTES: u64 = JOURNAL_RESERVE_BYTES * 80 / 100;
const RECORD_DIGEST_DOMAIN: &[u8] = b"microsandbox-runtime-journal-v1\0";

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Synchronized append state for the three pre-opened files of one runtime boot.
pub(crate) struct RuntimeDurableState {
    journal: StateBacking,
    projections: [StateBacking; 2],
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

#[cfg(target_os = "linux")]
type StateBacking = crate::client::bounded_state::MappedState;
#[cfg(not(target_os = "linux"))]
type StateBacking = File;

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
    pub(crate) fn new(
        files: RuntimeStateFiles,
        identity: RuntimeSupervisionConfig,
        runtime_boot_id: String,
    ) -> Result<Self, String> {
        crate::runtime_capability::validate_prepared_runtime_state_files([
            &files.journal,
            &files.projection_a,
            &files.projection_b,
        ])
        .map_err(|error| error.to_string())?;
        #[cfg(target_os = "linux")]
        let (journal, projections) = (
            StateBacking::new(files.journal, JOURNAL_RESERVE_BYTES as usize).map_err(io_error)?,
            [
                StateBacking::new(
                    files.projection_a,
                    PROJECTION_HEADER_BYTES + MAX_PAYLOAD_BYTES,
                )
                .map_err(io_error)?,
                StateBacking::new(
                    files.projection_b,
                    PROJECTION_HEADER_BYTES + MAX_PAYLOAD_BYTES,
                )
                .map_err(io_error)?,
            ],
        );
        #[cfg(not(target_os = "linux"))]
        let (journal, projections) = {
            reserve_journal(&files.journal)?;
            (files.journal, [files.projection_a, files.projection_b])
        };
        Ok(Self::with_backings(
            journal,
            projections,
            identity,
            runtime_boot_id,
        ))
    }

    fn with_backings(
        journal: StateBacking,
        projections: [StateBacking; 2],
        identity: RuntimeSupervisionConfig,
        runtime_boot_id: String,
    ) -> Self {
        Self {
            journal,
            projections,
            identity,
            runtime_boot_id,
            journal_bytes: 0,
            sequence: 0,
            previous_digest: [0; 32],
            projection_generation: 0,
            next_projection_slot: 0,
            capacity_warning_written: false,
            results: BTreeMap::new(),
        }
    }

    /// The early bootstrap mapping must be consumed only by its exact control executor.
    pub(crate) fn matches_boot(
        &self,
        identity: RuntimeSupervisionConfig,
        runtime_boot_id: &str,
    ) -> bool {
        self.identity == identity && self.runtime_boot_id == runtime_boot_id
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
        #[cfg(target_os = "linux")]
        self.journal
            .read_exact_at(receipt.payload_offset as usize, &mut bytes)
            .map_err(io_error)?;
        #[cfg(not(target_os = "linux"))]
        {
            self.journal
                .seek(SeekFrom::Start(receipt.payload_offset))
                .map_err(io_error)?;
            self.journal.read_exact(&mut bytes).map_err(io_error)?;
        }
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
        // The executor holds its exclusive mutation lock from admission through result
        // publication. Reserve a maximum-sized result before admitting any effect; no
        // concurrent admission can consume that budget. A first warning may be appended
        // recursively below, so account for it too rather than spending result capacity.
        let completion_reserve =
            if matches!(&record_kind, JournalRecordKind::ControlRequestAccepted) {
                MAX_RECORD_BYTES
                    + if self.capacity_warning_written {
                        0
                    } else {
                        MAX_RECORD_BYTES
                    }
            } else {
                0
            };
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
        if self
            .journal_bytes
            .saturating_add(record_len)
            .saturating_add(completion_reserve)
            > limit
        {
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

        #[cfg(target_os = "linux")]
        let record_offset = {
            self.journal
                .write_record(self.journal_bytes as usize, &[&header, &payload])
                .map_err(io_error)?;
            self.journal_bytes
        };
        #[cfg(not(target_os = "linux"))]
        let record_offset = {
            let offset = self.journal.seek(SeekFrom::End(0)).map_err(io_error)?;
            self.journal.write_all(&header).map_err(io_error)?;
            self.journal.write_all(&payload).map_err(io_error)?;
            self.journal.sync_data().map_err(io_error)?;
            offset
        };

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
        #[cfg(target_os = "linux")]
        file.write_record(0, &[&header, &payload])
            .map_err(io_error)?;
        #[cfg(not(target_os = "linux"))]
        {
            file.seek(SeekFrom::Start(0)).map_err(io_error)?;
            file.write_all(&header).map_err(io_error)?;
            file.write_all(&payload).map_err(io_error)?;
            file.set_len((PROJECTION_HEADER_BYTES + payload.len()) as u64)
                .map_err(io_error)?;
            file.sync_data().map_err(io_error)?;
        }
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
    use std::fs::{File, OpenOptions};
    use std::io::{Read, Seek, SeekFrom, Write};

    use crate::control::{ControlResponse, RuntimeControlState};

    #[cfg(unix)]
    fn prepared_files(files: RuntimeStateFiles) -> RuntimeStateFiles {
        crate::runtime_capability::prepare_runtime_state_files([
            &files.journal,
            &files.projection_a,
            &files.projection_b,
        ])
        .unwrap();
        files
    }

    #[test]
    fn crc32c_matches_the_castagnoli_check_value() {
        assert_eq!(crc32c_parts(&[b"123456789"]), 0xe306_9283);
    }

    #[test]
    #[cfg(unix)]
    fn journal_capacity_refuses_admission_before_consuming_result_or_terminal_space() {
        use std::os::unix::fs::PermissionsExt;

        let private_file = || {
            let file = tempfile::tempfile().unwrap();
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .unwrap();
            file
        };
        let journal = private_file();
        let mut reader = journal.try_clone().unwrap();
        let boot = format!("boot_{}", hex::encode([0x22; 16]));
        let mut durable = RuntimeDurableState::new(
            prepared_files(RuntimeStateFiles {
                journal,
                projection_a: private_file(),
                projection_b: private_file(),
            }),
            RuntimeSupervisionConfig {
                sandbox_lineage_id: [0x11; 16],
                runtime_boot_id: [0x22; 16],
            },
            boot.clone(),
        )
        .unwrap();

        // Exercise the production extent, actual persisted records, and warning
        // insertion. Large legal responses reach the boundary in a bounded number
        // of operations without any test-only capacity override in the writer.
        let mut count = 0;
        loop {
            let request_id = format!("capacity-{count}");
            let before = (durable.journal_bytes, durable.sequence);
            match durable.record_accepted(&request_id, None, [0x33; 32], count) {
                Ok(()) => {}
                Err(error) => {
                    assert_eq!(error, "runtime_state_capacity_exhausted");
                    assert_eq!((durable.journal_bytes, durable.sequence), before);
                    break;
                }
            }
            let response = ControlEnvelopeResponse {
                request_id,
                runtime: RuntimeControlState {
                    runtime_boot_id: boot.clone(),
                    revision: count,
                    lifecycle: RuntimeLifecycle::Running,
                },
                response: ControlResponse {
                    error: Some("x".repeat(MAX_PAYLOAD_BYTES - 1024)),
                    ..Default::default()
                },
            };
            durable.record_result([0x33; 32], &response).unwrap();
            count += 1;
            assert!(
                count < 300,
                "bounded journal must eventually refuse admission"
            );
        }

        assert!(count > 200);
        assert!(durable.capacity_warning_written);
        durable.record_terminal(count, "completed", 0).unwrap();
        let scan =
            crate::runtime_state::scan_runtime_journal(&mut reader, [0x11; 16], &boot).unwrap();
        assert!(!scan.discarded_incomplete_tail);
        // Every admitted request has a result, plus one warning and terminal record.
        assert_eq!(scan.records.len(), count as usize * 2 + 2);
    }

    /// The smoke harness owns a disposable VM and deliberately stops its
    /// supervisor first. This exercises the real framed control client, then
    /// scans the same durable receipts again after both processes have died.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires the disposable-VM supervisor-log-outage harness"]
    async fn live_mapped_control_receipts() {
        use microsandbox_control_client::{
            ControlClient, Fenced, GetMemoryState, GetRuntimeState, SetMemoryTarget,
        };

        let directory = std::path::PathBuf::from(
            std::env::var_os("MSB_TEST_RECEIPT_DIRECTORY").expect("live receipt directory"),
        );
        let boot = std::env::var("MSB_TEST_RECEIPT_BOOT").expect("live boot identity");
        let lineage = std::env::var("MSB_TEST_RECEIPT_LINEAGE").expect("live lineage identity");
        let mut lineage_bytes = [0; 16];
        hex::decode_to_slice(lineage, &mut lineage_bytes).unwrap();
        let request_id = format!("qualification-{boot}");
        let boot_id = format!("boot_{boot}");
        if std::env::var_os("MSB_TEST_RECEIPT_SCAN_ONLY").is_none() {
            let socket = std::path::PathBuf::from(
                std::env::var_os("MSB_TEST_RECEIPT_SOCKET").expect("live control socket"),
            );
            let client = ControlClient::connect(&socket).await.unwrap();
            let before = client.request_typed(&GetRuntimeState).await.unwrap();
            assert_eq!(before.runtime_boot_id, boot_id);
            let memory = client.request_typed(&GetMemoryState).await.unwrap();
            let command = SetMemoryTarget {
                total_mib: memory.target_mib,
            };
            let request = Fenced {
                request: &command,
                request_id: request_id.clone(),
                runtime_boot_id: boot_id.clone(),
                expected_revision: Some(before.revision),
                operation_id: None,
            };
            let (response, applied) = client.request_typed(&request).await.unwrap();
            assert_eq!(response.target_mib, memory.target_mib);
            client.close().await;
            // A dropped transport cannot turn a retry into a second mutation.
            let replacement = ControlClient::connect(&socket).await.unwrap();
            let (_, replayed) = replacement.request_typed(&request).await.unwrap();
            assert_eq!(replayed.revision, applied.revision);
            replacement.close().await;
        }
        let mut journal = File::open(directory.join("runtime.journal")).unwrap();
        let scan =
            crate::runtime_state::scan_runtime_journal(&mut journal, lineage_bytes, &boot_id)
                .unwrap();
        assert!(!scan.discarded_incomplete_tail);
        let accepted = scan.records.iter().filter(|record| matches!(&record.typed_body,
            crate::runtime_state::RuntimeJournalBody::ControlAccepted { request_id: id, .. } if id == &request_id)).count();
        let results = scan.records.iter().filter(|record| matches!(&record.typed_body,
            crate::runtime_state::RuntimeJournalBody::ControlResult { request_id: id, .. } if id == &request_id)).count();
        assert_eq!(
            (accepted, results),
            (1, 1),
            "exact durable admission/result must survive without replay duplication"
        );
    }

    #[test]
    #[cfg(any(unix, windows))]
    fn journal_replays_results_beyond_the_hot_cache_without_reissuing_or_appending() {
        let directory = tempfile::tempdir().unwrap();
        #[cfg(windows)]
        microsandbox_utils::private_file::harden_existing_directory(directory.path()).unwrap();
        let boot = format!("boot_{}", hex::encode([0x22; 16]));
        let private_file = |name: &str| {
            let mut options = std::fs::OpenOptions::new();
            options.read(true).write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let file = options.open(directory.path().join(name)).unwrap();
            #[cfg(windows)]
            microsandbox_utils::private_file::harden(&file, false).unwrap();
            file
        };
        let journal = private_file("runtime.journal");
        // The host reader is outside the runtime authority represented by
        // `durable`; Linux's writer must not retain its original file handle.
        let mut journal_reader = journal.try_clone().unwrap();
        let mut durable = RuntimeDurableState::new(
            prepared_files(RuntimeStateFiles {
                journal,
                projection_a: private_file("runtime.projection.a"),
                projection_b: private_file("runtime.projection.b"),
            }),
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
        #[cfg(not(target_os = "linux"))]
        assert_eq!(journal_reader.metadata().unwrap().len(), before);
        #[cfg(target_os = "linux")]
        assert_eq!(
            journal_reader.metadata().unwrap().len(),
            JOURNAL_RESERVE_BYTES + crate::client::bounded_state::PREFIX as u64
        );
        // Replay seeks into the journal; the next append must still go to its end.
        durable.record_terminal(300, "completed", 0).unwrap();
        let scan =
            crate::runtime_state::scan_runtime_journal(&mut journal_reader, [0x11; 16], &boot)
                .unwrap();
        assert_eq!(scan.records.len(), 601);
        assert_eq!(
            scan.records.last().unwrap().record_kind,
            crate::runtime_state::RuntimeJournalRecordKind::TerminalRuntimeDisposition
        );

        let offset = durable.results.get("request-1").unwrap().1.payload_offset;
        #[cfg(target_os = "linux")]
        let offset = offset + crate::client::bounded_state::PREFIX as u64;
        journal_reader.seek(SeekFrom::Start(offset)).unwrap();
        journal_reader.write_all(&[0]).unwrap();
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
            let file = options.open(directory.path().join(name)).unwrap();
            #[cfg(windows)]
            microsandbox_utils::private_file::harden(&file, false).unwrap();
            file
        };
        let files = RuntimeStateFiles {
            journal: open("runtime.journal"),
            projection_a: open("runtime.projection.a"),
            projection_b: open("runtime.projection.b"),
        };
        let mut durable = RuntimeDurableState::new(
            prepared_files(files),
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

        let bytes = |name: &str, capacity| {
            let mut file = File::open(directory.path().join(name)).unwrap();
            if let Some((bytes, incomplete)) =
                crate::client::bounded_state::read_committed(&mut file, capacity).unwrap()
            {
                assert!(!incomplete);
                bytes
            } else {
                file.seek(SeekFrom::Start(0)).unwrap();
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes).unwrap();
                bytes
            }
        };
        let journal = bytes("runtime.journal", JOURNAL_RESERVE_BYTES as usize);
        assert_eq!(&journal[0..4], JOURNAL_MAGIC);
        assert_eq!(u64::from_be_bytes(journal[12..20].try_into().unwrap()), 1);
        let first_payload = u32::from_be_bytes(journal[8..12].try_into().unwrap()) as usize;
        let second = JOURNAL_HEADER_BYTES + first_payload;
        assert_eq!(&journal[second..second + 4], JOURNAL_MAGIC);
        assert_eq!(
            u64::from_be_bytes(journal[second + 12..second + 20].try_into().unwrap()),
            2
        );

        let projection = bytes(
            "runtime.projection.a",
            PROJECTION_HEADER_BYTES + MAX_PAYLOAD_BYTES,
        );
        assert_eq!(&projection[0..4], PROJECTION_MAGIC);
        assert_eq!(projection[6], 0);
        assert_eq!(u64::from_be_bytes(projection[8..16].try_into().unwrap()), 1);
        assert_eq!(
            u64::from_be_bytes(projection[16..24].try_into().unwrap()),
            2
        );
        assert!(
            bytes(
                "runtime.projection.b",
                PROJECTION_HEADER_BYTES + MAX_PAYLOAD_BYTES
            )
            .is_empty()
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

        #[cfg(target_os = "linux")]
        {
            let mut torn = OpenOptions::new()
                .write(true)
                .open(directory.path().join("runtime.projection.b"))
                .unwrap();
            torn.seek(SeekFrom::Start(8)).unwrap();
            torn.write_all(&u64::MAX.to_be_bytes()).unwrap();
            let recovered = crate::runtime_state::scan_runtime_projection_slots(
                &mut projection_a,
                &mut projection_b,
                [0x11; 16],
                &format!("boot_{}", hex::encode([0x22; 16])),
                3,
            )
            .unwrap()
            .unwrap();
            assert_eq!(
                recovered.runtime_revision, 1,
                "malformed mapped slot must not hide the valid projection"
            );
        }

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
        #[cfg(not(target_os = "linux"))]
        OpenOptions::new()
            .append(true)
            .open(&journal_path)
            .unwrap()
            .write_all(b"partial")
            .unwrap();
        #[cfg(target_os = "linux")]
        {
            let mut interrupted = OpenOptions::new().write(true).open(&journal_path).unwrap();
            // The previous cursor remains authoritative if the next durable
            // write was attempted but its new cursor never committed.
            interrupted.seek(SeekFrom::Start(128)).unwrap();
            interrupted.write_all(&5_u64.to_be_bytes()).unwrap();
            interrupted.write_all(&(!5_u64).to_be_bytes()).unwrap();
            interrupted.sync_all().unwrap();
        }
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
        let offset = JOURNAL_HEADER_BYTES as u64;
        #[cfg(target_os = "linux")]
        let offset = offset + crate::client::bounded_state::PREFIX as u64;
        corrupt.seek(SeekFrom::Start(offset)).unwrap();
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
