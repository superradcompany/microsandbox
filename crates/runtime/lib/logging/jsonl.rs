//! Versioned JSONL records and replay for local sandbox logs and policy events.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use microsandbox_types::{LogSource, network_event::NetworkEventRecord};
use microsandbox_utils::private_file;
use serde::{Deserialize, Serialize};
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

pub(crate) const VERSION: u8 = 1;
pub(crate) const MAX_RECORD_BYTES: usize = 1024 * 1024;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// A record and the label snapshot active when it was captured.
#[derive(Debug)]
pub struct Record {
    /// Host capture time.
    pub timestamp: DateTime<Utc>,
    /// The captured message or decision.
    pub data: Data,
    /// Filtered labels. A missing snapshot means attribution was unavailable.
    pub labels: Option<Arc<BTreeMap<String, String>>>,
}

/// Record data keyed by the source that produced it.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "source", content = "data", rename_all = "snake_case")]
pub enum Data {
    /// Output captured by the exec relay.
    Exec {
        /// Standard stream or lifecycle output.
        stream: LogSource,
        /// Relay session, when the output belongs to an execution.
        #[serde(skip_serializing_if = "Option::is_none")]
        session_id: Option<u64>,
        /// Captured output.
        text: String,
    },
    /// Host runtime diagnostics.
    Runtime {
        /// Tracing severity, when known.
        #[serde(skip_serializing_if = "Option::is_none")]
        level: Option<String>,
        /// Text of the diagnostic.
        text: String,
    },
    /// Output received from the guest console.
    Kernel {
        /// Captured console output.
        text: String,
    },
    /// A network policy decision.
    Policy(Box<NetworkEventRecord>),
}

#[derive(Serialize, Deserialize)]
pub(crate) struct StoredRecord<D, L> {
    pub v: u8,
    pub ts: DateTime<Utc>,
    #[serde(flatten)]
    pub data: D,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label_snapshot: Option<LabelSnapshot<L>>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum LabelSnapshot<L> {
    Labels(L),
    Offset(u64),
}

type DecodedLine = StoredRecord<Data, BTreeMap<String, String>>;

/// A reader for one versioned segment, holding the same file open across rotation.
pub struct SegmentReader {
    file: File,
    max_record_bytes: usize,
    labels: Option<(u64, Arc<BTreeMap<String, String>>)>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl SegmentReader {
    /// Open an owner-private log mirror segment at an absolute host path without following links.
    ///
    /// The reader pins the opened file so rotation does not change the segment.
    pub fn open(path: &Path) -> io::Result<Self> {
        if !path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "structured log segment path must be absolute",
            ));
        }
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        #[cfg(windows)]
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        let file = options.open(path)?;
        private_file::verify_regular_file(&file, &file.metadata()?)?;
        private_file::verify(&file)?;
        Ok(Self::from_file(file, MAX_RECORD_BYTES))
    }

    /// Read the next complete line at `offset`, returning its end for resuming.
    pub fn read(&mut self, offset: u64) -> io::Result<Option<(u64, Record)>> {
        self.read_to(offset, self.file.metadata()?.len())
    }

    pub(crate) fn from_file(file: File, max_record_bytes: usize) -> Self {
        Self {
            file,
            max_record_bytes,
            labels: None,
        }
    }

    pub(crate) fn read_to(&mut self, offset: u64, end: u64) -> io::Result<Option<(u64, Record)>> {
        let Some((next, stored)) = self.read_line(offset, end)? else {
            return Ok(None);
        };
        let labels = match stored.label_snapshot {
            Some(LabelSnapshot::Labels(labels)) => Some(self.remember_labels(offset, labels)),
            Some(LabelSnapshot::Offset(reference)) if reference < offset => {
                if let Some((cached, labels)) = &self.labels
                    && *cached == reference
                {
                    Some(Arc::clone(labels))
                } else {
                    let Some((_, anchor)) = self.read_line(reference, offset)? else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "missing structured log label snapshot",
                        ));
                    };
                    match anchor.label_snapshot {
                        Some(LabelSnapshot::Labels(labels)) => {
                            Some(self.remember_labels(reference, labels))
                        }
                        _ => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "invalid structured log label snapshot",
                            ));
                        }
                    }
                }
            }
            Some(LabelSnapshot::Offset(_)) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "structured log labels must reference an earlier record",
                ));
            }
            None => None,
        };
        Ok(Some((
            next,
            Record {
                timestamp: stored.ts,
                data: stored.data,
                labels,
            },
        )))
    }

    fn remember_labels(
        &mut self,
        offset: u64,
        labels: BTreeMap<String, String>,
    ) -> Arc<BTreeMap<String, String>> {
        let labels = Arc::new(labels);
        self.labels = Some((offset, Arc::clone(&labels)));
        labels
    }

    #[cfg(unix)]
    pub(crate) fn previous(&mut self, offset: u64, end: u64) -> io::Result<Record> {
        if offset == 0 || offset > end {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cursor is past the segment",
            ));
        }

        let begin = offset.saturating_sub(self.max_record_bytes as u64 + 1);
        self.file.seek(SeekFrom::Start(begin))?;
        let mut bytes = vec![0; (offset - begin) as usize];
        self.file.read_exact(&mut bytes)?;
        let Some(line) = bytes.strip_suffix(b"\n") else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cursor is inside a record",
            ));
        };
        let start = line
            .iter()
            .rposition(|&byte| byte == b'\n')
            .map_or(0, |pos| pos + 1);
        match self.read_to(begin + start as u64, offset)? {
            Some((next, record)) if next == offset => Ok(record),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cursor has no preceding record",
            )),
        }
    }

    fn read_line(&mut self, offset: u64, end: u64) -> io::Result<Option<(u64, DecodedLine)>> {
        if offset > end {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "offset is past the structured log segment",
            ));
        }
        if offset > 0 {
            self.file.seek(SeekFrom::Start(offset - 1))?;
            let mut delimiter = [0];
            self.file.read_exact(&mut delimiter)?;
            if delimiter[0] != b'\n' {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "offset is inside a structured log record",
                ));
            }
        } else {
            self.file.seek(SeekFrom::Start(0))?;
        }
        let mut line = Vec::new();
        let limit = (end - offset).min(self.max_record_bytes as u64 + 1);
        let len = BufReader::new((&mut self.file).take(limit)).read_until(b'\n', &mut line)?;
        if len > self.max_record_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "structured log record is too large",
            ));
        }
        if line.last() != Some(&b'\n') {
            return Ok(None);
        }
        let stored: DecodedLine = serde_json::from_slice(&line)?;
        if stored.v != VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported structured log record version",
            ));
        }
        Ok(Some((offset + len as u64, stored)))
    }
}
