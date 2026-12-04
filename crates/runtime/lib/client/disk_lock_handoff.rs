//! Windows startup-only transfer of sidecar locks into the runtime process.
//!
//! The launcher duplicates non-inheritable handles into this exact process before sending
//! their values over stdin. Never reopen the sidecar: that would break continuous ownership.

use std::collections::HashSet;
use std::fs::File;
use std::io::{self, Read};
use std::os::windows::io::FromRawHandle;

use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::{GetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT};
use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_DISK, GetFileType};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Bound the startup message independently of the number of guest disks.
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Startup-only Windows handle handoff for a supervised runtime boot.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupervisedHandoff {
    /// Non-inheritable handles for `[journal, projection_a, projection_b]`.
    pub runtime_state: [usize; 3],
    /// Non-inheritable sidecar disk lock handles owned by this runtime.
    pub disk_locks: Vec<usize>,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Adopt launcher-transferred locks before constructing any guest disk backend.
///
/// The returned files must remain alive until runtime teardown. This private bootstrap accepts
/// only handles already duplicated into the receiver by its trusted launcher, not host paths.
///
/// # Safety
///
/// Each valid handle in the message must have been transferred exclusively to this receiver.
/// Handle validation cannot establish ownership or detect another Rust owner of the same handle.
pub unsafe fn receive(reader: impl Read) -> io::Result<Vec<File>> {
    Ok(read_handles(reader)?
        .into_iter()
        .map(|handle| {
            // SAFETY: the caller guarantees exclusive ownership of the validated handles.
            unsafe { File::from_raw_handle(handle as _) }
        })
        .collect())
}

/// Adopt launcher-transferred sidecar locks and supervised runtime state files in one handoff.
///
/// # Safety
///
/// Each valid handle in the message must have been transferred exclusively to this receiver.
/// Handle validation cannot establish ownership or detect another Rust owner of the same handle.
pub unsafe fn receive_supervised(reader: impl Read) -> io::Result<(Vec<File>, [File; 3])> {
    let payload = read_supervised_handles(reader)?;
    let disk_locks = payload
        .disk_locks
        .into_iter()
        .map(|handle| {
            // SAFETY: the caller guarantees exclusive ownership of the validated handles.
            unsafe { File::from_raw_handle(handle as _) }
        })
        .collect();
    let runtime_state = payload.runtime_state.map(|handle| {
        // SAFETY: the caller guarantees exclusive ownership of the validated handles.
        unsafe { File::from_raw_handle(handle as _) }
    });
    Ok((disk_locks, runtime_state))
}

fn read_handles(reader: impl Read) -> io::Result<Vec<usize>> {
    let bytes = read_bounded(reader)?;
    let handles: Vec<usize> = serde_json::from_slice(&bytes)?;
    if handles.is_empty() {
        return Err(io::Error::other("disk lock handoff is empty"));
    }
    let mut seen = HashSet::new();
    // Validate the complete set before adopting anything, avoiding duplicate ownership of a
    // handle if a malformed message repeats it. Startup failure exits the process and closes
    // all transferred handles, including those not adopted here.
    for value in &handles {
        validate_handle(*value, &mut seen, "invalid transferred disk lock handle")?;
    }
    Ok(handles)
}

fn read_supervised_handles(reader: impl Read) -> io::Result<SupervisedHandoff> {
    let bytes = read_bounded(reader)?;
    let payload: SupervisedHandoff = serde_json::from_slice(&bytes)?;
    let mut seen = HashSet::new();
    for value in &payload.runtime_state {
        validate_handle(
            *value,
            &mut seen,
            "invalid transferred supervised runtime state handle",
        )?;
    }
    for value in &payload.disk_locks {
        validate_handle(*value, &mut seen, "invalid transferred disk lock handle")?;
    }
    Ok(payload)
}

fn read_bounded(reader: impl Read) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take((MAX_MESSAGE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err(io::Error::other("disk lock handoff exceeds startup limit"));
    }
    Ok(bytes)
}

fn validate_handle(value: usize, seen: &mut HashSet<usize>, message: &str) -> io::Result<()> {
    let handle = value as HANDLE;
    let mut flags = 0;
    if value == 0
        || !seen.insert(value)
        || unsafe { GetHandleInformation(handle, &mut flags) } == 0
        || flags & HANDLE_FLAG_INHERIT != 0
        || unsafe { GetFileType(handle) } != FILE_TYPE_DISK
    {
        return Err(io::Error::other(message));
    }
    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::os::windows::io::AsRawHandle;

    use super::*;

    #[test]
    fn reject_missing_truncated_empty_invalid_and_oversized_handoff() {
        for bytes in [
            b"".as_slice(),
            b"[",
            b"[]",
            b"[0]",
            b"[18446744073709551615]",
        ] {
            assert!(read_handles(bytes).is_err());
        }
        assert!(read_handles(vec![b' '; MAX_MESSAGE_BYTES + 1].as_slice()).is_err());
    }

    #[test]
    fn reject_duplicate_without_adopting_borrowed_handle() {
        let file = File::open(std::env::current_exe().unwrap()).unwrap();
        let value = file.as_raw_handle() as usize;
        let bytes = serde_json::to_vec(&[value, value]).unwrap();
        assert!(read_handles(bytes.as_slice()).is_err());
        assert!(file.metadata().is_ok());
    }

    #[test]
    fn reject_duplicate_across_supervised_state_and_disk_locks() {
        let a = File::open(std::env::current_exe().unwrap()).unwrap();
        let b = File::open(std::env::current_exe().unwrap()).unwrap();
        let c = File::open(std::env::current_exe().unwrap()).unwrap();
        let overlap = SupervisedHandoff {
            runtime_state: [
                a.as_raw_handle() as usize,
                b.as_raw_handle() as usize,
                c.as_raw_handle() as usize,
            ],
            disk_locks: vec![a.as_raw_handle() as usize],
        };
        let bytes = serde_json::to_vec(&overlap).unwrap();
        assert!(read_supervised_handles(bytes.as_slice()).is_err());

        let valid = SupervisedHandoff {
            runtime_state: [
                a.as_raw_handle() as usize,
                b.as_raw_handle() as usize,
                c.as_raw_handle() as usize,
            ],
            disk_locks: Vec::new(),
        };
        let bytes = serde_json::to_vec(&valid).unwrap();
        let parsed = read_supervised_handles(bytes.as_slice()).unwrap();
        assert_eq!(parsed.runtime_state, valid.runtime_state);
        assert!(parsed.disk_locks.is_empty());
    }
}
