//! Log file management with rotation for capturing VM console output.

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

#[cfg(windows)]
use std::{
    io::{self, Seek, SeekFrom},
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
};

use microsandbox_utils::private_file;
#[cfg(windows)]
use windows_sys::Win32::Foundation::GENERIC_WRITE;
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    FILE_DISPOSITION_INFO_EX, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_WRITE,
    FILE_READ_ATTRIBUTES, FILE_WRITE_DATA, FileDispositionInfoEx, SetFileInformationByHandle,
};

use crate::RuntimeResult;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Maximum number of rotated log files to keep.
const MAX_ROTATED_FILES: u32 = 3;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// A simple rotating log writer.
///
/// Writes to a log file and rotates when the file exceeds `max_bytes`.
/// Rotated files are renamed with a numeric suffix (e.g., `vm.log.1`).
pub struct RotatingLog {
    /// Path to the current log file.
    path: PathBuf,

    /// Open file handle for writing.
    file: File,

    /// Maximum file size in bytes before rotation.
    max_bytes: u64,
    private: bool,

    /// Bytes written to the current file.
    written: u64,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl RotatingLog {
    /// Create a new rotating log writer.
    ///
    /// The log file is created at `<log_dir>/<prefix>.log`.
    pub fn new(log_dir: &Path, prefix: &str, max_bytes: u64) -> RuntimeResult<Self> {
        private_file::create_private_dir_all(log_dir)?;

        let path = log_dir.join(format!("{prefix}.log"));
        Self::open(path, max_bytes, false)
    }

    pub(super) fn open(path: PathBuf, max_bytes: u64, private: bool) -> RuntimeResult<Self> {
        let file = open_log(&path, private)?;
        let written = file.metadata()?.len();

        Ok(Self {
            path,
            file,
            max_bytes,
            private,
            written,
        })
    }

    pub(super) fn len(&self) -> u64 {
        self.written
    }

    pub(super) fn would_rotate(&self, len: usize) -> bool {
        self.written + len as u64 > self.max_bytes
    }

    /// Write data to the log file, rotating if necessary.
    pub fn write(&mut self, data: &[u8]) -> RuntimeResult<()> {
        if self.would_rotate(data.len()) {
            self.rotate()?;
        }

        self.file.write_all(data)?;
        self.written += data.len() as u64;
        Ok(())
    }

    pub(super) fn append_record(&mut self, data: &[u8]) -> RuntimeResult<()> {
        if let Err(error) = self.file.write_all(data) {
            self.file.set_len(self.written)?;
            return Err(error.into());
        }
        self.written += data.len() as u64;
        Ok(())
    }

    /// Flush the log file.
    pub fn flush(&mut self) -> RuntimeResult<()> {
        self.file.flush()?;
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Methods: Helpers
//--------------------------------------------------------------------------------------------------

impl RotatingLog {
    pub(super) fn rotate(&mut self) -> RuntimeResult<()> {
        self.file.flush()?;

        // Shift the closed segments before renaming the active file.
        for index in (1..=MAX_ROTATED_FILES).rev() {
            let from = self.rotated_path(index);
            if !from.try_exists()? {
                continue;
            }
            let to = self.rotated_path(index + 1);
            #[cfg(windows)]
            if self.private && index == MAX_ROTATED_FILES {
                // Retire the oldest name first so this rename has no open target.
                remove_expired_segment(&to)?;
            }
            fs::rename(&from, &to)?;
        }
        fs::rename(&self.path, self.rotated_path(1))?;

        // Open a fresh log file
        self.file = open_log(&self.path, self.private)?;
        self.written = 0;

        Ok(())
    }

    fn rotated_path(&self, index: u32) -> PathBuf {
        let mut path = self.path.as_os_str().to_owned();
        path.push(format!(".{index}"));
        path.into()
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn open_log(path: &Path, private: bool) -> std::io::Result<File> {
    #[cfg(windows)]
    if !private {
        // Append-only legacy writers still need to inspect the opened handle.
        let file = OpenOptions::new()
            .append(true)
            .create(true)
            .access_mode((FILE_GENERIC_WRITE & !FILE_WRITE_DATA) | FILE_READ_ATTRIBUTES)
            .open(path)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::other("runtime log is not a regular file"));
        }
        return Ok(file);
    }

    #[cfg(windows)]
    let created = private_file::create_new_private(path);
    #[cfg(unix)]
    let created = private_file::create_new_append(path);

    let file = match created {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let mut options = OpenOptions::new();
            #[cfg(unix)]
            options
                .append(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            #[cfg(windows)]
            options
                .write(true)
                .access_mode(GENERIC_WRITE | FILE_READ_ATTRIBUTES)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
            options.open(path)?
        }
        Err(error) => return Err(error),
    };

    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(std::io::Error::other("runtime log is not a regular file"));
    }
    if private {
        private_file::verify_regular_file(&file, &metadata)?;
        private_file::verify(&file)?;
    }
    #[cfg(windows)]
    (&file).seek(SeekFrom::End(0))?;

    Ok(file)
}

#[cfg(windows)]
fn remove_expired_segment(path: &Path) -> io::Result<()> {
    let file = match OpenOptions::new()
        .access_mode(DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };

    // Remove the name when this handle closes. Collectors opened with delete
    // sharing can keep reading the old file after the name is reused.
    let disposition = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    };
    if unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfoEx,
            (&raw const disposition).cast(),
            size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }

    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[cfg(unix)]
    #[test]
    fn new_and_rotated_logs_are_owner_private() {
        for host_umask in [0o000, 0o022, 0o077] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("log_umask_child")
                .arg("--nocapture")
                .env("MSB_TEST_LOG_UMASK", format!("{host_umask:o}"))
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "host umask {host_umask:03o}:\n{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[test]
    fn legacy_exec_log_appends_after_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = RotatingLog::new(dir.path(), "exec", 1024).unwrap();
        log.write(b"first\n").unwrap();
        drop(log);

        let mut resumed = RotatingLog::new(dir.path(), "exec", 1024).unwrap();
        assert_eq!(resumed.len(), 6);
        resumed.write(b"second\n").unwrap();
        assert_eq!(
            fs::read(dir.path().join("exec.log")).unwrap(),
            b"first\nsecond\n"
        );
    }

    #[cfg(windows)]
    #[test]
    fn reopened_private_segment_allows_partial_write_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("exec.v1.jsonl");
        drop(RotatingLog::open(path.clone(), 1024, true).unwrap());

        let mut reopened = RotatingLog::open(path.clone(), 1024, true).unwrap();
        assert_eq!(reopened.len(), 0);
        reopened.file.write_all(b"interrupted bytes").unwrap();
        reopened.file.set_len(reopened.written).unwrap();
        assert_eq!(fs::metadata(path).unwrap().len(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn log_umask_child() {
        let Ok(value) = std::env::var("MSB_TEST_LOG_UMASK") else {
            return;
        };
        let host_umask = u32::from_str_radix(&value, 8).unwrap();
        let previous_umask = unsafe { libc::umask(host_umask as libc::mode_t) };

        let temporary_root = tempfile::tempdir().unwrap();
        let directory = temporary_root.path().join("logs");
        let mut log = RotatingLog::new(&directory, "vm", 1).unwrap();
        log.write(b"a").unwrap();
        log.write(b"b").unwrap();

        for name in ["vm.log", "vm.log.1"] {
            let metadata = fs::metadata(directory.join(name)).unwrap();
            assert_eq!(metadata.permissions().mode() & 0o777, 0o600, "{name}");
        }
        assert_eq!(
            fs::metadata(&directory).unwrap().permissions().mode() & 0o777,
            0o700
        );
        unsafe { libc::umask(previous_umask) };
    }
}
