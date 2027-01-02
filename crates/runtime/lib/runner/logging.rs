//! Log file management with rotation for capturing VM console output.

mod jsonl;
pub(crate) mod stderr;
pub(crate) mod subscriber;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

use microsandbox_utils::private_file;
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_FLAG_OPEN_REPARSE_POINT};

use crate::RuntimeResult;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Per-file limit for runtime.log and runtime.v2.jsonl.
const MAX_FILE_BYTES: u64 = 10 * 1024 * 1024;

/// Number of backups, excluding the active file.
const MAX_ROTATED_FILES: u32 = 4;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum RuntimeWrite {
    Ordinary,
    StartupFailure,
}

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

    /// Bytes written to the current file.
    written: u64,

    /// The open handle is now .1 and creating its replacement needs a retry.
    reopen_pending: bool,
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
        let written = path.metadata().map(|m| m.len()).unwrap_or(0);
        let file = open_log(&path)?;

        Ok(Self {
            path,
            file,
            max_bytes,
            written,
            reopen_pending: false,
        })
    }

    /// Write data to the log file, rotating if necessary.
    pub fn write(&mut self, data: &[u8]) -> RuntimeResult<()> {
        if self.reopen_pending || self.written + data.len() as u64 > self.max_bytes {
            self.rotate()?;
        }

        self.append(data)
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
    // A reader can allow appends but deny renames. Only the final boot
    // diagnostic may exceed the limit. Never retry a partial append.
    fn write_runtime(&mut self, data: &[u8], kind: RuntimeWrite) -> RuntimeResult<()> {
        if (self.reopen_pending || self.written.saturating_add(data.len() as u64) > self.max_bytes)
            && let Err(error) = self.rotate_runtime()
            && kind == RuntimeWrite::Ordinary
        {
            return Err(error);
        }
        self.append(data)
    }

    fn append(&mut self, data: &[u8]) -> RuntimeResult<()> {
        self.file.write_all(data)?;
        self.written += data.len() as u64;
        Ok(())
    }

    fn rotate_runtime(&mut self) -> RuntimeResult<()> {
        if self.reopen_pending {
            return self.rotate();
        }
        // Check delete sharing before shifting any backups. Otherwise a
        // blocked active file leaves a gap and each retry evicts more history.
        #[cfg(windows)]
        let _handles = {
            let mut handles = Vec::new();
            for index in 0..=MAX_ROTATED_FILES {
                let path = if index == 0 {
                    self.path.clone()
                } else {
                    self.path.with_extension(format!("log.{index}"))
                };
                match OpenOptions::new()
                    .access_mode(DELETE)
                    .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                    .open(path)
                {
                    // Do not hold the eviction target open across replacement.
                    Ok(file) if index < MAX_ROTATED_FILES => handles.push(file),
                    Ok(_) => (),
                    Err(error) if index > 0 && error.kind() == std::io::ErrorKind::NotFound => (),
                    Err(error) => return Err(error.into()),
                }
            }
            handles
        };
        #[cfg(unix)]
        for index in 1..=MAX_ROTATED_FILES {
            let path = self.path.with_extension(format!("log.{index}"));
            if path.is_dir() {
                return Err(std::io::Error::other("runtime log backup is a directory").into());
            }
        }
        self.rotate()
    }

    fn rotate(&mut self) -> RuntimeResult<()> {
        // Opening the replacement can fail even though every rename worked.
        // Never shift the same history again when retrying the open.
        if !self.reopen_pending {
            self.move_to_backup()?;
        }
        let file = open_log(&self.path)?;
        self.written = file.metadata()?.len();
        self.file = file;
        self.reopen_pending = false;
        Ok(())
    }

    fn move_to_backup(&mut self) -> RuntimeResult<()> {
        self.file.flush()?;

        // Shift existing rotated files: .log.2 → .log.3, .log.1 → .log.2, etc.
        for i in (1..MAX_ROTATED_FILES).rev() {
            let from = format!("{}.{i}", self.path.display());
            let to = format!("{}.{}", self.path.display(), i + 1);
            if Path::new(&from).exists() {
                fs::rename(&from, &to)?;
            }
        }

        // Rename current log to .log.1
        let rotated = format!("{}.1", self.path.display());
        fs::rename(&self.path, &rotated)?;
        self.reopen_pending = true;

        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn open_log(path: &Path) -> std::io::Result<File> {
    match private_file::create_new_append(path) {
        Ok(file) => Ok(file),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let mut options = OpenOptions::new();
            options.append(true);
            #[cfg(unix)]
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            let file = options.open(path)?;
            if !file.metadata()?.is_file() {
                return Err(std::io::Error::other("runtime log is not a regular file"));
            }
            Ok(file)
        }
        Err(error) => Err(error),
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};

    #[test]
    fn blocked_runtime_rotation_preserves_the_startup_error_and_recovers() {
        let temp = tempfile::tempdir().unwrap();
        let active = temp.path().join("runtime.log");
        let backup = temp.path().join("runtime.log.1");
        let mut log = RotatingLog::new(temp.path(), "runtime", 6).unwrap();
        log.write_runtime(b"first\n", RuntimeWrite::Ordinary)
            .unwrap();

        #[cfg(windows)]
        let reader = {
            fs::write(&backup, b"old\n").unwrap();
            OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .open(&active)
                .unwrap()
        };
        #[cfg(unix)]
        fs::create_dir(&backup).unwrap();

        assert!(
            log.write_runtime(b"next\n", RuntimeWrite::Ordinary)
                .is_err()
        );
        log.write_runtime(b"diagnostic\n", RuntimeWrite::StartupFailure)
            .unwrap();
        assert_eq!(fs::read(&active).unwrap(), b"first\ndiagnostic\n");

        #[cfg(windows)]
        {
            assert_eq!(fs::read(&backup).unwrap(), b"old\n");
            drop(reader);
        }
        #[cfg(unix)]
        fs::remove_dir(&backup).unwrap();

        log.write_runtime(b"last\n", RuntimeWrite::Ordinary)
            .unwrap();
        assert_eq!(fs::read(&active).unwrap(), b"last\n");
        assert_eq!(fs::read(&backup).unwrap(), b"first\ndiagnostic\n");
    }

    #[test]
    fn failed_reopen_retries_without_shifting_history_twice() {
        let temp = tempfile::tempdir().unwrap();
        let active = temp.path().join("runtime.log");
        let backup = temp.path().join("runtime.log.1");
        let mut log = RotatingLog::new(temp.path(), "runtime", 32).unwrap();
        log.write_runtime(b"first\n", RuntimeWrite::Ordinary)
            .unwrap();
        log.move_to_backup().unwrap();

        fs::create_dir(&active).unwrap();
        log.write_runtime(b"diagnostic\n", RuntimeWrite::StartupFailure)
            .unwrap();
        fs::remove_dir(&active).unwrap();
        log.write_runtime(b"last\n", RuntimeWrite::Ordinary)
            .unwrap();

        assert_eq!(fs::read(backup).unwrap(), b"first\ndiagnostic\n");
        assert_eq!(fs::read(active).unwrap(), b"last\n");
        assert!(!temp.path().join("runtime.log.2").exists());
    }

    #[test]
    fn plain_runtime_log_keeps_the_four_newest_backups() {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("logs");
        let mut log = RotatingLog::new(&directory, "runtime", 2).unwrap();
        log.write(b"0\n").unwrap();
        // A follower (or the Windows launcher's stderr) may keep the
        // first file open even after it leaves the retention window.
        let first = File::open(directory.join("runtime.log")).unwrap();
        for id in 1..=6 {
            log.write(format!("{id}\n").as_bytes()).unwrap();
        }

        assert_eq!(std::io::read_to_string(first).unwrap(), "0\n");
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 5);
        assert_eq!(fs::read(directory.join("runtime.log")).unwrap(), b"6\n");
        for index in 1..=4 {
            let path = directory.join(format!("runtime.log.{index}"));
            assert_eq!(
                fs::read_to_string(path).unwrap(),
                format!("{}\n", 6 - index)
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn new_and_rotated_logs_are_owner_private() {
        for host_umask in [0o000, 0o002, 0o022, 0o077] {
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

    #[cfg(unix)]
    #[test]
    fn log_umask_child() {
        let Ok(value) = std::env::var("MSB_TEST_LOG_UMASK") else {
            return;
        };
        let host_umask = u32::from_str_radix(&value, 8).unwrap();
        let previous_umask = unsafe { libc::umask(host_umask as libc::mode_t) };
        use std::os::unix::fs::PermissionsExt;

        let temporary_root = tempfile::tempdir().unwrap();
        let directory = temporary_root.path().join("logs");
        let mut log = RotatingLog::new(&directory, "vm", 1).unwrap();
        log.write(b"a").unwrap();
        log.write(b"b").unwrap();
        let mut jsonl = jsonl::LogFile::open(&directory).unwrap();
        jsonl.write(b"{}\n").unwrap();

        for name in ["vm.log", "vm.log.1", "runtime.v2.jsonl"] {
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
