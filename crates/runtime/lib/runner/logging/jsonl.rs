//! Private, rotating copy of host runtime tracing events.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
#[cfg(windows)]
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
#[cfg(windows)]
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use cap_primitives::fs::{self as cap_fs, OpenOptionsExt as _};
use microsandbox_utils::private_file;
#[cfg(unix)]
use rustix::fs::{RenameFlags, renameat_with};
#[cfg(windows)]
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_RENAME_INFORMATION, FILE_RENAME_POSIX_SEMANTICS, FILE_RENAME_REPLACE_IF_EXISTS,
    FileRenameInformation, FileRenameInformationEx, NtSetInformationFile,
};
#[cfg(windows)]
use windows_sys::Win32::Foundation::{
    GENERIC_READ, GENERIC_WRITE, RtlNtStatusToDosError, STATUS_INVALID_INFO_CLASS,
    STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED,
};
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, GetFileInformationByHandle, READ_CONTROL, WRITE_DAC,
};
#[cfg(windows)]
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

use super::{MAX_FILE_BYTES, MAX_ROTATED_FILES};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const FILE_NAME: &str = "runtime.v2.jsonl";
const PREVIOUS_FILE_NAME: &str = "runtime.v2.jsonl.1";
pub(super) const MAX_EVENT_BYTES: usize = MAX_FILE_BYTES as usize;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

pub(super) struct LogFile {
    directory: File,
    file: File,
    // Byte position after the last complete line in this file. Resets on rotation.
    written: u64,
    // A snapshot is reusable only within this file and this run.
    labels: Vec<u8>,
    label_offset: Option<u64>,
    buffer: Vec<u8>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl LogFile {
    pub(super) fn open(directory: &Path) -> io::Result<Self> {
        private_file::create_private_dir_all(directory)?;
        let directory = open_directory(directory)?;

        let mut file = match Self::create(&directory) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                Self::reopen(&directory, FILE_NAME)?
            }
            Err(error) => return Err(error),
        };

        let length = file.metadata()?.len();
        let mut written = length;
        // A killed VM may leave a partial final row. Scan back one block at a
        // time so an ordinary restart only has to read the last block.
        let mut tail = [0; 4096];
        while written > 0 {
            let start = written.saturating_sub(tail.len() as u64);
            let block = &mut tail[..(written - start) as usize];
            file.seek(SeekFrom::Start(start))?;
            file.read_exact(block)?;
            if let Some(end) = block.iter().rposition(|&byte| byte == b'\n') {
                written = start + end as u64 + 1;
                break;
            }
            written = start;
            if length - written >= MAX_FILE_BYTES {
                return Err(io::Error::other(
                    "runtime JSONL log has an invalid trailing record",
                ));
            }
        }
        if written != length {
            file.set_len(written)?;
            file.seek(SeekFrom::Start(written))?;
        }
        Ok(Self {
            directory,
            file,
            written,
            labels: Vec::new(),
            label_offset: None,
            buffer: Vec::new(),
        })
    }

    fn reopen(directory: &File, name: &str) -> io::Result<File> {
        let mut options = cap_fs::OpenOptions::new();
        options.read(true).write(true);
        options._cap_fs_ext_follow(cap_fs::FollowSymlinks::No);
        #[cfg(unix)]
        options.custom_flags(libc::O_NONBLOCK);
        #[cfg(windows)]
        options.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
        let file = cap_fs::open(directory, Path::new(name), &options)?;
        check_file(&file)?;
        Ok(file)
    }

    fn create(directory: &File) -> io::Result<File> {
        let mut options = cap_fs::OpenOptions::new();
        options.read(true).write(true).create_new(true);
        options._cap_fs_ext_follow(cap_fs::FollowSymlinks::No);
        #[cfg(unix)]
        options.mode(0o600);
        // The parent may grant inheritable read access. Keep the new file
        // exclusive until it has an owner-only ACL.
        #[cfg(windows)]
        options
            .access_mode(GENERIC_READ | GENERIC_WRITE | WRITE_DAC)
            .share_mode(0);
        let file = cap_fs::open(directory, Path::new(FILE_NAME), &options)?;
        private_file::harden(&file, false)?;
        #[cfg(unix)]
        {
            Ok(file)
        }
        #[cfg(windows)]
        {
            let created = file_info(&file)?;
            drop(file);
            Self::reopen_created(directory, &created)
        }
    }

    #[cfg(windows)]
    fn reopen_created(directory: &File, created: &BY_HANDLE_FILE_INFORMATION) -> io::Result<File> {
        // Releasing the exclusive handle allows readers, but also allows a
        // replacement before the shared handle is opened.
        let file = Self::reopen(directory, FILE_NAME)?;
        check_identity(&file, created)?;
        if file.metadata()?.len() != 0 {
            return Err(io::Error::other("new runtime JSONL log is no longer empty"));
        }
        Ok(file)
    }

    pub(super) fn set_labels(&mut self, snapshot: &[u8]) {
        if self.labels != snapshot {
            self.labels.clear();
            self.labels.extend_from_slice(snapshot);
            self.label_offset = None;
        }
    }

    pub(super) fn write(&mut self, record: &[u8]) -> io::Result<()> {
        if self.labels.is_empty() {
            return self.write_unlabeled(record);
        }

        // The formatter already escaped and serialized the fields. Add the
        // reference without parsing them or changing their numeric types.
        let Some(fields) = record.strip_prefix(b"{") else {
            return Err(io::Error::other("expected a runtime JSON object"));
        };
        // Reuse the same buffer for ordinary events. Only encode the
        // snapshot again after a label change, restart or rotation.
        let mut bytes = std::mem::take(&mut self.buffer);
        bytes.clear();
        self.write_header(&mut bytes, self.label_offset, self.written, fields)?;
        if self.written + (bytes.len() + fields.len()) as u64 > MAX_FILE_BYTES {
            bytes.clear();
            self.write_header(&mut bytes, None, 0, fields)?;
            // A very large event may fit only without its snapshot.
            if bytes.len() + fields.len() > MAX_EVENT_BYTES {
                self.buffer = bytes;
                return self.write_unlabeled(record);
            }
            self.start_file()?;
        }

        bytes.extend_from_slice(fields);
        let start = self.written;
        self.append(&bytes)?;
        self.label_offset.get_or_insert(start);
        self.buffer = bytes;
        Ok(())
    }

    fn write_header(
        &self,
        bytes: &mut Vec<u8>,
        previous: Option<u64>,
        start: u64,
        fields: &[u8],
    ) -> io::Result<()> {
        if previous.is_none() {
            bytes.extend_from_slice(&self.labels);
        }
        write!(bytes, "{{\"label_offset\":{}", previous.unwrap_or(start))?;
        if !fields.starts_with(b"}") {
            bytes.push(b',');
        }
        Ok(())
    }

    fn write_unlabeled(&mut self, record: &[u8]) -> io::Result<()> {
        if self.written + record.len() as u64 > MAX_FILE_BYTES {
            self.start_file()?;
        }
        self.append(record)
    }

    fn start_file(&mut self) -> io::Result<()> {
        self.rotate()?;
        self.file = Self::create(&self.directory)?;
        self.written = 0;
        self.label_offset = None;
        Ok(())
    }

    fn append(&mut self, bytes: &[u8]) -> io::Result<()> {
        if let Err(error) = self.file.write_all(bytes) {
            let _ = self.file.set_len(self.written);
            return Err(error);
        }
        self.written += bytes.len() as u64;
        Ok(())
    }

    fn shift_backups(&self) -> io::Result<()> {
        for i in (1..MAX_ROTATED_FILES).rev() {
            let from = format!("{FILE_NAME}.{i}");
            let to = format!("{FILE_NAME}.{}", i + 1);
            #[cfg(unix)]
            let source = Self::reopen(&self.directory, &from);
            #[cfg(windows)]
            let source = self.open_for_rename(&from);
            let source = match source {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };

            #[cfg(unix)]
            {
                drop(source);
                cap_fs::rename(
                    &self.directory,
                    Path::new(&from),
                    &self.directory,
                    Path::new(&to),
                )?;
            }
            #[cfg(windows)]
            self.rename(&source, &to)?;
        }
        Ok(())
    }

    #[cfg(unix)]
    fn rotate(&self) -> io::Result<()> {
        self.check_active(FILE_NAME)?;
        self.publish_rotation()
    }

    #[cfg(unix)]
    fn check_active(&self, name: &str) -> io::Result<()> {
        let current = Self::reopen(&self.directory, name)?.metadata()?;
        let active = self.file.metadata()?;
        if (current.dev(), current.ino()) != (active.dev(), active.ino()) {
            return Err(io::Error::other("runtime JSONL log was replaced"));
        }
        Ok(())
    }

    #[cfg(unix)]
    fn publish_rotation(&self) -> io::Result<()> {
        // A Unix rename takes a name, not a file descriptor. Check the file
        // actually moved before allowing it to replace the previous log.
        let directory = &self.directory;
        let pending = format!(".{FILE_NAME}.rotating-{:032x}", rand::random::<u128>());
        renameat_with(
            directory,
            FILE_NAME,
            directory,
            &pending,
            RenameFlags::NOREPLACE,
        )?;
        let result = self.check_active(&pending).and_then(|()| {
            self.shift_backups()?;
            cap_fs::rename(
                directory,
                Path::new(&pending),
                directory,
                Path::new(PREVIOUS_FILE_NAME),
            )
        });
        if result.is_err() {
            // Restore only into a vacant slot. Never overwrite a concurrent
            // creator if the active name was claimed during rotation.
            let _ = renameat_with(
                directory,
                &pending,
                directory,
                FILE_NAME,
                RenameFlags::NOREPLACE,
            );
        }
        result
    }

    #[cfg(windows)]
    fn rotate(&self) -> io::Result<()> {
        let current = self.open_for_rename(FILE_NAME)?;
        check_identity(&current, &file_info(&self.file)?)?;
        self.shift_backups()?;
        self.rename(&current, PREVIOUS_FILE_NAME)
    }

    #[cfg(windows)]
    fn open_for_rename(&self, name: &str) -> io::Result<File> {
        let mut options = cap_fs::OpenOptions::new();
        options._cap_fs_ext_follow(cap_fs::FollowSymlinks::No);
        options
            .access_mode(DELETE | FILE_READ_ATTRIBUTES | READ_CONTROL)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
        let file = cap_fs::open(&self.directory, Path::new(name), &options)?;
        check_file(&file)?;
        Ok(file)
    }

    #[cfg(windows)]
    fn rename(&self, current: &File, destination: &str) -> io::Result<()> {
        // cap_fs::rename reconstructs absolute paths on Windows. Keep both
        // the source and destination tied to the verified handles instead.
        let name: Vec<u16> = destination.encode_utf16().collect();
        let name_bytes = std::mem::size_of_val(name.as_slice());
        let length = std::mem::offset_of!(FILE_RENAME_INFORMATION, FileName) + name_bytes;
        let mut buffer = vec![0usize; length.div_ceil(size_of::<usize>())];
        let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
        let mut status = IO_STATUS_BLOCK::default();
        // SAFETY: the word-aligned buffer holds the header and the counted
        // UTF-16 name. Both handles remain open for the synchronous rename.
        unsafe {
            // A log reader can still hold the oldest backup open. POSIX
            // replacement lets that reader finish without blocking eviction.
            (*info).Anonymous.Flags = FILE_RENAME_REPLACE_IF_EXISTS | FILE_RENAME_POSIX_SEMANTICS;
            (*info).RootDirectory = self.directory.as_raw_handle();
            (*info).FileNameLength = name_bytes as u32;
            (&raw mut (*info).FileName)
                .cast::<u16>()
                .copy_from_nonoverlapping(name.as_ptr(), name.len());
            let mut result = NtSetInformationFile(
                current.as_raw_handle(),
                &mut status,
                info.cast(),
                length as u32,
                FileRenameInformationEx,
            );
            // Keep the original handle-relative rename on filesystems that
            // lack extended rename support. Never retry a permission failure.
            if matches!(
                result,
                STATUS_INVALID_INFO_CLASS | STATUS_INVALID_PARAMETER | STATUS_NOT_SUPPORTED
            ) {
                (*info).Anonymous.Flags = 0;
                (*info).Anonymous.ReplaceIfExists = true;
                result = NtSetInformationFile(
                    current.as_raw_handle(),
                    &mut status,
                    info.cast(),
                    length as u32,
                    FileRenameInformation,
                );
            }
            if result < 0 {
                return Err(io::Error::from_raw_os_error(
                    RtlNtStatusToDosError(result) as i32
                ));
            }
        }
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn open_directory(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    options
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW);
    #[cfg(windows)]
    options
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
    let directory = options.open(path)?;
    private_file::verify_publication_parent(&directory)?;
    Ok(directory)
}

#[cfg(windows)]
fn file_info(file: &File) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle belongs to the open file and info is writable.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info)
}

#[cfg(windows)]
fn check_identity(file: &File, expected: &BY_HANDLE_FILE_INFORMATION) -> io::Result<()> {
    let actual = file_info(file)?;
    if actual.dwVolumeSerialNumber != expected.dwVolumeSerialNumber
        || actual.nFileIndexHigh != expected.nFileIndexHigh
        || actual.nFileIndexLow != expected.nFileIndexLow
    {
        return Err(io::Error::other("runtime JSONL log was replaced"));
    }
    Ok(())
}

fn check_file(file: &File) -> io::Result<()> {
    let metadata = file.metadata()?;
    #[cfg(unix)]
    let single_link = metadata.nlink() == 1;
    #[cfg(windows)]
    let single_link = file_info(file)?.nNumberOfLinks == 1
        && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0;
    if !metadata.is_file() || !single_link {
        return Err(io::Error::other(
            "runtime JSONL log is not a single-link regular file",
        ));
    }
    private_file::verify(file)
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::{PermissionsExt, symlink};

    use serde_json::{Value, json};

    use super::*;

    #[test]
    fn new_log_does_not_append_to_or_rotate_experimental_files() {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("logs");
        private_file::create_private_dir_all(&directory).unwrap();
        let original = directory.join("runtime.v1.jsonl");
        let backup = directory.join("runtime.v1.jsonl.1");
        fs::write(&original, b"experimental log\n").unwrap();
        fs::write(&backup, b"experimental backup\n").unwrap();

        let mut log = LogFile::open(&directory).unwrap();
        log.write(b"{}\n").unwrap();
        log.start_file().unwrap();

        assert_eq!(fs::read(original).unwrap(), b"experimental log\n");
        assert_eq!(fs::read(backup).unwrap(), b"experimental backup\n");
        assert_eq!(
            fs::read(directory.join(PREVIOUS_FILE_NAME)).unwrap(),
            b"{}\n"
        );
    }

    #[test]
    fn label_offsets_survive_eviction_and_restart_in_the_same_file() {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("logs");
        let active = directory.join(FILE_NAME);
        let labels = "{\"labels\":{\"team\":\"café\"}}\n".as_bytes();
        let event = b"{\"fields\":{\"elapsed_us\":123}}\n";
        let mut log = LogFile::open(&directory).unwrap();
        log.set_labels(labels);
        log.write(event).unwrap();
        log.write(event).unwrap();

        // Leave room for the raw event but not its offset. The new file
        // must contain its own snapshot even though the labels didn't change.
        log.written = MAX_FILE_BYTES - event.len() as u64;
        log.write(event).unwrap();
        log.write(event).unwrap();
        drop(log);
        fs::remove_file(directory.join(PREVIOUS_FILE_NAME)).unwrap();

        let restart = active.metadata().unwrap().len();
        let mut log = LogFile::open(&directory).unwrap();
        log.set_labels(labels);
        log.write(event).unwrap();
        let changed = log.written;
        log.set_labels(b"{\"labels\":{}}\n");
        log.write(event).unwrap();
        log.write(event).unwrap();

        let bytes = fs::read(active).unwrap();
        let records = bytes
            .split_inclusive(|&b| b == b'\n')
            .map(|line| serde_json::from_slice::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(records.len(), 8);
        assert_eq!(records[0], json!({"labels":{"team":"café"}}));
        assert_eq!(records[3], records[0]);
        assert_eq!(records[5], json!({"labels":{}}));
        for (index, offset) in [(1, 0), (2, 0), (4, restart), (6, changed), (7, changed)] {
            let row = &records[index];
            assert_eq!(row["fields"]["elapsed_us"], 123);
            assert_eq!(row["label_offset"], offset);
            let line = bytes[offset as usize..]
                .split(|&b| b == b'\n')
                .next()
                .unwrap();
            let snapshot: Value = serde_json::from_slice(line).unwrap();
            let expected = if index < 6 { &records[0] } else { &records[5] };
            assert_eq!(&snapshot, expected);
        }
    }

    #[test]
    fn a_new_snapshot_and_its_event_rotate_together() {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("logs");
        let mut log = LogFile::open(&directory).unwrap();
        log.set_labels(b"{\"labels\":{}}\n");
        log.write(b"{\"id\":1}\n").unwrap();
        let before = fs::read(directory.join(FILE_NAME)).unwrap();

        log.written = MAX_FILE_BYTES - 30;
        log.set_labels(b"{\"labels\":{\"team\":\"ops\"}}\n");
        log.write(b"{\"id\":2}\n").unwrap();

        assert_eq!(
            fs::read(directory.join(PREVIOUS_FILE_NAME)).unwrap(),
            before
        );
        assert_eq!(
            fs::read(directory.join(FILE_NAME)).unwrap(),
            b"{\"labels\":{\"team\":\"ops\"}}\n{\"label_offset\":0,\"id\":2}\n"
        );
    }

    #[test]
    fn snapshot_overflow_preserves_the_event_without_a_dangling_reference() {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("logs");
        let mut log = LogFile::open(&directory).unwrap();
        log.set_labels(b"{\"labels\":{\"team\":\"ops\"}}\n");
        let mut event = b"{\"message\":\"".to_vec();
        event.resize(MAX_EVENT_BYTES - 3, b'a');
        event.extend_from_slice(b"\"}\n");
        log.write(&event).unwrap();
        log.write(b"{\"id\":2}\n").unwrap();

        assert_eq!(fs::read(directory.join(PREVIOUS_FILE_NAME)).unwrap(), event);
        assert_eq!(
            fs::read(directory.join(FILE_NAME)).unwrap(),
            b"{\"labels\":{\"team\":\"ops\"}}\n{\"label_offset\":0,\"id\":2}\n"
        );
    }

    #[test]
    fn reopen_recovers_incomplete_record_and_rotation_keeps_complete_lines() {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("logs");
        let first = b"{\"fields\":{}}\n";
        let second = "{\"fields\":{\"message\":\"café\"}}\n".as_bytes();
        let mut file = LogFile::open(&directory).unwrap();
        file.write(first).unwrap();
        file.file.write_all(b"{\"partial").unwrap();
        drop(file);

        let mut file = LogFile::open(&directory).unwrap();
        assert_eq!(file.written, first.len() as u64);
        file.write(second).unwrap();
        assert_eq!(file.written, (first.len() + second.len()) as u64);
        assert_eq!(
            fs::read(directory.join(FILE_NAME)).unwrap(),
            [first.as_slice(), second].concat()
        );

        file.written = MAX_FILE_BYTES;
        file.write(second).unwrap();
        assert_eq!(file.written, second.len() as u64);
        assert_eq!(fs::read(directory.join(FILE_NAME)).unwrap(), second);
        assert_eq!(
            fs::read(directory.join(PREVIOUS_FILE_NAME)).unwrap(),
            [first.as_slice(), second].concat()
        );

        file.written = MAX_FILE_BYTES;
        file.write(first).unwrap();
        assert_eq!(fs::read(directory.join(FILE_NAME)).unwrap(), first);
        assert_eq!(
            fs::read(directory.join(PREVIOUS_FILE_NAME)).unwrap(),
            second
        );
    }

    #[test]
    fn rotation_keeps_the_four_newest_backups_across_restarts() {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("logs");
        let mut file = LogFile::open(&directory).unwrap();
        file.write(b"0\n").unwrap();
        let reader = File::open(directory.join(FILE_NAME)).unwrap();

        for id in 1..=6 {
            file.written = MAX_FILE_BYTES;
            file.write(format!("{id}\n").as_bytes()).unwrap();
            drop(file);
            file = LogFile::open(&directory).unwrap();
        }

        assert_eq!(io::read_to_string(reader).unwrap(), "0\n");
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 5);
        assert_eq!(fs::read(directory.join(FILE_NAME)).unwrap(), b"6\n");
        for index in 1..=4 {
            let path = directory.join(format!("{FILE_NAME}.{index}"));
            assert_eq!(
                fs::read_to_string(path).unwrap(),
                format!("{}\n", 6 - index)
            );
        }
    }

    #[test]
    fn unsafe_backup_stops_rotation_without_replacing_the_active_log() {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("logs");
        let mut file = LogFile::open(&directory).unwrap();
        file.write(b"1\n").unwrap();
        let target = temp.path().join("target");
        fs::write(&target, b"original\n").unwrap();
        fs::hard_link(&target, directory.join(PREVIOUS_FILE_NAME)).unwrap();

        file.written = MAX_FILE_BYTES;
        assert!(file.write(b"2\n").is_err());
        assert_eq!(fs::read(directory.join(FILE_NAME)).unwrap(), b"1\n");
        assert_eq!(fs::read(target).unwrap(), b"original\n");
        assert_eq!(fs::read_dir(directory).unwrap().count(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn rotation_stays_in_the_original_directory_after_a_symlink_swap() {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("logs");
        let moved = temp.path().join("moved");
        let other = temp.path().join("other");
        let mut file = LogFile::open(&directory).unwrap();
        file.write(b"1\n").unwrap();
        fs::create_dir(&other).unwrap();
        fs::write(other.join(FILE_NAME), b"other active\n").unwrap();
        fs::write(other.join(PREVIOUS_FILE_NAME), b"other previous\n").unwrap();

        fs::rename(&directory, &moved).unwrap();
        symlink(&other, &directory).unwrap();
        file.written = MAX_FILE_BYTES;
        file.write(b"2\n").unwrap();
        file.written = MAX_FILE_BYTES;
        file.write(b"3\n").unwrap();

        assert_eq!(fs::read(other.join(FILE_NAME)).unwrap(), b"other active\n");
        assert_eq!(
            fs::read(other.join(PREVIOUS_FILE_NAME)).unwrap(),
            b"other previous\n"
        );
        assert!(!other.join(format!("{FILE_NAME}.2")).exists());
        assert_eq!(
            fs::read(moved.join(format!("{FILE_NAME}.2"))).unwrap(),
            b"1\n"
        );
        assert_eq!(fs::read(moved.join(PREVIOUS_FILE_NAME)).unwrap(), b"2\n");
        assert_eq!(fs::read(moved.join(FILE_NAME)).unwrap(), b"3\n");
    }

    #[test]
    fn rotation_rejects_a_replaced_active_file() {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("logs");
        let active = directory.join(FILE_NAME);
        let previous = directory.join(PREVIOUS_FILE_NAME);
        let moved = directory.join("moved");
        let mut file = LogFile::open(&directory).unwrap();
        file.write(b"1\n").unwrap();
        fs::write(&previous, b"previous\n").unwrap();

        fs::rename(&active, &moved).unwrap();
        LogFile::open(&directory).unwrap().write(b"2\n").unwrap();
        file.written = MAX_FILE_BYTES;
        assert!(file.write(b"3\n").is_err());

        assert_eq!(fs::read(moved).unwrap(), b"1\n");
        assert_eq!(fs::read(active).unwrap(), b"2\n");
        assert_eq!(fs::read(previous).unwrap(), b"previous\n");
    }

    #[cfg(unix)]
    #[test]
    fn a_swap_after_the_rotation_check_preserves_both_log_names() {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("logs");
        let mut log = LogFile::open(&directory).unwrap();
        log.write(b"1\n").unwrap();
        let previous = directory.join(PREVIOUS_FILE_NAME);
        fs::write(&previous, b"previous\n").unwrap();

        log.check_active(FILE_NAME).unwrap();
        let active = directory.join(FILE_NAME);
        fs::rename(&active, directory.join("original")).unwrap();
        LogFile::open(&directory).unwrap().write(b"2\n").unwrap();
        assert!(log.publish_rotation().is_err());

        assert_eq!(fs::read(active).unwrap(), b"2\n");
        assert_eq!(fs::read(previous).unwrap(), b"previous\n");
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 3);
    }

    #[cfg(windows)]
    #[test]
    fn shared_reopen_rejects_a_replacement_even_when_empty() {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("logs");
        let log = LogFile::open(&directory).unwrap();
        let created = file_info(&log.file).unwrap();
        let active = directory.join(FILE_NAME);
        fs::rename(&active, directory.join("original")).unwrap();
        drop(LogFile::open(&directory).unwrap());

        assert!(LogFile::reopen_created(&log.directory, &created).is_err());
        assert_eq!(fs::metadata(active).unwrap().len(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn existing_shared_log_directory_is_left_untouched() {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("logs");
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o775)).unwrap();

        assert!(LogFile::open(&directory).is_err());
        assert!(!directory.join(FILE_NAME).exists());
        assert_eq!(fs::metadata(directory).unwrap().mode() & 0o777, 0o775);
    }

    #[cfg(unix)]
    #[test]
    fn a_link_at_the_mirror_path_leaves_its_target_intact() {
        let temp = tempfile::tempdir().unwrap();
        let target = temp.path().join("target");
        private_file::create_new(&target)
            .unwrap()
            .write_all(b"original\n")
            .unwrap();
        let path = temp.path().join(FILE_NAME);

        symlink(&target, &path).unwrap();
        assert!(LogFile::open(temp.path()).is_err());
        fs::remove_file(&path).unwrap();

        fs::hard_link(&target, &path).unwrap();
        assert!(LogFile::open(temp.path()).is_err());
        assert_eq!(fs::read(target).unwrap(), b"original\n");
    }
}
