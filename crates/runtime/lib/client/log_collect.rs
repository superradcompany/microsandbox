//! Host-only collection and retention for the supervised log spool.

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::Path,
};
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

#[cfg(unix)]
use super::log_spool::LOG_SPOOL_FILE;
use super::log_spool::{LogEntry, LogSpoolReader, LogStream};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const MAX_FILE_BYTES: u64 = 10 * 1024 * 1024;
const CURSOR_FILE: &str = "logs.cursor";

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Drain prepared per-boot spools for one supervised sandbox. Call only with host authority.
/// A crash after output persistence but before cursor publication may replay output; it
/// never advances a cursor past output that has not been persisted (at-least-once collection).
#[cfg(unix)]
pub fn collect_sandbox(sandbox: &Path) -> io::Result<()> {
    let runtime = sandbox.join("runtime");
    crate::checkpoint::layout::require_ready(&runtime).map_err(io::Error::other)?;
    // Legacy-only enumeration. Detached histories are boot-keyed and must be selected from
    // current catalog lineage ownership, never discovered by a possibly reused sandbox name.
    let root = sandbox.join("supervised-runs");
    crate::checkpoint::layout::real_directory(&root, false).map_err(io::Error::other)?;
    for entry in fs::read_dir(&root)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if name.len() != 32
            || !name
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            continue;
        }
        let mut boot = [0; 16];
        hex::decode_to_slice(name, &mut boot).map_err(io::Error::other)?;
        collect_sandbox_boot(sandbox, &boot)?;
    }
    Ok(())
}

/// Drain one explicitly selected boot. The caller holds transition ownership and must
/// revalidate its current sandbox ID, lineage and boot association in the catalog under that
/// guard. A name or a historical boot directory alone does not authorize the output target.
pub fn collect_sandbox_boot(sandbox: &Path, boot: &[u8; 16]) -> io::Result<()> {
    let runtime = sandbox.join("runtime");
    let directory = super::runtime_capability::runtime_state_directory(&runtime, boot, false)
        .map_err(io::Error::other)?;
    let logs = sandbox.join("logs");
    crate::checkpoint::layout::real_directory(&logs, true).map_err(io::Error::other)?;
    #[cfg(target_os = "linux")]
    match fs::symlink_metadata(directory.join(super::handle_recovery::MANIFEST_FILE)) {
        Ok(_) => return collect_recoverable(&runtime, &directory, &logs, boot),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    #[cfg(windows)]
    let (_evidence_pin, _output_pin) = (
        crate::checkpoint::migration::pin_spool_parent(&directory)?,
        crate::checkpoint::migration::pin_spool_parent(&logs)?,
    );
    #[cfg(windows)]
    let reader = LogSpoolReader::recover_windows(
        &directory,
        boot,
        super::log_spool::SpoolIdentity::load(&directory, boot)?,
    )?;
    #[cfg(unix)]
    let reader = match LogSpoolReader::open(&directory.join(LOG_SPOOL_FILE), boot) {
        Ok(reader) => reader,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    collect_boot(&directory, &logs, boot, &reader)
}

#[cfg(target_os = "linux")]
fn collect_recoverable(
    runtime: &Path,
    directory: &Path,
    logs: &Path,
    boot: &[u8; 16],
) -> io::Result<()> {
    let closed = directory.join("logs.collected");
    match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(&closed)
    {
        Ok(mut file) => {
            let metadata = file.metadata()?;
            if !metadata.is_file()
                || metadata.len() != 16
                || metadata.nlink() != 1
                || metadata.mode() & 0o077 != 0
            {
                return Err(io::Error::other("invalid terminal log marker"));
            }
            let mut recorded = [0; 16];
            file.read_exact(&mut recorded)?;
            if &recorded != boot {
                return Err(io::Error::other("wrong terminal log boot"));
            }
            super::handle_recovery::forget(boot)?;
            return Ok(());
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    // A process-birth check is independent of endpoint availability. Losing the
    // recovery service never proves process death or authorizes fresh backing.
    let gone = super::handle_recovery::producer_gone(runtime, boot)?;
    match super::handle_recovery::recover(runtime, boot) {
        Ok(reader) => {
            collect_boot(directory, logs, boot, &reader)?;
            if gone && !reader.terminal_publication_complete()? {
                // A dead writer cannot finish a torn publication. Preserve all
                // committed output, then report the unknown tail before retiring
                // the last retained handle; never silently mark it collected.
                record_unknown_tail(runtime, boot, "incomplete_publication")?;
            }
        }
        Err(error)
            if gone
                && matches!(
                    error.raw_os_error(),
                    Some(libc::ENOENT | libc::ECONNREFUSED)
                ) =>
        {
            record_lost_ring(runtime, boot)?;
        }
        Err(error) => return Err(error),
    }
    if gone {
        let temporary = directory.join("logs.collected.next");
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&temporary)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.nlink() != 1 || metadata.mode() & 0o077 != 0 {
            return Err(io::Error::other("invalid terminal log staging file"));
        }
        file.set_len(0)?;
        file.write_all(boot)?;
        file.sync_all()?;
        fs::rename(temporary, closed)?;
        File::open(directory)?.sync_all()?;
        super::handle_recovery::forget(boot)?;
    }
    Ok(())
}

/// Collect an explicitly retained or recovered ring, without reopening a runtime
/// path for its backing. The host supplies the expected boot identity; a runtime
/// must never choose the output directory or the cursor being advanced.
#[cfg(target_os = "linux")]
pub fn collect_retained(
    runtime: &Path,
    boot: &[u8; 16],
    reader: &LogSpoolReader,
) -> io::Result<()> {
    let directory = super::runtime_capability::runtime_state_directory(runtime, boot, false)
        .map_err(io::Error::other)?;
    let sandbox = crate::checkpoint::layout::host_root(runtime).map_err(io::Error::other)?;
    let logs = sandbox.join("logs");
    crate::checkpoint::layout::real_directory(&logs, true).map_err(io::Error::other)?;
    // Revalidate the expected boot, not just the identity supplied by whoever
    // originally adopted this descriptor. A swapped ring cannot advance a cursor.
    let reader = LogSpoolReader::adopt_sealed(reader.try_clone_file()?, boot)?;
    collect_boot(&directory, &logs, boot, &reader)
}

/// Record irrecoverable ring loss after the owner has proved the old runtime is
/// terminal and no retained handle remains. A connection error or timeout alone
/// is not that proof. This is host recovery, not a runtime-reported event.
///
/// Unlike overwrite gaps, total ring loss has no trustworthy final sequence.
/// The marker therefore reports an unknown range after the persisted cursor.
#[cfg(target_os = "linux")]
pub fn record_lost_ring(runtime: &Path, boot: &[u8; 16]) -> io::Result<()> {
    record_unknown_tail(runtime, boot, "ring_lost")
}

#[cfg(target_os = "linux")]
fn record_unknown_tail(runtime: &Path, boot: &[u8; 16], reason: &str) -> io::Result<()> {
    let directory = super::runtime_capability::runtime_state_directory(runtime, boot, false)
        .map_err(io::Error::other)?;
    let sandbox = crate::checkpoint::layout::host_root(runtime).map_err(io::Error::other)?;
    let logs = sandbox.join("logs");
    crate::checkpoint::layout::real_directory(&logs, true).map_err(io::Error::other)?;
    let lock =
        microsandbox_utils::process_lock::open_lock_file(&directory.join("logs.collect.lock"))?;
    microsandbox_utils::process_lock::lock_exclusive(&lock)?;
    let marker = directory.join("logs.lost");
    match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(&marker)
    {
        Ok(mut file) => {
            let metadata = file.metadata()?;
            if !metadata.is_file()
                || metadata.len() != 16
                || metadata.nlink() != 1
                || metadata.mode() & 0o077 != 0
            {
                return Err(io::Error::other("invalid log loss marker"));
            }
            let mut recorded = [0; 16];
            file.read_exact(&mut recorded)?;
            if &recorded != boot {
                return Err(io::Error::other("invalid log loss identity"));
            }
            return Ok(());
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let after = read_cursor(&directory.join(CURSOR_FILE), boot)?;
    let name = hex::encode(boot);
    let cause = match reason {
        "ring_lost" => "all ring holders exited",
        "incomplete_publication" => "producer exited during publication",
        _ => return Err(io::Error::other("invalid log gap reason")),
    };
    let message = format!(
        "microsandbox log gap: uncollected output after record {after} may be lost ({cause}); final sequence unknown, boot {name}\n"
    );
    let mut exec = serde_json::to_vec(&serde_json::json!({
        "t": chrono::Utc::now().to_rfc3339(), "s": "system", "d": message,
        "e": "log.gap", "reason": reason, "after": after,
        "last": null, "boot": name
    }))
    .map_err(io::Error::other)?;
    exec.push(b'\n');
    append(&logs, LogStream::Exec, &exec)?;
    append(&logs, LogStream::Runtime, message.as_bytes())?;
    append(&logs, LogStream::Kernel, message.as_bytes())?;
    sync_outputs(&logs)?;

    // Publish the loss marker only after output is durable. Interrupted recovery
    // may repeat a warning, but must never suppress a warning not yet persisted.
    let temporary = directory.join("logs.lost.next");
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(&temporary)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.nlink() != 1 || metadata.mode() & 0o077 != 0 {
        return Err(io::Error::other("invalid log loss staging file"));
    }
    file.set_len(0)?;
    file.write_all(boot)?;
    file.sync_all()?;
    fs::rename(temporary, marker)?;
    File::open(directory)?.sync_all()
}

fn collect_boot(
    directory: &Path,
    logs: &Path,
    boot: &[u8; 16],
    reader: &LogSpoolReader,
) -> io::Result<()> {
    let name = hex::encode(boot);
    // The normal collector and terminal cleanup can overlap. The host-only
    // lock serializes output + cursor publication; the runtime never owns it.
    let lock =
        microsandbox_utils::process_lock::open_lock_file(&directory.join("logs.collect.lock"))?;
    microsandbox_utils::process_lock::lock_exclusive(&lock)?;
    let cursor_path = directory.join(CURSOR_FILE);
    let after = read_cursor(&cursor_path, boot)?;
    let entries = reader.read_after(after)?;
    if entries.is_empty() {
        return Ok(());
    }
    let mut last = after;
    for entry in entries {
        match entry {
            LogEntry::Data {
                sequence,
                stream,
                bytes,
            } => {
                append(logs, stream, &bytes)?;
                last = sequence;
            }
            LogEntry::Gap { first, last: end } => {
                let message = format!(
                    "microsandbox log gap: records {first}..={end} unavailable (buffer overwrite or incomplete record), boot {name}\n"
                );
                // Missing records may belong to any stream; make loss visible to
                // every reader, preserving valid JSON Lines for exec logs.
                let mut exec = serde_json::to_vec(&serde_json::json!({
                    "t": chrono::Utc::now().to_rfc3339(), "s": "system", "d": message,
                    "e": "log.gap", "first": first, "last": end, "boot": name
                }))
                .map_err(io::Error::other)?;
                exec.push(b'\n');
                append(logs, LogStream::Exec, &exec)?;
                append(logs, LogStream::Runtime, message.as_bytes())?;
                append(logs, LogStream::Kernel, message.as_bytes())?;
                last = end;
            }
        }
    }
    sync_outputs(logs)?;
    publish_cursor(directory, &cursor_path, boot, last)
}

#[cfg(unix)]
fn publish_cursor(
    directory: &Path,
    cursor_path: &Path,
    boot: &[u8; 16],
    last: u64,
) -> io::Result<()> {
    // All output files are synced before this atomic cursor publication. A
    // restart may duplicate the last batch, but cannot silently skip it.
    // Reuse one staging name under the collector lock, so crashes cannot
    // accumulate an unbounded set of abandoned temporary cursor files.
    let temporary = directory.join("logs.cursor.next");
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temporary)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.nlink() != 1 || metadata.mode() & 0o077 != 0 {
        return Err(io::Error::other("invalid log cursor staging file"));
    }
    file.set_len(0)?;
    file.write_all(boot)?;
    file.write_all(&last.to_le_bytes())?;
    file.write_all(&(!last).to_le_bytes())?;
    file.sync_all()?;
    fs::rename(&temporary, cursor_path)?;
    File::open(directory)?.sync_all()?;
    Ok(())
}

#[cfg(windows)]
fn publish_cursor(
    directory: &Path,
    destination: &Path,
    boot: &[u8; 16],
    last: u64,
) -> io::Result<()> {
    // Replace only after the output streams are flushed. A crash before publication
    // may duplicate a batch but must never acknowledge output that wasn't collected.
    let staging = directory.join("logs.cursor.next");
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&staging)?;
    validate_output(&file)?;
    file.set_len(0)?;
    file.write_all(boot)?;
    file.write_all(&last.to_le_bytes())?;
    file.write_all(&(!last).to_le_bytes())?;
    file.sync_all()?;
    drop(file);
    crate::checkpoint::replace_file(&staging, destination)
}

fn sync_outputs(logs: &Path) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    let pinned = pin_output_directory(logs)?;
    #[cfg(target_os = "linux")]
    let logs = pinned.1.as_path();
    for prefix in ["exec", "runtime", "kernel"] {
        let mut options = OpenOptions::new();
        #[cfg(unix)]
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
        #[cfg(windows)]
        options
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        let output = options.write(true).open(logs.join(format!("{prefix}.log")));
        match output {
            Ok(file) => {
                validate_output(&file)?;
                file.sync_data()?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    #[cfg(unix)]
    File::open(logs)?.sync_all()?;
    Ok(())
}

fn read_cursor(path: &Path, boot: &[u8; 16]) -> io::Result<u64> {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    #[cfg(windows)]
    options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    let mut file = match options.read(true).open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error),
    };
    #[cfg(windows)]
    validate_output(&file)?;
    if !file.metadata()?.is_file() || file.metadata()?.len() != 32 {
        return Err(io::Error::other("invalid log cursor"));
    }
    let mut bytes = [0; 32];
    file.read_exact(&mut bytes)?;
    let cursor = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
    if &bytes[..16] != boot || bytes[24..] != (!cursor).to_le_bytes() {
        return Err(io::Error::other("invalid log cursor identity"));
    }
    Ok(cursor)
}

fn append(directory: &Path, stream: LogStream, bytes: &[u8]) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    let pinned = pin_output_directory(directory)?;
    #[cfg(target_os = "linux")]
    let directory = pinned.1.as_path();
    append_pinned(directory, stream, bytes)
}

/// The catalog-selected sandbox parent is host-owned. Pin its one runtime-writable child
/// before any leaf operation: checking `logs` and then reopening it by name is raceable by
/// a jailed process that can rename entries in its execution root. The proc path here names
/// our retained host descriptor, not a string supplied by that process.
#[cfg(target_os = "linux")]
fn pin_output_directory(directory: &Path) -> io::Result<(File, std::path::PathBuf)> {
    use std::os::fd::AsRawFd;
    let pin = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(directory)?;
    let path = std::path::PathBuf::from(format!("/proc/self/fd/{}", pin.as_raw_fd()));
    Ok((pin, path))
}

#[cfg(windows)]
fn validate_output(file: &File) -> io::Result<()> {
    super::windows_log_mapping::verify_leaf(file)
}

#[cfg(unix)]
fn validate_output(file: &File) -> io::Result<()> {
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.nlink() != 1 || metadata.uid() != unsafe { libc::geteuid() }
    {
        return Err(io::Error::other("invalid or aliased log output"));
    }
    Ok(())
}

fn append_pinned(directory: &Path, stream: LogStream, bytes: &[u8]) -> io::Result<()> {
    let prefix = match stream {
        LogStream::Exec => "exec",
        LogStream::Runtime => "runtime",
        LogStream::Kernel => "kernel",
    };
    let path = directory.join(format!("{prefix}.log"));
    let open = || {
        let mut options = OpenOptions::new();
        #[cfg(unix)]
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
        #[cfg(windows)]
        options
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        options.append(true).create(true).open(&path)
    };
    let mut file = open()?;
    validate_output(&file)?;
    if file.metadata()?.len().saturating_add(bytes.len() as u64) > MAX_FILE_BYTES {
        file.sync_data()?;
        drop(file);
        let oldest = directory.join(format!("{prefix}.log.3"));
        match fs::remove_file(oldest) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        for i in (1..3).rev() {
            match fs::rename(
                directory.join(format!("{prefix}.log.{i}")),
                directory.join(format!("{prefix}.log.{}", i + 1)),
            ) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        fs::rename(&path, directory.join(format!("{prefix}.log.1")))?;
        file = open()?;
        validate_output(&file)?;
    }
    file.write_all(bytes)
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(all(test, unix))]
mod tests {
    #[cfg(target_os = "linux")]
    #[test]
    fn runtime_swapping_log_directory_cannot_redirect_retained_output() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let logs = root.path().join("logs");
        let sibling = root.path().join("sibling");
        std::fs::create_dir(&logs).unwrap();
        std::fs::create_dir(&sibling).unwrap();
        let canary = sibling.join("exec.log");
        std::fs::write(&canary, b"sibling canary").unwrap();
        let pinned = super::pin_output_directory(&logs).unwrap();
        let retired = root.path().join("retained");
        std::fs::rename(&logs, &retired).unwrap();
        symlink(&sibling, &logs).unwrap();
        super::append_pinned(&pinned.1, super::LogStream::Exec, b"own log").unwrap();
        assert_eq!(std::fs::read(retired.join("exec.log")).unwrap(), b"own log");
        assert_eq!(std::fs::read(&canary).unwrap(), b"sibling canary");
        assert!(super::append(&logs, super::LogStream::Exec, b"must not write").is_err());
        assert!(super::sync_outputs(&logs).is_err());
    }

    #[test]
    fn collector_rejects_hardlinked_output_before_writing() {
        let root = tempfile::tempdir().unwrap();
        let logs = root.path().join("logs");
        std::fs::create_dir(&logs).unwrap();
        let canary = root.path().join("canary");
        std::fs::write(&canary, b"unrelated bytes").unwrap();
        std::fs::hard_link(&canary, logs.join("exec.log")).unwrap();
        assert!(super::append(&logs, super::LogStream::Exec, b"must not write").is_err());
        assert_eq!(std::fs::read(canary).unwrap(), b"unrelated bytes");
    }
    use super::*;
    use crate::log_spool::{self, LogSpoolWriter, SLOT_COUNT, SPOOL_BYTES};

    #[cfg(target_os = "linux")]
    #[test]
    fn dead_producer_with_torn_publication_reports_loss_before_retirement() {
        use std::os::unix::fs::FileExt;

        let sandbox = tempfile::tempdir().unwrap();
        let runtime = sandbox.path().join("runtime");
        crate::checkpoint::layout::initialize_new(&runtime).unwrap();
        let boot = rand::random();
        let directory =
            super::super::runtime_capability::runtime_state_directory(&runtime, &boot, true)
                .unwrap();
        let prepared = super::super::handle_recovery::prepare(&runtime, &boot).unwrap();
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let published =
            super::super::handle_recovery::publish_process(&runtime, &prepared, child.id());
        // Reap the exact test-owned process even if publication failed. The
        // collector must independently observe death, not a missing socket.
        child.kill().unwrap();
        child.wait().unwrap();
        published.unwrap();
        prepared
            .producer
            .write_all_at(&1_u64.to_le_bytes(), 48)
            .unwrap();
        collect_sandbox(sandbox.path()).unwrap();
        assert_eq!(fs::read(directory.join("logs.collected")).unwrap(), boot);
        let output = fs::read_to_string(sandbox.path().join("logs/exec.log")).unwrap();
        let gap: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
        assert_eq!(gap["reason"], "incomplete_publication");
        assert_eq!(gap["after"], 0);
        assert!(gap["last"].is_null());
        collect_sandbox(sandbox.path()).unwrap();
        assert_eq!(
            fs::read_to_string(sandbox.path().join("logs/exec.log")).unwrap(),
            output
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sealed_collection_persists_output_and_total_loss_has_no_invented_end() {
        let sandbox = tempfile::tempdir().unwrap();
        let runtime = sandbox.path().join("runtime");
        crate::checkpoint::layout::initialize_new(&runtime).unwrap();
        let boot = [9; 16];
        let directory =
            super::super::runtime_capability::runtime_state_directory(&runtime, &boot, true)
                .unwrap();
        let (producer, reader) = log_spool::prepare_sealed(&boot).unwrap();
        let mut writer = LogSpoolWriter::adopt_sealed(producer).unwrap();
        writer
            .write(LogStream::Exec, b"{\"d\":\"kept\"}\n")
            .unwrap();
        collect_retained(&runtime, &boot, &reader).unwrap();
        assert_eq!(read_cursor(&directory.join(CURSOR_FILE), &boot).unwrap(), 1);
        writer.write(LogStream::Runtime, b"uncollected\n").unwrap();
        drop(writer);
        drop(reader);
        record_lost_ring(&runtime, &boot).unwrap();
        record_lost_ring(&runtime, &boot).unwrap();
        let exec = fs::read_to_string(sandbox.path().join("logs/exec.log")).unwrap();
        let lines: Vec<_> = exec
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["d"], "kept");
        assert_eq!(lines[1]["e"], "log.gap");
        assert_eq!(lines[1]["reason"], "ring_lost");
        assert_eq!(lines[1]["after"], 1);
        assert!(lines[1]["last"].is_null());
        assert_eq!(read_cursor(&directory.join(CURSOR_FILE), &boot).unwrap(), 1);
        assert!(!directory.join(LOG_SPOOL_FILE).exists());
        for stream in ["runtime", "kernel"] {
            assert!(
                fs::read_to_string(sandbox.path().join(format!("logs/{stream}.log")))
                    .unwrap()
                    .contains("final sequence unknown")
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn retained_collection_rejects_a_different_boot_before_writing() {
        let sandbox = tempfile::tempdir().unwrap();
        let runtime = sandbox.path().join("runtime");
        crate::checkpoint::layout::initialize_new(&runtime).unwrap();
        super::super::runtime_capability::runtime_state_directory(&runtime, &[8; 16], true)
            .unwrap();
        let (producer, reader) = log_spool::prepare_sealed(&[9; 16]).unwrap();
        let mut writer = LogSpoolWriter::adopt_sealed(producer).unwrap();
        writer.write(LogStream::Exec, b"wrong boot\n").unwrap();
        assert!(collect_retained(&runtime, &[8; 16], &reader).is_err());
        assert!(!sandbox.path().join("logs/exec.log").exists());
    }

    #[test]
    fn retention_removes_oldest_and_never_creates_a_fourth_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let chunk = vec![b'x'; super::super::log_spool::MAX_PAYLOAD];
        // More than two retention windows, using only producer-admissible records.
        for _ in 0..(MAX_FILE_BYTES as usize * 9 / chunk.len()) {
            append(dir.path(), LogStream::Runtime, &chunk).unwrap();
        }
        let files: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(files.len(), 4);
        assert!(!dir.path().join("runtime.log.4").exists());
        assert!(
            files
                .iter()
                .all(|file| file.metadata().unwrap().len() <= MAX_FILE_BYTES)
        );
    }

    #[test]
    fn restart_resumes_cursor_and_outage_produces_valid_json_gap() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = dir.path().join("runtime");
        crate::checkpoint::layout::initialize_new(&runtime).unwrap();
        let state =
            crate::runtime_capability::runtime_state_directory(&runtime, &[4; 16], true).unwrap();
        let spool = state.join(LOG_SPOOL_FILE);
        let mut writer =
            LogSpoolWriter::adopt(log_spool::prepare(&spool, &[4; 16]).unwrap()).unwrap();
        writer
            .write(LogStream::Exec, b"{\"d\":\"before\"}\n")
            .unwrap();
        collect_sandbox(dir.path()).unwrap();
        for _ in 0..SLOT_COUNT + 10 {
            writer
                .write(LogStream::Exec, b"{\"d\":\"after\"}\n")
                .unwrap();
        }
        collect_sandbox(dir.path()).unwrap();
        let path = dir.path().join("logs/exec.log");
        let output = fs::read_to_string(&path).unwrap();
        let entries: Vec<serde_json::Value> = output
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(entries[1]["e"], "log.gap");
        assert_eq!(entries[1]["first"], 2);
        assert_eq!(entries[1]["last"], 11);
        collect_sandbox(dir.path()).unwrap();
        assert_eq!(fs::read_to_string(path).unwrap(), output);
        assert_eq!(spool.metadata().unwrap().len(), SPOOL_BYTES);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn relocated_history_retains_log_cursor_and_legacy_spool_identity() {
        let parent = tempfile::tempdir().unwrap();
        let sandbox = parent.path().join("sandbox");
        let runtime = sandbox.join("runtime");
        crate::checkpoint::layout::initialize_new(&runtime).unwrap();
        let boot = [6; 16];
        let state =
            crate::runtime_capability::runtime_state_directory(&runtime, &boot, true).unwrap();
        for path in [state.as_path(), state.parent().unwrap()] {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let spool = state.join(LOG_SPOOL_FILE);
        let mut writer = LogSpoolWriter::adopt(log_spool::prepare(&spool, &boot).unwrap()).unwrap();
        writer
            .write(LogStream::Exec, b"{\"d\":\"before\"}\n")
            .unwrap();
        collect_sandbox(&sandbox).unwrap();
        // Finish the old producer before moving its host evidence, as launch preparation must.
        drop(writer);
        let inode = fs::metadata(&spool).unwrap().ino();
        super::super::supervised_storage::prepare_supervised_storage(&runtime, &[7; 16]).unwrap();
        let moved =
            crate::runtime_capability::runtime_state_directory(&runtime, &boot, false).unwrap();
        assert_eq!(
            fs::metadata(moved.join(LOG_SPOOL_FILE)).unwrap().ino(),
            inode
        );
        collect_sandbox_boot(&sandbox, &boot).unwrap();
        assert_eq!(
            fs::read_to_string(sandbox.join("logs/exec.log")).unwrap(),
            "{\"d\":\"before\"}\n"
        );
        assert!(!state.exists());
    }
}
