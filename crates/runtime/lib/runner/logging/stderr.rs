//! One stderr reader writes plain text and JSONL. Terminal startup errors share its text writer.

#[cfg(any(unix, test))]
use std::fs::File;
use std::io::{self, PipeWriter, Read, Write};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(windows)]
use std::os::windows::io::{AsRawHandle, IntoRawHandle};
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;

use serde::Serialize;
use serde_json::{Map, Value};
#[cfg(windows)]
use windows_sys::Win32::System::Console::{STD_ERROR_HANDLE, SetStdHandle};

use super::jsonl::{LogFile, MAX_EVENT_BYTES};
use super::{MAX_FILE_BYTES, RotatingLog, RuntimeWrite};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

static CAPTURE: OnceLock<Arc<Capture>> = OnceLock::new();

// Each fragment fits in one atomic pipe write, even with concurrent native writers.
#[cfg(unix)]
const FRAME_BYTES: usize = libc::PIPE_BUF;
#[cfg(windows)]
const FRAME_BYTES: usize = 4096;
const HEADER_BYTES: usize = size_of::<Marker>() + size_of::<u16>();
const PAYLOAD_BYTES: usize = FRAME_BYTES - HEADER_BYTES;
const FIRST_CHUNK: u16 = 1 << 15;
const LABELS: u16 = 1 << 14;
const _: () = assert!(PAYLOAD_BYTES < LABELS as usize);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

// 0xff never occurs in UTF-8. The remaining bytes are random for each VM.
type Marker = [u8; 16];

struct Capture {
    marker: Marker,
    snapshot: Mutex<LabelSnapshot>,
    log: Mutex<Option<RotatingLog>>,
}

// Identity comes from the runtime, even when labels contain similar keys.
#[derive(Serialize)]
struct LabelSnapshot {
    #[serde(rename = "sandbox.id")]
    sandbox_id: i32,
    #[serde(rename = "sandbox.name")]
    sandbox_name: String,
    #[serde(rename = "sandbox.boot_id")]
    boot_id: String,
    #[serde(rename = "sandbox.run_id")]
    run_id: Option<i32>,
    labels: Option<Map<String, Value>>,
    #[serde(skip)]
    pending: bool,
}

#[derive(Clone, Copy)]
enum RecordKind {
    Event,
    Labels,
}

/// Frames complete JSON lines for the runtime stderr reader.
pub struct JsonStderr;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl Capture {
    fn write_log(&self, bytes: &[u8], kind: RuntimeWrite) {
        let mut log = self.log.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(log) = log.as_mut() {
            let _ = log.write_runtime(bytes, kind);
        }
    }
}

impl LabelSnapshot {
    fn new(
        sandbox_id: i32,
        sandbox_name: &str,
        boot_id: &str,
        configuration: Option<&Value>,
    ) -> Self {
        Self {
            sandbox_id,
            sandbox_name: sandbox_name.to_owned(),
            boot_id: boot_id.to_owned(),
            run_id: None,
            labels: configuration.and_then(Self::labels_from),
            pending: true,
        }
    }

    fn labels_from(configuration: &Value) -> Option<Map<String, Value>> {
        // Never copy other configuration fields into the log.
        let labels = configuration.get("labels")?.as_object()?;
        labels
            .values()
            .all(Value::is_string)
            .then(|| labels.clone())
    }

    fn take_pending(&mut self) -> Option<Vec<u8>> {
        if !self.pending {
            return None;
        }
        self.pending = false;

        // Only strings and integers reach this serializer. If the labels
        // cannot fit, explicitly clear them so older labels do not carry over.
        let mut line = serde_json::to_vec(self).expect("serialize runtime log identity");
        if line.len() >= MAX_EVENT_BYTES {
            self.labels = None;
            line = serde_json::to_vec(self).expect("serialize runtime log identity");
        }
        line.push(b'\n');
        Some(line)
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Write for JsonStderr {
    fn write(&mut self, event: &[u8]) -> io::Result<usize> {
        // Before capture is installed, only the plain layer writes to stderr.
        if let Some(capture) = CAPTURE.get()
            && event.len() <= MAX_EVENT_BYTES
        {
            let mut stderr = io::stderr().lock();
            // Keep the update and the event together in pipe order, even
            // when the reader is still processing events with older labels.
            // Release the snapshot lock before any pipe I/O so a blocked
            // stderr writer cannot stall live label updates.
            let snapshot = capture.snapshot.lock().unwrap().take_pending();
            if let Some(labels) = snapshot
                && let Err(error) =
                    write_record(&mut stderr, &capture.marker, RecordKind::Labels, &labels)
            {
                capture.snapshot.lock().unwrap().pending = true;
                return Err(error);
            }
            write_record(&mut stderr, &capture.marker, RecordKind::Event, event)?;
        }
        Ok(event.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        io::stderr().flush()
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// The startup channel can close immediately after this call. Use the same
/// text writer as the reader so the diagnostic cannot be left in the pipe.
pub(crate) fn write_startup_diagnostic(message: &str) {
    let Some(capture) = CAPTURE.get() else {
        let _ = io::stderr().write_all(message.as_bytes());
        return;
    };

    capture.write_log(message.as_bytes(), RuntimeWrite::StartupFailure);
}

pub(crate) fn set_run_id(run_id: i32) {
    // Startup diagnostics precede the catalog insertion. Only subsequent
    // events may reference the newly allocated run.
    if let Some(capture) = CAPTURE.get() {
        let mut snapshot = capture.snapshot.lock().unwrap();
        snapshot.run_id = Some(run_id);
        snapshot.pending = true;
    }
}

pub(crate) fn update_labels(sandbox_id: i32, run_id: i32, active: &Value) {
    if let Some(capture) = CAPTURE.get() {
        let mut snapshot = capture.snapshot.lock().unwrap();
        if snapshot.sandbox_id == sandbox_id && snapshot.run_id == Some(run_id) {
            snapshot.labels = LabelSnapshot::labels_from(active);
            snapshot.pending = true;
        }
    }
}

pub(crate) fn capture(
    directory: &Path,
    rotate_runtime_log: bool,
    sandbox_id: i32,
    sandbox_name: &str,
    boot_id: &str,
    configuration: Option<&Value>,
) -> io::Result<()> {
    let directory = std::path::absolute(directory)?;
    let limit = if rotate_runtime_log {
        MAX_FILE_BYTES
    } else {
        u64::MAX
    };
    let log = RotatingLog::new(&directory, "runtime", limit).ok();
    // Windows already has a usable stderr from the launcher or caller.
    // Leave it intact for startup errors if the text file cannot be opened.
    #[cfg(windows)]
    if log.is_none() {
        return Ok(());
    }

    let (reader, writer) = io::pipe()?;
    let mut marker = rand::random::<Marker>();
    marker[0] = 0xff;

    let capture = Arc::new(Capture {
        marker,
        snapshot: Mutex::new(LabelSnapshot::new(
            sandbox_id,
            sandbox_name,
            boot_id,
            configuration,
        )),
        log: Mutex::new(log),
    });
    let output = Arc::clone(&capture);
    thread::Builder::new()
        .name("log-runtime".into())
        .spawn(move || {
            let mut jsonl = LogFile::open(&directory).ok();
            read_stderr(
                reader,
                &marker,
                |bytes| output.write_log(bytes, RuntimeWrite::Ordinary),
                |kind, record| {
                    let Some(file) = &mut jsonl else { return };
                    match kind {
                        RecordKind::Labels => file.set_labels(record),
                        RecordKind::Event => {
                            if file.write(record).is_err() {
                                jsonl = None;
                            }
                        }
                    }
                },
            );
        })?;

    let _guard = io::stderr().lock();
    redirect(writer)?;
    CAPTURE
        .set(capture)
        .map_err(|_| io::Error::other("stderr capture already installed"))
}

#[cfg(unix)]
fn redirect(writer: PipeWriter) -> io::Result<()> {
    // The startup JSON has been sent. The kernel console uses its own file.
    let devnull = File::options().write(true).open("/dev/null")?;
    // SAFETY: both sources stay open while dup2 installs each standard fd.
    if unsafe { libc::dup2(devnull.as_raw_fd(), libc::STDOUT_FILENO) } < 0
        || unsafe { libc::dup2(writer.as_raw_fd(), libc::STDERR_FILENO) } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
fn redirect(writer: PipeWriter) -> io::Result<()> {
    // SetStdHandle alone leaves the CRT's descriptor 2 pointing at the
    // launcher's file. Give the CRT ownership of the pipe in binary mode
    // so native diagnostics follow rotation without translating newlines.
    // SAFETY: ownership transfers only on success. The descriptor remains
    // open until it is duplicated onto stderr or becomes stderr itself.
    let fd = unsafe {
        libc::open_osfhandle(
            writer.as_raw_handle() as isize,
            libc::O_WRONLY | libc::O_BINARY | libc::O_NOINHERIT,
        )
    };
    if fd < 0 {
        return Err(io::Error::other(
            "failed to attach the stderr pipe to the CRT",
        ));
    }
    let _ = writer.into_raw_handle();
    if fd != 2 {
        // SAFETY: dup2 creates a separate handle. Only the temporary
        // descriptor is closed, including on failure.
        let result = unsafe { libc::dup2(fd, 2) };
        unsafe { libc::close(fd) };
        if result != 0 {
            return Err(io::Error::other("failed to redirect CRT stderr"));
        }
    }

    // SAFETY: descriptor 2 owns this handle for the rest of the process.
    // Win32 borrows it, so Rust and the CRT now use the same pipe.
    let handle = unsafe { libc::get_osfhandle(2) };
    if handle == -1 || handle == -2 {
        return Err(io::Error::other("missing CRT stderr handle"));
    }
    if unsafe { SetStdHandle(STD_ERROR_HANDLE, handle as _) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn write_record(
    mut stderr: impl Write,
    marker: &Marker,
    kind: RecordKind,
    json: &[u8],
) -> io::Result<()> {
    let mut frame = [0; FRAME_BYTES];
    frame[..marker.len()].copy_from_slice(marker);
    for (index, chunk) in json.chunks(PAYLOAD_BYTES).enumerate() {
        let mut header = chunk.len() as u16;
        if index == 0 {
            header |= FIRST_CHUNK;
            if matches!(kind, RecordKind::Labels) {
                header |= LABELS;
            }
        }
        frame[marker.len()..HEADER_BYTES].copy_from_slice(&header.to_le_bytes());
        let end = HEADER_BYTES + chunk.len();
        frame[HEADER_BYTES..end].copy_from_slice(chunk);
        stderr.write_all(&frame[..end])?;
    }
    Ok(())
}

fn read_stderr(
    mut reader: impl Read,
    marker: &Marker,
    mut plain: impl FnMut(&[u8]),
    mut structured: impl FnMut(RecordKind, &[u8]),
) {
    let mut buffer = [0; 8192 + FRAME_BYTES];
    let mut buffered = 0;
    let mut record = Vec::new();
    let mut kind = RecordKind::Event;
    loop {
        match reader.read(&mut buffer[buffered..]) {
            Ok(0) => break,
            Ok(n) => buffered += n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }

        let mut bytes = &buffer[..buffered];
        while !bytes.is_empty() {
            let raw = bytes
                .iter()
                .position(|&byte| byte == marker[0])
                .unwrap_or(bytes.len());
            if raw != 0 {
                plain(&bytes[..raw]);
                bytes = &bytes[raw..];
                continue;
            }
            if !bytes.starts_with(marker) {
                if marker.starts_with(bytes) {
                    break;
                }
                plain(&bytes[..1]);
                bytes = &bytes[1..];
                continue;
            }
            if bytes.len() < HEADER_BYTES {
                break;
            }
            let header = u16::from_le_bytes([bytes[marker.len()], bytes[marker.len() + 1]]);
            let length = usize::from(header & !(FIRST_CHUNK | LABELS));
            if !(1..=PAYLOAD_BYTES).contains(&length) {
                plain(marker);
                bytes = &bytes[marker.len()..];
                continue;
            }
            let end = HEADER_BYTES + length;
            if bytes.len() < end {
                break;
            }
            let chunk = &bytes[HEADER_BYTES..end];
            bytes = &bytes[end..];
            if header & FIRST_CHUNK != 0 {
                // Discard an unfinished event if an earlier pipe write failed.
                record.clear();
                kind = if header & LABELS != 0 {
                    RecordKind::Labels
                } else {
                    RecordKind::Event
                };
            } else if record.is_empty() {
                continue;
            }
            if record.len() + length > MAX_EVENT_BYTES {
                record.clear();
                continue;
            }
            record.extend_from_slice(chunk);
            // Embedded newlines are escaped by the JSON formatter.
            if chunk.ends_with(b"\n") {
                structured(kind, &record);
                record.clear();
            }
        }
        let consumed = buffered - bytes.len();
        buffer.copy_within(consumed..buffered, 0);
        buffered -= consumed;
    }
    if buffered > 0 && !buffer[..buffered].starts_with(marker) {
        plain(&buffer[..buffered]);
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::fs;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use microsandbox_utils::private_file;
    use serde_json::json;
    use tracing_subscriber::util::SubscriberInitExt;

    use super::*;
    use crate::RuntimeError;
    use crate::logging::{LogLevel, runtime_subscriber};
    use crate::runner::progress;

    #[test]
    fn runtime_identity_is_independent_of_labels() {
        let mut snapshot = LabelSnapshot::new(42, "payments", "boot_test", None);
        let mut expected = json!({
            "sandbox.id": 42, "sandbox.name": "payments", "sandbox.boot_id": "boot_test", "sandbox.run_id": null,
            "labels": null
        });
        let line = snapshot.take_pending().unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&line).unwrap(), expected);
        assert!(snapshot.take_pending().is_none());

        for (labels, recorded) in [
            (json!({"sandbox.id": "99"}), json!({"sandbox.id": "99"})),
            (json!({}), json!({})),
            (json!({"team": 123}), Value::Null),
            (json!({"team": "x".repeat(MAX_EVENT_BYTES)}), Value::Null),
        ] {
            let config = json!({"labels": labels, "private": "hidden"});
            let mut snapshot = LabelSnapshot::new(42, "payments", "boot_test", Some(&config));
            expected["labels"] = recorded;
            let line = snapshot.take_pending().unwrap();
            assert_eq!(serde_json::from_slice::<Value>(&line).unwrap(), expected);
        }
    }

    #[test]
    fn fragments_survive_short_reads_and_unrelated_stderr() {
        let marker = [0xff; 16];
        let json = format!("{{\"message\":\"{}\"}}\n", "é".repeat(FRAME_BYTES));
        let raw = b"\xff\x00native\n{\"message\":\"raw\"}\n";
        let mut bytes = b"text\n".to_vec();
        write_record(&mut bytes, &marker, RecordKind::Event, json.as_bytes()).unwrap();
        let index = b"text\n".len() + FRAME_BYTES;
        bytes.splice(index..index, raw.iter().copied());
        bytes.extend_from_slice(b"\xff");

        let mut text = Vec::new();
        let mut records = Vec::new();
        read_stderr(
            OneByte(&bytes),
            &marker,
            |chunk| text.extend_from_slice(chunk),
            |_, record| records.push(record.to_vec()),
        );

        assert_eq!(text, [b"text\n".as_slice(), raw, b"\xff"].concat());
        assert_eq!(records, [json.as_bytes()]);
    }

    struct OneByte<'a>(&'a [u8]);

    impl Read for OneByte<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(&mut buf[..1])
        }
    }

    fn install_tracing() {
        runtime_subscriber(LogLevel::Info, io::stderr, || JsonStderr).init();
    }

    #[test]
    fn startup_and_shutdown_logging_ignore_unread_inherited_stderr() {
        if let Some(directory) = std::env::var_os("MSB_TEST_UNREAD_STDERR") {
            let directory = Path::new(&directory);
            install_tracing();
            capture(directory, false, 1, "startup", "boot_test", None).unwrap();
            let active = directory.join("runtime.log");
            // Write more than either pipe can hold while the parent keeps
            // its read handle open without consuming a single byte.
            let chunk = [b'~'; 8192];
            for _ in 0..512 {
                io::stderr().write_all(&chunk).unwrap();
            }
            // Exercise both the relay's tracing call and libkrun's log
            // bridge before exiting. The direct reporter alone cannot
            // prove that other threads can make progress.
            if directory.join("boot-error.json").is_dir() {
                tracing::error!("failed to save guest startup diagnostic");
            }
            let error = RuntimeError::Custom("startup fixture failed".into());
            progress::publish_failure(directory, &error, "agent relay wait_ready failed");
            log::info!(target: "msb_krun_vmm", "Vmm is stopping.");
            io::stderr().write_all(b"drained\n").unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            while !fs::read(&active).unwrap().ends_with(b"drained\n") {
                assert!(Instant::now() < deadline, "stderr did not drain");
                thread::sleep(Duration::from_millis(5));
            }
            std::process::exit(1);
        }

        for block_publication in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let logs = temp.path().join("logs");
            private_file::create_private_dir_all(&logs).unwrap();
            if block_publication {
                fs::create_dir(logs.join("boot-error.json")).unwrap();
            }
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "startup_and_shutdown_logging_ignore_unread_inherited_stderr",
                    "--nocapture",
                ])
                .env("MSB_TEST_UNREAD_STDERR", &logs)
                .stderr(Stdio::piped())
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    assert_eq!(status.code(), Some(1));
                    break;
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("startup failure blocked on inherited stderr");
                }
                thread::sleep(Duration::from_millis(10));
            }
            assert!(
                io::read_to_string(child.stderr.take().unwrap())
                    .unwrap()
                    .is_empty()
            );
            let text = fs::read_to_string(logs.join("runtime.log")).unwrap();
            assert_eq!(
                text.bytes().filter(|&byte| byte == b'~').count(),
                512 * 8192
            );
            assert!(text.contains("Vmm is stopping."));
            assert_eq!(
                text.contains("failed to save guest startup diagnostic"),
                block_publication
            );
            let json = fs::read_to_string(logs.join("runtime.v2.jsonl")).unwrap();
            assert!(json.contains("Vmm is stopping."));
            assert_eq!(text.matches("startup fixture failed").count(), 1);
            assert_eq!(
                text.contains("failed to write boot-error.json"),
                block_publication
            );
        }
    }

    #[test]
    fn startup_fallback_is_not_duplicated_by_tracing() {
        if let Some(directory) = std::env::var_os("MSB_TEST_BOOT_TRACING") {
            let directory = Path::new(&directory);
            install_tracing();
            capture(directory, true, 1, "startup", "boot_test", None).unwrap();
            let error = RuntimeError::Custom("activation fixture failed".into());
            progress::publish_failure(directory, &error, "agent relay wait_ready failed");
            // Wait for a subsequent tracing event to rule out a duplicate
            // still queued in stderr at the end of the test.
            tracing::info!("after diagnostic");
            io::stderr().write_all(b"drained\n").unwrap();
            let active = directory.join("runtime.log");
            let deadline = Instant::now() + Duration::from_secs(5);
            while !fs::read(&active).unwrap().ends_with(b"drained\n") {
                assert!(Instant::now() < deadline, "stderr did not drain");
                thread::sleep(Duration::from_millis(5));
            }
            return;
        }

        for block_publication in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let logs = temp.path().join("logs");
            private_file::create_private_dir_all(&logs).unwrap();
            if block_publication {
                fs::create_dir(logs.join("boot-error.json")).unwrap();
            }
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "startup_fallback_is_not_duplicated_by_tracing",
                    "--nocapture",
                ])
                .env("MSB_TEST_BOOT_TRACING", &logs)
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            let text = fs::read_to_string(logs.join("runtime.log")).unwrap();
            assert_eq!(
                text.matches("activation fixture failed").count(),
                1,
                "{text}"
            );
            assert_eq!(
                text.contains("failed to write boot-error.json"),
                block_publication
            );
            assert!(text.contains("after diagnostic"));
            let json = fs::read_to_string(logs.join("runtime.v2.jsonl")).unwrap();
            assert!(json.contains("after diagnostic"));
            assert_eq!(
                json.matches("activation fixture failed").count(),
                usize::from(!block_publication)
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_startup_errors_reach_stderr_when_the_log_directory_is_unavailable() {
        if let Some(directory) = std::env::var_os("MSB_TEST_UNAVAILABLE_LOG_DIR") {
            let directory = Path::new(&directory);
            install_tracing();
            capture(directory, true, 1, "startup", "boot_test", None).unwrap();
            let error = RuntimeError::Custom("startup fixture failed".into());
            progress::report_startup_error(directory, &error);
            std::process::exit(1);
        }

        // A regular file blocks both runtime.log and boot-error.json even
        // when this test runs with elevated permissions.
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("logs");
        fs::write(&directory, b"occupied").unwrap();
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "windows_startup_errors_reach_stderr_when_the_log_directory_is_unavailable",
                "--nocapture",
            ])
            .env("MSB_TEST_UNAVAILABLE_LOG_DIR", &directory)
            .output()
            .unwrap();

        assert_eq!(output.status.code(), Some(1));
        let text = String::from_utf8(output.stderr).unwrap();
        assert!(text.contains("failed to write boot-error.json"), "{text}");
        assert_eq!(text.matches("startup fixture failed").count(), 1, "{text}");
        assert_eq!(fs::read(directory).unwrap(), b"occupied");
    }

    #[test]
    fn startup_error_survives_immediate_exit() {
        if let Some(directory) = std::env::var_os("MSB_TEST_BOOT_LOG") {
            let directory = Path::new(&directory);
            let rotate = std::env::var_os("MSB_TEST_BOOT_ROTATE").is_some();
            install_tracing();
            capture(directory, rotate, 1, "startup", "boot_test", None).unwrap();
            let error = RuntimeError::Custom("startup fixture failed".into());
            if std::env::var_os("MSB_TEST_BOOT_ASYNC").is_some() {
                progress::publish_failure(directory, &error, "agent relay wait_ready failed");
            } else {
                progress::report_startup_error(directory, &error);
            }
            // Leave no time for the detached reader to catch up.
            std::process::exit(1);
        }

        for (rotate, blocked) in [(false, false), (true, false), (true, true)] {
            for asynchronous in [false, true] {
                let temp = tempfile::tempdir().unwrap();
                let directory = temp.path().join("logs");
                // A directory in the way forces atomic publication to fail.
                fs::create_dir_all(directory.join("boot-error.json")).unwrap();
                let active = directory.join("runtime.log");
                let stderr = File::create(&active).unwrap();
                stderr.set_len(MAX_FILE_BYTES).unwrap();
                if blocked {
                    fs::create_dir(directory.join("runtime.log.1")).unwrap();
                }
                let mut child = Command::new(std::env::current_exe().unwrap());
                child
                    .args(["startup_error_survives_immediate_exit", "--nocapture"])
                    .env("MSB_TEST_BOOT_LOG", &directory)
                    .stderr(stderr);
                if rotate {
                    child.env("MSB_TEST_BOOT_ROTATE", "1");
                }
                if asynchronous {
                    child.env("MSB_TEST_BOOT_ASYNC", "1");
                }
                let status = child.status().unwrap();
                assert_eq!(status.code(), Some(1));
                assert_eq!(
                    directory.join("runtime.log.1").is_file(),
                    rotate && !blocked
                );
                let text = fs::read_to_string(active).unwrap();
                assert!(text.contains("failed to write boot-error.json"));
                assert_eq!(text.matches("startup fixture failed").count(), 1);
            }
        }
    }

    #[test]
    fn native_stderr_follows_runtime_rotation() {
        if let Some(directory) = std::env::var_os("MSB_TEST_CRT_LOG") {
            let directory = Path::new(&directory);
            let active = directory.join("runtime.log");
            capture(directory, true, 1, "native", "boot_test", None).unwrap();
            let write_records = |id| {
                let native = b"native\n";
                // SAFETY: the byte slice remains valid throughout the CRT write.
                let count = unsafe { libc::write(2, native.as_ptr().cast(), native.len() as _) };
                assert_eq!(count as usize, native.len());

                // Ten bytes put an LF in the binary frame header. Write the
                // text last so observing it also confirms JSONL was drained.
                let event = format!("{{\"id\":{id}}}\n");
                assert_eq!(event.len(), 10);
                JsonStderr.write_all(event.as_bytes()).unwrap();
                io::stderr().write_all(b"rust\n").unwrap();
            };
            let wait_for = |size| {
                let deadline = Instant::now() + Duration::from_secs(5);
                while !fs::metadata(&active).is_ok_and(|meta| meta.len() == size) {
                    assert!(Instant::now() < deadline, "missing stderr at size {size}");
                    thread::sleep(Duration::from_millis(5));
                }
            };

            write_records(10);
            wait_for(MAX_FILE_BYTES);
            io::stderr().write_all(b"rotate\n").unwrap();
            wait_for(b"rotate\n".len() as u64);
            write_records(11);
            wait_for(b"rotate\nnative\nrust\n".len() as u64);
            return;
        }

        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("logs");
        private_file::create_private_dir_all(&directory).unwrap();
        let active = directory.join("runtime.log");
        File::create(&active)
            .unwrap()
            .set_len(MAX_FILE_BYTES - b"native\nrust\n".len() as u64)
            .unwrap();
        let stderr = File::options().append(true).open(&active).unwrap();
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["native_stderr_follows_runtime_rotation", "--nocapture"])
            .env("MSB_TEST_CRT_LOG", &directory)
            .stderr(stderr)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let previous = fs::read(directory.join("runtime.log.1")).unwrap();
        assert_eq!(previous.len() as u64, MAX_FILE_BYTES);
        assert!(previous.ends_with(b"native\nrust\n"));
        assert_eq!(fs::read(active).unwrap(), b"rotate\nnative\nrust\n");

        let jsonl = fs::read_to_string(directory.join("runtime.v2.jsonl")).unwrap();
        let rows: Vec<Value> = jsonl
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["sandbox.name"], "native");
        assert_eq!(rows[1], json!({"id": 10, "label_offset": 0}));
        assert_eq!(rows[2], json!({"id": 11, "label_offset": 0}));
    }

    #[test]
    fn capture_respects_launcher_rotation_without_duplicating_stderr() {
        if let Some(directory) = std::env::var_os("MSB_TEST_LAUNCHER_LOG") {
            let directory = Path::new(&directory);
            let rotate = std::env::var_os("MSB_TEST_ROTATE").is_some();
            io::stderr().write_all(b"startup\n").unwrap();
            capture(directory, rotate, 1, "launcher", "boot_test", None).unwrap();
            io::stderr().write_all(b"running\n").unwrap();

            let active = directory.join("runtime.log");
            let expected = if rotate { 0 } else { MAX_FILE_BYTES } + b"running\n".len() as u64;
            let deadline = Instant::now() + Duration::from_secs(5);
            while !fs::metadata(&active).is_ok_and(|meta| meta.len() == expected) {
                assert!(Instant::now() < deadline, "missing runtime log");
                thread::sleep(Duration::from_millis(5));
            }
            return;
        }

        for rotate in [true, false] {
            let temp = tempfile::tempdir().unwrap();
            let directory = temp.path().join("logs");
            fs::create_dir(&directory).unwrap();
            let active = directory.join("runtime.log");
            File::create(&active)
                .unwrap()
                .set_len(MAX_FILE_BYTES - b"startup\n".len() as u64)
                .unwrap();
            let stderr = File::options().append(true).open(&active).unwrap();

            let mut child = Command::new(std::env::current_exe().unwrap());
            child
                .args(["capture_respects_launcher_rotation", "--nocapture"])
                .env("MSB_TEST_LAUNCHER_LOG", &directory)
                .env_remove("MSB_TEST_ROTATE")
                .stderr(stderr);
            if rotate {
                child.env("MSB_TEST_ROTATE", "1");
            }
            let output = child.output().unwrap();
            assert!(output.status.success(), "{output:?}");

            let previous = directory.join("runtime.log.1");
            if rotate {
                let previous = fs::read(previous).unwrap();
                assert_eq!(previous.len() as u64, MAX_FILE_BYTES);
                assert!(previous.ends_with(b"startup\n"));
                assert_eq!(fs::read(active).unwrap(), b"running\n");
            } else {
                assert!(!previous.exists());
                assert!(fs::read(active).unwrap().ends_with(b"startup\nrunning\n"));
            }
        }
    }

    #[test]
    fn concurrent_events_and_raw_stderr_share_one_reader() {
        // Redirect the process's real stderr only in an isolated subprocess.
        if let Some(directory) = std::env::var_os("MSB_TEST_STDERR_CAPTURE") {
            let config = json!({"labels": {"team": "é".repeat(FRAME_BYTES)}, "private": "hidden"});
            capture(
                Path::new(&directory),
                false,
                42,
                "payments",
                "boot_test",
                Some(&config),
            )
            .unwrap();
            JsonStderr.write_all(b"{\"id\":-1}\n").unwrap();
            set_run_id(17);
            JsonStderr.write_all(b"{\"id\":-2}\n").unwrap();
            update_labels(
                42,
                17,
                &json!({"labels": {"team": "ops", "msb-cloud.org.id": "org_123"}, "private": "hidden"}),
            );
            update_labels(43, 17, &json!({"labels": {"team": "other sandbox"}}));
            update_labels(42, 16, &json!({"labels": {"team": "previous run"}}));
            thread::scope(|scope| {
                for writer in 0..4 {
                    scope.spawn(move || {
                        for line in 0..64 {
                            let id = writer * 64 + line;
                            writeln!(io::stderr(), "plain-{id}").unwrap();
                            let event = format!("{{\"id\":{id}}}\n");
                            JsonStderr.write_all(event.as_bytes()).unwrap();
                        }
                    });
                }
                scope.spawn(|| {
                    for _ in 0..64 {
                        io::stderr().write_all(b"{\"raw\":true}\n").unwrap();
                    }
                });
            });
            // The reader writes this sentinel after the final JSON record.
            io::stderr().write_all(b"done\n").unwrap();
            let active = Path::new(&directory).join("runtime.log");
            let deadline = Instant::now() + Duration::from_secs(5);
            while !fs::read(&active).unwrap().ends_with(b"done\n") {
                assert!(Instant::now() < deadline, "missing final stderr line");
                thread::sleep(Duration::from_millis(1));
            }
            return;
        }

        for unavailable in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let directory = temp.path().join("logs");
            let path = directory.join("runtime.v2.jsonl");
            if unavailable {
                fs::create_dir_all(&path).unwrap();
            }

            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "concurrent_events_and_raw_stderr_share_one_reader",
                    "--nocapture",
                ])
                .env("MSB_TEST_STDERR_CAPTURE", &directory)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(output.stderr.is_empty());
            let plain = fs::read_to_string(directory.join("runtime.log")).unwrap();
            assert_eq!(plain.matches("{\"raw\":true}\n").count(), 64);
            assert_eq!(plain.lines().count(), 321);
            assert!(plain.ends_with("done\n"));
            if unavailable {
                continue;
            }

            let jsonl = fs::read_to_string(&path).unwrap();
            let rows: Vec<serde_json::Value> = jsonl
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            assert_eq!(rows.len(), 261);
            let mut snapshot = json!({
                "sandbox.id": 42, "sandbox.name": "payments", "sandbox.boot_id": "boot_test", "sandbox.run_id": null,
                "labels": {"team": "é".repeat(FRAME_BYTES)}
            });
            assert_eq!(rows[0], snapshot);
            assert_eq!(rows[1], json!({"label_offset": 0, "id": -1}));

            let offset = |index| {
                jsonl
                    .split_inclusive('\n')
                    .take(index)
                    .map(str::len)
                    .sum::<usize>()
            };
            snapshot["sandbox.run_id"] = json!(17);
            assert_eq!(rows[2], snapshot);
            assert_eq!(rows[3], json!({"label_offset": offset(2), "id": -2}));

            snapshot["labels"] = json!({"team": "ops", "msb-cloud.org.id": "org_123"});
            assert_eq!(rows[4], snapshot);
            let updated = offset(4);
            let rows = &rows[5..];
            assert!(rows.iter().all(|row| row["label_offset"] == updated));
            // Concurrent producers can interleave the two layers differently.
            // Each file must still preserve every individual producer's order.
            let text_ids = plain
                .lines()
                .filter_map(|line| line.strip_prefix("plain-"))
                .map(|id| id.parse::<u64>().unwrap())
                .collect::<Vec<_>>();
            let json_ids = rows
                .iter()
                .map(|row| row["id"].as_u64().unwrap())
                .collect::<Vec<_>>();
            for ids in [text_ids, json_ids] {
                for writer in 0..4 {
                    let start = writer * 64;
                    assert!(
                        ids.iter()
                            .copied()
                            .filter(|id| id / 64 == writer)
                            .eq(start..start + 64)
                    );
                }
            }
        }
    }
}
