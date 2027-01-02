//! Integration tests for the public `log_stream` / `read_logs` API.
//!
//! Drives the full caller path —
//! `microsandbox::logs::log_stream(name, opts)` — against
//! a synthetic on-disk log directory. No real microVM is booted;
//! we set `MSB_HOME` to a tempdir, lay out `sandboxes/<name>/logs/`
//! with hand-crafted `exec.log` / `runtime.log` / `kernel.log`,
//! and verify the streamed entries.
//!
//! Each test uses a unique sandbox name so they can run in
//! parallel under the shared `MSB_HOME`.
//!
//! These tests don't require any external infrastructure
//! (libkrunfw, kernel image, etc.) — they're pure I/O exercises
//! against the streaming engine through its public entry points.

use std::io::Write;
use std::path::PathBuf;
use std::sync::OnceLock;

use futures::TryStreamExt;
use microsandbox::logs;
use microsandbox::logs::{LogCursor, LogOptions, LogSource, LogStreamOptions, LogStreamStart};
use tempfile::TempDir;

/// Singleton MSB_HOME for the whole test binary. We set it once
/// before any code touches the global config; tests share the root
/// and use distinct sandbox names so they don't collide.
static MSB_HOME: OnceLock<TempDir> = OnceLock::new();

fn msb_home() -> &'static TempDir {
    MSB_HOME.get_or_init(|| {
        let dir = tempfile::Builder::new()
            .prefix("msb-log-stream-test-")
            .tempdir()
            .expect("failed to create MSB_HOME tempdir");
        // SAFETY: integration test setup; runs before any other
        // code in this binary reads the env.
        unsafe {
            std::env::set_var("MSB_HOME", dir.path());
        }
        dir
    })
}

/// Create the log directory layout for a fresh sandbox name and
/// return its path.
fn make_log_dir(name: &str) -> PathBuf {
    let root = msb_home().path();
    let log_dir = root.join("sandboxes").join(name).join("logs");
    std::fs::create_dir_all(&log_dir).expect("create log dir");
    log_dir
}

fn jsonl(ts: &str, source: &str, data: &str, id: u64) -> String {
    format!(r#"{{"t":"{ts}","s":"{source}","d":"{data}","id":{id}}}"#)
}

fn ts(s: &str) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::parse_from_rfc3339(s)
        .unwrap()
        .with_timezone(&chrono::Utc)
}

fn write_lines(path: &std::path::Path, lines: &[String]) {
    let mut blob = String::new();
    for l in lines {
        blob.push_str(l);
        blob.push('\n');
    }
    std::fs::write(path, blob).expect("write log file");
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[tokio::test]
async fn log_stream_drains_exec_log_with_default_sources() {
    let name = "log-stream-default-sources";
    let log_dir = make_log_dir(name);
    write_lines(
        &log_dir.join("exec.log"),
        &[
            jsonl("2026-05-01T10:00:00.000Z", "stdout", "first line", 1),
            jsonl("2026-05-01T10:00:01.000Z", "stderr", "warning", 1),
            jsonl("2026-05-01T10:00:02.000Z", "output", "pty out", 1),
        ],
    );

    let stream = logs::log_stream(name, &LogStreamOptions::default())
        .await
        .expect("open stream");
    let entries: Vec<_> = stream.try_collect().await.expect("drain stream");

    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].source, LogSource::Stdout);
    assert_eq!(entries[0].data.as_ref(), b"first line");
    assert_eq!(entries[1].source, LogSource::Stderr);
    assert_eq!(entries[2].source, LogSource::Output);
}

#[tokio::test]
async fn log_stream_includes_system_files_when_requested() {
    let name = "log-stream-system-sources";
    let log_dir = make_log_dir(name);
    write_lines(
        &log_dir.join("exec.log"),
        &[jsonl(
            "2026-05-01T10:00:00.000Z",
            "stdout",
            "user output",
            1,
        )],
    );
    write_lines(
        &log_dir.join("runtime.log"),
        &["2026-05-01T09:59:00.000Z INFO runtime started".to_string()],
    );
    write_lines(
        &log_dir.join("kernel.log"),
        &["2026-05-01T09:58:00.000Z kernel boot complete".to_string()],
    );

    let stream = logs::log_stream(
        name,
        &LogStreamOptions {
            sources: vec![LogSource::Stdout, LogSource::System],
            follow: false,
            ..Default::default()
        },
    )
    .await
    .expect("open stream");
    let entries: Vec<_> = stream.try_collect().await.expect("drain stream");

    // Should see the exec stdout entry and both system entries.
    let has_user = entries
        .iter()
        .any(|e| e.source == LogSource::Stdout && e.data.as_ref() == b"user output");
    let has_runtime = entries.iter().any(|e| {
        e.source == LogSource::System
            && std::str::from_utf8(&e.data)
                .unwrap_or("")
                .contains("runtime started")
    });
    let has_kernel = entries.iter().any(|e| {
        e.source == LogSource::System
            && std::str::from_utf8(&e.data)
                .unwrap_or("")
                .contains("kernel boot complete")
    });
    assert!(has_user, "missing user stdout entry: {entries:?}");
    assert!(has_runtime, "missing runtime.log entry: {entries:?}");
    assert!(has_kernel, "missing kernel.log entry: {entries:?}");
}

#[tokio::test]
async fn log_stream_includes_rotated_exec_files() {
    let name = "log-stream-rotated";
    let log_dir = make_log_dir(name);
    // Older entry in a rotated file, newer in the active file.
    write_lines(
        &log_dir.join("exec.log.1"),
        &[jsonl(
            "2026-05-01T08:00:00.000Z",
            "stdout",
            "from rotated",
            1,
        )],
    );
    write_lines(
        &log_dir.join("exec.log"),
        &[jsonl(
            "2026-05-01T09:00:00.000Z",
            "stdout",
            "from active",
            1,
        )],
    );

    let stream = logs::log_stream(name, &LogStreamOptions::default())
        .await
        .expect("open stream");
    let entries: Vec<_> = stream.try_collect().await.expect("drain stream");

    assert_eq!(entries.len(), 2);
    // Per-source order: rotated file drained first, then active.
    assert_eq!(entries[0].data.as_ref(), b"from rotated");
    assert_eq!(entries[1].data.as_ref(), b"from active");
}

fn system_texts(entries: &[logs::LogEntry]) -> Vec<String> {
    entries
        .iter()
        .filter(|e| e.source == LogSource::System)
        .map(|e| String::from_utf8_lossy(&e.data).into_owned())
        .collect()
}

#[tokio::test]
async fn log_stream_includes_rotated_runtime_files() {
    let name = "log-stream-rotated-runtime";
    let log_dir = make_log_dir(name);
    write_lines(
        &log_dir.join("runtime.log.2"),
        &["2026-05-01T07:00:00.000Z INFO oldest".to_string()],
    );
    write_lines(
        &log_dir.join("runtime.log.1"),
        &["2026-05-01T08:00:00.000Z INFO older".to_string()],
    );
    write_lines(
        &log_dir.join("runtime.log"),
        &["2026-05-01T09:00:00.000Z INFO active".to_string()],
    );

    let stream = logs::log_stream(
        name,
        &LogStreamOptions {
            sources: vec![LogSource::System],
            ..Default::default()
        },
    )
    .await
    .expect("open stream");
    let entries: Vec<_> = stream.try_collect().await.expect("drain stream");

    assert_eq!(
        system_texts(&entries),
        ["INFO oldest\n", "INFO older\n", "INFO active\n"]
    );
}

#[tokio::test]
async fn log_stream_resume_from_cursor_follows_runtime_log_rotation() {
    let name = "log-stream-resume-runtime-rotation";
    let log_dir = make_log_dir(name);
    let runtime_log = log_dir.join("runtime.log");
    write_lines(
        &runtime_log,
        &["2026-05-01T10:00:00.000Z INFO a".to_string()],
    );
    let opts = LogStreamOptions {
        sources: vec![LogSource::System],
        ..Default::default()
    };
    let stream = logs::log_stream(name, &opts).await.expect("first stream");
    let entries: Vec<_> = stream.try_collect().await.expect("drain first stream");
    assert_eq!(system_texts(&entries), ["INFO a\n"]);
    let saved = entries[0].cursor.to_string();
    assert_eq!(saved.starts_with("win1:"), cfg!(windows));
    assert!(!saved.starts_with("v2:"));
    let cursor_after_a = saved.parse().expect("parse saved cursor");

    // Appending must not change the identity in the saved cursor.
    std::fs::OpenOptions::new()
        .append(true)
        .open(&runtime_log)
        .unwrap()
        .write_all(b"2026-05-01T10:00:01.000Z INFO b\n")
        .unwrap();

    // Rotate the way the runtime does: rename the live file to `.1`
    // and start a fresh one.
    std::fs::rename(&runtime_log, log_dir.join("runtime.log.1")).expect("rotate");
    write_lines(
        &runtime_log,
        &["2026-05-01T10:00:02.000Z INFO c".to_string()],
    );

    let stream = logs::log_stream(
        name,
        &LogStreamOptions {
            start: LogStreamStart::From(cursor_after_a),
            ..opts
        },
    )
    .await
    .expect("resumed stream");
    let entries: Vec<_> = stream.try_collect().await.expect("drain resumed stream");

    assert_eq!(system_texts(&entries), ["INFO b\n", "INFO c\n"]);

    let saved = entries[0].cursor.to_string();
    assert!(
        saved.starts_with("v2:"),
        "older SDKs must reject this cursor"
    );
    let stream = logs::log_stream(
        name,
        &LogStreamOptions {
            sources: vec![LogSource::System],
            start: LogStreamStart::From(saved.parse().expect("parse rotated cursor")),
            ..Default::default()
        },
    )
    .await
    .expect("open from persisted rotated cursor");
    let entries: Vec<_> = stream.try_collect().await.expect("drain stream");

    assert_eq!(system_texts(&entries), ["INFO c\n"]);

    // Once the old file expires, its offset cannot be used in the active file.
    std::fs::remove_file(log_dir.join("runtime.log.1")).unwrap();
    let result = logs::log_stream(
        name,
        &LogStreamOptions {
            sources: vec![LogSource::System],
            start: LogStreamStart::From(saved.parse().unwrap()),
            ..Default::default()
        },
    )
    .await;
    assert!(matches!(
        result,
        Err(microsandbox::MicrosandboxError::InvalidCursor(_))
    ));
}

#[tokio::test]
async fn log_stream_resumes_command_output_after_append_and_rotation() {
    let name = "log-stream-resume-output";
    let dir = make_log_dir(name);
    let active = dir.join("exec.log");
    write_lines(&active, &[jsonl("2026-05-01T07:00:00Z", "stdout", "A", 1)]);
    let stream = logs::log_stream(name, &LogStreamOptions::default())
        .await
        .unwrap();
    let entries: Vec<_> = stream.try_collect().await.unwrap();
    let saved = entries[0].cursor.to_string();

    let mut writer = std::fs::OpenOptions::new()
        .append(true)
        .open(&active)
        .unwrap();
    writeln!(
        writer,
        "{}",
        jsonl("2026-05-01T07:00:01Z", "stdout", "B", 1)
    )
    .unwrap();
    drop(writer);
    std::fs::rename(&active, dir.join("exec.log.1")).unwrap();
    write_lines(&active, &[jsonl("2026-05-01T07:00:02Z", "stdout", "C", 2)]);

    let stream = logs::log_stream(
        name,
        &LogStreamOptions {
            start: LogStreamStart::From(saved.parse().unwrap()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let entries: Vec<_> = stream.try_collect().await.unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].data.as_ref(), b"B");
    assert_eq!(entries[1].data.as_ref(), b"C");
}

#[tokio::test]
async fn log_stream_resumes_both_system_sources_across_restart() {
    let name = "log-stream-system-restart";
    let dir = make_log_dir(name);
    let exec = dir.join("exec.log");
    let runtime = dir.join("runtime.log");
    write_lines(
        &exec,
        &[r#"{"t":"2026-05-01T07:00:00Z","s":"system","d":"started"}"#.into()],
    );
    std::fs::write(&runtime, b"2026-05-01T07:00:01Z first boot\n").unwrap();
    let opts = LogStreamOptions {
        sources: vec![LogSource::System],
        ..Default::default()
    };
    let stream = logs::log_stream(name, &opts).await.unwrap();
    let entries: Vec<_> = stream.try_collect().await.unwrap();
    assert_eq!(system_texts(&entries), ["started", "first boot\n"]);
    let saved = entries.last().unwrap().cursor.to_string();

    // A restart appends lifecycle markers even if the user never runs a command.
    let mut writer = std::fs::OpenOptions::new()
        .append(true)
        .open(&exec)
        .unwrap();
    for (second, message) in [(2, "stopped"), (3, "restarted")] {
        writeln!(
            writer,
            r#"{{"t":"2026-05-01T07:00:0{second}Z","s":"system","d":"{message}"}}"#
        )
        .unwrap();
    }
    std::fs::rename(&runtime, dir.join("runtime.log.1")).unwrap();
    std::fs::write(&runtime, b"2026-05-01T07:00:04Z second boot\n").unwrap();

    let resumed = logs::log_stream(
        name,
        &LogStreamOptions {
            start: LogStreamStart::From(saved.parse().unwrap()),
            ..opts
        },
    )
    .await
    .unwrap();
    let entries: Vec<_> = resumed.try_collect().await.unwrap();
    assert_eq!(
        system_texts(&entries),
        ["stopped", "restarted", "second boot\n"]
    );
}

#[tokio::test]
async fn log_stream_pins_runtime_history_before_the_first_read_and_on_resume() {
    let name = "log-stream-rotate-during-replay";
    let log_dir = make_log_dir(name);
    let backup = log_dir.join("runtime.log.1");
    let active = log_dir.join("runtime.log");
    std::fs::write(&backup, b"already seen\nA\n").unwrap();
    std::fs::write(&active, b"B\n").unwrap();
    let opts = LogStreamOptions {
        sources: vec![LogSource::System],
        ..Default::default()
    };

    let initial = logs::log_stream(name, &opts).await.unwrap();
    let entries: Vec<_> = initial.try_collect().await.unwrap();
    let saved = entries[0].cursor.to_string();
    let history = logs::log_stream(name, &opts).await.unwrap();
    let resumed = logs::log_stream(
        name,
        &LogStreamOptions {
            start: LogStreamStart::From(saved.parse().unwrap()),
            ..opts
        },
    )
    .await
    .unwrap();

    // B has moved by the time either stream starts draining A.
    std::fs::rename(&backup, log_dir.join("runtime.log.2")).unwrap();
    std::fs::rename(&active, &backup).unwrap();
    std::fs::write(&active, b"C\n").unwrap();

    let history: Vec<_> = history.try_collect().await.unwrap();
    let resumed: Vec<_> = resumed.try_collect().await.unwrap();
    assert_eq!(
        system_texts(&history),
        ["already seen\n", "A\n", "B\n", "C\n"]
    );
    assert_eq!(system_texts(&resumed), ["A\n", "B\n", "C\n"]);
    assert!(resumed[1].cursor.to_string().starts_with("v2:"));
    assert!(!resumed[2].cursor.to_string().starts_with("v2:"));
}

#[tokio::test]
async fn log_stream_rejects_runtime_cursor_past_truncated_end() {
    let name = "log-stream-truncated-runtime";
    let path = make_log_dir(name).join("runtime.log");
    std::fs::write(&path, b"original runtime entry\n").unwrap();
    let opts = LogStreamOptions {
        sources: vec![LogSource::System],
        ..Default::default()
    };
    let stream = logs::log_stream(name, &opts).await.unwrap();
    let entries: Vec<_> = stream.try_collect().await.unwrap();
    std::fs::write(&path, b"short\n").unwrap();

    let result = logs::log_stream(
        name,
        &LogStreamOptions {
            start: LogStreamStart::From(entries[0].cursor.clone()),
            ..opts
        },
    )
    .await;
    assert!(matches!(
        result,
        Err(microsandbox::MicrosandboxError::InvalidCursor(_))
    ));
}

#[tokio::test]
async fn log_stream_reassembles_a_runtime_line_across_rotations() {
    let name = "log-stream-split-runtime-line";
    let log_dir = make_log_dir(name);
    std::fs::write(
        log_dir.join("runtime.log.2"),
        b"2026-05-01T07:00:00Z INFO oldest\n2026-05-01T08:",
    )
    .expect("write oldest file");
    std::fs::write(log_dir.join("runtime.log.1"), b"00:00Z ERROR checkpoint ")
        .expect("write middle file");
    std::fs::write(
        log_dir.join("runtime.log"),
        b"could not finish\n2026-05-01T09:00:00Z INFO active\n",
    )
    .expect("write active file");

    let opts = LogStreamOptions {
        sources: vec![LogSource::System],
        ..Default::default()
    };
    let stream = logs::log_stream(name, &opts).await.expect("open stream");
    let entries: Vec<_> = stream.try_collect().await.expect("drain stream");

    assert_eq!(
        system_texts(&entries),
        [
            "INFO oldest\n",
            "ERROR checkpoint could not finish\n",
            "INFO active\n"
        ]
    );
    assert_eq!(entries[1].timestamp, ts("2026-05-01T08:00:00Z"));

    let stream = logs::log_stream(
        name,
        &LogStreamOptions {
            start: LogStreamStart::From(entries[1].cursor.clone()),
            ..opts
        },
    )
    .await
    .expect("resume after split line");
    let resumed: Vec<_> = stream.try_collect().await.expect("drain resumed stream");

    assert_eq!(system_texts(&resumed), ["INFO active\n"]);
}

#[tokio::test]
async fn log_stream_follows_a_line_split_by_live_runtime_rotation() {
    let name = "log-stream-follow-split-runtime-line";
    let log_dir = make_log_dir(name);
    let active = log_dir.join("runtime.log");
    std::fs::write(
        &active,
        b"2026-05-01T07:00:00Z INFO first\n2026-05-01T08:00:00Z ERROR check",
    )
    .expect("write original runtime log");

    let stream = logs::log_stream(
        name,
        &LogStreamOptions {
            sources: vec![LogSource::System],
            follow: true,
            ..Default::default()
        },
    )
    .await
    .expect("open following stream");
    let mut stream = std::pin::pin!(stream);
    let first = stream.try_next().await.unwrap().expect("first entry");
    assert_eq!(first.data.as_ref(), b"INFO first\n");

    std::fs::rename(&active, log_dir.join("runtime.log.1")).expect("rotate");
    std::fs::write(&active, b"point failed\n").expect("finish line");

    let entry = tokio::time::timeout(std::time::Duration::from_secs(5), stream.try_next())
        .await
        .expect("read after rotation")
        .expect("stream entry")
        .expect("reassembled entry");

    assert_eq!(entry.timestamp, ts("2026-05-01T08:00:00Z"));
    assert_eq!(entry.data.as_ref(), b"ERROR checkpoint failed\n");
}

#[tokio::test]
async fn log_stream_dates_untimestamped_rotated_runtime_lines_by_their_own_file() {
    let name = "log-stream-rotated-runtime-mtime";
    let log_dir = make_log_dir(name);
    let rotated = log_dir.join("runtime.log.1");
    write_lines(
        &rotated,
        &["thread panicked without a timestamp".to_string()],
    );
    let rotated_mtime = ts("2026-01-01T00:00:00Z");
    std::fs::File::options()
        .write(true)
        .open(&rotated)
        .expect("open rotated file")
        .set_modified(rotated_mtime.into())
        .expect("set rotated mtime");
    write_lines(
        &log_dir.join("runtime.log"),
        &["2026-05-01T09:00:00.000Z INFO active".to_string()],
    );

    let stream = logs::log_stream(
        name,
        &LogStreamOptions {
            sources: vec![LogSource::System],
            ..Default::default()
        },
    )
    .await
    .expect("open stream");
    let entries: Vec<_> = stream.try_collect().await.expect("drain stream");

    let untimestamped = entries
        .iter()
        .find(|e| e.data.as_ref() == b"thread panicked without a timestamp\n")
        .expect("rotated line is read");
    assert_eq!(untimestamped.timestamp, rotated_mtime);
}

#[tokio::test]
async fn log_stream_resume_from_cursor_continues_after_seen_entries() {
    let name = "log-stream-resume";
    let log_dir = make_log_dir(name);
    write_lines(
        &log_dir.join("exec.log"),
        &[
            jsonl("2026-05-01T10:00:00.000Z", "stdout", "a", 1),
            jsonl("2026-05-01T10:00:01.000Z", "stdout", "b", 1),
            jsonl("2026-05-01T10:00:02.000Z", "stdout", "c", 1),
        ],
    );

    // First pass: drain everything to grab a cursor.
    let stream = logs::log_stream(name, &LogStreamOptions::default())
        .await
        .expect("first stream");
    let entries: Vec<_> = stream.try_collect().await.expect("drain first stream");
    assert_eq!(entries.len(), 3);
    let cursor_after_b = entries[1].cursor.clone();

    // Second pass: resume from cursor; should yield only "c".
    let stream2 = logs::log_stream(
        name,
        &LogStreamOptions {
            start: LogStreamStart::From(cursor_after_b),
            ..Default::default()
        },
    )
    .await
    .expect("resume stream");
    let entries2: Vec<_> = stream2.try_collect().await.expect("drain resumed stream");
    assert_eq!(entries2.len(), 1);
    assert_eq!(entries2[0].data.as_ref(), b"c");
}

#[tokio::test]
async fn log_stream_cursor_serializes_and_round_trips() {
    let name = "log-stream-cursor-rt";
    let log_dir = make_log_dir(name);
    write_lines(
        &log_dir.join("exec.log"),
        &[jsonl("2026-05-01T10:00:00.000Z", "stdout", "x", 1)],
    );

    let stream = logs::log_stream(name, &LogStreamOptions::default())
        .await
        .expect("open stream");
    let entries: Vec<_> = stream.try_collect().await.expect("drain");
    assert_eq!(entries.len(), 1);

    // Cursor round-trips through string form.
    let cursor_str = entries[0].cursor.to_string();
    assert_eq!(cursor_str.starts_with("win1:"), cfg!(windows));
    let parsed: LogCursor = cursor_str.parse().expect("cursor parses");
    assert_eq!(parsed, entries[0].cursor);
}

#[tokio::test]
async fn log_stream_follow_picks_up_appended_entries() {
    let name = "log-stream-follow";
    let log_dir = make_log_dir(name);
    write_lines(
        &log_dir.join("exec.log"),
        &[jsonl("2026-05-01T10:00:00.000Z", "stdout", "first", 1)],
    );

    let stream = logs::log_stream(
        name,
        &LogStreamOptions {
            follow: true,
            ..Default::default()
        },
    )
    .await
    .expect("open follow stream");
    let mut stream = Box::pin(stream);
    use futures::StreamExt;

    // First entry from backfill.
    let first = tokio::time::timeout(std::time::Duration::from_secs(3), stream.next())
        .await
        .expect("first entry within 3s")
        .expect("stream not ended")
        .expect("not an error");
    assert_eq!(first.data.as_ref(), b"first");

    // Append a new entry.
    write_lines(
        &log_dir.join("exec.log"),
        &[
            jsonl("2026-05-01T10:00:00.000Z", "stdout", "first", 1),
            jsonl("2026-05-01T10:00:01.000Z", "stdout", "second", 1),
        ],
    );

    let second = tokio::time::timeout(std::time::Duration::from_secs(5), stream.next())
        .await
        .expect("second entry within 5s")
        .expect("stream not ended")
        .expect("not an error");
    assert_eq!(second.data.as_ref(), b"second");
}

#[tokio::test]
async fn read_logs_returns_sorted_snapshot() {
    let name = "read-logs-sorted";
    let log_dir = make_log_dir(name);
    // Put runtime.log (older) and exec.log (newer) — read_logs
    // should sort the merged result chronologically.
    write_lines(
        &log_dir.join("runtime.log"),
        &["2026-05-01T08:00:00.000Z INFO early runtime".to_string()],
    );
    write_lines(
        &log_dir.join("exec.log"),
        &[jsonl(
            "2026-05-01T09:00:00.000Z",
            "stdout",
            "late stdout",
            1,
        )],
    );

    let entries = logs::read_logs(
        name,
        &LogOptions {
            sources: vec![LogSource::Stdout, LogSource::System],
            ..Default::default()
        },
    )
    .await
    .expect("snapshot read");

    // Chronological order: runtime (08:00) before exec stdout (09:00).
    assert!(
        entries.len() >= 2,
        "expected at least 2 entries: {entries:?}"
    );
    assert!(
        std::str::from_utf8(&entries[0].data)
            .unwrap_or("")
            .contains("early runtime"),
        "expected runtime entry first: {entries:?}",
    );
    assert!(
        entries[entries.len() - 1].data.as_ref() == b"late stdout",
        "expected stdout entry last: {entries:?}",
    );
}

#[tokio::test]
async fn read_logs_sorted_cursor_resumes_after_selected_entry() {
    let name = "read-logs-sorted-cursor-resume";
    let log_dir = make_log_dir(name);
    write_lines(
        &log_dir.join("exec.log"),
        &[
            jsonl("2026-05-01T10:00:00.000Z", "stdout", "a", 1),
            jsonl("2026-05-01T10:02:00.000Z", "stdout", "c", 1),
        ],
    );
    write_lines(
        &log_dir.join("runtime.log"),
        &["2026-05-01T10:01:00.000Z INFO b".to_string()],
    );

    let entries = logs::read_logs(
        name,
        &LogOptions {
            sources: vec![LogSource::Stdout, LogSource::System],
            ..Default::default()
        },
    )
    .await
    .expect("snapshot read");

    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].data.as_ref(), b"a");
    assert!(
        std::str::from_utf8(&entries[1].data)
            .unwrap()
            .contains("INFO b")
    );
    assert_eq!(entries[2].data.as_ref(), b"c");

    let stream = logs::log_stream(
        name,
        &LogStreamOptions {
            sources: vec![LogSource::Stdout, LogSource::System],
            start: LogStreamStart::From(entries[1].cursor.clone()),
            follow: false,
            ..Default::default()
        },
    )
    .await
    .expect("resume stream");
    let resumed: Vec<_> = stream.try_collect().await.expect("drain resumed stream");

    assert_eq!(resumed.len(), 1);
    assert_eq!(resumed[0].data.as_ref(), b"c");
}

#[tokio::test]
async fn read_logs_snapshot_cursor_advances_past_since_filtered_entries() {
    let name = "read-logs-snapshot-cursor-since-filter";
    let log_dir = make_log_dir(name);
    write_lines(
        &log_dir.join("exec.log"),
        &[jsonl("2026-05-01T10:00:00.000Z", "stdout", "old", 1)],
    );

    let snapshot = logs::read_logs_snapshot(
        name,
        &LogOptions {
            since: Some(ts("2026-05-01T10:01:00.000Z")),
            ..Default::default()
        },
    )
    .await
    .expect("snapshot read");

    assert!(snapshot.entries.is_empty());

    let stream = logs::log_stream(
        name,
        &LogStreamOptions {
            start: LogStreamStart::From(snapshot.cursor),
            follow: false,
            ..Default::default()
        },
    )
    .await
    .expect("resume stream");
    let resumed: Vec<_> = stream.try_collect().await.expect("drain resumed stream");

    assert!(
        resumed.is_empty(),
        "since-filtered entries replayed after snapshot cursor: {resumed:?}"
    );
}

#[tokio::test]
async fn log_stream_invalid_cursor_returns_error_upfront() {
    let name = "log-stream-invalid-cursor";
    let log_dir = make_log_dir(name);
    write_lines(
        &log_dir.join("exec.log"),
        &[jsonl("2026-05-01T10:00:00.000Z", "stdout", "a", 1)],
    );

    // Craft a cursor pointing at a non-existent exec.log generation.
    // We get a valid cursor first, then mangle the string. Simpler:
    // use a cursor from a different sandbox name.
    let other = "log-stream-invalid-cursor-other";
    let other_dir = make_log_dir(other);
    write_lines(
        &other_dir.join("exec.log"),
        &[jsonl("2026-05-01T10:00:00.000Z", "stdout", "x", 1)],
    );
    let other_stream = logs::log_stream(other, &LogStreamOptions::default())
        .await
        .expect("open other stream");
    let other_entries: Vec<_> = other_stream
        .try_collect()
        .await
        .expect("drain other stream");
    let foreign_cursor = other_entries[0].cursor.clone();

    // Resume the first sandbox with the other sandbox's cursor.
    // The exec generation won't match, so InvalidCursor fires.
    let result = logs::log_stream(
        name,
        &LogStreamOptions {
            start: LogStreamStart::From(foreign_cursor),
            ..Default::default()
        },
    )
    .await;
    assert!(
        matches!(
            result,
            Err(microsandbox::MicrosandboxError::InvalidCursor(_))
        ),
        "expected InvalidCursor, got: {:?}",
        result.as_ref().err(),
    );
}
