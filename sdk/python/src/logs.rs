use std::pin::Pin;
use std::sync::Arc;

use futures::StreamExt;
use microsandbox::logs::{NetworkEvent, NetworkEventStream};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use tokio::sync::Mutex;

use crate::error::to_py_err;
use crate::helpers::{extract_str_enum, str_enum_member};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// One captured log entry from `exec.log`.
#[pyclass(name = "LogEntry")]
pub struct PyLogEntry {
    /// Wall-clock capture time as ms since Unix epoch (UTC).
    #[pyo3(get)]
    pub timestamp_ms: f64,

    /// Log source as a `LogSource` member.
    pub source: String,

    /// Relay-monotonic session id. `None` for system lifecycle
    /// markers (which aren't tied to a specific session).
    #[pyo3(get)]
    pub session_id: Option<u64>,

    /// Opaque resume token. Pass back to `Sandbox.log_stream` via
    /// `from_cursor` to resume immediately after this entry.
    #[pyo3(get)]
    pub cursor: String,

    /// Captured chunk's bytes.
    pub data: Vec<u8>,
}

#[pymethods]
impl PyLogEntry {
    #[getter]
    fn source(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        str_enum_member(py, "LogSource", &self.source)
    }

    #[getter]
    fn data<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.data)
    }

    /// UTF-8 lossy decode of `data`.
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.data).into_owned()
    }

    fn __repr__(&self) -> String {
        format!(
            "LogEntry(source={:?}, session_id={:?}, timestamp_ms={}, len={})",
            self.source,
            self.session_id,
            self.timestamp_ms,
            self.data.len()
        )
    }
}

type LogStreamInner = Pin<
    Box<
        dyn futures::Stream<Item = microsandbox::MicrosandboxResult<microsandbox::logs::LogEntry>>
            + Send,
    >,
>;

/// Async iterator over a live log stream. Yielded objects are
/// [`PyLogEntry`] values; iteration ends naturally when the stream
/// drains (snapshot mode or `until_ms` reached) and raises on a
/// fatal stream error.
#[pyclass(name = "LogStream")]
pub struct PyLogStream {
    stream: Arc<Mutex<LogStreamInner>>,
}

impl PyLogStream {
    pub fn new(
        stream: impl futures::Stream<
            Item = microsandbox::MicrosandboxResult<microsandbox::logs::LogEntry>,
        > + Send
        + 'static,
    ) -> Self {
        Self {
            stream: Arc::new(Mutex::new(Box::pin(stream))),
        }
    }
}

#[pymethods]
impl PyLogStream {
    fn __aiter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __anext__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let stream = self.stream.clone();
        crate::runtime::future_into_py(py, async move {
            let mut guard = stream.lock().await;
            match guard.next().await {
                Some(Ok(entry)) => Ok(convert_entry(entry)),
                Some(Err(e)) => Err(to_py_err(e)),
                None => Err(pyo3::exceptions::PyStopAsyncIteration::new_err(())),
            }
        })
    }
}

/// One host-generated network policy decision.
#[pyclass(name = "NetworkEvent")]
pub struct PyNetworkEvent(NetworkEvent);

#[pymethods]
impl PyNetworkEvent {
    #[getter]
    fn kind(&self) -> &'static str {
        self.0.record.kind.as_str()
    }

    #[getter]
    fn outcome(&self) -> &'static str {
        self.0.record.outcome.as_str()
    }

    #[getter]
    fn destination(&self) -> &str {
        &self.0.record.destination
    }

    #[getter]
    fn protocol(&self) -> &str {
        &self.0.record.protocol
    }

    #[getter]
    fn direction(&self) -> &'static str {
        self.0.record.direction_name()
    }

    #[getter]
    fn reason(&self) -> Option<&str> {
        self.0.record.reason.as_deref()
    }

    #[getter]
    fn peer(&self) -> Option<String> {
        self.0.record.peer.map(|peer| peer.to_string())
    }

    #[getter]
    fn guest_dst(&self) -> Option<String> {
        self.0.record.guest_dst.map(|dst| dst.to_string())
    }

    #[getter]
    fn secret_env_var(&self) -> Option<&str> {
        self.0
            .record
            .secret
            .as_ref()
            .map(|secret| secret.secret_env_var.as_str())
    }

    #[getter]
    fn location(&self) -> Option<&str> {
        self.0
            .record
            .secret
            .as_ref()
            .map(|secret| secret.location.as_str())
    }

    #[getter]
    fn field(&self) -> Option<&str> {
        self.0
            .record
            .secret
            .as_ref()
            .and_then(|secret| secret.field.as_deref())
    }

    #[getter]
    fn method(&self) -> Option<&str> {
        self.0
            .record
            .secret
            .as_ref()
            .and_then(|secret| secret.method.as_deref())
    }

    #[getter]
    fn path(&self) -> Option<&str> {
        self.0
            .record
            .secret
            .as_ref()
            .and_then(|secret| secret.path.as_deref())
    }

    #[getter]
    fn http2_stream_id(&self) -> Option<u32> {
        self.0
            .record
            .secret
            .as_ref()
            .and_then(|secret| secret.http2_stream_id)
    }

    #[getter]
    fn cursor(&self) -> String {
        self.0.cursor.to_string()
    }

    #[getter]
    fn timestamp_ms(&self) -> i64 {
        self.0.timestamp_ms
    }
}

/// Async iterator of network policy events from a local sandbox.
#[pyclass(name = "NetworkEventStream")]
pub struct PyNetworkEventStream {
    stream: Arc<Mutex<NetworkEventStream>>,
}

impl PyNetworkEventStream {
    pub fn new(stream: NetworkEventStream) -> Self {
        Self {
            stream: Arc::new(Mutex::new(stream)),
        }
    }
}

#[pymethods]
impl PyNetworkEventStream {
    fn __aiter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __anext__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let stream = self.stream.clone();
        crate::runtime::future_into_py(py, async move {
            let mut guard = stream.lock().await;
            match guard.next().await {
                Some(Ok(event)) => Ok(PyNetworkEvent(event)),
                Some(Err(error)) => Err(to_py_err(error)),
                None => Err(pyo3::exceptions::PyStopAsyncIteration::new_err(())),
            }
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Convert a Rust `LogEntry` into the Python class.
pub fn convert_entry(entry: microsandbox::logs::LogEntry) -> PyLogEntry {
    let source = match entry.source {
        microsandbox::logs::LogSource::Stdout => "stdout",
        microsandbox::logs::LogSource::Stderr => "stderr",
        microsandbox::logs::LogSource::Output => "output",
        microsandbox::logs::LogSource::System => "system",
    };
    PyLogEntry {
        timestamp_ms: entry.timestamp.timestamp_millis() as f64,
        source: source.to_string(),
        session_id: entry.session_id,
        cursor: entry.cursor.to_string(),
        data: entry.data.to_vec(),
    }
}

/// Build a [`microsandbox::logs::LogOptions`] from the keyword args the
/// Python snapshot-log methods accept.
pub fn parse_log_options(
    py: Python<'_>,
    tail: Option<usize>,
    since_ms: Option<f64>,
    until_ms: Option<f64>,
    sources: Option<Vec<Py<PyAny>>>,
) -> PyResult<microsandbox::logs::LogOptions> {
    use microsandbox::logs::{LogOptions, LogSource};

    let mut opts = LogOptions {
        tail,
        since: since_ms.and_then(ms_to_datetime),
        until: until_ms.and_then(ms_to_datetime),
        sources: Vec::new(),
    };
    if let Some(src) = sources {
        for source in src {
            let s = extract_str_enum(source.bind(py), "LogReadSource")?;
            match s.as_str() {
                "stdout" => opts.sources.push(LogSource::Stdout),
                "stderr" => opts.sources.push(LogSource::Stderr),
                "output" => opts.sources.push(LogSource::Output),
                "system" => opts.sources.push(LogSource::System),
                "all" => {
                    opts.sources = vec![
                        LogSource::Stdout,
                        LogSource::Stderr,
                        LogSource::Output,
                        LogSource::System,
                    ];
                }
                other => {
                    return Err(pyo3::exceptions::PyValueError::new_err(format!(
                        "unknown log source {other:?}"
                    )));
                }
            }
        }
    }

    Ok(opts)
}

/// Build a [`microsandbox::logs::LogStreamOptions`] from the keyword
/// args the Python method accepts. `since_ms` and `from_cursor` are
/// mutually exclusive.
pub fn parse_log_stream_options(
    py: Python<'_>,
    sources: Option<Vec<Py<PyAny>>>,
    since_ms: Option<f64>,
    from_cursor: Option<String>,
    until_ms: Option<f64>,
    follow: bool,
) -> PyResult<microsandbox::logs::LogStreamOptions> {
    use microsandbox::logs::{LogCursor, LogCursorParseError, LogSource, LogStreamStart};

    if since_ms.is_some() && from_cursor.is_some() {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "since_ms and from_cursor are mutually exclusive",
        ));
    }
    let start = if let Some(ms) = since_ms {
        let ts = ms_to_datetime(ms).ok_or_else(|| {
            pyo3::exceptions::PyValueError::new_err(format!("invalid since_ms value {ms}"))
        })?;
        LogStreamStart::Since(ts)
    } else if let Some(token) = from_cursor.as_deref() {
        let cursor: LogCursor = token.parse().map_err(|e: LogCursorParseError| {
            pyo3::exceptions::PyValueError::new_err(format!("invalid from_cursor: {e}"))
        })?;
        LogStreamStart::From(cursor)
    } else {
        LogStreamStart::Beginning
    };
    let mut engine_sources = Vec::new();
    if let Some(src) = sources {
        for source in src {
            let s = extract_str_enum(source.bind(py), "LogReadSource")?;
            match s.as_str() {
                "stdout" => engine_sources.push(LogSource::Stdout),
                "stderr" => engine_sources.push(LogSource::Stderr),
                "output" => engine_sources.push(LogSource::Output),
                "system" => engine_sources.push(LogSource::System),
                "all" => {
                    engine_sources = vec![
                        LogSource::Stdout,
                        LogSource::Stderr,
                        LogSource::Output,
                        LogSource::System,
                    ];
                }
                other => {
                    return Err(pyo3::exceptions::PyValueError::new_err(format!(
                        "unknown log source {other:?}"
                    )));
                }
            }
        }
    }
    Ok(microsandbox::logs::LogStreamOptions {
        sources: engine_sources,
        start,
        until: until_ms.and_then(ms_to_datetime),
        follow,
    })
}

fn ms_to_datetime(ms: f64) -> Option<chrono::DateTime<chrono::Utc>> {
    let secs = (ms / 1000.0).trunc() as i64;
    let nsecs = ((ms - secs as f64 * 1000.0) * 1_000_000.0).round() as u32;
    chrono::DateTime::from_timestamp(secs, nsecs)
}
