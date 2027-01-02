//! Tracing layers used by the machine command and its startup diagnostics tests.

use tracing::Subscriber;
use tracing_subscriber::filter::Directive;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::prelude::*;
use tracing_subscriber::{EnvFilter, fmt};

use crate::logging::LogLevel;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Build the runtime's plain and JSON tracing layers with the same filter.
pub fn runtime_subscriber(
    level: LogLevel,
    plain: impl for<'a> MakeWriter<'a> + Send + Sync + 'static,
    json: impl for<'a> MakeWriter<'a> + Send + Sync + 'static,
) -> impl Subscriber + Send + Sync {
    tracing_subscriber::registry()
        .with(tracing_filter(level))
        .with(fmt::layer().with_ansi(false).with_writer(plain))
        .with(
            fmt::layer()
                .json()
                .with_current_span(false)
                .with_span_list(false)
                .with_writer(json),
        )
}

/// Keep terminal and runtime verbosity and OCI filtering consistent.
pub fn tracing_filter(level: LogLevel) -> EnvFilter {
    // oci_client logs auth tokens in debug mode.
    // https://github.com/oras-project/rust-oci-client/issues/254
    EnvFilter::new(level.as_str()).add_directive("oci_client=info".parse::<Directive>().unwrap())
}
