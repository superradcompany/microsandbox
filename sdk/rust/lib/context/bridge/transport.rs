//! Host-supplied RPC and byte-stream transport traits for [`BridgeContext`](super::BridgeContext).

use futures::future::BoxFuture;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::error::{Operation, UnsupportedReason};
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Bidirectional async byte stream connecting [`AgentClient`](crate::agent::AgentClient) to an
/// in-VM `agentd` instance over a portable host bridge (e.g. Wasm vsock, WebView stream, or
/// future `wakrun` runtime).
pub trait BridgeByteStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

/// Host-supplied RPC and byte-stream transport backing [`BridgeContext`](super::BridgeContext).
///
/// Implemented once per host environment:
/// - Browser `/web` (`wasm-bindgen` driving `@microsandbox/wasm`)
/// - iOS / macOS (`WKWebViewEngine` via UniFFI)
/// - Android (`AndroidWebViewEngine` via UniFFI)
/// - Future native `wakrun` runtime
pub trait BridgeTransport: Send + Sync + 'static {
    /// Invoke a host runtime RPC method (e.g. `"msb.sandbox.create"`).
    fn call<'a>(
        &'a self,
        method: &'a str,
        params: Value,
    ) -> BoxFuture<'a, MicrosandboxResult<Value>>;

    /// Open a raw byte stream to the named sandbox's `agentd` vsock endpoint so
    /// `sdk/rust` can drive `exec`, `exec_stream`, `fs`, `jobs`, `ping`, and
    /// `touch` directly over [`AgentClient`](crate::agent::AgentClient).
    fn open_agent_stream<'a>(
        &'a self,
        _name: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<Box<dyn BridgeByteStream>>> {
        Box::pin(async {
            Err(MicrosandboxError::Unsupported {
                op: Operation::SandboxClient,
                reason: UnsupportedReason::LocalOnly,
            })
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl<T> BridgeByteStream for T where T: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
