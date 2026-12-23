//! Foreign RPC bridge trait and Tokio adapters backing [`BridgeContext`](microsandbox::BridgeContext).

use std::sync::Arc;

use futures::future::BoxFuture;
use microsandbox::{BridgeTransport, MicrosandboxError, MicrosandboxResult};
use serde_json::{Value, json};
use tokio::task::spawn_blocking;

use crate::error::NativeBridgeError;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Foreign-implemented RPC bridge backing [`NativeBridgeClient`](crate::NativeBridgeClient).
///
/// Implemented once per mobile platform:
/// - Swift (`WKWebViewEngine`)
/// - Kotlin (`AndroidWebViewEngine`)
/// - Future native `wakrun` runtime
#[uniffi::export(with_foreign)]
pub trait NativeBridgeTransport: Send + Sync {
    /// Invoke a host runtime RPC method (e.g. `"msb.sandbox.create"`) with a
    /// JSON-encoded parameter object and return a JSON-encoded result object.
    fn call(&self, method: String, params_json: String) -> Result<String, NativeBridgeError>;
}

/// No-op [`BridgeTransport`] used by stateless config validation builders.
pub(crate) struct NoopTransport;

/// Adapts a foreign [`NativeBridgeTransport`] into `sdk/rust`'s async [`BridgeTransport`].
pub(crate) struct ForeignBridgeAdapter {
    pub(crate) foreign: Arc<dyn NativeBridgeTransport>,
    /// When true, invoke `foreign.call` synchronously on the caller's thread
    /// inside the `current_thread` runtime instead of hopping onto Tokio's
    /// blocking pool. Required for `dart:ffi` `NativeCallable.isolateLocal`.
    pub(crate) inline: bool,
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl BridgeTransport for NoopTransport {
    fn call<'a>(
        &'a self,
        _method: &'a str,
        _params: Value,
    ) -> BoxFuture<'a, MicrosandboxResult<Value>> {
        Box::pin(async { Ok(json!({})) })
    }
}

impl BridgeTransport for ForeignBridgeAdapter {
    fn call<'a>(
        &'a self,
        method: &'a str,
        params: Value,
    ) -> BoxFuture<'a, MicrosandboxResult<Value>> {
        let foreign = Arc::clone(&self.foreign);
        let inline = self.inline;
        let method = method.to_owned();
        let params_json = params.to_string();

        Box::pin(async move {
            let reply_text = if inline {
                foreign
                    .call(method, params_json)
                    .map_err(MicrosandboxError::from)?
            } else {
                spawn_blocking(move || foreign.call(method, params_json))
                    .await
                    .map_err(|e| MicrosandboxError::Custom(format!("bridge task failed: {e}")))?
                    .map_err(MicrosandboxError::from)?
            };

            if reply_text.trim().is_empty() {
                return Ok(json!({}));
            }

            serde_json::from_str(&reply_text).map_err(|e| {
                MicrosandboxError::Custom(format!("invalid foreign bridge RPC JSON: {e}"))
            })
        })
    }
}
