//! `wasm-bindgen` bridge transport and [`WasmBridgeClient`] lifecycle adapter.

use std::sync::Arc;

use chrono::DateTime;
use futures::future::BoxFuture;
#[cfg(all(target_arch = "wasm32", not(target_feature = "atomics")))]
use js_sys::Reflect;
use js_sys::{Function, Promise};
use microsandbox::logs::LogOptions;
use microsandbox::{
    BridgeContext, BridgeTransport, Context, MicrosandboxError, MicrosandboxResult,
    bridge_error_json, build_portable_sandbox_config, build_portable_volume_config,
};
use serde_json::{Value, json};
#[cfg(all(target_arch = "wasm32", not(target_feature = "atomics")))]
use tokio::sync::oneshot;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::future_to_promise;
#[cfg(all(target_arch = "wasm32", not(target_feature = "atomics")))]
use wasm_bindgen_futures::{JsFuture, spawn_local};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

pub(crate) struct NoopTransport;

#[cfg(all(target_arch = "wasm32", not(target_feature = "atomics")))]
struct JsRpcHandle(Function);

struct JsBridgeTransport {
    #[cfg(all(target_arch = "wasm32", not(target_feature = "atomics")))]
    rpc: JsRpcHandle,
}

/// Rust-backed bridge client exposed to browser/Node JS via `wasm-bindgen`.
///
/// Drives the real `sdk/rust` [`BridgeContext`], builders, defaults,
/// `NetworkPolicy`, and validation over a host-supplied JS RPC callback.
#[wasm_bindgen]
pub struct WasmBridgeClient {
    context: Arc<BridgeContext>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

#[wasm_bindgen]
impl WasmBridgeClient {
    /// Construct a new Rust [`BridgeContext`] client backed by a JS RPC function
    /// `(method: string, paramsJson: string) => Promise<string> | string`.
    #[wasm_bindgen(constructor)]
    pub fn new(rpc_callback: Function) -> Self {
        #[cfg(all(target_arch = "wasm32", not(target_feature = "atomics")))]
        let transport = Arc::new(JsBridgeTransport {
            rpc: JsRpcHandle(rpc_callback),
        });
        #[cfg(not(all(target_arch = "wasm32", not(target_feature = "atomics"))))]
        let transport = {
            let _ = rpc_callback;
            Arc::new(JsBridgeTransport {})
        };

        Self {
            context: BridgeContext::new(transport),
        }
    }

    /// Build, validate, and create a sandbox through `sdk/rust` [`BridgeContext`].
    #[wasm_bindgen(js_name = createSandbox)]
    pub fn create_sandbox(&self, spec_json: &str) -> Promise {
        let ctx = Arc::clone(&self.context);
        let raw = spec_json.to_owned();

        future_to_promise(async move {
            let spec = parse_json(&raw).map_err(err_to_js)?;
            let config = build_portable_sandbox_config(ctx.clone() as Arc<dyn Context>, &spec)
                .await
                .map_err(err_to_js)?;
            let config_json = serde_json::to_value(&config)
                .map_err(|e| err_to_js(MicrosandboxError::InvalidConfig(e.to_string())))?;
            let sandbox = ctx.sandboxes().create(config).await.map_err(err_to_js)?;
            let out = json!({
                "name": sandbox.name(),
                "config": config_json,
            });
            Ok(JsValue::from_str(&out.to_string()))
        })
    }

    /// Look up a sandbox by name via `sdk/rust`.
    #[wasm_bindgen(js_name = getSandbox)]
    pub fn get_sandbox(&self, name: &str) -> Promise {
        let ctx = Arc::clone(&self.context);
        let name = name.to_owned();

        future_to_promise(async move {
            let sandbox = ctx.sandboxes().get(&name).await.map_err(err_to_js)?;
            let out = json!({
                "name": sandbox.name(),
            });
            Ok(JsValue::from_str(&out.to_string()))
        })
    }

    /// List sandboxes via `sdk/rust`.
    #[wasm_bindgen(js_name = listSandboxes)]
    pub fn list_sandboxes(&self) -> Promise {
        let ctx = Arc::clone(&self.context);

        future_to_promise(async move {
            let page = ctx.sandboxes().list().await.map_err(err_to_js)?;
            let items: Vec<Value> = page
                .sandboxes
                .iter()
                .map(|sb| json!({ "name": sb.name() }))
                .collect();
            let out = json!({
                "items": items,
                "nextCursor": page.next_cursor,
            });
            Ok(JsValue::from_str(&out.to_string()))
        })
    }

    /// Start an existing stopped sandbox by name.
    #[wasm_bindgen(js_name = startSandbox)]
    pub fn start_sandbox(&self, name: &str) -> Promise {
        let ctx = Arc::clone(&self.context);
        let name = name.to_owned();

        future_to_promise(async move {
            let sandbox = ctx.sandboxes().start(&name).await.map_err(err_to_js)?;
            let out = json!({
                "name": sandbox.name(),
            });
            Ok(JsValue::from_str(&out.to_string()))
        })
    }

    /// Gracefully stop a sandbox by name.
    #[wasm_bindgen(js_name = stopSandbox)]
    pub fn stop_sandbox(&self, name: &str) -> Promise {
        let ctx = Arc::clone(&self.context);
        let name = name.to_owned();

        future_to_promise(async move {
            ctx.sandbox_ops()
                .stop(ctx.clone() as Arc<dyn Context>, &name)
                .await
                .map_err(err_to_js)?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// Force-kill a sandbox by name.
    #[wasm_bindgen(js_name = killSandbox)]
    pub fn kill_sandbox(&self, name: &str) -> Promise {
        let ctx = Arc::clone(&self.context);
        let name = name.to_owned();

        future_to_promise(async move {
            ctx.sandbox_ops()
                .kill(ctx.clone() as Arc<dyn Context>, &name)
                .await
                .map_err(err_to_js)?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// Remove a sandbox by name.
    #[wasm_bindgen(js_name = removeSandbox)]
    pub fn remove_sandbox(&self, name: &str) -> Promise {
        let ctx = Arc::clone(&self.context);
        let name = name.to_owned();

        future_to_promise(async move {
            ctx.sandboxes().remove(&name).await.map_err(err_to_js)?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// Fetch live metrics for a sandbox via `sdk/rust`.
    #[wasm_bindgen(js_name = sandboxMetrics)]
    pub fn sandbox_metrics(&self, name: &str) -> Promise {
        let ctx = Arc::clone(&self.context);
        let name = name.to_owned();

        future_to_promise(async move {
            let sandbox = ctx.sandboxes().get(&name).await.map_err(err_to_js)?;
            let metrics = sandbox.metrics().await.map_err(err_to_js)?;
            let out = json!({
                "cpuPercent": metrics.cpu_percent,
                "vcpuTimeNs": metrics.vcpu_time_ns,
                "memoryBytes": metrics.memory_bytes,
                "memoryLimitBytes": metrics.memory_limit_bytes,
                "diskReadBytes": metrics.disk_read_bytes,
                "diskWriteBytes": metrics.disk_write_bytes,
                "netRxBytes": metrics.net_rx_bytes,
                "netTxBytes": metrics.net_tx_bytes,
                "uptimeMs": metrics.uptime.as_millis() as u64,
                "timestampMs": metrics.timestamp.timestamp_millis(),
            });
            Ok(JsValue::from_str(&out.to_string()))
        })
    }

    /// Fetch sandbox log entries via `sdk/rust`.
    #[wasm_bindgen(js_name = sandboxLogs)]
    pub fn sandbox_logs(&self, name: &str, tail: Option<u32>, since_ms: Option<f64>) -> Promise {
        let ctx = Arc::clone(&self.context);
        let name = name.to_owned();

        future_to_promise(async move {
            let opts = LogOptions {
                tail: tail.map(|n| n as usize),
                since: since_ms.and_then(|ms| DateTime::from_timestamp_millis(ms as i64)),
                until: None,
                sources: Vec::new(),
            };
            let entries = ctx
                .sandbox_ops()
                .logs(ctx.clone() as Arc<dyn Context>, &name, &opts)
                .await
                .map_err(err_to_js)?;
            let out: Vec<Value> = entries
                .iter()
                .map(|entry| {
                    json!({
                        "timestampMs": entry.timestamp.timestamp_millis(),
                        "line": String::from_utf8_lossy(&entry.data),
                    })
                })
                .collect();
            Ok(JsValue::from_str(&Value::Array(out).to_string()))
        })
    }

    /// Validate and create a named volume via `sdk/rust`.
    #[wasm_bindgen(js_name = createVolume)]
    pub fn create_volume(&self, spec_json: &str) -> Promise {
        let ctx = Arc::clone(&self.context);
        let raw = spec_json.to_owned();

        future_to_promise(async move {
            let spec = parse_json(&raw).map_err(err_to_js)?;
            let config = build_portable_volume_config(&spec).map_err(err_to_js)?;
            let vol = ctx.volumes().create(config).await.map_err(err_to_js)?;
            let out = json!({
                "name": vol.name(),
            });
            Ok(JsValue::from_str(&out.to_string()))
        })
    }

    /// Look up a named volume via `sdk/rust`.
    #[wasm_bindgen(js_name = getVolume)]
    pub fn get_volume(&self, name: &str) -> Promise {
        let ctx = Arc::clone(&self.context);
        let name = name.to_owned();

        future_to_promise(async move {
            let vol = ctx.volumes().get(&name).await.map_err(err_to_js)?;
            let out = json!({
                "name": vol.name(),
            });
            Ok(JsValue::from_str(&out.to_string()))
        })
    }

    /// List named volumes via `sdk/rust`.
    #[wasm_bindgen(js_name = listVolumes)]
    pub fn list_volumes(&self) -> Promise {
        let ctx = Arc::clone(&self.context);

        future_to_promise(async move {
            let vols = ctx.volumes().list().await.map_err(err_to_js)?;
            let items: Vec<Value> = vols.iter().map(|v| json!({ "name": v.name() })).collect();
            Ok(JsValue::from_str(&json!({ "items": items }).to_string()))
        })
    }

    /// Remove a named volume via `sdk/rust`.
    #[wasm_bindgen(js_name = removeVolume)]
    pub fn remove_volume(&self, name: &str) -> Promise {
        let ctx = Arc::clone(&self.context);
        let name = name.to_owned();

        future_to_promise(async move {
            ctx.volumes().remove(&name).await.map_err(err_to_js)?;
            Ok(JsValue::UNDEFINED)
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

#[cfg(all(target_arch = "wasm32", not(target_feature = "atomics")))]
// SAFETY: Standard `wasm32-unknown-unknown` without atomics is strictly single-threaded.
unsafe impl Send for JsRpcHandle {}

#[cfg(all(target_arch = "wasm32", not(target_feature = "atomics")))]
// SAFETY: Standard `wasm32-unknown-unknown` without atomics is strictly single-threaded.
unsafe impl Sync for JsRpcHandle {}

impl BridgeTransport for NoopTransport {
    fn call<'a>(
        &'a self,
        _method: &'a str,
        _params: Value,
    ) -> BoxFuture<'a, MicrosandboxResult<Value>> {
        Box::pin(async { Ok(json!({})) })
    }
}

impl BridgeTransport for JsBridgeTransport {
    fn call<'a>(
        &'a self,
        method: &'a str,
        params: Value,
    ) -> BoxFuture<'a, MicrosandboxResult<Value>> {
        #[cfg(all(target_arch = "wasm32", not(target_feature = "atomics")))]
        {
            let method = method.to_owned();
            let params_json = params.to_string();
            let callback = self.rpc.0.clone();

            Box::pin(async move {
                let (tx, rx) = oneshot::channel();
                spawn_local(async move {
                    let result = invoke_js_rpc(&callback, &method, &params_json).await;
                    let _ = tx.send(result);
                });
                rx.await.map_err(|_| {
                    MicrosandboxError::Custom("JS bridge RPC task was cancelled".to_owned())
                })?
            })
        }
        #[cfg(not(all(target_arch = "wasm32", not(target_feature = "atomics"))))]
        {
            let _ = (method, params);
            Box::pin(async {
                Err(MicrosandboxError::Custom(
                    "JsBridgeTransport requires wasm32-unknown-unknown".to_owned(),
                ))
            })
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Parse a raw JSON string into a [`Value`], mapping syntax failures to [`MicrosandboxError::InvalidConfig`].
pub(crate) fn parse_json(raw: &str) -> MicrosandboxResult<Value> {
    serde_json::from_str(raw).map_err(|e| MicrosandboxError::InvalidConfig(e.to_string()))
}

/// Serialize a [`MicrosandboxError`] into a structured JS error string for `wasm-bindgen` promises.
pub(crate) fn err_to_js(error: MicrosandboxError) -> JsValue {
    JsValue::from_str(&bridge_error_json(&error))
}

/// Invoke the host-supplied JS RPC callback and await its return value if it resolves to a `Promise`.
#[cfg(all(target_arch = "wasm32", not(target_feature = "atomics")))]
async fn invoke_js_rpc(
    callback: &Function,
    method: &str,
    params_json: &str,
) -> MicrosandboxResult<Value> {
    let returned = callback
        .call2(
            &JsValue::NULL,
            &JsValue::from_str(method),
            &JsValue::from_str(params_json),
        )
        .map_err(|e| js_error_to_msb(&e))?;

    let resolved = if returned.is_instance_of::<Promise>() {
        let promise: Promise = returned.unchecked_into();
        JsFuture::from(promise)
            .await
            .map_err(|e| js_error_to_msb(&e))?
    } else {
        returned
    };

    if resolved.is_null() || resolved.is_undefined() {
        return Ok(json!({}));
    }

    let text = resolved.as_string().ok_or_else(|| {
        MicrosandboxError::Custom("JS bridge RPC callback must resolve to a JSON string".to_owned())
    })?;
    serde_json::from_str(&text)
        .map_err(|e| MicrosandboxError::Custom(format!("invalid JS bridge RPC JSON: {e}")))
}

/// Convert a thrown JS value or `Error` object into a typed [`MicrosandboxError`].
#[cfg(all(target_arch = "wasm32", not(target_feature = "atomics")))]
fn js_error_to_msb(val: &JsValue) -> MicrosandboxError {
    if let Some(text) = val.as_string() {
        return parse_bridge_error_str(&text);
    }

    if let Ok(msg) = Reflect::get(val, &JsValue::from_str("message"))
        && let Some(text) = msg.as_string()
    {
        return parse_bridge_error_str(&text);
    }

    MicrosandboxError::Custom(format!("{val:?}"))
}

/// Decode a JSON `{ code, message }` bridge error payload back into the matching [`MicrosandboxError`] variant.
#[cfg(all(target_arch = "wasm32", not(target_feature = "atomics")))]
fn parse_bridge_error_str(text: &str) -> MicrosandboxError {
    let Ok(obj) = serde_json::from_str::<Value>(text) else {
        return MicrosandboxError::Custom(text.to_owned());
    };
    let (Some(code), Some(msg)) = (
        obj.get("code").and_then(Value::as_str),
        obj.get("message").and_then(Value::as_str),
    ) else {
        return MicrosandboxError::Custom(text.to_owned());
    };

    match code {
        "SANDBOX_NOT_FOUND" | "sandboxNotFound" => {
            MicrosandboxError::SandboxNotFound(msg.to_owned())
        }
        "SANDBOX_ALREADY_EXISTS" | "sandboxAlreadyExists" => {
            MicrosandboxError::SandboxAlreadyExists(msg.to_owned())
        }
        "SANDBOX_NOT_RUNNING" | "sandboxNotRunning" => {
            MicrosandboxError::SandboxNotRunning(msg.to_owned())
        }
        "VOLUME_NOT_FOUND" | "volumeNotFound" => MicrosandboxError::VolumeNotFound(msg.to_owned()),
        "VOLUME_ALREADY_EXISTS" | "volumeAlreadyExists" => {
            MicrosandboxError::VolumeAlreadyExists(msg.to_owned())
        }
        "SNAPSHOT_NOT_FOUND" | "snapshotNotFound" => {
            MicrosandboxError::SnapshotNotFound(msg.to_owned())
        }
        "SNAPSHOT_ALREADY_EXISTS" | "snapshotAlreadyExists" => {
            MicrosandboxError::SnapshotAlreadyExists(msg.to_owned())
        }
        "NO_DEFAULT_COMMAND" | "noDefaultCommand" => MicrosandboxError::NoDefaultCommand,
        "PATCH_FAILED" | "patchFailed" => MicrosandboxError::PatchFailed(msg.to_owned()),
        "INVALID_CONFIG" | "invalidConfig" | "NETWORK_BUILDER" | "networkBuilder" => {
            MicrosandboxError::InvalidConfig(msg.to_owned())
        }
        _ => MicrosandboxError::Custom(format!("{code}: {msg}")),
    }
}
