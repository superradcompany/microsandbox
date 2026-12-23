//! Per-connection secret placeholder substitution stream and host env secret resolver.

use std::collections::HashMap;
use std::env;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use microsandbox_network::config::{NetworkSecretResolveError, NetworkSecretResolver};
use microsandbox_network::secrets::handler::SecretsHandler;
use microsandbox_network::shared::SharedState;
use microsandbox_types::SecretSource;
use serde_json::json;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use super::policy::violation_action_label;
use super::session::WasmNetworkSession;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Resolves `SecretSource::Env` entries from a caller-provided map with process env fallback.
pub(super) struct MapSecretResolver {
    pub(super) env: HashMap<String, String>,
}

/// Active per-connection secret placeholder scanner and substitution stream.
#[wasm_bindgen]
pub struct WasmSecretStream {
    handler: SecretsHandler,
    shared: Arc<SharedState>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

#[wasm_bindgen]
impl WasmSecretStream {
    /// Scan and substitute secret placeholders in one chunk of guest-to-upstream bytes.
    ///
    /// Returns JSON `{ "action": "forward" | "block" | "block_and_log" | "block_and_terminate", "dataBase64"?: string, "denyResponseBase64"?: string }`.
    #[wasm_bindgen(js_name = processGuestBytes)]
    pub fn process_guest_bytes(&mut self, data: &[u8]) -> String {
        match self.handler.substitute(data) {
            Ok(out) => json!({
                "action": "forward",
                "dataBase64": BASE64.encode(out.as_ref()),
            })
            .to_string(),
            Err(action) => {
                let deny_response = self
                    .shared
                    .secret_deny_response_enabled()
                    .then(|| {
                        self.handler
                            .http1_violation_response(self.shared.secret_deny_message())
                    })
                    .flatten()
                    .map(|bytes| BASE64.encode(bytes));

                json!({
                    "action": violation_action_label(&action),
                    "denyResponseBase64": deny_response,
                })
                .to_string()
            }
        }
    }

    /// Observe upstream response bytes for HTTP/1.1 upgrade tracking.
    #[wasm_bindgen(js_name = observeUpstream)]
    pub fn observe_upstream(&mut self, data: &[u8]) {
        self.handler.observe_upstream(data);
    }
}

impl WasmNetworkSession {
    /// Open a plain-HTTP secret placeholder substitution stream for `(host, ip, port)`.
    pub(super) fn open_secret_stream_inner(
        &self,
        host: &str,
        ip: &str,
        port: u16,
    ) -> Result<WasmSecretStream, String> {
        let guest_ip = ip
            .parse::<IpAddr>()
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let guest_dst = SocketAddr::new(guest_ip, port);
        let snapshot = self.secrets.load();

        let handler = SecretsHandler::new_plain_http_policy(
            &snapshot,
            host,
            guest_dst,
            Arc::clone(&self.policy),
            Arc::clone(&self.shared),
        );

        Ok(WasmSecretStream {
            handler,
            shared: Arc::clone(&self.shared),
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl NetworkSecretResolver for MapSecretResolver {
    fn resolve(
        &self,
        source: &SecretSource,
    ) -> Result<Zeroizing<String>, NetworkSecretResolveError> {
        match source {
            SecretSource::Env { var } => {
                let value = self
                    .env
                    .get(var)
                    .cloned()
                    .or_else(|| env::var(var).ok())
                    .ok_or_else(|| NetworkSecretResolveError::MissingEnvironmentVariable {
                        var: var.clone(),
                    })?;

                if value.is_empty() {
                    return Err(NetworkSecretResolveError::EmptyEnvironmentVariable {
                        var: var.clone(),
                    });
                }

                Ok(Zeroizing::new(value))
            }
            SecretSource::Store { .. } => Err(NetworkSecretResolveError::UnsupportedStoreSource),
        }
    }
}
