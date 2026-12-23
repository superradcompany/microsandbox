//! Sans-I/O per-connection TLS MITM stream bridging guest TLS, secret scanning, and upstream TLS.

use std::io::{Cursor, ErrorKind, Read, Write};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use microsandbox_network::secrets::handler::SecretsHandler;
use microsandbox_network::shared::SharedState;
use microsandbox_types::SecretViolationAction;
use rustls::{ClientConnection, ConnectionCommon, ServerConnection, SideData};
use serde_json::json;
use wasm_bindgen::prelude::*;

use crate::network::violation_action_label;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Typed enforcement decision returned by a [`WasmTlsMitmStream`] step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TlsMitmAction {
    Allow,
    Violation(SecretViolationAction),
}

/// Result of feeding encrypted bytes into one side of [`WasmTlsMitmStream`].
#[derive(Debug)]
pub(crate) struct TlsMitmStep {
    pub(crate) to_guest: Vec<u8>,
    pub(crate) to_upstream: Vec<u8>,
    pub(crate) action: TlsMitmAction,
    pub(crate) peer_closed: bool,
}

/// Sans-I/O per-connection TLS MITM bridge coupling guest TLS, `SecretsHandler`, and upstream TLS.
#[wasm_bindgen]
pub struct WasmTlsMitmStream {
    guest_tls: ServerConnection,
    upstream_tls: ClientConnection,
    secrets: SecretsHandler,
    shared: Arc<SharedState>,
    initial_upstream: Option<Vec<u8>>,
    guest_eof_pending: bool,
    closed: bool,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl TlsMitmAction {
    /// Return the stable JSON wire string (`"allow"`, `"block"`, `"block_and_log"`, `"block_and_terminate"`).
    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Violation(action) => violation_action_label(action),
        }
    }
}

#[wasm_bindgen]
impl WasmTlsMitmStream {
    /// Drain the initial upstream TLS `ClientHello` bytes that must be sent to the remote server.
    #[wasm_bindgen(js_name = takeInitialUpstreamBytes)]
    pub fn take_initial_upstream_bytes(&mut self) -> Vec<u8> {
        self.initial_upstream.take().unwrap_or_default()
    }

    /// Feed encrypted TLS bytes received from the guest, run secret placeholder substitution on
    /// decrypted plaintext, and return JSON `{ toGuestBase64, toUpstreamBase64, action, peerClosed }`.
    #[wasm_bindgen(js_name = feedGuestTls)]
    pub fn feed_guest_tls(&mut self, bytes: &[u8]) -> Result<String, JsValue> {
        let step = self
            .feed_guest_tls_inner(bytes)
            .map_err(|err| JsValue::from_str(&err))?;

        Ok(json!({
            "toGuestBase64": BASE64.encode(step.to_guest),
            "toUpstreamBase64": BASE64.encode(step.to_upstream),
            "action": step.action.as_str(),
            "peerClosed": step.peer_closed,
        })
        .to_string())
    }

    /// Feed encrypted TLS bytes received from the upstream server, observe decrypted response bytes,
    /// re-encrypt them for the guest, and return JSON `{ toGuestBase64, toUpstreamBase64, peerClosed }`.
    #[wasm_bindgen(js_name = feedUpstreamTls)]
    pub fn feed_upstream_tls(&mut self, bytes: &[u8]) -> Result<String, JsValue> {
        let step = self
            .feed_upstream_tls_inner(bytes)
            .map_err(|err| JsValue::from_str(&err))?;

        Ok(json!({
            "toGuestBase64": BASE64.encode(step.to_guest),
            "toUpstreamBase64": BASE64.encode(step.to_upstream),
            "peerClosed": step.peer_closed,
        })
        .to_string())
    }

    /// Notify the upstream TLS peer of EOF and return any encrypted `close_notify` alert bytes.
    #[wasm_bindgen(js_name = closeGuest)]
    pub fn close_guest(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.upstream_tls.is_handshaking() {
            self.guest_eof_pending = true;
            return out;
        }
        self.upstream_tls.send_close_notify();
        let _ = drain_tls(&mut self.upstream_tls, "upstream", &mut out);
        out
    }

    /// Notify the guest TLS peer of EOF and return any encrypted `close_notify` alert bytes.
    #[wasm_bindgen(js_name = closeUpstream)]
    pub fn close_upstream(&mut self) -> Vec<u8> {
        self.guest_tls.send_close_notify();
        let mut out = Vec::new();
        let _ = drain_tls(&mut self.guest_tls, "guest", &mut out);
        out
    }
}

impl WasmTlsMitmStream {
    pub(super) fn new(
        guest_tls: ServerConnection,
        upstream_tls: ClientConnection,
        secrets: SecretsHandler,
        shared: Arc<SharedState>,
        initial_upstream: Vec<u8>,
    ) -> Self {
        Self {
            guest_tls,
            upstream_tls,
            secrets,
            shared,
            initial_upstream: Some(initial_upstream),
            guest_eof_pending: false,
            closed: false,
        }
    }

    /// Decrypt guest TLS records, run secret substitution/enforcement, and re-encrypt for upstream.
    pub(crate) fn feed_guest_tls_inner(&mut self, bytes: &[u8]) -> Result<TlsMitmStep, String> {
        let mut to_guest = Vec::new();
        let mut to_upstream = Vec::new();

        if self.closed {
            return Ok(TlsMitmStep {
                to_guest,
                to_upstream,
                action: TlsMitmAction::Violation(SecretViolationAction::Block),
                peer_closed: true,
            });
        }

        let mut cursor = Cursor::new(bytes);
        let mut peer_closed = false;

        while (cursor.position() as usize) < bytes.len() {
            let read_n = self
                .guest_tls
                .read_tls(&mut cursor)
                .map_err(|err| format!("guest TLS read failed: {err}"))?;
            if read_n == 0 {
                break;
            }

            let io_state = match self.guest_tls.process_new_packets() {
                Ok(state) => state,
                Err(err) => {
                    let _ = drain_tls(&mut self.guest_tls, "guest", &mut to_guest);
                    return Err(format!("guest TLS protocol error: {err}"));
                }
            };

            if io_state.peer_has_closed() {
                peer_closed = true;
            }

            let mut plaintext = Vec::new();
            read_plaintext(self.guest_tls.reader(), &mut plaintext)?;

            if !plaintext.is_empty() {
                match self.secrets.substitute(&plaintext) {
                    Ok(substituted) => {
                        write_tls_plaintext(
                            &mut self.upstream_tls,
                            "upstream",
                            substituted.as_ref(),
                            &mut to_upstream,
                        )?;
                    }
                    Err(action) => {
                        self.closed = true;

                        if action != SecretViolationAction::BlockAndTerminate
                            && self.shared.secret_deny_response_enabled()
                            && let Some(deny) = self
                                .secrets
                                .http1_violation_response(self.shared.secret_deny_message())
                        {
                            let _ = write_tls_plaintext(
                                &mut self.guest_tls,
                                "guest",
                                &deny,
                                &mut to_guest,
                            );
                            self.guest_tls.send_close_notify();
                        }

                        drain_tls(&mut self.guest_tls, "guest", &mut to_guest)?;

                        return Ok(TlsMitmStep {
                            to_guest,
                            to_upstream,
                            action: TlsMitmAction::from(action),
                            peer_closed: true,
                        });
                    }
                }
            }
            drain_tls(&mut self.guest_tls, "guest", &mut to_guest)?;
            drain_tls(&mut self.upstream_tls, "upstream", &mut to_upstream)?;
        }

        drain_tls(&mut self.guest_tls, "guest", &mut to_guest)?;
        drain_tls(&mut self.upstream_tls, "upstream", &mut to_upstream)?;

        Ok(TlsMitmStep {
            to_guest,
            to_upstream,
            action: TlsMitmAction::Allow,
            peer_closed,
        })
    }

    /// Decrypt upstream TLS records, observe HTTP responses, and re-encrypt for the guest.
    pub(crate) fn feed_upstream_tls_inner(&mut self, bytes: &[u8]) -> Result<TlsMitmStep, String> {
        let mut to_guest = Vec::new();
        let mut to_upstream = Vec::new();
        let mut cursor = Cursor::new(bytes);
        let mut peer_closed = false;

        while (cursor.position() as usize) < bytes.len() {
            let read_n = self
                .upstream_tls
                .read_tls(&mut cursor)
                .map_err(|err| format!("upstream TLS read failed: {err}"))?;
            if read_n == 0 {
                break;
            }

            let io_state = match self.upstream_tls.process_new_packets() {
                Ok(state) => state,
                Err(err) => {
                    let _ = drain_tls(&mut self.upstream_tls, "upstream", &mut to_upstream);
                    return Err(format!("upstream TLS protocol error: {err}"));
                }
            };

            if io_state.peer_has_closed() {
                peer_closed = true;
            }

            let mut plaintext = Vec::new();
            read_plaintext(self.upstream_tls.reader(), &mut plaintext)?;

            if !plaintext.is_empty() {
                self.secrets.observe_upstream(&plaintext);
                write_tls_plaintext(&mut self.guest_tls, "guest", &plaintext, &mut to_guest)?;
            }
            if self.guest_eof_pending && !self.upstream_tls.is_handshaking() {
                self.guest_eof_pending = false;
                self.upstream_tls.send_close_notify();
            }
            drain_tls(&mut self.upstream_tls, "upstream", &mut to_upstream)?;
            drain_tls(&mut self.guest_tls, "guest", &mut to_guest)?;
        }

        drain_tls(&mut self.upstream_tls, "upstream", &mut to_upstream)?;
        drain_tls(&mut self.guest_tls, "guest", &mut to_guest)?;

        Ok(TlsMitmStep {
            to_guest,
            to_upstream,
            action: TlsMitmAction::Allow,
            peer_closed,
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl From<SecretViolationAction> for TlsMitmAction {
    fn from(action: SecretViolationAction) -> Self {
        Self::Violation(action)
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Drain all currently available decrypted plaintext bytes from a `rustls` reader.
pub(super) fn read_plaintext(mut reader: impl Read, out: &mut Vec<u8>) -> Result<(), String> {
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&chunk[..n]),
            Err(err) if err.kind() == ErrorKind::WouldBlock => break,
            Err(err) if err.kind() == ErrorKind::UnexpectedEof => break,
            Err(err) => return Err(format!("TLS plaintext read failed: {err}")),
        }
    }
    Ok(())
}

/// Write plaintext into a `rustls` connection and drain encrypted TLS records into `out`.
pub(super) fn write_tls_plaintext<S: SideData>(
    conn: &mut ConnectionCommon<S>,
    role: &str,
    mut data: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), String> {
    while !data.is_empty() {
        let written = conn
            .writer()
            .write(data)
            .map_err(|err| format!("{role} TLS write failed: {err}"))?;
        if written == 0 {
            drain_tls(conn, role, out)?;
            let retry = conn
                .writer()
                .write(data)
                .map_err(|err| format!("{role} TLS write failed: {err}"))?;
            if retry == 0 {
                return Err(format!("{role} TLS write made no progress"));
            }
            data = &data[retry..];
        } else {
            data = &data[written..];
        }
        drain_tls(conn, role, out)?;
    }
    Ok(())
}

/// Drain all queued encrypted TLS records from a `rustls` connection into `out`.
pub(super) fn drain_tls<S: SideData>(
    conn: &mut ConnectionCommon<S>,
    role: &str,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    while conn.wants_write() {
        conn.write_tls(out)
            .map_err(|err| format!("{role} TLS write_tls failed: {err}"))?;
    }
    Ok(())
}
