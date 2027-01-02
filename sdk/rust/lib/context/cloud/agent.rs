//! Identity-bound agent connections for cloud sandbox objects.

use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::future::BoxFuture;
use microsandbox_types::CloudErrorBody;
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_tungstenite::{
    Connector, MaybeTlsStream, WebSocketStream, connect_async_tls_with_config,
    tungstenite::{
        Error as WsError,
        client::IntoClientRequest,
        handshake::client::{Request as WsRequest, Response as WsResponse},
        http::{
            HeaderValue as WsHeaderValue,
            header::{AUTHORIZATION as WS_AUTHORIZATION, USER_AGENT as WS_USER_AGENT},
        },
    },
};
use zeroize::Zeroizing;

use super::{RemoteContext, cloud_agent_tls_connector, default_user_agent, http::cloud_http_error};
use crate::context::{Context, ContextInfo, ContextKind, SandboxOps, ServiceOps, VolumeOps};
use crate::{MicrosandboxError, MicrosandboxResult, timing};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const AGENT_TICKET: &str = "x-msb-agent-ticket";
const AGENT_TICKET_TTL: Duration = Duration::from_secs(10);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Only clones of the same bound identity share the one-shot credential.
pub(super) struct AgentIdentity {
    name: String,
    pub(super) id: String,
    state: Mutex<AgentState>,
}

#[derive(Default)]
struct AgentState {
    generation: u64,
    ticket: Option<Arc<AgentTicket>>,
}

pub(super) struct AgentTicket {
    value: Zeroizing<String>,
    expires_at: Instant,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl AgentTicket {
    pub(super) fn from_response(response: &mut reqwest::Response) -> Option<Self> {
        let mut value = response.headers_mut().remove(AGENT_TICKET)?;
        value.set_sensitive(true);
        // Ignore malformed optional credentials so the bearer path stays usable.
        let value = value.to_str().ok()?;
        let sealed = value.strip_prefix("agent_tok_")?;
        if sealed.is_empty() || sealed.contains(char::is_whitespace) {
            return None;
        }
        Some(Self {
            value: Zeroizing::new(value.to_owned()),
            expires_at: Instant::now() + AGENT_TICKET_TTL,
        })
    }
}

impl AgentIdentity {
    /// Invalidate both the current ticket and any launch responses still in flight.
    pub(super) fn begin_lifecycle_transition(&self) -> u64 {
        let mut state = self.state.lock().unwrap();
        state.generation += 1;
        state.ticket = None;
        state.generation
    }

    pub(super) fn install_ticket(self: &Arc<Self>, generation: u64, ticket: Option<AgentTicket>) {
        let mut state = self.state.lock().unwrap();
        if state.generation != generation {
            return;
        }
        state.ticket = ticket
            .filter(|ticket| ticket.expires_at > Instant::now())
            .map(Arc::new);
        let Some(ticket) = state.ticket.as_ref() else {
            return;
        };

        // Neither the handle nor its credential should be kept alive by the timer.
        let identity = Arc::downgrade(self);
        let expires_at = ticket.expires_at;
        let pending = Arc::downgrade(ticket);
        tokio::spawn(async move {
            tokio::time::sleep_until(expires_at).await;
            if let (Some(identity), Some(expired)) = (identity.upgrade(), pending.upgrade()) {
                let mut state = identity.state.lock().unwrap();
                state
                    .ticket
                    .take_if(|current| Arc::ptr_eq(current, &expired));
            }
        });
    }

    fn take_ticket(&self) -> Option<WsHeaderValue> {
        let ticket = self.state.lock().unwrap().ticket.take()?;
        // Enforce expiry even if the cleanup task has not run yet.
        if Instant::now() >= ticket.expires_at {
            return None;
        }

        let mut value = WsHeaderValue::from_str(&ticket.value).ok()?;
        value.set_sensitive(true);
        Some(value)
    }
}

impl RemoteContext {
    pub(super) fn agent_identity_for_id(&self, id: &str) -> Option<&Arc<AgentIdentity>> {
        self.agent_identity.as_ref().filter(|bound| bound.id == id)
    }

    pub(super) fn agent_identity_for_name(&self, name: &str) -> Option<&Arc<AgentIdentity>> {
        self.agent_identity
            .as_ref()
            .filter(|bound| bound.name == name)
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl fmt::Debug for AgentTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentTicket").finish_non_exhaustive()
    }
}

impl Context for RemoteContext {
    fn clone_shared(&self) -> Arc<dyn Context> {
        Arc::new(self.clone())
    }

    fn kind(&self) -> ContextKind {
        ContextKind::Remote
    }

    fn info(&self) -> MicrosandboxResult<ContextInfo> {
        Ok(ContextInfo {
            kind: ContextKind::Remote,
            api_url: Some(self.inner.url.clone()),
            source: self.inner.selection_source,
            profile: self.inner.profile.clone(),
        })
    }

    fn as_cloud(&self) -> Option<&RemoteContext> {
        Some(self)
    }

    fn sandbox_ops(&self) -> &dyn SandboxOps {
        self
    }

    fn volume_ops(&self) -> &dyn VolumeOps {
        self
    }

    fn snapshot_ops(&self) -> &dyn crate::context::SnapshotOps {
        self
    }

    fn service_ops(&self) -> &dyn ServiceOps {
        self
    }

    fn with_agent_identity(&self, name: &str, id: &str) -> Option<Arc<dyn Context>> {
        // A lazy start returns a new handle whose session is retained by the
        // original receiver. Both must see (and consume) the same ticket.
        if self
            .agent_identity
            .as_ref()
            .is_some_and(|bound| bound.name == name && bound.id == id)
        {
            return Some(self.clone_shared());
        }
        let mut bound = self.clone();
        bound.agent_identity = Some(Arc::new(AgentIdentity {
            name: name.to_owned(),
            id: id.to_owned(),
            state: Mutex::default(),
        }));
        Some(Arc::new(bound))
    }

    /// Open an agent connection over `GET /v1/sandboxes/:id/agent`.
    fn dial_agent<'a>(
        &'a self,
        name: &'a str,
        timeout: Duration,
    ) -> BoxFuture<'a, MicrosandboxResult<crate::agent::AgentClient>> {
        Box::pin(async move {
            // Treat the caller's timeout as one budget for lookup, WebSocket upgrade, and
            // agent handshake so a stalled peer never hangs exec, fs, or attach calls.
            let mut timing = timing::ConnectionTiming::new(name);
            let result = tokio::time::timeout(timeout, async {
                timing.stage("identity");
                let lookup_started = std::time::Instant::now();
                let bound = self.agent_identity_for_name(name);
                let id = match bound {
                    Some(identity) => identity.id.clone(),
                    None => self.get_sandbox(name).await?.id,
                };
                tracing::trace!(
                    target: timing::TARGET,
                    sandbox_id = %id,
                    elapsed_seconds = lookup_started.elapsed().as_secs_f64(),
                    "cloud agent identity resolved"
                );
                timing.identity(&id);
                let url = self.agent_ws_url(&id)?;
                let mut request = url
                    .into_client_request()
                    .map_err(|e| MicrosandboxError::Runtime(format!("cloud agent request: {e}")))?;
                let bearer = format!("Bearer {}", self.inner.api_key);
                let mut auth_value = WsHeaderValue::from_str(&bearer).map_err(|e| {
                    MicrosandboxError::InvalidConfig(format!("invalid API key header value: {e}"))
                })?;
                auth_value.set_sensitive(true);
                request.headers_mut().insert(WS_AUTHORIZATION, auth_value);
                request.headers_mut().insert(
                    WS_USER_AGENT,
                    WsHeaderValue::from_str(&default_user_agent()).map_err(|e| {
                        MicrosandboxError::InvalidConfig(format!("invalid user-agent value: {e}"))
                    })?,
                );

                timing.stage("websocket");
                let websocket_started = std::time::Instant::now();
                let connector = cloud_agent_tls_connector()?;
                if let Some(ticket) = bound.and_then(|identity| identity.take_ticket()) {
                    request.headers_mut().insert(AGENT_TICKET, ticket);
                }
                let (socket, _) =
                    connect_cloud_agent_ws(request, connector)
                        .await
                        .map_err(|e| {
                            tracing::trace!(
                                target: timing::TARGET,
                                sandbox_id = %id,
                                elapsed_seconds = websocket_started.elapsed().as_secs_f64(),
                                success = false,
                                "cloud agent websocket finished"
                            );
                            cloud_agent_ws_error(&id, e)
                        })?;

                tracing::trace!(
                    target: timing::TARGET,
                    sandbox_id = %id,
                    elapsed_seconds = websocket_started.elapsed().as_secs_f64(),
                    success = true,
                    "cloud agent websocket finished"
                );
                timing.stage("handshake");
                let handshake_started = std::time::Instant::now();
                let client = crate::agent::AgentClient::connect_stream_with_timeout(
                    super::ws_io::WsByteStream::new(socket),
                    timeout,
                )
                .await;
                tracing::trace!(
                    target: timing::TARGET,
                    sandbox_id = %id,
                    elapsed_seconds = handshake_started.elapsed().as_secs_f64(),
                    success = client.is_ok(),
                    "cloud agent handshake finished"
                );
                client.map_err(Into::into)
            })
            .await;
            match result {
                Ok(result) => {
                    timing.finish(if result.is_ok() { "success" } else { "error" });
                    result
                }
                Err(_) => {
                    timing.finish("timeout");
                    Err(MicrosandboxError::Runtime(format!(
                        "timed out connecting to cloud sandbox agent {name:?} after {timeout:?} (stage: {})",
                        timing.current_stage()
                    )))
                }
            }
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Open the cloud agent WebSocket with `TCP_NODELAY` (`disable_nagle = true`) so
/// small CBOR handshake, exec, and filesystem frames do not stall on Nagle + delayed ACK.
async fn connect_cloud_agent_ws(
    request: WsRequest,
    connector: Connector,
) -> Result<(WebSocketStream<MaybeTlsStream<TcpStream>>, WsResponse), WsError> {
    connect_async_tls_with_config(request, None, true, Some(connector)).await
}

/// Preserve structured control-plane HTTP rejections (such as `409 sandbox_not_running` and
/// `404 sandbox_not_found`) returned during WebSocket upgrade.
fn cloud_agent_ws_error(sandbox_id: &str, error: WsError) -> MicrosandboxError {
    match error {
        WsError::Http(response) => {
            let status = response.status().as_u16();
            let body_text = response
                .body()
                .as_deref()
                .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
                .unwrap_or_default();
            let typed: Option<CloudErrorBody> = serde_json::from_str(&body_text).ok();
            let op = format!("GET /v1/sandboxes/{sandbox_id}/agent");
            cloud_http_error(status, typed.as_ref(), &body_text, &op)
        }
        other => MicrosandboxError::Runtime(format!("cloud agent websocket: {other}")),
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::future::pending;

    use super::*;
    use tokio::net::TcpListener;
    use tokio_tungstenite::accept_async;

    #[test]
    fn optional_ticket_is_redacted_and_malformed_values_are_ignored() {
        use tokio_tungstenite::tungstenite::http::Response;

        for value in [
            "agent_tok_test",
            "agent_tok_",
            "other",
            "agent_tok_bad value",
        ] {
            let mut response = reqwest::Response::from(
                Response::builder()
                    .header(AGENT_TICKET, value)
                    .body("")
                    .unwrap(),
            );
            let ticket = AgentTicket::from_response(&mut response);
            assert!(!response.headers().contains_key(AGENT_TICKET));
            assert_eq!(ticket.is_some(), value == "agent_tok_test");
            assert!(!format!("{ticket:?}").contains(value));
        }
    }

    fn identity_with_ticket() -> Arc<AgentIdentity> {
        let identity = Arc::new(AgentIdentity {
            name: "sandbox".into(),
            id: "sandbox-id".into(),
            state: Mutex::default(),
        });
        identity.install_ticket(0, Some(test_ticket()));
        identity
    }

    fn test_ticket() -> AgentTicket {
        AgentTicket {
            value: Zeroizing::new("agent_tok_test".into()),
            expires_at: Instant::now() + AGENT_TICKET_TTL,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn unused_ticket_is_evicted_without_a_dial() {
        let identity = identity_with_ticket();
        assert!(identity.state.lock().unwrap().ticket.is_some());

        tokio::time::sleep(AGENT_TICKET_TTL + Duration::from_millis(1)).await;

        assert!(identity.state.lock().unwrap().ticket.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn previous_expiry_cannot_clear_a_replacement_ticket() {
        let identity = identity_with_ticket();
        tokio::time::sleep(AGENT_TICKET_TTL / 2).await;
        let generation = identity.begin_lifecycle_transition();
        identity.install_ticket(generation, Some(test_ticket()));

        tokio::time::sleep(AGENT_TICKET_TTL / 2 + Duration::from_millis(1)).await;

        let value = identity.take_ticket().expect("replacement is still valid");
        assert!(value.is_sensitive());
        assert!(identity.take_ticket().is_none());
    }

    #[tokio::test]
    async fn expiry_task_does_not_retain_identity_or_ticket() {
        let identity = identity_with_ticket();
        let owner = Arc::downgrade(&identity);
        let ticket = Arc::downgrade(identity.state.lock().unwrap().ticket.as_ref().unwrap());

        drop(identity);

        assert!(owner.upgrade().is_none());
        assert!(ticket.upgrade().is_none());
    }

    #[tokio::test]
    async fn cloud_agent_ws_disables_nagle() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let _ws = accept_async(tcp).await.unwrap();
            pending::<()>().await;
        });

        let request = format!("ws://{addr}/v1/sandboxes/sb-1/agent")
            .into_client_request()
            .unwrap();
        let (socket, _) = connect_cloud_agent_ws(request, cloud_agent_tls_connector().unwrap())
            .await
            .unwrap();
        let MaybeTlsStream::Plain(tcp) = socket.get_ref() else {
            panic!("expected plain TCP stream");
        };
        assert!(
            tcp.nodelay().unwrap(),
            "cloud agent WebSocket must enable TCP_NODELAY"
        );

        server.abort();
    }
}
