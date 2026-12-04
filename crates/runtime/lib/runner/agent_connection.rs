//! Runtime-local agent connections without authority to dial host socket paths.

use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::Arc;
use std::time::Duration;

use microsandbox_agent_client::{AgentClient, ExecController, OptimizedAgentClient};
use microsandbox_protocol::exec_control::ExecControlReady;
#[cfg(unix)]
use microsandbox_protocol::exec_control::ExecControlRequest;
#[cfg(unix)]
use tokio::sync::mpsc;

#[cfg(unix)]
use super::workload_control::WorkloadControl;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(unix)]
const PENDING_CONNECTIONS: usize = 32;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Direct mode retains its existing path transport; supervised execution only
/// receives a bounded capability to this runtime's own relay.
#[derive(Clone)]
pub(crate) enum AgentConnector {
    Path(PathBuf),
    #[cfg(unix)]
    Local {
        connections: mpsc::Sender<std::os::unix::net::UnixStream>,
        workload: Arc<WorkloadControl>,
    },
}

#[cfg(unix)]
pub(crate) type LocalConnections = mpsc::Receiver<std::os::unix::net::UnixStream>;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl AgentConnector {
    pub(crate) fn path(path: &Path) -> Self {
        Self::Path(path.to_path_buf())
    }

    #[cfg(unix)]
    pub(crate) fn local(workload: Arc<WorkloadControl>) -> (Self, LocalConnections) {
        let (send, receive) = mpsc::channel(PENDING_CONNECTIONS);
        (
            Self::Local {
                connections: send,
                workload,
            },
            receive,
        )
    }

    pub(crate) async fn connect(&self) -> Result<AgentClient, String> {
        self.connect_with_timeout(CONNECT_TIMEOUT).await
    }

    pub(crate) async fn connect_with_timeout(
        &self,
        timeout: Duration,
    ) -> Result<AgentClient, String> {
        match self {
            Self::Path(path) => {
                AgentClient::connect_with(path, |options| options.setup_timeout(timeout))
                    .await
                    .map_err(|error| error.to_string())
            }
            #[cfg(unix)]
            Self::Local { connections, .. } => {
                // The deadline includes queue admission as well as the normal
                // handshake. Reserve before allocating descriptors, so waiting
                // callers cannot accumulate an unbounded socket-pair backlog.
                tokio::time::timeout(timeout, async {
                    let client = local_stream(connections).await?;
                    // A cancelled client closes its half; the ordinary relay's
                    // disconnect path owns any admitted session/range cleanup.
                    AgentClient::connect_stream_with(client, |options| {
                        options.setup_timeout(timeout)
                    })
                    .await
                    .map_err(|error| error.to_string())
                })
                .await
                .map_err(|_| "runtime-local agent connection timed out".to_string())?
            }
        }
    }

    /// Keep checkpoint I/O on its existing optimized client, changing only the transport.
    pub(crate) async fn connect_optimized_with_timeout(
        &self,
        timeout: Duration,
    ) -> Result<OptimizedAgentClient, String> {
        match self {
            Self::Path(path) => OptimizedAgentClient::connect_with_timeout(path, timeout)
                .await
                .map_err(|error| error.to_string()),
            #[cfg(unix)]
            Self::Local { connections, .. } => tokio::time::timeout(timeout, async {
                let stream = local_stream(connections).await?;
                OptimizedAgentClient::connect_stream_with_timeout(stream, timeout)
                    .await
                    .map_err(|error| error.to_string())
            })
            .await
            .map_err(|_| "runtime-local agent connection timed out".to_string())?,
        }
    }

    pub(crate) async fn signal(
        &self,
        controller: &ExecController,
        capability: &ExecControlReady,
        id: u32,
        signal: i32,
    ) -> Result<(), String> {
        #[cfg(not(unix))]
        let _ = capability;
        match self {
            Self::Path(_) => controller
                .signal(id, signal)
                .await
                .map_err(|error| error.to_string()),
            #[cfg(unix)]
            Self::Local { workload, .. } => {
                let writer = workload
                    .ordinary_writer()?
                    .ok_or("execution transport is unavailable")?;
                // This is the same registry used by control.exec.signal: connection ownership,
                // live execution, pause fences and bounded delivery still apply. Never write a
                // raw guest signal or fall back to a host endpoint when the capability expires.
                let response = writer
                    .exec_controls
                    .signal(
                        &writer,
                        ExecControlRequest {
                            version: capability.version,
                            connection: capability.connection,
                            id,
                            signal,
                        },
                    )
                    .await;
                if response.delivered {
                    Ok(())
                } else {
                    Err(format!(
                        "{}: {}",
                        response.error_code.as_deref().unwrap_or("delivery_failed"),
                        response
                            .error
                            .as_deref()
                            .unwrap_or("signal delivery failed")
                    ))
                }
            }
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

#[cfg(unix)]
async fn local_stream(
    connections: &mpsc::Sender<std::os::unix::net::UnixStream>,
) -> Result<tokio::net::UnixStream, String> {
    let permit = connections
        .reserve()
        .await
        .map_err(|_| "runtime-local agent relay is unavailable".to_string())?;
    let (client, server) =
        std::os::unix::net::UnixStream::pair().map_err(|error| error.to_string())?;
    client
        .set_nonblocking(true)
        .map_err(|error| error.to_string())?;
    server
        .set_nonblocking(true)
        .map_err(|error| error.to_string())?;
    let client = tokio::net::UnixStream::from_std(client).map_err(|error| error.to_string())?;
    permit.send(server);
    Ok(client)
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn closed_relay_refuses_without_path_fallback() {
        let (connector, receiver) = AgentConnector::local(WorkloadControl::new());
        drop(receiver);
        assert_eq!(
            connector.connect().await.err().unwrap(),
            "runtime-local agent relay is unavailable"
        );
    }

    #[tokio::test]
    async fn queue_wait_is_bounded_by_the_same_connection_deadline() {
        let (connector, mut receiver) = AgentConnector::local(WorkloadControl::new());
        let AgentConnector::Local {
            connections: sender,
            ..
        } = &connector
        else {
            unreachable!()
        };
        let mut peers = Vec::new();
        for _ in 0..PENDING_CONNECTIONS {
            let (client, server) = std::os::unix::net::UnixStream::pair().unwrap();
            peers.push(client);
            sender.try_send(server).unwrap();
        }
        assert_eq!(
            connector
                .connect_with_timeout(Duration::from_millis(10))
                .await
                .err()
                .unwrap(),
            "runtime-local agent connection timed out"
        );
        assert_eq!(receiver.len(), PENDING_CONNECTIONS);
        receiver.close();
    }
}
