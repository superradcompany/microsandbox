//! Fixture decoding, isolated backend construction, a scripted HTTP server, and synchronization
//! for crate unit tests.

#[cfg(all(feature = "local", target_os = "linux"))]
use std::{fs::File, path::Path};
use std::{
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

#[cfg(all(feature = "local", target_os = "linux"))]
use microsandbox_db::{
    DbWriteConnection,
    entity::{run, writeback_allocation},
};
use microsandbox_protocol::{
    codec,
    core::Ready,
    message::{Message, MessageType, PROTOCOL_VERSION},
};
#[cfg(all(feature = "local", target_os = "linux"))]
use microsandbox_runtime::writeback_recovery::private_lease_dir;
#[cfg(all(feature = "local", target_os = "linux"))]
use microsandbox_utils::process_lock;
#[cfg(all(feature = "local", target_os = "linux"))]
use sea_orm::{ActiveModelTrait, EntityTrait, PaginatorTrait, Set};
use tokio::io::{AsyncWriteExt, DuplexStream};

use crate::agent::{AgentClient, AgentConnection};

#[cfg(feature = "cloud")]
pub(crate) mod fake_server;
pub(crate) mod fixtures;
mod json;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Virtio-fs backend state budget of a default configuration, in bytes.
pub(crate) const DEFAULT_FS_STATE_LIMIT: usize = 4 * 1024 * 1024;

/// Serializes process-global environment mutation across SDK unit tests.
static ENV_LOCK: Mutex<()> = Mutex::new(());

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Stands in for a context's connection pool and records what is handed back to it.
#[derive(Default)]
pub(crate) struct ReclaimedAgents(Mutex<Vec<AgentClient>>);

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl ReclaimedAgents {
    /// How many connections have come back so far.
    pub(crate) fn count(&self) -> usize {
        self.0.lock().unwrap().len()
    }

    fn push(&self, client: AgentClient) {
        // Holding the client keeps the connection open, as a real pool would.
        self.0.lock().unwrap().push(client);
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Lock process-global environment mutation for the duration of a unit test.
pub(crate) fn lock_env() -> MutexGuard<'static, ()> {
    ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner())
}

/// Construct a cloud backend with explicitly empty config sources, independent of the host.
#[cfg(feature = "cloud")]
pub(crate) fn cloud_backend(
    url: impl Into<String>,
    api_key: impl Into<String>,
) -> crate::MicrosandboxResult<crate::RemoteContext> {
    crate::RemoteContext::builder()
        .url(url)
        .api_key(api_key)
        .config_sources(crate::config::layers::BackendConfig::new(
            Default::default(),
            Default::default(),
        ))
        .build()
}

/// Connect an agent client to an in-memory peer that has already sent the relay handshake.
///
/// The peer reads and writes the frames a relay would, so a test can play the guest.
pub(crate) async fn agent_client_pair() -> (AgentClient, DuplexStream) {
    agent_client_pair_with_generation(PROTOCOL_VERSION).await
}

/// Connect an in-memory agent client to a peer advertising the supplied generation.
pub(crate) async fn agent_client_pair_with_generation(
    generation: u8,
) -> (AgentClient, DuplexStream) {
    let (host, mut peer) = tokio::io::duplex(64 * 1024);
    let connect = AgentClient::connect_stream_with_timeout(host, Duration::from_secs(3));
    let handshake = async {
        peer.write_all(&1u32.to_be_bytes()).await.unwrap();
        peer.write_all(&1024u32.to_be_bytes()).await.unwrap();
        let mut ready = Message::with_payload(MessageType::Ready, 0, &Ready::default()).unwrap();
        ready.v = generation;
        codec::write_message(&mut peer, &ready).await.unwrap();

        peer
    };
    let (client, peer) = tokio::join!(connect, handshake);

    (client.unwrap(), peer)
}

/// Connect an in-memory agent connection that goes back to a recording pool if it finishes.
pub(crate) async fn pooled_agent_connection()
-> (AgentConnection, DuplexStream, Arc<ReclaimedAgents>) {
    let (client, peer) = agent_client_pair().await;
    let pool = Arc::new(ReclaimedAgents::default());
    let weak = Arc::downgrade(&pool);
    let connection = AgentConnection::pooled(client, move |client| {
        if let Some(pool) = weak.upgrade() {
            pool.push(client);
        }
    });

    (connection, peer, pool)
}

/// Wait for the far end of an agent connection to see it close, skipping frames still in flight.
pub(crate) async fn expect_closed(peer: &mut DuplexStream) {
    let closed = tokio::time::timeout(Duration::from_secs(2), async {
        while codec::read_message(&mut *peer).await.is_ok() {}
    })
    .await;

    assert!(closed.is_ok(), "the connection was expected to close");
}

/// Assert that the far end of an agent connection receives nothing and stays open.
pub(crate) async fn expect_silence(peer: &mut DuplexStream) {
    let frame = tokio::time::timeout(Duration::from_millis(100), codec::read_message(peer)).await;

    assert!(frame.is_err(), "no frame and no close were expected");
}

/// Construct a local backend from explicit settings without reading machine configuration.
#[cfg(feature = "local")]
pub(crate) fn local_backend(config: crate::config::GlobalConfig) -> crate::LocalContext {
    crate::LocalContext::from_backend_config(
        crate::config::layers::BackendConfig::new(
            crate::config::GlobalConfigPatch::from_present_fields(config),
            Default::default(),
        ),
        crate::ContextSelectionSource::Programmatic,
        None,
    )
}

/// Build against user and managed config files inside a test's temporary home.
/// Runtime environment paths are still honored for live runtime fixtures.
#[cfg(feature = "local")]
pub(crate) fn local_backend_builder(
    home: impl AsRef<std::path::Path>,
) -> crate::context::local::LocalContextBuilder {
    let home = home.as_ref();
    crate::LocalContext::builder()
        .config_path(home.join("config.json"))
        .managed_config_path(home.join("managed.json"))
        .home(home)
}

/// Charge a finished run with an allocation from an earlier boot, backed by a lease file in the
/// sandbox's private directory.
#[cfg(all(feature = "local", target_os = "linux"))]
pub(crate) async fn insert_private_writeback_lease(
    db: &DbWriteConnection,
    sandbox_id: i32,
    sandbox_dir: &Path,
) -> File {
    let run_id = run::ActiveModel {
        sandbox_id: Set(sandbox_id),
        status: Set(run::RunStatus::Terminated),
        ..Default::default()
    }
    .insert(db)
    .await
    .unwrap()
    .id;
    let id = format!("{run_id:032x}");
    let lease_name = format!("{id}.lock");

    let lease_dir = private_lease_dir(sandbox_dir);
    std::fs::create_dir_all(&lease_dir).unwrap();
    let lease = process_lock::create_new_lock_file(&lease_dir.join(&lease_name)).unwrap();
    writeback_allocation::ActiveModel {
        id: Set(id),
        run_id: Set(run_id),
        lease_name: Set(lease_name),
        per_disk_limit_bytes: Set(512 * 1024 * 1024),
        disk_count: Set(1),
        reserved_bytes: Set(512 * 1024 * 1024),
        pool_bytes: Set(512 * 1024 * 1024),
        boot_id: Set("00000000-0000-0000-0000-000000000000".to_string()),
        backing_devices: Set("0:0".to_string()),
        created_at: Set(chrono::Utc::now().naive_utc()),
    }
    .insert(db)
    .await
    .unwrap();

    lease
}

/// Count the allocations still charged to the host writeback pool.
#[cfg(all(feature = "local", target_os = "linux"))]
pub(crate) async fn writeback_allocation_count(db: &DbWriteConnection) -> u64 {
    writeback_allocation::Entity::find()
        .count(db)
        .await
        .unwrap()
}
