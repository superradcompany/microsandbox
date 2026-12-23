//! UniFFI [`NativeNetworkSession`] wrapping `SmoltcpNetwork` over raw L2 Ethernet frames.

use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
#[cfg(not(unix))]
use std::time::Duration;

use microsandbox::parse_portable_network_config;
use microsandbox_network::FrameChannel;
use microsandbox_network::config::{EnvNetworkSecretResolver, MultiTenantConfig};
use microsandbox_network::network::SmoltcpNetwork;
use microsandbox_network::secrets::handle::SecretsHandle;
use microsandbox_types::DeploymentProfile;
use serde_json::{Value, json};
use tokio::runtime::{Builder as RuntimeBuilder, Runtime};

use crate::error::NativeBridgeError;
use crate::validation::parse_json;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Maximum RX Ethernet frames drained per batch before crossing FFI.
const RX_BATCH_LIMIT: usize = 32;

/// Poll timeout for the RX wake loop so shutdown signals are observed promptly.
const RX_POLL_TIMEOUT_MS: i32 = 50;

/// Next guest slot counter for deriving non-overlapping guest IPs and MACs.
static NEXT_SLOT: AtomicU16 = AtomicU16::new(1);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Foreign callback implemented by Swift / Kotlin to receive L2 Ethernet frames
/// emitted by `SmoltcpNetwork` for delivery to `unkernel`'s `kwnet` device.
#[uniffi::export(with_foreign)]
pub trait NativeNetworkFrameSink: Send + Sync {
    /// Deliver one batch of raw L2 Ethernet frames to the guest NIC.
    fn on_rx_frames(&self, frames: Vec<Vec<u8>>);
}

/// Stateful host networking session wrapping [`SmoltcpNetwork`] over raw L2 frames.
///
/// Dropping or calling [`shutdown`](Self::shutdown) stops the RX pump thread and tears down
/// the underlying smoltcp poll loop and upstream sockets cleanly.
#[derive(uniffi::Object)]
pub struct NativeNetworkSession {
    network: Mutex<Option<SmoltcpNetwork>>,
    frames: FrameChannel,
    secrets: SecretsHandle,
    bootstrap_json: String,
    shutdown: Arc<AtomicBool>,
    rx_thread: Mutex<Option<JoinHandle<()>>>,
    _runtime: Runtime,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

#[uniffi::export]
impl NativeNetworkSession {
    /// Create and start an in-process `SmoltcpNetwork` from portable `network` JSON.
    #[uniffi::constructor]
    pub fn new(
        network_config_json: String,
        sink: Arc<dyn NativeNetworkFrameSink>,
    ) -> Result<Arc<Self>, NativeBridgeError> {
        let raw = parse_json(&network_config_json)?;
        let config = parse_portable_network_config(&raw).map_err(NativeBridgeError::from)?;
        let resolved = config.resolve(&EnvNetworkSecretResolver).map_err(|err| {
            NativeBridgeError::InvalidConfig {
                detail: err.to_string(),
            }
        })?;

        let runtime = RuntimeBuilder::new_multi_thread()
            .enable_all()
            .worker_threads(2)
            .build()
            .map_err(|err| NativeBridgeError::Transport {
                detail: format!("failed to initialize network IO runtime: {err}"),
            })?;

        let slot = allocate_slot();
        let mut network = SmoltcpNetwork::new(
            resolved,
            slot,
            DeploymentProfile::default(),
            &MultiTenantConfig::default(),
        )
        .map_err(|err| NativeBridgeError::InvalidConfig {
            detail: err.to_string(),
        })?;

        let bootstrap_json = encode_bootstrap_json(&network);
        let frames = network.frame_channel();
        let secrets = network.secrets_handle();

        network
            .start(runtime.handle().clone())
            .map_err(|err| NativeBridgeError::Transport {
                detail: format!("failed to start smoltcp network: {err}"),
            })?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let rx_thread = Self::spawn_rx_pump(frames.clone(), Arc::clone(&shutdown), sink)?;

        Ok(Arc::new(Self {
            network: Mutex::new(Some(network)),
            frames,
            secrets,
            bootstrap_json,
            shutdown,
            rx_thread: Mutex::new(Some(rx_thread)),
            _runtime: runtime,
        }))
    }

    /// Return JSON guest bootstrap metadata (`mac`, `mtu`, `ipv4`, `ipv6`, `hostAlias`,
    /// `caCertPem`, `hostCasCertPem`, and `secretEnv` placeholders).
    pub fn guest_bootstrap_json(&self) -> String {
        self.bootstrap_json.clone()
    }

    /// Submit one raw L2 Ethernet frame sent by the guest NIC.
    pub fn push_tx_frame(&self, frame: Vec<u8>) {
        if self.shutdown.load(Ordering::Acquire) {
            return;
        }
        self.frames.push_tx(frame);
    }

    /// Submit a batch of raw L2 Ethernet frames sent by the guest NIC.
    pub fn push_tx_frames(&self, frames: Vec<Vec<u8>>) {
        if self.shutdown.load(Ordering::Acquire) {
            return;
        }
        for frame in frames {
            self.frames.push_tx(frame);
        }
    }

    /// Rotate the real value of an existing secret for future guest connections.
    pub fn rotate_secret(&self, name: String, value: String) -> Result<(), NativeBridgeError> {
        self.secrets
            .rotate_value(&name, value)
            .map_err(|err| NativeBridgeError::InvalidConfig {
                detail: err.to_string(),
            })
    }

    /// Stop substituting a configured secret for future guest connections.
    pub fn remove_secret(&self, name: String) {
        self.secrets.remove(&name);
    }

    /// Replace the allowed host list of an existing secret for future guest connections.
    pub fn set_secret_allowed_hosts(
        &self,
        name: String,
        hosts: Vec<String>,
    ) -> Result<(), NativeBridgeError> {
        self.secrets
            .set_allowed_hosts(&name, &hosts)
            .map_err(|err| NativeBridgeError::InvalidConfig {
                detail: err.to_string(),
            })
    }

    /// Stop the RX pump and tear down `SmoltcpNetwork` and its sockets.
    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);

        let handle = self.rx_thread.lock().ok().and_then(|mut g| g.take());
        if let Some(handle) = handle {
            let _ = handle.join();
        }

        if let Ok(mut guard) = self.network.lock() {
            let _ = guard.take();
        }
    }
}

impl NativeNetworkSession {
    fn spawn_rx_pump(
        frames: FrameChannel,
        shutdown: Arc<AtomicBool>,
        sink: Arc<dyn NativeNetworkFrameSink>,
    ) -> Result<JoinHandle<()>, NativeBridgeError> {
        thread::Builder::new()
            .name("msb-net-rx".to_owned())
            .spawn(move || Self::rx_pump_loop(frames, shutdown, sink))
            .map_err(|err| NativeBridgeError::Transport {
                detail: format!("failed to spawn network RX thread: {err}"),
            })
    }

    fn rx_pump_loop(
        frames: FrameChannel,
        shutdown: Arc<AtomicBool>,
        sink: Arc<dyn NativeNetworkFrameSink>,
    ) {
        while !shutdown.load(Ordering::Acquire) {
            let batch = frames.drain_rx(RX_BATCH_LIMIT);
            if !batch.is_empty() {
                sink.on_rx_frames(batch);
                continue;
            }

            wait_for_rx_wake(&frames);
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Drop for NativeNetworkSession {
    fn drop(&mut self) {
        self.shutdown();
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn allocate_slot() -> u16 {
    let slot = NEXT_SLOT.fetch_add(1, Ordering::Relaxed);
    if slot == 0 {
        NEXT_SLOT.fetch_add(1, Ordering::Relaxed).max(1)
    } else {
        slot
    }
}

#[cfg(unix)]
fn wait_for_rx_wake(frames: &FrameChannel) {
    let mut pfd = libc::pollfd {
        fd: frames.rx_wake_fd(),
        events: libc::POLLIN,
        revents: 0,
    };

    // SAFETY: `pfd` points to a single valid `libc::pollfd` for the duration of the call.
    let _ = unsafe { libc::poll(&mut pfd, 1, RX_POLL_TIMEOUT_MS) };
}

#[cfg(not(unix))]
fn wait_for_rx_wake(_frames: &FrameChannel) {
    thread::sleep(Duration::from_millis(5));
}

fn encode_bootstrap_json(network: &SmoltcpNetwork) -> String {
    let boot = network.guest_bootstrap_network();
    let ca_pem = network
        .ca_cert_pem()
        .and_then(|bytes| String::from_utf8(bytes).ok());
    let host_cas_pem = network
        .host_cas_cert_pem()
        .and_then(|bytes| String::from_utf8(bytes).ok());

    let secret_env: Vec<Value> = network
        .guest_secret_env()
        .into_iter()
        .map(|entry| json!({ "key": entry.key, "value": entry.value }))
        .collect();

    let ipv4 = boot.ipv4.as_ref().map(|v4| {
        json!({
            "address": v4.address.to_string(),
            "addressOctets": v4.address.octets(),
            "prefixLen": v4.prefix_len,
            "gateway": v4.gateway.to_string(),
            "gatewayOctets": v4.gateway.octets(),
            "dns": v4.dns.map(|d| d.to_string()),
            "dnsOctets": v4.dns.map(|d| d.octets()),
        })
    });

    let ipv6 = boot.ipv6.as_ref().map(|v6| {
        json!({
            "address": v6.address.to_string(),
            "addressOctets": v6.address.octets(),
            "prefixLen": v6.prefix_len,
            "gateway": v6.gateway.to_string(),
            "gatewayOctets": v6.gateway.octets(),
            "dns": v6.dns.map(|d| d.to_string()),
            "dnsOctets": v6.dns.map(|d| d.octets()),
        })
    });

    let [m0, m1, m2, m3, m4, m5] = boot.mac;
    let mac_str = format!("{m0:02x}:{m1:02x}:{m2:02x}:{m3:02x}:{m4:02x}:{m5:02x}");

    json!({
        "interface": boot.interface,
        "mac": mac_str,
        "macBytes": boot.mac,
        "mtu": boot.mtu,
        "hostAlias": network.guest_host_alias(),
        "ipv4": ipv4,
        "ipv6": ipv6,
        "caCertPem": ca_pem,
        "hostCasCertPem": host_cas_pem,
        "secretEnv": secret_env,
    })
    .to_string()
}
