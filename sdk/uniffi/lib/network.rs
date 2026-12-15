//! In-process `SmoltcpNetwork` session exposed over UniFFI for iOS, Android, and desktop.
//!
//! Runs the exact same `crates/network` engine (smoltcp, policies, DNS interception,
//! HTTP CONNECT / SOCKS4 / SOCKS5 proxies, TLS MITM, secret placeholder substitution,
//! and HTTP 403 deny responses) over raw L2 Ethernet frames exchanged with `unkernel`'s
//! `kwnet` device.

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

use crate::{NativeBridgeError, parse_json};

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

        if let Ok(mut guard) = self.rx_thread.lock()
            && let Some(handle) = guard.take()
        {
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
// Functions: Helpers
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

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    struct RecordingSink {
        frames: Mutex<Vec<Vec<u8>>>,
    }

    impl NativeNetworkFrameSink for RecordingSink {
        fn on_rx_frames(&self, frames: Vec<Vec<u8>>) {
            if let Ok(mut guard) = self.frames.lock() {
                guard.extend(frames);
            }
        }
    }

    #[test]
    fn native_network_session_boots_policy_tls_proxy_and_secrets() {
        let sink = Arc::new(RecordingSink {
            frames: Mutex::new(Vec::new()),
        });

        let config_json = json!({
            "enabled": true,
            "policy": {
                "defaultEgress": "deny",
                "defaultIngress": "deny",
                "rules": [{
                    "direction": "egress",
                    "action": "allow",
                    "protocols": ["tcp"],
                    "ports": [{ "start": 443, "end": 443 }],
                    "destination": { "kind": "domain", "domain": "api.github.com" }
                }]
            },
            "dns": {
                "rebindProtection": true,
                "nameservers": ["1.1.1.1:53"],
                "queryTimeoutMs": 3000
            },
            "proxy": {
                "kind": "socks5",
                "address": "127.0.0.1:1080"
            },
            "secrets": [{
                "envVar": "GITHUB_TOKEN",
                "value": "ghp_super_secret_real_value",
                "allowedHosts": ["api.github.com"]
            }]
        })
        .to_string();

        let session = NativeNetworkSession::new(config_json, sink).expect("session starts");
        let bootstrap: Value =
            serde_json::from_str(&session.guest_bootstrap_json()).expect("valid bootstrap JSON");

        assert_eq!(bootstrap["macBytes"].as_array().map(Vec::len), Some(6));
        assert!(
            bootstrap["caCertPem"].as_str().is_some(),
            "TLS MITM CA should be generated for secrets"
        );

        let secret_env = bootstrap["secretEnv"].as_array().expect("secretEnv array");
        assert_eq!(secret_env.len(), 1);
        assert_eq!(secret_env[0]["key"], "GITHUB_TOKEN");
        assert_ne!(
            secret_env[0]["value"], "ghp_super_secret_real_value",
            "guest must only ever receive placeholder, never raw secret"
        );

        // Live secret rotation, allowed-host update, and removal work without restart.
        session
            .rotate_secret("GITHUB_TOKEN".to_owned(), "ghp_rotated_value".to_owned())
            .expect("rotate secret");
        session
            .set_secret_allowed_hosts(
                "GITHUB_TOKEN".to_owned(),
                vec!["api.github.com".to_owned(), "uploads.github.com".to_owned()],
            )
            .expect("update allowed hosts");
        session.remove_secret("GITHUB_TOKEN".to_owned());

        // Push a dummy frame and shut down cleanly without hanging.
        session.push_tx_frame(vec![0u8; 64]);
        session.shutdown();
    }

    #[test]
    fn native_network_session_e2e_l2_tcp_secrets_rotation_and_rate_limit() {
        use std::collections::VecDeque;
        use std::io::{self, Read, Write};
        use std::net::{Ipv4Addr, TcpListener};
        use std::time::{Duration as StdDuration, Instant};

        use smoltcp::iface::{Config as IfaceConfig, Interface, SocketSet};
        use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
        use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer};
        use smoltcp::time::Instant as SmolInstant;
        use smoltcp::wire::{EthernetAddress, IpAddress, IpCidr, Ipv4Address};

        struct QueueSink {
            rx: Arc<Mutex<VecDeque<Vec<u8>>>>,
        }

        impl NativeNetworkFrameSink for QueueSink {
            fn on_rx_frames(&self, frames: Vec<Vec<u8>>) {
                if let Ok(mut q) = self.rx.lock() {
                    q.extend(frames);
                }
            }
        }

        struct GuestNic {
            session: Arc<NativeNetworkSession>,
            rx: Arc<Mutex<VecDeque<Vec<u8>>>>,
            mtu: usize,
        }

        struct GuestRxToken(Vec<u8>);
        impl RxToken for GuestRxToken {
            fn consume<R, F>(mut self, f: F) -> R
            where
                F: FnOnce(&[u8]) -> R,
            {
                f(&mut self.0)
            }
        }

        struct GuestTxToken(Arc<NativeNetworkSession>);
        impl TxToken for GuestTxToken {
            fn consume<R, F>(self, len: usize, f: F) -> R
            where
                F: FnOnce(&mut [u8]) -> R,
            {
                let mut buf = vec![0u8; len];
                let res = f(&mut buf);
                self.0.push_tx_frame(buf);
                res
            }
        }

        impl Device for GuestNic {
            type RxToken<'a> = GuestRxToken;
            type TxToken<'a> = GuestTxToken;

            fn receive(
                &mut self,
                _timestamp: SmolInstant,
            ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
                let frame = self.rx.lock().ok()?.pop_front()?;
                Some((GuestRxToken(frame), GuestTxToken(Arc::clone(&self.session))))
            }

            fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
                Some(GuestTxToken(Arc::clone(&self.session)))
            }

            fn capabilities(&self) -> DeviceCapabilities {
                let mut caps = DeviceCapabilities::default();
                caps.medium = Medium::Ethernet;
                caps.max_transmission_unit = self.mtu + 14;
                caps
            }
        }

        // 1. Start a real local HTTP server recording incoming requests.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind local test server");
        let server_port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();

        let received = Arc::new(Mutex::new(Vec::<String>::new()));
        let stop_server = Arc::new(AtomicBool::new(false));
        let srv_received = Arc::clone(&received);
        let srv_stop = Arc::clone(&stop_server);
        let server_thread = thread::spawn(move || {
            while !srv_stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(StdDuration::from_secs(2)));
                        let mut buf = Vec::new();
                        let mut tmp = [0u8; 1024];
                        loop {
                            match stream.read(&mut tmp) {
                                Ok(0) => break,
                                Ok(n) => {
                                    buf.extend_from_slice(&tmp[..n]);
                                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        if !buf.is_empty() {
                            srv_received
                                .lock()
                                .unwrap()
                                .push(String::from_utf8_lossy(&buf).into_owned());
                            let _ = stream.write_all(
                                b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 9\r\n\r\nmobile-ok",
                            );
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(StdDuration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        // 2. Boot NativeNetworkSession with policy + HTTP deny + plain-HTTP secret injection.
        let rx_queue = Arc::new(Mutex::new(VecDeque::new()));
        let sink = Arc::new(QueueSink {
            rx: Arc::clone(&rx_queue),
        });
        let config_json = json!({
            "enabled": true,
            "policy": {
                "defaultEgress": "deny",
                "defaultIngress": "deny",
                "rules": [{
                    "direction": "egress",
                    "action": "allow",
                    "protocols": ["tcp"],
                    "ports": [{ "start": server_port, "end": server_port }],
                    "destination": { "kind": "group", "group": "host" }
                }]
            },
            "http": {
                "denyResponse": true,
                "denyResponseFormat": "json"
            },
            "secrets": [{
                "envVar": "MOBILE_TOKEN",
                "value": "sk-mobile-v1",
                "allowedHosts": ["host.microsandbox.internal"],
                "requireTlsIdentity": false
            }]
        })
        .to_string();

        let session = NativeNetworkSession::new(config_json, sink).expect("session starts");
        let boot: Value = serde_json::from_str(&session.guest_bootstrap_json()).unwrap();
        let placeholder = boot["secretEnv"][0]["value"].as_str().unwrap().to_owned();
        assert_ne!(placeholder, "sk-mobile-v1");

        let mac_arr: [u8; 6] = boot["macBytes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_u64().unwrap() as u8)
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let guest_ip: Ipv4Addr = boot["ipv4"]["address"].as_str().unwrap().parse().unwrap();
        let prefix_len = boot["ipv4"]["prefixLen"].as_u64().unwrap() as u8;
        let gw_ip: Ipv4Addr = boot["ipv4"]["gateway"].as_str().unwrap().parse().unwrap();
        let mtu = boot["mtu"].as_u64().unwrap() as usize;

        let mut nic = GuestNic {
            session: Arc::clone(&session),
            rx: Arc::clone(&rx_queue),
            mtu,
        };
        let t0 = Instant::now();
        let now_smol = || SmolInstant::from_millis(t0.elapsed().as_millis() as i64);

        let mut iface = Interface::new(
            IfaceConfig::new(EthernetAddress(mac_arr).into()),
            &mut nic,
            now_smol(),
        );
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(
                IpAddress::Ipv4(Ipv4Address::from_octets(guest_ip.octets())),
                prefix_len,
            ));
        });
        iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::from_octets(gw_ip.octets()))
            .unwrap();

        let mut next_local_port = 40_000u16;
        let mut guest_http_request = |path: &str| -> String {
            let local_port = next_local_port;
            next_local_port += 1;

            let mut sockets = SocketSet::new(vec![]);
            let tcp_rx = TcpSocketBuffer::new(vec![0; 8192]);
            let tcp_tx = TcpSocketBuffer::new(vec![0; 8192]);
            let mut sock = TcpSocket::new(tcp_rx, tcp_tx);
            sock.connect(
                iface.context(),
                (
                    IpAddress::Ipv4(Ipv4Address::from_octets(gw_ip.octets())),
                    server_port,
                ),
                local_port,
            )
            .unwrap();
            let handle = sockets.add(sock);

            let request = format!(
                "GET {path} HTTP/1.1\r\nHost: host.microsandbox.internal:{server_port}\r\nAuthorization: Bearer {placeholder}\r\nConnection: close\r\n\r\n"
            );
            let mut sent = false;
            let mut resp = Vec::new();
            let deadline = Instant::now() + StdDuration::from_secs(5);

            while Instant::now() < deadline {
                let _ = iface.poll(now_smol(), &mut nic, &mut sockets);
                let socket = sockets.get_mut::<TcpSocket>(handle);

                if !sent && socket.may_send() {
                    let _ = socket.send_slice(request.as_bytes());
                    sent = true;
                }
                if socket.can_recv() {
                    let _ = socket.recv(|data| {
                        resp.extend_from_slice(data);
                        (data.len(), ())
                    });
                }
                if sent && !socket.may_recv() {
                    socket.close();
                    break;
                }
                if sent && !socket.is_active() {
                    break;
                }
                thread::sleep(StdDuration::from_millis(2));
            }

            String::from_utf8_lossy(&resp).into_owned()
        };

        // 3. Initial request over raw L2 Ethernet injects real secret v1.
        let r1 = guest_http_request("/v1");
        assert!(
            r1.contains("mobile-ok"),
            "expected 200 mobile-ok, got: {r1:?}, rx_pending={}, server_reqs={:?}",
            rx_queue.lock().unwrap().len(),
            received.lock().unwrap()
        );
        {
            let reqs = received.lock().unwrap();
            assert_eq!(reqs.len(), 1);
            assert!(reqs[0].contains("Bearer sk-mobile-v1"), "got: {}", reqs[0]);
            assert!(!reqs[0].contains(&placeholder));
        }

        // 4. Live rotate_secret swaps value for the next L2 TCP connection.
        session
            .rotate_secret("MOBILE_TOKEN".to_owned(), "sk-mobile-v2".to_owned())
            .unwrap();
        let r2 = guest_http_request("/v2");
        assert!(
            r2.contains("mobile-ok"),
            "expected 200 mobile-ok, got: {r2}"
        );
        {
            let reqs = received.lock().unwrap();
            assert_eq!(reqs.len(), 2);
            assert!(reqs[1].contains("Bearer sk-mobile-v2"), "got: {}", reqs[1]);
        }

        // 5. Live set_secret_allowed_hosts blocks 127.0.0.1 with HTTP 403 and never hits server.
        session
            .set_secret_allowed_hosts(
                "MOBILE_TOKEN".to_owned(),
                vec!["other.example.com".to_owned()],
            )
            .unwrap();
        let r3 = guest_http_request("/v3");
        assert!(
            r3.starts_with("HTTP/1.1 403"),
            "expected 403 Forbidden, got: {r3}"
        );
        assert_eq!(received.lock().unwrap().len(), 2);

        // 6. Live remove_secret stops substitution so placeholder reaches upstream literally.
        session.remove_secret("MOBILE_TOKEN".to_owned());
        let r4 = guest_http_request("/v4");
        assert!(
            r4.contains("mobile-ok"),
            "expected 200 mobile-ok, got: {r4}"
        );
        {
            let reqs = received.lock().unwrap();
            assert_eq!(reqs.len(), 3);
            assert!(
                reqs[2].contains(&placeholder),
                "removed secret must pass through placeholder"
            );
            assert!(!reqs[2].contains("sk-mobile-v2"));
        }

        session.shutdown();
        stop_server.store(true, Ordering::Release);
        let _ = server_thread.join();

        // 7. FrameChannel egress RateLimiter allows the 1st ARP request and drops the 2nd.
        let rl_rx = Arc::new(Mutex::new(VecDeque::new()));
        let rl_sink = Arc::new(QueueSink {
            rx: Arc::clone(&rl_rx),
        });
        let rl_cfg = json!({
            "enabled": true,
            "rateLimiter": {
                "egress": {
                    "opsCount": 1,
                    "opsRefillMs": 60000
                }
            }
        })
        .to_string();
        let rl_session = NativeNetworkSession::new(rl_cfg, rl_sink).expect("rate-limited session");
        let rl_boot: Value = serde_json::from_str(&rl_session.guest_bootstrap_json()).unwrap();
        let rl_mac: [u8; 6] = rl_boot["macBytes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_u64().unwrap() as u8)
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let rl_guest_ip: Ipv4Addr = rl_boot["ipv4"]["address"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let rl_gw_ip: Ipv4Addr = rl_boot["ipv4"]["gateway"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();

        let mut arp_frame = vec![0u8; 42];
        arp_frame[0..6].copy_from_slice(&[0xff; 6]);
        arp_frame[6..12].copy_from_slice(&rl_mac);
        arp_frame[12..14].copy_from_slice(&[0x08, 0x06]);
        arp_frame[14..16].copy_from_slice(&1u16.to_be_bytes());
        arp_frame[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
        arp_frame[18] = 6;
        arp_frame[19] = 4;
        arp_frame[20..22].copy_from_slice(&1u16.to_be_bytes());
        arp_frame[22..28].copy_from_slice(&rl_mac);
        arp_frame[28..32].copy_from_slice(&rl_guest_ip.octets());
        arp_frame[38..42].copy_from_slice(&rl_gw_ip.octets());

        // First ARP request consumes the single egress op token and receives an ARP reply.
        rl_session.push_tx_frame(arp_frame.clone());
        let rl_deadline = Instant::now() + StdDuration::from_secs(2);
        while Instant::now() < rl_deadline && rl_rx.lock().unwrap().is_empty() {
            thread::sleep(StdDuration::from_millis(5));
        }
        assert_eq!(
            rl_rx.lock().unwrap().len(),
            1,
            "first ARP request should succeed within rate limit"
        );
        rl_rx.lock().unwrap().clear();

        // Second ARP request exceeds opsCount=1 and must be dropped by FrameChannel.
        rl_session.push_tx_frame(arp_frame);
        thread::sleep(StdDuration::from_millis(120));
        assert!(
            rl_rx.lock().unwrap().is_empty(),
            "second ARP request should be dropped by egress RateLimiter"
        );
        rl_session.shutdown();
    }
}
