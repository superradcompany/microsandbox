//! Wasm runner network setup.

use super::*;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl UnkernelRunner {
    pub(super) fn setup_network(
        &mut self,
        #[cfg_attr(not(all(unix, feature = "net")), allow(unused_variables))] staging_dir: &Path,
        #[cfg(windows)] pipe_prefix: &str,
    ) -> RuntimeResult<PreparedNetwork> {
        #[cfg(feature = "net")]
        {
            if !self.ctx.config.vm.network.config().enabled {
                return Ok(PreparedNetwork {
                    spec: None,
                    _bridge: None,
                    termination_handle: None,
                    metrics_handle: None,
                    secrets_handle: None,
                });
            }

            let _ = rustls::crypto::ring::default_provider().install_default();
            self.ctx
                .config
                .vm
                .network
                .config()
                .secrets
                .validate()
                .map_err(|err| RuntimeError::Custom(format!("invalid network secrets: {err}")))?;

            let mut network = SmoltcpNetwork::new(
                self.ctx.config.vm.network.clone(),
                self.ctx.config.vm.sandbox_slot,
                self.ctx.config.vm.deployment_profile,
                &self.ctx.config.vm.multi_tenant,
            )
            .map_err(|err| RuntimeError::Custom(format!("initialize network: {err}")))?;

            let termination_handle = Some(network.termination_handle());
            let metrics_handle = Some(network.metrics_handle());
            let secrets_handle = (!self
                .ctx
                .config
                .vm
                .network
                .config()
                .secrets
                .secrets
                .is_empty())
            .then(|| network.secrets_handle());

            network
                .start(self.ctx.tokio_rt.handle().clone())
                .map_err(|err| RuntimeError::Custom(err.to_string()))?;

            let guest_mac = network.guest_mac();
            let net_backend = network.take_backend();

            {
                let tls_dir = self.ctx.guest_dir.join("tls");
                crate::checkpoint::layout::real_directory(&tls_dir, true)
                    .map_err(RuntimeError::Custom)?;
                if let Some(ca_pem) = network.ca_cert_pem() {
                    crate::checkpoint::layout::write_guest_certificate(
                        &tls_dir.join("ca.pem"),
                        ca_pem.as_ref(),
                    )
                    .map_err(RuntimeError::Custom)?;
                }
                if let Some(host_cas_pem) = network.host_cas_cert_pem() {
                    crate::checkpoint::layout::write_guest_certificate(
                        &tls_dir.join("host-cas.pem"),
                        host_cas_pem.as_ref(),
                    )
                    .map_err(RuntimeError::Custom)?;
                }
            }

            let guest_net = network.guest_bootstrap_network();
            if guest_net.ipv4.is_none() && guest_net.ipv6.is_none() {
                return Err(RuntimeError::Custom(
                    "wasm runtime networking requires at least one IPv4 or IPv6 route".into(),
                ));
            }

            self.ctx.config.vm.bootstrap.network = Some(guest_net);
            self.ctx.config.vm.bootstrap.host_alias = Some(network.guest_host_alias().to_string());
            add_secret_env(
                &mut self.ctx.config.vm.bootstrap,
                network.guest_secret_env(),
            );

            #[cfg(unix)]
            let net_sock = staging_dir.join("net.sock");
            #[cfg(windows)]
            let net_sock = PathBuf::from(format!("{pipe_prefix}-net"));

            #[cfg(unix)]
            let bridge = self.ctx.tokio_rt.block_on(async {
                let listener = UnixListener::bind(&net_sock).map_err(|err| {
                    RuntimeError::Custom(format!(
                        "bind wasm network bridge {}: {err}",
                        net_sock.display()
                    ))
                })?;
                NetFrameStreamBridge::spawn(listener, net_backend)
            })?;
            #[cfg(windows)]
            let bridge = self.ctx.tokio_rt.block_on(async {
                NetFrameStreamBridge::spawn_named_pipe(&net_sock, net_backend)
            })?;

            Ok(PreparedNetwork {
                spec: Some(UnkernelNetSpec {
                    mac: guest_mac,
                    net_sock,
                }),
                _bridge: Some(bridge),
                termination_handle,
                metrics_handle,
                secrets_handle,
            })
        }
        #[cfg(not(feature = "net"))]
        {
            Ok(PreparedNetwork {})
        }
    }

    #[cfg(unix)]
    pub(super) fn setup_dgram_bridge(
        &self,
        staging_dir: &Path,
    ) -> RuntimeResult<(Option<VsockDgramStreamBridge>, Option<PathBuf>)> {
        let dgram_routes: HashMap<u32, PathBuf> = self
            .ctx
            .config
            .vm
            .vsock
            .iter()
            .filter(|route| route.socket_type == VsockSocketType::Dgram)
            .map(|route| (route.port, route.host_socket.clone()))
            .collect();
        if dgram_routes.is_empty() {
            return Ok((None, None));
        }
        let sock_path = staging_dir.join("dgram-bridge.sock");
        let bridge = self.ctx.tokio_rt.block_on(async {
            let listener = UnixListener::bind(&sock_path).map_err(|err| {
                RuntimeError::Custom(format!(
                    "bind wasm vsock dgram bridge {}: {err}",
                    sock_path.display()
                ))
            })?;
            VsockDgramStreamBridge::spawn(listener, dgram_routes)
        })?;
        Ok((Some(bridge), Some(sock_path)))
    }
}
