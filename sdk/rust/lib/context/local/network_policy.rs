//! Host-owned network policy resolution for local sandbox creation and restart.

use crate::SandboxConfig;
use crate::logs::NetworkEventRecording;

use super::LocalContext;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl LocalContext {
    /// Resolve event recording for a launch without changing the saved configuration.
    pub(crate) fn launch_network_event_recording<'a>(
        &'a self,
        config: &'a SandboxConfig,
    ) -> &'a NetworkEventRecording {
        self.inner
            .config
            .managed_network_event_recording()
            .unwrap_or(&config.network_event_recording)
    }

    /// Resolve the effective guest-facing TCP relay settings for a sandbox launch.
    ///
    /// Preserves the caller's `spec.network.tcp_nagle` in `network_tcp_nagle_before_host_override`
    /// so [`SandboxConfig::clone_for_persistence`] never bakes a host override into the saved
    /// sandbox record. Removing `network.tcp.nagle` from host configuration therefore restores
    /// the caller's choice (or the built-in default `false`) on the next restart.
    pub(crate) fn resolve_tcp_config(&self, config: &mut SandboxConfig) {
        let caller_tcp_nagle = config
            .network_tcp_nagle_before_host_override
            .unwrap_or(config.spec.network.tcp_nagle);
        config.network_tcp_nagle_before_host_override = Some(caller_tcp_nagle);

        if !config.spec.network.enabled {
            config.spec.network.tcp_nagle = None;
            return;
        }

        let enabled = self
            .config()
            .network
            .tcp
            .nagle
            .or(caller_tcp_nagle)
            .unwrap_or(false);
        config.spec.network.tcp_nagle = enabled.then_some(true);
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use crate::SandboxConfig;
    use crate::config::{GlobalConfig, HostNetworkConfig, HostTcpConfig, layers::BackendConfig};
    use crate::context::ContextSelectionSource;

    use super::LocalContext;

    fn backend_with_nagle(nagle: Option<bool>) -> LocalContext {
        let global = GlobalConfig {
            network: HostNetworkConfig {
                tcp: HostTcpConfig { nagle },
            },
            ..Default::default()
        };
        let config = BackendConfig::new(global.into(), Default::default())
            .prepare_for_local_backend(Default::default())
            .unwrap();
        LocalContext::from_backend_config(config, ContextSelectionSource::Programmatic, None)
    }

    #[test]
    fn host_tcp_nagle_applies_without_persisting_override_into_saved_config() {
        let enabled = backend_with_nagle(Some(true));
        let mut config = SandboxConfig::default();

        // Create while host enables Nagle: launch gets Some(true), saved DB config stays default.
        enabled.resolve_tcp_config(&mut config);
        assert_eq!(config.spec.network.tcp_nagle, Some(true));
        let mut saved = config.clone_for_persistence();
        assert_eq!(saved.spec.network.tcp_nagle, None);

        // Removing the host setting restores the default (None) on restart.
        let unset = backend_with_nagle(None);
        unset.resolve_tcp_config(&mut saved);
        assert_eq!(saved.spec.network.tcp_nagle, None);

        // Explicit host false overrides even an explicit caller choice without erasing it.
        let mut caller_pinned = SandboxConfig::default();
        caller_pinned.spec.network.tcp_nagle = Some(true);
        let disabled = backend_with_nagle(Some(false));
        disabled.resolve_tcp_config(&mut caller_pinned);
        assert_eq!(caller_pinned.spec.network.tcp_nagle, None);
        let mut saved_pinned = caller_pinned.clone_for_persistence();
        assert_eq!(saved_pinned.spec.network.tcp_nagle, Some(true));

        // Removing the host override restores the caller's saved choice.
        unset.resolve_tcp_config(&mut saved_pinned);
        assert_eq!(saved_pinned.spec.network.tcp_nagle, Some(true));

        // Disabled networking never sets tcp_nagle.
        caller_pinned.spec.network.enabled = false;
        enabled.resolve_tcp_config(&mut caller_pinned);
        assert_eq!(caller_pinned.spec.network.tcp_nagle, None);
    }
}
