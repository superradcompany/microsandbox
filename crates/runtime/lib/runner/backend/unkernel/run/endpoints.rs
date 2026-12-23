//! Wasm runner endpoints setup.

use super::*;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl UnkernelRunner {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn start_control_listener(
        &self,
        plan: &UnkernelLaunchPlan,
        restored_actual_cpus: Option<u8>,
        restored_actual_memory_mib: Option<u32>,
        shared_memory_limit_bytes: Arc<AtomicU64>,
        runtime_boot_id: String,
        worker_control_sock: PathBuf,
        worker_pid: Arc<AtomicU32>,
        capture_authority: UnkernelCaptureAuthority,
        disk_authority: UnkernelDiskAuthority,
        branch_resources: Vec<ResourceDescriptor>,
        #[cfg(feature = "net")] secrets: Option<SecretsHandle>,
    ) -> Arc<UnkernelControlHandler> {
        let config = &self.ctx.config;
        let host_control_sock = crate::control::control_socket_path_for(&config.agent_sock_path);
        let checkpoints_dir = config
            .runtime_dir
            .parent()
            .unwrap_or(&config.runtime_dir)
            .join("checkpoints");

        let target_vcpus = plan.spec.cpus;
        let actual_vcpus = restored_actual_cpus
            .filter(|&n| n > 0)
            .unwrap_or(target_vcpus);
        let target_memory_mib = plan.spec.memory_mib;
        let actual_memory_mib = restored_actual_memory_mib
            .filter(|&m| m > 0)
            .unwrap_or(target_memory_mib);

        let control_handler = Arc::new(UnkernelControlHandler::new(UnkernelControlConfig {
            boot_vcpus: config.vm.vcpus,
            max_vcpus: config.vm.max_cpus.max(target_vcpus).max(actual_vcpus),
            target_vcpus,
            actual_vcpus,
            boot_memory_mib: config.vm.memory_mib,
            max_memory_mib: config
                .vm
                .max_memory_mib
                .max(target_memory_mib)
                .max(actual_memory_mib),
            target_memory_mib,
            actual_memory_mib,
            shared_memory_limit_bytes,
            runtime_boot_id,
            checkpoints_dir,
            worker_control_sock: Some(worker_control_sock),
            worker_pid,
            capture_authority: Some(capture_authority),
            disk_authority: Some(disk_authority),
            workload_control: Some(Arc::clone(&self.ctx.shared.workload_control)),
            branch_resources,
            #[cfg(feature = "net")]
            secrets,
        }));
        let control_handler_ref = Arc::clone(&control_handler);
        if let Err(error) =
            spawn_control_listener_with_handler(host_control_sock.clone(), control_handler)
        {
            tracing::warn!(
                "failed to start wasm control listener at {}: {error}",
                host_control_sock.display()
            );
        } else {
            #[cfg(unix)]
            if let Err(error) = self
                .ctx
                .socket_paths
                .publish_legacy_control_link(&host_control_sock)
                && error.kind() != io::ErrorKind::InvalidInput
            {
                tracing::warn!(
                    "legacy wasm control endpoint unavailable for {}: {error}",
                    config.sandbox_name
                );
            }
        }
        control_handler_ref
    }

    #[cfg(unix)]
    pub(super) fn spawn_console_bridges(
        &self,
        control_sock: &Path,
        bulk_sock: Option<&Path>,
    ) -> RuntimeResult<(AgentConsoleStreamBridge, Option<AgentConsoleStreamBridge>)> {
        self.ctx.tokio_rt.block_on(async {
            let control_listener = UnixListener::bind(control_sock).map_err(|err| {
                RuntimeError::Custom(format!(
                    "bind wasm control bridge {}: {err}",
                    control_sock.display()
                ))
            })?;
            let control_bridge =
                AgentConsoleStreamBridge::spawn(control_listener, Arc::clone(&self.ctx.shared));

            let bulk_bridge = match (bulk_sock, &self.ctx.bulk_shared) {
                (Some(path), Some(bulk)) => {
                    let listener = UnixListener::bind(path).map_err(|err| {
                        RuntimeError::Custom(format!(
                            "bind wasm bulk bridge {}: {err}",
                            path.display()
                        ))
                    })?;
                    Some(AgentConsoleStreamBridge::spawn(listener, Arc::clone(bulk)))
                }
                _ => None,
            };

            Ok((control_bridge, bulk_bridge))
        })
    }

    #[cfg(windows)]
    pub(super) fn spawn_console_bridges(
        &self,
        control_sock: &Path,
        bulk_sock: Option<&Path>,
    ) -> RuntimeResult<(AgentConsolePipeBridge, Option<AgentConsolePipeBridge>)> {
        let handle = self.ctx.tokio_rt.handle();
        let control_bridge = AgentConsolePipeBridge::spawn(
            control_sock.as_os_str(),
            Arc::clone(&self.ctx.shared),
            handle,
        )
        .map_err(|err| {
            RuntimeError::Custom(format!(
                "bind wasm control pipe {}: {err}",
                control_sock.display()
            ))
        })?;
        let bulk_bridge = match (bulk_sock, &self.ctx.bulk_shared) {
            (Some(path), Some(bulk)) => Some(
                AgentConsolePipeBridge::spawn(path.as_os_str(), Arc::clone(bulk), handle).map_err(
                    |err| {
                        RuntimeError::Custom(format!(
                            "bind wasm bulk pipe {}: {err}",
                            path.display()
                        ))
                    },
                )?,
            ),
            _ => None,
        };
        Ok((control_bridge, bulk_bridge))
    }
}
