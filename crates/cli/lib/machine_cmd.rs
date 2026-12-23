//! Handler for the `msb machine` subcommand.
//!
//! Parses CLI arguments, builds a [`microsandbox_runtime::vm::Config`], and delegates to
//! [`microsandbox_runtime::vm::enter()`]. This command **never returns**
//! — the VMM calls `_exit()` on guest shutdown.

#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::io::Read;
#[cfg(unix)]
use std::mem::MaybeUninit;
use std::path::PathBuf;
#[cfg(unix)]
use std::{os::fd::FromRawFd, os::fd::OwnedFd};

use clap::Args;
use microsandbox_runtime::{
    execution_launch::{ExecutionLaunch, HostLaunch},
    launch::LaunchConfig,
    logging::LogLevel,
    vm::{
        AgentTransportProfile, Config, DiskMountSpec, UpperLayerSpec, UpperSpec, VmConfig,
        validate_disk_format,
    },
};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Arguments for the `msb machine` subcommand.
///
/// Only the operator-readable labels and the real inherited fds live on argv.
/// The bulk of the configuration — paths, env (incl. secrets), mounts, network
/// config — arrives as a JSON [`LaunchConfig`] over `--config-fd` (or
/// `--config-file` for manual invocation). See issue #997.
#[derive(Debug, Args)]
pub struct MachineArgs {
    /// Select the private supervisor-owned bootstrap, never the released direct decoder.
    #[cfg(target_os = "linux")]
    #[arg(long, hide = true)]
    pub prepared_host: bool,
    /// Require the enforcing private-root bootstrap; never infer jailing from prepared mode.
    #[cfg(target_os = "linux")]
    #[arg(long, hide = true, requires = "prepared_host")]
    pub jailed_host: bool,
    /// Verify the selected guest reader before attaching detached recovery data.
    #[arg(long, hide = true)]
    pub require_storage_reader: bool,
    /// Set by legacy command routing, never inferred from a missing execution field.
    #[arg(skip)]
    pub legacy_launch: bool,
    /// Require captured execution; runtimes without this protocol reject the invocation.
    #[arg(long, hide = true)]
    pub restore: bool,
    /// Override automatic internal host/guest agent transport selection.
    #[arg(
        long = "agent-transport",
        hide = true,
        default_value = "auto",
        value_parser = parse_agent_transport_profile
    )]
    pub(crate) agent_transport: AgentTransportProfile,

    /// Name of the sandbox.
    #[arg(short = 'n', long = "name")]
    pub sandbox_name: String,

    /// Database ID of the sandbox.
    #[arg(long = "sandbox-id")]
    pub sandbox_id: i32,

    /// Log verbosity for the sandbox runtime (error, warn, info, debug, trace).
    #[arg(long = "log-level", value_name = "LOG_LEVEL", value_parser = parse_log_level)]
    pub log_level: Option<LogLevel>,

    /// Record structured network policy events independently of the log level.
    #[arg(long, hide = true)]
    pub network_policy_events: bool,

    /// Select the network events this process may record.
    #[arg(long, hide = true, requires = "network_policy_events")]
    pub network_policy_event_filters: Option<String>,

    /// Read end of the attached-parent watchdog pipe.
    #[cfg(unix)]
    #[arg(long = "parent-watch-fd", hide = true)]
    pub parent_watch_fd: Option<i32>,

    /// Write end of the startup JSON pipe.
    #[cfg(unix)]
    #[arg(long = "startup-fd", hide = true)]
    pub startup_fd: Option<i32>,

    /// Inherited descriptor owning this sandbox's lifecycle lock.
    #[cfg(unix)]
    #[arg(long = "lifecycle-lock-fd", hide = true)]
    pub lifecycle_lock_fd: Option<i32>,

    /// Windows named pipe used to write startup JSON.
    #[cfg(windows)]
    #[arg(long = "startup-pipe", hide = true)]
    pub startup_pipe: Option<String>,

    /// Adopt launcher-transferred disk locks from stdin before opening guest disks.
    #[cfg(windows)]
    #[arg(long = "disk-locks-stdin", hide = true)]
    pub disk_locks_stdin: bool,

    /// Adopt launcher-transferred supervised runtime state files and disk locks from stdin.
    #[cfg(windows)]
    #[arg(
        long = "runtime-state-stdin",
        hide = true,
        conflicts_with = "disk_locks_stdin"
    )]
    pub runtime_state_stdin: bool,

    /// Forward VM console output to stdout.
    #[arg(long = "forward")]
    pub forward_output: bool,

    /// Number of virtual CPUs.
    #[arg(long, default_value_t = 1)]
    pub vcpus: u8,

    /// Memory in MiB.
    #[arg(long, default_value_t = 512)]
    pub memory_mib: u32,

    /// Maximum possible virtual CPUs (defaults to `--vcpus`).
    #[arg(long = "max-vcpus")]
    pub max_vcpus: Option<u8>,

    /// Maximum hotpluggable memory in MiB (defaults to `--memory-mib`).
    #[arg(long = "max-memory-mib")]
    pub max_memory_mib: Option<u32>,

    /// Inherited fd carrying the JSON [`LaunchConfig`] (set by the SDK).
    #[cfg(unix)]
    #[arg(long = "config-fd", hide = true)]
    pub config_fd: Option<i32>,

    /// Path to a JSON [`LaunchConfig`] file (manual invocation / debugging).
    #[arg(long = "config-file", hide = true)]
    pub config_file: Option<PathBuf>,
}

/// Host authority and prepared capabilities are disjoint, not optional catalog fields.
#[allow(clippy::large_enum_variant)]
enum LaunchOwnership {
    Direct {
        host: Box<HostLaunch>,
        run_dir: PathBuf,
        lifecycle: microsandbox_runtime::ipc::SandboxLifecycleGuard,
    },
    #[cfg(target_os = "linux")]
    Prepared {
        resources: Box<microsandbox_runtime::vm::PreparedResources>,
        restore_memory: Option<microsandbox_runtime::checkpoint::PreparedRestoreMemory>,
        branch_memory: Option<microsandbox_runtime::checkpoint::PreparedBranchMemory>,
        broker_log: Option<microsandbox_runtime::handle_recovery::LogRingIdentity>,
        #[cfg(feature = "net")]
        network_resources:
            Option<std::sync::Arc<microsandbox_network::host_resources::PreparedNetworkResources>>,
        trampoline_sandbox_dir: PathBuf,
        // Retain the inherited lock solely as the existing process-identity witness. The
        // runtime never reacquires it, releases capacity through it, or uses it for cleanup.
        lifecycle_witness: Option<File>,
    },
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Finish the irreversible boundary after exec, before any guest-facing thread exists.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn activate_jail_policy(
    prepared: bool,
    custom_vsock: bool,
    witness: File,
    identity: &microsandbox_runtime::prepared_launch::PreparedJailIdentity,
) -> std::io::Result<()> {
    let (bootstrap, runtime) = microsandbox_jailer::jail_policy_digests(custom_vsock)?;
    identity
        .verify_compiled(bootstrap, runtime)
        .map_err(std::io::Error::other)?;
    if !prepared
        || unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) } != 1
        || unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) } != 2
    {
        return Err(std::io::Error::other(
            "jailed entry requires the enforcing bootstrap",
        ));
    }
    microsandbox_jailer::restrict_runtime_dumpability()?;
    // Retain the exact legacy flock through a non-addressable-file VMA. The final policy
    // protects its fixed interval; no global lifecycle file handle survives guest activation.
    microsandbox_runtime::lifecycle_mapping::activate(witness)?;
    if custom_vsock {
        // SAFETY: machine dispatch is synchronous; neither recovery nor the VM has started.
        // Failure propagates to an immediate process exit, never to a less-restricted launch.
        let scope = unsafe { microsandbox_jailer::restrict_custom_vsock()? };
        microsandbox_jailer::activate_scoped_vmm_seccomp(&scope)?;
    } else {
        microsandbox_jailer::vmm_seccomp_policy()?.install_tsync()?;
    }
    Ok(())
}

#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "x86_64", target_arch = "aarch64"))
))]
fn activate_jail_policy(
    _prepared: bool,
    _custom_vsock: bool,
    _witness: File,
    _identity: &microsandbox_runtime::prepared_launch::PreparedJailIdentity,
) -> std::io::Result<()> {
    Err(std::io::Error::other(
        "jailed runtime architecture is unsupported",
    ))
}

/// Parse a sandbox runtime log level.
fn parse_log_level(s: &str) -> Result<LogLevel, String> {
    match s {
        "error" => Ok(LogLevel::Error),
        "warn" => Ok(LogLevel::Warn),
        "info" => Ok(LogLevel::Info),
        "debug" => Ok(LogLevel::Debug),
        "trace" => Ok(LogLevel::Trace),
        _ => Err(format!(
            "invalid log level: {s} (expected: error, warn, info, debug, trace)"
        )),
    }
}

/// Parse the hidden internal agent transport policy override.
fn parse_agent_transport_profile(s: &str) -> Result<AgentTransportProfile, String> {
    match s {
        "auto" => Ok(AgentTransportProfile::Auto),
        "combined" => Ok(AgentTransportProfile::Combined),
        "dual-port-v1" => Ok(AgentTransportProfile::DualPortV1),
        _ => Err(format!(
            "invalid agent transport: {s} (expected: auto, combined, dual-port-v1)"
        )),
    }
}

/// Run the sandbox process. This function **never returns**.
pub fn run(args: MachineArgs) -> ! {
    microsandbox::register_runtime_secret_cleaner();
    // Keep these sidecar handles on this never-returning stack until process teardown. They
    // are non-inheritable, so unrelated descendants cannot extend the sandbox's ownership.
    #[cfg(windows)]
    let (_disk_locks, windows_runtime_state_files) = if args.disk_locks_stdin
        && args.runtime_state_stdin
    {
        eprintln!("cannot combine --disk-locks-stdin and --runtime-state-stdin");
        std::process::exit(2);
    } else if args.runtime_state_stdin {
        // SAFETY: the private startup pipe carries handles duplicated exclusively into this
        // process by the launcher. No other runtime code has adopted them.
        match unsafe {
            microsandbox_runtime::disk_lock_handoff::receive_supervised(std::io::stdin().lock())
        } {
            Ok((disk_locks, [journal, projection_a, projection_b])) => (
                disk_locks,
                Some(microsandbox_runtime::vm::RuntimeStateFiles {
                    journal,
                    projection_a,
                    projection_b,
                }),
            ),
            Err(error) => {
                eprintln!("failed to receive supervised runtime handles: {error}");
                std::process::exit(2);
            }
        }
    } else if args.disk_locks_stdin {
        // SAFETY: the private startup pipe carries handles duplicated exclusively into this
        // process by the launcher. No other runtime code has adopted them.
        let locks =
            unsafe { microsandbox_runtime::disk_lock_handoff::receive(std::io::stdin().lock()) }
                .unwrap_or_else(|error| {
                    eprintln!("failed to receive disk ownership: {error}");
                    std::process::exit(2);
                });
        (locks, None)
    } else {
        (Vec::new(), None)
    };
    #[allow(unused_mut)]
    let (mut launch, mut ownership) = match load_runtime_launch(&args) {
        Ok(launch) => launch,
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(2);
        }
    };
    #[cfg(target_os = "linux")]
    if args.jailed_host {
        // Exec resets dumpability. Restore it before adopting capabilities or starting any
        // worker, then stack the final no-exec filter on the still-single-threaded runtime.
        // Failure ends this launch; prepared/direct decoding is never a recovery path.
        let result = match &mut ownership {
            LaunchOwnership::Prepared {
                lifecycle_witness,
                resources,
                ..
            } => lifecycle_witness
                .take()
                .ok_or_else(|| std::io::Error::other("missing jailed lifecycle witness"))
                .and_then(|witness| {
                    let identity = resources.jail_identity.as_ref().ok_or_else(|| {
                        std::io::Error::other("missing admitted jail policy identity")
                    })?;
                    activate_jail_policy(
                        args.prepared_host,
                        !launch.vsock.is_empty(),
                        witness,
                        identity,
                    )
                }),
            LaunchOwnership::Direct { .. } => {
                Err(std::io::Error::other("jailed launch has direct ownership"))
            }
        };
        if let Err(error) = result {
            eprintln!("failed to activate jailed runtime policy: {error}");
            std::process::exit(2);
        }
    }
    #[cfg(target_os = "linux")]
    let mut handle_recovery = None;
    #[cfg(target_os = "linux")]
    let mut broker_grants = None;
    #[cfg(target_os = "linux")]
    if let LaunchOwnership::Prepared {
        broker_log: Some(ring),
        ..
    } = &ownership
    {
        // The jailed decoder rejects a recovery key or missing broker identity. Do not
        // even adopt the grant channel until the final, no-FD-export policy is active.
        let result = (|| -> std::io::Result<_> {
            use microsandbox_runtime::{
                branch_grant::BranchGrantStore, broker_grants, handle_recovery, log_spool,
            };
            for fd in [handle_recovery::LISTENER_FD, handle_recovery::READER_FD] {
                if unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0
                    || std::io::Error::last_os_error().raw_os_error() != Some(libc::EBADF)
                {
                    return Err(std::io::Error::other(
                        "unexpected recovery descriptor in jailed runtime",
                    ));
                }
            }
            for fd in [broker_grants::GRANT_FD, log_spool::LOG_SPOOL_FD] {
                if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            let boot = launch
                .runtime_supervision
                .expect("validated prepared boot")
                .runtime_boot_id;
            let producer = unsafe { File::from_raw_fd(log_spool::LOG_SPOOL_FD) };
            ring.validate(&boot, &producer)?;
            log_spool::install_sealed(producer)?;
            let grants =
                std::sync::Arc::new(BranchGrantStore::new(boot, launch.runtime_dir.clone())?);
            // Receipt files must be mapped and their writable FDs closed before starting
            // any worker. Transfer the unstarted endpoint to the VM bootstrap.
            Ok((
                grants,
                unsafe { OwnedFd::from_raw_fd(broker_grants::GRANT_FD) },
                boot,
            ))
        })();
        broker_grants = Some(result.unwrap_or_else(|error| {
            eprintln!("failed to adopt jailed broker capabilities: {error}");
            std::process::exit(2);
        }));
        launch.supervised_logs = false;
    }
    #[cfg(target_os = "linux")]
    if let Some(identity) = launch.sealed_log_recovery.take() {
        let result = (|| -> Result<(), String> {
            let supervision = launch
                .runtime_supervision
                .as_ref()
                .ok_or("sealed logs require supervised identity")?;
            if !launch.supervised_logs {
                return Err("sealed logs require log handoff".into());
            }
            use microsandbox_runtime::handle_recovery::{LISTENER_FD, READER_FD};
            let producer_fd = microsandbox_runtime::log_spool::LOG_SPOOL_FD;
            for fd in [LISTENER_FD, READER_FD, producer_fd] {
                if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
                    return Err("missing sealed log capability".into());
                }
            }
            // These reserved descriptors are adopted once. Validation failures
            // terminate launch; ordinary-file logging is never a retry path.
            let producer = unsafe { File::from_raw_fd(producer_fd) };
            microsandbox_runtime::handle_recovery::validate_producer(&identity, &producer)
                .map_err(|e| e.to_string())?;
            microsandbox_runtime::log_spool::install_sealed(producer).map_err(|e| e.to_string())?;
            let recovery = microsandbox_runtime::handle_recovery::RecoveryServer::adopt(
                identity,
                &supervision.runtime_boot_id,
                unsafe { OwnedFd::from_raw_fd(LISTENER_FD) },
                unsafe { File::from_raw_fd(READER_FD) },
            )
            .map_err(|e| e.to_string())?;
            let recovery = if let LaunchOwnership::Prepared { resources, .. } = &ownership {
                let metrics = resources
                    .metrics
                    .as_ref()
                    .map(|(file, _)| file.try_clone())
                    .transpose()
                    .map_err(|error| error.to_string())?;
                let pressure = match &resources.writeback {
                    microsandbox_runtime::vm::PreparedWriteback::Coordinated(file) => {
                        Some(file.try_clone().map_err(|error| error.to_string())?)
                    }
                    _ => None,
                };
                recovery
                    .with_auxiliary(metrics, pressure)
                    .map_err(|error| error.to_string())?
                    .with_branch_grants(std::sync::Arc::new(
                        microsandbox_runtime::branch_grant::BranchGrantStore::new(
                            supervision.runtime_boot_id,
                            launch.runtime_dir.clone(),
                        )
                        .map_err(|error| error.to_string())?,
                    ))
            } else {
                recovery
            };
            handle_recovery = Some(recovery);
            Ok(())
        })();
        if let Err(error) = result {
            eprintln!("{error}");
            std::process::exit(2);
        }
        // Already installed through the stronger, explicit capability contract.
        launch.supervised_logs = false;
    }
    #[cfg(unix)]
    if launch.supervised_logs {
        if launch.runtime_supervision.is_none() {
            eprintln!("supervised logs require supervised launch identity");
            std::process::exit(2);
        }
        let fd = microsandbox_runtime::log_spool::LOG_SPOOL_FD;
        let result = validate_regular_file_fd(fd, fd, "log-spool-fd").and_then(|()| {
            // SAFETY: this reserved handoff is adopted once, after descriptor validation.
            microsandbox_runtime::log_spool::install(unsafe { File::from_raw_fd(fd) })
                .map_err(|error| error.to_string())
        });
        if let Err(error) = result {
            eprintln!("{error}");
            std::process::exit(2);
        }
    }
    #[cfg(unix)]
    let runtime_state_files = match launch.runtime_supervision {
        Some(_) => match runtime_state_files_from_fds() {
            Ok(files) => Some(files),
            Err(err) => {
                eprintln!("{err}");
                std::process::exit(2);
            }
        },
        None => None,
    };
    #[cfg(windows)]
    let runtime_state_files = match (launch.runtime_supervision, windows_runtime_state_files) {
        (Some(_), Some(files)) => {
            if let Err(err) =
                microsandbox_runtime::runtime_capability::validate_runtime_state_files([
                    &files.journal,
                    &files.projection_a,
                    &files.projection_b,
                ])
            {
                eprintln!("{err}");
                std::process::exit(2);
            }
            Some(files)
        }
        (None, None) => None,
        (Some(_), None) => {
            eprintln!("supervised runtime launch requires --runtime-state-stdin");
            std::process::exit(2);
        }
        (None, Some(_)) => {
            eprintln!("--runtime-state-stdin requires supervised runtime launch config");
            std::process::exit(2);
        }
    };
    #[cfg(not(any(unix, windows)))]
    let runtime_state_files = None;
    #[cfg(unix)]
    let parent_watchdog = match args
        .parent_watch_fd
        .map(parent_watchdog_from_fd)
        .transpose()
    {
        Ok(fd) => fd,
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(2);
        }
    };
    #[cfg(unix)]
    let startup_fd = match args.startup_fd.map(startup_from_fd).transpose() {
        Ok(fd) => fd,
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(2);
        }
    };
    let nested_virt = launch.resolve_nested_virt();
    let is_vmdk = launch.rootfs.disk_format.as_deref() == Some("vmdk");
    let disks = match parse_disk_args(&launch.disks) {
        Ok(disks) => disks,
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(2);
        }
    };
    // Restored managed chains and user-supplied disk-image roots ride the typed UpperSpec. The
    // ordinary managed ext4 fast path stays on rootfs_upper. Exactly one representation is used.
    let rootfs_upper_spec = if !launch.rootfs.upper_layers.is_empty() {
        if launch.rootfs.upper.is_some() || launch.rootfs.upper_format.is_some() {
            eprintln!("upper_layers cannot be combined with upper or upper_format");
            std::process::exit(2);
        }
        let layers = launch
            .rootfs
            .upper_layers
            .iter()
            .map(|layer| {
                let format = validate_disk_format(Some(&layer.format)).unwrap_or_else(|err| {
                    eprintln!("upper layer format: {err}");
                    std::process::exit(2);
                });
                UpperLayerSpec {
                    path: layer.path.clone(),
                    format,
                }
            })
            .collect();
        Some(UpperSpec {
            layers,
            read_only: false,
        })
    } else {
        match (&launch.rootfs.upper, &launch.rootfs.upper_format) {
            (Some(upper), Some(format)) => {
                let format = match validate_disk_format(Some(format)) {
                    Ok(format) => format,
                    Err(err) => {
                        eprintln!("upper disk format: {err}");
                        std::process::exit(2);
                    }
                };
                Some(UpperSpec {
                    layers: vec![UpperLayerSpec {
                        path: upper.clone(),
                        format,
                    }],
                    read_only: false,
                })
            }
            _ => None,
        }
    };
    let rootfs_upper =
        if launch.rootfs.upper_format.is_none() && launch.rootfs.upper_layers.is_empty() {
            launch.rootfs.upper
        } else {
            None
        };
    let rootfs_disk_spec = if launch.rootfs.disk_layers.is_empty() {
        None
    } else {
        if launch.rootfs.disk.is_some() {
            eprintln!("disk_layers cannot be combined with disk");
            std::process::exit(2);
        }
        let layers = launch
            .rootfs
            .disk_layers
            .iter()
            .map(|layer| {
                let format = validate_disk_format(Some(&layer.format)).unwrap_or_else(|err| {
                    eprintln!("root disk layer format: {err}");
                    std::process::exit(2);
                });
                UpperLayerSpec {
                    path: layer.path.clone(),
                    format,
                }
            })
            .collect();
        Some(UpperSpec {
            layers,
            read_only: false,
        })
    };
    if let Some(profile_name) = &launch.placement_profile_name
        && launch.placement_profile.is_none()
    {
        eprintln!(
            "placement profile `{profile_name}` is not defined in runtime.placement_profiles"
        );
        std::process::exit(2);
    }
    if let Err(err) = VmConfig::validate_fs_state_limit(launch.fs_state_limit_bytes) {
        eprintln!("{err}");
        std::process::exit(2);
    }
    let vm_config = VmConfig {
        libkrunfw_path: launch.libkrunfw_path,
        thp: launch.thp,
        nested_virt,
        guest_clock: launch.guest_clock,
        memory_cache_dir: launch.memory_cache_dir,
        vcpus: args.vcpus,
        memory_mib: args.memory_mib,
        max_cpus: args.max_vcpus.unwrap_or(args.vcpus).max(args.vcpus),
        max_memory_mib: args
            .max_memory_mib
            .unwrap_or(args.memory_mib)
            .max(args.memory_mib),
        cpu_placement: launch.cpu_placement,
        placement_profile_name: launch.placement_profile_name,
        placement_profile: launch.placement_profile,
        fs_state_limit_bytes: launch.fs_state_limit_bytes,
        block_writeback_limit_bytes: launch.block_writeback_limit_bytes,
        rootfs_path: launch.rootfs.path,
        rootfs_follow_root_symlinks: launch.rootfs.follow_root_symlinks,
        rootfs_vmdk: if is_vmdk {
            launch.rootfs.disk.clone()
        } else {
            None
        },
        rootfs_upper,
        rootfs_upper_spec,
        rootfs_disk: if is_vmdk { None } else { launch.rootfs.disk },
        rootfs_disk_format: if is_vmdk {
            None
        } else {
            launch.rootfs.disk_format
        },
        rootfs_disk_readonly: launch.rootfs.disk_readonly,
        rootfs_disk_spec,
        rootfs_disk_runtime_owned: launch.rootfs.disk_runtime_owned,
        mounts: launch.mounts,
        owned_volumes: launch.owned_volumes,
        file_mounts: launch.file_mounts,
        disks,
        vsock: launch.vsock,
        backends: vec![],
        init_path: launch.init_path,
        bootstrap: launch.bootstrap,
        exec_path: launch.exec_path,
        exec_args: launch.exec_args,
        #[cfg(feature = "net")]
        network: launch.network.unwrap_or_default(),
        #[cfg(feature = "net")]
        deployment_profile: launch.deployment_profile,
        #[cfg(feature = "net")]
        multi_tenant: launch.multi_tenant,
        #[cfg(feature = "net")]
        sandbox_slot: launch.sandbox_slot,
        checkpoint_restore: launch.checkpoint_restore,
    };

    let (host, run_dir, lifecycle_guard) = match ownership {
        LaunchOwnership::Direct {
            host,
            run_dir,
            lifecycle,
        } => (host, run_dir, lifecycle),
        #[cfg(target_os = "linux")]
        LaunchOwnership::Prepared {
            resources,
            restore_memory,
            branch_memory,
            #[cfg(feature = "net")]
            network_resources,
            trampoline_sandbox_dir,
            lifecycle_witness,
            broker_log: _,
        } => {
            // This never-returning stack retains the inherited witness without giving the VM
            // engine access to a lifecycle lock or any host catalog/allocator location.
            let _lifecycle_witness = lifecycle_witness;
            let config = microsandbox_runtime::vm::ExecutionConfig {
                agent_transport: args.agent_transport,
                sandbox_name: args.sandbox_name,
                sandbox_id: args.sandbox_id,
                log_dir: launch.log_dir,
                runtime_dir: launch.runtime_dir,
                runtime_supervision: launch.runtime_supervision,
                runtime_state_files,
                handle_recovery,
                broker_grants,
                prepared_restore_memory: restore_memory,
                prepared_branch_memory: branch_memory,
                #[cfg(feature = "net")]
                prepared_network: network_resources,
                agent_sock_path: launch.agent_sock,
                startup_command: launch.startup,
                startup_fd,
                parent_watchdog,
                forward_output: args.forward_output,
                idle_timeout_secs: launch.lifecycle.idle_timeout_secs,
                max_duration_secs: launch.lifecycle.max_duration_secs,
                metrics_sample_interval_ms: launch.metrics_sample_interval_ms,
                trampoline_sandbox_dir,
                vm: vm_config,
            };
            microsandbox_runtime::vm::enter_prepared(config, *resources)
        }
    };
    let config = Config {
        retention_source: host.retention_source,
        agent_transport: args.agent_transport,
        sandbox_name: args.sandbox_name,
        sandbox_id: args.sandbox_id,
        log_level: args.log_level,
        sandbox_db_path: host.db_path,
        sandbox_db_connect_timeout_secs: host.db_connect_timeout_secs,
        log_dir: launch.log_dir,
        runtime_dir: launch.runtime_dir,
        runtime_supervision: launch.runtime_supervision,
        runtime_state_files,
        sandboxes_dir: host.sandboxes_dir,
        run_dir,
        lifecycle_guard,
        cpu_lease_dir: host.cpu_lease_dir,
        writeback_lease_dir: host.writeback_lease_dir,
        block_writeback_pool_bytes: host.block_writeback_pool_bytes,
        agent_sock_path: launch.agent_sock,
        startup_command: launch.startup,
        #[cfg(unix)]
        startup_fd,
        #[cfg(windows)]
        startup_pipe: args.startup_pipe,
        #[cfg(unix)]
        parent_watchdog,
        forward_output: args.forward_output,
        idle_timeout_secs: launch.lifecycle.idle_timeout_secs,
        max_duration_secs: launch.lifecycle.max_duration_secs,
        metrics_sample_interval_ms: launch.metrics_sample_interval_ms,
        metrics_slot: host.metrics.slot,
        vm: vm_config,
    };

    #[cfg(target_os = "linux")]
    if let Some(recovery) = handle_recovery {
        microsandbox_runtime::vm::enter_with_recovery(config, recovery)
    }
    microsandbox_runtime::vm::enter(config)
}

/// Adopt the three fixed regular-file descriptors only after the launch payload opts in.
#[cfg(unix)]
fn runtime_state_files_from_fds() -> Result<microsandbox_runtime::vm::RuntimeStateFiles, String> {
    let adopt = |fd: i32, name: &str| -> Result<File, String> {
        validate_regular_file_fd(fd, fd, name)?;
        Ok(unsafe { File::from_raw_fd(fd) })
    };
    let files = microsandbox_runtime::vm::RuntimeStateFiles {
        journal: adopt(
            microsandbox_runtime::launch::RUNTIME_JOURNAL_FD,
            "runtime-journal-fd",
        )?,
        projection_a: adopt(
            microsandbox_runtime::launch::RUNTIME_PROJECTION_A_FD,
            "runtime-projection-a-fd",
        )?,
        projection_b: adopt(
            microsandbox_runtime::launch::RUNTIME_PROJECTION_B_FD,
            "runtime-projection-b-fd",
        )?,
    };
    microsandbox_runtime::runtime_capability::validate_prepared_runtime_state_files([
        &files.journal,
        &files.projection_a,
        &files.projection_b,
    ])
    .map_err(|error| error.to_string())?;
    // These were inheritable only for this private bootstrap. Future host children must not
    // retain the journal or projection authority after the runtime has adopted it.
    for fd in [
        microsandbox_runtime::launch::RUNTIME_JOURNAL_FD,
        microsandbox_runtime::launch::RUNTIME_PROJECTION_A_FD,
        microsandbox_runtime::launch::RUNTIME_PROJECTION_B_FD,
    ] {
        // SAFETY: each descriptor is owned by `files` and remains open through this call.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err("failed to restrict runtime state descriptor inheritance".into());
        }
    }
    Ok(files)
}

/// Resolve the runtime artifact root across launch-config generations.
fn launch_run_dir(launch: &LaunchConfig) -> PathBuf {
    if !launch.run_dir.as_os_str().is_empty() {
        return launch.run_dir.clone();
    }

    // Older launchers bind `<run>/agent/<hash>.sock` and do not serialize a
    // run root. Recover it from that stable legacy endpoint when possible.
    if let Some(agent_dir) = launch.agent_sock.parent()
        && agent_dir.file_name().is_some_and(|name| name == "agent")
        && let Some(run_dir) = agent_dir.parent()
    {
        return run_dir.to_path_buf();
    }

    // The pre-hash deep-path fallback lives below the sandbox root, so it
    // carries no run-root information. Existing homes colocate `run` beside
    // `sandboxes`; this inference is only used for old launch payloads.
    launch
        .sandboxes_dir
        .parent()
        .map(|home| home.join(microsandbox_utils::RUN_SUBDIR))
        .unwrap_or_default()
}

/// Keep the prepared path disjoint from the released decoder and ambient host setup.
fn load_runtime_launch(args: &MachineArgs) -> Result<(ExecutionLaunch, LaunchOwnership), String> {
    #[cfg(target_os = "linux")]
    if args.prepared_host {
        return load_prepared_launch(args);
    }
    let launch = load_launch_config(args)?;
    let run_dir = launch_run_dir(&launch);
    #[cfg(unix)]
    let lifecycle = match args.lifecycle_lock_fd {
        Some(fd) => lifecycle_guard_from_fd(fd)?,
        None => microsandbox_runtime::ipc::acquire_lifecycle_guard(&run_dir, &args.sandbox_name)
            .map_err(|error| format!("failed to acquire sandbox lifecycle ownership: {error}"))?,
    };
    #[cfg(not(unix))]
    let lifecycle =
        microsandbox_runtime::ipc::acquire_lifecycle_guard(&run_dir, &args.sandbox_name)
            .map_err(|error| format!("failed to acquire sandbox lifecycle ownership: {error}"))?;
    let (execution, host) = launch.into_execution();
    Ok((
        execution,
        LaunchOwnership::Direct {
            host: Box::new(host),
            run_dir,
            lifecycle,
        },
    ))
}

/// Adopt only fixed, explicitly inherited capabilities; no path fallback exists on this path.
#[cfg(target_os = "linux")]
fn load_prepared_launch(args: &MachineArgs) -> Result<(ExecutionLaunch, LaunchOwnership), String> {
    use std::os::fd::{AsFd, AsRawFd};
    use std::os::unix::net::{UnixDatagram, UnixListener};
    use std::time::Duration;

    use microsandbox_runtime::prepared_launch::{
        ACTIVATION_FD, AGENT_FD, CONTROL_FD, METRICS_FD, PRESSURE_FD, PreparedLaunch,
        PreparedWritebackMode, RESTORE_MEMORY_FD, admitted_host_pid,
    };
    use microsandbox_runtime::vm::{PreparedResources, PreparedWriteback};

    if args.legacy_launch
        || args.config_file.is_some()
        || args.config_fd != Some(microsandbox_runtime::launch::CONFIG_FD)
        || args.parent_watch_fd.is_some()
        || args.lifecycle_lock_fd != Some(microsandbox_runtime::launch::LIFECYCLE_LOCK_FD)
    {
        return Err("prepared launch requires its exact detached descriptor handoff".into());
    }
    let mut prepared =
        PreparedLaunch::decode(&read_config_fd(microsandbox_runtime::launch::CONFIG_FD)?)?;
    if let Some(limits) = prepared.command_policy.exec_limits {
        let limits = limits.0;
        // The destination's admission policy takes precedence over stale SDK bootstrap defaults.
        prepared.execution.bootstrap.exec_limits = Some(limits);
    }
    if args.jailed_host != prepared.jail_identity.is_some() {
        return Err("jailed entry and admitted policy identity disagree".into());
    }
    if args.restore
        != (prepared.execution.execution == microsandbox_runtime::launch::ExecutionIntent::Restore)
    {
        return Err("--restore and prepared execution intent disagree".into());
    }
    prepared.placement.validate(
        args.max_vcpus.unwrap_or(args.vcpus).max(args.vcpus),
        args.memory_mib,
        args.max_memory_mib
            .unwrap_or(args.memory_mib)
            .max(args.memory_mib),
    )?;
    for fd in [AGENT_FD, CONTROL_FD, ACTIVATION_FD] {
        validate_open_fd(fd, fd, "prepared-capability")?;
    }
    // Validate all required slots before taking ownership. Once adopted, an error drops only
    // these run-local capabilities and cannot turn into an ambient direct launch.
    if prepared.metrics_generation.is_some() {
        validate_regular_file_fd(METRICS_FD, METRICS_FD, "prepared-metrics")?;
    }
    if prepared.writeback == PreparedWritebackMode::Coordinated {
        validate_regular_file_fd(PRESSURE_FD, PRESSURE_FD, "prepared-pressure")?;
    }
    if prepared.restore_memory.is_some() {
        validate_regular_file_fd(
            RESTORE_MEMORY_FD,
            RESTORE_MEMORY_FD,
            "prepared-restore-memory",
        )?;
    }
    if prepared.branch_memory.is_some() {
        validate_regular_file_fd(
            microsandbox_runtime::launch::BRANCH_MEMORY_FD,
            microsandbox_runtime::launch::BRANCH_MEMORY_FD,
            "prepared-branch-memory",
        )?;
    }
    let lifecycle_fd = microsandbox_runtime::launch::LIFECYCLE_LOCK_FD;
    validate_regular_file_fd(lifecycle_fd, lifecycle_fd, "lifecycle-lock-fd")?;
    // The launcher clears CLOEXEC only for this exec. Restore it before any runtime worker can
    // spawn a helper, so a later exec cannot prolong ownership or inherit these capabilities.
    for fd in [AGENT_FD, CONTROL_FD, ACTIVATION_FD, lifecycle_fd]
        .into_iter()
        .chain(prepared.metrics_generation.map(|_| METRICS_FD))
        .chain((prepared.writeback == PreparedWritebackMode::Coordinated).then_some(PRESSURE_FD))
        .chain(prepared.restore_memory.as_ref().map(|_| RESTORE_MEMORY_FD))
        .chain(
            prepared
                .branch_memory
                .as_ref()
                .map(|_| microsandbox_runtime::launch::BRANCH_MEMORY_FD),
        )
    {
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(format!(
                "retain prepared descriptor ownership: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    let lifecycle_witness = Some(unsafe { File::from_raw_fd(lifecycle_fd) });
    #[cfg(feature = "net")]
    let network_resources = prepared
        .network_resources
        .clone()
        .map(|descriptor| {
            use microsandbox_runtime::prepared_launch::NETWORK_FD;
            validate_regular_file_fd(NETWORK_FD, NETWORK_FD, "prepared-network")?;
            let file = unsafe { File::from_raw_fd(NETWORK_FD) };
            let boot_id = prepared
                .execution
                .runtime_supervision
                .expect("decoded identity")
                .runtime_boot_id;
            let resources = if args.jailed_host {
                microsandbox_runtime::prepared_network::PreparedNetwork::adopt_jailed_without_ca(
                    descriptor, boot_id, file,
                )
                .map_err(|error| error.to_string())?
            } else {
                microsandbox_runtime::prepared_network::PreparedNetwork::adopt(
                    descriptor, boot_id, file,
                )
                .map_err(|error| error.to_string())?
            };
            resources
                .validate_for(
                    prepared
                        .execution
                        .network
                        .as_ref()
                        .ok_or("prepared networking configuration is absent")?
                        .config(),
                )
                .map_err(|error| error.to_string())?;
            Ok::<_, String>(std::sync::Arc::new(resources))
        })
        .transpose()?;
    let restore_memory = prepared
        .restore_memory
        .map(|descriptor| {
            microsandbox_runtime::checkpoint::PreparedRestoreMemory::adopt(descriptor, unsafe {
                File::from_raw_fd(RESTORE_MEMORY_FD)
            })
            .map_err(|error| format!("prepared restore memory: {error}"))
        })
        .transpose()?;
    let branch_memory = prepared
        .branch_memory
        .map(|descriptor| {
            microsandbox_runtime::checkpoint::PreparedBranchMemory::adopt(descriptor, unsafe {
                File::from_raw_fd(microsandbox_runtime::launch::BRANCH_MEMORY_FD)
            })
            .map_err(|error| format!("prepared branch memory: {error}"))
        })
        .transpose()?;
    let agent = unsafe { UnixListener::from_raw_fd(AGENT_FD) };
    let control = unsafe { UnixListener::from_raw_fd(CONTROL_FD) };
    let activation = unsafe { UnixDatagram::from_raw_fd(ACTIVATION_FD) };
    let mut socket_type = 0i32;
    let mut size = std::mem::size_of::<i32>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            activation.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut socket_type as *mut i32).cast(),
            &mut size,
        )
    } != 0
        || socket_type != libc::SOCK_DGRAM
    {
        return Err("prepared activation capability is not a datagram socket".into());
    }
    activation
        .local_addr()
        .map_err(|error| format!("prepared activation address: {error}"))?;
    activation
        .peer_addr()
        .map_err(|error| format!("prepared activation peer: {error}"))?;
    activation
        .set_read_timeout(Some(Duration::from_secs(30)))
        .map_err(|e| e.to_string())?;
    let identity = prepared
        .execution
        .runtime_supervision
        .expect("decoded identity validated");
    // The host first persists the kernel-observed process identity, then grants this one boot
    // permission to construct a VM. One extra byte makes oversized datagrams reject too.
    let mut packet = [0u8; 33];
    let received = activation
        .recv(&mut packet)
        .map_err(|error| format!("waiting for prepared launch admission: {error}"))?;
    let host_pid = admitted_host_pid(
        &packet[..received],
        prepared.run_id,
        identity.runtime_boot_id,
    )?;
    activation
        .set_read_timeout(None)
        .map_err(|e| e.to_string())?;
    microsandbox_runtime::runtime_capability::activate_bound_unix_stream_listener(agent.as_fd())
        .map_err(|error| error.to_string())?;
    microsandbox_runtime::runtime_capability::activate_bound_unix_stream_listener(control.as_fd())
        .map_err(|error| error.to_string())?;
    let metrics = prepared
        .metrics_generation
        .map(|generation| (unsafe { File::from_raw_fd(METRICS_FD) }, generation));
    let writeback = match prepared.writeback {
        PreparedWritebackMode::Disabled => PreparedWriteback::Disabled,
        PreparedWritebackMode::Fixed => PreparedWriteback::Fixed,
        PreparedWritebackMode::Coordinated => {
            PreparedWriteback::Coordinated(unsafe { File::from_raw_fd(PRESSURE_FD) })
        }
    };
    Ok((
        prepared.execution,
        LaunchOwnership::Prepared {
            restore_memory,
            branch_memory,
            broker_log: prepared.broker_log,
            #[cfg(feature = "net")]
            network_resources,
            resources: Box::new(PreparedResources {
                identity,
                command_policy: prepared.command_policy,
                run_id: prepared.run_id,
                host_pid,
                jail_identity: prepared.jail_identity,
                placement: prepared.placement,
                agent,
                control,
                activation,
                metrics,
                writeback,
            }),
            trampoline_sandbox_dir: prepared.trampoline_sandbox_dir,
            lifecycle_witness,
        },
    ))
}

/// Load the JSON [`LaunchConfig`] for this sandbox from the inherited config
/// fd, or from `--config-file <path>` for manual invocation.
///
/// The launcher keeps only operator-readable labels on the real argv and
/// serializes the rest — network config, env (including secrets), mounts, and
/// paths — to an inherited fd, so they no longer appear in `ps` or
/// `/proc/<pid>/cmdline`. See issue #997.
fn load_launch_config(args: &MachineArgs) -> Result<LaunchConfig, String> {
    #[cfg(unix)]
    let bytes = match (args.config_fd, &args.config_file) {
        (Some(fd), _) => read_config_fd(fd)?,
        (None, Some(path)) => std::fs::read(path)
            .map_err(|e| format!("failed to read --config-file {}: {e}", path.display()))?,
        (None, None) => {
            return Err("missing --config-fd or --config-file for `msb machine`".to_string());
        }
    };
    #[cfg(windows)]
    let bytes = match &args.config_file {
        Some(path) => std::fs::read(path)
            .map_err(|e| format!("failed to read --config-file {}: {e}", path.display()))?,
        None => return Err("missing --config-file for `msb machine`".to_string()),
    };
    let config = if args.legacy_launch {
        microsandbox_runtime::compat::launch::decode_legacy(&bytes)?
    } else {
        LaunchConfig::decode(&bytes)?
    };
    if !config.protected_guest_state {
        return Err("upgrade required: this runtime requires a patched SDK or CLI that prepares protected sandbox state; update the launching application and retry".into());
    }
    if args.restore != (config.execution == microsandbox_runtime::launch::ExecutionIntent::Restore)
    {
        return Err("--restore and launch execution intent disagree".into());
    }
    Ok(config)
}

/// Read the full contents of the inherited config fd, taking ownership so it
/// is closed once consumed.
#[cfg(unix)]
fn read_config_fd(fd: i32) -> Result<Vec<u8>, String> {
    if fd < 0 {
        return Err(format!(
            "invalid --config-fd: must be non-negative, got {fd}"
        ));
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|e| format!("failed to read --config-fd {fd}: {e}"))?;
    Ok(bytes)
}

#[cfg(unix)]
fn parent_watchdog_from_fd(fd: i32) -> Result<OwnedFd, String> {
    validate_pipe_fd(
        fd,
        microsandbox_runtime::vm::PARENT_WATCH_FD,
        "parent-watch-fd",
    )?;
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(unix)]
fn startup_from_fd(fd: i32) -> Result<OwnedFd, String> {
    validate_pipe_fd(fd, microsandbox_runtime::vm::STARTUP_FD, "startup-fd")?;
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(unix)]
fn lifecycle_guard_from_fd(
    fd: i32,
) -> Result<microsandbox_runtime::ipc::SandboxLifecycleGuard, String> {
    validate_open_fd(
        fd,
        microsandbox_runtime::vm::LIFECYCLE_LOCK_FD,
        "lifecycle-lock-fd",
    )?;
    let file = unsafe { File::from_raw_fd(fd) };
    Ok(microsandbox_runtime::ipc::SandboxLifecycleGuard::from_inherited_file(file))
}

#[cfg(unix)]
fn validate_pipe_fd(fd: i32, expected_fd: i32, arg_name: &str) -> Result<(), String> {
    validate_open_fd(fd, expected_fd, arg_name)?;

    let mut stat = MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } != 0 {
        return Err(format!(
            "invalid --{arg_name} {fd}: {}",
            std::io::Error::last_os_error()
        ));
    }
    let stat = unsafe { stat.assume_init() };
    let file_type = stat.st_mode & libc::S_IFMT as libc::mode_t;
    if file_type != libc::S_IFIFO as libc::mode_t {
        return Err(format!("invalid --{arg_name} {fd}: fd is not a pipe"));
    }

    Ok(())
}

#[cfg(unix)]
fn validate_regular_file_fd(fd: i32, expected_fd: i32, name: &str) -> Result<(), String> {
    validate_open_fd(fd, expected_fd, name)?;
    let mut stat = MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } != 0 {
        return Err(format!(
            "invalid {name} {fd}: {}",
            std::io::Error::last_os_error()
        ));
    }
    let stat = unsafe { stat.assume_init() };
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(format!(
            "invalid {name} {fd}: descriptor is not a regular file"
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn validate_open_fd(fd: i32, expected_fd: i32, arg_name: &str) -> Result<(), String> {
    if fd < 0 {
        return Err(format!(
            "invalid --{arg_name}: fd must be non-negative, got {fd}"
        ));
    }
    if fd != expected_fd {
        return Err(format!(
            "invalid --{arg_name}: expected {expected_fd}, got {fd}",
        ));
    }

    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(format!(
            "invalid --{arg_name} {fd}: {}",
            std::io::Error::last_os_error()
        ));
    }

    Ok(())
}

/// Parse `--disk id:host_path:format[:ro][:snapshot-owned]` entries into typed specs.
///
/// `guest` and `fstype` are not in this arg. They travel in the typed guest
/// bootstrap consumed by agentd, so the runtime only needs what `DiskBuilder`
/// will set.
///
/// Malformed entries are hard errors so bootstrap cannot mention a disk that
/// the runtime silently failed to attach.
fn parse_disk_args(entries: &[String]) -> Result<Vec<DiskMountSpec>, String> {
    entries
        .iter()
        .map(|entry| parse_one_disk_arg(entry))
        .collect()
}

fn parse_one_disk_arg(entry: &str) -> Result<DiskMountSpec, String> {
    let (id, rest) = entry.split_once(':').ok_or_else(|| {
        format!("invalid --disk entry, expected id:host:format[:ro], got: {entry:?}")
    })?;
    if id.is_empty() {
        return Err(format!("invalid --disk entry with empty id: {entry:?}"));
    }

    // This must-understand suffix is emitted only by the trusted launcher after ownership
    // resolution. Older runtimes reject it as an unknown format instead of assuming ownership.
    let (rest, lifecycle_owned) = match rest.strip_suffix(":lifecycle-owned") {
        Some(rest) => (rest, true),
        None => (rest, false),
    };
    let (rest, snapshot_owned) = match rest.strip_suffix(":snapshot-owned") {
        Some(rest) => (rest, true),
        None => (rest, false),
    };
    if lifecycle_owned && !snapshot_owned {
        return Err("lifecycle-owned disks must also be snapshot-owned".into());
    }
    let (rest, readonly) = match rest.strip_suffix(":ro") {
        Some(rest) => (rest, true),
        None => (rest, false),
    };
    let (host, fmt_str) = rest.rsplit_once(':').ok_or_else(|| {
        format!("invalid --disk entry, expected id:host:format[:ro], got: {entry:?}")
    })?;
    if host.is_empty() {
        return Err(format!(
            "invalid --disk entry with empty host path: {entry:?}"
        ));
    }
    let format = match microsandbox_runtime::vm::validate_disk_format(Some(fmt_str)) {
        Ok(f) => f,
        Err(_) => {
            return Err(format!(
                "invalid --disk entry with unknown format {fmt_str:?}: {entry:?}"
            ));
        }
    };

    Ok(DiskMountSpec {
        id: id.to_string(),
        host: PathBuf::from(host),
        layers: Vec::new(),
        guest: String::new(), // consumed only by agentd via env
        format,
        fstype: None, // ditto
        readonly,
        snapshot_owned,
        lifecycle_owned,
    })
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use super::*;

    #[test]
    fn snapshot_disk_ownership_requires_the_explicit_suffix() {
        for (value, owned, readonly) in [
            ("disk:/host:raw", false, false),
            ("disk:/host:raw:ro", false, true),
            ("disk:/host:raw:snapshot-owned", true, false),
            ("disk:/host:qcow2:ro:snapshot-owned", true, true),
        ] {
            let parsed = parse_one_disk_arg(value).unwrap();
            assert_eq!(parsed.snapshot_owned, owned);
            assert_eq!(parsed.readonly, readonly);
            assert!(parsed.layers.is_empty());
        }
        assert!(parse_one_disk_arg("disk:/host:raw:snapshot-owned:ro").is_err());
        assert!(parse_one_disk_arg("disk:/host:raw:snapshot-owned:snapshot-owned").is_err());
    }

    fn fmt(s: &str) -> String {
        format!(
            "{:?}",
            microsandbox_runtime::vm::validate_disk_format(Some(s)).unwrap()
        )
    }

    #[test]
    fn test_parse_one_disk_arg_happy() {
        let spec = parse_one_disk_arg("data_abc:/host/data.qcow2:qcow2").unwrap();
        assert_eq!(spec.id, "data_abc");
        assert_eq!(spec.host, PathBuf::from("/host/data.qcow2"));
        assert_eq!(format!("{:?}", spec.format), fmt("qcow2"));
        assert!(!spec.readonly);
    }

    #[test]
    fn test_parse_one_disk_arg_with_ro() {
        let spec = parse_one_disk_arg("seed:/host/seed.raw:raw:ro").unwrap();
        assert!(spec.readonly);
        assert_eq!(format!("{:?}", spec.format), fmt("raw"));
    }

    #[test]
    #[cfg(windows)]
    fn test_parse_one_disk_arg_with_windows_drive_path() {
        let spec = parse_one_disk_arg(r"seed:C:\Users\Stephen\seed.raw:raw:ro").unwrap();
        assert_eq!(spec.host, PathBuf::from(r"C:\Users\Stephen\seed.raw"));
        assert!(spec.readonly);
        assert_eq!(format!("{:?}", spec.format), fmt("raw"));
    }

    #[test]
    fn test_parse_one_disk_arg_missing_format_field() {
        // Two-field entries are rejected (no format token).
        assert!(parse_one_disk_arg("id:/host").is_err());
    }

    #[test]
    fn test_parse_one_disk_arg_too_many_fields() {
        assert!(parse_one_disk_arg("id:/host:raw:ro:extra").is_err());
    }

    #[test]
    fn test_parse_one_disk_arg_empty_id() {
        assert!(parse_one_disk_arg(":/host:raw").is_err());
    }

    #[test]
    fn test_parse_one_disk_arg_empty_host() {
        assert!(parse_one_disk_arg("id::raw").is_err());
    }

    #[test]
    fn test_parse_one_disk_arg_unknown_format() {
        assert!(parse_one_disk_arg("id:/host:bogus").is_err());
    }

    #[test]
    fn test_parse_one_disk_arg_unknown_flag() {
        // "rw" / typos are rejected explicitly so they don't silently coerce
        // to readonly=false.
        assert!(parse_one_disk_arg("id:/host:raw:rw").is_err());
        assert!(parse_one_disk_arg("id:/host:raw:RO").is_err());
    }

    #[test]
    fn test_parse_disk_args_rejects_bad_entries() {
        let entries = vec![
            "good:/host/g.raw:raw".to_string(),
            "bad".to_string(),
            "another:/host/a.qcow2:qcow2:ro".to_string(),
        ];
        let err = parse_disk_args(&entries).unwrap_err();
        assert!(err.contains("invalid --disk entry"));
    }

    #[test]
    fn test_parse_disk_args_keeps_good_entries() {
        let entries = vec![
            "good:/host/g.raw:raw".to_string(),
            "another:/host/a.qcow2:qcow2:ro".to_string(),
        ];
        let specs = parse_disk_args(&entries).unwrap();
        assert_eq!(specs.len(), 2);
        assert_eq!(specs[0].id, "good");
        assert_eq!(specs[1].id, "another");
        assert!(specs[1].readonly);
    }

    #[test]
    #[cfg(unix)]
    fn test_validate_parent_watchdog_fd_rejects_negative_fd() {
        let err = validate_pipe_fd(
            -1,
            microsandbox_runtime::vm::PARENT_WATCH_FD,
            "parent-watch-fd",
        )
        .unwrap_err();

        assert!(err.contains("non-negative"));
    }

    #[test]
    #[cfg(unix)]
    fn test_validate_parent_watchdog_fd_rejects_wrong_fd_number() {
        let err = validate_pipe_fd(
            0,
            microsandbox_runtime::vm::PARENT_WATCH_FD,
            "parent-watch-fd",
        )
        .unwrap_err();

        assert!(err.contains("expected 97"));
    }

    #[test]
    #[cfg(unix)]
    fn test_validate_parent_watchdog_fd_rejects_regular_file() {
        let file = tempfile::tempfile().unwrap();
        let fd = file.as_raw_fd();

        let err = validate_pipe_fd(fd, fd, "parent-watch-fd").unwrap_err();

        assert!(err.contains("not a pipe"));
    }

    #[test]
    #[cfg(unix)]
    fn test_validate_parent_watchdog_fd_accepts_pipe() {
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let _write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };

        validate_pipe_fd(read_fd.as_raw_fd(), read_fd.as_raw_fd(), "parent-watch-fd").unwrap();
    }

    /// Build a `MachineArgs` carrying only a config source; the rest is unused
    /// by `load_launch_config`.
    fn args_with(config_fd: Option<i32>, config_file: Option<PathBuf>) -> MachineArgs {
        #[cfg(not(unix))]
        let _ = config_fd;

        MachineArgs {
            #[cfg(target_os = "linux")]
            prepared_host: false,
            #[cfg(target_os = "linux")]
            jailed_host: false,
            require_storage_reader: false,
            legacy_launch: false,
            restore: false,
            agent_transport: AgentTransportProfile::Auto,
            sandbox_name: "test".to_string(),
            sandbox_id: 1,
            log_level: None,
            network_policy_events: false,
            network_policy_event_filters: None,
            #[cfg(unix)]
            parent_watch_fd: None,
            #[cfg(unix)]
            startup_fd: None,
            #[cfg(unix)]
            lifecycle_lock_fd: None,
            #[cfg(windows)]
            startup_pipe: None,
            #[cfg(windows)]
            disk_locks_stdin: false,
            #[cfg(windows)]
            runtime_state_stdin: false,
            forward_output: false,
            vcpus: 1,
            memory_mib: 512,
            max_vcpus: None,
            max_memory_mib: None,
            #[cfg(unix)]
            config_fd,
            config_file,
        }
    }

    #[test]
    fn test_parse_hidden_agent_transport_profiles() {
        assert_eq!(
            parse_agent_transport_profile("auto").unwrap(),
            AgentTransportProfile::Auto
        );
        assert_eq!(
            parse_agent_transport_profile("combined").unwrap(),
            AgentTransportProfile::Combined
        );
        assert_eq!(
            parse_agent_transport_profile("dual-port-v1").unwrap(),
            AgentTransportProfile::DualPortV1
        );
        assert!(parse_agent_transport_profile("dual-port-v2").is_err());
    }

    #[test]
    fn test_hidden_agent_transport_defaults_to_auto_without_help_surface() {
        use clap::{CommandFactory, Parser};

        #[derive(Debug, Parser)]
        struct TestCli {
            #[command(flatten)]
            sandbox: MachineArgs,
        }

        let parsed =
            TestCli::try_parse_from(["msb", "--name", "box", "--sandbox-id", "1"]).unwrap();
        assert_eq!(parsed.sandbox.agent_transport, AgentTransportProfile::Auto);

        let help = TestCli::command().render_long_help().to_string();
        assert!(!help.contains("--agent-transport"));
        assert!(!help.contains("dual-port-v1"));

        let combined = TestCli::try_parse_from([
            "msb",
            "--name",
            "box",
            "--sandbox-id",
            "1",
            "--agent-transport",
            "combined",
        ])
        .unwrap();
        assert_eq!(
            combined.sandbox.agent_transport,
            AgentTransportProfile::Combined
        );

        let retired = TestCli::try_parse_from([
            "msb",
            "--name",
            "box",
            "--sandbox-id",
            "1",
            "--unstable-agent-transport",
            "combined",
        ]);
        assert!(retired.is_err());
    }

    #[test]
    fn test_load_launch_config_from_file() {
        use microsandbox_protocol::bootstrap::{BootstrapEnvVar, GuestBootstrap};
        use std::io::Write;

        let launch = LaunchConfig {
            protected_guest_state: true,
            db_path: PathBuf::from("/tmp/x.db"),
            bootstrap: GuestBootstrap {
                default_env: vec![BootstrapEnvVar {
                    key: "TOKEN".to_string(),
                    value: "secret".to_string(),
                }],
                ..GuestBootstrap::default()
            },
            block_writeback_limit_bytes: Some(512 * 1024 * 1024),
            block_writeback_pool_bytes: Some(4 * 1024 * 1024 * 1024),
            writeback_lease_dir: PathBuf::from("/tmp/writeback-leases"),
            ..Default::default()
        };
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(&serde_json::to_vec(&launch).unwrap())
            .unwrap();

        let args = args_with(None, Some(file.path().to_path_buf()));
        let loaded = load_launch_config(&args).unwrap();

        assert_eq!(loaded.db_path, PathBuf::from("/tmp/x.db"));
        assert_eq!(
            loaded.bootstrap.default_env,
            vec![BootstrapEnvVar {
                key: "TOKEN".to_string(),
                value: "secret".to_string(),
            }]
        );
        assert_eq!(loaded.block_writeback_limit_bytes, Some(512 * 1024 * 1024));
        assert_eq!(
            loaded.block_writeback_pool_bytes,
            Some(4 * 1024 * 1024 * 1024)
        );
        assert_eq!(
            loaded.writeback_lease_dir,
            PathBuf::from("/tmp/writeback-leases")
        );
    }

    #[test]
    fn patched_runtime_refuses_unprotected_modern_launch() {
        for omitted in [false, true] {
            let mut value = serde_json::to_value(LaunchConfig::default()).unwrap();
            if omitted {
                value
                    .as_object_mut()
                    .unwrap()
                    .remove("protected_guest_state");
            }
            let file = tempfile::NamedTempFile::new().unwrap();
            std::fs::write(file.path(), serde_json::to_vec(&value).unwrap()).unwrap();
            let error =
                load_launch_config(&args_with(None, Some(file.path().to_path_buf()))).unwrap_err();
            assert!(error.contains("upgrade required") && error.contains("SDK or CLI"));
        }
    }

    #[test]
    fn legacy_launch_decoding_is_explicit_and_cannot_restore() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let bytes = include_bytes!("../../runtime/tests/fixtures/launch-v0.6.18.json");
        std::fs::write(file.path(), bytes).unwrap();
        let mut args = args_with(None, Some(file.path().to_path_buf()));
        assert!(load_launch_config(&args).is_err());
        args.legacy_launch = true;
        assert!(
            load_launch_config(&args)
                .unwrap_err()
                .contains("upgrade required")
        );
        args.restore = true;
        assert!(
            load_launch_config(&args)
                .unwrap_err()
                .contains("upgrade required")
        );
    }

    #[test]
    fn restore_argument_cannot_select_a_fresh_boot() {
        use std::io::Write;
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(
            &serde_json::to_vec(&LaunchConfig {
                protected_guest_state: true,
                ..Default::default()
            })
            .unwrap(),
        )
        .unwrap();
        let mut args = args_with(None, Some(file.path().to_path_buf()));
        args.restore = true;
        assert!(
            load_launch_config(&args)
                .unwrap_err()
                .contains("intent disagree")
        );
    }

    #[test]
    fn test_old_launch_config_without_run_dir_remains_readable() {
        use std::io::Write;

        let launch = LaunchConfig {
            protected_guest_state: true,
            sandboxes_dir: PathBuf::from("/tmp/msb/sandboxes"),
            agent_sock: PathBuf::from("/tmp/msb/run/agent/legacy.sock"),
            ..Default::default()
        };
        let mut value = serde_json::to_value(&launch).unwrap();
        value.as_object_mut().unwrap().remove("run_dir");
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(&serde_json::to_vec(&value).unwrap())
            .unwrap();

        let args = args_with(None, Some(file.path().to_path_buf()));
        let loaded = load_launch_config(&args).unwrap();

        assert!(loaded.run_dir.as_os_str().is_empty());
        assert_eq!(launch_run_dir(&loaded), PathBuf::from("/tmp/msb/run"));
    }

    #[test]
    fn test_old_fallback_launch_config_infers_run_dir_from_sandbox_root() {
        let launch = LaunchConfig {
            protected_guest_state: true,
            sandboxes_dir: PathBuf::from("/tmp/msb/sandboxes"),
            agent_sock: PathBuf::from("/tmp/msb/sandboxes/demo/runtime/agent.sock"),
            ..Default::default()
        };

        assert_eq!(launch_run_dir(&launch), PathBuf::from("/tmp/msb/run"));
    }

    #[test]
    #[cfg(unix)]
    fn test_load_launch_config_from_fd() {
        use std::io::{Seek, SeekFrom, Write};
        use std::os::fd::IntoRawFd;

        let launch = LaunchConfig {
            protected_guest_state: true,
            bootstrap: microsandbox_protocol::bootstrap::GuestBootstrap {
                default_cwd: Some("/srv".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&serde_json::to_vec(&launch).unwrap())
            .unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        let fd = file.into_raw_fd();

        let args = args_with(Some(fd), None);
        let loaded = load_launch_config(&args).unwrap();

        assert_eq!(loaded.bootstrap.default_cwd.as_deref(), Some("/srv"));
    }

    #[test]
    fn test_load_launch_config_missing_source() {
        let err = load_launch_config(&args_with(None, None)).unwrap_err();
        assert!(err.contains("missing"));
    }

    #[test]
    #[cfg(unix)]
    fn test_load_launch_config_rejects_negative_fd() {
        let err = load_launch_config(&args_with(Some(-1), None)).unwrap_err();
        assert!(err.contains("config-fd"));
    }

    #[test]
    fn test_load_launch_config_rejects_garbage() {
        use std::io::Write;
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(b"not json").unwrap();
        let err =
            load_launch_config(&args_with(None, Some(file.path().to_path_buf()))).unwrap_err();
        assert!(err.contains("invalid launch config"));
    }
}
