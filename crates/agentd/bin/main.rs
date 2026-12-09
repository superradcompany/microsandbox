//! Binary entry point for `microsandbox-agentd`.
//!
//! Runs as PID 1 inside the microVM guest. Performs synchronous init
//! (mount filesystems, prepare runtime directories), then enters the async agent loop.

use std::process;

#[cfg(target_os = "linux")]
use microsandbox_protocol::init_observation::InitObservation;

#[cfg(target_os = "linux")]
use microsandbox_agentd::{AgentdError, BootParams, agent, backend, clock, handoff, init};

//--------------------------------------------------------------------------------------------------
// Functions: main
//--------------------------------------------------------------------------------------------------

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("agentd is only supported on Linux");
    process::exit(1);
}

#[cfg(target_os = "linux")]
fn main() {
    if process::id() == 1
        && std::env::args_os().nth(1).as_deref()
            == Some(std::ffi::OsStr::new(
                microsandbox_protocol::snapshot_patch::BOOT_ARG,
            ))
    {
        microsandbox_agentd::snapshot_patch::boot();
    }
    // Capture CLOCK_BOOTTIME immediately — this represents kernel boot duration.
    let boot_time_ns = clock::boottime_ns();
    // Only the injected binary runs this fixed, read-only guest helper. PID 1 always follows
    // the regular authenticated bootstrap path and never interprets workload argv as a query.
    if process::id() != 1
        && std::env::args().nth(1).as_deref()
            == Some(microsandbox_protocol::storage_preview::READER_ARG)
    {
        process::exit(microsandbox_agentd::storage_preview::query(
            std::env::args().skip(2),
        ));
    }

    // Mount only what backend detection and control-port discovery need, then
    // receive the typed bootstrap frame from the host.
    if let Err(e) = init::prepare_bootstrap_console() {
        eprintln!("agentd: early init failed: {e}");
        process::exit(1);
    }
    let backend = match backend::detect() {
        Ok(backend) => backend,
        Err(e) => {
            eprintln!("agentd: backend detection failed: {e}");
            process::exit(1);
        }
    };
    let port = match agent::open_control_port(backend.as_ref()) {
        Ok(port) => port,
        Err(e) => {
            eprintln!("agentd: control port open failed ({}): {e}", backend.name());
            process::exit(1);
        }
    };
    let (bootstrap, mut boot_console) = match agent::receive_bootstrap(&port) {
        Ok(result) => result,
        Err(e) => {
            exit_startup_failure(
                &port,
                &mut agent::BootConsoleState::default(),
                "bootstrap receive",
                &e,
            );
        }
    };
    let storage_preview_oci = bootstrap.storage_preview_oci;
    let (mut boot, config) = match BootParams::from_bootstrap(bootstrap) {
        Ok(result) => result,
        Err(e) => {
            exit_startup_failure(&port, &mut boot_console, "bootstrap validation", &e);
        }
    };
    config.install_default_env();

    // Extract handoff spec (if any) before `init::init` consumes
    // `BootParams` by value. The handoff itself fires after init so
    // the new init inherits a fully-prepared filesystem.
    let handoff_spec = boot.take_handoff_init();

    // Phase 1: Synchronous init (mount filesystems, prepare runtime directories).
    let init_start = clock::boottime_ns();
    let host_shares = match init::init(boot, backend.as_ref(), || {
        agent::report_init_context(&port, &mut boot_console, config.user())
    }) {
        Ok(shares) => shares,
        Err(e) => {
            exit_startup_failure(&port, &mut boot_console, "init", &e);
        }
    };
    if storage_preview_oci && let Err(error) = microsandbox_agentd::storage_preview::mount_merged()
    {
        exit_startup_failure(
            &port,
            &mut boot_console,
            "recovery filesystem assembly",
            &AgentdError::Init(error.to_string()),
        );
    }
    let init_time_ns = clock::boottime_ns() - init_start;

    // Phase 1.5: Optional PID 1 handoff. Returns only in the child;
    // the parent execve's into the new init and never returns here.
    let init_observation = match handoff_spec {
        Some(spec) => match handoff::do_handoff_observed(spec) {
            // Do not lossy-decode a guest path into false evidence. A non-UTF8 path still boots
            // exactly as before, but cannot be represented by this optional observation.
            Ok(path) => path
                .to_str()
                .map(|path| InitObservation::Handoff { path: path.into() }),
            Err(e) => exit_startup_failure(&port, &mut boot_console, "handoff", &e),
        },
        None => Some(InitObservation::Builtin),
    };
    boot_console.set_init_observation(init_observation);

    // Phase 2: Build a single-threaded tokio runtime and run the agent loop.
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => exit_startup_failure(&port, &mut boot_console, "async runtime setup", &e.into()),
    };

    let bulk_port = match agent::open_and_bind_bulk_port(backend.as_ref()) {
        Ok(port) => port,
        Err(e) => {
            exit_startup_failure(&port, &mut boot_console, "bulk transport binding", &e);
        }
    };

    rt.block_on(async {
        match agent::run(
            boot_time_ns,
            init_time_ns,
            &config,
            backend.as_ref(),
            &host_shares,
            port,
            boot_console,
            bulk_port,
        )
        .await
        {
            Ok(()) => {}
            Err(AgentdError::Shutdown) => {}
            Err(e) => {
                eprintln!("agentd: agent loop error: {e}");
                process::exit(1);
            }
        }
    });

    process::exit(0);
}

#[cfg(target_os = "linux")]
fn exit_startup_failure(
    port: &std::fs::File,
    boot_console: &mut agent::BootConsoleState,
    stage: &str,
    error: &AgentdError,
) -> ! {
    let message = format!("{stage} failed: {error}");
    eprintln!("agentd: {message}");
    if let Err(report_error) = agent::report_init_failure(port, boot_console, &message, error) {
        eprintln!("agentd: could not report startup failure: {report_error}");
    }
    process::exit(1);
}
