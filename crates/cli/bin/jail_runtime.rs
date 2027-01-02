//! Private Linux entry point. Unlike the ordinary CLI this executable has no direct launch role.

#[cfg(target_os = "linux")]
use clap::Parser;
#[cfg(target_os = "linux")]
use microsandbox_cli::{log_args, machine_cmd};
#[cfg(target_os = "linux")]
use std::io::Write;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[cfg(target_os = "linux")]
#[derive(Parser)]
struct Launch {
    #[command(flatten)]
    logs: log_args::LogArgs,
    #[command(flatten)]
    machine: machine_cmd::MachineArgs,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

#[cfg(target_os = "linux")]
fn main() -> std::io::Result<()> {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(std::ffi::OsStr::new("machine")) {
        return Err(std::io::Error::other("expected a jailed machine role"));
    }
    let args: Vec<_> = args.collect();
    if args == ["--jail-runtime-identity"] {
        let identity = microsandbox_jailer::JailerBundleIdentity::current()?.encode()?;
        return std::io::stdout().lock().write_all(&identity);
    }
    if args == ["--supports-managed-tls-ca"] {
        return if cfg!(feature = "net") {
            Ok(())
        } else {
            Err(std::io::Error::other(
                "managed per-sandbox TLS interception requires networking support",
            ))
        };
    }
    if args == ["--jailed-recovery-broker"] {
        // The broker adopts its exact inherited capabilities; a failed adoption is terminal.
        return unsafe { microsandbox_cli::broker_cmd::serve() };
    }
    let launch = Launch::parse_from(std::iter::once("machine".into()).chain(args));
    let mut machine = launch.machine;
    if !(machine.jailed_host && machine.prepared_host && machine.config_fd.is_some())
        || machine.config_file.is_some()
    {
        return Err(std::io::Error::other("expected sealed jailed bootstrap"));
    }
    machine.log_level = machine
        .log_level
        .or(launch.logs.selected_level())
        .or(Some(microsandbox_runtime::logging::LogLevel::Info));
    log_args::init_tracing(machine.log_level, false);
    if machine.require_storage_reader {
        if !microsandbox_filesystem::agentd::EMBEDDED_STORAGE_READER {
            return Err(std::io::Error::other(
                "embedded recovery reader unavailable",
            ));
        }
        microsandbox_filesystem::agentd::initialize_embedded_reader()
            .map_err(std::io::Error::other)?;
    } else {
        microsandbox_filesystem::agentd::initialize_agentd_payload()
            .map_err(std::io::Error::other)?;
    }
    microsandbox_filesystem::agentd::pin_jailed_init()?;
    machine_cmd::run(machine)
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("the jailed runtime requires Linux");
    std::process::exit(1);
}
