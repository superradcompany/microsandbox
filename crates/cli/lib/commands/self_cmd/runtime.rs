//! `msb self runtime` subcommands for managing installed local VM runtimes.

use std::path::Path;

use clap::{Args, Subcommand, ValueEnum};
use microsandbox::config::{GlobalConfig, GlobalConfigPatch, load_persisted_config_or_default};
use microsandbox::setup::{self, UnkernelInstallMode, UnkernelRuntimeStatus, UnkernelWorkerKind};
use serde::Serialize;

use crate::ui::{self, OutputFormat};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Manage local VM runtimes (`libkrun` and `unkernel`).
#[derive(Debug, Args)]
pub struct SelfRuntimeArgs {
    /// Runtime management operation.
    #[command(subcommand)]
    pub command: SelfRuntimeCommand,
}

/// `msb self runtime` subcommands.
#[derive(Debug, Subcommand)]
pub enum SelfRuntimeCommand {
    /// Show installed runtimes, readiness, and active default.
    #[command(visible_alias = "ls")]
    List(RuntimeListArgs),

    /// Download and install a local VM runtime (`libkrun`, `unkernel`, or `all`).
    Install(RuntimeInstallArgs),

    /// Remove an installed local VM runtime (`libkrun`, `unkernel`, or `all`).
    #[command(visible_alias = "rm")]
    Remove(RuntimeRemoveArgs),

    /// View or set the default local sandbox runtime (`libkrun`, `unkernel`, or `auto`).
    Default(RuntimeDefaultArgs),
}

/// Persisted default runtime selector for `msb self runtime default`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum RuntimeDefaultChoice {
    /// Native hardware-virtualized runtime (`libkrun`).
    Libkrun,
    /// Portable WebAssembly Linux runtime (`unkernel`).
    Unkernel,
    /// Clear explicit default and auto-select based on installed runtimes.
    Auto,
}

/// Arguments for `msb self runtime default`.
#[derive(Debug, Args)]
pub struct RuntimeDefaultArgs {
    /// Default runtime to persist (`libkrun`, `unkernel`, or `auto`). Omit to print the current default.
    #[arg(value_enum)]
    pub runtime: Option<RuntimeDefaultChoice>,
}

/// Target runtime selector for `install` and `remove`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum RuntimeTarget {
    /// Native hardware-virtualized runtime (`libkrunfw`).
    Libkrun,
    /// Portable WebAssembly Linux runtime (`unkernel`).
    Unkernel,
    /// Both `libkrun` and `unkernel`.
    All,
}

/// Arguments for `msb self runtime list`.
#[derive(Debug, Args)]
pub struct RuntimeListArgs {
    /// Structured output format (`json`). Omit for a human-readable table.
    #[arg(long, value_enum)]
    pub format: Option<OutputFormat>,
}

/// Arguments for `msb self runtime install`.
#[derive(Debug, Args)]
pub struct RuntimeInstallArgs {
    /// Which runtime to install (`libkrun`, `unkernel`, or `all`).
    #[arg(value_enum)]
    pub target: RuntimeTarget,

    /// Release version to download (defaults to this `msb` binary's version).
    #[arg(long)]
    pub version: Option<String>,

    /// For `unkernel`: force the standalone SEA worker executable (no Node.js required).
    #[arg(long, conflicts_with = "bundle")]
    pub standalone: bool,

    /// For `unkernel`: force the lean JS+Wasm bundle (requires Node.js >= 24).
    #[arg(long, conflicts_with = "standalone")]
    pub bundle: bool,
}

/// Arguments for `msb self runtime remove`.
#[derive(Debug, Args)]
pub struct RuntimeRemoveArgs {
    /// Which runtime to remove (`libkrun`, `unkernel`, or `all`).
    #[arg(value_enum)]
    pub target: RuntimeTarget,
}

#[derive(Debug, Serialize)]
struct RuntimeRow {
    name: &'static str,
    installed: bool,
    ready: bool,
    default: bool,
    packaging: Option<String>,
    path: Option<String>,
    detail: String,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Execute a `msb self runtime` subcommand.
pub async fn run(args: SelfRuntimeArgs) -> anyhow::Result<()> {
    let config = load_effective_local_config();
    let base_dir = config.home();

    match args.command {
        SelfRuntimeCommand::List(list_args) => run_list(&config, &base_dir, list_args),
        SelfRuntimeCommand::Install(install_args) => run_install(&config, install_args).await,
        SelfRuntimeCommand::Remove(remove_args) => run_remove(&config, remove_args),
        SelfRuntimeCommand::Default(default_args) => run_default(&config, &base_dir, default_args),
    }
}

fn load_effective_local_config() -> GlobalConfig {
    let mut config = load_persisted_config_or_default().unwrap_or_default();
    if std::env::var_os("MSB_HOME").is_some_and(|v| !v.is_empty()) || config.home.is_none() {
        config.home = Some(microsandbox_utils::resolve_home());
    }
    config
}

/// Detect the packaging mode of an existing `$MSB_HOME/unkernel` install so
/// `msb self update` preserves the user's standalone vs Node-bundle choice.
pub fn installed_unkernel_mode(base_dir: &Path) -> Option<UnkernelInstallMode> {
    let unkernel_dir = base_dir.join("unkernel");
    if !unkernel_dir.is_dir() {
        return None;
    }
    let worker_name = if cfg!(windows) {
        "unkernel-worker.exe"
    } else {
        "unkernel-worker"
    };
    if unkernel_dir.join(worker_name).is_file() {
        Some(UnkernelInstallMode::Standalone)
    } else if unkernel_dir.join("runner.mjs").is_file() {
        Some(UnkernelInstallMode::NodeBundle)
    } else {
        Some(UnkernelInstallMode::Auto)
    }
}

/// Return true if `libkrunfw` is currently installed under `base_dir/lib/`.
#[cfg(any(not(windows), test))]
pub fn is_libkrunfw_installed(base_dir: &Path) -> bool {
    let lib_dir = base_dir.join(microsandbox_utils::LIB_SUBDIR);
    lib_dir
        .join(microsandbox_utils::libkrunfw_filename(std::env::consts::OS))
        .is_file()
}

fn run_list(config: &GlobalConfig, base_dir: &Path, args: RuntimeListArgs) -> anyhow::Result<()> {
    let default_backend = setup::resolve_sandbox_runtime(None, config)
        .map(|resolved| resolved.runtime)
        .unwrap_or(microsandbox_protocol::AGENT_BACKEND_LIBKRUN);

    let msb_path = setup::resolve_runtime_for_backend(
        config,
        Some(microsandbox_protocol::AGENT_BACKEND_UNKERNEL),
    )
    .ok()
    .map(|r| r.msb_path);

    let libkrun_row = inspect_libkrun_row(config, default_backend == "libkrun");
    let unkernel_row =
        inspect_unkernel_row(base_dir, msb_path.as_deref(), default_backend == "unkernel");
    let rows = vec![libkrun_row, unkernel_row];

    match args.format {
        Some(OutputFormat::Json) => {
            println!("{}", serde_json::to_string_pretty(&rows)?);
        }
        None => {
            let mut table = ui::Table::new(&["RUNTIME", "STATUS", "DEFAULT", "DETAIL"]);
            for row in &rows {
                let status = if row.ready {
                    "ready"
                } else if row.installed {
                    "unavailable"
                } else {
                    "not installed"
                };
                let default_marker = if row.default { "*" } else { "" };
                table.add_row(vec![
                    row.name.to_string(),
                    status.to_string(),
                    default_marker.to_string(),
                    row.detail.clone(),
                ]);
            }
            table.print();
        }
    }

    Ok(())
}

async fn run_install(config: &GlobalConfig, args: RuntimeInstallArgs) -> anyhow::Result<()> {
    let raw_version = args.version.as_deref().unwrap_or(CURRENT_VERSION);
    let version = raw_version
        .trim()
        .strip_prefix('v')
        .unwrap_or(raw_version.trim());

    let install_libkrun = matches!(args.target, RuntimeTarget::Libkrun | RuntimeTarget::All);
    let install_unkernel = matches!(args.target, RuntimeTarget::Unkernel | RuntimeTarget::All);

    if install_libkrun {
        let spinner = ui::Spinner::start("Installing", &format!("libkrun runtime (v{version})"));
        match setup::install_libkrun_runtime(config, version).await {
            Ok(path) => {
                spinner.finish_clear();
                ui::success(
                    "Installed",
                    &format!("libkrun runtime ({})", path.display()),
                );
            }
            Err(error) => {
                spinner.finish_clear();
                anyhow::bail!("failed to install libkrun runtime: {error}");
            }
        }
    }

    if install_unkernel {
        let requested_mode = if args.standalone {
            UnkernelInstallMode::Standalone
        } else if args.bundle {
            UnkernelInstallMode::NodeBundle
        } else {
            UnkernelInstallMode::Auto
        };
        let resolved_mode = setup::resolve_unkernel_install_mode(requested_mode);
        let flavor_label = match resolved_mode {
            UnkernelInstallMode::NodeBundle => "lean bundle (Node.js >= 24 detected)",
            UnkernelInstallMode::Standalone => "standalone SEA worker",
            UnkernelInstallMode::Auto => "auto",
        };
        let spinner = ui::Spinner::start(
            "Installing",
            &format!("unkernel runtime v{version} ({flavor_label})"),
        );
        match setup::install_unkernel_runtime(config, version, resolved_mode).await {
            Ok(installed) => {
                spinner.finish_clear();
                ui::success(
                    "Installed",
                    &format!(
                        "unkernel runtime ({}, {})",
                        installed.asset_name,
                        installed.dir.display()
                    ),
                );
            }
            Err(error) => {
                spinner.finish_clear();
                anyhow::bail!("failed to install unkernel runtime: {error}");
            }
        }
    }

    Ok(())
}

fn run_remove(config: &GlobalConfig, args: RuntimeRemoveArgs) -> anyhow::Result<()> {
    let remove_libkrun = matches!(args.target, RuntimeTarget::Libkrun | RuntimeTarget::All);
    let remove_unkernel = matches!(args.target, RuntimeTarget::Unkernel | RuntimeTarget::All);

    if remove_libkrun {
        if setup::remove_libkrun_runtime(config)? {
            ui::success("Removed", "libkrun runtime (libkrunfw)");
        } else {
            ui::notice("runtime", "libkrun runtime was not installed in MSB_HOME");
        }
    }

    if remove_unkernel {
        if setup::remove_unkernel_runtime(config)? {
            ui::success("Removed", "unkernel runtime");
        } else {
            ui::notice("runtime", "unkernel runtime was not installed in MSB_HOME");
        }
    }

    Ok(())
}

fn run_default(
    config: &GlobalConfig,
    base_dir: &Path,
    args: RuntimeDefaultArgs,
) -> anyhow::Result<()> {
    let Some(choice) = args.runtime else {
        let configured = config.sandbox_defaults.runtime.as_deref().unwrap_or("auto");
        let resolved = setup::resolve_sandbox_runtime(None, config)
            .map(|r| r.runtime)
            .unwrap_or(microsandbox_protocol::AGENT_BACKEND_LIBKRUN);
        if configured == resolved {
            println!("{resolved}");
        } else {
            println!("{resolved} (configured: {configured})");
        }
        return Ok(());
    };

    let mut patch = GlobalConfigPatch::load()?;
    match choice {
        RuntimeDefaultChoice::Libkrun => {
            patch.sandbox_defaults.runtime = Some(Some(
                microsandbox_protocol::AGENT_BACKEND_LIBKRUN.to_string(),
            ));
            patch.save()?;
            ui::success("Default runtime", "libkrun");
            if setup::resolve_runtime_for_backend(
                config,
                Some(microsandbox_protocol::AGENT_BACKEND_LIBKRUN),
            )
            .is_err()
            {
                ui::warn(
                    "libkrun is not currently installed; run `msb self runtime install libkrun`",
                );
            }
        }
        RuntimeDefaultChoice::Unkernel => {
            patch.sandbox_defaults.runtime = Some(Some(
                microsandbox_protocol::AGENT_BACKEND_UNKERNEL.to_string(),
            ));
            patch.save()?;
            ui::success("Default runtime", "unkernel");
            let msb_path = setup::resolve_runtime_for_backend(
                config,
                Some(microsandbox_protocol::AGENT_BACKEND_UNKERNEL),
            )
            .ok()
            .map(|r| r.msb_path);
            if !setup::probe_unkernel_runtime(Some(base_dir), msb_path.as_deref(), true).is_ready()
            {
                ui::warn(
                    "unkernel is not currently ready; run `msb self runtime install unkernel`",
                );
            }
        }
        RuntimeDefaultChoice::Auto => {
            patch.sandbox_defaults.runtime = None;
            patch.save()?;
            let mut cleared = config.clone();
            cleared.sandbox_defaults.runtime = None;
            let resolved = setup::resolve_sandbox_runtime(None, &cleared)
                .map(|r| r.runtime)
                .unwrap_or(microsandbox_protocol::AGENT_BACKEND_LIBKRUN);
            ui::success(
                "Default runtime",
                &format!("auto (currently resolves to {resolved})"),
            );
        }
    }

    Ok(())
}

fn inspect_libkrun_row(config: &GlobalConfig, is_default: bool) -> RuntimeRow {
    let hw_virt = setup::is_hardware_virt_available();
    match setup::resolve_runtime_for_backend(
        config,
        Some(microsandbox_protocol::AGENT_BACKEND_LIBKRUN),
    ) {
        Ok(resolved) => {
            let path = resolved.libkrunfw_path.display().to_string();
            if hw_virt {
                RuntimeRow {
                    name: "libkrun",
                    installed: true,
                    ready: true,
                    default: is_default,
                    packaging: Some("native".to_string()),
                    path: Some(path.clone()),
                    detail: path,
                }
            } else {
                RuntimeRow {
                    name: "libkrun",
                    installed: true,
                    ready: false,
                    default: is_default,
                    packaging: Some("native".to_string()),
                    path: Some(path.clone()),
                    detail: format!("{path} (hardware virtualization unavailable)"),
                }
            }
        }
        Err(_) => RuntimeRow {
            name: "libkrun",
            installed: false,
            ready: false,
            default: is_default,
            packaging: None,
            path: None,
            detail: "install with `msb self runtime install libkrun`".to_string(),
        },
    }
}

fn inspect_unkernel_row(base_dir: &Path, msb_bin: Option<&Path>, is_default: bool) -> RuntimeRow {
    match setup::probe_unkernel_runtime(Some(base_dir), msb_bin, true) {
        UnkernelRuntimeStatus::Ready {
            path,
            kind: UnkernelWorkerKind::Standalone,
        } => {
            let path_str = path.display().to_string();
            RuntimeRow {
                name: "unkernel",
                installed: true,
                ready: true,
                default: is_default,
                packaging: Some("standalone".to_string()),
                path: Some(path_str.clone()),
                detail: format!("{path_str} (standalone)"),
            }
        }
        UnkernelRuntimeStatus::Ready {
            path,
            kind: UnkernelWorkerKind::NodeBundle { node_version },
        } => {
            let path_str = path.display().to_string();
            RuntimeRow {
                name: "unkernel",
                installed: true,
                ready: true,
                default: is_default,
                packaging: Some("node-bundle".to_string()),
                path: Some(path_str.clone()),
                detail: format!("{path_str} (node {node_version})"),
            }
        }
        UnkernelRuntimeStatus::Unavailable { path, reason } => {
            let path_str = path.display().to_string();
            RuntimeRow {
                name: "unkernel",
                installed: true,
                ready: false,
                default: is_default,
                packaging: None,
                path: Some(path_str.clone()),
                detail: format!("{path_str} ({reason})"),
            }
        }
        UnkernelRuntimeStatus::NotInstalled => RuntimeRow {
            name: "unkernel",
            installed: false,
            ready: false,
            default: is_default,
            packaging: None,
            path: None,
            detail: "install with `msb self runtime install unkernel`".to_string(),
        },
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installed_unkernel_mode_detects_standalone_bundle_and_absent() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(installed_unkernel_mode(dir.path()), None);

        let unkernel_dir = dir.path().join("unkernel");
        std::fs::create_dir_all(&unkernel_dir).unwrap();
        std::fs::write(unkernel_dir.join("runner.mjs"), "").unwrap();
        assert_eq!(
            installed_unkernel_mode(dir.path()),
            Some(UnkernelInstallMode::NodeBundle)
        );

        let worker_name = if cfg!(windows) {
            "unkernel-worker.exe"
        } else {
            "unkernel-worker"
        };
        std::fs::write(unkernel_dir.join(worker_name), "").unwrap();
        assert_eq!(
            installed_unkernel_mode(dir.path()),
            Some(UnkernelInstallMode::Standalone)
        );
    }

    #[test]
    fn is_libkrunfw_installed_reflects_lib_dir() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!is_libkrunfw_installed(dir.path()));

        let lib_path = dir
            .path()
            .join(microsandbox_utils::LIB_SUBDIR)
            .join(microsandbox_utils::libkrunfw_filename(std::env::consts::OS));
        std::fs::create_dir_all(lib_path.parent().unwrap()).unwrap();
        std::fs::write(&lib_path, "lib").unwrap();
        assert!(is_libkrunfw_installed(dir.path()));
    }
}
