//! Entry point for the `msb` CLI binary.

mod embedded_version;

use std::ffi::OsString;
use std::io::{IsTerminal, Write};

use clap::error::ErrorKind;
use clap::{CommandFactory, Parser, Subcommand};
use console::style;
use microsandbox::ContextKind;
use microsandbox_cli::{
    commands::{
        check,
        common::RuntimeSelectArgs,
        completion, context, image, install, pull, registry,
        sandbox::{self, SandboxCommands},
        secret, self_cmd, service,
        snapshot::{self, SnapshotCommands},
        storage, uninstall, volume,
    },
    log_args::{self, LogArgs},
    machine_cmd::{self, MachineArgs},
};
use microsandbox_runtime::backend::VmBackendKind;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const TOP_LEVEL_COMMAND_GROUPS: &[CommandGroup] = &[
    CommandGroup {
        heading: "Sandboxes",
        commands: &[
            "run", "create", "check", "restore", "modify", "start", "stop", "pause", "resume",
            "fork", "restart", "wait", "ping", "touch", "list", "status", "metrics", "remove",
            "exec", "copy", "logs", "events", "ssh", "inspect", "sandbox",
        ],
    },
    CommandGroup {
        heading: "Images",
        commands: &["image", "pull", "load", "save", "registry"],
    },
    CommandGroup {
        heading: "Storage",
        commands: &["df", "prune", "volume", "snapshot"],
    },
    CommandGroup {
        heading: "Services",
        commands: &["service"],
    },
    CommandGroup {
        heading: "Security",
        commands: &["secret"],
    },
    CommandGroup {
        heading: "Installation",
        commands: &[
            "install",
            "uninstall",
            "doctor",
            "update",
            "downgrade",
            "self",
            "completion",
        ],
    },
];

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Microsandbox CLI.
#[derive(Parser)]
#[command(
    name = "msb",
    version = embedded_version::version(),
    about = format!("Microsandbox CLI v{}", env!("CARGO_PKG_VERSION")),
    styles = microsandbox_cli::styles::styles()
)]
struct Cli {
    /// Select remote for sandbox, volume, snapshot or context inspection commands.
    #[arg(long, global = true, conflicts_with = "local")]
    remote: bool,

    /// Select local for sandbox, volume, snapshot or context inspection commands.
    #[arg(long, global = true, conflicts_with = "remote")]
    local: bool,

    #[command(flatten)]
    tree: microsandbox_cli::tree::TreeArgs,

    #[command(flatten)]
    logs: LogArgs,

    #[command(subcommand)]
    command: Commands,
}

/// Top-level commands.
#[derive(Subcommand)]
enum Commands {
    /// Run the VM process (internal).
    #[command(hide = true)]
    Machine(Box<MachineArgs>),

    /// Apply ordered edits to a private staged disk in an isolated VM (internal).
    #[command(name = "__snapshot-editor", hide = true)]
    SnapshotEditor {
        firmware: std::path::PathBuf,
        scratch: std::path::PathBuf,
        chain: std::path::PathBuf,
        lower: Option<std::path::PathBuf>,
    },

    /// Report launch wire capabilities without initializing a backend.
    #[command(name = "__launch-protocol", hide = true)]
    LaunchProtocol,

    /// Validate inputs without starting a sandbox.
    Check {
        #[command(subcommand)]
        command: check::CheckCommands,
    },

    /// Manage sandboxes (also available as top-level commands).
    #[command(visible_alias = "sbx")]
    Sandbox(sandbox::SandboxArgs),

    /// Convenient top-level forms of the sandbox commands.
    #[command(flatten)]
    SandboxShortcut(SandboxCommands),

    /// Print the schema baseline owned by this binary (internal).
    #[command(name = "__schema-baseline", hide = true)]
    SchemaBaseline(self_cmd::SchemaBaselineArgs),

    /// Inspect backend selection and manage saved profiles.
    #[command(visible_alias = "ctx")]
    Context(context::ContextArgs),

    /// Complete a deferred Windows self-update or self-downgrade swap (internal).
    #[cfg(windows)]
    #[command(name = "__windows-self-swap", hide = true)]
    WindowsSelfSwap(self_cmd::WindowsSelfSwapArgs),

    /// Manage OCI images.
    Image(image::ImageArgs),

    /// Download an image from a registry.
    Pull(pull::PullArgs),

    /// Load an image archive from tar.
    Load(image::ImageLoadArgs),

    /// Save one or more cached images to a tar archive.
    Save(image::ImageSaveArgs),

    /// Manage registry credentials.
    Registry(registry::RegistryArgs),

    /// Manage host-side secrets.
    #[command(visible_alias = "secrets")]
    Secret(secret::SecretArgs),

    /// Connect to a sandbox over SSH.
    #[cfg(feature = "ssh")]
    Ssh(microsandbox_cli::commands::ssh::SshArgs),

    /// List cached images (alias for `image ls`).
    #[command(hide = true)]
    Images(image::ImageListArgs),

    /// List named volumes (alias for `volume ls`).
    #[command(alias = "vols", hide = true)]
    Volumes(volume::VolumeListArgs),

    /// List disk snapshots (alias for `snapshot ls`).
    #[command(alias = "snaps", hide = true)]
    Snapshots(snapshot::SnapshotListArgs),

    /// List configured registries (alias for `registry ls`).
    #[command(alias = "regs", hide = true)]
    Registries(registry::RegistryListArgs),

    /// Remove a cached image (alias for `image rm`).
    #[command(hide = true)]
    Rmi(image::ImageRemoveArgs),

    /// Show aggregate local storage usage.
    Df(storage::DfArgs),

    /// Remove unused runtime memory cache files.
    Prune(storage::PruneArgs),

    /// Manage named volumes.
    #[command(visible_alias = "vol")]
    Volume(volume::VolumeArgs),

    /// Capture, restore, and manage disk or full snapshots.
    #[command(visible_alias = "snap")]
    Snapshot(snapshot::SnapshotArgs),

    /// Manage public URLs for sandbox ports.
    Service(service::ServiceArgs),

    /// Install a sandbox as a system command.
    Install(install::InstallArgs),

    /// Remove an installed sandbox command.
    Uninstall(uninstall::UninstallArgs),

    /// Check host setup, or inspect a named sandbox.
    Doctor(self_cmd::DoctorArgs),

    /// Update msb and libkrunfw to the latest release (alias for `self update`).
    #[command(visible_alias = "upgrade")]
    Update(self_cmd::SelfUpdateArgs),

    /// Downgrade msb and local state to an older supported release (alias for `self downgrade`).
    Downgrade(self_cmd::SelfDowngradeArgs),

    /// Manage the msb installation.
    #[command(name = "self")]
    Self_(self_cmd::SelfArgs),

    /// Generate a shell completion script.
    Completion(completion::CompletionArgs),
}

/// A visual group for top-level command help.
struct CommandGroup {
    heading: &'static str,
    commands: &'static [&'static str],
}

/// Rendered help text for one top-level command.
#[derive(Clone)]
struct CommandHelpLine {
    name: String,
    help: String,
}

/// ANSI styling state for custom top-level help.
struct HelpStyles {}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl Commands {
    /// Normalize shortcuts before choosing the executor or resolving the backend.
    fn into_canonical(self) -> Self {
        match self {
            Self::SandboxShortcut(command) => Self::Sandbox(sandbox::SandboxArgs { command }),
            Self::Snapshot(snapshot::SnapshotArgs {
                command: SnapshotCommands::Restore(args),
            }) => Self::Sandbox(sandbox::SandboxArgs {
                command: SandboxCommands::Restore(*args),
            }),
            command => command,
        }
    }

    fn is_resident_control(&self) -> bool {
        matches!(self, Self::Sandbox(args) if args.command.is_resident_control())
    }
}

impl HelpStyles {
    /// Detect whether custom help should include ANSI styling.
    fn detect() -> Self {
        Self {}
    }

    /// Style a help heading like clap's configured header style.
    fn header(&self, value: &str) -> String {
        style(value).yellow().bold().to_string()
    }

    /// Style a command or flag literal like clap's configured literal style.
    fn literal(&self, value: &str) -> String {
        style(value).blue().bold().to_string()
    }

    /// Add light styling to the default clap help fragments we preserve.
    fn style_default_help_fragment(&self, value: &str) -> String {
        value.replacen("Usage:", &self.header("Usage:"), 1)
    }

    /// Style alias annotations in the same literal color as command names.
    fn style_aliases(&self, value: &str) -> String {
        let Some((help, aliases)) = value.split_once(" [aliases: ") else {
            return value.to_string();
        };
        let Some(aliases) = aliases.strip_suffix(']') else {
            return value.to_string();
        };

        format!("{help} [aliases: {}]", self.literal(aliases))
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Return any command-level runtime selector (`--runtime`, `--vm`, `--wasm`, `--cloud`).
fn command_runtime_args(command: &Commands) -> Option<&RuntimeSelectArgs> {
    match command {
        Commands::Sandbox(args) => sandbox_command_runtime_args(&args.command),
        Commands::SandboxShortcut(subcommand) => sandbox_command_runtime_args(subcommand),
        Commands::Snapshot(args) => match &args.command {
            SnapshotCommands::Restore(restore) => Some(&restore.controls.runtime),
            _ => None,
        },
        _ => None,
    }
}

fn sandbox_command_runtime_args(command: &SandboxCommands) -> Option<&RuntimeSelectArgs> {
    match command {
        SandboxCommands::Run(args) => Some(&args.sandbox.runtime),
        SandboxCommands::Create(args) => Some(&args.sandbox.runtime),
        SandboxCommands::Restore(args) => Some(&args.controls.runtime),
        _ => None,
    }
}

/// Clap validates conflicts at one command level; inherited flags can occur on
/// different levels, so check the final propagated values before dispatch too.
fn selected_destination(cli: &Cli) -> Result<Option<ContextKind>, clap::Error> {
    if cli.local && cli.remote {
        return Err(Cli::command().error(
            ErrorKind::ArgumentConflict,
            "--local and --remote cannot be used together",
        ));
    }

    if let Some(runtime) = command_runtime_args(&cli.command) {
        if runtime.is_cloud() {
            if cli.local {
                return Err(Cli::command().error(
                    ErrorKind::ArgumentConflict,
                    "--local cannot be used with --cloud / --runtime cloud",
                ));
            }
            return Ok(Some(ContextKind::Remote));
        }

        if runtime.is_explicit_local() {
            if cli.remote {
                return Err(Cli::command().error(
                    ErrorKind::ArgumentConflict,
                    "--remote cannot be used with a local VM runtime (--vm / --wasm)",
                ));
            }
            return Ok(Some(ContextKind::Local));
        }
    }

    if cli.remote {
        return Ok(Some(ContextKind::Remote));
    }
    if cli.local {
        return Ok(Some(ContextKind::Local));
    }

    let supports_dest = matches!(
        &cli.command,
        Commands::Sandbox(_)
            | Commands::SandboxShortcut(_)
            | Commands::Volume(_)
            | Commands::Volumes(_)
            | Commands::Snapshot(_)
            | Commands::Snapshots(_)
    ) || matches!(&cli.command, Commands::Context(args) if args.command.is_none());

    if supports_dest
        && std::env::var("MSB_RUNTIME")
            .ok()
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("cloud"))
    {
        return Ok(Some(ContextKind::Remote));
    }

    Ok(None)
}

fn parse_cli_args(mut argv: Vec<OsString>) -> Result<(Cli, bool), clap::Error> {
    let legacy_launch = microsandbox_cli::launch_compat::route_legacy_launch(&mut argv);
    normalize_sandbox_bools(&mut argv);
    Ok((Cli::try_parse_from(argv)?, legacy_launch))
}

fn normalize_sandbox_bools(argv: &mut Vec<OsString>) {
    // Locate the command path, ignoring leading global flags. A resource named
    // "run" on another command must never trigger sandbox option parsing.
    let mut path = argv
        .iter()
        .enumerate()
        .skip(1)
        .take_while(|(_, arg)| *arg != "--")
        .filter(|(_, arg)| !arg.as_encoded_bytes().starts_with(b"-"));
    let mut command = path.next();
    if matches!(
        command.and_then(|(_, arg)| arg.to_str()),
        Some("sandbox" | "sbx")
    ) {
        command = path.next();
    }
    let Some((index, name)) = command else { return };
    if name != "run" && name != "create" {
        return;
    }

    // Clap keeps require_equals so a bare flag cannot consume the image.
    // Only join a separate, exact boolean on the host side of the separator.
    let mut i = index + 1;
    while i < argv.len() {
        match argv[i].to_str() {
            Some("--") => break,
            // This option consumes even flag-shaped values as literal init argv.
            Some("--init-arg") => i += 2,
            Some("--net-strict" | "--nested-virt")
                if argv.get(i + 1).is_some_and(|v| v == "true" || v == "false") =>
            {
                let value = argv.remove(i + 1);
                argv[i].push("=");
                argv[i].push(value);
                i += 1;
            }
            _ => i += 1,
        }
    }
}

fn main() {
    // Ensure terminal echo is restored even if a panic aborts the process
    // (release profile sets `panic = "abort"`, so Drop impls don't run).
    microsandbox_cli::ui::install_panic_hook();

    // Auto-set MSB_PATH so the library can find the msb binary
    // when spawning sandbox processes.
    // Safety: called before any threads are spawned (single-threaded at this point).
    if std::env::var("MSB_PATH").is_err()
        && let Ok(exe) = std::env::current_exe()
    {
        unsafe { std::env::set_var("MSB_PATH", &exe) };
    }

    // Launch checks of this executable read its advertisement in-process.
    // Registered first, which keeps the window for a replacement of this file
    // short. If registration fails, they probe this executable as before.
    let _ = microsandbox::runtime::register_own_runtime(own_launch_capabilities);

    // Handle --tree before Cli::parse() so it works even when
    // required arguments (e.g. `msb run --tree`) are missing.
    if std::env::args_os().any(|arg| arg == "--tree")
        && let Some(tree) = microsandbox_cli::tree::try_show_tree(&Cli::command())
    {
        println!("{tree}");
        return;
    }
    if try_show_grouped_top_level_help() {
        return;
    }

    let (cli, legacy_launch) =
        parse_cli_args(std::env::args_os().collect()).unwrap_or_else(|error| error.exit());
    let log_level = cli.logs.selected_level();

    let selected = match selected_destination(&cli) {
        Ok(selected) => selected,
        Err(error) => error.exit(),
    };
    let command = cli.command.into_canonical();
    // Reject selectors on maintenance/internal commands before any side effects.
    if selected.is_some() && !supports_destination_selector(&command) {
        Cli::command().error(ErrorKind::ArgumentConflict,
            "--local/--remote apply only to sandbox, volume, snapshot and context inspection commands").exit();
    }
    let exit_code = match command {
        Commands::SnapshotEditor {
            firmware,
            scratch,
            chain,
            lower,
        } => {
            if let Err(error) = microsandbox_runtime::vm::enter_snapshot_editor(
                &firmware,
                &scratch,
                &chain,
                lower.as_deref(),
            ) {
                eprintln!("snapshot editor: {error}");
                std::process::exit(1);
            }
            return;
        }
        Commands::LaunchProtocol => {
            let capabilities =
                serde_json::to_value(own_launch_capabilities()).expect("serialize capabilities");
            println!("{capabilities}");
            return;
        }
        // Sandbox process entry — never returns (VMM takes over).
        // Always install tracing for sandbox processes: default to info when
        // no explicit level is set so lifecycle events and VMM diagnostics
        // are captured in runtime.log for post-mortem debugging.
        Commands::Machine(args) => {
            let mut args = *args;
            args.legacy_launch = legacy_launch;
            if let Some(filters) = args.network_policy_event_filters.take() {
                #[cfg(all(unix, feature = "net"))]
                match serde_json::from_str(&filters) {
                    Ok(filters) => microsandbox_network::POLICY_EVENTS.set_filters(filters),
                    Err(error) => {
                        eprintln!("invalid network event recording filters: {error}");
                        std::process::exit(2);
                    }
                }
                #[cfg(not(all(unix, feature = "net")))]
                {
                    let _ = filters;
                    eprintln!(
                        "network event recording filters require a Unix runtime with networking"
                    );
                    std::process::exit(2);
                }
            }
            let sandbox_level = args
                .log_level
                .or(log_level)
                .or(Some(microsandbox_runtime::logging::LogLevel::Info));
            args.log_level = sandbox_level;
            // The sandbox subprocess's stderr is redirected into
            // runtime.log via setup_log_capture(), so disable ANSI —
            // color escapes have nowhere useful to render.
            log_args::init_sandbox_tracing(sandbox_level, args.network_policy_events);
            if args.require_storage_reader {
                // The capability belongs to the compiled host/guest pair. Never consult a
                // configured agent override for a VM receiving private recovery captures.
                if !microsandbox_filesystem::agentd::EMBEDDED_STORAGE_READER
                    || microsandbox_filesystem::agentd::initialize_embedded_reader().is_err()
                {
                    eprintln!(
                        "upgrade required: install a runtime with the embedded storage recovery reader"
                    );
                    std::process::exit(2);
                }
            } else if !matches!(VmBackendKind::from_env(), Ok(VmBackendKind::Unkernel))
                && let Err(error) = microsandbox_filesystem::agentd::initialize_agentd_payload()
            {
                eprintln!("msb: failed to select agentd payload: {error}");
                std::process::exit(1);
            }
            machine_cmd::run(args); // returns `!`
        }
        command => {
            // CLI commands write tracing to the user's terminal.
            // Honor TTY detection + NO_COLOR; we set `ansi` explicitly
            // since with_ansi(true) overrides tracing-subscriber's
            // built-in detection.
            let ansi = std::io::stderr().is_terminal() && console::colors_enabled_stderr();
            log_args::init_tracing(log_level, ansi);
            match run_async_command_anyhow(command, log_level, selected) {
                Ok(()) => 0,
                Err(e) => render_anyhow_error(&e),
            }
        }
    };

    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}

/// Print grouped top-level help for `msb` and `msb --help`.
fn try_show_grouped_top_level_help() -> bool {
    if !is_top_level_help_request() {
        return false;
    }

    print!("{}", render_grouped_top_level_help());
    std::io::stdout()
        .flush()
        .expect("flushing grouped help should not fail");
    true
}

/// Return whether the current invocation is asking for only top-level help.
fn is_top_level_help_request() -> bool {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.is_empty() {
        return true;
    }

    let mut saw_help = false;
    for arg in args {
        let Some(arg) = arg.to_str() else {
            return false;
        };
        match arg {
            "-h" | "--help" => saw_help = true,
            "--error" | "--warn" | "--info" | "--debug" | "--trace" => {}
            _ => return false,
        }
    }

    saw_help
}

/// Render the top-level help with visually grouped commands.
fn render_grouped_top_level_help() -> String {
    let mut cmd = Cli::command();
    let styles = HelpStyles::detect();
    let mut help = Vec::new();
    cmd.write_help(&mut help)
        .expect("writing clap help into memory should not fail");

    let default_help = String::from_utf8(help).expect("clap help should be valid UTF-8");
    let Some((prefix, _)) = default_help.split_once("\nCommands:\n") else {
        return default_help;
    };
    let Some((_, suffix)) = default_help.split_once("\nOptions:\n") else {
        return default_help;
    };

    let mut output = String::new();
    output.push_str(&styles.style_default_help_fragment(prefix));
    output.push('\n');
    output.push_str(&render_grouped_commands(&cmd, &styles));
    output.push('\n');
    output.push_str(&styles.header("Options:"));
    output.push('\n');
    output.push_str(&styles.style_default_help_fragment(suffix));
    output
}

/// Render top-level commands under the configured visual groups.
fn render_grouped_commands(cmd: &clap::Command, styles: &HelpStyles) -> String {
    let lines = visible_command_help_lines(cmd, styles);
    let name_width = lines.iter().map(|line| line.name.len()).max().unwrap_or(0);
    let mut output = String::new();
    let mut rendered_commands = Vec::new();

    for (group_index, group) in TOP_LEVEL_COMMAND_GROUPS.iter().enumerate() {
        if group_index > 0 {
            output.push('\n');
        }

        output.push_str(&styles.header(&format!("{}:", group.heading)));
        output.push('\n');

        for command in group.commands {
            if let Some(line) = lines.iter().find(|line| line.name == *command) {
                output.push_str(&format_command_help_line(line, name_width, styles));
                rendered_commands.push(line.name.as_str());
            }
        }
    }

    let mut other_lines: Vec<_> = lines
        .iter()
        .filter(|line| !rendered_commands.contains(&line.name.as_str()))
        .cloned()
        .collect();
    if !other_lines.iter().any(|line| line.name == "help") {
        other_lines.push(CommandHelpLine {
            name: "help".to_string(),
            help: "Print this message or the help of the given subcommand(s)".to_string(),
        });
    }

    output.push('\n');
    output.push_str(&styles.header("Other:"));
    output.push('\n');
    for line in &other_lines {
        output.push_str(&format_command_help_line(line, name_width, styles));
    }

    output
}

/// Collect visible top-level commands from clap.
fn visible_command_help_lines(cmd: &clap::Command, styles: &HelpStyles) -> Vec<CommandHelpLine> {
    cmd.get_subcommands()
        .filter(|command| !command.is_hide_set())
        .map(|command| {
            let aliases: Vec<_> = command.get_visible_aliases().collect();
            let mut help = command
                .get_about()
                .map(ToString::to_string)
                .unwrap_or_default();

            if !aliases.is_empty() {
                help.push_str(&format!(" [aliases: {}]", aliases.join(", ")));
            }

            CommandHelpLine {
                name: command.get_name().to_string(),
                help: styles.style_aliases(&help),
            }
        })
        .collect()
}

/// Format one command help line with clap-like spacing.
fn format_command_help_line(
    line: &CommandHelpLine,
    name_width: usize,
    styles: &HelpStyles,
) -> String {
    let padded_name = format!("{:<width$}", line.name, width = name_width);
    format!(
        "  {name}  {help}\n",
        name = styles.literal(&padded_name),
        help = line.help
    )
}

/// Render an `anyhow::Error`, preferring the structured boot-error
/// block when the chain contains a `MicrosandboxError::BootStart`,
/// or the styled exec-failed block when the chain contains a
/// `MicrosandboxError::ExecFailed`. Returns the appropriate exit
/// code so callers don't conflate "rendered an error" with "1".
fn render_anyhow_error(err: &anyhow::Error) -> i32 {
    if let Some(diagnostic) = err.downcast_ref::<self_cmd::StorageDoctorExit>() {
        return diagnostic.code;
    }
    if err.chain().any(|cause| {
        cause
            .downcast_ref::<microsandbox_cli::ui::AlreadyRenderedError>()
            .is_some()
    }) {
        return 1;
    }
    // A nested boot error may explain why the candidate failed, but the original
    // sandbox's recovery outcome determines the action to show the CLI caller.
    if let Some(hint) = replacement_restart_hint(err) {
        microsandbox_cli::ui::error_with_lines(
            &err.to_string(),
            &[microsandbox_cli::ui::ErrorLine::Hint(&hint)],
        );
        return 1;
    }
    if let Some((name, boot_err)) = find_boot_start_in_chain(err) {
        microsandbox_cli::boot_error_render::render(&name, &boot_err);
        return 1;
    }
    #[cfg(windows)]
    if let Some(setup_err) = find_windows_host_setup_in_chain(err) {
        let cause = setup_err.cause();
        let hints = setup_err.hints();
        let mut lines = Vec::with_capacity(hints.len() + 1);
        lines.push(microsandbox_cli::ui::ErrorLine::Cause(&cause));
        for hint in &hints {
            lines.push(microsandbox_cli::ui::ErrorLine::Hint(hint));
        }
        microsandbox_cli::ui::error_with_lines(setup_err.title(), &lines);
        return 1;
    }
    if find_unsupported_feature_in_chain(err) {
        microsandbox_cli::ui::error_with_lines(
            "this sandbox's runtime is too old for the requested feature",
            &[
                microsandbox_cli::ui::ErrorLine::Cause(
                    "the sandbox was started by an older microsandbox runtime",
                ),
                microsandbox_cli::ui::ErrorLine::Hint("exec and shell still work"),
                microsandbox_cli::ui::ErrorLine::Hint(
                    "restart the sandbox to update its runtime, then retry",
                ),
            ],
        );
        return 1;
    }
    if let Some(failed) = find_exec_failed_in_chain(err) {
        // Try the chain first (callers wrap with `failed to exec
        // "<cmd>"`); fall back to the cmd embedded in the ExecFailed
        // payload's message (agentd writes `spawn "<cmd>": ...`).
        let cmd = extract_quoted_token_str(&err.to_string())
            .or_else(|| extract_quoted_token_str(&failed.message))
            .unwrap_or_else(|| "<unknown>".into());
        microsandbox_cli::exec_error_render::render(&cmd, &failed);
        return microsandbox_cli::exec_error_render::exit_code_for(failed.kind);
    }
    microsandbox_cli::ui::error(&err.to_string());
    1
}

/// Translate an SDK replacement outcome into a CLI restart instruction.
fn replacement_restart_hint(error: &anyhow::Error) -> Option<String> {
    error.chain().find_map(|cause| {
        match cause.downcast_ref::<microsandbox::MicrosandboxError>()? {
            microsandbox::MicrosandboxError::ReplacementStopped { name, .. } => {
                Some(format!("Restart with: msb start {name}"))
            }
            microsandbox::MicrosandboxError::ReplacementRecoveryPending { name, .. } => Some(
                format!("After resolving the recovery error, retry: msb start {name}"),
            ),
            _ => None,
        }
    })
}

/// Walk the chain looking for a Windows host setup failure.
#[cfg(windows)]
fn find_windows_host_setup_in_chain(
    err: &anyhow::Error,
) -> Option<microsandbox::setup::WindowsHostSetupError> {
    for cause in err.chain() {
        if let Some(microsandbox::MicrosandboxError::WindowsHostSetup(setup_err)) =
            cause.downcast_ref::<microsandbox::MicrosandboxError>()
        {
            return Some(setup_err.clone());
        }
        if let Some(setup_err) = cause.downcast_ref::<microsandbox::setup::WindowsHostSetupError>()
        {
            return Some(setup_err.clone());
        }
    }
    None
}

/// Walk the anyhow chain looking for a `MicrosandboxError::BootStart`.
///
/// anyhow's `chain()` iterates every cause in the chain; downcasting
/// each lets us find the typed inner error regardless of how many
/// `.context(...)` layers wrap it.
fn find_boot_start_in_chain(
    err: &anyhow::Error,
) -> Option<(String, microsandbox_runtime::boot_error::BootError)> {
    for cause in err.chain() {
        if let Some(microsandbox::MicrosandboxError::BootStart { name, err: b }) =
            cause.downcast_ref::<microsandbox::MicrosandboxError>()
        {
            return Some((name.clone(), b.clone()));
        }
    }
    None
}

/// Walk the chain looking for `MicrosandboxError::ExecFailed`.
fn find_exec_failed_in_chain(
    err: &anyhow::Error,
) -> Option<microsandbox_protocol::exec::ExecFailed> {
    for cause in err.chain() {
        if let Some(microsandbox::MicrosandboxError::ExecFailed(payload)) =
            cause.downcast_ref::<microsandbox::MicrosandboxError>()
        {
            return Some(payload.clone());
        }
    }
    None
}

/// Walk the chain looking for a too-old-runtime feature rejection.
fn find_unsupported_feature_in_chain(err: &anyhow::Error) -> bool {
    for cause in err.chain() {
        if let Some(microsandbox::MicrosandboxError::AgentClient(
            microsandbox::AgentClientError::UnsupportedOperation { .. },
        )) = cause.downcast_ref::<microsandbox::MicrosandboxError>()
        {
            return true;
        }
    }
    false
}

/// Pull the first non-empty quoted token from a message. Used to
/// recover the command name for `ExecFailed` rendering — checked
/// against the top-level `anyhow::Error` display string and the
/// `ExecFailed.message` (agentd writes `spawn "<cmd>": ...`).
fn extract_quoted_token_str(s: &str) -> Option<String> {
    let start = s.find('"')? + 1;
    let rest = &s[start..];
    let end = rest.find('"')?;
    let name = &rest[..end];
    if name.is_empty() {
        return None;
    }
    Some(name.to_string())
}

/// What this executable advertises to `__launch-protocol` probes and, without
/// a probe, to its own launch checks.
fn own_launch_capabilities() -> microsandbox_runtime::launch::LaunchCapabilities {
    microsandbox_runtime::launch::LaunchCapabilities {
        storage_reader: microsandbox_filesystem::agentd::EMBEDDED_STORAGE_READER,
        protected_guest_state: true,
        header_fields: Some(cfg!(feature = "net")),
        protocols: vec![2, 1],
        required_restore_backing: true,
        tcp_accept_queue_size: cfg!(feature = "net"),
        tcp_nagle: cfg!(feature = "net"),
        max_inbound_tcp_connections: cfg!(feature = "net"),
        http_deny_message: cfg!(feature = "net"),
        http_deny_json: cfg!(feature = "net"),
        http_connect_proxy: cfg!(feature = "net"),
        http_connect_proxy_auth: cfg!(feature = "net"),
        guest_clock: true,
        fs_state_limit: true,
        configuration_retention: true,
        nested_virt: Some(microsandbox_runtime::nested_virt_supported().unwrap_or(false)),
        exec_limits: true,
        multi_tenant: cfg!(feature = "net"),
        deferred_command_bindings: true,
        restored_exec_limits: true,
        wasm_runtime: true,
        network_policy_events: cfg!(all(unix, feature = "net")),
        network_policy_event_filters: cfg!(all(unix, feature = "net")),
    }
}

fn run_async_command_anyhow(
    command: Commands,
    log_level: Option<microsandbox::LogLevel>,
    selected: Option<microsandbox::ContextKind>,
) -> anyhow::Result<()> {
    // Checks and maintenance commands that do not need an async runtime.
    let command = match command {
        Commands::SchemaBaseline(args) => return self_cmd::run_schema_baseline(args),
        Commands::Check { command } => return check::run(command),
        command => command,
    };

    // Pull and create can overlap network I/O, decompression, and progress UI.
    // Use a small-but-not-tiny worker pool so foreground UI tasks still get
    // scheduled while multiple layers are downloading and materializing.
    // Resident control performs one IPC exchange. It needs I/O and timers, not the image
    // pipeline's worker pool. Blocking filesystem/SQLite work keeps its normal executor.
    let mut builder = if command.is_resident_control() {
        tokio::runtime::Builder::new_current_thread()
    } else {
        let worker_threads = std::thread::available_parallelism()
            .map(|count| count.get().clamp(4, 8))
            .unwrap_or(4);
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        builder.worker_threads(worker_threads);
        builder
    };
    let runtime = builder.enable_all().build()?;

    runtime.block_on(async move {
        let mut cleanup_backend = None;
        // Stale-sandbox reaping and ephemeral cleanup are owned by host
        // runtime processes (`msb machine`) now, not the CLI; see
        // `microsandbox_runtime::maintenance`. The CLI no longer spawns a
        // reaper here.
        if !is_backend_independent_command(&command) {
            // Resolve once before dispatch so an invalid selection fails before any
            // command can touch a local catalog or contact a remote provider.
            let backend = microsandbox::context::resolve_cli_context_async(selected).await?;
            if requires_current_catalog(&command)
                && let Some(local) = backend.as_local()
            {
                local.prepare_cli_catalog().await?;
            }
            cleanup_backend = Some(backend.clone());
            microsandbox_cli::commands::common::set_cli_context(backend)?;
        }

        let result = match command {
            Commands::Machine(_) | Commands::LaunchProtocol | Commands::SnapshotEditor { .. } => {
                unreachable!("handled before Tokio starts")
            }
            Commands::SandboxShortcut(_) => unreachable!("normalized before dispatch"),
            Commands::SchemaBaseline(_) | Commands::Check { .. } => {
                unreachable!("handled before Tokio starts")
            }
            Commands::Context(args) => context::run(args),
            #[cfg(windows)]
            Commands::WindowsSelfSwap(args) => self_cmd::run_windows_self_swap(args).await,

            Commands::Sandbox(args) => sandbox::run(args.command, log_level).await,
            Commands::Image(args) => image::run(args).await,
            Commands::Pull(args) => image::run_pull(args).await,
            Commands::Load(args) => image::run_load(args).await,
            Commands::Save(args) => image::run_save(args).await,
            Commands::Registry(args) => registry::run(args).await,
            Commands::Secret(args) => secret::run(args).await,
            #[cfg(feature = "ssh")]
            Commands::Ssh(args) => microsandbox_cli::commands::ssh::run(args).await,
            Commands::Images(args) => image::run_list(args).await,
            Commands::Volumes(args) => {
                volume::run(volume::VolumeArgs {
                    command: volume::VolumeCommands::List(args),
                })
                .await
            }
            Commands::Snapshots(args) => {
                snapshot::run(snapshot::SnapshotArgs {
                    command: SnapshotCommands::List(args),
                })
                .await
            }
            Commands::Registries(args) => {
                registry::run(registry::RegistryArgs {
                    command: registry::RegistryCommands::List(args),
                })
                .await
            }
            Commands::Rmi(args) => image::run_remove(args).await,
            Commands::Df(args) => storage::run_df(args).await,
            Commands::Prune(args) => storage::run_prune(args).await,
            Commands::Volume(args) => volume::run(args).await,
            Commands::Snapshot(args) => snapshot::run(args).await,
            Commands::Service(args) => service::run(args).await,
            Commands::Install(args) => install::run(args).await,
            Commands::Uninstall(args) => uninstall::run(args).await,
            Commands::Doctor(args) => self_cmd::run_doctor_command(args).await,
            Commands::Update(args) => self_cmd::run_update(args).await,
            Commands::Downgrade(args) => self_cmd::run_downgrade(args).await,
            Commands::Self_(args) => self_cmd::run(args).await,
            Commands::Completion(args) => completion::run(args, Cli::command()),
        };
        // A CLI runtime would cancel the deferred worker when this function returns.
        // Drain after dispatch so graceful-stop deadlines still cover only VM teardown.
        if let Some(local) = cleanup_backend
            .as_ref()
            .and_then(|backend| backend.as_local())
        {
            local.finish_stopped_memory_cleanup().await;
        }
        result
    })
}

// Control and diagnostic operations must remain available so users can stop
// older runtimes before a catalog upgrade. Internal `machine` dispatch never
// enters this path: a newer SDK must not migrate an older CLI's catalog.
fn requires_current_catalog(command: &Commands) -> bool {
    match command {
        Commands::Sandbox(args) => matches!(
            args.command,
            sandbox::SandboxCommands::Run(_)
                | sandbox::SandboxCommands::Create(_)
                | sandbox::SandboxCommands::Restore(_)
                | sandbox::SandboxCommands::Start(_)
                | sandbox::SandboxCommands::Restart(_)
                | sandbox::SandboxCommands::Fork(_)
        ),
        Commands::Snapshot(_) | Commands::Snapshots(_) | Commands::Volume(_) => true,
        _ => false,
    }
}

/// Limit explicit selection to commands that operate through retained resource contexts.
fn supports_destination_selector(command: &Commands) -> bool {
    match command {
        Commands::Sandbox(_)
        | Commands::Volume(_)
        | Commands::Volumes(_)
        | Commands::Snapshot(_)
        | Commands::Snapshots(_) => true,
        Commands::Context(args) => args.command.is_none(),
        _ => false,
    }
}

/// Return whether a command can run without constructing the selected backend.
///
/// These commands are deliberately available even when backend configuration is
/// invalid so users can diagnose, repair, downgrade, or uninstall that setup.
fn is_backend_independent_command(command: &Commands) -> bool {
    match command {
        Commands::Context(args) => args.command.is_some(),
        Commands::Secret(args) => !matches!(args.command, secret::SecretCommands::Migrate(_)),
        Commands::SchemaBaseline(_)
        | Commands::Check { .. }
        | Commands::Doctor(_)
        | Commands::Update(_)
        | Commands::Downgrade(_)
        | Commands::Self_(_)
        | Commands::Completion(_) => true,
        #[cfg(windows)]
        Commands::WindowsSelfSwap(_) => true,
        _ => false,
    }
}

#[cfg(test)]
mod command_tests {
    use super::*;

    #[test]
    fn replacement_errors_preserve_sdk_context_and_offer_cli_recovery() {
        use microsandbox::MicrosandboxError;

        let launch_error = || Box::new(MicrosandboxError::Runtime("candidate boot failed".into()));
        let stopped = MicrosandboxError::ReplacementStopped {
            name: "original".into(),
            original_id: 37,
            source: launch_error(),
        };
        let pending = MicrosandboxError::ReplacementRecoveryPending {
            name: "original".into(),
            original_id: 37,
            source: launch_error(),
            recovery: Box::new(MicrosandboxError::Runtime("catalog busy".into())),
        };
        assert!(pending.to_string().contains("catalog busy"));
        for (failure, hint) in [
            (stopped, "Restart with: msb start original"),
            (
                pending,
                "After resolving the recovery error, retry: msb start original",
            ),
        ] {
            let message = failure.to_string();
            assert!(message.contains("original") && message.contains("ID 37"));
            assert!(message.contains("candidate boot failed") && !message.contains("msb start"));
            let wrapped = anyhow::Error::new(failure).context("creating sandbox");
            assert_eq!(replacement_restart_hint(&wrapped).as_deref(), Some(hint));
        }
        assert!(replacement_restart_hint(&anyhow::anyhow!("unrelated failure")).is_none());
    }

    fn parse_sandbox(args: &[&str]) -> SandboxCommands {
        let argv = std::iter::once("msb")
            .chain(args.iter().copied())
            .map(OsString::from)
            .collect();
        let (cli, _) = parse_cli_args(argv).unwrap();
        let Commands::Sandbox(group) = cli.command.into_canonical() else {
            panic!("expected sandbox command")
        };
        group.command
    }

    #[test]
    fn sandbox_bool_forms_preserve_image_and_omission() {
        for cmd in ["run", "create"] {
            for flag in [
                #[cfg(feature = "net")]
                "--net-strict",
                "--nested-virt",
            ] {
                let equals_false = format!("{flag}=false");
                let equals_true = format!("{flag}=true");
                for (args, image, expected) in [
                    (vec![cmd, "alpine"], "alpine", None),
                    (vec![cmd, flag, "false", "alpine"], "alpine", Some(false)),
                    (vec![cmd, "alpine", flag, "true"], "alpine", Some(true)),
                    (vec![cmd, flag, "alpine"], "alpine", Some(true)),
                    (vec![cmd, flag, "TRUE"], "TRUE", Some(true)),
                    (vec![cmd, &equals_false, "alpine"], "alpine", Some(false)),
                    (vec![cmd, &equals_true, "false"], "false", Some(true)),
                    (
                        vec!["--local", "sbx", cmd, "alpine", flag, "false"],
                        "alpine",
                        Some(false),
                    ),
                ] {
                    let (opts, parsed_image) = match parse_sandbox(&args) {
                        SandboxCommands::Run(run) => (run.sandbox, run.image),
                        SandboxCommands::Create(create) => (create.sandbox, create.image),
                        _ => unreachable!(),
                    };
                    assert_eq!(parsed_image.as_deref(), Some(image), "{args:?}");
                    let value = match flag {
                        #[cfg(feature = "net")]
                        "--net-strict" => opts.net_strict,
                        _ => opts.nested_virt,
                    };
                    assert_eq!(value, expected, "{args:?}");
                }
            }
        }
    }

    #[test]
    fn sandbox_bool_flags_preserve_guest_and_init_arguments() {
        for flag in [
            #[cfg(feature = "net")]
            "--net-strict",
            "--nested-virt",
        ] {
            let SandboxCommands::Run(run) =
                parse_sandbox(&["run", "alpine", "--", "echo", flag, "false"])
            else {
                unreachable!()
            };
            assert_eq!(run.command, ["echo", flag, "false"]);
            let SandboxCommands::Exec(exec) =
                parse_sandbox(&["exec", "run", "--", "echo", flag, "true"])
            else {
                unreachable!()
            };
            assert_eq!(exec.command, ["echo", flag, "true"]);
            let SandboxCommands::Create(create) =
                parse_sandbox(&["create", "--init", "auto", "--init-arg", flag, "false"])
            else {
                unreachable!()
            };
            assert_eq!(create.sandbox.init_arg, [flag]);
            assert_eq!(create.image.as_deref(), Some("false"));
        }
    }

    #[test]
    fn destination_flags_parse_on_resource_commands_and_do_not_consume_guest_flags() {
        for arguments in [
            vec!["msb", "run", "--remote", "python", "--", "echo", "ok"],
            vec!["msb", "create", "python", "--name", "worker", "--remote"],
            vec!["msb", "exec", "--remote", "worker", "--", "echo", "ok"],
            vec!["msb", "sandbox", "list", "--local"],
            vec!["msb", "volume", "list", "--remote"],
            vec!["msb", "volumes", "--remote"],
            vec!["msb", "vols", "--local"],
            vec!["msb", "--local", "volumes"],
            vec!["msb", "--remote", "vols"],
            vec!["msb", "snapshot", "list", "--local"],
        ] {
            let cli = Cli::try_parse_from(&arguments).unwrap();
            assert!(cli.local || cli.remote);
            assert!(supports_destination_selector(&cli.command.into_canonical()));
        }
        let cli = Cli::try_parse_from(["msb", "exec", "worker", "--", "echo", "--remote"]).unwrap();
        assert!(!cli.remote);
        assert!(!cli.local);
        let conflicting = Cli::try_parse_from(["msb", "--local", "list", "--remote"]).unwrap();
        assert!(selected_destination(&conflicting).is_err());
    }

    #[test]
    fn runtime_shorthands_and_cloud_routing_work() {
        let wasm = Cli::try_parse_from(["msb", "run", "--wasm", "alpine"]).unwrap();
        assert_eq!(
            selected_destination(&wasm).unwrap(),
            Some(microsandbox::ContextKind::Local)
        );
        assert_eq!(
            command_runtime_args(&wasm.command).unwrap().local_runtime(),
            Some("wasm")
        );

        let vm = Cli::try_parse_from(["msb", "create", "--vm", "alpine"]).unwrap();
        assert_eq!(
            selected_destination(&vm).unwrap(),
            Some(microsandbox::ContextKind::Local)
        );
        assert_eq!(
            command_runtime_args(&vm.command).unwrap().local_runtime(),
            Some("vm")
        );

        let cloud = Cli::try_parse_from(["msb", "run", "--cloud", "alpine"]).unwrap();
        assert_eq!(
            selected_destination(&cloud).unwrap(),
            Some(microsandbox::ContextKind::Remote)
        );
        assert_eq!(
            command_runtime_args(&cloud.command)
                .unwrap()
                .local_runtime(),
            None
        );

        let runtime_cloud =
            Cli::try_parse_from(["msb", "sandbox", "run", "--runtime", "cloud", "alpine"]).unwrap();
        assert_eq!(
            selected_destination(&runtime_cloud).unwrap(),
            Some(microsandbox::ContextKind::Remote)
        );

        let legacy_alias =
            Cli::try_parse_from(["msb", "run", "--vm-backend", "wasm", "alpine"]).unwrap();
        assert_eq!(
            command_runtime_args(&legacy_alias.command)
                .unwrap()
                .local_runtime(),
            Some("wasm")
        );

        let restore_wasm =
            Cli::try_parse_from(["msb", "snap", "restore", "--wasm", "-n", "dst", "s1"]).unwrap();
        assert_eq!(
            selected_destination(&restore_wasm).unwrap(),
            Some(microsandbox::ContextKind::Local)
        );

        let local_cloud =
            Cli::try_parse_from(["msb", "--local", "run", "--cloud", "alpine"]).unwrap();
        assert!(selected_destination(&local_cloud).is_err());

        let remote_wasm =
            Cli::try_parse_from(["msb", "--remote", "run", "--wasm", "alpine"]).unwrap();
        assert!(selected_destination(&remote_wasm).is_err());

        // Mutually exclusive shorthands rejected by clap.
        assert!(Cli::try_parse_from(["msb", "run", "--wasm", "--vm", "alpine"]).is_err());
        assert!(Cli::try_parse_from(["msb", "run", "--wasm", "--cloud", "alpine"]).is_err());
    }

    #[test]
    fn storage_reader_capability_matches_the_actual_embedded_protocol() {
        let marker = microsandbox_protocol::storage_preview::HANDSHAKE.as_bytes();
        let has_reader =
            microsandbox_filesystem::agentd::embedded_agentd_payload().is_some_and(|agent| {
                agent
                    .as_bytes()
                    .windows(marker.len())
                    .any(|part| part == marker)
            });
        assert_eq!(
            microsandbox_filesystem::agentd::EMBEDDED_STORAGE_READER,
            has_reader
        );
    }
    #[test]
    fn catalog_upgrade_leaves_stop_and_diagnostics_available() {
        for (arguments, expected) in [
            (vec!["msb", "sandbox", "create", "alpine"], true),
            (vec!["msb", "sandbox", "start", "example"], true),
            (vec!["msb", "snapshot", "ls"], true),
            (vec!["msb", "sandbox", "stop", "example"], false),
            (vec!["msb", "sandbox", "ls"], false),
            (
                vec!["msb", "sandbox", "exec", "example", "--", "true"],
                false,
            ),
            (vec!["msb", "doctor"], false),
            (vec!["msb", "doctor", "app"], false),
            (vec!["msb", "doctor", "--sandbox", "app"], false),
            (vec!["msb", "self", "repair", "app"], false),
            (vec!["msb", "self", "repair", "--sandbox", "app"], false),
            (vec!["msb", "context"], false),
        ] {
            let cli = Cli::try_parse_from(arguments).unwrap();
            assert_eq!(requires_current_catalog(&cli.command), expected);
        }
    }

    #[test]
    fn sandbox_repair_and_both_doctor_target_spellings_stay_backend_independent() {
        for args in [
            vec!["msb", "self", "repair"],
            vec!["msb", "self", "repair", "app"],
            vec!["msb", "self", "repair", "--sandbox", "app"],
            vec!["msb", "doctor", "app"],
            vec!["msb", "doctor", "--sandbox", "app"],
            vec!["msb", "self", "doctor", "app"],
            vec!["msb", "self", "doctor", "--sandbox", "app"],
            vec!["msb", "doctor", "--all"],
        ] {
            let command = Cli::try_parse_from(args).unwrap().command;
            assert!(is_backend_independent_command(&command));
            assert!(!requires_current_catalog(&command));
        }
        for args in [
            vec!["msb", "repair", "app"],
            vec!["msb", "recover-storage", "app"],
            vec!["msb", "sandbox", "recover-storage", "app"],
            vec!["msb", "doctor", "--storage", "--sandbox", "app"],
        ] {
            assert!(Cli::try_parse_from(args).is_err());
        }
    }

    #[test]
    fn partial_capture_failure_keeps_artifact_locator_and_nonzero_exit() {
        let error: anyhow::Error = microsandbox::MicrosandboxError::SnapshotSourceRecovery(
            Box::new(microsandbox::SnapshotSourceRecoveryError {
                source_sandbox: "source".into(),
                checkpoint_id: "checkpoint_test".into(),
                checkpoint_root: "root".into(),
                checkpoint_path: "/runtime/checkpoint_test".into(),
                artifact: Some(microsandbox::PublishedSnapshotArtifact {
                    kind: microsandbox::SnapshotArtifactKind::Archive,
                    path: "/saved/snapshot.tar".into(),
                    snapshot_id: "snap_test".into(),
                    digest: "digest".into(),
                    head_update: None,
                }),
                detail: "thaw acknowledgement timed out".into(),
                publication_error: None,
            }),
        )
        .into();
        // Quiet capture suppresses success output, never this top-level error renderer.
        assert_eq!(render_anyhow_error(&error), 1);
        let message = error.to_string();
        assert!(message.contains("/saved/snapshot.tar"));
        assert!(message.contains("requires recovery"));
        assert!(message.contains("thaw acknowledgement timed out"));
    }

    #[test]
    fn unconfirmed_modification_prints_display_and_exits_one() {
        let error: anyhow::Error = microsandbox::MicrosandboxError::ModificationNotConfirmed {
            cause: "the running sandbox does not hold the secret".into(),
        }
        .into();

        assert_eq!(render_anyhow_error(&error), 1);
        assert_eq!(
            error.to_string(),
            "the change did not complete as asked: the running sandbox does not hold the secret"
        );
    }

    #[test]
    fn maintenance_commands_do_not_require_backend_resolution() {
        for arguments in [
            vec!["msb", "context", "list"],
            vec!["msb", "context", "use", "work"],
            vec!["msb", "context", "reset"],
        ] {
            let cli = Cli::try_parse_from(arguments).unwrap();
            assert!(is_backend_independent_command(&cli.command));
            assert!(!requires_current_catalog(&cli.command));
        }
        let maintenance_commands = [
            Cli::try_parse_from(["msb", "doctor"]).unwrap().command,
            Cli::try_parse_from(["msb", "update"]).unwrap().command,
            Cli::try_parse_from(["msb", "downgrade", "0.6.0"])
                .unwrap()
                .command,
            Cli::try_parse_from(["msb", "self", "doctor"])
                .unwrap()
                .command,
            Cli::try_parse_from(["msb", "completion", "bash"])
                .unwrap()
                .command,
            Cli::try_parse_from(["msb", "secret", "set", "proxy/production"])
                .unwrap()
                .command,
            Cli::try_parse_from(["msb", "secret", "remove", "proxy/production"])
                .unwrap()
                .command,
        ];

        for command in &maintenance_commands {
            assert!(is_backend_independent_command(command));
        }

        let context = Cli::try_parse_from(["msb", "context"]).unwrap();
        let create = Cli::try_parse_from(["msb", "create", "alpine:3.19"]).unwrap();
        let secret_migrate =
            Cli::try_parse_from(["msb", "secret", "migrate", "--dry-run"]).unwrap();
        assert!(!is_backend_independent_command(&context.command));
        assert!(!is_backend_independent_command(&create.command));
        assert!(!is_backend_independent_command(&secret_migrate.command));
    }

    #[test]
    fn storage_commands_parse_and_use_backend_resolution() {
        let df = Cli::try_parse_from(["msb", "df", "--verbose"]).unwrap();
        assert!(matches!(df.command, Commands::Df(_)));
        assert!(!is_backend_independent_command(&df.command));
        assert!(!requires_current_catalog(&df.command));
        assert!(Cli::try_parse_from(["msb", "df", "-q"]).is_err());
        let prune =
            Cli::try_parse_from(["msb", "prune", "--dry-run", "--older-than", "2h"]).unwrap();
        assert!(matches!(prune.command, Commands::Prune(_)));
        assert!(!is_backend_independent_command(&prune.command));
        assert!(!requires_current_catalog(&prune.command));
        let storage = TOP_LEVEL_COMMAND_GROUPS
            .iter()
            .find(|group| group.heading == "Storage")
            .unwrap();
        assert!(storage.commands.contains(&"df"));
        assert!(storage.commands.contains(&"prune"));
    }

    #[test]
    fn service_commands_use_the_default_backend_without_the_catalog_gate() {
        for arguments in [
            vec![
                "msb",
                "service",
                "create",
                "my-app",
                "--target",
                "web-1:8080",
            ],
            vec![
                "msb",
                "service",
                "update",
                "my-app",
                "--target",
                "web-2:8080",
            ],
            vec!["msb", "service", "enable", "my-app"],
            vec!["msb", "service", "disable", "my-app"],
            vec!["msb", "service", "get", "my-app"],
            vec!["msb", "service", "ls"],
            vec!["msb", "service", "remove", "my-app"],
        ] {
            let cli = Cli::try_parse_from(&arguments).unwrap();
            assert!(matches!(cli.command, Commands::Service(_)));
            assert!(!is_backend_independent_command(&cli.command));
            assert!(!requires_current_catalog(&cli.command));
        }

        let help = render_grouped_commands(&Cli::command(), &HelpStyles::detect());
        let services = help.split("Services:").nth(1).unwrap();
        assert!(services.lines().nth(1).unwrap().contains("service"));
    }

    #[test]
    fn command_aliases_route_to_their_canonical_commands() {
        let context = Cli::try_parse_from(["msb", "ctx"]).unwrap();
        let modify = Cli::try_parse_from(["msb", "mod", "demo", "--cpus", "2"]).unwrap();

        assert!(matches!(context.command, Commands::Context(_)));
        assert!(matches!(
            modify.command.into_canonical(),
            Commands::Sandbox(sandbox::SandboxArgs {
                command: sandbox::SandboxCommands::Modify(_)
            })
        ));
    }

    #[test]
    fn plural_resource_commands_route_to_list_actions() {
        let cli = Cli::try_parse_from(["msb", "images"]).unwrap();
        assert!(matches!(cli.command, Commands::Images(_)));

        for command in ["volumes", "vols"] {
            let cli = Cli::try_parse_from(["msb", command]).unwrap();
            assert!(matches!(cli.command, Commands::Volumes(_)));
        }

        for command in ["snapshots", "snaps"] {
            let cli = Cli::try_parse_from(["msb", command]).unwrap();
            assert!(matches!(cli.command, Commands::Snapshots(_)));
        }

        for command in ["registries", "regs"] {
            let cli = Cli::try_parse_from(["msb", command]).unwrap();
            assert!(matches!(cli.command, Commands::Registries(_)));
        }
    }

    #[test]
    fn snapshot_restore_aliases_share_sandbox_routing_and_controls() {
        let flags = ["app:ready", "--name", "worker", "--cow-mem", "--disk-only"];
        let mut expected = None;
        for prefix in [
            vec!["restore"],
            vec!["sandbox", "restore"],
            vec!["sbx", "restore"],
            vec!["snapshot", "restore"],
            vec!["snap", "restore"],
        ] {
            let cli = Cli::try_parse_from(
                ["msb", "--debug"]
                    .into_iter()
                    .chain(prefix.iter().copied())
                    .chain(flags[..4].iter().copied()),
            )
            .unwrap();
            assert_eq!(
                cli.logs.selected_level(),
                Some(microsandbox::LogLevel::Debug)
            );
            let command = cli.command.into_canonical();
            assert!(requires_current_catalog(&command));
            assert!(!is_backend_independent_command(&command));
            let Commands::Sandbox(sandbox::SandboxArgs {
                command: sandbox::SandboxCommands::Restore(args),
            }) = command
            else {
                panic!("expected canonical sandbox restore");
            };
            let parsed = format!("{args:?}");
            if let Some(expected) = &expected {
                assert_eq!(&parsed, expected);
            } else {
                expected = Some(parsed);
            }
            assert!(
                Cli::try_parse_from(
                    ["msb"]
                        .into_iter()
                        .chain(prefix.iter().copied())
                        .chain(flags)
                )
                .is_err()
            );
            assert!(
                Cli::try_parse_from(
                    ["msb"]
                        .into_iter()
                        .chain(prefix.iter().copied())
                        .chain(["app:ready"])
                )
                .is_err()
            );
        }
    }

    #[test]
    fn snapshot_aliases_accept_explicit_capture_and_filtered_lists() {
        for command in ["snapshot", "snap"] {
            let cli = Cli::try_parse_from([
                "msb",
                command,
                "create",
                "ready",
                "--sandbox",
                "app",
                "--full",
            ])
            .unwrap();
            assert!(matches!(
                cli.command,
                Commands::Snapshot(snapshot::SnapshotArgs {
                    command: snapshot::SnapshotCommands::Create(_)
                })
            ));
        }
        for prefix in [
            vec!["snapshot", "ls"],
            vec!["snap", "ls"],
            vec!["snapshots"],
            vec!["snaps"],
        ] {
            let cli =
                Cli::try_parse_from(["msb"].into_iter().chain(prefix).chain(["app"])).unwrap();
            let args = match cli.command {
                Commands::Snapshots(args) => args,
                Commands::Snapshot(snapshot::SnapshotArgs {
                    command: snapshot::SnapshotCommands::List(args),
                }) => args,
                _ => panic!("expected snapshot list"),
            };
            assert_eq!(args.group.as_deref(), Some("app"));
        }
    }
}

#[cfg(test)]
mod sandbox_command_tests {
    use super::*;

    #[test]
    fn tree_controls_are_global_and_require_tree_mode() {
        for args in [
            vec!["msb", "--tree", "-L", "2", "--commands", "image", "ls"],
            vec!["msb", "image", "ls", "--tree", "-L2", "--commands"],
            vec!["msb", "--tree", "--brief", "image", "ls"],
            vec!["msb", "image", "ls", "--tree", "--brief"],
            vec!["msb", "--tree", "-C", "-b", "image", "ls"],
            vec!["msb", "image", "ls", "--tree", "-CbL2"],
            vec![
                "msb",
                "image",
                "ls",
                "--tree",
                "--commands",
                "--brief",
                "-L2",
            ],
        ] {
            Cli::try_parse_from(args).unwrap();
        }
        for flag in [
            "-L2",
            "--levels=2",
            "--commands",
            "--brief",
            "-C",
            "-b",
            "-Cb",
        ] {
            let error = Cli::try_parse_from(["msb", "image", "ls", flag])
                .err()
                .unwrap();
            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::MissingRequiredArgument
            );
            assert!(error.to_string().contains("--tree"));
        }
        Cli::try_parse_from(["msb", "modify", "demo", "--compact"]).unwrap();
    }

    #[test]
    fn repeated_long_flags_have_consistent_short_forms() {
        fn collect(
            command: &clap::Command,
            path: &str,
            flags: &mut std::collections::BTreeMap<String, Vec<(String, Option<char>)>>,
        ) {
            for arg in command.get_arguments() {
                let Some(long) = arg.get_long() else {
                    continue;
                };
                // Interactive commands reserve -t for TTY allocation; do not
                // change existing invocations to make timeout look uniform.
                if long == "timeout"
                    && command.get_arguments().any(|other| {
                        other.get_long() == Some("tty") && other.get_short() == Some('t')
                    })
                {
                    assert_eq!(arg.get_short(), None);
                    continue;
                }
                if long == "name" {
                    assert_eq!(arg.get_short(), Some('n'), "{path} --name");
                }
                flags
                    .entry(long.to_owned())
                    .or_default()
                    .push((path.to_owned(), arg.get_short()));
            }
            for child in command.get_subcommands() {
                collect(child, &format!("{path} {}", child.get_name()), flags);
            }
        }

        let mut command = Cli::command();
        command.build();
        command.clone().debug_assert();
        let mut flags = std::collections::BTreeMap::new();
        collect(&command, "msb", &mut flags);
        for (long, occurrences) in flags {
            let expected = occurrences[0].1;
            assert!(
                occurrences.iter().all(|(_, short)| *short == expected),
                "inconsistent --{long} short forms: {occurrences:?}"
            );
        }
    }

    #[test]
    fn short_flag_additions_parse_like_their_long_forms() {
        let cases: &[&[&str]] = &[
            &["restore", "saved"],
            &["fork", "source"],
            &["volume", "create"],
            #[cfg(feature = "ssh")]
            &["ssh"],
            #[cfg(feature = "ssh")]
            &["ssh", "connect"],
        ];
        for prefix in cases {
            for flag in ["--name", "-n"] {
                let mut matches = Cli::command()
                    .try_get_matches_from(
                        ["msb"]
                            .into_iter()
                            .chain(prefix.iter().copied())
                            .chain([flag, "child"]),
                    )
                    .unwrap();
                while let Some((_, child)) = matches.remove_subcommand() {
                    matches = child;
                }
                assert_eq!(matches.get_one::<String>("name").unwrap(), "child");
            }
        }
        #[cfg(feature = "ssh")]
        for flag in ["--port", "-p"] {
            let cli = Cli::try_parse_from(["msb", "ssh", "serve", "demo", flag, "2222"]).unwrap();
            let Commands::Ssh(args) = cli.command else {
                panic!("expected SSH")
            };
            let Some(microsandbox_cli::commands::ssh::SshCommand::Serve(args)) = args.subcommand
            else {
                panic!("expected SSH serve")
            };
            assert_eq!(args.port, Some(2222));
            assert!(
                Cli::try_parse_from(["msb", "ssh", "serve", "demo", flag, "2222", "--stdio"])
                    .is_err()
            );
        }
        for prefix in [&[][..], &["sandbox"][..], &["sbx"][..]] {
            let short = parse_sandbox(
                prefix,
                &[
                    "modify", "demo", "-c", "2", "-m", "1G", "-e", "A=B", "-w", "/work", "--wait",
                    "-t", "30",
                ],
            );
            let long = parse_sandbox(
                prefix,
                &[
                    "modify",
                    "demo",
                    "--cpus",
                    "2",
                    "--memory",
                    "1G",
                    "--env",
                    "A=B",
                    "--workdir",
                    "/work",
                    "--wait",
                    "--timeout",
                    "30",
                ],
            );
            assert_eq!(format!("{short:?}"), format!("{long:?}"));
            for verb in ["restore", "fork"] {
                assert_eq!(
                    format!(
                        "{:?}",
                        parse_sandbox(prefix, &[verb, "source", "-n", "child"])
                    ),
                    format!(
                        "{:?}",
                        parse_sandbox(prefix, &[verb, "source", "--name", "child"])
                    )
                );
            }
        }
    }

    fn parse_sandbox(prefix: &[&str], args: &[&str]) -> sandbox::SandboxCommands {
        let cli = Cli::try_parse_from(
            ["msb"]
                .into_iter()
                .chain(prefix.iter().copied())
                .chain(args.iter().copied()),
        )
        .unwrap();
        let Commands::Sandbox(args) = cli.command.into_canonical() else {
            panic!("expected a public sandbox command");
        };
        args.command
    }

    #[test]
    fn wait_accepts_both_timeout_spellings() {
        for prefix in [&[][..], &["sandbox"][..], &["sbx"][..]] {
            for flag in ["-t", "--timeout"] {
                let SandboxCommands::Wait(args) =
                    parse_sandbox(prefix, &["wait", "worker", flag, "30s", "--format", "json"])
                else {
                    panic!("expected the wait command");
                };
                assert_eq!(args.name, "worker");
                assert_eq!(args.timeout.as_deref(), Some("30s"));
                assert_eq!(args.format, Some(microsandbox_cli::ui::OutputFormat::Json));
            }
        }
    }

    #[test]
    fn every_sandbox_operation_has_equivalent_public_spellings() {
        let cases: &[&[&str]] = &[
            &["run", "alpine", "--name", "demo", "--", "echo", "--help"],
            &["create", "alpine", "--name", "demo"],
            &["restore", "source:ready", "--name", "child"],
            &[
                "restore",
                "./saved.msb",
                "--name",
                "child",
                "--cow-mem",
                "--snapshot-base",
                "source:base",
                "-v",
                "/data",
                "-u",
                "1000",
                "-q",
            ],
            &["restore", "source:ready", "--name", "child", "--disk-only"],
            #[cfg(feature = "net")]
            &[
                "restore",
                "source:ready",
                "--name",
                "child",
                "-v",
                "/srv/work:/workspace",
                "-p",
                "127.0.0.1:8081:80",
                "--external-mount-policy",
                "relaxed",
                "--dangerously-inherit-resources",
            ],
            &["modify", "demo", "--cpus", "2"],
            &["start", "demo"],
            &["stop", "demo", "--timeout", "3"],
            &["pause", "demo"],
            &["resume", "demo"],
            &["fork", "demo", "--name", "child"],
            #[cfg(feature = "net")]
            &[
                "fork", "demo", "--name", "child", "-v", "/data", "-p", "8081:80",
            ],
            &["restart", "demo"],
            &["wait", "demo", "--timeout", "30s", "--format", "json"],
            &["ping", "demo"],
            &["touch", "demo"],
            &["list"],
            &["status"],
            &["metrics", "demo", "--format", "json"],
            &["remove", "demo"],
            &["exec", "demo", "--", "echo", "--help"],
            &["copy", "./source", "demo:/target"],
            &["logs", "demo"],
            &["inspect", "demo"],
        ];
        for args in cases {
            let short = format!("{:?}", parse_sandbox(&[], args));
            for prefix in [["sandbox"], ["sbx"]] {
                assert_eq!(
                    format!("{:?}", parse_sandbox(&prefix, args)),
                    short,
                    "{prefix:?} {args:?}"
                );
            }
        }
    }

    #[cfg(feature = "ssh")]
    #[test]
    fn ssh_remains_a_top_level_command_only() {
        // SSH owns connection, serving, and authorization workflows outside the sandbox group.
        for args in [
            &["ssh", "demo", "--", "uname", "-a"][..],
            &["ssh", "connect", "demo"][..],
            &["ssh", "serve", "demo", "--port", "2222"][..],
            &["ssh", "authorize", "--stdin"][..],
        ] {
            let cli = Cli::try_parse_from(["msb"].into_iter().chain(args.iter().copied())).unwrap();
            assert!(matches!(cli.command.into_canonical(), Commands::Ssh(_)));
            for group in ["sandbox", "sbx"] {
                assert!(
                    Cli::try_parse_from(["msb", group].into_iter().chain(args.iter().copied()))
                        .is_err()
                );
            }
        }
        let command = Cli::command();
        assert!(!command.find_subcommand("ssh").unwrap().is_hide_set());
        assert!(
            command
                .find_subcommand("sandbox")
                .unwrap()
                .find_subcommand("ssh")
                .is_none()
        );
    }

    #[test]
    fn existing_verb_aliases_work_inside_both_groups() {
        for (canonical, alias, arguments) in [
            ("list", "ls", &[][..]),
            ("status", "ps", &[][..]),
            ("remove", "rm", &["demo"][..]),
            ("modify", "mod", &["demo", "--cpus", "2"][..]),
            ("copy", "cp", &["./source", "demo:/target"][..]),
        ] {
            let original = [&[canonical][..], arguments].concat();
            let abbreviated = [&[alias][..], arguments].concat();
            for prefix in [&[][..], &["sandbox"][..], &["sbx"][..]] {
                assert_eq!(
                    format!("{:?}", parse_sandbox(prefix, &original)),
                    format!("{:?}", parse_sandbox(prefix, &abbreviated)),
                );
            }
        }
    }

    #[test]
    fn grouped_commands_preserve_global_flags_and_resident_executor() {
        for argv in [
            vec!["msb", "--debug", "sandbox", "pause", "demo"],
            vec!["msb", "sandbox", "--debug", "pause", "demo"],
            vec!["msb", "sbx", "pause", "demo", "--debug"],
        ] {
            let cli = Cli::try_parse_from(argv).unwrap();
            assert!(cli.logs.debug);
            let command = cli.command.into_canonical();
            assert!(command.is_resident_control());
            assert!(!is_backend_independent_command(&command));
        }
        for prefix in [&[][..], &["sandbox"][..], &["sbx"][..]] {
            for verb in ["pause", "resume"] {
                assert!(parse_sandbox(prefix, &[verb, "demo"]).is_resident_control());
            }
            assert!(!parse_sandbox(prefix, &["start", "demo"]).is_resident_control());
        }
    }

    #[test]
    fn machine_launcher_is_separate_from_public_sandbox_commands() {
        let internal = [
            "--name",
            "demo",
            "--sandbox-id",
            "1",
            "--config-file",
            "launch.json",
        ];
        let cli = Cli::try_parse_from(["msb", "machine"].into_iter().chain(internal)).unwrap();
        assert!(matches!(cli.command, Commands::Machine(_)));
        let mut legacy: Vec<std::ffi::OsString> = ["msb", "sandbox"]
            .into_iter()
            .chain(internal)
            .map(Into::into)
            .collect();
        assert!(microsandbox_cli::launch_compat::route_legacy_launch(
            &mut legacy
        ));
        assert!(matches!(
            Cli::try_parse_from(legacy).unwrap().command,
            Commands::Machine(_)
        ));
        for group in ["sandbox", "sbx"] {
            assert!(Cli::try_parse_from(["msb", group].into_iter().chain(internal)).is_err());
        }
    }

    #[test]
    fn restore_preserves_geometry_controls_through_all_public_forms() {
        for prefix in [&[][..], &["sandbox"][..], &["sbx"][..]] {
            for mode in [&[][..], &["--cow-mem"][..], &["--disk-only"][..]] {
                for (controls, cpus, memory) in [
                    (&[][..], None, None),
                    (&["--cpus", "2"][..], Some(2), None),
                    (&["--memory", "512M"][..], None, Some("512M")),
                    (
                        &["--cpus", "2", "--memory", "512M"][..],
                        Some(2),
                        Some("512M"),
                    ),
                    (&["-c", "2", "-m", "512M"][..], Some(2), Some("512M")),
                ] {
                    let args =
                        [&["restore", "saved", "--name", "child"][..], mode, controls].concat();
                    let restored = parse_sandbox(prefix, &args);
                    assert!(!restored.is_resident_control());
                    let sandbox::SandboxCommands::Restore(restored) = restored else {
                        panic!("expected restore for {prefix:?} {args:?}");
                    };
                    // Parsing preserves explicit intent. Disk boot can resize; full restore
                    // checks these values against captured geometry after resolving the snapshot.
                    assert_eq!(restored.controls.cpus, cpus);
                    assert_eq!(restored.controls.memory.as_deref(), memory);
                    assert_eq!(restored.cow_mem, mode.contains(&"--cow-mem"));
                    assert_eq!(restored.disk_only, mode.contains(&"--disk-only"));
                }
            }
        }
    }

    #[test]
    fn fork_and_restore_keep_deprecated_aliases() {
        for prefix in [&[][..], &["sandbox"][..], &["sbx"][..]] {
            for verb in ["fork", "branch"] {
                let command = parse_sandbox(prefix, &[verb, "source", "--name", "child"]);
                assert!(matches!(command, SandboxCommands::Fork(_)));
            }
            let command =
                parse_sandbox(prefix, &["restore", "saved", "--name", "child", "--forked"]);
            let SandboxCommands::Restore(args) = command else {
                panic!("expected restore")
            };
            assert!(args.forked);
            assert!(!args.cow_mem);
        }
        for prefix in ["snap", "snapshot"] {
            assert!(
                Cli::try_parse_from([
                    "msb", prefix, "restore", "saved", "--name", "child", "--forked",
                ])
                .is_ok()
            );
        }
    }

    #[test]
    fn restore_rejects_boot_inputs_and_uses_the_creation_executor() {
        for prefix in [&[][..], &["sandbox"][..], &["sbx"][..]] {
            let restored = parse_sandbox(prefix, &["restore", "saved", "--name", "child"]);
            assert!(matches!(restored, sandbox::SandboxCommands::Restore(_)));
            assert!(!restored.is_resident_control());
            for extra in [
                &["--cow-mem", "--disk-only"][..],
                &["--forked", "--disk-only"][..],
                &["--conf", "sandbox.yaml"][..],
                &["--entrypoint", "sh"][..],
                &["--", "sh"][..],
                &["--replace"][..],
            ] {
                let argv = ["msb"]
                    .into_iter()
                    .chain(prefix.iter().copied())
                    .chain(["restore", "saved", "--name", "child"])
                    .chain(extra.iter().copied());
                assert!(
                    Cli::try_parse_from(argv).is_err(),
                    "accepted {prefix:?} restore {extra:?}"
                );
            }
            // Canonical create/run accepts a source without extending deprecated restore.
            for verb in ["create", "run"] {
                let argv = ["msb"].into_iter().chain(prefix.iter().copied()).chain([
                    verb,
                    "--from-snapshot",
                    "saved",
                    "--name",
                    "child",
                ]);
                assert!(Cli::try_parse_from(argv).is_ok());
            }
        }
    }

    #[test]
    fn restore_preserves_global_flags_through_all_public_forms() {
        for argv in [
            vec!["msb", "--debug", "restore", "saved", "--name", "child"],
            vec![
                "msb", "sandbox", "--debug", "restore", "saved", "--name", "child",
            ],
            vec![
                "msb", "sbx", "restore", "saved", "--name", "child", "--debug",
            ],
        ] {
            let cli = Cli::try_parse_from(argv).unwrap();
            assert!(cli.logs.debug);
            let command = cli.command.into_canonical();
            assert!(!command.is_resident_control());
            assert!(!is_backend_independent_command(&command));
            assert!(matches!(
                command,
                Commands::Sandbox(sandbox::SandboxArgs {
                    command: sandbox::SandboxCommands::Restore(_)
                })
            ));
        }
    }

    #[test]
    fn help_exposes_the_group_and_shortcuts_but_hides_machine() {
        Cli::command().debug_assert();
        let command = Cli::command();
        let group = command.find_subcommand("sandbox").unwrap();
        assert!(!group.is_hide_set());
        assert!(group.get_visible_aliases().any(|alias| alias == "sbx"));
        assert!(command.find_subcommand("machine").unwrap().is_hide_set());
        for nested in group.get_subcommands() {
            let top_level = command.find_subcommand(nested.get_name()).unwrap();
            assert!(!top_level.is_hide_set());
        }
        let help = render_grouped_commands(&command, &HelpStyles::detect());
        assert!(help.contains("sandbox"));
        assert!(help.contains("sbx"));
        assert!(help.contains("fork"));
        assert!(help.contains("restore"));
        assert!(group.find_subcommand("restore").is_some());
        assert!(!help.contains("machine"));
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn finds_windows_host_setup_error_in_anyhow_chain() {
        let source = microsandbox::setup::WindowsHostSetupError::HypervisorNotPresent;
        let err = anyhow::Error::new(microsandbox::MicrosandboxError::WindowsHostSetup(
            source.clone(),
        ))
        .context("starting sandbox");

        let found =
            find_windows_host_setup_in_chain(&err).expect("setup error should be in the chain");

        assert_eq!(found, source);
    }
}
