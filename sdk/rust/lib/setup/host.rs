//! Cross-platform host readiness diagnosis backing host/runtime health checks.
//!
//! The SDK owns the *facts*: which runtime files exist and whether the host
//! can run local sandboxes. Rendering (colors, glyphs, CLI command hints) lives
//! in the CLI so this layer stays interface-neutral.

use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use microsandbox_protocol::{AGENT_BACKEND_VM, AGENT_BACKEND_WASM};
use microsandbox_utils::copy::{FastCopyStrategy, fast_copy_with_strategy};
use tempfile::Builder as TempfileBuilder;

use super::resolve_runtime_for_backend;
use super::wasm_probe::{WasmRuntimeStatus, WasmWorkerKind, probe_wasm_runtime};
use crate::MicrosandboxResult;
use crate::config::{GlobalConfig, layers::BackendConfig};
use crate::secret_store::backend::SECRET_STORE_ENV_VAR;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const PACKAGE_VERSION: &str = env!("CARGO_PKG_VERSION");

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Outcome of a single host or runtime check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckState {
    /// The check passed.
    Pass,

    /// The check failed in a way that blocks local sandboxes.
    Fail,

    /// The check passed but with a caveat worth surfacing.
    Warn,

    /// Informational only — no pass/fail judgement (e.g. the platform name).
    Info,
}

/// A single labelled check with a human-readable value.
#[derive(Debug, Clone)]
pub struct Check {
    /// Short label, e.g. `"KVM access"`.
    pub label: String,

    /// Outcome of the check.
    pub state: CheckState,

    /// Human-readable value, e.g. `"read/write"` or `"permission denied"`.
    pub value: String,
}

/// A titled group of related checks (e.g. `"Runtime"`, `"Host"`).
#[derive(Debug, Clone)]
pub struct Section {
    /// Section title.
    pub title: String,

    /// Checks within the section, in display order.
    pub checks: Vec<Check>,
}

/// A blocking problem, optionally with an auto-runnable [`Fix`].
#[derive(Debug, Clone)]
pub struct Problem {
    /// One-line headline describing what is wrong.
    pub headline: String,

    /// Ordered hints explaining the cause. Commands live on [`Problem::fix`].
    pub hints: Vec<String>,

    /// A safe, auto-runnable remediation, when one exists. `None` means the
    /// problem can only be fixed by a human (firmware setting, hardware, etc.).
    pub fix: Option<Fix>,
}

/// A safe, auto-runnable remediation for a [`Problem`].
///
/// Every command here is expected to be idempotent and reversible.
#[derive(Debug, Clone)]
pub struct Fix {
    /// Human description of what applying this will do.
    pub description: String,

    /// Commands to run, in order.
    pub commands: Vec<FixCommand>,

    /// Whether the persistent part of the fix only takes full effect after the
    /// user starts a fresh login session (e.g. group membership changes).
    pub requires_relogin: bool,
}

/// A single command in a [`Fix`], stored as program + args to avoid any shell
/// quoting or injection concerns when executed.
#[derive(Debug, Clone)]
pub struct FixCommand {
    /// The program to run, e.g. `"sudo"`.
    pub program: String,

    /// Arguments passed to the program.
    pub args: Vec<String>,
}

/// The full result of a host diagnosis.
#[derive(Debug, Clone)]
pub struct Diagnosis {
    /// Rendered sections, in display order.
    pub sections: Vec<Section>,

    /// Problems found, in display order. Empty when the host is ready.
    pub problems: Vec<Problem>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl Check {
    pub(crate) fn pass(label: &str, value: &str) -> Self {
        Self {
            label: label.to_string(),
            state: CheckState::Pass,
            value: value.to_string(),
        }
    }

    pub(crate) fn fail(label: &str, value: &str) -> Self {
        Self {
            label: label.to_string(),
            state: CheckState::Fail,
            value: value.to_string(),
        }
    }

    pub(crate) fn warn(label: &str, value: &str) -> Self {
        Self {
            label: label.to_string(),
            state: CheckState::Warn,
            value: value.to_string(),
        }
    }

    pub(crate) fn info(label: &str, value: &str) -> Self {
        Self {
            label: label.to_string(),
            state: CheckState::Info,
            value: value.to_string(),
        }
    }
}

impl Problem {
    pub(crate) fn new(headline: impl Into<String>, hints: Vec<String>) -> Self {
        Self {
            headline: headline.into(),
            hints,
            fix: None,
        }
    }

    /// Attach an auto-runnable fix.
    pub fn with_fix(mut self, fix: Fix) -> Self {
        self.fix = Some(fix);
        self
    }
}

impl Fix {
    /// Build a fix from a description and an ordered list of commands.
    pub fn new(description: impl Into<String>, commands: Vec<FixCommand>) -> Self {
        Self {
            description: description.into(),
            commands,
            requires_relogin: false,
        }
    }

    /// Mark that the persistent effect needs a fresh login session.
    pub fn requires_relogin(mut self) -> Self {
        self.requires_relogin = true;
        self
    }
}

impl FixCommand {
    /// Build a `sudo`-prefixed command from a borrowed argument list.
    pub fn sudo(args: &[&str]) -> Self {
        Self {
            program: "sudo".to_string(),
            args: args.iter().map(|a| a.to_string()).collect(),
        }
    }

    /// Render the command as a single copy-pasteable line.
    pub fn display(&self) -> String {
        let mut parts = Vec::with_capacity(self.args.len() + 1);
        parts.push(self.program.as_str());
        parts.extend(self.args.iter().map(String::as_str));
        parts.join(" ")
    }
}

impl Diagnosis {
    /// Whether the host is ready to run local sandboxes.
    pub fn is_healthy(&self) -> bool {
        self.problems.is_empty()
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Return whether the local host satisfies hardware virtualization prerequisites
/// for the native `vm` runtime.
pub fn is_hardware_virt_available() -> bool {
    host_section().1.is_empty()
}

/// Diagnose runtime installation and host virtualization prerequisites.
///
/// Always returns a populated [`Diagnosis`]; problems are reported as data
/// rather than errors so callers can render the full picture before deciding
/// how to exit.
pub fn diagnose() -> Diagnosis {
    let mut sections = Vec::new();
    let mut problems = Vec::new();

    let loaded_config = BackendConfig::load();
    let (mut runtime, mut runtime_problems) = runtime_section(loaded_config);
    let msb_home = runtime
        .checks
        .iter()
        .find(|c| c.label == "MSB_HOME" && c.state == CheckState::Info)
        .map(|c| PathBuf::from(&c.value));
    let msb_bin = runtime
        .checks
        .iter()
        .find(|c| c.label == "msb" && c.state == CheckState::Pass)
        .map(|c| PathBuf::from(&c.value));
    let msb_ok = msb_bin.is_some();
    let libkrunfw_ok = runtime
        .checks
        .iter()
        .any(|c| c.label == "libkrunfw" && c.state == CheckState::Pass);
    let wasm_status = probe_wasm_runtime(msb_home.as_deref(), msb_bin.as_deref(), true);
    let wasm_ready = msb_ok && wasm_status.is_ready();

    // Insert the `wasm` worker path check right after `libkrunfw` so both
    // runtimes display their resolved files in the same place and keep their
    // status lines symmetrical below.
    let wasm_file_check = match &wasm_status {
        WasmRuntimeStatus::Ready { path, .. } => {
            Check::pass(AGENT_BACKEND_WASM, &path.display().to_string())
        }
        WasmRuntimeStatus::Unavailable { path, message } => {
            let detail = format!("{} ({message})", path.display());
            Check::warn(AGENT_BACKEND_WASM, &detail)
        }
        WasmRuntimeStatus::NotInstalled => {
            Check::info(AGENT_BACKEND_WASM, "not installed (optional)")
        }
    };
    if let Some(libkrunfw_idx) = runtime.checks.iter().position(|c| c.label == "libkrunfw") {
        runtime.checks.insert(libkrunfw_idx + 1, wasm_file_check);
    } else {
        runtime.checks.push(wasm_file_check);
    }

    // Exclusive `wasm` installs intentionally omit `libkrunfw`; do not fail
    // overall host readiness when `msb` + `wasm` are ready.
    if wasm_ready && !libkrunfw_ok {
        if let Some(check) = runtime.checks.iter_mut().find(|c| c.label == "libkrunfw") {
            *check = Check::info("libkrunfw", "not installed (optional while wasm is ready)");
        }
        runtime_problems.retain(|p| p.headline != "microsandbox runtime could not be resolved");
    }

    let vm_runtime_ok = msb_ok && libkrunfw_ok && runtime_problems.is_empty();
    sections.push(runtime);
    problems.append(&mut runtime_problems);

    let (mut host, mut host_problems) = host_section();
    let host_virt_ok = host_problems.is_empty();
    if wasm_ready && !host_virt_ok {
        for check in &mut host.checks {
            if check.state == CheckState::Fail {
                check.state = CheckState::Warn;
            }
        }
        host_problems.clear();
    }
    sections.push(host);
    problems.append(&mut host_problems);

    sections.push(backends_section(
        vm_runtime_ok && host_virt_ok,
        &wasm_status,
    ));

    Diagnosis { sections, problems }
}

/// Build the "Runtime" section: install root and resolved runtime files.
fn runtime_section(config: MicrosandboxResult<BackendConfig>) -> (Section, Vec<Problem>) {
    let sources = match config
        .and_then(|config| config.prepare_for_local_backend(Default::default()))
    {
        Ok(config) => config,
        Err(error) => {
            let unavailable = "unavailable because configuration could not be resolved".to_string();
            return runtime_section_from_results(
                None,
                Some(error.to_string()),
                None,
                Err(unavailable.clone()),
                Err(unavailable),
            );
        }
    };

    let secret_store = Some(
        sources
            .secret_store_status()
            .map(|status| status.to_string())
            .map_err(|error| error.to_string()),
    );

    let config = sources.resolved_config();
    let base = config.home();
    let msb = resolve_msb_runtime_file(config);
    let libkrunfw = resolve_libkrunfw_runtime_file(config);

    let (mut section, problems) =
        runtime_section_from_results(Some(&base), None, secret_store, msb, libkrunfw);

    // `clone=auto` is only cheap when both artifacts live on a filesystem whose native clone
    // primitive succeeds. Probe the configured home itself so bind mounts and per-directory
    // volume boundaries are represented instead of guessing from the host's filesystem type.
    if base.is_dir() {
        section.checks.push(root_clone_check(&base));
    }

    (section, problems)
}

fn runtime_section_from_results(
    base: Option<&Path>,
    config_error: Option<String>,
    secret_store: Option<Result<String, String>>,
    msb: Result<PathBuf, String>,
    libkrunfw: Result<PathBuf, String>,
) -> (Section, Vec<Problem>) {
    let home = match base {
        Some(base) => Check::info("MSB_HOME", &base.display().to_string()),
        None => Check::fail("MSB_HOME", "unavailable"),
    };
    let mut checks = vec![Check::info("Version", &format!("v{PACKAGE_VERSION}")), home];
    let mut secret_store_error = None;
    match secret_store {
        Some(Ok(detail)) => checks.push(Check::info("Secret store", &detail)),
        Some(Err(error)) => {
            checks.push(Check::fail("Secret store", "invalid"));
            secret_store_error = Some(error);
        }
        None => {}
    }
    if config_error.is_some() {
        checks.push(Check::fail("config", "invalid"));
    }
    checks.extend([
        runtime_file_check("msb", &msb),
        runtime_file_check("libkrunfw", &libkrunfw),
    ]);

    let mut problems = Vec::new();
    if let Some(error) = secret_store_error {
        let hint = format!(
            "set {SECRET_STORE_ENV_VAR} to `keyring` or `file`, \
            or unset it to use config.json or the default keyring"
        );

        problems.push(Problem::new(
            "host secret store configuration is invalid",
            vec![error, hint],
        ));
    }
    if let Some(error) = config_error {
        problems.push(Problem::new(
            "microsandbox config could not be read",
            vec![
                error,
                "fix the reported config file; managed.json must be corrected by its administrator"
                    .to_string(),
            ],
        ));
    } else if msb.is_err() || libkrunfw.is_err() {
        let mut hints = Vec::new();
        if let Err(error) = &msb {
            hints.push(format!("msb: {error}"));
        }
        if let Err(error) = &libkrunfw {
            hints.push(format!("libkrunfw: {error}"));
        }
        hints.push("libkrunfw may live beside the resolved msb binary or under ../lib".to_string());
        hints.push("standalone install: repair with msb self update".to_string());
        hints.push(
            "package-manager install: reinstall or repair the microsandbox package".to_string(),
        );

        problems.push(Problem::new(
            "microsandbox runtime could not be resolved",
            hints,
        ));
    }

    (
        Section {
            title: "Runtime".to_string(),
            checks,
        },
        problems,
    )
}

fn runtime_file_check(label: &str, result: &Result<PathBuf, String>) -> Check {
    match result {
        Ok(path) => Check::pass(label, &path.display().to_string()),
        Err(_) => Check::fail(label, "not found"),
    }
}

/// Resolve the strategy that `clone=auto` can use inside `MSB_HOME`.
fn root_clone_check(base: &Path) -> Check {
    match probe_root_clone(base) {
        Ok(FastCopyStrategy::Reflink) => Check::pass("Root clone", "reflink supported"),
        Ok(FastCopyStrategy::SparseCopy) => {
            Check::warn("Root clone", "copy fallback — reflink unavailable")
        }
        Err(error) => {
            let detail = format!("not checked — {}", concise_io_error(&error));
            Check::warn("Root clone", &detail)
        }
    }
}

/// Exercise the same portable clone implementation used by flat sandbox roots.
fn probe_root_clone(base: &Path) -> io::Result<FastCopyStrategy> {
    const PROBE_LEN: usize = 64 * 1024;

    let probe = TempfileBuilder::new()
        .prefix(".msb-doctor-clone-")
        .tempdir_in(base)?;
    let source = probe.path().join("source");
    let destination = probe.path().join("destination");

    // ReFS block clones require cluster-aligned ranges. A 64-KiB data-bearing file is accepted by
    // both of its common cluster sizes and also prevents a sparse-hole shortcut from masquerading
    // as a successful clone on other platforms.
    let mut source_file = File::create(&source)?;
    source_file.write_all(&vec![0xa5; PROBE_LEN])?;
    source_file.sync_all()?;
    drop(source_file);

    let (_, strategy) = fast_copy_with_strategy(&source, &destination)?;
    probe.close()?;
    Ok(strategy)
}

fn concise_io_error(error: &io::Error) -> &'static str {
    match error.kind() {
        io::ErrorKind::NotFound => "MSB_HOME is unavailable",
        io::ErrorKind::PermissionDenied => "permission denied",
        io::ErrorKind::StorageFull => "storage is full",
        _ => "probe failed",
    }
}

fn resolve_msb_runtime_file(config: &GlobalConfig) -> Result<PathBuf, String> {
    let path = resolve_runtime_for_backend(config, Some(AGENT_BACKEND_WASM))
        .map_err(|error| error.to_string())?
        .msb_path;
    if path.is_file() {
        Ok(path)
    } else {
        Err(format!("resolved path is not a file: {}", path.display()))
    }
}

fn resolve_libkrunfw_runtime_file(config: &GlobalConfig) -> Result<PathBuf, String> {
    resolve_runtime_for_backend(config, Some(AGENT_BACKEND_VM))
        .map(|runtime| runtime.libkrunfw_path)
        .map_err(|error| error.to_string())
}

fn backends_section(vm_ready: bool, wasm_status: &WasmRuntimeStatus) -> Section {
    let vm_check = if vm_ready {
        Check::pass("vm runtime", "ready")
    } else {
        Check::warn("vm runtime", "unavailable (see host/runtime diagnostics)")
    };
    let wasm_check = check_from_wasm_status(wasm_status);

    Section {
        title: "Runtimes".to_string(),
        checks: vec![vm_check, wasm_check],
    }
}

fn check_from_wasm_status(status: &WasmRuntimeStatus) -> Check {
    const LABEL: &str = "wasm runtime";
    match status {
        WasmRuntimeStatus::Ready {
            kind: WasmWorkerKind::Standalone,
            ..
        } => Check::pass(LABEL, "ready (standalone)"),
        WasmRuntimeStatus::Ready {
            kind: WasmWorkerKind::NodeBundle { node_version },
            ..
        } => {
            let detail = format!("ready (node {node_version})");
            Check::pass(LABEL, &detail)
        }
        WasmRuntimeStatus::Unavailable { message, .. } => {
            let detail = format!("unavailable ({message})");
            Check::warn(LABEL, &detail)
        }
        WasmRuntimeStatus::NotInstalled => Check::info(LABEL, "not installed (optional)"),
    }
}

#[cfg(test)]
fn diagnose_wasm_backend(msb_home: Option<&Path>, msb_bin: Option<&Path>) -> Check {
    check_from_wasm_status(&probe_wasm_runtime(msb_home, msb_bin, true))
}

/// Build the platform-specific "Host" section.
fn host_section() -> (Section, Vec<Problem>) {
    #[cfg(target_os = "linux")]
    {
        super::linux::host_section()
    }
    #[cfg(target_os = "macos")]
    {
        super::macos::host_section()
    }
    #[cfg(target_os = "windows")]
    {
        super::windows::host_section()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        unsupported_host_section()
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn unsupported_host_section() -> (Section, Vec<Problem>) {
    let label = format!("{} {}", std::env::consts::OS, std::env::consts::ARCH);
    (
        Section {
            title: "Host".to_string(),
            checks: vec![Check::fail("Platform", &label)],
        },
        vec![Problem::new(
            "this platform is not supported for local sandboxes",
            vec!["local execution is supported on Linux, macOS (arm64), and Windows".to_string()],
        )],
    )
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
#[path = "host_tests.rs"]
mod tests;
