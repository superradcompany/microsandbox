//! Cross-platform host readiness diagnosis backing `msb doctor`.
//!
//! The SDK owns the *facts*: which runtime files exist and whether the host
//! can run local sandboxes. Rendering (colors, glyphs, hint formatting) lives
//! in the CLI so this layer stays presentation-agnostic.

use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use microsandbox_utils::copy::{FastCopyStrategy, fast_copy_with_strategy};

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
/// Every command here is expected to be idempotent and reversible; `msb doctor
/// --fix` runs them after an explicit confirmation.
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

/// How the local `wasm` worker is packaged on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WasmWorkerKind {
    /// Standalone single-executable binary (`msb-wasm-worker` / `msb-wasm-worker.exe`).
    Standalone,
    /// Lean JavaScript + Wasm bundle (`runner.mjs` + `unkernel*.wasm`) backed by local Node.js >= 24.
    NodeBundle {
        /// Detected Node.js version string (e.g. `"v24.11.0"`).
        node_version: String,
    },
}

/// Probe result for the local `wasm` runtime installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WasmRuntimeStatus {
    /// Ready to launch `wasm` sandboxes.
    Ready {
        /// Resolved worker executable or `runner.mjs` path.
        path: PathBuf,
        /// Packaging mode.
        kind: WasmWorkerKind,
    },
    /// Installed (or explicitly configured), but missing a prerequisite (e.g. Node.js >= 24).
    Unavailable {
        /// Path that was found or configured.
        path: PathBuf,
        /// Human-readable reason it cannot run yet.
        reason: String,
    },
    /// Not installed on this host.
    NotInstalled,
}

impl WasmRuntimeStatus {
    /// Return true when `wasm` is ready to run sandboxes.
    pub fn is_ready(&self) -> bool {
        matches!(self, Self::Ready { .. })
    }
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
/// for the default `libkrun` backend.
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
    let unkernel_status = probe_wasm_runtime(msb_home.as_deref(), msb_bin.as_deref(), true);
    let unkernel_ready = msb_ok && unkernel_status.is_ready();

    // Insert the `unkernel` file/worker path check right after `libkrunfw` so both
    // runtimes display their resolved files in the same place and keep their status
    // lines symmetrical below.
    let unkernel_file_check = match &unkernel_status {
        WasmRuntimeStatus::Ready { path, .. } => Check::pass("wasm", &path.display().to_string()),
        WasmRuntimeStatus::Unavailable { path, reason } => {
            Check::warn("wasm", &format!("{} ({reason})", path.display()))
        }
        WasmRuntimeStatus::NotInstalled => Check::info(
            "wasm",
            "not installed (optional; run `msb self runtime install wasm`)",
        ),
    };
    if let Some(libkrunfw_idx) = runtime.checks.iter().position(|c| c.label == "libkrunfw") {
        runtime
            .checks
            .insert(libkrunfw_idx + 1, unkernel_file_check);
    } else {
        runtime.checks.push(unkernel_file_check);
    }

    // Exclusive `unkernel` installs intentionally omit `libkrunfw`; do not fail
    // overall host readiness when `msb` + `unkernel` are ready.
    if unkernel_ready && !libkrunfw_ok {
        if let Some(check) = runtime.checks.iter_mut().find(|c| c.label == "libkrunfw") {
            *check = Check::info(
                "libkrunfw",
                "not installed (optional while wasm is ready; run `msb self runtime install vm`)",
            );
        }
        runtime_problems.retain(|p| p.headline != "microsandbox runtime could not be resolved");
    }

    let libkrun_runtime_ok = msb_ok && libkrunfw_ok && runtime_problems.is_empty();
    sections.push(runtime);
    problems.append(&mut runtime_problems);

    let (mut host, mut host_problems) = host_section();
    let host_virt_ok = host_problems.is_empty();
    if unkernel_ready && !host_virt_ok {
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
        libkrun_runtime_ok && host_virt_ok,
        &unkernel_status,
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
        Err(error) => Check::warn(
            "Root clone",
            &format!("not checked — {}", concise_io_error(&error)),
        ),
    }
}

/// Exercise the same portable clone implementation used by flat sandbox roots.
fn probe_root_clone(base: &Path) -> io::Result<FastCopyStrategy> {
    const PROBE_LEN: usize = 64 * 1024;

    let probe = tempfile::Builder::new()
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
    let path =
        super::resolve_runtime_for_backend(config, Some(microsandbox_protocol::AGENT_BACKEND_WASM))
            .map_err(|error| error.to_string())?
            .msb_path;
    if path.is_file() {
        Ok(path)
    } else {
        Err(format!("resolved path is not a file: {}", path.display()))
    }
}

fn resolve_libkrunfw_runtime_file(config: &GlobalConfig) -> Result<PathBuf, String> {
    super::resolve_runtime_for_backend(config, Some(microsandbox_protocol::AGENT_BACKEND_VM))
        .map(|runtime| runtime.libkrunfw_path)
        .map_err(|error| error.to_string())
}

fn backends_section(libkrun_ready: bool, unkernel_status: &WasmRuntimeStatus) -> Section {
    let libkrun_check = if libkrun_ready {
        Check::pass("vm runtime", "ready")
    } else {
        Check::warn(
            "vm runtime",
            "unavailable (see host/runtime diagnostics; install with `msb self runtime install vm`)",
        )
    };
    let unkernel_check = check_from_unkernel_status(unkernel_status);

    Section {
        title: "Runtimes".to_string(),
        checks: vec![libkrun_check, unkernel_check],
    }
}

fn check_from_unkernel_status(status: &WasmRuntimeStatus) -> Check {
    const LABEL: &str = "wasm runtime";
    match status {
        WasmRuntimeStatus::Ready {
            kind: WasmWorkerKind::Standalone,
            ..
        } => Check::pass(LABEL, "ready (standalone)"),
        WasmRuntimeStatus::Ready {
            kind: WasmWorkerKind::NodeBundle { node_version },
            ..
        } => Check::pass(LABEL, &format!("ready (node {node_version})")),
        WasmRuntimeStatus::Unavailable { reason, .. } => {
            Check::warn(LABEL, &format!("unavailable ({reason})"))
        }
        WasmRuntimeStatus::NotInstalled => Check::info(
            LABEL,
            "not installed (optional; run `msb self runtime install wasm`)",
        ),
    }
}

/// Probe `wasm` worker availability using the same search order as
/// `UnkernelBackend::resolve_worker_launcher`.
///
/// Set `include_dev_fallback` to `false` when checking whether `wasm` is
/// explicitly installed for zero-config auto-selection.
pub fn probe_wasm_runtime(
    msb_home: Option<&Path>,
    msb_bin: Option<&Path>,
    include_dev_fallback: bool,
) -> WasmRuntimeStatus {
    if let Ok(explicit_bin) = std::env::var("MSB_WASM_BIN")
        && !explicit_bin.trim().is_empty()
    {
        let path = PathBuf::from(explicit_bin.trim());
        return if path.is_file() {
            WasmRuntimeStatus::Ready {
                path,
                kind: WasmWorkerKind::Standalone,
            }
        } else {
            WasmRuntimeStatus::Unavailable {
                path,
                reason: "MSB_WASM_BIN not found".to_string(),
            }
        };
    }

    if let Ok(explicit_runner) = std::env::var("MSB_WASM_RUNNER")
        && !explicit_runner.trim().is_empty()
    {
        let path = PathBuf::from(explicit_runner.trim());
        return if path.is_file() {
            probe_unkernel_script(&path)
        } else {
            WasmRuntimeStatus::Unavailable {
                path,
                reason: "MSB_WASM_RUNNER not found".to_string(),
            }
        };
    }

    let worker_bin_name = if cfg!(windows) {
        "msb-wasm-worker.exe"
    } else {
        "msb-wasm-worker"
    };

    let exe_dir = msb_bin
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .or_else(|| {
            include_dev_fallback
                .then(|| {
                    std::env::current_exe()
                        .ok()
                        .and_then(|p| p.parent().map(Path::to_path_buf))
                })
                .flatten()
        });

    if let Some(dir) = exe_dir {
        let adjacent_bin = dir.join(worker_bin_name);
        if adjacent_bin.is_file() {
            return WasmRuntimeStatus::Ready {
                path: adjacent_bin,
                kind: WasmWorkerKind::Standalone,
            };
        }
        let adjacent_script = dir.join("wasm").join("runner.mjs");
        if adjacent_script.is_file() {
            return probe_unkernel_script(&adjacent_script);
        }
    }

    if let Some(home) = msb_home {
        let home_bin = home.join("wasm").join(worker_bin_name);
        if home_bin.is_file() {
            return WasmRuntimeStatus::Ready {
                path: home_bin,
                kind: WasmWorkerKind::Standalone,
            };
        }
        let home_script = home.join("wasm").join("runner.mjs");
        if home_script.is_file() {
            return probe_unkernel_script(&home_script);
        }
    }

    if include_dev_fallback {
        let dev_script = PathBuf::from("scripts/smoke/unkernel/runner.mjs");
        if dev_script.is_file() {
            return probe_unkernel_script(&dev_script);
        }
    }

    WasmRuntimeStatus::NotInstalled
}

/// Probe the configured/default `node` executable and return `(major, raw_version)`.
pub fn probe_default_node_version() -> Result<(u32, String), String> {
    let node = std::env::var("MSB_WASM_NODE")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "node".to_string());
    probe_node_version(&node)
}

fn probe_unkernel_script(script: &Path) -> WasmRuntimeStatus {
    match probe_default_node_version() {
        Ok((major, version)) if major >= 24 => WasmRuntimeStatus::Ready {
            path: script.to_path_buf(),
            kind: WasmWorkerKind::NodeBundle {
                node_version: version,
            },
        },
        Ok((_, version)) => WasmRuntimeStatus::Unavailable {
            path: script.to_path_buf(),
            reason: format!("node {version} found; requires Node.js >= 24"),
        },
        Err(reason) => WasmRuntimeStatus::Unavailable {
            path: script.to_path_buf(),
            reason: format!("Node.js >= 24 unavailable: {reason}"),
        },
    }
}

#[cfg(test)]
fn diagnose_unkernel_backend(msb_home: Option<&Path>, msb_bin: Option<&Path>) -> Check {
    check_from_unkernel_status(&probe_wasm_runtime(msb_home, msb_bin, true))
}

fn probe_node_version(node: &str) -> Result<(u32, String), String> {
    let output = Command::new(node)
        .arg("--version")
        .output()
        .map_err(|err| err.to_string())?;
    if !output.status.success() {
        return Err(format!("exited with {}", output.status));
    }
    let version = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let major = version
        .trim_start_matches('v')
        .split('.')
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or_else(|| format!("unrecognized version '{version}'"))?;
    Ok((major, version))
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
mod tests {
    use std::{env, fs};

    use serde_json::json;

    use super::*;

    #[test]
    fn runtime_section_uses_managed_paths_and_reports_config_errors() {
        let _env_guard = crate::test_support::lock_env();
        let dir = tempfile::tempdir().unwrap();
        let user = dir.path().join("config.json");
        let managed = dir.path().join("managed.json");
        let msb = dir.path().join("msb");
        let libkrunfw = dir.path().join("libkrunfw");
        std::fs::write(&msb, "").unwrap();
        std::fs::write(&libkrunfw, "").unwrap();
        let previous =
            ["MSB_PATH", "MSB_LIBKRUNFW_PATH"].map(|name| (name, std::env::var_os(name)));
        let _restore = scopeguard::guard(previous, |previous| {
            for (name, value) in previous {
                // SAFETY: the shared environment lock remains held during restoration.
                unsafe {
                    match value {
                        Some(value) => std::env::set_var(name, value),
                        None => std::env::remove_var(name),
                    }
                }
            }
        });
        let user_config = serde_json::json!({
            "home": dir.path(),
            "paths": {"msb": "/user/msb", "libkrunfw": "/user/libkrunfw"}
        });
        std::fs::write(&user, user_config.to_string()).unwrap();
        for with_managed in [false, true] {
            let (env_msb, env_libkrunfw) = if with_managed {
                (Path::new("/env/msb"), Path::new("/env/libkrunfw"))
            } else {
                (msb.as_path(), libkrunfw.as_path())
            };
            // SAFETY: environment-dependent SDK tests hold the shared lock.
            unsafe {
                std::env::set_var("MSB_PATH", env_msb);
                std::env::set_var("MSB_LIBKRUNFW_PATH", env_libkrunfw);
            }
            if with_managed {
                let policy = serde_json::json!({"overrides": {
                    "paths": {"msb": msb, "libkrunfw": libkrunfw}
                }});
                std::fs::write(&managed, policy.to_string()).unwrap();
            }
            let (section, problems) =
                runtime_section(BackendConfig::load_from(&user, Some(&managed)));
            for (label, expected) in [("msb", &msb), ("libkrunfw", &libkrunfw)] {
                let check = section
                    .checks
                    .iter()
                    .find(|check| check.label == label)
                    .unwrap();
                assert_eq!(check.state, CheckState::Pass);
                assert_eq!(check.value, expected.display().to_string());
            }
            assert!(problems.is_empty());
        }
        for invalid in [&managed, &user] {
            std::fs::write(&user, user_config.to_string()).unwrap();
            std::fs::write(&managed, "{}").unwrap();
            std::fs::write(invalid, "invalid").unwrap();
            let (section, problems) =
                runtime_section(BackendConfig::load_from(&user, Some(&managed)));
            assert!(!problems.is_empty());
            assert!(
                section
                    .checks
                    .iter()
                    .any(|check| check.label == "config" && check.state == CheckState::Fail)
            );
            assert!(
                section
                    .checks
                    .iter()
                    .filter(|check| ["msb", "libkrunfw"].contains(&check.label.as_str()))
                    .all(|check| check.state == CheckState::Fail)
            );
        }
    }

    #[test]
    fn root_clone_probe_cleans_up_its_temporary_files() {
        let base = tempfile::tempdir().unwrap();

        let strategy = probe_root_clone(base.path()).unwrap();

        assert!(matches!(
            strategy,
            FastCopyStrategy::Reflink | FastCopyStrategy::SparseCopy
        ));
        assert_eq!(std::fs::read_dir(base.path()).unwrap().count(), 0);
    }

    #[test]
    fn runtime_section_accepts_resolved_side_by_side_runtime() {
        let dir = PathBuf::from("C:/Tools/microsandbox");
        let msb = dir.join(microsandbox_utils::msb_binary_filename("windows"));
        let libkrunfw = dir.join(microsandbox_utils::libkrunfw_filename("windows"));

        let (section, problems) = runtime_section_from_results(
            Some(Path::new("C:/Users/me/.microsandbox")),
            None,
            Some(Ok("keyring (default)".to_string())),
            Ok(msb.clone()),
            Ok(libkrunfw.clone()),
        );

        assert!(problems.is_empty());
        assert_eq!(section.checks[0].label, "Version");
        assert_eq!(section.checks[0].value, format!("v{PACKAGE_VERSION}"));
        assert_eq!(section.checks[1].label, "MSB_HOME");
        assert_eq!(section.checks[2].label, "Secret store");
        assert_eq!(section.checks[2].state, CheckState::Info);
        assert_eq!(section.checks[2].value, "keyring (default)");
        assert_eq!(section.checks[3].state, CheckState::Pass);
        assert_eq!(section.checks[3].value, msb.display().to_string());
        assert_eq!(section.checks[4].state, CheckState::Pass);
        assert_eq!(section.checks[4].value, libkrunfw.display().to_string());
    }

    #[test]
    fn runtime_section_reports_resolution_errors() {
        let (section, problems) = runtime_section_from_results(
            Some(Path::new("/home/me/.microsandbox")),
            None,
            Some(Ok("keyring (default)".to_string())),
            Err("resolved path is not a file: /tmp/msb".to_string()),
            Err("searched: /tmp/libkrunfw.so.5.6.1".to_string()),
        );

        assert_eq!(section.checks[3].state, CheckState::Fail);
        assert_eq!(section.checks[4].state, CheckState::Fail);
        assert_eq!(problems.len(), 1);
        assert!(problems[0].hints[0].contains("/tmp/msb"));
        assert!(problems[0].hints[1].contains("/tmp/libkrunfw.so.5.6.1"));
    }

    #[test]
    fn runtime_section_reports_config_errors() {
        let (section, problems) = runtime_section_from_results(
            Some(Path::new("/home/me/.microsandbox")),
            Some("failed to parse config `/home/me/.microsandbox/config.json`".to_string()),
            None,
            Ok(PathBuf::from("/usr/bin/msb")),
            Ok(PathBuf::from("/usr/lib/libkrunfw.so.5.6.1")),
        );

        assert_eq!(section.checks[2].label, "config");
        assert_eq!(section.checks[2].state, CheckState::Fail);
        assert_eq!(problems.len(), 1);
        assert_eq!(
            problems[0].headline,
            "microsandbox config could not be read"
        );
    }

    #[test]
    fn diagnose_unkernel_backend_detects_standalone_and_home_layouts() {
        let _env_guard = crate::test_support::lock_env();
        let previous = ["MSB_WASM_BIN", "MSB_WASM_RUNNER", "MSB_WASM_NODE"]
            .map(|name| (name, std::env::var_os(name)));
        let _restore = scopeguard::guard(previous, |previous| {
            for (name, value) in previous {
                // SAFETY: shared environment lock is held by `_env_guard`.
                unsafe {
                    match value {
                        Some(value) => std::env::set_var(name, value),
                        None => std::env::remove_var(name),
                    }
                }
            }
        });
        // SAFETY: shared environment lock is held by `_env_guard`.
        unsafe {
            std::env::remove_var("MSB_WASM_BIN");
            std::env::remove_var("MSB_WASM_RUNNER");
        }

        let dir = tempfile::tempdir().unwrap();
        let home_bin = dir.path().join("wasm").join(if cfg!(windows) {
            "msb-wasm-worker.exe"
        } else {
            "msb-wasm-worker"
        });
        std::fs::create_dir_all(home_bin.parent().unwrap()).unwrap();
        std::fs::write(&home_bin, "").unwrap();

        let status = probe_wasm_runtime(Some(dir.path()), None, true);
        assert_eq!(
            status,
            WasmRuntimeStatus::Ready {
                path: home_bin.clone(),
                kind: WasmWorkerKind::Standalone,
            }
        );
        let check = diagnose_unkernel_backend(Some(dir.path()), None);
        assert_eq!(check.state, CheckState::Pass);
        assert_eq!(check.label, "wasm runtime");
        assert_eq!(check.value, "ready (standalone)");
    }

    #[test]
    fn probe_wasm_runtime_without_dev_fallback_ignores_empty_home() {
        let _env_guard = crate::test_support::lock_env();
        let previous = ["MSB_WASM_BIN", "MSB_WASM_RUNNER", "MSB_WASM_NODE"]
            .map(|name| (name, std::env::var_os(name)));
        let _restore = scopeguard::guard(previous, |previous| {
            for (name, value) in previous {
                // SAFETY: shared environment lock is held by `_env_guard`.
                unsafe {
                    match value {
                        Some(value) => std::env::set_var(name, value),
                        None => std::env::remove_var(name),
                    }
                }
            }
        });
        // SAFETY: shared environment lock is held by `_env_guard`.
        unsafe {
            std::env::remove_var("MSB_WASM_BIN");
            std::env::remove_var("MSB_WASM_RUNNER");
        }

        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            probe_wasm_runtime(Some(dir.path()), None, false),
            WasmRuntimeStatus::NotInstalled
        );
    }

    #[test]
    fn runtime_section_reports_secret_store_source_and_invalid_env() {
        let _env_guard = crate::test_support::lock_env();
        let previous = [SECRET_STORE_ENV_VAR, "MSB_PATH", "MSB_LIBKRUNFW_PATH"]
            .map(|name| (name, env::var_os(name)));
        let _restore = scopeguard::guard(previous, |previous| {
            for (name, value) in previous {
                // SAFETY: the shared environment lock remains held during restoration.
                unsafe {
                    match value {
                        Some(value) => env::set_var(name, value),
                        None => env::remove_var(name),
                    }
                }
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let user = dir.path().join("config.json");
        let managed = dir.path().join("managed.json");
        let msb = dir.path().join("msb");
        let libkrunfw = dir.path().join("libkrunfw");
        fs::write(&msb, "").unwrap();
        fs::write(&libkrunfw, "").unwrap();
        // SAFETY: environment-dependent SDK tests hold the shared lock.
        unsafe {
            env::remove_var(SECRET_STORE_ENV_VAR);
            env::set_var("MSB_PATH", &msb);
            env::set_var("MSB_LIBKRUNFW_PATH", &libkrunfw);
        }

        // User config selects file mode.
        fs::write(
            &user,
            json!({
                "home": dir.path(),
                "secrets": {"store": "file"}
            })
            .to_string(),
        )
        .unwrap();
        let (section, problems) = runtime_section(BackendConfig::load_from(&user, Some(&managed)));
        assert!(problems.is_empty());
        let check = section
            .checks
            .iter()
            .find(|check| check.label == "Secret store")
            .unwrap();
        assert_eq!(check.state, CheckState::Info);
        assert_eq!(check.value, "file (config.json)");

        // Managed policy overrides user config and env.
        // SAFETY: environment-dependent SDK tests hold the shared lock.
        unsafe { env::set_var(SECRET_STORE_ENV_VAR, "file") };
        fs::write(&managed, r#"{"overrides":{"secrets":{"store":"keyring"}}}"#).unwrap();
        let (section, problems) = runtime_section(BackendConfig::load_from(&user, Some(&managed)));
        assert!(problems.is_empty());
        let check = section
            .checks
            .iter()
            .find(|check| check.label == "Secret store")
            .unwrap();
        assert_eq!(check.state, CheckState::Info);
        assert_eq!(check.value, "keyring (managed.json)");

        // Invalid MSB_SECRET_STORE surfaces as a failing check and problem.
        // SAFETY: environment-dependent SDK tests hold the shared lock.
        unsafe { env::set_var(SECRET_STORE_ENV_VAR, "plaintext") };
        let (section, problems) = runtime_section(BackendConfig::load_from(&user, Some(&managed)));
        let check = section
            .checks
            .iter()
            .find(|check| check.label == "Secret store")
            .unwrap();
        assert_eq!(check.state, CheckState::Fail);
        assert!(
            problems
                .iter()
                .any(|problem| problem.headline.contains("secret store"))
        );
    }
}
