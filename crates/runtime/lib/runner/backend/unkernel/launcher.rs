//! Host worker discovery, capability probing, and static `aarch64` `agentd` resolution.

use std::env;
use std::fmt;
use std::fs;
use std::io::{self, Read as _, Write as _};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(target_os = "linux")]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc as std_mpsc;
use std::thread;
use std::time::{Duration, Instant};

use microsandbox_utils::private_file;

use super::spec::UnkernelLaunchSpec;
use crate::{RuntimeError, RuntimeResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Maximum wall-clock duration allowed for `msb-wasm-worker --capabilities`.
const WORKER_CAPABILITY_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum stdout bytes accepted from `msb-wasm-worker --capabilities`.
const WORKER_CAPABILITY_PROBE_MAX_BYTES: u64 = 16 * 1024;

/// Environment override pointing to a standalone bundled wasm worker executable
/// (for example a Node SEA or Bun single-file executable requiring no external Node).
pub const ENV_UNKERNEL_BIN: &str = "MSB_WASM_BIN";

/// Environment override pointing to the wasm Node runner script (`runner.mjs`).
pub const ENV_UNKERNEL_RUNNER: &str = "MSB_WASM_RUNNER";

/// Environment override selecting the Node.js executable (>= 24) for the wasm worker.
pub const ENV_UNKERNEL_NODE: &str = "MSB_WASM_NODE";

/// Environment override pointing to a static `aarch64-unknown-linux-musl` `agentd` binary.
pub const ENV_UNKERNEL_AGENTD: &str = "MSB_AGENTD_BIN";

/// ELF `e_machine` constant for AArch64 (`EM_AARCH64`).
const ELF_MACHINE_AARCH64: u16 = 183;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Resolved host launcher for the out-of-process wasm worker.
///
/// Gives operators full control over execution: a standalone bundled executable
/// (`MSB_WASM_BIN` or adjacent `msb-wasm-worker`) with zero Node dependency,
/// or a Node.js (>= 24) script (`MSB_WASM_RUNNER`, bundled `wasm/runner.mjs`,
/// or the repo development runner).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnkernelWorkerLauncher {
    /// Standalone executable invoked directly as `<bin> <spec_path>`.
    StandaloneBinary(PathBuf),

    /// Node.js script invoked as `<node> <script> <spec_path>`.
    NodeScript {
        /// Node.js executable name or path (`MSB_WASM_NODE` or `"node"`).
        node: String,

        /// Path to `runner.mjs`.
        script: PathBuf,
    },
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl UnkernelWorkerLauncher {
    fn command(&self) -> Command {
        match self {
            Self::StandaloneBinary(bin) => Command::new(bin),
            Self::NodeScript { node, script } => {
                let mut command = Command::new(node);
                command.arg(script);
                command
            }
        }
    }

    /// Check only the contracts used by this launch, before activating the worker.
    pub(crate) fn require_capabilities(&self, spec: &UnkernelLaunchSpec) -> RuntimeResult<()> {
        self.require_capabilities_with_timeout(spec, WORKER_CAPABILITY_PROBE_TIMEOUT)
    }

    pub(crate) fn require_capabilities_with_timeout(
        &self,
        spec: &UnkernelLaunchSpec,
        timeout: Duration,
    ) -> RuntimeResult<()> {
        let required = [
            ("p9_state_restore", spec.restore_snapshot.is_some()),
            (
                "verified_restore_memory",
                spec.restore_memory_bytes.is_some() || spec.restore_memory_sha256.is_some(),
            ),
            ("managed_disk_identity", !spec.disk_identities.is_empty()),
            (
                "unavailable_block_device",
                spec.disks.iter().any(|disk| disk.unavailable),
            ),
        ];
        if !required.iter().any(|(_, needed)| *needed) {
            return Ok(());
        }

        let incompatible = |reason: &str| {
            RuntimeError::Custom(format!(
                "incompatible wasm worker ({reason}); upgrade or reinstall the wasm runtime component"
            ))
        };
        let stdout = self
            .run_capabilities_probe(timeout)
            .map_err(|reason| incompatible(&reason))?;
        let capabilities: serde_json::Value = serde_json::from_slice(&stdout)
            .map_err(|_| incompatible("invalid --capabilities response"))?;
        for (name, needed) in required {
            if needed && capabilities.get(name).and_then(serde_json::Value::as_bool) != Some(true) {
                return Err(incompatible(&format!("missing {name}")));
            }
        }
        Ok(())
    }

    fn run_capabilities_probe(&self, timeout: Duration) -> Result<Vec<u8>, String> {
        let mut child = self
            .command()
            .arg("--capabilities")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|err| format!("--capabilities failed: {err}"))?;
        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err("--capabilities stdout unavailable".into());
        };
        let (tx, rx) = std_mpsc::channel();
        let exceeded = Arc::new(AtomicBool::new(false));
        let cancel = Arc::new(AtomicBool::new(false));
        let exceeded_flag = Arc::clone(&exceeded);
        let cancel_flag = Arc::clone(&cancel);
        let reader = thread::spawn(move || {
            let res = read_probe_stdout(stdout, &exceeded_flag, &cancel_flag);
            let _ = tx.send(res);
        });

        let finish_reader = |cancel: &AtomicBool, reader: thread::JoinHandle<()>| {
            cancel.store(true, Ordering::Release);
            #[cfg(unix)]
            let _ = reader.join();
            #[cfg(not(unix))]
            drop(reader);
        };

        let deadline = Instant::now() + timeout;
        let status = loop {
            if exceeded.load(Ordering::Acquire) {
                let _ = child.kill();
                let _ = child.wait();
                finish_reader(&cancel, reader);
                return Err("--capabilities output exceeds limit".into());
            }
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        finish_reader(&cancel, reader);
                        return Err("--capabilities timed out".into());
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    finish_reader(&cancel, reader);
                    return Err(format!("--capabilities wait failed: {err}"));
                }
            }
        };

        let remaining = deadline.saturating_duration_since(Instant::now());
        let bytes = match rx.recv_timeout(remaining) {
            Ok(Ok(bytes)) => {
                let _ = reader.join();
                bytes
            }
            Ok(Err(err)) => {
                let _ = reader.join();
                return Err(format!("--capabilities read failed: {err}"));
            }
            Err(std_mpsc::RecvTimeoutError::Timeout) => {
                finish_reader(&cancel, reader);
                return Err("--capabilities timed out".into());
            }
            Err(std_mpsc::RecvTimeoutError::Disconnected) => {
                finish_reader(&cancel, reader);
                return Err("--capabilities reader failed".into());
            }
        };
        if bytes.len() as u64 > WORKER_CAPABILITY_PROBE_MAX_BYTES {
            return Err("--capabilities output exceeds limit".into());
        }
        if !status.success() {
            return Err("--capabilities failed".into());
        }
        Ok(bytes)
    }

    /// Spawn the resolved worker process for `spec_path`.
    pub fn spawn(&self, spec_path: &Path) -> RuntimeResult<Child> {
        let mut command = self.command();
        command.arg(spec_path).stdin(Stdio::null());
        #[cfg(target_os = "linux")]
        {
            // SAFETY: `getpid` is always safe to call.
            let parent_pid = unsafe { libc::getpid() };
            // SAFETY: only async-signal-safe syscalls are invoked in `pre_exec`.
            unsafe {
                command.pre_exec(move || {
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::getppid() != parent_pid {
                        libc::_exit(1);
                    }
                    Ok(())
                });
            }
        }
        command.spawn().map_err(|err| {
            RuntimeError::Custom(format!("failed to launch wasm worker ({self}): {err}"))
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl fmt::Display for UnkernelWorkerLauncher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StandaloneBinary(bin) => write!(f, "{}", bin.display()),
            Self::NodeScript { node, script } => write!(f, "{node} {}", script.display()),
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Resolve the host worker launcher according to operator preference:
///
/// 1. `MSB_WASM_BIN` (standalone bundled executable)
/// 2. `MSB_WASM_RUNNER` (explicit Node.js `runner.mjs` script)
/// 3. Bundled alongside the current `msb` executable (`msb-wasm-worker` or `wasm/runner.mjs`)
/// 4. Installed under `msb_home` (`wasm/msb-wasm-worker` or `wasm/runner.mjs`)
/// 5. Repo development fallback (`scripts/smoke/unkernel/runner.mjs`)
pub(crate) fn resolve_worker_launcher(
    msb_home: Option<&Path>,
) -> RuntimeResult<UnkernelWorkerLauncher> {
    let node = resolved_node_executable();

    if let Ok(explicit_bin) = env::var(ENV_UNKERNEL_BIN)
        && !explicit_bin.trim().is_empty()
    {
        let path = PathBuf::from(explicit_bin);
        if path.is_file() {
            return Ok(UnkernelWorkerLauncher::StandaloneBinary(path));
        }
        return Err(RuntimeError::Custom(format!(
            "{ENV_UNKERNEL_BIN} does not point to an existing file: {}",
            path.display()
        )));
    }

    if let Ok(explicit_runner) = env::var(ENV_UNKERNEL_RUNNER)
        && !explicit_runner.trim().is_empty()
    {
        let path = PathBuf::from(explicit_runner);
        if path.is_file() {
            return Ok(UnkernelWorkerLauncher::NodeScript { node, script: path });
        }
        return Err(RuntimeError::Custom(format!(
            "{ENV_UNKERNEL_RUNNER} does not point to an existing file: {}",
            path.display()
        )));
    }

    let worker_bin_name = if cfg!(windows) {
        "msb-wasm-worker.exe"
    } else {
        "msb-wasm-worker"
    };

    if let Ok(exe) = env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        let adjacent_bin = exe_dir.join(worker_bin_name);
        if adjacent_bin.is_file() {
            return Ok(UnkernelWorkerLauncher::StandaloneBinary(adjacent_bin));
        }
        let adjacent_script = exe_dir.join("wasm").join("runner.mjs");
        if adjacent_script.is_file() {
            return Ok(UnkernelWorkerLauncher::NodeScript {
                node,
                script: adjacent_script,
            });
        }
    }

    if let Some(home) = msb_home {
        let home_bin = home.join("wasm").join(worker_bin_name);
        if home_bin.is_file() {
            return Ok(UnkernelWorkerLauncher::StandaloneBinary(home_bin));
        }
        let home_script = home.join("wasm").join("runner.mjs");
        if home_script.is_file() {
            return Ok(UnkernelWorkerLauncher::NodeScript {
                node,
                script: home_script,
            });
        }
    }

    let dev_fallback = PathBuf::from("scripts/smoke/unkernel/runner.mjs");
    if dev_fallback.is_file() {
        return Ok(UnkernelWorkerLauncher::NodeScript {
            node,
            script: dev_fallback,
        });
    }

    Err(RuntimeError::Custom(format!(
        "wasm worker not found; install the wasm runtime component or set {ENV_UNKERNEL_BIN} or {ENV_UNKERNEL_RUNNER}"
    )))
}

/// Resolve the `unkernel` Node runner script (`runner.mjs`) path.
pub(crate) fn resolve_runner_script() -> RuntimeResult<PathBuf> {
    match resolve_worker_launcher(None)? {
        UnkernelWorkerLauncher::NodeScript { script, .. } => Ok(script),
        UnkernelWorkerLauncher::StandaloneBinary(bin) => Ok(bin),
    }
}

/// Spawn the `unkernel` Node host worker for `spec_path` and return its child handle.
pub(crate) fn spawn_worker(runner_script: &Path, spec_path: &Path) -> RuntimeResult<Child> {
    UnkernelWorkerLauncher::NodeScript {
        node: resolved_node_executable(),
        script: runner_script.to_path_buf(),
    }
    .spawn(spec_path)
}

/// Spawn the `unkernel` Node host worker for `spec_path` and wait for it to exit.
pub(crate) fn run_worker(runner_script: &Path, spec_path: &Path) -> RuntimeResult<ExitStatus> {
    let mut child = spawn_worker(runner_script, spec_path)?;
    child.wait().map_err(|err| {
        RuntimeError::Custom(format!(
            "failed waiting for wasm worker ({}): {err}",
            runner_script.display()
        ))
    })
}

/// Resolve a static `aarch64` `agentd` binary for `unkernel`, verifying its ELF machine header.
///
/// Search order:
/// 1. `MSB_AGENTD_BIN` explicit override
/// 2. Embedded `agentd` when compiled for an `aarch64` host
/// 3. `agentd-aarch64` sibling next to the resolved worker (`MSB_WASM_BIN` / `MSB_WASM_RUNNER`)
/// 4. `<msb-exe-dir>/wasm/agentd-aarch64` and `$MSB_HOME/wasm/agentd-aarch64`
/// 5. Repo development fallback (`build/agentd` if `aarch64`)
pub(crate) fn resolve_agentd_bin(staging_dir: &Path) -> RuntimeResult<PathBuf> {
    if let Ok(explicit) = env::var(ENV_UNKERNEL_AGENTD)
        && !explicit.trim().is_empty()
    {
        let path = PathBuf::from(explicit);
        verify_aarch64_elf(&path)?;
        return Ok(path);
    }

    if let Some(payload) = microsandbox_filesystem::agentd::embedded_agentd_payload() {
        let embedded = payload.as_bytes();
        if !embedded.is_empty() && is_aarch64_elf(embedded) {
            let path = staging_dir.join("agentd-aarch64");
            stage_private_executable(&path, embedded).map_err(|err| {
                RuntimeError::Custom(format!(
                    "failed to stage embedded aarch64 agentd at {}: {err}",
                    path.display()
                ))
            })?;
            return Ok(path);
        }
    }

    let mut candidates = Vec::new();
    for env_key in [ENV_UNKERNEL_BIN, ENV_UNKERNEL_RUNNER] {
        if let Ok(val) = env::var(env_key)
            && !val.trim().is_empty()
            && let Some(parent) = PathBuf::from(val).parent()
        {
            candidates.push(parent.join("agentd-aarch64"));
        }
    }
    if let Ok(exe) = env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        candidates.push(exe_dir.join("wasm").join("agentd-aarch64"));
    }
    if let Ok(home) = env::var("MSB_HOME")
        && !home.trim().is_empty()
    {
        candidates.push(PathBuf::from(home).join("wasm").join("agentd-aarch64"));
    }
    if let Some(user_home) = env::var_os("HOME").or_else(|| env::var_os("USERPROFILE")) {
        candidates.push(
            PathBuf::from(user_home)
                .join(".microsandbox")
                .join("wasm")
                .join("agentd-aarch64"),
        );
    }
    candidates.push(PathBuf::from("build/agentd"));

    for candidate in candidates {
        if candidate.is_file() && verify_aarch64_elf(&candidate).is_ok() {
            return Ok(candidate);
        }
    }

    Err(RuntimeError::Custom(format!(
        "wasm runtime requires a static aarch64 Linux agentd binary; install the wasm runtime component or set {ENV_UNKERNEL_AGENTD} to its path"
    )))
}

fn stage_private_executable(target: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = target
        .parent()
        .ok_or_else(|| io::Error::other("staged agentd path has no parent directory"))?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    private_file::harden(temp.as_file(), false)?;
    temp.write_all(bytes)?;
    temp.flush()?;
    #[cfg(unix)]
    temp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o700))?;
    let temp_path = temp.into_temp_path();
    crate::checkpoint::replace_file(&temp_path, target)
}

#[cfg(unix)]
fn read_probe_stdout(
    mut stdout: ChildStdout,
    exceeded: &AtomicBool,
    cancel: &AtomicBool,
) -> io::Result<Vec<u8>> {
    let fd = stdout.as_raw_fd();
    let max_bytes = WORKER_CAPABILITY_PROBE_MAX_BYTES as usize;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];

    while !cancel.load(Ordering::Acquire) {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` is a valid single-element `pollfd` array with a live pipe descriptor.
        let ready = unsafe { libc::poll(&mut pfd, 1, 20) };
        if ready < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if ready == 0 {
            continue;
        }
        if pfd.revents & (libc::POLLIN | libc::POLLHUP) != 0 {
            let remaining = (max_bytes + 1).saturating_sub(buf.len()).min(chunk.len());
            if remaining == 0 {
                exceeded.store(true, Ordering::Release);
                break;
            }
            let n = stdout.read(&mut chunk[..remaining])?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.len() > max_bytes {
                exceeded.store(true, Ordering::Release);
                break;
            }
        }
        if pfd.revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
            break;
        }
    }

    Ok(buf)
}

#[cfg(not(unix))]
fn read_probe_stdout(
    stdout: ChildStdout,
    exceeded: &AtomicBool,
    _cancel: &AtomicBool,
) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    stdout
        .take(WORKER_CAPABILITY_PROBE_MAX_BYTES + 1)
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > WORKER_CAPABILITY_PROBE_MAX_BYTES {
        exceeded.store(true, Ordering::Release);
    }
    Ok(buf)
}

fn resolved_node_executable() -> String {
    env::var(ENV_UNKERNEL_NODE)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "node".to_owned())
}

fn is_aarch64_elf(bytes: &[u8]) -> bool {
    bytes.len() >= 20
        && &bytes[0..4] == b"\x7fELF"
        && bytes[4] == 2 // ELFCLASS64
        && bytes[5] == 1 // ELFDATA2LSB
        && u16::from_le_bytes([bytes[18], bytes[19]]) == ELF_MACHINE_AARCH64
}

fn verify_aarch64_elf(path: &Path) -> RuntimeResult<()> {
    let header = fs::read(path).map_err(|err| {
        RuntimeError::Custom(format!(
            "failed to read agentd binary at {}: {err}",
            path.display()
        ))
    })?;
    if !is_aarch64_elf(&header) {
        return Err(RuntimeError::Custom(format!(
            "{} is not an aarch64 Linux ELF binary (required by wasm runtime)",
            path.display()
        )));
    }
    Ok(())
}
