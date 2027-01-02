//! Lifecycle signal dispatch: only a PID proven to still be the registered
//! runtime receives kill or drain signals.

use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, ChildStdout, Command, ExitStatus};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use sea_orm::{EntityTrait, Set};

use super::LocalContext;
use crate::db::entity::{run as run_entity, sandbox as sandbox_entity};
use crate::sandbox::{SandboxConfig, SandboxStatus};

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

fn test_home() -> tempfile::TempDir {
    let mut builder = tempfile::Builder::new();
    builder.permissions(std::fs::Permissions::from_mode(0o700));
    // Keep Darwin socket paths short; honor TMPDIR on the Linux test hosts.
    #[cfg(target_os = "macos")]
    let directory = builder.tempdir_in("/tmp");
    #[cfg(target_os = "linux")]
    let directory = builder.tempdir();
    directory.unwrap()
}

pub(super) fn child_lines(stdout: ChildStdout) -> Receiver<String> {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if sender.send(line).is_err() {
                break;
            }
        }
    });
    receiver
}

pub(super) fn expect_line(lines: &Receiver<String>, expected: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let line = lines
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .unwrap_or_else(|error| panic!("child did not report {expected:?}: {error}"));
        if line.trim() == expected {
            return;
        }
    }
}

pub(super) fn wait_child(child: &mut Child) -> ExitStatus {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        assert!(
            Instant::now() < deadline,
            "child {} failed to exit",
            child.id()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

pub(super) fn cleanup_child(child: &mut Child) {
    let _ = child.kill();
    // Cleanup must remain bounded even when an assertion is already unwinding.
    let deadline = Instant::now() + Duration::from_secs(5);
    while matches!(child.try_wait(), Ok(None)) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn test_config(name: impl Into<String>) -> SandboxConfig {
    SandboxConfig {
        spec: microsandbox_types::SandboxSpec {
            name: name.into(),
            ..Default::default()
        },
        ..Default::default()
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[test]
fn lifecycle_signal_child() {
    use std::io::Read;
    if std::env::var_os("MSB_LIFECYCLE_SIGNAL_CHILD").is_none() {
        return;
    }
    #[cfg(target_os = "linux")]
    if std::env::var_os("MSB_TEST_PRIVATE_CHILD").is_some() {
        // Model a process whose descriptors an unprivileged SDK cannot inspect.
        assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) }, 0);
    }
    #[cfg(target_os = "linux")]
    let _owner = std::env::var_os("MSB_TEST_OWNER_LIFECYCLE").map(|path| {
        use std::os::fd::AsRawFd;
        // Keep a real descriptor at the runtime's reserved slot: a missing
        // descriptor can report ENOENT before procfs checks link access.
        let lifecycle = std::fs::File::open(&path).unwrap();
        let fd = microsandbox_runtime::vm::LIFECYCLE_LOCK_FD;
        assert_eq!(unsafe { libc::dup2(lifecycle.as_raw_fd(), fd) }, fd);
        let id = std::env::var("MSB_TEST_OWNER_RUN")
            .unwrap()
            .parse()
            .unwrap();
        (
            lifecycle,
            microsandbox_runtime::ipc::lock_run_owner(std::path::Path::new(&path), id).unwrap(),
        )
    });
    // A stray SIGUSR1 must terminate this child.
    unsafe {
        libc::signal(libc::SIGUSR1, libc::SIG_DFL);
        let empty: libc::sigset_t = std::mem::zeroed();
        libc::sigprocmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut());
    }
    println!("ready");
    let _ = std::io::Write::flush(&mut std::io::stdout());
    let mut byte = [0];
    let _ = std::io::stdin().read_exact(&mut byte);
    std::process::exit(0);
}

async fn backend_with_stale_running_pid(
    home: &std::path::Path,
    name: &str,
    pid: i32,
) -> (Arc<LocalContext>, i32) {
    let backend = Arc::new(
        crate::test_support::local_backend_builder(home)
            .build()
            .unwrap(),
    );
    let run_dir = backend.config().run_dir();
    std::fs::create_dir_all(&run_dir).unwrap();
    drop(microsandbox_runtime::ipc::acquire_lifecycle_guard(&run_dir, name).unwrap());
    let pools = backend.db().await.unwrap();
    let id = LocalContext::insert_sandbox_record(pools.write(), &test_config(name))
        .await
        .unwrap();
    run_entity::Entity::insert(run_entity::ActiveModel {
        sandbox_id: Set(id),
        pid: Set(Some(pid)),
        status: Set(run_entity::RunStatus::Running),
        ..Default::default()
    })
    .exec(pools.write())
    .await
    .unwrap();
    (backend, id)
}

async fn recorded_sandbox_status(backend: &LocalContext, id: i32) -> SandboxStatus {
    let pools = backend.db().await.unwrap();
    sandbox_entity::Entity::find_by_id(id)
        .one(pools.read())
        .await
        .unwrap()
        .unwrap()
        .status
}

#[tokio::test]
async fn kill_sandbox_spares_unrelated_recycled_pid() {
    let home = test_home();
    let mut innocent_command = Command::new(std::env::current_exe().unwrap());
    innocent_command
        .args([
            "--exact",
            "context::local::sandbox::signal_tests::lifecycle_signal_child",
            "--nocapture",
        ])
        .env("MSB_LIFECYCLE_SIGNAL_CHILD", "1")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped());
    let mut innocent = scopeguard::guard(innocent_command.spawn().unwrap(), |mut child| {
        cleanup_child(&mut child);
    });
    expect_line(&child_lines(innocent.stdout.take().unwrap()), "ready");
    let (backend, id) =
        backend_with_stale_running_pid(home.path(), "stale", innocent.id() as i32).await;
    backend.kill_sandbox("stale", None).await.unwrap();
    assert!(
        LocalContext::pid_is_alive(innocent.id() as i32),
        "a PID the backend cannot prove is the runtime must not receive SIGKILL"
    );
    assert_eq!(
        recorded_sandbox_status(&backend, id).await,
        SandboxStatus::Stopped
    );
}

#[tokio::test]
async fn drain_sandbox_spares_unrelated_recycled_pid() {
    let home = test_home();
    let mut innocent_command = Command::new(std::env::current_exe().unwrap());
    innocent_command
        .args([
            "--exact",
            "context::local::sandbox::signal_tests::lifecycle_signal_child",
            "--nocapture",
        ])
        .env("MSB_LIFECYCLE_SIGNAL_CHILD", "1")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped());
    let mut innocent = scopeguard::guard(innocent_command.spawn().unwrap(), |mut child| {
        cleanup_child(&mut child);
    });
    expect_line(&child_lines(innocent.stdout.take().unwrap()), "ready");
    let (backend, id) =
        backend_with_stale_running_pid(home.path(), "stale", innocent.id() as i32).await;
    backend.drain_sandbox("stale", None).await.unwrap();
    assert!(
        LocalContext::pid_is_alive(innocent.id() as i32),
        "a PID the backend cannot prove is the runtime must not receive SIGUSR1"
    );
    assert_eq!(
        recorded_sandbox_status(&backend, id).await,
        SandboxStatus::Crashed
    );
}

#[tokio::test]
async fn kill_sandbox_still_kills_a_proven_runtime() {
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::process::Stdio;

    let home = test_home();
    let backend = Arc::new(
        crate::test_support::local_backend_builder(home.path())
            .build()
            .unwrap(),
    );
    let name = "live";
    let run_dir = backend.config().run_dir();
    std::fs::create_dir_all(&run_dir).unwrap();
    let guard = microsandbox_runtime::ipc::acquire_lifecycle_guard(&run_dir, name).unwrap();
    let guard_fd = guard.as_raw_fd();
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            "context::local::sandbox::signal_tests::lifecycle_signal_child",
            "--nocapture",
        ])
        .env("MSB_LIFECYCLE_SIGNAL_CHILD", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    unsafe {
        command.pre_exec(move || {
            let copy = libc::fcntl(guard_fd, libc::F_DUPFD_CLOEXEC, 200);
            if copy < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::dup2(copy, microsandbox_runtime::vm::LIFECYCLE_LOCK_FD) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = scopeguard::guard(command.spawn().unwrap(), |mut child| {
        cleanup_child(&mut child);
    });
    expect_line(&child_lines(child.stdout.take().unwrap()), "ready");
    let pools = backend.db().await.unwrap();
    let id = LocalContext::insert_sandbox_record(pools.write(), &test_config(name))
        .await
        .unwrap();
    run_entity::Entity::insert(run_entity::ActiveModel {
        sandbox_id: Set(id),
        pid: Set(Some(child.id() as i32)),
        status: Set(run_entity::RunStatus::Running),
        ..Default::default()
    })
    .exec(pools.write())
    .await
    .unwrap();
    drop(guard); // Only the runtime retains the lifecycle lock after startup.
    backend.kill_sandbox(name, None).await.unwrap();
    let status = wait_child(&mut child);
    assert_eq!(
        status.signal(),
        Some(libc::SIGKILL),
        "the proven runtime must still receive the kill signal"
    );
    assert_eq!(
        recorded_sandbox_status(&backend, id).await,
        SandboxStatus::Stopped
    );
}

/// A runtime inside a PID namespace records a PID that means something else to the caller.
/// Needs `bwrap` with unprivileged user namespaces, and passes without running where absent.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn kill_sandbox_kills_a_runtime_recorded_under_a_namespaced_pid() {
    use std::process::Stdio;

    use sea_orm::sea_query::Expr;

    const NAMESPACE: [&str; 7] = [
        "--unshare-user",
        "--unshare-pid",
        "--dev-bind",
        "/",
        "/",
        "--proc",
        "/proc",
    ];
    let usable = Command::new("bwrap")
        .args(NAMESPACE)
        .arg("true")
        .status()
        .is_ok_and(|status| status.success());
    if !usable {
        println!("skipped: bwrap cannot create a PID namespace here");
        return;
    }

    let home = test_home();
    // The recorded PID is corrected below, once the namespace has assigned one.
    let (backend, id) = backend_with_stale_running_pid(home.path(), "namespaced", 1).await;
    let lock =
        microsandbox_runtime::ipc::lifecycle_lock_path(&backend.config().run_dir(), "namespaced");
    let mut command = Command::new("bwrap");
    command
        .args(NAMESPACE)
        .arg(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "context::local::sandbox::signal_tests::lifecycle_signal_child",
            "--nocapture",
        ])
        .env("MSB_LIFECYCLE_SIGNAL_CHILD", "1")
        .env("MSB_TEST_OWNER_LIFECYCLE", &lock)
        // The first run row of a fresh catalog.
        .env("MSB_TEST_OWNER_RUN", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    let mut child = scopeguard::guard(command.spawn().unwrap(), |mut child| {
        cleanup_child(&mut child);
    });
    expect_line(&child_lines(child.stdout.take().unwrap()), "ready");
    let owner = microsandbox_runtime::ipc::run_owner_pid(&lock, 1)
        .unwrap()
        .unwrap();
    let status = std::fs::read_to_string(format!("/proc/{owner}/status")).unwrap();
    let inner: i32 = status
        .lines()
        .find_map(|line| line.strip_prefix("NSpid:"))
        .and_then(|pids| pids.split_whitespace().last())
        .unwrap()
        .parse()
        .unwrap();
    assert_ne!(inner, owner);
    run_entity::Entity::update_many()
        .col_expr(run_entity::Column::Pid, Expr::value(inner))
        .exec(backend.db().await.unwrap().write())
        .await
        .unwrap();

    backend.kill_sandbox("namespaced", None).await.unwrap();

    assert!(!wait_child(&mut child).success());
    assert_eq!(
        recorded_sandbox_status(&backend, id).await,
        SandboxStatus::Stopped
    );
}

#[tokio::test]
async fn drain_sandbox_still_drains_a_proven_runtime() {
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::process::Stdio;

    let home = test_home();
    let backend = Arc::new(
        crate::test_support::local_backend_builder(home.path())
            .build()
            .unwrap(),
    );
    let name = "live";
    let run_dir = backend.config().run_dir();
    std::fs::create_dir_all(&run_dir).unwrap();
    let guard = microsandbox_runtime::ipc::acquire_lifecycle_guard(&run_dir, name).unwrap();
    let guard_fd = guard.as_raw_fd();
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            "context::local::sandbox::signal_tests::lifecycle_signal_child",
            "--nocapture",
        ])
        .env("MSB_LIFECYCLE_SIGNAL_CHILD", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    unsafe {
        command.pre_exec(move || {
            let copy = libc::fcntl(guard_fd, libc::F_DUPFD_CLOEXEC, 200);
            if copy < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::dup2(copy, microsandbox_runtime::vm::LIFECYCLE_LOCK_FD) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = scopeguard::guard(command.spawn().unwrap(), |mut child| {
        cleanup_child(&mut child);
    });
    expect_line(&child_lines(child.stdout.take().unwrap()), "ready");
    let pools = backend.db().await.unwrap();
    let id = LocalContext::insert_sandbox_record(pools.write(), &test_config(name))
        .await
        .unwrap();
    run_entity::Entity::insert(run_entity::ActiveModel {
        sandbox_id: Set(id),
        pid: Set(Some(child.id() as i32)),
        status: Set(run_entity::RunStatus::Running),
        ..Default::default()
    })
    .exec(pools.write())
    .await
    .unwrap();
    drop(guard);
    backend.drain_sandbox(name, None).await.unwrap();
    let status = wait_child(&mut child);
    assert_eq!(
        status.signal(),
        Some(libc::SIGUSR1),
        "the proven runtime must still receive the drain signal"
    );
    assert_eq!(
        recorded_sandbox_status(&backend, id).await,
        SandboxStatus::Draining
    );
}

#[tokio::test]
async fn ambiguous_runtime_ownership_preserves_active_state() {
    let home = test_home();
    let (backend, id) =
        backend_with_stale_running_pid(home.path(), "busy", std::process::id() as i32).await;
    let _guard =
        microsandbox_runtime::ipc::acquire_lifecycle_guard(&backend.config().run_dir(), "busy")
            .unwrap();
    assert!(backend.drain_sandbox("busy", Some(id)).await.is_err());
    assert!(backend.kill_sandbox("busy", Some(id)).await.is_err());
    assert_eq!(
        recorded_sandbox_status(&backend, id).await,
        SandboxStatus::Running
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn stop_reconciles_a_released_generation_with_a_private_pid() {
    use std::process::Stdio;

    let home = test_home();
    let mut child = scopeguard::guard(
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "context::local::sandbox::signal_tests::lifecycle_signal_child",
                "--nocapture",
            ])
            .env("MSB_LIFECYCLE_SIGNAL_CHILD", "1")
            .env("MSB_TEST_PRIVATE_CHILD", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
        |mut child| {
            drop(child.stdin.take());
            cleanup_child(&mut child);
        },
    );
    expect_line(&child_lines(child.stdout.take().unwrap()), "ready");
    let pid = child.id() as i32;
    let (backend, id) = backend_with_stale_running_pid(home.path(), "private", pid).await;
    // A privileged CI runner can inspect private children. Record which kernel
    // path ran while requiring generation reconciliation in either environment.
    let lock =
        microsandbox_runtime::ipc::lifecycle_lock_path(&backend.config().run_dir(), "private");
    match super::process_exit::RuntimeExit::capture(Some(pid), &lock) {
        Err(error) => {
            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
            println!("verified denied descriptor access");
        }
        Ok(result) => assert!(result.is_none()),
    }
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        backend.stop_complete("private", id, false),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        recorded_sandbox_status(&backend, id).await,
        SandboxStatus::Crashed
    );
    assert!(child.try_wait().unwrap().is_none());
}

async fn assert_active_run(backend: &LocalContext, id: i32) {
    assert_eq!(
        recorded_sandbox_status(backend, id).await,
        SandboxStatus::Running
    );
    let pools = backend.db().await.unwrap();
    let run = LocalContext::load_active_run(pools.read(), id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(run.status, run_entity::RunStatus::Running);
}

#[tokio::test]
async fn live_socket_prevents_unverified_kill_and_drain() {
    let home = test_home();
    let (backend, id) =
        backend_with_stale_running_pid(home.path(), "socket", std::process::id() as i32).await;
    let socket =
        microsandbox_runtime::ipc::RuntimeSocketPaths::new(&backend.config().run_dir(), "socket")
            .legacy_agent;
    std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
    let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    assert!(backend.kill_sandbox("socket", Some(id)).await.is_err());
    assert_active_run(&backend, id).await;
    assert!(backend.drain_sandbox("socket", Some(id)).await.is_err());
    assert_active_run(&backend, id).await;
    assert!(
        socket.exists(),
        "uncertain ownership must preserve the endpoint"
    );
}

#[tokio::test]
async fn held_disk_prevents_unverified_kill_and_drain() {
    use crate::runtime::owned_volumes;
    use crate::sandbox::MountBuilder;
    use sea_orm::{ActiveModelTrait, IntoActiveModel};

    let home = test_home();
    let (backend, id) =
        backend_with_stale_running_pid(home.path(), "disk", std::process::id() as i32).await;
    let mount = MountBuilder::new("/data")
        .owned_with(|owned| owned.disk().size(1_u32))
        .build()
        .unwrap();
    let mut config = test_config("disk");
    config.spec.mounts.push(mount);
    let pools = backend.db().await.unwrap();
    let mut model = sandbox_entity::Entity::find_by_id(id)
        .one(pools.read())
        .await
        .unwrap()
        .unwrap()
        .into_active_model();
    model.config = Set(serde_json::to_string(&config).unwrap());
    model.update(pools.write()).await.unwrap();
    let sandbox_dir = backend.sandboxes_dir().join("disk");
    let backing = owned_volumes::backing_path(
        &sandbox_dir,
        "/data",
        &microsandbox_types::OwnedVolumeStorage::Disk { capacity_mib: 1 },
    );
    std::fs::create_dir_all(backing.parent().unwrap()).unwrap();
    let marker = owned_volumes::disk_lock_path(&sandbox_dir, "/data").unwrap();
    let guards = owned_volumes::try_acquire_disk_guards(&sandbox_dir, &config.spec.mounts)
        .unwrap()
        .unwrap();
    assert_eq!(guards.len(), 1);
    // No lifecycle owner or endpoint remains, but disk teardown has not completed.
    assert!(backend.kill_sandbox("disk", Some(id)).await.is_err());
    assert_active_run(&backend, id).await;
    assert!(backend.drain_sandbox("disk", Some(id)).await.is_err());
    assert_active_run(&backend, id).await;
    assert!(marker.exists(), "uncertain ownership must preserve storage");
    drop(guards);
    backend.kill_sandbox("disk", Some(id)).await.unwrap();
    assert_eq!(
        recorded_sandbox_status(&backend, id).await,
        SandboxStatus::Stopped
    );
}

#[cfg(target_os = "linux")]
async fn denied_inspection_case(signal: libc::c_int, owned: bool) {
    use std::process::Stdio;
    let home = test_home();
    let mut child = scopeguard::guard(
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "context::local::sandbox::signal_tests::lifecycle_signal_child",
                "--nocapture",
            ])
            .env("MSB_LIFECYCLE_SIGNAL_CHILD", "1")
            .env("MSB_TEST_PRIVATE_CHILD", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
        |mut child| cleanup_child(&mut child),
    );
    expect_line(&child_lines(child.stdout.take().unwrap()), "ready");
    let (backend, id) =
        backend_with_stale_running_pid(home.path(), "denied", child.id() as i32).await;
    let lock =
        microsandbox_runtime::ipc::lifecycle_lock_path(&backend.config().run_dir(), "denied");
    match super::process_exit::RuntimeExit::capture(Some(child.id() as i32), &lock) {
        Err(error) => {
            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
            println!("verified denied descriptor access: signal={signal}, owned={owned}");
        }
        // Privileged runners may bypass the kernel permission check. Keep the unrelated
        // child assertion, and make it visible that this run did not exercise EACCES.
        Ok(result) => {
            assert!(result.is_none());
            println!("descriptor access bypassed by test privileges");
        }
    }
    let owner = owned.then(|| {
        microsandbox_runtime::ipc::acquire_lifecycle_guard(&backend.config().run_dir(), "denied")
            .unwrap()
    });
    let result = if signal == libc::SIGKILL {
        backend.kill_sandbox("denied", Some(id)).await
    } else {
        backend.drain_sandbox("denied", Some(id)).await
    };
    if owned {
        assert!(result.is_err());
        assert_active_run(&backend, id).await;
    } else {
        result.unwrap();
        let expected = if signal == libc::SIGKILL {
            SandboxStatus::Stopped
        } else {
            SandboxStatus::Crashed
        };
        assert_eq!(recorded_sandbox_status(&backend, id).await, expected);
    }
    assert!(
        child.try_wait().unwrap().is_none(),
        "unverified child must survive"
    );
    drop(owner);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn denied_inspection_kill_reconciles_only_released_generation() {
    denied_inspection_case(libc::SIGKILL, false).await;
    denied_inspection_case(libc::SIGKILL, true).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn denied_inspection_drain_reconciles_only_released_generation() {
    denied_inspection_case(libc::SIGUSR1, false).await;
    denied_inspection_case(libc::SIGUSR1, true).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn denied_procfs_requires_the_selected_run_and_process_before_signaling() {
    use std::os::unix::process::ExitStatusExt;
    use std::process::Stdio;

    let home = test_home();
    let (backend, id) =
        backend_with_stale_running_pid(home.path(), "private-owner", std::process::id() as i32)
            .await;
    let lifecycle = microsandbox_runtime::ipc::lifecycle_lock_path(
        &backend.config().run_dir(),
        "private-owner",
    );
    let mut run = LocalContext::load_active_run(backend.db().await.unwrap().read(), id)
        .await
        .unwrap()
        .unwrap();

    let spawn = |run_id: i32| {
        let mut child = scopeguard::guard(
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "context::local::sandbox::signal_tests::lifecycle_signal_child",
                    "--nocapture",
                    "--format",
                    "terse",
                ])
                .env("MSB_LIFECYCLE_SIGNAL_CHILD", "1")
                .env("MSB_TEST_PRIVATE_CHILD", "1")
                .env("MSB_TEST_OWNER_LIFECYCLE", &lifecycle)
                .env("MSB_TEST_OWNER_RUN", run_id.to_string())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
            |mut c| cleanup_child(&mut c),
        );
        expect_line(&child_lines(child.stdout.take().unwrap()), "ready");
        child
    };

    let mut owner = spawn(run.id);
    let mut other = spawn(run.id + 1);
    run.pid = Some(owner.id() as i32);
    let other_pid = other.id() as i32;
    std::thread::spawn(move || {
        let descriptor = format!("/proc/{}/fd/99", run.pid.unwrap());
        if !matches!(std::fs::metadata(&descriptor), Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied) {
            // A privileged runner can bypass dumpability. Drop capabilities on
            // this disposable verifier thread only (v3 Linux capability ABI).
            let header = [0x2008_0522_u32, 0];
            let empty_sets = [0_u32; 6];
            assert_eq!(
                unsafe { libc::syscall(libc::SYS_capset, header.as_ptr(), empty_sets.as_ptr()) },
                0
            );
        }
        assert_eq!(
            std::fs::metadata(descriptor).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        let capture =
            |record: &run_entity::Model| super::signals::capture_run_exit(Some(record), &lifecycle);
        let mut wrong = run.clone();
        wrong.id += 1;
        assert!(
            matches!(capture(&wrong), Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied)
        );
        wrong.id = run.id;
        wrong.pid = Some(other_pid);
        assert!(
            matches!(capture(&wrong), Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied)
        );
        let pinned = capture(&run)
            .unwrap()
            .expect("kernel verified selected run owner");
        assert!(pinned.send_signal(libc::SIGKILL).unwrap());
    })
    .join()
    .unwrap();
    assert_eq!(wait_child(&mut owner).signal(), Some(libc::SIGKILL));
    assert!(other.try_wait().unwrap().is_none());
}
