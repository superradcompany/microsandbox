//! Windows WHP lifecycle and bind-mount regression coverage.
//!
//! Run this ignored test with the matching candidate runtime and guest agent.
//! CI runs this exact test in its own process with an isolated `MSB_HOME`.

#![cfg(all(windows, feature = "local"))]

use std::fs;
use std::process::Command;
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use microsandbox::{MicrosandboxError, Sandbox};
use test_utils::msb_test;
use tokio::runtime::Handle;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const IMAGE: &str = "ghcr.io/superradcompany/ci/alpine:3.22";

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

async fn check_guest(sandbox: &Sandbox, command: &str, expected: &str) -> Result<()> {
    let output = sandbox.shell(command).await?;
    ensure!(output.status().success, "guest command failed");
    ensure!(
        output.stdout()?.trim() == expected,
        "unexpected guest output"
    );
    Ok(())
}

/// Windows 10 WHP lacks `WHvGetVirtualProcessorState`; Windows 11 and Windows Server 2022+
/// export it for execution-state capture and restore.
fn host_supports_whp_execution_state_capture() -> bool {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryA(name: *const std::ffi::c_char) -> *mut std::ffi::c_void;
        fn GetProcAddress(
            module: *mut std::ffi::c_void,
            name: *const std::ffi::c_char,
        ) -> *const std::ffi::c_void;
        fn FreeLibrary(module: *mut std::ffi::c_void) -> i32;
    }
    // SAFETY: static nul-terminated ASCII literals; module handle is freed before returning.
    unsafe {
        let module = LoadLibraryA(c"winhvplatform.dll".as_ptr());
        if module.is_null() {
            return false;
        }
        let supported = !GetProcAddress(module, c"WHvGetVirtualProcessorState".as_ptr()).is_null();
        FreeLibrary(module);
        supported
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[msb_test(flavor = "multi_thread", worker_threads = 2)]
async fn windows_whp_lifecycle_and_bind_confinement() -> Result<()> {
    let fixtures = tempfile::tempdir()?;
    // Spaces and a drive prefix exercise Windows host-path handling as well as
    // guest I/O. The outside file is synthetic; no real host data is accessed.
    let shared = fixtures.path().join("shared files");
    let outside = fixtures.path().join("outside");
    fs::create_dir(&shared)?;
    fs::create_dir(&outside)?;
    fs::write(shared.join("host.txt"), "host-fixture")?;
    fs::write(outside.join("sentinel.txt"), "outside-fixture")?;
    let junction = shared.join("escape");
    let result = Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/J"])
        .arg(&junction)
        .arg(&outside)
        .output()?;
    ensure!(result.status.success(), "could not create junction fixture");

    let name = format!("windows-whp-{}", std::process::id());
    let child_name = format!("{name}-fork");
    let builder = Sandbox::builder(&name)
        .image(IMAGE)
        .cpus(1)
        .memory(512)
        .volume("/work", |mount| mount.bind(&shared))
        .volume("/readonly", |mount| mount.bind(&shared).readonly());

    // Poll create on a thread with the default MSVC main-thread stack size.
    // Keep Tokio's workers alive for I/O during creation and guest commands afterward.
    let runtime = Handle::current();
    let sandbox = thread::Builder::new()
        .name("windows-whp-create".into())
        .stack_size(1024 * 1024)
        .spawn(move || runtime.block_on(builder.create()))
        .context("start Windows WHP create thread")?
        .join()
        .map_err(|_| anyhow::anyhow!("Windows WHP create thread panicked"))?
        .context("boot Windows WHP guest")?;

    // Keep assertions fallible so shutdown and removal run even when a guest
    // check fails. Never accept a skipped or unsupported VM as a passing test.
    let mut forked_child: Option<Sandbox> = None;
    let checks: Result<()> = async {
        check_guest(&sandbox, "printf windows-whp-ready", "windows-whp-ready").await?;
        ensure!(
            sandbox.fs().read_to_string("/work/host.txt").await? == "host-fixture",
            "bind mount did not expose its ordinary file"
        );
        check_guest(&sandbox, "ls -1 /work", "host.txt").await?;
        check_guest(
            &sandbox,
            r#"cd /work || exit 1
export LC_ALL=C
expect_missing() {
    if output=$("$@" 2>&1); then
        return 1
    fi
    case "$output" in
        *'No such file or directory') return 0 ;;
        *) return 1 ;;
    esac
}
for path in 'host.txt:1-5' 'host.txt::$DATA' 'a?b' 'a|b' '**/*.{md,mdx}'; do
    expect_missing stat "$path" || exit 1
    expect_missing stat -L "$path" || exit 1
    expect_missing cat "$path" || exit 1
done"#,
            "",
        )
        .await
        .context("look up literal paths on the Windows bind mount")?;
        ensure!(
            sandbox
                .fs()
                .read("/work/escape/sentinel.txt")
                .await
                .is_err(),
            "junction escaped the authorized bind root"
        );
        check_guest(&sandbox, "printf guest-fixture > /work/guest.txt", "").await?;
        ensure!(
            fs::read_to_string(shared.join("guest.txt"))? == "guest-fixture",
            "guest write did not reach the authorized host directory"
        );
        check_guest(
            &sandbox,
            "if printf forbidden > /readonly/forbidden.txt 2>/dev/null; then exit 1; fi",
            "",
        )
        .await?;
        ensure!(
            !shared.join("forbidden.txt").exists(),
            "read-only mount allowed a write"
        );
        ensure!(fs::read_to_string(outside.join("sentinel.txt"))? == "outside-fixture");
        check_guest(
            &sandbox,
            "printf fork-disk > /root/fork-disk.txt && printf fork-mem > /tmp/fork-mem.txt && printf seeded",
            "seeded",
        )
        .await?;
        if host_supports_whp_execution_state_capture() {
            let child = sandbox
                .fork(&child_name)
                .fork()
                .await
                .context("fork Windows WHP guest")?;
            let child = forked_child.insert(child);
            check_guest(
                child,
                "test \"$(cat /root/fork-disk.txt)\" = fork-disk && test \"$(cat /tmp/fork-mem.txt)\" = fork-mem && printf child-disk > /root/fork-disk.txt && printf child-mem > /tmp/fork-mem.txt && printf fork-child-ready",
                "fork-child-ready",
            )
            .await?;
            check_guest(
                &sandbox,
                "test \"$(cat /root/fork-disk.txt)\" = fork-disk && test \"$(cat /tmp/fork-mem.txt)\" = fork-mem && printf fork-parent-isolated",
                "fork-parent-isolated",
            )
            .await?;
        } else {
            let err = match sandbox.fork(&child_name).fork().await {
                Ok(child) => {
                    forked_child = Some(child);
                    anyhow::bail!(
                        "fork unexpectedly succeeded without WHvGetVirtualProcessorState"
                    );
                }
                Err(err) => err,
            };
            ensure!(
                err.to_string().contains("WHvGetVirtualProcessorState"),
                "unexpected fork error on Windows host without WHvGetVirtualProcessorState: {err}"
            );
            check_guest(&sandbox, "cat /root/fork-disk.txt", "fork-disk").await?;
        }
        Ok(())
    }
    .await;

    let child_stopped = if let Some(child) = forked_child {
        let stopped = child.stop_with_timeout(Duration::from_secs(30)).await;
        if stopped.is_err() {
            let _ = child.kill().await;
        }
        drop(child);
        Some(stopped)
    } else {
        None
    };
    let stopped = sandbox.stop_with_timeout(Duration::from_secs(30)).await;
    if stopped.is_err() {
        // Preserve the graceful-stop failure while still releasing the test VM.
        let _ = sandbox.kill().await;
    }
    drop(sandbox);
    let child_removed = if child_stopped.is_some() {
        Some(Sandbox::remove(&child_name).await)
    } else {
        None
    };
    let removed = Sandbox::remove(&name).await;
    fs::remove_dir(&junction)?;
    checks?;
    if let Some(child_stopped) = child_stopped {
        child_stopped.context("stop forked Windows WHP guest")?;
    }
    stopped.context("stop Windows WHP guest")?;
    if let Some(child_removed) = child_removed {
        child_removed.context("remove forked Windows WHP guest")?;
        ensure!(matches!(
            Sandbox::get(&child_name).await,
            Err(MicrosandboxError::SandboxNotFound(_))
        ));
    }
    removed.context("remove Windows WHP guest")?;
    ensure!(matches!(
        Sandbox::get(&name).await,
        Err(MicrosandboxError::SandboxNotFound(_))
    ));
    Ok(())
}
