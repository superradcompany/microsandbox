//! Exercise `msb copy --exclude` against a real sandbox, using the freshly built CLI.
//! Run with the same isolated-home and signed-runtime setup as `exec_lifecycle`.

use std::path::Path;
use std::process::{Output, Stdio};
use std::time::Duration;

use microsandbox::Sandbox;
use test_utils::msb_test;
use tokio::process::Command;
use tokio::time::timeout;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const IMAGE: &str = "ghcr.io/superradcompany/ci/alpine";

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

async fn msb(args: &[&str]) -> Output {
    timeout(
        Duration::from_secs(90),
        Command::new(env!("CARGO_BIN_EXE_msb"))
            .args(args)
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap_or_else(|_| panic!("msb {args:?} timed out"))
    .expect("spawn CLI")
}

async fn cleanup(name: &str) {
    if let Ok(handle) = Sandbox::get(name).await {
        let _ = handle.kill().await;
        let _ = handle.destroy().await;
    }
}

async fn msb_ok(args: &[&str]) {
    let output = msb(args).await;
    assert!(
        output.status.success(),
        "msb {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Write a small nested tree on the host and return its root.
fn write_host_tree(root: &Path) {
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::create_dir_all(root.join("node_modules/pkg")).unwrap();
    std::fs::create_dir_all(root.join("nested/node_modules")).unwrap();
    std::fs::write(root.join("README.md"), b"readme\n").unwrap();
    std::fs::write(root.join("src/main.rs"), b"fn main() {}\n").unwrap();
    std::fs::write(root.join("node_modules/pkg/index.js"), b"module\n").unwrap();
    std::fs::write(root.join("nested/node_modules/skip.js"), b"skip\n").unwrap();
    std::fs::write(root.join("nested/keep.txt"), b"keep\n").unwrap();
    std::fs::write(root.join("file,.txt"), b"comma\n").unwrap();
    std::fs::write(root.join("file_.txt"), b"underscore\n").unwrap();
}

fn assert_copied_tree(root: &Path) {
    assert!(root.join("README.md").is_file());
    assert!(root.join("src/main.rs").is_file());
    assert!(root.join("nested/keep.txt").is_file());
    assert!(!root.join("node_modules").exists());
    assert!(!root.join("nested/node_modules").exists());
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[msb_test]
async fn copy_exclude_skips_matching_entries_in_every_direction() {
    let name = "cli-copy-exclude";
    cleanup(name).await;

    let host = tempfile::tempdir().unwrap();
    let source = host.path().join("source");
    write_host_tree(&source);

    let sandbox = Sandbox::builder(name)
        .image(IMAGE)
        .cpus(1)
        .memory(512)
        .replace()
        .create()
        .await
        .expect("create running sandbox");

    // Host -> sandbox: a bare name matches at any depth.
    msb_ok(&[
        "copy",
        "--quiet",
        "--exclude",
        "node_modules",
        source.to_str().unwrap(),
        &format!("{name}:/in"),
    ])
    .await;

    let listed = sandbox.shell("find /in -mindepth 1 | sort").await.unwrap();
    let listing = listed.stdout().unwrap();
    assert!(listing.contains("/in/README.md"), "{listing}");
    assert!(listing.contains("/in/src/main.rs"), "{listing}");
    assert!(listing.contains("/in/nested/keep.txt"), "{listing}");
    assert!(!listing.contains("node_modules"), "{listing}");

    // Sandbox -> host: the same filter applies to guest trees.
    let out = host.path().join("out");
    msb_ok(&[
        "copy",
        "--quiet",
        "--exclude",
        "node_modules",
        &format!("{name}:/in"),
        out.to_str().unwrap(),
    ])
    .await;
    assert_copied_tree(&out);

    // Sandbox -> sandbox: and to copies within or between sandboxes.
    let other = "cli-copy-exclude-other";
    cleanup(other).await;
    let other_sandbox = Sandbox::builder(other)
        .image(IMAGE)
        .cpus(1)
        .memory(512)
        .replace()
        .create()
        .await
        .expect("create second sandbox");

    msb_ok(&[
        "copy",
        "--quiet",
        "--exclude",
        "node_modules",
        &format!("{name}:/in"),
        &format!("{other}:/between"),
    ])
    .await;
    let listed = other_sandbox
        .shell("find /between -mindepth 1 | sort")
        .await
        .unwrap();
    let listing = listed.stdout().unwrap();
    assert!(listing.contains("/between/README.md"), "{listing}");
    assert!(listing.contains("/between/nested/keep.txt"), "{listing}");
    assert!(!listing.contains("node_modules"), "{listing}");

    msb_ok(&[
        "copy",
        "--quiet",
        "--exclude",
        "node_modules",
        &format!("{name}:/in"),
        &format!("{name}:/within"),
    ])
    .await;
    let listed = sandbox
        .shell("find /within -mindepth 1 | sort")
        .await
        .unwrap();
    let listing = listed.stdout().unwrap();
    assert!(listing.contains("/within/README.md"), "{listing}");
    assert!(!listing.contains("node_modules"), "{listing}");

    // Seed a guest tree that keeps every entry for the pattern-shape checks.
    msb_ok(&[
        "copy",
        "--quiet",
        source.to_str().unwrap(),
        &format!("{name}:/full"),
    ])
    .await;

    // A pattern containing `/` is anchored to the source root.
    let anchored = host.path().join("anchored");
    msb_ok(&[
        "copy",
        "--quiet",
        "--exclude",
        "nested/node_modules",
        &format!("{name}:/full"),
        anchored.to_str().unwrap(),
    ])
    .await;
    assert!(!anchored.join("nested/node_modules").exists());
    assert!(anchored.join("nested/keep.txt").is_file());
    // The top-level node_modules is not named by the anchored pattern.
    assert!(anchored.join("node_modules/pkg/index.js").is_file());

    // Multiple patterns may be repeated or comma-separated, and a comma inside
    // a glob character class stays part of the pattern.
    let multiple = host.path().join("multiple");
    msb_ok(&[
        "copy",
        "--quiet",
        "--exclude",
        "node_modules,*.md,file[,_].txt",
        &format!("{name}:/full"),
        multiple.to_str().unwrap(),
    ])
    .await;
    assert!(!multiple.join("node_modules").exists());
    assert!(!multiple.join("README.md").exists());
    assert!(!multiple.join("file,.txt").exists());
    assert!(!multiple.join("file_.txt").exists());
    assert!(multiple.join("src/main.rs").is_file());

    cleanup(other).await;
    cleanup(name).await;
}

#[msb_test]
async fn copy_rejects_malformed_exclude_before_talking_to_the_sandbox() {
    let output = msb(&[
        "copy",
        "--exclude",
        "[",
        "./local.txt",
        "cli-copy-exclude-missing:/tmp/out",
    ])
    .await;
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--exclude"), "{stderr}");
    assert!(stderr.contains("invalid"), "{stderr}");

    let output = msb(&[
        "copy",
        "--exclude",
        "",
        "./local.txt",
        "cli-copy-exclude-missing:/tmp/out",
    ])
    .await;
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("must not be empty"), "{stderr}");
}
