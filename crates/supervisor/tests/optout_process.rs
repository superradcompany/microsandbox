//! Exercise the opt-out at real CLI/service boundaries, without a mock supervisor.

use std::{io, path::Path, process::Stdio, sync::Arc, time::Duration};

use microsandbox::context::LocalContext;
use microsandbox_db::pool::DbPools;
use microsandbox_supervisor::supervisor_socket_path;
use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
use tokio::{
    process::Command,
    time::{sleep, timeout},
};

#[cfg(unix)]
use tokio::net::UnixStream as ClientStream;
#[cfg(windows)]
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient as ClientStream};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

#[cfg(unix)]
async fn connect_transport(path: &Path) -> io::Result<ClientStream> {
    ClientStream::connect(path).await
}

#[cfg(windows)]
async fn connect_transport(path: &Path) -> io::Result<ClientStream> {
    ClientOptions::new().open(path)
}

async fn count(pools: &DbPools, table: &str) -> i64 {
    pools
        .read()
        .query_one_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            format!("SELECT COUNT(*) AS value FROM {table}"),
        ))
        .await
        .unwrap()
        .unwrap()
        .try_get("", "value")
        .unwrap()
}

fn private_home() -> tempfile::TempDir {
    let mut builder = tempfile::Builder::new();
    builder.prefix("msb-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
        // Keep Unix socket paths under macOS's 104-byte SUN_LEN limit.
        builder
            .tempdir_in("/tmp")
            .expect("create protected test home")
    }
    #[cfg(not(unix))]
    {
        builder.tempdir().expect("create test home")
    }
}

fn command(home: &Path, config: &Path) -> Command {
    let mut command =
        Command::new(std::env::var_os("MSB_SUPERVISOR_TEST_BINARY").expect("candidate msb binary"));
    command
        .env("MSB_HOME", home)
        .env("MSB_CONFIG_PATH", config)
        .env("MSB_BACKEND", "local")
        .env_remove("MSB_SUPERVISOR_ENABLED")
        .stdin(Stdio::null())
        .kill_on_drop(true);
    command
}

async fn run(command: &mut Command) -> std::process::Output {
    timeout(Duration::from_secs(15), command.output())
        .await
        .expect("CLI deadline")
        .unwrap()
}

fn assert_disabled(output: &std::process::Output) {
    assert!(
        !output.status.success(),
        "disabled command unexpectedly succeeded"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("supervisor is disabled by configuration"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "requires MSB_SUPERVISOR_TEST_BINARY"]
async fn optout_rejects_start_serve_and_explicit_creation_before_state() {
    let directory = private_home();
    let config = directory.path().join("config.json");
    for from_environment in [false, true] {
        std::fs::write(
            &config,
            if from_environment {
                "{}"
            } else {
                r#"{"supervisor":{"enabled":false}}"#
            },
        )
        .unwrap();
        for args in [
            vec!["supervisor", "start"],
            vec!["supervisor", "serve"],
            vec!["create", "disabled", "--supervised"],
            vec!["create", "disabled", "--supervised", "--require-running"],
            vec!["run", "alpine:3.21", "--supervised"],
            vec!["start", "disabled", "--supervised"],
            vec![
                "snapshot",
                "restore",
                "missing-snapshot",
                "--name",
                "disabled",
                "--supervised",
            ],
            vec![
                "restore",
                "missing-snapshot",
                "--name",
                "disabled",
                "--supervised",
            ],
        ] {
            let home = directory.path().join("unused-home");
            let mut invocation = command(&home, &config);
            invocation.args(args);
            if from_environment {
                invocation.env("MSB_SUPERVISOR_ENABLED", "false");
            }
            assert_disabled(&run(&mut invocation).await);
            assert!(!home.exists(), "rejected command initialized the home");
        }
    }
}

#[tokio::test]
#[ignore = "requires MSB_SUPERVISOR_TEST_BINARY"]
async fn optout_preserves_existing_supervisor_and_allows_safe_administration() {
    let directory = private_home();
    let home = directory.path().join("home");
    let config = directory.path().join("config.json");
    std::fs::write(&config, r#"{"supervisor":{"enabled":false}}"#).unwrap();
    // Environment may override the user file; the service captures that decision at startup.
    let mut process = command(&home, &config)
        .args(["supervisor", "serve"])
        .env("MSB_SUPERVISOR_ENABLED", "true")
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let socket = supervisor_socket_path(&home);
    timeout(Duration::from_secs(15), async {
        loop {
            assert!(
                process.try_wait().unwrap().is_none(),
                "service exited before readiness"
            );
            if connect_transport(&socket).await.is_ok() {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("supervisor readiness");

    assert_disabled(&run(command(&home, &config).args(["supervisor", "start"])).await);
    let status = run(command(&home, &config).args(["supervisor", "status", "--json"])).await;
    assert!(
        status.status.success(),
        "{}",
        String::from_utf8_lossy(&status.stderr)
    );
    assert!(
        process.try_wait().unwrap().is_none(),
        "client opt-out stopped an existing service"
    );
    // Safe stop still uses the supervisor's normal durable-obligation checks.
    let stopped = run(command(&home, &config).args(["supervisor", "stop"])).await;
    assert!(
        stopped.status.success(),
        "{}",
        String::from_utf8_lossy(&stopped.stderr)
    );
    assert!(
        timeout(Duration::from_secs(10), process.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
}

#[tokio::test]
#[ignore = "requires candidate msb, firmware and VM-capable host; launches a real guest"]
async fn optout_default_creates_executes_and_removes_direct_guest() {
    let directory = private_home();
    let config = directory.path().join("config.json");
    std::fs::write(&config, r#"{"supervisor":{"enabled":false}}"#).unwrap();
    // Keep the home short enough for the runtime's Unix socket path budget.
    let home = directory.path().to_path_buf();
    let backend = Arc::new(
        LocalContext::builder()
            .home(&home)
            .config_path(&config)
            .build()
            .unwrap(),
    );
    assert!(!backend.config().supervisor.enabled);
    let result: microsandbox::MicrosandboxResult<()> = async {
        // Deliberately omit .mode(): direct ownership is the default and opt-out keeps it direct.
        let sandbox = microsandbox::Sandbox::ctx(backend.as_ref())
            .builder("optout-guest")
            .image("alpine:3.21")
            .detached(true)
            .create()
            .await?;
        let guest = sandbox.exec("echo", ["direct-optout-proof"]).await;
        let ownership = backend.db().await.unwrap().read().query_one_raw(
            Statement::from_string(DatabaseBackend::Sqlite,
                "SELECT preferred_control_mode FROM sandbox_local_control WHERE sandbox_name = 'optout-guest'")
        ).await;
        // Clean up before asserting guest output, so an assertion cannot orphan a running VM.
        sandbox.kill().await?;
        sandbox.remove_persisted().await?;
        let ownership = ownership.unwrap().unwrap();
        assert_eq!(ownership.try_get::<String>("", "preferred_control_mode").unwrap(), "direct");
        assert_eq!(guest?.stdout().unwrap(), "direct-optout-proof\n");
        Ok(())
    }
    .await;
    if let Err(error) = result {
        let path = directory.keep();
        panic!(
            "direct guest test failed: {error}; evidence retained at {}",
            path.display()
        );
    }
    assert!(!supervisor_socket_path(&home).exists());
    assert!(!home.join("run/supervisor.log").exists());
    for table in ["supervisor_operation", "supervisor_run"] {
        assert_eq!(
            count(backend.db().await.unwrap(), table).await,
            0,
            "{table}"
        );
    }
}
