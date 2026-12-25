//! Cloud stop must refuse unsupported flags before contacting the API.

use std::io::ErrorKind;
use std::net::TcpListener;
use std::process::Command;

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[test]
fn force_after_is_refused_before_any_cloud_request() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let api_url = format!("http://{}", listener.local_addr().unwrap());

    // A label selector lists sandboxes, and may match none, before any single one is stopped.
    for target in [&["task"][..], &["--label", "app=none"]] {
        let dir = tempfile::tempdir().unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_msb"));
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("MSB_") {
                command.env_remove(key);
            }
        }
        let output = command
            .env("MSB_CONFIG_PATH", dir.path().join("config.json"))
            .env("MSB_HOME", dir.path().join("runtime"))
            .env("MSB_BACKEND", "cloud")
            .env("MSB_API_KEY", "test-key")
            .env("MSB_API_URL", &api_url)
            .env("NO_COLOR", "1")
            .args(["stop", "--force-after", "1"])
            .args(target)
            .output()
            .expect("spawn built CLI");

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{target:?}: {stderr}");
        assert!(
            stderr.contains("--force-after is not supported for cloud sandboxes"),
            "{target:?}: {stderr}"
        );
        let request = listener.accept();
        assert!(
            matches!(&request, Err(error) if error.kind() == ErrorKind::WouldBlock),
            "{target:?} contacted the API: {request:?}"
        );
    }
}
