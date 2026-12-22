use std::time::Duration;

use microsandbox_image::{GlobalCache, Platform, PullOptions, PullPolicy, Reference, Registry};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};

#[tokio::test]
async fn registry_builder_forwards_user_agent_on_https_connect_tunnel() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let captured = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let captured_task = std::sync::Arc::clone(&captured);
    let server = tokio::spawn(async move {
        loop {
            let (mut stream, _) = match listener.accept().await {
                Ok(pair) => pair,
                Err(_) => break,
            };
            let captured_conn = std::sync::Arc::clone(&captured_task);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                loop {
                    let mut byte = [0u8; 1];
                    match stream.read(&mut byte).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {
                            buf.push(byte[0]);
                            if buf.ends_with(b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                captured_conn
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf).into_owned());
                let _ = stream
                    .write_all(b"HTTP/1.1 403 User-AgentNotAuthorize\r\nContent-Length: 0\r\n\r\n")
                    .await;
            });
        }
    });

    // Dedicated integration-test binary so mutating HTTPS_PROXY cannot race sibling tests.
    unsafe {
        std::env::set_var("HTTPS_PROXY", format!("http://{proxy_addr}"));
        std::env::remove_var("NO_PROXY");
        std::env::remove_var("no_proxy");
    }

    let tmp = tempfile::tempdir().unwrap();
    let cache = GlobalCache::new(tmp.path()).unwrap();
    let registry = Registry::builder(Platform::host_linux(), cache)
        .user_agent("curl/8.14.1")
        .build()
        .unwrap();

    let image_ref: Reference = "ghcr.io/example/image:latest".parse().unwrap();
    let options = PullOptions {
        pull_policy: PullPolicy::Always,
        ..Default::default()
    };
    let result = timeout(
        Duration::from_secs(20),
        registry.pull_with_metadata(&image_ref, &options, None),
    )
    .await
    .expect("pull stalled against mock CONNECT proxy");
    server.abort();
    assert!(result.is_err(), "mock proxy returned 403");

    let requests = captured.lock().unwrap();
    let request = requests
        .first()
        .expect("expected at least one CONNECT request");
    assert!(
        request.starts_with("CONNECT ghcr.io:443 HTTP/1.1\r\n"),
        "unexpected CONNECT request line: {request:?}"
    );
    assert!(
        request
            .lines()
            .any(|line| line.eq_ignore_ascii_case("user-agent: curl/8.14.1")),
        "missing configured User-Agent on CONNECT request: {request:?}"
    );
}
