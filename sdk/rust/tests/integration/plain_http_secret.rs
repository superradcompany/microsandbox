//! Integration tests for plain-HTTP secret substitution.

#[cfg(feature = "local")]
use std::{
    env, fs,
    panic::{self, AssertUnwindSafe},
    time::Duration,
};
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
};

#[cfg(feature = "local")]
use futures::FutureExt;
#[cfg(feature = "local")]
use microsandbox::context::default_local_context;
use microsandbox::{NetworkPolicy, Sandbox};
#[cfg(feature = "local")]
use microsandbox_db::entity::sandbox as sandbox_entity;
#[cfg(feature = "local")]
use microsandbox_utils::SECRETS_SUBDIR;
#[cfg(feature = "local")]
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use test_utils::msb_test;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

// Constants

// Match the mirrored fixture used by the other SDK integration tests.
const ALPINE_IMAGE: &str = "ghcr.io/superradcompany/ci/alpine:latest";
const REAL_SECRET: &str = "real-secret-plain-http";
/// Placeholder the guest sees for the `API_KEY` secret: the env var name with
/// the `MSB_` prefix the runtime injects.
const PLACEHOLDER: &str = "MSB_API_KEY";

// Types

/// Minimal HTTP server that accepts one connection and returns the Authorization header value.
struct HostHttp {
    port: u16,
    handle: Option<JoinHandle<io::Result<String>>>,
}

// Methods

impl HostHttp {
    async fn start() -> io::Result<Self> {
        let v4_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
        let port = v4_listener.local_addr()?.port();
        let v6_listener = TcpListener::bind(SocketAddr::from((Ipv6Addr::LOCALHOST, port))).await?;

        let handle = tokio::spawn(async move {
            let (stream, _) = tokio::select! {
                accept = v4_listener.accept() => accept?,
                accept = v6_listener.accept() => accept?,
            };

            let mut reader = BufReader::new(stream);
            let mut auth = String::new();

            loop {
                let mut line = String::new();
                reader.read_line(&mut line).await?;
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    break;
                }
                if trimmed.to_ascii_lowercase().starts_with("authorization:") {
                    auth = trimmed
                        .split_once(':')
                        .map(|(_, value)| value)
                        .unwrap_or_default()
                        .trim()
                        .to_string();
                }
            }

            reader
                .into_inner()
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await?;

            Ok(auth)
        });

        // Wait until someone actually connected before returning, so the caller
        // knows the port is live.
        Ok(Self {
            port,
            handle: Some(handle),
        })
    }

    fn port(&self) -> u16 {
        self.port
    }

    async fn received_auth(&mut self) -> io::Result<String> {
        self.handle
            .take()
            .expect("http fixture already consumed")
            .await
            .map_err(io::Error::other)?
    }

    /// Like [`received_auth`], but returns `None` if no usable request arrived
    /// within the timeout (e.g. the proxy blocked the connection).
    async fn try_received_auth(&mut self, timeout: std::time::Duration) -> Option<String> {
        let handle = self.handle.take().expect("http fixture already consumed");
        match tokio::time::timeout(timeout, handle).await {
            Ok(joined) => joined.ok().and_then(|res| res.ok()),
            Err(_) => None,
        }
    }
}

impl Drop for HostHttp {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            h.abort();
        }
    }
}

// Functions

async fn teardown(sb: Sandbox, name: &str) {
    // Best-effort: a dropped proxy connection can break the agent pipe, so a
    // stop error here is cleanup noise, not a test failure.
    drop(sb);
    if let Ok(handle) = Sandbox::get(name).await {
        let _ = handle.stop().await;
    }
    let _ = Sandbox::remove(name).await;
}

// Tests

#[cfg(feature = "keyring")]
#[msb_test]
async fn stored_secret_survives_live_rotation_and_restart_as_a_reference() {
    check_stored_secret_lifecycle(true).await;
}

// Run against an actual older MSB_PATH to verify host resolution needs no new
// runtime wire format. Older runtimes may require restart for all rotations.
#[cfg(feature = "keyring")]
#[msb_test]
async fn stored_secret_survives_rotation_with_restart_only() {
    check_stored_secret_lifecycle(false).await;
}

#[cfg(feature = "keyring")]
async fn check_stored_secret_lifecycle(live_rotation: bool) {
    use futures::FutureExt;
    use microsandbox::{HostSecretStore, SecretSource};
    use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};

    let unique = tempfile::tempdir().unwrap();
    let reference = format!(
        "test/runtime/{}",
        unique.path().file_name().unwrap().to_string_lossy()
    );
    let _cleanup = scopeguard::guard((), |_| {
        let _ = HostSecretStore::remove(&reference);
    });
    let values = [
        "keyring-launch-secret",
        "keyring-live-secret",
        "keyring-restart-secret",
    ];
    HostSecretStore::set(&reference, values[0]).unwrap();

    let name = "keyring-secret-lifecycle";
    let mut sb = Sandbox::builder(name)
        .image(ALPINE_IMAGE)
        .cpus(1)
        .memory(256)
        .replace()
        .secret(|s| {
            s.env("API_KEY")
                .source(SecretSource::store(&reference))
                .allow_any_host_dangerous(true)
                .require_tls_identity(false)
        })
        .network(|n| {
            n.policy(NetworkPolicy::allow_all())
                .http(|http| http.deny_response(false))
        })
        .create()
        .await
        .expect("create sandbox with a stored secret");

    let result = std::panic::AssertUnwindSafe(async {
        for (index, value) in values.iter().enumerate() {
            if index > 0 {
                HostSecretStore::set(&reference, value).unwrap();
                if index == 1 && live_rotation {
                    sb.modify()
                        .secret(|s| s.env("API_KEY").source(SecretSource::store(&reference)))
                        .apply()
                        .await
                        .expect("rotate the running sandbox's secret");
                } else {
                    sb = sb.restart().await.expect("restart with the updated store value");
                }
            }

            let mut server = HostHttp::start().await.expect("http fixture");
            sb.shell(format!(
                r#"wget -O - --header="Authorization: Bearer $API_KEY" http://host.microsandbox.internal:{}/ 2>/dev/null"#,
                server.port()
            ))
            .await
            .expect("request with a substituted secret");
            let auth = server
                .try_received_auth(std::time::Duration::from_secs(5))
                .await
                .expect("proxy forwarded the request");
            assert_eq!(auth, format!("Bearer {value}"));

            let inspected = Sandbox::get(name).await.unwrap().config().await.unwrap();
            let inspected_json = serde_json::to_string(&inspected).unwrap();
            let ctx = microsandbox::context::default_local_context();
            let pools = ctx.as_local().unwrap().db().await.unwrap();
            let row = microsandbox_db::entity::sandbox::Entity::find()
                .filter(microsandbox_db::entity::sandbox::Column::Name.eq(name))
                .one(pools.read())
                .await
                .unwrap()
                .expect("sandbox row exists");
            for json in [
                Some(inspected_json.as_str()),
                Some(row.config.as_str()),
                row.active_config.as_deref(),
            ]
            .into_iter()
            .flatten()
            {
                assert!(json.contains(&reference));
                for secret in values {
                    assert!(
                        !json.contains(secret),
                        "stored config leaked secret material"
                    );
                }
            }
        }
    })
    .catch_unwind()
    .await;

    teardown(sb, name).await;
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

#[cfg(feature = "local")]
#[msb_test]
async fn auto_stored_literal_secret_persists_reference_only_and_cleans_up() {
    let values = [
        "auto-stored-launch-secret-sentinel",
        "auto-stored-live-rotate-sentinel",
    ];
    let name = "auto-stored-literal-secret";
    let mut sb = Sandbox::builder(name)
        .image(ALPINE_IMAGE)
        .cpus(1)
        .memory(256)
        .replace()
        .secret(|s| {
            s.env("API_KEY")
                .value(values[0])
                .allow_any_host_dangerous(true)
                .require_tls_identity(false)
        })
        .network(|n| {
            n.policy(NetworkPolicy::allow_all())
                .http(|http| http.deny_response(false))
        })
        .create()
        .await
        .expect("create sandbox with an auto-stored literal secret");

    let ctx = default_local_context();
    let managed_dir = ctx
        .as_local()
        .unwrap()
        .config()
        .home()
        .join(SECRETS_SUBDIR)
        .join("managed");
    let file_mode = env::var("MSB_SECRET_STORE").ok().as_deref() == Some("file");
    let count_managed_files = || -> usize {
        if !managed_dir.exists() {
            return 0;
        }

        fs::read_dir(&managed_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| !name.starts_with(".tmp."))
            })
            .count()
    };

    let result = AssertUnwindSafe(async {
        let local = ctx.as_local().unwrap();
        let pools = local.db().await.unwrap();
        let db_dir = local.config().home().join("db");

        for (index, value) in values.iter().enumerate() {
            if index == 1 {
                sb.modify()
                    .secret(|s| s.env("API_KEY").value(*value))
                    .apply()
                    .await
                    .expect("live-rotate literal secret");
            }
            if file_mode {
                // Superseded v0 entry must be cleaned up on live rotation so only 1 entry remains.
                assert_eq!(count_managed_files(), 1);
            }

            let mut server = HostHttp::start().await.expect("http fixture");
            sb.shell(format!(
                r#"wget -O - --header="Authorization: Bearer $API_KEY" http://host.microsandbox.internal:{}/ 2>/dev/null"#,
                server.port()
            ))
            .await
            .expect("request with substituted auto-stored secret");
            let auth = server
                .try_received_auth(Duration::from_secs(5))
                .await
                .expect("proxy forwarded request");
            assert_eq!(auth, format!("Bearer {value}"));

            let row = sandbox_entity::Entity::find()
                .filter(sandbox_entity::Column::Name.eq(name))
                .one(pools.read())
                .await
                .unwrap()
                .expect("sandbox row exists");
            for json in [
                Some(row.config.as_str()),
                row.active_config.as_deref(),
                row.caller_config_overrides.as_deref(),
            ]
            .into_iter()
            .flatten()
            {
                assert!(json.contains("msb-managed/"));
                for secret in values {
                    assert!(
                        !json.contains(secret),
                        "persisted sandbox row leaked literal secret"
                    );
                }
            }
            for filename in ["msb.db", "msb.db-wal"] {
                let path = db_dir.join(filename);
                if path.exists() {
                    let bytes = fs::read(&path).unwrap();
                    for secret in values {
                        assert!(
                            !bytes
                                .windows(secret.len())
                                .any(|window| window == secret.as_bytes()),
                            "{filename} leaked literal secret"
                        );
                    }
                }
            }
        }

        // Restart still resolves the rotated managed secret.
        sb = sb.restart().await.expect("restart with managed secret");
        let mut server = HostHttp::start().await.expect("http fixture");
        sb.shell(format!(
            r#"wget -O - --header="Authorization: Bearer $API_KEY" http://host.microsandbox.internal:{}/ 2>/dev/null"#,
            server.port()
        ))
        .await
        .expect("request after restart");
        let auth = server
            .try_received_auth(Duration::from_secs(5))
            .await
            .expect("proxy forwarded request after restart");
        assert_eq!(auth, format!("Bearer {}", values[1]));
    })
    .catch_unwind()
    .await;

    teardown(sb, name).await;
    if file_mode && result.is_ok() {
        assert_eq!(count_managed_files(), 0);
    }
    if let Err(payload) = result {
        panic::resume_unwind(payload);
    }
}

#[msb_test]
async fn plain_http_substitutes_secret_in_authorization_header() {
    let mut server = HostHttp::start().await.expect("http fixture");
    let port = server.port();
    let name = "plain-http-secret-auth-header";

    let sb = Sandbox::builder(name)
        .image(ALPINE_IMAGE)
        .cpus(1)
        .memory(256)
        .replace()
        .secret(|s| {
            s.env("API_KEY")
                .value(REAL_SECRET)
                .allow_any_host_dangerous(true)
                .require_tls_identity(false)
        })
        .network(|n| n.policy(NetworkPolicy::allow_all()))
        .create()
        .await
        .expect("create sandbox");

    sb.shell(format!(
        r#"wget -O - --header="Authorization: Bearer $API_KEY" http://host.microsandbox.internal:{port}/ 2>/dev/null"#
    ))
    .await
    .expect("wget");

    let auth = server.received_auth().await.expect("read fixture auth");
    assert_eq!(
        auth,
        format!("Bearer {REAL_SECRET}"),
        "proxy must substitute placeholder before forwarding; got: {auth:?}"
    );

    teardown(sb, name).await;
}

#[msb_test]
async fn plain_http_blocks_placeholder_without_substitution_or_passthrough_opt_in() {
    let mut server = HostHttp::start().await.expect("http fixture");
    let port = server.port();
    let name = "plain-http-secret-no-opt-in";

    let sb = Sandbox::builder(name)
        .image(ALPINE_IMAGE)
        .cpus(1)
        .memory(256)
        .replace()
        .secret(|s| {
            s.env("API_KEY")
                .value(REAL_SECRET)
                .allow_any_host_dangerous(true)
        })
        .network(|n| n.policy(NetworkPolicy::allow_all()))
        .create()
        .await
        .expect("create sandbox");

    sb.shell(format!(
        r#"wget -O - --header="Authorization: Bearer $API_KEY" http://host.microsandbox.internal:{port}/ 2>/dev/null"#
    ))
    .await
    .expect("wget");

    // The proxy may establish the upstream TCP connection before it sees the
    // request headers, but it must stop relaying as soon as it detects the
    // protected placeholder. An accepted connection with an empty header is
    // therefore still a blocked request, not a passthrough.
    let auth = server
        .try_received_auth(std::time::Duration::from_secs(5))
        .await
        .unwrap_or_default();
    assert!(
        !auth.contains(PLACEHOLDER) && !auth.contains(REAL_SECRET),
        "neither the placeholder nor the real secret may reach the server without explicit substitution or passthrough permission; got: {auth:?}"
    );

    teardown(sb, name).await;
}

#[msb_test]
async fn plain_http_forwards_placeholder_with_explicit_passthrough() {
    let mut server = HostHttp::start().await.expect("http fixture");
    let port = server.port();
    let name = "plain-http-secret-explicit-passthrough";

    let sb = Sandbox::builder(name)
        .image(ALPINE_IMAGE)
        .cpus(1)
        .memory(256)
        .replace()
        .secret(|s| {
            s.env("API_KEY")
                .value(REAL_SECRET)
                .allow_any_host_dangerous(true)
                .allow_placeholder_for("host.microsandbox.internal")
        })
        .network(|n| n.policy(NetworkPolicy::allow_all()))
        .create()
        .await
        .expect("create sandbox");

    sb.shell(format!(
        r#"wget -O - --header="Authorization: Bearer $API_KEY" http://host.microsandbox.internal:{port}/ 2>/dev/null"#
    ))
    .await
    .expect("wget");

    let auth = server.received_auth().await.expect("read fixture auth");
    assert!(
        auth.contains(PLACEHOLDER),
        "explicit passthrough permission must forward the placeholder unchanged; got: {auth:?}"
    );
    assert!(
        !auth.contains(REAL_SECRET),
        "passthrough permission must not substitute the real secret; got: {auth:?}"
    );

    teardown(sb, name).await;
}

#[msb_test]
async fn plain_http_invalid_host_blocks_host_bound_secret() {
    // A host-bound secret is only substituted when the proxy can prove the
    // destination host. Two requests with the same secret isolate that: one
    // with a Host header (provable → substituted), one without (unprovable →
    // withheld).
    let mut control_server = HostHttp::start().await.expect("control fixture");
    let control_port = control_server.port();
    let mut test_server = HostHttp::start().await.expect("test fixture");
    let test_port = test_server.port();
    let name = "plain-http-secret-invalid-host";

    // Host-bound secret (Exact, not Any), opted into plain-HTTP substitution.
    let sb = Sandbox::builder(name)
        .image(ALPINE_IMAGE)
        .cpus(1)
        .memory(256)
        .replace()
        .secret(|s| {
            s.env("API_KEY")
                .value(REAL_SECRET)
                .allow("host.microsandbox.internal")
                .require_tls_identity(false)
        })
        .network(|n| n.policy(NetworkPolicy::allow_all()))
        .create()
        .await
        .expect("create sandbox");

    // Control: Host present, so the host is provable. `$API_KEY` is a printf
    // arg so the shell expands it while the \r\n stay literal.
    sb.shell(format!(
        "printf 'GET / HTTP/1.0\\r\\nHost: host.microsandbox.internal\\r\\n\
         Authorization: Bearer %s\\r\\n\\r\\n' \"$API_KEY\" \
         | nc host.microsandbox.internal {control_port}"
    ))
    .await
    .expect("control nc");

    let control_auth = control_server.received_auth().await.expect("control auth");
    assert_eq!(
        control_auth,
        format!("Bearer {REAL_SECRET}"),
        "host-bound secret must be substituted when the Host is provable; got: {control_auth:?}"
    );

    // Test: no Host header. The exec outcome is irrelevant (the proxy drops the
    // connection, which can leave `nc` waiting for a response) — only what the
    // server sees. Bound the exec through the SDK so agentd kills the entire
    // process group; BusyBox `timeout` can leave a pipeline's `nc` orphaned.
    let _ = sb
        .shell_with(
            format!(
                "printf 'GET / HTTP/1.0\\r\\nAuthorization: Bearer %s\\r\\n\\r\\n' \"$API_KEY\" \
                 | nc host.microsandbox.internal {test_port}"
            ),
            |exec| exec.timeout(std::time::Duration::from_secs(5)),
        )
        .await;

    // With the host unprovable the secret is ineligible, so the request is
    // blocked and the server receives nothing. Reject both the real value and
    // the placeholder: either one reaching the server means the request was
    // relayed instead of blocked.
    let test_auth = test_server
        .try_received_auth(std::time::Duration::from_secs(5))
        .await
        .unwrap_or_default();
    assert!(
        !test_auth.contains(REAL_SECRET) && !test_auth.contains(PLACEHOLDER),
        "no secret material must reach the server when the host is unprovable; got: {test_auth:?}"
    );

    teardown(sb, name).await;
}

/// The guest receives the full denial even when the proxy closes immediately afterward.
#[msb_test]
async fn plain_http_secret_denial_delivers_json_to_guest() {
    for version in ["1.0", "1.1"] {
        let mut server = HostHttp::start().await.expect("http fixture");
        let port = server.port();
        let name = "plain-http-secret-deny-json";
        let sb = Sandbox::builder(name)
            .image("ghcr.io/superradcompany/ci/curl")
            .cpus(1)
            .memory(256)
            .user("0")
            .replace()
            .secret(|s| {
                s.env("API_KEY")
                    .value(REAL_SECRET)
                    .allow("api.allowed.test")
            })
            .network(|n| {
                n.policy(NetworkPolicy::allow_all()).http(|h| {
                    h.network_deny_message("network-only")
                        .secret_deny_message("")
                })
            })
            .create()
            .await
            .expect("create sandbox");

        let out = sb
            .shell(format!(
                r#"curl --http{version} -m 10 -sS -o /tmp/denial -w '%{{http_code}}\n' \
  -H "Authorization: Bearer $API_KEY" \
  http://host.microsandbox.internal:{port}/ && cat /tmp/denial"#
            ))
            .await
            .expect("curl denied secret");

        teardown(sb, name).await;
        let stdout = out.stdout().expect("utf8 stdout");
        let (code, body) = stdout.split_once('\n').expect("HTTP status and body");
        assert_eq!(
            code,
            "403",
            "stdout: {stdout}, stderr: {}",
            out.stderr().unwrap_or_default()
        );
        let error: serde_json::Value = serde_json::from_str(body).expect("complete JSON body");
        assert_eq!(
            error,
            serde_json::json!({
                "code": "secret_policy_denied",
                "message": "",
                "domain": "host.microsandbox.internal"
            })
        );
        let auth = tokio::time::timeout(std::time::Duration::from_secs(5), server.received_auth())
            .await
            .expect("upstream connection closes")
            .unwrap_or_default();
        assert!(
            auth.is_empty(),
            "rejected authorization reached upstream: {auth}"
        );
    }
}
