//! Integration tests for plain-HTTP secret substitution.

#[cfg(feature = "local")]
use std::{
    env, fs,
    panic::{self, AssertUnwindSafe},
    path::Path,
    time::Duration,
};
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
};

#[cfg(feature = "local")]
use futures::FutureExt;
#[cfg(all(feature = "local", feature = "keyring"))]
use keyring::{Entry as KeyringEntry, Error as KeyringError};
use microsandbox::{NetworkPolicy, Sandbox};
#[cfg(feature = "local")]
use microsandbox::{
    SandboxConfig, SecretMigrationOptions, SecretSource, context::default_local_context,
};
#[cfg(feature = "local")]
use microsandbox_db::entity::sandbox as sandbox_entity;
#[cfg(feature = "local")]
use microsandbox_types::{
    HostPattern, SecretEntry, SecretSubstitution, SecretViolationAction, SecretsConfig,
};
#[cfg(feature = "local")]
use microsandbox_utils::SECRETS_SUBDIR;
#[cfg(feature = "local")]
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, sea_query::Expr};
use test_utils::msb_test;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
#[cfg(feature = "local")]
use zeroize::Zeroizing;

// Constants

// Match the mirrored fixture used by the other SDK integration tests.
const ALPINE_IMAGE: &str = "ghcr.io/superradcompany/ci/alpine:latest";
const REAL_SECRET: &str = "real-secret-plain-http";
/// Placeholder the guest sees for the `API_KEY` secret: the env var name with
/// the `MSB_` prefix the runtime injects.
const PLACEHOLDER: &str = "MSB_API_KEY";
#[cfg(all(feature = "local", feature = "keyring"))]
const MANAGED_KEYRING_SERVICE: &str = "dev.microsandbox.managed-secret";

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

#[cfg(feature = "local")]
async fn fetch_substituted_auth(sb: &Sandbox) -> String {
    let mut server = HostHttp::start().await.expect("http fixture");
    let command = format!(
        r#"wget -O - --header="Authorization: Bearer $API_KEY" http://host.microsandbox.internal:{}/ 2>/dev/null"#,
        server.port()
    );

    sb.shell(command)
        .await
        .expect("request with substituted secret");

    server
        .try_received_auth(Duration::from_secs(5))
        .await
        .expect("proxy forwarded request")
}

#[cfg(feature = "local")]
fn count_managed_files(managed_dir: &Path) -> usize {
    if !managed_dir.exists() {
        return 0;
    }

    fs::read_dir(managed_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| !name.starts_with(".tmp."))
        })
        .count()
}

#[cfg(feature = "local")]
fn managed_secret_ref(config_json: &str, env_var: &str) -> String {
    let config: SandboxConfig =
        serde_json::from_str(config_json).expect("persisted sandbox config deserializes");
    let secrets = config
        .spec
        .network
        .secrets
        .as_ref()
        .expect("sandbox config has secrets");
    let entry = secrets
        .secrets
        .iter()
        .find(|entry| entry.env_var == env_var)
        .expect("expected secret entry exists");

    assert!(
        entry.value.is_empty(),
        "auto-stored secret entry must not persist inline plaintext"
    );

    match entry.source.as_ref() {
        Some(SecretSource::Store { reference }) if reference.starts_with("msb-managed/") => {
            reference.clone()
        }
        other => panic!("expected msb-managed/ Store reference, got {other:?}"),
    }
}

#[cfg(feature = "local")]
fn assert_persisted_row_redacts_secrets(
    row: &sandbox_entity::Model,
    db_dir: &Path,
    sentinels: &[&str],
) {
    assert!(
        row.config.contains("msb-managed/"),
        "expected managed reference in desired config"
    );
    let active = row
        .active_config
        .as_deref()
        .expect("running sandbox has active_config");
    assert!(
        active.contains("msb-managed/"),
        "expected managed reference in active_config"
    );

    for json in [
        Some(row.config.as_str()),
        Some(active),
        row.caller_config_overrides.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        for secret in sentinels {
            assert!(
                !json.contains(secret),
                "persisted sandbox row leaked literal secret"
            );
        }
    }

    if let Some(overrides) = row.caller_config_overrides.as_deref()
        && overrides.contains("API_KEY")
    {
        assert!(
            overrides.contains("msb-managed/"),
            "expected managed reference in caller_config_overrides"
        );
    }

    for filename in ["msb.db", "msb.db-wal"] {
        let path = db_dir.join(filename);
        if !path.exists() {
            continue;
        }

        let bytes = fs::read(&path).unwrap();
        for secret in sentinels {
            assert!(
                !bytes
                    .windows(secret.len())
                    .any(|window| window == secret.as_bytes()),
                "{filename} leaked literal secret"
            );
        }
    }
}

#[cfg(feature = "local")]
fn assert_managed_secret_removed(reference: &str, file_mode: bool) {
    if file_mode {
        return;
    }

    #[cfg(feature = "keyring")]
    {
        let entry = KeyringEntry::new(MANAGED_KEYRING_SERVICE, reference)
            .expect("construct managed keyring entry");
        assert!(
            matches!(entry.get_password(), Err(KeyringError::NoEntry)),
            "expected managed keyring entry `{reference}` to be removed"
        );
    }

    #[cfg(not(feature = "keyring"))]
    let _ = reference;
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
    let local = ctx.as_local().unwrap();
    let managed_dir = local.config().home().join(SECRETS_SUBDIR).join("managed");
    let file_mode = env::var("MSB_SECRET_STORE").ok().as_deref() == Some("file");
    let mut final_ref = None;

    let result = AssertUnwindSafe(async {
        let pools = local.db().await.unwrap();
        let db_dir = local.config().home().join("db");
        let mut previous_ref: Option<String> = None;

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
                assert_eq!(count_managed_files(&managed_dir), 1);
            }

            let auth = fetch_substituted_auth(&sb).await;
            assert_eq!(auth, format!("Bearer {value}"));

            let row = sandbox_entity::Entity::find()
                .filter(sandbox_entity::Column::Name.eq(name))
                .one(pools.read())
                .await
                .unwrap()
                .expect("sandbox row exists");
            assert_persisted_row_redacts_secrets(&row, &db_dir, &values);

            let current_ref = managed_secret_ref(&row.config, "API_KEY");
            if let Some(prev) = previous_ref.as_deref() {
                assert_ne!(prev, current_ref);
                assert_managed_secret_removed(prev, file_mode);
            }
            previous_ref = Some(current_ref.clone());
            final_ref = Some(current_ref);
        }

        // Restart still resolves the rotated managed secret.
        sb = sb.restart().await.expect("restart with managed secret");
        let auth = fetch_substituted_auth(&sb).await;
        assert_eq!(auth, format!("Bearer {}", values[1]));
    })
    .catch_unwind()
    .await;

    teardown(sb, name).await;
    if result.is_ok() {
        if file_mode {
            assert_eq!(count_managed_files(&managed_dir), 0);
        }
        if let Some(reference) = final_ref.as_deref() {
            assert_managed_secret_removed(reference, file_mode);
        }
    }
    if let Err(payload) = result {
        panic::resume_unwind(payload);
    }
}

#[cfg(feature = "local")]
#[msb_test]
async fn forked_sandbox_clones_managed_secret_independently_from_parent() {
    let parent_secret = "auto-stored-branch-parent-sentinel";
    let rotated_secret = "auto-stored-branch-parent-rotated";
    let sentinels = [parent_secret, rotated_secret];
    let parent_name = "auto-stored-fork-parent";
    let child_name = "auto-stored-fork-child";

    let mut parent = Some(
        Sandbox::builder(parent_name)
            .image(ALPINE_IMAGE)
            .cpus(1)
            .memory(256)
            .replace()
            .secret(|s| {
                s.env("API_KEY")
                    .value(parent_secret)
                    .allow_any_host_dangerous(true)
                    .require_tls_identity(false)
            })
            .network(|n| {
                n.policy(NetworkPolicy::allow_all())
                    .http(|http| http.deny_response(false))
            })
            .create()
            .await
            .expect("create parent sandbox with an auto-stored literal secret"),
    );
    let mut child: Option<Sandbox> = None;

    let ctx = default_local_context();
    let local = ctx.as_local().unwrap();
    let managed_dir = local.config().home().join(SECRETS_SUBDIR).join("managed");
    let file_mode = env::var("MSB_SECRET_STORE").ok().as_deref() == Some("file");
    let mut child_ref = None;

    let result = AssertUnwindSafe(async {
        let pools = local.db().await.unwrap();
        let db_dir = local.config().home().join("db");

        let forked = parent
            .as_ref()
            .unwrap()
            .fork(child_name)
            .dangerously_inherit_resources()
            .fork()
            .await
            .expect("fork child inheriting parent auto-stored secret");
        child = Some(forked);

        if file_mode {
            assert_eq!(count_managed_files(&managed_dir), 2);
        }

        let parent_row = sandbox_entity::Entity::find()
            .filter(sandbox_entity::Column::Name.eq(parent_name))
            .one(pools.read())
            .await
            .unwrap()
            .expect("parent sandbox row exists");
        let child_row = sandbox_entity::Entity::find()
            .filter(sandbox_entity::Column::Name.eq(child_name))
            .one(pools.read())
            .await
            .unwrap()
            .expect("child sandbox row exists");

        assert_persisted_row_redacts_secrets(&parent_row, &db_dir, &sentinels);
        assert_persisted_row_redacts_secrets(&child_row, &db_dir, &sentinels);

        let parent_v0_ref = managed_secret_ref(&parent_row.config, "API_KEY");
        let cloned_child_ref = managed_secret_ref(&child_row.config, "API_KEY");
        assert_ne!(parent_v0_ref, cloned_child_ref);
        child_ref = Some(cloned_child_ref.clone());

        assert_eq!(
            fetch_substituted_auth(parent.as_ref().unwrap()).await,
            format!("Bearer {parent_secret}")
        );
        assert_eq!(
            fetch_substituted_auth(child.as_ref().unwrap()).await,
            format!("Bearer {parent_secret}")
        );

        // Rotating the parent replaces only the parent's managed secret.
        parent
            .as_mut()
            .unwrap()
            .modify()
            .secret(|s| s.env("API_KEY").value(rotated_secret))
            .apply()
            .await
            .expect("live-rotate parent literal secret");
        assert_managed_secret_removed(&parent_v0_ref, file_mode);
        if file_mode {
            assert_eq!(count_managed_files(&managed_dir), 2);
        }

        let parent_rotated_row = sandbox_entity::Entity::find()
            .filter(sandbox_entity::Column::Name.eq(parent_name))
            .one(pools.read())
            .await
            .unwrap()
            .expect("rotated parent row exists");
        assert_persisted_row_redacts_secrets(&parent_rotated_row, &db_dir, &sentinels);
        let parent_v1_ref = managed_secret_ref(&parent_rotated_row.config, "API_KEY");
        assert_ne!(parent_v1_ref, parent_v0_ref);
        assert_ne!(parent_v1_ref, cloned_child_ref);

        assert_eq!(
            fetch_substituted_auth(parent.as_ref().unwrap()).await,
            format!("Bearer {rotated_secret}")
        );
        assert_eq!(
            fetch_substituted_auth(child.as_ref().unwrap()).await,
            format!("Bearer {parent_secret}")
        );

        // Removing the parent cleans up its managed secret while the child still restarts cleanly.
        teardown(parent.take().unwrap(), parent_name).await;
        assert_managed_secret_removed(&parent_v1_ref, file_mode);
        if file_mode {
            assert_eq!(count_managed_files(&managed_dir), 1);
        }

        let restarted = child
            .take()
            .unwrap()
            .restart()
            .await
            .expect("restart forked child after parent removal");
        child = Some(restarted);
        assert_eq!(
            fetch_substituted_auth(child.as_ref().unwrap()).await,
            format!("Bearer {parent_secret}")
        );
    })
    .catch_unwind()
    .await;

    if let Some(sb) = child {
        teardown(sb, child_name).await;
    } else {
        let _ = Sandbox::remove(child_name).await;
    }
    if let Some(sb) = parent {
        teardown(sb, parent_name).await;
    } else {
        let _ = Sandbox::remove(parent_name).await;
    }

    if result.is_ok() {
        if file_mode {
            assert_eq!(count_managed_files(&managed_dir), 0);
        }
        if let Some(reference) = child_ref.as_deref() {
            assert_managed_secret_removed(reference, file_mode);
        }
    }
    if let Err(payload) = result {
        panic::resume_unwind(payload);
    }
}

#[msb_test]
async fn live_secret_removal_can_disable_interception_together() {
    let name = "remove-last-tls-secret";
    let sb = Sandbox::builder(name)
        .image(ALPINE_IMAGE)
        .cpus(1)
        .memory(256)
        .replace()
        .secret(|s| s.env("API_KEY").value("before").allow("api.example.com"))
        .create()
        .await
        .unwrap();

    let before = sb
        .shell(r#"test -n "$API_KEY" && test -n "$SSL_CERT_FILE""#)
        .await
        .unwrap();
    assert!(before.status().success);
    sb.modify()
        .remove_secret("API_KEY")
        .network(|network| network.tls(|tls| tls.enabled(false)))
        .apply()
        .await
        .unwrap();
    let after = sb
        .shell(r#"test -z "${API_KEY+x}" && test -z "$SSL_CERT_FILE""#)
        .await
        .unwrap();
    teardown(sb, name).await;
    assert!(after.status().success);
}

/// One guest process sends the same placeholder on the same socket throughout.
#[msb_test]
async fn live_secret_updates_on_one_http_connection() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let listener_v6 = TcpListener::bind((Ipv6Addr::LOCALHOST, port))
        .await
        .unwrap();
    let name = "plain-http-live-secret";
    let sb = Sandbox::builder(name)
        .image(ALPINE_IMAGE)
        .cpus(1)
        .memory(256)
        .replace()
        .secret(|s| {
            s.env("API_KEY")
                .value("before")
                .allow("host.microsandbox.internal")
                .require_tls_identity(false)
        })
        .network(|n| n.policy(NetworkPolicy::allow_all()))
        .create()
        .await
        .unwrap();

    let check = async {
        let script = format!(
            r#"while read -r next; do
  printf 'GET / HTTP/1.1\r\nHost: host.microsandbox.internal:{port}\r\nAuthorization: Bearer %s\r\n\r\n' "$API_KEY"
done | nc host.microsandbox.internal {port}"#
        );
        let mut client = sb
            .exec_stream_with("sh", |exec| exec.args(["-c", &script]).stdin_pipe())
            .await
            .unwrap();
        let stdin = client.take_stdin().unwrap();
        stdin.write(b"first\n").await.unwrap();
        let (socket, _) = tokio::select! {
            result = listener.accept() => result.unwrap(),
            result = listener_v6.accept() => result.unwrap(),
        };
        let mut reader = BufReader::new(socket);
        let mut assert_request = async |expected: &str| {
            let mut headers = String::new();
            while !headers.ends_with("\r\n\r\n") {
                assert_ne!(reader.read_line(&mut headers).await.unwrap(), 0);
            }
            assert!(headers.contains(&format!("Authorization: Bearer {expected}\r\n")));
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .unwrap();
        };

        assert_request("before").await;
        sb.modify()
            .secret(|s| s.env("API_KEY").value("after"))
            .apply()
            .await
            .unwrap();
        stdin.write(b"second\n").await.unwrap();
        assert_request("after").await;

        sb.modify().remove_secret("API_KEY").apply().await.unwrap();
        let env = sb.shell(r#"printf %s "${API_KEY-unset}""#).await.unwrap();
        assert_eq!(env.stdout().unwrap(), "unset");
        stdin.write(b"third\n").await.unwrap();
        assert_request("$MSB_API_KEY").await;

        // Allowing a restart must still keep the original process and socket alive.
        sb.modify()
            .secret(|s| {
                s.env("REPLACEMENT")
                    .placeholder("$MSB_API_KEY")
                    .value("replacement")
                    .allow("host.microsandbox.internal")
                    .require_tls_identity(false)
            })
            .restart()
            .apply()
            .await
            .unwrap();
        let env = sb
            .shell(r#"printf '%s %s' "${API_KEY-unset}" "$REPLACEMENT""#)
            .await
            .unwrap();
        assert_eq!(env.stdout().unwrap(), "unset $MSB_API_KEY");
        stdin.write(b"fourth\n").await.unwrap();
        assert_request("replacement").await;

        // Hand the placeholder back in one update, without a gap in substitution.
        sb.modify()
            .remove_secret("REPLACEMENT")
            .secret(|s| {
                s.env("API_KEY")
                    .value("restored")
                    .allow("host.microsandbox.internal")
                    .require_tls_identity(false)
            })
            .apply()
            .await
            .unwrap();
        let env = sb
            .shell(r#"printf '%s %s' "$API_KEY" "${REPLACEMENT-unset}""#)
            .await
            .unwrap();
        assert_eq!(env.stdout().unwrap(), "$MSB_API_KEY unset");
        stdin.write(b"fifth\n").await.unwrap();
        assert_request("restored").await;

        stdin.close().await.unwrap();
        drop(reader);
        client.wait().await.unwrap();
    };
    let result = tokio::time::timeout(std::time::Duration::from_secs(30), check).await;
    teardown(sb, name).await;
    result.expect("live secret requests timed out");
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

#[cfg(feature = "local")]
#[msb_test]
async fn migrated_legacy_literal_secret_boots_substitutes_and_cleans_up() {
    let legacy_secret = "legacy-pre-086-secret-sentinel";
    let name = "migrated-legacy-literal-secret";

    let initial = Sandbox::builder(name)
        .image(ALPINE_IMAGE)
        .cpus(1)
        .memory(256)
        .replace()
        .network(|n| {
            n.policy(NetworkPolicy::allow_all())
                .http(|http| http.deny_response(false))
        })
        .create()
        .await
        .expect("create baseline sandbox");
    initial.stop().await.expect("stop baseline sandbox");
    drop(initial);

    let ctx = default_local_context();
    let local = ctx.as_local().unwrap();
    let managed_dir = local.config().home().join(SECRETS_SUBDIR).join("managed");
    let file_mode = env::var("MSB_SECRET_STORE").ok().as_deref() == Some("file");
    let mut sb: Option<Sandbox> = None;
    let mut migrated_ref: Option<String> = None;

    let result = AssertUnwindSafe(async {
        let pools = local.db().await.unwrap();
        let db_dir = local.config().home().join("db");
        let row = sandbox_entity::Entity::find()
            .filter(sandbox_entity::Column::Name.eq(name))
            .one(pools.read())
            .await
            .unwrap()
            .expect("baseline sandbox row exists");

        // Overwrite the stopped row with a legacy pre-v0.8.5 inline literal secret.
        let mut legacy_cfg: SandboxConfig = serde_json::from_str(&row.config).unwrap();
        legacy_cfg.spec.network.secrets = Some(SecretsConfig {
            secrets: vec![SecretEntry {
                env_var: "API_KEY".to_string(),
                value: Zeroizing::new(legacy_secret.to_string()),
                source: None,
                placeholder: PLACEHOLDER.to_string(),
                allowed_hosts: vec![HostPattern::Any],
                substitution: SecretSubstitution::default(),
                passthrough_hosts: Vec::new(),
                violation_action: Some(SecretViolationAction::Block),
                require_tls_identity: false,
            }],
            ..Default::default()
        });
        let legacy_json = serde_json::to_string(&legacy_cfg).unwrap();
        assert!(legacy_json.contains(legacy_secret));

        sandbox_entity::Entity::update_many()
            .col_expr(sandbox_entity::Column::Config, Expr::value(legacy_json))
            .col_expr(
                sandbox_entity::Column::CallerConfigOverrides,
                Expr::value(Option::<String>::None),
            )
            .filter(sandbox_entity::Column::Id.eq(row.id))
            .exec(pools.write())
            .await
            .unwrap();

        let report = local
            .migrate_secrets(&SecretMigrationOptions {
                sandbox: Some(name.to_string()),
                to: None,
                dry_run: false,
                prune_source: false,
            })
            .await
            .expect("migrate legacy literal secret");
        assert_eq!(report.sandboxes_migrated, 1);
        assert_eq!(report.secrets_migrated, 1);
        assert!(report.compacted);

        let migrated_row = sandbox_entity::Entity::find()
            .filter(sandbox_entity::Column::Id.eq(row.id))
            .one(pools.read())
            .await
            .unwrap()
            .expect("migrated row exists");
        assert!(!migrated_row.config.contains(legacy_secret));

        let migrated_cfg: SandboxConfig = serde_json::from_str(&migrated_row.config).unwrap();
        let entry = &migrated_cfg.spec.network.secrets.as_ref().unwrap().secrets[0];
        assert!(entry.value.is_empty());
        let reference = match entry.source.as_ref() {
            Some(SecretSource::Store { reference }) if reference.starts_with("msb-managed/") => {
                reference.clone()
            }
            other => panic!("expected msb-managed/ reference after migration, got {other:?}"),
        };
        migrated_ref = Some(reference);

        for filename in ["msb.db", "msb.db-wal"] {
            let path = db_dir.join(filename);
            if path.exists() {
                let bytes = fs::read(&path).unwrap();
                assert!(
                    !bytes
                        .windows(legacy_secret.len())
                        .any(|window| window == legacy_secret.as_bytes()),
                    "{filename} retained legacy secret after migration + vacuum"
                );
            }
        }

        let started = Sandbox::start(name)
            .await
            .expect("boot migrated sandbox");
        sb = Some(started);

        let mut server = HostHttp::start().await.expect("http fixture");
        let command = format!(
            r#"wget -O - --header="Authorization: Bearer $API_KEY" http://host.microsandbox.internal:{}/ 2>/dev/null"#,
            server.port()
        );
        sb.as_ref()
            .unwrap()
            .shell(command)
            .await
            .expect("request with migrated secret");
        let auth = server
            .try_received_auth(Duration::from_secs(5))
            .await
            .expect("proxy forwarded request");
        assert_eq!(auth, format!("Bearer {legacy_secret}"));
    })
    .catch_unwind()
    .await;

    if let Some(running) = sb {
        teardown(running, name).await;
    } else {
        let _ = Sandbox::remove(name).await;
    }

    if result.is_ok() {
        if file_mode {
            let remaining = if managed_dir.exists() {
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
            } else {
                0
            };
            assert_eq!(remaining, 0);
        } else {
            #[cfg(feature = "keyring")]
            if let Some(reference) = migrated_ref.as_deref() {
                let entry = KeyringEntry::new("dev.microsandbox.managed-secret", reference)
                    .expect("construct managed keyring entry");
                assert!(
                    matches!(entry.get_password(), Err(KeyringError::NoEntry)),
                    "expected migrated keyring entry `{reference}` to be removed on sandbox deletion"
                );
            }
        }
    }
    if let Err(payload) = result {
        panic::resume_unwind(payload);
    }
}
