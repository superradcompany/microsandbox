//! Guest firewall changes cannot weaken the host's network policy.

use std::{panic::AssertUnwindSafe, time::Duration};

use futures::FutureExt;
use microsandbox::{NetworkPolicy, Sandbox};
use microsandbox_network::policy::{Action, Destination, Rule};
use test_utils::msb_test;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const IMAGE: &str = "ghcr.io/superradcompany/ci/alpine";
const MIRROR_SUFFIX: &str = ".alpinelinux.org";
const MIRROR: &str = "cdn.alpinelinux.org";

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

async fn run_with_retry(sandbox: &Sandbox, label: &str, command: &str, timeout: Duration) {
    let mut last_error = String::new();
    for attempt in 1..=3 {
        let output = sandbox
            .exec_with("sh", |e| e.args(["-ec", command]).timeout(timeout))
            .await
            .unwrap_or_else(|err| panic!("{label} failed to execute on attempt {attempt}: {err}"));
        if output.status().code == 0 {
            return;
        }
        last_error = format!(
            "attempt {attempt} exited with {}: stdout={} stderr={}",
            output.status().code,
            output.stdout().unwrap_or_default(),
            output.stderr().unwrap_or_default(),
        );
        if attempt < 3 {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
    panic!("{label} failed after 3 attempts: {last_error}");
}

/// Each destructive flush gets a fresh guest, and cleanup also runs on assertion failure.
async fn assert_flush_preserves_policy(name: &str, flush: &str) {
    let policy = NetworkPolicy {
        default_egress: Action::Deny,
        default_ingress: Action::Allow,
        rules: vec![Rule::allow_egress(Destination::DomainSuffix(
            MIRROR_SUFFIX.parse().unwrap(),
        ))],
    };
    let sandbox = Sandbox::builder(name)
        .image(IMAGE)
        .cpus(1)
        .memory(256)
        .user("0")
        .replace()
        .max_duration(Duration::from_secs(300))
        .network(|n| n.policy(policy).strict(false))
        .create()
        .await
        .expect("create firewall test sandbox");

    let result = AssertUnwindSafe(async {
        run_with_retry(
            &sandbox,
            "install firewall tools",
            "apk add --no-cache --quiet --no-progress curl iptables nftables",
            Duration::from_secs(120),
        )
        .await;

        let control_command =
            format!("curl -fsS --max-time 30 https://{MIRROR}/alpine/MIRRORS.txt >/dev/null");
        run_with_retry(
            &sandbox,
            "allowed HTTP control",
            &control_command,
            Duration::from_secs(45),
        )
        .await;

        let flushed = sandbox.shell(flush).await.expect("flush guest firewall");
        assert_eq!(
            flushed.status().code,
            0,
            "{}",
            flushed.stderr().unwrap_or_default()
        );

        let response = sandbox
            .shell("curl -sS --max-time 15 -o /tmp/denied-body -w '%{http_code}\\n' http://1.0.0.1/; rc=$?; cat /tmp/denied-body; exit \"$rc\"")
            .await
            .expect("HTTP probe after flush");
        assert_eq!(
            response.status().code,
            0,
            "{}",
            response.stderr().unwrap_or_default()
        );
        let stdout = response.stdout().expect("HTTP denial output");
        let (code, body) = stdout.split_once('\n').expect("HTTP status and body");
        assert_eq!(code, "403", "{stdout}");
        let denial: serde_json::Value = serde_json::from_str(body).expect("policy denial JSON");
        assert_eq!(denial["code"], "network_policy_denied");

        run_with_retry(
            &sandbox,
            "allowed control after flush",
            &control_command,
            Duration::from_secs(45),
        )
        .await;
    })
    .catch_unwind()
    .await;

    let stopped = sandbox.stop().await;
    drop(sandbox);
    let removed = Sandbox::remove(name).await;
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
    stopped.expect("stop firewall test sandbox");
    removed.expect("remove firewall test sandbox");
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[msb_test]
async fn iptables_flush_cannot_bypass_host_policy() {
    assert_flush_preserves_policy("tdr-guest-iptables", "iptables -F").await;
}

#[msb_test]
async fn nftables_flush_cannot_bypass_host_policy() {
    assert_flush_preserves_policy("tdr-guest-nftables", "nft flush ruleset").await;
}
