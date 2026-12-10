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
const MIRROR: &str = "dl-cdn.alpinelinux.org";

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Each destructive flush gets a fresh guest, and cleanup also runs on assertion failure.
async fn assert_flush_preserves_policy(name: &str, flush: &str) {
    let policy = NetworkPolicy {
        default_egress: Action::Deny,
        default_ingress: Action::Allow,
        rules: vec![Rule::allow_egress(Destination::Domain(
            MIRROR.parse().unwrap(),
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
        let install = sandbox
            .exec_with("sh", |e| {
                e.args(["-ec", "apk add --no-cache --quiet --no-progress curl iptables nftables"])
                    .timeout(Duration::from_secs(120))
            })
            .await
            .expect("install firewall tools");
        assert_eq!(install.status().code, 0, "{}", install.stderr().unwrap_or_default());

        let control_command = format!("curl -fsS --max-time 30 https://{MIRROR}/alpine/MIRRORS.txt >/dev/null");
        let before = sandbox.shell(&control_command).await.expect("allowed HTTP control");
        assert_eq!(before.status().code, 0, "{}", before.stderr().unwrap_or_default());

        let flushed = sandbox.shell(flush).await.expect("flush guest firewall");
        assert_eq!(flushed.status().code, 0, "{}", flushed.stderr().unwrap_or_default());

        let response = sandbox
            .shell("curl -sS --max-time 15 -o /tmp/denied-body -w '%{http_code}\\n' http://1.0.0.1/; rc=$?; cat /tmp/denied-body; exit \"$rc\"")
            .await
            .expect("HTTP probe after flush");
        assert_eq!(response.status().code, 0, "{}", response.stderr().unwrap_or_default());
        let stdout = response.stdout().expect("HTTP denial output");
        let (code, body) = stdout.split_once('\n').expect("HTTP status and body");
        assert_eq!(code, "403", "{stdout}");
        let denial: serde_json::Value = serde_json::from_str(body).expect("policy denial JSON");
        assert_eq!(denial["code"], "network_policy_denied");

        let after = sandbox.shell(&control_command).await.expect("allowed control after flush");
        assert_eq!(after.status().code, 0, "{}", after.stderr().unwrap_or_default());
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
