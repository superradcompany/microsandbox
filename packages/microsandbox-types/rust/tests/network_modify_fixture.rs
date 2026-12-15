//! Verify shared cross-language network modification contract fixtures against Rust types.

use microsandbox_types::modify::{
    ChangeKind, ModificationDisposition, PlannedChange, SandboxModificationPatch,
    SandboxModificationPlan, SecretChangeKind,
};
use microsandbox_types::{Action, SecretViolationAction};
use serde_json::Value;

const FIXTURE: &str = include_str!("fixtures/network-modify-v1.json");

#[test]
fn network_modify_fixture_round_trips_omission_clears_and_replacements() {
    let fixture: Value = serde_json::from_str(FIXTURE).expect("valid fixture JSON");
    assert_eq!(fixture["schema_version"], 1);
    let cases = fixture["cases"].as_object().expect("cases object");

    // 1. Omitted fields stay None and serialize back without synthesizing keys.
    let omitted: SandboxModificationPatch =
        serde_json::from_value(cases["omitted_fields"].clone()).unwrap();
    let net = omitted.network.as_ref().expect("network present");
    assert_eq!(net.max_tcp_connections, None);
    assert_eq!(net.outbound_proxy, None);
    assert_eq!(net.ports_replace, None);
    assert_eq!(net.replace, None);
    assert_eq!(
        serde_json::to_value(net).unwrap(),
        cases["omitted_fields"]["network"]
    );

    // 2. Explicit nulls decode as Some(None) and round-trip as explicit JSON null.
    let clears: SandboxModificationPatch =
        serde_json::from_value(cases["explicit_clears"].clone()).unwrap();
    let net = clears.network.as_ref().expect("network present");
    assert_eq!(net.max_tcp_connections, Some(None));
    assert_eq!(net.max_inbound_tcp_connections, Some(None));
    assert_eq!(net.max_udp_connections, Some(None));
    assert_eq!(net.tcp_accept_queue_size, Some(None));
    assert_eq!(net.outbound_proxy, Some(None));
    assert_eq!(
        net.http.as_ref().and_then(|h| h.deny_message.as_ref()),
        Some(&None)
    );
    let ca = net
        .tls
        .as_ref()
        .and_then(|t| t.intercept_ca.as_ref())
        .expect("intercept_ca present");
    assert_eq!(ca.cert_path, Some(None));
    assert_eq!(ca.key_path, Some(None));
    assert_eq!(
        serde_json::to_value(net).unwrap(),
        cases["explicit_clears"]["network"]
    );

    // 3. Empty policy & port replacements stay Some(empty) rather than omitted.
    let empty_repl: SandboxModificationPatch =
        serde_json::from_value(cases["empty_replacements"].clone()).unwrap();
    let net = empty_repl.network.as_ref().expect("network present");
    let replace = net.replace.as_ref().expect("replace policy");
    assert!(replace.rules.is_empty());
    assert_eq!(replace.default_egress, Action::Deny);
    assert_eq!(replace.default_ingress, Action::Deny);
    assert_eq!(net.ports_replace.as_deref(), Some(&[][..]));
    assert_eq!(
        serde_json::to_value(net).unwrap(),
        cases["empty_replacements"]["network"]
    );

    // 4. Empty rules_replace stays Some([]) rather than omitted.
    let empty_rules: SandboxModificationPatch =
        serde_json::from_value(cases["empty_rules_replace"].clone()).unwrap();
    let net = empty_rules.network.as_ref().expect("network present");
    assert_eq!(net.rules_replace.as_deref(), Some(&[][..]));
    assert_eq!(
        serde_json::to_value(net).unwrap(),
        cases["empty_rules_replace"]["network"]
    );

    // 5. Full TLS settings + trust_host_cas round-trip losslessly.
    let tls_case: SandboxModificationPatch =
        serde_json::from_value(cases["tls_settings"].clone()).unwrap();
    let net = tls_case.network.as_ref().expect("network present");
    assert_eq!(net.trust_host_cas, Some(true));
    assert_eq!(
        serde_json::to_value(net).unwrap(),
        cases["tls_settings"]["network"]
    );

    // 6. Connection limits, DNS, HTTP, NAT64, and secret violation action round-trip.
    let limits: SandboxModificationPatch =
        serde_json::from_value(cases["connection_limits_and_security"].clone()).unwrap();
    let net = limits.network.as_ref().expect("network present");
    assert_eq!(net.strict, Some(true));
    assert_eq!(net.max_tcp_connections, Some(Some(128)));
    assert_eq!(net.max_inbound_tcp_connections, Some(Some(32)));
    assert_eq!(net.max_udp_connections, Some(Some(64)));
    assert_eq!(net.tcp_accept_queue_size, Some(Some(256)));
    assert_eq!(
        net.secret_violation_action,
        Some(SecretViolationAction::BlockAndLog)
    );
    assert_eq!(
        serde_json::to_value(net).unwrap(),
        cases["connection_limits_and_security"]["network"]
    );

    // 7. Value-free SandboxModificationPlan decodes with expected dispositions and no secret values.
    let plan: SandboxModificationPlan =
        serde_json::from_value(fixture["value_free_plan"].clone()).unwrap();
    assert_eq!(plan.sandbox, "demo");
    assert!(plan.applied);
    assert_eq!(plan.changes.len(), 3);
    assert!(matches!(
        &plan.changes[0],
        PlannedChange::Config(change)
            if change.field == "network.strict"
                && change.change == ChangeKind::Updated
                && change.disposition == ModificationDisposition::Live
    ));
    assert!(matches!(
        &plan.changes[1],
        PlannedChange::Config(change)
            if change.field == "network.tcp_accept_queue_size"
                && change.disposition == ModificationDisposition::RequiresRestart
    ));
    assert!(matches!(
        &plan.changes[2],
        PlannedChange::Secret(change)
            if change.field == "secret"
                && change.name == "API_KEY"
                && change.change == SecretChangeKind::Rotated
                && change.disposition == ModificationDisposition::Live
                && change.allow_hosts == ["api.example.com"]
    ));
    assert_eq!(
        serde_json::to_value(&plan).unwrap(),
        fixture["value_free_plan"]
    );
}
