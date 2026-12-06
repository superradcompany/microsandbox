"""Unit tests for the sandbox modify stub surface."""

from __future__ import annotations

import ast
from pathlib import Path

from microsandbox import ModificationNotConfirmedError

STUB_PATH = Path(__file__).parent.parent / "microsandbox" / "_microsandbox.pyi"
MODIFY_PATH = Path(__file__).parent.parent / "microsandbox" / "modify.py"

EXPECTED_KWARGS = [
    "cpus",
    "max_cpus",
    "memory",
    "max_memory",
    "root_disk_size",
    "env",
    "env_rm",
    "labels",
    "labels_rm",
    "workdir",
    "secrets",
    "secrets_rm",
    "mounts",
    "mounts_rm",
    "ports",
    "ports_rm",
    "network",
    "policy",
    "dry_run",
]


def _class_method(tree: ast.Module, class_name: str, method_name: str) -> ast.AsyncFunctionDef:
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == class_name:
            for item in node.body:
                if isinstance(item, ast.AsyncFunctionDef) and item.name == method_name:
                    return item
            raise AssertionError(f"{class_name}.{method_name} missing from stub")
    raise AssertionError(f"class {class_name} missing from stub")


def _stub_tree() -> ast.Module:
    return ast.parse(STUB_PATH.read_text())


def test_secret_modify_spec_keys() -> None:
    tree = ast.parse(MODIFY_PATH.read_text())
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == "SecretModifySpec":
            keys = [
                item.target.id
                for item in node.body
                if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name)
            ]
            assert keys == [
                "env", "value", "store", "placeholder", "allowed_hosts",
                "substitution", "violation_action", "require_tls_identity",
                "allow_placeholder_for", "passthrough",
            ]
            return
    raise AssertionError("SecretModifySpec missing from public types")


def test_sandbox_modify_stub_signature() -> None:
    tree = _stub_tree()
    for class_name in ("Sandbox",):
        method = _class_method(tree, class_name, "modify")
        kwargs = [arg.arg for arg in method.args.kwonlyargs]
        assert kwargs == EXPECTED_KWARGS
        # All modify kwargs are optional.
        assert len(method.args.kw_defaults) == len(kwargs)
        assert all(default is not None for default in method.args.kw_defaults)
        assert isinstance(method.returns, ast.Name)
        assert method.returns.id == "SandboxModificationPlan"


def test_resize_status_stubs() -> None:
    tree = _stub_tree()
    for class_name in ("Sandbox",):
        status = _class_method(tree, class_name, "resize_status")
        assert [arg.arg for arg in status.args.args] == ["self"]
        wait = _class_method(tree, class_name, "wait_until_resized")
        assert [arg.arg for arg in wait.args.kwonlyargs] == ["timeout"]
        assert isinstance(wait.args.kw_defaults[0], ast.Constant)
        assert wait.args.kw_defaults[0].value is None


def test_resize_timeout_error_is_timeout() -> None:
    from microsandbox import MicrosandboxError, ResizeTimeoutError

    error = ResizeTimeoutError("resize did not converge")
    assert isinstance(error, MicrosandboxError)
    assert isinstance(error, TimeoutError)
    assert error.code == "resize-timeout"


def test_modification_not_confirmed_error_preserves_message() -> None:
    message = (
        "the change did not complete as asked: "
        "the running sandbox does not hold the secret"
    )
    error = ModificationNotConfirmedError(message)

    assert str(error) == message
    assert error.code == "modification-not-confirmed"


def test_shared_network_modify_fixture() -> None:
    import json

    from microsandbox import (
        Action,
        CertCacheModification,
        ChangeKind,
        DnsModification,
        HttpModification,
        InterceptCaModification,
        ModificationDisposition,
        ModificationPolicy,
        NetworkModification,
        NetworkPolicy,
        PlannedChangeKind,
        ScopedUpstreamCACert,
        ScopedVerifyUpstream,
        SecretChangeKind,
        TlsModification,
        ViolationAction,
    )

    fixture_path = (
        Path(__file__).resolve().parents[3]
        / "packages"
        / "protocol-fixtures"
        / "network-modify-v1.json"
    )
    fixture = json.loads(fixture_path.read_text())
    assert fixture["schema_version"] == 1
    cases = fixture["cases"]

    # Value-free plan conforms to Python's plan enums and structure.
    plan = fixture["value_free_plan"]
    assert plan["sandbox"] == "demo"
    assert plan["applied"] is True
    assert ModificationPolicy(plan["policy"]) is ModificationPolicy.NO_RESTART
    assert len(plan["changes"]) == 3
    first, second, third = plan["changes"]
    assert PlannedChangeKind(first["kind"]) is PlannedChangeKind.CONFIG
    assert first["field"] == "network.strict"
    assert ChangeKind(first["change"]) is ChangeKind.UPDATED
    assert ModificationDisposition(first["disposition"]) is ModificationDisposition.LIVE
    assert PlannedChangeKind(second["kind"]) is PlannedChangeKind.CONFIG
    assert (
        ModificationDisposition(second["disposition"])
        is ModificationDisposition.REQUIRES_RESTART
    )
    assert PlannedChangeKind(third["kind"]) is PlannedChangeKind.SECRET
    assert third["name"] == "API_KEY"
    assert SecretChangeKind(third["change"]) is SecretChangeKind.ROTATED
    assert ModificationDisposition(third["disposition"]) is ModificationDisposition.LIVE

    # Explicit clears preserve explicit None rather than omitting keys.
    clears = NetworkModification(
        max_tcp_connections=None,
        max_inbound_tcp_connections=None,
        max_udp_connections=None,
        tcp_accept_queue_size=None,
        outbound_proxy=None,
        http=HttpModification(deny_message=None),
        tls=TlsModification(intercept_ca=InterceptCaModification(cert_path=None, key_path=None)),
    )._to_dict()
    for key in (
        "max_tcp_connections",
        "max_inbound_tcp_connections",
        "max_udp_connections",
        "tcp_accept_queue_size",
        "outbound_proxy",
    ):
        assert key in clears and clears[key] is None
        assert cases["explicit_clears"]["network"][key] is None
    assert clears["http"] == cases["explicit_clears"]["network"]["http"]
    assert clears["tls"] == cases["explicit_clears"]["network"]["tls"]

    # Omitted fields stay absent from the sparse payload.
    omitted = NetworkModification()._to_dict()
    for key in ("max_tcp_connections", "outbound_proxy", "ports_replace", "replace"):
        assert key not in omitted
        assert key not in cases["omitted_fields"]["network"]

    # Empty replacements preserve empty lists and explicit deny defaults.
    empty_replacements = NetworkModification(
        replace=NetworkPolicy(
            rules=(),
            default_egress=Action.DENY,
            default_ingress=Action.DENY,
        ),
        ports_replace=(),
    )._to_dict()
    expected_empty = cases["empty_replacements"]["network"]
    assert empty_replacements["ports_replace"] == expected_empty["ports_replace"]
    assert (
        empty_replacements["replace"]["default_egress"]
        == expected_empty["replace"]["default_egress"]
    )
    assert (
        empty_replacements["replace"]["default_ingress"]
        == expected_empty["replace"]["default_ingress"]
    )
    assert empty_replacements["replace"].get("rules", []) == expected_empty["replace"]["rules"]

    empty_rules = NetworkModification(rules_replace=())._to_dict()
    assert (
        empty_rules["rules_replace"].get("rules", [])
        == cases["empty_rules_replace"]["network"]["rules_replace"]
    )

    # TLS settings and trust_host_cas match the shared fixture values.
    tls_settings = NetworkModification(
        tls=TlsModification(
            enabled=True,
            intercepted_ports=(443, 8443),
            bypass=("internal.local",),
            verify_upstream=True,
            block_quic_on_intercept=True,
            upstream_ca_cert=("/etc/ssl/custom.pem",),
            scoped_upstream_ca_cert=(
                ScopedUpstreamCACert(pattern="*.internal", path="/etc/ssl/internal.pem"),
            ),
            scoped_verify_upstream=(
                ScopedVerifyUpstream(pattern="selfsigned.local", verify=False),
            ),
            intercept_ca=InterceptCaModification(
                cert_path="/etc/ssl/ca.pem",
                key_path="/etc/ssl/ca.key",
            ),
            cache=CertCacheModification(capacity=128, validity_hours=24),
        ),
        trust_host_cas=True,
    )._to_dict()
    expected_tls = cases["tls_settings"]["network"]
    assert tls_settings["trust_host_cas"] == expected_tls["trust_host_cas"]
    assert tls_settings["tls"] == expected_tls["tls"]

    # Connection limits and security settings match the shared fixture values.
    limits = NetworkModification(
        dns=DnsModification(
            nameservers=("1.1.1.1:53",),
            rebind_protection=True,
            query_timeout_ms=2500,
        ),
        http=HttpModification(
            deny_response=True,
            deny_response_format="json",
            deny_message="blocked",
        ),
        strict=True,
        max_tcp_connections=128,
        max_inbound_tcp_connections=32,
        max_udp_connections=64,
        tcp_accept_queue_size=256,
        nat64_prefixes=("64:ff9b::/96",),
        secret_violation_action=ViolationAction.BLOCK_AND_LOG,
    )._to_dict()
    expected = cases["connection_limits_and_security"]["network"]
    for key, value in expected.items():
        got = limits[key]
        if isinstance(got, tuple):
            got = list(got)
        if key == "dns":
            got = {**got, "nameservers": list(got["nameservers"])}
        assert got == value, f"mismatch for {key}: {got!r} != {value!r}"
