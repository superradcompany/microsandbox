"""Exercise public Python request types, including omitted versus explicit None."""

import asyncio
import json
import sys
import microsandbox as m


def rule(value):
    value = dict(value)
    for key, enum in [
        ("action", m.Action),
        ("direction", m.Direction),
        ("protocol", m.Protocol),
    ]:
        if key in value:
            value[key] = enum(value[key])
    return m.Rule(**value)


def port(value, cls=m.PortBinding):
    value = dict(value)
    if "protocol" in value:
        value["protocol"] = m.PortProtocol(value["protocol"])
    return cls(**value)


def network(value):
    value = dict(value)
    for key in ("default_egress", "default_ingress"):
        if key in value:
            value[key] = m.Action(value[key])
    if "secret_violation_action" in value:
        value["secret_violation_action"] = m.ViolationAction(
            value["secret_violation_action"]
        )
    constructors = {
        "interface": m.NetworkInterfaceModification,
        "dns": m.DnsModification,
        "tls": m.TlsModification,
        "http": m.HttpModification,
        "rate_limiter": m.NetworkRateLimitModification,
    }
    for key, cls in constructors.items():
        if key not in value or value[key] is None:
            continue
        fields = dict(value[key])
        if key == "tls":
            for child, child_cls in [
                ("scoped_upstream_ca_cert", m.ScopedUpstreamCACert),
                ("scoped_verify_upstream", m.ScopedVerifyUpstream),
            ]:
                if child in fields:
                    fields[child] = tuple(child_cls(**item) for item in fields[child])
            for child, child_cls in [
                ("intercept_ca", m.InterceptCaModification),
                ("cache", m.CertCacheModification),
            ]:
                if child in fields:
                    fields[child] = child_cls(**fields[child])
        if key == "rate_limiter":
            for direction, limits in fields.items():
                if limits is not None:
                    fields[direction] = m.RateLimitModification(
                        **{
                            bucket: None if spec is None else m.TokenBucket(**spec)
                            for bucket, spec in limits.items()
                        }
                    )
        value[key] = cls(**fields)
    for key in ("rules_add", "rules_prepend", "rules_remove", "rules_replace"):
        if key in value:
            value[key] = tuple(rule(r) for r in value[key])
    if "replace" in value:
        spec = dict(value["replace"])
        for key in ("default_egress", "default_ingress"):
            if key in spec:
                spec[key] = m.Action(spec[key])
        value["replace"] = m.NetworkPolicy(
            **{**spec, "rules": tuple(rule(r) for r in spec.get("rules", []))}
        )
    for key in ("ports_add", "ports_remove", "ports_replace"):
        if key in value:
            value[key] = tuple(port(p) for p in value[key])
    if value.get("outbound_proxy") is not None:
        value["outbound_proxy"] = m.OutboundProxy(**value["outbound_proxy"])
    return m.NetworkModification(**value)


async def main():
    request = json.load(sys.stdin)
    patch = request["patch"]
    patch["policy"] = m.ModificationPolicy(patch["policy"])
    if "network" in patch:
        patch["network"] = network(patch["network"])
    if "ports" in patch:
        patch["ports"] = [port(p) for p in patch["ports"]]
    if "ports_rm" in patch:
        patch["ports_rm"] = [port(p, m.PortEndpoint) for p in patch["ports_rm"]]
    target = (
        await m.Sandbox.get_running(request["name"])
        if request.get("connected")
        else await m.Sandbox.get(request["name"])
    )
    print(json.dumps(await target.modify(**patch)))


if __name__ == "__main__":
    asyncio.run(main())
