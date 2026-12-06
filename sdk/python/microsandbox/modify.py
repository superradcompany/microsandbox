"""Sandbox modification requests, sparse settings, and results."""

from __future__ import annotations

import enum
from collections.abc import Sequence
from dataclasses import KW_ONLY, dataclass, fields
from typing import Literal, TypeAlias, TypedDict

from . import types as _types


class ModificationPolicy(_types.StrEnum):
    NO_RESTART = "no_restart"
    NEXT_START = "next_start"
    RESTART = "restart"


class PlannedChangeKind(_types.StrEnum):
    CONFIG = "config"
    SECRET = "secret"


class ChangeKind(_types.StrEnum):
    ADDED = "added"
    UPDATED = "updated"
    REMOVED = "removed"


class SecretChangeKind(_types.StrEnum):
    ADDED = "added"
    ROTATED = "rotated"
    REMOVED = "removed"
    RENAMED = "renamed"
    HOSTS_UPDATED = "hosts updated"
    PLACEHOLDER_UPDATED = "placeholder updated"


class ModificationDisposition(_types.StrEnum):
    LIVE = "live"
    NEXT_START = "next start"
    REQUIRES_RESTART = "requires restart"
    UNSUPPORTED = "unsupported"


class ResourceKind(_types.StrEnum):
    CPUS = "cpus"
    MEMORY = "memory"


class ResizeOutcome(_types.StrEnum):
    """Operation ownership outcome, separate from resource convergence."""

    PENDING = "pending"
    APPLIED = "applied"
    SUPERSEDED = "superseded"


class ResizeObservation(_types.StrEnum):
    """Availability of authoritative evidence for the latest operation read."""

    AVAILABLE = "available"
    UNSUPPORTED = "unsupported"
    PAUSED = "paused"
    UNAVAILABLE = "unavailable"


class ResourceConvergenceState(_types.StrEnum):
    ACCEPTED = "accepted"
    CONVERGING = "converging"
    APPLIED = "applied"
    GUEST_REFUSED = "guest-refused"
    FAILED = "failed"


class SecretModifySpec(TypedDict, total=False):
    """Desired state for one secret passed to ``Sandbox.modify``.

    ``env``, ``value``, and ``store`` are mutually exclusive secret sources.
    Omitted policy fields preserve existing settings. ``passthrough`` is a
    deprecated alias for ``allow_placeholder_for``; both host lists are combined.
    """

    env: str
    value: str
    store: str
    placeholder: str
    allowed_hosts: list[str]
    substitution: _types.SecretSubstitution
    violation_action: _types.ViolationAction
    require_tls_identity: bool
    allow_placeholder_for: Sequence[str]
    passthrough: Sequence[str]


class ModificationConflict(TypedDict):
    """A conflict that prevents a sandbox modification from applying."""

    field: str
    message: str


class ModificationWarning(TypedDict):
    """A non-fatal warning about a requested sandbox modification."""

    field: str
    message: str


class ResourceResizeStatus(TypedDict):
    """Observed convergence state for one live resource resize."""

    resource: ResourceKind
    requested: str
    actual: str
    enforced: str
    state: ResourceConvergenceState


class CpuResizeTarget(TypedDict):
    resource: Literal[ResourceKind.CPUS]
    online: int


class MemoryResizeTarget(TypedDict):
    resource: Literal[ResourceKind.MEMORY]
    total_mib: int


ResizeTarget: TypeAlias = CpuResizeTarget | MemoryResizeTarget


class ResizeOperation(TypedDict):
    """Identity-bound retained request; status is evidence, not authority to rebind it."""

    id: str
    runtime_boot_id: str
    generation: int
    requested_target: ResizeTarget
    accepted_target: ResizeTarget
    status: ResourceResizeStatus
    outcome: ResizeOutcome
    observation: ResizeObservation


class _ConfigPlannedChangeRequired(TypedDict):
    kind: Literal[PlannedChangeKind.CONFIG]
    field: str
    change: ChangeKind
    disposition: ModificationDisposition


class ConfigPlannedChange(_ConfigPlannedChangeRequired, total=False):
    """One planned non-secret configuration change."""

    before: str
    after: str
    reason: str


class _SecretPlannedChangeRequired(TypedDict):
    kind: Literal[PlannedChangeKind.SECRET]
    field: str
    name: str
    change: SecretChangeKind
    disposition: ModificationDisposition


class SecretPlannedChange(_SecretPlannedChangeRequired, total=False):
    """One planned secret change with secret values omitted."""

    before_ref: str
    after_ref: str
    allow_hosts: list[str]
    reason: str


PlannedChange: TypeAlias = ConfigPlannedChange | SecretPlannedChange


class _SandboxModificationPlanRequired(TypedDict):
    sandbox: str
    status: _types.SandboxStatus
    applied: bool
    policy: ModificationPolicy
    changes: list[PlannedChange]
    conflicts: list[ModificationConflict]
    warnings: list[ModificationWarning]


class SandboxModificationPlan(_SandboxModificationPlanRequired, total=False):
    """Typed result returned by sandbox modification operations."""

    resize_status: list[ResourceResizeStatus]


class SandboxModificationResult(TypedDict):
    """Plan and operations accepted by this call; None means tracking was unavailable or unused."""

    plan: SandboxModificationPlan
    resize_operations: list[ResizeOperation] | None


class Unset(enum.Enum):
    """Omit an optional setting from a modification; None explicitly clears it."""

    VALUE = "unset"


UNSET = Unset.VALUE


def _network_setting_value(value):
    if isinstance(value, _types.PortBinding):
        return {
            "host_port": value.host_port,
            "guest_port": value.guest_port,
            "host_bind": value.bind,
            "protocol": _types._enum_value(
                value.protocol, _types.PortProtocol, "PortBinding.protocol"
            ),
        }
    if hasattr(value, "_to_dict"):
        return value._to_dict()
    if isinstance(value, enum.Enum):
        return value.value
    if isinstance(value, (tuple, list)):
        return [_network_setting_value(item) for item in value]
    return value


def _sparse_dict(
    patch,
    nullable: tuple[str, ...] = (),
) -> dict:
    """Serialize supplied fields: ``UNSET`` omits, ``None`` clears a nullable field."""
    result = {}
    for item in fields(type(patch)):
        value = getattr(patch, item.name)
        if value is UNSET or (value is None and item.name not in nullable):
            continue
        result[item.name] = _network_setting_value(value)
    return result


@dataclass(frozen=True)
class NetworkInterfaceModification:
    """Sparse network settings. Omitted fields are preserved; None clears nullable fields."""

    mac: tuple[int, int, int, int, int, int] | Unset | None = UNSET
    mtu: int | Unset | None = UNSET
    ipv4_address: str | Unset | None = UNSET
    ipv4_pool: str | Unset | None = UNSET
    ipv6_address: str | Unset | None = UNSET
    ipv6_pool: str | Unset | None = UNSET

    def _to_dict(self) -> dict:
        return _sparse_dict(
            self,
            ("mac", "mtu", "ipv4_address", "ipv4_pool", "ipv6_address", "ipv6_pool"),
        )


@dataclass(frozen=True)
class DnsModification:
    """Sparse network settings. Omitted fields are preserved; None clears nullable fields."""

    rebind_protection: bool | None = None
    nameservers: tuple[str, ...] | None = None
    query_timeout_ms: int | None = None

    def _to_dict(self) -> dict:
        return _sparse_dict(self)


@dataclass(frozen=True)
class InterceptCaModification:
    """Sparse network settings. Omitted fields are preserved; None clears nullable fields."""

    cert_path: str | Unset | None = UNSET
    key_path: str | Unset | None = UNSET

    def _to_dict(self) -> dict:
        return _sparse_dict(self, ("cert_path", "key_path"))


@dataclass(frozen=True)
class CertCacheModification:
    """Sparse network settings. Omitted fields are preserved; None clears nullable fields."""

    capacity: int | None = None
    validity_hours: int | None = None

    def _to_dict(self) -> dict:
        return _sparse_dict(self)


@dataclass(frozen=True)
class TlsModification:
    """Sparse network settings. Omitted fields are preserved; None clears nullable fields."""

    enabled: bool | None = None
    intercepted_ports: tuple[int, ...] | None = None
    bypass: tuple[str, ...] | None = None
    verify_upstream: bool | None = None
    block_quic_on_intercept: bool | None = None
    upstream_ca_cert: tuple[str, ...] | None = None
    scoped_upstream_ca_cert: tuple[_types.ScopedUpstreamCACert, ...] | None = None
    scoped_verify_upstream: tuple[_types.ScopedVerifyUpstream, ...] | None = None
    intercept_ca: InterceptCaModification | None = None
    cache: CertCacheModification | None = None

    def _to_dict(self) -> dict:
        return _sparse_dict(self)


@dataclass(frozen=True)
class HttpModification:
    """Sparse network settings. Omitted fields are preserved; None clears nullable fields."""

    deny_response: bool | None = None
    deny_message: str | Unset | None = UNSET
    deny_response_format: Literal["json", "text"] | None = None
    network_deny_message: str | Unset | None = UNSET
    secret_deny_message: str | Unset | None = UNSET

    def _to_dict(self) -> dict:
        return _sparse_dict(self, ("deny_message", "network_deny_message", "secret_deny_message"))


@dataclass(frozen=True)
class RateLimitModification:
    """Sparse network settings. Omitted fields are preserved; None clears nullable fields."""

    bandwidth: _types.TokenBucket | Unset | None = UNSET
    ops: _types.TokenBucket | Unset | None = UNSET

    def _to_dict(self) -> dict:
        return _sparse_dict(self, ("bandwidth", "ops"))


@dataclass(frozen=True)
class NetworkRateLimitModification:
    """Sparse network settings. Omitted fields are preserved; None clears nullable fields."""

    egress: RateLimitModification | Unset | None = UNSET
    ingress: RateLimitModification | Unset | None = UNSET

    def _to_dict(self) -> dict:
        return _sparse_dict(self, ("egress", "ingress"))


@dataclass(frozen=True)
class NetworkModification:
    """Policy and restart-backed network edits.

    ``replace`` replaces the complete policy and excludes other policy edits.
    ``rules_replace`` preserves unspecified defaults; an empty tuple clears rules.
    Rule replacement excludes rules_add/rules_prepend/rules_remove.
    """

    replace: _types.NetworkPolicy | None = None
    rules_replace: tuple[_types.Rule, ...] | None = None
    rules_add: tuple[_types.Rule, ...] = ()
    rules_prepend: tuple[_types.Rule, ...] = ()
    rules_remove: tuple[_types.Rule, ...] = ()
    default_egress: _types.Action | None = None
    default_ingress: _types.Action | None = None

    _: KW_ONLY
    enabled: bool | None = None
    interface: NetworkInterfaceModification | None = None
    ports_replace: tuple[_types.PortBinding, ...] | None = None
    ports_add: tuple[_types.PortBinding, ...] | None = None
    ports_remove: tuple[_types.PortBinding, ...] | None = None
    dns: DnsModification | None = None
    tls: TlsModification | None = None
    strict: bool | None = None
    max_tcp_connections: int | Unset | None = UNSET
    max_inbound_tcp_connections: int | Unset | None = UNSET
    max_udp_connections: int | Unset | None = UNSET
    tcp_accept_queue_size: int | Unset | None = UNSET
    rate_limiter: NetworkRateLimitModification | Unset | None = UNSET
    nat64_prefixes: tuple[str, ...] | None = None
    trust_host_cas: bool | None = None
    http: HttpModification | None = None
    outbound_proxy: _types.OutboundProxy | Unset | None = UNSET
    secret_violation_action: _types.ViolationAction | None = None

    def _to_dict(self) -> dict:
        result = _sparse_dict(
            self,
            (
                "max_tcp_connections",
                "max_inbound_tcp_connections",
                "max_udp_connections",
                "tcp_accept_queue_size",
                "rate_limiter",
                "outbound_proxy",
            ),
        )
        result.update(
            {
                "rules_add": _types.NetworkPolicy(rules=self.rules_add)._to_dict(),
                "rules_prepend": _types.NetworkPolicy(rules=self.rules_prepend)._to_dict(),
                "rules_remove": _types.NetworkPolicy(rules=self.rules_remove)._to_dict(),
            }
        )
        if self.rules_replace is not None:
            result["rules_replace"] = _types.NetworkPolicy(rules=self.rules_replace)._to_dict()
        if self.replace is not None:
            if not isinstance(self.replace, _types.NetworkPolicy):
                raise TypeError("replace must be NetworkPolicy")
            result["replace"] = self.replace._to_dict()
        for name in ("default_egress", "default_ingress"):
            value = getattr(self, name)
            if value is not None:
                result[name] = _types._enum_value(value, _types.Action, name)
        return result
