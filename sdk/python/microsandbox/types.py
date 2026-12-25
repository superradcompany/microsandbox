"""Frozen dataclasses for all configuration and result types."""

from __future__ import annotations

import enum
import os
import sys
import warnings
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Literal, TypeAlias, TypedDict

# --------------------------------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------------------------------

MiB: int = 1024 * 1024
GiB: int = 1024 * 1024 * 1024

# --------------------------------------------------------------------------------------------------
# Types: Enums
# --------------------------------------------------------------------------------------------------

if sys.version_info >= (3, 11):
    StrEnum = enum.StrEnum
else:

    class StrEnum(str, enum.Enum):
        """Backport of `enum.StrEnum` for Python 3.10.

        Matches `enum.StrEnum` semantics: `str()` and `format()` of a member
        return the member value.
        """

        def __str__(self) -> str:
            return str(self.value)


class PullPolicy(StrEnum):
    ALWAYS = "always"
    IF_MISSING = "if-missing"
    NEVER = "never"


class CpuPlacement(StrEnum):
    """Host placement policy for sandbox vCPU threads."""

    INHERIT = "inherit"
    AUTO = "auto"
    SPREAD = "spread"
    COMPACT = "compact"


class LogLevel(StrEnum):
    TRACE = "trace"
    DEBUG = "debug"
    INFO = "info"
    WARN = "warn"
    ERROR = "error"


class SecurityProfile(StrEnum):
    DEFAULT = "default"
    RESTRICTED = "restricted"


class DeploymentProfile(StrEnum):
    """Host-runtime isolation profile requested for local deployments."""

    SINGLE_TENANT = "single-tenant"
    MULTI_TENANT = "multi-tenant"


class SandboxStatus(StrEnum):
    CREATED = "created"
    STARTING = "starting"
    RUNNING = "running"
    STOPPED = "stopped"
    CRASHED = "crashed"
    DRAINING = "draining"
    PAUSED = "paused"


class SandboxInfo(TypedDict):
    """A fresh backend observation; timestamps are timezone-aware UTC datetimes."""

    id: str
    name: str
    status: SandboxStatus
    last_failure_message: str | None
    created_at: datetime | None
    updated_at: datetime | None


class ComputeType(StrEnum):
    SHARED = "shared"
    PERFORMANCE = "performance"
    STANDARD = "performance"

    @classmethod
    def _missing_(cls, value: object) -> ComputeType | None:
        if value == "standard":
            return cls.PERFORMANCE
        return None


class ServiceStatus(StrEnum):
    ENABLED = "enabled"
    DISABLED = "disabled"
    DETACHED = "detached"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class ServiceTarget:
    """The sandbox and port that receive a Service's requests."""

    sandbox: str
    port: int


@dataclass(frozen=True)
class ContextInfo:
    """Captured destination metadata. Credentials are never included."""

    kind: ContextKind
    source: str
    profile: str | None = None
    api_url: str | None = None


class ContextKind(StrEnum):
    LOCAL = "local"
    REMOTE = "remote"


class ServiceErrorReason(StrEnum):
    """Why a Service change did not complete.

    ``OTHER`` is an unrecognized reason; ``ServiceError.raw_code`` keeps its raw code,
    and ``ServiceError.changed`` still reports the outcome.
    """

    SERVICE_QUOTA_EXCEEDED = "service_quota_exceeded"
    SANDBOX_SERVICE_LIMIT_EXCEEDED = "sandbox_service_limit_exceeded"
    SERVICE_CONFLICT = "service_conflict"
    SERVICE_DETACHED = "service_detached"
    TARGET_UNREACHABLE = "target_unreachable"
    SANDBOX_NOT_RUNNING = "sandbox_not_running"
    SERVICE_CHANGES_PAUSED = "service_changes_paused"
    OUTCOME_UNKNOWN = "outcome_unknown"
    OTHER = "other"


class ChangeState(StrEnum):
    """Whether a failed Service change may have been applied."""

    UNCHANGED = "unchanged"
    UNKNOWN = "unknown"


class ModificationPolicy(StrEnum):
    NO_RESTART = "no_restart"
    NEXT_START = "next_start"
    RESTART = "restart"


class PlannedChangeKind(StrEnum):
    CONFIG = "config"
    SECRET = "secret"


class ChangeKind(StrEnum):
    ADDED = "added"
    UPDATED = "updated"
    REMOVED = "removed"


class SecretChangeKind(StrEnum):
    ADDED = "added"
    ROTATED = "rotated"
    REMOVED = "removed"
    RENAMED = "renamed"
    HOSTS_UPDATED = "hosts updated"
    PLACEHOLDER_UPDATED = "placeholder updated"


class ModificationDisposition(StrEnum):
    LIVE = "live"
    NEXT_START = "next start"
    REQUIRES_RESTART = "requires restart"
    UNSUPPORTED = "unsupported"


class ResourceKind(StrEnum):
    CPUS = "cpus"
    MEMORY = "memory"


class ResizeOutcome(StrEnum):
    """Operation ownership outcome, separate from resource convergence."""

    PENDING = "pending"
    APPLIED = "applied"
    SUPERSEDED = "superseded"


class ResizeObservation(StrEnum):
    """Availability of authoritative evidence for the latest operation read."""

    AVAILABLE = "available"
    UNSUPPORTED = "unsupported"
    PAUSED = "paused"
    UNAVAILABLE = "unavailable"


class ResourceConvergenceState(StrEnum):
    ACCEPTED = "accepted"
    CONVERGING = "converging"
    APPLIED = "applied"
    GUEST_REFUSED = "guest-refused"
    FAILED = "failed"


class StdinMode(StrEnum):
    NULL = "null"
    PIPE = "pipe"
    BYTES = "bytes"


class ExecEventType(StrEnum):
    STARTED = "started"
    STDOUT = "stdout"
    STDERR = "stderr"
    EXITED = "exited"
    FAILED = "failed"
    STDIN_ERROR = "stdin_error"


class PullEventType(StrEnum):
    STARTUP = "startup"
    RESOLVING = "resolving"
    RESOLVED = "resolved"
    LAYER_DOWNLOAD_PROGRESS = "layer_download_progress"
    LAYER_DOWNLOAD_COMPLETE = "layer_download_complete"
    LAYER_DOWNLOAD_VERIFYING = "layer_download_verifying"
    LAYER_MATERIALIZE_STARTED = "layer_materialize_started"
    LAYER_MATERIALIZE_PROGRESS = "layer_materialize_progress"
    LAYER_MATERIALIZE_WRITING = "layer_materialize_writing"
    LAYER_MATERIALIZE_COMPLETE = "layer_materialize_complete"
    STITCH_MERGING_TREES = "stitch_merging_trees"
    STITCH_WRITING_FSMETA = "stitch_writing_fsmeta"
    STITCH_WRITING_VMDK = "stitch_writing_vmdk"
    STITCH_COMPLETE = "stitch_complete"
    COMPLETE = "complete"


class Action(StrEnum):
    ALLOW = "allow"
    DENY = "deny"


class Direction(StrEnum):
    EGRESS = "egress"
    INGRESS = "ingress"
    ANY = "any"


class Protocol(StrEnum):
    TCP = "tcp"
    UDP = "udp"
    ICMPV4 = "icmpv4"
    ICMPV6 = "icmpv6"


class PortProtocol(StrEnum):
    TCP = "tcp"
    UDP = "udp"


class VsockSocketType(StrEnum):
    STREAM = "stream"
    DGRAM = "dgram"


class DestGroup(StrEnum):
    PUBLIC = "public"
    LOOPBACK = "loopback"
    PRIVATE = "private"
    LINK_LOCAL = "link-local"
    METADATA = "metadata"
    MULTICAST = "multicast"
    HOST = "host"


class NetworkProfile(StrEnum):
    """Composable high-level network access profile."""

    PUBLIC = "public"
    PRIVATE = "private"
    HOST = "host"


class ViolationAction(StrEnum):
    BLOCK = "block"
    BLOCK_AND_LOG = "block-and-log"
    BLOCK_AND_TERMINATE = "block-and-terminate"


class MountKind(StrEnum):
    BIND = "bind"
    NAMED = "named"
    OWNED = "owned"
    TMPFS = "tmpfs"
    DISK = "disk"


class StatVirtualization(StrEnum):
    """Per-mount stat-virtualization policy for virtiofs-backed mounts."""

    STRICT = "strict"
    RELAXED = "relaxed"
    OFF = "off"


class HostPermissions(StrEnum):
    """Per-mount host-permission policy for virtiofs-backed mounts."""

    PRIVATE = "private"
    MIRROR = "mirror"


class FsEntryKind(StrEnum):
    FILE = "file"
    DIRECTORY = "directory"
    SYMLINK = "symlink"
    OTHER = "other"


class DiskImageFormat(StrEnum):
    QCOW2 = "qcow2"
    RAW = "raw"
    VMDK = "vmdk"


class VolumeKind(StrEnum):
    DIRECTORY = "dir"
    DISK = "disk"


class VolumeInfo(TypedDict):
    """A fresh volume observation. Missing measurements remain None."""

    id: str
    name: str
    kind: VolumeKind
    is_default: bool
    quota_mib: int | None
    used_bytes: int | None
    capacity_bytes: int | None
    disk_format: str | None
    disk_fstype: str | None
    labels: dict[str, str]
    created_at: str | None


class NamedVolumeMode(StrEnum):
    EXISTING = "existing"
    CREATE = "create"
    ENSURE_EXISTS = "ensure-exists"


class ImageArchiveFormat(StrEnum):
    DOCKER = "docker"
    OCI = "oci"


class RootDiskKind(StrEnum):
    MANAGED = "managed"
    TMPFS = "tmpfs"
    DISK_IMAGE = "disk-image"
    FLAT = "flat"


class FlatClone(StrEnum):
    AUTO = "auto"
    COPY = "copy"
    REFLINK = "reflink"


class ImageSourceKind(StrEnum):
    OCI = "oci"
    BIND = "bind"
    DISK = "disk"


class PatchKind(StrEnum):
    TEXT = "text"
    FILE = "file"
    MKDIR = "mkdir"
    APPEND = "append"
    COPY_FILE = "copy_file"
    COPY_DIR = "copy_dir"
    SYMLINK = "symlink"
    REMOVE = "remove"


class NetworkDestinationKind(StrEnum):
    ANY = "any"
    IP = "ip"
    CIDR = "cidr"
    DOMAIN = "domain"
    DOMAIN_SUFFIX = "domain_suffix"
    GROUP = "group"


class SnapshotStateKind(StrEnum):
    FILE = "file"
    CHECKPOINT = "checkpoint"


class SnapshotFormat(StrEnum):
    RAW = "raw"
    QCOW2 = "qcow2"


class GuestFlush(StrEnum):
    """Optional guest writeback; mandatory storage barriers always apply."""

    AUTO = "auto"
    REQUIRED = "required"
    SKIP = "skip"


class SnapshotScope(StrEnum):
    DISK = "disk"
    FULL = "full"

class RlimitResource(StrEnum):
    CPU = "cpu"
    FSIZE = "fsize"
    DATA = "data"
    STACK = "stack"
    CORE = "core"
    RSS = "rss"
    NPROC = "nproc"
    NOFILE = "nofile"
    MEMLOCK = "memlock"
    AS = "as"
    LOCKS = "locks"
    SIGPENDING = "sigpending"
    MSGQUEUE = "msgqueue"
    NICE = "nice"
    RTPRIO = "rtprio"
    RTTIME = "rttime"


class LogSource(StrEnum):
    STDOUT = "stdout"
    STDERR = "stderr"
    OUTPUT = "output"
    SYSTEM = "system"


class LogReadSource(StrEnum):
    STDOUT = "stdout"
    STDERR = "stderr"
    OUTPUT = "output"
    SYSTEM = "system"
    ALL = "all"


# --------------------------------------------------------------------------------------------------
# Types: API Contracts
# --------------------------------------------------------------------------------------------------


NetworkEventOutcome: TypeAlias = Literal[
    "allowed",
    "denied",
    "substituted",
    "blocked",
    "blocked_and_logged",
    "blocked_and_terminated",
    "passthrough",
]


class _NetworkEventFilterRequired(TypedDict):
    category: Literal["network"]


class NetworkEventFilter(_NetworkEventFilterRequired, total=False):
    """Filter for recording network policy events."""

    kind: Literal["dns", "connection", "secret"]
    outcomes: Sequence[NetworkEventOutcome]
    directions: Sequence[Literal["egress", "ingress", "any"]]


EventRecordingSelector: TypeAlias = Literal["network"] | NetworkEventFilter


class _InitOptionsRequired(TypedDict):
    cmd: str


class InitOptions(_InitOptionsRequired, total=False):
    """Mapping form accepted by the ``Sandbox.create(init=...)`` shorthand."""

    args: list[str]
    env: dict[str, str]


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
    substitution: SecretSubstitution
    violation_action: ViolationAction
    require_tls_identity: bool
    allow_placeholder_for: Sequence[str]
    passthrough: Sequence[str]


class DiskCompactionDiskResult(TypedDict):
    """Per-disk physical counts; bytes are not reclaimed space.

    ``total_us`` measures preparation/materialization, excluding journal adoption
    and backend switching. Timings are microseconds.
    """

    guest_path: str
    input_layers: int
    selected_layers: int
    output_layers: int
    materialized_bytes: int
    total_us: int


class DiskCompactionResult(TypedDict):
    """Aggregate compaction outcome, including unchanged selected disks.

    ``total_us`` includes the shared journal/backend adoption phase.
    """

    dry_run: bool
    input_layers: int
    selected_layers: int
    output_layers: int
    materialized_bytes: int
    total_us: int
    pause_us: int
    disks: list[DiskCompactionDiskResult]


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
    status: SandboxStatus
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


class ExecOptions(TypedDict, total=False):
    """Options accepted in the second positional argument to exec methods."""

    args: list[str]
    cwd: str
    user: str
    env: Mapping[str, str]
    timeout: float | timedelta
    stdin: Stdin | bytes
    stdin_data: bytes
    tty: bool
    rlimits: list[Rlimit]


# --------------------------------------------------------------------------------------------------
# Types: Size
# --------------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Size:
    """Memory/storage size value type."""

    bytes: int

    @classmethod
    def mib(cls, n: int) -> Size:
        return cls(n * MiB)

    @classmethod
    def gib(cls, n: int) -> Size:
        return cls(n * GiB)

    @property
    def mib_count(self) -> int:
        return self.bytes // MiB


# --------------------------------------------------------------------------------------------------
# Types: ExitStatus
# --------------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ExitStatus:
    """Process exit status."""

    code: int
    success: bool


# --------------------------------------------------------------------------------------------------
# Types: Rlimit
# --------------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Rlimit:
    """A POSIX resource limit."""

    resource: RlimitResource
    soft: int
    hard: int

    @classmethod
    def nofile(cls, limit: int) -> Rlimit:
        return cls(RlimitResource.NOFILE, limit, limit)

    @classmethod
    def cpu(cls, secs: int) -> Rlimit:
        return cls(RlimitResource.CPU, secs, secs)

    @classmethod
    def as_(cls, *, soft: int, hard: int) -> Rlimit:
        return cls(RlimitResource.AS, soft, hard)

    @classmethod
    def nproc(cls, limit: int) -> Rlimit:
        return cls(RlimitResource.NPROC, limit, limit)

    @classmethod
    def fsize(cls, limit: int) -> Rlimit:
        return cls(RlimitResource.FSIZE, limit, limit)

    @classmethod
    def memlock(cls, limit: int) -> Rlimit:
        return cls(RlimitResource.MEMLOCK, limit, limit)

    @classmethod
    def stack(cls, limit: int) -> Rlimit:
        return cls(RlimitResource.STACK, limit, limit)

    def _to_dict(self) -> dict:
        return {
            "resource": _enum_value(self.resource, RlimitResource, "Rlimit.resource"),
            "soft": self.soft,
            "hard": self.hard,
        }


# --------------------------------------------------------------------------------------------------
# Types: Stdin
# --------------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Stdin:
    """Stdin mode for command execution."""

    _mode: StdinMode
    _data: bytes | None = None

    @classmethod
    def null(cls) -> Stdin:
        return cls(StdinMode.NULL)

    @classmethod
    def pipe(cls) -> Stdin:
        return cls(StdinMode.PIPE)

    @classmethod
    def bytes(cls, data: bytes) -> Stdin:
        return cls(StdinMode.BYTES, data)


# --------------------------------------------------------------------------------------------------
# Types: Init Handoff
# --------------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class InitConfig:
    """Guest init-handoff configuration.

    Pass to ``Sandbox.create(init=...)`` when the init binary takes
    argv or extra env vars. For the simple case, just pass the cmd
    as a bare string: ``init="auto"``.

    ``cmd`` is either an absolute path inside the guest rootfs or the
    literal ``"auto"``. Auto honors a known init at the start of the
    image ENTRYPOINT, preserves attached init-entrypoint commands, then
    probes /sbin/init, /lib/systemd/systemd, and /usr/lib/systemd/systemd
    inside the guest.
    """

    cmd: str
    args: tuple[str, ...] = ()
    env: Mapping[str, str] = field(default_factory=dict)

    def _to_dict(self) -> dict:
        d: dict = {"cmd": self.cmd}
        if self.args:
            d["args"] = list(self.args)
        if self.env:
            d["env"] = dict(self.env)
        return d


# --------------------------------------------------------------------------------------------------
# Types: Mount
# --------------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class MountConfig:
    """Volume mount configuration.

    ``stat_virtualization`` and ``host_permissions`` are only meaningful for
    virtiofs-backed mounts (``BIND``, ``NAMED`` and directory-backed ``OWNED``). Setting either on a
    ``TMPFS`` or ``DISK`` mount raises ``ValueError`` at serialization time.
    """

    kind: MountKind
    bind: str | None = None
    named: str | None = None
    named_mode: NamedVolumeMode | None = None
    named_kind: VolumeKind | None = None
    quota_mib: int | None = None
    size_mib: int | None = None
    readonly: bool = False
    noexec: bool = False
    nosuid: bool = False
    nodev: bool = False
    disk: str | None = None
    format: DiskImageFormat | None = None
    fstype: str | None = None
    stat_virtualization: StatVirtualization | None = None
    host_permissions: HostPermissions | None = None
    #: Guest owner presented for host files with no per-file stat override.
    #: Must be set together with ``override_gid``. BIND/NAMED mounts only.
    override_uid: int | None = None
    override_gid: int | None = None
    #: Backing kind for storage allocated and removed with the sandbox.
    owned_kind: VolumeKind | None = None

    def _to_dict(self) -> dict:
        # Validate every supplied enum before selecting a mount arm. This
        # prevents malformed values in an inactive arm from being silently
        # accepted and surfacing later if the mount kind changes.
        _enum_value(self.kind, MountKind, "MountConfig.kind")
        named_mode = (
            _enum_value(self.named_mode, NamedVolumeMode, "MountConfig.named_mode")
            if self.named_mode is not None
            else None
        )
        named_kind = (
            _enum_value(self.named_kind, VolumeKind, "MountConfig.named_kind")
            if self.named_kind is not None
            else None
        )
        owned_kind = (
            _enum_value(self.owned_kind, VolumeKind, "MountConfig.owned_kind")
            if self.owned_kind is not None
            else None
        )
        if owned_kind is not None and self.kind != MountKind.OWNED:
            raise ValueError("owned_kind is only valid for OWNED mounts")
        disk_format = (
            _enum_value(self.format, DiskImageFormat, "MountConfig.format")
            if self.format is not None
            else None
        )
        stat_virtualization = (
            _enum_value(
                self.stat_virtualization,
                StatVirtualization,
                "MountConfig.stat_virtualization",
            )
            if self.stat_virtualization is not None
            else None
        )
        host_permissions = (
            _enum_value(
                self.host_permissions,
                HostPermissions,
                "MountConfig.host_permissions",
            )
            if self.host_permissions is not None
            else None
        )
        # Drive emission off `kind` exclusively so a `MountConfig` with
        # contradictory fields (e.g. kind=DISK + bind=...) raises here
        # rather than silently letting the wrong arm of `apply_mount` win.
        d: dict = {
            "readonly": self.readonly,
            "noexec": self.noexec,
            "nosuid": self.nosuid,
            "nodev": self.nodev,
        }
        if self.kind == MountKind.BIND:
            if self.bind is None:
                raise ValueError("MountConfig kind=BIND requires bind=...")
            d["bind"] = self.bind
            if self.quota_mib is not None:
                d["quota_mib"] = self.quota_mib
        elif self.kind == MountKind.NAMED:
            if self.named is None:
                raise ValueError("MountConfig kind=NAMED requires named=...")
            d["named"] = self.named
            if named_mode is not None:
                d["named_mode"] = named_mode
            if named_kind is not None:
                d["named_kind"] = named_kind
            if self.size_mib is not None:
                d["size_mib"] = self.size_mib
            if self.quota_mib is not None:
                d["quota_mib"] = self.quota_mib
        elif self.kind == MountKind.OWNED:
            if any(value is not None for value in (
                self.bind, self.named, self.named_mode, self.named_kind,
                self.disk, self.format, self.fstype,
            )):
                raise ValueError(
                    "OWNED mounts cannot specify a source, name, mode, format or fstype"
                )
            # A separate selector makes old native bindings reject the mount;
            # never encode ownership as an optional field on a named volume.
            d["owned"] = owned_kind or VolumeKind.DIRECTORY.value
            if self.size_mib is not None:
                d["size_mib"] = _owned_volume_size(self.size_mib, "size_mib")
            if self.quota_mib is not None:
                d["quota_mib"] = _owned_volume_size(self.quota_mib, "quota_mib")
            if d["owned"] == VolumeKind.DISK.value:
                if not self.size_mib:
                    raise ValueError("disk-backed OWNED mounts require positive size_mib")
                if self.quota_mib is not None:
                    raise ValueError("quota_mib is only valid for directory-backed OWNED mounts")
                if any(value is not None for value in (
                    self.stat_virtualization, self.host_permissions,
                    self.override_uid, self.override_gid,
                )):
                    raise ValueError(
                        "metadata policies are not supported for disk-backed OWNED mounts"
                    )
            elif self.size_mib is not None:
                raise ValueError("size_mib is only valid for disk-backed OWNED mounts")
        elif self.kind == MountKind.TMPFS:
            d["tmpfs"] = True
            if self.size_mib is not None:
                d["size_mib"] = self.size_mib
        elif self.kind == MountKind.DISK:
            if self.disk is None:
                raise ValueError("MountConfig kind=DISK requires disk=...")
            d["disk"] = self.disk
            if disk_format is not None:
                d["format"] = disk_format
            if self.fstype is not None:
                d["fstype"] = self.fstype
        else:  # pragma: no cover - StrEnum exhaustive above
            raise ValueError(f"unknown MountKind: {self.kind!r}")

        # Per-mount policies — only valid for virtiofs-backed kinds.
        if self.kind in (MountKind.BIND, MountKind.NAMED) or (
            self.kind == MountKind.OWNED and owned_kind != VolumeKind.DISK.value
        ):
            if stat_virtualization is not None:
                d["stat_virtualization"] = stat_virtualization
            if host_permissions is not None:
                d["host_permissions"] = host_permissions
            if (self.override_uid is None) != (self.override_gid is None):
                raise ValueError(
                    "MountConfig.override_uid and override_gid must be set together"
                )
            if self.override_uid is not None:
                uid = _mount_owner_id(self.override_uid, "MountConfig.override_uid")
                gid = _mount_owner_id(self.override_gid, "MountConfig.override_gid")
                if stat_virtualization == StatVirtualization.OFF.value:
                    raise ValueError(
                        "mount owner cannot be combined with stat_virtualization=OFF"
                    )
                if self.kind == MountKind.NAMED and named_kind == VolumeKind.DISK.value:
                    raise ValueError("mount owner is not supported for disk-backed named volumes")
                d["override_uid"] = uid
                d["override_gid"] = gid
        elif (
            self.stat_virtualization is not None
            or self.host_permissions is not None
            or self.override_uid is not None
            or self.override_gid is not None
        ):
            raise ValueError(
                "stat_virtualization/host_permissions/override_uid/override_gid are only "
                "valid for BIND/NAMED or directory-backed OWNED mounts "
                f"(got kind={self.kind.value})"
            )
        return d


def _enum_value(value: enum.Enum, expected: type[enum.Enum], field_name: str) -> str:
    """Return an enum's wire value while rejecting legacy plain strings."""
    if not isinstance(value, expected):
        raise TypeError(f"{field_name} must be {expected.__name__}")
    return str(value.value)


def _mount_owner_id(value: object, field_name: str) -> int:
    """Validate an owner ID without accepting bool or lossy numeric coercions."""
    if type(value) is not int or not 0 <= value <= 0xFFFFFFFF:
        raise ValueError(f"{field_name} must be an integer between 0 and 4294967295")
    return value


def _owned_volume_size(value: object, field_name: str) -> int:
    """Preserve capacities and quotas across the unsigned native boundary."""
    if type(value) is not int or not 0 <= value <= 0xFFFFFFFF:
        raise ValueError(f"{field_name} must be an integer between 0 and 4294967295")
    return value


# --------------------------------------------------------------------------------------------------
# Types: Image
# --------------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RootDiskConfig:
    """Writable rootfs layer (root disk) for an OCI image. Construct via RootDisk."""

    kind: RootDiskKind
    size_mib: int | None = None
    path: str | None = None
    format: DiskImageFormat | None = None
    fstype: str | None = None
    clone: FlatClone | None = None

    def _to_dict(self) -> dict:
        kind = _enum_value(self.kind, RootDiskKind, "RootDiskConfig.kind")
        disk_format = (
            _enum_value(self.format, DiskImageFormat, "RootDiskConfig.format")
            if self.format is not None
            else None
        )
        d: dict = {"kind": kind}
        if self.size_mib is not None:
            d["size_mib"] = self.size_mib
        if self.path is not None:
            d["path"] = self.path
        if disk_format is not None:
            d["format"] = disk_format
        if self.fstype is not None:
            d["fstype"] = self.fstype
        if self.clone is not None:
            d["clone"] = _enum_value(self.clone, FlatClone, "RootDiskConfig.clone")
        return d


class RootDisk:
    """Factory for root disk configurations, used with Image.oci(root_disk=...)."""

    @staticmethod
    def managed(size_mib: int | None = None) -> RootDiskConfig:
        """Sparse ext4 created and owned by microsandbox. Default kind;
        size defaults to 4096 MiB when omitted."""
        return RootDiskConfig(kind=RootDiskKind.MANAGED, size_mib=size_mib)

    @staticmethod
    def tmpfs(size_mib: int | None = None) -> RootDiskConfig:
        """RAM-backed upper: ephemeral, pristine on every boot. The size
        counts against guest memory; defaults to half the sandbox memory."""
        return RootDiskConfig(kind=RootDiskKind.TMPFS, size_mib=size_mib)

    @staticmethod
    def disk(
        path: str,
        *,
        format: DiskImageFormat | None = None,
        fstype: str | None = None,
    ) -> RootDiskConfig:
        """User-supplied disk image attached writable as the upper. Format is
        derived from the file extension unless given (vmdk is not supported)."""
        return RootDiskConfig(kind=RootDiskKind.DISK_IMAGE, path=path, format=format, fstype=fstype)


    @staticmethod
    def flat(
        size_mib: int | None = None,
        *,
        fstype: str | None = None,
        clone: FlatClone = FlatClone.AUTO,
    ) -> RootDiskConfig:
        """Complete microsandbox-owned OCI rootfs mounted directly without OverlayFS."""
        return RootDiskConfig(
            kind=RootDiskKind.FLAT,
            size_mib=size_mib,
            fstype=fstype,
            clone=clone,
        )

@dataclass(frozen=True, slots=True)
class ImageSource:
    """Explicit rootfs image source."""

    _type: ImageSourceKind
    _path: str | None = None
    _reference: str | None = None
    _root_disk: RootDiskConfig | int | None = None
    _upper_size_mib: int | None = None  # deprecated: use _root_disk
    _fstype: str | None = None
    _format: DiskImageFormat | None = None

    def _to_image_str(self) -> str:
        """Convert to the string form the Rust SDK expects."""
        if not isinstance(self._type, ImageSourceKind):
            raise TypeError("ImageSource._type must be ImageSourceKind")
        if self._type == ImageSourceKind.OCI and self._reference is not None:
            return self._reference
        if self._type == ImageSourceKind.BIND and self._path is not None:
            return self._path
        if self._type == ImageSourceKind.DISK and self._path is not None:
            return self._path
        raise ValueError(f"invalid ImageSource: type={self._type}")


class Image:
    """Factory for explicit image source configuration."""

    @staticmethod
    def oci(
        reference: str,
        *,
        root_disk: RootDiskConfig | int | None = None,
        upper_size_mib: int | None = None,
    ) -> ImageSource:
        if root_disk is not None and upper_size_mib is not None:
            raise ValueError("pass either root_disk= or upper_size_mib=, not both")
        if root_disk is not None and type(root_disk) not in (RootDiskConfig, int):
            raise TypeError("root_disk must be RootDiskConfig, int, or None")
        if root_disk is None and upper_size_mib is not None:
            # Deprecated alias: upper_size_mib= is managed-root-disk sugar.
            root_disk = RootDisk.managed(upper_size_mib)
        return ImageSource(
            _type=ImageSourceKind.OCI,
            _reference=reference,
            _root_disk=root_disk,
            _upper_size_mib=upper_size_mib,
        )

    @staticmethod
    def bind(path: str) -> ImageSource:
        return ImageSource(_type=ImageSourceKind.BIND, _path=path)

    @staticmethod
    def disk(
        path: str,
        *,
        fstype: str | None = None,
    ) -> ImageSource:
        """Create a disk image rootfs. Format auto-detected from extension."""
        return ImageSource(_type=ImageSourceKind.DISK, _path=path, _fstype=fstype)


# --------------------------------------------------------------------------------------------------
# Types: Patch
# --------------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PatchConfig:
    """A rootfs patch applied before VM startup."""

    kind: PatchKind
    path: str | None = None
    content: str | bytes | None = None
    src: str | None = None
    dst: str | None = None
    target: str | None = None
    link: str | None = None
    mode: int | None = None
    replace: bool = False

    def _to_dict(self) -> dict:
        kind = _enum_value(self.kind, PatchKind, "PatchConfig.kind")
        d: dict = {"kind": kind}

        if self.kind in (
            PatchKind.TEXT,
            PatchKind.FILE,
            PatchKind.APPEND,
            PatchKind.MKDIR,
            PatchKind.REMOVE,
        ):
            if not isinstance(self.path, str):
                raise TypeError(f"PatchConfig kind={kind!r} requires path to be str")
            d["path"] = self.path

        if self.kind in (PatchKind.TEXT, PatchKind.APPEND):
            if not isinstance(self.content, str):
                raise TypeError(f"PatchConfig kind={kind!r} requires content to be str")
            d["content"] = self.content
        elif self.kind is PatchKind.FILE:
            if not isinstance(self.content, bytes):
                raise TypeError("PatchConfig kind='file' requires content to be bytes")
            d["content"] = self.content
        elif self.kind in (PatchKind.COPY_FILE, PatchKind.COPY_DIR):
            if not isinstance(self.src, str) or not isinstance(self.dst, str):
                raise TypeError(f"PatchConfig kind={kind!r} requires src and dst to be str")
            d.update(src=self.src, dst=self.dst)
        elif self.kind is PatchKind.SYMLINK:
            if not isinstance(self.target, str) or not isinstance(self.link, str):
                raise TypeError("PatchConfig kind='symlink' requires target and link to be str")
            d.update(target=self.target, link=self.link)

        if self.mode is not None and self.kind in (
            PatchKind.TEXT,
            PatchKind.FILE,
            PatchKind.COPY_FILE,
            PatchKind.MKDIR,
        ):
            d["mode"] = self.mode
        if self.replace and self.kind in (
            PatchKind.TEXT,
            PatchKind.FILE,
            PatchKind.COPY_FILE,
            PatchKind.COPY_DIR,
            PatchKind.SYMLINK,
        ):
            d["replace"] = True
        return d


class Patch:
    """Factory for rootfs patch configurations."""

    @staticmethod
    def text(
        path: str,
        content: str,
        *,
        mode: int | None = None,
        replace: bool = False,
    ) -> PatchConfig:
        return PatchConfig(
            kind=PatchKind.TEXT,
            path=path,
            content=content,
            mode=mode,
            replace=replace,
        )

    @staticmethod
    def file(
        path: str,
        content: bytes,
        *,
        mode: int | None = None,
        replace: bool = False,
    ) -> PatchConfig:
        """Write raw bytes to a file in the guest root filesystem."""
        return PatchConfig(
            kind=PatchKind.FILE,
            path=path,
            content=content,
            mode=mode,
            replace=replace,
        )

    @staticmethod
    def mkdir(path: str, *, mode: int | None = None) -> PatchConfig:
        return PatchConfig(kind=PatchKind.MKDIR, path=path, mode=mode)

    @staticmethod
    def append(path: str, content: str) -> PatchConfig:
        return PatchConfig(kind=PatchKind.APPEND, path=path, content=content)

    @staticmethod
    def copy_file(
        src: str,
        dst: str,
        *,
        mode: int | None = None,
        replace: bool = False,
    ) -> PatchConfig:
        return PatchConfig(
            kind=PatchKind.COPY_FILE,
            src=src,
            dst=dst,
            mode=mode,
            replace=replace,
        )

    @staticmethod
    def copy_dir(src: str, dst: str, *, replace: bool = False) -> PatchConfig:
        return PatchConfig(kind=PatchKind.COPY_DIR, src=src, dst=dst, replace=replace)

    @staticmethod
    def symlink(target: str, link: str, *, replace: bool = False) -> PatchConfig:
        return PatchConfig(kind=PatchKind.SYMLINK, target=target, link=link, replace=replace)

    @staticmethod
    def remove(path: str) -> PatchConfig:
        return PatchConfig(kind=PatchKind.REMOVE, path=path)


# --------------------------------------------------------------------------------------------------
# Types: Secret
# --------------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SecretSubstitution:
    """Where in the HTTP request the secret value can be substituted.

    Set ``header_fields`` to restrict header substitution to specific fields
    (for example ``("authorization",)``). Prefer that over substituting in
    every header: an untrusted guest can otherwise place the placeholder in a
    header the upstream host reflects back and read the real secret.
    """

    headers: bool = True
    # Keyword-only so inserting the field does not shift the positional
    # ``query``/``body`` arguments of existing callers.
    header_fields: tuple[str, ...] = field(default=(), kw_only=True)
    query: bool = False
    body: bool = False

    def _to_dict(self) -> dict:
        if self.header_fields and not self.headers:
            raise ValueError(
                "SecretSubstitution.header_fields requires headers to be enabled"
            )
        d: dict = {}
        if not self.headers:
            d["headers"] = False
        if self.header_fields:
            d["header_fields"] = list(self.header_fields)
        if self.query:
            d["query"] = True
        if self.body:
            d["body"] = True
        return d


@dataclass(frozen=True, slots=True, kw_only=True)
class SecretDefaults:
    """Sandbox-wide defaults for placeholder passthrough and blocking."""

    allow_placeholders_for: Sequence[str] = ()
    violation_action: ViolationAction | None = None

    def _to_dict(self) -> dict:
        hosts = _placeholder_hosts(
            self.allow_placeholders_for, "SecretDefaults.allow_placeholders_for"
        )
        options: dict = {}
        if hosts:
            options["allow_placeholders_for"] = hosts
        if self.violation_action is not None:
            options["violation_action"] = _enum_value(
                self.violation_action, ViolationAction, "SecretDefaults.violation_action"
            )
        return options


def _placeholder_hosts(hosts: Sequence[str], field_name: str) -> list[str]:
    if isinstance(hosts, str) or not isinstance(hosts, Sequence) or any(
        not isinstance(host, str) for host in hosts
    ):
        raise TypeError(f"{field_name} must be a sequence of strings")
    return list(hosts)


@dataclass(frozen=True, slots=True)
class SecretEntry:
    """A secret entry for the secrets array."""

    env_var: str
    value: str = field(repr=False)
    allow: tuple[str, ...] = ()
    passthrough: tuple[str, ...] = ()
    placeholder: str | None = None
    require_tls_identity: bool = True
    violation_action: ViolationAction | None = None
    substitution: SecretSubstitution = field(default_factory=SecretSubstitution)

    def _to_dict(self) -> dict:
        d: dict = {"env_var": self.env_var, "value": self.value}
        if self.allow:
            d["allow"] = list(self.allow)
        if self.passthrough:
            d["passthrough"] = list(self.passthrough)
        if self.placeholder is not None:
            d["placeholder"] = self.placeholder
        if not self.require_tls_identity:
            d["require_tls_identity"] = False
        if self.violation_action is not None:
            d["violation_action"] = _enum_value(
                self.violation_action, ViolationAction, "SecretEntry.violation_action"
            )
        if not isinstance(self.substitution, SecretSubstitution):
            raise TypeError("SecretEntry.substitution must be SecretSubstitution")
        substitution = self.substitution._to_dict()
        if substitution:
            d["substitution"] = substitution
        return d


class Secret:
    """Factory for secret entries."""

    @staticmethod
    def env(
        env_var: str,
        *,
        value: str,
        allow: Sequence[str] = (),
        allow_placeholder_for: Sequence[str] = (),
        passthrough: Sequence[str] = (),
        placeholder: str | None = None,
        require_tls_identity: bool = True,
        violation_action: ViolationAction | None = None,
        substitution: SecretSubstitution | None = None,
    ) -> SecretEntry:
        """Create an environment secret with per-host permissions.

        ``allow_placeholder_for`` permits unchanged placeholders where substitution
        does not apply. ``passthrough`` is a deprecated alias for ``allow_placeholder_for``.
        When both are supplied, their host lists are combined.
        """
        if passthrough:
            warnings.warn(
                "passthrough is deprecated; use allow_placeholder_for instead",
                DeprecationWarning,
                stacklevel=2,
            )
        return SecretEntry(
            env_var=env_var,
            value=value,
            allow=tuple(allow),
            passthrough=tuple(allow_placeholder_for) + tuple(passthrough),
            placeholder=placeholder,
            require_tls_identity=require_tls_identity,
            violation_action=violation_action,
            substitution=substitution if substitution is not None else SecretSubstitution(),
        )


# --------------------------------------------------------------------------------------------------
# Types: Network
# --------------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class NetworkDestination:
    """Typed network policy destination."""

    kind: NetworkDestinationKind
    value: str | None = None

    def _to_dict(self) -> dict:
        d = {
            "destination_kind": _enum_value(
                self.kind, NetworkDestinationKind, "NetworkDestination.kind"
            )
        }
        if self.value is not None:
            d["destination"] = self.value
        return d


class Destination:
    """Factory for typed network policy destinations."""

    @staticmethod
    def any() -> NetworkDestination:
        return NetworkDestination(NetworkDestinationKind.ANY)

    @staticmethod
    def ip(ip: str) -> NetworkDestination:
        return NetworkDestination(NetworkDestinationKind.IP, ip)

    @staticmethod
    def cidr(cidr: str) -> NetworkDestination:
        return NetworkDestination(NetworkDestinationKind.CIDR, cidr)

    @staticmethod
    def domain(domain: str) -> NetworkDestination:
        return NetworkDestination(NetworkDestinationKind.DOMAIN, domain)

    @staticmethod
    def domain_suffix(suffix: str) -> NetworkDestination:
        return NetworkDestination(NetworkDestinationKind.DOMAIN_SUFFIX, suffix)

    @staticmethod
    def group(group: DestGroup) -> NetworkDestination:
        return NetworkDestination(
            NetworkDestinationKind.GROUP,
            _enum_value(group, DestGroup, "Destination.group.group"),
        )


NetworkDestinationLike: TypeAlias = str | NetworkDestination | None


@dataclass(frozen=True, slots=True)
class Rule:
    """A network policy rule."""

    action: Action
    direction: Direction = Direction.EGRESS
    destination: NetworkDestinationLike = None
    protocol: Protocol | None = None
    port: int | str | None = None

    @classmethod
    def allow(
        cls,
        *,
        direction: Direction = Direction.EGRESS,
        protocol: Protocol | None = None,
        port: int | str | None = None,
        destination: NetworkDestinationLike = None,
    ) -> Rule:
        return cls(Action.ALLOW, direction, destination, protocol, port)

    @classmethod
    def deny(
        cls,
        *,
        direction: Direction = Direction.EGRESS,
        protocol: Protocol | None = None,
        port: int | str | None = None,
        destination: NetworkDestinationLike = None,
    ) -> Rule:
        return cls(Action.DENY, direction, destination, protocol, port)

    @classmethod
    def allow_dns(cls) -> tuple[Rule, Rule]:
        """Allow plain DNS (UDP/53 and TCP/53) to the sandbox gateway.

        Returns the pair `(udp_rule, tcp_rule)` since this SDK's
        `Rule` shape is single-protocol. Splat into `NetworkPolicy.rules`
        to open DNS under a deny-by-default policy:

            NetworkPolicy(rules=(*Rule.allow_dns(), ...))

        DoT (TCP/853) is intentionally not included; add an explicit
        `destination=Destination.group(DestGroup.HOST)`,
        `protocol=Protocol.TCP`, `port=853` rule if needed (and pair with
        TLS interception).
        """
        return (
            cls(
                Action.ALLOW,
                Direction.EGRESS,
                Destination.group(DestGroup.HOST),
                Protocol.UDP,
                53,
            ),
            cls(
                Action.ALLOW,
                Direction.EGRESS,
                Destination.group(DestGroup.HOST),
                Protocol.TCP,
                53,
            ),
        )

    @classmethod
    def deny_dns(cls) -> tuple[Rule, Rule]:
        """Deny gateway UDP/53 and TCP/53, for overriding profile DNS."""
        udp, tcp = cls.allow_dns()
        return (
            cls(Action.DENY, udp.direction, udp.destination, udp.protocol, udp.port),
            cls(Action.DENY, tcp.direction, tcp.destination, tcp.protocol, tcp.port),
        )


@dataclass(frozen=True, slots=True)
class NetworkPolicy:
    """Custom network policy with rules.

    Mirrors Rust's `NetworkPolicy { default_egress, default_ingress, rules }`.
    The defaults are asymmetric to preserve today's behavior:
    egress falls through to deny (the default public-profile reachability when
    paired with an allow-public rule); ingress falls through
    to allow (today's unfiltered published-port behavior).
    """

    default_egress: Action = Action.DENY
    default_ingress: Action = Action.ALLOW
    rules: tuple[Rule, ...] = ()

    @classmethod
    def none(cls) -> NetworkPolicy:
        """Deny traffic in both directions."""
        return cls(default_egress=Action.DENY, default_ingress=Action.DENY)

    @classmethod
    def allow_all(cls) -> NetworkPolicy:
        """Allow traffic in both directions."""
        return cls(default_egress=Action.ALLOW, default_ingress=Action.ALLOW)

    @classmethod
    def from_profiles(cls, profiles: Iterable[NetworkProfile]) -> NetworkPolicy:
        """Build a canonical deny-by-default policy from profiles."""
        requested: set[NetworkProfile] = set()
        for profile in profiles:
            if not isinstance(profile, NetworkProfile):
                raise TypeError("profiles must contain NetworkProfile members")
            requested.add(profile)
        rules: list[Rule] = []
        if requested:
            rules.extend(Rule.allow_dns())
        for profile in (
            NetworkProfile.PUBLIC,
            NetworkProfile.PRIVATE,
            NetworkProfile.HOST,
        ):
            if profile in requested:
                rules.append(Rule.allow(destination=Destination.group(DestGroup(profile.value))))
        return cls(rules=tuple(rules))

    def _to_dict(self) -> dict:
        def destination_fields(destination: NetworkDestinationLike) -> dict:
            if destination is None:
                return {}
            if isinstance(destination, NetworkDestination):
                return destination._to_dict()
            # StrEnum members are strings too, so require a plain string here
            # to keep unrelated enum classes from crossing this open grammar.
            if type(destination) is not str:
                raise TypeError("Rule.destination must be str, NetworkDestination, or None")
            return {"destination": destination}

        d: dict = {
            "default_egress": _enum_value(
                self.default_egress, Action, "NetworkPolicy.default_egress"
            ),
            "default_ingress": _enum_value(
                self.default_ingress, Action, "NetworkPolicy.default_ingress"
            ),
        }
        if self.rules:
            for rule in self.rules:
                if not isinstance(rule, Rule):
                    raise TypeError("NetworkPolicy.rules must contain Rule values")
                if rule.port is not None and type(rule.port) not in (int, str):
                    raise TypeError("Rule.port must be int, str, or None")
            d["rules"] = [
                {
                    "action": _enum_value(r.action, Action, "Rule.action"),
                    "direction": _enum_value(r.direction, Direction, "Rule.direction"),
                    **destination_fields(r.destination),
                    **(
                        {"protocol": _enum_value(r.protocol, Protocol, "Rule.protocol")}
                        if r.protocol is not None
                        else {}
                    ),
                    **({"port": str(r.port)} if r.port is not None else {}),
                }
                for r in self.rules
            ]
        return d


@dataclass(frozen=True, slots=True)
class ScopedUpstreamCACert:
    """Host-scoped upstream CA certificate path."""

    pattern: str
    path: str

    def _to_dict(self) -> dict:
        return {"pattern": self.pattern, "path": self.path}


@dataclass(frozen=True, slots=True)
class ScopedVerifyUpstream:
    """Host-scoped upstream certificate verification override."""

    pattern: str
    verify: bool

    def _to_dict(self) -> dict:
        return {"pattern": self.pattern, "verify": self.verify}


@dataclass(frozen=True, slots=True)
class TlsConfig:
    """TLS interception configuration."""

    bypass: tuple[str, ...] = ()
    verify_upstream: bool = True
    intercepted_ports: tuple[int, ...] = (443,)
    block_quic: bool = False
    upstream_ca_certs: tuple[str, ...] = ()
    scoped_upstream_ca_certs: tuple[ScopedUpstreamCACert, ...] = ()
    scoped_verify_upstream: tuple[ScopedVerifyUpstream, ...] = ()
    ca_cert: str | None = None
    ca_key: str | None = None
    ca_cn: str | None = None

    def _to_dict(self) -> dict:
        d: dict = {}
        if self.bypass:
            d["bypass"] = list(self.bypass)
        if not self.verify_upstream:
            d["verify_upstream"] = False
        if self.intercepted_ports != (443,):
            d["intercepted_ports"] = list(self.intercepted_ports)
        if self.block_quic:
            d["block_quic"] = True
        if self.upstream_ca_certs:
            d["upstream_ca_certs"] = list(self.upstream_ca_certs)
        if self.scoped_upstream_ca_certs:
            d["scoped_upstream_ca_certs"] = [
                scoped._to_dict() for scoped in self.scoped_upstream_ca_certs
            ]
        if self.scoped_verify_upstream:
            d["scoped_verify_upstream"] = [
                scoped._to_dict() for scoped in self.scoped_verify_upstream
            ]
        if self.ca_cert is not None:
            d["ca_cert"] = self.ca_cert
        if self.ca_key is not None:
            d["ca_key"] = self.ca_key
        if self.ca_cn is not None:
            d["ca_cn"] = self.ca_cn
        return d


@dataclass(frozen=True, slots=True)
class DnsConfig:
    """DNS interception configuration."""

    rebind_protection: bool = True
    """Block DNS responses resolving to private IPs. Default: True."""
    nameservers: tuple[str, ...] = ()
    """Nameservers to forward queries to. Accepts IP, IP:PORT, HOST, or
    HOST:PORT. When set, overrides the host's /etc/resolv.conf."""
    query_timeout_ms: int | None = None
    """Per-DNS-query timeout in milliseconds. Default: 5000."""

    def _to_dict(self) -> dict:
        d: dict = {}
        if not self.rebind_protection:
            d["rebind_protection"] = False
        if self.nameservers:
            d["nameservers"] = list(self.nameservers)
        if self.query_timeout_ms is not None:
            d["query_timeout_ms"] = self.query_timeout_ms
        return d


@dataclass(frozen=True, slots=True)
class PortEndpoint:
    """Published host endpoint to remove through modify(ports_rm=...)."""

    host_port: int
    bind: str = "127.0.0.1"
    protocol: PortProtocol = PortProtocol.TCP

    def _to_dict(self) -> dict:
        return {
            "host_port": self.host_port,
            "bind": self.bind,
            "protocol": _enum_value(self.protocol, PortProtocol, "PortEndpoint.protocol"),
        }


@dataclass(frozen=True, slots=True)
class PortBinding:
    """Published host-to-guest port with an optional host bind address."""

    host_port: int
    guest_port: int
    bind: str = "127.0.0.1"
    protocol: PortProtocol = PortProtocol.TCP

    @classmethod
    def tcp(cls, host_port: int, guest_port: int, *, bind: str = "127.0.0.1") -> PortBinding:
        return cls(host_port=host_port, guest_port=guest_port, bind=bind, protocol=PortProtocol.TCP)

    @classmethod
    def udp(cls, host_port: int, guest_port: int, *, bind: str = "127.0.0.1") -> PortBinding:
        return cls(host_port=host_port, guest_port=guest_port, bind=bind, protocol=PortProtocol.UDP)

    def _to_dict(self) -> dict:
        return {
            "host_port": self.host_port,
            "guest_port": self.guest_port,
            "bind": self.bind,
            "protocol": _enum_value(self.protocol, PortProtocol, "PortBinding.protocol"),
        }


@dataclass(frozen=True, slots=True)
class SecretSource:
    """Host-side source for secret material."""

    kind: Literal["env", "store"]
    var: str | None = None
    reference: str | None = None

    def __post_init__(self) -> None:
        if self.kind == "env":
            if not self.var or self.reference is not None:
                raise ValueError("environment secret source requires only var")
        elif self.kind == "store":
            if not self.reference or self.var is not None:
                raise ValueError("store secret source requires only reference")
        else:
            raise ValueError(f"unsupported secret source kind: {self.kind!r}")

    @classmethod
    def env(cls, variable: str) -> SecretSource:
        """Resolve the secret from this host environment variable."""
        return cls(kind="env", var=variable)

    @classmethod
    def store(cls, reference: str) -> SecretSource:
        """Resolve the secret from this host secret-store reference."""
        return cls(kind="store", reference=reference)

    def _to_dict(self) -> dict:
        if self.kind == "env":
            return {"kind": self.kind, "var": self.var}
        return {"kind": self.kind, "reference": self.reference}


@dataclass(frozen=True, slots=True)
class OutboundProxy:
    """Proxy used for outbound sandbox connections."""

    protocol: Literal["http_connect", "socks4", "socks5"]
    address: str
    user_id: str | None = None
    username: str | None = None
    password: SecretSource | None = None
    user_agent: str | None = None

    def __post_init__(self) -> None:
        if self.protocol != "socks4" and self.user_id is not None:
            raise ValueError("user_id is only supported for SOCKS4 proxies")
        if self.protocol != "http_connect" and self.user_agent is not None:
            raise ValueError("user_agent is only supported for HTTP CONNECT proxies")
        if self.protocol == "socks4" and (self.username is not None or self.password is not None):
            raise ValueError("credentials are only supported for SOCKS5 and HTTP CONNECT proxies")
        if (self.username is None) != (self.password is None):
            if self.protocol == "socks5":
                raise ValueError("SOCKS5 username and password must be provided together")
            raise ValueError(
                "HTTP CONNECT username and password must be provided together"
            )

    @classmethod
    def http_connect(cls, address: str) -> OutboundProxy:
        """Create an HTTP CONNECT outbound proxy."""
        return cls(protocol="http_connect", address=address)

    @classmethod
    def socks4(cls, address: str, *, user_id: str | None = None) -> OutboundProxy:
        """Create a SOCKS4 outbound proxy."""
        return cls(protocol="socks4", address=address, user_id=user_id)

    @classmethod
    def socks5(cls, address: str) -> OutboundProxy:
        """Create a SOCKS5 outbound proxy."""
        return cls(protocol="socks5", address=address)

    def credentials(self, username: str, password: SecretSource) -> OutboundProxy:
        """Set username authentication and a host-side password source.

        Supported for SOCKS5 and HTTP CONNECT proxies. HTTP CONNECT permits an
        empty username for token-only authentication. The values are stored as
        given: the backend validates them when the sandbox configuration is
        built, where an HTTP CONNECT username containing ``:`` or control
        characters is rejected.
        """
        if self.protocol == "socks4":
            raise ValueError("credentials are only supported for SOCKS5 and HTTP CONNECT proxies")
        return OutboundProxy(
            protocol=self.protocol,
            address=self.address,
            username=username,
            password=password,
            user_agent=self.user_agent,
        )

    def with_user_agent(self, user_agent: str) -> OutboundProxy:
        """Set the ``User-Agent`` header sent on HTTP CONNECT requests."""
        if self.protocol != "http_connect":
            raise ValueError("user_agent is only supported for HTTP CONNECT proxies")
        return OutboundProxy(
            protocol=self.protocol,
            address=self.address,
            username=self.username,
            password=self.password,
            user_agent=user_agent,
        )

    def _to_dict(self) -> dict:
        value: dict = {"protocol": self.protocol, "address": self.address}
        if self.user_id is not None:
            value["user_id"] = self.user_id
        if self.username is not None and self.password is not None:
            value["credentials"] = {
                "username": self.username,
                "password": self.password._to_dict(),
            }
        if self.user_agent is not None:
            value["user_agent"] = self.user_agent
        return value


@dataclass(frozen=True, slots=True)
class TokenBucket:
    """One token bucket of a rate limiter.

    The bucket starts full and refills continuously at ``size`` tokens per
    ``refill_time_ms``. ``one_time_burst`` grants extra startup tokens that
    are spent before the regular budget and never refill.
    """
    size: int
    """Bucket capacity in tokens: bytes for bandwidth, frames for ops."""
    refill_time_ms: int
    """Time to refill ``size`` tokens, in milliseconds."""
    one_time_burst: int = 0
    """Extra tokens granted once at startup. Default: 0."""

    def _to_dict(self) -> dict:
        d: dict = {"size": self.size, "refill_time_ms": self.refill_time_ms}
        if self.one_time_burst:
            d["one_time_burst"] = self.one_time_burst
        return d


@dataclass(frozen=True, slots=True)
class RateLimiter:
    """Rate limiter for one traffic direction.

    Caps bandwidth (bytes) and packet rate (frames) independently; a
    missing bucket leaves that dimension unlimited.
    """
    bandwidth: TokenBucket | None = None
    """Bandwidth bucket. One token is one byte of frame data."""
    ops: TokenBucket | None = None
    """Operations bucket. One token is one network frame."""

    def _to_dict(self) -> dict:
        d: dict = {}
        if self.bandwidth is not None:
            d["bandwidth"] = self.bandwidth._to_dict()
        if self.ops is not None:
            d["ops"] = self.ops._to_dict()
        return d


@dataclass(frozen=True, slots=True)
class NetworkRateLimiter:
    """Egress and ingress rate limits for a local sandbox network."""

    egress: RateLimiter | None = None
    """Guest-to-runtime rate limiter. ``None`` means unlimited."""
    ingress: RateLimiter | None = None
    """Runtime-to-guest rate limiter. ``None`` means unlimited."""

    def _to_dict(self) -> dict:
        d: dict = {}
        if self.egress is not None:
            if not isinstance(self.egress, RateLimiter):
                raise TypeError("NetworkRateLimiter.egress must be RateLimiter or None")
            d["egress"] = self.egress._to_dict()
        if self.ingress is not None:
            if not isinstance(self.ingress, RateLimiter):
                raise TypeError("NetworkRateLimiter.ingress must be RateLimiter or None")
            d["ingress"] = self.ingress._to_dict()
        return d


@dataclass(frozen=True, slots=True)
class VsockRoute:
    """Host Unix socket or Windows named pipe exposed on host CID 2."""

    host_socket: str | os.PathLike[str]
    port: int
    socket_type: VsockSocketType = VsockSocketType.STREAM

    @classmethod
    def stream(cls, host_socket: str | os.PathLike[str], port: int) -> VsockRoute:
        return cls(host_socket=host_socket, port=port)

    @classmethod
    def dgram(cls, host_socket: str | os.PathLike[str], port: int) -> VsockRoute:
        return cls(host_socket=host_socket, port=port, socket_type=VsockSocketType.DGRAM)

    def _to_dict(self) -> dict:
        return {
            "host_socket": os.fspath(self.host_socket),
            "port": self.port,
            "socket_type": _enum_value(self.socket_type, VsockSocketType, "VsockRoute.socket_type"),
        }


@dataclass(frozen=True, slots=True)
class HttpConfig:
    """HTTP denial settings. Text preserves legacy behavior; JSON uses literal messages."""

    deny_response: bool = True
    """Enable readable HTTP denial responses. Enabled by default locally."""

    deny_message: str | None = None
    """Deprecated legacy text message with {host} substitution. Ignored in JSON mode."""

    deny_response_format: Literal["text", "json"] = field(default="json", kw_only=True)
    """Response format. JSON requires a supporting runtime."""

    network_deny_message: str | None = field(default=None, kw_only=True)
    """Literal network-denial message. Requires deny_response and JSON mode.

    ``None`` uses the default; an empty string leaves ``message`` empty.
    """

    secret_deny_message: str | None = field(default=None, kw_only=True)
    """Literal secret-denial message for JSON mode. None uses the default; empty stays empty."""


@dataclass(frozen=True, slots=True)
class Network:
    """Network configuration for a sandbox."""

    policy: NetworkPolicy | None = None
    ports: Mapping[int, int] | Sequence[PortBinding] = field(default_factory=dict)
    deny_domains: tuple[str, ...] = ()
    """Deny egress to these exact domains. Each entry adds a
    `deny Domain("...")` policy rule that fires at DNS resolution
    (NXDOMAIN), TLS first-flight (SNI), and TCP egress (cache fallback).
    Prepended onto the policy so it takes precedence over later allow
    rules."""
    deny_domain_suffixes: tuple[str, ...] = ()
    """Deny egress to all subdomains of these suffixes. Same enforcement
    layers as `deny_domains`."""
    dns: DnsConfig | None = None
    tls: TlsConfig | None = None
    strict: bool = True
    """Require hostname-based policy allows to use inspectable application
    authority. Defaults to ``True``. Set to ``False`` to opt out."""
    ipv4_pool: str | None = None
    """IPv4 pool used to derive per-sandbox /30 guest subnets. Defaults
    to ``172.16.0.0/12``."""
    ipv6_pool: str | None = None
    """IPv6 pool used to derive per-sandbox /64 guest prefixes. Defaults
    to ``fd42:6d73:62::/48``."""
    nat64_prefixes: tuple[str, ...] = field(default=("64:ff9b::/96",), kw_only=True)
    """NAT64 /96 prefixes used for policy classification."""
    max_connections: int | None = None
    """Deprecated: use ``max_tcp_connections`` instead."""
    max_tcp_connections: int | None = field(default=None, kw_only=True)
    max_udp_connections: int | None = field(default=None, kw_only=True)
    """UDP session limit. Defaults to unlimited for single-tenant and 1024 for
    multi-tenant; zero means unlimited."""
    max_inbound_tcp_connections: int | None = field(default=None, kw_only=True)
    """Active inbound TCP cap; zero is unlimited. None uses the runtime default."""
    tcp_accept_queue_size: int | None = field(default=None, kw_only=True)
    """Accept-queue depth for published TCP port listeners, 1 to 2147483647.
    Defaults to 1024; the host kernel clamps it to its own ``somaxconn``."""
    rate_limiter: NetworkRateLimiter | None = None
    """Local egress and ingress rate limits. ``None`` means unlimited."""
    secret_violation_action: ViolationAction = ViolationAction.BLOCK_AND_LOG
    allow_secret_placeholders_for: Sequence[str] = field(default=(), kw_only=True)
    """Hosts that may receive unchanged secret placeholders by default."""
    http: HttpConfig | None = None
    """HTTP denial response settings."""

    @classmethod
    def none(cls) -> Network:
        return cls(policy=NetworkPolicy.none())

    @classmethod
    def from_profiles(cls, *profiles: NetworkProfile) -> Network:
        return cls(policy=NetworkPolicy.from_profiles(profiles))

    @classmethod
    def allow_all(cls) -> Network:
        return cls(policy=NetworkPolicy.allow_all())

    def _to_dict(self) -> dict:
        d: dict = {}
        if isinstance(self.policy, NetworkPolicy):
            d["custom_policy"] = self.policy._to_dict()
        elif self.policy is not None:
            raise TypeError(
                "Network.policy must be a NetworkPolicy; use "
                "Network.from_profiles(...), Network.none(), or Network.allow_all()"
            )
        if self.ports:
            if isinstance(self.ports, Mapping):
                d["ports"] = dict(self.ports)
            else:
                port_dicts = []
                for port in self.ports:
                    if not isinstance(port, PortBinding):
                        raise TypeError("Network.ports must contain PortBinding values")
                    port_dicts.append(port._to_dict())
                d["ports"] = port_dicts
        if self.deny_domains:
            d["deny_domains"] = list(self.deny_domains)
        if self.deny_domain_suffixes:
            d["deny_domain_suffixes"] = list(self.deny_domain_suffixes)
        if self.dns is not None:
            if not isinstance(self.dns, DnsConfig):
                raise TypeError("Network.dns must be DnsConfig or None")
            dns_dict = self.dns._to_dict()
            if dns_dict:
                d["dns"] = dns_dict
        if self.tls is not None:
            if not isinstance(self.tls, TlsConfig):
                raise TypeError("Network.tls must be TlsConfig or None")
            d["tls"] = self.tls._to_dict()
        d["strict"] = self.strict
        if self.ipv4_pool is not None:
            d["ipv4_pool"] = self.ipv4_pool
        if self.ipv6_pool is not None:
            d["ipv6_pool"] = self.ipv6_pool
        if self.max_connections is not None and self.max_tcp_connections is not None:
            raise ValueError("max_connections and max_tcp_connections are mutually exclusive")
        if self.nat64_prefixes:
            d["nat64_prefixes"] = list(self.nat64_prefixes)
        if self.max_connections is not None:
            warnings.warn(
                "max_connections is deprecated; use max_tcp_connections",
                DeprecationWarning,
                stacklevel=2,
            )
            d["max_tcp_connections"] = self.max_connections
        elif self.max_tcp_connections is not None:
            d["max_tcp_connections"] = self.max_tcp_connections
        if self.max_udp_connections is not None:
            d["max_udp_connections"] = self.max_udp_connections
        if self.max_inbound_tcp_connections is not None:
            d["max_inbound_tcp_connections"] = self.max_inbound_tcp_connections
        if self.tcp_accept_queue_size is not None:
            d["tcp_accept_queue_size"] = self.tcp_accept_queue_size
        if self.rate_limiter is not None:
            if not isinstance(self.rate_limiter, NetworkRateLimiter):
                raise TypeError("Network.rate_limiter must be NetworkRateLimiter or None")
            d["rate_limiter"] = self.rate_limiter._to_dict()
        violation = _enum_value(
            self.secret_violation_action,
            ViolationAction,
            "Network.secret_violation_action",
        )
        if violation != str(ViolationAction.BLOCK_AND_LOG):
            d["secret_violation_action"] = violation
        hosts = _placeholder_hosts(
            self.allow_secret_placeholders_for, "Network.allow_secret_placeholders_for"
        )
        if hosts:
            d["allow_secret_placeholders_for"] = hosts
        if self.http is not None:
            if not isinstance(self.http, HttpConfig):
                raise TypeError("Network.http must be HttpConfig or None")
            if not isinstance(self.http.deny_response, bool):
                raise TypeError("HttpConfig.deny_response must be a bool")
            if self.http.deny_response_format not in ("text", "json"):
                raise ValueError("HttpConfig.deny_response_format must be text or json")
            d["http"] = {
                "deny_response": self.http.deny_response,
                "deny_response_format": self.http.deny_response_format,
            }
            if self.http.deny_message is not None:
                if not isinstance(self.http.deny_message, str):
                    raise TypeError("HttpConfig.deny_message must be a str or None")
                d["http"]["deny_message"] = self.http.deny_message
            if self.http.network_deny_message is not None:
                if not isinstance(self.http.network_deny_message, str):
                    raise TypeError("HttpConfig.network_deny_message must be a str or None")
                d["http"]["network_deny_message"] = self.http.network_deny_message
            if self.http.secret_deny_message is not None:
                if not isinstance(self.http.secret_deny_message, str):
                    raise TypeError("HttpConfig.secret_deny_message must be a str or None")
                d["http"]["secret_deny_message"] = self.http.secret_deny_message
        return d


@dataclass(frozen=True, slots=True)
class RestoreNetwork:
    """Destination network settings that a restore can change.

    ``None`` leaves a setting unset."""

    policy: NetworkPolicy | None = None
    """Host-side policy. Restore accepts only rules and default actions."""
    max_tcp_connections: int | None = None
    """TCP connection limit; zero means unlimited."""
    max_udp_connections: int | None = None
    """UDP session limit; zero means unlimited."""
    dns_rebind_protection: bool | None = None
    """DNS rebind protection on the destination resolver. Full restores default
    to enabled. With protection disabled, the network policy controls access
    to private addresses."""

    def _to_dict(self) -> dict:
        d: dict = {}
        if self.policy is not None:
            if not isinstance(self.policy, NetworkPolicy):
                raise TypeError("RestoreNetwork.policy must be a NetworkPolicy")
            d["custom_policy"] = self.policy._to_dict()
        if self.max_tcp_connections is not None:
            d["max_tcp_connections"] = self.max_tcp_connections
        if self.max_udp_connections is not None:
            d["max_udp_connections"] = self.max_udp_connections
        if self.dns_rebind_protection is not None:
            d["dns_rebind_protection"] = self.dns_rebind_protection
        return d


# --------------------------------------------------------------------------------------------------
# Types: Registry Auth
# --------------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True, repr=False)
class RegistryAuth:
    """Registry credentials for pulling private images."""

    username: str
    password: str = field(repr=False)

    @classmethod
    def basic(cls, username: str, password: str) -> RegistryAuth:
        return cls(username=username, password=password)

    def _to_dict(self) -> dict:
        return {"username": self.username, "password": self.password}

    def __repr__(self) -> str:
        return f"RegistryAuth(username={self.username!r}, password='<redacted>')"


# --------------------------------------------------------------------------------------------------
# Types: Snapshot group inspection
# --------------------------------------------------------------------------------------------------

SnapshotSourceStatus: TypeAlias = Literal["available", "missing_sandbox", "different_catalog"]


class SnapshotSourceBinding(TypedDict):
    """The recorded sandbox instance and its availability at inspection time."""

    database_uuid: str | None
    sandbox_id: str | None
    recorded_name: str
    current_name: str | None
    status: SnapshotSourceStatus


class SnapshotGroupInfo(TypedDict):
    """One protected metadata read; source=None identifies an unbound history."""

    name: str
    path: str | None
    head: str | None
    checkpoint_count: int
    source: SnapshotSourceBinding | None
