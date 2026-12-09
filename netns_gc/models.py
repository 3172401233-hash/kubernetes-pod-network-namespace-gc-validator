"""Domain models, limits and error types for netns ownership reconciliation."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class NetnsState(str, Enum):
    CREATING = "creating"
    ACTIVE = "active"
    DELETE_PENDING = "delete_pending"
    DELETING = "deleting"
    TOMBSTONE = "tombstone"


class RefKind(str, Enum):
    CONTAINER = "container"
    CNI = "cni"
    RUNTIME = "runtime"


class OperationKind(str, Enum):
    CREATE = "create"
    DELETE = "delete"


class OperationStatus(str, Enum):
    PENDING = "pending"
    COMMITTED = "committed"
    FAILED = "failed"


class NetnsError(Exception):
    """Base class for netns ownership and reconciliation errors."""


class OwnershipFenceRejected(NetnsError):
    """A stale owner/fence tried to act on a resource now owned elsewhere."""

    def __init__(
        self,
        message: str,
        *,
        requested_owner_uid: Optional[str] = None,
        current_netns_id: Optional[str] = None,
        current_owner_uid: Optional[str] = None,
    ) -> None:
        super().__init__(message)
        self.requested_owner_uid = requested_owner_uid
        self.current_netns_id = current_netns_id
        self.current_owner_uid = current_owner_uid


class NameConflict(NetnsError):
    """A logical name is still bound to a live or protected owner."""


class InvalidRequest(NetnsError):
    """A request omitted the identity needed for safe fencing."""


class SimulatedProcessCrash(Exception):
    """Raised by fault injection to emulate a killed kubelet/CNI process."""

    def __init__(self, point: str):
        super().__init__("simulated process crash at %s" % point)
        self.point = point


@dataclass(frozen=True)
class NetnsLimits:
    """Time and concurrency budgets.

    The default recovery budget is deliberately below the required 30 second
    convergence target so scheduler phase and a retry are still covered.
    """

    convergence_deadline_s: float = 30.0
    scan_interval_s: float = 1.0
    create_lease_s: float = 5.0
    delete_claim_ttl_s: float = 5.0
    reference_lease_s: float = 10.0
    orphan_grace_s: float = 2.0
    max_cleanup_workers: int = 8
    max_scan_concurrency: int = 1
    max_cleanup_handles: int = 16
    scan_batch_size: int = 64
    max_records: int = 100_000
    tombstone_retention_s: float = 3_600.0
    operation_retention_s: float = 3_600.0


@dataclass
class CreateRequest:
    request_id: str
    name: str
    pod_uid: str
    pod_name: str
    namespace: str = "default"
    generation: int = 1
    now: Optional[float] = None
    creator_process_id: Optional[str] = None


@dataclass
class DeleteRequest:
    request_id: str
    name: Optional[str] = None
    pod_uid: Optional[str] = None
    generation: Optional[int] = None
    fence_token: Optional[str] = None
    netns_id: Optional[str] = None
    now: Optional[float] = None
    requester_process_id: Optional[str] = None


@dataclass
class ReferenceRequest:
    netns_id: str
    kind: str
    holder_id: str
    operation_id: Optional[str] = None
    process_id: Optional[str] = None
    ttl_s: Optional[float] = None
    ref_id: Optional[str] = None
    now: Optional[float] = None


@dataclass
class NetnsRecord:
    netns_id: str
    name: str
    path: str
    physical_path: str
    owner_uid: str
    owner_name: str
    owner_namespace: str
    generation: int
    fence_token: str
    state: str = NetnsState.CREATING.value
    version: int = 1
    inode: Optional[int] = None
    created_at: float = 0.0
    updated_at: float = 0.0
    create_lease_expires_at: Optional[float] = None
    creator_process_id: Optional[str] = None
    runtime_handle_id: Optional[str] = None
    claim_id: Optional[str] = None
    claim_owner: Optional[str] = None
    claim_process_id: Optional[str] = None
    claim_expires_at: Optional[float] = None
    delete_request_id: Optional[str] = None
    delete_requested_at: Optional[float] = None
    quarantine_path: Optional[str] = None
    removal_attempts: int = 0
    last_error: Optional[str] = None
    tombstone_at: Optional[float] = None
    tombstone_reason: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "NetnsRecord":
        known = {field.name for field in cls.__dataclass_fields__.values()}
        return cls(**{key: value for key, value in data.items() if key in known})

    def claim_expired(self, now: float) -> bool:
        return self.claim_expires_at is not None and now >= self.claim_expires_at


@dataclass
class NamespaceReference:
    ref_id: str
    netns_id: str
    kind: str
    holder_id: str
    created_at: float
    expires_at: float
    heartbeat_at: float
    operation_id: Optional[str] = None
    process_id: Optional[str] = None
    handle_id: Optional[str] = None
    released: bool = False
    released_reason: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "NamespaceReference":
        known = {field.name for field in cls.__dataclass_fields__.values()}
        return cls(**{key: value for key, value in data.items() if key in known})


@dataclass
class OperationRecord:
    request_id: str
    kind: str
    status: str
    created_at: float
    updated_at: float
    resource_id: Optional[str] = None
    result: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "OperationRecord":
        known = {field.name for field in cls.__dataclass_fields__.values()}
        return cls(**{key: value for key, value in data.items() if key in known})


@dataclass
class DeleteResult:
    request_id: str
    status: str
    netns_id: Optional[str] = None
    owner_uid: Optional[str] = None
    idempotent: bool = False
    blockers: List[Dict[str, Any]] = field(default_factory=list)
    recovery_elapsed_s: Optional[float] = None
    message: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ReconcileOutcome:
    status: str
    netns_id: Optional[str] = None
    record: Optional[NetnsRecord] = None
    blockers: List[Dict[str, Any]] = field(default_factory=list)
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "netns_id": self.netns_id,
            "blockers": self.blockers,
            "error": self.error,
        }


@dataclass
class ScanReport:
    scan_count: int = 0
    skipped: bool = False
    candidate_count: int = 0
    reasons: Dict[str, int] = field(default_factory=dict)
    outcomes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class FaultInjector:
    """One-shot crash points used by chaos and recovery tests."""

    def __init__(self, crash_points: Optional[List[str]] = None) -> None:
        self.crash_points = set(crash_points or [])
        self.triggered: List[str] = []

    def maybe_crash(self, point: str) -> None:
        if point in self.crash_points:
            self.crash_points.discard(point)
            self.triggered.append(point)
            raise SimulatedProcessCrash(point)


@dataclass
class RuntimeMetrics:
    creations_started: int = 0
    creations_committed: int = 0
    delete_requests: int = 0
    deletions_committed: int = 0
    gc_reclaims: int = 0
    idempotent_hits: int = 0
    fence_rejections: int = 0
    name_reuses_quarantined: int = 0
    unmanaged_namespaces_adopted: int = 0
    references_acquired: int = 0
    references_released: int = 0
    stale_references_reaped: int = 0
    scan_runs: int = 0
    scan_skips: int = 0
    fence_seq: int = 0

    def to_dict(self) -> Dict[str, int]:
        return asdict(self)
