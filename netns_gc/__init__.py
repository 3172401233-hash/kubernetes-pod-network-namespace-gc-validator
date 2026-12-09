"""Pod network namespace ownership and garbage-collection validator.

The package is a standard-library reference kernel for the ownership rules
needed by kubelet/CNI netns cleanup.  The simulated node keeps the same
identity, path, handle and process semantics as a Linux node while remaining
deterministic enough for crash and concurrency tests.
"""

from .clock import Clock, FakeClock
from .coordinator import CleanupCoordinator, ReconciliationScanner
from .manager import NetnsManager
from .models import (
    CreateRequest,
    DeleteRequest,
    DeleteResult,
    FaultInjector,
    NetnsLimits,
    NetnsState,
    OwnershipFenceRejected,
    ReferenceRequest,
    SimulatedProcessCrash,
)
from .node import VirtualNode
from .store import JsonStore, Store

__version__ = "1.0.0"

__all__ = [
    "Clock",
    "FakeClock",
    "CleanupCoordinator",
    "ReconciliationScanner",
    "NetnsManager",
    "CreateRequest",
    "DeleteRequest",
    "DeleteResult",
    "FaultInjector",
    "NetnsLimits",
    "NetnsState",
    "OwnershipFenceRejected",
    "ReferenceRequest",
    "SimulatedProcessCrash",
    "VirtualNode",
    "JsonStore",
    "Store",
]
