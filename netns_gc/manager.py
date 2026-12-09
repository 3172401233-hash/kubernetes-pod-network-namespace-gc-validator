"""Authoritative netns ownership, fencing, reference and GC state machine."""

from __future__ import annotations

import uuid
from typing import Dict, List, Optional, Tuple

from .clock import Clock
from .models import (
    CreateRequest,
    DeleteRequest,
    DeleteResult,
    FaultInjector,
    InvalidRequest,
    NameConflict,
    NetnsLimits,
    NetnsState,
    NetnsRecord,
    NamespaceReference,
    OperationRecord,
    OperationKind,
    OperationStatus,
    OwnershipFenceRejected,
    ReconcileOutcome,
    ReferenceRequest,
    SimulatedProcessCrash,
)
from .node import VirtualNode
from .store import Store


def _new_id(prefix: str) -> str:
    return "%s-%s" % (prefix, uuid.uuid4().hex[:12])


def _basename(path: str) -> str:
    return path.rstrip("/").rsplit("/", 1)[-1] or path


class NetnsManager:
    """Single authority for netns ownership transitions in one node.

    The manager never identifies a namespace by a reused logical name alone.
    A record has an immutable ``netns_id`` and an immutable per-owner fence.
    Name resolution may find the current owner; a stale request is then routed
    to its old immutable record or rejected before any mutation.
    """

    def __init__(
        self,
        store: Optional[Store] = None,
        node: Optional[VirtualNode] = None,
        clock: Optional[Clock] = None,
        limits: Optional[NetnsLimits] = None,
        manager_id: Optional[str] = None,
        process_id: Optional[str] = None,
        faults: Optional[FaultInjector] = None,
    ) -> None:
        self.store = store or Store()
        self.clock = clock or Clock()
        self.limits = limits or NetnsLimits()
        self.node = node or VirtualNode(clock=self.clock)
        self.manager_id = manager_id or _new_id("manager")
        self.process_id = process_id or _new_id("kubelet-process")
        self.faults = faults or FaultInjector()
        self.node.register_process(self.process_id, True)

    def now(self, requested: Optional[float] = None) -> float:
        return self.clock.now() if requested is None else float(requested)

    def logical_path(self, name: str) -> str:
        if name.startswith("/"):
            return name
        return "%s/%s" % (self.node.root, name)

    def recover(self, now: Optional[float] = None) -> None:
        """Take over claims left by a crashed or restarted manager."""
        timestamp = self.now(now)
        with self.store.lock:
            for record in self.store.records.values():
                if record.state == NetnsState.DELETING.value:
                    record.claim_expires_at = min(
                        record.claim_expires_at or timestamp, timestamp
                    )
                    record.last_error = "manager_restart_takeover"
                    record.updated_at = timestamp
            self._reap_stale_references_locked(timestamp)
            self.store.save()

    def create_sandbox(self, request: CreateRequest) -> NetnsRecord:
        timestamp = self.now(request.now)
        with self.store.lock:
            existing_operation = self.store.operations.get(request.request_id)
            if existing_operation is not None:
                record = self.store.records.get(existing_operation.resource_id or "")
                if record is not None:
                    self.store.metrics.idempotent_hits += 1
                    return record

            same_owner = self._find_owner_record_locked(
                request.pod_uid, request.generation
            )
            if same_owner is not None and same_owner.state != NetnsState.TOMBSTONE.value:
                self.store.metrics.idempotent_hits += 1
                return same_owner

            logical_path = self.logical_path(request.name)
            current_id = self.node.paths.get(logical_path)
            current = self.store.records.get(current_id or "") if current_id else None
            if current is not None:
                if (
                    current.owner_uid == request.pod_uid
                    and current.generation == request.generation
                ):
                    self.store.metrics.idempotent_hits += 1
                    return current
                self._quarantine_stale_name_locked(current, logical_path, timestamp)

            if len(self.store.records) >= self.limits.max_records:
                raise NameConflict("netns record limit reached")

            self.store.metrics.fence_seq += 1
            netns_id = _new_id("nns")
            fence_token = "fence-%06d-%s" % (
                self.store.metrics.fence_seq,
                uuid.uuid4().hex[:16],
            )
            physical_path = "%s/.objects/%s" % (self.node.root, netns_id)
            record = NetnsRecord(
                netns_id=netns_id,
                name=request.name,
                path=logical_path,
                physical_path=physical_path,
                owner_uid=request.pod_uid,
                owner_name=request.pod_name,
                owner_namespace=request.namespace,
                generation=request.generation,
                fence_token=fence_token,
                state=NetnsState.CREATING.value,
                version=1,
                created_at=timestamp,
                updated_at=timestamp,
                create_lease_expires_at=timestamp + self.limits.create_lease_s,
                creator_process_id=request.creator_process_id or self.process_id,
            )
            self.store.records[netns_id] = record
            self.store.metrics.creations_started += 1
            self.store.save()
            self.faults.maybe_crash("create.intent_persisted")

            obj = self.node.create_namespace(
                netns_id,
                physical_path=physical_path,
                logical_path=logical_path,
                created_at=timestamp,
            )
            record.inode = obj.inode
            self.store.save()
            self.faults.maybe_crash("create.namespace_created")

            runtime_handle = self.node.open_handle(
                netns_id,
                process_id=record.creator_process_id,
            )
            record.runtime_handle_id = runtime_handle.handle_id
            self.store.save()
            self.faults.maybe_crash("create.runtime_handle_opened")

            record.state = NetnsState.ACTIVE.value
            record.updated_at = timestamp
            record.create_lease_expires_at = None
            record.version += 1
            operation = OperationRecord(
                request_id=request.request_id,
                kind=OperationKind.CREATE.value,
                status=OperationStatus.COMMITTED.value,
                created_at=timestamp,
                updated_at=timestamp,
                resource_id=netns_id,
                result={
                    "netns_id": netns_id,
                    "fence_token": fence_token,
                    "path": logical_path,
                    "inode": obj.inode,
                },
            )
            self.store.operations[request.request_id] = operation
            self.store.metrics.creations_committed += 1
            self.store.save()
            return record

    def prepare_delete(self, request: DeleteRequest) -> "DeletePlan":
        timestamp = self.now(request.now)
        with self.store.lock:
            existing_operation = self.store.operations.get(request.request_id)
            if existing_operation is not None and existing_operation.kind == OperationKind.DELETE.value:
                record = self.store.records.get(existing_operation.resource_id or "")
                if record is not None:
                    return DeletePlan(request=request, record=record)

            target = self._resolve_delete_target_locked(request)
            self._authorize_delete_locked(request, target)
            self.store.metrics.delete_requests += 1

            if target.state == NetnsState.TOMBSTONE.value:
                operation = OperationRecord(
                    request_id=request.request_id,
                    kind=OperationKind.DELETE.value,
                    status=OperationStatus.COMMITTED.value,
                    created_at=timestamp,
                    updated_at=timestamp,
                    resource_id=target.netns_id,
                    result={"status": "already_deleted"},
                )
                self.store.operations[request.request_id] = operation
                self.store.metrics.idempotent_hits += 1
                self.store.save()
                return DeletePlan(request=request, record=target)

            if target.state not in (
                NetnsState.DELETE_PENDING.value,
                NetnsState.DELETING.value,
            ):
                target.state = NetnsState.DELETE_PENDING.value
                target.delete_request_id = request.request_id
                target.delete_requested_at = timestamp
                target.updated_at = timestamp
                target.version += 1

            operation = OperationRecord(
                request_id=request.request_id,
                kind=OperationKind.DELETE.value,
                status=OperationStatus.PENDING.value,
                created_at=timestamp,
                updated_at=timestamp,
                resource_id=target.netns_id,
            )
            self.store.operations[request.request_id] = operation
            self.store.save()
            return DeletePlan(request=request, record=target)

    def delete_sandbox(self, request: DeleteRequest) -> DeleteResult:
        plan = self.prepare_delete(request)
        outcome = self.reconcile_record(plan.record.netns_id, now=request.now)
        return self._result_from_outcome(request, outcome)

    def acquire_reference(self, request: ReferenceRequest) -> NamespaceReference:
        timestamp = self.now(request.now)
        with self.store.lock:
            record = self.store.records.get(request.netns_id)
            if record is None:
                raise InvalidRequest("unknown netns_id: %s" % request.netns_id)
            if record.state != NetnsState.ACTIVE.value:
                raise NameConflict(
                    "cannot acquire reference on %s namespace %s"
                    % (record.state, request.netns_id)
                )
            ref_id = request.ref_id or _new_id("ref")
            if ref_id in self.store.references:
                return self.store.references[ref_id]
            ttl = request.ttl_s if request.ttl_s is not None else self.limits.reference_lease_s
            handle = self.node.open_handle(
                request.netns_id,
                process_id=request.process_id,
                ref_id=ref_id,
            )
            reference = NamespaceReference(
                ref_id=ref_id,
                netns_id=request.netns_id,
                kind=request.kind,
                holder_id=request.holder_id,
                operation_id=request.operation_id,
                process_id=request.process_id,
                handle_id=handle.handle_id,
                created_at=timestamp,
                heartbeat_at=timestamp,
                expires_at=timestamp + ttl,
            )
            self.store.references[ref_id] = reference
            self.store.metrics.references_acquired += 1
            self.store.save()
            return reference

    def heartbeat_reference(self, ref_id: str, ttl_s: Optional[float] = None) -> NamespaceReference:
        timestamp = self.now()
        with self.store.lock:
            reference = self.store.references[ref_id]
            ttl = ttl_s if ttl_s is not None else self.limits.reference_lease_s
            reference.heartbeat_at = timestamp
            reference.expires_at = timestamp + ttl
            self.store.save()
            return reference

    def release_reference(self, ref_id: str, reason: str = "released") -> None:
        with self.store.lock:
            reference = self.store.references.get(ref_id)
            if reference is None or reference.released:
                return
            reference.released = True
            reference.released_reason = reason
            self.node.close_handle(reference.handle_id)
            self.store.metrics.references_released += 1
            self.store.save()

    def reconcile_record(
        self,
        netns_id: str,
        now: Optional[float] = None,
        force_claim: bool = False,
    ) -> ReconcileOutcome:
        timestamp = self.now(now)
        with self.store.lock:
            record = self.store.records.get(netns_id)
            if record is None:
                return ReconcileOutcome(status="unknown", netns_id=netns_id)
            if record.state == NetnsState.TOMBSTONE.value:
                return ReconcileOutcome(
                    status="already_deleted", netns_id=netns_id, record=record
                )

            self._reap_stale_references_locked(timestamp)
            blockers = self._blocking_references_locked(record, timestamp)
            if blockers:
                if record.state == NetnsState.CREATING.value:
                    record.state = NetnsState.DELETE_PENDING.value
                record.last_error = "blocked_by_references:%d" % len(blockers)
                record.updated_at = timestamp
                self.store.save()
                return ReconcileOutcome(
                    status="blocked",
                    netns_id=netns_id,
                    record=record,
                    blockers=[self._ref_dict(ref) for ref in blockers],
                )

            claim_id = self._acquire_claim_locked(record, timestamp, force_claim)
            if claim_id is None:
                return ReconcileOutcome(
                    status="claim_held", netns_id=netns_id, record=record
                )

            try:
                return self._remove_locked(record, timestamp)
            except SimulatedProcessCrash:
                raise
            except Exception as exc:  # A failed removal is retried by scanner.
                record.state = NetnsState.DELETE_PENDING.value
                record.claim_id = None
                record.claim_owner = None
                record.claim_expires_at = None
                record.removal_attempts += 1
                record.last_error = str(exc)
                record.updated_at = timestamp
                self.store.save()
                return ReconcileOutcome(
                    status="failed",
                    netns_id=netns_id,
                    record=record,
                    error=str(exc),
                )

    def discover_candidates(self, now: Optional[float] = None) -> List[Tuple[str, str]]:
        timestamp = self.now(now)
        candidates: List[Tuple[str, str]] = []
        with self.store.lock:
            for record in self.store.records.values():
                if (
                    record.state == NetnsState.CREATING.value
                    and record.create_lease_expires_at is not None
                    and timestamp >= record.create_lease_expires_at
                ):
                    candidates.append((record.netns_id, "create_lease_expired"))
                elif record.state == NetnsState.DELETE_PENDING.value:
                    candidates.append((record.netns_id, "delete_pending"))
                elif (
                    record.state == NetnsState.DELETING.value
                    and record.claim_expired(timestamp)
                ):
                    candidates.append((record.netns_id, "delete_claim_expired"))

            for path, netns_id in list(self.node.paths.items()):
                if netns_id in self.store.records:
                    continue
                record = self._adopt_unmanaged_path_locked(path, netns_id, timestamp)
                if record is not None and timestamp >= record.create_lease_expires_at:
                    candidates.append((record.netns_id, "unmanaged_path"))

        return candidates

    def all_converged(self) -> bool:
        with self.store.lock:
            for record in self.store.records.values():
                if record.state != NetnsState.TOMBSTONE.value:
                    return False
            for netns_id in self.node.paths.values():
                record = self.store.records.get(netns_id)
                if record is None or record.state != NetnsState.TOMBSTONE.value:
                    return False
            return True

    def _find_owner_record_locked(
        self, pod_uid: str, generation: int
    ) -> Optional[NetnsRecord]:
        matches = [
            record
            for record in self.store.records.values()
            if record.owner_uid == pod_uid and record.generation == generation
        ]
        if not matches:
            return None
        return max(matches, key=lambda record: record.updated_at)

    def _quarantine_stale_name_locked(
        self, current: NetnsRecord, logical_path: str, now: float
    ) -> None:
        if current.state == NetnsState.ACTIVE.value:
            raise NameConflict(
                "logical name %s is owned by active pod %s"
                % (logical_path, current.owner_uid)
            )
        if (
            current.state == NetnsState.CREATING.value
            and current.create_lease_expires_at is not None
            and now < current.create_lease_expires_at
        ):
            raise NameConflict(
                "creation of %s is still within its lease" % logical_path
            )
        if current.state in (
            NetnsState.DELETE_PENDING.value,
            NetnsState.DELETING.value,
        ):
            raise NameConflict(
                "logical name %s is pending deletion for owner %s"
                % (logical_path, current.owner_uid)
            )

        live_blockers = self._blocking_references_locked(current, now)
        if live_blockers:
            raise NameConflict(
                "logical name %s still has live references" % logical_path
            )

        quarantine_path = "%s/.quarantine/%s/%s" % (
            self.node.root,
            current.netns_id,
            _basename(logical_path),
        )
        self.node.rename_path(logical_path, quarantine_path)
        current.quarantine_path = quarantine_path
        current.updated_at = now
        self.store.metrics.name_reuses_quarantined += 1
        self.store.save()

    def _resolve_delete_target_locked(self, request: DeleteRequest) -> NetnsRecord:
        if not any((request.netns_id, request.name, request.pod_uid, request.fence_token)):
            raise InvalidRequest("delete request requires an identity")

        if request.netns_id:
            record = self.store.records.get(request.netns_id)
            if record is not None:
                return record

        current_path = self.logical_path(request.name) if request.name else None
        current_id = self.node.paths.get(current_path) if current_path else None
        current = self.store.records.get(current_id or "") if current_id else None
        if current is not None and self._request_matches_owner(request, current):
            return current

        matches: List[NetnsRecord] = []
        for record in self.store.records.values():
            if request.fence_token and record.fence_token == request.fence_token:
                matches.append(record)
                continue
            if (
                request.pod_uid
                and record.owner_uid == request.pod_uid
                and (request.generation is None or record.generation == request.generation)
            ):
                matches.append(record)

        if matches:
            return max(
                matches,
                key=lambda record: (
                    record.state != NetnsState.TOMBSTONE.value,
                    record.updated_at,
                ),
            )

        if current is not None:
            self.store.metrics.fence_rejections += 1
            raise OwnershipFenceRejected(
                "delete request does not match current owner of %s" % current_path,
                requested_owner_uid=request.pod_uid,
                current_netns_id=current.netns_id,
                current_owner_uid=current.owner_uid,
            )
        raise InvalidRequest("no netns ownership record matches delete request")

    @staticmethod
    def _request_matches_owner(request: DeleteRequest, record: NetnsRecord) -> bool:
        if request.fence_token and request.fence_token != record.fence_token:
            return False
        if request.pod_uid and request.pod_uid != record.owner_uid:
            return False
        if request.generation is not None and request.generation != record.generation:
            return False
        return bool(request.pod_uid or request.fence_token or request.netns_id)

    def _authorize_delete_locked(
        self, request: DeleteRequest, target: NetnsRecord
    ) -> None:
        if not self._request_matches_owner(request, target):
            self.store.metrics.fence_rejections += 1
            raise OwnershipFenceRejected(
                "stale owner/fence rejected for netns %s (current owner %s)"
                % (target.netns_id, target.owner_uid),
                requested_owner_uid=request.pod_uid,
                current_netns_id=target.netns_id,
                current_owner_uid=target.owner_uid,
            )

    def _reap_stale_references_locked(self, now: float) -> None:
        changed = False
        for reference in self.store.references.values():
            if reference.released:
                continue
            if self._reference_is_live(reference, now):
                continue
            reference.released = True
            reference.released_reason = "lease_expired_or_process_gone"
            self.node.close_handle(reference.handle_id)
            self.store.metrics.stale_references_reaped += 1
            changed = True
        if changed:
            self.store.save()

    def _reference_is_live(self, reference: NamespaceReference, now: float) -> bool:
        handle = self.node.handles.get(reference.handle_id or "")
        handle_open = bool(handle is not None and handle.open)
        process_alive = self.node.is_process_alive(reference.process_id)
        lease_valid = now < reference.expires_at
        if handle_open and process_alive:
            return True
        if lease_valid and process_alive:
            return True
        return False

    def _blocking_references_locked(
        self, record: NetnsRecord, now: float
    ) -> List[NamespaceReference]:
        return [
            reference
            for reference in self.store.references.values()
            if reference.netns_id == record.netns_id
            and not reference.released
            and self._reference_is_live(reference, now)
        ]

    @staticmethod
    def _ref_dict(reference: NamespaceReference) -> Dict[str, object]:
        return {
            "ref_id": reference.ref_id,
            "kind": reference.kind,
            "holder_id": reference.holder_id,
            "operation_id": reference.operation_id,
            "process_id": reference.process_id,
        }

    def _acquire_claim_locked(
        self, record: NetnsRecord, now: float, force: bool
    ) -> Optional[str]:
        if record.state == NetnsState.DELETING.value:
            if not force and not record.claim_expired(now):
                if record.claim_owner == self.manager_id:
                    return record.claim_id
                return None

        claim_id = _new_id("claim")
        record.claim_id = claim_id
        record.claim_owner = self.manager_id
        record.claim_process_id = self.process_id
        record.claim_expires_at = now + self.limits.delete_claim_ttl_s
        record.state = NetnsState.DELETING.value
        record.removal_attempts += 1
        record.updated_at = now
        self.store.save()
        return claim_id

    def _remove_locked(self, record: NetnsRecord, now: float) -> ReconcileOutcome:
        self.faults.maybe_crash("delete.before_remove")

        extra_handles = [
            handle
            for handle in self.node.open_handles_for(record.netns_id)
            if handle.handle_id != record.runtime_handle_id
        ]
        if extra_handles:
            record.state = NetnsState.DELETE_PENDING.value
            record.claim_id = None
            record.claim_owner = None
            record.claim_expires_at = None
            record.last_error = "open_runtime_handles:%d" % len(extra_handles)
            self.store.save()
            return ReconcileOutcome(
                status="blocked",
                netns_id=record.netns_id,
                record=record,
                blockers=[
                    {"handle_id": handle.handle_id, "process_id": handle.process_id}
                    for handle in extra_handles
                ],
            )

        if record.runtime_handle_id:
            self.node.close_handle(record.runtime_handle_id)
            record.runtime_handle_id = None

        paths = [record.path, record.physical_path, record.quarantine_path]
        removed_paths: List[str] = []
        for path in dict.fromkeys(path for path in paths if path):
            if self.node.paths.get(path) == record.netns_id:
                self.node.remove_path(path)
                removed_paths.append(path)

        self.faults.maybe_crash("delete.after_paths_removed")
        self.node.destroy_namespace(record.netns_id)
        self.faults.maybe_crash("delete.before_tombstone")

        is_gc = not record.delete_request_id
        record.state = NetnsState.TOMBSTONE.value
        record.tombstone_at = now
        record.tombstone_reason = (
            "gc_lease_expired" if is_gc else "authorized_delete"
        )
        record.claim_id = None
        record.claim_owner = None
        record.claim_process_id = None
        record.claim_expires_at = None
        record.last_error = None
        record.version += 1
        record.updated_at = now

        if record.delete_request_id and record.delete_request_id in self.store.operations:
            operation = self.store.operations[record.delete_request_id]
            operation.status = OperationStatus.COMMITTED.value
            operation.updated_at = now
            operation.result = {
                "netns_id": record.netns_id,
                "removed_paths": removed_paths,
                "tombstone_at": now,
            }

        self.store.metrics.deletions_committed += 1
        if is_gc:
            self.store.metrics.gc_reclaims += 1
        self.store.save()
        return ReconcileOutcome(
            status="deleted", netns_id=record.netns_id, record=record
        )

    def _adopt_unmanaged_path_locked(
        self, path: str, netns_id: str, now: float
    ) -> Optional[NetnsRecord]:
        obj = self.node.object(netns_id)
        if obj is None:
            return None
        record = NetnsRecord(
            netns_id=netns_id,
            name=_basename(path),
            path=path,
            physical_path=obj.paths[0] if obj.paths else path,
            owner_uid="unknown",
            owner_name="unmanaged",
            owner_namespace="unknown",
            generation=0,
            fence_token=_new_id("fence-unknown"),
            state=NetnsState.CREATING.value,
            created_at=obj.created_at,
            updated_at=now,
            create_lease_expires_at=obj.created_at + self.limits.orphan_grace_s,
        )
        self.store.records[netns_id] = record
        self.store.metrics.unmanaged_namespaces_adopted += 1
        self.store.save()
        return record

    def _result_from_outcome(
        self, request: DeleteRequest, outcome: ReconcileOutcome
    ) -> DeleteResult:
        record = outcome.record
        if outcome.status == "deleted":
            return DeleteResult(
                request_id=request.request_id,
                status="deleted",
                netns_id=outcome.netns_id,
                owner_uid=record.owner_uid if record else request.pod_uid,
                message="netns ownership removed and tombstone persisted",
            )
        if outcome.status == "already_deleted":
            return DeleteResult(
                request_id=request.request_id,
                status="already_deleted",
                netns_id=outcome.netns_id,
                owner_uid=record.owner_uid if record else request.pod_uid,
                idempotent=True,
                message="delete request matched a tombstone",
            )
        if outcome.status == "blocked":
            return DeleteResult(
                request_id=request.request_id,
                status="blocked",
                netns_id=outcome.netns_id,
                owner_uid=record.owner_uid if record else request.pod_uid,
                blockers=outcome.blockers,
                message="namespace still has live container or CNI references",
            )
        if outcome.status == "claim_held":
            return DeleteResult(
                request_id=request.request_id,
                status="claim_held",
                netns_id=outcome.netns_id,
                owner_uid=record.owner_uid if record else request.pod_uid,
                message="another cleanup worker owns the deletion claim",
            )
        return DeleteResult(
            request_id=request.request_id,
            status=outcome.status,
            netns_id=outcome.netns_id,
            owner_uid=record.owner_uid if record else request.pod_uid,
            message=outcome.error or "reconcile did not complete",
        )


class DeletePlan:
    """Prepared fencing decision and target resource for a cleanup worker."""

    def __init__(self, request: DeleteRequest, record: NetnsRecord) -> None:
        self.request = request
        self.record = record
        self.netns_id = record.netns_id
