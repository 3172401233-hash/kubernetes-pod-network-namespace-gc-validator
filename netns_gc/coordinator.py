"""Bounded cleanup worker pool and single-flight reconciliation scanner."""

from __future__ import annotations

import threading
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Dict, Optional

from .manager import DeletePlan, NetnsManager
from .models import DeleteRequest, DeleteResult, ScanReport


class CleanupCoordinator:
    """Coalesces cleanup for one netns and caps concurrent workers.

    Duplicate requests for the same ``netns_id`` share one in-flight future.
    The fixed thread pool prevents cleanup task count from growing with request
    retries.  Per-resource claims in the manager provide the durable cross
    worker/restart mutual exclusion.
    """

    def __init__(self, manager: NetnsManager, max_workers: Optional[int] = None) -> None:
        self.manager = manager
        self.max_workers = max_workers or manager.limits.max_cleanup_workers
        self.executor = ThreadPoolExecutor(
            max_workers=self.max_workers,
            thread_name_prefix="netns-cleanup",
        )
        self._delete_futures: Dict[str, Future] = {}
        self._reconcile_futures: Dict[str, Future] = {}
        self._lock = threading.Lock()
        self.active_cleanups = 0
        self.peak_active_cleanups = 0
        self.submitted_deletes = 0
        self.coalesced_deletes = 0
        self.completed_deletes = 0
        self.failed_deletes = 0

    def submit_delete(self, request: DeleteRequest) -> Future:
        plan = self.manager.prepare_delete(request)
        return self._submit_plan(plan)

    def submit_plan(self, plan: DeletePlan) -> Future:
        return self._submit_plan(plan)

    def _submit_plan(self, plan: DeletePlan) -> Future:
        with self._lock:
            existing = self._delete_futures.get(plan.netns_id)
            if existing is not None and not existing.done():
                self.coalesced_deletes += 1
                return existing
            future = self.executor.submit(self._run_delete_plan, plan)
            self._delete_futures[plan.netns_id] = future
            self.submitted_deletes += 1
            return future

    def submit_reconcile(self, netns_id: str, now: Optional[float] = None) -> Future:
        with self._lock:
            existing = self._reconcile_futures.get(netns_id)
            if existing is not None and not existing.done():
                self.coalesced_deletes += 1
                return existing
            future = self.executor.submit(self.manager.reconcile_record, netns_id, now)
            self._reconcile_futures[netns_id] = future
            return future

    def _run_delete_plan(self, plan: DeletePlan) -> DeleteResult:
        with self._lock:
            self.active_cleanups += 1
            self.peak_active_cleanups = max(
                self.peak_active_cleanups, self.active_cleanups
            )
        try:
            outcome = self.manager.reconcile_record(
                plan.netns_id, now=plan.request.now
            )
            return self.manager._result_from_outcome(plan.request, outcome)
        except Exception:
            with self._lock:
                self.failed_deletes += 1
            raise
        finally:
            with self._lock:
                self.active_cleanups -= 1
                self.completed_deletes += 1
                self._delete_futures.pop(plan.netns_id, None)

    def wait_all(self, timeout: Optional[float] = None) -> None:
        with self._lock:
            futures = list(self._delete_futures.values()) + list(
                self._reconcile_futures.values()
            )
        for future in futures:
            future.result(timeout=timeout)

    def shutdown(self) -> None:
        self.executor.shutdown(wait=True)


class ReconciliationScanner:
    """Single-flight periodic scanner with bounded batch processing."""

    def __init__(
        self,
        manager: NetnsManager,
        coordinator: Optional[CleanupCoordinator] = None,
        batch_size: Optional[int] = None,
    ) -> None:
        self.manager = manager
        self.coordinator = coordinator
        self.batch_size = batch_size or manager.limits.scan_batch_size
        self._scan_lock = threading.Lock()
        self.scanning = False
        self.scan_count = 0
        self.skipped_count = 0
        self.peak_concurrent_scans = 0

    def tick(self, now: Optional[float] = None, use_coordinator: bool = False) -> ScanReport:
        if not self._scan_lock.acquire(blocking=False):
            self.skipped_count += 1
            self.manager.store.metrics.scan_skips += 1
            return ScanReport(scan_count=self.scan_count, skipped=True)

        self.scanning = True
        self.peak_concurrent_scans = max(self.peak_concurrent_scans, 1)
        report = ScanReport(scan_count=self.scan_count + 1)
        try:
            candidates = self.manager.discover_candidates(now)
            report.candidate_count = len(candidates)
            for netns_id, reason in candidates:
                report.reasons[reason] = report.reasons.get(reason, 0) + 1

            for start in range(0, len(candidates), self.batch_size):
                batch = candidates[start : start + self.batch_size]
                if use_coordinator and self.coordinator is not None:
                    for netns_id, _reason in batch:
                        self.coordinator.submit_reconcile(netns_id, now)
                else:
                    for netns_id, _reason in batch:
                        outcome = self.manager.reconcile_record(netns_id, now)
                        report.outcomes.append(outcome.status)

            self.scan_count += 1
            self.manager.store.metrics.scan_runs += 1
            report.scan_count = self.scan_count
            return report
        finally:
            self.scanning = False
            self._scan_lock.release()
