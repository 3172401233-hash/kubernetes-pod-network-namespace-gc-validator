"""Executable acceptance scenarios and SLO report for netns GC."""

from __future__ import annotations

import argparse
import json
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence
from concurrent.futures import ThreadPoolExecutor

from .clock import Clock, FakeClock
from .coordinator import CleanupCoordinator, ReconciliationScanner
from .manager import NetnsManager
from .models import (
    CreateRequest,
    DeleteRequest,
    FaultInjector,
    NetnsLimits,
    ReferenceRequest,
    SimulatedProcessCrash,
)
from .node import VirtualNode
from .store import Store

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_REPORT_PATH = REPO_ROOT / "artifacts" / "netns-gc-acceptance-report.json"


def percentile(samples: Sequence[float], percent: float) -> float:
    if not samples:
        return 0.0
    ordered = sorted(samples)
    index = max(0, min(len(ordered) - 1, int((percent / 100.0) * len(ordered) + 0.999999)))
    return ordered[index]


def latency_stats(samples: Sequence[float]) -> Dict[str, float]:
    if not samples:
        return {"samples": 0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0, "max_ms": 0.0}
    return {
        "samples": len(samples),
        "p50_ms": percentile(samples, 50) * 1000.0,
        "p95_ms": percentile(samples, 95) * 1000.0,
        "p99_ms": percentile(samples, 99) * 1000.0,
        "max_ms": max(samples) * 1000.0,
    }


def _create(
    manager: NetnsManager,
    index: int,
    *,
    name: Optional[str] = None,
    pod_uid: Optional[str] = None,
    now: Optional[float] = None,
) -> Any:
    return manager.create_sandbox(
        CreateRequest(
            request_id="accept-create-%05d" % index,
            name=name or "pod-%05d" % index,
            pod_uid=pod_uid or "uid-%05d" % index,
            pod_name=name or "pod-%05d" % index,
            now=now,
        )
    )


def _scenario_late_old_uid() -> Dict[str, Any]:
    clock = FakeClock(100_000.0)
    node = VirtualNode(clock=clock)
    store = Store()
    faults = FaultInjector({"create.namespace_created"})
    manager = NetnsManager(
        store=store,
        node=node,
        clock=clock,
        faults=faults,
        manager_id="accept-late-manager",
    )
    violations: List[str] = []
    result_dict: Dict[str, Any] = {}

    try:
        old_request = CreateRequest(
            request_id="accept-old-create",
            name="reused-web",
            pod_uid="uid-old",
            pod_name="reused-web",
            now=clock.now(),
            creator_process_id="old-creator",
        )
        try:
            manager.create_sandbox(old_request)
        except SimulatedProcessCrash:
            pass
        else:
            violations.append("old creation did not inject failure")

        old_record = next(
            record for record in store.records.values() if record.owner_uid == "uid-old"
        )
        old_was_creating = old_record.state == "creating"
        old_inode = node.object(old_record.netns_id).inode
        clock.advance(6.0)

        new_record = manager.create_sandbox(
            CreateRequest(
                request_id="accept-new-create",
                name="reused-web",
                pod_uid="uid-new",
                pod_name="reused-web",
                now=clock.now(),
            )
        )
        new_inode = node.object(new_record.netns_id).inode

        old_delete = manager.delete_sandbox(
            DeleteRequest(
                request_id="accept-old-delete-late",
                name="reused-web",
                pod_uid="uid-old",
                generation=1,
                fence_token=old_record.fence_token,
                now=clock.now(),
            )
        )
        result_dict = old_delete.to_dict()

        checks = {
            "old_partial_record_exists_before_reuse": old_was_creating,
            "name_now_points_to_new": node.paths[new_record.path] == new_record.netns_id,
            "new_inode_differs": old_inode != new_inode,
            "old_delete_targets_old_id": old_delete.netns_id == old_record.netns_id,
            "old_record_tombstoned": store.records[old_record.netns_id].state == "tombstone",
            "new_record_still_active": store.records[new_record.netns_id].state == "active",
            "new_path_still_bound": node.paths[new_record.path] == new_record.netns_id,
            "new_object_still_present": new_record.netns_id in node.objects,
            "new_inode_unchanged": node.object(new_record.netns_id).inode == new_inode,
            "old_object_removed": old_record.netns_id not in node.objects,
        }
        for name, passed in checks.items():
            if not passed:
                violations.append(name)

        repeat = manager.delete_sandbox(
            DeleteRequest(
                request_id="accept-old-delete-repeat",
                name="reused-web",
                pod_uid="uid-old",
                fence_token=old_record.fence_token,
                now=clock.now(),
            )
        )
        if repeat.status != "already_deleted":
            violations.append("late duplicate was not idempotent: %s" % repeat.status)
        if node.paths[new_record.path] != new_record.netns_id:
            violations.append("repeat old delete changed new name binding")
    except Exception as exc:  # pragma: no cover - reported by acceptance
        violations.append("%s: %r" % (type(exc).__name__, exc))

    return {
        "ok": not violations,
        "violations": violations,
        "delete_result": result_dict,
        "node_counts": node.counts(),
        "metrics": store.metrics.to_dict(),
    }


def _run_scanner_deadline(
    manager: NetnsManager,
    clock: FakeClock,
    *,
    deadline_s: float = 30.0,
    step_s: float = 0.5,
    converged_predicate=None,
) -> float:
    scanner = ReconciliationScanner(manager)
    start = clock.now()
    while clock.now() <= start + deadline_s + 1e-9:
        scanner.tick()
        if converged_predicate is not None and converged_predicate(manager):
            return clock.now() - start
        clock.advance(step_s)
    raise RuntimeError("scanner deadline exceeded")


def _scenario_recovery_slo() -> Dict[str, Any]:
    clock = FakeClock(200_000.0)
    node = VirtualNode(clock=clock)
    store = Store()
    faults = FaultInjector()
    manager = NetnsManager(store, node, clock, faults=faults)
    violations: List[str] = []
    crash_times: List[float] = []

    try:
        for index in range(24):
            point = (
                "create.intent_persisted"
                if index % 3 == 0
                else "create.namespace_created"
            )
            faults.crash_points.add(point)
            crash_time = clock.now()
            crash_times.append(crash_time)
            try:
                _create(
                    manager,
                    index,
                    name="orphan-%03d" % index,
                    pod_uid="orphan-uid-%03d" % index,
                    now=clock.now(),
                )
            except SimulatedProcessCrash:
                pass
            else:
                violations.append("missing creation crash %d" % index)

        for index in range(12):
            node.create_namespace(
                "nns-ghost-%03d" % index,
                physical_path="/var/run/netns/.objects/nns-ghost-%03d" % index,
                logical_path="/var/run/netns/ghost-%03d" % index,
                created_at=clock.now(),
            )
            crash_times.append(clock.now())

        restarted = NetnsManager(
            store, node, clock, manager_id="accept-recovery-restart"
        )
        restarted.recover(clock.now())
        elapsed = _run_scanner_deadline(
            restarted,
            clock,
            converged_predicate=lambda current: all(
                record.state == "tombstone" for record in current.store.records.values()
            ),
        )
        final_now = clock.now()
        max_recovery = max(final_now - crash_time for crash_time in crash_times)

        if elapsed > 30.0:
            violations.append("scan convergence elapsed %.2fs" % elapsed)
        if max_recovery > 30.0:
            violations.append("worst recovery %.2fs" % max_recovery)
        if node.counts()["namespaces"] != 0:
            violations.append("residual namespaces remain: %s" % node.counts())
        if store.metrics.gc_reclaims + store.metrics.unmanaged_namespaces_adopted < 36:
            violations.append("not all residuals were reclaimed")
    except Exception as exc:  # pragma: no cover
        elapsed = -1.0
        max_recovery = -1.0
        violations.append("%s: %r" % (type(exc).__name__, exc))

    return {
        "ok": not violations,
        "violations": violations,
        "elapsed_scan_s": elapsed if "elapsed" in locals() else -1.0,
        "max_recovery_s": max_recovery if "max_recovery" in locals() else -1.0,
        "residual_create_crashes": 24,
        "unmanaged_paths": 12,
        "node_counts": node.counts(),
        "metrics": store.metrics.to_dict(),
    }


def _scenario_delete_claim_restart() -> Dict[str, Any]:
    clock = FakeClock(300_000.0)
    node = VirtualNode(clock=clock)
    store = Store()
    faults = FaultInjector()
    manager = NetnsManager(store, node, clock, faults=faults)
    violations: List[str] = []
    crash_times: List[float] = []
    records = [_create(manager, index, name="delete-crash-%02d" % index) for index in range(8)]

    try:
        for index, record in enumerate(records):
            clock.advance(0.3)
            crash_times.append(clock.now())
            faults.crash_points.add("delete.before_tombstone")
            try:
                manager.delete_sandbox(
                    DeleteRequest(
                        "accept-delete-crash-%02d" % index,
                        netns_id=record.netns_id,
                        pod_uid=record.owner_uid,
                        fence_token=record.fence_token,
                        now=clock.now(),
                    )
                )
            except SimulatedProcessCrash:
                pass
            else:
                violations.append("missing deletion crash %d" % index)

        first_destroy_count = node.destroy_count
        restarted = NetnsManager(
            store, node, clock, manager_id="accept-delete-restart"
        )
        restarted.recover(clock.now())
        elapsed = _run_scanner_deadline(
            restarted,
            clock,
            step_s=0.25,
            converged_predicate=lambda current: all(
                record.state == "tombstone" for record in current.store.records.values()
            ),
        )
        max_recovery = clock.now() - min(crash_times)

        scanner = ReconciliationScanner(restarted)
        scanner.tick(clock.now())
        scanner.tick(clock.now())

        if node.destroy_count != first_destroy_count:
            violations.append("restart replay destroyed an already removed object twice")
        if any(record.state != "tombstone" for record in store.records.values()):
            violations.append("some delete claims were not finalized")
        if elapsed > 30.0 or max_recovery > 30.0:
            violations.append("delete claim recovery exceeded 30s")
    except Exception as exc:  # pragma: no cover
        elapsed = -1.0
        max_recovery = -1.0
        violations.append("%s: %r" % (type(exc).__name__, exc))

    return {
        "ok": not violations,
        "violations": violations,
        "elapsed_scan_s": elapsed if "elapsed" in locals() else -1.0,
        "max_recovery_s": max_recovery if "max_recovery" in locals() else -1.0,
        "crashed_deletes": 8,
        "node_counts": node.counts(),
        "metrics": store.metrics.to_dict(),
    }


def _scenario_references() -> Dict[str, Any]:
    clock = FakeClock(400_000.0)
    node = VirtualNode(clock=clock)
    manager = NetnsManager(Store(), node, clock)
    violations: List[str] = []

    try:
        record = _create(manager, 1, name="referenced-web")
        container_ref = manager.acquire_reference(
            ReferenceRequest(
                record.netns_id,
                "container",
                holder_id="container-a",
                process_id="container-a-pid",
                ttl_s=10.0,
                now=clock.now(),
            )
        )
        cni_ref = manager.acquire_reference(
            ReferenceRequest(
                record.netns_id,
                "cni",
                holder_id="cni-add-a",
                operation_id="cni-op-a",
                process_id="cni-a-pid",
                ttl_s=10.0,
                now=clock.now(),
            )
        )
        blocked = manager.delete_sandbox(
            DeleteRequest(
                "accept-ref-delete",
                netns_id=record.netns_id,
                pod_uid=record.owner_uid,
                fence_token=record.fence_token,
                now=clock.now(),
            )
        )
        if blocked.status != "blocked" or len(blocked.blockers) != 2:
            violations.append("active references did not block deletion")
        if record.netns_id not in node.objects:
            violations.append("referenced namespace was removed")

        clock.advance(11.0)
        node.kill_process("cni-a-pid")
        outcome = manager.reconcile_record(record.netns_id, clock.now())
        if outcome.status != "blocked" or len(outcome.blockers) != 1:
            violations.append("live container reference was not retained")
        manager.release_reference(container_ref.ref_id)
        outcome = manager.reconcile_record(record.netns_id, clock.now())
        if outcome.status != "deleted":
            violations.append("deletion did not proceed after container release")

        stale_record = _create(manager, 2, name="stale-cni-web")
        stale_ref = manager.acquire_reference(
            ReferenceRequest(
                stale_record.netns_id,
                "cni",
                holder_id="cni-stale",
                process_id="cni-crashed",
                ttl_s=1.0,
                now=clock.now(),
            )
        )
        stale_blocked = manager.delete_sandbox(
            DeleteRequest(
                "accept-stale-cni-delete",
                netns_id=stale_record.netns_id,
                pod_uid=stale_record.owner_uid,
                fence_token=stale_record.fence_token,
                now=clock.now(),
            )
        )
        if stale_blocked.status != "blocked":
            violations.append("short-lived CNI reference did not initially block")
        node.kill_process("cni-crashed")
        clock.advance(2.0)
        outcome = manager.reconcile_record(stale_record.netns_id, clock.now())
        if outcome.status != "deleted":
            violations.append("crashed CNI reference was not recovered")
        if not manager.store.references[stale_ref.ref_id].released:
            violations.append("stale reference record was not marked released")
    except Exception as exc:  # pragma: no cover
        violations.append("%s: %r" % (type(exc).__name__, exc))

    return {"ok": not violations, "violations": violations, "node_counts": node.counts()}


def _scenario_concurrency() -> Dict[str, Any]:
    clock = FakeClock(500_000.0)
    node = VirtualNode(clock=clock)
    store = Store()
    limits = NetnsLimits(max_cleanup_workers=12)
    manager = NetnsManager(store, node, clock, limits=limits)
    violations: List[str] = []

    try:
        records = [_create(manager, index, name="concurrent-%03d" % index) for index in range(128)]
        coordinator = CleanupCoordinator(manager, max_workers=12)
        futures = [
            coordinator.submit_delete(
                DeleteRequest(
                    request_id="accept-concurrent-delete-%03d" % index,
                    netns_id=record.netns_id,
                    pod_uid=record.owner_uid,
                    fence_token=record.fence_token,
                )
            )
            for index, record in enumerate(records)
        ]
        results = [future.result(timeout=20) for future in futures]
        coordinator.shutdown()
        if any(result.status != "deleted" for result in results):
            violations.append("distinct concurrent deletes did not all succeed")
        if coordinator.peak_active_cleanups > 12:
            violations.append("cleanup worker cap exceeded")
        if node.destroy_count != 128:
            violations.append("expected 128 namespace destroys, got %d" % node.destroy_count)

        duplicate_record = _create(manager, 900, name="duplicate-web", pod_uid="uid-duplicate")
        duplicate_coordinator = CleanupCoordinator(manager, max_workers=8)
        barrier = threading.Barrier(32)
        statuses: List[str] = []
        status_lock = threading.Lock()

        def duplicate_worker(index: int) -> None:
            barrier.wait()
            future = duplicate_coordinator.submit_delete(
                DeleteRequest(
                    request_id="accept-duplicate-%03d" % index,
                    netns_id=duplicate_record.netns_id,
                    pod_uid=duplicate_record.owner_uid,
                    fence_token=duplicate_record.fence_token,
                )
            )
            result = future.result(timeout=20)
            with status_lock:
                statuses.append(result.status)

        threads = [threading.Thread(target=duplicate_worker, args=(index,)) for index in range(32)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        duplicate_coordinator.shutdown()
        if len(statuses) != 32:
            violations.append("not all duplicate workers completed")
        if store.metrics.deletions_committed != 129:
            violations.append(
                "duplicate cleanup caused extra commits: %d"
                % store.metrics.deletions_committed
            )

        scan_records = [
            _create(manager, 1000 + index, name="scan-burst-%02d" % index,
                    pod_uid="scan-burst-%02d" % index)
            for index in range(32)
        ]
        for record in scan_records:
            record.state = "creating"
            record.create_lease_expires_at = 0.0
        store.save()
        scanner = ReconciliationScanner(manager)
        barrier = threading.Barrier(16)
        scan_errors: List[BaseException] = []

        def scan_worker() -> None:
            barrier.wait()
            try:
                scanner.tick(clock.now())
            except BaseException as exc:  # pragma: no cover
                scan_errors.append(exc)

        with ThreadPoolExecutor(max_workers=16) as pool:
            list(pool.map(lambda _: scan_worker(), range(16)))

        if scan_errors:
            violations.append("scanner thread errors: %r" % scan_errors[:1])
        if scanner.peak_concurrent_scans > 1:
            violations.append("more than one scanner ran concurrently")
        if scanner.scan_count + scanner.skipped_count != 16:
            violations.append("scanner invocations were not accounted for")
        if any(record.state != "tombstone" for record in scan_records):
            violations.append("scan burst did not reclaim all records")
        if node.counts()["open_handles"] != 0:
            violations.append("open handles leaked after concurrency scenario")
    except Exception as exc:  # pragma: no cover
        violations.append("%s: %r" % (type(exc).__name__, exc))

    return {
        "ok": not violations,
        "violations": violations,
        "node_counts": node.counts(),
        "coordinator": {
            "peak_active_cleanups": coordinator.peak_active_cleanups if "coordinator" in locals() else None,
            "max_workers": 12,
            "submitted_deletes": coordinator.submitted_deletes if "coordinator" in locals() else None,
            "coalesced_deletes": coordinator.coalesced_deletes if "coordinator" in locals() else None,
        },
        "duplicate_coordinator": {
            "peak_active_cleanups": duplicate_coordinator.peak_active_cleanups if "duplicate_coordinator" in locals() else None,
            "completed": duplicate_coordinator.completed_deletes if "duplicate_coordinator" in locals() else None,
        },
        "scanner": {
            "scan_count": scanner.scan_count if "scanner" in locals() else None,
            "skipped_count": scanner.skipped_count if "scanner" in locals() else None,
            "peak_concurrent_scans": scanner.peak_concurrent_scans if "scanner" in locals() else None,
        },
        "metrics": store.metrics.to_dict(),
    }


def _benchmark_creates(samples: int, manager: NetnsManager) -> List[float]:
    latencies: List[float] = []
    for index in range(samples):
        started = time.perf_counter()
        manager.create_sandbox(
            CreateRequest(
                request_id="bench-%s-%05d" % (id(manager), index),
                name="bench-%05d" % index,
                pod_uid="bench-uid-%05d" % index,
                pod_name="bench",
            )
        )
        latencies.append(time.perf_counter() - started)
    return latencies


def _scenario_performance(samples: int) -> Dict[str, Any]:
    baseline_manager = NetnsManager(Store(), VirtualNode(), Clock())
    baseline_latencies = _benchmark_creates(samples, baseline_manager)
    baseline = latency_stats(baseline_latencies)

    load_store = Store()
    load_node = VirtualNode()
    load_manager = NetnsManager(load_store, load_node, Clock())
    for index in range(64):
        load_manager.create_sandbox(
            CreateRequest(
                request_id="load-residual-create-%02d" % index,
                name="load-residual-%02d" % index,
                pod_uid="load-residual-uid-%02d" % index,
                pod_name="load-residual",
            )
        )
        record = load_store.records[
            load_node.paths["/var/run/netns/load-residual-%02d" % index]
        ]
        record.state = "creating"
        record.create_lease_expires_at = 0.0
    load_store.save()

    scanner = ReconciliationScanner(load_manager)
    stop_background = threading.Event()

    def background_scan() -> None:
        while not stop_background.is_set():
            scanner.tick()
            stop_background.wait(0.001)

    background = threading.Thread(target=background_scan, name="accept-scan-load", daemon=True)
    background.start()
    time.sleep(0.02)
    try:
        load_latencies = _benchmark_creates(samples, load_manager)
    finally:
        stop_background.set()
        background.join(timeout=2.0)
    load = latency_stats(load_latencies)
    ratio = load["p95_ms"] / baseline["p95_ms"] if baseline["p95_ms"] > 0 else 0.0
    violations: List[str] = []
    if load["p95_ms"] > 5.0:
        violations.append("background reconcile P95 %.3fms exceeds 5ms kernel budget" % load["p95_ms"])
    if ratio > 10.0:
        violations.append("P95 ratio %.2fx is unstable or excessive" % ratio)

    return {
        "ok": not violations,
        "violations": violations,
        "baseline": baseline,
        "fault_with_background_scan": load,
        "p95_ratio_load_vs_baseline": ratio,
        "ratio_warning_threshold": 10.0,
        "threshold_p95_ms": 5.0,
        "samples": samples,
    }


def run_acceptance(seed: int = 72938, samples: int = 300) -> Dict[str, Any]:
    started = time.perf_counter()
    scenarios = {
        "late_old_uid": _scenario_late_old_uid(),
        "recovery_slo": _scenario_recovery_slo(),
        "delete_claim_restart": _scenario_delete_claim_restart(),
        "references": _scenario_references(),
        "concurrency": _scenario_concurrency(),
        "performance": _scenario_performance(samples),
    }

    recovery = scenarios["recovery_slo"]
    claim_recovery = scenarios["delete_claim_restart"]
    performance = scenarios["performance"]
    concurrency = scenarios["concurrency"]
    late = scenarios["late_old_uid"]
    references = scenarios["references"]

    max_recovery = max(
        recovery.get("max_recovery_s", 0.0),
        claim_recovery.get("max_recovery_s", 0.0),
    )
    criteria = {
        "late_old_uid_fenced_and_new_pod_intact": late["ok"],
        "orphan_convergence_within_30s": recovery["ok"]
        and recovery["max_recovery_s"] <= 30.0,
        "delete_claim_restart_recovery_within_30s": claim_recovery["ok"]
        and claim_recovery["max_recovery_s"] <= 30.0,
        "referenced_namespaces_protected": references["ok"],
        "duplicate_and_concurrent_cleanup_bounded": concurrency["ok"],
        "creation_p95_controlled": bool(performance["ok"]),
        "no_invariant_violations": all(
            scenario["ok"] for scenario in scenarios.values()
        ),
    }
    violations = [
        "%s: %s" % (name, scenario.get("violations", []))
        for name, scenario in scenarios.items()
        if not scenario["ok"]
    ]

    report = {
        "ok": all(criteria.values()),
        "seed": seed,
        "elapsed_wall_s": time.perf_counter() - started,
        "criteria": criteria,
        "recovery": {
            "max_recovery_s": max_recovery,
            "deadline_s": 30.0,
            "orphan": {
                "elapsed_scan_s": recovery.get("elapsed_scan_s"),
                "max_recovery_s": recovery.get("max_recovery_s"),
            },
            "delete_claim_restart": {
                "elapsed_scan_s": claim_recovery.get("elapsed_scan_s"),
                "max_recovery_s": claim_recovery.get("max_recovery_s"),
            },
        },
        "performance": performance,
        "concurrency": concurrency,
        "late_old_uid": late,
        "references": references,
        "violations": violations,
    }
    return report


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Run netns GC ownership validator acceptance")
    parser.add_argument(
        "command",
        nargs="?",
        choices=["acceptance"],
        default="acceptance",
        help="acceptance command (default: acceptance)",
    )
    parser.add_argument("--seed", type=int, default=72938)
    parser.add_argument("--samples", type=int, default=300)
    parser.add_argument("--output", default=str(DEFAULT_REPORT_PATH))
    args = parser.parse_args(argv)

    report = run_acceptance(seed=args.seed, samples=args.samples)
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    print("netns GC acceptance: %s" % ("PASS" if report["ok"] else "FAIL"))
    for criterion, passed in report["criteria"].items():
        print("  [%s] %s" % ("PASS" if passed else "FAIL", criterion))
    print("max recovery: %.3fs (deadline 30s)" % report["recovery"]["max_recovery_s"])
    perf = report["performance"]
    print(
        "create P95 baseline %.3fms, background-reconcile %.3fms, ratio %.2fx"
        % (
            perf["baseline"]["p95_ms"],
            perf["fault_with_background_scan"]["p95_ms"],
            perf["p95_ratio_load_vs_baseline"],
        )
    )
    print("report written to %s" % output_path)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
