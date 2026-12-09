import os
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor

from netns_gc import (
    CleanupCoordinator,
    CreateRequest,
    DeleteRequest,
    FakeClock,
    FaultInjector,
    JsonStore,
    NetnsManager,
    NetnsLimits,
    OwnershipFenceRejected,
    ReferenceRequest,
    ReconciliationScanner,
    SimulatedProcessCrash,
    Store,
    VirtualNode,
)


def make_manager(clock=None, store=None, limits=None, faults=None, node=None):
    clock = clock or FakeClock(1_000_000.0)
    node = node or VirtualNode(clock=clock)
    store = store or Store()
    manager = NetnsManager(
        store=store,
        node=node,
        clock=clock,
        limits=limits or NetnsLimits(),
        faults=faults or FaultInjector(),
    )
    return manager, node, store, clock


def create_pod(manager, name="web", pod_uid="uid-new", request_id="create-1", now=None):
    return manager.create_sandbox(
        CreateRequest(
            request_id=request_id,
            name=name,
            pod_uid=pod_uid,
            pod_name=name,
            now=now,
        )
    )


def run_scanner_until_converged(manager, clock, deadline_s=30.0, step_s=1.0):
    scanner = ReconciliationScanner(manager)
    start = clock.now()
    reports = []
    while clock.now() <= start + deadline_s + 1e-9:
        reports.append(scanner.tick())
        if manager.all_converged():
            return clock.now() - start, reports
        clock.advance(step_s)
    raise AssertionError("resources did not converge within %ss" % deadline_s)


class OwnershipLifecycleTest(unittest.TestCase):
    def test_create_delete_is_idempotent_and_removes_all_paths(self):
        manager, node, store, clock = make_manager()
        record = create_pod(manager)

        self.assertEqual(record.state, "active")
        self.assertIsNotNone(record.fence_token)
        self.assertEqual(node.paths[record.path], record.netns_id)
        self.assertEqual(node.paths[record.physical_path], record.netns_id)
        self.assertEqual(node.object(record.netns_id).inode, record.inode)

        result = manager.delete_sandbox(
            DeleteRequest(
                "delete-1",
                name="web",
                pod_uid="uid-new",
                generation=1,
                fence_token=record.fence_token,
                now=clock.now(),
            )
        )
        self.assertEqual(result.status, "deleted")
        self.assertEqual(result.netns_id, record.netns_id)
        self.assertEqual(store.records[record.netns_id].state, "tombstone")
        self.assertNotIn(record.path, node.paths)
        self.assertNotIn(record.physical_path, node.paths)
        self.assertNotIn(record.netns_id, node.objects)
        self.assertEqual(node.counts()["open_handles"], 0)

        duplicate = manager.delete_sandbox(
            DeleteRequest(
                "delete-1",
                name="web",
                pod_uid="uid-new",
                fence_token=record.fence_token,
                now=clock.now(),
            )
        )
        self.assertEqual(duplicate.status, "already_deleted")
        self.assertTrue(duplicate.idempotent)
        self.assertEqual(node.destroy_count, 1)

    def test_duplicate_create_request_returns_same_namespace(self):
        manager, node, _store, _clock = make_manager()
        request = CreateRequest("create-dup", "web", "uid-dup", "web")
        first = manager.create_sandbox(request)
        second = manager.create_sandbox(request)
        self.assertEqual(first.netns_id, second.netns_id)
        self.assertEqual(len(node.objects), 1)
        self.assertEqual(manager.store.metrics.creations_committed, 1)

    def test_late_old_uid_and_reused_name_cannot_delete_new_namespace(self):
        clock = FakeClock(1_000.0)
        node = VirtualNode(clock=clock)
        store = Store()
        faults = FaultInjector({"create.namespace_created"})
        manager = NetnsManager(
            store=store, node=node, clock=clock, faults=faults
        )

        old_request = CreateRequest(
            "create-old",
            name="web",
            pod_uid="uid-old",
            pod_name="web",
            now=clock.now(),
            creator_process_id="old-creator",
        )
        with self.assertRaises(SimulatedProcessCrash):
            manager.create_sandbox(old_request)

        old_record = next(
            record for record in store.records.values() if record.owner_uid == "uid-old"
        )
        self.assertEqual(old_record.state, "creating")
        self.assertIn("/var/run/netns/web", node.paths)
        old_inode = node.object(old_record.netns_id).inode

        clock.advance(6.0)
        new_record = manager.create_sandbox(
            CreateRequest(
                "create-new",
                name="web",
                pod_uid="uid-new",
                pod_name="web",
                now=clock.now(),
            )
        )
        self.assertEqual(node.paths["/var/run/netns/web"], new_record.netns_id)
        self.assertNotEqual(old_record.netns_id, new_record.netns_id)
        self.assertNotEqual(old_inode, node.object(new_record.netns_id).inode)
        self.assertIn(old_record.netns_id, node.objects)
        self.assertIsNotNone(old_record.quarantine_path)
        self.assertEqual(node.paths[old_record.quarantine_path], old_record.netns_id)

        late_old_delete = DeleteRequest(
            "delete-old-late",
            name="web",
            pod_uid="uid-old",
            generation=1,
            fence_token=old_record.fence_token,
            now=clock.now(),
        )
        result = manager.delete_sandbox(late_old_delete)
        self.assertEqual(result.status, "deleted")
        self.assertEqual(result.netns_id, old_record.netns_id)

        self.assertEqual(store.records[old_record.netns_id].state, "tombstone")
        self.assertEqual(store.records[new_record.netns_id].state, "active")
        self.assertEqual(node.paths["/var/run/netns/web"], new_record.netns_id)
        self.assertIn(new_record.netns_id, node.objects)
        self.assertEqual(node.object(new_record.netns_id).inode, new_record.inode)
        self.assertNotIn(old_record.netns_id, node.objects)
        self.assertNotIn(old_record.quarantine_path, node.paths)

        repeated = manager.delete_sandbox(
            DeleteRequest(
                "delete-old-repeat",
                name="web",
                pod_uid="uid-old",
                fence_token=old_record.fence_token,
                now=clock.now(),
            )
        )
        self.assertEqual(repeated.status, "already_deleted")
        self.assertEqual(node.paths["/var/run/netns/web"], new_record.netns_id)

        new_delete = manager.delete_sandbox(
            DeleteRequest(
                "delete-new",
                name="web",
                pod_uid="uid-new",
                fence_token=new_record.fence_token,
                now=clock.now(),
            )
        )
        self.assertEqual(new_delete.status, "deleted")

    def test_stale_fence_against_current_owner_is_rejected(self):
        manager, node, _store, clock = make_manager()
        new_record = create_pod(manager, pod_uid="uid-new")
        with self.assertRaises(OwnershipFenceRejected) as context:
            manager.delete_sandbox(
                DeleteRequest(
                    "stale",
                    name="web",
                    pod_uid="uid-old",
                    fence_token="fence-old-wrong",
                    now=clock.now(),
                )
            )
        self.assertEqual(context.exception.current_netns_id, new_record.netns_id)
        self.assertEqual(store_metrics := manager.store.metrics.fence_rejections, 1)
        self.assertEqual(node.paths[new_record.path], new_record.netns_id)
        self.assertEqual(manager.store.records[new_record.netns_id].state, "active")

    def test_live_container_and_cni_references_block_deletion(self):
        manager, node, store, clock = make_manager()
        record = create_pod(manager)
        container_ref = manager.acquire_reference(
            ReferenceRequest(
                record.netns_id,
                "container",
                holder_id="container-1",
                process_id="container-process",
                ttl_s=30.0,
                now=clock.now(),
            )
        )
        cni_ref = manager.acquire_reference(
            ReferenceRequest(
                record.netns_id,
                "cni",
                holder_id="cni-add",
                operation_id="op-1",
                process_id="cni-process",
                ttl_s=30.0,
                now=clock.now(),
            )
        )

        result = manager.delete_sandbox(
            DeleteRequest(
                "delete-blocked",
                netns_id=record.netns_id,
                pod_uid=record.owner_uid,
                fence_token=record.fence_token,
                now=clock.now(),
            )
        )
        self.assertEqual(result.status, "blocked")
        self.assertEqual(len(result.blockers), 2)
        self.assertEqual(store.records[record.netns_id].state, "delete_pending")
        self.assertIn(record.path, node.paths)
        self.assertIn(record.netns_id, node.objects)

        manager.release_reference(cni_ref.ref_id)
        outcome = manager.reconcile_record(record.netns_id, clock.now())
        self.assertEqual(outcome.status, "blocked")
        self.assertEqual(len(outcome.blockers), 1)

        manager.release_reference(container_ref.ref_id)
        outcome = manager.reconcile_record(record.netns_id, clock.now())
        self.assertEqual(outcome.status, "deleted")
        self.assertEqual(node.counts()["open_handles"], 0)

    def test_dead_process_and_expired_lease_reference_is_reaped(self):
        manager, node, store, clock = make_manager()
        record = create_pod(manager)
        cni_ref = manager.acquire_reference(
            ReferenceRequest(
                record.netns_id,
                "cni",
                holder_id="cni-op",
                process_id="cni-crashed",
                ttl_s=5.0,
                now=clock.now(),
            )
        )

        blocked = manager.delete_sandbox(
            DeleteRequest(
                "delete-cni-stale",
                netns_id=record.netns_id,
                pod_uid=record.owner_uid,
                fence_token=record.fence_token,
                now=clock.now(),
            )
        )
        self.assertEqual(blocked.status, "blocked")

        node.kill_process("cni-crashed")
        clock.advance(6.0)
        outcome = manager.reconcile_record(record.netns_id, clock.now())
        self.assertEqual(outcome.status, "deleted")
        self.assertTrue(store.references[cni_ref.ref_id].released)
        self.assertEqual(
            store.references[cni_ref.ref_id].released_reason,
            "lease_expired_or_process_gone",
        )


class RecoveryAndPersistenceTest(unittest.TestCase):
    def test_expired_creating_residual_converges_within_30_seconds(self):
        clock = FakeClock(5_000.0)
        node = VirtualNode(clock=clock)
        manager = NetnsManager(
            Store(),
            node,
            clock,
            faults=FaultInjector({"create.intent_persisted"}),
        )
        with self.assertRaises(SimulatedProcessCrash):
            manager.create_sandbox(
                CreateRequest("crash-create", "leak", "uid-leak", "leak", now=clock.now())
            )
        residual = next(iter(manager.store.records.values()))

        elapsed, reports = run_scanner_until_converged(manager, clock)
        self.assertLessEqual(elapsed, 30.0)
        self.assertEqual(elapsed, 5.0)
        self.assertEqual(manager.store.records[residual.netns_id].state, "tombstone")
        self.assertNotIn(residual.netns_id, node.objects)
        self.assertTrue(any("create_lease_expired" in report.reasons for report in reports))

    def test_unmanaged_path_is_adopted_and_reclaimed_after_grace(self):
        clock = FakeClock(9_000.0)
        node = VirtualNode(clock=clock)
        manager = NetnsManager(Store(), node, clock)
        node.create_namespace(
            "nns-unknown",
            physical_path="/var/run/netns/.objects/nns-unknown",
            logical_path="/var/run/netns/ghost",
            created_at=clock.now(),
        )

        elapsed, _reports = run_scanner_until_converged(manager, clock)
        self.assertLessEqual(elapsed, 30.0)
        self.assertEqual(elapsed, 2.0)
        self.assertNotIn("nns-unknown", node.objects)
        self.assertEqual(manager.store.metrics.unmanaged_namespaces_adopted, 1)

    def test_deleting_claim_crash_is_taken_over_after_restart(self):
        clock = FakeClock(12_000.0)
        node = VirtualNode(clock=clock)
        store = Store()
        manager = NetnsManager(
            store,
            node,
            clock,
            faults=FaultInjector({"delete.before_tombstone"}),
            manager_id="manager-old",
            process_id="process-old",
        )
        record = create_pod(manager, request_id="create-restart", now=clock.now())

        with self.assertRaises(SimulatedProcessCrash):
            manager.delete_sandbox(
                DeleteRequest(
                    "delete-crash",
                    netns_id=record.netns_id,
                    pod_uid=record.owner_uid,
                    fence_token=record.fence_token,
                    now=clock.now(),
                )
            )

        self.assertEqual(store.records[record.netns_id].state, "deleting")
        self.assertNotIn(record.netns_id, node.objects)
        first_destroy_count = node.destroy_count

        restarted = NetnsManager(
            store,
            node,
            clock,
            manager_id="manager-new",
            process_id="process-new",
        )
        restarted.recover(clock.now())
        scanner = ReconciliationScanner(restarted)
        report = scanner.tick(clock.now())

        self.assertIn("delete_claim_expired", report.reasons)
        self.assertEqual(store.records[record.netns_id].state, "tombstone")
        self.assertEqual(node.destroy_count, first_destroy_count)

        scanner.tick(clock.now())
        self.assertEqual(node.destroy_count, first_destroy_count)

    def test_json_store_reload_preserves_ownership_and_tombstone(self):
        with tempfile.TemporaryDirectory() as directory:
            clock = FakeClock(3_000.0)
            node = VirtualNode(clock=clock)
            store = JsonStore(directory)
            manager = NetnsManager(store, node, clock)
            record = create_pod(manager, request_id="json-create", now=clock.now())

            reloaded_store = JsonStore(directory)
            self.assertIn(record.netns_id, reloaded_store.records)
            self.assertEqual(
                reloaded_store.records[record.netns_id].fence_token,
                record.fence_token,
            )

            restarted = NetnsManager(reloaded_store, node, clock)
            result = restarted.delete_sandbox(
                DeleteRequest(
                    "json-delete",
                    netns_id=record.netns_id,
                    pod_uid=record.owner_uid,
                    fence_token=record.fence_token,
                    now=clock.now(),
                )
            )
            self.assertEqual(result.status, "deleted")

            final_store = JsonStore(directory)
            self.assertEqual(
                final_store.records[record.netns_id].state, "tombstone"
            )


class ConcurrencyTest(unittest.TestCase):
    def test_many_duplicate_delete_threads_perform_one_removal(self):
        limits = NetnsLimits(max_cleanup_workers=8)
        manager, node, store, clock = make_manager(limits=limits)
        record = create_pod(manager)
        coordinator = CleanupCoordinator(manager, max_workers=8)
        barrier = threading.Barrier(32)
        results = []
        errors = []
        lock = threading.Lock()

        def worker(index):
            barrier.wait()
            request = DeleteRequest(
                "duplicate-delete-%03d" % index,
                netns_id=record.netns_id,
                pod_uid=record.owner_uid,
                fence_token=record.fence_token,
            )
            try:
                future = coordinator.submit_delete(request)
                result = future.result(timeout=10)
                with lock:
                    results.append(result.status)
            except Exception as exc:  # pragma: no cover - failure diagnostic
                with lock:
                    errors.append(repr(exc))

        threads = [threading.Thread(target=worker, args=(index,)) for index in range(32)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=20)
        coordinator.shutdown()

        self.assertEqual(errors, [])
        self.assertEqual(len(results), 32)
        self.assertTrue(all(status in {"deleted", "already_deleted", "claim_held"} for status in results))
        self.assertEqual(node.destroy_count, 1)
        self.assertEqual(store.metrics.deletions_committed, 1)
        self.assertLessEqual(coordinator.peak_active_cleanups, 8)
        self.assertEqual(node.counts()["open_handles"], 0)

    def test_concurrent_distinct_deletes_are_bounded(self):
        limits = NetnsLimits(max_cleanup_workers=8)
        manager, node, _store, clock = make_manager(limits=limits)
        records = [
            create_pod(manager, name="web-%03d" % index, pod_uid="uid-%03d" % index,
                       request_id="create-%03d" % index)
            for index in range(64)
        ]
        coordinator = CleanupCoordinator(manager, max_workers=8)
        futures = [
            coordinator.submit_delete(
                DeleteRequest(
                    "delete-%03d" % index,
                    netns_id=record.netns_id,
                    pod_uid=record.owner_uid,
                    fence_token=record.fence_token,
                )
            )
            for index, record in enumerate(records)
        ]
        results = [future.result(timeout=10) for future in futures]
        coordinator.shutdown()

        self.assertTrue(all(result.status == "deleted" for result in results))
        self.assertEqual(node.destroy_count, 64)
        self.assertEqual(len(node.objects), 0)
        self.assertLessEqual(coordinator.peak_active_cleanups, 8)
        self.assertEqual(node.counts()["open_handles"], 0)

    def test_concurrent_scanner_ticks_have_one_active_scan(self):
        manager, node, _store, clock = make_manager()
        records = [
            create_pod(manager, name="scan-%03d" % index, pod_uid="scan-uid-%03d" % index,
                       request_id="scan-create-%03d" % index)
            for index in range(24)
        ]
        for record in records:
            record.state = "creating"
            record.create_lease_expires_at = 0.0
        manager.store.save()

        scanner = ReconciliationScanner(manager)
        reports = []
        errors = []
        barrier = threading.Barrier(16)

        def scan_worker():
            barrier.wait()
            try:
                reports.append(scanner.tick(clock.now()))
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        with ThreadPoolExecutor(max_workers=16) as pool:
            list(pool.map(lambda _: scan_worker(), range(16)))

        self.assertEqual(errors, [])
        self.assertEqual(len(reports), 16)
        self.assertLessEqual(scanner.peak_concurrent_scans, 1)
        self.assertEqual(scanner.scan_count + scanner.skipped_count, 16)
        self.assertTrue(all(record.state == "tombstone" for record in manager.store.records.values()))
        self.assertEqual(node.destroy_count, 24)


if __name__ == "__main__":
    unittest.main()
