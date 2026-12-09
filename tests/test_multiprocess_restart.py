import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


PHASE_ONE = r"""
import json
import sys
from netns_gc import (
    CreateRequest, DeleteRequest, FakeClock, FaultInjector,
    JsonStore, NetnsManager, SimulatedProcessCrash, VirtualNode,
)

directory = sys.argv[1]
clock = FakeClock(1000.0)
node = VirtualNode(clock=clock)
store = JsonStore(directory)
manager = NetnsManager(store, node, clock)
record = manager.create_sandbox(CreateRequest(
    request_id="mp-create", name="mp-web", pod_uid="uid-mp",
    pod_name="mp-web", now=1000.0,
))
manager.faults.crash_points.add("delete.before_tombstone")
try:
    manager.delete_sandbox(DeleteRequest(
        request_id="mp-delete", netns_id=record.netns_id,
        pod_uid=record.owner_uid, fence_token=record.fence_token,
        now=1000.0,
    ))
except SimulatedProcessCrash:
    pass
print(json.dumps({"netns_id": record.netns_id, "fence": record.fence_token}))
"""

PHASE_TWO = r"""
import sys
from netns_gc import FakeClock, JsonStore, NetnsManager, VirtualNode

directory, netns_id = sys.argv[1], sys.argv[2]
clock = FakeClock(1000.0)
store = JsonStore(directory)
manager = NetnsManager(store, VirtualNode(clock=clock), clock)
manager.recover(1000.0)
outcome = manager.reconcile_record(netns_id, now=1000.0)
assert outcome.status == "deleted", outcome.status
final_store = JsonStore(directory)
record = final_store.records[netns_id]
assert record.state == "tombstone", record.state
print("recovered")
"""


class MultiprocessRestartTest(unittest.TestCase):
    def test_separate_process_recovers_persisted_delete_claim(self):
        with tempfile.TemporaryDirectory() as directory:
            env = os.environ.copy()
            env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
            first = subprocess.run(
                [sys.executable, "-c", PHASE_ONE, directory],
                cwd=str(ROOT),
                env=env,
                text=True,
                capture_output=True,
                timeout=20,
                check=True,
            )
            metadata = json.loads(first.stdout.strip().splitlines()[-1])

            second = subprocess.run(
                [sys.executable, "-c", PHASE_TWO, directory, metadata["netns_id"]],
                cwd=str(ROOT),
                env=env,
                text=True,
                capture_output=True,
                timeout=20,
                check=True,
            )
            self.assertIn("recovered", second.stdout)


if __name__ == "__main__":
    unittest.main()
