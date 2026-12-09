import unittest

from netns_gc.acceptance import run_acceptance


class AcceptanceReportTest(unittest.TestCase):
    def test_acceptance_scenarios_pass(self):
        report = run_acceptance(seed=72938, samples=180)
        self.assertTrue(report["ok"], msg=report.get("violations"))
        for criterion, passed in report["criteria"].items():
            self.assertTrue(passed, msg="%s: %s" % (criterion, report))
        self.assertLessEqual(report["recovery"]["max_recovery_s"], 30.0)
        self.assertLessEqual(
            report["performance"]["fault_with_background_scan"]["p95_ms"], 5.0
        )


if __name__ == "__main__":
    unittest.main()
