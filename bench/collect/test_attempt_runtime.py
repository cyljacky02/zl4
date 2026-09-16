"""Standalone helper correctness, never Issue 77 validation rows."""
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest

from attempt_runtime import parse_observation, run_contained


class ObservationTests(unittest.TestCase):
    def test_failed_kill_request_is_not_absence_of_an_attempt(self):
        value = parse_observation(b'{"version":1,"start_ns":10,"deadline_ns":30,"outcome":"deadline","kill_attempted":true,"kill_requested":false,"kill_failed":true,"subtree_empty":false,"target_status":null}\n', 2)
        self.assertTrue(value.kill_attempted)
        self.assertTrue(value.kill_failed)
        self.assertFalse(value.kill_requested)
        self.assertFalse(value.subtree_empty)

    def test_pipe_observation_is_not_a_durable_witness(self):
        value = parse_observation(b'{"version":1,"start_ns":10,"deadline_ns":30,"outcome":"natural","kill_attempted":false,"kill_requested":false,"kill_failed":false,"subtree_empty":true,"target_status":0}\n', 0)
        self.assertEqual(value.outcome, "natural")
        self.assertFalse(value.durable_final_witness)
        with self.assertRaises(ValueError):
            parse_observation(b'{"subtree_empty":true}', 0)

    def test_rejects_contradictory_or_ambiguous_native_observations(self):
        valid = {"version": 1, "start_ns": 10, "deadline_ns": 30, "outcome": "natural", "kill_attempted": False, "kill_requested": False, "kill_failed": False, "subtree_empty": True, "target_status": 0}
        for changes in ({"subtree_empty": False}, {"kill_requested": True}, {"target_status": None}, {"deadline_ns": 10}, {"start_ns": True}, {"version": True}, {"extra": 1}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                parse_observation(json.dumps(valid | changes).encode() + b"\n", 0)
        with self.assertRaises(ValueError):
            parse_observation(json.dumps(valid).encode() + b"\n", 2)
        with self.assertRaises(ValueError):
            parse_observation(b'{"version":1,"version":1}\n', 2)
        with self.assertRaises(ValueError):
            parse_observation(b" " * 513 + b"\n", 2)


@unittest.skipUnless(sys.platform == "linux" and os.environ.get("ZL4_CONTAINMENT_CGROUP") and os.environ.get("ZL4_CONTAINMENT_HELPER"), "requires Linux and explicitly authorized existing ZL4_CONTAINMENT_CGROUP and built ZL4_CONTAINMENT_HELPER; not executed")
class NativeOwnedLaunchTests(unittest.TestCase):
    def tearDown(self):
        # cgroup.kill acknowledgement is NOT synchronous subtree quiescence.
        # This fixture waits externally before reusing the explicitly supplied
        # domain, without converting that wait into a helper success result.
        events = Path(os.environ["ZL4_CONTAINMENT_CGROUP"]) / "cgroup.events"
        stop = time.monotonic() + 3
        while time.monotonic() < stop:
            if "populated 0\n" in events.read_text():
                return
            time.sleep(.01)
        self.fail("explicit fixture subtree did not become empty; do not reuse it")

    def run_target(self, code, budget=2_000_000_000):
        return run_contained(Path(os.environ["ZL4_CONTAINMENT_HELPER"]), Path(os.environ["ZL4_CONTAINMENT_CGROUP"]), budget, [sys.executable, "-c", code])

    def test_regular_files_cannot_masquerade_as_cgroup_capability(self):
        with tempfile.TemporaryDirectory() as directory:
            fake = Path(directory)
            (fake / "cgroup.type").write_text("domain\n")
            (fake / "cgroup.events").write_text("populated 0\n")
            (fake / "cgroup.kill").write_text("")
            marker = fake / "target-started"
            result = run_contained(Path(os.environ["ZL4_CONTAINMENT_HELPER"]), fake, 1_000_000_000, [sys.executable, "-c", f"from pathlib import Path; Path({str(marker)!r}).write_text('bad')"])
            self.assertEqual(result.outcome, "bootstrap")
            self.assertFalse(marker.exists())
            self.assertEqual((fake / "cgroup.kill").read_text(), "")

    def test_real_natural_exit(self):
        result = self.run_target("pass")
        if result.outcome == "bootstrap":
            self.skipTest("native containment capability unavailable; target not admitted")
        self.assertEqual(result.outcome, "natural")
        self.assertTrue(result.subtree_empty)

    def test_expired_bootstrap_does_not_publish_or_claim_missing_capability(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "must-not-publish"
            result = self.run_target(f"from pathlib import Path; Path({str(marker)!r}).write_text('bad')", 1)
            if result.outcome == "bootstrap":
                self.skipTest("native containment capability unavailable before timers; not executed")
            self.assertEqual(result.outcome, "deadline")
            self.assertFalse(marker.exists())

    def test_deadline_kills_not_clean_completion(self):
        result = self.run_target("import time; time.sleep(10)", 250_000_000)
        if result.outcome == "bootstrap":
            self.skipTest("native containment capability unavailable; target not admitted")
        self.assertEqual(result.outcome, "deadline")
        self.assertTrue(result.kill_requested)

    def test_primary_death_cannot_leave_publishing_target(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "admitted"
            try:
                result = self.run_target(f"import pathlib,os,time; pathlib.Path({str(marker)!r}).write_text('admitted'); os.kill(os.getppid(),9); time.sleep(10)")
            except ValueError:
                # Missing primary observation is invalid, never a success. The
                # fixture's separate kernel query in tearDown checks guardian action.
                self.assertEqual(marker.read_text(), "admitted")
                return
            if result.outcome == "bootstrap":
                self.skipTest("native containment capability unavailable; target not admitted")
            self.fail("primary death unexpectedly returned a trusted observation")

    def test_guardian_death_fails_closed(self):
        result = self.run_target("import os,time; p=os.getppid(); siblings=open(f'/proc/{p}/task/{p}/children').read().split(); [os.kill(int(s),9) for s in siblings if int(s)!=os.getpid()]; time.sleep(10)")
        if result.outcome == "bootstrap":
            self.skipTest("native containment capability unavailable; target not admitted")
        self.assertEqual(result.outcome, "authority")
        self.assertTrue(result.kill_requested)

    def test_descendant_survival_is_not_natural_completion(self):
        result = self.run_target("import os,time; p=os.fork(); time.sleep(10) if p == 0 else None")
        if result.outcome == "bootstrap":
            self.skipTest("native containment capability unavailable; target not admitted")
        self.assertEqual(result.outcome, "descendants")
        self.assertTrue(result.kill_requested)


if __name__ == "__main__":
    unittest.main()
