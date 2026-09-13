import copy
import signal
import unittest
from creator_observer import matched_observation, ObserverError, SIGTRAP


class ObserverTranscriptTests(unittest.TestCase):
    def setUp(self):
        self.identity = {"boot_id": "b", "procfs_ns": {"device": 1, "inode": 2},
                         "tgid": 10, "tid": 11, "start_ticks": 7}
        self.rows = [
            {"sequence": 1, "kind": "setup-entry-stop", "tid": 11, "monotonic_ns": 10, "syscall": 425},
            {"sequence": 2, "kind": "namespace-read", "tid": 11, "monotonic_ns": 12,
             "observation": {"identity": self.identity, "before_ns": 10, "after_ns": 11,
                             "user_ns": {"device": 3, "inode": 4, "retained_handle": True},
                             "status": "fixture", "stat_before": "fixture", "stat_after": "fixture"}},
            {"sequence": 3, "kind": "syscall-resume", "tid": 11, "monotonic_ns": 13, "signal": 0},
            {"sequence": 4, "kind": "stop", "tid": 11, "monotonic_ns": 14, "signal": SIGTRAP | 0x80, "event": 0},
            {"sequence": 5, "kind": "setup-exit-stop", "tid": 11, "monotonic_ns": 15, "result_raw": -14},
            {"sequence": 6, "kind": "detach-complete", "tid": 10, "monotonic_ns": 16},
        ]
        self.capture = {"schema": "zl4-owned-creator-ptrace", "version": 1, "complete": True,
                        "error": None, "owned_pid": 10, "interventions": self.rows,
                        "attempts": [{"sequence": 1, "entry": 1, "read": 2, "resume": 3, "exit": 5,
                                      "identity": self.identity}]}
        self.pair = {"identity": self.identity, "sequence": 1, "begin_ns": 10,
                     "end_ns": 15, "return_raw": -14, "result": {"status": "failure", "errno": 14}}

    def test_valid_collector_observation(self):
        result = matched_observation(self.capture, self.pair, 9, 16)
        self.assertEqual(result["identity"], self.identity)
        self.assertNotIn("authenticated", result)

    def test_forged_or_replayed_identity_is_rejected(self):
        for path, value in ((("identity", "boot_id"), "other"),
                            (("identity", "procfs_ns", "inode"), 99),
                            (("identity", "start_ticks"), 8),
                            (("user_ns", "inode"), 99)):
            capture = copy.deepcopy(self.capture)
            target = capture["attempts"][0]
            if path[0] == "user_ns":
                target = capture["interventions"][1]["observation"]
            else:
                target = target[path[0]]
            target[path[1]] = value
            self.assertIsNone(matched_observation(capture, self.pair, 9, 16))

    def test_duplicate_resume_or_attempt_fails_closed(self):
        for mutate in (lambda c: c["attempts"].append(copy.deepcopy(c["attempts"][0])),
                       lambda c: c["attempts"][0].update(resume=4),
                       lambda c: c["interventions"].__setitem__(2, {**c["interventions"][2], "signal": 9}),
                       lambda c: c.update(error="permission denied")):
            capture = copy.deepcopy(self.capture)
            mutate(capture)
            self.assertIsNone(matched_observation(capture, self.pair, 9, 16))

    def test_no_raw_interval_overlap_or_wrong_result(self):
        self.assertIsNone(matched_observation(self.capture, self.pair, 11, 16))
        pair = copy.deepcopy(self.pair)
        pair["result"] = {"status": "failure", "errno": 12}
        self.assertIsNone(matched_observation(self.capture, pair, 9, 16))

    def test_observer_errors_retain_fail_closed_capture(self):
        error = ObserverError("unsupported ABI", {"complete": False, "error": "unsupported ABI"})
        self.assertFalse(error.capture["complete"])
        self.assertEqual(str(error), "unsupported ABI")


@unittest.skipUnless(__import__("sys").platform == "linux", "Linux ptrace fixture")
class LinuxOwnedFixtureTests(unittest.TestCase):
    def test_real_owned_child_null_setup(self):
        # Build a tiny owned child in-place: it executes setup(NULL), then
        # waits on the observer-owned release gate before measurement.
        import os
        import sys
        from creator_observer import launch
        if not hasattr(os, "fork"):
            self.skipTest("fork unavailable")
        code = ("import os,ctypes; fd=int(os.environ['ZL4_CREATOR_MEASUREMENT_GATE_FD']); "
                "ctypes.CDLL(None,use_errno=True).syscall(425,0,0,0,0,0,0); "
                "os.read(fd,1)")
        try:
            session = launch([sys.executable, "-c", code], expected_setups=1, timeout_s=5)
        except (ObserverError, PermissionError) as exc:
            self.skipTest("ptrace unavailable: " + str(exc))
        try:
            self.assertTrue(session.capture["complete"])
            attempt = session.capture["attempts"][0]
            self.assertEqual(attempt["identity"]["tid"], attempt["identity"]["tgid"])
            self.assertTrue(attempt["identity"]["start_ticks"] > 0)
            self.assertTrue(any(row["kind"] == "namespace-read" for row in session.capture["interventions"]))
            self.assertEqual(session.capture["attempts"][0]["exit"], 5)
            session.release()
        finally:
            session.close()


if __name__ == "__main__":
    unittest.main()
