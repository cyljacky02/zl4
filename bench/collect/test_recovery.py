"""Correctness fixtures only; synthetic pending states are not A6 evidence."""
import json
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

try:
    from . import recovery
except ImportError:
    import recovery


class Clock:
    def __init__(self):
        self.ns = 1000000000

    def __call__(self):
        return self.ns

    def wait(self, seconds):
        self.ns += round(seconds * 1e9)


class Child(subprocess.Popen):
    """Portable process behavior fixture, never dispatches an OS signal."""
    next_pid = 100
    launches = []

    def __init__(self, *args, **kwargs):
        self.pid = Child.next_pid
        Child.next_pid += 1
        self.returncode = None
        self.signals = []
        Child.launches.append(self)

    def poll(self):
        return self.returncode

    def send_signal(self, value):
        self.signals.append(value)

    def kill(self):
        self.signals.append("kill")
        self.returncode = -9

    def wait(self, timeout=None):
        if self.returncode is None:
            raise subprocess.TimeoutExpired("fixture", timeout)
        return self.returncode

    def __del__(self):
        pass


def snapshot(pending=8, seq=9, complete=True):
    return recovery.LiveSnapshot(seq, "worker-0.live:checkpoint:%d" % seq, (
        recovery.ConnectionState(0, 42, 7, "client-to-upstream", pending, 2, 4,
                                 "draining", seq, "worker-0.live:%d" % seq),
    ), complete)


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.out = Path(self.temp.name) / "attempt"
        self.clock = Clock()
        self.old = Child()
        self.reader = lambda: snapshot()

    def run_supervisor(self, *, listener=None, exchange=None, **overrides):
        options = dict(output=self.out, replacement_argv=["fixture"],
                       config_identity="sha256:fixture-config", port=12345,
                       payload=b"deterministic-request", clock=self.clock,
                       wait=self.clock.wait)
        options.update(overrides)
        with patch.object(recovery.subprocess, "Popen", Child), \
                patch.object(recovery, "listen_inodes", side_effect=listener,
                             return_value=[123]), \
                patch.object(recovery, "verified_echo", side_effect=exchange):
            return recovery.supervise_recovery(self.old, self.reader, **options)

    def rows(self):
        return [json.loads(line) for line in (self.out / "recovery.jsonl").read_text().splitlines()]

    def test_hard_stop_real_actions_separate_milestones_and_no_clear(self):
        result = self.run_supervisor()
        self.assertTrue(result.report["recovery_observed"])
        self.assertEqual(self.old.signals, [signal.SIGTERM, "kill"])
        signals = [r for r in self.rows() if r["kind"] == "signal-result"]
        self.assertEqual(signals[1]["attempted_ns"] - signals[0]["attempted_ns"], 15000000000)
        self.assertIsNone(signals[0]["delivery_ns"])
        milestones = result.report["milestones"]
        self.assertEqual(set(milestones), {"old_exit", "replacement_bind", "readiness", "verified_exchange"})
        self.assertLessEqual(milestones["old_exit"]["observed_ns"],
                             milestones["replacement_bind"]["bind_lower_bound_ns"])
        state = result.report["interrupted_connections"][0]
        self.assertEqual((state["connection"], state["generation"], state["zc_pending"], state["zc_pin"]),
                         (42, 7, 8, 4))
        self.assertEqual(state["release_after_last_observation"], "unknown")
        self.assertIsNotNone(result.replacement)
        self.assertTrue(any(r.get("phase") == "after-old-exit" for r in self.rows()))

    def test_preserves_latest_observed_masks_and_source(self):
        count = 0
        def reader():
            nonlocal count
            count += 1
            return snapshot(8 if count == 1 else 16, count)
        self.reader = reader
        result = self.run_supervisor()
        last = result.report["interrupted_connections"][0]
        self.assertEqual(last["zc_pending"], 16)
        self.assertEqual(last["sequence"], count)
        self.assertEqual(last["source_ref"], "worker-0.live:%d" % count)

    def test_missing_capture_is_invalid_and_no_restart(self):
        self.reader = lambda: None
        result = self.run_supervisor()
        self.assertEqual(result.report["status"], "invalid")
        self.assertIsNone(result.replacement)
        self.assertNotIn(signal.SIGTERM, self.old.signals)

    def test_zero_pending_and_pin_is_unarmed(self):
        self.reader = lambda: recovery.LiveSnapshot(1, "source:1", ())
        result = self.run_supervisor()
        self.assertEqual(result.report["status"], "unestablished")
        self.assertFalse(result.report["recovery_observed"])

    def test_capture_loss_retains_last_state_and_errors(self):
        calls = 0
        def reader():
            nonlocal calls
            calls += 1
            if calls > 1:
                raise ValueError("live journal gap")
            return snapshot()
        self.reader = reader
        result = self.run_supervisor()
        self.assertEqual(result.report["status"], "invalid")
        self.assertEqual(result.report["interrupted_connections"][0]["zc_pending"], 8)
        self.assertIn("live journal gap", str(result.report["errors"]))

    def test_incomplete_snapshot_still_retains_state(self):
        self.reader = lambda: snapshot(complete=False)
        result = self.run_supervisor()
        self.assertEqual(result.report["status"], "invalid")
        self.assertEqual(result.report["interrupted_connections"][0]["zc_pending"], 8)

    def test_overrun_is_not_repaired_by_late_exit(self):
        def stall(seconds):
            self.clock.ns += 31000000000
        result = self.run_supervisor(wait=stall)
        self.assertFalse(result.report["recovery_observed"])
        self.assertIn("deadline", str(result.report["errors"]))

    def test_missing_owned_listener_times_out_without_readiness(self):
        result = self.run_supervisor(listener=lambda pid, port: [])
        self.assertEqual(result.report["status"], "invalid")
        self.assertNotIn("readiness", result.report["milestones"])
        self.assertIsNone(result.replacement)
        self.assertIn("replacement", result.report["cleanup"])

    def test_corrupt_exchange_invalidates_and_cleans_replacement(self):
        result = self.run_supervisor(exchange=ValueError("mismatched echo"))
        self.assertFalse(result.report["recovery_observed"])
        self.assertIn("mismatched echo", str(result.report["errors"]))
        self.assertEqual(result.report["cleanup"]["replacement"]["returncode"], -9)

    def test_second_exchange_cannot_complete_after_deadline(self):
        calls = 0
        def exchange(*args):
            nonlocal calls
            calls += 1
            if calls == 2:
                self.clock.ns += 16000000000
        result = self.run_supervisor(exchange=exchange)
        self.assertEqual(calls, 2)
        self.assertFalse(result.report["recovery_observed"])
        self.assertIn("readiness", result.report["milestones"])
        self.assertIn("verified_exchange", result.report["milestones"])
        self.assertIn("after recovery deadline", str(result.report["errors"]))

    def test_empty_later_snapshot_does_not_clear_last_pending(self):
        calls = 0
        def reader():
            nonlocal calls
            calls += 1
            return snapshot() if calls == 1 else recovery.LiveSnapshot(calls, "source", ())
        self.reader = reader
        result = self.run_supervisor()
        self.assertEqual(result.report["interrupted_connections"][0]["zc_pending"], 8)

    def test_graceful_exit_avoids_hard_stop(self):
        def terminate(value):
            self.old.signals.append(value)
            self.old.returncode = 0
        with patch.object(self.old, "send_signal", side_effect=terminate):
            result = self.run_supervisor()
        self.assertTrue(result.report["recovery_observed"])
        self.assertEqual(self.old.signals, [signal.SIGTERM])
        self.assertEqual(result.report["milestones"]["old_exit"]["returncode"], 0)

    def test_existing_artifact_not_overwritten_or_child_signalled(self):
        self.out.mkdir()
        with self.assertRaises(FileExistsError):
            self.run_supervisor()
        self.assertEqual(self.old.signals, [])

    def test_signal_failure_is_retained(self):
        with patch.object(self.old, "send_signal", side_effect=PermissionError("denied")):
            result = self.run_supervisor()
        self.assertEqual(result.report["status"], "invalid")
        signal_row = next(r for r in self.rows() if r["kind"] == "signal-result")
        self.assertFalse(signal_row["send_call_succeeded"])
        self.assertIsNone(signal_row["os_request_accepted"])
        self.assertIn("denied", signal_row["error"])

    def test_pid_not_accepted(self):
        with self.assertRaises(TypeError):
            recovery.supervise_recovery(123, self.reader, output=self.out,
                                       replacement_argv=["x"], config_identity="x",
                                       port=12345, payload=b"x")

    def test_deadlines_reject_nan_and_wrong_order(self):
        for options in ({"hard_stop_s": float("nan")}, {"hard_stop_s": 31}, {"poll_s": 0}):
            with self.assertRaises(ValueError):
                recovery.Deadlines(**options)


@unittest.skipUnless(sys.platform == "linux", "requires Linux owned signals and procfs")
class LinuxRecoveryTests(unittest.TestCase):
    def test_real_reader_owned_recovery_archives_final_unresolved_prefix(self):
        # Real owned child and exported-wire seam; wire payload is synthetic,
        # explicitly not evidence of an armed kernel notification.
        from test_live_journal import header, event, wire
        from live_journal import read
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            ready = root / "ready"
            old = subprocess.Popen([sys.executable, "-c",
                "import signal,time,pathlib,sys; signal.signal(signal.SIGTERM,signal.SIG_IGN); "
                "pathlib.Path(sys.argv[1]).touch(); time.sleep(60)", str(ready)])
            replacement = None
            try:
                limit = time.monotonic() + 5
                while not ready.exists() and time.monotonic() < limit:
                    time.sleep(.01)
                self.assertTrue(ready.exists())
                identity = dict(connection=42, generation=7, direction=0, slot=0,
                                user_data=123, zc_pending=0, zc_failed=0, zc_pin=0)
                live = root / "worker.live"
                live.write_bytes(wire([header(old.pid),
                    event(1, "send_selected", opcode="send_zc", **identity),
                    event(2, "send_completed", result=32768, cqe_flags=2, **identity)]))
                with socket.socket() as reserve:
                    reserve.bind(("127.0.0.1", 0)); port = reserve.getsockname()[1]
                program = ("import socket,sys\ns=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
                    "s.bind(('127.0.0.1',int(sys.argv[1]))); s.listen()\nwhile True:\n c,a=s.accept()\n"
                    " with c:\n  while True:\n   b=c.recv(4096)\n   if not b: break\n   c.sendall(b)\n")
                result = recovery.recover_from_live(old, live_path=live,
                    expected_run_id=bytes(range(16)), expected_worker=0,
                    output=root / "attempt", replacement_argv=[sys.executable, "-c", program, str(port)],
                    config_identity="synthetic-wire-correctness-only", port=port, payload=b"verified",
                    deadlines=recovery.Deadlines(.2, 5, .01, 1))
                replacement = result.replacement
                self.assertTrue(result.report["recovery_observed"], result.report)
                state = result.report["interrupted_connections"][0]
                self.assertEqual(state["slots"][0]["state"], "owed")
                witnesses = sorted((root / "attempt/live-checkpoints").glob("*.json"))
                final = json.loads(witnesses[-1].read_text())
                self.assertTrue(final["owned_exit_observed"])
                self.assertFalse(final["summary_observed"])
                self.assertEqual(final["returncode"], -signal.SIGKILL)
                archive = witnesses[-1].with_suffix(".bin")
                self.assertEqual(read(archive)["end"], final["committed_end"])
            finally:
                for child in (old, replacement):
                    if child is not None:
                        if child.poll() is None: child.kill()
                        child.wait(timeout=2)

    def test_owned_ignoring_child_killed_then_real_echo_replacement(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            armed = root / "armed"
            old = subprocess.Popen([sys.executable, "-c",
                "import signal,time,pathlib,sys; signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                "pathlib.Path(sys.argv[1]).write_text('armed'); time.sleep(60)", str(armed)])
            replacement = None
            try:
                limit = time.monotonic() + 5
                while not armed.exists() and time.monotonic() < limit:
                    time.sleep(0.01)
                self.assertTrue(armed.exists())
                with socket.socket() as reserve:
                    reserve.bind(("127.0.0.1", 0))
                    port = reserve.getsockname()[1]
                # This is an explicitly synthetic pending-state correctness input.
                program = (
                    "import socket,sys\n"
                    "s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
                    "s.bind(('127.0.0.1',int(sys.argv[1]))); s.listen()\n"
                    "while True:\n"
                    " c,a=s.accept()\n"
                    " with c:\n"
                    "  while True:\n"
                    "   b=c.recv(4096)\n"
                    "   if not b: break\n"
                    "   c.sendall(b)\n"
                )
                result = recovery.supervise_recovery(
                    old, lambda: snapshot(), output=root / "attempt",
                    replacement_argv=[sys.executable, "-c", program, str(port)],
                    config_identity="correctness-fixture-not-proxy-config", port=port,
                    payload=bytes(range(256)) * 3,
                    deadlines=recovery.Deadlines(0.2, 5, 0.01, 1))
                replacement = result.replacement
                self.assertTrue(result.report["recovery_observed"], result.report)
                self.assertEqual(old.returncode, -signal.SIGKILL)
                self.assertEqual(result.report["interrupted_connections"][0]["zc_pending"], 8)
                self.assertTrue(recovery.listen_inodes(replacement.pid, port))
                self.assertFalse(recovery.listen_inodes(os_pid(), port))
                self.assertEqual(result.report["milestones"]["verified_exchange"]["verified_bytes"], 768)
            finally:
                for child in (old, replacement):
                    if child is not None:
                        if child.poll() is None:
                            child.kill()
                        child.wait(timeout=2)


def os_pid():
    import os
    return os.getpid()


if __name__ == "__main__":
    unittest.main()
