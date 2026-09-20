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
                "os.write(fd,b'R'); os.read(fd,1)")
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
            self.assertTrue(session.capture["gate"]["acknowledged"])
            self.assertFalse(session.capture["gate"]["proxy_bound"])
            session.release()
        finally:
            session.close()

    def test_management_descriptors_do_not_escape_target_exec(self):
        import os
        import sys
        from creator_observer import launch
        self.test_real_owned_child_null_setup()
        management = os.open('/dev/null', os.O_RDONLY)
        os.set_inheritable(management, True)
        try:
            code = ("import os,ctypes; fd=int(os.environ['ZL4_CREATOR_MEASUREMENT_GATE_FD']); "
                    "fds=os.listdir('/proc/self/fd'); "
                    "extra=[int(n) for n in fds if int(n)>2 and int(n)!=fd and os.path.exists('/proc/self/fd/'+n)]; "
                    "assert not extra, extra; "
                    "ctypes.CDLL(None,use_errno=True).syscall(425,0,0,0,0,0,0); "
                    "os.write(fd,b'R'); assert os.read(fd,1)==b'G'")
            def before_exec():
                another = os.open('/dev/null', os.O_RDONLY)
                os.set_inheritable(another, True)
            with launch([sys.executable, '-c', code], expected_setups=1,
                        before_exec=before_exec) as session:
                session.release()
                self.assertEqual(session.wait(timeout=2), 0)
            os.fstat(management)  # child cleanup did not close the parent's FD
        finally:
            os.close(management)

    def test_owned_launch_enters_scope_and_registers_before_exec(self):
        import os
        import sys
        import tempfile
        from pathlib import Path
        from creator_observer import launch
        # Establish ordinary ptrace first. A hook-specific regression after it
        # succeeds is a failure, never a capability skip.
        self.test_real_owned_child_null_setup()
        with tempfile.TemporaryDirectory() as tmp:
            entered, registered = Path(tmp) / 'entered', Path(tmp) / 'registered'
            code = (f"from pathlib import Path; assert Path({str(entered)!r}).read_text() == 'scope'; "
                    f"assert Path({str(registered)!r}).read_text() == 'archive'; "
                    "import os,ctypes; fd=int(os.environ['ZL4_CREATOR_MEASUREMENT_GATE_FD']); "
                    "ctypes.CDLL(None,use_errno=True).syscall(425,0,0,0,0,0,0); "
                    "os.write(fd,b'R'); os.read(fd,1)")
            def before_exec():
                entered.write_text('scope')
            def on_spawn(pid):
                self.assertNotEqual(pid, os.getpid())
                registered.write_text('archive')
            with launch([sys.executable, '-c', code], expected_setups=1, timeout_s=5,
                        before_exec=before_exec, on_spawn=on_spawn) as session:
                self.assertTrue(session.capture['complete'])
                session.release()
                self.assertEqual(session.wait(timeout=2), 0)


class RealProxyGateTests(unittest.TestCase):
    """Opt-in correctness on the actual evidence binary, never a Task 4 row.

    Set ZL4_CREATOR_PROXY to a Linux evidence binary built from this checkout.
    An explicitly supplied binary MUST execute: permissions/io_uring failures
    are failures, not skips. The runner should make this class required.
    """
    def setUp(self):
        import os
        self.binary = os.environ.get("ZL4_CREATOR_PROXY")
        if not self.binary:
            self.skipTest("set ZL4_CREATOR_PROXY to execute real proxy startup")
        self.assertEqual(__import__("sys").platform, "linux")

    def command(self, root, workers=2):
        config = root / "proxy.conf"
        config.write_text(f"workers {workers}\naffinity off\nbuffers 64\nbuffer_size 4k\nmax_conns 64\nlisten tcp 127.0.0.1:0 {{\n server 127.0.0.1:9\n}}\n")
        return [self.binary, "-c", str(config), "--evidence-dir", str(root)]

    def test_real_workers_park_until_observer_detached_and_release(self):
        import json, os, tempfile, time
        from pathlib import Path
        from creator_observer import launch
        from live_journal import read
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with launch(self.command(root), expected_setups=2, evidence_dir=root) as session:
                self.assertTrue(session.capture["gate"]["proxy_bound"])
                self.assertEqual(len(session.capture["gate"]["worker_exports"]), 2)
                self.assertTrue(session.capture["inventory_complete"])
                inventory = session.capture["startup_inventory"]
                worker_tids = {export["frames"][0]["tid"] for export in session.capture["gate"]["worker_exports"]}
                self.assertEqual({o["identity"]["tid"] for o in inventory}, worker_tids | {session.pid})
                for observation in inventory:
                    self.assertLessEqual(observation["before_ns"], observation["after_ns"])
                time.sleep(.05)
                for worker in range(2):
                    frames = read(root / f"worker-{worker}.live")["frames"]
                    self.assertFalse(any(f["kind"] == "health" for f in frames))
                self.assertTrue(session.wait_gate_ready()["proxy_bound"])
                self.assertIsNone(session.poll())
                self.assertEqual(session.release()["status"], "sent")
                self.assertEqual(session.wait_gate_released()["phase"], "released")
                deadline = time.monotonic() + 3
                while time.monotonic() < deadline:
                    frames = read(root / "worker-0.live")["frames"]
                    if any(f["kind"] == "health" for f in frames):
                        break
                    time.sleep(.01)
                else:
                    self.fail("real worker did not enter run after release")
                rows = [json.loads(line) for line in (root / "creator-gate.jsonl").read_text().splitlines()]
                self.assertEqual([r["phase"] for r in rows], ["armed", "workers_ready", "released"])
                detach = session.capture["interventions"][-1]["monotonic_ns"]
                self.assertGreaterEqual(rows[-1]["monotonic_ns"], detach)
                session.send_signal(signal.SIGTERM)
                self.assertEqual(session.wait(timeout=5), 0)

    def test_real_proxy_eof_bad_byte_and_timeout_fail_closed(self):
        import json, os, socket, subprocess, tempfile
        from pathlib import Path
        for action in ("eof", "bad-byte", "timeout"):
            with self.subTest(action=action), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                child, parent = socket.socketpair()
                try:
                    env = dict(os.environ, ZL4_CREATOR_MEASUREMENT_GATE_FD=str(child.fileno()))
                    process = subprocess.Popen(self.command(root, 1), env=env, pass_fds=(child.fileno(),), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    child.close()
                    parent.settimeout(5)
                    self.assertEqual(parent.recv(1), b"R")
                    if action == "eof":
                        parent.close()
                    elif action == "bad-byte":
                        parent.sendall(b"X")
                    try:
                        _, stderr = process.communicate(timeout=15)
                    except subprocess.TimeoutExpired:
                        process.kill(); process.communicate()
                        self.fail("gate failure leaked/hung worker threads")
                    self.assertNotEqual(process.returncode, 0, stderr.decode())
                    rows = [json.loads(line) for line in (root / "creator-gate.jsonl").read_text().splitlines()]
                    self.assertIn("error", [r["phase"] for r in rows])
                    self.assertNotIn("released", [r["phase"] for r in rows])
                    from live_journal import read
                    self.assertFalse(any(f["kind"] == "health" and f["phase"] == "loop_entry"
                                         for f in read(root / "worker-0.live")["frames"]))
                finally:
                    child.close(); parent.close()

    def test_failed_worker_init_unparks_siblings_without_ack(self):
        import os, socket, subprocess, tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "worker-1.jsonl").write_text("exclusive artifact collision")
            child, parent = socket.socketpair()
            try:
                env = dict(os.environ, ZL4_CREATOR_MEASUREMENT_GATE_FD=str(child.fileno()))
                process = subprocess.Popen(self.command(root), env=env, pass_fds=(child.fileno(),), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                child.close()
                try:
                    _, stderr = process.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill(); process.communicate()
                    self.fail("failed init left sibling parked")
                self.assertNotEqual(process.returncode, 0, stderr.decode())
                parent.settimeout(1)
                self.assertEqual(parent.recv(1), b"")
                self.assertNotIn('"phase":"released"', (root / "creator-gate.jsonl").read_text())
            finally:
                child.close(); parent.close()

    def test_absent_gate_preserves_worker_run(self):
        import os, subprocess, tempfile, time
        from pathlib import Path
        from live_journal import read
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env = dict(os.environ)
            env.pop("ZL4_CREATOR_MEASUREMENT_GATE_FD", None)
            process = subprocess.Popen(self.command(root, 1), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    if process.poll() is not None:
                        self.fail("ungated real proxy failed startup: " + process.communicate()[1].decode())
                    try:
                        frames = read(root / "worker-0.live")["frames"]
                        if any(f["kind"] == "health" and f["phase"] == "loop_entry" for f in frames):
                            break
                    except (OSError, ValueError):
                        pass
                    time.sleep(.01)
                else:
                    self.fail("ungated worker never entered run")
                self.assertFalse((root / "creator-gate.jsonl").exists())
            finally:
                process.terminate()
                try:
                    process.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill(); process.communicate()
                    self.fail("ungated shutdown hung")

    def test_setup_count_does_not_detach_before_proxy_gate(self):
        import tempfile
        from pathlib import Path
        from creator_observer import launch
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(ObserverError) as caught:
                launch(self.command(root), expected_setups=1, evidence_dir=root)
            self.assertFalse(caught.exception.capture["complete"])
            self.assertFalse(any(r["kind"] == "detach-complete" for r in caught.exception.capture["interventions"]))


if __name__ == "__main__":
    unittest.main()
