"""Public RR executable fixtures; no proxy/validation workload or private parser seam."""
import os
import selectors
import socket
import subprocess
import sys
import threading
import unittest

BENCH = os.environ.get("ZL4_RR_ROTATION_BENCH")
if __name__ == "__main__" and len(sys.argv) > 1:
    BENCH = sys.argv.pop(1)

ARMED = ["--request-evidence", "--generator-id", "7", "--backend-id", "9",
         "--verify-payload", "--payload-run-id", "0123456789abcdef0123456789abcdef"]


def fields(line):
    return dict(word.split(":", 1) for word in line.split()[1:] if ":" in word)


class Echo:
    """Local deterministic echo, optionally corrupting or withholding every reply."""
    def __init__(self, mode="echo"):
        self.mode = mode
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen()
        self.port = self.listener.getsockname()[1]
        self.stop = threading.Event()
        self.accepted = 0
        self.thread = threading.Thread(target=self.run, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *args):
        self.stop.set()
        self.thread.join(3)
        self.listener.close()
        if self.thread.is_alive():
            raise AssertionError("echo did not stop")

    def run(self):
        with selectors.DefaultSelector() as poll:
            poll.register(self.listener, selectors.EVENT_READ)
            peers = set()
            try:
                while not self.stop.is_set():
                    for key, _ in poll.select(.01):
                        if key.fileobj is self.listener:
                            peer, _ = self.listener.accept()
                            peers.add(peer)
                            self.accepted += 1
                            poll.register(peer, selectors.EVENT_READ)
                            continue
                        peer = key.fileobj
                        try:
                            data = peer.recv(65536)
                            if not data:
                                poll.unregister(peer)
                                peers.remove(peer)
                                peer.close()
                            elif self.mode != "silent":
                                if self.mode == "corrupt":
                                    data = bytes([data[0] ^ 1]) + data[1:]
                                peer.sendall(data)
                        except (ConnectionError, OSError):
                            poll.unregister(peer)
                            peers.remove(peer)
                            peer.close()
            finally:
                for peer in peers:
                    peer.close()


@unittest.skipUnless(sys.platform.startswith("linux") and BENCH,
                     "actual Linux RR executable required; Windows native CLI explicitly skipped")
class RotationCli(unittest.TestCase):
    def invoke(self, port, options, slots=2):
        return subprocess.run([BENCH, "rr", str(port), str(slots), "64", "1", *options],
                              capture_output=True, text=True, timeout=8)

    def test_cli_rejects_unarmed_invalid_and_unbounded_schedule_before_connect(self):
        with Echo() as echo:
            cases = [(["--first-exchanges", "3"], "FirstExchangesRequiresVerification"),
                     (ARMED + ["--first-exchanges", "0"], "EmptyFirstSchedule"),
                     (ARMED + ["--first-exchanges", "1000001"], "FirstScheduleCapacity"),
                     (ARMED + ["--first-exchanges", "x"], "BadFirstExchanges"),
                     (ARMED + ["--first-exchanges"], "FirstExchangesRequiresInteger"),
                     (ARMED + ["--first-exchanges", "3", "--first-exchanges", "3"], "DuplicateFirstExchanges")]
            for options, reason in cases:
                with self.subTest(reason=reason):
                    result = self.invoke(echo.port, options)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(reason, result.stderr + result.stdout)
            self.assertEqual(echo.accepted, 0)

    def test_full_generations_keep_every_first_then_only_final_generation_steady(self):
        with Echo() as echo:
            result = self.invoke(echo.port, ARMED + ["--first-exchanges", "5"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("policy:first-only-full-generations target:5 generations:3 slots:2 planned:6", result.stdout)
        self.assertLess(result.stdout.index("rr-first-schedule"), result.stdout.index("rr-request-evidence"))
        rows = [fields(line) for line in result.stdout.splitlines() if line.startswith("rr-request ")]
        first = [r for r in rows if r["first"] == "1"]
        self.assertEqual(len(first), 6)
        self.assertEqual({(r["conn"], r["generation"]) for r in first},
                         {(str(c), str(g)) for c in range(2) for g in range(1, 4)})
        self.assertTrue(all(r["sequence"] == "1" and r["status"] == "completed" and r["verified"] == "64" for r in first))
        steady = [r for r in rows if r["first"] == "0"]
        self.assertTrue(steady)
        self.assertTrue(all(r["generation"] == "3" for r in steady))
        self.assertEqual(len({r["id"] for r in rows}), len(rows))
        self.assertEqual(echo.accepted, 6)
        self.assertIn("setup-attempted:6 setup-ready:6 setup-failed:0 setup-outstanding:0", result.stdout)

    def test_absent_option_retains_one_generation(self):
        with Echo() as echo:
            result = self.invoke(echo.port, ARMED)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("rr-first-schedule", result.stdout)
        rows = [fields(line) for line in result.stdout.splitlines() if line.startswith("rr-request ")]
        self.assertEqual(sum(r["first"] == "1" for r in rows), 2)
        self.assertTrue(all(r["generation"] == "1" for r in rows))
        self.assertEqual(echo.accepted, 2)

    def test_refused_setup_is_retained_without_replacement(self):
        # Bound but not listening: no race with another process claiming the port.
        with socket.socket() as reserved:
            reserved.bind(("127.0.0.1", 0))
            result = self.invoke(reserved.getsockname()[1], ARMED + ["--first-exchanges", "5"])
        self.assertIn("setup-attempted:2 setup-ready:0 setup-failed:2 setup-outstanding:0", result.stdout)
        self.assertNotIn("rr-request id:", result.stdout)
        self.assertIn("planned:6", result.stdout)

    def test_corruption_and_deadline_do_not_trigger_replacements(self):
        for mode in ("corrupt", "silent"):
            with self.subTest(mode=mode), Echo(mode) as echo:
                result = self.invoke(echo.port, ARMED + ["--first-exchanges", "5"])
                rows = [fields(line) for line in result.stdout.splitlines() if line.startswith("rr-request ")]
                self.assertEqual(len(rows), 2)
                self.assertTrue(all(r["generation"] == "1" and r["status"] != "completed" for r in rows))
                self.assertIn("setup-attempted:2", result.stdout)
                self.assertEqual(echo.accepted, 2)
                if mode == "corrupt":
                    self.assertNotEqual(result.returncode, 0)
                else:
                    self.assertTrue(all(r["outstanding"] == "1" for r in rows))


if __name__ == "__main__":
    unittest.main(verbosity=2)
