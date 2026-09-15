"""Actual bench FIN/health wire interoperability; correctness only, not a row."""
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest

from actor_health import read


class FinHealthCliTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "linux" and os.environ.get("ZL4_BENCH_CLI"),
                         "requires Linux and the real bench CLI")
    def test_real_fin_backend_cli_preserves_fin_and_holds_only_evidence(self):
        executable = os.environ["ZL4_BENCH_CLI"]
        for held in (False, True):
            with self.subTest(held=held), tempfile.TemporaryDirectory() as directory:
                journal = Path(directory) / "backend.health"
                # No readiness connection: that would consume the finite backend.
                with socket.socket() as reservation:
                    reservation.bind(("127.0.0.1", 0))
                    port = reservation.getsockname()[1]
                hold_read = hold_write = None
                child = None
                try:
                    argv = [executable, "--health-journal", str(journal), "server",
                            "--health-epoch", "ab" * 16, "--health-period-ns", "1000000"]
                    if held:
                        hold_read, hold_write = os.pipe()
                        argv += ["--health-hold-fd", str(hold_read)]
                    argv += ["127.0.0.1:%d" % port, "--fin", "1", "131073", "1"]
                    child = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                             pass_fds=() if hold_read is None else (hold_read,))
                    if hold_read is not None:
                        os.close(hold_read)
                        hold_read = None
                    deadline = time.monotonic() + 10
                    while True:
                        try:
                            connection = socket.create_connection(("127.0.0.1", port), timeout=1)
                            break
                        except ConnectionRefusedError:
                            if child.poll() is not None or time.monotonic() >= deadline:
                                self.fail("FIN backend never listened: %r" % (child.poll(),))
                            time.sleep(0.01)
                    payload = bytes(range(256)) * 512 + b"x"
                    with connection:
                        connection.settimeout(5)
                        connection.sendall(payload)
                        connection.shutdown(socket.SHUT_WR)
                        echoed = bytearray()
                        while True:
                            part = connection.recv(16384)
                            if not part:
                                break  # Actual backend FIN, before any hold release.
                            echoed.extend(part)
                    self.assertEqual(bytes(echoed), payload)
                    if held:
                        deadline = time.monotonic() + 5
                        while True:
                            self.assertIsNone(child.poll(), "backend exited despite commissioned hold")
                            _, flags, frames = read(journal).frames()
                            self.assertEqual(flags, 0)
                            post_work = [row for row, _ in frames if row["phase"] == "post_work"]
                            if len({row["at"] for row in post_work}) >= 2:
                                break
                            if time.monotonic() >= deadline:
                                self.fail("completed backend published no post-work cadence")
                            time.sleep(0.01)
                        self.assertTrue(all(row["pending"] == 0 for row in post_work))
                        os.close(hold_write)
                        hold_write = None
                    stdout, stderr = child.communicate(timeout=5)
                    self.assertEqual(child.returncode, 0, stderr.decode(errors="replace"))
                    self.assertIn(b"fin-summary accepted:1 completed:1 failure:none", stdout)
                    _, flags, frames = read(journal, live=False).frames()
                    self.assertEqual(flags, 0)
                    self.assertEqual(frames[-1][0]["kind"], "finish")
                    self.assertTrue(all(row["version"] == 2 and row["period_ns"] == 1000000
                                        for row, _ in frames))
                    if not held:
                        self.assertFalse(any(row["phase"] == "post_work" for row, _ in frames))
                finally:
                    for fd in (hold_read, hold_write):
                        if fd is not None:
                            os.close(fd)
                    if child is not None:
                        if child.poll() is None:
                            child.kill()
                        child.communicate(timeout=5)


if __name__ == "__main__":
    unittest.main()
