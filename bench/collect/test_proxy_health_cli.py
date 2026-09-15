"""Read the actual Linux proxy's cadence wire, not fixture-written JSON."""
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest

from live_journal import read


class ProxyHealthCliTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "linux" and os.environ.get("ZL4_PROXY_CLI"),
                         "requires Linux and the real evidence proxy CLI")
    def test_real_proxy_cli_echoes_cadence_in_a_readable_live_wire(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            with socket.socket() as reservation:
                reservation.bind(("127.0.0.1", 0))
                port = reservation.getsockname()[1]
            config = output / "fixture.conf"
            config.write_text("workers 1\naffinity off\nmax_conns 16\nbuffers 512\n"
                              "buffer_size 32k\nsq_entries 256\n"
                              "listen tcp 127.0.0.1:%d {\nserver 127.0.0.1:9\n}\n" % port)
            child = subprocess.Popen([os.environ["ZL4_PROXY_CLI"], "-c", str(config),
                                      "--evidence-dir", directory, "--health-period-ns", "2000000"],
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                path = output / "worker-0.live"
                deadline = time.monotonic() + 10
                last_error = None
                while True:
                    self.assertIsNone(child.poll(), "proxy exited before publishing")
                    try:
                        rows = read(path)
                        health = [frame for frame in rows["frames"] if frame["kind"] == "health"]
                        if len(health) >= 2:
                            break
                    except (FileNotFoundError, ValueError) as exc:
                        # Startup may not have committed its header yet. A real
                        # malformed wire cannot pass by remaining malformed.
                        last_error = exc
                    if time.monotonic() >= deadline:
                        self.fail("proxy wire never became readable: %r" % (last_error,))
                    time.sleep(0.01)
                self.assertTrue(rows["loss_free"])
                self.assertEqual(rows["frames"][0]["pid"], child.pid)
                self.assertEqual(rows["frames"][0]["capacity"], 65536)
                self.assertTrue(all(frame["version"] == 2 and frame["period_ns"] == 2000000
                                    and type(frame["waiting"]) is bool for frame in health))
                child.send_signal(signal.SIGTERM)
                _, stderr = child.communicate(timeout=10)
                self.assertEqual(child.returncode, 0, stderr.decode(errors="replace"))
                final = read(path)
                self.assertTrue(final["loss_free"])
                self.assertEqual(final["frames"][-1]["kind"], "summary")
            finally:
                if child.poll() is None:
                    child.kill()
                child.communicate(timeout=5)


if __name__ == "__main__":
    unittest.main()
