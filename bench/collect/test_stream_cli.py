"""Public executable option/Worker-selection checks; no validation-row claim.

Linux-only: the proxy's real io_uring startup may fail on the fixture host, but
Trace selection precedes ring setup. Tests check the actual selected source
artifact, not a private parser or a substituted Worker. They do not credit a
failed ring setup as successful proxy startup or executed workload coverage.
"""
import os
from pathlib import Path
import platform
import struct
import subprocess
import sys
import tempfile
import time
import unittest

PROXY = os.environ.get('ZL4_STREAM_PROXY')
PLAIN = os.environ.get('ZL4_PLAIN_PROXY')


class StreamCliTests(unittest.TestCase):
    def setUp(self):
        if sys.platform != 'linux' or platform.machine().lower() not in ('x86_64', 'amd64') or not PROXY or not PLAIN:
            self.skipTest('actual Linux proxy executables required; Linux execution NOT EXECUTED')

    def invoke(self, executable, *args):
        return subprocess.run([executable, *args], stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=10)

    def test_public_option_rejects_invalid_capacity_missing_and_duplicate_values(self):
        bad = ['', '0', '65535', '65537', '268435464', '-65536', '+65536',
               '65_536', '18446744073709551616']
        for value in bad:
            with self.subTest(value=value):
                result = self.invoke(PROXY, '--evidence-stream-bytes', value, '--help')
                self.assertEqual(result.returncode, 2)
                self.assertIn(b'--evidence-stream-bytes', result.stderr)
        for args in (('--evidence-stream-bytes',),
                     ('--evidence-stream-bytes', '65536', '--evidence-stream-bytes', '65536', '--help')):
            with self.subTest(args=args):
                result = self.invoke(PROXY, *args)
                self.assertEqual(result.returncode, 2)
                self.assertIn(b'--evidence-stream-bytes', result.stderr)

    def test_public_option_accepts_boundaries_only_in_evidence_build(self):
        for value in ('65536', '268435456'):
            with self.subTest(value=value):
                self.assertEqual(self.invoke(PROXY, '--evidence-stream-bytes', value, '--help').returncode, 0)
                refused = self.invoke(PLAIN, '--evidence-stream-bytes', value, '--help')
                self.assertEqual(refused.returncode, 2)
                self.assertIn(b'requires an evidence build', refused.stderr)

    def selection(self, capacity):
        with tempfile.TemporaryDirectory(prefix='zl4-cli-') as directory:
            root = Path(directory)
            evidence = root / 'evidence'
            evidence.mkdir()
            config = root / 'proxy.conf'
            config.write_text('workers 1\naffinity off\npresize_fds off\nmax_conns 16\n'
                              'buffers 128\nbuffer_size 4k\nsq_entries 64\n'
                              'listen tcp 127.0.0.1:0 { server 127.0.0.1:1 }\n', encoding='utf-8')
            argv = [PROXY, '-c', str(config), '--evidence-dir', str(evidence)]
            if capacity is not None:
                argv += ['--evidence-stream-bytes', str(capacity)]
            selected = evidence / ('worker-0.stream' if capacity is not None else 'worker-0.live')
            env = dict(os.environ)
            env.pop('ZL4_CREATOR_MEASUREMENT_GATE_FD', None)
            with subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.PIPE, env=env) as process:
                try:
                    deadline = time.monotonic() + 10
                    def read_header():
                        try:
                            with selected.open('rb') as source:
                                return source.read(64)
                        except FileNotFoundError:
                            return b''

                    header = b''
                    magic = b'ZL4STRM2' if capacity is not None else b'ZL4LIVE1'
                    while time.monotonic() < deadline:
                        header = read_header()
                        # Both producers write magic BEFORE version/capacity.
                        # Seeing magic alone is not initialization readiness.
                        if len(header) == 64 and header[:8] == magic:
                            if capacity is not None:
                                ready = struct.unpack_from('<QQ', header, 8) == (2, capacity)
                            else:
                                ready = struct.unpack_from('<Q', header, 8)[0] == 1
                            if ready:
                                break
                        if process.poll() is not None:
                            # Creation may have happened after our preceding
                            # read, followed immediately by failed ring setup.
                            header = read_header()
                            break
                        time.sleep(.005)
                    self.assertEqual(header[:8], b'ZL4STRM2' if capacity is not None else b'ZL4LIVE1',
                                     'CLI -> Shared -> Worker did not select requested transport')
                    if capacity is not None:
                        self.assertEqual(struct.unpack_from('<QQ', header, 8), (2, capacity))
                        self.assertEqual(selected.stat().st_size, 64 + capacity)
                        self.assertFalse((evidence / 'worker-0.jsonl').exists())
                        self.assertFalse((evidence / 'worker-0.live').exists())
                    else:
                        self.assertEqual(struct.unpack_from('<Q', header, 8)[0], 1)
                        self.assertTrue((evidence / 'worker-0.jsonl').exists())
                        self.assertFalse((evidence / 'worker-0.stream').exists())
                finally:
                    if process.poll() is None:
                        process.terminate()
                        try:
                            process.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait(timeout=3)

    def test_option_reaches_actual_worker_with_exact_nondefault_capacity(self):
        self.selection(131072)

    def test_absent_option_retains_legacy_worker_selection(self):
        self.selection(None)


if __name__ == '__main__':
    if len(sys.argv) != 3:
        raise SystemExit('usage: test_stream_cli.py <Linux-evidence-proxy> <Linux-plain-proxy>')
    PROXY, PLAIN = sys.argv[1:]
    del sys.argv[1:]
    unittest.main()
