"""Actual harmless helper processes; never kernel measurements."""
import os
from pathlib import Path
import signal
import sys
import tempfile
import time
import unittest

import processes as p
import resolve as r


class HelpersTest(unittest.TestCase):
    def command(self, code):
        return [sys.executable, '-u', '-c', code]

    def test_both_output_streams_and_exit(self):
        result = p.run(self.command('import sys; print("out"); print("err", file=sys.stderr); sys.exit(7)'), timeout=3)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (7, ('out' + os.linesep).encode(), ('err' + os.linesep).encode()))

    def test_output_cap_retains_prefix(self):
        with self.assertRaises(p.OutputLimit) as caught:
            p.run(self.command('import os;\nwhile True: os.write(1, b"x" * 4096)'), timeout=3, output_limit=8192)
        self.assertEqual(caught.exception.stdout, b'x' * 8192)

    def test_timeout_retains_output_and_is_observation_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = r.Archive(Path(tmp) / 'attempt')
            start = time.monotonic()
            code = r.finish(archive, lambda: archive.run(self.command('import time; print("partial"); time.sleep(30)'), timeout=0.4))
            self.assertEqual(code, 4)
            self.assertLess(time.monotonic() - start, 4)
            self.assertEqual((archive.root / 'command-001.stdout').read_bytes(), ('partial' + os.linesep).encode())
            self.assertTrue((archive.root / 'command-001.error').exists())

    def test_finite_timeout_required(self):
        for timeout in (None, 0, -1, 601, float('inf'), float('nan')):
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                p.run(self.command('pass'), timeout=timeout)


@unittest.skipUnless(os.name == 'posix', 'POSIX process groups, fork and signals required; not exercised off POSIX')
class PosixHelpersTest(unittest.TestCase):
    def command(self, code):
        return [sys.executable, '-u', '-c', code]

    def test_leader_exit_descendant_holds_pipes(self):
        # The descendant ignores TERM and retains both pipes. Leader exit must
        # not bypass group KILL, and inherited descriptors must not defeat timeout.
        code = ('import os, signal, time\n'
                'pid=os.fork()\n'
                'if pid == 0:\n'
                ' signal.signal(signal.SIGTERM, signal.SIG_IGN)\n'
                ' time.sleep(30)\n'
                'else:\n'
                ' print(pid)\n'
                ' os._exit(0)\n')
        start = time.monotonic()
        with self.assertRaises(p.CommandTimeout) as caught:
            p.run(self.command(code), timeout=0.4)
        self.assertLess(time.monotonic() - start, 4)
        self.assertTrue(caught.exception.stdout.strip().isdigit())

    def test_descendant_closed_pipes_still_gets_group_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = str(Path(tmp) / 'escaped')
            code = ('import os, signal, time\n'
                    'pid=os.fork()\n'
                    'if pid == 0:\n'
                    ' signal.signal(signal.SIGTERM, signal.SIG_IGN)\n'
                    ' os.close(1); os.close(2)\n'
                    ' time.sleep(0.6)\n'
                    f' open({marker!r}, "w").write("escaped")\n'
                    'else:\n'
                    ' time.sleep(0.1)\n'
                    ' os._exit(0)\n')
            self.assertEqual(p.run(self.command(code), timeout=3).returncode, 0)
            time.sleep(0.8)
            self.assertFalse(Path(marker).exists())

    def test_interrupt_cleans_tree_and_preserves_output(self):
        def interrupted(_signum, _frame):
            raise KeyboardInterrupt('test alarm')
        prior = signal.signal(signal.SIGALRM, interrupted)
        try:
            signal.setitimer(signal.ITIMER_REAL, 0.4)
            start = time.monotonic()
            with self.assertRaises(KeyboardInterrupt) as caught:
                p.run(self.command('import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); print("ready"); time.sleep(30)'), timeout=5)
            self.assertEqual(caught.exception.stdout, b'ready\n')
            self.assertLess(time.monotonic() - start, 4)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, prior)


if __name__ == '__main__':
    unittest.main()
