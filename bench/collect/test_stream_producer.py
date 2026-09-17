"""Actual Linux Trace -> source socket/mapping -> Python archive/replay fixture.

Not a validation row, containment proof, kernel cancellation test or final-prefix
witness. The driver controls its own offered rate solely for interoperability.
"""
import os
from pathlib import Path
import platform
import signal
import subprocess
import sys
import tempfile
import time
import unittest

from evidence_archive import ArchiveReader, StreamId
from stream_archive import StreamArchive

DRIVER = os.environ.get('ZL4_STREAM_DRIVER')


class ActualTraceTests(unittest.TestCase):
    def setUp(self):
        if sys.platform != 'linux' or platform.machine().lower() not in ('x86_64', 'amd64') or not DRIVER:
            self.skipTest('actual x86_64 Linux Trace driver required; Linux execution NOT EXECUTED')

    def exercise(self, mode):
        with tempfile.TemporaryDirectory(prefix='zl4-trace-') as directory:
            root = Path(directory)
            source = root / 'source'
            source.mkdir()
            owner = None
            with subprocess.Popen([DRIVER, str(source), '256', mode], stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as child:
                deadline = time.monotonic() + 25
                try:
                    while owner is None:
                        if child.poll() is not None:
                            self.fail('producer exited during startup: ' + child.stderr.read().decode(errors='replace'))
                        if time.monotonic() >= deadline:
                            self.fail('source startup deadline')
                        try:
                            owner = StreamArchive(StreamId(bytes(range(16)), 0), child.pid,
                                source / 'worker-0.stream', source / 'worker-0.ack', root / 'archive',
                                quantum_bytes=16448)
                        except (FileNotFoundError, ConnectionRefusedError):
                            # Only socket-not-ready may retry. Never overwrite a
                            # partially declared archive after a later failure.
                            if (root / 'archive').exists():
                                raise
                            time.sleep(.001)
                    while child.poll() is None:
                        if time.monotonic() >= deadline:
                            self.fail('stream fixture deadline')
                        owner.pump()
                        time.sleep(.001)
                    # A closed ACK peer must not hide the terminal committed
                    # prefix. This is a raw drain, NOT a quiescence assertion.
                    receipt = owner.pump()
                    while owner.source.cursor < owner.source.end:
                        receipt = owner.pump()
                    self.assertEqual(child.returncode, -signal.SIGKILL if mode == 'raw-gap' else 0,
                                     child.stderr.read().decode(errors='replace'))
                    self.assertIsNotNone(receipt)
                    self.assertGreater(receipt.logical_end, 2 * 65536)
                    state = owner.snapshot()
                    self.assertEqual(state['connections'], [])
                    self.assertEqual(state['ack_channel_state'], 'closed')
                    self.assertEqual(state['finality'], 'unestablished')
                    self.assertEqual(state['summary_observed'], mode == 'normal')
                    if mode == 'raw-gap':
                        self.assertEqual(len(state['cancellations']), 1)
                        pending = state['cancellations'][0]
                        self.assertEqual(pending['state'], 'raw-completion-observed')
                        self.assertIsNotNone(pending['submitted_ref'])
                        self.assertIsNotNone(pending['raw_ref'])
                    else:
                        self.assertEqual(state['cancellations'], [])
                    count = sum(1 for _ in ArchiveReader(root / 'archive').frames(through=receipt))
                    self.assertEqual(count, receipt.sequence)
                    self.assertFalse((source / 'worker-0.jsonl').exists())
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.wait(timeout=3)
                    if owner is not None:
                        owner.close()

    def test_actual_trace_wrap_and_normal_shutdown_drain(self):
        self.exercise('normal')

    def test_actual_trace_raw_cancel_gap_survives_sigkill(self):
        self.exercise('raw-gap')


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('usage: test_stream_producer.py <Linux-Trace-driver>')
    DRIVER = sys.argv.pop()
    unittest.main()
