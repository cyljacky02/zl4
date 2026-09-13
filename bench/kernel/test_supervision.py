"""Harmless real pipe/process protocol, Linux only. No perf, ring, or network."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

import attempt
import resolve as r

PERF = '''import os,signal,sys,time
ctl,ack=map(int,sys.argv[sys.argv.index('--control')+1][3:].split(','))
assert os.read(ctl,7)==b'enable\\n'
if sys.argv[1]=='no-ack':
    time.sleep(5)
else:
    os.write(ack,b'ack\\n\\0')
signal.signal(signal.SIGINT,lambda *args: sys.exit(0))
while True: time.sleep(.01)
'''
CHILD = '''import json,os,sys,time
nonce=sys.argv[2]
def emit(kind):
    print(json.dumps({'schema':'zl4-kernel-selftest','version':1,'kind':kind,
      'attempt_nonce':nonce,'pid':os.getpid(),'tid':os.getpid(),
      'monotonic_ns':time.monotonic_ns(),'live_probe_verified':False,
      'detail':{'pid':os.getpid(),'tid':os.getpid(),'protocol':'stdin:start\\\\n','ring_created':False}}),flush=True)
if sys.argv[1]=='early-exit': sys.exit(1)
emit('ready')
assert sys.stdin.readline()=='start\\n'
emit('start')
if sys.argv[1]=='capture-timeout': time.sleep(5)
'''


@unittest.skipUnless(sys.platform == 'linux', 'Linux procfs/pipe supervision; never live probe evidence')
class SupervisionTests(unittest.TestCase):
    def run_protocol(self, mode='ok'):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        perf, child = root / 'perf.py', root / 'child.py'
        perf.write_text(PERF)
        child.write_text(CHILD)
        arc = r.Archive(root / 'out')
        context = attempt.initialize(type('Args', (), {'attempt_id': 'test/1'})())
        attempt.persist_envelope(arc, context)
        record = context.record
        executable = str(Path(sys.executable).resolve())
        child_command = [executable, str(child), mode, context.identity.nonce]
        if mode == 'launch-failure':
            child_command = [str(root / 'absent')]
        attempt.supervise(arc, [executable, str(perf), mode], child_command,
                          attempt.file_identity(executable), record, budget=1.0,
                          handshake=.3, tail=.05)
        self.assertEqual(record['attempt_nonce'], context.identity.nonce)
        self.assertIn('process_cleanup_complete_ns', record)
        if 'child_pid' in record:
            self.assertLess(record['collector_enable_ack_ns'], record['child_spawn_ns'])
            self.assertLess(record['child_exit_observed_ns'], record['tail_start_ns'])
            self.assertLess(record['tail_end_ns'], record['collector_stop_ns'])
        return arc, record

    def test_ack_identity_parent_pipe_start_and_tail_order(self):
        arc, record = self.run_protocol()
        self.assertEqual(record['errors'], [])
        self.assertEqual(record['identity']['pid'], record['child_pid'])
        self.assertEqual(record['identity']['exe'], attempt.file_identity(Path(sys.executable).resolve()))
        self.assertEqual(record['identity']['parent_channel']['nonce'], record['attempt_nonce'])
        self.assertEqual((arc.root / 'perf.ack').read_bytes(), attempt.ACK)
        rows = [json.loads(line) for line in (arc.root / 'child.stdout').read_bytes().splitlines()]
        self.assertEqual([r['kind'] for r in rows], ['ready', 'start'])

    def test_no_ack_prevents_child_launch(self):
        _, record = self.run_protocol('no-ack')
        self.assertTrue(record['errors'])
        self.assertNotIn('child_pid', record)

    def test_failure_after_enable_during_child_launch_cleans_collector(self):
        _, record = self.run_protocol('launch-failure')
        self.assertTrue(record['errors'])
        self.assertIn('collector_enable_ack_ns', record)
        self.assertIn('collector_group_cleanup_ns', record)

    def test_child_exit_and_capture_timeout_keep_tail_and_cleanup(self):
        for mode in ('early-exit', 'capture-timeout'):
            with self.subTest(mode=mode):
                _, record = self.run_protocol(mode)
                self.assertTrue(record['errors'])
                self.assertIn('tail_end_ns', record)
                self.assertIn('child_group_cleanup_ns', record)


if __name__ == '__main__':
    unittest.main()
