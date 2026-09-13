"""Real collect -> normalize -> child/ledger -> terminal flow over injected transport.

The subprocess transport is synthetic. This proves orchestration/classification,
not Linux supervision or process identity observation; POSIX supervision fixtures
exercise that separate boundary. No perf invocation or send workload executes.
"""
import copy
import json
import re
import unittest
from unittest.mock import patch
from pathlib import Path

import attempt
import collect
import resolve as r
import test_capture_ledger as fixtures
from test_child_protocol import child_rows, IDENTITY, raw, NONCE
from test_normalize import flow, render


class AttemptPipelineTests(unittest.TestCase):
    setUp = fixtures.CaptureLedgerTests.setUp
    args = fixtures.CaptureLedgerTests.args
    archive = fixtures.CaptureLedgerTests.archive
    resolved = fixtures.CaptureLedgerTests.resolved
    collect_args = fixtures.CaptureLedgerTests.collect_args
    prepared = fixtures.CaptureLedgerTests.prepared
    pin = fixtures.CaptureLedgerTests.pin

    def run_attempt(self, fault=None, cleanup_failure=False):
        self.profile['review']['kind'] = 'synthetic'
        args, _ = self.prepared()
        args.selftest_child = str(self.image)
        args.child_sha256 = r.sha(self.image.read_bytes())
        args.seconds = 10
        arc = self.archive()
        seen = []
        def boundary(stage, record):
            seen.append((stage, record['attempt_nonce']))
            if stage == fault:
                raise OSError('injected ' + stage)
        def child_preflight(archive, options, candidate):
            candidate['_child'] = {'file_identity': attempt.file_identity(self.image)}
        def transport(archive, command, child_command, expected, record, budget):
            self.assertIn('--attempt-nonce', child_command)
            self.assertEqual(child_command[-1], NONCE)
            events = [command[i + 1] for i, v in enumerate(command) if v == '-e']
            self.assertEqual(set(events), {name.replace('/', ':') for name in self.os.events})
            self.assertTrue(events)
            boundary('before-perf-enable', record)
            record['collector_enable_ack_ns'] = 1
            boundary('after-perf-enable-before-child', record)
            boundary('child-launch', record)
            rows = child_rows()
            for row in rows:
                row['monotonic_ns'] += 12000000000
            child = copy.deepcopy(IDENTITY)
            child.update(spawn_ns=12000000000, operation_start_ns=12000000002, exit_ns=12000001000)
            record.update(identity=child, child_spawn_ns=child['spawn_ns'],
                          child_start_sent_ns=child['operation_start_ns'],
                          child_exit_observed_ns=child['exit_ns'], tail_end_ns=12000001100,
                          child_exit=0, perf_pid=17)
            archive.save('child.stdout', raw(rows))
            kernel = []
            for uid, lengths in enumerate(attempt.RECIPES, 1):
                opcode = 'SEND_ZC' if uid <= 3 else 'SENDMSG_ZC'
                rows = flow(opcode)
                for row in rows:
                    row['notif'] = uid * 100
                rows[0].update(user_data=uid, recipe=opcode + ':' + ','.join(map(str, lengths)))
                rows[1]['imported_length'] = sum(lengths)
                kernel.extend(rows)
            data = render(kernel).replace(b'123/124', b'42/42')
            data = re.sub(rb'12\.(\d{9})', lambda m: ('12.%09d' % (int(m[1]) + 4)).encode(), data)
            data = data.replace(b'raw_next_epoch', b'next_allocation_epoch').replace(b'raw_next', b'next_notif').replace(b'raw_', b'')
            mapping = json.loads((archive.root / 'runtime-mapping.json').read_bytes())
            for runtime, site in mapping.items():
                data = data.replace((site['original_site'] + ':').encode(), (runtime + ':').encode())
            archive.save('perf.data', data)
            boundary('capture', record)
            return record
        original_save = arc.save
        def save(name, data):
            if name == 'child-parsed.json' and fault == 'ledger-reconciliation':
                raise OSError('injected ledger reconciliation')
            original_save(name, data)
        arc.save = save
        original_replace = self.os.replace
        def replace(source, destination):
            if Path(destination).name == 'terminal.json':
                if not cleanup_failure:
                    self.assertFalse(self.os.events, 'terminal before probe cleanup')
                if fault == 'terminal-publication':
                    raise OSError('injected terminal publication')
            original_replace(source, destination)
        self.os.replace = replace
        original_append = self.os.append
        if cleanup_failure:
            def append(path, data):
                if data.startswith(b'-:'):
                    raise OSError('probe removal failed')
                original_append(path, data)
            self.os.append = append
        with patch('attempt.secrets.token_hex', return_value=NONCE), patch('attempt.preflight', child_preflight), patch('attempt.supervise', transport):
            code = collect.collect(arc, args)
        return code, arc, seen

    def test_full_orchestration_reaches_hash_bound_terminal_after_probe_cleanup(self):
        code, arc, seen = self.run_attempt()
        self.assertEqual(code, 0)
        terminal = attempt.read_terminal(arc.root)
        self.assertTrue(terminal['attempt_complete'])
        self.assertEqual(terminal['status'], 'unestablished')
        self.assertEqual({nonce for _, nonce in seen}, {NONCE})
        self.assertTrue((arc.root / 'child-ledger-result.json').exists())
        self.assertFalse(json.loads((arc.root / 'attempt.json').read_bytes())['attempt_complete'])

    def test_all_transport_and_ledger_faults_converge_with_original_nonce(self):
        for fault in ('before-perf-enable', 'after-perf-enable-before-child', 'child-launch',
                      'capture', 'ledger-reconciliation', 'terminal-publication'):
            with self.subTest(fault=fault):
                code, arc, seen = self.run_attempt(fault)
                self.assertEqual(code, 4)
                self.assertEqual({nonce for _, nonce in seen}, {NONCE})
                self.assertEqual(json.loads((arc.root / 'attempt-envelope.json').read_bytes())['attempt_nonce'], NONCE)
                terminal = attempt.read_terminal(arc.root)
                self.assertFalse(terminal['attempt_complete'])
                if fault != 'terminal-publication':
                    self.assertEqual(terminal['attempt_nonce'], NONCE)
                    self.assertEqual(terminal['status'], 'invalid')
                self.assertFalse(self.os.events)

    def test_cleanup_failure_prevents_otherwise_complete_attempt(self):
        code, arc, _ = self.run_attempt(cleanup_failure=True)
        self.assertEqual(code, 4)
        terminal = attempt.read_terminal(arc.root)
        self.assertFalse(terminal['attempt_complete'])
        self.assertEqual(terminal['status'], 'invalid')
        self.assertIn('cleanup_incomplete', {c['kind'] for c in terminal['causes']})


if __name__ == '__main__':
    unittest.main()
