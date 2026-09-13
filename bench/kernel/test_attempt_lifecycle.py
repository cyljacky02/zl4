"""Command/publication fault injection. Synthetic tools, never live probe evidence."""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import attempt
import collect
import resolve as r


class LifecycleTests(unittest.TestCase):
    def test_attempt_budget_must_leave_time_for_child_before_tail(self):
        for seconds in (0, attempt.TAIL_SECONDS, float('nan'), 301):
            with self.subTest(seconds=seconds), self.assertRaises(r.Blocked):
                collect.capture_budget(SimpleNamespace(selftest_child='child', seconds=seconds))
        self.assertEqual(collect.capture_budget(SimpleNamespace(selftest_child='child', seconds=None)), 30)
        self.assertEqual(collect.capture_budget(SimpleNamespace(selftest_child=None, seconds=None)), 1)
        self.assertEqual(collect.capture_budget(SimpleNamespace(selftest_child=None, seconds=0.5)), 0.5)

    def test_qualification_failure_has_original_early_nonce_and_terminal(self):
        args = SimpleNamespace(selftest_child='child', attempt_id='row/1', preflight=False)
        with tempfile.TemporaryDirectory() as root:
            arc = r.Archive(Path(root) / 'out')
            def fail(archive, options):
                envelope = json.loads((archive.root / 'attempt-envelope.json').read_bytes())
                self.assertEqual(envelope['attempt_nonce'], 'a' * 32)
                raise r.Blocked(r.SITES, 'qualification missing')
            with patch('attempt.secrets.token_hex', return_value='a' * 32), patch('collect.preflight', fail):
                self.assertEqual(collect.collect(arc, args), 3)
            terminal = attempt.read_terminal(arc.root)
            self.assertEqual(terminal['attempt_nonce'], 'a' * 32)
            self.assertEqual(terminal['status'], 'unestablished')
            self.assertFalse(terminal['attempt_complete'])
            self.assertEqual(terminal['causes'][0]['kind'], 'qualification_missing')

    def test_envelope_write_failure_keeps_in_memory_identity_for_terminalization(self):
        class Disk(r.OS):
            def write(self, path, data):
                if Path(path).name == 'attempt-envelope.json':
                    raise OSError('injected immediately after envelope creation')
                super().write(path, data)
        with tempfile.TemporaryDirectory() as root:
            arc = r.Archive(Path(root) / 'out', Disk())
            args = SimpleNamespace(selftest_child='child', attempt_id=None)
            with patch('attempt.secrets.token_hex', return_value='a' * 32):
                self.assertEqual(collect.collect(arc, args), 4)
            terminal = attempt.read_terminal(arc.root)
            self.assertEqual(terminal['attempt_nonce'], 'a' * 32)
            self.assertEqual(terminal['status'], 'invalid')

    def test_publication_boundaries_never_make_intermediate_material_success(self):
        for boundary in ('attempt-material.json', 'terminal.pending', 'terminal.tmp',
                         'before-rename', 'after-rename'):
            for exception in (OSError, KeyboardInterrupt):
                with self.subTest(boundary=boundary, exception=exception), tempfile.TemporaryDirectory() as root:
                    class Disk(r.OS):
                        def write(self, path, data):
                            if Path(path).name == boundary:
                                raise exception('publication fault')
                            super().write(path, data)
                        def replace(self, source, destination):
                            if Path(destination).name == 'terminal.json' and boundary == 'before-rename':
                                raise exception('publication fault')
                            super().replace(source, destination)
                            if Path(destination).name == 'terminal.json' and boundary == 'after-rename':
                                raise exception('publication fault')
                    arc = r.Archive(Path(root) / 'out', Disk())
                    context = attempt.initialize(SimpleNamespace(attempt_id='row/1'))
                    attempt.persist_envelope(arc, context)
                    context.record['child_reconciled'] = True
                    with self.assertRaises(exception):
                        attempt.finalize(arc, context, [])
                    self.assertFalse(attempt.read_terminal(arc.root)['attempt_complete'])
                    material = arc.root / 'attempt-material.json'
                    if material.exists():
                        self.assertFalse(json.loads(material.read_bytes())['attempt_complete'])

    def test_terminal_cannot_reclassify_incomplete_material_as_success(self):
        with tempfile.TemporaryDirectory() as root:
            arc = r.Archive(Path(root) / 'out')
            context = attempt.initialize(SimpleNamespace(attempt_id='row/1'))
            attempt.finalize(arc, context, [])
            marker = json.loads((arc.root / 'terminal.json').read_bytes())
            marker.update(attempt_complete=True, status='pass')
            arc.save('terminal.json', r.encoded(marker))
            self.assertFalse(attempt.read_terminal(arc.root)['attempt_complete'])

    def test_each_directory_durability_boundary_fails_closed(self):
        for boundary in (1, 2, 3, 4, 5):
            with self.subTest(boundary=boundary), tempfile.TemporaryDirectory() as root:
                arc = r.Archive(Path(root) / 'out')
                context = attempt.initialize(SimpleNamespace(attempt_id='row/1'))
                context.record['child_reconciled'] = True
                calls = []
                def sync(path):
                    calls.append(path)
                    if len(calls) == boundary:
                        raise OSError('injected directory durability failure')
                with patch('attempt.sync_directory', sync), self.assertRaises(OSError):
                    attempt.finalize(arc, context, [])
                self.assertFalse(attempt.read_terminal(arc.root)['attempt_complete'])
                self.assertFalse(self.fresh_reader(arc.root)['attempt_complete'])

    def fresh_reader(self, root):
        result = subprocess.run(
            [sys.executable, '-c',
             'import attempt,json,sys; print(json.dumps(attempt.read_terminal(sys.argv[1])))',
             str(root)], cwd=Path(attempt.__file__).parent,
            capture_output=True, text=True, timeout=5, check=True)
        return json.loads(result.stdout)

    def test_reported_final_sync_failure_poison_survives_fresh_process(self):
        with tempfile.TemporaryDirectory() as root:
            arc = r.Archive(Path(root) / 'out')
            context = attempt.initialize(SimpleNamespace(attempt_id='row/1'))
            context.record['child_reconciled'] = True
            original_sync = attempt.sync_directory
            failed = False
            def sync(path):
                nonlocal failed
                if ((arc.root / 'terminal.json').exists() and
                        not (arc.root / 'terminal.pending').exists() and not failed):
                    failed = True
                    raise OSError('last directory fsync failed')
                original_sync(path)
            # A failed unlink must not be our only defence. Retain the marker
            # even on the old rollback path to expose its process-local poison.
            original_unlink = Path.unlink
            def unlink(path, *args, **kwargs):
                if path.name == 'terminal.json':
                    raise OSError('terminal rollback unavailable')
                return original_unlink(path, *args, **kwargs)
            with patch('attempt.sync_directory', sync), patch.object(Path, 'unlink', unlink):
                with self.assertRaises(OSError):
                    attempt.finalize(arc, context, [])
            self.assertTrue(failed)
            self.assertTrue((arc.root / 'terminal.pending').exists())
            self.assertFalse(self.fresh_reader(arc.root)['attempt_complete'])

    def test_reader_during_last_sync_is_nonblocking_and_incomplete(self):
        with tempfile.TemporaryDirectory() as root:
            arc = r.Archive(Path(root) / 'out')
            context = attempt.initialize(SimpleNamespace(attempt_id='row/1'))
            context.record['child_reconciled'] = True
            original_sync = attempt.sync_directory
            observed = []
            def sync(path):
                if ((arc.root / 'terminal.json').exists() and
                        not (arc.root / 'terminal.pending').exists()):
                    # Both handles in this process and a new OS process must
                    # fail closed, without waiting on the publisher's fsync.
                    observed.append(attempt.read_terminal(arc.root))
                    observed.append(self.fresh_reader(arc.root))
                original_sync(path)
            with patch('attempt.sync_directory', sync):
                self.assertEqual(attempt.finalize(arc, context, []), 0)
            self.assertEqual(len(observed), 2)
            self.assertTrue(all(not row['attempt_complete'] for row in observed))
            self.assertTrue(self.fresh_reader(arc.root)['attempt_complete'])

    def test_process_death_releases_lock_and_respects_pending_state(self):
        script = '''import os,sys
from pathlib import Path
from types import SimpleNamespace
import attempt,resolve
arc = resolve.Archive(Path(sys.argv[1]))
context = attempt.initialize(SimpleNamespace(attempt_id='row/1'))
context.record['child_reconciled'] = True
original = attempt.sync_directory
def sync(root):
    marker = (root / 'terminal.json').exists()
    pending = (root / 'terminal.pending').exists()
    stage = ('removed' if marker and not pending else
             'renamed' if marker else 'pending' if pending else 'material')
    if stage == sys.argv[2]:
        os._exit(73)
    original(root)
attempt.sync_directory = sync
attempt.finalize(arc, context, [])
'''
        for stage in ('pending', 'renamed', 'removed'):
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as root:
                output = Path(root) / 'out'
                result = subprocess.run([sys.executable, '-c', script, str(output), stage],
                                        cwd=Path(attempt.__file__).parent,
                                        capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 73, result.stderr)
                # Removed poison may expose completion after process death:
                # terminal itself was already fsynced BEFORE pending removal.
                # This is a process-crash fixture, not power-loss rollback proof.
                self.assertEqual(self.fresh_reader(output)['attempt_complete'], stage == 'removed')

    def test_pending_marker_refuses_even_an_otherwise_valid_terminal(self):
        with tempfile.TemporaryDirectory() as root:
            arc = r.Archive(Path(root) / 'out')
            context = attempt.initialize(SimpleNamespace(attempt_id='row/1'))
            context.record['child_reconciled'] = True
            attempt.finalize(arc, context, [])
            arc.save('terminal.pending', b'publication incomplete\n')
            self.assertFalse(self.fresh_reader(arc.root)['attempt_complete'])

    def test_terminal_binds_evidence_and_only_appears_after_cleanup(self):
        with tempfile.TemporaryDirectory() as root:
            arc = r.Archive(Path(root) / 'out')
            context = attempt.initialize(SimpleNamespace(attempt_id='row/1'))
            attempt.persist_envelope(arc, context)
            arc.save('cleanup.json', r.encoded({'errors': []}))
            context.record['child_reconciled'] = True
            self.assertEqual(attempt.finalize(arc, context, []), 0)
            self.assertTrue(attempt.read_terminal(arc.root)['attempt_complete'])
            self.assertEqual(attempt.read_terminal(arc.root)['status'], 'unestablished')
            arc.save('cleanup.json', b'tampered')
            self.assertFalse(attempt.read_terminal(arc.root)['attempt_complete'])
            with self.assertRaises(r.Blocked):
                attempt.finalize(arc, context, [])

    def test_typed_causes_preserve_contract_algebra_and_cleanup_dominates(self):
        for kind, expected in ((attempt.CauseKind.IMPLEMENTATION, 'invalid'),
                               (attempt.CauseKind.OBSERVATION, 'invalid'),
                               (attempt.CauseKind.CLEANUP, 'invalid'),
                               (attempt.CauseKind.ENVIRONMENT, 'unestablished'),
                               (attempt.CauseKind.QUALIFICATION, 'unestablished'),
                               (attempt.CauseKind.CHILD_IMAGE, 'unestablished'),
                               (attempt.CauseKind.CHILD_QUALIFICATION, 'unestablished'),
                               (attempt.CauseKind.LAUNCH, 'unestablished'),
                               (attempt.CauseKind.GATE, 'failed')):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as root:
                arc = r.Archive(Path(root) / 'out')
                context = attempt.initialize(SimpleNamespace(attempt_id='row/1'))
                context.record['child_reconciled'] = True
                context.fail(RuntimeError('injected'), 'test', kind)
                attempt.finalize(arc, context, [])
                terminal = attempt.read_terminal(arc.root)
                self.assertEqual(terminal['status'], expected)
                self.assertFalse(terminal['attempt_complete'])
        with tempfile.TemporaryDirectory() as root:
            arc = r.Archive(Path(root) / 'out')
            context = attempt.initialize(SimpleNamespace(attempt_id='row/1'))
            context.fail(r.Blocked(r.ENV, 'not armed'), 'preflight')
            attempt.finalize(arc, context, ['cleanup failed'])
            self.assertEqual(attempt.read_terminal(arc.root)['status'], 'invalid')

    def test_actual_popen_launch_failure_is_unestablished_not_missing_child_evidence(self):
        for target in ('perf', 'child'):
            with self.subTest(target=target), tempfile.TemporaryDirectory() as root:
                arc = r.Archive(Path(root) / 'out')
                context = attempt.initialize(SimpleNamespace(attempt_id='row/1'))
                candidate = {'_normalization': {'attempt_id': 'row/1', 'sha256': 'a' * 64},
                             '_attempt_context': context, '_child': {'file_identity': {}},
                             'build_id': 'abcd'}
                args = SimpleNamespace(selftest_child='child', seconds=30, tracefs=str(arc.root))
                arc.save('kprobe_profile', b'')
                perf = Mock(pid=17, returncode=0)
                perf.poll.return_value = None
                pump = Mock(ack=attempt.ACK)
                pump.selector.get_map.return_value = {}
                # Keep real filesystem/pipe IO, but do not execute perf or a
                # kernel child. Popen's actual call site throws its OS error.
                system = Mock(wraps=os)
                system.name = 'posix'
                system.environ = os.environ
                system.write = Mock(side_effect=lambda fd, data: len(data))
                system.killpg = Mock(side_effect=lambda *args: setattr(perf.poll, 'return_value', 0))
                def popen(argv, **kwargs):
                    if argv[0] == target:
                        raise OSError('executable unavailable at Popen')
                    arc.save('perf.data', b'header-only capture')
                    arc.save('perf.stderr', b'')
                    return perf
                with patch('attempt.os', system), patch('attempt.Pump', return_value=pump), \
                        patch('attempt.subprocess.Popen', side_effect=popen) as launch, \
                        patch('attempt.processes.stop'), \
                        patch.object(arc, 'run', return_value=SimpleNamespace(stdout=b'', stderr=b'')), \
                        patch('collect.normalize_capture', return_value={'status': 'unestablished'}), \
                        patch('attempt.parse_child') as parse:
                    attempt.run_selftest_attempt(arc, args, candidate, ['perf'], {}, [])
                self.assertEqual(launch.call_count, 1 if target == 'perf' else 2, context.record['errors'])
                parse.assert_not_called()
                self.assertEqual(attempt.finalize(arc, context, []), r.CODES[r.ENV])
                terminal = attempt.read_terminal(arc.root)
                self.assertEqual(terminal['status'], 'unestablished')
                self.assertEqual({c['kind'] for c in terminal['causes']},
                                 {'environment_blocked' if target == 'perf' else 'child_launch_unavailable'})
                self.assertFalse(terminal['attempt_complete'])

    def test_uninitialized_finalize_is_explicit_not_keyerror(self):
        with tempfile.TemporaryDirectory() as root:
            arc = r.Archive(Path(root) / 'out')
            with self.assertRaises(r.Blocked):
                attempt.finalize(arc, {}, [])
            self.assertFalse((arc.root / 'terminal.json').exists())


if __name__ == '__main__':
    unittest.main()
