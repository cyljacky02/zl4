"""Archive recovery correctness; synthetic RPC/process inputs are not A6 evidence."""
from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

try:
    from . import recovery
    from .test_recovery import Child, Clock, snapshot
except ImportError:
    import recovery
    from test_recovery import Child, Clock, snapshot


class ArchiveRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.out = Path(self.temp.name) / 'recovery'
        self.old = Child()
        self.clock = Clock()

    def supervise(self, reader, **options):
        args = dict(output=self.out, replacement_argv=['replacement'], config_identity='fixture',
                    port=12345, payload=b'bytes', clock=self.clock, wait=self.clock.wait)
        args.update(options)
        with patch.object(recovery.subprocess, 'Popen', Child), \
             patch.object(recovery, 'listen_inodes', return_value=[123]), \
             patch.object(recovery, 'verified_echo'):
            return recovery.supervise_recovery(self.old, reader, **args)

    def test_current_state_retires_generations_but_keeps_arming_interruption(self):
        count = 0
        def reader():
            nonlocal count
            count += 1
            first = snapshot(seq=count)
            # Many retired/reused generations must not become accumulated state.
            current = replace(first.connections[0], generation=count, sequence=count)
            return replace(first, connections=(current,), complete_current_state=True)
        result = self.supervise(reader)
        self.assertTrue(result.report['recovery_observed'], result.report)
        self.assertEqual(len(result.report['interrupted_connections']), 1)
        self.assertEqual(result.report['interrupted_connections'][0]['generation'], 1)
        self.assertEqual(len(result.report['current_connections']), 1)
        self.assertEqual(result.report['current_connections'][0]['generation'], count)

    def test_absolute_attempt_deadline_cannot_be_renewed_by_recovery(self):
        result = self.supervise(lambda: snapshot(), absolute_deadline_ns=3_000_000_000)
        self.assertFalse(result.report['recovery_observed'])
        self.assertEqual(result.report['hard_stop_deadline_ns'], 16_000_000_000)
        self.assertEqual(result.report['recovery_deadline_ns'], 31_000_000_000)
        self.assertEqual(result.report['effective_deadline_ns'], 3_000_000_000)
        self.assertEqual(self.clock.ns, 3_000_000_000)
        self.assertEqual(self.old.returncode, -9)
        self.assertNotIn('replacement_bind', result.report['milestones'])

    def test_late_or_missing_hard_action_is_not_rescued_by_exit_before_thirty(self):
        for late_kill in (False, True):
            with self.subTest(late_kill=late_kill):
                self.out = Path(self.temp.name) / ('late-kill' if late_kill else 'missing-kill')
                self.old, self.clock = Child(), Clock()
                old, clock = self.old, self.clock
                class Authority:
                    def begin_recovery(self, pid, hard_stop_s, recovery_s):
                        self.value = dict(old_pid=pid, origin_ns=clock(), term_attempt_ns=clock(), term_errno=0,
                            hard_stop_deadline_ns=clock() + 15_000_000_000,
                            recovery_deadline_ns=clock() + 30_000_000_000,
                            kill_attempt_ns=None, kill_errno=None, old_exit_observed_ns=None)
                        clock.ns += 25_000_000_000
                        old.returncode = -9
                        return dict(self.value)
                    def recovery_observation(self):
                        return dict(self.value, old_exit_observed_ns=clock(),
                                    kill_attempt_ns=clock() if late_kill else None,
                                    kill_errno=0 if late_kill else None)
                result = self.supervise(lambda: snapshot(), action_authority=Authority())
                self.assertFalse(result.report['recovery_observed'], result.report)
                self.assertEqual(result.report['status'], 'unestablished')
                self.assertEqual(result.report['hard_stop_timing']['state'], 'unestablished')
                self.assertNotIn('replacement_bind', result.report['milestones'])

    def test_failed_authority_term_cannot_be_credited_when_old_exits_anyway(self):
        old, clock = self.old, self.clock
        class Authority:
            def begin_recovery(self, pid, hard_stop_s, recovery_s):
                old.returncode = 0
                now = clock()
                return dict(old_pid=pid, origin_ns=now, term_attempt_ns=now, term_errno=1,
                    hard_stop_deadline_ns=now + int(hard_stop_s * 1e9),
                    recovery_deadline_ns=now + int(recovery_s * 1e9),
                    kill_attempt_ns=None, kill_errno=None, old_exit_observed_ns=None)
            def recovery_observation(self):
                raise AssertionError('failed TERM must stop observation credit')
        result = self.supervise(lambda: snapshot(), action_authority=Authority())
        self.assertFalse(result.report['recovery_observed'], result.report)
        self.assertIn('SIGTERM request', str(result.report['errors']))

    def test_authority_acts_before_intent_and_hard_branch_only_observes(self):
        actions = []
        old = self.old
        clock = self.clock
        class Authority:
            def begin_recovery(self, pid, hard_stop_s, recovery_s):
                actions.append('term')
                now = clock()
                self.value = dict(old_pid=pid, origin_ns=now, term_attempt_ns=now, term_errno=0,
                    hard_stop_deadline_ns=now + int(hard_stop_s * 1e9),
                    recovery_deadline_ns=now + int(recovery_s * 1e9),
                    kill_attempt_ns=None, kill_errno=None, old_exit_observed_ns=None)
                return dict(self.value)
            def recovery_observation(self):
                actions.append('hard-observation')
                old.returncode = -9
                if self.value['kill_attempt_ns'] is None:
                    self.value.update(kill_attempt_ns=clock(), kill_errno=0, old_exit_observed_ns=clock())
                return dict(self.value)
        put = recovery.Journal.put
        def checked_put(journal, value):
            if value['kind'] == 'signal-intent':
                self.assertEqual(actions, ['term'])
            return put(journal, value)
        with patch.object(recovery.Journal, 'put', checked_put):
            result = self.supervise(lambda: snapshot(), action_authority=Authority(),
                                    deadlines=recovery.Deadlines(.1, 1, .05, .1))
        self.assertTrue(result.report['recovery_observed'], result.report)
        self.assertEqual(actions, ['term', 'hard-observation', 'hard-observation'])
        self.assertEqual(old.signals, [])
        rows = [json.loads(line) for line in (self.out / 'recovery.jsonl').read_text().splitlines()]
        intent = next(r for r in rows if r['kind'] == 'signal-intent')
        self.assertTrue(intent['authority_already_invoked'])
        self.assertEqual(result.report['origin_ns'], 1000000000)

    def test_archive_adapter_uses_owned_launcher_and_never_exit_finality(self):
        run_id = bytes(range(16))
        stream = {'run_id': run_id.hex(), 'worker': 0}
        ref = {'archive_id': 'a' * 32, 'stream': stream, 'segment': 1,
               'offset': 0, 'sequence': 3}
        direction = dict(direction=0, zc_pending=1, zc_failed=0, zc_pin=0,
                         state='draining', sequence=2, source_ref=ref,
                         slots=[dict(slot=0, state='owed', source_ref=ref)])
        old = self.old
        class Owner:
            def snapshot(self, name):
                if name != 'original':
                    raise AssertionError('wrong stream')
                return dict(kind='bounded-lifecycle-state', stream=stream, sequence=2,
                            frame_sequence=3, connections=[] if old.returncode is not None else
                            [dict(connection=42, generation=0, sequence=2, source_ref=ref,
                                  directions=[direction])])
        class Authority:
            def begin_recovery(self, pid, hard_stop_s, recovery_s):
                now = recovery.time.monotonic_ns()
                old.kill()  # Synthetic authority action, not Linux enforcement.
                self.value = dict(old_pid=pid, origin_ns=now, term_attempt_ns=now, term_errno=0,
                    hard_stop_deadline_ns=now + int(hard_stop_s * 1e9),
                    recovery_deadline_ns=now + int(recovery_s * 1e9),
                    kill_attempt_ns=None, kill_errno=None, old_exit_observed_ns=None)
                return dict(self.value)
            def recovery_observation(self):
                return dict(self.value, old_exit_observed_ns=recovery.time.monotonic_ns())
        launches = []
        def launch(argv, stdout_fd, stderr_fd):
            launches.append((argv, stdout_fd, stderr_fd))
            raise OSError('fixture launcher stopped')
        spec = recovery.ReplacementSpec(Path('exe'), 'sha256:0', Path('conf'), 'sha256:1',
                                        Path('evidence'), {'slots': 4, 'zerocopy_min': 0}, run_id)
        args = dict(evidence_owner=Owner(), stream_name='original', replacement_launcher=launch,
                    action_authority=Authority(), expected_run_id=run_id, expected_worker=0,
                    output=self.out, replacement_argv=['replacement'], config_identity='fixture',
                    port=12345, payload=b'bytes', replacement_spec=spec)
        for override in ({'operation': 'rollback-off'}, {'operation': 'rollback-four'},
                         {'action_authority': None}, {'replacement_launcher': None},
                         {'replacement_spec': None}):
            with self.subTest(override=override), self.assertRaises(ValueError):
                recovery.recover_from_archive(old, **(args | override))
            self.assertFalse(self.out.exists())
        with patch.object(recovery.subprocess, 'Popen', Child):
            result = recovery.recover_from_archive(
                old, evidence_owner=Owner(), stream_name='original', replacement_launcher=launch,
                action_authority=Authority(),
                expected_run_id=run_id, expected_worker=0, output=self.out,
                replacement_argv=['replacement'], config_identity='fixture', port=12345,
                payload=b'bytes', replacement_spec=spec, launcher_owns_output=True,
                # recover_from_archive takes no clock seam, so these are real
                # seconds. Only the hard stop is shortened, because this test
                # is about the owned launcher and exit finality, not timing:
                # the recovery deadline keeps its production 30 s so journal
                # fsyncs on a loaded host cannot expire the row before the
                # launch and turn the assertion below into a flake.
                deadlines=recovery.Deadlines(.001, 30, .001, .01))
        self.assertEqual(launches, [(['replacement'], None, None)])
        self.assertFalse((self.out / 'replacement.stdout').exists())
        self.assertIn('fixture launcher stopped', str(result.report['errors']))
        states = result.report['interrupted_connections']
        self.assertEqual(len(states), 1)
        self.assertEqual(states[0]['direction'], 'client-to-upstream')
        self.assertEqual(json.loads(states[0]['source_ref']), ref)
        self.assertEqual(states[0]['slots'][0]['source_ref'], ref)
        self.assertEqual(result.report['current_connections'], [])
        rows = [json.loads(line) for line in (self.out / 'recovery.jsonl').read_text().splitlines()]
        samples = [r['snapshot'] for r in rows if r['kind'] == 'live-state']
        self.assertTrue(samples)
        self.assertTrue(all(s['complete_current_state'] and not s['final'] for s in samples))


if __name__ == '__main__':
    unittest.main()
