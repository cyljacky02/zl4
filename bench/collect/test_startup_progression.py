"""Portable owned-startup protocol fixtures through the public OS seam."""
import json
import unittest

from creator_observer import (StartupObservation, StartupOS, StartupWait, Session,
                              SYSCALL, DETACH, SIGTRAP, STARTUP_STOP, STARTUP_KILL,
                              ObserverError, matched_observation)


def stopped(sig, event=0):
    return StartupWait(10, 'stop', sig, event)


class FixtureOS(StartupOS):
    def __init__(self):
        self.now = 100
        self.events = [(10, stopped(STARTUP_STOP), None),
                       (10, stopped(SIGTRAP, 4), None),
                       (10, stopped(SIGTRAP | 0x80), (1, 425, [0]*6)),
                       (10, stopped(SIGTRAP | 0x80), (2, -14, None)),
                       (10, stopped(SIGTRAP | 0x80), (1, 1, [20, 0, 1, 0, 0, 0])),
                       (10, stopped(SIGTRAP | 0x80), (2, 1, None))]
        self.calls = []
        self.current = None
        self.ack = b'R'
        self.tids = [10]

    def event_child(self, tid):
        return 11

    def monotonic_ns(self):
        self.now += 1
        return self.now

    def spawn(self, argv, fds, capture, evidence_dir, before_exec, stdout_fd, stderr_fd):
        self.calls.append(('spawn',))
        return Session(10, 21, fds, capture, evidence_dir), 20

    def wait_status(self, tid):
        self.calls.append(('wait', tid))
        if not self.events or self.events[0][0] != tid:
            return None
        tid, status, self.current = self.events.pop(0)
        return status

    def syscall(self, tid):
        return self.current

    def ptrace(self, request, tid, address=0, data=0):
        self.calls.append(('ptrace', request, tid))

    def signal(self, tid, sig):
        self.calls.append(('signal', tid, sig))

    def task_ids(self, pid):
        return self.tids

    def observe(self, pid, tid, fds):
        self.calls.append(('observe', tid))
        return {'identity': {'boot_id': 'b', 'procfs_ns': {'device': 1, 'inode': 2},
                             'tgid': pid, 'tid': tid, 'start_ticks': 7},
                'before_ns': self.monotonic_ns(), 'after_ns': self.monotonic_ns(),
                'user_ns': {'device': 3, 'inode': 4, 'retained_handle': True},
                'status': 'fixture', 'stat_before': 'fixture', 'stat_after': 'fixture'}

    def read_ack(self, gate):
        return self.ack

    def close(self, session):
        self.calls.append(('close',))


class StartupProgressionTests(unittest.TestCase):
    def test_normal_gate_progression_requires_explicit_registration_permission(self):
        os = FixtureOS()
        startup = StartupObservation.begin(['fixture'], expected_setups=1, adapter=os)
        self.assertEqual(startup.state, 'registration')
        startup.advance()
        self.assertEqual(os.calls, [('spawn',)])
        startup.permit_exec()
        for _ in range(100):
            old_waits = sum(c[0] == 'wait' for c in os.calls)
            startup.advance()
            self.assertLessEqual(sum(c[0] == 'wait' for c in os.calls) - old_waits, 1)
            if startup.state == 'ready':
                break
        self.assertEqual(startup.state, 'ready')
        self.assertTrue(startup.detached_all_workers)
        self.assertTrue(startup.capture['gate']['acknowledged'])
        session = startup.take_session()
        self.assertTrue(session.capture['complete'])
        self.assertEqual(session.capture['interventions'][-1]['kind'], 'detach-complete')
        with self.assertRaises(ValueError):
            startup.advance()
        with self.assertRaises(ValueError):
            startup.take_session()
        startup.close()
        self.assertNotIn(('close',), os.calls)
        attempt = session.capture['attempts'][0]
        pair = {'identity': attempt['identity'], 'sequence': 1,
                'begin_ns': 100, 'end_ns': os.now, 'return_raw': -14,
                'result': {'status': 'failure', 'errno': 14}}
        self.assertIsNotNone(matched_observation(session.capture, pair, 100, os.now))

    def drive(self, startup, until='ready'):
        for _ in range(200):
            startup.advance()
            if startup.state == until:
                return
        self.fail('startup did not reach ' + until)

    def begin(self, os, **kwargs):
        startup = StartupObservation.begin(['fixture'], expected_setups=1, adapter=os, **kwargs)
        self.addCleanup(startup.close)
        startup.permit_exec()
        return startup

    def assert_failed(self, startup, os, message):
        with self.assertRaisesRegex(ObserverError, message):
            self.drive(startup)
        self.assertEqual(startup.state, 'failed')
        self.assertFalse(startup.capture['complete'])
        self.assertNotIn(('close',), os.calls)  # failure turn never blocks to reap
        with self.assertRaises(ValueError):
            startup.take_session()

    def test_missing_setup_cannot_acknowledge_or_detach(self):
        os = FixtureOS()
        del os.events[2:4]
        startup = self.begin(os)
        self.assert_failed(startup, os, 'before declared creator setups')
        self.assertIn(('signal', 10, STARTUP_KILL), os.calls)
        self.assertFalse(startup.detached_all_workers)

    def test_unexpected_main_exit_retains_observed_status_without_rewaiting(self):
        os = FixtureOS()
        os.events = [(10, StartupWait(10, 'exit', returncode=125), None)]
        startup = self.begin(os)
        self.assert_failed(startup, os, 'exited before complete detach')
        self.assertEqual(startup.capture['interventions'][-1]['kind'], 'task-exit')
        self.assertNotIn(('signal', 10, STARTUP_KILL), os.calls)  # already reaped

    def test_signal_during_pending_setup_retracts_continuity(self):
        os = FixtureOS()
        os.events[3] = (10, stopped(15), None)
        startup = self.begin(os)
        self.assert_failed(startup, os, 'unexpected signal delivery')
        self.assertEqual(startup.capture['attempts'], [])
        self.assertIn(('signal', 10, STARTUP_KILL), os.calls)

    def test_deadline_expired_turn_never_waits_or_reads(self):
        os = FixtureOS()
        startup = self.begin(os, deadline_ns=200)
        os.now = 200
        self.assert_failed(startup, os, 'wait expired')
        self.assertFalse(any(c[0] in ('wait', 'observe') for c in os.calls))
        self.assertIn(('signal', 10, STARTUP_KILL), os.calls)

    def test_snapshot_crossing_deadline_does_not_resume_tracee(self):
        class SlowProcfs(FixtureOS):
            def observe(self, pid, tid, fds):
                result = super().observe(pid, tid, fds)
                self.now = 1000
                return result
        os = SlowProcfs()
        startup = self.begin(os, deadline_ns=1000)
        self.drive(startup, 'setup-observation')
        before = len(os.calls)
        self.assert_failed(startup, os, 'wait expired')
        self.assertNotIn(('ptrace', SYSCALL, 10), os.calls[before:])

    def test_gate_ack_wait_is_nonblocking_and_deadline_does_not_restart(self):
        os = FixtureOS()
        os.ack = None
        startup = self.begin(os, deadline_ns=1000)
        self.drive(startup, 'gate-ack')
        for _ in range(3):
            self.assertEqual(startup.advance(), 'gate-ack')
            self.assertTrue(startup.idle)
        self.assertFalse(startup.capture['complete'])
        os.now = 1000
        self.assert_failed(startup, os, 'wait expired')

    def test_wrong_ack_fails_after_detach(self):
        os = FixtureOS()
        os.ack = b''
        startup = self.begin(os)
        self.assert_failed(startup, os, 'missing creator gate acknowledgement')
        self.assertTrue(startup.detached_all_workers)
        self.assertFalse(startup.capture['gate']['acknowledged'])

    def test_complete_main_and_worker_inventory_precedes_every_detach(self):
        os = FixtureOS()
        os.tids = [10, 11]
        os.events = os.events[:2] + [
            (10, stopped(SIGTRAP, 3), None),
            (11, StartupWait(11, 'stop', STARTUP_STOP), None),
            (11, StartupWait(11, 'stop', SIGTRAP | 0x80), (1, 425, [0]*6)),
            (11, StartupWait(11, 'stop', SIGTRAP | 0x80), (2, -14, None)),
        ] + os.events[4:] + [(11, StartupWait(11, 'stop', STARTUP_STOP), None)]
        startup = self.begin(os)
        self.drive(startup, 'inventory')
        before = len(os.calls)
        startup.advance()
        self.assertEqual(os.calls[before:], [('observe', 10)])
        self.assertFalse(startup.capture['inventory_complete'])
        startup.advance()
        self.assertEqual([o['identity']['tid'] for o in startup.capture['startup_inventory']], [10, 11])
        self.assertFalse(any(c[:2] == ('ptrace', DETACH) for c in os.calls))
        self.drive(startup)
        self.assertTrue(startup.capture['inventory_complete'])
        observations = startup.capture['startup_inventory']
        for observation in observations:
            self.assertLess(observation['before_ns'], observation['after_ns'])
            self.assertEqual(observation['identity']['tgid'], 10)
        rows = startup.capture['interventions']
        last_read = max(r['sequence'] for r in rows if r['kind'] == 'parked-thread-read')
        first_detach = min(r['sequence'] for r in rows if r['kind'] == 'detach')
        self.assertLess(last_read, first_detach)
        self.assertFalse(startup.capture['gate']['proxy_bound'])

    def test_oversized_snapshot_and_transcript_fail_closed_without_truncation(self):
        class HugeSnapshot(FixtureOS):
            def observe(self, pid, tid, fds):
                result = super().observe(pid, tid, fds)
                result['status'] = 'x' * 60000
                return result
        os = HugeSnapshot()
        startup = self.begin(os)
        self.assert_failed(startup, os, 'item exceeds bound')
        self.assertFalse(startup.detached_all_workers)
        os = FixtureOS()
        os.events = os.events[:2] + [(10, stopped(SIGTRAP | 0x80), (1, 0, [0]*6))] * 33000
        startup = self.begin(os)
        with self.assertRaisesRegex(ObserverError, 'transcript exceeds bound'):
            for _ in range(33010):
                startup.advance()
        self.assertEqual(len(startup.capture['interventions']), 65536)
        self.assertFalse(startup.capture['complete'])

    def test_untracked_inventory_member_prevents_detach(self):
        os = FixtureOS()
        os.tids.append(11)
        startup = self.begin(os)
        self.assert_failed(startup, os, 'inventory disagrees')
        self.assertFalse(any(c[:2] == ('ptrace', DETACH) for c in os.calls))


class CreatorCaptureSize(unittest.TestCase):
    """The bytes a retained creator capture actually occupies.

    `bench/validation_b6.zig` reads `creator-observation.json` through a
    bounded window and refuses anything larger rather than judging a prefix.
    Its `measured_capture_bytes` and `measured_capture_bytes_64` constants are
    the two figures asserted below, produced here by the producer's own
    `StartupObservation` orchestration driven through its public `StartupOS`
    seam and serialized exactly as `capture.durable_json` writes it. They are
    measurements of that orchestration and not of a live host: the procfs
    texts come from this seam at plausible Linux sizes rather than from a
    running kernel, which is why the window is sized against the producer's
    own structural bounds as well as against these two numbers.
    """

    # /proc/<pid>/status on 6.x is roughly 1.3 KiB and /proc/<pid>/stat about
    # 330 bytes. `creator_observer._startup_text` bounds each at 8192.
    STATUS = '\n'.join('Field%02d:\t%s' % (i, '0' * 20) for i in range(45)) + '\n'
    STAT = '1234 (zl4) S 1 1234 1234 0 -1 4194560 ' + ' '.join(str(i) for i in range(45)) + '\n'

    class Seam(StartupOS):
        """One main thread, `workers` cloned worker threads, `setups` each."""

        def __init__(self, outer, workers, setups):
            self.outer, self.now, self.current, self.ack = outer, 100, None, b'R'
            self.tids = [10] + [11 + i for i in range(workers)]
            self.events = [(10, StartupWait(10, 'stop', STARTUP_STOP), None),
                           (10, StartupWait(10, 'stop', SIGTRAP, 4), None)]
            for index in range(workers):
                tid = 11 + index
                self.events.append((10, StartupWait(10, 'stop', SIGTRAP, 3), None))
                self.events.append((tid, StartupWait(tid, 'stop', STARTUP_STOP), None))
            for index in range(workers):
                tid = 11 + index
                for _ in range(setups):
                    self.events.append((tid, StartupWait(tid, 'stop', SIGTRAP | 0x80), (1, 425, [0] * 6)))
                    self.events.append((tid, StartupWait(tid, 'stop', SIGTRAP | 0x80), (2, 7, None)))
            # The gate acknowledgement, and then the group stop every thread
            # delivers before the parked inventory is taken. These are held
            # back until every setup has been observed, which is the order the
            # protocol itself enforces.
            self.later = [(10, StartupWait(10, 'stop', SIGTRAP | 0x80), (1, 1, [20, 0, 1, 0, 0, 0])),
                          (10, StartupWait(10, 'stop', SIGTRAP | 0x80), (2, 1, None))]
            self.later.extend((11 + i, StartupWait(11 + i, 'stop', STARTUP_STOP), None)
                              for i in range(workers))
            self.children = [11 + i for i in range(workers)]

        def event_child(self, tid):
            return self.children.pop(0)

        def monotonic_ns(self):
            self.now += 1
            return self.now

        def spawn(self, argv, fds, capture, evidence_dir, before_exec, stdout_fd, stderr_fd):
            return Session(10, 21, fds, capture, evidence_dir), 20

        def wait_status(self, tid):
            if self.events:
                for index, (owner, status, current) in enumerate(self.events):
                    if owner == tid:
                        self.events.pop(index)
                        self.current = current
                        return status
                return None
            if not self.later or self.later[0][0] != tid:
                return None
            _, status, self.current = self.later.pop(0)
            return status

        def syscall(self, tid):
            return self.current

        def ptrace(self, request, tid, address=0, data=0):
            pass

        def signal(self, tid, sig):
            pass

        def task_ids(self, pid):
            return self.tids

        def observe(self, pid, tid, fds):
            return {'identity': {'boot_id': '5f1b6c2e-0000-4000-8000-000000000001',
                                 'procfs_ns': {'device': 4, 'inode': 4026531836},
                                 'tgid': pid, 'tid': tid, 'start_ticks': 5551234},
                    'before_ns': self.monotonic_ns(), 'after_ns': self.monotonic_ns(),
                    'user_ns': {'device': 4, 'inode': 4026531837, 'retained_handle': True},
                    'status': self.outer.STATUS, 'stat_before': self.outer.STAT,
                    'stat_after': self.outer.STAT}

        def read_ack(self, gate):
            return self.ack

        def close(self, session):
            session.close()

    def retained_bytes(self, workers, setups):
        seam = self.Seam(self, workers, setups)
        startup = StartupObservation.begin(['fixture'], expected_setups=workers * setups,
                                           adapter=seam)
        self.addCleanup(startup.close)
        startup.permit_exec()
        for _ in range(40000):
            if startup.advance() == 'ready':
                break
        self.assertEqual(startup.state, 'ready')
        capture = startup.take_session().capture
        self.assertTrue(capture['inventory_complete'])
        # Exactly the bytes `capture.durable_json` writes for this document.
        return len((json.dumps(capture, sort_keys=True, indent=2) + '\n').encode('utf-8'))

    def test_the_two_figures_validation_b6_zig_sizes_its_window_against(self):
        # `measured_capture_bytes`: the one-worker proxy the contract's fixed
        # validation profile declares.
        self.assertEqual(self.retained_bytes(1, 1), 15667)
        # `measured_capture_bytes_64`: the same shape at 64 workers, still an
        # order of magnitude inside the verifier's 1 MiB window.
        self.assertEqual(self.retained_bytes(64, 1), 592923)


if __name__ == '__main__':
    unittest.main()
