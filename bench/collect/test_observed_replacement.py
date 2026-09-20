"""Public broker + actual StartupObservation progression, portable OS fixtures."""
import json
import os
from pathlib import Path
import signal
import sys
import struct
import tempfile
import time
import unittest
from types import SimpleNamespace

from creator_observer import StartupObservation, Session, StartupWait, SIGTRAP, STARTUP_STOP
from replacement_launcher import ReplacementLauncher, LauncherError, MAX_FRAME
from test_replacement_launcher import Envelope, LogicalOS, LogicalRuntime, KILL
from test_startup_progression import FixtureOS, stopped


class ObservedOS(LogicalOS):
    def __init__(self):
        super().__init__()
        self.trace = FixtureOS()
        self.trace.monotonic_ns = time.monotonic_ns
        self.trace.tids = [10, 11]
        self.trace.events = self.trace.events[:2] + [
            (10, stopped(SIGTRAP, 3), None),
            (11, StartupWait(11, 'stop', STARTUP_STOP), None),
            (11, StartupWait(11, 'stop', SIGTRAP | 0x80), (1, 425, [0]*6)),
            (11, StartupWait(11, 'stop', SIGTRAP | 0x80), (2, -14, None)),
        ] + self.trace.events[4:] + [(11, StartupWait(11, 'stop', STARTUP_STOP), None)]
        self.startup = None
        self.read_fd = None
        self.large = False
        self.delay = 0

    def start_observation(self, request, out, err, deadline):
        def spawn(argv, fds, capture, directory, before, stdout, stderr):
            self.read_fd, write_fd = os.pipe()
            return Session(10, write_fd, fds, capture, directory), 20
        self.trace.spawn = spawn
        observe = self.trace.observe
        def snapshot(pid, tid, fds):
            result = observe(pid, tid, fds)
            if self.large:
                result['status'] = 'x' * 18000
            if self.delay:
                time.sleep(self.delay)
            return result
        self.trace.observe = snapshot
        self.startup = StartupObservation.begin(request['launch_observed'],
            expected_setups=request['expected_setups'], deadline_ns=deadline,
            evidence_dir=request['evidence_dir'], adapter=self.trace)
        return self.startup

    def poll_child(self, pid):
        assert pid == 10
        assert self.startup.state == 'transferred', 'competing startup waiter'
        self.waited.append(pid)
        return self.code

    def signal_child(self, pid, sig):
        assert pid == 10
        self.child_signals.append(sig)
        self.code = -sig

    def close_old(self, fd):
        super().close_old(fd)
        if self.read_fd is not None:
            os.close(self.read_fd)


class ObservedReplacementTests(unittest.TestCase):
    def launch_fixture(self, adapter=None, budget=5):
        envelope = Envelope(budget)
        runtime = LogicalRuntime(adapter or ObservedOS())
        launcher = ReplacementLauncher('.', envelope, SimpleNamespace(envelope=envelope),
                                       old_pid=123, runtime=runtime)
        self.addCleanup(runtime.join)
        self.addCleanup(launcher.close)
        return launcher, runtime, envelope

    def launch(self, launcher, directory, register=lambda pid: None, ready=lambda p: None):
        return launcher.launch_observed([str(Path(sys.executable).resolve())],
            expected_setups=1, evidence_dir=str(Path(directory).resolve()), cpu=0,
            on_spawn=register, on_ready=ready)

    def test_real_progression_chunked_inventory_registration_and_explicit_release(self):
        adapter = ObservedOS()
        adapter.large = True
        launcher, runtime, _ = self.launch_fixture(adapter)
        with tempfile.TemporaryDirectory() as directory:
            def register(pid):
                self.assertEqual(pid, 10)
                self.assertEqual(adapter.startup.state, 'registration')
                self.assertFalse(any(c[0] == 'wait' for c in adapter.trace.calls))
            def bind(remote):
                self.assertTrue(remote.capture['complete'])
                self.assertEqual([o['identity']['tid'] for o in remote.capture['startup_inventory']], [10, 11])
                self.assertGreater(len(json.dumps(remote.capture)), MAX_FRAME)
                self.assertFalse(remote.capture['gate']['proxy_bound'])
                # Callback may use IPC: it is outside launch serialization.
                self.assertIsNone(remote.poll())
                self.assertEqual(remote.authority_observation['old_pid'], 123)
            remote = self.launch(launcher, directory, register, bind)
            self.assertNotIn('release', remote.capture['gate'])
            remote.release()
            self.assertEqual(os.read(adapter.read_fd, 1), b'G')
            with self.assertRaisesRegex(ValueError, 'not bound'):
                remote.wait_gate_released(.01)
            self.assertEqual(set(adapter.waited), {10})

    def test_startup_turns_and_blocked_capture_download_do_not_disarm_hard_stop(self):
        adapter = ObservedOS()
        adapter.delay = .02
        launcher, runtime, _ = self.launch_fixture(adapter)
        launcher.begin_recovery(123, .03, 3)
        with tempfile.TemporaryDirectory() as directory:
            remote = self.launch(launcher, directory)
            self.assertEqual([a[0] for a in adapter.actions], [signal.SIGTERM, KILL])
            self.assertTrue(remote.capture['inventory_complete'])

    def test_exec_and_setup_are_not_ready_without_actual_all_worker_ack(self):
        adapter = ObservedOS()
        adapter.trace.ack = None
        launcher, runtime, _ = self.launch_fixture(adapter, budget=.6)
        launcher.begin_recovery(123, .1, .4)
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(LauncherError):
                self.launch(launcher, directory, ready=lambda p: self.fail('ready without gate ACK'))
        runtime.join()
        self.assertTrue(adapter.startup.detached_all_workers)
        self.assertFalse(adapter.startup.capture['complete'])
        self.assertEqual(adapter.waited, [])
        self.assertEqual([a[0] for a in adapter.actions], [signal.SIGTERM, KILL])

    def test_archive_callback_stall_expiry_and_envelope_cannot_renew(self):
        launcher, runtime, envelope = self.launch_fixture(budget=1)
        launcher.begin_recovery(123, .3, .5)
        def archive(remote):
            time.sleep(.55)
            self.assertEqual([a[0] for a in runtime.os.actions], [signal.SIGTERM, KILL])
            self.assertIn(KILL, runtime.os.child_signals)
            object.__setattr__(envelope, 'deadline_ns', envelope.deadline_ns + 1_000_000_000)
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(LauncherError, 'envelope changed'):
                self.launch(launcher, directory, ready=archive)
            with self.assertRaisesRegex(LauncherError, 'closed'):
                self.launch(launcher, directory)

    def test_failed_setup_never_downloads_or_competes_for_waits(self):
        adapter = ObservedOS()
        adapter.trace.events[5] = (11, StartupWait(11, 'exit', returncode=1), None)
        launcher, runtime, _ = self.launch_fixture(adapter)
        launcher.begin_recovery(123, .1, .5)
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(LauncherError):
                self.launch(launcher, directory, ready=lambda p: self.fail('ready after failed setup'))
        runtime.join()
        self.assertEqual(adapter.waited, [])
        self.assertEqual([a[0] for a in adapter.actions], [signal.SIGTERM, KILL])

    def test_capture_part_backpressure_keeps_action_deadline_independent(self):
        launcher, runtime, _ = self.launch_fixture()
        original = runtime.transport.send
        blocked_until = None
        def delayed(data):
            nonlocal blocked_until
            if blocked_until is None and b'"collection"' in data:
                blocked_until = time.monotonic() + .15
            if blocked_until is not None and time.monotonic() < blocked_until:
                raise BlockingIOError()
            return original(data)
        runtime.transport.send = delayed
        launcher.begin_recovery(123, .15, 3)
        with tempfile.TemporaryDirectory() as directory:
            remote = self.launch(launcher, directory)
        self.assertIsNotNone(blocked_until)
        self.assertTrue(remote.capture['complete'])
        self.assertEqual([a[0] for a in runtime.os.actions], [signal.SIGTERM, KILL])

    def test_malformed_and_truncated_capture_fail_closed(self):
        for fault in ('index', 'count', 'truncated', 'inventory'):
            with self.subTest(fault=fault):
                launcher, runtime, _ = self.launch_fixture(budget=2)
                original = runtime.transport.send
                changed = False
                def corrupt(data):
                    nonlocal changed
                    if not changed and len(data) >= 4:
                        value = json.loads(bytes(data[4:]))
                        if fault == 'count' and 'counts' in value:
                            value['counts']['interventions'] = 65537
                        elif fault == 'inventory' and value.get('collection') == 'startup_inventory':
                            value['item']['identity']['tgid'] = 999
                        elif fault in ('index', 'truncated') and 'collection' in value:
                            if fault == 'truncated':
                                runtime.transport.sock.close()
                                raise OSError('injected truncated download')
                            value['index'] += 1
                        else:
                            return original(data)
                        changed = True
                        payload = json.dumps(value, separators=(',', ':')).encode()
                        runtime.transport.sock.sendall(struct.pack('!I', len(payload)) + payload)
                        return len(data)
                    return original(data)
                runtime.transport.send = corrupt
                launcher.begin_recovery(123, .3, 1)
                with tempfile.TemporaryDirectory() as directory:
                    with self.assertRaises(LauncherError):
                        self.launch(launcher, directory, ready=lambda p: self.fail('malformed capture admitted'))
                launcher.close()
                runtime.join()
                self.assertEqual([a[0] for a in runtime.os.actions], [signal.SIGTERM, KILL])

    def test_release_requires_actual_matching_publication_not_sent_byte(self):
        launcher, runtime, _ = self.launch_fixture()
        with tempfile.TemporaryDirectory() as directory:
            remote = self.launch(launcher, directory)
            first = {'schema': 'zl4-creator-gate', 'version': 1, 'run_id': 'r',
                     'pid': 10, 'tid': 10, 'workers': 1, 'gate_fd': 20,
                     'sequence': 1, 'phase': 'armed', 'error_name': None, 'monotonic_ns': 1}
            second = dict(first, sequence=2, phase='workers_ready', monotonic_ns=2)
            rows = [first, second]
            path = Path(directory) / 'creator-gate.jsonl'
            path.write_text(''.join(json.dumps(r) + '\n' for r in rows))
            remote.capture['gate'].update(proxy_bound=True, startup_rows=rows)
            remote.release()
            with self.assertRaises(TimeoutError):
                remote.wait_gate_released(.02)
            released = dict(first, sequence=3, phase='released', monotonic_ns=time.monotonic_ns())
            path.write_text(''.join(json.dumps(r) + '\n' for r in rows + [released]))
            self.assertEqual(remote.wait_gate_released(), released)


if __name__ == '__main__':
    unittest.main()
