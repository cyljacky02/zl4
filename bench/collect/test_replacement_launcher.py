"""Owned launcher/server seams. Logical OS simulations are not containment proof."""
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
from types import SimpleNamespace

from attempt_runtime import AttemptEnvelope
from replacement_launcher import ReplacementLauncher, LauncherError, serve_replacements, NativeBrokerOS, MAX_FRAME

KILL = getattr(signal, 'SIGKILL', 9)


class NativeSpawnFailureTests(unittest.TestCase):
    def test_fork_failure_closes_both_untransferred_gate_endpoints(self):
        pair = socket.socketpair()
        self.addCleanup(pair[0].close)
        self.addCleanup(pair[1].close)
        with mock.patch('replacement_launcher.socket.socketpair', return_value=pair), \
             mock.patch('replacement_launcher.os.fork', create=True, side_effect=OSError('fork unavailable')):
            with self.assertRaisesRegex(OSError, 'fork unavailable'):
                NativeBrokerOS().spawn([sys.executable], 1, 2, time.monotonic_ns() + 1_000_000_000)
        self.assertEqual([end.fileno() for end in pair], [-1, -1])


def send(channel, value):
    payload = json.dumps(value).encode()
    channel.sendall(struct.pack('!I', len(payload)) + payload)


def receive(channel):
    def exact(n):
        value = b''
        while len(value) < n:
            part = channel.recv(n - len(value))
            if not part:
                raise EOFError('closed')
            value += part
        return value
    size, = struct.unpack('!I', exact(4))
    return json.loads(exact(size))


class Envelope(AttemptEnvelope):
    """Logical envelope only; no independent native authority."""
    def __init__(self, budget=2):
        object.__setattr__(self, 'start_ns', time.monotonic_ns())
        object.__setattr__(self, 'deadline_ns', self.start_ns + int(budget * 1e9))
        object.__setattr__(self, 'pid', os.getpid())

    def check(self):
        pass


class SocketIO:
    """Fault injection at socket syscalls, never at broker framing internals."""
    def __init__(self, sock):
        self.sock = sock
        self.block = False
        self.fragment = None
        self.allowance = None

    def send(self, data):
        if self.block or self.allowance == 0:
            raise BlockingIOError()
        if self.allowance is not None:
            data = data[:self.allowance]
        count = self.sock.send(data if self.fragment is None else data[:self.fragment])
        if self.allowance is not None:
            self.allowance -= count
        return count

    def __getattr__(self, name):
        return getattr(self.sock, name)


class LogicalOS:
    """Controlled pidfd/child observations; waits only the replacement identity."""
    now = staticmethod(time.monotonic_ns)
    wait = staticmethod(time.sleep)

    def __init__(self):
        self.actions = []
        self.dead = False
        self.errno = None
        self.code = None
        self.executed = threading.Event()
        self.waited = []
        self.child_signals = []
        self.threads = []

    def old_exited(self, fd):
        assert fd == 'pinned-old'
        return self.dead

    def signal_old(self, fd, sig):
        assert fd == 'pinned-old'
        self.actions.append((sig, self.now()))
        if self.errno:
            raise PermissionError(self.errno, 'denied')

    def close_old(self, fd):
        assert fd == 'pinned-old'

    def spawn(self, argv, out, err, deadline):
        gate, child = socket.socketpair()
        def execute():
            try:
                child.settimeout(2)
                if receive(child) == {'exec': True}:
                    self.executed.set()
            except (EOFError, OSError):
                pass
            finally:
                child.close()
        thread = threading.Thread(target=execute)
        thread.start()
        self.threads.append(thread)
        return 456, gate

    def poll_child(self, pid):
        assert pid == 456, 'old process must never be reaped'
        self.waited.append(pid)
        return self.code

    def signal_child(self, pid, sig):
        assert pid == 456
        self.child_signals.append(sig)
        self.code = -sig


class LogicalRuntime:
    """Complete constructor transport/process adapter using the production loop."""
    def __init__(self, os_adapter=None, startup_bytes=None):
        self.os = os_adapter or LogicalOS()
        self.startup_bytes = startup_bytes
        self.failures = []
        self.thread = None
        self.prearm_failure = False

    def open(self, output, envelope, scope, old_pid):
        envelope.check()
        if scope.envelope is not envelope:
            raise LauncherError('foreign scope')
        if self.prearm_failure or self.os.dead:
            raise ProcessLookupError('old exited')
        if old_pid != 123:
            raise LauncherError('unrecognized old identity')
        parent, server = socket.socketpair()
        self.transport = SocketIO(server)
        self.transport.allowance = self.startup_bytes
        def run():
            try:
                serve_replacements(self.transport, -1, -1, envelope.start_ns,
                    envelope.deadline_ns, old_pid, 'pinned-old', adapter=self.os)
            except BaseException as exc:
                self.failures.append(exc)
        self.thread = threading.Thread(target=run)
        self.thread.start()
        process = SimpleNamespace(pid=789, poll=lambda: None if self.thread.is_alive() else 0,
                                  kill=server.close)
        return parent, process, ['/logical-broker']

    def join(self):
        self.thread.join(3)
        assert not self.thread.is_alive(), 'server exceeded immutable envelope'
        for thread in self.os.threads:
            thread.join(2)
            assert not thread.is_alive()
        assert not self.failures, self.failures


class PublicSeamTests(unittest.TestCase):
    def launcher(self, budget=2):
        envelope = Envelope(budget)
        runtime = LogicalRuntime()
        launcher = ReplacementLauncher('.', envelope, SimpleNamespace(envelope=envelope),
                                       old_pid=123, runtime=runtime)
        self.addCleanup(runtime.join)
        self.addCleanup(launcher.close)
        return launcher, runtime, envelope

    def peer(self, exercise, budget=1):
        runtime = LogicalRuntime()
        envelope = Envelope(budget)
        channel, _, _ = runtime.open('.', envelope, SimpleNamespace(envelope=envelope), 123)
        channel.settimeout(2)
        try:
            self.assertEqual(receive(channel), {'ready': True})
            exercise(channel, runtime, envelope)
        finally:
            channel.close()
            runtime.join()
        return runtime.os.actions

    def begin(self, channel, hard=40_000_000, recovery=200_000_000):
        send(channel, {'begin': 123, 'hard_stop_ns': hard, 'recovery_ns': recovery})
        return receive(channel)['recovery']

    def test_partial_input_cannot_suspend_action(self):
        def exercise(channel, runtime, envelope):
            begun = self.begin(channel)
            payload = b'{"recovery_observation":true}'
            channel.sendall(struct.pack('!I', len(payload)) + payload[:3])
            time.sleep(.1)
            self.assertEqual([a[0] for a in runtime.os.actions], [signal.SIGTERM, KILL])
            channel.sendall(payload[3:])
            seen = receive(channel)['recovery']
            self.assertGreaterEqual(seen['kill_attempt_ns'], begun['hard_stop_deadline_ns'])
            self.assertLess(seen['kill_attempt_ns'] - begun['hard_stop_deadline_ns'], 100_000_000)
            self.assertIsNone(seen['old_exit_observed_ns'])
        self.peer(exercise)

    def test_backpressured_and_fragmented_reply_cannot_suspend_action(self):
        def exercise(channel, runtime, envelope):
            runtime.transport.block = True
            send(channel, {'begin': 123, 'hard_stop_ns': 40_000_000, 'recovery_ns': 200_000_000})
            time.sleep(.12)
            self.assertEqual([a[0] for a in runtime.os.actions], [signal.SIGTERM, KILL])
            runtime.transport.fragment = 7
            runtime.transport.block = False
            self.assertIsNone(receive(channel)['recovery']['kill_attempt_ns'])
            send(channel, {'recovery_observation': True})
            self.assertIsNotNone(receive(channel)['recovery']['kill_attempt_ns'])
        self.peer(exercise)

    def test_malformed_ipc_does_not_disarm_action(self):
        payloads = [struct.pack('!I', MAX_FRAME), b'[' * 2000 + b'0' + b']' * 2000,
                    b'{"poll":true,"poll":false}', b'[]', b'{']
        for index, payload in enumerate(payloads):
            with self.subTest(index=index):
                def exercise(channel, runtime, envelope):
                    self.begin(channel)
                    channel.sendall(payload if index == 0 else struct.pack('!I', len(payload)) + payload)
                    with self.assertRaises((EOFError, OSError)):
                        receive(channel)
                actions = self.peer(exercise)
                self.assertEqual([a[0] for a in actions], [signal.SIGTERM, KILL])

    def test_disconnect_and_deadline_cap(self):
        for capped in (False, True):
            with self.subTest(capped=capped):
                def exercise(channel, runtime, envelope):
                    value = self.begin(channel, 2_000_000_000, 3_000_000_000) if capped else self.begin(channel)
                    if capped:
                        self.assertEqual(value['hard_stop_deadline_ns'], envelope.deadline_ns)
                        self.assertEqual(value['recovery_deadline_ns'], envelope.deadline_ns)
                    channel.close()
                actions = self.peer(exercise, .15 if capped else 1)
                self.assertEqual([a[0] for a in actions], [signal.SIGTERM, KILL])

    def test_old_exit_observed_without_reaping_or_killing(self):
        launcher, runtime, _ = self.launcher()
        launcher.begin_recovery(123, .08, .3)
        runtime.os.dead = True
        time.sleep(.1)
        seen = launcher.recovery_observation()
        self.assertIsNotNone(seen['old_exit_observed_ns'])
        self.assertIsNone(seen['kill_attempt_ns'])
        self.assertEqual(runtime.os.waited, [])
        self.assertEqual([a[0] for a in runtime.os.actions], [signal.SIGTERM])

    def test_signal_errno_remains_raw_observation(self):
        launcher, runtime, _ = self.launcher()
        runtime.os.errno = 1
        launcher.begin_recovery(123, .02, .3)
        time.sleep(.06)
        value = launcher.recovery_observation()
        self.assertEqual((value['term_errno'], value['kill_errno']), (1, 1))
        self.assertIsNone(value['old_exit_observed_ns'])

    def test_foreign_identity_and_repeated_begin_rejected_by_server(self):
        for foreign in (False, True):
            with self.subTest(foreign=foreign):
                def exercise(channel, runtime, envelope):
                    if not foreign:
                        self.begin(channel)
                    send(channel, {'begin': 124 if foreign else 123,
                                   'hard_stop_ns': 20_000_000, 'recovery_ns': 100_000_000})
                    with self.assertRaises((EOFError, OSError)):
                        receive(channel)
                actions = self.peer(exercise)
                self.assertEqual([a[0] for a in actions], [] if foreign else [signal.SIGTERM, KILL])

    def test_bad_inputs_rejected_on_complete_launcher(self):
        launcher, runtime, _ = self.launcher()
        with self.assertRaisesRegex(LauncherError, 'prearmed'):
            launcher.begin_recovery(124, 15, 30)
        for hard, recovery in ((0, 30), (30, 15), (True, 30), (float('nan'), 30), (15, float('inf'))):
            with self.assertRaises(LauncherError):
                launcher.begin_recovery(123, hard, recovery)
        self.assertEqual(runtime.os.actions, [])
        launcher.begin_recovery(123, .03, .2)
        with self.assertRaisesRegex(LauncherError, 'already begun'):
            launcher.begin_recovery(123, .03, .2)

    def test_registration_hold_actions_and_exclusive_child_waits(self):
        launcher, runtime, _ = self.launcher()
        launcher.begin_recovery(123, .03, .5)
        def register(pid):
            self.assertEqual(pid, 456)
            self.assertFalse(runtime.os.executed.is_set())
            time.sleep(.08)
            self.assertEqual([a[0] for a in runtime.os.actions], [signal.SIGTERM, KILL])
            self.assertFalse(runtime.os.executed.is_set())
        process = launcher.launch([str(Path(sys.executable).resolve())], on_spawn=register)
        self.assertTrue(runtime.os.executed.is_set())
        runtime.os.code = 7
        self.assertEqual(process.wait(timeout=.2), 7)
        self.assertEqual(process.poll(), 7)
        self.assertEqual(set(runtime.os.waited), {456})
        with self.assertRaises(LauncherError):
            launcher.launch([sys.executable], on_spawn=register)

    def test_callback_failure_never_releases_exec(self):
        launcher, runtime, _ = self.launcher()
        def refuse(pid):
            raise ValueError('registration refused')
        with self.assertRaises(ValueError):
            launcher.launch([str(Path(sys.executable).resolve())], on_spawn=refuse)
        launcher.close()
        self.assertFalse(runtime.os.executed.is_set())
        self.assertIn(signal.SIGTERM, runtime.os.child_signals)

    def test_callback_cannot_renew_immutable_budget(self):
        launcher, runtime, envelope = self.launcher()
        def renew(pid):
            object.__setattr__(envelope, 'deadline_ns', envelope.deadline_ns + 1_000_000_000)
        with self.assertRaisesRegex(LauncherError, 'envelope changed'):
            launcher.launch([str(Path(sys.executable).resolve())], on_spawn=renew)
        self.assertFalse(runtime.os.executed.is_set())

    def test_remote_wait_bounds_partial_response_and_poisoned_connection(self):
        launcher, runtime, _ = self.launcher()
        process = launcher.launch([str(Path(sys.executable).resolve())], on_spawn=lambda pid: None)
        runtime.transport.allowance = 5
        with self.assertRaises(subprocess.TimeoutExpired):
            process.wait(timeout=.03)
        self.assertEqual(runtime.transport.allowance, 0)
        with self.assertRaisesRegex(LauncherError, 'closed'):
            launcher.recovery_observation()

    def test_partial_startup_response_has_absolute_bound(self):
        envelope = Envelope(.05)
        runtime = LogicalRuntime(startup_bytes=5)
        with self.assertRaisesRegex(LauncherError, 'deadline expired'):
            ReplacementLauncher('.', envelope, SimpleNamespace(envelope=envelope),
                                old_pid=123, runtime=runtime)
        runtime.join()
        self.assertEqual(runtime.transport.allowance, 0)

    def test_parked_child_expires_while_callback_is_held(self):
        launcher, runtime, _ = self.launcher(.12)
        def hold(pid):
            time.sleep(.16)
            self.assertFalse(runtime.os.executed.is_set())
        with self.assertRaisesRegex(LauncherError, 'deadline expired'):
            launcher.launch([str(Path(sys.executable).resolve())], on_spawn=hold)
        self.assertIn(KILL, runtime.os.child_signals)

    def test_bounded_close_does_not_cancel_later_hard_stop(self):
        launcher, runtime, _ = self.launcher()
        launcher.begin_recovery(123, .7, 1)
        started = time.monotonic()
        launcher.close()
        self.assertLess(time.monotonic() - started, .65)
        runtime.join()
        self.assertEqual([a[0] for a in runtime.os.actions], [signal.SIGTERM, KILL])

    def test_prearming_failure_precedes_output(self):
        runtime = LogicalRuntime()
        runtime.prearm_failure = True
        envelope = Envelope()
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ProcessLookupError):
                ReplacementLauncher(directory, envelope, SimpleNamespace(envelope=envelope), old_pid=123, runtime=runtime)
            self.assertEqual(list(Path(directory).iterdir()), [])
            self.assertIsNone(runtime.thread)

    def test_native_prearm_syscall_failure_precedes_logs_and_spawn(self):
        envelope = Envelope()
        def unexpected_spawn(*args, **kwargs):
            self.fail('spawn reached after pidfd failure')
        scope = SimpleNamespace(envelope=envelope, spawn=unexpected_spawn)
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(sys, 'platform', 'linux'), \
                mock.patch.object(os, 'pidfd_open', create=True,
                                  side_effect=ProcessLookupError('old exited')):
            with self.assertRaises(ProcessLookupError):
                ReplacementLauncher(directory, envelope, scope, old_pid=123)
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_native_multithreaded_admission_refused(self):
        release = threading.Event()
        thread = threading.Thread(target=release.wait)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as directory:
                with self.assertRaisesRegex(LauncherError, 'single-threaded'):
                    ReplacementLauncher(directory, Envelope(), None)
                self.assertEqual(list(Path(directory).iterdir()), [])
        finally:
            release.set()
            thread.join()


class NativeBrokerTests(unittest.TestCase):
    def test_parked_registration_threaded_launch_reap_and_abort(self):
        from attempt_runtime import run_contained
        helper = os.environ.get('ZL4_CONTAINMENT_HELPER')
        cgroup = os.environ.get('ZL4_REPLACEMENT_LAUNCHER_CGROUP')
        if sys.platform != 'linux' or not helper or not cgroup:
            self.skipTest('requires Linux helper and explicitly authorized fresh domain: ZL4_REPLACEMENT_LAUNCHER_CGROUP')
        script = r'''
import os, sys, tempfile, threading, time, signal, subprocess
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from attempt_runtime import AttemptEnvelope
from producer_scope import ProducerScope
from replacement_launcher import ReplacementLauncher, LauncherError
budget = 10_000_000_000
e = AttemptEnvelope.inherit(sys.argv[2], budget)
s = ProducerScope(e)
def spawn(argv, *, before_exec, **kwargs):
    return subprocess.Popen(argv, preexec_fn=before_exec, **kwargs)
with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    first = root / 'first'; first.mkdir()
    second = root / 'second'; second.mkdir()
    olds = [s.spawn([sys.executable, '-c', 'import time; time.sleep(8)'], spawn) for _ in range(2)]
    for old in olds:
        os.kill(old.pid, signal.SIGSTOP)
    launcher = ReplacementLauncher(first, e, s, old_pid=olds[0].pid)
    rejected = ReplacementLauncher(second, e, s, old_pid=olds[1].pid)
    begun = launcher.begin_recovery(olds[0].pid, .1, 2)
    rejected.begin_recovery(olds[1].pid, .1, 2)
    assert begun['term_errno'] == 0
    marker = root / 'executed'
    command = [sys.executable, '-c', 'import sys; from pathlib import Path; Path(sys.argv[1]).touch(); print("flushed", flush=True); print("error", file=sys.stderr, flush=True)', str(marker)]
    seen = []
    failures = []
    def register(pid):
        assert pid > 0 and pid != launcher.pid
        assert not marker.exists()
        assert str(pid) in (s.path / 'cgroup.procs').read_text().splitlines()
        seen.append(pid)
        time.sleep(.2)
        assert olds[0].wait(timeout=.5) == -signal.SIGKILL
        assert not marker.exists()
    def recovery():
        try:
            p = launcher.launch(command, on_spawn=register)
            assert p.pid == seen[0]
            assert p.wait(timeout=2) == 0
            assert p.poll() == 0 and p.returncode == 0
            observed = launcher.recovery_observation()
            assert observed['kill_attempt_ns'] >= observed['hard_stop_deadline_ns']
            assert observed['old_exit_observed_ns'] is not None
            try:
                os.waitpid(p.pid, os.WNOHANG)
                raise AssertionError('collector owned broker child')
            except ChildProcessError:
                pass
            try:
                launcher.launch(command, on_spawn=register)
                raise AssertionError('second launch admitted')
            except LauncherError:
                pass
        except BaseException as exc:
            failures.append(exc)
    thread = threading.Thread(target=recovery)
    thread.start(); thread.join(timeout=3)
    assert not thread.is_alive() and not failures, failures
    assert marker.exists()
    assert (first / 'replacement.stdout').read_text() == 'flushed\n'
    assert (first / 'replacement.stderr').read_text() == 'error\n'
    marker.unlink()
    def refuse(pid):
        assert not marker.exists()
        raise ValueError('registration refused')
    try:
        rejected.launch(command, on_spawn=refuse)
        raise AssertionError('callback failure ignored')
    except ValueError:
        pass
    rejected.close(); launcher.close()
    for old in olds:
        old.wait(timeout=1)
    assert not marker.exists()
    receipt = s.quiesce(time.monotonic_ns() + 1_000_000_000)
    s.validate(receipt)
e.check(); s.close(); e.close()
'''
        observation = run_contained(Path(helper), Path(cgroup), 10_000_000_000,
            [sys.executable, '-c', script, str(Path(__file__).parent.resolve()), cgroup], handoff=True)
        self.assertEqual(observation.outcome, 'natural')


if __name__ == '__main__':
    unittest.main()
