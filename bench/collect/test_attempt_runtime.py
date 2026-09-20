"""Standalone helper correctness, never Issue 77 validation rows."""
import json
import os
from pathlib import Path
import sys
import subprocess
import tempfile
import time
import unittest
from contextlib import ExitStack
from unittest.mock import Mock, patch

import attempt_runtime

from attempt_runtime import parse_observation, run_contained


class ObservationTests(unittest.TestCase):
    def test_failed_kill_request_is_not_absence_of_an_attempt(self):
        value = parse_observation(b'{"version":1,"start_ns":10,"deadline_ns":30,"outcome":"deadline","kill_attempted":true,"kill_requested":false,"kill_failed":true,"subtree_empty":false,"target_status":null}\n', 2)
        self.assertTrue(value.kill_attempted)
        self.assertTrue(value.kill_failed)
        self.assertFalse(value.kill_requested)
        self.assertFalse(value.subtree_empty)

    def test_pipe_observation_is_not_a_durable_witness(self):
        value = parse_observation(b'{"version":1,"start_ns":10,"deadline_ns":30,"outcome":"natural","kill_attempted":false,"kill_requested":false,"kill_failed":false,"subtree_empty":true,"target_status":0}\n', 0)
        self.assertEqual(value.outcome, "natural")
        self.assertFalse(value.durable_final_witness)
        with self.assertRaises(ValueError):
            parse_observation(b'{"subtree_empty":true}', 0)

    def test_rejects_contradictory_or_ambiguous_native_observations(self):
        valid = {"version": 1, "start_ns": 10, "deadline_ns": 30, "outcome": "natural", "kill_attempted": False, "kill_requested": False, "kill_failed": False, "subtree_empty": True, "target_status": 0}
        for changes in ({"subtree_empty": False}, {"kill_requested": True}, {"target_status": None}, {"deadline_ns": 10}, {"start_ns": True}, {"version": True}, {"extra": 1}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                parse_observation(json.dumps(valid | changes).encode() + b"\n", 0)
        with self.assertRaises(ValueError):
            parse_observation(json.dumps(valid).encode() + b"\n", 2)
        with self.assertRaises(ValueError):
            parse_observation(b'{"version":1,"version":1}\n', 2)
        with self.assertRaises(ValueError):
            parse_observation(b" " * 513 + b"\n", 2)


class BoundedLaunchTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        directory = self.stack.enter_context(tempfile.TemporaryDirectory())
        self.helper = Path(directory) / 'helper'
        self.helper.write_bytes(b'\x7fELF')
        self.now = 0
        self.process = Mock()
        self.process.poll.return_value = None
        self.process.stdout.fileno.return_value = 42
        self.process.stdout.read.side_effect = AssertionError('blocking read forbidden')
        self.process.wait.side_effect = AssertionError('wait forbidden')
        self.process.__enter__ = Mock(return_value=self.process)
        self.process.__exit__ = Mock(side_effect=AssertionError('implicit wait forbidden'))
        self.selector = Mock()
        self.selector.__enter__ = Mock(return_value=self.selector)
        self.selector.__exit__ = Mock(return_value=False)
        self.selector.select.side_effect = self.advance
        self.stack.enter_context(patch.object(attempt_runtime.sys, 'platform', 'linux'))
        self.stack.enter_context(patch.object(attempt_runtime.os, 'access', return_value=True))
        self.stack.enter_context(patch.object(attempt_runtime.subprocess, 'Popen', return_value=self.process))
        self.stack.enter_context(patch.object(attempt_runtime.time, 'monotonic_ns', side_effect=lambda: self.now))
        self.stack.enter_context(patch('selectors.DefaultSelector', return_value=self.selector))
        self.stack.enter_context(patch.object(attempt_runtime.os, 'set_blocking'))
        self.read = self.stack.enter_context(patch.object(attempt_runtime.os, 'read'))

    def advance(self, timeout):
        self.assertGreater(timeout, 0)
        self.assertLessEqual(timeout, 1)
        self.now += round(timeout * 1_000_000_000)
        return []

    def launch(self, budget=250_000_000):
        return run_contained(self.helper, self.helper.parent, budget, [str(self.helper)])

    def ready(self, timeout):
        self.advance(timeout)
        return [(None, 1)]

    def natural(self, budget=250_000_000):
        return json.dumps(dict(version=1, start_ns=10, deadline_ns=10 + budget,
                               outcome='natural', kill_attempted=False, kill_requested=False,
                               kill_failed=False, subtree_empty=True, target_status=0)).encode() + b'\n'

    def test_fragmented_final_observation_preserves_native_schema(self):
        data = self.natural()
        self.selector.select.side_effect = self.ready
        self.read.side_effect = [data[:20], BlockingIOError(), data[20:], b'']
        self.process.poll.side_effect = [None, None, None, None, 0]
        result = self.launch()
        self.assertEqual(result.deadline_ns - result.start_ns, 250_000_000)
        self.assertFalse(result.durable_final_witness)
        self.process.kill.assert_not_called()
        self.process.wait.assert_not_called()

    def test_eof_with_live_primary_does_not_enter_wait(self):
        self.selector.select.side_effect = self.ready
        self.read.return_value = b''
        with self.assertRaisesRegex(ValueError, 'final authority observation'):
            self.launch()
        self.assertEqual(self.now, 1_250_000_000)
        self.process.kill.assert_called_once()

    def test_exited_primary_with_held_open_pipe_has_no_final_observation(self):
        self.process.poll.return_value = 0
        with self.assertRaisesRegex(ValueError, 'final authority observation'):
            self.launch()
        self.assertEqual(self.now, 1_250_000_000)

    def test_oversize_output_is_bounded_even_without_eof(self):
        self.selector.select.side_effect = self.ready
        self.read.side_effect = [b'x' * 512, b'x']
        with self.assertRaisesRegex(ValueError, 'oversized'):
            self.launch()
        self.assertEqual([call.args[1] for call in self.read.call_args_list], [513, 1])
        self.process.kill.assert_called_once()

    def test_malformed_and_changed_budget_request_cleanup(self):
        for data in (b'not json\n', self.natural(250_000_001)):
            with self.subTest(data=data):
                self.process.kill.reset_mock()
                self.selector.select.side_effect = self.ready
                self.read.side_effect = [data, b'']
                self.process.poll.return_value = 0
                with self.assertRaises(ValueError):
                    self.launch()
                self.process.kill.assert_called_once()

    def test_interrupts_never_renew_cutoff(self):
        def interrupted(timeout):
            self.advance(timeout)
            raise InterruptedError()
        self.selector.select.side_effect = interrupted
        with self.assertRaisesRegex(ValueError, 'final authority observation'):
            self.launch()
        self.assertEqual(self.now, 1_250_000_000)

    def test_keyboard_interrupt_and_io_failure_cleanup_never_wait(self):
        for error in (KeyboardInterrupt(), OSError('pipe failed')):
            with self.subTest(error=error):
                self.process.kill.reset_mock()
                self.selector.select.side_effect = error
                with self.assertRaises(type(error)):
                    self.launch()
                self.process.kill.assert_called_once()
                self.process.wait.assert_not_called()

    def test_launch_delay_is_charged_before_first_observation(self):
        def spawn(*args, **kwargs):
            self.now = 1_250_000_000
            return self.process
        with patch.object(attempt_runtime.subprocess, 'Popen', side_effect=spawn):
            with self.assertRaisesRegex(ValueError, 'final authority observation'):
                self.launch()
        self.selector.select.assert_not_called()

    def test_u64_budget_does_not_overflow_selector_timeout(self):
        def stop(timeout):
            self.advance(timeout)
            raise KeyboardInterrupt()
        self.selector.select.side_effect = stop
        with self.assertRaises(KeyboardInterrupt):
            self.launch(2**64 - 1)

    def test_stopped_primary_returns_without_wait_or_invented_observation(self):
        with self.assertRaisesRegex(ValueError, 'final authority observation'):
            self.launch()
        self.assertEqual(self.now, 1_250_000_000)
        self.process.kill.assert_called_once()
        self.process.wait.assert_not_called()
        self.process.stdout.close.assert_called_once()


@unittest.skipUnless(sys.platform == "linux" and os.environ.get("ZL4_CONTAINMENT_CGROUP") and os.environ.get("ZL4_CONTAINMENT_HELPER"), "requires Linux and explicitly authorized existing ZL4_CONTAINMENT_CGROUP and built ZL4_CONTAINMENT_HELPER; not executed")
class NativeOwnedLaunchTests(unittest.TestCase):
    def tearDown(self):
        # cgroup.kill acknowledgement is NOT synchronous subtree quiescence.
        # This fixture waits externally before reusing the explicitly supplied
        # domain, without converting that wait into a helper success result.
        events = Path(os.environ["ZL4_CONTAINMENT_CGROUP"]) / "cgroup.events"
        stop = time.monotonic() + 3
        while time.monotonic() < stop:
            if "populated 0\n" in events.read_text():
                return
            time.sleep(.01)
        self.fail("explicit fixture subtree did not become empty; do not reuse it")

    def run_target(self, code, budget=2_000_000_000):
        return run_contained(Path(os.environ["ZL4_CONTAINMENT_HELPER"]), Path(os.environ["ZL4_CONTAINMENT_CGROUP"]), budget, [sys.executable, "-c", code])

    def test_regular_files_cannot_masquerade_as_cgroup_capability(self):
        with tempfile.TemporaryDirectory() as directory:
            fake = Path(directory)
            (fake / "cgroup.type").write_text("domain\n")
            (fake / "cgroup.events").write_text("populated 0\n")
            (fake / "cgroup.kill").write_text("")
            marker = fake / "target-started"
            result = run_contained(Path(os.environ["ZL4_CONTAINMENT_HELPER"]), fake, 1_000_000_000, [sys.executable, "-c", f"from pathlib import Path; Path({str(marker)!r}).write_text('bad')"])
            self.assertEqual(result.outcome, "bootstrap")
            self.assertFalse(marker.exists())
            self.assertEqual((fake / "cgroup.kill").read_text(), "")

    def require_native(self):
        result = self.run_target('pass')
        if result.outcome == 'bootstrap':
            self.skipTest('ordinary native containment unavailable; not executed')
        self.assertEqual(result.outcome, 'natural')

    def test_handoff_is_closed_read_only_envelope_before_publication(self):
        self.require_native()
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "envelope.json"
            before = time.monotonic_ns()
            result = run_contained(Path(os.environ["ZL4_CONTAINMENT_HELPER"]), Path(os.environ["ZL4_CONTAINMENT_CGROUP"]), 2_000_000_000, [sys.executable, "-c", f"""
import errno, fcntl, json, os, pathlib, stat, time
assert stat.S_ISFIFO(os.fstat(198).st_mode)
assert fcntl.fcntl(198, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY
raw = os.read(198, 513)
assert len(raw) <= 512 and raw.endswith(b'\\n') and raw.count(b'\\n') == 1
assert os.read(198, 1) == b''
try:
    os.write(198, b'x')
except OSError as exc:
    assert exc.errno == errno.EBADF
else:
    raise AssertionError('envelope writable')
e = json.loads(raw)
assert set(e) == {{'version', 'start_ns', 'deadline_ns', 'primary_pid', 'guardian_pid'}}
assert all(type(v) is int for v in e.values())
assert e['version'] == 1 and e['primary_pid'] == os.getppid()
assert e['deadline_ns'] - e['start_ns'] == 2_000_000_000
assert {before} <= e['start_ns'] <= time.monotonic_ns() < e['deadline_ns']
children = pathlib.Path(f'/proc/{{os.getppid()}}/task/{{os.getppid()}}/children').read_text().split()
assert str(e['guardian_pid']) in children and e['guardian_pid'] != os.getpid()
for name in os.listdir('/proc/self/fd'):
    descriptor = int(name)
    if descriptor <= 2 or descriptor == 198:
        continue
    try:
        os.fstat(descriptor)
    except OSError as exc:
        assert exc.errno == errno.EBADF
    else:
        raise AssertionError(f'unrelated descriptor {{descriptor}} inherited')
pathlib.Path({str(marker)!r}).write_bytes(raw)
"""], handoff=True, namespace_fd=None)
            self.assertEqual(result.outcome, "natural")
            envelope = json.loads(marker.read_bytes())
            self.assertEqual(envelope["start_ns"], result.start_ns)
            self.assertEqual(envelope["deadline_ns"], result.deadline_ns)

    def test_collector_consumes_native_envelope_without_renewal(self):
        self.require_native()
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / 'collector.json'
            module_dir = str(Path(__file__).resolve().parent)
            cgroup = os.environ['ZL4_CONTAINMENT_CGROUP']
            result = run_contained(Path(os.environ['ZL4_CONTAINMENT_HELPER']), Path(cgroup),
                                   2_000_000_000, [sys.executable, '-B', '-c', f'''
import dataclasses, json, pathlib, sys
sys.path.insert(0, {module_dir!r})
from attempt_runtime import AttemptEnvelope
envelope = AttemptEnvelope.inherit({cgroup!r}, 2_000_000_000)
assert envelope.cutoff(envelope.deadline_ns + 1000000000) == envelope.deadline_ns
try:
    envelope.deadline_ns += 1000000000
except dataclasses.FrozenInstanceError:
    pass
else:
    raise AssertionError('collector renewed immutable envelope')
pathlib.Path({str(marker)!r}).write_text(json.dumps(envelope.observation()))
envelope.close()
try:
    envelope.check()
except RuntimeError:
    pass
else:
    raise AssertionError('closed collector capability accepted')
'''], handoff=True)
            self.assertEqual(result.outcome, 'natural')
            observation = json.loads(marker.read_text())
            self.assertEqual(observation['start_ns'], result.start_ns)
            self.assertEqual(observation['deadline_ns'], result.deadline_ns)
            self.assertEqual(observation['finality'], 'unestablished')

    def test_handoff_preserves_external_user_namespace_handle(self):
        self.require_native()
        import fcntl
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "namespace-observed"
            source = os.open("/proc/self/ns/user", os.O_RDONLY | os.O_CLOEXEC)
            try:
                identity = os.fstat(source)
                result = run_contained(Path(os.environ["ZL4_CONTAINMENT_HELPER"]), Path(os.environ["ZL4_CONTAINMENT_CGROUP"]), 2_000_000_000, [sys.executable, "-c", f"""
import fcntl, os, pathlib
assert fcntl.ioctl(199, 0xb703) == 0x10000000
s = os.fstat(199)
assert (s.st_dev, s.st_ino) == ({identity.st_dev}, {identity.st_ino})
assert os.read(198, 512).endswith(b'\\n') and os.read(198, 1) == b''
pathlib.Path({str(marker)!r}).write_text('observed')
"""], handoff=True, namespace_fd=source)
                self.assertEqual(result.outcome, "natural")
                self.assertEqual(marker.read_text(), "observed")
                self.assertEqual(fcntl.ioctl(source, 0xb703), 0x10000000)
            finally:
                os.close(source)

    def test_collector_reference_does_not_cross_descendant_exec(self):
        self.require_native()
        module_dir = str(Path(__file__).resolve().parent)
        cgroup = os.environ['ZL4_CONTAINMENT_CGROUP']
        descendant = "import errno,os;\ntry: os.fstat(199)\nexcept OSError as e: assert e.errno == errno.EBADF\nelse: raise AssertionError('host reference leaked into actor')"
        source = os.open('/proc/self/ns/user', os.O_RDONLY | os.O_CLOEXEC)
        try:
            result = run_contained(Path(os.environ['ZL4_CONTAINMENT_HELPER']), Path(cgroup),
                                   2_000_000_000, [sys.executable, '-B', '-c', f'''
import errno, fcntl, os, sys
sys.path.insert(0, {module_dir!r})
from attempt_runtime import AttemptEnvelope
envelope = AttemptEnvelope.inherit({cgroup!r}, 2_000_000_000, namespace_fd=199)
assert fcntl.ioctl(envelope.namespace_fd, 0xb703) == 0x10000000
pid = os.fork()
if pid == 0:
    os.execvpe(sys.executable, [sys.executable, '-B', '-c', {descendant!r}], os.environ)
assert os.waitpid(pid, 0)[1] == 0
assert fcntl.ioctl(envelope.namespace_fd, 0xb703) == 0x10000000
envelope.close()
try:
    os.fstat(199)
except OSError as exc:
    assert exc.errno == errno.EBADF
else:
    raise AssertionError('reference retained after collector close')
'''], handoff=True, namespace_fd=source)
            self.assertEqual(result.outcome, 'natural')
        finally:
            os.close(source)

    def test_invalid_namespace_is_not_admitted(self):
        probe = self.run_target("pass")
        if probe.outcome == "bootstrap":
            self.skipTest("native containment capability unavailable; target not admitted")
        self.assertEqual(probe.outcome, "natural")
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "must-not-publish"
            ordinary = Path(directory) / "writable"
            ordinary.write_bytes(b'not a namespace')
            for path, mode in ((ordinary, os.O_RDWR), ("/proc/self/ns/mnt", os.O_RDONLY)):
                source = os.open(path, mode | os.O_CLOEXEC)
                try:
                    result = run_contained(Path(os.environ["ZL4_CONTAINMENT_HELPER"]), Path(os.environ["ZL4_CONTAINMENT_CGROUP"]), 2_000_000_000, [sys.executable, "-c", f"from pathlib import Path; Path({str(marker)!r}).write_text('bad')"], handoff=True, namespace_fd=source)
                    self.assertEqual(result.outcome, "bootstrap")
                    self.assertIsNone(result.target_status)
                    self.assertFalse(marker.exists())
                    self.assertEqual(ordinary.read_bytes(), b'not a namespace')
                finally:
                    os.close(source)

    def test_real_natural_exit(self):
        result = self.run_target("pass")
        if result.outcome == "bootstrap":
            self.skipTest("native containment capability unavailable; target not admitted")
        self.assertEqual(result.outcome, "natural")
        self.assertTrue(result.subtree_empty)

    def test_expired_bootstrap_does_not_publish_or_claim_missing_capability(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "must-not-publish"
            result = self.run_target(f"from pathlib import Path; Path({str(marker)!r}).write_text('bad')", 1)
            if result.outcome == "bootstrap":
                self.skipTest("native containment capability unavailable before timers; not executed")
            self.assertEqual(result.outcome, "deadline")
            self.assertFalse(marker.exists())

    def test_deadline_kills_not_clean_completion(self):
        result = self.run_target("import time; time.sleep(10)", 250_000_000)
        if result.outcome == "bootstrap":
            self.skipTest("native containment capability unavailable; target not admitted")
        self.assertEqual(result.outcome, "deadline")
        self.assertTrue(result.kill_requested)

    def test_stopped_primary_cannot_block_synchronous_caller(self):
        # Establish ordinary containment first: absence is a skip, never a
        # successful stopped-primary result. The entire regression invocation
        # is guarded externally, including that prerequisite.
        import signal
        module_dir = str(Path(__file__).resolve().parent)
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / 'stopped'
            target = f"import os,signal,pathlib,time; os.kill(os.getppid(),signal.SIGSTOP); pathlib.Path({str(marker)!r}).write_text('stopped'); time.sleep(30)"
            script = f'''
import os, pathlib, sys, time
sys.path.insert(0, {module_dir!r})
from attempt_runtime import run_contained, AuthorityObservationUnavailable
helper = pathlib.Path(os.environ['ZL4_CONTAINMENT_HELPER'])
cgroup = pathlib.Path(os.environ['ZL4_CONTAINMENT_CGROUP'])
ordinary = run_contained(helper, cgroup, 2_000_000_000, [sys.executable, '-c', 'pass'])
if ordinary.outcome == 'bootstrap':
    sys.exit(77)
assert ordinary.outcome == 'natural'
start = time.monotonic()
try:
    run_contained(helper, cgroup, 500_000_000, [sys.executable, '-c', {target!r}])
except AuthorityObservationUnavailable:
    assert pathlib.Path({str(marker)!r}).read_text() == 'stopped'
    assert time.monotonic() - start < 3
else:
    raise AssertionError('missing authority observation accepted')
'''
            child = subprocess.Popen([sys.executable, '-B', '-c', script],
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     start_new_session=True)
            try:
                _, stderr = child.communicate(timeout=7)
                if child.returncode == 77:
                    self.skipTest('ordinary native containment unavailable; not executed')
                self.assertEqual(child.returncode, 0, stderr.decode(errors='replace'))
            finally:
                # External fixture cleanup only, never containment evidence.
                # Covers old code stuck reading from its stopped primary too.
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                child.communicate(timeout=3)

    def test_primary_death_cannot_leave_publishing_target(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "admitted"
            try:
                result = self.run_target(f"import pathlib,os,time; pathlib.Path({str(marker)!r}).write_text('admitted'); os.kill(os.getppid(),9); time.sleep(10)")
            except ValueError:
                # Missing primary observation is invalid, never a success. The
                # fixture's separate kernel query in tearDown checks guardian action.
                self.assertEqual(marker.read_text(), "admitted")
                return
            if result.outcome == "bootstrap":
                self.skipTest("native containment capability unavailable; target not admitted")
            self.fail("primary death unexpectedly returned a trusted observation")

    def test_guardian_death_fails_closed(self):
        result = self.run_target("import os,time; p=os.getppid(); siblings=open(f'/proc/{p}/task/{p}/children').read().split(); [os.kill(int(s),9) for s in siblings if int(s)!=os.getpid()]; time.sleep(10)")
        if result.outcome == "bootstrap":
            self.skipTest("native containment capability unavailable; target not admitted")
        self.assertEqual(result.outcome, "authority")
        self.assertTrue(result.kill_requested)

    def test_descendant_survival_is_not_natural_completion(self):
        result = self.run_target("import os,time; p=os.fork(); time.sleep(10) if p == 0 else None")
        if result.outcome == "bootstrap":
            self.skipTest("native containment capability unavailable; target not admitted")
        self.assertEqual(result.outcome, "descendants")
        self.assertTrue(result.kill_requested)


    def test_rejects_duplicate_or_invalid_handoff_options_before_admission(self):
        probe = self.run_target("pass")
        if probe.outcome == "bootstrap":
            self.skipTest("native containment capability unavailable; target not admitted")
        self.assertEqual(probe.outcome, "natural")
        with tempfile.TemporaryDirectory() as directory, open("/proc/self/ns/user", "rb") as namespace:
            marker = Path(directory) / "must-not-publish"
            source = str(namespace.fileno())
            for options in (["--handoff", "--handoff"], ["--namespace-fd", source],
                            ["--handoff", "--namespace-fd", source, "--namespace-fd", source],
                            *(["--handoff", "--namespace-fd", value] for value in
                              ("0", "2", "128", "-1", "+3", "3.0", " 3", "true", "999999999999"))):
                with self.subTest(options=options):
                    child = subprocess.run([os.environ["ZL4_CONTAINMENT_HELPER"], "--cgroup", os.environ["ZL4_CONTAINMENT_CGROUP"],
                                            "--budget-ns", "2000000000", *options, "--", sys.executable,
                                            "-c", f"from pathlib import Path; Path({str(marker)!r}).write_text('bad')"],
                                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5,
                                           pass_fds=(namespace.fileno(),))
                    result = parse_observation(child.stdout, child.returncode)
                    self.assertEqual(result.outcome, "bootstrap")
                    self.assertIsNone(result.target_status)
                    self.assertFalse(marker.exists())


if __name__ == "__main__":
    unittest.main()
