"""Portable scope protocol tests; Linux behavior requires explicit authorization."""
import unittest
from pathlib import Path

from attempt_runtime import AttemptEnvelope
from producer_scope import (ProducerScope, ScopeError, ScopeCleanupError,
                            LinuxScopeOS, validate_quiescence)


class Envelope(AttemptEnvelope):
    def __init__(self):
        object.__setattr__(self, 'start_ns', 1)
        object.__setattr__(self, 'deadline_ns', 100)
        object.__setattr__(self, 'cgroup', Path('/attempt'))
        object.__setattr__(self, 'pid', 42)

    def check(self):
        pass


class Kernel:
    """Injected OS boundary, not evidence of Linux cgroup execution."""
    def __init__(self):
        self.now = 10
        self.populated = False
        self.changed = False
        self.entered = False
        self.kills = 0
        self.kill_error = False
        self.removes = 0
        self.creates = 0
        self.removed = False

    def create(self, path):
        self.creates += 1
        return (7, 8)

    def remove(self):
        self.check()
        if not self.empty():
            raise ScopeError('scope populated')
        self.removes += 1
        self.removed = True

    def check(self):
        if self.changed or self.removed:
            raise ScopeError('changed identity')

    def enter(self, parent_pid):
        self.entered = True
        self.populated = True

    def empty(self):
        return not self.populated

    def kill(self):
        self.kills += 1
        if self.kill_error:
            raise OSError('denied')
        self.populated = False

    def clock(self):
        return self.now

    def wait(self, remaining_ns):
        self.now += min(10, remaining_ns)

    def close(self):
        pass


class ScopeTests(unittest.TestCase):
    def test_target_enters_before_publication_and_closed_admission_never_reopens(self):
        kernel = Kernel()
        scope = ProducerScope(Envelope(), os_adapter=kernel)
        def launcher(argv, *, before_exec):
            before_exec()
            self.assertTrue(kernel.entered)
            return 'owned-child'
        self.assertEqual(scope.spawn(['/target'], launcher), 'owned-child')
        scope.close_admission()
        with self.assertRaises(ScopeError):
            scope.spawn(['/target'], launcher)

    def test_quiescence_requires_subtree_empty_not_main_exit(self):
        kernel = Kernel()
        kernel.populated = True  # main exited, descendant still writes
        scope = ProducerScope(Envelope(), os_adapter=kernel)
        receipt = scope.quiesce(90)
        scope.validate(receipt)
        self.assertEqual(kernel.kills, 1)
        self.assertTrue(receipt.wire()['kill_requested'])
        self.assertTrue(receipt.wire()['admission_closed'])
        other = ProducerScope(Envelope(), os_adapter=Kernel())
        with self.assertRaises(ScopeError):
            other.validate(receipt)
        with self.assertRaises(ScopeError):
            scope.validate(True)

    def test_failed_kill_never_implies_empty_and_deadline_is_capped(self):
        kernel = Kernel()
        kernel.populated = kernel.kill_error = True
        scope = ProducerScope(Envelope(), os_adapter=kernel)
        with self.assertRaises(ScopeError):
            scope.quiesce(1000)
        self.assertEqual(kernel.now, 100)
        with self.assertRaises(ScopeError):
            scope.spawn(['/target'], lambda **kw: None)

    def test_changed_identity_and_envelope_fail_closed(self):
        for change in ('identity', 'envelope'):
            kernel = Kernel()
            envelope = Envelope()
            scope = ProducerScope(envelope, os_adapter=kernel)
            if change == 'identity':
                kernel.changed = True
            else:
                object.__setattr__(envelope, 'deadline_ns', 101)
            with self.assertRaises(ScopeError):
                scope.quiesce(90)

    def test_foreign_envelope_wire_and_populated_scope_are_rejected(self):
        kernel = Kernel()
        scope = ProducerScope(Envelope(), os_adapter=kernel)
        wire = scope.quiesce(90).wire()
        descriptor = dict(start_ns=1, deadline_ns=100, collector_pid=42, cgroup='/attempt')
        kernel.open_existing = lambda path: (7, 8)
        self.assertEqual(validate_quiescence(wire, descriptor, os_adapter=kernel), wire)
        kernel.populated = True
        with self.assertRaises(ScopeError):
            validate_quiescence(wire, descriptor, os_adapter=kernel)
        kernel.populated = False
        descriptor['start_ns'] = 2
        with self.assertRaises(ScopeError):
            validate_quiescence(wire, descriptor, os_adapter=kernel)

    def test_failed_kill_is_retained_even_if_descendants_exit_later(self):
        kernel = Kernel()
        kernel.populated = kernel.kill_error = True
        scope = ProducerScope(Envelope(), os_adapter=kernel)
        with self.assertRaises(ScopeError):
            scope.quiesce(20)
        kernel.populated = False
        receipt = scope.quiesce(90)
        self.assertTrue(receipt.wire()['kill_failed'])
        self.assertFalse(receipt.wire()['kill_requested'])

    def test_identity_fault_cannot_be_repaired_into_an_admitted_launch(self):
        kernel = Kernel()
        scope = ProducerScope(Envelope(), os_adapter=kernel)
        kernel.changed = True
        with self.assertRaises(ScopeError):
            scope.spawn(['/target'], lambda *args, **kw: None)
        kernel.changed = False
        with self.assertRaises(ScopeError):
            scope.spawn(['/target'], lambda *args, **kw: None)

    def test_removal_is_explicit_terminal_and_never_recreates(self):
        kernel = Kernel()
        scope = ProducerScope(Envelope(), os_adapter=kernel)
        receipt = scope.quiesce(90)
        scope.validate(receipt)
        self.assertEqual(kernel.removes, 0)
        observation = scope.retire()
        self.assertEqual(observation.wire(),
                         dict(cgroup=str(scope.path), removed=True, errors=[]))
        self.assertIs(scope.retire(), observation)
        with self.assertRaises(ScopeError):
            scope.validate(receipt)
        with self.assertRaises(ScopeError):
            scope.quiesce(90)
        with self.assertRaises(ScopeError):
            scope.spawn(['/target'], lambda *args, **kw: self.fail('launched'))
        kernel.open_existing = lambda path: (7, 8)
        with self.assertRaises(ScopeError):
            validate_quiescence(receipt.wire(),
                dict(start_ns=1, deadline_ns=100, collector_pid=42, cgroup='/attempt'),
                os_adapter=kernel)
        scope.close()
        self.assertEqual((kernel.creates, kernel.removes), (1, 1))

    def test_close_never_removes_even_after_quiescence(self):
        for quiesce in (False, True):
            kernel = Kernel()
            scope = ProducerScope(Envelope(), os_adapter=kernel)
            if quiesce:
                scope.quiesce(90)
            scope.close()
            self.assertEqual(kernel.removes, 0)
            with self.assertRaises(ScopeCleanupError):
                scope.retire()
            self.assertEqual(kernel.removes, 0)

    def test_retirement_failure_is_retained_and_irreversible(self):
        for defect in ('populated', 'changed', 'envelope', 'authority', 'rmdir'):
            with self.subTest(defect=defect):
                kernel = Kernel()
                envelope = Envelope()
                scope = ProducerScope(envelope, os_adapter=kernel)
                receipt = scope.quiesce(90)
                if defect in ('populated', 'changed'):
                    setattr(kernel, defect, True)
                elif defect == 'envelope':
                    object.__setattr__(envelope, 'deadline_ns', 101)
                elif defect == 'authority':
                    object.__setattr__(envelope, 'check', lambda: (_ for _ in ()).throw(RuntimeError('expired')))
                else:
                    kernel.remove = lambda: (_ for _ in ()).throw(OSError('rmdir denied'))
                with self.assertRaises(ScopeCleanupError) as caught:
                    scope.retire()
                observation = caught.exception.observation
                self.assertIs(scope.cleanup_observation, observation)
                self.assertFalse(observation.removed)
                self.assertTrue(observation.errors)
                self.assertIn(str(scope.path), str(caught.exception))
                kernel.populated = kernel.changed = False
                with self.assertRaises(ScopeCleanupError) as repeated:
                    scope.retire()
                self.assertIs(repeated.exception.observation, observation)
                with self.assertRaises(ScopeError):
                    scope.validate(receipt)
                with self.assertRaises(ScopeError):
                    scope.spawn(['/target'], lambda *args, **kw: self.fail('launched'))
                scope.close()
                self.assertEqual((kernel.creates, kernel.removes), (1, 0))

    def test_live_envelope_type_required(self):
        with self.assertRaises(ScopeError):
            ProducerScope(True, os_adapter=Kernel())

    def test_ordinary_directory_cannot_fake_kernel_scope(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises((ScopeError, OSError)):
                LinuxScopeOS().create(Path(directory) / 'zl4-producers')


class ConstructionCleanupTests(unittest.TestCase):
    def test_public_create_failure_cleanup_is_owned_identity_safe_and_explicit(self):
        # Inject syscalls, not cgroup files: portable proof of the adapter's
        # public create boundary and failure ordering, not Linux execution.
        import os
        import stat
        from contextlib import ExitStack
        from types import SimpleNamespace
        from unittest.mock import patch
        for defect in ('transient-control', 'persistent-control', 'scope-open',
                       'populated', 'replaced', 'replaced-control', 'rmdir', 'mkdir'):
            with self.subTest(defect=defect), ExitStack() as patches:
                adapter = LinuxScopeOS()
                names = {10: 'parent'}
                opened = []
                closed = []
                removed = []
                failed = False
                def identity(fd):
                    return SimpleNamespace(st_dev=7, st_ino=fd,
                        st_mode=(stat.S_IFDIR if names[fd] in ('parent', 'zl4-producers') else stat.S_IFREG))
                def open_fd(name, flags, *, dir_fd):
                    nonlocal failed
                    if name == 'zl4-producers' and defect == 'scope-open':
                        raise OSError('scope open denied')
                    if name == 'cgroup.procs' and (not failed or defect == 'persistent-control'):
                        failed = True
                        raise OSError('control open denied')
                    fd = 11 + len(opened)
                    opened.append(fd)
                    names[fd] = name
                    return fd
                def named_stat(name, *, dir_fd, follow_symlinks):
                    fd = next(fd for fd in reversed(opened) if names[fd] == name)
                    value = identity(fd)
                    if ((name == 'zl4-producers' and defect == 'replaced') or
                            (name == 'cgroup.events' and defect == 'replaced-control')):
                        value.st_ino += 100
                    return value
                def read_fd(fd, size):
                    if names[fd] == 'cgroup.type':
                        return b'domain\n'
                    return b'populated 1\n' if defect == 'populated' else b'populated 0\n'
                def rmdir(name, *, dir_fd):
                    self.assertEqual((name, dir_fd), ('zl4-producers', 10))
                    if defect == 'rmdir':
                        raise OSError('rmdir denied')
                    removed.append(name)
                def mkdir(*args, **kwargs):
                    if defect == 'mkdir':
                        raise FileExistsError('preexisting directory')
                patches.enter_context(patch.object(adapter, '_directory', return_value=10))
                patches.enter_context(patch.object(adapter, '_filesystem'))
                for name in ('O_DIRECTORY', 'O_NOFOLLOW', 'O_CLOEXEC', 'O_PATH'):
                    patches.enter_context(patch.object(os, name, getattr(os, name, 0), create=True))
                for name, function in dict(open=open_fd, fstat=identity, stat=named_stat,
                        read=read_fd, lseek=lambda *args: None, mkdir=mkdir,
                        rmdir=rmdir, close=closed.append).items():
                    patches.enter_context(patch.object(os, name, function))
                if defect == 'mkdir':
                    with self.assertRaises(FileExistsError):
                        adapter.create(Path('/attempt/zl4-producers'))
                    self.assertIsNone(adapter.cleanup_observation)
                else:
                    with self.assertRaises(ScopeCleanupError) as caught:
                        adapter.create(Path('/attempt/zl4-producers'))
                    observation = caught.exception.observation
                    self.assertIs(adapter.cleanup_observation, observation)
                    self.assertEqual(observation.removed, defect == 'transient-control')
                    self.assertEqual(bool(observation.errors), defect != 'transient-control')
                    self.assertIn(str(Path('/attempt/zl4-producers')), str(caught.exception))
                    self.assertIsInstance(caught.exception.__cause__, OSError)
                self.assertEqual(len(removed), int(defect == 'transient-control'))
                self.assertFalse(adapter.fds)
                self.assertTrue(set(opened + [10]).issubset(closed))
                with self.assertRaisesRegex(ScopeError, 'cannot reopen or recreate'):
                    adapter.create(Path('/attempt/zl4-producers'))
                with self.assertRaisesRegex(ScopeError, 'cannot reopen or recreate'):
                    adapter.open_existing(Path('/attempt/zl4-producers'))


class LinuxScopeTests(unittest.TestCase):
    def test_authorized_native_umbrella_child_quiescence_keeps_collector_alive(self):
        import os
        import sys
        from attempt_runtime import run_contained
        helper = os.environ.get('ZL4_CONTAINMENT_HELPER')
        cgroup = os.environ.get('ZL4_PRODUCER_SCOPE_CGROUP')
        if sys.platform != 'linux' or not helper or not cgroup:
            self.skipTest('requires Linux helper and explicitly authorized existing fresh domain: ZL4_PRODUCER_SCOPE_CGROUP')
        script = '''
import sys, time, subprocess
sys.path.insert(0, sys.argv[1])
from attempt_runtime import AttemptEnvelope
from producer_scope import ProducerScope, validate_quiescence
e = AttemptEnvelope.inherit(sys.argv[2], 3_000_000_000)
s = ProducerScope(e)
def launch(argv, *, before_exec):
    return subprocess.Popen(argv, preexec_fn=before_exec)
p = s.spawn([sys.executable, '-c', 'import os,time; child=os.fork(); os._exit(0) if child else time.sleep(60)'], launch)
p.wait(timeout=1)  # main exit is not quiescence: grandchild still lives
r = s.quiesce(time.monotonic_ns() + 1_000_000_000)
assert r.kill_attempted and r.kill_requested
s.validate(r)
d = e.observation()
d['cgroup'] = str(e.cgroup)
validate_quiescence(r.wire(), d)
p.wait(timeout=1)
e.check()
cleanup = s.retire()
assert cleanup.removed and not cleanup.errors
assert not s.path.exists()
# Removal is not a promise that nr_dying_descendants has already reached zero.
s.close()
e.close()
'''
        observation = run_contained(Path(helper), Path(cgroup), 3_000_000_000,
            [sys.executable, '-c', script, str(Path(__file__).parent.resolve()), cgroup], handoff=True)
        self.assertEqual(observation.outcome, 'natural')
        self.assertTrue(observation.subtree_empty)


if __name__ == '__main__':
    unittest.main()
