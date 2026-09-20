"""Trusted-launch producer scope, nested inside the native attempt umbrella.

Caller serializes launch/close/quiesce in one process. The owned launcher MUST
run before_exec in the fork child, synchronously before target exec or any
publication, and abort exec if it raises. No launcher/fork is introduced here.
Targets and launchers are trusted: no migration, namespace/cgroup mutation,
external writers, or transfer of writable source FDs/mappings (including via
SCM_RIGHTS or inherited shared mappings) outside this scope is admissible.
This is NOT enforcement against hostile same-UID code. Empty means no userspace
writers under those assumptions, never release of kernel notification refs.
"""
from dataclasses import dataclass
from pathlib import Path
import os
import time

from attempt_runtime import AttemptEnvelope

SCOPE_NAME = 'zl4-producers'


class ScopeError(RuntimeError):
    """Scope unavailable: no quiescence or finality may be inferred."""


@dataclass(frozen=True)
class CleanupObservation:
    """Directory removal only; never kernel reference/dying-descendant release."""
    cgroup: str
    removed: bool
    errors: tuple[str, ...] = ()

    def wire(self):
        return dict(cgroup=self.cgroup, removed=self.removed, errors=list(self.errors))


class ScopeCleanupError(ScopeError):
    def __init__(self, observation, detail='producer scope cleanup failed'):
        self.observation = observation
        super().__init__(f'{detail}: {observation.cgroup}: removed={observation.removed}; '
                         f'errors={list(observation.errors)}')


class LinuxScopeOS:
    """Held cgroup descriptors; no delegation, controller enabling or fallback.

    Injectable boundary: create/open_existing, check, enter, empty, kill,
    clock, wait, remove, close. remove must check held/named identity and sampled
    emptiness before rmdir through the held parent. Exclusive directory ownership
    is required (Linux has no inode-conditional rmdir). A supplied adapter is
    trusted test/OS code, not evidence.
    """
    def __init__(self):
        self.fds = {}
        self.identities = {}
        self.open_attempted = False
        self.created = False
        self.removed = False
        self.cleanup_observation = None

    @staticmethod
    def _identity(fd):
        import stat
        value = os.fstat(fd)
        return value.st_dev, value.st_ino, stat.S_IFMT(value.st_mode)

    @staticmethod
    def _filesystem(fd):
        import ctypes
        import sys
        if sys.platform != 'linux':
            raise ScopeError('Linux cgroup v2 required')
        libc = ctypes.CDLL(None, use_errno=True)
        # Oversized, aligned result storage accommodates Linux statfs ABIs.
        result = (ctypes.c_long * 64)()
        if libc.fstatfs(fd, ctypes.byref(result)) != 0:
            raise OSError(ctypes.get_errno(), 'fstatfs')
        if result[0] != 0x63677270:
            raise ScopeError('not a cgroup v2 filesystem')

    @staticmethod
    def _directory(path):
        import sys
        if sys.platform != 'linux' or not path.is_absolute() or '..' in path.parts:
            raise ScopeError('absolute Linux cgroup path required')
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        fd = os.open('/', flags)
        try:
            for part in path.parts[1:]:
                child = os.open(part, flags, dir_fd=fd)
                os.close(fd)
                fd = child
            return fd
        except BaseException:
            os.close(fd)
            raise

    @staticmethod
    def _read(fd):
        os.lseek(fd, 0, os.SEEK_SET)
        data = os.read(fd, 4097)
        if len(data) > 4096:
            raise ScopeError('oversized cgroup observation')
        return data

    def create(self, path):
        return self._open(path, create=True)

    def open_existing(self, path):
        return self._open(path, create=False)

    def _open(self, path, *, create):
        import stat
        if self.open_attempted:
            raise ScopeError('scope adapter cannot reopen or recreate')
        self.open_attempted = True
        self.path = Path(path)
        try:
            self.fds['parent'] = self._directory(self.path.parent)
            self.identities['parent'] = self._identity(self.fds['parent'])
            self._filesystem(self.fds['parent'])
            parent_type = os.open('cgroup.type', os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                  dir_fd=self.fds['parent'])
            try:
                if self._read(parent_type) != b'domain\n':
                    raise ScopeError('attempt must be a domain')
            finally:
                os.close(parent_type)
            if create:
                os.mkdir(self.path.name, mode=0o700, dir_fd=self.fds['parent'])
                self.created = True
            self.fds['scope'] = os.open(self.path.name,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=self.fds['parent'])
            self.identities['scope'] = self._identity(self.fds['scope'])
            self._filesystem(self.fds['scope'])
            for name in ('cgroup.procs', 'cgroup.events', 'cgroup.kill', 'cgroup.type'):
                access = os.O_RDONLY
                if name in ('cgroup.kill', 'cgroup.procs'):
                    access = os.O_WRONLY if create else os.O_PATH
                self.fds[name] = os.open(name, access | os.O_NOFOLLOW | os.O_CLOEXEC,
                                         dir_fd=self.fds['scope'])
                self.identities[name] = self._identity(self.fds[name])
                if not stat.S_ISREG(os.fstat(self.fds[name]).st_mode):
                    raise ScopeError('nonregular cgroup control')
            self.identities = {name: self._identity(fd) for name, fd in self.fds.items()}
            self.check()
            if create and not self.empty():
                raise ScopeError('new producer scope populated')
            return self.identities['scope'][:2]
        except BaseException as exc:
            try:
                if self.created:
                    try:
                        # Never reacquire a missing scope handle by name: ownership
                        # could no longer be established after a replacement.
                        if 'scope' not in self.identities:
                            raise ScopeError('created scope identity unavailable')
                        self._filesystem(self.fds['scope'])
                        for name in ('cgroup.procs', 'cgroup.events', 'cgroup.kill', 'cgroup.type'):
                            if name not in self.fds:
                                access = os.O_RDONLY if name in ('cgroup.events', 'cgroup.type') else os.O_PATH
                                self.fds[name] = os.open(name, access | os.O_NOFOLLOW | os.O_CLOEXEC,
                                                         dir_fd=self.fds['scope'])
                                self.identities[name] = self._identity(self.fds[name])
                            if not stat.S_ISREG(os.fstat(self.fds[name]).st_mode):
                                raise ScopeError('nonregular cleanup control')
                        self.remove()
                        self.cleanup_observation = CleanupObservation(str(self.path), True)
                    except BaseException as cleanup_error:
                        self.cleanup_observation = CleanupObservation(str(self.path), False,
                            (f'{type(cleanup_error).__name__}: {cleanup_error}',))
                    raise ScopeCleanupError(self.cleanup_observation,
                        f'scope construction failed: {type(exc).__name__}: {exc}') from exc
            finally:
                self.close()
            raise

    def remove(self):
        """Remove only our exact, empty child; never kill, recreate or retry."""
        if not self.created or self.removed:
            raise ScopeError('scope directory not owned or already removed')
        self.check()
        if not self.empty():
            raise ScopeError('producer scope still populated')
        self.check()
        os.rmdir(self.path.name, dir_fd=self.fds['parent'])
        self.removed = True

    def check(self):
        if not self.fds:
            raise ScopeError('closed cgroup handles')
        parent = self._directory(self.path.parent)
        try:
            if self._identity(parent) != self.identities['parent']:
                raise ScopeError('attempt directory changed')
        finally:
            os.close(parent)
        for name, fd in self.fds.items():
            if self._identity(fd) != self.identities[name]:
                raise ScopeError('held cgroup identity changed')
            if name == 'parent':
                continue
            relative, directory = (self.path.name, self.fds['parent']) if name == 'scope' else (name, self.fds['scope'])
            value = os.stat(relative, dir_fd=directory, follow_symlinks=False)
            import stat
            if (value.st_dev, value.st_ino, stat.S_IFMT(value.st_mode)) != self.identities[name]:
                raise ScopeError('named cgroup identity/type changed')
        if self._read(self.fds['cgroup.type']) != b'domain\n':
            raise ScopeError('producer scope no longer a domain')

    def enter(self, parent_pid):
        if os.getpid() == parent_pid or os.getppid() != parent_pid:
            raise ScopeError('scope entry requires immediate owned fork child')
        self.check()
        data = str(os.getpid()).encode()
        if os.write(self.fds['cgroup.procs'], data) != len(data):
            raise ScopeError('short membership write')
        # Corroborate using a separately opened readable handle to the held
        # directory, not a pathname which could select a replacement scope.
        fd = os.open('cgroup.procs', os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                     dir_fd=self.fds['scope'])
        try:
            if self._identity(fd) != self.identities['cgroup.procs'] or data not in self._read(fd).splitlines():
                raise ScopeError('child membership not corroborated')
        finally:
            os.close(fd)
        self.check()

    def empty(self):
        self.check()
        lines = self._read(self.fds['cgroup.events']).splitlines()
        values = [line.split()[1:] for line in lines if line.split()[:1] == [b'populated']]
        if len(values) != 1 or values[0] not in ([b'0'], [b'1']):
            raise ScopeError('missing or malformed populated observation')
        self.check()
        return values[0] == [b'0']

    def kill(self):
        self.check()
        if os.write(self.fds['cgroup.kill'], b'1') != 1:
            raise OSError('short cgroup.kill write')

    def clock(self):
        return time.monotonic_ns()

    def wait(self, remaining_ns):
        time.sleep(min(remaining_ns, 10_000_000) / 1_000_000_000)

    def close(self):
        for fd in self.fds.values():
            os.close(fd)
        self.fds.clear()


def validate_quiescence(wire, envelope, *, os_adapter=None):
    """Archiver corroboration, using its trusted inherited envelope descriptor.

    Admission closure is trusted parent IPC, not authenticated by JSON itself.
    The archiver must only accept this message from its owned parent channel.
    Reopening/sampling the named kernel object, not a caller Boolean, establishes
    emptiness. Returns the checked wire; raises on any unavailable evidence.
    """
    fields = {'version', 'cgroup', 'device', 'inode', 'start_ns', 'deadline_ns',
              'collector_pid', 'admission_closed', 'observed_empty_ns',
              'kill_attempted', 'kill_requested', 'kill_failed'}
    if not isinstance(wire, dict) or set(wire) != fields or wire['version'] != 1:
        raise ScopeError('invalid quiescence wire')
    for name in ('version', 'device', 'inode', 'start_ns', 'deadline_ns', 'collector_pid', 'observed_empty_ns'):
        if type(wire[name]) is not int or wire[name] < 0:
            raise ScopeError('invalid quiescence integer')
    for name in ('admission_closed', 'kill_attempted', 'kill_requested', 'kill_failed'):
        if type(wire[name]) is not bool:
            raise ScopeError('invalid quiescence flag')
    if (not wire['admission_closed'] or
            wire['kill_attempted'] != (wire['kill_requested'] or wire['kill_failed']) or
            not wire['start_ns'] <= wire['observed_empty_ns'] < wire['deadline_ns']):
        raise ScopeError('contradictory quiescence wire')
    if any(wire[name] != envelope[name] for name in ('start_ns', 'deadline_ns', 'collector_pid')):
        raise ScopeError('foreign attempt receipt')
    path = Path(envelope['cgroup']) / SCOPE_NAME
    if wire['cgroup'] != str(path):
        raise ScopeError('foreign producer scope')
    adapter = os_adapter if os_adapter is not None else LinuxScopeOS()
    try:
        identity = adapter.open_existing(path)
        if identity != (wire['device'], wire['inode']):
            raise ScopeError('scope identity replaced')
        if not wire['observed_empty_ns'] <= adapter.clock() < wire['deadline_ns']:
            raise ScopeError('receipt outside live attempt')
        adapter.check()
        if not adapter.empty() or adapter.clock() >= wire['deadline_ns']:
            raise ScopeError('kernel did not corroborate live empty scope')
        return dict(wire)
    finally:
        adapter.close()


class ProducerScope:
    def __init__(self, envelope, *, os_adapter=None):
        if not isinstance(envelope, AttemptEnvelope):
            raise ScopeError('live AttemptEnvelope required')
        envelope.check()
        self.envelope = envelope
        self._original_envelope = envelope
        self.binding = (envelope.start_ns, envelope.deadline_ns, envelope.pid, str(envelope.cgroup))
        self.path = envelope.cgroup / SCOPE_NAME
        self.os = os_adapter if os_adapter is not None else LinuxScopeOS()
        self.closed = False
        self.disposed = False
        self.faulted = False
        self.retired = False
        self.cleanup_observation = None
        self.receipt = None
        self.kill_attempted = self.kill_requested = self.kill_failed = False
        self.identity = self.os.create(self.path)

    def _check(self):
        if self.disposed or self.faulted or self.retired:
            raise ScopeError('scope handles closed, faulted or retired')
        try:
            if self.envelope is not self._original_envelope:
                raise ScopeError('attempt envelope owner replaced')
            self.envelope.check()
            if self.binding != (self.envelope.start_ns, self.envelope.deadline_ns,
                                self.envelope.pid, str(self.envelope.cgroup)):
                raise ScopeError('attempt envelope changed')
            self.os.check()
        except BaseException:
            self.faulted = True
            self.close_admission()
            raise

    def spawn(self, argv, launcher, **kwargs):
        if self.closed:
            raise ScopeError('producer admission permanently closed')
        self._check()
        if 'before_exec' in kwargs:
            raise ScopeError('scope owns child entry')
        def enter():
            # AttemptEnvelope.check is collector-PID-bound; do not call it in
            # the child. Parent checked it immediately before owned launch.
            self.os.check()
            if self.os.clock() >= self.binding[1]:
                raise ScopeError('attempt expired before child entry')
            self.os.enter(self.binding[2])
        import threading
        if threading.active_count() != 1:
            self.close_admission()
            raise ScopeError('owned fork launch must be single-threaded')
        try:
            return launcher(argv, before_exec=enter, **kwargs)
        except BaseException:
            self.close_admission()
            raise

    def close_admission(self):
        self.closed = True

    def quiesce(self, deadline_ns):
        self.close_admission()
        self._check()
        if type(deadline_ns) is not int or deadline_ns < 0:
            raise ScopeError('absolute monotonic deadline required')
        cutoff = min(deadline_ns, self.binding[1])
        while True:
            self._check()
            if self.os.clock() >= cutoff:
                raise ScopeError('producer quiescence deadline expired')
            empty = self.os.empty()
            sampled = self.os.clock()
            self._check()
            if sampled >= cutoff or self.os.clock() >= cutoff:
                raise ScopeError('empty observation exceeded deadline')
            if empty:
                self.receipt = Quiescence(str(self.path), *self.identity,
                    self.binding[0], self.binding[1], self.binding[2],
                    sampled, self.kill_attempted, self.kill_requested, self.kill_failed)
                return self.receipt
            if not self.kill_attempted:
                self.kill_attempted = True
                try:
                    self.os.kill()
                    self.kill_requested = True
                except OSError:
                    self.kill_failed = True
            self.os.wait(max(0, cutoff - self.os.clock()))

    def validate(self, receipt):
        self._check()
        if not self.closed or receipt is not self.receipt or not isinstance(receipt, Quiescence):
            raise ScopeError('foreign or absent quiescence receipt')
        if not self.os.empty():
            raise ScopeError('scope repopulated')
        return receipt

    def retire(self):
        """Terminal only: call after archiver exit and finalization (even failed).

        Irreversibly closes admission and receipt validation on success OR error.
        Returns CleanupObservation; errors raise ScopeCleanupError carrying the
        same observation retained in cleanup_observation. No retry/recreation is
        allowed. close() is still required to release handles. Removal does not
        imply nr_dying_descendants == 0 or release of kernel notification refs.
        """
        self.close_admission()
        if self.cleanup_observation is not None:
            if self.cleanup_observation.errors:
                raise ScopeCleanupError(self.cleanup_observation)
            return self.cleanup_observation
        try:
            self._check()  # retains native authority and immutable binding checks
            self.os.remove()
            self.cleanup_observation = CleanupObservation(str(self.path), True)
        except BaseException as exc:
            self.cleanup_observation = CleanupObservation(str(self.path), False,
                (f'{type(exc).__name__}: {exc}',))
            raise ScopeCleanupError(self.cleanup_observation) from exc
        finally:
            self.retired = True
            self.receipt = None
        return self.cleanup_observation

    def close(self):
        """Close handles only; never remove/recreate a scope before its witness."""
        self.close_admission()
        self.disposed = True
        self.os.close()


@dataclass(frozen=True)
class Quiescence:
    cgroup: str
    device: int
    inode: int
    start_ns: int
    deadline_ns: int
    collector_pid: int
    observed_empty_ns: int
    kill_attempted: bool
    kill_requested: bool
    kill_failed: bool

    def wire(self):
        return dict(version=1, cgroup=self.cgroup, device=self.device, inode=self.inode,
                    start_ns=self.start_ns, deadline_ns=self.deadline_ns,
                    collector_pid=self.collector_pid, admission_closed=True,
                    observed_empty_ns=self.observed_empty_ns,
                    kill_attempted=self.kill_attempted, kill_requested=self.kill_requested,
                    kill_failed=self.kill_failed)
