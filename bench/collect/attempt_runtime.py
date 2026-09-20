"""Native owned-launch adapter for the acquisition collector.

Invoke before ANY collector/store publication. The helper, not this wrapper,
sets the one CLOCK_MONOTONIC envelope. Its result is a bounded observation,
never durable archive finality, notification release, or a row verdict.
Caller supplies an exclusively owned fresh delegated cgroup-v2 domain and a
trusted native helper. No provisioning, shell command or migration fallback.
Targets must not escape the domain or attack same-UID authorities.
"""
from dataclasses import dataclass
from contextlib import ExitStack
import json
import os
from pathlib import Path
import subprocess
import selectors
import sys
import stat
import time
from typing import Sequence


ENVELOPE_FD = 198
NAMESPACE_FD = 199
# Caller-side return protection only; never extends the native attempt deadline.
AUTHORITY_OBSERVATION_GRACE_NS = 1_000_000_000
AUTHORITY_POLL_INTERVAL_NS = 50_000_000


class AuthorityObservationUnavailable(ValueError):
    """No final authority observation; no kill, quiescence or witness inferred."""


@dataclass(frozen=True, init=False)
class AttemptEnvelope:
    """Consumed native bootstrap IPC; cooperative checks, not deadline authority.

    The two native processes enforce expiry independently of this object and
    all collector I/O. Inherited pipe ownership is a trusted-launch protocol,
    not authentication against malicious same-UID processes. This instance
    cannot be transferred to another process or renew its absolute deadline.
    """
    start_ns: int
    deadline_ns: int
    primary_pid: int
    guardian_pid: int
    pid: int
    cgroup: Path
    peers: list
    namespace_fd: int | None

    def __init__(self, value, cgroup):
        for name in ('start_ns', 'deadline_ns', 'primary_pid', 'guardian_pid'):
            object.__setattr__(self, name, value[name])
        object.__setattr__(self, 'pid', os.getpid())
        object.__setattr__(self, 'cgroup', Path(cgroup))
        object.__setattr__(self, 'peers', [])
        object.__setattr__(self, 'namespace_fd', None)
        try:
            for pid in (self.primary_pid, self.guardian_pid):
                self.peers.append(os.pidfd_open(pid))
            self.check()
            # This is a corroborating admission observation, not the mechanism
            # that contains the process: clone3 created it in this domain.
            if str(self.pid) not in (self.cgroup / 'cgroup.procs').read_text().splitlines():
                raise RuntimeError('collector not in its supplied attempt domain')
        except BaseException:
            self.close()
            raise

    @classmethod
    def inherit(cls, cgroup, budget_ns, *, namespace_fd=None):
        """Consume bootstrap IPC and own the optional collector-only reference.

        The namespace crosses exactly one exec boundary. Clear inheritability
        before any actor launch, and retain ownership until close, including
        cleanup on a rejected envelope. It is never a proxy capability.
        """
        if sys.platform != 'linux':
            raise RuntimeError('contained acquisition requires Linux native bootstrap')
        if namespace_fd is not None and (type(namespace_fd) is not int or namespace_fd != NAMESPACE_FD):
            raise ValueError('native namespace descriptor required')
        import fcntl
        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError('duplicate native envelope field')
                result[key] = value
            return result
        try:
            with ExitStack() as references:
                if namespace_fd is not None:
                    os.fstat(namespace_fd)
                    references.callback(os.close, namespace_fd)
                    os.set_inheritable(namespace_fd, False)
                    if fcntl.ioctl(namespace_fd, 0xb703) != 0x10000000:
                        raise ValueError('host reference is not a user namespace')
                with os.fdopen(ENVELOPE_FD, 'rb', buffering=0) as pipe:
                    if (not stat.S_ISFIFO(os.fstat(pipe.fileno()).st_mode) or
                            fcntl.fcntl(pipe.fileno(), fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY):
                        raise ValueError('native envelope pipe required')
                    os.set_blocking(pipe.fileno(), False)
                    data = os.read(pipe.fileno(), 513)
                    if len(data) > 512 or not data.endswith(b'\n') or os.read(pipe.fileno(), 1):
                        raise ValueError('incomplete native envelope')
                value = json.loads(data, object_pairs_hook=unique)
                fields = {'version', 'start_ns', 'deadline_ns', 'primary_pid', 'guardian_pid'}
                if (not isinstance(value, dict) or set(value) != fields or
                        any(type(v) is not int for v in value.values()) or value['version'] != 1 or
                        type(budget_ns) is not int or
                        not 0 <= value['start_ns'] < value['deadline_ns'] <= 2**64 - 1 or
                        value['deadline_ns'] - value['start_ns'] != budget_ns or
                        not 0 < value['primary_pid'] < 2**31 or not 0 < value['guardian_pid'] < 2**31 or
                        value['primary_pid'] == value['guardian_pid']):
                    raise ValueError('invalid native attempt envelope')
                envelope = cls(value, cgroup)
                object.__setattr__(envelope, 'namespace_fd', namespace_fd)
                references.pop_all()  # ownership transferred to envelope.close
                return envelope
        except (OSError, ValueError) as exc:
            raise RuntimeError('contained acquisition native bootstrap unavailable: ' + str(exc)) from exc

    def check(self):
        import select
        if (os.getpid() != self.pid or os.getppid() != self.primary_pid or
                len(self.peers) != 2 or time.monotonic_ns() >= self.deadline_ns):
            raise RuntimeError('contained acquisition authority absent or expired')
        poll = select.poll()
        for peer in self.peers:
            poll.register(peer, select.POLLIN)
        if poll.poll(0):
            raise RuntimeError('contained acquisition authority exited')

    def cutoff(self, proposed_ns):
        self.check()
        return min(proposed_ns, self.deadline_ns)

    def observation(self):
        self.check()
        return {'version': 1, 'start_ns': self.start_ns, 'deadline_ns': self.deadline_ns,
                'primary_pid': self.primary_pid, 'guardian_pid': self.guardian_pid,
                'collector_pid': self.pid, 'finality': 'unestablished'}

    def close(self):
        for peer in self.peers:
            os.close(peer)
        self.peers.clear()
        if self.namespace_fd is not None:
            descriptor = self.namespace_fd
            object.__setattr__(self, 'namespace_fd', None)
            os.close(descriptor)


@dataclass(frozen=True)
class LaunchObservation:
    """Primary-authority observations only; guardian actions may be unobserved.

    kill_requested means at least one cgroup.kill write returned success, not
    delivery or exit. kill_failed preserves any failed write even after retry.
    subtree_empty is a separate sampled kernel observation, never pin release.
    """
    start_ns: int
    deadline_ns: int
    outcome: str
    kill_attempted: bool
    kill_requested: bool
    kill_failed: bool
    subtree_empty: bool
    target_status: int | None

    @property
    def durable_final_witness(self) -> bool:
        return False


def parse_observation(data: bytes, returncode: int) -> LaunchObservation:
    """Strict diagnostic protocol, not an arbitrary quiescence Boolean API."""
    if len(data) > 512 or not data.endswith(b"\n"):
        raise ValueError("missing or oversized native observation")

    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate observation field")
            result[key] = value
        return result

    try:
        value = json.loads(data, object_pairs_hook=unique)
    except (ValueError, UnicodeError) as exc:
        raise ValueError("invalid native observation") from exc
    fields = {"version", "start_ns", "deadline_ns", "outcome", "kill_attempted", "kill_requested", "kill_failed", "subtree_empty", "target_status"}
    if not isinstance(value, dict) or set(value) != fields or type(value["version"]) is not int or value["version"] != 1:
        raise ValueError("unknown native observation schema")
    for key in ("start_ns", "deadline_ns"):
        if type(value[key]) is not int or not 0 <= value[key] <= 2**64 - 1:
            raise ValueError("invalid envelope integer")
    for key in ("kill_attempted", "kill_requested", "kill_failed", "subtree_empty"):
        if type(value[key]) is not bool:
            raise ValueError("invalid observation flag")
    if value["kill_attempted"] != (value["kill_requested"] or value["kill_failed"]):
        raise ValueError("kill request/result contradiction")
    status = value["target_status"]
    if status is not None and (type(status) is not int or not 0 <= status <= 2**32 - 1):
        raise ValueError("invalid raw wait status")
    outcome = value["outcome"]
    if outcome not in ("bootstrap", "natural", "target_failed", "deadline", "authority", "descendants"):
        raise ValueError("unknown native outcome")
    if outcome != "bootstrap" and value["deadline_ns"] <= value["start_ns"]:
        raise ValueError("invalid immutable envelope")
    if (returncode == 0) != (outcome == "natural"):
        raise ValueError("native exit/observation contradiction")
    if outcome == "natural" and (not value["subtree_empty"] or value["kill_attempted"] or status != 0):
        raise ValueError("natural completion without clean subtree observation")
    if outcome == "target_failed" and (not value["subtree_empty"] or status in (None, 0)):
        raise ValueError("missing failed target exit")
    return LaunchObservation(**{k: v for k, v in value.items() if k != "version"})


def run_contained(helper: Path, cgroup: Path, budget_ns: int, argv: Sequence[str], *,
                  handoff=False, namespace_fd=None) -> LaunchObservation:
    """One real helper invocation; no retry or envelope extension on failure.

    Native kill acknowledgement and subtree observation remain separate. This
    function cannot grant durable final-prefix success, even on natural exit.
    """
    if sys.platform != "linux":
        raise RuntimeError("native Linux containment is not executed on this platform")
    if type(budget_ns) is not int or not 0 < budget_ns <= 2**64 - 1:
        raise ValueError("positive u64 budget required")
    helper, cgroup = Path(helper), Path(cgroup)
    if not helper.is_absolute() or not helper.is_file() or not os.access(helper, os.X_OK):
        raise ValueError("explicit real helper executable required")
    with helper.open("rb") as stream:
        if stream.read(4) != b"\x7fELF":
            raise ValueError("native ELF helper required, not a script")
    if not cgroup.is_absolute() or not argv or not Path(argv[0]).is_absolute():
        raise ValueError("absolute existing cgroup and executable required")
    if isinstance(argv, (str, bytes)) or len(argv) > 256 or any(not isinstance(a, str) or "\0" in a for a in argv):
        raise ValueError("invalid target argv")
    # Targets cannot inherit this pipe: the native gate closes management FDs
    # and redirects stdio before exec. No caller-provided success predicate.
    if type(handoff) is not bool:
        raise ValueError('handoff must be Boolean')
    if namespace_fd is not None and (not handoff or type(namespace_fd) is not int or not 3 <= namespace_fd <= 127):
        raise ValueError('namespace handoff requires an explicit FD in [3,127]')
    command = [str(helper), "--cgroup", str(cgroup), "--budget-ns", str(budget_ns)]
    if handoff:
        command.append('--handoff')
    if namespace_fd is not None:
        command.extend(['--namespace-fd', str(namespace_fd)])
    command.extend(['--', *argv])
    # Charge launch time too. This is not the native CLOCK_MONOTONIC origin,
    # nor a replacement for either independent authority's attempt deadline.
    cutoff = time.monotonic_ns() + budget_ns + AUTHORITY_OBSERVATION_GRACE_NS
    process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, bufsize=0, close_fds=True,
                               pass_fds=() if namespace_fd is None else (namespace_fd,))
    try:
        assert process.stdout is not None
        fd = process.stdout.fileno()
        os.set_blocking(fd, False)
        data = bytearray()
        eof = False
        with selectors.DefaultSelector() as selector:
            selector.register(fd, selectors.EVENT_READ)
            while True:
                remaining = cutoff - time.monotonic_ns()
                if remaining <= 0:
                    raise AuthorityObservationUnavailable('absent final authority observation at caller cutoff')
                code = process.poll()
                if eof and code is not None:
                    break
                # A small cap also avoids selector timeout overflow for u64 budgets.
                try:
                    ready = selector.select(min(remaining, AUTHORITY_POLL_INTERVAL_NS) / 1_000_000_000)
                    if ready and not eof:
                        chunk = os.read(fd, 513 - len(data))
                        if chunk:
                            data.extend(chunk)
                            if len(data) > 512:
                                raise ValueError('oversized native observation')
                        else:
                            eof = True
                            selector.unregister(fd)
                except (BlockingIOError, InterruptedError):
                    continue  # always recheck the same absolute cutoff
        if not data:
            raise AuthorityObservationUnavailable('absent final authority observation at primary exit')
        observation = parse_observation(bytes(data), code)
        if observation.outcome != "bootstrap" and observation.deadline_ns - observation.start_ns != budget_ns:
            raise ValueError("helper changed the immutable attempt envelope")
        return observation
    except BaseException:
        # Request primary death only. The independent guardian still owns target
        # subtree killing. Neither a signal request nor poll certifies cleanup.
        try:
            process.kill()
        except OSError:
            pass
        try:
            process.poll()
        except OSError:
            pass
        raise
    finally:
        if process.stdout is not None:
            process.stdout.close()
        # Deliberately no wait(), communicate(), or Popen context-manager exit:
        # even SIGKILL cannot promise synchronous process termination.
