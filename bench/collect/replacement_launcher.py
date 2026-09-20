"""Single-use replacement broker, prestarted inside the producer scope.

Create before collector threads. Only this single-threaded subprocess forks and
reaps the replacement; recovery threads use bounded serialized IPC. on_spawn
must promptly register evidence while the child is parked, before exec release.
Logs are opened once here, never passed from a recovery thread. close requests
bounded direct-child cleanup, NOT subtree quiescence, log durability or finality.
The caller must quiesce ProducerScope before archive finish. The broker owns
silent-peer TERM/+hard-stop actions on a preopened old-process pidfd. Its
nonblocking loop services action deadlines before IPC, independently of parent
archive/journal work. This is not hard real-time scheduling or kernel finality.
"""
from contextlib import contextmanager
import json
import math
import os
from pathlib import Path
import select
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

from attempt_runtime import AttemptEnvelope
from creator_observer import StartupObservation, Session, matched_observation

_CAPTURE_LISTS = {'attempts': 64, 'interventions': 65536, 'startup_inventory': 1025}
_CAPTURE_FIELDS = {'schema', 'version', 'complete', 'error', 'gate', 'owned_pid',
                   'inventory_complete', 'inventory_source'}

MAX_FRAME = 65536
# The serving protocol uses Linux signal numbers, also in logical simulations.
_SIGKILL = 9


class LauncherError(RuntimeError):
    """Admission/ownership unavailable; never evidence of finality."""


def _remaining(deadline):
    remaining = (deadline - time.monotonic_ns()) / 1_000_000_000
    if remaining <= 0:
        raise LauncherError('replacement broker deadline expired')
    return min(remaining, 3600)


def _send(channel, value, deadline):
    wire = _Wire(channel)
    wire.queue(value)
    while wire.outgoing:
        _remaining(deadline)
        wire.send()
        if wire.outgoing:
            select.select([], [channel], [], min(.01, _remaining(deadline)))


def _recv(channel, deadline):
    wire = _Wire(channel)
    while True:
        _remaining(deadline)
        value = wire.receive()
        if value is not None:
            return value
        # receive may have just completed a frame, so don't wait for a further
        # byte that is not owed. Bounded polling also handles partial messages.
        time.sleep(min(.001, _remaining(deadline)))


def _argv(argv):
    if (not isinstance(argv, (list, tuple)) or not 0 < len(argv) <= 256 or
            any(not isinstance(a, str) or '\0' in a for a in argv) or
            not Path(argv[0]).is_absolute()):
        raise LauncherError('absolute executable and bounded argv required')
    return list(argv)


def _spawn(argv, *, before_exec, **kwargs):
    return subprocess.Popen(argv, preexec_fn=before_exec, **kwargs)


class NativeLauncherRuntime:
    """Linux process/transport adapter. open owns prearming and scoped spawn.

    Returns (control socket, broker process, argv); process supports pid/poll/kill.
    An injected runtime must validate its envelope/scope and pin old identity
    before output or spawn. Logical runtimes establish no native containment.
    """
    def open(self, output, envelope, scope, old_pid):
        if threading.active_count() != 1:
            raise LauncherError('broker creation requires single-threaded collector')
        if not isinstance(envelope, AttemptEnvelope):
            raise LauncherError('live AttemptEnvelope required')
        envelope.check()
        if sys.platform != 'linux':
            raise LauncherError('replacement broker requires Linux')
        if scope.envelope is not envelope:
            raise LauncherError('foreign producer scope')
        process = None
        channel, child = socket.socketpair()
        logs = []
        old_fd = None
        try:
            if type(old_pid) is not int or old_pid <= 0:
                raise LauncherError('positive old_pid required for prearming')
            old_fd = os.pidfd_open(old_pid)
            if select.select([old_fd], [], [], 0)[0]:
                raise LauncherError('old process already exited')
            for name in ('replacement.stdout', 'replacement.stderr'):
                logs.append(os.open(Path(output) / name,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600))
            argv = [sys.executable, '-B', str(Path(__file__).resolve()),
                '--broker', str(child.fileno()), str(logs[0]), str(logs[1]),
                str(envelope.start_ns), str(envelope.deadline_ns),
                str(old_pid), str(old_fd)]
            process = scope.spawn(argv, _spawn,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, close_fds=True,
                pass_fds=(child.fileno(), *logs, old_fd))
            return channel, process, argv
        except BaseException:
            channel.close()
            if process is not None:
                process.kill()
                process.poll()
            raise
        finally:
            child.close()
            for fd in logs:
                os.close(fd)
            if old_fd is not None:
                os.close(old_fd)


class ReplacementLauncher:
    """One immutable attempt and replacement. runtime is an optional OS seam.

    Default runtime requires Linux, real AttemptEnvelope and ProducerScope.
    Injected runtimes implement NativeLauncherRuntime.open's ownership contract;
    they do not relax IPC, registration-before-exec or immutable budget rules.
    Public pid/argv identify the broker for collector-side CPU rostering.
    output must exist; logs are exclusive creates, after old_pid prearming.
    """
    def __init__(self, output, envelope, scope, *, old_pid=None, runtime=None):
        self._envelope = envelope
        self._binding = (envelope.start_ns, envelope.deadline_ns, envelope.pid)
        self._deadline = envelope.deadline_ns
        self._lock = threading.Lock()
        self._admitted = self._closed = False
        self._old_pid = old_pid
        self._recovery = None
        self._process = None
        self._channel, self._process, self.argv = (runtime or NativeLauncherRuntime()).open(
            output, envelope, scope, old_pid)
        self.pid = self._process.pid
        try:
            if _recv(self._channel, self._deadline) != {'ready': True}:
                raise LauncherError('invalid broker startup')
        except BaseException:
            self._fault()
            self._process.kill()
            self._process.poll()
            raise

    def _check(self):
        if self._closed:
            raise LauncherError('replacement launcher closed')
        self._envelope.check()
        if self._binding != (self._envelope.start_ns, self._envelope.deadline_ns, self._envelope.pid):
            raise LauncherError('attempt envelope changed')
        _remaining(self._deadline)

    def _fault(self):
        self._admitted = self._closed = True
        try:
            self._channel.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self._channel.close()

    @contextmanager
    def _serialized(self, deadline=None):
        if self._closed:
            raise LauncherError('replacement launcher closed')
        deadline = self._deadline if deadline is None else min(deadline, self._deadline)
        if not self._lock.acquire(timeout=_remaining(deadline)):
            raise LauncherError('broker serialization deadline expired')
        try:
            self._check()
            yield
        except BaseException:
            self._fault()
            raise
        finally:
            self._lock.release()

    def begin_recovery(self, old_pid, hard_stop_s, recovery_s):
        """Start silent-peer timing/actions, before caller does any filesystem work.

        Identity is the constructor's pinned process, not a reopened numeric PID.
        Returns a raw observation with immutable origin/deadlines; no rollback
        policy, readiness, descendant exit, or kernel-reference inference.
        """
        if type(old_pid) is not int or old_pid != self._old_pid:
            raise LauncherError('old process differs from prearmed identity')
        hard, recovery = _durations(hard_stop_s, recovery_s)
        with self._serialized():
            if self._recovery is not None and self._recovery['origin_ns'] is not None:
                raise LauncherError('recovery already begun')
            _send(self._channel, {'begin': old_pid, 'hard_stop_ns': hard,
                                  'recovery_ns': recovery}, self._deadline)
            reply = _recv(self._channel, self._deadline)
            self._recovery = _observation(reply)
            return dict(self._recovery)

    def recovery_observation(self):
        """Bounded-size raw action/exit snapshot; raises if IPC is unavailable."""
        with self._serialized():
            _send(self._channel, {'recovery_observation': True}, self._deadline)
            self._recovery = _observation(_recv(self._channel, self._deadline))
            return dict(self._recovery)

    def launch(self, argv, *, on_spawn):
        """Register parked PID synchronously, then release exec exactly once."""
        with self._serialized():
            if self._admitted:
                raise LauncherError('replacement admission permanently closed')
            self._admitted = True
            command = _argv(argv)
            if not callable(on_spawn):
                raise LauncherError('on_spawn callback required')
            _send(self._channel, {'launch': command}, self._deadline)
            parked = _recv(self._channel, self._deadline)
            if set(parked) != {'pid'} or type(parked['pid']) is not int or parked['pid'] <= 0:
                raise LauncherError('invalid parked child')
            on_spawn(parked['pid'])
            self._check()  # callback cannot renew the attempt
            _send(self._channel, {'exec': True}, self._deadline)
            if _recv(self._channel, self._deadline) != {'exec': True}:
                raise LauncherError('replacement exec failed')
            return RemoteProcess(self, parked['pid'], command)

    def launch_observed(self, argv, *, expected_setups, evidence_dir, cpu, on_spawn, on_ready):
        """Observed protocol: launch_observed -> pid; exec -> ready metadata;
        capture_part(collection,index) -> one bounded item; then release -> sent.

        No whole-capture frame exists. Registration precedes exec. on_ready runs
        OUTSIDE serialization with complete capture and authority_observation;
        it binds archives/config/inventory while the actual proxy remains gated.
        It may call remote.release(), then remote.wait_gate_released(). Neither
        metadata nor a sent byte is application readiness. No automatic release.
        """
        with self._serialized():
            if self._admitted:
                raise LauncherError('replacement admission permanently closed')
            self._admitted = True
            if not callable(on_spawn) or not callable(on_ready):
                raise LauncherError('observed launch callbacks required')
            command = _observed_command(argv, expected_setups, str(evidence_dir), cpu)
            _send(self._channel, command, self._deadline)
            parked = _recv(self._channel, self._deadline)
            if set(parked) != {'pid'} or type(parked['pid']) is not int or parked['pid'] <= 0:
                raise LauncherError('invalid parked child')
            on_spawn(parked['pid'])
            self._check()
            _send(self._channel, {'exec': True}, self._deadline)
            ready = _recv(self._channel, self._deadline)
            if set(ready) != {'capture', 'counts', 'recovery'}:
                raise LauncherError('invalid observed ready metadata')
            capture, counts = ready['capture'], ready['counts']
            authority = _observation({'recovery': ready['recovery']})
            if (not isinstance(capture, dict) or set(capture) != _CAPTURE_FIELDS or
                    capture['complete'] is not True or capture['inventory_complete'] is not True or
                    capture['error'] is not None or capture['owned_pid'] != parked['pid'] or
                    capture['gate'].get('acknowledged') is not True or
                    not isinstance(counts, dict) or set(counts) != set(_CAPTURE_LISTS)):
                raise LauncherError('invalid startup capture')
            for name, bound in _CAPTURE_LISTS.items():
                count = counts[name]
                if type(count) is not int or not 1 <= count <= bound:
                    raise LauncherError('invalid startup capture count')
                capture[name] = []
                for index in range(count):
                    _send(self._channel, {'capture_part': name, 'index': index}, self._deadline)
                    part = _recv(self._channel, self._deadline)
                    if set(part) != {'collection', 'index', 'item'} or part['collection'] != name or type(part['index']) is not int or part['index'] != index or not isinstance(part['item'], dict):
                        raise LauncherError('invalid startup capture part')
                    capture[name].append(part['item'])
            if len(capture['attempts']) != expected_setups:
                raise LauncherError('startup setup count mismatch')
            _validate_capture(capture)
            remote = RemoteProcess(self, parked['pid'], command['launch_observed'])
            remote.capture, remote.evidence_dir = capture, str(evidence_dir)
            remote.authority_observation = dict(authority)
        try:
            on_ready(remote)
            self._check()
            return remote
        except BaseException:
            self._fault()
            raise

    def _request(self, request, *, deadline=None):
        deadline = self._deadline if deadline is None else min(deadline, self._deadline)
        with self._serialized(deadline):
            _send(self._channel, request, deadline)
            reply = _recv(self._channel, deadline)
            if (set(reply) != {'returncode'} or
                    (reply['returncode'] is not None and type(reply['returncode']) is not int)):
                raise LauncherError('invalid broker status')
            return reply['returncode']

    def close(self):
        """Bounded broker exit observation only; caller still quiesces scope.

        EOF requests TERM, a short grace, then KILL of the direct child. No
        descendants are inferred from that PID. Never waitpid the remote child.
        """
        self._fault()
        process = self._process
        if process is None:
            return
        cutoff = min(self._deadline, time.monotonic_ns() + 500_000_000)
        while process.poll() is None and time.monotonic_ns() < cutoff:
            time.sleep(min(0.005, max(0, cutoff - time.monotonic_ns()) / 1e9))
        # Do not kill the broker ahead of its child cleanup. The independent
        # attempt authority and parent's scope quiescence own remaining tasks.


class RemoteProcess:
    """Popen-shaped direct-child control; wait status belongs only to broker."""
    def __init__(self, launcher, pid, argv):
        self._launcher = launcher
        self.pid = pid
        self.args = argv
        self.returncode = None

    gate_observation = Session.gate_observation
    wait_gate_ready = Session.wait_gate_ready
    wait_gate_released = Session.wait_gate_released

    def release(self):
        with self._launcher._serialized():
            _send(self._launcher._channel, {'release': True}, self._launcher._deadline)
            reply = _recv(self._launcher._channel, self._launcher._deadline)
            if set(reply) != {'release'} or reply['release'].get('status') != 'sent':
                raise LauncherError('invalid measurement release')
            self.capture['gate']['release'] = reply['release']
            return reply['release']

    def poll(self):
        if self.returncode is None:
            self.returncode = self._launcher._request({'poll': True})
        return self.returncode

    def wait(self, timeout=None):
        if timeout is not None and (type(timeout) not in (int, float) or
                                    not math.isfinite(timeout) or timeout < 0):
            raise ValueError('nonnegative timeout required')
        cutoff = self._launcher._deadline
        if timeout is not None:
            cutoff = min(cutoff, time.monotonic_ns() + int(timeout * 1e9))
        while True:
            if self.returncode is not None:
                return self.returncode
            remaining = cutoff - time.monotonic_ns()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(self.args, timeout)
            try:
                self.returncode = self._launcher._request({'poll': True}, deadline=cutoff)
            except LauncherError:
                if time.monotonic_ns() >= cutoff:
                    raise subprocess.TimeoutExpired(self.args, timeout) from None
                raise
            if self.returncode is not None:
                return self.returncode
            time.sleep(max(0, min((cutoff - time.monotonic_ns()) / 1e9, 0.01)))

    def send_signal(self, sig):
        if type(sig) is not int and not isinstance(sig, signal.Signals):
            raise ValueError('integer signal required')
        if self.returncode is None:
            self.returncode = self._launcher._request({'signal': int(sig)})

    def kill(self):
        self.send_signal(_SIGKILL)

    def terminate(self):
        self.send_signal(signal.SIGTERM)


def _child(gate, out, err, argv, deadline):
    try:
        if _recv(gate, deadline) != {'exec': True}:
            os._exit(126)
        os.dup2(out, 1)
        os.dup2(err, 2)
        null = os.open('/dev/null', os.O_RDONLY)
        os.dup2(null, 0)
        # Snapshot open descriptors, including all broker/control management
        # FDs. Keep only CLOEXEC exec-result channel until exec itself closes it.
        gate.set_inheritable(False)
        for name in os.listdir('/proc/self/fd'):
            fd = int(name)
            if fd > 2 and fd != gate.fileno():
                try:
                    os.close(fd)
                except OSError:
                    pass
        _remaining(deadline)
        os.execv(argv[0], argv)
    except BaseException:
        try:
            gate.send(b'!')
        except OSError:
            pass
        os._exit(127)


def _durations(hard_stop_s, recovery_s):
    if (any(type(v) not in (int, float) or not 0 < v <= 3600
            for v in (hard_stop_s, recovery_s)) or
            not hard_stop_s < recovery_s):
        raise LauncherError('positive ordered recovery durations required')
    values = int(hard_stop_s * 1e9), int(recovery_s * 1e9)
    if not 0 < values[0] < values[1]:
        raise LauncherError('recovery durations below clock resolution')
    return values


_OBSERVATION_FIELDS = {'old_pid', 'origin_ns', 'hard_stop_deadline_ns',
    'recovery_deadline_ns', 'term_attempt_ns', 'term_errno',
    'kill_attempt_ns', 'kill_errno', 'old_exit_observed_ns'}


def _observation(reply):
    value = reply.get('recovery')
    if (set(reply) != {'recovery'} or not isinstance(value, dict) or
            set(value) != _OBSERVATION_FIELDS or
            any(v is not None and (type(v) is not int or v < 0)
                for v in value.values())):
        raise LauncherError('invalid recovery observation')
    return value


class _Recovery:
    """Fixed-size action ledger. pidfd readiness observes exit, never reaps old."""
    def __init__(self, pid, fd, deadline, adapter):
        self.adapter = adapter
        self.pid, self.fd, self.deadline = pid, fd, deadline
        self.value = dict.fromkeys(_OBSERVATION_FIELDS)
        self.value['old_pid'] = pid

    def signal(self, sig, prefix, now):
        self.value[prefix + '_attempt_ns'] = now
        try:
            self.adapter.signal_old(self.fd, sig)
            self.value[prefix + '_errno'] = 0
        except OSError as exc:
            self.value[prefix + '_errno'] = exc.errno

    def begin(self, request, now):
        if (now >= self.deadline or
                set(request) != {'begin', 'hard_stop_ns', 'recovery_ns'} or
                type(request['begin']) is not int or request['begin'] != self.pid or
                self.value['origin_ns'] is not None or
                any(type(request[k]) is not int for k in ('hard_stop_ns', 'recovery_ns')) or
                not 0 < request['hard_stop_ns'] < request['recovery_ns'] <= 3600_000_000_000):
            raise LauncherError('invalid or repeated prearmed recovery')
        self.value.update(origin_ns=now,
            hard_stop_deadline_ns=min(self.deadline, now + request['hard_stop_ns']),
            recovery_deadline_ns=min(self.deadline, now + request['recovery_ns']))
        self.signal(signal.SIGTERM, 'term', now)

    def tick(self, now):
        v = self.value
        if v['origin_ns'] is None:
            return
        if v['old_exit_observed_ns'] is None and self.adapter.old_exited(self.fd):
            v['old_exit_observed_ns'] = now
        if (now >= v['hard_stop_deadline_ns'] and v['kill_attempt_ns'] is None and
                v['old_exit_observed_ns'] is None):
            self.signal(_SIGKILL, 'kill', now)

    def pending_action(self):
        v = self.value
        return (v['origin_ns'] is not None and v['old_exit_observed_ns'] is None
                and v['kill_attempt_ns'] is None)


class _Wire:
    """At most one bounded input and output frame; one syscall per loop turn."""
    def __init__(self, channel):
        self.channel = channel
        channel.setblocking(False)
        self.incoming = bytearray()
        self.outgoing = bytearray()

    def queue(self, value):
        if self.outgoing:
            raise LauncherError('overlapping broker response')
        payload = json.dumps(value, separators=(',', ':'), allow_nan=False).encode()
        if not 0 < len(payload) <= MAX_FRAME - 4:
            raise LauncherError('oversized broker frame')
        self.outgoing.extend(struct.pack('!I', len(payload)) + payload)

    def send(self):
        try:
            count = self.channel.send(self.outgoing)
            if count == 0:
                raise LauncherError('broker channel closed')
            del self.outgoing[:count]
        except BlockingIOError:
            pass

    def receive(self):
        # Read only the current frame; a pipelined peer cannot grow the buffer.
        target = 4
        if len(self.incoming) >= 4:
            length, = struct.unpack('!I', self.incoming[:4])
            if not 0 < length <= MAX_FRAME - 4:
                raise LauncherError('invalid broker frame length')
            target += length
        if len(self.incoming) < target:
            try:
                chunk = self.channel.recv(target - len(self.incoming))
            except BlockingIOError:
                return None
            if not chunk:
                raise LauncherError('broker channel closed')
            self.incoming.extend(chunk)
            return None
        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise LauncherError('duplicate broker field')
                result[key] = value
            return result
        value = json.loads(self.incoming[4:], object_pairs_hook=unique)
        self.incoming.clear()
        if not isinstance(value, dict):
            raise LauncherError('invalid broker message')
        return value


def _validate_capture(capture):
    rows, inventory = capture['interventions'], capture['startup_inventory']
    if (capture['schema'] != 'zl4-owned-creator-ptrace' or type(capture['version']) is not int or
            capture['version'] != 1 or rows[-1].get('kind') != 'detach-complete' or
            any(type(r.get('sequence')) is not int or r['sequence'] != i + 1
                for i, r in enumerate(rows))):
        raise LauncherError('incomplete startup transcript')
    tids = [o['identity']['tid'] for o in inventory]
    if (len(set(tids)) != len(tids) or capture['owned_pid'] not in tids or
            sorted(tids) != capture['inventory_source']['tids'] or
            any(o['identity']['tgid'] != capture['owned_pid'] for o in inventory)):
        raise LauncherError('incomplete startup inventory')
    for attempt in capture['attempts']:
        for key, kind in (('entry', 'setup-entry-stop'), ('read', 'namespace-read'),
                          ('resume', 'syscall-resume'), ('exit', 'setup-exit-stop')):
            index = attempt[key]
            if type(index) is not int or not 1 <= index <= len(rows) or rows[index - 1]['kind'] != kind:
                raise LauncherError('incomplete startup attempt')
        entry, exit_row = rows[attempt['entry'] - 1], rows[attempt['exit'] - 1]
        value = exit_row['result_raw']
        pair = {'identity': attempt['identity'], 'sequence': attempt['sequence'],
                'begin_ns': entry['monotonic_ns'], 'end_ns': exit_row['monotonic_ns'],
                'return_raw': value,
                'result': {'status': 'failure', 'errno': -value} if -4095 <= value < 0
                          else {'status': 'success', 'return': value}}
        if matched_observation(capture, pair, entry['monotonic_ns'], exit_row['monotonic_ns']) is None:
            raise LauncherError('invalid startup transcript correlation')


def _observed_command(argv, expected_setups, evidence_dir, cpu):
    if (type(expected_setups) is not int or not 1 <= expected_setups <= 64 or
            type(cpu) is not int or not 0 <= cpu <= 1048575 or
            not isinstance(evidence_dir, str) or not 0 < len(evidence_dir) <= 4096 or
            '\0' in evidence_dir or not Path(evidence_dir).is_absolute()):
        raise LauncherError('invalid observed startup declaration')
    return {'launch_observed': _argv(argv), 'expected_setups': expected_setups,
            'evidence_dir': evidence_dir, 'cpu': cpu}


class NativeBrokerOS:
    """OS adapter for serve_replacements; only this owner waits its child.

    spawn returns (parked PID, exec-gate socket). Gate accepts the framed exec
    permission and closes on successful exec, or yields a byte on failure.
    old_exited observes the preopened pidfd without reaping it. All operations
    must be nonblocking except bounded wait(seconds).
    """
    now = staticmethod(time.monotonic_ns)
    wait = staticmethod(time.sleep)
    close_old = staticmethod(os.close)

    def old_exited(self, fd):
        return bool(select.select([fd], [], [], 0)[0])

    def signal_old(self, fd, sig):
        signal.pidfd_send_signal(fd, sig)

    def poll_child(self, pid):
        found, status = os.waitpid(pid, os.WNOHANG)
        return os.waitstatus_to_exitcode(status) if found else None

    def signal_child(self, pid, sig):
        os.kill(pid, sig)

    def start_observation(self, request, out, err, deadline):
        return StartupObservation.begin(request['launch_observed'],
            expected_setups=request['expected_setups'], deadline_ns=deadline,
            evidence_dir=request['evidence_dir'], stdout_fd=out, stderr_fd=err,
            before_exec=lambda: os.sched_setaffinity(0, {request['cpu']}))

    def spawn(self, argv, out, err, deadline):
        gate, child = socket.socketpair()
        try:
            pid = os.fork()
        except BaseException:
            gate.close()
            child.close()
            raise
        if pid == 0:
            gate.close()
            _child(child, out, err, argv, deadline)
            os._exit(127)
        child.close()
        return pid, gate


def serve_replacements(channel, out, err, start, deadline, old_pid, old_fd, *, adapter=None):
    """Serve one owned launch on a connected stream, owning channel and old_fd.

    CLI and logical runtimes use this same action-before-IPC loop. adapter uses
    NativeBrokerOS's OS interface; simulations do not prove Linux containment.
    Frames are big-endian u32 length plus a JSON object, at most MAX_FRAME bytes
    including header. One request/reply at a time: ready, begin/observation,
    launch/parked PID, exec, poll/signal. Observed launch uses exact fields
    launch_observed/expected_setups/evidence_dir/cpu, then exec permission;
    ready carries capture scalars, three collection counts and authority snapshot.
    capture_part/index reads one item (collection/index/item response), bounded
    by the declared count and MAX_FRAME. release is separate and returns only
    the sent observation; the parent must observe the proxy's publication.
    EOF permanently closes admission but
    does not cancel an armed hard stop. start/deadline are immutable nanoseconds.
    """
    adapter = adapter or NativeBrokerOS()
    pid = None
    code = None
    gate = None
    gate_wire = None
    startup = session = None
    state = 'idle'
    disconnected = False
    cleanup_at = None
    recovery = _Recovery(old_pid, old_fd, deadline, adapter)
    wire = _Wire(channel)

    def poll():
        nonlocal code
        if pid is not None and code is None and startup is None:
            code = adapter.poll_child(pid)
        return code

    def kill_child(sig):
        if startup is not None:
            startup.cancel()
            return
        if pid is not None and poll() is None:
            try:
                adapter.signal_child(pid, sig)
            except ProcessLookupError:
                pass

    try:
        if not 0 <= start <= adapter.now() < deadline:
            raise LauncherError('invalid broker envelope')
        wire.queue({'ready': True})
        while True:
            now = adapter.now()
            # Action/expiry always precedes IPC, including partial requests,
            # blocked replies, parked children and stalled exec-result reads.
            recovery.tick(now)
            poll()
            if now >= deadline:
                kill_child(_SIGKILL)
                break
            recovery_end = recovery.value['recovery_deadline_ns']
            if recovery_end is not None and now >= recovery_end and state in ('parked', 'exec', 'observed-parked', 'startup', 'binding'):
                kill_child(_SIGKILL)
                state = 'expired'
                disconnected = True
            if disconnected:
                if cleanup_at is None:
                    kill_child(signal.SIGTERM)
                    cleanup_at = min(deadline, now + 100_000_000)
                if now >= cleanup_at:
                    kill_child(_SIGKILL)
                if (pid is None or code is not None or now >= cleanup_at + 100_000_000) and not recovery.pending_action():
                    break
            else:
                try:
                    if state == 'startup':
                        if startup.advance() == 'ready':
                            session = startup.take_session()
                            startup = None
                            capture = session.capture
                            if set(capture) != _CAPTURE_FIELDS | set(_CAPTURE_LISTS):
                                raise LauncherError('unexpected startup capture fields')
                            wire.queue({'capture': {k: capture[k] for k in _CAPTURE_FIELDS},
                                        'counts': {k: len(capture[k]) for k in _CAPTURE_LISTS},
                                        'recovery': dict(recovery.value)})
                            state = 'binding'
                    if wire.outgoing:
                        wire.send()
                    elif state == 'exec':
                        if gate_wire.outgoing:
                            gate_wire.send()
                        else:
                            try:
                                result = gate.recv(1)
                            except BlockingIOError:
                                result = None
                            if result == b'':
                                gate.close()
                                gate = None
                                state = 'running'
                                wire.queue({'exec': True})
                            elif result is not None:
                                raise LauncherError('replacement exec failed')
                    else:
                        request = wire.receive()
                        if request is not None:
                            now = adapter.now()
                            recovery.tick(now)
                            if now >= deadline:
                                kill_child(_SIGKILL)
                                break
                            if 'begin' in request:
                                recovery.begin(request, now)
                                wire.queue({'recovery': recovery.value})
                            elif request == {'recovery_observation': True}:
                                wire.queue({'recovery': recovery.value})
                            elif set(request) == {'launch_observed', 'expected_setups', 'evidence_dir', 'cpu'} and state == 'idle':
                                _observed_command(request['launch_observed'], request['expected_setups'], request['evidence_dir'], request['cpu'])
                                if recovery_end is not None and now >= recovery_end:
                                    raise LauncherError('recovery admission expired')
                                startup = adapter.start_observation(request, out, err, deadline)
                                pid = startup.pid
                                state = 'observed-parked'
                                wire.queue({'pid': pid})
                            elif request == {'exec': True} and state == 'observed-parked':
                                startup.permit_exec()
                                state = 'startup'
                            elif set(request) == {'capture_part', 'index'} and state == 'binding':
                                name, index = request['capture_part'], request['index']
                                if name not in _CAPTURE_LISTS or type(index) is not int or not 0 <= index < len(session.capture[name]):
                                    raise LauncherError('invalid capture part')
                                wire.queue({'collection': name, 'index': index, 'item': session.capture[name][index]})
                            elif request == {'release': True} and state == 'binding':
                                wire.queue({'release': session.release()})
                                state = 'running'
                            elif set(request) == {'launch'} and state == 'idle':
                                if recovery_end is not None and adapter.now() >= recovery_end:
                                    raise LauncherError('recovery admission expired')
                                argv = _argv(request['launch'])
                                pid, gate = adapter.spawn(argv, out, err, deadline)
                                gate_wire = _Wire(gate)
                                state = 'parked'
                                wire.queue({'pid': pid})
                            elif request == {'exec': True} and state == 'parked':
                                gate_wire.queue({'exec': True})
                                state = 'exec'
                            elif request == {'poll': True} and state in ('binding', 'running'):
                                wire.queue({'returncode': poll()})
                            elif (set(request) == {'signal'} and state == 'running' and
                                  type(request['signal']) is int and 0 < request['signal'] < signal.NSIG):
                                kill_child(request['signal'])
                                wire.queue({'returncode': poll()})
                            else:
                                raise LauncherError('unknown broker operation')
                except Exception:
                    # Even malformed/deep JSON or a failed fork must not unwind
                    # a previously armed old-process action deadline.
                    disconnected = True
                    channel.close()
            # No blocking socket operation or filesystem RPC belongs in this
            # owner. A short poll also services exit observations without busy
            # spinning on an already-readable pidfd or incomplete frame.
            cutoff = deadline
            if recovery.pending_action():
                cutoff = min(cutoff, recovery.value['hard_stop_deadline_ns'])
            adapter.wait(max(0, min(0.002, (cutoff - adapter.now()) / 1e9)))
    finally:
        if gate is not None:
            gate.close()
        kill_child(_SIGKILL)
        # Nonblocking reap only. Scope quiescence owns tasks that did not exit.
        poll()
        # Never call blocking Session.close / StartupObservation.close here.
        # Scope owns eventual cleanup; retained handles live through partial IPC.
        if session is not None:
            if session.gate is not None:
                os.close(session.gate)
                session.gate = None
            for fd in session.fds:
                os.close(fd)
            session.fds.clear()
        channel.close()
        adapter.close_old(old_fd)


if __name__ == '__main__':
    if sys.platform != 'linux' or len(sys.argv) != 9 or sys.argv[1] != '--broker':
        raise SystemExit(2)
    control, stdout, stderr, start_ns, deadline_ns, old_pid, old_fd = map(int, sys.argv[2:])
    try:
        serve_replacements(socket.socket(fileno=control), stdout, stderr, start_ns, deadline_ns, old_pid, old_fd)
    except BaseException:
        raise SystemExit(2)
