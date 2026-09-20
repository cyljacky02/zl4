"""Startup-only Linux x86-64 owned-child ptrace observation (not attestation).

launch() never attaches to an existing PID. Use from a single-threaded launcher.
The exec'd program MUST honor ZL4_CREATOR_MEASUREMENT_GATE_FD: after all
workers finish startup, main writes R then reads G before releasing workers. Observer detaches before release().
This gate is a harness protocol, not a claim that arbitrary programs obey it.
All startup intervention is retained; no capable/security-hook result is read.
GET_SYSCALL_INFO needs Linux >= 5.3. Compat/x32, fork/vfork, signals during setup,
missing attempts, unsupported procfs, and timeout fail closed and kill the owned
child. Namespace FDs remain owned by the returned session until close().
"""
import ctypes
import json
from collections import deque
from dataclasses import dataclass
import socket
import os
from pathlib import Path
import platform
import signal
import struct
import threading
import time

SCHEMA = "zl4-owned-creator-ptrace"
SIGTRAP = 5
# Linux signal numbers at the injectable startup boundary (also on Windows).
STARTUP_STOP, STARTUP_CONT, STARTUP_KILL = 19, 18, 9
WALL = 0x40000000
TRACEME, CONT, SYSCALL, DETACH = 0, 7, 24, 17
SETOPTIONS, GETEVENTMSG, GET_SYSCALL_INFO = 0x4200, 0x4201, 0x420e
OPTIONS = 1 | 2 | 4 | 8 | 16 | 0x100000  # syscall, fork/vfork/clone/exec, EXITKILL
AUDIT_X86_64 = 0xc000003e


class ObserverError(RuntimeError):
    def __init__(self, message, capture):
        super().__init__(message)
        self.capture = capture


def _ptrace(request, pid, address=0, data=0):
    libc = ctypes.CDLL(None, use_errno=True)
    call = libc.ptrace
    call.restype = ctypes.c_long
    call.argtypes = [ctypes.c_uint, ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p]
    result = call(request, pid, address, data)
    if result == -1:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    return result


def _syscall(tid):
    buffer = ctypes.create_string_buffer(88)
    size = _ptrace(GET_SYSCALL_INFO, tid, len(buffer), ctypes.addressof(buffer))
    data = buffer.raw
    op, arch = data[0], struct.unpack_from("=I", data, 4)[0]
    if arch != AUDIT_X86_64 or op not in (1, 2) or size < (80 if op == 1 else 33):
        raise ValueError("unsupported syscall-info ABI/op/size")
    value = struct.unpack_from("=Q" if op == 1 else "=q", data, 24)[0]
    if op == 1 and value & 0x40000000:
        raise ValueError("x32 ABI unsupported")
    return op, value, list(struct.unpack_from("=6Q", data, 32)) if op == 1 else None


def _startup_text(path):
    with path.open() as source:
        text = source.read(8193)
    if len(text) > 8192:
        raise ValueError('startup procfs item exceeds bound')
    return text


def _stat(path, tid):
    raw = _startup_text(path)
    close = raw.rfind(")")
    if close < 0 or int(raw.split("(", 1)[0]) != tid:
        raise ValueError("task stat mismatch")
    ticks = int(raw[close + 1:].split()[19])
    return ticks, raw


def _observe(pid, tid, fds):
    import fcntl
    root = Path("/proc")
    task = root / str(pid) / "task" / str(tid)
    before = time.monotonic_ns()
    ticks, stat_before = _stat(task / "stat", tid)
    def ns(path, kind):
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
        fds.append(fd)
        if fcntl.ioctl(fd, 0xb703) != kind:
            raise ValueError("wrong namespace FD type")
        value = os.fstat(fd)
        return {"device": value.st_dev, "inode": value.st_ino, "retained_handle": True}
    user = ns(task / "ns/user", 0x10000000)
    view = ns(root / "1/ns/pid", 0x20000000)
    status = _startup_text(task / "status")
    fields = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
    if int(fields["Tgid"]) != pid or int(fields["Pid"]) != tid:
        raise ValueError("proc task IDs disagree")
    ticks_after, stat_after = _stat(task / "stat", tid)
    if ticks != ticks_after:
        raise ValueError("task incarnation changed")
    return {"identity": {"boot_id": _startup_text(root / "sys/kernel/random/boot_id").strip(),
                         "procfs_ns": {k: view[k] for k in ("device", "inode")},
                         "tgid": pid, "tid": tid, "start_ticks": ticks},
            "before_ns": before, "after_ns": time.monotonic_ns(), "user_ns": user,
            "status": status, "stat_before": stat_before, "stat_after": stat_after}


class Session:
    """Owns the child, measurement gate and retained namespace FDs.

    close() kills an unfinished child; callers may waitpid/reap it themselves.
    Do not use from a launcher with another child-reaping thread/handler.
    """
    def __init__(self, pid, gate, fds, capture, evidence_dir=None):
        self.pid, self.gate, self.fds, self.capture = pid, gate, fds, capture
        self.returncode = None
        self.evidence_dir = evidence_dir

    def poll(self):
        if self.returncode is None:
            got, status = os.waitpid(self.pid, os.WNOHANG)
            if got:
                self.returncode = os.waitstatus_to_exitcode(status)
        return self.returncode

    def wait(self, timeout=None):
        import subprocess
        deadline = None if timeout is None else time.monotonic() + timeout
        while self.poll() is None:
            if deadline is not None and time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired(["owned-proxy", str(self.pid)], timeout)
            time.sleep(.001)
        return self.returncode

    def send_signal(self, sig):
        if self.poll() is None:
            os.kill(self.pid, sig)

    def kill(self):
        self.send_signal(signal.SIGKILL)

    def terminate(self):
        self.send_signal(signal.SIGTERM)

    @property
    def gate_observation(self):
        """Raw retained ack/binding/release observations, not application readiness."""
        return self.capture["gate"]

    def wait_gate_ready(self):
        """launch already waits synchronously for actual all-worker gate ack."""
        if not self.capture["complete"] or not self.capture["gate"]["acknowledged"]:
            raise ValueError("creator gate was not observed ready")
        return self.capture["gate"]

    def wait_gate_released(self, timeout=5):
        """Observe actual proxy release publication; sent-byte alone is not it."""
        if self.evidence_dir is None or not self.capture["gate"].get("proxy_bound"):
            raise ValueError("proxy gate journal not bound")
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            text = (Path(self.evidence_dir) / "creator-gate.jsonl").read_text()
            if text.endswith("\n"):
                rows = [json.loads(line) for line in text.splitlines()]
                if any(r["phase"] == "error" for r in rows):
                    self.capture["gate"]["terminal_rows"] = rows
                    raise ValueError("proxy gate reported failure")
                if len(rows) == 3 and rows[-1]["phase"] == "released":
                    row = rows[-1]
                    first = self.capture["gate"]["startup_rows"][0]
                    if (rows[:2] != self.capture["gate"]["startup_rows"] or
                            any(row[k] != first[k] for k in ("schema", "version", "run_id", "pid", "tid", "workers", "gate_fd")) or
                            row["sequence"] != 3 or row["error_name"] is not None or
                            type(row["monotonic_ns"]) is not int or
                            row["monotonic_ns"] < self.capture["gate"]["release"]["before_ns"]):
                        raise ValueError("proxy release identity/clock mismatch")
                    self.capture["gate"]["released"] = row
                    return row
            if self.poll() is not None:
                raise ValueError("proxy exited before observed release")
            time.sleep(.001)
        raise TimeoutError("proxy release publication timeout")

    def release(self):
        if not self.capture["complete"] or self.gate is None:
            raise ValueError("measurement gate unavailable")
        before = time.monotonic_ns()
        try:
            if os.write(self.gate, b"G") != 1:
                raise OSError("short measurement release")
            self.capture["gate"]["release"] = {"before_ns": before, "after_ns": time.monotonic_ns(), "status": "sent"}
            return self.capture["gate"]["release"]
        except OSError as exc:
            self.capture["gate"]["error"] = str(exc)
            raise
        finally:
            os.close(self.gate)
            self.gate = None

    def close(self):
        if self.gate is not None:
            os.close(self.gate)
            self.gate = None
        try:
            if self.poll() is None:
                self.kill()
                self.wait(timeout=2)
        except (ChildProcessError, ProcessLookupError):
            pass
        for fd in self.fds:
            os.close(fd)
        self.fds.clear()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


@dataclass(frozen=True)
class StartupWait:
    """One externally observed owned wait status, decoded by StartupOS."""
    tid: int
    kind: str
    signal: int = 0
    event: int = 0
    returncode: int | None = None


class StartupOS:
    """Public Linux OS/clock boundary for owned startup and portable fixtures.

    wait_status and read_ack MUST be nonblocking. observe reads one thread's
    procfs files: bounded work, not a kernel/filesystem latency guarantee.
    spawn and close are lifecycle actions, never called by advance().
    """
    monotonic_ns = staticmethod(time.monotonic_ns)
    ptrace = staticmethod(_ptrace)
    syscall = staticmethod(_syscall)
    observe = staticmethod(_observe)
    signal = staticmethod(os.kill)

    def spawn(self, argv, fds, capture, evidence_dir, before_exec, stdout_fd, stderr_fd):
        if platform.system() != "Linux" or platform.machine() not in ("x86_64", "amd64"):
            raise ValueError("Linux x86-64 required")
        if threading.active_count() != 1:
            raise ValueError("fork launcher must be single-threaded")
        for redirect in (stdout_fd, stderr_fd):
            if redirect is not None:
                if type(redirect) is not int or redirect < 0:
                    raise ValueError("redirect must be an open file descriptor")
                os.fstat(redirect)
        child_socket, parent_socket = socket.socketpair()
        # Only the observer endpoint is nonblocking; the target gate stays a
        # blocking protocol wait. This flag survives the Session handoff.
        parent_socket.setblocking(False)
        read_fd, write_fd = child_socket.detach(), parent_socket.detach()
        try:
            os.set_inheritable(read_fd, True)
            env = dict(os.environ, ZL4_CREATOR_MEASUREMENT_GATE_FD=str(read_fd))
            pid = os.fork()
        except BaseException:
            os.close(read_fd)
            os.close(write_fd)
            raise
        if pid == 0:
            try:
                os.close(write_fd)
                if before_exec is not None:
                    before_exec()
                if stdout_fd is not None:
                    os.dup2(stdout_fd, 1)
                if stderr_fd is not None:
                    os.dup2(stderr_fd, 2)
                # No broker/control/pidfd/namespace handle may escape exec.
                for name in os.listdir('/proc/self/fd'):
                    fd = int(name)
                    if fd > 2 and fd != read_fd:
                        try:
                            os.close(fd)
                        except OSError:
                            pass
                _ptrace(TRACEME, 0)
                os.kill(os.getpid(), signal.SIGSTOP)
                os.execvpe(argv[0], argv, env)
            except BaseException:
                os._exit(125)
        os.close(read_fd)
        return Session(pid, write_fd, fds, capture, evidence_dir), read_fd

    def wait_status(self, tid):
        got, status = os.waitpid(tid, os.WNOHANG | WALL)
        if not got:
            return None
        if os.WIFEXITED(status) or os.WIFSIGNALED(status):
            return StartupWait(got, "exit", returncode=os.waitstatus_to_exitcode(status))
        if os.WIFSTOPPED(status):
            return StartupWait(got, "stop", os.WSTOPSIG(status), status >> 16)
        raise ValueError("unexpected wait status")

    def event_child(self, tid):
        child = ctypes.c_ulong()
        self.ptrace(GETEVENTMSG, tid, 0, ctypes.addressof(child))
        return child.value

    def task_ids(self, pid):
        # Refuse an oversized inventory rather than silently truncate it.
        tids = []
        with os.scandir(f"/proc/{pid}/task") as entries:
            for entry in entries:
                tids.append(int(entry.name))
                if len(tids) > 1025:
                    raise ValueError("startup thread inventory exceeds bound")
        return tids

    def read_ack(self, gate):
        try:
            return os.read(gate, 1)
        except BlockingIOError:
            return None

    def close(self, session):
        session.close()


class StartupObservation:
    """Exclusive startup wait owner, from fork through detached gate ACK.

    begin() creates a child that cannot exec until permit_exec(). Register its
    pid with external owners BEFORE granting that permission. advance() handles
    at most one wait status, one thread snapshot, or one detach per call; it
    never sleeps, selects, binds archives, or calls caller callbacks. The owner
    must keep servicing independent deadlines between calls, including between
    procfs snapshot turns (which are explicitly not hard-real-time operations).
    capture.startup_inventory retains a source-bracketed observation of every
    parked task, main included, before ANY detach. These are observation times,
    never inferred birth times or whole-lifetime/CPU coverage. inventory_source
    retains the separately bracketed procfs enumeration checked against ptrace.

    At ready, take_session() transfers wait ownership exactly once. Binding via
    bind_proxy_gate/read_worker is a SEPARATE caller action, after handoff; an
    action/deadline owner must not perform that filesystem/RPC work itself.
    Until handoff, do not poll/waitpid the child anywhere else. On error advance
    requests SIGKILL without waiting; close() is the separate blocking cleanup.
    All methods are single-owner, nonconcurrent, on the spawning thread.
    """
    @classmethod
    def begin(cls, argv, *, expected_setups, timeout_s=10, deadline_ns=None,
              evidence_dir=None, stdout_fd=None, stderr_fd=None, before_exec=None,
              adapter=None):
        owner = cls(adapter or StartupOS(), expected_setups)
        try:
            if not argv or type(expected_setups) is not int or not 1 <= expected_setups <= 64:
                raise ValueError("predeclare 1..64 startup setup attempts")
            if type(timeout_s) not in (int, float) or not 0 < timeout_s <= 120:
                raise ValueError("timeout must be in (0,120] seconds")
            if before_exec is not None and not callable(before_exec):
                raise ValueError("launch callback must be callable")
            now = owner._os.monotonic_ns()
            if deadline_ns is not None and (type(deadline_ns) is not int or deadline_ns <= now):
                raise ValueError("startup deadline expired or invalid")
            owner.deadline_ns = now + int(timeout_s * 1_000_000_000)
            if deadline_ns is not None:
                owner.deadline_ns = min(owner.deadline_ns, deadline_ns)
            owner._session, owner._child_fd = owner._os.spawn(
                argv, owner._fds, owner.capture, evidence_dir, before_exec, stdout_fd, stderr_fd)
            owner.pid = owner._session.pid
            owner.capture["owned_pid"] = owner.pid
            owner._tracked.add(owner.pid)
            owner._waiting.append(owner.pid)
            return owner
        except Exception as exc:
            owner.close()
            owner.capture["error"] = str(exc)
            raise ObserverError(str(exc), owner.capture) from exc

    def __init__(self, adapter, expected_setups):
        self._os, self._expected = adapter, expected_setups
        self.capture = {"schema": SCHEMA, "version": 1, "complete": False,
                        "attempts": [], "interventions": [], "error": None,
                        "startup_inventory": [], "inventory_complete": False,
                        "gate": {"acknowledged": False, "proxy_bound": False, "error": None}}
        self.state = "registration"
        self.idle = False
        self.detached_all_workers = False
        self._session = None
        self._fds, self._tracked, self._pending, self._sequences = [], set(), {}, {}
        self._initialized, self._parked = set(), set()
        self._waiting = deque()
        self._idle_polls = 0
        self._stopping = self._acknowledging = False

    def _record(self, kind, tid, **extra):
        if len(self.capture["interventions"]) >= 65536:
            raise ValueError("startup transcript exceeds bound")
        row = {"sequence": len(self.capture["interventions"]) + 1, "kind": kind,
               "tid": tid, "monotonic_ns": self._os.monotonic_ns(), **extra}
        if len(json.dumps(row, separators=(',', ':'), allow_nan=False).encode()) > 60000:
            raise ValueError('startup transcript item exceeds bound')
        self.capture["interventions"].append(row)
        return row

    def permit_exec(self):
        """Caller attests registration is done; no callback runs in progression."""
        if self.state != "registration":
            raise ValueError("startup exec permission already consumed")
        self.state = "tracing"

    def _resume_or_park(self, tid):
        if self._os.monotonic_ns() >= self.deadline_ns:
            raise TimeoutError("bounded startup ptrace wait expired")
        if self._stopping:
            self._parked.add(tid)
        else:
            resumed = self._record("syscall-resume", tid, signal=0)
            if tid in self._pending and "resume" not in self._pending[tid]:
                self._pending[tid]["resume"] = resumed["sequence"]
            self._os.ptrace(SYSCALL, tid, 0, 0)
            self._waiting.append(tid)

    def advance(self):
        """Return current state after one bounded turn; never block on readiness.

        setup-observation and inventory explicitly identify procfs work. A
        failure requests kill, retains the transcript, and raises ObserverError;
        the caller still owns cleanup. No external archive action occurs here.
        """
        if self.state in ("transferred", "closed", "failed"):
            raise ValueError("startup progression no longer owns an active child")
        if self.state == "ready":
            return self.state
        try:
            if self._os.monotonic_ns() >= self.deadline_ns:
                raise TimeoutError("bounded startup ptrace wait expired")
            self.idle = False
            self._advance()
            # A procfs read or scheduler stall may cross the cutoff. Do not
            # turn that late observation into a ready result.
            if self._os.monotonic_ns() >= self.deadline_ns:
                raise TimeoutError("bounded startup ptrace wait expired")
            return self.state
        except Exception as exc:
            self.capture["error"] = str(exc)
            self.capture["complete"] = False
            self.cancel()
            raise ObserverError(str(exc), self.capture) from exc

    def _advance(self):
        if self.state == "registration":
            self.idle = True
            return
        if self.state == "setup-observation":
            tid = self._observing
            observation = self._os.observe(self.pid, tid, self._fds)
            read = self._record("namespace-read", tid, observation=observation)
            self._pending[tid].update(read=read["sequence"], identity=observation["identity"])
            self.state = "tracing"
            self._resume_or_park(tid)
            return
        if self.state == "inventory-list":
            before = self._os.monotonic_ns()
            tids = self._os.task_ids(self.pid)
            after = self._os.monotonic_ns()
            if len(tids) != len(self._parked) or set(tids) != self._parked:
                raise ValueError("parked task inventory disagrees with traced threads")
            self.capture["inventory_source"] = {"before_ns": before, "after_ns": after, "tids": sorted(tids)}
            self._inventory = deque(sorted(tids))
            self.state = "inventory"
            return
        if self.state == "inventory":
            if self._inventory:
                tid = self._inventory.popleft()
                observation = self._os.observe(self.pid, tid, self._fds)
                self.capture["startup_inventory"].append(observation)
                self._record("parked-thread-read", tid, observation=observation)
            else:
                self.capture["inventory_complete"] = True
                self._detaching = deque(sorted(self._parked))
                self.state = "detaching"
            return
        if self.state == "detaching":
            if self._detaching:
                tid = self._detaching.popleft()
                self._os.ptrace(DETACH, tid, 0, 0)
                self._record("detach", tid)
            else:
                self._os.signal(self.pid, STARTUP_CONT)
                self._record("detach-complete", self.pid)
                self.detached_all_workers = True
                self.state = "gate-ack"
            return
        if self.state == "gate-ack":
            ack = self._os.read_ack(self._session.gate)
            if ack is None:
                self.idle = True
                return
            if ack != b"R":
                raise ValueError("missing creator gate acknowledgement")
            self.capture["gate"].update(acknowledged=True, observed_ns=self._os.monotonic_ns(), fd=self._child_fd)
            self.capture["complete"] = True
            self.state = "ready"
            return
        if not self._waiting:
            if not self._stopping or self._pending or len(self.capture["attempts"]) != self._expected:
                raise ValueError("missing declared setup attempts")
            self.state = "inventory-list"
            return
        tid = self._waiting.popleft()
        status = self._os.wait_status(tid)
        if status is None:
            self._waiting.append(tid)
            self._idle_polls += 1
            # The synchronous driver sleeps only after a full empty sweep,
            # rather than once per unavailable thread ahead of ready peers.
            self.idle = self._idle_polls >= len(self._waiting)
            return
        self._idle_polls = 0
        if status.tid != tid:
            raise ValueError("wait returned an unowned task")
        if status.kind == "exit":
            self._tracked.remove(tid)
            self._record("task-exit", tid)
            if tid == self.pid:
                self._session.returncode = status.returncode
            if tid == self.pid or tid in self._pending:
                raise ValueError("owned task exited before complete detach")
            return
        if status.kind != "stop":
            raise ValueError("unexpected wait status")
        sig, event = status.signal, status.event
        self._record("stop", tid, signal=sig, event=event)
        if tid not in self._initialized:
            if sig != STARTUP_STOP:
                raise ValueError("missing initial owned task stop")
            self._os.ptrace(SETOPTIONS, tid, 0, OPTIONS)
            self._initialized.add(tid)
        elif event:
            if event in (1, 2, 3):
                child = self._os.event_child(tid)
                if child in self._tracked or child <= 0:
                    raise ValueError("duplicate or invalid traced child")
                self._tracked.add(child)
                self._waiting.append(child)
                if event != 3:
                    raise ValueError("fork/vfork unsupported: thread-only startup required")
                if len(self._tracked) > 1025:
                    raise ValueError("startup thread inventory exceeds bound")
            elif event != 4 or tid != self.pid or self._pending:
                raise ValueError("unsupported ptrace event")
        elif sig == (SIGTRAP | 0x80):
            op, value, args = self._os.syscall(tid)
            if op == 1 and value == 1 and args[0] == self._child_fd:
                if tid != self.pid or args[2] != 1 or self._pending or len(self.capture["attempts"]) != self._expected:
                    raise ValueError("gate acknowledgement before declared creator setups")
                self._acknowledging = True
                self._record("gate-acknowledge-entry", tid, fd=self._child_fd)
            elif op == 2 and self._acknowledging and tid == self.pid:
                if value != 1:
                    raise ValueError("gate acknowledgement write failed")
                self._acknowledging = False
                self._stopping = True
                self._record("detach-barrier-request", self.pid, gate_fd=self._child_fd)
                self._os.signal(self.pid, STARTUP_STOP)
            elif op == 1 and value == 425:
                if tid in self._pending or self._stopping:
                    raise ValueError("duplicate or undeclared setup entry")
                entry = self._record("setup-entry-stop", tid, syscall=425, arguments=args)
                self._sequences[tid] = self._sequences.get(tid, 0) + 1
                self._pending[tid] = {"sequence": self._sequences[tid], "entry": entry["sequence"]}
                self._observing = tid
                self.state = "setup-observation"
                return
            elif op == 2 and tid in self._pending:
                exit_row = self._record("setup-exit-stop", tid, result_raw=value)
                attempt = self._pending.pop(tid)
                attempt["exit"] = exit_row["sequence"]
                self.capture["attempts"].append(attempt)
                if len(self.capture["attempts"]) > self._expected:
                    raise ValueError("more setup attempts than declared")
        elif sig != STARTUP_STOP or not self._stopping:
            raise ValueError("unexpected signal delivery; setup continuity not established")
        self._resume_or_park(tid)

    def take_session(self):
        """Transfer the sole wait owner, still gated; caller binds then releases."""
        if self.state != "ready":
            raise ValueError("startup session not ready for transfer")
        session, self._session = self._session, None
        self.state = "transferred"
        return session

    def cancel(self):
        """Request SIGKILL only. No waits or archive work; close separately."""
        if self._session is None or self.state == "failed":
            return
        self.state = "failed"
        self.capture["complete"] = False
        for tid in self._tracked:
            try:
                self._os.signal(tid, STARTUP_KILL)
            except ProcessLookupError:
                pass

    def close(self):
        """Blocking cleanup outside progression; no-op after Session transfer."""
        if self._session is not None:
            self.cancel()
            self._os.close(self._session)
            self._session = None
            self.state = "closed"


def launch(argv, *, expected_setups, timeout_s=10, evidence_dir=None, stdout_fd=None, stderr_fd=None,
           before_exec=None, on_spawn=None, read_worker=None):
    """Synchronous compatibility driver; binding is not part of advance().

    ALL setup attempts (including retries) must be predeclared. Registration
    precedes exec permission. An actual all-worker gate, not setup count, ends
    tracing. Archive binding still precedes return; release/readiness stay
    separate. Use StartupObservation directly in an independent deadline owner.
    """
    startup, session = None, None
    try:
        for callback in (on_spawn, read_worker):
            if callback is not None and not callable(callback):
                raise ValueError("launch callback must be callable")
        startup = StartupObservation.begin(
            argv, expected_setups=expected_setups, timeout_s=timeout_s, evidence_dir=evidence_dir,
            stdout_fd=stdout_fd, stderr_fd=stderr_fd, before_exec=before_exec)
        if on_spawn is not None:
            on_spawn(startup.pid)
        startup.permit_exec()
        while startup.advance() != "ready":
            if startup.idle:
                time.sleep(.001)
        session = startup.take_session()
        if evidence_dir is not None:
            capture = session.capture
            capture["gate"].update(bind_proxy_gate(evidence_dir, session.pid, capture["gate"]["fd"],
                                                  capture["attempts"], capture["interventions"], read_worker=read_worker))
        return session
    except Exception as exc:
        capture = (session.capture if session is not None else startup.capture if startup is not None
                   else getattr(exc, "capture", {"schema": SCHEMA, "version": 1, "complete": False,
                                                "attempts": [], "interventions": [], "error": None,
                                                "gate": {"acknowledged": False, "proxy_bound": False, "error": None}}))
        capture.update(error=str(exc), complete=False)
        if session is not None:
            session.close()
        if startup is not None:
            startup.close()
        raise ObserverError(str(exc), capture) from exc


def bind_proxy_gate(directory, pid, fd, attempts, interventions=None, *, read_worker=None):
    """Bind the ack to actual durable proxy startup and live worker exports.

    Returned raw rows must be archived with capture. This is startup identity
    correlation only, never initial-user-namespace or capability attestation.
    """
    from live_journal import read
    directory = Path(directory)
    process = json.loads((directory / "process.json").read_text())
    text = (directory / "creator-gate.jsonl").read_text()
    if not text.endswith("\n"):
        raise ValueError("torn proxy gate journal")
    rows = [json.loads(line) for line in text.splitlines()]
    if len(rows) != 2 or [r["phase"] for r in rows] != ["armed", "workers_ready"]:
        raise ValueError("proxy must still be parked at startup gate")
    run_id = process["run_id"]
    if (run_id is None or process.get("schema") != "zl4-process-provenance" or
            process.get("main_tid", {}).get("value") != pid):
        raise ValueError("missing proxy run identity")
    for i, row in enumerate(rows):
        if (row["schema"] != "zl4-creator-gate" or row["version"] != 1 or
                row["sequence"] != i + 1 or row["pid"] != pid or row["tid"] != pid or
                row["gate_fd"] != fd or row["run_id"] != run_id or row["error_name"] is not None or
                type(row["monotonic_ns"]) is not int or
                (i and row["monotonic_ns"] < rows[i-1]["monotonic_ns"])):
            raise ValueError("proxy gate identity/clock mismatch")
    workers = rows[-1]["workers"]
    if type(workers) is not int or not 1 <= workers <= 1024 or rows[0]["workers"] != workers:
        raise ValueError("proxy worker count invalid")
    exports, observed = [], []
    for worker in range(workers):
        export = (read(directory / f"worker-{worker}.live") if read_worker is None
                  else read_worker(worker))
        frames = export["frames"]
        header = frames[0]
        if (not export["loss_free"] or header["kind"] != "header" or
                header["pid"] != pid or header["worker"] != worker or header["run_id"] != run_id):
            raise ValueError("proxy worker identity mismatch")
        events = [f["record"] for f in frames if f["kind"] == "event"]
        if not events or events[-1]["event"]["kind"] != "worker_ready":
            raise ValueError("worker not parked after actual startup")
        if any(f["kind"] == "health" for f in frames):
            raise ValueError("worker ran before measurement release")
        setup_events = [r for r in events if r["event"]["kind"] == "ring_setup_attempt"]
        if len(events) != len(setup_events) + 1:
            raise ValueError("unexpected pre-measurement worker events")
        snapshots = {f["snapshot"]["id"]: f["snapshot"] for f in frames if f["kind"] == "snapshot"}
        for sequence, event in enumerate(setup_events, 1):
            snapshot = snapshots[event["event"]["snapshot_id"]]
            if snapshot["tid"]["value"] != header["tid"]:
                raise ValueError("creator snapshot TID mismatch")
            matches = [a for a in attempts if a["identity"]["tid"] == header["tid"] and a["sequence"] == sequence]
            if len(matches) != 1:
                raise ValueError("creator attempt missing or duplicate")
            if interventions is not None:
                attempt = matches[0]
                entry, exit_row = interventions[attempt["entry"]-1], interventions[attempt["exit"]-1]
                raw = snapshot["setup"]["raw"]
                result = -raw["errno"] if raw["errno"] is not None else raw["value"]
                if (result != exit_row["result_raw"] or
                        not raw["begin_ns"] <= entry["monotonic_ns"] <= exit_row["monotonic_ns"] <= raw["end_ns"]):
                    raise ValueError("creator raw setup result/interval mismatch")
            observed.append((header["tid"], sequence))
        exports.append(export)
    expected = [(a["identity"]["tid"], a["sequence"]) for a in attempts]
    if sorted(observed) != sorted(expected):
        raise ValueError("proxy setup exports disagree with observer attempts")
    return {"proxy_bound": True, "process": process, "startup_rows": rows, "worker_exports": exports}


def matched_observation(capture, pair, raw_begin, raw_end):
    """Validate collector-owned transcript, not a target-supplied declaration.

    Caller must retain source provenance: JSON schema is not authentication.
    Ptrace entry-stop precedes perf sys_enter. Require read->zero-signal resume
    with no intervening tracee resume, and exit-stop/result from the same attempt.
    Host reference authentication and raw worker linkage remain separate joins.
    """
    try:
        if (capture["schema"] != SCHEMA or type(capture["version"]) is not int or capture["version"] != 1 or
                capture["complete"] is not True or capture["error"] is not None):
            return None
        rows = capture["interventions"]
        if not rows or rows[-1]["kind"] != "detach-complete":
            return None
        for index, row in enumerate(rows):
            if type(row["sequence"]) is not int or row["sequence"] != index + 1:
                return None
            if type(row["monotonic_ns"]) is not int or (index and row["monotonic_ns"] < rows[index-1]["monotonic_ns"]):
                return None
        used, counts, candidates = set(), {}, []
        for attempt in capture["attempts"]:
            indices = [attempt[k] for k in ("entry", "read", "resume", "exit")]
            if any(type(i) is not int or not 1 <= i <= len(rows) or i in used for i in indices):
                return None
            if len(set(indices)) != 4 or indices != sorted(indices):
                return None
            used.update(indices)
            entry, read, resume, exit_row = [rows[i-1] for i in indices]
            identity = attempt["identity"]
            tid = identity["tid"]
            counts[tid] = counts.get(tid, 0) + 1
            if attempt["sequence"] != counts[tid] or any(r["tid"] != tid for r in (entry, read, resume, exit_row)):
                return None
            if [r["kind"] for r in (entry, read, resume, exit_row)] != ["setup-entry-stop", "namespace-read", "syscall-resume", "setup-exit-stop"]:
                return None
            if entry["syscall"] != 425 or resume["signal"] != 0:
                return None
            # Between resume and exit the only allowed intervention is the
            # kernel's syscall-exit stop for this same TID.
            middle = [r for r in rows if resume["sequence"] < r["sequence"] < exit_row["sequence"] and r["tid"] == tid]
            if len(middle) != 1 or middle[0]["kind"] != "stop" or middle[0]["signal"] != (SIGTRAP | 0x80) or middle[0]["event"] != 0:
                return None
            observation = read["observation"]
            if set(observation) != {"identity", "before_ns", "after_ns", "user_ns", "status", "stat_before", "stat_after"}:
                return None
            if set(observation["identity"]) != {"boot_id", "procfs_ns", "tgid", "tid", "start_ticks"}:
                return None
            if set(observation["user_ns"]) != {"device", "inode", "retained_handle"}:
                return None
            if observation["identity"] != identity or identity["tgid"] != capture["owned_pid"]:
                return None
            handle = observation["user_ns"]
            if handle["retained_handle"] is not True or any(type(handle[k]) is not int for k in ("device", "inode")):
                return None
            if not entry["monotonic_ns"] <= observation["before_ns"] <= observation["after_ns"] <= read["monotonic_ns"] <= resume["monotonic_ns"]:
                return None
            if identity != pair["identity"] or attempt["sequence"] != pair["sequence"]:
                continue
            value = exit_row["result_raw"]
            if type(value) is not int:
                return None
            result = {"status": "failure", "errno": -value} if -4095 <= value < 0 else {"status": "success", "return": value}
            if result != pair["result"] or value != pair["return_raw"]:
                return None
            if not (raw_begin <= entry["monotonic_ns"] <= observation["before_ns"] <=
                    observation["after_ns"] <= resume["monotonic_ns"] <=
                    exit_row["monotonic_ns"] <= raw_end and
                    pair["begin_ns"] <= pair["end_ns"]):
                return None
            candidates.append(observation)
        return candidates[0] if len(candidates) == 1 else None
    except (KeyError, TypeError, ValueError, IndexError):
        return None
