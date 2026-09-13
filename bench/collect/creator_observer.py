"""Startup-only Linux x86-64 owned-child ptrace observation (not attestation).

launch() never attaches to an existing PID. Use from a single-threaded launcher.
The exec'd program MUST honor ZL4_CREATOR_MEASUREMENT_GATE_FD: after startup,
read one byte before starting measurement. Observer detaches before release().
This gate is a harness protocol, not a claim that arbitrary programs obey it.
All startup intervention is retained; no capable/security-hook result is read.
GET_SYSCALL_INFO needs Linux >= 5.3. Compat/x32, fork/vfork, signals during setup,
missing attempts, unsupported procfs, and timeout fail closed and kill the owned
child. Namespace FDs remain owned by the returned session until close().
"""
import ctypes
import os
from pathlib import Path
import platform
import signal
import struct
import threading
import time

SCHEMA = "zl4-owned-creator-ptrace"
SIGTRAP = 5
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


def _stat(path, tid):
    raw = path.read_text()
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
    status = (task / "status").read_text()
    fields = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
    if int(fields["Tgid"]) != pid or int(fields["Pid"]) != tid:
        raise ValueError("proc task IDs disagree")
    ticks_after, stat_after = _stat(task / "stat", tid)
    if ticks != ticks_after:
        raise ValueError("task incarnation changed")
    return {"identity": {"boot_id": (root / "sys/kernel/random/boot_id").read_text().strip(),
                         "procfs_ns": {k: view[k] for k in ("device", "inode")},
                         "tgid": pid, "tid": tid, "start_ticks": ticks},
            "before_ns": before, "after_ns": time.monotonic_ns(), "user_ns": user,
            "status": status, "stat_before": stat_before, "stat_after": stat_after}


class Session:
    """Owns the child, measurement gate and retained namespace FDs.

    close() kills an unfinished child; callers may waitpid/reap it themselves.
    Do not use from a launcher with another child-reaping thread/handler.
    """
    def __init__(self, pid, gate, fds, capture):
        self.pid, self.gate, self.fds, self.capture = pid, gate, fds, capture

    def release(self):
        if not self.capture["complete"] or self.gate is None:
            raise ValueError("measurement gate unavailable")
        os.write(self.gate, b"G")
        os.close(self.gate)
        self.gate = None

    def close(self):
        if self.gate is not None:
            os.close(self.gate)
            self.gate = None
        try:
            got, _ = os.waitpid(self.pid, os.WNOHANG)
            if got == 0:
                os.kill(self.pid, signal.SIGKILL)
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline:
                    got, _ = os.waitpid(self.pid, os.WNOHANG | WALL)
                    if got:
                        break
                    time.sleep(.001)
        except (ChildProcessError, ProcessLookupError):
            pass
        for fd in self.fds:
            os.close(fd)
        self.fds.clear()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def launch(argv, *, expected_setups, timeout_s=10):
    """Launch an owned startup fixture; return detached Session or ObserverError.

    expected_setups must predeclare ALL startup attempts, including retries.
    This is not a readiness check. Caller must validate the target's gate and
    startup protocol, archive capture, then release only before measurement.
    """
    capture = {"schema": SCHEMA, "version": 1, "complete": False,
               "attempts": [], "interventions": [], "error": None}
    fds, tracked, pending, sequences = [], set(), {}, {}
    session = None
    def record(kind, tid, **extra):
        row = {"sequence": len(capture["interventions"]) + 1, "kind": kind,
               "tid": tid, "monotonic_ns": time.monotonic_ns(), **extra}
        capture["interventions"].append(row)
        return row
    try:
        if platform.system() != "Linux" or platform.machine() not in ("x86_64", "amd64"):
            raise ValueError("Linux x86-64 required")
        if threading.active_count() != 1:
            raise ValueError("fork launcher must be single-threaded")
        if not argv or type(expected_setups) is not int or not 1 <= expected_setups <= 64:
            raise ValueError("predeclare 1..64 startup setup attempts")
        if type(timeout_s) not in (int, float) or not 0 < timeout_s <= 120:
            raise ValueError("timeout must be in (0,120] seconds")
        read_fd, write_fd = os.pipe()
        os.set_inheritable(read_fd, True)
        env = dict(os.environ, ZL4_CREATOR_MEASUREMENT_GATE_FD=str(read_fd))
        try:
            pid = os.fork()
        except BaseException:
            os.close(read_fd)
            os.close(write_fd)
            raise
        if pid == 0:
            try:
                os.close(write_fd)
                _ptrace(TRACEME, 0)
                os.kill(os.getpid(), signal.SIGSTOP)
                os.execvpe(argv[0], argv, env)
            except BaseException:
                os._exit(125)
        os.close(read_fd)
        session = Session(pid, write_fd, fds, capture)
        tracked.add(pid)
        capture["owned_pid"] = pid
        deadline = time.monotonic() + timeout_s
        initialized, stopping, parked = set(), False, set()
        while tracked - parked:
            if time.monotonic() >= deadline:
                raise TimeoutError("bounded startup ptrace wait expired")
            found = False
            for tid in list(tracked - parked):
                got, status = os.waitpid(tid, os.WNOHANG | WALL)
                if not got:
                    continue
                found = True
                if os.WIFEXITED(status) or os.WIFSIGNALED(status):
                    tracked.remove(tid)
                    record("task-exit", tid)
                    if tid == pid or tid in pending:
                        raise ValueError("owned task exited before complete detach")
                    continue
                if not os.WIFSTOPPED(status):
                    raise ValueError("unexpected wait status")
                sig, event = os.WSTOPSIG(status), status >> 16
                record("stop", tid, signal=sig, event=event)
                if tid not in initialized:
                    if sig != signal.SIGSTOP:
                        raise ValueError("missing initial owned task stop")
                    _ptrace(SETOPTIONS, tid, 0, OPTIONS)
                    initialized.add(tid)
                elif event:
                    if event in (1, 2, 3):
                        child = ctypes.c_ulong()
                        _ptrace(GETEVENTMSG, tid, 0, ctypes.addressof(child))
                        tracked.add(child.value)
                        if event != 3:
                            raise ValueError("fork/vfork unsupported: thread-only startup required")
                    elif event != 4 or tid != pid or pending:
                        raise ValueError("unsupported ptrace event")
                elif sig == (SIGTRAP | 0x80):
                    op, value, args = _syscall(tid)
                    if op == 1 and value == 425:
                        if tid in pending or stopping:
                            raise ValueError("duplicate or undeclared setup entry")
                        entry = record("setup-entry-stop", tid, syscall=425, arguments=args)
                        observation = _observe(pid, tid, fds)
                        read = record("namespace-read", tid, observation=observation)
                        sequences[tid] = sequences.get(tid, 0) + 1
                        pending[tid] = {"sequence": sequences[tid], "entry": entry["sequence"],
                                        "read": read["sequence"], "identity": observation["identity"]}
                    elif op == 2 and tid in pending:
                        exit_row = record("setup-exit-stop", tid, result_raw=value)
                        attempt = pending.pop(tid)
                        attempt["exit"] = exit_row["sequence"]
                        capture["attempts"].append(attempt)
                        if len(capture["attempts"]) > expected_setups:
                            raise ValueError("more setup attempts than declared")
                elif sig != signal.SIGSTOP or not stopping:
                    raise ValueError("unexpected signal delivery; setup continuity not established")
                if len(capture["attempts"]) == expected_setups and not pending and not stopping:
                    stopping = True
                    record("detach-barrier-request", pid)
                    os.kill(pid, signal.SIGSTOP)
                if stopping:
                    # Park at owned ptrace stops, never run target instructions
                    # between the final setup stop and the detach barrier.
                    parked.add(tid)
                else:
                    resumed = record("syscall-resume", tid, signal=0)
                    if tid in pending and "resume" not in pending[tid]:
                        pending[tid]["resume"] = resumed["sequence"]
                    _ptrace(SYSCALL, tid, 0, 0)
            if not found:
                time.sleep(.001)
        if not stopping or len(capture["attempts"]) != expected_setups:
            raise ValueError("missing declared setup attempts")
        for tid in sorted(parked):
            _ptrace(DETACH, tid, 0, 0)
            record("detach", tid)
        os.kill(pid, signal.SIGCONT)
        record("detach-complete", pid)
        capture["complete"] = True
        return session
    except (OSError, ValueError, TimeoutError) as exc:
        capture["error"] = str(exc)
        if session is not None:
            # EXITKILL is a backstop, not the ordinary cleanup protocol.
            for tid in tracked:
                try:
                    os.kill(tid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            session.close()
        raise ObserverError(str(exc), capture) from exc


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
