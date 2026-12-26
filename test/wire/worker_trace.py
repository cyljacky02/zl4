"""An external control over one running zl4 worker's system calls (ptrace).

The wire drivers attach it to an unmodified, already serving release process
(#182, #183, #189, #190). It stops the worker at its system calls and, as the
driver asks, lets them run, refuses them, holds them, or makes the kernel take
only part of a submission. It never writes the process's memory.

Why ptrace and not the seccomp supervisor of control_retirement.py: a seccomp
listener can answer a call or let it run as it was made, but cannot change its
arguments. Answering "1 of 131 submitted" without running the call would be a
result no kernel gives, because the queue's head would not have moved. zl4's
rings use IORING_SETUP_SUBMIT_ALL, so the kernel itself stops short only when
it cannot allocate a request. Here the call's `to_submit` is lowered at the
entry stop and the kernel runs it: it consumes that many entries, moves the
head by as many and returns the count. A short submission returns without
waiting (`io_uring_enter`: "if (ret != to_submit) goto out"), so the wait is
removed with it.

Modes (`mode`), read at each entry stop:

  pass           every call runs as made
  short          an enter offering 2 entries or more takes 1 and does not wait
  starve         an enter offering any entry takes none and does not wait
                 (a planted fault, not a kernel behaviour)
  refuse_all     an enter offering any entry is not run and answers EAGAIN,
                 whether it waits or not: what the kernel answers when it
                 cannot allocate a request (`io_submit_sqes`; the enter then
                 returns before it would wait). One that offers none runs
  refuse_submit  the same, only for an enter that does not wait
                 (min_complete 0); one that also waits runs. With
                 `refuse_next` set, either refuses only that many, then `pass`
  refuse_connect connect(2) is not run and answers ENOMEM

`hold('entry')` stops the worker before its next enter runs, `hold('exit')`
after its next enter has run and before the worker sees the result;
`release()` lets it go, and the end of its process does. `offering=N` waits for
one that offers N entries or more. `calls` keeps what the kernel really answered.
`then` is the mode, and the `refuse_next`, that apply once an enter that
offers entries and waits has run: the end of the lap the worker is in.

aarch64 and x86_64. Only the aarch64 path has been run.
"""
import ctypes
import errno
import os
import platform
import signal
import struct
import threading
import time
from pathlib import Path

PTRACE_SYSCALL, PTRACE_DETACH = 24, 17
PTRACE_GETREGSET, PTRACE_SETREGSET = 0x4204, 0x4205
PTRACE_SEIZE, PTRACE_INTERRUPT, PTRACE_LISTEN = 0x4206, 0x4207, 0x4208
PTRACE_GET_SYSCALL_INFO = 0x420E
PTRACE_O_TRACESYSGOOD = 1
PTRACE_EVENT_STOP = 128
NT_PRSTATUS, NT_ARM_SYSTEM_CALL = 1, 0x404
WALL = 0x40000000
NR_ENTER = 426
GETEVENTS = 1
# Indices into NT_PRSTATUS as 64-bit words: the enter's to_submit,
# min_complete and flags, the return value; then connect(2)'s number.
ARCH = {'aarch64': dict(args=(1, 2, 3), ret=0, nr=None, connect=203),
        'x86_64': dict(args=(13, 12, 7), ret=10, nr=15, connect=42)}

libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.restype = ctypes.c_long
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]


class Iovec(ctypes.Structure):
    _fields_ = [('base', ctypes.c_void_p), ('len', ctypes.c_size_t)]


def ptrace(req, tid, addr=0, data=0):
    ctypes.set_errno(0)
    rc = libc.ptrace(req, tid, addr, data)
    if rc < 0 and ctypes.get_errno():
        raise OSError(ctypes.get_errno(), f'ptrace {req:#x}')
    return rc


def worker_tids(pid, want, timeout=2):
    """The `want` threads of `pid` that are inside io_uring_enter: its idle
    workers. Only a worker enters a ring."""
    deadline = time.monotonic() + timeout
    while True:
        tids = []
        for t in Path(f'/proc/{pid}/task').iterdir():
            try:
                if (t / 'syscall').read_text().split()[0] == str(NR_ENTER):
                    tids.append(int(t.name))
            except OSError:
                pass
        if len(tids) == want:
            return sorted(tids)
        if time.monotonic() > deadline:
            raise RuntimeError(f'{len(tids)} threads of {pid} in io_uring_enter, want {want}')
        time.sleep(.002)


class WorkerTracer(threading.Thread):
    """Traces the thread `tid`. Every ptrace request is made by this thread."""

    KEEP = 20000

    def __init__(self, tid, mode='pass'):
        super().__init__(daemon=True)
        self.arch = ARCH[platform.machine()]
        self.tid, self.mode = tid, mode
        self.calls = []      # (monotonic, asked, wait, offered, returned) per submitting enter
        self.refused = {'enter': 0, 'connect': 0}
        self.refuse_next = None
        self.then = None
        self.enters = 0
        self.error = None
        self.held = threading.Event()
        self._hold, self._offering = None, 0
        self._go = threading.Event()
        self._interrupt = self._detach = False
        self._attached = threading.Event()

    # --- the driver's side ------------------------------------------------
    def attach(self):
        self.start()
        if not self._attached.wait(3) or self.error:
            raise RuntimeError(f'cannot trace worker {self.tid}: {self.error}')
        return self

    def hold(self, where, timeout=3, offering=0):
        """Hold the worker at its next enter's `entry` or `exit`. A worker
        already held is released to reach it."""
        assert where in ('entry', 'exit')
        was = self.held.is_set()
        self.held.clear()
        self._offering = offering
        self._hold = where
        if was:
            self._go.set()
        else:
            self._interrupt = True
        if not self.held.wait(timeout):
            raise RuntimeError(f'worker not held at {where}: {self.error}')

    def release(self):
        self._hold = None
        self.held.clear()
        self._go.set()

    def detach(self, timeout=3):
        self._detach = True
        if self.held.is_set():
            self.release()
        self.join(timeout)
        if self.is_alive() or self.error:
            raise RuntimeError(f'tracer did not detach: {self.error}')

    def summary(self, since=0.0):
        """What the kernel answered the submitting enters from `since` on."""
        calls = [c for c in self.calls if c[0] >= since]
        short = [c for c in calls if 0 < c[4] < c[1]]
        return dict(submitting=len(calls), short=len(short), none_taken=sum(c[4] == 0 for c in calls),
                    in_full=sum(c[4] == c[1] for c in calls), most_offered=max((c[1] for c in calls), default=0),
                    refused=dict(self.refused), first=[dict(offered=c[1], returned=c[4]) for c in calls[:4]])

    # --- the tracing thread -------------------------------------------------
    def run(self):
        try:
            ptrace(PTRACE_SEIZE, self.tid, 0, PTRACE_O_TRACESYSGOOD)
            ptrace(PTRACE_INTERRUPT, self.tid)
            self._loop()
        except OSError as e:
            if e.errno != errno.ESRCH:   # ESRCH: the process was killed
                self.error = repr(e)
        except Exception as e:  # noqa: BLE001 - reported by the driver's side
            self.error = repr(e)
        finally:
            self._attached.set()

    def _wait(self):
        spins = 0
        while True:
            pid, status = os.waitpid(self.tid, WALL | os.WNOHANG)
            if pid:
                return status
            if self._interrupt or self._detach:
                self._interrupt = False
                ptrace(PTRACE_INTERRUPT, self.tid)
            spins += 1
            if spins > 200:
                time.sleep(.0001)

    def _loop(self):
        pending = None
        while True:
            status = self._wait()
            if os.WIFEXITED(status) or os.WIFSIGNALED(status):
                return
            sig, event = os.WSTOPSIG(status), status >> 16
            deliver, resume = 0, PTRACE_SYSCALL
            if sig == signal.SIGTRAP | 0x80:
                pending = self._syscall(pending)
            elif event == PTRACE_EVENT_STOP:
                self._attached.set()
                if sig != signal.SIGTRAP:
                    resume = PTRACE_LISTEN   # a group stop: stay in it
            else:
                deliver = sig
            if self._detach and resume != PTRACE_LISTEN:
                # A refused call's answer is still to be written at its exit.
                if pending is None or pending[0] != 'refused':
                    ptrace(PTRACE_DETACH, self.tid, 0, deliver)
                    return
            ptrace(resume, self.tid, 0, deliver)

    def _regs(self):
        buf = ctypes.create_string_buffer(512)
        iov = Iovec(ctypes.addressof(buf), 512)
        ptrace(PTRACE_GETREGSET, self.tid, NT_PRSTATUS, ctypes.addressof(iov))
        return list(struct.unpack(f'={iov.len // 8}Q', buf.raw[:iov.len]))

    def _set_regs(self, regs):
        raw = struct.pack(f'={len(regs)}Q', *regs)
        buf = ctypes.create_string_buffer(raw, len(raw))
        iov = Iovec(ctypes.addressof(buf), len(raw))
        ptrace(PTRACE_SETREGSET, self.tid, NT_PRSTATUS, ctypes.addressof(iov))

    def _skip(self):
        """Do not run the call the worker is entering."""
        if self.arch['nr'] is not None:
            regs = self._regs()
            regs[self.arch['nr']] = 0xFFFFFFFFFFFFFFFF
            self._set_regs(regs)
            return
        nr = ctypes.c_int(-1)
        iov = Iovec(ctypes.addressof(nr), 4)
        ptrace(PTRACE_SETREGSET, self.tid, NT_ARM_SYSTEM_CALL, ctypes.addressof(iov))

    def _at_hold(self, where, asked):
        if self._hold != where or asked < self._offering:
            return
        self._hold = None
        self._go.clear()
        self.held.set()
        while not self._go.wait(.002):
            # Held for good, it ends only with its process, which nobody could
            # reap before this thread has.
            pid, status = os.waitpid(self.tid, WALL | os.WNOHANG)
            if pid and (os.WIFEXITED(status) or os.WIFSIGNALED(status)):
                raise OSError(errno.ESRCH, 'the worker ended while it was held')

    def _syscall(self, pending):
        """One syscall stop. Returns what the matching exit stop needs."""
        info = ctypes.create_string_buffer(96)
        ptrace(PTRACE_GET_SYSCALL_INFO, self.tid, 96, ctypes.addressof(info))
        op = info.raw[0]
        if op == 1:
            nr, *args = struct.unpack_from('=7Q', info.raw, 24)
            return self._entry(nr, args)
        if op == 2 and pending is not None:
            self._exit(pending, struct.unpack_from('=q', info.raw, 24)[0])
        return None

    def _entry(self, nr, args):
        if nr == self.arch['connect'] and self.mode == 'refuse_connect':
            self._skip()
            return ('refused', 'connect', -errno.ENOMEM)
        if nr != NR_ENTER:
            return None
        asked, wait, flags = (args[i] & 0xFFFFFFFF for i in (1, 2, 3))
        self._at_hold('entry', asked)
        self.enters += 1
        take = asked
        if asked and (self.mode == 'refuse_all' or self.mode == 'refuse_submit' and not wait):
            if self.refuse_next is not None:
                self.refuse_next -= 1
                if self.refuse_next == 0:
                    self.mode, self.refuse_next = 'pass', None
            self._skip()
            return ('refused', 'enter', -errno.EAGAIN)
        if asked and wait and self.then:
            (self.mode, self.refuse_next), self.then = self.then, None
            return ('ran', asked, wait, take)
        if self.mode == 'short' and asked >= 2:
            take = 1
        elif self.mode == 'starve' and asked:
            take = 0
        if take != asked:
            regs = self._regs()
            for at, v in zip(self.arch['args'], (take, 0, flags & ~GETEVENTS)):
                regs[at] = v
            self._set_regs(regs)
        return ('ran', asked, wait, take)

    def _exit(self, pending, rval):
        if pending[0] == 'refused':
            regs = self._regs()
            regs[self.arch['ret']] = pending[2] & 0xFFFFFFFFFFFFFFFF
            self._set_regs(regs)
            self.refused[pending[1]] += 1
            return
        _, asked, wait, take = pending
        if asked and len(self.calls) < self.KEEP:
            self.calls.append((time.monotonic(), asked, wait, take, rval))
        self._at_hold('exit', asked)
