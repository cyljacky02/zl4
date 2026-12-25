"""Process / Wire: a stop ends within `stop_timeout`, and a start waits for its
predecessor's sockets (#191).

One case per invocation, in a private loopback-only network namespace, driver
and proxies unprivileged (stop_deadline.sh). Each round is a fresh zl4 that has
answered a TCP and a UDP exchange, then the case's fault, then the stop.

What is observed, and by what:
  the end        a thread that polls the process's pidfd from before the stop
                 is asked, so nothing else the driver does moves the time;
                 the wait status is the kernel's
  the peers      their own sockets: bytes, end of file, reset, and when
  the successor  a real zl4 on the same configuration, launched as soon as the
                 pidfd is ready, before any scan; the times are of its first
                 correct TCP and UDP replies. When the end left the policy
                 socket's path (a kill), a first start must be refused with the
                 present message, and only then the driver removes the path
  probes         accepted by the driver's own health peer
zl4's log is read for its receipts and for when a worker says it withdrew.

Faults come from outside the binary: ptrace stops one thread; a seccomp user
notification refuses or delays a thread's io_uring_enter, or holds a thread in
a system call where only SIGKILL reaches it (WAIT_KILLABLE_RECV).

`--fault` plants one that its case must fail for: `early_scrape`, in
blocked_and_stopped, reads the counters before the replies come, not when the
worker is stopped.

`--baseline` runs a build from before #191: the two new directives are left
out, and nothing else changes. It is the counterexample, never a pass.

  python3 stop_deadline.py --list
  python3 stop_deadline.py --bin ZL4 --case CASE --root NEW_DIR [--label L] [--baseline] [--rounds N] [--fault F]

Prints one row. Exit 0 if every check held in every round.
"""
import argparse
import ctypes
import errno
import hashlib
import json
import os
import platform
import re
import resource
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import worker_trace  # noqa: E402  blocked_and_stopped: a worker held between two system calls

H = '127.0.0.1'
# All below the automatic range (32768): a connect retried at a port with no
# listener would sooner or later be given that port, reach itself, and both
# echo itself and hold the port against the next run.
T, C, TH = 23000, 23001, 23002  # listen tcp: echo, driver-held relays, health-checked
U, UC, UB = 23100, 23101, 23102  # listen udp: echo, driver-held session, replies for the slow band (stop_deadline.sh)
STATS = 23190
B_ECHO, B_CTL, B_OK, B_SILENT = 23200, 23201, 23202, 23203

LEAD_MS = 250  # main's own deadline comes this long before stop_timeout (README)
SLACK_MS = 100  # an end later than its deadline by more than this is a miss
CUT_STATUS = 3
now = time.monotonic_ns
libc = ctypes.CDLL(None, use_errno=True)


def ms(a, b):
    return round((b - a) / 1e6, 2)


def child_as_pid1():
    """Forks a child that is PID 1 of a new PID namespace and holds no
    capability after its exec. Needs CAP_SYS_ADMIN (stop_deadline.sh)."""
    mine = os.open('/proc/self/ns/pid', os.O_RDONLY | os.O_CLOEXEC)
    try:
        if libc.unshare(0x20000000) != 0:  # CLONE_NEWPID: for children only
            raise OSError(ctypes.get_errno(), 'unshare')
        pid = os.fork()
        if pid == 0:
            if libc.prctl(47, 4, 0, 0, 0) != 0:  # PR_CAP_AMBIENT_CLEAR_ALL
                os._exit(126)
        elif libc.setns(mine, 0x20000000) != 0:
            raise OSError(ctypes.get_errno(), 'setns')
        return pid
    finally:
        os.close(mine)


def ready(fd):
    """Until `fd` is readable. poll, not select: release_lag has many."""
    p = select.poll()
    p.register(fd, select.POLLIN)
    p.poll()


# ---------------------------------------------------------------------------
# faults
# ---------------------------------------------------------------------------

AUDIT, NR = {
    'aarch64': (0xC00000B7, dict(seccomp=277, poll=73, timer_create=107, timer_settime=110, tgkill=131, rt_sigpending=136, bind=200)),  # ppoll: aarch64 has no poll
    'x86_64': (0xC000003E, dict(seccomp=317, poll=7, timer_create=222, timer_settime=223, tgkill=234, rt_sigpending=127, bind=49)),
}.get(platform.machine(), (0, {}))
NR.update(setup=425, enter=426)


def install_notify(names):
    """In the child, before exec: these system calls go to the supervisor.
    Once received, a call is left only by an answer or a fatal signal."""
    ins = [(0x20, 0, 0, 4), (0x15, 1, 0, AUDIT), (0x06, 0, 0, 0x7FFF0000), (0x20, 0, 0, 0)]
    ins += [(0x15, len(names) - i, 0, NR[n]) for i, n in enumerate(names)]
    ins += [(0x06, 0, 0, 0x7FFF0000), (0x06, 0, 0, 0x7FC00000)]
    filt = ctypes.create_string_buffer(b''.join(struct.pack('=HBBI', *i) for i in ins))
    prog = ctypes.create_string_buffer(struct.pack('@HP', len(ins), ctypes.addressof(filt)))
    if libc.prctl(38, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), 'prctl')
    fd = libc.syscall(NR['seccomp'], 1, (1 << 3) | (1 << 5), prog)  # NEW_LISTENER | WAIT_KILLABLE_RECV
    if fd < 0:
        raise OSError(ctypes.get_errno(), 'seccomp')
    return fd


class Supervisor(threading.Thread):
    """Answers the notified calls as `rule(name, tid)` says: None lets the
    call go on, an errno refuses it, a float delays it by that many seconds,
    'hold' never answers. `held` maps each held thread to its call, and a
    rule may look at the call's `args`."""

    def __init__(self, fd, rule):
        super().__init__(daemon=True)
        self.fd, self.rule, self.held, self.done = fd, rule, {}, False
        self.counts = dict(refused=0, delayed=0)
        self.by_nr = {v: k for k, v in NR.items()}

    def run(self):
        poller = select.poll()
        poller.register(self.fd, select.POLLIN)
        notif = ctypes.create_string_buffer(80)
        while not self.done:
            ev = poller.poll(50)
            if not ev:
                continue
            if not ev[0][1] & select.POLLIN:
                return
            ctypes.memset(notif, 0, 80)
            if libc.ioctl(self.fd, ctypes.c_ulong((3 << 30) | (80 << 16) | (0x21 << 8)), notif) != 0:
                if ctypes.get_errno() in (errno.EINTR, errno.ENOENT):
                    continue
                return
            nid, tid, _flags, nr = struct.unpack_from('=QIIi', notif.raw, 0)
            self.args = struct.unpack_from('=6Q', notif.raw, 32)
            how = self.rule(self.by_nr[nr], tid)
            if how == 'hold':
                self.held[tid] = nid
                continue
            if isinstance(how, float):
                self.counts['delayed'] += 1
                time.sleep(how)
                how = None
            if how is not None:
                self.counts['refused'] += 1
            self.answer(nid, how)

    def answer(self, nid, err=None):
        resp = struct.pack('=QqiI', nid, 0, -err if err else 0, 0 if err else 1)
        libc.ioctl(self.fd, ctypes.c_ulong((3 << 30) | (24 << 16) | (0x21 << 8) | 1), ctypes.create_string_buffer(resp, 24))

    def wait_held(self, n=1, timeout=3.0):
        end = time.monotonic() + timeout
        while len(self.held) < n and time.monotonic() < end:
            time.sleep(0.001)
        return len(self.held) >= n


class Stopped(threading.Thread):
    """Stops one thread with ptrace and keeps it stopped until it dies. The
    tracing thread must live as long: its exit would let the tracee go. It
    reaps a traced thread itself, or the process could not be reaped; the
    main thread's status is the driver's own wait."""

    def __init__(self, z, tid):
        super().__init__(daemon=True)
        self.z, self.tid, self.ok, self.ready = z, tid, False, threading.Event()
        self.start()
        if not self.ready.wait(3) or not self.ok:
            raise RuntimeError(f'thread {tid} could not be stopped')

    def run(self):
        for req in (0x4206, 0x4207):  # PTRACE_SEIZE, PTRACE_INTERRUPT
            if libc.ptrace(ctypes.c_long(req), ctypes.c_long(self.tid), ctypes.c_long(0), ctypes.c_long(0)) != 0:
                self.ready.set()
                return
        _, st = os.waitpid(self.tid, 0x40000000)  # __WALL
        self.ok = os.WIFSTOPPED(st)
        self.ready.set()
        if self.tid == self.z.pid:
            ready(self.z.pidfd)
            return
        try:
            while True:
                _, st = os.waitpid(self.tid, 0x40000000)
                if os.WIFEXITED(st) or os.WIFSIGNALED(st):
                    return
        except ChildProcessError:
            pass


# ---------------------------------------------------------------------------
# peers
# ---------------------------------------------------------------------------

def echo_backend():
    """TCP and UDP echo in a process of its own. `flood` is answered with 60
    datagrams of 1,200 bytes, or with 16 MiB on TCP."""
    pid = os.fork()
    if pid:
        return pid
    try:
        libc.prctl(1, signal.SIGKILL, 0, 0, 0)  # PR_SET_PDEATHSIG: never outlives the driver
        signal.signal(signal.SIGCHLD, signal.SIG_IGN)
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.bind((H, B_ECHO))
        srv = socket.create_server((H, B_ECHO), backlog=4096)
        p, cs = select.poll(), {}
        p.register(u, 1)
        p.register(srv, 1)
        while True:
            for fd, _ in p.poll():
                if fd == u.fileno():
                    d, w = u.recvfrom(65536)
                    for _ in range(60 if d == b'flood' else 1):
                        u.sendto(d.ljust(1200, b'.') if d == b'flood' else d, w)
                elif fd == srv.fileno():
                    k, _ = srv.accept()
                    cs[k.fileno()] = k
                    p.register(k, 1)
                else:
                    k = cs[fd]
                    try:
                        d = k.recv(4096)
                    except OSError:
                        d = b''
                    if d == b'flood':
                        if os.fork() == 0:
                            try:
                                k.sendall(bytes(16 << 20))
                            finally:
                                os._exit(0)
                    elif d:
                        k.sendall(d)
                    else:
                        p.unregister(fd)
                        cs.pop(fd).close()
    finally:
        os._exit(1)


class Peers:
    """The echo process, a health peer that notes every probe, one that never
    answers (its accept queue is full), and the driver-held backends."""

    def __init__(self):
        self.echo = echo_backend()
        self.ctl = socket.create_server((H, B_CTL), backlog=64)
        self.ctl.settimeout(2)
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind((H, B_CTL))
        self.udp.settimeout(2)
        self.ok = socket.create_server((H, B_OK), backlog=64)
        self.silent = socket.socket()
        self.silent.bind((H, B_SILENT))
        self.silent.listen(0)
        self.fill, self.probes, self.done = [], [], False
        for _ in range(3):
            s = socket.socket()
            s.setblocking(False)
            s.connect_ex((H, B_SILENT))
            self.fill.append(s)
        self.thread = threading.Thread(target=self._probes, daemon=True)
        self.thread.start()

    def _probes(self):
        self.ok.settimeout(0.05)
        while not self.done:
            try:
                s, _ = self.ok.accept()
            except OSError:
                continue
            self.probes.append(now())
            s.close()

    def close(self):
        self.done = True
        self.thread.join()
        os.kill(self.echo, signal.SIGKILL)
        os.waitpid(self.echo, 0)
        for s in (self.ctl, self.udp, self.ok, self.silent, *self.fill):
            s.close()


class PeerEnd(threading.Thread):
    """When, and how, a peer's own socket sees its relay end."""

    def __init__(self, sock, limit):
        super().__init__(daemon=True)
        self.sock, self.how, self.at = sock, None, None
        sock.settimeout(limit)
        self.start()

    def run(self):
        try:
            d = self.sock.recv(64)
            self.how = 'eof' if d == b'' else f'data {d!r}'
        except ConnectionResetError:
            self.how = 'reset'
        except OSError as e:
            self.how = f'error {e!r}'
        self.at = now()


n_ask = 0


def ask(kind, port, timeout=0.02):
    """One tagged exchange; True only for its own exact echo from that port."""
    global n_ask
    n_ask += 1
    msg = b'%d-%d' % (os.getpid(), n_ask)
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM if kind == 'tcp' else socket.SOCK_DGRAM)
    try:
        s.settimeout(timeout)
        s.connect((H, port))
        s.sendall(msg)
        return s.recv(100) == msg
    except OSError:
        return False
    finally:
        s.close()


# ---------------------------------------------------------------------------
# zl4
# ---------------------------------------------------------------------------

class Zl4:
    def __init__(self, root, tag, cfg, notify=(), rule=lambda z, name, tid: None, inherit=None, stderr=None, fork=os.fork):
        self.log = Path(root) / f'{tag}.log'
        mine, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self.launched = now()
        self.pid = fork()
        if self.pid == 0:
            try:
                # Whatever this driver was started under: nohup's ignored
                # SIGHUP would be inherited.
                signal.signal(signal.SIGHUP, signal.SIG_DFL)
                out = os.open(self.log, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                os.dup2(out, 1)
                os.dup2(out if stderr is None else stderr, 2)
                env = {'PATH': '/usr/bin:/bin'}
                keep = os.dup(inherit) if inherit is not None else None
                chan = socket.socket(fileno=os.dup(theirs.fileno()))
                os.set_inheritable(chan.fileno(), False)
                if keep is not None:
                    os.dup2(keep, 3)
                    env.update(LISTEN_FDS='1', LISTEN_PID=str(os.getpid()))
                os.closerange(4 if keep is not None else 3, chan.fileno())
                if notify:
                    nfd = install_notify(notify)
                    socket.send_fds(chan, [b'n'], [nfd])
                    os.close(nfd)
                chan.close()
                os.execve(A.bin, [A.bin, '-c', str(cfg)], env)
            except BaseException as e:  # noqa: BLE001 - the child must never return
                os.write(2, f'launcher: {e!r}\n'.encode())
            os._exit(127)
        theirs.close()
        self.pidfd, self.status, self.t_exit, self.sup = os.pidfd_open(self.pid), None, None, None
        if notify:
            self.sup = Supervisor(socket.recv_fds(mine, 1, 1)[1][0], lambda name, tid: rule(self, name, tid))
            self.sup.start()  # only now: a rule reads `z.sup`
        mine.close()
        self.watch = threading.Thread(target=self._watch, daemon=True)
        self.watch.start()

    def _watch(self):
        """The independent watch: when the kernel makes the pidfd ready. It
        never reaps."""
        ready(self.pidfd)
        self.t_exit = now()

    def text(self):
        try:
            return self.log.read_text(errors='replace')
        except FileNotFoundError:
            return ''

    def wait(self, timeout):
        """The wait status as an exit code or 'signal N'; None if still alive."""
        if self.status is None:
            self.watch.join(timeout)
            if self.t_exit is None:
                return None
            st = os.waitpid(self.pid, 0)[1]
            self.status = os.WEXITSTATUS(st) if os.WIFEXITED(st) else f'signal {os.WTERMSIG(st)}'
        return self.status

    def until(self, words, timeout):
        """When the log first says `words`; None if it does not in time."""
        end = now() + int(timeout * 1e9)
        while now() < end:
            if words in self.text():
                return now()
            if self.t_exit is not None:
                return now() if words in self.text() else None
            time.sleep(0.001)
        return None

    def kill(self):
        if self.wait(0) is None:
            os.kill(self.pid, signal.SIGKILL)
            self.wait(10)
        if self.sup is not None:
            self.sup.done = True
            self.sup.join(1)
            os.close(self.sup.fd)
            self.sup = None

    def tids(self, call):
        """Threads other than main inside the system call `call` now."""
        out = []
        for t in sorted(map(int, os.listdir(f'/proc/{self.pid}/task'))):
            try:
                if t != self.pid and Path(f'/proc/{self.pid}/task/{t}/syscall').read_text().split()[0] == str(NR[call]):
                    out.append(t)
            except OSError:
                pass
        return out

    def threads(self, call, n):
        end = time.monotonic() + 3
        while time.monotonic() < end:
            got = self.tids(call)
            if len(got) == n:
                return got
            time.sleep(0.001)
        raise RuntimeError(f'{len(got)} threads in {call}, want {n}')


def first_replies(z, limit=6.0):
    """When the first correct TCP and UDP replies came, asked in turn."""
    t = dict(tcp=None, udp=None)
    end = now() + int(limit * 1e9)
    while now() < end and not all(t.values()) and z.t_exit is None:
        for kind, port in (('tcp', T), ('udp', U)):
            if t[kind] is None and ask(kind, port):
                t[kind] = now()
        time.sleep(0.0002)
    return t


def path_state(p):
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        return 'absent'
    if not stat.S_ISSOCK(st.st_mode):
        return 'not a socket'
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        s.connect(str(p))
        return 'live'
    except OSError as e:
        return f'left behind ({errno.errorcode[e.errno]})'
    finally:
        s.close()


# ---------------------------------------------------------------------------
# one round
# ---------------------------------------------------------------------------

class Round:
    def __init__(self, root, peers, i):
        self.root, self.peers, self.i = Path(root) / f'r{i}', peers, i
        self.root.mkdir(mode=0o700)
        self.checks, self.seen, self.close_later, self.zs = {}, {}, [], []
        self.policy = self.root / 'policy.sock'
        self.cfg = self.root / 'zl4.conf'
        self.stop_ms = self.held = None

    def check(self, name, ok, detail=None):
        """A check's worst outcome in the round, with what was seen."""
        was = self.checks.get(name)
        if was is None or (was['ok'] and not ok):
            self.checks[name] = dict(ok=bool(ok), seen=detail)

    def config(self, workers=2, drain=300, stop=1000, wait=None, health=False, stats=True, policy=True,
               borrow=False, extra=''):
        """`stop` None leaves the directive, and so its default, to zl4."""
        self.drain_ms = drain
        lines = [f'workers {workers}', 'affinity off', 'buffers 256', 'buffer_size 4096', 'max_conns 4096', 'tick 50ms',
                 f'drain_timeout {drain}ms']
        if not A.baseline:
            lines += [f'stop_timeout {stop}ms'] if stop is not None else []
            lines += [f'start_wait {wait}ms'] if wait is not None else []
        lines += [f'stats {H}:{STATS}'] if stats else []
        lines += [f'policy_socket {self.policy}'] if policy else []
        lines += [f'listen tcp {H}:{T} {{ server {H}:{B_ECHO} }}',
                  f'listen udp {H}:{U} {{ server {H}:{B_ECHO} }}']
        if not borrow:
            lines += [f'listen tcp {H}:{C} {{ server {H}:{B_CTL} }}',
                      f'listen udp {H}:{UC} {{ server {H}:{B_CTL} }}',
                      f'listen udp 0.0.0.0:{UB} {{ sndbuf 1\n server {H}:{B_ECHO} }}']
        if health:
            lines += [f'listen tcp {H}:{TH} {{ health on\n health_interval 100ms\n health_timeout {health}ms',
                      f' server {H}:{B_OK}\n server {H}:{B_SILENT} }}']
        self.cfg.write_text('\n'.join(lines) + '\n' + extra)
        # What zl4 says it will keep to is what it is measured against; a
        # build from before #191 is given the time its default would have.
        said = re.search(r'stop: drain_timeout=(\d+)ms stop_timeout=(\d+)ms', subprocess.run(
            [A.bin, '-t', '-v', '-c', str(self.cfg)], capture_output=True, text=True, timeout=10).stderr)
        self.stop_ms = int(said[2]) if said else stop if stop is not None else drain + 5000
        self.check('-t states the drain and the stop deadline', A.baseline or (said is not None and int(said[1]) == drain
                                                                               and stop in (None, self.stop_ms)), said and said[0])

    def start(self, tag='old', **kw):
        z = Zl4(self.root, tag, kw.pop('cfg', self.cfg), **kw)
        self.zs.append(z)
        return z

    def serving(self, **kw):
        z = self.start(**kw)
        t = first_replies(z)
        if not all(t.values()):
            raise RuntimeError(f'the first run never served: {t} {z.text()[-600:]}')
        return z

    def keep(self, *socks):
        self.close_later += socks
        return socks[0] if len(socks) == 1 else socks

    def relay(self):
        """One relayed TCP connection with both ends in the driver's hands."""
        c = socket.create_connection((H, C), 2)
        s, _ = self.peers.ctl.accept()
        c.settimeout(2)
        s.settimeout(2)
        c.sendall(b'hello')
        if s.recv(5) != b'hello':
            raise RuntimeError('relay control failed')
        return self.keep(c, s)

    def session(self):
        """A UDP session whose backend, the driver, has not answered."""
        c = self.keep(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        c.settimeout(0.3)
        c.sendto(b'open', (H, UC))
        d, upstream = self.peers.udp.recvfrom(64)
        if d != b'open':
            raise RuntimeError('session control failed')
        return c, upstream

    def term(self, z):
        self.t0 = now()
        os.kill(z.pid, signal.SIGTERM)

    def ended(self, z, how, t0=None, waiting=None, killed='signal 9'):
        """Waits for the end and judges it: 'clean' (0), 'failed' (1), 'cut'
        (3, main) or 'killed' (signal 9, the kernel's timer; `killed` as PID 1)."""
        t0 = t0 or self.t0
        st = z.wait(self.stop_ms / 1000 + 3)
        took = ms(t0, z.t_exit) if st is not None else None
        text = z.text()
        self.seen.update(status=st, stop_to_exit_ms=took, stop_timeout_ms=self.stop_ms)
        self.check('the process ended by itself', st is not None, f'alive {self.stop_ms + 3000} ms after the stop' if st is None else took)
        if st is None:
            z.kill()
            self.seen['killed_by_driver'] = True
        early, want, words = self.stop_ms - LEAD_MS, dict(clean=0, failed=1, cut=CUT_STATUS, killed=killed)[how], 'stop cut at its deadline'
        self.check('status', st == want, dict(got=st, want=want))
        if how in ('clean', 'failed'):
            self.check('settled before main would have cut it', took is not None and took < early, took)
            self.check('no cut was reported', words not in text)
        else:
            lo = early if how == 'cut' else self.stop_ms
            self.check('not cut before its deadline', took is not None and took >= lo - 5, dict(ms=took, deadline=lo))
            self.check('ended at its deadline', took is not None and lo - 5 <= took <= lo + SLACK_MS, dict(ms=took, deadline=lo))
            self.check('the cut has a receipt exactly when main made it', text.count(words) == (1 if how == 'cut' else 0), text.count(words))
        if how == 'cut':
            line = next((s for s in text.splitlines() if words in s), '')
            self.seen['receipt'] = line
            self.check('the receipt claims no delivery', 'not known here' in line and not re.search(r'\b(was|were) delivered', line))
            if waiting:
                self.check('the receipt names what main waited for', f'waiting for {waiting}' in line, line[:240])
            m = re.search(r': (\d+) TCP connection\(s\), (\d+) UDP session\(s\) and (\d+) datagram\(s\)', line)
            self.held = tuple(map(int, m.groups())) if m else None
        if self.cfg_has_policy():
            at = path_state(self.policy)
            self.seen['policy_path'] = at
            if how != 'killed':
                self.check('the policy socket path is removed', at == 'absent', at)
            else:
                self.check('a kill leaves the policy socket path', at.startswith('left behind'), at)
        return st

    def cfg_has_policy(self):
        return 'policy_socket' in self.cfg.read_text()

    def successor(self, prev, inherit=None):
        """The real next run, launched at the exit; its first correct replies."""
        if prev.t_exit is None:
            return
        base = prev.t_exit
        if self.cfg_has_policy() and os.path.lexists(self.policy):
            z = self.start(tag='refused', inherit=inherit)
            st = z.wait(5)
            self.check('a path left by a kill still refuses the start as before',
                       st == 1 and 'the path exists. Another zl4 may be using it, or an earlier run left it' in z.text(), st)
            os.unlink(self.policy)
            base = now()
            self.seen['successor_after_path_removed'] = True
        z = self.start(tag='new', inherit=inherit)
        t = first_replies(z)
        m = re.search(r'start waited (\d+) ms', z.text())
        self.seen['successor'] = dict(exit_to_launch_ms=ms(base, z.launched), start_waited_ms=int(m[1]) if m else 0,
                                      **{f'{k}_ms': ms(base, v) if v else None for k, v in t.items()})
        # Within 1 s of the exit, on the machines where times are claimed.
        soon = platform.machine() != 'aarch64' or all(ms(base, v) <= 1000 for v in t.values() if v)
        self.check('the first successor launched serves TCP and UDP', all(t.values()) and soon, self.seen['successor'] if all(t.values()) else z.text()[-500:])
        if z.t_exit is None:
            os.kill(z.pid, signal.SIGTERM)
        self.check('the successor stops clean', z.wait(10) == 0, z.status)

    def close(self):
        for z in self.zs:
            z.kill()
        for s in self.close_later:
            s.close()


# ---------------------------------------------------------------------------
# cases
# ---------------------------------------------------------------------------

CASES = {}


def case(rounds=3):
    def add(f):
        CASES[f.__name__] = (f, rounds)
        return f
    return add


def withdrawn(r, z, workers=2, timeout=1.0):
    """When every worker's withdrawal receipt is in the log."""
    end = now() + int(timeout * 1e9)
    while now() < end:
        if z.text().count('listeners withdrawn') >= workers:
            return now()
        time.sleep(0.0005)
    return None


def no_new_work(r, z, ack):
    """After the withdrawal: no connection, no datagram reaches a backend."""
    r.check('withdrawal acknowledged', ack is not None)
    if ack is None:
        return
    s = socket.socket()
    s.settimeout(0.2)
    e = s.connect_ex((H, C))
    s.close()
    r.check('a new connection after the withdrawal is refused', e == errno.ECONNREFUSED, errno.errorcode.get(e, e))
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.sendto(b'after', (H, UC))
    u.close()
    r.peers.udp.settimeout(0.05)
    try:
        got = r.peers.udp.recvfrom(64)[0]
    except OSError:
        got = None
    r.peers.udp.settimeout(2)
    r.check('a new datagram after the withdrawal reaches no backend', got is None, repr(got))


def probes_after(r, z, ack, t0_probes):
    """The run probed before the stop, and not after its withdrawal."""
    r.check('health probes reached the responsive peer before the stop', t0_probes > 0, t0_probes)
    late = [ms(r.t0, p) for p in r.peers.probes if ack and z.t_exit and ack < p <= z.t_exit]
    r.check('no probe after the withdrawal', not late, late)


def with_health(r, workers, timeout_ms, silent_metrics=False, **kw):
    """Health on a responsive and a silent peer, stats, idle or silent
    clients, no traffic: the clean stop."""
    r.config(workers=workers, health=timeout_ms, stop=None, **kw)
    r.peers.probes.clear()
    z = r.serving()
    time.sleep(0.35)
    n = len(r.peers.probes)
    if silent_metrics:
        r.keep(socket.create_connection((H, STATS), 1))
        time.sleep(0.1)  # accepted: the only descriptor of a stats client
    mine = {s.getsockname()[1] for s in r.peers.fill}
    syn = [f for f in map(str.split, Path('/proc/net/tcp').read_text().splitlines()[1:])
           if f[2].endswith(f':{B_SILENT:04X}') and f[3] == '02' and int(f[1].rsplit(':', 1)[1], 16) not in mine]
    r.seen['probe_unanswered_at_stop'] = len(syn) > 0
    # Right after a probe has come: the peers' thread dates one when it accepts
    # it, and one sent just before the stop could be dated after it.
    seen, end = len(r.peers.probes), time.monotonic() + 1
    while len(r.peers.probes) == seen and time.monotonic() < end:
        time.sleep(0.0005)
    r.term(z)
    ack = withdrawn(r, z, workers)
    r.ended(z, 'clean')
    r.seen['withdrawn_ms'] = ms(r.t0, ack) if ack else None
    probes_after(r, z, ack, n)
    r.successor(z)
    return z


@case(5)
def health_groups(r):
    """Responsive and silent health peers, probes on a short deadline."""
    with_health(r, 2, 80)


@case(5)
def stop_during_polling(r):
    """The checker is in poll on a probe that has 20 s left to be answered."""
    with_health(r, 2, 20000)
    r.check('a probe was unanswered when the stop came', r.seen['probe_unanswered_at_stop'])


@case(5)
def silent_metrics(r):
    """An accepted stats client that never sends its request."""
    with_health(r, 2, 80, silent_metrics=True)


@case(3)
def idle_workers(r):
    r.config(workers=4, stop=None)
    z = r.serving()
    r.term(z)
    no_new_work(r, z, withdrawn(r, z, 4))
    r.ended(z, 'clean')
    r.successor(z)


def drained_relay(r, first, second, tag):
    """`first` sends its last bytes and closes its side; `second` reads them to
    the end of file, then does the same."""
    def side(a, b, data):
        a.sendall(data)
        a.shutdown(socket.SHUT_WR)
        got = b''
        while (d := b.recv(4096)):
            got += d
        return got == data
    try:
        ok = side(first, second, tag + b' first ' * 2000) and side(second, first, tag + b' second ' * 2000)
        r.check(f'{tag.decode()} closes first: both directions and both ends of file arrive', ok)
    except OSError as e:
        r.check(f'{tag.decode()} closes first: both directions and both ends of file arrive', False, repr(e))


@case(5)
def mixed_flows(r):
    """Relays finished during the drain in both half-close orders, a UDP
    session cut off by the stop, new work refused."""
    r.config(drain=1500, stop=None)
    z = r.serving()
    # The first replies' own relays have ended: the log counts those it drains.
    end = time.monotonic() + 2
    while scrape()['zl4_conns_live'] and time.monotonic() < end:
        time.sleep(0.005)
    (c1, s1), (c2, s2) = r.relay(), r.relay()
    uc, upstream = r.session()
    r.term(z)
    ack = withdrawn(r, z)
    no_new_work(r, z, ack)
    drained_relay(r, c1, s1, b'client')
    drained_relay(r, s2, c2, b'server')
    r.seen['relays_done_ms'] = ms(r.t0, now())
    r.peers.udp.sendto(b'late', upstream)
    r.ended(z, 'clean')
    try:
        late = uc.recvfrom(64)[0]
    except OSError:
        late = None
    r.check('a reply sent after the stop is cut off, not delivered', late is None, repr(late))
    said = [tuple(map(int, m)) for m in re.findall(r'draining (\d+) connections, closing (\d+) udp sessions', z.text())]
    r.check('the log accounts for the drained connections and the closed UDP sessions',
            sum(a for a, _ in said) == 2 and sum(b for _, b in said) >= 1, said)
    r.check('no forced close was needed', 'drain deadline reached' not in z.text())
    r.successor(z)


@case(5)
def forced_close(r):
    """A relay neither side finishes: closed at drain_timeout, said so, clean."""
    r.config(stop=None, extra='log err\n')
    z = r.serving()
    c, s = r.relay()
    ends = [PeerEnd(c, 5), PeerEnd(s, 5)]
    r.term(z)
    r.ended(z, 'clean')
    for e in ends:
        e.join(5)
    at = [(e.how, ms(r.t0, e.at)) for e in ends]
    r.check('both peers see the end of the relay, and not before drain_timeout',
            all(h in ('eof', 'reset') and t >= r.drain_ms - 5 for h, t in at), at)
    r.check('both peers see the relay end at drain_timeout, not before',
            all(h in ('eof', 'reset') and r.drain_ms - 5 <= t <= r.drain_ms + SLACK_MS for h, t in at), at)
    n = [int(m) for m in re.findall(r'drain deadline reached, closing (\d+) connections', z.text())]
    r.check('the forced close is counted in the log at every level', n == [1], n)
    r.successor(z)


@case(3)
def refused_submission(r):
    """Every io_uring_enter refused for 100 ms from the stop, then allowed."""
    r.config(workers=1, stop=None)
    z = r.serving(notify=('enter',))
    until = now() + int(1e8)
    z.sup.rule = lambda name, tid: errno.EAGAIN if now() < until else None
    r.term(z)
    r.ended(z, 'clean')
    r.check('submissions were refused', z.sup.counts['refused'] > 0, z.sup.counts)
    r.successor(z)


@case(3)
def withheld_submission(r):
    """Every io_uring_enter refused from the stop on: a named failure, 1."""
    r.config(workers=1, stop=None)
    z = r.serving(notify=('enter',))
    z.sup.rule = lambda name, tid: errno.EBUSY
    r.term(z)
    r.ended(z, 'failed')
    text = z.text()
    r.check('the failure is named', 'fatal: Worker' in text and 'failed after serving' in text, text.splitlines()[-2:])
    r.successor(z)


@case(3)
def delayed_completion(r):
    """Every io_uring_enter held 30 ms from the stop on."""
    r.config(workers=1, stop=None)
    z = r.serving(notify=('enter',))
    z.sup.rule = lambda name, tid: 0.03
    r.term(z)
    r.ended(z, 'clean')
    r.check('completions were delayed', z.sup.counts['delayed'] > 0, z.sup.counts)
    r.successor(z)


@case(10)
def worker_stopped(r):
    """One of two workers stopped by ptrace, with a relay and a session open:
    main cuts the stop and says what it cut."""
    r.config()
    z = r.serving()
    r.relay()
    r.session()
    time.sleep(0.12)  # two ticks: each worker has counted them
    tid = z.threads('enter', 2)[r.i % 2]
    Stopped(z, tid)
    r.term(z)
    r.ended(z, 'cut', waiting='worker ')
    text = z.text()
    # The one relay was on either worker: closed by the running one at
    # drain_timeout, or still counted by the stopped one.
    forced = sum(map(int, re.findall(r'drain deadline reached, closing (\d+) connections', text)))
    r.seen.update(held=r.held, forced=forced)
    r.check('the relay is accounted for once, as closed at drain_timeout or as cut', r.held is not None and forced + r.held[0] == 1, (forced, r.held))
    r.check('the other worker withdrew', text.count('listeners withdrawn') == 1, text.count('listeners withdrawn'))
    r.successor(z)


@case(2)
def cut_not_postponed(r):
    """A worker stopped, and the stop asked again twice: the first counts."""
    r.config()
    z = r.serving()
    Stopped(z, z.threads('enter', 2)[r.i % 2])
    r.term(z)
    for sig in (signal.SIGTERM, signal.SIGINT):
        time.sleep(0.2)
        os.kill(z.pid, sig)
    r.ended(z, 'cut', waiting='worker ')
    r.successor(z)


@case(3)
def default_deadline(r):
    """No stop_timeout in the file: drain_timeout and 5 s more."""
    r.config(stop=None)
    z = r.serving()
    Stopped(z, z.threads('enter', 2)[r.i % 2])
    r.term(z)
    r.ended(z, 'cut', waiting='worker ')
    r.successor(z)


@case(5)
def worker_asleep(r):
    """One of two workers asleep in a system call only SIGKILL ends."""
    r.config()
    z = r.serving(notify=('enter',))
    tid = z.threads('enter', 2)[r.i % 2]
    z.sup.rule = lambda name, t: 'hold' if t == tid else None
    if not z.sup.wait_held():
        raise RuntimeError('the worker was not held')
    r.term(z)
    r.ended(z, 'cut', waiting='worker ')
    r.successor(z)


@case(10)
def main_stopped(r):
    """Main stopped before the signal: a worker has to see it."""
    r.config()
    z = r.serving()
    Stopped(z, z.pid)
    r.term(z)
    r.ended(z, 'killed')
    r.successor(z)


@case(3)
def pid1_main_stopped(r):
    """zl4 is PID 1 of a PID namespace, as in a container, and main is
    stopped: the kernel gives such a process no SIGKILL of its own, and it
    ends at its deadline all the same, with SIGKILL's status. A SIGALRM from
    elsewhere is nothing to it, as without a handler, and costs it nothing."""
    r.config()
    z = r.serving(fork=child_as_pid1)
    inner = re.search(r'^NSpid:.*\t(\d+)$', Path(f'/proc/{z.pid}/status').read_text(), re.M)
    r.check('it is PID 1', inner is not None and inner[1] == '1', inner and inner[0])
    os.kill(z.pid, signal.SIGALRM)
    time.sleep(0.05)
    r.check('it serves on after a SIGALRM', z.t_exit is None and all(first_replies(z).values()))
    Stopped(z, z.pid)
    r.term(z)
    r.ended(z, 'killed', killed=137)
    r.successor(z)


@case(2)
def pid1_cut_and_clean(r):
    """As PID 1, a stop with a worker stopped is cut by main, and one that
    settles is clean, as anywhere else."""
    r.config()
    if r.i % 2:
        z = r.serving(fork=child_as_pid1)
        Stopped(z, z.threads('enter', 2)[0])
        r.term(z)
        r.ended(z, 'cut', waiting='worker ')
    else:
        z = r.serving(fork=child_as_pid1)
        r.term(z)
        r.ended(z, 'clean')
    r.successor(z)


@case(5)
def main_and_worker_stopped(r):
    """Main and one of two workers stopped before the signal."""
    r.config()
    z = r.serving()
    Stopped(z, z.threads('enter', 2)[r.i % 2])
    Stopped(z, z.pid)
    r.term(z)
    r.ended(z, 'killed')
    r.successor(z)


@case(5)
def main_stopped_later(r):
    """A worker stopped, and main stopped 20 ms after the signal."""
    r.config()
    z = r.serving()
    Stopped(z, z.threads('enter', 2)[r.i % 2])
    r.term(z)
    time.sleep(0.02)
    Stopped(z, z.pid)
    r.ended(z, 'killed')
    r.successor(z)


@case(5)
def main_asleep(r):
    """Main asleep in a system call only SIGKILL ends."""
    r.config()
    z = r.serving(notify=('poll',))
    z.sup.rule = lambda name, t: 'hold' if t == z.pid else None
    if not z.sup.wait_held():
        raise RuntimeError('main was not held')
    r.term(z)
    r.ended(z, 'killed')
    r.successor(z)


@case(3)
def main_cannot_poll(r):
    """Main's wait for the stop signals, its poll of two descriptors, is
    refused from some moment on: it goes on serving and says so (#177), and
    never reads the stop. Another thread sees it, so the run still ends at its
    deadline, undrained."""
    r.config()
    z = r.serving(notify=('poll',))
    z.sup.rule = lambda name, t: errno.EPERM if t == z.pid and z.sup.args[1] == 2 else None
    if z.until('poll on the signalfd failed with PERM', 3) is None:
        raise RuntimeError('main\'s poll was not refused')
    r.relay()
    r.term(z)
    r.ended(z, 'cut', waiting='no thread')
    r.check('no drain began', 'draining' not in z.text())
    r.successor(z)


@case(3)
def health_thread_stopped(r):
    """An auxiliary that never returns: the health checker."""
    r.config(health=80, stats=False)
    z = r.serving()
    Stopped(z, z.threads('poll', 1)[0])
    r.term(z)
    r.ended(z, 'cut', waiting='the health checker')
    r.successor(z)


@case(3)
def stats_thread_stopped(r):
    """An auxiliary that never returns: the stats endpoint."""
    r.config()
    z = r.serving()
    Stopped(z, z.threads('poll', 1)[0])
    r.term(z)
    r.ended(z, 'cut', waiting='the stats endpoint')
    r.successor(z)


def scrape():
    with socket.create_connection((H, STATS), 1) as s:
        s.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
        b = b''
        while (d := s.recv(65536)):
            b += d
    return {k.decode(): int(v) for k, v in re.findall(rb'^(zl4_[^ ]+) (-?\d+)$', b, re.M)}


DOWN = '{direction="down"'
FULL = 'zl4_udp_failed' + DOWN + ',reason="send_buffer_full"}'


def slow_band():
    """Packets waiting in the band that replies from UB leave by."""
    got = json.loads(subprocess.check_output(['tc', '-s', '-j', 'qdisc', 'show', 'dev', 'lo'], text=True))
    return sum(q['qlen'] for q in got if q['kind'] == 'tbf')


def unread_relay(r):
    """A TCP client that does not read 16 MiB: its relay holds buffers."""
    c = r.keep(socket.socket())
    c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    c.settimeout(2)
    c.connect((H, T))
    c.sendall(b'flood')
    time.sleep(0.15)


@case(5)
def blocked_replies(r):
    """The stop comes with a TCP relay whose client does not read, and UDP
    replies for a path that is blocked. The relay ends with the forced close,
    inside the deadline. No reply waited for room: the final counters account
    for every datagram, and those that are missing found the send buffer full."""
    r.config(stop=None)
    z = r.serving()
    unread_relay(r)
    u = r.keep(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    u.sendto(b'flood', (H, UB))
    end = time.monotonic() + 1
    while (m := scrape())['zl4_udp_packets_down'] < 60 and time.monotonic() < end:
        time.sleep(0.005)
    r.seen['blocked'] = seen = dict(pending=m['zl4_udp_pending' + DOWN + '}'], full=m.get(FULL), held=m['zl4_bufs_held'],
                                    conns=m['zl4_conns_live'], band=slow_band())
    r.check('replies found the send buffer full, and none waits for room', seen['pending'] == 0 and (seen['full'] or 0) > 0, seen)
    r.check('a relay holds buffers when the stop comes', seen['held'] > 0 and seen['conns'] > 0, seen)
    r.term(z)
    r.ended(z, 'clean')
    r.check('the path was blocked to the end', (left := slow_band()) > 0, left)
    text = z.text()
    m = {k: int(v) for k, v in re.findall(r'^\[info \] (zl4_[^ ]+) (-?\d+)$', text, re.M)}

    def total(name):
        return sum(v for k, v in m.items() if k.startswith(f'zl4_udp_{name}{DOWN}'))
    ledger = {k: total(k) for k in ('received', 'rejected', 'local_completed', 'failed', 'cancelled', 'pending')}
    r.seen['ledger'] = ledger
    r.check('every reply received is completed, failed, cancelled or rejected',
            ledger['received'] == sum(v for k, v in ledger.items() if k != 'received') and ledger['pending'] == 0 and ledger['received'] >= 60, ledger)
    r.check('every reply that failed found the send buffer full, and is no I/O error',
            ledger['failed'] == m.get(FULL) == m['zl4_udp_dropped'] and m['zl4_io_errors'] == 0,
            (ledger['failed'], m.get(FULL), m['zl4_udp_dropped'], m['zl4_io_errors']))
    r.check('the forced close is counted', re.search(r'drain deadline reached, closing 1 connections', text) is not None)
    r.successor(z)


@case(5)
def blocked_and_stopped(r):
    """The only worker stopped with such a relay, and with replies whose sends
    it has queued and not submitted: what is cut is what /metrics last
    counted. No send waits for room, so a datagram is pending only inside a
    lap, and the worker is held there (worker_trace.py)."""
    r.config(workers=1)
    z = r.serving()
    unread_relay(r)
    c, upstream = r.session()
    time.sleep(0.12)  # two ticks: the worker has counted them
    tracer = worker_trace.WorkerTracer(z.threads('enter', 1)[0]).attach()
    tracer.hold('entry')
    early = scrape()
    for i in range(24):
        r.peers.udp.sendto(b'%d' % i * 600, upstream)
    tracer.hold('exit')   # the kernel has put them into buffers
    tracer.hold('entry')  # and zl4 has queued their sends
    m = early if A.fault == 'early_scrape' else scrape()
    pending, conns, sessions = m['zl4_udp_pending' + DOWN + '}'] + m['zl4_udp_pending{direction="up"}'], m['zl4_conns_live'], m['zl4_udp_sessions_active']
    r.check('the worker is stopped with a relay, sessions and 24 replies in hand', select.select([c], [], [], 0)[0] == [] and
            (conns, sessions > 0, scrape()['zl4_udp_pending' + DOWN + '}']) == (1, True, 24), (conns, sessions, pending))
    r.term(z)
    r.ended(z, 'cut', waiting='worker 0')
    held = r.seen['held'] = r.held
    r.check('the receipt gives the connections, sessions and datagrams the last scrape gave',
            held == (conns, sessions, pending), dict(receipt=held, scrape=(conns, sessions, pending)))
    r.successor(z)


@case(3)
def ring_failure(r):
    """Not a signal: one worker's ring fails for good while the other is
    stopped. The deadline runs from that failure."""
    r.config()
    z = r.serving(notify=('enter',))
    a, b = z.threads('enter', 2)
    Stopped(z, a)
    z.sup.rule = lambda name, t: errno.EBADF if t == b else None
    t0 = z.until('ring unusable, stopping', 3)
    if t0 is None:
        raise RuntimeError('the ring did not fail')
    r.ended(z, 'cut', t0=t0, waiting='worker ')
    r.successor(z)


def staged(r, workers, release=None):
    """A start whose first worker is held in io_uring_setup, and the stop."""
    r.config(workers=workers)

    def rule(z, name, tid):
        return 'hold' if tid != z.pid and not z.sup.held else None
    z = r.start(notify=('setup',), rule=rule)
    if not z.sup.wait_held():
        raise RuntimeError('no worker was held while it was staged')
    time.sleep(0.1)
    r.check('the start is staged, not serving', '] serving: ' not in z.text() and not ask('udp', U))
    r.term(z)
    if release is not None:
        time.sleep(release)
        for nid in z.sup.held.values():
            z.sup.answer(nid)
    return z


@case(5)
def staged_worker_never_ready(r):
    """The stop comes while the only worker is asleep in its start: main,
    waiting for it, is the only thread that can see the signal."""
    z = staged(r, 1)
    r.ended(z, 'cut', waiting='a worker to finish starting')
    r.check('nothing was served, and the receipt says so', 'Nothing was served' in r.seen.get('receipt', ''))
    r.successor(z)


@case(5)
def staged_one_of_two(r):
    """The same with a second worker that can see it."""
    z = staged(r, 2)
    r.ended(z, 'cut', waiting='a worker to finish starting')
    r.successor(z)


@case(3)
def staged_settles(r):
    """The stop comes while staged, and the slow worker then comes through."""
    z = staged(r, 2, release=0.2)
    r.ended(z, 'clean')
    r.check('stopped before serving', 'stopped before serving: signal 15' in z.text())
    r.successor(z)


@case(3)
def staged_stop_taken(r):
    """The stop comes while staged, and the worker that takes it is held in
    the call that passes it on to main: the decision honours it all the same."""
    r.config(workers=2)

    def rule(z, name, tid):
        # The start asks tgkill once itself, on main, with signal 0.
        if name == 'tgkill':
            return 'hold' if z.sup.args[2] else None
        return 'hold' if tid != z.pid and not z.sup.held else None
    z = r.start(notify=('setup', 'tgkill'), rule=rule)
    if not z.sup.wait_held():
        raise RuntimeError('no worker was held while it was staged')
    slow = dict(z.sup.held)
    time.sleep(0.1)
    other = [t for t in map(int, os.listdir(f'/proc/{z.pid}/task')) if t != z.pid and t not in slow]
    r.check('the start is staged, not serving', '] serving: ' not in z.text() and not ask('udp', U))
    # To that worker, as the kernel may choose: it also chooses the held one.
    r.t0 = now()
    if len(other) != 1 or libc.syscall(NR['tgkill'], z.pid, other[0], int(signal.SIGTERM)) != 0:
        raise RuntimeError(f'no worker to send the stop to: {other}')
    if not z.sup.wait_held(2):
        raise RuntimeError('no worker took the stop')
    for nid in slow.values():
        z.sup.answer(nid)
    # Main decides once that worker is ready: served, it stays; refused, it
    # is released, and main joins the one still held.
    end = time.monotonic() + 0.4
    while (gone := not any(os.path.exists(f'/proc/{z.pid}/task/{t}') for t in slow)) is False and time.monotonic() < end:
        time.sleep(0.001)
    r.check('the start was given up with the signal still on its way', gone and '] serving: ' not in z.text(), z.text()[-300:])
    for tid, nid in z.sup.held.items():
        if tid not in slow:
            z.sup.answer(nid)
    r.ended(z, 'clean')
    r.check('stopped before serving', 'stopped before serving: signal 15' in z.text() and '] serving: ' not in z.text())
    r.successor(z)


@case(1)
def timers_refused(r):
    """A host that refuses a call the deadline needs refuses the start: a run
    whose stop cannot be bounded, seen while staged, or passed on to main,
    never serves."""
    for call in ('timer_create', 'timer_settime', 'tgkill', 'rt_sigpending'):
        r.config()
        z = r.start(tag=call, notify=(call,), rule=lambda z, name, tid: errno.EPERM)
        st = z.wait(5)
        text = z.text()
        r.check(f'{call} refused: status 1, named, before serving',
                st == 1 and f'{call} answered PERM' in text and 'fatal: StopDeadlineUnavailable' in text and '] serving: ' not in text, (st, text[-300:]))
        time.sleep(0.05)
    r.check('the policy socket path was never made', path_state(r.policy) == 'absent')
    z = r.serving(tag='after')
    r.term(z)
    r.ended(z, 'clean')


def borrowed(r, stop_worker):
    held = r.keep(socket.socket())
    held.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    held.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    held.bind((H, T))
    held.listen(64)
    r.config(borrow=True)
    z = r.serving(inherit=held.fileno())
    if stop_worker:
        Stopped(z, z.threads('enter', 2)[r.i % 2])
    r.term(z)
    r.ended(z, 'cut' if stop_worker else 'clean')
    # Between the runs the holder's own socket still takes a connection.
    held.settimeout(1)
    try:
        with socket.create_connection((H, T), 1) as c:
            s, _ = held.accept()
            c.sendall(b'held')
            ok = s.recv(8) == b'held'
            s.close()
    except OSError as e:
        ok = repr(e)
    r.check('the borrowed listener still accepts for its holder', ok is True, ok)
    held.settimeout(None)
    r.successor(z, inherit=held.fileno())


@case(3)
def borrowed_clean(r):
    borrowed(r, False)


@case(5)
def borrowed_cut(r):
    borrowed(r, True)


@case(2)
def cut_with_stalled_log(r):
    """stderr is a full pipe nobody reads: the cut and its status do not wait."""
    r.config()
    rd, wr = os.pipe()
    os.set_blocking(wr, False)
    try:
        while True:
            os.write(wr, b'.' * 4096)
    except BlockingIOError:
        os.set_blocking(wr, True)
    z = r.start(stderr=wr)
    os.close(wr)
    if not all(first_replies(z).values()):
        raise RuntimeError('the first run never served')
    Stopped(z, z.threads('enter', 2)[r.i % 2])
    r.term(z)
    st = z.wait(r.stop_ms / 1000 + 3)
    took = ms(r.t0, z.t_exit) if st is not None else None
    r.seen.update(status=st, stop_to_exit_ms=took)
    r.check('status', st == CUT_STATUS, st)
    r.check('not cut before its deadline', took is not None and took >= r.stop_ms - LEAD_MS - 5, took)
    r.check('ended at its deadline', took is not None and r.stop_ms - LEAD_MS - 5 <= took <= r.stop_ms - LEAD_MS + SLACK_MS, took)
    r.check('the policy socket path is removed', path_state(r.policy) == 'absent', path_state(r.policy))
    os.close(rd)
    z.kill()


@case(1)
def other_signals(r):
    """No new policy: SIGHUP and SIGALRM still end the process at once, and a
    second SIGTERM shortens nothing."""
    r.config(drain=2000, stop=None, policy=False)
    for sig in (signal.SIGHUP, signal.SIGALRM):
        z = r.serving(tag=f'sig{int(sig)}')
        os.kill(z.pid, sig)
        st = z.wait(2)
        r.check(f'{sig.name} ends the process as before', st == f'signal {int(sig)}', st)
        time.sleep(0.05)
    z = r.serving(tag='twice')
    c, s = r.relay()
    r.term(z)
    r.check('withdrawal acknowledged', withdrawn(r, z) is not None)
    for sig in (signal.SIGTERM, signal.SIGINT):
        time.sleep(0.2)
        os.kill(z.pid, sig)
    time.sleep(0.4)
    r.check('a second signal does not end the drain', z.t_exit is None)
    drained_relay(r, c, s, b'client')
    r.ended(z, 'clean')
    r.successor(z)


@case(1)
def restart_time(r):
    """Nine restarts, each launched at its predecessor's exit, which had a UDP
    session open: none is refused, and the median answers both transports
    within 100 ms of its launch, #177's bound for a start with no
    predecessor (aux_startup.py `start_time`)."""
    r.config(stop=None, health=80)
    z, took = r.serving(), []
    for k in range(9):
        r.session()
        r.term(z)
        r.ended(z, 'clean')
        y = r.start(tag=f'again{k}')
        t = first_replies(y)
        m = re.search(r'start waited (\d+) ms', y.text())
        took.append(dict(exit_to_launch_ms=ms(z.t_exit, y.launched), start_waited_ms=int(m[1]) if m else 0,
                         **{f'{p}_ms': ms(y.launched, v) if v else None for p, v in t.items()}))
        z = y
        if not all(t.values()):
            break
    r.seen['restarts'] = took
    served = [max(x['tcp_ms'], x['udp_ms']) for x in took if x['tcp_ms'] and x['udp_ms']]
    r.check('every restart serves TCP and UDP', len(served) == 9, took[-1])
    r.check('the median restart answers within 100 ms of its launch', len(served) == 9 and sorted(served)[4] <= 100, sorted(served))
    r.term(z)
    r.ended(z, 'clean')


@case(3)
def live_incumbent(r):
    """A start never waits for a run that is alive."""
    r.config()
    z = r.serving()
    served, done = [], threading.Event()

    def keep_asking():
        while not done.is_set():
            served.append(ask('tcp', T, 0.5) and ask('udp', U, 0.5))
    t = threading.Thread(target=keep_asking)
    t.start()
    y = r.start(tag='second')
    st = y.wait(5)
    took = ms(y.launched, y.t_exit) if y.t_exit else None
    time.sleep(0.05)
    done.set()
    t.join()
    r.seen.update(second_status=st, second_ms=took, exchanges=len(served))
    r.check('the second start is refused', st == 1 and 'fatal: EndpointClaimed' in y.text(), (st, y.text()[-200:]))
    r.check('at once', took is not None and took < 500, took)
    r.check('the incumbent answered every exchange meanwhile', len(served) > 0 and all(served), (len(served), sum(served)))
    r.term(z)
    r.ended(z, 'clean')


def foreign(r, wait, leaves_after=None):
    """A socket without a zl4 claim on the UDP port."""
    r.config(wait=wait)
    s = r.keep(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    s.bind((H, U))
    z = r.start()
    if leaves_after is not None:
        time.sleep(leaves_after)
        s.close()
        r.check('it serves once the socket has left', all(first_replies(z).values()), z.text()[-300:])
        r.check('it says once that it waited', len(re.findall(r'start waited \d+ ms', z.text())) == 1)
        r.term(z)
        r.ended(z, 'clean')
        return
    st = z.wait(15)
    took = ms(z.launched, z.t_exit) if z.t_exit else None
    want = 1000 if wait is None else wait
    r.seen.update(status=st, refused_after_ms=took)
    r.check('refused as still bound', st == 1 and 'fatal: EndpointStillBound' in z.text(), (st, z.text()[-200:]))
    r.check('not before start_wait', took is not None and took >= want - 10, took)
    r.check('after start_wait and not much later', took is not None and want - 10 <= took <= want + 400, took)
    r.check('one line says why', z.text().count('a socket is still bound to it') == 1)


@case(2)
def foreign_socket(r):
    """It stays: refused after the default start_wait."""
    foreign(r, None)


@case(2)
def foreign_socket_no_wait(r):
    """start_wait 0: refused at once, as before."""
    foreign(r, 0)


@case(3)
def foreign_socket_leaves(r):
    foreign(r, 3000, leaves_after=0.4)


@case(2)
def stop_while_waiting(r):
    """A stop while the start waits for a socket: nothing holds the signal
    yet, so it ends the process at once, as before the wait existed."""
    r.config(wait=5000)
    s = r.keep(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    s.bind((H, U))
    z = r.start()
    time.sleep(0.3)
    r.check('it is waiting', z.t_exit is None)
    r.term(z)
    st = z.wait(2)
    r.check('the stop ends it', st == f'signal {int(signal.SIGTERM)}', st)
    r.check('it ends at once', st == f'signal {int(signal.SIGTERM)}' and ms(r.t0, z.t_exit) < 100, st)
    s.close()
    y = r.start(tag='next')
    r.check('its claims went with it', all(first_replies(y).values()), y.text()[-300:])
    r.term(y)
    r.ended(y, 'clean')


@case(1)
def refused_values(r):
    """What cannot hold is refused by -t and by a start, in the same words."""
    for name, head, words in (
            ('stop below drain', 'drain_timeout 10s\nstop_timeout 9s\n', 'stop_timeout 9000 ms'),
            ('stop equal to drain', 'drain_timeout 10s\nstop_timeout 10s\n', 'stop_timeout 10000 ms'),
            ('stop inside the room main needs', 'drain_timeout 1s\nstop_timeout 1499ms\n', 'stop_timeout 1499 ms'),
            ('stop zero', 'drain_timeout 0\nstop_timeout 0\n', 'stop_timeout 0 ms'),
            ('long start wait', 'start_wait 10001ms\n', 'start_wait 10001 ms')):
        cfg = r.root / 'bad.conf'
        cfg.write_text(head + f'listen udp {H}:{U} {{ server {H}:{B_ECHO} }}\n')
        out = [subprocess.run([A.bin, *a, '-c', str(cfg)], capture_output=True, text=True, timeout=10) for a in (['-t'], [])]
        said = [[s for s in o.stderr.splitlines() if s.startswith('[error]')] for o in out]
        r.check(f'{name}: status 2 from both', [o.returncode for o in out] == [2, 2], [o.returncode for o in out])
        r.check(f'{name}: the same reason from both', said[0] == said[1] and any(words in s for s in said[0]), said[0])
    for name, head in (('the smallest that holds', 'drain_timeout 1s\nstop_timeout 1500ms\nstart_wait 10s\n'), ('no wait', 'start_wait 0\n')):
        cfg.write_text(head + f'listen udp {H}:{U} {{ server {H}:{B_ECHO} }}\n')
        o = subprocess.run([A.bin, '-t', '-c', str(cfg)], capture_output=True, text=True, timeout=10)
        r.check(f'{name}: accepted', o.returncode == 0, o.stderr[-300:])


def release_lag(r, n):
    """How long the successor of a cut run waits with `n` relays open."""
    r.config()
    text = r.cfg.read_text().replace('max_conns 4096', f'max_conns {4 * n}')
    r.cfg.write_text(text)
    z = r.serving()
    for k in range(n):
        # From an address of the round's own: its ports are not the next
        # round's. An exchange now and then lets the echo process keep up:
        # its listen queue is finite.
        c = r.keep(socket.create_connection((H, T), 5, source_address=(f'127.0.1.{r.i + 1}', 0)))
        if k % 200 == 199:
            c.sendall(b'x')
            c.settimeout(5)
            try:
                got = c.recv(1)
            except OSError as e:
                got = e
            if got != b'x':
                try:
                    said = {n: v for n, v in scrape().items() if v and any(w in n for w in ('conns_', 'connect', 'resets', 'errors'))}
                except OSError as e:
                    said = f'gave no counters: {e!r}'
                raise RuntimeError(f'relay control failed at {k}: {got!r}, zl4 {said}')
    end = time.monotonic() + 5
    while (live := scrape()['zl4_conns_live']) < n and time.monotonic() < end:
        time.sleep(0.05)
    r.seen['relays'] = live
    Stopped(z, z.threads('enter', 2)[r.i % 2])
    r.term(z)
    # The kernel closes n relays after main's exit call: the end is later.
    st = z.wait(r.stop_ms / 1000 + 5)
    r.seen.update(status=st, stop_to_exit_ms=ms(r.t0, z.t_exit) if st is not None else None)
    r.check('status', st == CUT_STATUS, st)
    r.successor(z)


@case(5)
def release_lag_2000(r):
    release_lag(r, 2000)


@case(2)
def release_lag_8000(r):
    release_lag(r, 8000)


# ---------------------------------------------------------------------------

def main():
    global A
    ap = argparse.ArgumentParser()
    ap.add_argument('--list', action='store_true')
    ap.add_argument('--bin')
    ap.add_argument('--case', choices=CASES)
    ap.add_argument('--root')
    ap.add_argument('--label', default='')
    ap.add_argument('--rounds', type=int)
    ap.add_argument('--baseline', action='store_true')
    ap.add_argument('--fault', choices=('early_scrape',))
    A = ap.parse_args()
    if A.list:
        print('\n'.join(CASES))
        return 0
    if os.getuid() == 0 or [n for _, n in socket.if_nameindex()] != ['lo']:
        raise SystemExit('run unprivileged in a private loopback-only namespace (stop_deadline.sh)')
    A.bin = os.path.abspath(A.bin)
    os.makedirs(A.root, mode=0o700)
    signal.signal(signal.SIGPIPE, signal.SIG_IGN)
    hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
    resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))  # release_lag, the echo process included
    f, rounds = CASES[A.case]
    rounds = A.rounds or rounds
    checks, seen = {}, []
    for i in range(rounds):
        peers = Peers()
        time.sleep(0.05)
        r = Round(A.root, peers, i)
        try:
            f(r)
        except Exception as e:  # noqa: BLE001 - the attempt is kept, as a failure
            r.check('the round ran', False, repr(e))
        finally:
            r.close()
            peers.close()
        for k, v in r.checks.items():
            c = checks.setdefault(k, dict(ok=True, rounds=0, failed_rounds=[]))
            c['rounds'] += 1
            if not v['ok']:
                c['ok'] = False
                c['failed_rounds'].append(dict(round=i, seen=v['seen']))
        seen.append(r.seen)
        time.sleep(0.03)
    failed = [k for k, v in checks.items() if not v['ok']]
    for v in checks.values():
        if v['ok']:
            del v['failed_rounds']
    print(json.dumps(dict(
        case=A.case, label=A.label, verdict='fail' if failed or not checks else 'pass', failed=failed, checks=checks,
        identity=dict(kernel=os.uname().release, arch=platform.machine(), boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                      sha256=hashlib.sha256(Path(A.bin).read_bytes()).hexdigest(), rounds=rounds, baseline=A.baseline),
        observed=seen)))
    return 1 if failed or not checks else 0


if __name__ == '__main__':
    sys.exit(main())
