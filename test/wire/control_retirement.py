"""Process / Wire: a stopping worker retires its control operations (#189).

Runs the real zl4 binary, unprivileged, in a private loopback-only network
namespace (see control_retirement.sh). Every case is one fresh process. A seccomp user
notification supervisor sits between zl4 and the kernel on io_uring_enter
only: it lets every enter through until the case switches it, just before
SIGTERM, to refuse or delay enters. That is an external process control, not
a patched binary.

Independent observations, none taken from zl4's own accounting:

- exit status and TERM-to-exit time, with an external watchdog;
- the kernel's socket table (/proc/net/udp) scanned the moment the process
  has been reaped: a listener socket still present outlived the process that
  claimed it had released it;
- a plain replacement bind (no SO_REUSEPORT) on every listener port right
  after exit, which fails with EADDRINUSE while the old socket exists, and a
  replacement TCP listen on the TCP listener's port (SO_REUSEADDR, so a
  held-relay row's TIME_WAIT is not mistaken for a listener left behind);
- a UDP echo exchanged through the proxy before the stop (positive control);
- the supervisor's own count of enters it refused or delayed during the stop
  (pressure precondition), and the log line zl4 prints when its submission
  queue refuses (`submission queue exhausted`), a second witness of it.

Scanner controls run once per invocation: a socket the driver still holds
must be seen by the scan and refuse the replacement bind (planted positive),
and one it closed must not (negative).

Cases (expected outcome in parentheses):

  idle        one UDP and one TCP listener, no flows, no fault
              (exit 0, nothing left at exit)
  traffic     as idle, with one live UDP session at SIGTERM
              (exit 0, nothing left at exit)
  window      130 UDP listeners and a 128-entry queue; for 100 ms after the
              switch the supervisor refuses every enter, so the drain's
              listener cancels overflow the queue and the last are refused,
              then the ring accepts again (exit 0 once the refused cancels
              are retried, nothing left at exit)
  refuse      as window, but from the switch on every enter that only
              submits is refused for good, while enters that also wait pass
              (exit 0 with nothing left, or the fail-stop: nonzero, named in
              the log; never exit 0 with sockets left)
  delay       every enter after the switch is held 30 ms: final completions
              arrive late (exit 0, nothing left at exit)
  withhold    every enter after the switch is refused: no final completion
              can arrive (nonzero exit within the bound, with the fail-stop
              named in the log; a status-0 exit is a false green)
  window_long as window, with `tick 5s` and `drain_timeout 300ms`, SIGTERM
              0.5 s into the tick period: the next tick comes after the
              drain gives up, so the refused cancels must be asked for again
              on the drain's own laps (exit 0, nothing left at exit)

Short submissions. zl4's rings use IORING_SETUP_SUBMIT_ALL, so the kernel
stops short of what it was offered only when it cannot allocate a request,
which no outside control makes it do on demand; and a seccomp supervisor
cannot change a call's arguments, only answer for the kernel. So a tracer
(worker_trace.py) lowers `to_submit` as the call enters: the kernel takes
that many entries, moves the queue's head by as many, returns the count and
does not wait, which is what its own short submission does. `tracer` keeps
what the kernel answered.

  short         the listeners and queue of `window`; from the switch on, every
                enter offering two entries or more has one taken (exit 0,
                nothing left at exit)
  short_control as short, traced alike, every entry taken: the control
                without the fault (same expectation)
  short_starved as short, but no entry is ever taken: a planted fault, not a
                kernel behaviour. What `short` requires must be able to fail,
                and the stop must still end (the fail-stop within the bound)

Held-relay cases (#184's smoke geometry: `tick 5s`, `drain_timeout 3s`, so
the tick is longer than the 2 s grace). A real TCP relay, client to backend,
is proven with an exact echo and then left open and idle at SIGTERM. The
stop is sent at a set phase of the worker's tick, counted from its
`workers running` line:

  held        SIGTERM 3.5 s into the tick period: the drain deadline falls
              between ticks and the next tick comes after the grace
              (exit 0, nothing left at exit, both peers see the relay end)
  held_early  SIGTERM 0.5 s in: a tick comes between the deadline and the
              grace; a phase control for `held` (same expectation)
  held_closed the client closes the relay both ways before SIGTERM, as
              #184's driver did from 14ddf33; a negative control (same)

For these, the peers' own sockets witness when the relay ended
(`peer_end_ms`, from SIGTERM), and after exit a fresh listener on the TCP
port must accept a connection (`tcp_replacement_accepts`).

Output: one JSON row per run on stdout. Exit status 1 if any row violates its
case's expectation, 2 if a precondition failed (the row is not evidence).
"""

import argparse
import ctypes
import errno
import hashlib
import json
import os
import platform
import select
import signal
import socket
import struct
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import worker_trace  # noqa: E402  the short submissions' control

# ---------------------------------------------------------------------------
# seccomp user notification: io_uring_enter, and on request datagram sockets
# and connects
# ---------------------------------------------------------------------------

ARCH = {
    'aarch64': (0xC00000B7, 277),  # AUDIT_ARCH_AARCH64, __NR_seccomp
    'x86_64': (0xC000003E, 317),
}
NR_IO_URING_ENTER = 426
NR_SOCKET = {'aarch64': 198, 'x86_64': 41}
NR_CONNECT = {'aarch64': 203, 'x86_64': 42}
SECCOMP_SET_MODE_FILTER = 1
SECCOMP_FILTER_FLAG_NEW_LISTENER = 1 << 3
SECCOMP_RET_ALLOW = 0x7FFF0000
SECCOMP_RET_USER_NOTIF = 0x7FC00000
SECCOMP_USER_NOTIF_FLAG_CONTINUE = 1
NOTIF_SIZE = 80  # struct seccomp_notif
RESP_SIZE = 24  # struct seccomp_notif_resp


def _iowr(nr, size):
    return (3 << 30) | (size << 16) | (ord('!') << 8) | nr


IOCTL_RECV = _iowr(0, NOTIF_SIZE)
IOCTL_SEND = _iowr(1, RESP_SIZE)
libc = ctypes.CDLL(None, use_errno=True)


def install_notify_filter(dgram_sockets=False, connects=False):
    """In the child, before exec: io_uring_enter goes to the supervisor, and
    with `dgram_sockets` so does socket(2) for a datagram socket. A stream
    socket (a health check's, the stats endpoint's) never does. With
    `connects`, every connect(2) does, a check's too."""
    audit, nr_seccomp = ARCH[platform.machine()]
    more = [
        (0x15, 0, 4, NR_SOCKET[platform.machine()]),  # jeq socket ? next : allow
        (0x20, 0, 0, 24),  # ld the low word of args[1], the type
        (0x54, 0, 0, 0xF),  # and SOCK_TYPE_MASK
        (0x15, 0, 1, int(socket.SOCK_DGRAM)),  # jeq ? notify : allow
    ] if dgram_sockets else []
    if connects:  # jeq connect ? notify : next
        more.insert(0, (0x15, len(more), 0 if more else 1, NR_CONNECT[platform.machine()]))
    ins = [
        (0x20, 0, 0, 4),  # ld arch
        (0x15, 0, 3 + len(more), audit),  # jeq audit ? next : allow
        (0x20, 0, 0, 0),  # ld nr
        (0x15, len(more), 0 if more else 1, NR_IO_URING_ENTER),  # jeq ? notify : next
        *more,
        (0x06, 0, 0, SECCOMP_RET_USER_NOTIF),
        (0x06, 0, 0, SECCOMP_RET_ALLOW),
    ]
    raw = b''.join(struct.pack('=HBBI', *i) for i in ins)
    filt = ctypes.create_string_buffer(raw)
    prog = struct.pack('@HP', len(ins), ctypes.addressof(filt))
    prog_buf = ctypes.create_string_buffer(prog)
    if libc.prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
        raise OSError(ctypes.get_errno(), 'prctl')
    fd = libc.syscall(nr_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, prog_buf)
    if fd < 0:
        raise OSError(ctypes.get_errno(), 'seccomp')
    return fd


class Supervisor(threading.Thread):
    """Answers zl4's notified calls: pass, refuse or delay them."""

    def __init__(self, fd):
        super().__init__(daemon=True)
        self.fd = fd
        self.mode = 'pass'
        self.delay_s = 0.0
        self.lock = threading.Lock()
        self.counts = {'passed': 0, 'refused': 0, 'delayed': 0, 'after_switch': 0}
        self.done = False
        self.until = 0.0

    def switch(self, mode, delay_ms=0, window_ms=0):
        with self.lock:
            self.mode = mode
            self.delay_s = delay_ms / 1000
            self.until = time.monotonic() + window_ms / 1000

    def refusal(self, mode, nr, args):
        """The errno to answer a call with, or 0 to let it through."""
        to_submit, min_complete = args[1] & 0xFFFFFFFF, args[2] & 0xFFFFFFFF
        refuse = mode in ('refuse_all', 'refuse_window') or (mode == 'refuse_submit' and min_complete == 0 and to_submit > 0)
        return errno.EAGAIN if refuse else 0

    def run(self):
        poller = select.poll()
        poller.register(self.fd, select.POLLIN)
        notif = ctypes.create_string_buffer(NOTIF_SIZE)
        while not self.done:
            events = poller.poll(50)
            if not events:
                continue
            if any(ev & (select.POLLHUP | select.POLLERR) for _, ev in events) and not any(ev & select.POLLIN for _, ev in events):
                return
            ctypes.memset(notif, 0, NOTIF_SIZE)
            if libc.ioctl(self.fd, ctypes.c_ulong(IOCTL_RECV), notif) != 0:
                if ctypes.get_errno() in (4, 2):  # EINTR, ENOENT (caller gone)
                    continue
                return
            nid, _pid, _flags, nr, _arch, _ip = struct.unpack_from('=QIIiIQ', notif.raw, 0)
            args = struct.unpack_from('=6Q', notif.raw, 32)
            with self.lock:
                mode, delay = self.mode, self.delay_s
                if mode == 'refuse_window' and time.monotonic() >= self.until:
                    mode = 'pass'
            err = self.refusal(mode, nr, args)
            if self.mode != 'pass':
                self.counts['after_switch'] += 1
            if err:
                self.counts['refused'] += 1
                resp = struct.pack('=QqiI', nid, 0, -err, 0)
            else:
                if mode == 'delay':
                    self.counts['delayed'] += 1
                    time.sleep(delay)
                self.counts['passed'] += 1
                resp = struct.pack('=QqiI', nid, 0, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE)
            buf = ctypes.create_string_buffer(resp, RESP_SIZE)
            libc.ioctl(self.fd, ctypes.c_ulong(IOCTL_SEND), buf)


# ---------------------------------------------------------------------------
# independent observers
# ---------------------------------------------------------------------------

def udp_sockets_on(ports):
    """Inodes of UDP sockets in this namespace bound to any of `ports`."""
    found = []
    for table in ('/proc/net/udp', '/proc/net/udp6'):
        try:
            rows = Path(table).read_text().splitlines()[1:]
        except FileNotFoundError:
            continue
        for row in rows:
            cols = row.split()
            port = int(cols[1].rsplit(':', 1)[1], 16)
            if port in ports:
                found.append((port, int(cols[9])))
    return found


def replacement_bind_failures(ports, host='127.0.0.1'):
    """Ports a plain replacement (no SO_REUSEPORT) cannot bind yet."""
    failed = []
    for port in sorted(ports):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.bind((host, port))
        except OSError:
            failed.append(port)
        finally:
            s.close()
    return failed


def tcp_states_on(port):
    """Counts of TCP sockets on local `port` by state (from /proc/net/tcp)."""
    names = {'01': 'established', '06': 'time_wait', '08': 'close_wait', '0A': 'listen'}
    out = {}
    for table in ('/proc/net/tcp', '/proc/net/tcp6'):
        try:
            rows = Path(table).read_text().splitlines()[1:]
        except FileNotFoundError:
            continue
        for row in rows:
            cols = row.split()
            if int(cols[1].rsplit(':', 1)[1], 16) == port:
                st = names.get(cols[3], cols[3])
                out[st] = out.get(st, 0) + 1
    return out


def tcp_bind_refused(port, host='127.0.0.1'):
    """Whether a replacement cannot listen on the TCP port yet. SO_REUSEADDR,
    as any server sets it: a relay's own TIME_WAIT (zl4 closed first) is not
    a listener, and Linux still refuses the bind while one listens."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind((host, port))
        s.listen(1)
        return False
    except OSError:
        return True
    finally:
        s.close()


def scanner_controls(port):
    """The observers must see a socket that exists and not one that does not."""
    held = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    held.bind(('127.0.0.1', port))
    planted = bool(udp_sockets_on({port})) and replacement_bind_failures({port}) == [port]
    held.close()
    negative = not udp_sockets_on({port}) and replacement_bind_failures({port}) == []
    return planted and negative


# ---------------------------------------------------------------------------
# one run
# ---------------------------------------------------------------------------

CASES = {
    # name: (udp listeners, sq_entries, supervisor mode, traffic, expected end)
    'idle': (1, 128, None, False, 'clean'),
    'traffic': (1, 128, None, True, 'clean'),
    'window': (130, 128, 'refuse_window', False, 'clean'),
    'refuse': (130, 128, 'refuse_submit', False, 'clean_or_failstop'),
    'delay': (1, 128, 'delay', False, 'clean'),
    'withhold': (1, 128, 'refuse_all', False, 'failstop'),
    'window_long': (130, 128, 'refuse_window', False, 'clean'),
    'short': (130, 128, None, False, 'clean'),
    'short_control': (130, 128, None, False, 'clean'),
    'short_starved': (130, 128, None, False, 'failstop'),
    'held': (1, 128, None, False, 'clean'),
    'held_early': (1, 128, None, False, 'clean'),
    'held_closed': (1, 128, None, False, 'clean'),
}

# name: (tick ms, drain_timeout ms, SIGTERM phase s into the tick period,
#        client closes first)
HELD = {
    'held': (5000, 3000, 3.5, False),
    'held_early': (5000, 3000, 0.5, False),
    'held_closed': (5000, 3000, 3.5, True),
}
HELD_BOUND_S = 12.0  # past the baseline's tick-late give-up (~6.5 s)

# name: (tick ms, drain_timeout ms, SIGTERM phase s into the tick period).
# No relay: the tick is longer than the drain and its grace together.
LONG_TICK = {
    'window_long': (5000, 300, 0.5),
}

# name: the worker_trace mode from the switch on
TRACED = {
    'short': 'short',
    'short_control': 'pass',
    'short_starved': 'starve',
}

UDP_BASE = 41000
TCP_PORT = 40900
BACKEND = 40990
BOUND_S = 5.0  # external watchdog: TERM to exit


def write_config(root, udp, sq, tick_ms=20, drain_ms=300):
    lines = [
        'workers 1', 'affinity off', 'buffers 64', 'buffer_size 4096', 'max_conns 128',
        f'sq_entries {sq}', f'tick {tick_ms}ms', f'drain_timeout {drain_ms}ms', 'log info',
        f'listen tcp 127.0.0.1:{TCP_PORT} {{', f'    server 127.0.0.1:{BACKEND}', '}',
    ]
    for i in range(udp):
        lines += [f'listen udp 127.0.0.1:{UDP_BASE + i} {{', f'    server 127.0.0.1:{BACKEND}', '}']
    path = Path(root) / 'zl4.conf'
    path.write_text('\n'.join(lines) + '\n')
    return path


def launch(binary, cfg, log, notify, dgram_sockets=False, connects=False):
    """Fork, optionally install the notify filter, exec zl4. Returns (pid, fd)."""
    parent_sock, child_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    out = os.open(log, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    pid = os.fork()
    if pid == 0:
        try:
            parent_sock.close()
            os.dup2(out, 1)
            os.dup2(out, 2)
            if notify:
                fd = install_notify_filter(dgram_sockets, connects)
                socket.send_fds(child_sock, [b'n'], [fd])
                os.close(fd)
            child_sock.close()
            os.execv(binary, [binary, '-c', str(cfg)])
        except BaseException as e:  # noqa: BLE001 - child must never return
            os.write(2, f'launcher: {e!r}\n'.encode())
        os._exit(127)
    os.close(out)
    child_sock.close()
    fd = None
    if notify:
        _, fds, _, _ = socket.recv_fds(parent_sock, 1, 1)
        fd = fds[0]
    parent_sock.close()
    return pid, fd


class Child:
    """The launched zl4: reaped at most once, the instant it exits."""

    def __init__(self, pid):
        self.pid = pid
        self.pidfd = os.pidfd_open(pid)
        self.status = None

    def wait(self, timeout):
        """Reap within `timeout` s. Returns (status or None, seconds)."""
        start = time.monotonic()
        if self.status is None:
            poll = select.poll()  # select() takes no descriptor above 1023
            poll.register(self.pidfd, select.POLLIN)
            if poll.poll(timeout * 1000):
                _, self.status = os.waitpid(self.pid, 0)
        return self.status, time.monotonic() - start

    def kill(self):
        if self.status is None:
            os.kill(self.pid, signal.SIGKILL)
            _, self.status = os.waitpid(self.pid, 0)
        os.close(self.pidfd)


class PeerEnd(threading.Thread):
    """When a relay peer's own socket sees the relay end (EOF or reset)."""

    def __init__(self, sock, t0):
        super().__init__(daemon=True)
        self.sock, self.t0 = sock, t0
        self.how = self.at_ms = None

    def run(self):
        self.sock.settimeout(HELD_BOUND_S + 2)
        try:
            data = self.sock.recv(64)
            self.how = 'eof' if data == b'' else f'data {data!r}'
        except ConnectionResetError:
            self.how = 'reset'
        except OSError as e:
            self.how = f'error {e.errno}'
        self.at_ms = round((time.monotonic() - self.t0[0]) * 1000, 1)


def tcp_replacement_accepts(port, host='127.0.0.1'):
    """A new listener on the port takes a real connection (SO_REUSEADDR, as
    in `tcp_bind_refused`)."""
    lst = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    lst.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        lst.bind((host, port))
        lst.listen(1)
        lst.settimeout(1)
        with socket.create_connection((host, port), timeout=1) as c:
            peer, _ = lst.accept()
            c.sendall(b'replacement')
            ok = peer.recv(64) == b'replacement'
            peer.close()
            return ok
    except OSError:
        return False
    finally:
        lst.close()


def wrong_echo(row, echoes):
    """An answer came, and it is not the one owed: a violation, not a setup
    that was missed."""
    row.update(end='violation', ok=False, checks=echoes)
    return row


def run_case(binary, case, round_no):
    udp, sq, mode, traffic, expect = CASES[case]
    tick_ms, drain_ms, phase_s, client_closes = HELD.get(case, (20, 300, None, False))
    if case in LONG_TICK:
        tick_ms, drain_ms, phase_s = LONG_TICK[case]
    bound_s = HELD_BOUND_S if case in HELD else BOUND_S
    ports = {UDP_BASE + i for i in range(udp)}
    echoes = {}
    row = {'case': case, 'round': round_no, 'udp_listeners': udp, 'sq_entries': sq, 'mode': mode}
    if case in HELD:
        row.update(tick_ms=tick_ms, drain_timeout_ms=drain_ms, term_phase_s=phase_s, client_closes_first=client_closes)
    if case in LONG_TICK:
        row.update(tick_ms=tick_ms, drain_timeout_ms=drain_ms, term_phase_s=phase_s)
    backend = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    backend.bind(('127.0.0.1', BACKEND))
    backend.settimeout(1)
    tcp_backend = client_tcp = backend_tcp = None
    peers = []
    t_term = [0.0]
    with tempfile.TemporaryDirectory(prefix='zl4-189-') as root:
        cfg = write_config(root, udp, sq, tick_ms, drain_ms)
        log = Path(root) / 'log'
        pid, fd = launch(binary, cfg, log, notify=mode is not None)
        child = Child(pid)
        sup = tracer = None
        if fd is not None:
            sup = Supervisor(fd)
            sup.start()
        try:
            deadline = time.monotonic() + 10
            while '1/1 workers running' not in log.read_text():
                if time.monotonic() > deadline or child.wait(0)[0] is not None:
                    row['precondition'] = 'not running: ' + log.read_text()[-400:]
                    return row
                time.sleep(0.005)
            running_at = time.monotonic()
            # Every listener armed: the kernel holds a socket for each port.
            seen = {p for p, _ in udp_sockets_on(ports)}
            row['listeners_seen_before'] = len(seen)
            if seen != ports:
                row['precondition'] = 'listeners missing before stop'
                return row
            if traffic:
                client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                client.settimeout(1)
                client.bind(('127.0.0.1', 0))
                client.sendto(b'189-ping', ('127.0.0.1', UDP_BASE))
                data, src = backend.recvfrom(2048)
                backend.sendto(b'189-pong:' + data, src)
                reply, via = client.recvfrom(2048)
                row['echo_ok'] = reply == b'189-pong:189-ping' and via == ('127.0.0.1', UDP_BASE)
                echoes['before.udp_echo_exact_and_from_the_listener'] = row['echo_ok']
                if not row['echo_ok']:
                    return wrong_echo(row, echoes)
            if case in HELD:
                # A real relay: client -> zl4 -> backend, proven by an exact
                # echo, then left idle (or closed by the client) at the stop.
                tcp_backend = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                tcp_backend.bind(('127.0.0.1', BACKEND))
                tcp_backend.listen(4)
                tcp_backend.settimeout(2)
                client_tcp = socket.create_connection(('127.0.0.1', TCP_PORT), timeout=2)
                backend_tcp, _ = tcp_backend.accept()
                client_tcp.sendall(b'189-held')
                got = backend_tcp.recv(64)
                backend_tcp.sendall(b'189-held-ack:' + got)
                row['relay_echo_ok'] = client_tcp.recv(64) == b'189-held-ack:189-held'
                echoes['before.tcp_echo_exact'] = row['relay_echo_ok']
                if not row['relay_echo_ok']:
                    return wrong_echo(row, echoes)
                if client_closes:
                    # Both ways, as #184's driver did: the client half-closes,
                    # the backend sees it and closes, the client sees that.
                    client_tcp.shutdown(socket.SHUT_WR)
                    backend_tcp.settimeout(2)
                    backend_eof = backend_tcp.recv(64) == b''
                    backend_tcp.close()
                    backend_tcp = None
                    client_tcp.settimeout(2)
                    row['backend_saw_close_before_term'] = backend_eof and client_tcp.recv(64) == b''
                    client_tcp.close()
                    client_tcp = None
                else:
                    peers = [PeerEnd(client_tcp, t_term), PeerEnd(backend_tcp, t_term)]
                wait = running_at + phase_s - time.monotonic()
                if wait < 0:
                    row['precondition'] = f'setup overran the phase by {-wait:.3f} s'
                    return row
                time.sleep(wait)
                row['term_at_s'] = round(time.monotonic() - running_at, 3)
            elif case in LONG_TICK:
                wait = running_at + phase_s - time.monotonic()
                if wait < 0:
                    row['precondition'] = f'setup overran the phase by {-wait:.3f} s'
                    return row
                time.sleep(wait)
                row['term_at_s'] = round(time.monotonic() - running_at, 3)
            else:
                time.sleep(0.1)  # several ticks with everything armed
            if sup is not None:
                sup.switch(mode, delay_ms=30, window_ms=100)
            if case in TRACED:
                (tid,) = worker_trace.worker_tids(pid, 1)
                tracer = worker_trace.WorkerTracer(tid).attach()
                tracer.mode = TRACED[case]
            t_term[0] = time.monotonic()
            for p in peers:
                p.start()
            os.kill(pid, signal.SIGTERM)
            status, took = child.wait(bound_s)
            # Observed the instant the process is gone, before anything else.
            left = udp_sockets_on(ports)
            refused_bind = replacement_bind_failures(ports)
            row['term_to_exit_ms'] = round(took * 1000, 1)
            if status is None:
                row['exit'] = 'watchdog'
            elif os.WIFEXITED(status):
                row['exit'] = os.WEXITSTATUS(status)
            else:
                row['exit'] = f'signal {os.WTERMSIG(status)}'
            row['sockets_left_at_exit'] = len(left)
            row['replacement_bind_refused'] = len(refused_bind)
            # How long the leftovers lasted (diagnostic, not a pass condition).
            t = time.monotonic()
            while udp_sockets_on(ports) and time.monotonic() - t < 1:
                time.sleep(0.0005)
            row['leftover_gone_ms'] = round((time.monotonic() - t) * 1000, 2)
            row['tcp_states_at_exit'] = tcp_states_on(TCP_PORT)
            row['tcp_replacement_bind_refused'] = tcp_bind_refused(TCP_PORT)
            if case in HELD:
                row['tcp_replacement_accepts'] = tcp_replacement_accepts(TCP_PORT)
                for p in peers:
                    p.join(2)
                row['peer_end'] = [p.how for p in peers]
                row['peer_end_ms'] = [p.at_ms for p in peers]
            text = log.read_text()
            drain_at = text.find('draining')
            row['log_draining'] = drain_at >= 0
            row['log_sq_refusals'] = text.count('submission queue exhausted')
            # Refusals while the stop was under way, not at startup.
            row['log_sq_refusals_in_drain'] = text[max(drain_at, 0):].count('submission queue exhausted') if drain_at >= 0 else 0
            row['log_fail_stop'] = [m for m in ('ring unusable', 'retaining worker memory', 'WorkerRingUnusable', 'WorkerUnsettled') if m in text]
            row['log_tail'] = [l for l in text.splitlines() if 'worker 0' in l or 'fatal' in l][-4:]
            row['log_drain_deadline'] = 'drain deadline reached' in text
            # #178: one serving receipt, and a failure after it said as one.
            row['log_serving_receipts'] = text.count('] serving:')
            row['log_failed_after_serving'] = 'failed after serving' in text
            row['log_refused_before_serving'] = 'refused before serving' in text
            if sup is not None:
                sup.done = True
                sup.join(1)
                row['supervisor'] = dict(sup.counts)
            if tracer is not None:
                tracer.join(1)   # it ends with the thread it traced
                row['tracer'] = dict(tracer.summary(t_term[0]), mode=tracer.mode, error=tracer.error)
        finally:
            child.kill()
            if fd is not None:
                os.close(fd)
            backend.close()
            for s in (client_tcp, backend_tcp, tcp_backend):
                if s is not None:
                    s.close()
    # Pressure precondition: the fault must actually have been exercised.
    if mode in ('refuse_submit', 'refuse_window') and (row['supervisor']['refused'] == 0 or row['log_sq_refusals_in_drain'] == 0):
        row['precondition'] = 'no submission refused during the stop'
    if mode == 'refuse_all' and row['supervisor']['refused'] == 0:
        row['precondition'] = 'no enter refused during the stop'
    if mode == 'delay' and row['supervisor']['delayed'] == 0:
        row['precondition'] = 'no enter delayed during the stop'
    if case in TRACED:
        t = row['tracer']
        # The witness is the kernel's own answers, not what the tracer meant.
        seen = {'short': t['short'] > 0 and t['none_taken'] == 0,
                'pass': t['short'] == t['none_taken'] == 0 and t['in_full'] == t['submitting'] > 0 and t['most_offered'] > 1,
                'starve': t['none_taken'] == t['submitting'] > 0}[t['mode']]
        if t['error'] or not seen:
            row['precondition'] = f"the kernel's answers during the stop are not {t['mode']!r}: {t}"
    # What `clean` and the fail-stop each require, one named part at a time.
    clean_parts = dict(exit_0=row['exit'] == 0, no_socket_left=row['sockets_left_at_exit'] == 0,
                       replacement_binds=row['replacement_bind_refused'] == 0,
                       tcp_replacement_binds=not row['tcp_replacement_bind_refused'],
                       no_fail_stop_named=not row['log_fail_stop'])
    if case in HELD:
        # Both peers saw the relay end, and a fresh listener owns the port.
        if client_closes:
            peers_ended = bool(row.get('backend_saw_close_before_term'))
        else:
            peers_ended = len(row['peer_end']) == 2 and all(h in ('eof', 'reset') for h in row['peer_end'])
        clean_parts.update(tcp_replacement_accepts=bool(row['tcp_replacement_accepts']), peers_ended=peers_ended)
    # #178: a run that served says so once; a fail-stop after that is
    # `failed after serving`, never a refusal before serving.
    clean_parts.update(one_serving_receipt=row['log_serving_receipts'] == 1,
                       not_failed_after_serving=not row['log_failed_after_serving'])
    # The documented fail-stop, said in the log, within the external bound.
    failstop_parts = dict(nonzero_exit=isinstance(row['exit'], int) and row['exit'] != 0, within_bound=took < bound_s,
                          fail_stop_named=bool(row['log_fail_stop']), one_serving_receipt=row['log_serving_receipts'] == 1,
                          failed_after_serving=bool(row['log_failed_after_serving']),
                          not_refused_before_serving=not row['log_refused_before_serving'])
    clean, failstop = all(clean_parts.values()), all(failstop_parts.values())
    if 'precondition' in row:
        # Not the end this case asks for, and an end all the same.
        row['checks'] = echoes | {'end in clean_or_failstop': dict(ok=clean or failstop, clean=clean_parts, failstop=failstop_parts)}
        return row
    row['end'] = 'clean' if clean else 'failstop' if failstop else 'violation'
    row['ok'] = row['end'] in expect.split('_or_')
    # The checks this row verified: each part of the one expected end, or,
    # where either end is allowed, the end reached with both sets of parts.
    if expect in ('clean', 'failstop'):
        row['checks'] = echoes | {f'{expect}.{k}': v for k, v in (clean_parts if expect == 'clean' else failstop_parts).items()}
    else:
        row['checks'] = {f'end in {expect}': dict(ok=row['ok'], end=row['end'], clean=clean_parts, failstop=failstop_parts)}
    return row


def identity(binary):
    data = Path(binary).read_bytes()
    out = os.popen(f'{binary} -V').read().strip()
    return {
        'binary_sha256': hashlib.sha256(data).hexdigest(),
        'version': out,
        'uname': ' '.join(os.uname()),
        'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
        'netns': os.readlink('/proc/self/ns/net'),
        'uid': os.getuid(),
    }


def main():
    if sys.argv[1:] == ['--list']:
        print(','.join(CASES))
        return 0
    ap = argparse.ArgumentParser()
    ap.add_argument('binary')
    ap.add_argument('--cases', default=','.join(CASES))
    ap.add_argument('--rounds', type=int, default=5)
    args = ap.parse_args()
    if os.getuid() == 0 or [n for _, n in socket.if_nameindex()] != ['lo']:
        raise SystemExit('run unprivileged in a private loopback-only namespace (control_retirement.sh)')
    ident = identity(os.path.abspath(args.binary))
    print(json.dumps({'identity': ident}), flush=True)
    controls = scanner_controls(UDP_BASE + 999)
    print(json.dumps({'scanner_controls_ok': controls}), flush=True)
    if not controls:
        return 2
    bad = pre = 0
    for r in range(args.rounds):
        for case in args.cases.split(','):
            row = run_case(os.path.abspath(args.binary), case, r)
            row['binary_sha256'] = ident['binary_sha256']
            print(json.dumps(row), flush=True)
            if 'precondition' in row:
                pre += 1
            elif not row['ok']:
                bad += 1
    print(json.dumps({'summary': {'violations': bad, 'precondition_failures': pre}}), flush=True)
    return 2 if pre else (1 if bad else 0)


if __name__ == '__main__':
    sys.exit(main())
