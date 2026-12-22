"""Process / Wire acceptance for #169: what the last health check tested, and when.

Runs the real zl4 binary, unprivileged, in a fresh network namespace made by
`run-health-evidence.sh`. Backends are real sockets on loopback. Their own
accept counts are the independent witness for whether a probe left this host;
zl4's metrics and log are compared against them, not trusted on their own.

    python3 -IuB health_evidence.py <scenario> <zl4> [order]

Scenarios:
  evidence     responding A, silent B, responding C whose every source port
               is held (an unissuable probe); then release, rise, fall,
               fail-open and recovery with no local pressure.
  descriptors  the process runs out of descriptors (a real RLIMIT_NOFILE);
               the checker cannot open a socket.
  sendres      connect() returns ENOBUFS (send resources), injected at the
               syscall boundary by a seccomp user-notification supervisor
               (the one emulated shortage here; the others are real).
  denied       connect() returns EPERM, then EACCES, as a local policy
               (seccomp, an LSM, a netfilter OUTPUT rule, a `prohibit`
               route) answers it, injected the same way: unknown, reason
               `denied`, never a vote against the backend.

Prints one JSON row and exits 1 if any check failed. A missing metric, a
timeout or an unexpected exit is a failed check, never a skip.
"""
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import resource
import select
import signal
import socket
import struct
import subprocess as sp
import sys
import tempfile
import threading
import time

if os.getuid() == 0 or socket.if_nameindex() != [(1, 'lo')] or \
        os.readlink('/proc/self/ns/net') != os.environ.get('ISOLATED_NET'):
    raise SystemExit('nonroot isolated loopback required')
LO, HI = map(int, Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split())
assert (LO, HI) == (40000, 40031), (LO, HI)

SCENARIO = sys.argv[1]
EXE = Path(sys.argv[2]).resolve(strict=True)
ORDER = sys.argv[3] if len(sys.argv) > 3 else 'ABC'
assert SCENARIO in ('evidence', 'descriptors', 'sendres', 'denied')
ADDR = '127.0.0.1'
LISTEN, STATS, UDP_LISTEN, UDP_ECHO = 62000, 62004, 62010, 62110
PORT = {'A': 62101, 'B': 62102, 'C': 62103}
INTERVAL, TIMEOUT, FALL, RISE = 250, 100, 2, 2
# The documented freshness bound: one missed round (README, "Health checks").
BOUND = 2 * INTERVAL + TIMEOUT
resource.setrlimit(resource.RLIMIT_NOFILE, (65536, resource.getrlimit(resource.RLIMIT_NOFILE)[1]))

checks = []


def check(name, ok, detail=None):
    checks.append({'check': name, 'ok': bool(ok), 'detail': detail})
    return bool(ok)


def linger0(s):
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))


class Peer:
    """A TCP backend. `responsive`: accepts, echoes data, counts probes (a
    connection that ends with no data). `silent`: a full accept queue, so
    SYNs are dropped. `closed`: nothing listens, so connects are refused."""

    def __init__(self, name):
        self.name, self.port = name, PORT[name]
        self.lsock, self.mode = None, 'closed'
        self.conns = {}  # sock -> [peer_port, got_data]
        self.probes = []  # (t, peer_port) of probe connections
        self.tags = []
        self.fill = []
        self.exclude = set()  # harness-owned client ports

    def listen(self, backlog=64):
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((ADDR, self.port))
        s.listen(backlog)
        s.setblocking(False)
        return s

    def respond(self):
        self.close()
        self.lsock, self.mode = self.listen(), 'responsive'

    def close(self):
        for s in self.fill:
            linger0(s)
            s.close()
        self.fill = []
        if self.lsock:
            self.lsock.close()
        self.lsock, self.mode = None, 'closed'

    def silence(self):
        """Proves the silence: the last filler's SYN is not answered."""
        self.close()
        self.lsock, self.mode = self.listen(0), 'silent'
        for _ in range(8):
            c = socket.socket()
            c.setblocking(False)
            c.connect_ex((ADDR, self.port))
            self.fill.append(c)
            _, w, _ = select.select([], [c], [], .2)
            if not w:
                return True
        return False

    def sockets(self):
        out = list(self.conns)
        if self.mode == 'responsive':
            out.append(self.lsock)
        return out

    def ready(self, s):
        if s is self.lsock:
            try:
                c, peer = s.accept()
            except BlockingIOError:
                return
            c.setblocking(False)
            self.conns[c] = [peer[1], False]
            return
        try:
            data = s.recv(4096)
        except (ConnectionResetError, BlockingIOError):
            data = b''
        port, got = self.conns[s]
        if data:
            self.conns[s][1] = True
            self.tags.append(data)
            try:
                s.sendall(data)
            except OSError:
                pass
            return
        del self.conns[s]
        s.close()
        if not got and port not in self.exclude:
            self.probes.append((time.monotonic(), port))


peers = {k: Peer(k) for k in 'ABC'}
udp_echo = None
log_path = None


def step(t=.005):
    socks = [s for p in peers.values() for s in p.sockets()]
    if udp_echo:
        socks.append(udp_echo)
    for s in select.select(socks, [], [], t)[0]:
        if s is udp_echo:
            try:
                while True:
                    d, a = s.recvfrom(2048)
                    s.sendto(d, a)
            except BlockingIOError:
                pass
            continue
        for p in peers.values():
            if s is p.lsock or s in p.conns:
                p.ready(s)
                break


def run_for(seconds, also=None):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        step()
        if also:
            also()


def log():
    return log_path.read_text(errors='replace')


def wait(cond, bound, what):
    end = time.monotonic() + bound
    while not cond():
        if time.monotonic() > end:
            check('wait: ' + what, False, log()[-1500:])
            raise TimeoutError(what)
        step()


def addr(k):
    return f'{ADDR}:{PORT[k]}'


def lines(pattern):
    return [s for s in log().splitlines() if re.search(pattern, s)]


def scrape():
    """Every series on /metrics as (name, labels, value)."""
    with socket.create_connection((ADDR, STATS), 2) as c:
        c.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
        c.settimeout(2)
        body = b''
        while True:
            d = c.recv(65536)
            if not d:
                break
            body += d
    out = []
    for s in body.decode().split('\r\n\r\n', 1)[-1].splitlines():
        m = re.match(r'^(zl4_\w+)(?:\{(.*)\})? (-?\d+)$', s)
        if m:
            labels = dict(re.findall(r'(\w+)="([^"]*)"', m.group(2) or ''))
            out.append((m.group(1), labels, int(m.group(3))))
    return out


def evidence_of(series, k):
    """What /metrics says about server `k` of the listener under test."""
    idx = str(ORDER.index(k))
    lst = f'tcp/{ADDR}:{LISTEN}'
    e = {'unissued': {}, 'checks': {}}
    for name, lab, v in series:
        if lab.get('listener') != lst or lab.get('server') != idx:
            continue
        if name == 'zl4_backend_up':
            e['up'] = v
            e['addr'] = lab.get('addr')
        elif name == 'zl4_health_last_result':
            e['result'], e['transport'], e['target'] = lab.get('result'), lab.get('transport'), lab.get('target')
        elif name == 'zl4_health_last_result_age_ms':
            e['age_ms'] = v
        elif name == 'zl4_health_stale':
            e['stale'] = v
        elif name == 'zl4_health_unavailable':
            e['unavailable'] = lab.get('reason')
        elif name == 'zl4_health_checks':
            e['checks'][lab.get('outcome')] = v
        elif name == 'zl4_health_unissued':
            e['unissued'][lab.get('reason')] = v
    return e


def fail_open(series):
    return next((v for n, lab, v in series if n == 'zl4_listener_fail_open'
                 and lab.get('listener') == f'tcp/{ADDR}:{LISTEN}'), None)


def exchange(i, tag):
    """One client connection through the proxy; the exact echo or None."""
    c = socket.socket()
    c.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    c.bind((ADDR, 24000 + i))
    c.setblocking(False)
    c.connect_ex((ADDR, LISTEN))
    got, end = b'', time.monotonic() + 2
    sent = False
    try:
        while time.monotonic() < end and len(got) < len(tag):
            step(.002)
            r, w, _ = select.select([c], [] if sent else [c], [], .002)
            if w and not sent:
                if c.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR):
                    return None
                c.sendall(tag)
                sent = True
            if r:
                try:
                    d = c.recv(4096)
                except OSError:
                    return None
                if not d:
                    break
                got += d
    finally:
        linger0(c)
        c.close()
    return got if got == tag else None


def config(extra=''):
    servers = ''.join(f' server {addr(k)}\n' for k in ORDER)
    return f'''workers 1
affinity off
max_conns 512
buffers 256
buffer_size 4096
sq_entries 256
stats {ADDR}:{STATS}
listen tcp {ADDR}:{LISTEN} {{
 balance round_robin
 connect_timeout 300ms
 retries 2
 health on
 health_interval {INTERVAL}ms
 health_timeout {TIMEOUT}ms
 health_fall {FALL}
 health_rise {RISE}
{servers}}}
{extra}'''


# --- seccomp user notification: connect() -> ENOBUFS on demand -------------

AUDIT = {'aarch64': (0xC00000B7, 203, 277), 'x86_64': (0xC000003E, 42, 317)}


class Injector:
    """Traps every connect(2) of the proxy. zl4's data path connects through
    io_uring, which seccomp does not see; only the health checker calls
    connect(2) on a TCP listener. While `on`, the call fails with `errno`
    (ENOBUFS unless set) without reaching the network; otherwise it
    continues unchanged."""

    def __init__(self):
        self.parent, self.child = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.on, self.injected, self.passed, self.fd = False, 0, 0, None
        self.errno = errno.ENOBUFS
        self.stop = False

    def preexec(self):
        libc = ctypes.CDLL(None, use_errno=True)
        arch, nr, sys_seccomp = AUDIT[platform.machine()]
        ins = [(0x20, 0, 0, 4), (0x15, 0, 3, arch), (0x20, 0, 0, 0), (0x15, 0, 1, nr),
               (0x06, 0, 0, 0x7fc00000), (0x06, 0, 0, 0x7fff0000)]
        filt = b''.join(struct.pack('HBBI', *i) for i in ins)
        buf = ctypes.create_string_buffer(filt)
        prog = struct.pack('HxxxxxxQ', len(ins), ctypes.addressof(buf))
        pbuf = ctypes.create_string_buffer(prog)
        if libc.prctl(38, 1, 0, 0, 0) != 0:
            os._exit(97)
        fd = libc.syscall(sys_seccomp, 1, 8, pbuf)
        if fd < 0:
            os._exit(98)
        socket.send_fds(self.child, [b'l'], [fd])
        os.close(fd)

    def start(self):
        _, fds, _, _ = socket.recv_fds(self.parent, 8, 1)
        self.fd = fds[0]
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        import fcntl
        while not self.stop:
            r, _, _ = select.select([self.fd], [], [], .1)
            if not r:
                continue
            notif = bytearray(80)
            try:
                fcntl.ioctl(self.fd, 0xC0502100, notif)
            except OSError:
                continue
            nid = struct.unpack_from('Q', notif, 0)[0]
            if self.on:
                resp = struct.pack('QqiI', nid, 0, -self.errno, 0)
                self.injected += 1
            else:
                resp = struct.pack('QqiI', nid, 0, 0, 1)
                self.passed += 1
            try:
                fcntl.ioctl(self.fd, 0xC0182101, bytearray(resp))
            except OSError:
                pass


# --- scenarios --------------------------------------------------------------

def settle():
    """B silent and DOWN, A and C answered at least twice."""
    wait(lambda: '1/1 workers running' in log(), 5, 'workers running')
    wait(lambda: lines(rf'backend {addr("B")} is DOWN'), 5, 'B DOWN')
    wait(lambda: len(peers['A'].probes) >= 2, 5, 'A probed')
    if 'C' in ORDER and peers['C'].mode == 'responsive':
        wait(lambda: len(peers['C'].probes) >= 2, 5, 'C probed')
    run_for(.05)
    m = scrape()
    for k, res in (('A', 'pass'), ('B', 'fail')) + ((('C', 'pass'),) if 'C' in ORDER else ()):
        e = evidence_of(m, k)
        check(f'settled {k}: result {res}, transport tcp, its target, fresh, issued',
              e.get('result') == res and e.get('transport') == 'tcp' and e.get('target') == addr(k)
              and e.get('stale') == 0 and e.get('unavailable') == 'none'
              and 0 <= e.get('age_ms', -1) <= INTERVAL + TIMEOUT + 150, e)
    return m


def hold_all_ports(dst):
    """Hold every automatic source port towards `dst` until the kernel says
    EADDRNOTAVAIL for 2.5 s. On loopback `tcp_tw_reuse` (2, the default) lets
    a connect reuse a TIME_WAIT tuple once more than one whole second has
    passed since its last timestamp, so up to 2 s after a probe closed it."""
    held, last_new, saw = [], time.monotonic(), False
    while time.monotonic() - last_new < 2.5:
        c = socket.socket()
        c.setblocking(False)
        rc = c.connect_ex((ADDR, dst))
        if rc in (0, errno.EINPROGRESS):
            held.append(c)
            peers['C'].exclude.add(c.getsockname()[1])
            last_new = time.monotonic()
        else:
            c.close()
            saw = saw or rc == errno.EADDRNOTAVAIL
            run_for(.05)
    c = socket.socket()
    rc = c.connect_ex((ADDR, dst))
    c.close()
    return held, saw and rc == errno.EADDRNOTAVAIL


def tuples_to(dst, skip=()):
    """States of the sockets from an automatic port towards `dst` that the
    harness does not hold, as `ss` reports them (diagnostic)."""
    try:
        out = sp.run(['ss', '-tanH', 'dst', f'{ADDR}:{dst}'], capture_output=True, text=True, timeout=5).stdout
    except Exception as e:  # diagnostic only
        return repr(e)
    rows = []
    for ln in out.splitlines():
        f = ln.split()
        port = int(f[3].rsplit(':', 1)[1])
        if LO <= port <= HI and port not in skip:
            rows.append((port, f[0]))
    return sorted(rows)


def scenario_evidence():
    A, B, C = peers['A'], peers['B'], peers['C']
    settle()
    # --- C: a responding peer that no probe can reach from this host ------
    held, exhausted = hold_all_ports(PORT['C'])
    probe_a = socket.socket()
    reach_a = probe_a.connect_ex((ADDR, PORT['A'])) in (0, errno.EINPROGRESS)
    linger0(probe_a)
    probe_a.close()
    held_ports = {c.getsockname()[1] for c in held}
    check('precondition: every source port towards C held, A still reachable',
          exhausted and reach_a, {'held': len(held), 'width': HI - LO + 1,
                                  'not_held': tuples_to(PORT['C'], held_ports)})
    t0, c_before, a_before = time.monotonic(), len(C.probes), len(A.probes)
    log_t0 = len(log())
    regrabbed = []

    def keep_holding(state={'t': 0}):
        # Keeps the precondition through the window: a tuple that becomes
        # reusable is taken by the harness, not left for the next probe.
        if time.monotonic() - state['t'] < .005:
            return
        state['t'] = time.monotonic()
        c = socket.socket()
        c.setblocking(False)
        if c.connect_ex((ADDR, PORT['C'])) in (0, errno.EINPROGRESS):
            held.append(c)
            C.exclude.add(c.getsockname()[1])
            regrabbed.append(round((time.monotonic() - t0) * 1000))
        else:
            c.close()
    run_for(1.0, keep_holding)
    echoes = [exchange(i, f'during-{i}'.encode()) for i in range(6)]
    run_for(max(0, 2.2 - (time.monotonic() - t0)), keep_holding)
    m1 = scrape()
    ec, ea, eb = evidence_of(m1, 'C'), evidence_of(m1, 'A'), evidence_of(m1, 'B')
    check('unissuable: C received no probe (peer witness)', len(C.probes) == c_before,
          {'probes': len(C.probes) - c_before, 'ports': [p for _, p in C.probes[c_before:]],
           'regrabbed_ms': regrabbed, 'not_held_end': tuples_to(PORT['C'], {c.getsockname()[1] for c in held})})
    check('unissuable: A kept being probed (peer witness)', len(A.probes) - a_before >= 6,
          len(A.probes) - a_before)
    check('unissuable: no false DOWN for C (log)', not lines(rf'backend {addr("C")} is DOWN'))
    check('unissuable: C up, last real result still pass, unavailable source_port',
          ec.get('up') == 1 and ec.get('result') == 'pass' and ec.get('unavailable') == 'source_port', ec)
    check('unissuable: C age not reset, stale past the bound',
          ec.get('age_ms', 0) >= 2000 and ec.get('stale') == 1, ec)
    check('unissuable: C unknown outcomes counted with their reason',
          ec['unissued'].get('source_port', 0) >= 4 and ec['checks'].get('unknown', 0) >= 4, ec)
    # The window's episode: everything since C's last real result. A port
    # the harness had not yet taken can give C a real pass while the ports
    # are being taken; that ends an earlier episode, not this one.
    fresh = f'backend {addr("C")} health evidence is fresh again'
    text = log()
    episode = text.rsplit(fresh, 1)[-1]
    in_episode = lambda pattern: [s for s in episode.splitlines() if re.search(pattern, s)]
    # That is only this window's episode if it began before the window did:
    # a real C result inside the window would leave a shorter episode that
    # the counts below could pass on.
    check('unissuable: the episode spans the whole window (no real C result inside it)',
          text.count(fresh, log_t0) == 0 and len(text) - len(episode) <= log_t0,
          {'fresh_before_window': text.count(fresh, 0, log_t0), 'fresh_in_window': text.count(fresh, log_t0)})
    check('unissuable: the log names the reason once per episode',
          len(in_episode(rf'backend {addr("C")} health check not issued: no source port')) == 1,
          {'episodes': len(lines(rf'backend {addr("C")} health check not issued'))})
    check('unissuable: the log says the evidence went stale',
          len(in_episode(rf'backend {addr("C")} health evidence is stale')) == 1)
    episode_end = len(log())
    check('unissuable: A fresh pass, B fail and still DOWN (no false UP)',
          ea.get('result') == 'pass' and ea.get('stale') == 0 and eb.get('result') == 'fail'
          and eb.get('up') == 0 and not lines(rf'backend {addr("B")} is UP'), [ea, eb])
    check('unissuable: data path answered every client exactly, all at A',
          all(echoes) and sum(t.startswith(b'during-') for t in A.tags) == 6
          and not any(t.startswith(b'during-') for t in C.tags), echoes)
    # --- release ------------------------------------------------------------
    for c in held:
        linger0(c)
        c.close()
    # C sees the resets as connections without data; only then can zl4 reuse
    # those ports for probes that count.
    run_for(.1)
    C.exclude.clear()
    wait(lambda: len(C.probes) > c_before, 2, 'C probed after release')
    run_for(.05)
    ec = evidence_of(scrape(), 'C')
    check('released: C fresh pass, issued again',
          ec.get('result') == 'pass' and ec.get('stale') == 0 and ec.get('unavailable') == 'none'
          and ec.get('age_ms', 9999) <= INTERVAL + TIMEOUT + 150, ec)
    check('released: the log says C is fresh again',
          log()[episode_end:].count(f'backend {addr("C")} health evidence is fresh again') == 1)
    # --- rise, fall, fail-open, recovery with no local pressure -------------
    b0 = len(B.probes)
    B.respond()
    wait(lambda: lines(rf'backend {addr("B")} is UP'), 3, 'B UP')
    # zl4 logs UP when the handshake completes; B sees that probe's end a
    # moment later. The next probe is an interval away.
    run_for(INTERVAL / 2500)
    check(f'rise: B UP after exactly {RISE} answered probes (peer witness)',
          len(B.probes) - b0 == RISE, len(B.probes) - b0)
    m = scrape()
    check('rise: B up with a fresh pass', evidence_of(m, 'B').get('up') == 1
          and evidence_of(m, 'B').get('result') == 'pass', evidence_of(m, 'B'))
    c0 = len(C.probes)
    A.close()
    wait(lambda: lines(rf'backend {addr("A")} is DOWN'), 3, 'A DOWN')
    rounds = len(C.probes) - c0
    check(f'fall: A DOWN after {FALL} refused rounds (C round clock)', FALL - 1 <= rounds <= FALL + 1, rounds)
    ea = evidence_of(scrape(), 'A')
    check('fall: A down, last result fail, fresh', ea.get('up') == 0 and ea.get('result') == 'fail'
          and ea.get('stale') == 0, ea)
    check('fail-open: not yet', fail_open(scrape()) == 0 and not lines('failing open'))
    B.close()
    C.close()
    wait(lambda: lines(rf'backend {addr("B")} is DOWN') and lines(rf'backend {addr("C")} is DOWN'), 3, 'B, C DOWN')
    wait(lambda: lines('failing open'), 1, 'fail-open logged')
    check('fail-open: logged once, gauge 1', len(lines('failing open')) == 1 and fail_open(scrape()) == 1,
          lines('failing open'))
    A.respond()
    wait(lambda: len(lines(rf'backend {addr("A")} is UP')) >= 1, 3, 'A UP')
    wait(lambda: lines('fail-open ended'), 1, 'fail-open end logged')
    check('recovery: fail-open ended, gauge 0', len(lines('fail-open ended')) == 1 and fail_open(scrape()) == 0)
    check('recovery: a client gets its exact echo from A', exchange(10, b'after') == b'after' and b'after' in A.tags)


def scenario_descriptors(proc):
    global udp_echo
    A = peers['A']
    settle()
    limit = int(re.search(r'Max open files\s+(\d+)', Path(f'/proc/{proc.pid}/limits').read_text()).group(1))
    nfd = lambda: len(os.listdir(f'/proc/{proc.pid}/fd'))
    clients = []
    # One upstream descriptor per new flow; flows past the limit are refused.
    # A probe holds a descriptor for up to health_timeout, so the table is
    # full only once it has stayed full for more than two rounds while new
    # flows kept asking for a descriptor.
    full_since = None
    for i in range(2 * limit):
        if nfd() >= limit:
            full_since = full_since or time.monotonic()
            if time.monotonic() - full_since > 2 * INTERVAL / 1000 + .1:
                break
        else:
            full_since = None
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.bind((ADDR, 20000 + i))
        u.setblocking(False)
        u.sendto(b'f', (ADDR, UDP_LISTEN))
        clients.append(u)
        run_for(.02)
    run_for(.1)
    check('precondition: every descriptor of the proxy in use', nfd() >= limit, (nfd(), limit))

    def refresh(state={'t': 0}):
        if time.monotonic() - state['t'] > .5:
            state['t'] = time.monotonic()
            for u in clients:
                u.sendto(b'f', (ADDR, UDP_LISTEN))
                try:
                    while u.recv(64):
                        pass
                except BlockingIOError:
                    pass
    a0 = len(A.probes)
    run_for(2.2, refresh)
    check('descriptors: still exhausted at the end of the window', nfd() >= limit, nfd())
    check('descriptors: A received no probe (peer witness)', len(A.probes) == a0, len(A.probes) - a0)
    check('descriptors: no false DOWN for A, no false UP for B',
          not lines(rf'backend {addr("A")} is DOWN') and not lines(rf'backend {addr("B")} is UP'))
    for k in 'AB':
        check(f'descriptors: the log names the reason for {k} once',
              len(lines(rf'backend {addr(k)} health check not issued: no descriptor')) == 1)
        stale = lines(rf'backend {addr(k)} health evidence is stale')
        age = [int(x) for x in re.findall(r'(\d+) ms ago', ''.join(stale))]
        check(f'descriptors: the log says {k} went stale, with its real age', len(stale) == 1 and age and age[0] >= BOUND,
              stale)
    for u in clients:
        u.close()
    wait(lambda: nfd() < limit - 4, 8, 'descriptors return after idle expiry')
    wait(lambda: len(A.probes) > a0, 2, 'A probed after relief')
    run_for(.05)
    m = scrape()
    ea, eb = evidence_of(m, 'A'), evidence_of(m, 'B')
    check('relieved: A fresh pass, unknown outcomes counted as descriptor',
          ea.get('result') == 'pass' and ea.get('stale') == 0 and ea.get('up') == 1
          and ea['unissued'].get('descriptor', 0) >= 4, ea)
    check('relieved: B still DOWN with a fail', eb.get('up') == 0 and eb.get('result') == 'fail'
          and eb['unissued'].get('descriptor', 0) >= 4, eb)


def scenario_sendres(inj):
    A, B = peers['A'], peers['B']
    settle()
    a0 = len(A.probes)
    inj.on = True
    n0 = inj.injected
    run_for(2.2)
    m = scrape()
    inj.on = False
    ea, eb = evidence_of(m, 'A'), evidence_of(m, 'B')
    check('sendres: the supervisor refused the checker\'s connects', inj.injected - n0 >= 8, inj.injected - n0)
    check('sendres: A received no probe (peer witness)', len(A.probes) == a0, len(A.probes) - a0)
    check('sendres: no false DOWN for A, no false UP for B',
          not lines(rf'backend {addr("A")} is DOWN') and not lines(rf'backend {addr("B")} is UP'))
    check('sendres: A up, pass kept, unavailable send_resource, age not reset, stale',
          ea.get('up') == 1 and ea.get('result') == 'pass' and ea.get('unavailable') == 'send_resource'
          and ea.get('age_ms', 0) >= 2000 and ea.get('stale') == 1, ea)
    check('sendres: B down, fail kept, unavailable send_resource, stale',
          eb.get('up') == 0 and eb.get('result') == 'fail' and eb.get('unavailable') == 'send_resource'
          and eb.get('stale') == 1, eb)
    wait(lambda: len(A.probes) > a0, 2, 'A probed after relief')
    run_for(.05)
    ea = evidence_of(scrape(), 'A')
    check('relieved: A fresh pass, unknown counted as send_resource',
          ea.get('result') == 'pass' and ea.get('stale') == 0 and ea.get('unavailable') == 'none'
          and ea['unissued'].get('send_resource', 0) >= 4, ea)


def scenario_denied(inj):
    """A local policy refuses the checker's connect(2) after the start:
    EPERM for 1.2 s, then EACCES for 1.2 s. No probe leaves; neither is
    the backend's answer, so A stays UP with its last pass (no false DOWN),
    B stays DOWN (no false UP), both go stale with reason `denied`, said
    once each. With the policy gone A is probed and fresh again."""
    A, B = peers['A'], peers['B']
    settle()
    a0 = len(A.probes)
    n0 = inj.injected
    inj.errno, inj.on = errno.EPERM, True
    run_for(1.2)
    n_perm = inj.injected - n0
    inj.errno = errno.EACCES
    run_for(1.2)
    m = scrape()
    inj.on = False
    n_acces = inj.injected - n0 - n_perm
    ea, eb = evidence_of(m, 'A'), evidence_of(m, 'B')
    check('denied: the supervisor refused the checker\'s connects with EPERM, then EACCES',
          n_perm >= 4 and n_acces >= 4, {'EPERM': n_perm, 'EACCES': n_acces})
    check('denied: A received no probe (peer witness)', len(A.probes) == a0, len(A.probes) - a0)
    check('denied: no false DOWN for A, no false UP for B',
          not lines(rf'backend {addr("A")} is DOWN') and not lines(rf'backend {addr("B")} is UP'))
    check('denied: A up, pass kept, unavailable denied, age not reset, stale',
          ea.get('up') == 1 and ea.get('result') == 'pass' and ea.get('unavailable') == 'denied'
          and ea.get('age_ms', 0) >= 2000 and ea.get('stale') == 1, ea)
    check('denied: B down, fail kept, unavailable denied, stale',
          eb.get('up') == 0 and eb.get('result') == 'fail' and eb.get('unavailable') == 'denied'
          and eb.get('stale') == 1, eb)
    for k in 'AB':
        check(f'denied: the log names the reason for {k} once',
              len(lines(rf'backend {addr(k)} health check not issued: denied by local policy')) == 1,
              lines(rf'backend {addr(k)} health check not issued'))
    wait(lambda: len(A.probes) > a0, 2, 'A probed after relief')
    run_for(.05)
    ea = evidence_of(scrape(), 'A')
    check('relieved: A fresh pass, unknown counted as denied',
          ea.get('result') == 'pass' and ea.get('stale') == 0 and ea.get('unavailable') == 'none'
          and ea['unissued'].get('denied', 0) >= 8, ea)


def main():
    global log_path, udp_echo
    peers['A'].respond()
    check('precondition: B is silent (an unanswered SYN)', peers['B'].silence())
    servers = 'ABC' if SCENARIO == 'evidence' else 'AB'
    global ORDER
    ORDER = ''.join(k for k in ORDER if k in servers)
    if 'C' in ORDER:
        peers['C'].respond()
    extra, preexec, inj = '', None, None
    if SCENARIO == 'descriptors':
        udp_echo = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_echo.bind((ADDR, UDP_ECHO))
        udp_echo.setblocking(False)
        extra = f'listen udp {ADDR}:{UDP_LISTEN} {{\n idle_timeout 2s\n server {ADDR}:{UDP_ECHO}\n}}\n'
        # Each filler flow costs one descriptor and one automatic UDP port,
        # and the namespace has 32 ports: the limit must be reachable with
        # fewer flows than that once #168 refuses a flow without a port.
        preexec = lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (40, 40))
    if SCENARIO in ('sendres', 'denied'):
        inj = Injector()
        preexec = inj.preexec
    exit_code, err = None, None
    with tempfile.TemporaryDirectory(dir=os.environ.get('RUN_DIR')) as td:
        cfg, log_path = Path(td) / 'cfg', Path(td) / 'log'
        cfg.write_text(config(extra))
        with log_path.open('w') as out:
            p = sp.Popen([EXE, '-c', cfg], stdout=out, stderr=out, preexec_fn=preexec)
        try:
            if inj:
                inj.start()
            if SCENARIO == 'evidence':
                scenario_evidence()
            elif SCENARIO == 'descriptors':
                scenario_descriptors(p)
            elif SCENARIO == 'denied':
                scenario_denied(inj)
            else:
                scenario_sendres(inj)
        except Exception as e:  # a failed wait or a missing series fails the row
            err = repr(e)
            check('scenario ran to completion', False, err)
        finally:
            p.send_signal(signal.SIGTERM)
            try:
                exit_code = p.wait(8)
            except sp.TimeoutExpired:
                p.kill()
                p.wait()
            if inj:
                inj.stop = True
            text = log()
    if os.environ.get('RUN_DIR'):
        Path(os.environ['RUN_DIR'], f'{SCENARIO}-{sys.argv[3] if len(sys.argv) > 3 else ORDER}.zl4.log').write_text(text)
    check('proxy exited 0 on SIGTERM', exit_code == 0, exit_code)
    row = dict(scenario=SCENARIO, order=ORDER, kernel=os.uname().release,
               boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
               sha256=hashlib.sha256(EXE.read_bytes()).hexdigest(), version_line=text.splitlines()[0] if text else '',
               ok=all(c['ok'] for c in checks), failed=[c['check'] for c in checks if not c['ok']],
               checks=checks, probes={k: len(p.probes) for k, p in peers.items()},
               transitions=[s for s in text.splitlines() if re.search(r' is (UP|DOWN)|fail-open|failing open|not issued|stale|fresh again', s)])
    print(json.dumps(row, default=repr))
    sys.exit(0 if row['ok'] else 1)


main()
