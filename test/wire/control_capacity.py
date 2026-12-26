"""Process / Wire acceptance for #171: health checks go on while ordinary UDP
Data or another program has every descriptor or source port.

zl4 holds one check slot for each address family that it checks, a TCP socket
bound to a source port of its own, without a setting (src/control.zig). A check
uses it only when no other socket is to be had, and due checks take turns on it.

Runs the real zl4 binary, unprivileged, in a fresh network namespace made by
`control_capacity.sh`. Backends are real loopback sockets. Each backend's own
accepts are the independent witness that a check left this host, and from which
port; zl4's /metrics, log and descriptor table are compared against them, never
trusted alone.

    python3 -IuB control_capacity.py <zl4> <scenario> <order> <range>

  scenario  saturate   UDP data flows take every descriptor zl4 may open,
                       and an unrelated process holds every free automatic
                       TCP source port; then an outage of one peer, its
                       recovery, release of the pressure and a stop.
            shortfall  the unrelated process holds every automatic TCP port
                       before zl4 starts, so there is no slot: the control,
                       in which the shortage does starve the checks and
                       nothing is guessed. Then it gives one port back, which
                       must be the slot's and serve both peers, and then all.
  order     AB | BA    declaration order of the two backends
  range     small      the namespace's automatic range is 40000-40031
            actual     the namespace's default range (32768-60999)

`FAULT=roomy` leaves zl4 free descriptors in saturate, whose checks must then
fail: no check needs the slot.

Prints one JSON row and exits 1 if any check failed. A missing metric, a
timeout or an unexpected exit is a failed check, never a skip.
"""
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import select
import signal
import socket
import struct
import subprocess as sp
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import health_judge  # noqa: E402

if os.getuid() == 0 or socket.if_nameindex() != [(1, 'lo')] or \
        os.readlink('/proc/self/ns/net') != os.environ.get('ISOLATED_NET'):
    raise SystemExit('nonroot isolated loopback required')

EXE = Path(sys.argv[1]).resolve(strict=True)
SCENARIO, ORDER, RANGE = sys.argv[2:5]
assert SCENARIO in ('saturate', 'shortfall') and ORDER in ('AB', 'BA')
assert RANGE in ('small', 'actual')
LO, HI = map(int, Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split())
assert (LO, HI) == ((40000, 40031) if RANGE == 'small' else (32768, 60999)), (LO, HI)
ADDR = '127.0.0.1'
LISTEN, STATS = 62000, 62004
NOBODY = 62150
PORT = {'A': 62101, 'B': 62102}
INTERVAL, TIMEOUT, FALL, RISE, IDLE = 250, 100, 2, 2, 3000
TICK = 50
# The README's bound: a backend's turns on the slot are its interval and the
# other's timeout apart, and FALL of them and its own timeout make an outage.
ROUND = INTERVAL + TIMEOUT
DOWN_WITHIN = FALL * ROUND + TIMEOUT + 2 * TICK
# Every harness socket that needs a source port names one outside the range.
CLIENT_BASE, SCRAPE_BASE, FILL_BASE = 20000, 23000, 24000
resource.setrlimit(resource.RLIMIT_NOFILE, (65536, resource.getrlimit(resource.RLIMIT_NOFILE)[1]))

checks = []
marks = {}


def check(name, ok, detail=None):
    checks.append({'check': name, 'ok': bool(ok), 'detail': detail})
    return bool(ok)


def linger0(s):
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))


def outside(kind, port):
    s = socket.socket(socket.AF_INET, kind)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ADDR, port))
    return s


class Peer:
    """One backend: a UDP echo server for data and, on the same port number,
    a TCP listener for its checks. A check is a TCP connection that ends
    without data; its accept time is the witness. `silent`: a full accept
    queue, so SYNs are dropped and checks time out."""

    def __init__(self, name):
        self.name, self.port = name, PORT[name]
        self.lsock, self.mode = None, 'closed'
        self.conns = {}
        self.probes = []   # accept times of connections that ended without data
        self.sources = []  # and the ports they came from
        self.fill = []
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind((ADDR, self.port))
        self.udp.setblocking(False)
        self.data = []     # (payload, client port) seen by the UDP server

    def respond(self):
        self.close()
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((ADDR, self.port))
        s.listen(64)
        s.setblocking(False)
        self.lsock, self.mode = s, 'responsive'

    def close(self):
        for s in self.fill:
            linger0(s)
            s.close()
        self.fill = []
        if self.lsock:
            self.lsock.close()
        self.lsock, self.mode = None, 'closed'

    def silence(self):
        """Proves the silence: a filler's SYN (from a port outside the
        range) is not answered."""
        self.close()
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((ADDR, self.port))
        s.listen(0)
        s.setblocking(False)
        self.lsock, self.mode = s, 'silent'
        for i in range(8):
            c = outside(socket.SOCK_STREAM, FILL_BASE + 16 * (self.port - 62100) + i)
            c.setblocking(False)
            c.connect_ex((ADDR, self.port))
            self.fill.append(c)
            if not writable(c, .2):
                return True
        return False

    def sockets(self):
        out = [self.udp] + list(self.conns)
        if self.mode == 'responsive':
            out.append(self.lsock)
        return out

    def ready(self, s):
        if s is self.udp:
            try:
                while True:
                    d, a = s.recvfrom(2048)
                    self.data.append((d, a[1]))
                    s.sendto(d, a)
            except BlockingIOError:
                pass
            return
        if s is self.lsock:
            try:
                c, a = s.accept()
            except BlockingIOError:
                return
            c.setblocking(False)
            self.conns[c] = [time.monotonic(), False, a[1]]
            return
        try:
            data = s.recv(4096)
        except (ConnectionResetError, BlockingIOError):
            data = b''
        at, got, port = self.conns[s]
        if data:
            self.conns[s][1] = True
            return
        del self.conns[s]
        s.close()
        if not got:
            self.probes.append(at)
            self.sources.append(port)


peers = {k: Peer(k) for k in 'AB'}
clients = []       # data clients: (socket, tag)
log_path = None
proc = None


def readable(socks, t):
    """select(2) cannot take a descriptor above 1023, and the actual range's
    holder owns some 28,000 of them."""
    p = select.poll()
    by = {s.fileno(): s for s in socks}
    for fd in by:
        p.register(fd, select.POLLIN)
    return [by[fd] for fd, _ in p.poll(int(t * 1000))]


def writable(sock, t):
    p = select.poll()
    p.register(sock.fileno(), select.POLLOUT)
    return bool(p.poll(int(t * 1000)))


def step(t=.005):
    socks = [s for p in peers.values() for s in p.sockets()]
    for s in readable(socks, t):
        for p in peers.values():
            if s is p.lsock or s in p.conns or s is p.udp:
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


def lines(pattern, text=None):
    return [s for s in (log() if text is None else text).splitlines() if re.search(pattern, s)]


def wait(cond, bound, what, also=None):
    end = time.monotonic() + bound
    while not cond():
        if time.monotonic() > end:
            check('wait: ' + what, False, log()[-2000:])
            raise TimeoutError(what)
        step()
        if also:
            also()


def addr(k):
    return f'{ADDR}:{PORT[k]}'


scrape_n = [0]


def scrape():
    """Every series on /metrics as (name, labels, value). The client binds a
    port outside the automatic range, which the harness may hold."""
    scrape_n[0] += 1
    c = outside(socket.SOCK_STREAM, SCRAPE_BASE + scrape_n[0] % 4000)
    try:
        c.settimeout(2)
        c.connect((ADDR, STATS))
        c.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
        body = b''
        while True:
            d = c.recv(65536)
            if not d:
                break
            body += d
    finally:
        linger0(c)
        c.close()
    out = []
    for s in body.decode().split('\r\n\r\n', 1)[-1].splitlines():
        m = re.match(r'^(zl4_\w+)(?:\{(.*)\})? (-?\d+)$', s)
        if m:
            out.append((m.group(1), dict(re.findall(r'(\w+)="([^"]*)"', m.group(2) or '')), int(m.group(3))))
    return out


def evidence_of(series, k):
    idx = str(ORDER.index(k))
    lst = f'udp/{ADDR}:{LISTEN}'
    e = {'unissued': {}, 'checks': {}}
    for name, lab, v in series:
        if lab.get('listener') != lst or lab.get('server') != idx:
            continue
        if name == 'zl4_backend_up':
            e['up'] = v
        elif name == 'zl4_health_last_result':
            e['result'] = lab.get('result')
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


def slot_of(series):
    """The IPv4 check slot on /metrics: whether it is held, and how many
    checks ran on it. No other family is checked here."""
    got = {name.removeprefix('zl4_health_slot_'): v for name, lab, v in series if name.startswith('zl4_health_slot_') and lab == {'family': 'ipv4'}}
    if set(got) != {'held', 'checks'} or sum(name.startswith('zl4_health_slot_') for name, _, _ in series) != 2:
        raise RuntimeError(f'the slot series are not held and checks, of IPv4 alone: {got}')
    return got


def slot_said():
    """The ports the log says the slot was held on, in order."""
    return [int(p) for p in re.findall(r'a check slot is held for ipv4, on TCP source port (\d+)', log())]


HARD = [None]


def scrape_full(limit):
    """A scrape while UDP data holds every descriptor: the stats thread gets
    one more for the scrape's connection, and the limit is put back."""
    resource.prlimit(proc.pid, resource.RLIMIT_NOFILE, (limit + 1, HARD[0]))
    try:
        return scrape()
    finally:
        resource.prlimit(proc.pid, resource.RLIMIT_NOFILE, (limit, HARD[0]))


def refused(series, reason):
    return next((v for n, lab, v in series if n == 'zl4_udp_flows_refused' and lab.get('reason') == reason), None)


def nfd():
    return len(os.listdir(f'/proc/{proc.pid}/fd'))


def sockets_of_zl4():
    """Inodes of zl4's sockets, for the OS view of what it holds."""
    out = set()
    for fd in os.listdir(f'/proc/{proc.pid}/fd'):
        try:
            t = os.readlink(f'/proc/{proc.pid}/fd/{fd}')
        except OSError:
            continue
        m = re.match(r'socket:\[(\d+)\]', t)
        if m:
            out.add(m.group(1))
    return out


def bound_inactive():
    """(port, inode) of the namespace's bound but unconnected IPv4 TCP
    sockets, from sock_diag itself: `ss -B` came after the iproute2 6.1 that
    Ubuntu 24.04 ships, whose ss prints its usage instead."""
    request = struct.pack('=BBBxI', socket.AF_INET, socket.IPPROTO_TCP, 0, 1 << 13) + bytes(48)  # TCP_BOUND_INACTIVE
    out = []
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 4) as nl:  # NETLINK_SOCK_DIAG
        nl.settimeout(5)
        nl.send(struct.pack('=IHHII', 16 + len(request), 20, 0x301, 1, 0) + request)  # SOCK_DIAG_BY_FAMILY, REQUEST|DUMP
        while True:
            data = nl.recv(1 << 16)
            while data:
                size, kind = struct.unpack_from('=IH', data)
                if kind == 3:  # NLMSG_DONE
                    return out
                if kind == 2:  # NLMSG_ERROR
                    raise OSError(-struct.unpack_from('=i', data, 16)[0], 'sock_diag')
                out.append((struct.unpack_from('!H', data, 20)[0], str(struct.unpack_from('=I', data, 84)[0])))
                data = data[(size + 3) & ~3:]


def tcp_bound_by(inodes):
    """Local TCP ports in the automatic range held by those sockets, and
    their states, from the namespace's sock_diag: connected or pending ones
    (`ss -tan`) and bound but unconnected ones (Linux 6.6)."""
    rows = [(port, 'BOUND') for port, ino in bound_inactive() if ino in inodes]
    for ln in sp.run(['ss', '-tanHe'], capture_output=True, text=True, timeout=5, check=True).stdout.splitlines():
        f, ino = ln.split(), re.search(r'ino:(\d+)', ln)
        if len(f) >= 4 and ino and ino.group(1) in inodes:
            rows.append((int(f[3].rsplit(':', 1)[1]), f[0]))
    # One row per port; a bound socket may be listed under both.
    by = {}
    for port, state in rows:
        if LO <= port <= HI:
            by.setdefault(port, set()).add(state)
    return sorted((port, '/'.join(sorted(st))) for port, st in by.items())


def held_ports(want):
    """`tcp_bound_by` for zl4's sockets. A check on the slot that ends between
    its two queries is in neither: read again, five times at most, while fewer
    than `want` ports are seen."""
    for again in range(5):
        if again:
            run_for(.02)
        got = tcp_bound_by(sockets_of_zl4())
        if len(got) >= want:
            break
    return got


def data_flow(i, tag, bound=1.0):
    """A data client from a port outside the range; its exact echo or None."""
    c = outside(socket.SOCK_DGRAM, CLIENT_BASE + i)
    c.setblocking(False)
    c.sendto(tag, (ADDR, LISTEN))
    end = time.monotonic() + bound
    while time.monotonic() < end:
        step(.002)
        try:
            d, a = c.recvfrom(2048)
            if d == tag and a == (ADDR, LISTEN):
                return c
        except BlockingIOError:
            pass
    c.close()
    return None


def exchange(c, tag, bound=1.0):
    c.sendto(tag, (ADDR, LISTEN))
    end = time.monotonic() + bound
    while time.monotonic() < end:
        step(.002)
        try:
            while True:
                d, a = c.recvfrom(2048)
                if d == tag and a == (ADDR, LISTEN):
                    return True
        except BlockingIOError:
            pass
    return False


def refresh_data(state={'t': 0}):
    """Keeps every data flow alive (idle_timeout is 3 s) and drains replies."""
    if time.monotonic() - state['t'] < .5:
        return
    state['t'] = time.monotonic()
    for c, tag in clients:
        try:
            c.sendto(tag, (ADDR, LISTEN))
            while c.recv(2048):
                pass
        except (BlockingIOError, OSError):
            pass


class Holder:
    """An unrelated process's use of the automatic TCP source ports: an
    explicit bind of every free one. connect(2) autobind skips a bound port,
    so a check from a fresh socket finds no source port."""

    def __init__(self):
        self.socks, self.busy = {}, []

    def take(self):
        for p in range(LO, HI + 1):
            if p in self.socks:
                continue
            s = socket.socket()
            try:
                s.bind(('0.0.0.0', p))
                self.socks[p] = s
            except OSError as e:
                s.close()
                if e.errno != errno.EADDRINUSE:
                    raise
                self.busy.append(p)
        return self

    def give(self, n=None):
        ports = sorted(self.socks)[: n if n is not None else len(self.socks)]
        for p in ports:
            self.socks.pop(p).close()
        return ports

    def exhausted(self):
        """The kernel's own answer: a fresh connect has no port. It goes to
        a port nothing listens on, never to a peer, whose accepts are the
        witness of zl4's checks."""
        c = socket.socket()
        c.setblocking(False)
        rc = c.connect_ex((ADDR, NOBODY))
        linger0(c)
        c.close()
        return rc == errno.EADDRNOTAVAIL


def gaps(times, start, end):
    t = [start] + [x for x in times if start <= x <= end] + [end]
    return max(b - a for a, b in zip(t, t[1:]))


def config():
    servers = ''.join(f' server {addr(k)}\n' for k in ORDER)
    return f'''workers 1
affinity off
max_conns 512
buffers 256
buffer_size 4096
sq_entries 256
stats {ADDR}:{STATS}
listen udp {ADDR}:{LISTEN} {{
 balance round_robin
 idle_timeout {IDLE}ms
 health on
 health_interval {INTERVAL}ms
 health_timeout {TIMEOUT}ms
 health_fall {FALL}
 health_rise {RISE}
{servers}}}
'''


def healthy():
    wait(lambda: lines(r'workers running|serving'), 5, 'workers serving')
    wait(lambda: all(len(p.probes) >= 2 for p in peers.values()), 5, 'both peers probed twice')
    run_for(.05)
    m = scrape()
    for k in 'AB':
        e = evidence_of(m, k)
        check(f'healthy: {k} up with a fresh pass', e.get('up') == 1 and e.get('result') == 'pass'
              and e.get('stale') == 0, e)
    return m


def promised(window_s, label, also):
    """Both peers' own accepts over a window: the promised turns."""
    t0 = time.monotonic()
    run_for(window_s, also)
    t1 = time.monotonic()
    # Let the peers see the window's last checks end; count by accept time.
    run_for(.15, also)
    got = {k: sum(t0 <= x <= t1 for x in p.probes) for k, p in peers.items()}
    gap = {k: round(1000 * gaps(p.probes, t0, t1)) for k, p in peers.items()}
    return got, gap, t0, t1


def scenario_saturate():
    A, B = peers['A'], peers['B']
    m0 = healthy()
    slot0, said = slot_of(m0), slot_said()
    check('acquired: the slot is held, and no check ran on it while sockets were to be had',
          slot0 == {'held': 1, 'checks': 0}, slot0)
    check('acquired (log): held once, on a port of the automatic range', len(said) == 1 and LO <= said[0] <= HI, said)
    port = said[0] if said else None
    check('acquired (OS): zl4 holds that port', port in [p for p, _ in held_ports(1)], {'said': said, 'zl4': held_ports(1)})
    check('acquired: no check came from it (peer witness)', port not in A.sources + B.sources)
    # --- an established flow, before any pressure ---------------------------
    est = data_flow(0, b'est-0')
    check('established: a data flow before the pressure gets its exact echo', est is not None)
    if est:
        clients.append((est, b'est-0'))
    # --- an unrelated process holds every free automatic TCP source port ----
    holder = Holder().take()
    # --- UDP data takes every descriptor zl4 may open ------------------------
    # While the table is full the stats endpoint cannot accept either, so
    # nothing here scrapes then except `scrape_full`, which lends the stats
    # thread one descriptor for one scrape: a check may have it instead, so
    # nothing that a check does while it is lent is judged. Data opens no new
    # flow meanwhile.
    n0 = nfd()
    limit = n0 + 8 + (100 if os.environ.get('FAULT') == 'roomy' else 0)
    r0 = refused(scrape(), 'descriptors')
    # The soft limit only: raising a hard limit again would need privilege.
    HARD[0] = resource.prlimit(proc.pid, resource.RLIMIT_NOFILE)[1]
    resource.prlimit(proc.pid, resource.RLIMIT_NOFILE, (limit, HARD[0]))
    # Until the table is full of what stays: the last one is one more client,
    # whose flow zl4 must refuse (no descriptor).
    extra = None

    def offer(i):
        nonlocal extra
        extra = data_flow(i, b'd%d' % i, bound=.4)
        refresh_data()
        if extra is not None:
            clients.append((extra, b'd%d' % i))
        return extra is not None
    offered = 0 if os.environ.get('FAULT') == 'roomy' else health_judge.fill(offer, nfd, limit, lambda: run_for(.01, refresh_data))
    run_for(2 * INTERVAL / 1000 + .3, refresh_data)
    full = nfd() >= limit
    # Checks on sockets of their own end with a FIN, so the ports of the last
    # ones wait out TIME_WAIT, which is nobody's to take. The descriptor table
    # is what leaves a check no socket here; `shortfall` has the ports alone.
    check('precondition: zl4 descriptor table full, a new data flow refused, every free automatic TCP port held',
          full and extra is None and len(holder.socks) + len(holder.busy) == HI - LO + 1,
          {'nfd': nfd(), 'limit': limit, 'held_ports': len(holder.socks), 'busy': holder.busy[:40], 'flows': len(clients)})
    marks['pressure'] = {'nfd': nfd(), 'limit': limit, 'flows': len(clients), 'held_tcp_ports': len(holder.socks),
                         'offered': offered}
    log_mark = len(log())
    # --- the checks under saturation -----------------------------------------
    s0 = {k: len(p.sources) for k, p in peers.items()}
    got, gap, t0, t1 = promised(2.0, 'saturated', refresh_data)
    under = {k: p.sources[s0[k]:] for k, p in peers.items()}
    marks['saturated'] = {'probes': got, 'max_gap_ms': gap, 'nfd': nfd()}
    check('saturated: the pressure held through the window', nfd() >= limit, nfd())
    check('saturated: established flow still exact', exchange(est, b'est-1'))
    m2 = scrape_full(limit)
    ev = {k: evidence_of(m2, k) for k in 'AB'}
    slot2 = slot_of(m2)
    marks['saturated']['evidence'] = ev
    want = int(2000 / INTERVAL) - 2
    check('saturated: each peer is checked (peer witness)', all(v >= 1 for v in got.values()), got)
    check(f'saturated: each peer accepted at least {want} checks in 2 s (peer witness)',
          all(v >= want for v in got.values()), got)
    check('saturated: no peer waited more than two intervals for a check (peer witness)',
          all(v <= 2 * INTERVAL + TICK for v in gap.values()), gap)
    check('saturated: every check came from the slot\'s port (peer witness)',
          all(v and set(v) == {port} for v in under.values()), {k: sorted(set(v)) for k, v in under.items()})
    check('saturated: the slot counts every check that a peer saw',
          slot2['held'] == 1 and slot2['checks'] >= sum(map(len, under.values())), {**slot2, 'witnessed': {k: len(v) for k, v in under.items()}})
    check('saturated: both fresh passes, nothing unissued in the window',
          all(e.get('result') == 'pass' and e.get('stale') == 0 and e.get('unavailable') == 'none'
              and e.get('up') == 1 for e in ev.values()), ev)
    check('saturated: no check refused for a descriptor or port in the log',
          not lines(r'health check not issued', log()[log_mark:]))
    # --- an outage of B, observed under the pressure --------------------------
    check('precondition: B is silent (an unanswered SYN)', B.silence())
    t_out = time.monotonic()
    wait(lambda: lines(rf'backend {addr("B")} is DOWN'), 3, 'B DOWN under pressure', refresh_data)
    took = round(1000 * (time.monotonic() - t_out))
    a0 = len(A.probes)
    run_for(1.0, refresh_data)
    a1 = len(A.probes)
    m3 = scrape_full(limit)
    eb, ea = evidence_of(m3, 'B'), evidence_of(m3, 'A')
    check('outage: B is DOWN by a fresh fail', eb.get('up') == 0 and eb.get('result') == 'fail' and eb.get('stale') == 0, eb)
    check('outage: B DOWN within fall x round + timeout, and two ticks',
          took <= DOWN_WITHIN, {'ms': took, 'bound': DOWN_WITHIN})
    check('outage: A is checked during it (peer witness)', a1 > a0, a1 - a0)
    check('outage: A kept its checks during it (peer witness)', a1 - a0 >= 2, a1 - a0)
    check('outage: A up, fresh', ea.get('up') == 1 and ea.get('stale') == 0, ea)
    b0 = len(B.probes)
    B.respond()
    t_rec = time.monotonic()
    wait(lambda: lines(rf'backend {addr("B")} is UP'), 3, 'B UP under pressure', refresh_data)
    run_for(INTERVAL / 2500, refresh_data)
    check(f'recovery: B is UP by {RISE} answered checks, no fewer (peer witness)', len(B.probes) - b0 >= RISE, len(B.probes) - b0)
    check(f'recovery: B UP after {RISE} answered checks under the pressure (peer witness)',
          len(B.probes) - b0 >= RISE and time.monotonic() - t_rec < 2, len(B.probes) - b0)
    check('recovery: pressure still held', nfd() >= limit, nfd())
    # --- release the pressure: data admission resumes, same process ----------
    pid = proc.pid
    for c, _ in clients:
        if c is not est:
            c.close()
    clients.clear()
    holder.give()
    wait(lambda: nfd() < limit - 4, IDLE / 1000 + 4, 'descriptors return after idle expiry')
    fresh = data_flow(200, b'after-release')
    check('released: a new data flow gets its exact echo from the same process, without a restart',
          fresh is not None and proc.pid == pid and proc.poll() is None, nfd())
    if fresh:
        fresh.close()
    run_for(.3)
    slot4 = slot_of(scrape())
    s1 = {k: len(p.sources) for k, p in peers.items()}
    run_for(.8)
    m5 = scrape()
    slot5 = slot_of(m5)
    after = {k: p.sources[s1[k]:] for k, p in peers.items()}
    check('released: the slot is still held, and checks use sockets of their own again',
          slot5 == slot4 and slot5['held'] == 1 and slot5['checks'] > 0 and all(v and port not in v for v in after.values()), [slot4, slot5, after])
    check('released (OS): zl4 still holds the same port, and never said that it lost it',
          port in [p for p, _ in held_ports(1)] and slot_said() == said, slot_said())
    for k in 'AB':
        e = evidence_of(m5, k)
        check(f'released: {k} up with a fresh pass', e.get('up') == 1 and e.get('result') == 'pass'
              and e.get('stale') == 0, e)
    r5 = refused(m5, 'descriptors')
    check('released: zl4 counted the refused data flows as descriptor refusals', r5 is not None and r5 > (r0 or 0), [r0, r5])
    marks['ran_on_slot'] = slot5['checks']
    est.close()


def scenario_shortfall():
    A, B = peers['A'], peers['B']
    wait(lambda: lines(r'workers running|serving'), 5, 'workers serving')
    a0, b0 = len(A.probes), len(B.probes)
    run_for(1.5)
    m = scrape()
    slot = slot_of(m)
    ev = {k: evidence_of(m, k) for k in 'AB'}
    marks['short'] = {'slot': slot, 'evidence': ev}
    check('short: no peer received a check while there was no port and no slot (peer witness)',
          len(A.probes) == a0 and len(B.probes) == b0, [len(A.probes) - a0, len(B.probes) - b0])
    check('short: the slot is not held, and no check ran on it', slot == {'held': 0, 'checks': 0}, slot)
    check('short (log): said once, with the reason: no source port',
          len(lines(r'no check slot for ipv4: no source port')) == 1 and not slot_said())
    check('short: no false evidence: no pass, no fail, no DOWN, stale with the reason',
          all(e.get('result') == 'none' and e.get('checks', {}).get('pass', 0) == 0
              and e.get('checks', {}).get('fail', 0) == 0 and e.get('up') == 1
              and e.get('unavailable') == 'source_port' and e.get('stale') == 1 for e in ev.values())
          and not lines(r' is DOWN'), ev)
    check('short: the checks it could not issue were counted unknown (source port)',
          all(e['unissued'].get('source_port', 0) >= 2 for e in ev.values()), {k: e['unissued'] for k, e in ev.items()})
    # One port back: it is the slot's, and both peers get turns on it.
    given = HOLD.give(1)
    wait(slot_said, 2, 'the slot is acquired')
    a1, b1 = len(A.probes), len(B.probes)
    run_for(1.5)
    m = scrape()
    slot = slot_of(m)
    new = [A.sources[a1:], B.sources[b1:]]
    check('partial: the slot is held, on the port that came back', slot['held'] == 1 and slot_said() == given, [slot, slot_said(), given])
    check('partial: each peer is checked through the one slot (peer witness)', all(new), [len(x) for x in new])
    check('partial: both peers received checks through the one slot (peer witness)', all(len(x) >= 3 for x in new), [len(x) for x in new])
    check('partial: every check came from the slot\'s port (peer witness)', set(new[0] + new[1]) == set(given), [given, new])
    check('partial: the slot counts every check that a peer saw', slot['checks'] >= len(new[0]) + len(new[1]), slot)
    held = held_ports(1)
    check('partial (OS): zl4 holds the returned port itself', [p for p, _ in held] == given, {'given': given, 'zl4': held})
    HOLD.give()
    run_for(.6)
    slot, a2, b2 = slot_of(scrape()), len(A.probes), len(B.probes)
    run_for(.8)
    m = scrape()
    new = A.sources[a2:] + B.sources[b2:]
    check('restored: the slot is still held, and checks use sockets of their own again',
          slot_of(m) == slot and slot['held'] == 1 and new and not set(new) & set(given), [slot, new])
    for k in 'AB':
        e = evidence_of(m, k)
        check(f'restored: {k} up with a fresh pass', e.get('up') == 1 and e.get('result') == 'pass'
              and e.get('stale') == 0, e)
    marks['ran_on_slot'] = slot['checks']


HOLD = None


def main():
    global log_path, proc, HOLD
    peers['A'].respond()
    peers['B'].respond()
    exit_code = None
    with tempfile.TemporaryDirectory(dir=os.environ.get('RUN_DIR')) as td:
        cfg, log_path = Path(td) / 'cfg', Path(td) / 'log'
        cfg.write_text(config())
        if SCENARIO == 'shortfall':
            HOLD = Holder().take()
            check('precondition: every automatic TCP port held before the start', HOLD.exhausted(),
                  {'held': len(HOLD.socks), 'busy': HOLD.busy})
        with log_path.open('w') as out:
            proc = sp.Popen([EXE, '-c', cfg], stdout=out, stderr=out)
        try:
            {'shortfall': scenario_shortfall, 'saturate': scenario_saturate}[SCENARIO]()
        except Exception as e:  # a failed wait or a missing series fails the row
            check('scenario ran to completion', False, repr(e))
        finally:
            stop_mark = len(log()) if log_path.exists() else 0
            t_stop = time.monotonic()
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
            try:
                exit_code = proc.wait(8)
            except sp.TimeoutExpired:
                proc.kill()
                proc.wait()
            stop_ms = round(1000 * (time.monotonic() - t_stop))
            text = log()
    if os.environ.get('RUN_DIR'):
        Path(os.environ['RUN_DIR'], f'{SCENARIO}-{ORDER}-{RANGE}.zl4.log').write_text(text)
    check('proxy exited 0 on SIGTERM', exit_code == 0, exit_code)
    closed = re.findall(r'the check slot for ipv4 is closed; (\d+) checks ran on it', text[stop_mark:])
    check('stop: the slot is closed once, with the count of its checks', closed == [str(marks.get('ran_on_slot'))], [closed, marks.get('ran_on_slot')])
    check('stop: within 2 s', stop_ms <= 2000, stop_ms)
    row = dict(scenario=SCENARIO, order=ORDER, range=RANGE, ports=[LO, HI],
               kernel=os.uname().release, boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
               sha256=hashlib.sha256(EXE.read_bytes()).hexdigest(),
               driver=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
               version_line=text.splitlines()[0] if text else '',
               ok=all(c['ok'] for c in checks), failed=[c['check'] for c in checks if not c['ok']],
               checks=checks, marks=marks, probes={k: len(p.probes) for k, p in peers.items()},
               control=[s for s in text.splitlines() if 'check slot' in s],
               transitions=[s for s in text.splitlines() if re.search(r' is (UP|DOWN)|not issued|stale|fresh again|error|refused', s)])
    print(json.dumps(row, default=repr))
    sys.exit(0 if row['ok'] else 1)


main()
