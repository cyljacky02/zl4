"""Process / Wire acceptance for #171: the checks of a cell keep the Control
capacity the operator declared while ordinary UDP Data fills the process.

Runs the real zl4 binary, unprivileged, in a fresh network namespace made by
`control_capacity.sh`. Backends are real loopback sockets. Each backend's own
accepts are the independent witness that a check left this host; zl4's
/metrics, log and descriptor table are compared against them, never trusted
alone.

    python3 -IuB control_capacity.py <zl4> <scenario> <order> <range> <mode>

  scenario  saturate   UDP data flows take every descriptor zl4 may open,
                       and an unrelated process holds every free automatic
                       TCP source port; then an outage of one peer, its
                       recovery, release of the pressure and a stop.
            shortfall  the unrelated process holds every automatic TCP port
                       before zl4 starts, so the declared capacity cannot be
                       acquired; then it gives the ports back, one first.
  order     AB | BA    declaration order of the two backends
  range     small      the namespace's automatic range is 40000-40031
            actual     the namespace's default range (32768-60999)
  mode      funded     the cell declares `protect control` and `min_checks 2`
            unfunded   the same cell with `protect control` alone (the
                       counterexample: nothing pays for the checks)

A funded row passes only if the promised checks were kept. An unfunded row
passes only if the pressure starved the checks it did not pay for: it is the
baseline counterexample and the negative control, not a success. Prints one
JSON row and exits 1 if any check failed. A missing metric, a timeout or an
unexpected exit is a failed check, never a skip.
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
SCENARIO, ORDER, RANGE, MODE = sys.argv[2:6]
assert SCENARIO in ('saturate', 'shortfall') and ORDER in ('AB', 'BA')
assert RANGE in ('small', 'actual') and MODE in ('funded', 'unfunded', 'enforced')
# `enforced`: the funded cell also opts into #182's budgets (they compose).
FUNDED = MODE in ('funded', 'enforced')
LO, HI = map(int, Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split())
assert (LO, HI) == ((40000, 40031) if RANGE == 'small' else (32768, 60999)), (LO, HI)
ADDR = '127.0.0.1'
LISTEN, STATS = 62000, 62004
NOBODY = 62150
PORT = {'A': 62101, 'B': 62102}
INTERVAL, TIMEOUT, FALL, RISE, IDLE = 250, 100, 2, 2, 3000
SLOTS = 2
BOUND = 2 * INTERVAL + TIMEOUT
TICK = 50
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
                c, _ = s.accept()
            except BlockingIOError:
                return
            c.setblocking(False)
            self.conns[c] = [time.monotonic(), False]
            return
        try:
            data = s.recv(4096)
        except (ConnectionResetError, BlockingIOError):
            data = b''
        at, got = self.conns[s]
        if data:
            self.conns[s][1] = True
            return
        del self.conns[s]
        s.close()
        if not got:
            self.probes.append(at)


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


def control_of(series):
    """The cell's control ledger on /metrics, or {} when there is none."""
    c = {'slots': {}, 'unavailable': None, 'refused': {}}
    for name, lab, v in series:
        if lab.get('cell') != 'ctl':
            continue
        if name == 'zl4_control_slots':
            c['slots'][lab.get('state')] = v
        elif name == 'zl4_control_unavailable' and v == 1:
            c['unavailable'] = lab.get('reason')
        elif name == 'zl4_control_granted':
            c['granted'] = v
        elif name == 'zl4_control_returned':
            c['returned'] = v
        elif name == 'zl4_control_acquire_refused':
            c['refused'][lab.get('reason')] = v
    return c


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
    """`tcp_bound_by` for zl4's sockets. A funded check that ends between its
    two queries is in neither: read again, five times at most, while fewer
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
    fund = ' min_checks 2\n' if FUNDED else ''
    if MODE == 'enforced':
        # #182's budgets on the same cell, none binding before the descriptors.
        fund += ' guarantee enforced\n overload shed\n max_flows 64\n max_pending 64\n'
    return f'''workers 1
affinity off
max_conns 512
buffers 256
buffer_size 4096
sq_entries 256
stats {ADDR}:{STATS}
cell ctl {{
 protect control
{fund}}}
listen udp {ADDR}:{LISTEN} {{
 cell ctl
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
    ctl0 = control_of(m0)
    held_by_zl4 = held_ports(SLOTS if FUNDED else 0)
    if FUNDED:
        check('acquired: requested 2, acquired 2, nothing unavailable, none in use beyond the checks',
              ctl0['slots'].get('requested') == SLOTS and ctl0['slots'].get('acquired') == SLOTS
              and ctl0.get('unavailable') == 'none', ctl0)
        check('acquired (OS): zl4 holds two TCP ports of the automatic range',
              len(held_by_zl4) == SLOTS, held_by_zl4)
        check('acquired (log): the cell holds 2 of 2 check slots',
              len(lines(r'control: cell ctl ipv4 holds 2 of 2 check slots')) == 1)
    else:
        check('unfunded: no control ledger for the cell, and the log says nothing is funded',
              not ctl0['slots'] and not lines(r'control: cell ctl .* holds'), ctl0)
    # --- an established flow, before any pressure ---------------------------
    est = data_flow(0, b'est-0')
    check('established: a data flow before the pressure gets its exact echo', est is not None)
    if est:
        clients.append((est, b'est-0'))
    # --- an unrelated process holds every free automatic TCP source port ----
    holder = Holder().take()
    ok_ports = holder.exhausted()
    # --- UDP data takes every descriptor zl4 may open ------------------------
    # While the table is full the stats endpoint cannot accept either, so
    # nothing here scrapes then except `scrape_full`, which lends the stats
    # thread one descriptor for one scrape (funded rows only: an unfunded
    # checker could take it). Data opens no new flow meanwhile.
    n0 = nfd()
    limit = n0 + 8
    r0 = refused(scrape(), 'descriptors')
    u0 = {k: evidence_of(scrape(), k)['unissued'].get('descriptor', 0) for k in 'AB'}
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
    offered = health_judge.fill(offer, nfd, limit, lambda: run_for(.01, refresh_data))
    run_for(.2, refresh_data)
    run_for(2 * INTERVAL / 1000 + .1, refresh_data)
    full = nfd() >= limit
    ports_gone = (ok_ports and holder.exhausted()) if FUNDED else True
    # Unfunded checks close with a FIN, so their TIME_WAIT tuples are not the
    # holder's to take, and loopback tcp_tw_reuse may hand one back after a
    # second: there the descriptor table is what starves them. A funded check
    # ends with a reset and leaves no TIME_WAIT, so every port is held.
    check('precondition: zl4 descriptor table full, a new data flow refused, every free automatic TCP port held',
          full and extra is None and ports_gone,
          {'nfd': nfd(), 'limit': limit, 'held_ports': len(holder.socks), 'zl4_ports': held_by_zl4,
           'flows': len(clients), 'exhausted': [ok_ports, holder.exhausted()]})
    marks['pressure'] = {'nfd': nfd(), 'limit': limit, 'flows': len(clients), 'held_tcp_ports': len(holder.socks),
                         'offered': offered}
    log_mark = len(log())
    # --- the promised checks under saturation --------------------------------
    got, gap, t0, t1 = promised(2.0, 'saturated', refresh_data)
    still = nfd() >= limit and (holder.exhausted() or not FUNDED)
    marks['saturated'] = {'probes': got, 'max_gap_ms': gap, 'nfd': nfd()}
    check('saturated: the pressure held through the window', still, nfd())
    check('saturated: established flow still exact', exchange(est, b'est-1'))
    if FUNDED:
        m2 = scrape_full(limit)
        ev = {k: evidence_of(m2, k) for k in 'AB'}
        marks['saturated']['evidence'] = ev
        want = int(2000 / INTERVAL) - 2
        check('saturated: each peer is checked (peer witness)', all(v >= 1 for v in got.values()), got)
        check(f'saturated: each peer accepted at least {want} checks in 2 s (peer witness)',
              all(v >= want for v in got.values()), got)
        check('saturated: no peer waited more than two intervals for a check (peer witness)',
              all(v <= 2 * INTERVAL + TICK for v in gap.values()), gap)
        check('saturated: both fresh passes, nothing unissued in the window',
              all(e.get('result') == 'pass' and e.get('stale') == 0 and e.get('unavailable') == 'none'
                  and e.get('up') == 1 for e in ev.values()), ev)
        check('saturated: no check refused for a descriptor or port in the log',
              not lines(r'health check not issued', log()[log_mark:]))
    else:
        text = log()
        check('counterexample: neither peer received a check under the pressure (peer witness)',
              all(v == 0 for v in got.values()), got)
        check('counterexample (log): both not issued for want of a descriptor, both stale, no false DOWN',
              all(lines(rf'backend {addr(k)} health check not issued: no descriptor', text)
                  and lines(rf'backend {addr(k)} health evidence is stale', text) for k in 'AB')
              and not lines(r' is DOWN', text))
    # --- an outage of B, observed under the pressure --------------------------
    if FUNDED:
        check('precondition: B is silent (an unanswered SYN)', B.silence())
        t_out = time.monotonic()
        wait(lambda: lines(rf'backend {addr("B")} is DOWN'), 3, 'B DOWN under pressure', refresh_data)
        took = round(1000 * (time.monotonic() - t_out))
        a0 = len(A.probes)
        run_for(1.0, refresh_data)
        m3 = scrape_full(limit)
        eb, ea = evidence_of(m3, 'B'), evidence_of(m3, 'A')
        check('outage: B is DOWN by a fresh fail', eb.get('up') == 0 and eb.get('result') == 'fail' and eb.get('stale') == 0, eb)
        check('outage: B DOWN within fall x interval + timeout + slack, a fresh fail',
              took <= FALL * INTERVAL + TIMEOUT + 300 and eb.get('up') == 0 and eb.get('result') == 'fail'
              and eb.get('stale') == 0, {'ms': took, 'B': eb})
        check('outage: A is checked during it (peer witness)', len(A.probes) > a0, len(A.probes) - a0)
        check('outage: A kept its checks during it (peer witness)', len(A.probes) - a0 >= 2, len(A.probes) - a0)
        check('outage: A up, fresh', ea.get('up') == 1 and ea.get('stale') == 0, ea)
        b0 = len(B.probes)
        B.respond()
        t_rec = time.monotonic()
        wait(lambda: lines(rf'backend {addr("B")} is UP'), 3, 'B UP under pressure', refresh_data)
        run_for(INTERVAL / 2500, refresh_data)
        check(f'recovery: B is UP by {RISE} answered checks, no fewer (peer witness)', len(B.probes) - b0 >= RISE, len(B.probes) - b0)
        check(f'recovery: B UP after {RISE} answered checks under the pressure (peer witness)',
              len(B.probes) - b0 >= RISE and time.monotonic() - t_rec < 2, len(B.probes) - b0)
        m4 = scrape_full(limit)
        check('recovery: pressure still held', nfd() >= limit and holder.exhausted(), nfd())
        c4 = control_of(m4)
        inuse = c4['slots'].get('in_use')
        check('reconcile: granted - returned == in use <= acquired; granted covers every peer-witnessed check',
              c4.get('granted') is not None and c4['granted'] - c4['returned'] == inuse
              and 0 <= inuse <= c4['slots'].get('acquired', -1)
              and c4['granted'] >= len(A.probes) + len(B.probes), {**c4, 'witnessed': len(A.probes) + len(B.probes)})
    # --- release the pressure: data admission resumes, same process ----------
    pid = proc.pid
    for c, _ in clients:
        if c is not est:
            c.close()
    clients.clear()
    holder.give()
    wait(lambda: nfd() < limit - 4, IDLE / 1000 + 4, 'descriptors return after idle expiry')
    fresh = data_flow(200, b'after-release')
    m5 = scrape()
    check('released: a new data flow gets its exact echo from the same process, without a restart',
          fresh is not None and proc.pid == pid and proc.poll() is None, nfd())
    if fresh:
        fresh.close()
    run_for(.6)
    m5 = scrape()
    for k in 'AB':
        e = evidence_of(m5, k)
        check(f'released: {k} up with a fresh pass', e.get('up') == 1 and e.get('result') == 'pass'
              and e.get('stale') == 0, e)
    r5 = refused(m5, 'descriptors')
    check('released: zl4 counted the refused data flows as descriptor refusals', r5 is not None and r5 > (r0 or 0), [r0, r5])
    if not FUNDED:
        u5 = {k: evidence_of(m5, k)['unissued'].get('descriptor', 0) - u0[k] for k in 'AB'}
        check('counterexample: the checks it could not issue were counted unknown (descriptor)',
              all(v >= 4 for v in u5.values()), u5)
    if FUNDED:
        c5 = control_of(m5)
        check('released: still 2 of 2 acquired, ledger balanced',
              c5['slots'].get('acquired') == SLOTS and c5['granted'] - c5['returned'] == c5['slots'].get('in_use'), c5)
    est.close()


def scenario_shortfall():
    A, B = peers['A'], peers['B']
    wait(lambda: lines(r'workers running|serving'), 5, 'workers serving')
    a0, b0 = len(A.probes), len(B.probes)
    run_for(1.5)
    m = scrape()
    ctl = control_of(m)
    ev = {k: evidence_of(m, k) for k in 'AB'}
    marks['short'] = {'control': ctl, 'evidence': ev}
    check('short: no peer received a check while no slot could be acquired (peer witness)',
          len(A.probes) == a0 and len(B.probes) == b0, [len(A.probes) - a0, len(B.probes) - b0])
    check('short: requested 2, acquired 0, unavailable for want of a source port',
          ctl['slots'].get('requested') == SLOTS and ctl['slots'].get('acquired') == 0
          and ctl.get('unavailable') == 'source_port' and ctl['refused'].get('source_port', 0) >= 1, ctl)
    check('short (log): the cell holds 0 of 2 check slots, unavailable: no source port',
          lines(r'control: cell ctl ipv4 holds 0 of 2 check slots.*no source port'))
    check('short: no false evidence: no pass, no fail, no DOWN, stale with the reason',
          all(e.get('result') == 'none' and e.get('checks', {}).get('pass', 0) == 0
              and e.get('checks', {}).get('fail', 0) == 0 and e.get('up') == 1
              and e.get('unavailable') == 'source_port' and e.get('stale') == 1 for e in ev.values())
          and not lines(r' is DOWN'), ev)
    # One port back: one slot, and both peers get turns through it.
    given = HOLD.give(1)
    wait(lambda: lines(r'control: cell ctl ipv4 holds 1 of 2 check slots'), 2, 'one slot acquired')
    a1, b1 = len(A.probes), len(B.probes)
    run_for(1.5)
    m = scrape()
    ctl = control_of(m)
    check('partial: one slot acquired, the other still unavailable',
          ctl['slots'].get('acquired') == 1 and ctl.get('unavailable') == 'source_port', ctl)
    check('partial: each peer is checked through the one slot (peer witness)', len(A.probes) > a1 and len(B.probes) > b1,
          [len(A.probes) - a1, len(B.probes) - b1])
    check('partial: both peers received checks through the one slot (peer witness)',
          len(A.probes) - a1 >= 3 and len(B.probes) - b1 >= 3, [len(A.probes) - a1, len(B.probes) - b1])
    held = held_ports(1)
    check('partial (OS): zl4 holds the returned port itself', [p for p, _ in held] == given, {'given': given, 'zl4': held})
    HOLD.give()
    wait(lambda: lines(r'control: cell ctl ipv4 holds 2 of 2 check slots'), 2, 'both slots acquired')
    run_for(.6)
    m = scrape()
    ctl = control_of(m)
    check('restored: 2 of 2 acquired, nothing unavailable, ledger balanced',
          ctl['slots'].get('acquired') == SLOTS and ctl.get('unavailable') == 'none'
          and ctl['granted'] - ctl['returned'] == ctl['slots'].get('in_use'), ctl)
    for k in 'AB':
        e = evidence_of(m, k)
        check(f'restored: {k} up with a fresh pass', e.get('up') == 1 and e.get('result') == 'pass'
              and e.get('stale') == 0, e)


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
            if SCENARIO == 'shortfall' and FUNDED:
                scenario_shortfall()
            elif SCENARIO == 'saturate':
                scenario_saturate()
            else:
                check('shortfall needs a funded cell', False)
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
        Path(os.environ['RUN_DIR'], f'{SCENARIO}-{ORDER}-{RANGE}-{MODE}.zl4.log').write_text(text)
    check('proxy exited 0 on SIGTERM', exit_code == 0, exit_code)
    if FUNDED and exit_code == 0:
        tail = text[stop_mark:]
        led = re.findall(r'control: cell ctl ipv4 returned (\d+) of (\d+) check slots at stop; granted=(\d+) returned=(\d+)', tail)
        check('stop: every slot returned and closed, granted == returned', len(led) == 1
              and led[0][0] == led[0][1] and led[0][2] == led[0][3], led)
    check('stop: within 2 s', stop_ms <= 2000, stop_ms)
    row = dict(scenario=SCENARIO, order=ORDER, range=RANGE, mode=MODE, ports=[LO, HI],
               kernel=os.uname().release, boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
               sha256=hashlib.sha256(EXE.read_bytes()).hexdigest(),
               driver=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
               version_line=text.splitlines()[0] if text else '',
               ok=all(c['ok'] for c in checks), failed=[c['check'] for c in checks if not c['ok']],
               checks=checks, marks=marks, probes={k: len(p.probes) for k, p in peers.items()},
               control=[s for s in text.splitlines() if 'control:' in s or 'min_checks' in s],
               transitions=[s for s in text.splitlines() if re.search(r' is (UP|DOWN)|not issued|stale|fresh again|error|refused', s)])
    print(json.dumps(row, default=repr))
    sys.exit(0 if row['ok'] else 1)


main()
