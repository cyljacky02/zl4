"""Process / Wire acceptance for #169: what the last health check tested, and when.

Runs the real zl4 binary, unprivileged, in a fresh network namespace made by
`run-health-evidence.sh`. Backends are real sockets on loopback. Their own
accept counts are the independent witness for whether a probe left this host;
zl4's metrics and log are compared against them, not trusted on their own.

    python3 -IuB health_evidence.py <scenario> <zl4> [order]

Scenarios:
  evidence     responding A, silent B (DOWN), responding C; every source port
               towards B and C is held (unissuable probes): no false DOWN for
               C, no false UP for B, stale false up to the documented bound
               and true past it. Then release, rise, fall, fail-open and
               recovery with no local pressure, each threshold counted
               against the backend's own receipts.
  descriptors  the process runs out of descriptors (a real RLIMIT_NOFILE);
               the checker cannot open a socket.
               In these two zl4 has no check slot (no_check_slot.py): on the
               slot it would issue the checks all the same, which is
               control_capacity.py's subject.
  sendres      connect() returns ENOBUFS (send resources), injected at the
               syscall boundary by a seccomp user-notification supervisor
               (emulated; the shortages of ports and descriptors are real).
  denied       connect() returns EPERM, then EACCES, as a local policy
               (seccomp, an LSM, a netfilter OUTPUT rule, a `prohibit`
               route) answers it, injected the same way: unknown, reason
               `denied`, never a vote against the backend.

Every scenario also requires exactly the documented health series for the
configured servers, before and after the outcomes changed. The rules are in
health_judge.py, whose --selftest shows each of them failing.

FAULT=<name> (one of FAULTS) misconfigures the run or releases its pressure:
a negative control that must fail, on the checks FAULTS names.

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

sys.path.insert(0, str(Path(__file__).resolve().parent))
import health_judge as hj  # noqa: E402  the rules, shown to fail offline
import no_check_slot  # noqa: E402
import wire_verdict as wv  # noqa: E402  strict /metrics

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
TICK = 50  # the checker's longest sleep, ms: how late it can log staleness
# Negative controls on the unmodified binary: what is changed, and the checks
# that must then fail.
FAULTS = {
    'fall_1': 'health_fall 1 configured, 2 expected: both `fall:` thresholds',
    'fall_3': 'health_fall 3 configured, 2 expected: both `fall:` thresholds',
    'rise_1': 'health_rise 1 configured, 2 expected: the `rise:` and `recovery:` thresholds',
    'interval_275': 'health_interval 275 ms configured, so a 650 ms bound where 600 is expected: `stale:` for C',
    'b_unheld': "B's source ports are released as the window opens: B's turns are not all unknown",
    'b_answers': "B's source ports are released as the window opens and B answers: B comes UP",
}
FAULT = os.environ.get('FAULT') or None
assert FAULT is None or (FAULT in FAULTS and SCENARIO == 'evidence'), FAULT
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
    SYNs are dropped, and counted by the listening socket. `closed`: nothing
    listens, so connects are refused."""

    def __init__(self, name):
        self.name, self.port = name, PORT[name]
        self.lsock, self.mode = None, 'closed'
        self.conns = {}  # sock -> [peer_port, got_data, accepted]
        self.probes = []  # (accepted, peer_port) of probe connections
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
        """From here on every SYN is dropped. A responsive backend keeps its
        listening socket, so no connect is refused on the way. Proves the
        silence: the last filler's SYN is not answered; that filler is closed
        before it would send another."""
        if self.mode == 'responsive':
            self.dropped0 = hj.listener_drops(self.lsock)
            self.lsock.listen(0)
        else:
            self.close()
            self.lsock, self.dropped0 = self.listen(0), 0
        self.mode = 'silent'
        for _ in range(8):
            c = socket.socket()
            c.setblocking(False)
            c.connect_ex((ADDR, self.port))
            _, w, _ = select.select([], [c], [], .2)
            if not w:
                linger0(c)
                c.close()
                self.dropped0 += 1  # the harness's own SYN
                return True
            self.fill.append(c)
        return False

    def syns(self):
        """SYNs from others that reached this silent backend since it went
        silent, by its own listening socket's count."""
        return hj.listener_drops(self.lsock) - self.dropped0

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
            self.conns[c] = [peer[1], False, time.monotonic()]
            return
        try:
            data = s.recv(4096)
        except (ConnectionResetError, BlockingIOError):
            data = b''
        port, got, accepted = self.conns[s]
        if data:
            self.conns[s][1] = True
            self.tags.append(data)
            try:
                s.sendall(data)
            except OSError:
                pass
            return
        del self.conns[s]
        # A reset, not a FIN: the probe's side, which closed first, then keeps
        # no TIME_WAIT. Its source port is free at once for the harness to
        # hold, instead of free again for zl4 at some later moment (on
        # loopback, tcp_tw_reuse: 1 s on Linux 6.18, up to 2 s before).
        linger0(s)
        s.close()
        if not got and port not in self.exclude:
            self.probes.append((accepted, port))

    def catch_up(self):
        """Everything that has reached this backend, read to its end."""
        while now := select.select(self.sockets(), [], [], 0)[0]:
            for s in now:
                self.ready(s)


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
    """Every series on /metrics as (name, labels, value), read strictly: an
    incomplete answer, a malformed line or a repeated series raises."""
    with socket.create_connection((ADDR, STATS), 2) as c:
        c.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
        c.settimeout(2)
        raw = b''
        while True:
            d = c.recv(65536)
            if not d:
                break
            raw += d
    return [(name, dict(labels), int(v)) for (name, labels), v in wv.samples(wv.document(raw)).items()]


def series_check(when, series):
    """Exactly the documented health series for the configured servers; the
    series judged are kept in RUN_DIR."""
    lst = f'tcp/{ADDR}:{LISTEN}'
    if os.environ.get('RUN_DIR'):
        Path(os.environ['RUN_DIR'], f'{SCENARIO}-{ORDER}.series-{when.replace(" ", "_")}.json').write_text(json.dumps(series))
    problems = hj.series_problems(series, [(lst, [(addr(k), addr(k)) for k in ORDER])])
    check(f'series: exactly the documented set for {len(ORDER)} configured servers, {when}', not problems,
          problems or sum(1 for n, lab, _ in series if hj.is_health_series(n, lab)))


class Sampler:
    """Scrapes /metrics about every 10 ms while the harness waits: each
    server's up, age and stale from one document, and when it was read."""

    def __init__(self):
        self.t, self.rows, self.problems, self.n = 0, {k: [] for k in ORDER}, [], 0

    def __call__(self):
        if time.monotonic() - self.t < .01:
            return
        t0 = time.monotonic()
        m = scrape()
        self.t = t1 = time.monotonic()
        self.n += 1
        for k in ORDER:
            e = evidence_of(m, k)
            self.rows[k].append((t0, t1, e.get('age_ms'), e.get('stale'), e.get('up')))

    def ages(self, k):
        """(t0, t1, age_ms, stale); a sample without either fails the row."""
        return [(t0, t1, -1 if a is None else a, s) for t0, t1, a, s, _ in self.rows[k]]

    def near(self, k):
        """The samples next to the bound, for the row; all go to RUN_DIR."""
        return dict(samples=self.n, near_bound=[(a, s) for _, _, a, s in self.ages(k) if abs(a - BOUND) <= 60])

    def save(self, **extra):
        if os.environ.get('RUN_DIR'):
            Path(os.environ['RUN_DIR'], f'{SCENARIO}-{ORDER}.samples.json').write_text(json.dumps(dict(
                bound=BOUND, rows=self.rows, receipts={k: [t for t, _ in p.probes] for k, p in peers.items()}, **extra)))


def stale_logged_at_bound(k):
    """The log's own staleness line for `k`: one, past the bound, no later
    than the checker's next looks (two ticks and the clock's coarseness)."""
    stale = lines(rf'backend {addr(k)} health evidence is stale')
    ages = [int(x) for x in re.findall(r'(\d+) ms ago', ''.join(stale))]
    check(f'stale: the log says {k} went stale once, and past the bound',
          len(stale) == 1 and len(ages) == 1 and ages[0] > BOUND, stale)
    return check(f'stale: the log says {k} went stale once, just past the bound',
                 len(stale) == 1 and len(ages) == 1 and BOUND < ages[0] <= BOUND + 2 * TICK + 20, stale)


def named_stale(k, problems):
    """Of `hj.stale_problems`, all but whether a scrape came near enough to the
    bound: that is this driver's pace, and says nothing of zl4."""
    wrong = [p for p in problems if not p.startswith('no sample within')]
    return check(f'stale: {k} is called stale exactly when its age is past the bound, and its age is the backend\'s', not wrong, wrong)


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
    interval = 275 if FAULT == 'interval_275' else INTERVAL
    fall, rise = {'fall_1': 1, 'fall_3': 3}.get(FAULT, FALL), 1 if FAULT == 'rise_1' else RISE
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
 health_interval {interval}ms
 health_timeout {TIMEOUT}ms
 health_fall {fall}
 health_rise {rise}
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

def settle(slot=1):
    """B silent and DOWN, A and C answered at least twice; and whether there is
    a check slot."""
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
    held = [v for n, _, v in m if n == 'zl4_health_slot_held']
    check('precondition: ' + ('the check slot is held' if slot else 'there is no check slot'), held == [slot], held)
    series_check('before the outcomes change', m)
    return m


def hold_all_ports(names, also):
    """Hold every automatic source port towards each named backend: until the
    harness itself has all of them, so there is none that only looks taken
    and comes back to zl4 later. {name: held sockets}, and the ports of each
    that the harness does not have."""
    held, end = {k: [] for k in names}, time.monotonic() + 10
    missing = lambda k: sorted(set(range(LO, HI + 1)) - {
        c.getsockname()[1] for c in held[k] + peers[k].fill})
    while any(missing(k) for k in names) and time.monotonic() < end:
        for k in names:
            grab(k, held[k])
        run_for(.002, also)
    return held, {k: missing(k) for k in names}


def grab(k, held):
    """One harness connect towards `k` from an automatic port, kept if the
    kernel gives it one: connect's errno."""
    c = socket.socket()
    c.setblocking(False)
    rc = c.connect_ex((ADDR, PORT[k]))
    if rc in (0, errno.EINPROGRESS):
        held.append(c)
        if peers[k].mode == 'responsive':
            # The port may be one a check of zl4's has just left, that the
            # backend has yet to read the end of: that one is zl4's still.
            peers[k].catch_up()
            peers[k].exclude.add(c.getsockname()[1])
    else:
        c.close()
    return rc


def release(socks):
    for c in socks:
        linger0(c)
        c.close()
    socks.clear()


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
    settle(slot=0)
    # --- no probe can reach C (responding) or B (silent, DOWN) from here ---
    sample = Sampler()
    held, missing = hold_all_ports('BC', sample)
    probe_a = socket.socket()
    reach_a = probe_a.connect_ex((ADDR, PORT['A'])) in (0, errno.EINPROGRESS)
    linger0(probe_a)
    probe_a.close()
    refused = {k: errno.errorcode.get(grab(k, held[k])) for k in held}
    check('precondition: every source port towards B and C held by the harness, A still reachable',
          not any(missing.values()) and set(refused.values()) == {'EADDRNOTAVAIL'} and reach_a,
          {'missing': missing, 'next_connect': refused, 'width': HI - LO + 1,
           'held': {k: len(v) + len(peers[k].fill) for k, v in held.items()}})
    if FAULT in ('b_unheld', 'b_answers'):
        release(held['B'])
        if FAULT == 'b_answers':
            B.respond()
    b_before = evidence_of(scrape(), 'B')
    up_from = len(sample.rows['B'])
    t0, c_before, a_before = time.monotonic(), len(C.probes), len(A.probes)
    log_t0 = len(log())
    regrabbed = []

    def keep_holding(state={'t': 0}):
        # Keeps the precondition through the window: a tuple that becomes
        # reusable is taken by the harness, not left for the next probe.
        if time.monotonic() - state['t'] < .005:
            return
        state['t'] = time.monotonic()
        for k in 'BC':
            if (k == 'C' or FAULT is None) and grab(k, held[k]) in (0, errno.EINPROGRESS):
                regrabbed.append((k, round((time.monotonic() - t0) * 1000)))

    def during():
        keep_holding()
        sample()
    run_for(1.0, during)
    echoes = [exchange(i, f'during-{i}'.encode()) for i in range(6)]
    run_for(max(0, 2.2 - (time.monotonic() - t0)), during)
    m1 = scrape()
    ec, ea, eb = evidence_of(m1, 'C'), evidence_of(m1, 'A'), evidence_of(m1, 'B')
    check('unissuable: C received no probe (peer witness)', len(C.probes) == c_before,
          {'probes': len(C.probes) - c_before, 'ports': [p for _, p in C.probes[c_before:]],
           'regrabbed_ms': regrabbed, 'not_held_end': tuples_to(PORT['C'], {c.getsockname()[1] for c in held['C']})})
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
    b_ups = [u for *_, u in sample.rows['B'][up_from:]]
    end_errno = grab('B', held['B'])
    check('unissuable: every source port towards B and C stayed held through the window',
          end_errno == errno.EADDRNOTAVAIL and not regrabbed,
          {'next_connect_to_B': errno.errorcode.get(end_errno, end_errno), 'came_free': regrabbed})
    b_problems = hj.held_down_problems(b_before, eb, b_ups)
    check('unissuable: DOWN, silent B stays DOWN in every scrape, its turns all unknown: no pass, no new fail',
          not b_problems and eb.get('stale') == 1, b_problems or {'samples': len(b_ups), 'before': b_before, 'after': eb})
    c_problems = hj.stale_problems(sample.ages('C'), BOUND, [t for t, _ in C.probes])
    named_stale('C', c_problems)
    check(f'stale: C (not issued) is stale past {BOUND} ms and not before, by the age and by C\'s last receipt',
          not c_problems, c_problems or sample.near('C'))
    a_problems = hj.never_stale_problems(sample.ages('A'), BOUND)
    wrong = [(a, s) for _, _, a, s in sample.ages('A') if s != int(a > BOUND)]
    check('stale: A is called stale exactly when its age is past the bound', not wrong, wrong[:4])
    check('stale: A (still issued) is never stale in the same scrapes', not a_problems,
          a_problems or {'samples': sample.n, 'max_age_ms': max(a for _, _, a, _ in sample.ages('A'))})
    series_check('while B and C cannot be checked', m1)
    sample.save(b_before=b_before, b_after=eb, up_from=up_from)
    check('unissuable: A fresh pass, B fail and still DOWN (no false UP)',
          ea.get('result') == 'pass' and ea.get('stale') == 0 and eb.get('result') == 'fail'
          and eb.get('up') == 0 and not lines(rf'backend {addr("B")} is UP'), [ea, eb])
    check('unissuable: data path answered every client exactly, all at A',
          all(echoes) and sum(t.startswith(b'during-') for t in A.tags) == 6
          and not any(t.startswith(b'during-') for t in C.tags), echoes)
    # --- release ------------------------------------------------------------
    for k in held:
        release(held[k])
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
    # The control for B: the same silent backend, its checks issued again.
    wait(lambda: evidence_of(scrape(), 'B')['checks'].get('fail', 0) > eb['checks'].get('fail', 0), 2, 'B checked after release')
    eb = evidence_of(scrape(), 'B')
    check('released: B is checked again: a fresh fail, still DOWN',
          eb.get('up') == 0 and eb.get('result') == 'fail' and eb.get('stale') == 0 and eb.get('unavailable') == 'none'
          and not lines(rf'backend {addr("B")} is UP'), eb)
    # --- rise, fall, fail-open, recovery with no local pressure -------------
    passes0 = eb['checks'].get('pass')
    b0 = len(B.probes)
    B.respond()
    wait(lambda: lines(rf'backend {addr("B")} is UP'), 3, 'B UP')
    # zl4 logs UP when the handshake completes; B sees that probe's end a
    # moment later. The next probe is an interval away.
    run_for(INTERVAL / 2500)
    check(f'rise: B UP after exactly {RISE} answered probes (peer witness)',
          len(B.probes) - b0 == RISE, len(B.probes) - b0)
    m = scrape()
    eb = evidence_of(m, 'B')
    check('rise: B up with a fresh pass', eb.get('up') == 1 and eb.get('result') == 'pass', eb)
    off = hj.not_exactly(RISE, answered_at_B=len(B.probes) - b0, passes=eb['checks'].get('pass', -99) - passes0)
    check(f'rise: B took exactly {RISE} passes, as B answered', not off, off)
    # A refuses: the namespace's kernel counts each refused connect, and
    # nothing else in it is refused meanwhile (B and C answer).
    fails0, c0 = evidence_of(m, 'A')['checks'].get('fail'), len(C.probes)
    snmp = lambda: hj.tcp_counters(Path('/proc/net/snmp').read_text())
    r0 = snmp()
    A.close()
    wait(lambda: lines(rf'backend {addr("A")} is DOWN'), 3, 'A DOWN')
    r1 = snmp()
    ea = evidence_of(scrape(), 'A')
    fell = dict(refused_connects=r1['AttemptFails'] - r0['AttemptFails'], fails=ea['checks'].get('fail', -99) - fails0)
    check(f'fall: A DOWN after exactly {FALL} refused checks (kernel count)', not hj.not_exactly(FALL, **fell),
          dict(fell, c_rounds=len(C.probes) - c0))
    check('fall: A down, last result fail, fresh', ea.get('up') == 0 and ea.get('result') == 'fail'
          and ea.get('stale') == 0, ea)
    check('fail-open: not yet', fail_open(scrape()) == 0 and not lines('failing open'))
    # C goes silent: its own listening socket counts every check it receives.
    fails0 = evidence_of(scrape(), 'C')['checks'].get('fail')
    check('precondition: C is silent (an unanswered SYN)', C.silence())
    wait(lambda: lines(rf'backend {addr("C")} is DOWN'), 3, 'C DOWN')
    fell = dict(syns_at_C=C.syns(), fails=evidence_of(scrape(), 'C')['checks'].get('fail', -99) - fails0)
    check(f'fall: C DOWN after exactly {FALL} unanswered checks (C\'s receipts)', not hj.not_exactly(FALL, **fell), fell)
    downs = len(lines(rf'backend {addr("B")} is DOWN'))
    B.close()
    wait(lambda: len(lines(rf'backend {addr("B")} is DOWN')) > downs, 3, 'B DOWN')
    wait(lambda: lines('failing open'), 1, 'fail-open logged')
    check('fail-open: logged once, gauge 1', len(lines('failing open')) == 1 and fail_open(scrape()) == 1,
          lines('failing open'))
    a0 = len(A.probes)
    A.respond()
    wait(lambda: len(lines(rf'backend {addr("A")} is UP')) >= 1, 3, 'A UP')
    run_for(INTERVAL / 2500)
    check(f'recovery: A UP after exactly {RISE} answered probes (peer witness)', len(A.probes) - a0 == RISE, len(A.probes) - a0)
    wait(lambda: lines('fail-open ended'), 1, 'fail-open end logged')
    check('recovery: fail-open ended, gauge 0', len(lines('fail-open ended')) == 1 and fail_open(scrape()) == 0)
    check('recovery: a client gets its exact echo from A', exchange(10, b'after') == b'after' and b'after' in A.tags)
    series_check('after every outcome', scrape())


def scenario_descriptors(proc):
    global udp_echo
    A = peers['A']
    settle(slot=0)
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
        stale_logged_at_bound(k)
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
    series_check('after every outcome', m)


def scenario_sendres(inj):
    A, B = peers['A'], peers['B']
    settle()
    a0 = len(A.probes)
    inj.on = True
    n0 = inj.injected
    sample = Sampler()
    run_for(2.2, sample)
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
    for k, receipts in (('A', [t for t, _ in A.probes]), ('B', None)):
        problems = hj.stale_problems(sample.ages(k), BOUND, receipts)
        named_stale(k, problems)
        check(f'stale: {k} (not issued) is stale past {BOUND} ms and not before', not problems, problems or sample.near(k))
        stale_logged_at_bound(k)
    check('sendres: B DOWN in every scrape', sample.rows['B'] and all(u == 0 for *_, u in sample.rows['B']), sample.n)
    series_check('while no check can be issued', m)
    sample.save()
    wait(lambda: len(A.probes) > a0, 2, 'A probed after relief')
    run_for(.05)
    m = scrape()
    series_check('after every outcome', m)
    ea = evidence_of(m, 'A')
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
    else:
        none, limits = no_check_slot.NoCheckSlot(), preexec
        preexec = lambda: (limits and limits(), none.preexec())
    exit_code, err = None, None
    with tempfile.TemporaryDirectory(dir=os.environ.get('RUN_DIR')) as td:
        cfg, log_path = Path(td) / 'cfg', Path(td) / 'log'
        cfg.write_text(config(extra))
        with log_path.open('w') as out:
            p = sp.Popen([EXE, '-c', cfg], stdout=out, stderr=out, preexec_fn=preexec)
        try:
            (inj or none).start()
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
            else:
                none.stop()
            text = log()
    if os.environ.get('RUN_DIR'):
        Path(os.environ['RUN_DIR'], f'{SCENARIO}-{sys.argv[3] if len(sys.argv) > 3 else ORDER}.zl4.log').write_text(text)
    check('proxy exited 0 on SIGTERM', exit_code == 0, exit_code)
    row = dict(scenario=SCENARIO, order=ORDER, fault=FAULT and dict(name=FAULT, expect=FAULTS[FAULT]), kernel=os.uname().release,
               boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
               sha256=hashlib.sha256(EXE.read_bytes()).hexdigest(), version_line=text.splitlines()[0] if text else '',
               ok=all(c['ok'] for c in checks), failed=[c['check'] for c in checks if not c['ok']],
               checks=checks, probes={k: len(p.probes) for k, p in peers.items()},
               transitions=[s for s in text.splitlines() if re.search(r' is (UP|DOWN)|fail-open|failing open|not issued|stale|fresh again', s)])
    print(json.dumps(row, default=repr))
    sys.exit(0 if row['ok'] else 1)


main()
