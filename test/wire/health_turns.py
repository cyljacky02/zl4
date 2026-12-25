"""Process / Wire acceptance for #170: every due backend gets a bounded turn.

Runs the real zl4 binary, unprivileged, in a fresh network namespace made by
`run-health-turns.sh`. Backends are real loopback sockets. A responsive
backend's own accepts are the witness for a probe (a connection that ends
with no data) and for how long the prober kept it; zl4's /metrics and log are
compared against them, not trusted on their own.

    python3 -IuB health_turns.py <scenario> <zl4> <servers> [listeners]

Scenarios (`servers` is `fwd` or `rev`, the declaration order of the busy
listener's backends; `listeners` is `BQ` or `QB`, which listener is declared
first):

  many    a busy listener with 400 backends, 320 of them silent (a full accept
          queue drops the SYN) and 80 responsive, including the 257th; a quiet
          listener with one responsive backend and a short interval. Every
          responsive backend must be probed within the declared bound on every
          sweep, and so must every silent one, each by its own listening
          socket's count of dropped SYNs (no total over them can hide one
          that is starved); the quiet listener must keep its cadence, and a
          settled probe must be released at once.
  scarce  one listener, three silent and three responsive backends, and one
          free descriptor (RLIMIT_NOFILE lowered on the running process), and
          no check slot, which would be a second (no_check_slot.py). No
          backend may be starved by its position; turns that run late are
          counted; nothing the prober did not see is reported.
  late    a real TCP handshake finishes only after timeout while the proxy
          is paused. A new, timely handshake must still restore health.
  cutoff  stop while polling a silent probe, before its last tick elapses.
  paused  the converse of `late`: the handshake finishes in time, but the
          proxy is paused until after the deadline. A late look is this
          host's delay, not the backend's: it must be a pass, aged from the
          handshake, and no DOWN.
  greeting  as `paused`, but the backend sends a banner after the deadline,
          before the proxy resumes. The kernel's last-ACK time is then the
          banner's, so the late look cannot date the handshake: the check
          must be an unknown that names the missed deadline, never a fail
          or a DOWN, and it must not freshen the backend's result.
  stop    a busy listener whose silent probes are waiting on a 3 s timeout,
          with or without (`B`) a quiet listener; SIGTERM must end the sweep
          at once, with no probe started after zl4 says it is shutting down.
          Without the quiet listener nothing else is due to wake the checker.

The rules on the silent backends' turns are in health_judge.py, whose
--selftest shows each of them failing. FAULT=starve_one is a negative control
(`many` only): zl4 is configured with a spare silent backend in place of the
last silent one, so that one never gets a turn while the total of dropped
SYNs is unchanged; the row must fail, on both `turns: every silent` checks.

Prints one JSON row and exits 1 if any check failed. A missing metric, a
timeout or an unexpected exit is a failed check, never a skip.
"""
import hashlib
import json
import math
import os
from pathlib import Path
import re
import resource
import selectors
import signal
import socket
import struct
import subprocess as sp
import sys
import tempfile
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
SERVERS = sys.argv[3] if len(sys.argv) > 3 else 'fwd'
LISTENERS = sys.argv[4] if len(sys.argv) > 4 else 'BQ'
assert SCENARIO in ('many', 'scarce', 'stop', 'late', 'cutoff', 'paused', 'greeting') and SERVERS in ('fwd', 'rev') and LISTENERS in ('BQ', 'QB', 'B')
assert LISTENERS != 'B' or SCENARIO == 'stop'
FAULT = os.environ.get('FAULT') or None
assert FAULT is None or (FAULT, SCENARIO) == ('starve_one', 'many'), FAULT
ADDR = '127.0.0.1'
BUSY, QUIET, STATS = 61000, 61001, 61004
BASE, QPORT, FILL = 50000, 51000, 20000
# The prober's concurrency, unchanged from main: at most 256 checks in flight.
SLOTS = 256
TICK = 50  # the checker's longest sleep, ms
resource.setrlimit(resource.RLIMIT_NOFILE, (65536, resource.getrlimit(resource.RLIMIT_NOFILE)[1]))

checks = []
sel = selectors.DefaultSelector()
log_path = None
_fill_port = [FILL]


def check(name, ok, detail=None):
    checks.append({'check': name, 'ok': bool(ok), 'detail': detail})
    return bool(ok)


def now():
    return time.monotonic()


def linger0(s):
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))


def explicit_client():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ADDR, _fill_port[0]))
    _fill_port[0] += 1
    s.setblocking(False)
    return s


class Responsive:
    """Accepts, counts every connection that ends without data as a probe,
    with the time it was accepted and the time the prober closed it."""

    def __init__(self, port):
        self.port = port
        self.lsock = socket.socket()
        self.lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.lsock.bind((ADDR, port))
        self.lsock.listen(1024)
        self.lsock.setblocking(False)
        sel.register(self.lsock, selectors.EVENT_READ, self)
        self.conns = {}
        self.probes = []  # (accepted, closed)
        self.accepts = []  # every accepted connection, closed or not

    def ready(self, s):
        if s is self.lsock:
            while True:
                try:
                    c, _ = s.accept()
                except BlockingIOError:
                    return
                c.setblocking(False)
                self.conns[c] = [now(), False]
                self.accepts.append(now())
                sel.register(c, selectors.EVENT_READ, self)
        try:
            data = s.recv(4096)
        except BlockingIOError:
            return
        except ConnectionResetError:
            data = b''
        if data:
            self.conns[s][1] = True
            return
        t, got = self.conns.pop(s)
        sel.unregister(s)
        s.close()
        if not got:
            self.probes.append((t, now()))

    def close(self):
        sel.unregister(self.lsock)
        self.lsock.close()
        for c in list(self.conns):
            sel.unregister(c)
            c.close()
        self.conns = {}


class Silent:
    """A listener whose accept queue is full, so the kernel drops every SYN:
    a probe towards it waits for its whole timeout. The verifying connect
    proves the drop and is closed again, so no harness SYN is retransmitted.
    `turns` is when each later SYN was seen dropped, by this socket's own
    count: this backend's receipts."""

    def __init__(self, port):
        self.port = port
        self.lsock = socket.socket()
        self.lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.lsock.bind((ADDR, port))
        self.lsock.listen(0)
        self.filler = explicit_client()
        self.filler.connect_ex((ADDR, port))
        self.verifier = None
        self.seen, self.turns = None, []

    def start_verify(self):
        self.verifier = explicit_client()
        self.verifier.connect_ex((ADDR, self.port))

    def verified(self):
        """True if the filler is queued and the verifier's SYN went unanswered."""
        v, self.verifier = self.verifier, None
        connected = v.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0 and _peer(v)
        linger0(v)
        v.close()
        self.seen = self.syns()
        return _peer(self.filler) and not connected

    def syns(self):
        return hj.listener_drops(self.lsock)

    def look(self):
        """Dates the SYNs dropped since the last look."""
        n = self.syns()
        self.turns += [now()] * (n - self.seen)
        self.seen = n

    def close(self):
        linger0(self.filler)
        self.filler.close()
        self.lsock.close()


def _peer(s):
    try:
        s.getpeername()
        return True
    except OSError:
        return False


def answered(s):
    """Whether the connect of `s` is answered, within 20 ms."""
    end = now() + .02
    while not _peer(s) and now() < end:
        time.sleep(.001)
    return _peer(s)


def step(t=.002):
    for key, _ in sel.select(t):
        key.data.ready(key.fileobj)


def run_for(seconds, also=None):
    end = now() + seconds
    while now() < end:
        step()
        if also:
            also()


def log():
    return log_path.read_text(errors='replace')


def lines(pattern):
    return [s for s in log().splitlines() if re.search(pattern, s)]


def wait(cond, bound, what):
    end = now() + bound
    while not cond():
        if now() > end:
            check('wait: ' + what, False, log()[-1500:])
            raise TimeoutError(what)
        step()


def listen_drops():
    """The namespace's TcpExt ListenDrops: SYNs a full accept queue dropped."""
    t = Path('/proc/net/netstat').read_text().splitlines()
    for a, b in zip(t[::2], t[1::2]):
        if a.startswith('TcpExt:'):
            return dict(zip(a.split()[1:], map(int, b.split()[1:])))['ListenDrops']
    raise KeyError('ListenDrops')


def scrape():
    """Every series on /metrics as (name, labels, value), read strictly: an
    incomplete answer, a malformed line or a repeated series raises."""
    with socket.create_connection((ADDR, STATS), 2) as c:
        c.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
        c.settimeout(2)
        raw = b''
        while True:
            d = c.recv(1 << 20)
            if not d:
                break
            raw += d
    return [(name, dict(labels), int(v)) for (name, labels), v in wv.samples(wv.document(raw)).items()]


def look_at(silent):
    """While waiting: every silent backend's receipts, about every 20 ms."""
    state = {'t': 0}

    def look():
        if now() - state['t'] > .02:
            state['t'] = now()
            for p in silent.values():
                p.look()
    return look


def series(m, name, listener, server=None, **want):
    """Value of one series for a listener port (and server index), or None."""
    lst = f'tcp/{ADDR}:{listener}'
    for n, lab, v in m:
        if n != name or lab.get('listener') != lst:
            continue
        if server is not None and lab.get('server') != str(server):
            continue
        if all(lab.get(k) == w for k, w in want.items()):
            return v
    return None


def listener_block(port, servers, interval, timeout, fall=2, rise=2):
    body = ''.join(f' server {ADDR}:{p}\n' for p in servers)
    return f'''listen tcp {ADDR}:{port} {{
 balance round_robin
 health on
 health_interval {interval}ms
 health_timeout {timeout}ms
 health_fall {fall}
 health_rise {rise}
{body}}}
'''


def config(blocks):
    return f'''workers 1
affinity off
max_conns 512
buffers 256
buffer_size 4096
sq_entries 256
drain_timeout 500ms
stats {ADDR}:{STATS}
''' + ''.join(blocks)


def gaps(ts, start, end):
    """Largest interval without a probe in [start, end], edges included."""
    pts = [start] + sorted(t for t in ts if start <= t <= end) + [end]
    return max(b - a for a, b in zip(pts, pts[1:]))


def started():
    wait(lambda: 'health checker started' in log(), 5, 'health checker started')
    return now()


def declared_bound(n_targets, n_listeners, max_timeout):
    """README, "Health checking": a due check starts within
    ceil(N / (256 - H + 1)) x the longest health_timeout plus one checker
    tick. The bound is conditional: it assumes checks can be issued, the
    checker runs, and issuing and settling take next to no time. These rows
    meet those conditions (an idle guest, loopback peers, -j1 under the
    timing lock), so a breach here is the scheduler's, not the host's."""
    return math.ceil(n_targets / (SLOTS - n_listeners + 1)) * max_timeout + TICK


def make_peers(kinds, base):
    peers = []
    for i, k in enumerate(kinds):
        peers.append(Responsive(base + i) if k == 'R' else Silent(base + i))
    return peers


def verify_silent(peers):
    silent = [p for p in peers if isinstance(p, Silent)]
    for p in silent:
        p.start_verify()
    run_for(.3)
    bad = [p.port for p in silent if not p.verified()]
    return check(f'precondition: all {len(silent)} silent backends drop the SYN', not bad, bad[:10])


# --- many -----------------------------------------------------------------

def many_layout():
    # 400 backends; responsive where i % 10 is 3 or 6, so the 257th (index
    # 256) is responsive in both orders and the reversal is a different list.
    kinds = ['R' if i % 10 in (3, 6) else 'S' for i in range(400)]
    return kinds if SERVERS == 'fwd' else kinds[::-1]


def scenario_many():
    kinds = many_layout()
    B_INT, B_TO, Q_INT, Q_TO = 1000, 700, 200, 100
    peers = make_peers(kinds, BASE)
    q = Responsive(QPORT)
    ports = [p.port for p in peers]
    spare = []
    if FAULT == 'starve_one':
        spare = [Silent(BASE + len(kinds))]
        ports[max(i for i, k in enumerate(kinds) if k == 'S')] = spare[0].port
    verify_silent(peers + spare)
    silent = {i: p for i, p in enumerate(peers) if isinstance(p, Silent)}
    blocks = {'B': listener_block(BUSY, ports, B_INT, B_TO),
              'Q': listener_block(QUIET, [QPORT], Q_INT, Q_TO)}
    proc = launch(config([blocks[k] for k in LISTENERS]))
    bound = declared_bound(len(kinds) + 1, 2, max(B_TO, Q_TO))
    drops0 = listen_drops()
    t0 = started()
    W = 4.5
    run_for(W, look_at(silent))
    t1 = now()
    drops = listen_drops() - drops0
    resp = [(i, p) for i, p in enumerate(peers) if isinstance(p, Responsive)]
    slack = .15
    first = {i: min((a for a, _ in p.probes), default=None) for i, p in resp}
    late_first = {i: (None if f is None else round((f - t0) * 1000)) for i, f in first.items()
                  if f is None or f - t0 > bound / 1000 + slack}
    check(f'turns: every responsive busy backend probed within the declared bound ({bound} ms)',
          not late_first, late_first)
    p256 = peers[256]
    check('turns: the 257th backend probed (peer witness), first probe ms after start',
          bool(p256.probes) and first[256] - t0 <= bound / 1000 + slack,
          round((first[256] - t0) * 1000) if p256.probes else None)
    never = [i for i, p in resp if not p.probes] + ['quiet'] * (not q.probes)
    check('turns: every responsive backend is probed, the quiet listener\'s too (peer witness)', not never, never)
    beyond = [i for i, _ in resp if i >= SLOTS]
    check('turns: every responsive backend past position 256 probed at least twice',
          all(len(peers[i].probes) >= 2 for i in beyond), {i: len(peers[i].probes) for i in beyond})
    worst = {i: round(gaps([a for a, _ in p.probes], t0, t1) * 1000) for i, p in resp}
    limit = B_INT + bound + slack * 1000
    check(f'sweeps: no responsive busy backend waits more than interval + bound ({limit:.0f} ms) for a probe',
          max(worst.values()) <= limit, {'max_gap_ms': max(worst.values()),
                                         'counts': sorted({len(p.probes) for _, p in resp})})
    qa = [a for a, _ in q.probes]
    qgap = round(gaps(qa, t0 + .05, t1) * 1000)
    check(f'quiet listener: probed on its {Q_INT} ms cadence while the busy one waits on {B_TO} ms timeouts',
          len(qa) >= int(W * 1000 / Q_INT * .75) and qgap <= Q_INT + TICK + 100, {'probes': len(qa), 'max_gap_ms': qgap})
    held = [round((c - a) * 1000) for _, p in resp for a, c in p.probes]
    qheld = [round((c - a) * 1000) for a, c in q.probes]
    check('release: a settled probe is closed at once (peer-observed hold <= 100 ms)',
          held and max(held) <= 100 and max(qheld) <= 100,
          {'busy_max_ms': max(held, default=None), 'quiet_max_ms': max(qheld, default=None)})
    n_silent = kinds.count('S')
    check(f'kernel witness: at least one SYN per silent backend dropped ({n_silent})', drops >= n_silent, drops)
    limit_first = bound + slack * 1000
    starved = hj.turn_problems({i: p.turns for i, p in silent.items()}, t0, t1, limit_first, limit)
    counts = sorted(len(p.turns) for p in silent.values())
    check(f'turns: every silent busy backend probed within the declared bound ({bound} ms) and on every sweep (its own dropped SYNs)',
          not starved, {'starved': dict(list(starved.items())[:10]), 'n_starved': len(starved)} if starved else
          {'backends': len(silent), 'syns_each': [counts[0], counts[-1]],
           'last_first_turn_ms': max(round((min(p.turns) - t0) * 1000) for p in silent.values())})
    before = {i: p.syns() for i, p in silent.items()}
    m = scrape()
    after = {i: p.syns() for i, p in silent.items()}
    # Less the verifying connect's own SYN.
    before, after = ({i: n - 1 for i, n in d.items()} for d in (before, after))
    sfails = {i: series(m, 'zl4_health_checks', BUSY, i, outcome='fail') for i in silent}
    off = hj.fail_count_problems(sfails, before, after)
    check('turns: every silent busy backend\'s fail count matches the SYNs its own listener dropped, at least one each',
          not off, dict(list(off.items())[:10]) or {'fails_each': [min(sfails.values()), max(sfails.values())]})
    fails = {i: series(m, 'zl4_health_checks', BUSY, i, outcome='fail') for i, _ in resp}
    passes = {i: series(m, 'zl4_health_checks', BUSY, i, outcome='pass') for i, _ in resp}
    check('metrics: responsive backends only pass, and at least the probes their peers saw',
          all(fails[i] == 0 and passes[i] is not None and passes[i] >= len(peers[i].probes) - 1 for i, _ in resp),
          {i: (passes[i], fails[i], len(peers[i].probes)) for i, _ in resp if not (fails[i] == 0 and passes[i] is not None and passes[i] >= len(peers[i].probes) - 1)})
    silent_res = [series(m, 'zl4_health_checks', BUSY, i, outcome='pass') for i, k in enumerate(kinds) if k == 'S']
    check('metrics: no silent backend has a pass', all(v == 0 for v in silent_res), sorted(set(map(str, silent_res))))
    wait_max = series(m, 'zl4_health_turn_wait_max_ms', BUSY)
    qwait = series(m, 'zl4_health_turn_wait_max_ms', QUIET)
    check('metrics: both listeners report their longest turn wait', wait_max is not None and qwait is not None, [wait_max, qwait])
    check(f'metrics: the busy listener reports its longest turn wait, within the bound',
          wait_max is not None and wait_max <= bound, wait_max)
    check('metrics: the quiet listener waited at most one tick for a turn', qwait is not None and qwait <= TICK + 20, qwait)
    check('log: no responsive backend logged DOWN',
          not any(lines(rf'backend {ADDR}:{p.port} is DOWN') for _, p in resp) and
          not lines(rf'backend {ADDR}:{QPORT} is DOWN'))
    return proc


# --- scarce ---------------------------------------------------------------

def persistent_fds(pid, samples=6):
    s = None
    for _ in range(samples):
        cur = set(map(int, os.listdir(f'/proc/{pid}/fd')))
        s = cur if s is None else s & cur
        run_for(.02)
    return s


def one_free_limit(fds):
    lim = 0
    while lim - len([f for f in fds if f < lim]) < 1:
        lim += 1
    return lim


def scenario_scarce():
    kinds = ['S', 'S', 'S', 'R', 'R', 'R']
    if SERVERS == 'rev':
        kinds = kinds[::-1]
    INT, TO = 250, 200
    # Responsive while the descriptor table is measured, so that no probe
    # is in flight long enough to be mistaken for a persistent descriptor.
    peers = [Responsive(BASE + i) for i in range(len(kinds))]
    none = no_check_slot.NoCheckSlot()
    proc = launch(config([listener_block(BUSY, [p.port for p in peers], INT, TO)]), none.preexec)
    none.start()
    t0 = started()
    wait(lambda: all(len(p.probes) >= 2 for p in peers), 3, 'every backend probed twice unconstrained')
    check('precondition: there is no check slot', none.refused > 0 and lines('no check slot for ipv4: no source port'))
    fds = persistent_fds(proc.pid)
    lim = one_free_limit(fds)
    for i, k in enumerate(kinds):
        if k == 'S':
            # A check that comes first takes the filler's place in the queue.
            for _ in range(5):
                peers[i].close()
                peers[i] = Silent(BASE + i)
                if answered(peers[i].filler):
                    break
    verify_silent(peers)
    hard = resource.prlimit(proc.pid, resource.RLIMIT_NOFILE)[1]
    resource.prlimit(proc.pid, resource.RLIMIT_NOFILE, (lim, hard))
    # Probes started before the limit keep their descriptors until they
    # settle; measure only once every one of them has (interval + timeout).
    run_for((INT + TO + 100) / 1000)
    base = {i: len(p.probes) for i, p in enumerate(peers) if isinstance(p, Responsive)}
    silent = {i: p for i, p in enumerate(peers) if isinstance(p, Silent)}
    look = look_at(silent)
    for p in silent.values():
        p.look()
        p.turns.clear()
    ts = now()
    W = 4.0
    nfd_max = [0]

    def sample(state={'t': 0}):
        if now() - state['t'] > .005:
            state['t'] = now()
            nfd_max[0] = max(nfd_max[0], len(os.listdir(f'/proc/{proc.pid}/fd')))
        look()
    run_for(W, sample)
    te = now()
    check('precondition: one descriptor free for probes (sampled table never above persistent + 1)',
          nfd_max[0] == len(fds) + 1, {'limit': lim, 'persistent': len(fds), 'max_seen': nfd_max[0]})
    resp = {i: p for i, p in enumerate(peers) if isinstance(p, Responsive)}
    got = {i: len(p.probes) - base[i] for i, p in resp.items()}
    never = [i for i, v in got.items() if v < 1] + [i for i, p in silent.items() if not any(ts <= t <= te for t in p.turns)]
    check('rotation: every backend is probed during scarcity (its own witness)', not never, never)
    check('rotation: every responsive backend probed during scarcity (peer witness), whatever its position',
          all(v >= 3 for v in got.values()), got)
    worst = {i: round(gaps([a for a, _ in p.probes], ts, te) * 1000) for i, p in resp.items()}
    check('rotation: no responsive backend waits more than 1.2 s for a probe', max(worst.values()) <= 1200, worst)
    starved = hj.turn_problems({i: p.turns for i, p in silent.items()}, ts, te, 1200, 1200)
    check('rotation: no silent backend waits more than 1.2 s for a probe (its own dropped SYNs)', not starved,
          starved or {i: len(p.turns) for i, p in silent.items()})
    check('no invented result: no responsive backend logged DOWN',
          not any(lines(rf'backend {ADDR}:{p.port} is DOWN') for p in resp.values()))
    # Back to the original limit before scraping: the stats thread needs a
    # descriptor to accept. The age is compared with the peer's last probe.
    # Every probe that was waiting starts at once: let them settle and be
    # accepted, scrape, then let any probe the scrape overlapped be accepted.
    resource.prlimit(proc.pid, resource.RLIMIT_NOFILE, (hard, hard))
    run_for(.15)
    tm = now()
    m = scrape()
    tm1 = now()
    run_for(.05)

    def age_ok(age, p):
        # zl4 rendered somewhere in [tm, tm1]; a probe the peer accepted in
        # that window may or may not be in it.
        if age is None:
            return False
        last = max(a for a in p.accepts if a <= tm)
        during = [a for a in p.accepts if tm < a <= tm1 + .01]
        return abs(age - (tm - last) * 1000) <= 60 or (during and age <= 60 + (tm1 - tm) * 1000)
    ages = {i: (series(m, 'zl4_health_last_result_age_ms', BUSY, i),
                round((tm - max(a for a in p.accepts if a <= tm)) * 1000)) for i, p in resp.items()}
    check('age: every responsive backend\'s last-result age matches its peer\'s last probe (+-60 ms)',
          all(age_ok(series(m, 'zl4_health_last_result_age_ms', BUSY, i), p) for i, p in resp.items()), ages)
    fails = {i: series(m, 'zl4_health_checks', BUSY, i, outcome='fail') for i in resp}
    check('no invented result: responsive backends have no fail', all(v == 0 for v in fails.values()), fails)
    late = {i: series(m, 'zl4_health_late_turns', BUSY, i) for i in range(len(kinds))}
    check('missed rounds: late turns are counted while the descriptor is short',
          all(v is not None for v in late.values()) and sum(late.values()) > 0, late)
    wmax = series(m, 'zl4_health_turn_wait_max_ms', BUSY)
    check('missed rounds: the longest turn wait exceeds the interval', wmax is not None and wmax > INT, wmax)
    return proc


def scenario_late():
    # Leave the queue full until the deadline is in the past. A SYN retry
    # then succeeds while the process is stopped, so poll sees real readiness
    # on resume, not an emulated syscall result or just a delayed accept.
    p = Silent(BASE)
    verify_silent([p])
    initial = listen_drops()
    proc = launch(config([listener_block(BUSY, [BASE], 2000, 400, fall=1, rise=1)]))
    wait(lambda: listen_drops() > initial, 3, 'first SYN dropped')
    t0 = now()
    proc.send_signal(signal.SIGSTOP)
    try:
        wait(lambda: 'State:\tT' in Path(f'/proc/{proc.pid}/status').read_text(), .2, 'proxy paused')
        run_for(.55)
        syn = [s for s in Path('/proc/net/tcp').read_text().splitlines()[1:]
               if s.split()[2].endswith(f':{BASE:04X}') and s.split()[3] == '02']
        check('precondition: probe still SYN_SENT after 400 ms', len(syn) == 1, syn)
        p.lsock.settimeout(1.2)
        filler, _ = p.lsock.accept()
        filler.close()
        ms = round((now() - t0) * 1000)
        with p.lsock.accept()[0] as late:
            port = late.getpeername()[1]
            check('late handshake from that same probe before resume',
                  len(syn) == 1 and port == int(syn[0].split()[1].split(':')[1], 16) and ms > 400,
                  {'port': port, 'queue_open_ms': ms, 'accepted_ms': round((now() - t0) * 1000)})
            proc.send_signal(signal.SIGCONT)
            late.settimeout(.4)
            check('expired socket promptly closed', late.recv(1) == b'')
    finally:
        proc.send_signal(signal.SIGCONT)
    run_for(.08)
    def counts():
        m = scrape()
        return [series(m, 'zl4_health_checks', BUSY, 0, outcome=x) for x in ('fail', 'pass')]
    first = counts()
    check('late handshake cannot pass', first == [1, 0] and lines('is DOWN'), first)
    with p.lsock.accept()[0] as timely:
        timely.settimeout(.4)
        check('fresh handshake closes', timely.recv(1) == b'', round((now() - t0) * 1000))
    run_for(.08)
    second = counts()
    check('fresh handshake alone restores health', second == [1, 1] and lines('is UP'), second)
    return proc


def scenario_paused():
    # As in `late`, the first SYN is dropped and the proxy is stopped; but
    # the queue opens at once, so the SYN retry (about 1 s after the first)
    # completes the handshake well inside the 1.5 s timeout. The proxy stays
    # stopped past the deadline, so it first looks after it.
    TO = 1500
    p = Silent(BASE)
    verify_silent([p])
    initial = listen_drops()
    proc = launch(config([listener_block(BUSY, [BASE], 5000, TO, fall=1, rise=1)]))
    wait(lambda: listen_drops() > initial, 3, 'first SYN dropped')
    t0 = now()
    proc.send_signal(signal.SIGSTOP)
    try:
        wait(lambda: 'State:\tT' in Path(f'/proc/{proc.pid}/status').read_text(), .2, 'proxy paused')
        syn = [s for s in Path('/proc/net/tcp').read_text().splitlines()[1:]
               if s.split()[2].endswith(f':{BASE:04X}') and s.split()[3] == '02']
        check('precondition: probe SYN_SENT while paused', len(syn) == 1, syn)
        p.lsock.settimeout(1.4)
        filler, _ = p.lsock.accept()
        filler.close()
        with p.lsock.accept()[0] as timely:
            accepted = now()
            port = timely.getpeername()[1]
            ms = round((accepted - t0) * 1000)
            check('precondition: that same probe\'s handshake completed in time',
                  len(syn) == 1 and port == int(syn[0].split()[1].split(':')[1], 16) and ms < TO - 200,
                  {'port': port, 'accepted_ms': ms})
            run_for(max(0, (TO + 250) / 1000 - (now() - t0)))
            paused = 'State:\tT' in Path(f'/proc/{proc.pid}/status').read_text()
            check('precondition: proxy still paused past the deadline', paused, round((now() - t0) * 1000))
            proc.send_signal(signal.SIGCONT)
            resumed = now()
            timely.settimeout(.4)
            check('settled socket promptly closed after resume', timely.recv(1) == b'')
    finally:
        proc.send_signal(signal.SIGCONT)
    run_for(.08)
    tm = now()
    m = scrape()
    counts = [series(m, 'zl4_health_checks', BUSY, 0, outcome=x) for x in ('fail', 'pass')]
    check('a timely handshake seen late is a pass, not a fail', counts == [0, 1] and not lines('is DOWN'), counts)
    age = series(m, 'zl4_health_last_result_age_ms', BUSY, 0)
    want = round((tm - accepted) * 1000)
    check('its age runs from the handshake, not from the late look (+-60 ms)',
          age is not None and abs(age - want) <= 60,
          {'age_ms': age, 'since_handshake_ms': want, 'since_resume_ms': round((tm - resumed) * 1000)})
    return proc


def scenario_greeting():
    # As in `paused`: the SYN retry completes the handshake in time while the
    # proxy is stopped. The backend then greets after the deadline, so the
    # banner is the last segment the probe received before the late look.
    TO = 1500
    p = Silent(BASE)
    verify_silent([p])
    initial = listen_drops()
    proc = launch(config([listener_block(BUSY, [BASE], 5000, TO, fall=1, rise=1)]))
    wait(lambda: listen_drops() > initial, 3, 'first SYN dropped')
    t0 = now()
    proc.send_signal(signal.SIGSTOP)
    try:
        wait(lambda: 'State:\tT' in Path(f'/proc/{proc.pid}/status').read_text(), .2, 'proxy paused')
        syn = [s for s in Path('/proc/net/tcp').read_text().splitlines()[1:]
               if s.split()[2].endswith(f':{BASE:04X}') and s.split()[3] == '02']
        check('precondition: probe SYN_SENT while paused', len(syn) == 1, syn)
        p.lsock.settimeout(1.4)
        filler, _ = p.lsock.accept()
        filler.close()
        with p.lsock.accept()[0] as timely:
            accepted = now()
            port = timely.getpeername()[1]
            ms = round((accepted - t0) * 1000)
            check('precondition: that same probe\'s handshake completed in time',
                  len(syn) == 1 and port == int(syn[0].split()[1].split(':')[1], 16) and ms < TO - 200,
                  {'port': port, 'accepted_ms': ms})
            run_for(max(0, (TO + 150) / 1000 - (now() - t0)))
            timely.sendall(b'220 greeting\r\n')
            greeted = round((now() - t0) * 1000)
            run_for(.15)
            paused = 'State:\tT' in Path(f'/proc/{proc.pid}/status').read_text()
            check('precondition: greeting sent after the deadline, proxy still paused',
                  paused and greeted > TO, {'greeted_ms': greeted, 'paused': paused})
            proc.send_signal(signal.SIGCONT)
            timely.settimeout(.4)
            try:
                closed = timely.recv(1) == b''
            except ConnectionResetError:  # the probe closed with the banner unread
                closed = True
            check('settled socket promptly closed after resume', closed)
    finally:
        proc.send_signal(signal.SIGCONT)
    run_for(.08)
    m = scrape()
    counts = [series(m, 'zl4_health_checks', BUSY, 0, outcome=x) for x in ('fail', 'pass', 'unknown')]
    check('an undatable late look is an unknown: no fail, no pass, no DOWN',
          counts == [0, 0, 1] and not lines('is DOWN'), counts)
    check('it is counted as this host\'s, and the backend has no real result',
          series(m, 'zl4_health_unissued', BUSY, 0, reason='local_other') == 1
          and series(m, 'zl4_health_last_result', BUSY, 0, result='none') == 1
          and series(m, 'zl4_health_last_result_age_ms', BUSY, 0) is None,
          {'local_other': series(m, 'zl4_health_unissued', BUSY, 0, reason='local_other'),
           'last_none': series(m, 'zl4_health_last_result', BUSY, 0, result='none'),
           'age_ms': series(m, 'zl4_health_last_result_age_ms', BUSY, 0)})
    said = lines(rf'backend {ADDR}:{BASE} health check unresolved')
    check('the log names the late look and the deadline it missed',
          len(said) == 1 and re.search(r'looked \d+ ms after its deadline', said[0]), said)
    return proc


def scenario_cutoff():
    # The checker sleeps at most one tick (50 ms) at a time, and each sleep
    # starts where the last ended, so the tick boundaries drift. With a 100 ms
    # timeout there are two polls only: the first tick, then a last one that
    # ends at the deadline. The stop lands in the middle of that last poll.
    # (With a 550 ms timeout eleven ticks can drift the last boundary past
    # the stop; the baseline passed that geometry once in two runs.)
    # This driver held up for 15 ms misses it: then with another run, five at
    # most. `latest`: from the last look that saw no probe, so that one seen
    # late is not taken for a young one.
    p = Silent(BASE)
    verify_silent([p])
    for tries in range(1, 6):
        initial = listen_drops()
        proc = launch(config([listener_block(BUSY, [BASE], 5000, 100, fall=1)]))
        none = [now()]

        def pending():
            at = now()
            if listen_drops() > initial:
                return True
            none[0] = at
            return False
        wait(pending, 3, 'probe pending')
        t0 = now()
        run_for(.075)
        proc.terminate()
        wait(lambda: 'shutting down' in log(), .2, 'acknowledged stop')
        ms, latest = round((now() - t0) * 1000), round((now() - none[0]) * 1000)
        if latest < 95 or tries == 5:
            break
        proc.wait(1)
    check('stop acknowledged inside the last poll, before the timeout', 70 <= ms < 95, {'ms': ms, 'latest': latest, 'tries': tries})
    proc.wait(1)
    check('stop abandons pending check without a DOWN',
          '1 checks in flight closed without a result' in log() and not lines('is DOWN'))
    return proc


# --- stop -----------------------------------------------------------------

def scenario_stop():
    kinds = ['S'] * 20 + ['R']
    if SERVERS == 'rev':
        kinds = kinds[::-1]
    peers = make_peers(kinds, BASE)
    q = Responsive(QPORT)
    verify_silent(peers)
    blocks = {'B': listener_block(BUSY, [p.port for p in peers], 5000, 3000),
              'Q': listener_block(QUIET, [QPORT], 200, 100)}
    drops0 = listen_drops()
    proc = launch(config([blocks[k] for k in LISTENERS]))
    t0 = started()
    run_for(1.0)
    drops = listen_drops() - drops0
    r = next(p for p in peers if isinstance(p, Responsive))
    check('precondition: the busy listener\'s silent probes are in flight (SYNs dropped) and R was probed',
          drops >= 20 and len(r.accepts) >= 1, {'drops': drops, 'r': len(r.accepts)})
    if 'Q' in LISTENERS:
        check('stop: the quiet listener kept its cadence before the stop (>= 3 probes in 1 s)', len(q.accepts) >= 3, len(q.accepts))
    ts = now()
    proc.send_signal(signal.SIGTERM)
    ack = None
    code = None
    while now() - ts < 6:
        step(.001)
        if ack is None and 'shutting down' in log():
            ack = now()
        code = proc.poll()
        if code is not None:
            break
    te = now()
    run_for(.2)
    after = [round((a - ack) * 1000) for p in [q, r] for a in p.accepts if ack is not None and a > ack + .05]
    check('stop: acknowledged in the log', ack is not None, None if ack is None else round((ack - ts) * 1000))
    check('stop: no probe started after the acknowledgement (peer witness, 50 ms margin)', ack is not None and not after, after)
    check('stop: the sweep is interrupted, zl4 exits within 1 s of SIGTERM',
          code is not None and te - ts <= 1.0, {'exit': code, 'ms': round((te - ts) * 1000)})
    check('stop: no backend logged DOWN after the acknowledgement',
          not any('is DOWN' in s for s in log().split('shutting down', 1)[-1].splitlines()))
    return proc


# --- main -----------------------------------------------------------------

def launch(text, preexec=None):
    global proc
    cfg = Path(TD) / 'cfg'
    cfg.write_text(text)
    with log_path.open('w') as out:
        proc = sp.Popen([EXE, '-c', cfg], stdout=out, stderr=out, preexec_fn=preexec)
        return proc


def main():
    global log_path, TD, proc
    exit_code, proc = None, None
    with tempfile.TemporaryDirectory(dir=os.environ.get('RUN_DIR')) as td:
        TD = td
        log_path = Path(td) / 'log'
        log_path.write_text('')
        try:
            scenarios = {'many': scenario_many, 'scarce': scenario_scarce, 'stop': scenario_stop,
                         'late': scenario_late, 'cutoff': scenario_cutoff, 'paused': scenario_paused,
                         'greeting': scenario_greeting}
            scenarios[SCENARIO]()
        except Exception as e:  # a failed wait or a missing series fails the row
            check('scenario ran to completion', False, repr(e))
        finally:
            if proc is not None:
                if proc.poll() is None:
                    proc.send_signal(signal.SIGTERM)
                try:
                    exit_code = proc.wait(8)
                except sp.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            text = log()
    if os.environ.get('RUN_DIR'):
        Path(os.environ['RUN_DIR'], f'{SCENARIO}-{SERVERS}-{LISTENERS}.zl4.log').write_text(text)
    check('proxy exited 0 on SIGTERM', exit_code == 0, exit_code)
    row = dict(scenario=SCENARIO, servers=SERVERS, listeners=LISTENERS, fault=FAULT, kernel=os.uname().release,
               boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
               sha256=hashlib.sha256(EXE.read_bytes()).hexdigest(),
               version_line=next((s for s in text.splitlines() if re.search(r'zl4 \S+ \(', s)), ''),
               ok=all(c['ok'] for c in checks), failed=[c['check'] for c in checks if not c['ok']],
               checks=checks,
               health_log=[s for s in text.splitlines() if re.search(r'health|is (UP|DOWN)|shutting down', s)][:60])
    print(json.dumps(row, default=repr))
    sys.exit(0 if row['ok'] else 1)


main()
