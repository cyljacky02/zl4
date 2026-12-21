#!/usr/bin/env python3
"""Process / Wire regression for #179: selection state, health, eligibility and
fail-open across health transitions and policy publications.

Runs the real zl4 binary, unprivileged, alone in a fresh network namespace
(`selector_state.sh` sets that up), against independent TCP peers on `lo`.
Every backend's data port is a socket of its own, apart from its health
check port, so the backend that accepted a connection names which server the
proxy chose: that accept, the token it read back and the index it returned
are the peer receipt. Each new connection is opened, answered and closed
before the next, so the order of receipts is the order of assignments.

Cases (one JSON row each):
  excluded_health   two equal assignable servers A and B, both UP, and a third
                    with assign=off whose health flips six times, one new
                    connection after each flip. The flips leave the
                    candidates, their weights and the fail-open mode as they
                    were, so round robin carries on (A B A B A B), the excluded
                    server never takes a connection, its health is reported
                    and its eligibility is 0 throughout.
  dormant_weights   four round-robin listeners under one policy, A:B 2:1 UP and
                    C DOWN, twelve updates per phase with 1, then 4, then 3
                    new connections per listener after each update:
                      dormant   only DOWN C's weight changes (6 <-> 1): the
                                effective input is unchanged, so the A B A
                                cycle carries on (8:4, 32:16, 24:12);
                      untouched control, the listener does not change;
                      excluded  only assign=off C's weight changes: control;
                      scaled    true change, A:B 2:1 <-> 4:2: rebuilt from
                                the start at each update, as before (12:0,
                                36:12, 24:12; 3 per update cannot tell).
                    Then C's dormant weight is set to 3 while it is DOWN, C
                    comes UP with no further update, and 18 connections each
                    show that the kept weight is the one used (dormant 6:3:9
                    against untouched 4:2:12; excluded never takes C).
  fail_open_publication
                    A UP and B DOWN. An update sets A assign=off: the only
                    assignable server is DOWN, so new work fails open to B.
                    The publication itself must report it (gauge, log,
                    eligibility) before the answer; then B UP ends it, B DOWN
                    with A UP but excluded starts it again (the health path),
                    and an update back to A assignable ends it (the
                    publication path). Health (zl4_backend_up) stays the
                    servers' own throughout. A fail-open log line may follow
                    the answer, so the log is waited for (1 s).
  concurrent_flip   A and B UP with 62 assign=off servers between them, and
                    two policies with exactly one of A and B assignable. One
                    thread flips them over the policy socket (the datagram
                    `--update` sends) as fast as answers come, one scrapes
                    /metrics and one opens connections, concurrently. Every
                    scrape must show exactly one of A and B eligible, no
                    other server eligible, both UP and no fail-open (one view
                    of one generation per listener); every connection must
                    reach A or B and nothing else (a receipt says where it
                    went, not which generation chose it). After the last
                    answer, new connections reach the last policy's server.

Prints one JSON row with --case. Verdict pass only if every check passed.
"""
import argparse
import json
import os
import platform
import re
import select
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time
from pathlib import Path

H = '127.0.0.1'
STATS = 7991
CASES = ('excluded_health', 'dormant_weights', 'fail_open_publication', 'concurrent_flip')
BASE = ('workers 1\naffinity off\nbuffers 64\nbuffer_size 4096\nmax_conns 64\n'
        'drain_timeout 0ms\nlog info\nstats 127.0.0.1:%d\npolicy_socket %s\n')
HEALTH = (' balance round_robin\n health on\n health_interval 200ms\n health_timeout 150ms\n'
          ' health_rise 1\n health_fall 1\n')


class Precondition(Exception):
    pass


def require(c, what):
    if not c:
        raise Precondition(what)


class Check:
    """A health-check target: accepts and closes while up; closed while down."""

    def __init__(self, port):
        self.port, self.s, self.lock = port, None, threading.Lock()
        threading.Thread(target=self.run, daemon=True).start()

    def up(self):
        with self.lock:
            if self.s is None:
                s = socket.socket()
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind((H, self.port))
                s.listen(64)
                s.setblocking(False)
                self.s = s

    def down(self):
        with self.lock:
            if self.s is not None:
                self.s.close()
                self.s = None

    def run(self):
        while True:
            with self.lock:
                s = self.s
                if s is not None:
                    try:
                        while True:
                            c, _ = s.accept()
                            c.close()
                    except (BlockingIOError, OSError):
                        pass
            time.sleep(0.005)


class Proxy:
    def __init__(self, binary, d, text, name):
        self.binary, self.d, self.name = binary, d, name
        (d / f'{name}.conf').write_text(text)
        self.logf = (d / f'{name}.log').open('wb')
        self.p = sp.Popen([binary, '-c', str(d / f'{name}.conf')], stdout=self.logf, stderr=self.logf)
        end = time.monotonic() + 5
        while True:
            require(self.p.poll() is None, f'proxy exited at start: {self.text()[-800:]}')
            try:
                metrics()
                break
            except OSError:
                require(time.monotonic() < end, 'stats never answered')
                time.sleep(0.02)

    def text(self):
        return (self.d / f'{self.name}.log').read_text(errors='replace')

    def stop(self):
        self.p.terminate()
        try:
            rc = self.p.wait(timeout=5)
        except sp.TimeoutExpired:
            self.p.kill()
            rc = self.p.wait()
        self.logf.close()
        return rc


def metrics():
    with socket.create_connection((H, STATS), 1) as x:
        x.settimeout(2)
        x.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
        body = x.makefile('rb').read().decode()
    if '200 OK' not in body.split('\r\n', 1)[0]:
        raise OSError('stats not 200')
    return body


SERIES = re.compile(r'^(zl4_backend_up|zl4_backend_eligible|zl4_listener_fail_open)\{listener="tcp/[^:]+:(\d+)"(?:,server="(\d+)")?[^}]*\} (\d+)$')


def view(body=None):
    """{(series, vip, server or None): value} for the selector series."""
    out = {}
    for line in (body or metrics()).splitlines():
        m = SERIES.match(line)
        if m:
            out[(m[1], int(m[2]), None if m[3] is None else int(m[3]))] = int(m[4])
    return out


def wait_up(want, limit=3.0):
    """want: {(vip, server): 0|1} of zl4_backend_up. Returns the view it saw."""
    end = time.monotonic() + limit
    while True:
        v = view()
        if all(v.get(('zl4_backend_up', vip, i)) == u for (vip, i), u in want.items()):
            return v
        if time.monotonic() > end:
            raise Precondition(f'health did not settle to {want}: {v}')
        time.sleep(0.01)


def update(r, text, tag):
    r.n += 1
    f = r.d / f'update-{r.n}-{tag}.conf'
    f.write_text(text)
    p = sp.run([r.binary, '-c', str(f), '--update', r.sock], capture_output=True, text=True, timeout=5)
    return p.returncode, (p.stdout + p.stderr).strip()


class Peers:
    """Data ports. `ask` opens one connection to `vip` and returns the receipt:
    the name of the backend that accepted it, after an exact token round trip."""

    def __init__(self, names):
        self.by_sock = {}
        for name, port in names.items():
            s = socket.socket()
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((H, port))
            s.listen(64)
            self.by_sock[s] = name

    def ask(self, vip, token):
        with socket.create_connection((H, vip), 1) as c:
            c.settimeout(2)
            c.sendall(token)
            c.shutdown(socket.SHUT_WR)
            ready = select.select(list(self.by_sock), [], [], 2)[0]
            if len(ready) != 1:
                raise Precondition(f'{len(ready)} backends readable for one connection')
            s = ready[0]
            name = self.by_sock[s]
            a, _ = s.accept()
            with a:
                a.settimeout(2)
                seen = a.makefile('rb').read()
                a.sendall(name.encode() + b':' + seen)
                a.shutdown(socket.SHUT_WR)
                back = c.makefile('rb').read()
            if seen != token or back != name.encode() + b':' + token:
                raise Precondition(f'round trip {seen!r} {back!r}')
            if select.select(list(self.by_sock), [], [], 0)[0]:
                raise Precondition('an extra backend connection is queued')
            return name


class Run:
    def __init__(self, binary):
        self.binary = binary
        self.d = Path(tempfile.mkdtemp(prefix='zl4-selector-'))
        self.sock = str(self.d / 'policy.sock')
        self.checks = {}
        self.n = 0

    def check(self, name, ok, **detail):
        self.checks[name] = dict(ok=bool(ok), **detail)


def settle(cond, limit=1.0):
    end = time.monotonic() + limit
    while not cond():
        if time.monotonic() > end:
            return False
        time.sleep(0.01)
    return True


def runs(seq, a='A', b='B', c='C'):
    return dict(A=seq.count(a), B=seq.count(b), C=seq.count(c))


# --- excluded_health ----------------------------------------------------------

def case_excluded_health(r):
    VIP = 7601
    chk, chk_c = Check(9690), Check(9691)
    chk.up()
    chk_c.up()
    peers = Peers(dict(A=9601, B=9602, C=9603))

    def conf():
        return (BASE % (STATS, r.sock) + f'listen tcp {H}:{VIP} {{\n' + HEALTH +
                f' server {H}:9601 weight=1 check={H}:9690\n server {H}:9602 weight=1 check={H}:9690\n'
                f' server {H}:9603 weight=1 assign=off check={H}:9691\n}}\n')

    px = Proxy(r.binary, r.d, conf(), 'excluded')
    try:
        wait_up({(VIP, 0): 1, (VIP, 1): 1, (VIP, 2): 1})
        stable = ''.join(peers.ask(VIP, f'stable/{j}'.encode()) for j in range(6))
        r.check('stable.alternates', stable == 'ABABAB', seen=stable)
        flips, views = '', []
        for j in range(6):
            up = j % 2  # down, up, down, up, ...
            (chk_c.up if up else chk_c.down)()
            v = wait_up({(VIP, 0): 1, (VIP, 1): 1, (VIP, 2): up})
            views.append({f'{k[0]}/{k[2]}': x for k, x in v.items() if k[1] == VIP})
            flips += peers.ask(VIP, f'flip/{j}'.encode())
        r.check('flips.round_robin_carries_on', flips == 'ABABAB', seen=flips, baseline_counterexample='AAAAAA')
        r.check('flips.excluded_never_assigned', 'C' not in stable + flips)
        r.check('flips.health_reported', [x.get('zl4_backend_up/2') for x in views] == [0, 1, 0, 1, 0, 1], views=views)
        r.check('flips.eligibility_reported', all(x.get('zl4_backend_eligible/0') == 1 and x.get('zl4_backend_eligible/1') == 1
                                                  and x.get('zl4_backend_eligible/2') == 0 for x in views), views=views)
        r.check('flips.no_fail_open', all(x.get('zl4_listener_fail_open/None') == 0 for x in views) and 'failing open' not in px.text())
        after = ''.join(peers.ask(VIP, f'after/{j}'.encode()) for j in range(4))
        r.check('after.alternates', after == 'ABAB', seen=after)
    finally:
        r.check('clean_stop', px.stop() == 0)


# --- dormant_weights ----------------------------------------------------------

def case_dormant_weights(r):
    LABELS = ('dormant', 'untouched', 'excluded', 'scaled')
    VIP = {l: 7700 + 10 * k for k, l in enumerate(LABELS)}
    PORT = {(l, s): 9700 + 10 * k + i for k, l in enumerate(LABELS) for i, s in enumerate('ABC')}
    CHK_AB, CHK_C = 9790, 9791
    chk, chk_c = Check(CHK_AB), Check(CHK_C)
    chk.up()
    peers = {l: Peers({s: PORT[l, s] for s in 'ABC'}) for l in LABELS}

    def conf(cw, scale):
        t = BASE % (STATS, r.sock)
        for l in LABELS:
            a, b, c, assign = 2, 1, 6, 'on'
            if l == 'dormant':
                c = cw
            if l == 'excluded':
                c, assign = cw, 'off'
            if l == 'scaled':
                a, b = 2 * scale, scale
            t += (f'listen tcp {H}:{VIP[l]} {{\n' + HEALTH +
                  f' server {H}:{PORT[l, "A"]} weight={a} check={H}:{CHK_AB}\n'
                  f' server {H}:{PORT[l, "B"]} weight={b} check={H}:{CHK_AB}\n'
                  f' server {H}:{PORT[l, "C"]} weight={c} assign={assign} check={H}:{CHK_C}\n}}\n')
        return t

    def health(cup):
        return {(VIP[l], i): u for l in LABELS for i, u in ((0, 1), (1, 1), (2, cup))}

    px = Proxy(r.binary, r.d, conf(6, 1), 'dormant')
    gen = 1
    try:
        wait_up(health(0))
        seq = {l: ''.join(peers[l].ask(VIP[l], f'warm/{l}/{j}'.encode()) for j in range(6)) for l in LABELS}
        r.check('warm.cycle', all(s == 'ABAABA' for s in seq.values()), seen=seq)
        # Expected per phase, from smooth WRR on 2:1 (A B A per cycle): kept
        # state continues the cycle; a rebuild restarts it at every update.
        rebuilt = {1: 'A', 4: 'ABAA', 3: 'ABA'}
        for n in (1, 4, 3):
            got = {l: '' for l in LABELS}
            answers = []
            for i in range(12):
                odd = i % 2 == 0
                rc, out = update(r, conf(1 if odd else 6, 2 if odd else 1), f'n{n}-{i}')
                gen += 1
                answers.append(out)
                if rc != 0 or out != f'applied generation={gen}':
                    raise Precondition(f'update answered rc={rc} {out!r}')
                v = wait_up(health(0))
                if any(v.get(('zl4_listener_fail_open', VIP[l], None)) != 0 for l in LABELS):
                    raise Precondition(f'fail-open with A and B UP: {v}')
                for l in LABELS:
                    got[l] += ''.join(peers[l].ask(VIP[l], f'g{gen}/{l}/{j}'.encode()) for j in range(n))
            cycle = ('ABA' * 64)[:12 * n]
            restart = rebuilt[n] * 12
            for l in ('dormant', 'untouched', 'excluded'):
                r.check(f'n{n}.{l}.cycle_kept', got[l] == cycle, seen=got[l], counts=runs(got[l]), want=runs(cycle))
            r.check(f'n{n}.scaled.rebuilt_on_true_change', got['scaled'] == restart, seen=got['scaled'],
                    counts=runs(got['scaled']), want=runs(restart))
            r.check(f'n{n}.no_c', all('C' not in s for s in got.values()))
        # A dormant weight kept while DOWN is the one used once C is UP.
        rc, out = update(r, conf(3, 1), 'c3')
        gen += 1
        r.check('dormant_c3.answer', rc == 0 and out == f'applied generation={gen}', rc=rc, out=out)
        seq = {l: ''.join(peers[l].ask(VIP[l], f'c3down/{l}/{j}'.encode()) for j in range(3)) for l in LABELS}
        r.check('dormant_c3.c_down_not_assigned', all('C' not in s for s in seq.values()), seen=seq)
        chk_c.up()
        v = wait_up(health(1))
        r.check('recovered.eligible', all(v.get(('zl4_backend_eligible', VIP[l], 2)) == (0 if l == 'excluded' else 1) for l in LABELS),
                view={f'{k[0]}/{k[1]}/{k[2]}': x for k, x in v.items()})
        seq = {l: ''.join(peers[l].ask(VIP[l], f'up/{l}/{j}'.encode()) for j in range(18)) for l in LABELS}
        want = dict(dormant=dict(A=6, B=3, C=9), untouched=dict(A=4, B=2, C=12), excluded=dict(A=12, B=6, C=0),
                    scaled=dict(A=4, B=2, C=12))
        for l in LABELS:
            r.check(f'recovered.{l}.weights', runs(seq[l]) == want[l], seen=seq[l], counts=runs(seq[l]), want=want[l])
    finally:
        r.check('clean_stop', px.stop() == 0)


# --- fail_open_publication ----------------------------------------------------

def case_fail_open_publication(r):
    VIP = 7801
    chk_a, chk_b = Check(9890), Check(9891)
    chk_a.up()
    peers = Peers(dict(A=9801, B=9802))

    def conf(a_assign):
        return (BASE % (STATS, r.sock) + f'listen tcp {H}:{VIP} {{\n' + HEALTH +
                f' server {H}:9801 assign={"on" if a_assign else "off"} check={H}:9890\n'
                f' server {H}:9802 check={H}:9891\n}}\n')

    def state():
        v = view()
        return dict(up=[v.get(('zl4_backend_up', VIP, i)) for i in (0, 1)],
                    eligible=[v.get(('zl4_backend_eligible', VIP, i)) for i in (0, 1)],
                    fail_open=v.get(('zl4_listener_fail_open', VIP, None)))

    def opens(px):
        t = px.text()
        return t.count('failing open'), t.count('fail-open ended')

    px = Proxy(r.binary, r.d, conf(True), 'failopen')
    try:
        wait_up({(VIP, 0): 1, (VIP, 1): 0})
        s0 = state()
        r.check('start.a_serves', s0 == dict(up=[1, 0], eligible=[1, 0], fail_open=0), state=s0)
        got = ''.join(peers.ask(VIP, f'start/{j}'.encode()) for j in range(3))
        r.check('start.receipts', got == 'AAA', seen=got)

        # Publication path: excluding the only UP server fails open to B.
        rc, out = update(r, conf(False), 'a-off')
        s1 = state()  # read after the answer: the gauge is what the answer published
        r.check('exclude.answer', rc == 0 and out == 'applied generation=2', rc=rc, out=out)
        r.check('exclude.fail_open_on_publication', s1 == dict(up=[1, 0], eligible=[0, 1], fail_open=1),
                state=s1, baseline_counterexample=dict(up=[1, 0], fail_open=0))
        r.check('exclude.logged_once', settle(lambda: opens(px) == (1, 0)), seen=opens(px))
        got = ''.join(peers.ask(VIP, f'excluded/{j}'.encode()) for j in range(4))
        r.check('exclude.receipts_fail_open_to_b', got == 'BBBB', seen=got)

        # Health path: B UP ends it; B DOWN with A UP but excluded starts it.
        chk_b.up()
        wait_up({(VIP, 0): 1, (VIP, 1): 1})
        s2 = state()
        r.check('b_up.fail_open_ended', s2 == dict(up=[1, 1], eligible=[0, 1], fail_open=0) and settle(lambda: opens(px) == (1, 1)),
                state=s2, logs=opens(px))
        got = ''.join(peers.ask(VIP, f'bup/{j}'.encode()) for j in range(3))
        r.check('b_up.receipts', got == 'BBB', seen=got)
        chk_b.down()
        wait_up({(VIP, 0): 1, (VIP, 1): 0})
        s3 = state()
        r.check('b_down.fail_open_with_excluded_up', s3 == dict(up=[1, 0], eligible=[0, 1], fail_open=1) and settle(lambda: opens(px) == (2, 1)),
                state=s3, logs=opens(px), baseline_counterexample=dict(up=[1, 0], fail_open=0))
        got = ''.join(peers.ask(VIP, f'bdown/{j}'.encode()) for j in range(3))
        r.check('b_down.receipts', got == 'BBB', seen=got)

        # Publication path again: A assignable ends it, before the answer.
        rc, out = update(r, conf(True), 'a-on')
        s4 = state()
        r.check('restore.answer', rc == 0 and out == 'applied generation=3', rc=rc, out=out)
        r.check('restore.fail_open_ended_on_publication', s4 == dict(up=[1, 0], eligible=[1, 0], fail_open=0) and settle(lambda: opens(px) == (2, 2)),
                state=s4, logs=opens(px))
        got = ''.join(peers.ask(VIP, f'restore/{j}'.encode()) for j in range(3))
        r.check('restore.receipts', got == 'AAA', seen=got)
        moved = re.findall(r'backend (\d+\.\d+\.\d+\.\d+:\d+) is (UP|DOWN)', px.text())
        r.check('health_never_moved_by_policy', moved == [(f'{H}:9802', s) for s in ('DOWN', 'UP', 'DOWN')],
                moved=moved, transitions=[l for l in px.text().splitlines() if ' is UP' in l or ' is DOWN' in l or 'fail' in l])
    finally:
        r.check('clean_stop', px.stop() == 0)



# --- concurrent_flip ----------------------------------------------------------

def case_concurrent_flip(r):
    VIP, FILL, N = 7901, 62, 400
    chk = Check(9990)
    chk.up()
    names = dict(A=9901, B=9902)
    names.update({f'f{k}': 9910 + k for k in range(FILL)})
    peers = Peers(names)
    last = 1 + FILL

    def conf(a_on):
        t = BASE % (STATS, r.sock) + f'listen tcp {H}:{VIP} {{\n' + HEALTH
        t += f' server {H}:9901 assign={"on" if a_on else "off"} check={H}:9990\n'
        t += ''.join(f' server {H}:{9910 + k} assign=off check={H}:9990\n' for k in range(FILL))
        return t + f' server {H}:9902 assign={"off" if a_on else "on"} check={H}:9990\n}}\n'

    texts = {True: conf(True).encode(), False: conf(False).encode()}
    px = Proxy(r.binary, r.d, conf(True), 'concurrent')
    try:
        wait_up({(VIP, i): 1 for i in range(last + 1)})
        done = threading.Event()
        flips, scrapes, receipts, errors = [], [], [], []

        def flipper():
            try:
                c = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
                c.bind('')
                c.connect(r.sock)
                c.settimeout(5)
                for k in range(N):
                    a_on = k % 2 == 1  # B first: generation 2 assigns B
                    c.send(texts[a_on])
                    ans = c.recv(512).decode().strip()
                    flips.append((time.monotonic(), ans, a_on))
                    if ans != f'applied generation={k + 2}':
                        errors.append(f'flip {k}: {ans}')
                        break
            except Exception as e:
                errors.append(f'flipper {type(e).__name__}: {e}')
            finally:
                done.set()

        def scraper():
            while not done.is_set():
                try:
                    v = view()
                except OSError as e:
                    errors.append(f'scrape {e}')
                    continue
                el = [v.get(('zl4_backend_eligible', VIP, i)) for i in range(last + 1)]
                up = [v.get(('zl4_backend_up', VIP, i)) for i in range(last + 1)]
                scrapes.append((el[0], el[last], sum(x or 0 for x in el[1:last]), min(u or 0 for u in up),
                                v.get(('zl4_listener_fail_open', VIP, None))))

        def connector():
            j = 0
            while not done.is_set():
                try:
                    receipts.append(peers.ask(VIP, f'c/{j}'.encode()))
                except Exception as e:
                    errors.append(f'connect {j} {type(e).__name__}: {e}')
                    return
                j += 1

        ts = [threading.Thread(target=f, daemon=True) for f in (flipper, scraper, connector)]
        for th in ts:
            th.start()
        for th in ts:
            th.join(60)
        torn = [s for s in scrapes if (s[0], s[1]) not in ((1, 0), (0, 1))]
        r.check('flips.all_applied', len(flips) == N and not errors, flips=len(flips), errors=errors[:5])
        r.check('scrapes.exactly_one_of_a_b_eligible', scrapes and not torn, scrapes=len(scrapes), torn=len(torn),
                torn_examples=torn[:5], a_only=sum(1 for s in scrapes if (s[0], s[1]) == (1, 0)),
                b_only=sum(1 for s in scrapes if (s[0], s[1]) == (0, 1)))
        r.check('scrapes.no_excluded_eligible_all_up_no_fail_open',
                all(s[2] == 0 and s[3] == 1 and s[4] == 0 for s in scrapes), bad=[s for s in scrapes if not (s[2] == 0 and s[3] == 1 and s[4] == 0)][:5])
        r.check('receipts.only_a_or_b', receipts and set(receipts) <= {'A', 'B'}, n=len(receipts), counts=runs(''.join(x if x in 'AB' else 'C' for x in receipts)),
                others=sorted(set(receipts) - {'A', 'B'}))
        final = 'A' if flips and flips[-1][2] else 'B'
        got = ''.join(peers.ask(VIP, f'final/{j}'.encode()) for j in range(4))
        r.check('final.receipts_follow_last_answer', got == final * 4, seen=got, final=final)
        v = view()
        r.check('final.view', [v.get(('zl4_backend_eligible', VIP, i)) for i in (0, last)] == ([1, 0] if final == 'A' else [0, 1]))
        r.check('no_fail_open_logged', 'failing open' not in px.text() and 'fail-open ended' not in px.text())
    finally:
        r.check('clean_stop', px.stop() == 0)


def run_case(binary, case):
    version = sp.run([binary, '-V'], capture_output=True, timeout=10).stdout.decode(errors='replace').strip()
    row = dict(case=case, kernel=platform.release(), machine=platform.machine(), binary_version=version,
               boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
               netns=os.readlink('/proc/self/ns/net'), uid=os.getuid())
    try:
        require(os.getuid() != 0, 'not root')
        require(os.environ.get('ISOLATED_NET') == row['netns'], 'in the launcher netns')
        r = Run(binary)
        row['dir'] = str(r.d)
        try:
            dict(excluded_health=case_excluded_health, dormant_weights=case_dormant_weights,
                 fail_open_publication=case_fail_open_publication, concurrent_flip=case_concurrent_flip)[case](r)
        except Precondition as e:
            row['error'] = f'precondition: {e}'
        row['checks'] = r.checks
        row['failed'] = [k for k, v in r.checks.items() if not v['ok']]
        row['verdict'] = 'pass' if r.checks and not row['failed'] and 'error' not in row else 'fail'
        for log in sorted(r.d.glob('*.log')):
            row.setdefault('logs', {})[log.name] = log.read_text(errors='replace')[-3000:]
    except Precondition as e:
        row.update(verdict='error', error=f'precondition: {e}')
    except Exception as e:  # a crash is an error row, never a pass
        row.update(verdict='error', error=f'{type(e).__name__}: {e}')
    return row


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--bin')
    ap.add_argument('--case')
    ap.add_argument('--label', default='')
    ap.add_argument('--list', action='store_true')
    ap.add_argument('--summary', action='store_true')
    a = ap.parse_args()
    if a.list:
        print('\n'.join(CASES))
        return 0
    if a.summary:
        row = json.loads(sys.stdin.read())
        print(row['case'], row['verdict'], row.get('error', ''), ' '.join(row.get('failed', [])))
        return 0
    row = run_case(a.bin, a.case)
    row['label'] = a.label
    print(json.dumps(row, sort_keys=True))
    return 0 if row['verdict'] == 'pass' else 1


if __name__ == '__main__':
    sys.exit(main())
