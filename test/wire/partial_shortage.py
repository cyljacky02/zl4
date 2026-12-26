#!/usr/bin/env python3
"""Process / Wire: a shortage that is not everybody's, and one that a backend's
outage falls into (#167).

  partial_shortage.py --bin ZL4 --case CASE [--label L] | --list

Run it through partial_shortage.sh: a fresh network namespace with only `lo`,
no root. The peers are the driver's own, and what they received is what counts.

  slots_udp        four workers with 16 session slots each. The kernel's hash
                   picks a flow's worker, so one is full while others have
                   room (README, `resources estimated:`). Its next client is
                   refused and counted each time it asks, and takes nothing
                   along; every flow that is open goes on, and the other
                   workers still take clients until the 64 slots are taken.
                   Then all but a few end, and the client that was refused is
                   served, from the same address and port, so by that worker
  slots_tcp        the same for connections: a refused one is closed
  outage_inside    two backends with health checks; other programs hold every
                   source port that zl4 does not, UDP and TCP. One backend
                   goes and comes back meanwhile. Health must see both, with
                   the one socket it keeps for this; the want of ports must
                   not be held against the backend that works; and as the
                   ports come back both serve new clients
  outage_outlasts  the ports come back while the backend is still away: the
                   other serves every new client, and both do once it is back

Prints one JSON row. Exit 0 pass, 1 a product check failed, 2 the row says
nothing about zl4 (a precondition or the harness failed).
"""
import argparse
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
import subprocess as sp
import sys
import tempfile
import time

CASES = ('slots_udp', 'slots_tcp', 'outage_inside', 'outage_outlasts')
H = '127.0.0.1'
VIP, STATS, A, B = ((H, 2801 + i) for i in range(4))
WORKERS, SLOTS = 4, 16
now = time.monotonic
REFUSED = 'udp_flows_refused{reason="%s"}'


class Precondition(Exception):
    pass


def require(ok, what):
    if not ok:
        raise Precondition(what)


class Fault(Exception):
    """zl4 did what the case cannot go on after."""


def expect(ok, what):
    if not ok:
        raise Fault(what)


def until(cond, limit, what):
    end = now() + limit
    while not (v := cond()):
        require(now() < end, f'{what} within {limit} s')
        time.sleep(0.01)
    return v


scrapes = 0


def scrape():
    global scrapes
    scrapes += 1
    with socket.socket() as c:  # an explicit port: the automatic range is the case's
        c.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        c.bind((f'127.0.1.{1 + scrapes // 1000}', 3000 + scrapes % 1000))
        c.settimeout(5)
        c.connect(STATS)
        c.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
        head, _, body = c.makefile('rb').read().partition(b'\r\n\r\n')
    m = re.search(rb'(?i)content-length: (\d+)', head)
    require(head.startswith(b'HTTP/1.1 200') and m and int(m[1]) == len(body), 'a whole /metrics answer')
    return {k: int(v) for k, v in re.findall(r'^zl4_(\S+) (-?\d+)$', body.decode(), re.M)}


def refusals(m):
    return {k.split('"')[1]: v for k, v in m.items() if k.startswith('udp_flows_refused{') and v}


class Zl4:
    def __init__(self, exe, td, conf):
        self.log, cfg = Path(td) / 'log', Path(td) / 'c'
        cfg.write_text(f'affinity off\nstats {H}:{STATS[1]}\nbuffers 1024\nbuffer_size 2048\ntick 20ms\ndrain_timeout 1s\n' + conf)
        with self.log.open('w') as f:
            self.p = sp.Popen([exe, '-c', str(cfg)], stdout=f, stderr=f)
        until(lambda: self.p.poll() is not None or '[info ] serving: ' in self.text(), 15, 'zl4 serves')
        require(self.p.poll() is None, 'zl4 serves: ' + self.text()[-800:])

    def text(self):
        return self.log.read_text(errors='replace')

    def stop(self):
        t0 = now()
        self.p.send_signal(signal.SIGTERM)
        return self.p.wait(20), round((now() - t0) * 1e3)


class Backend:
    """A UDP echo that says its name, and the TCP port its health check asks."""

    def __init__(self, name, addr):
        self.name, self.addr, self.seen = name, addr, []   # [proxy's port, payload]
        self.up()

    def up(self):
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.bind(self.addr)
        self.s.setblocking(False)
        self.t = socket.create_server(self.addr, backlog=64)
        self.t.setblocking(False)

    def down(self):
        self.s.close()
        self.t.close()
        self.s = self.t = None

    def serve(self):
        while self.t:
            try:
                self.t.accept()[0].close()
            except BlockingIOError:
                break
        while self.s:
            try:
                d, peer = self.s.recvfrom(2048)
            except BlockingIOError:
                break
            self.seen.append([peer[1], d.decode()])
            self.s.sendto(self.name.encode() + b':' + d, peer)


class Clients:
    """UDP clients, each at an address of its own, always from the same port."""

    def __init__(self, *backends):
        self.backends, self.s, self.asked = backends, {}, 0

    def ask(self, k, wait=0.5):
        """The backend that answered client `k`'s request, or None."""
        if k not in self.s:
            self.s[k] = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.s[k].bind((f'127.64.{k >> 8}.{k & 255}', 3500))
            self.s[k].connect(VIP)
            self.s[k].setblocking(False)
        self.asked += 1
        want = f'{k}.{self.asked}'
        self.s[k].send(want.encode())
        end = now() + wait
        while now() < end:
            select.select([x for b in self.backends for x in (b.s, b.t) if x] + [self.s[k]], [], [], 0.01)
            for b in self.backends:
                b.serve()
            try:
                name, _, got = self.s[k].recv(2048).decode().partition(':')
            except (BlockingIOError, ConnectionRefusedError):
                continue
            if got == want:
                return name
            raise Precondition(f'client {k} asked {want} and heard {name}:{got}')
        return None

    def served(self, ks):
        """(who answered each new client, how many had to ask again). Within a
        second of the kernel finding no port zl4 may still refuse a flow
        although there is one (README, "UDP"), so a client asks up
        to three times, as clients do."""
        got, again = [], 0
        for k in ks:
            for n in range(3):
                name = self.ask(k, 0.25)
                again += n == 1
                if name:
                    break
            got.append(name)
        return got, again

    def port(self, k):
        return next((p for b in self.backends for p, d in reversed(b.seen) if d.split('.')[0] == str(k)), None)


def finish(checks, row, z):
    row['exit'] = z.stop()
    checks('zl4 stops cleanly', row['exit'][0] == 0, exit=row['exit'][0])


# ---- one worker is full -----------------------------------------------------------------

def uneven(start, row):
    """Clients until one is refused, of a zl4 that `start` makes with a way to
    ask it: (what `start` made, served, the refused one). An even split, every
    slot taken before the first refusal, happens once in 500 runs and shows
    nothing: another zl4 then gets other clients."""
    for attempt in range(4):
        z, ask, *rest = start()
        served, k = [], 1 + 100 * attempt
        while ask(k):
            served.append(k)
            k += 1
        row['served_before'], row['tries'] = len(served), attempt + 1
        if len(served) < WORKERS * SLOTS:
            return z, ask, *rest, served, k
        z.stop()
    raise Precondition('one worker is full before the others')


def slots_udp(exe, td, row, check):
    a = Backend('A', A)

    def start():
        z = Zl4(exe, td, conf)
        c = Clients(a)
        return z, lambda k: c.ask(k, 0.2), c

    conf = f'''workers {WORKERS}
max_conns {WORKERS * SLOTS}
udp_reuse_after 1s
listen udp {VIP[0]}:{VIP[1]} {{
 idle_timeout 3s
 server {A[0]}:{A[1]}
}}
'''
    z, _, c, served, shut = uneven(start, row)
    before, ports = scrape(), {k: c.port(k) for k in served}
    expect(refusals(before) == {'sessions': 1}, f'refused for want of a slot, and counted: {refusals(before)}')
    again = [c.ask(shut, 0.05) for _ in range(10)]
    m = scrape()
    check('the full worker refuses its client each time, and counts it', again == [None] * 10 and refusals(m) == {'sessions': 11},
          refused=refusals(m))
    check('a refusal takes nothing', all(m[k] == before[k] for k in ('udp_sessions_active', 'udp_sessions_opened', 'udp_ports_resting')) and
          not any(d.split('.')[0] == str(shut) for _, d in a.seen), active=m['udp_sessions_active'])
    others, k = [], shut + 1
    while len(served) + len(others) < WORKERS * SLOTS and k < shut + 1500:
        if c.ask(k, 0.2):
            others.append(k)
        k += 1
        if k % 4 == 0:
            for x in served + others:
                c.ask(x)
    row['others'], row['asked'] = len(others), k - shut - 1
    check('the other workers take clients until every slot is taken', len(served) + len(others) == WORKERS * SLOTS,
          served=len(served) + len(others))
    lost = [x for x in served + others if c.ask(x) != 'A' or (x in ports and c.port(x) != ports[x])]
    check('every open flow goes on, from its own source port', lost == [], lost=lost)
    # All but four end.
    stay = served[:4]
    end = now() + 8
    while scrape()['udp_sessions_active'] > len(stay):
        expect(now() < end, 'the silent flows end')
        for x in stay:
            c.ask(x)
        time.sleep(0.1)
    t0 = now()
    got = c.ask(shut)
    check('and then the client it refused is served at once', got == 'A', ms=round((now() - t0) * 1e3, 1))
    m = scrape()
    check('no slot is lost', m['udp_sessions_active'] == len(stay) + 1 and
          m['udp_sessions_active'] + m['udp_sessions_allocatable'] == WORKERS * SLOTS, active=m['udp_sessions_active'],
          allocatable=m['udp_sessions_allocatable'])
    check('nothing else is counted', set(refusals(m)) == {'sessions'} and m['connect_failed'] == m['io_errors'] == 0,
          refused=refusals(m))
    finish(check, row, z)


def slots_tcp(exe, td, row, check):
    conf = f'''workers {WORKERS}
max_conns {WORKERS * SLOTS}
listen tcp {VIP[0]}:{VIP[1]} {{
 idle_timeout 0
 server {A[0]}:{A[1]}
}}
'''
    back = socket.create_server(A, backlog=128)
    back.settimeout(1)
    conns = {}

    def talks(k):
        s, far = conns[k]
        try:
            s.sendall(b'up')
            up = far.recv(64)
            far.sendall(b'down')
            return (up, s.recv(64)) == (b'up', b'down')
        except OSError:
            return False

    def ask(k):
        """A connection from client `k`'s own address and port: relayed both ways, or closed."""
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((f'127.64.{k >> 8}.{k & 255}', 3500))
        s.settimeout(1)
        s.connect(VIP)
        ready = select.select([back, s], [], [], 1)[0]
        if back in ready:
            far = back.accept()[0]
            far.settimeout(1)
            conns[k] = (s, far)
            return talks(k)
        expect(s in ready, 'a connection is served or closed')
        try:
            end = s.recv(1)
        except ConnectionResetError:
            end = b''
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b'\1\0\0\0\0\0\0\0')
        s.close()
        expect(end == b'', 'a refused connection says nothing')
        return False

    def start():
        for k in list(conns):
            for s in conns.pop(k):
                s.close()
        return Zl4(exe, td, conf), ask

    z, _, served, shut = uneven(start, row)
    before = scrape()
    expect(before['conns_rejected'] == 1, f'refused for want of a slot, and counted: {before["conns_rejected"]}')
    again = [ask(shut) for _ in range(10)]
    m = scrape()
    check('the full worker refuses its client each time, and counts it', again == [False] * 10 and m['conns_rejected'] == 11,
          refused=m['conns_rejected'])
    check('a refusal takes nothing', m['conns_live'] == before['conns_live'] == len(served), active=m['conns_live'])
    others, k = [], shut + 1
    while len(served) + len(others) < WORKERS * SLOTS and k < shut + 1500:
        if ask(k):
            others.append(k)
        k += 1
    row['others'], row['asked'] = len(others), k - shut - 1
    check('the other workers take clients until every slot is taken', len(served) + len(others) == WORKERS * SLOTS,
          served=len(served) + len(others))
    lost = [x for x in served + others if not talks(x)]
    check('every open connection goes on', lost == [], lost=lost)
    stay = served[:4]
    for x in served[4:] + others:
        for s in conns.pop(x):
            s.close()
    until(lambda: scrape()['conns_live'] == len(stay), 3, 'the closed connections end')
    t0 = now()
    got = ask(shut)
    check('and then the client it refused is served at once', got, ms=round((now() - t0) * 1e3, 1))
    m = scrape()
    check('no slot is lost', m['conns_live'] == len(stay) + 1 and all(talks(x) for x in stay), active=m['conns_live'])
    check('nothing else is counted', m['connect_failed'] == m['io_errors'] == 0, connect_failed=m['connect_failed'])
    for x in list(conns):
        for s in conns.pop(x):
            s.close()
    finish(check, row, z)


# ---- a backend goes while ports are used up ------------------------------------------------

def outage(exe, td, row, check, outlasts):
    lo, hi = map(int, Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split())
    require(hi - lo == 31, 'a range of 32')
    z = Zl4(exe, td, f'''workers 1
udp_reuse_after 1s
listen udp {VIP[0]}:{VIP[1]} {{
 idle_timeout 0
 balance round_robin
 health on
 health_interval 100ms
 health_timeout 300ms
 health_rise 2
 health_fall 2
 server {A[0]}:{A[1]}
 server {B[0]}:{B[1]}
}}
''')
    a, b = Backend('A', A), Backend('B', B)
    c = Clients(a, b)

    def up():
        for x in (a, b):
            x.serve()
        m = scrape()
        return [next(v for k, v in m.items() if k.startswith('backend_up{') and f'"{H}:{p}"' in k) for _, p in (A, B)]

    until(lambda: up() == [1, 1], 3, 'both backends are up')
    # Eight flows, and other programs on every other port, UDP and TCP.
    old = {k: c.ask(k) for k in range(1, 9)}
    require(sorted(old.values()) == ['A'] * 4 + ['B'] * 4, f'four flows each: {old}')
    ports = {k: c.port(k) for k in old}
    held = {socket.SOCK_DGRAM: [], socket.SOCK_STREAM: []}

    def hold():
        for kind, socks in held.items():
            for p in range(lo, hi + 1):
                s = socket.socket(socket.AF_INET, kind)
                if kind == socket.SOCK_STREAM:   # over what a check that is done leaves in TIME_WAIT, not over a socket
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    s.bind(('0.0.0.0', p))
                    socks.append(s)
                except OSError:
                    s.close()

    def full():
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            return s.connect_ex(A) != 0

    end = now() + 3
    while len(held[socket.SOCK_STREAM]) < 31:   # a check holds a port for a moment; all but the one zl4 keeps
        require(now() < end, f'every TCP port but one is held: {len(held[socket.SOCK_STREAM])}')
        hold()
        up()
    require(len(held[socket.SOCK_DGRAM]) == 24 and full(), 'no UDP port is left')
    ofA, ofB = ([k for k in old if old[k] == n] for n in 'AB')
    new = 20
    require(c.ask(new, 0.1) is None, 'a new client finds no port')

    b.down()
    t0 = now()
    until(lambda: up() == [1, 0], 5, 'health sees the backend go')
    row['down_ms'] = round((now() - t0) * 1e3)
    check('health sees the backend go, without a port to spare', True)
    seen = [(c.ask(new, 0.02), up()) for _ in range(20)]
    check('the want of ports is not held against the backend that works', all(s == (None, [1, 0]) for s in seen),
          seen=[s for s in seen if s != (None, [1, 0])][:3])
    check('its flows go on', [(c.ask(k), c.port(k)) for k in ofA] == [('A', ports[k]) for k in ofA])
    if outlasts:
        for socks in held.values():
            while socks:
                socks.pop().close()
        t0 = now()
        got, again = c.served(range(30, 38))
        check('the ports are back: the backend that works serves every new client', got == ['A'] * 8 and again <= 2, got=got,
              again=again, ms=round((now() - t0) * 1e3))
        b.up()
        until(lambda: up() == [1, 1], 5, 'health sees the backend return')
        check('health sees the backend return', True)
    else:
        # A flow of the backend that is gone ends as its client asks; its
        # port rests, and is the next flow's, at the backend that works.
        gone = ofB.pop()
        heard = c.ask(gone, 0.1)
        t0 = now()
        while (got := c.ask(gone, 0.02)) is None and now() < t0 + 3:
            pass
        waited = round((now() - t0) * 1e3)
        check('a flow of the backend that is gone finds the other, once its port has rested',
              heard is None and got == 'A' and 800 <= waited <= 1500, heard=heard, got=got, waited_ms=waited)
        require(full(), 'no UDP port is left')
        b.up()
        t0 = now()
        until(lambda: up() == [1, 1], 5, 'health sees the backend return')
        row['up_ms'] = round((now() - t0) * 1e3)
        check('health sees the backend return', full() and c.ask(new, 0.02) is None)
        for socks in held.values():
            while socks:
                socks.pop().close()
    check('a flow whose client was silent through the outage goes on, from its own source port',
          [(c.ask(k), c.port(k)) for k in ofB] == [('B', ports[k]) for k in ofB])
    t0 = now()
    got, again = c.served([new, *range(40, 48)])
    # In turn: a refused request may have taken a turn along, no more.
    check('both backends serve new clients, all of them', None not in got and min(map(got.count, 'AB')) >= 3 and again <= 2,
          got=got, again=again, ms=round((now() - t0) * 1e3))
    m = scrape()
    check('no backend is blamed, and nothing else is counted', m['connect_failed'] == m['io_errors'] == 0 and
          set(refusals(m)) <= {'source', 'reuse_distance'}, refused=refusals(m), connect_failed=m['connect_failed'])
    finish(check, row, z)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--bin')
    ap.add_argument('--case', choices=CASES)
    ap.add_argument('--label', default='')
    ap.add_argument('--list', action='store_true')
    a = ap.parse_args()
    if a.list:
        print('\n'.join(CASES))
        return 0
    row = dict(case=a.case, label=a.label, checks={})

    def check(name, ok, **seen):
        row['checks'][name] = dict(ok=bool(ok), **seen)
    try:
        require(os.geteuid() != 0, 'not root')
        require(os.environ.get('ISOLATED_NET') == os.readlink('/proc/self/ns/net'), 'the launcher\'s own namespace')
        require(socket.if_nameindex() == [(1, 'lo')], 'only lo')
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        require(hard >= 8192, f'hard nofile {hard}')
        resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
        exe = Path(a.bin).resolve(strict=True)
        row.update(kernel=platform.release(), machine=platform.machine(),
                   boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                   netns=os.environ['ISOLATED_NET'], sha=hashlib.sha256(exe.read_bytes()).hexdigest(),
                   driver_sha=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                   version=sp.run([exe, '-V'], capture_output=True, text=True).stdout.strip())
        with tempfile.TemporaryDirectory(prefix='zl4-partial-') as td:
            try:
                dict(slots_udp=slots_udp, slots_tcp=slots_tcp, outage_inside=lambda *x: outage(*x, outlasts=False),
                     outage_outlasts=lambda *x: outage(*x, outlasts=True))[a.case](str(exe), td, row, check)
            finally:
                sp.run(['pkill', '-KILL', '-P', str(os.getpid())])
                log = Path(td) / 'log'
                row['log'] = [ln[:300] for ln in (log.read_text(errors='replace').splitlines() if log.exists() else [])
                              if '[error]' in ln][:8]
    except Fault as e:
        check(str(e), False)
    except (Precondition, OSError, sp.SubprocessError) as e:
        row.update(verdict='error', precondition=f'{type(e).__name__}: {e}')
        print(json.dumps(row))
        return 2
    row['failed'] = [k for k, c in row['checks'].items() if not c['ok']]
    row['verdict'] = 'pass' if row['checks'] and not row['failed'] else 'fail'
    print(json.dumps(row))
    return 0 if row['verdict'] == 'pass' else 1


if __name__ == '__main__':
    sys.exit(main())
