#!/usr/bin/env python3
"""Process / Wire: no UDP source port carries another flow until it has been
silent for the reuse distance, `udp_reuse_after` (#187, reuse.zig).

A late reply to a flow that ended is told from a reply to its successor by
nothing once both used one source port towards one backend. Each case ends
flows, reads at the backend which port every request came from and when, and
asks for new flows meanwhile. The late datagrams are planted: one each, to a
port whose flow is over, at a moment when no other flow may have it. Where a
build gives the port away early the case has failed, and none is sent.

  udp_port_reuse.py --bin ZL4 --case CASE [--label L] | --list

Run it through udp_port_reuse.sh: a fresh network namespace with only `lo` and
the automatic port range the case needs, no root.

  late       one automatic port. A flow ends; a late datagram to its port
             reaches no client; new flows are refused, not served early, and
             counted once as reuse_distance; the port rests again from the
             late datagram on, and then serves
  silent     one automatic port, idle_timeout longer than the distance: the
             flow that ends has rested, so its port serves the next at once
  distance   64 ports, two workers, more flows than the ports can carry: on
             every port the silence between two flows is at least the
             distance, every offer is one opened flow or one refusal, and the
             ports carry most of what they could
  restart    a run stops and its successor starts at once: it serves new
             clients at once, and on none of the ports used too recently
  killed     the same after SIGKILL with flows open: nobody recorded their
             end, so their ports rest from their discovery
  beside     as `killed` with no successor: two runs serve side by side, and the
             first uses its ports just before the second has served for the
             distance, and is killed; the second takes none of them before
             they have rested
  heard-stop one automatic port. While it rests, one late datagram reaches it,
             and the run stops before it has looked: its successor lets the
             port carry a flow only after the distance from that datagram
  heard-cut  the same with the worker stopped, so that main cuts the stop
  heard-kill the same with SIGKILL
  untrusted  a table that other users could have written: no new flow for the
             distance after the start, which the log says, and then all
  untrusted_wait  the same, and another socket holds the listener's port for
             0.7 s of the start's `start_wait`: the distance counts from the
             end of that wait, not from the launch
  limit      a listener with `max_source_ports 8`, which is its total over
             two workers, is asked for five times as many flows, which stay
             open; then its backend goes, and flows end as fast as they are
             asked for. Open or resting it never has more than 8, as zl4 says
             and as the kernel's socket table shows, and the new clients of
             the other listener are all served. `--fault unlimited` leaves the
             directive out, and the case must fail
  stop       2,000 ports rest when the stop comes: they are no sessions, and
             the stop ends at once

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
import struct
import subprocess as sp
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from stop_deadline import NR, Stopped  # noqa: E402

CASES = ('late', 'silent', 'distance', 'restart', 'killed', 'beside', 'heard-stop', 'heard-cut', 'heard-kill', 'untrusted', 'untrusted_wait', 'limit', 'stop')
H = '127.0.0.1'
VIP, OTHER, STATS, BACK, GONE, STATS2 = ((H, 2801 + i) for i in range(6))
now = time.monotonic
REFUSED = 'udp_flows_refused{reason="reuse_distance"}'
LIMITED = 'udp_flows_refused{reason="source_port_limit"}'


class Precondition(Exception):
    pass


def require(ok, what):
    if not ok:
        raise Precondition(what)


def udp(host=H, port=0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if port:
        s.bind((host, port))
    s.setblocking(False)
    return s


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
    got = re.findall(r'^zl4_(\S+) (-?\d+)$', body.decode(), re.M)
    require(len(got) == len(dict(got)), 'no series twice')
    return {k: int(v) for k, v in got}


def until(cond, limit, what):
    end = now() + limit
    while not (v := cond()):
        require(now() < end, f'{what} within {limit} s')
        time.sleep(0.01)
    return v


def bound(port):
    """(receive queue bytes, drops, inode) of the sockets on `port`."""
    return [(int(f[4].split(':')[1], 16), int(f[12]), int(f[9]))
            for f in (ln.split() for ln in Path('/proc/net/udp').read_text().splitlines()[1:])
            if int(f[1].split(':')[1], 16) == port]


def fds(pid):
    return len(os.listdir(f'/proc/{pid}/fd'))


class Zl4:
    def __init__(self, a, td, conf, stats=STATS):
        self.log = Path(td) / f'log{len(list(Path(td).iterdir()))}'
        cfg = Path(td) / 'c'
        cfg.write_text(f'affinity off\nstats {H}:{stats[1]}\nbuffers 1024\nbuffer_size 2048\ntick 20ms\ndrain_timeout 2s\n' + conf)
        t0 = now()
        with self.log.open('w') as f:
            self.p = sp.Popen([a.bin, '-c', str(cfg)], stdout=f, stderr=f)
        while '[info ] serving: ' not in self.text():
            require(self.p.poll() is None and now() < t0 + 15, 'zl4 serves: ' + self.text()[-800:])
            time.sleep(0.002)
        self.start_ms = round((now() - t0) * 1e3)

    def text(self):
        return self.log.read_text(errors='replace')

    def stop(self, sig=signal.SIGTERM):
        t0 = now()
        self.p.send_signal(sig)
        rc = self.p.wait(20)
        return rc, round((now() - t0) * 1e3)


class Peers:
    """Clients, each from an address and port of its own, and the backend,
    which answers at once and remembers who came from which port, and when."""

    def __init__(self):
        self.back = udp(*BACK)
        self.back.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
        self.back.setsockopt(socket.SOL_SOCKET, 35, 1)  # SO_TIMESTAMPNS
        self.seen = []   # [port, client, when its request arrived, when it was answered]
        self.clients = {}
        self.got = {}    # client -> what it received
        self.n = 0

    def client(self):
        self.n += 1
        c = udp(f'127.64.{self.n >> 8 & 255}.{self.n & 255}', 3500)
        self.clients[self.n] = c
        self.got[self.n] = []
        return self.n

    def ask(self, k, vip=VIP):
        self.clients[k].sendto(b'%d' % k, vip)

    def serve(self, wait=0.0):
        """Answer what waits at the backend and read what waits at clients."""
        by = {c.fileno(): (k, c) for k, c in self.clients.items()} | {self.back.fileno(): (0, self.back)}
        ready = select.poll()
        for fd in by:
            ready.register(fd, select.POLLIN)
        for fd, _ in ready.poll(wait * 1e3):
            k, s = by[fd]
            while True:
                try:
                    d, extra, _, peer = s.recvmsg(2048, 64)
                except BlockingIOError:
                    break
                if s is not self.back:
                    self.got[k].append(d.decode())
                    continue
                sec, ns = struct.unpack('qq', extra[0][2])
                arrived = now() - (time.time() - sec - ns / 1e9)
                self.seen.append([peer[1], int(d), arrived, now()])
                s.sendto(b're:' + d, peer)

    def answered(self, k, wait=0.25):
        """Whether client `k` has its own reply, once, and nothing else."""
        end = now() + wait
        while now() < end and not self.got[k]:
            self.serve(0.01)
        return self.got[k] == [f're:{k}']

    def port_of(self, k):
        return next((s[0] for s in self.seen if s[1] == k), None)

    def last_use(self, port):
        return max((s[3] for s in self.seen if s[0] == port), default=None)

    def silences(self, since=0):
        """[port, client, next client, seconds between] for every port that
        changed hands: from right before the last reply was sent to it until
        the kernel had the next flow's first request, so at most one sendto
        longer than the silence was."""
        out, last = [], {}
        for port, k, arrived, answered in self.seen:
            if port in last and last[port][0] != k and arrived >= since:
                out.append([port, last[port][0], k, round(arrived - last[port][1], 4)])
            last[port] = (k, answered)
        return out

    def early(self, q, since=0):
        return [s for s in self.silences(since) if s[3] < q]


def listener(idle, vip=VIP, back=BACK, extra=''):
    return f'listen udp {vip[0]}:{vip[1]} {{ idle_timeout {idle} {extra}\n server {back[0]}:{back[1]} }}\n'


def ledger(a, b):
    d = {k: b[k] - a.get(k, 0) for k in b}
    refused = {k.split('"')[1]: v for k, v in d.items() if k.startswith('udp_flows_refused{') and v}
    return dict(opened=d['udp_sessions_opened'], refused=refused, dropped=d['udp_dropped'],
                admission=d['udp_rejected{direction="up",reason="admission"}'], source=d['udp_flows_refused{reason="source"}'],
                blamed=d['connect_failed'])


def late(a, td, row, check):
    q = 2.0
    z = Zl4(a, td, 'workers 1\nudp_reuse_after 2s\n' + listener('300ms'))
    lo, hi = PORTS
    require(lo == hi, 'one automatic port')
    p = Peers()
    first = p.client()
    p.ask(first)
    require(p.answered(first), 'the first flow is served')
    until(lambda: scrape()['udp_sessions_active'] == 0, 2, 'the flow ends')
    ended = p.last_use(lo)
    before = scrape()
    check('the port rests, held by zl4, and is no session', len(bound(lo)) == 1 and before['udp_ports_resting'] == 1 and
          before['udp_sessions_active'] == before['udp_sessions_retiring'] == 0, held=len(bound(lo)))

    asked = 0

    def refused_at(when):
        """A new client at `when` s after the first flow's last datagram."""
        nonlocal asked
        time.sleep(max(0, ended + when - now()))
        k = p.client()
        p.ask(k)
        asked += 1
        p.answered(k, 0.1)
        return p.port_of(k) is None and p.got[k] == []
    times = [0.7]
    ok = [refused_at(0.7)]
    if ok[0]:
        # Planted: a reply to the first client that comes after its flow.
        time.sleep(max(0, ended + 1.0 - now()))
        at_socket = bound(lo)
        p.back.sendto(b'late', (H, lo))
        planted = now()
        time.sleep(0.05)
        hit = bound(lo)
        require(len(hit) == 1 and (hit[0][0] > at_socket[0][0] or hit[0][1] > at_socket[0][1]),
                f'the late datagram arrived on the port: {at_socket} {hit}')
        for when in (1.3, q + 0.3, planted - ended + q - 0.25):
            times.append(round(when, 2))
            ok.append(refused_at(when))
        p.serve()
        strays = {k: g for k, g in p.got.items() if 'late' in g}
        check('the late datagram reaches no client', strays == {}, strays=strays)
        check('and starts the port\'s rest again', scrape()['udp_ports_rested_again'] == 1)
    check('a new flow is refused while the port rests, however often it asks', all(ok), at=times, refused=ok)
    led = ledger(before, scrape())
    check('each is refused and counted once, as the reuse distance and nobody\'s failure', led == dict(
        opened=0, refused=dict(reuse_distance=asked), dropped=asked, admission=asked, source=0, blamed=0), ledger=led)
    if all(ok):
        k = p.client()

        def served():
            p.ask(k)
            return p.answered(k, 0.05)
        until(served, 2 * q + 1, 'the port serves again')
        silent = p.last_use(lo) - planted
        check('once silent for the distance it serves the next client', silent >= q and p.port_of(k) == lo,
              silent_s=round(silent, 3), port=p.port_of(k))
    row['exit'] = z.stop()
    check('zl4 stops cleanly', row['exit'][0] == 0, exit=row['exit'][0])


def silent(a, td, row, check):
    z = Zl4(a, td, 'workers 1\nudp_reuse_after 1s\n' + listener('1200ms'))
    p = Peers()
    waits = []
    for _ in range(3):
        k = p.client()
        p.ask(k)
        require(p.answered(k), 'a flow is served')
        ended = p.last_use(PORTS[0])
        until(lambda: scrape()['udp_sessions_active'] == 0, 3, 'the flow ends')
        time.sleep(0.05)  # the few ms by which a clock may be behind
        waits.append(round(now() - ended, 2))
        free = scrape()['udp_ports_resting'] == 0 and bound(PORTS[0]) == []
        check(f'its port is free at once, and nothing rests ({len(waits)})', free)
        if not free:
            break
    else:
        check('no flow was refused', scrape()[REFUSED] == 0)
        early = p.early(1.0)
        check('and none got the port before the distance', early == [] and len(p.seen) == 3, early=early)
    row.update(idle_ended_after_s=waits, exit=z.stop())
    check('zl4 stops cleanly', row['exit'][0] == 0, exit=row['exit'][0])


def distance(a, td, row, check):
    q, secs, rate = 1.0, 8.0, 400
    z = Zl4(a, td, 'workers 2\nudp_reuse_after 1s\n' + listener('100ms'))
    p = Peers()
    t0 = now()
    for i in range(int(secs * rate)):
        while now() < t0 + i / rate:
            p.serve(max(0, t0 + i / rate - now()))
        p.ask(p.client())
        for k in [k for k in p.clients if k < p.n - 200]:  # long answered, or refused
            p.clients.pop(k).close()
    offered = p.n
    end = now() + 0.3
    while now() < end:
        p.serve(0.05)
    m = scrape()
    led = ledger({}, m)
    width = PORTS[1] - PORTS[0] + 1
    carried = width * (1 + int(secs / (q + 0.03)))
    early = p.early(q)
    wrong = [[k, g] for k, g in p.got.items() if g not in ([], [f're:{k}'])]
    gaps = [s[3] for s in p.silences()]
    row.update(offered=offered, opened=led['opened'], least_gap_s=round(min(gaps, default=0), 4), ports_reused=len(gaps),
               could=carried)
    require(len(gaps) >= 2 * width, f'ports were used again and again: {len(gaps)}')
    check('no port carries another flow before the distance', early == [], early=early[:5])
    check('every client gets its own reply or nothing', wrong == [], wrong=wrong[:5])
    r = led['refused']
    check('each offer is one opened flow or one refusal, all for the reuse distance', set(r) == {'reuse_distance'} and
          offered == led['opened'] + r['reuse_distance'] and led['opened'] == len(p.seen), ledger=led, offered=offered)
    check('each refusal is counted once everywhere, and no backend is blamed', led['dropped'] == led['admission'] ==
          sum(r.values()) and led['source'] == led['blamed'] == 0, ledger=led)
    check('the ports carry most of what they can', led['opened'] >= 0.8 * carried, opened=led['opened'], could=carried)
    row['exit'] = z.stop()
    check('zl4 stops cleanly', row['exit'][0] == 0, exit=row['exit'][0])


def successor(a, td, row, check, kill, beside=False):
    q, who = 3.0, 'the other run' if beside else 'the successor'
    conf = 'workers 2\nudp_reuse_after 3s\n' + listener('400ms' if not kill else '0')
    vip = VIP
    if beside:
        vip = OTHER
        z = Zl4(a, td, conf.replace(f':{VIP[1]}', f':{OTHER[1]}'), STATS2)
        other = Zl4(a, td, conf)
        end = now() + q - 0.5
        kept = [zl4.text().count('last uses are kept in') for zl4 in (z, other)]
        check('both runs have the table', kept == [1, 1], held=kept)
        # A run that could not have it would soon serve all the same.
        time.sleep(end - now())
    else:
        z = Zl4(a, td, conf)
        require('last uses are kept in' in z.text(), 'the run keeps a table: ' + z.text()[-600:])
    p = Peers()
    # 24 of the 64 ports. A new flow draws at most 16. With 40 resting, all that
    # one flow drew did in one run of some 465, and it was refused, as designed;
    # so may be one that comes right after a long search in the next second
    # (port_search.zig). With 24 it was none of 1.5 million simulated runs.
    olds = [p.client() for _ in range(24)]
    for k in olds:
        p.ask(k, vip)
    require(all(p.answered(k, 1) for k in olds), 'the first run serves its clients')
    used = {p.port_of(k): p.last_use(p.port_of(k)) for k in olds}
    require(len(used) == 24, 'on 24 ports')
    if not kill:
        until(lambda: scrape()['udp_sessions_active'] == 0, 2, 'its flows end')
    rc = z.stop(signal.SIGKILL if kill else signal.SIGTERM)[0]
    dead = now()
    require(rc == (-9 if kill else 0), f'the first run ended as asked: {rc}')
    until(lambda: not any(bound(port) for port in used), 2, 'its ports are nobody\'s')
    z = other if beside else Zl4(a, td, conf)
    up = now()
    # 40 of the 64 ports were never used: the next flows' to have at once.
    news = [p.client() for _ in range(12)]
    first = None
    for k in news:
        p.ask(k)
        if p.answered(k) and first is None:
            first = round((now() - up) * 1e3, 1)
    n = sum(p.got[k] == [f're:{k}'] for k in news)
    got = {p.port_of(k) for k in news} - {None}
    row.update(first_ms=first, start_ms=z.start_ms, turned_down=scrape()['udp_ports_resting'])
    require(now() < min(used.values()) + q, 'all of that within the distance')
    check(f'{who} serves every new client, each its own reply once', n == 12, served=n)
    check(f'{who} serves new clients at once', n == 12 and first is not None and first <= 100, served=n, first_ms=first)
    check('on no port the run before used too recently', not got & set(used), taken=sorted(got & set(used)))
    # Later every port serves again, each after its rest.
    time.sleep(max(0, (dead if kill else max(used.values())) + q + 0.3 - now()))
    more, end = 0, now() + 3 * q
    while len({s[0] for s in p.seen if s[2] > up} & set(used)) < 12:
        require(now() < end, f'the first run\'s ports serve again: {more} more flows asked for')
        k = p.client()
        p.ask(k)
        p.answered(k, 0.05)
        more += 1
    early = p.early(q, since=up)
    check('and on those only after the distance', early == [], early=early[:5])
    row['exit'] = z.stop()
    check('zl4 stops cleanly', row['exit'][0] == 0, exit=row['exit'][0])


def heard(a, td, row, check, end):
    q = 4.0
    conf = 'workers 1\nudp_reuse_after 4s\ndrain_timeout 0\nstop_timeout 1s\n' + listener('300ms')
    z = Zl4(a, td, conf)
    port = PORTS[0]
    require(port == PORTS[1], 'one automatic port')
    p = Peers()
    first = p.client()
    p.ask(first)
    require(p.answered(first), 'the first flow is served')
    until(lambda: scrape()['udp_ports_resting'] == 1, 2, 'the flow ends and its port rests')
    if end == 'cut':
        z.pid = z.p.pid
        # In its tick it does not, at that instant: look again, for 2 s.
        look_end, tids, row['tries'] = now() + 2, [], 0
        while len(tids) != 1 and now() < look_end:
            time.sleep(0.01 if row['tries'] else 0)
            row['tries'] += 1
            tids = [t for t in map(int, os.listdir(f'/proc/{z.pid}/task'))
                    if Path(f'/proc/{z.pid}/task/{t}/syscall').read_text().split()[0] == str(NR['enter'])]
        require(len(tids) == 1, f'one worker waits in its ring: {tids}')
        Stopped(z, tids[0])
    time.sleep(max(0, p.last_use(port) + 2.5 - now()))
    before = bound(port)
    require(len(before) == 1, f'zl4 holds the port: {before}')
    # Planted: a reply to the first client that comes after its flow.
    p.back.sendto(b'late', (H, port))
    planted = now()
    hit = bound(port)
    require(len(hit) == 1 and hit[0][0] > before[0][0], f'the late datagram arrived on the port: {before} {hit}')
    rc, took = z.stop(signal.SIGKILL if end == 'kill' else signal.SIGTERM)
    require(rc == dict(stop=0, cut=3, kill=-9)[end], f'the run ended as asked: {rc}')
    until(lambda: not bound(port), 2, 'the port is nobody\'s')
    require(now() < planted + 1.4, 'the run ended before the port had rested without the late datagram')
    z = Zl4(a, td, conf)
    k = p.client()

    def served():
        p.ask(k)
        return p.answered(k, 0.05)
    until(served, 3 * q, 'the port serves again')
    silent = next(s[2] for s in p.seen if s[1] == k) - planted
    row.update(end_ms=took, start_ms=z.start_ms)
    check('the next run\'s flow has the port only after the distance from the late datagram', p.port_of(k) == port and silent >= q,
          silent_s=round(silent, 3), port=p.port_of(k))
    # What an orderly end saw is written down; after another, the port rests
    # from when the next run finds it.
    check('and no later than the rule asks', silent <= q + (0.5 if end == 'stop' else 1.5), silent_s=round(silent, 3))
    row['exit'] = z.stop()
    check('zl4 stops cleanly', row['exit'][0] == 0, exit=row['exit'][0])


def untrusted(a, td, row, check, held_s=0.0):
    q = 2.0
    shm = Path('/dev/shm') / f'zl4-reuse-test-{os.getpid()}'
    shm.mkdir(mode=0o700)
    try:
        conf = f'workers 1\nudp_reuse_after 2s\nstart_wait 5s\nudp_reuse_dir {shm}\n' + listener('300ms')
        z = Zl4(a, td, conf)
        z.stop()
        made = list(shm.iterdir())
        require(len(made) == 1 and made[0].stat().st_mode & 0o7777 == 0o600, f'the table is this user\'s alone: {made}')
        made[0].chmod(0o666)
        if held_s:
            foreign = udp(*VIP)
            threading.Timer(held_s, foreign.close).start()
        z = Zl4(a, td, conf)
        up = now()
        waited = re.search(r'start waited (\d+) ms', z.text())
        if held_s:
            check('the start waits for the socket that holds its port', waited and int(waited[1]) >= 500, waited_ms=waited and int(waited[1]))
        else:
            require(not waited, 'nobody holds the port')
        said = [ln for ln in z.text().splitlines() if 'which ports an earlier run used' in ln]
        check('the start says that it cannot trust the table, and what follows', len(said) == 1 and '[warn ]' in said[0] and
              'reuse_distance' in said[0] and str(made[0]) in said[0], said=said)
        p = Peers()
        while now() < up + q - 0.3 and not p.seen:
            k = p.client()
            p.ask(k)
            p.answered(k, 0.1)
        m = scrape()
        check('no new flow is opened for the distance', p.seen == [] and m['udp_sessions_opened'] == 0 and m[REFUSED] == p.n,
              refused=m[REFUSED], asked=p.n)
        time.sleep(max(0, up + q + 0.05 - now()))
        k = p.client()
        p.ask(k)
        check('and then every one', p.answered(k))
        row['exit'] = z.stop()
        check('zl4 stops cleanly', row['exit'][0] == 0, exit=row['exit'][0])
    finally:
        for f in shm.iterdir():
            f.unlink()
        shm.rmdir()


def limit(a, td, row, check):
    most, limited = 8, f'udp/{OTHER[0]}:{OTHER[1]}'
    z = Zl4(a, td, 'workers 2\nudp_reuse_after 5s\n' + listener('10s', OTHER, GONE, '' if a.fault else f'max_source_ports {most}') + listener('10s'))
    p = Peers()
    backend = udp(*GONE)  # takes requests, answers none

    def asked(clients):
        """The listener's ports as zl4 and the kernel have them, once `clients` have asked."""
        for k in clients:
            p.ask(k, OTHER)
            time.sleep(0.002)
        time.sleep(0.2)
        rows = [ln.split() for ln in Path('/proc/net/udp').read_text().splitlines()[1:]]
        return scrape(), sum(int(f[2].split(':')[1], 16) == GONE[1] for f in rows)
    first = [p.client() for _ in range(40)]
    m, held = asked(first)
    said = {k: m.get(f'udp_source_ports{k}{{listener="{limited}"}}') for k in ('', '_max')}
    check('the listener opens no more flows than it may have ports', held == most and m['udp_sessions_opened'] == most, held=held,
          opened=m['udp_sessions_opened'])
    check('zl4 says what it has and what it may have', said == {'': most, '_max': most}, seen=said)
    check('the flows past it are refused, by their own reason', m[LIMITED] == 32 and m[REFUSED] == 0, refused=m[LIMITED])
    # Now nobody listens at GONE: each request is refused there (ICMP), which
    # ends its flow, and its port rests.
    backend.close()
    m, held = asked(first + [p.client() for _ in range(200)])
    row['resting'] = m['udp_ports_resting']
    require(m['udp_sessions_active'] == 0 and m['udp_ports_resting'] > 0, 'the listener\'s flows ended')
    check('nor does it rest more once they have ended', held <= most and m['udp_ports_resting'] == held == m.get(f'udp_source_ports{{listener="{limited}"}}'),
          held=held)
    quiet = [p.client() for _ in range(40)]
    for k in quiet:
        p.ask(k)
    n = sum(p.answered(k) for k in quiet)
    check('every new client of the other listener is served', n == 40, served=n)
    row['exit'] = z.stop()
    check('zl4 stops cleanly', row['exit'][0] == 0, exit=row['exit'][0])


def stop(a, td, row, check):
    want = 2000
    z = Zl4(a, td, f'workers 1\nmax_conns 8192\nudp_reuse_after 60s\n{listener("200ms")}')
    p = Peers()
    base = fds(z.p.pid)
    for i in range(want):
        p.ask(p.client())
        p.serve()
        if i % 64 == 63:
            time.sleep(0.01)
            p.serve()
            for k in [k for k in p.clients if p.got[k]]:
                p.clients.pop(k).close()
    until(lambda: (p.serve(), scrape()['udp_sessions_active'] == 0)[1], 10, 'the flows end')
    m = scrape()
    held = fds(z.p.pid) - base
    row.update(resting=m['udp_ports_resting'], descriptors=held)
    require(m['udp_ports_resting'] >= want * 0.99, f'the ports rest: {m["udp_ports_resting"]}')
    check('they are no sessions, and their slots are free', m['udp_sessions_active'] == m['udp_sessions_retiring'] == 0 and
          m['udp_sessions_allocatable'] == 8192, active=m['udp_sessions_active'], allocatable=m['udp_sessions_allocatable'])
    check('one descriptor each', 0 <= held - m['udp_ports_resting'] <= 4, descriptors=held, resting=m['udp_ports_resting'])
    row['exit'] = z.stop()
    check('zl4 stops cleanly', row['exit'][0] == 0, exit=row['exit'][0])
    check('and at once, not after drain_timeout', row['exit'][1] <= 1000, stop_ms=row['exit'][1])
    left = sum(
        PORTS[0] <= int(ln.split()[1].split(':')[1], 16) <= PORTS[1] for ln in Path('/proc/net/udp').read_text().splitlines()[1:])
    check('no port is held after the exit', left == 0, held=left)


PORTS = (0, 0)


def main():
    global PORTS
    ap = argparse.ArgumentParser()
    ap.add_argument('--bin')
    ap.add_argument('--case', choices=CASES)
    ap.add_argument('--label', default='')
    ap.add_argument('--fault', choices=('unlimited',), help='limit only')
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
        PORTS = tuple(map(int, Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split()))
        require(PORTS[0] > 5000, 'explicit ports lie below the automatic range')
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        require(hard >= 16384, f'hard nofile {hard}')
        resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
        exe = Path(a.bin).resolve(strict=True)
        a.bin = str(exe)
        row.update(kernel=platform.release(), machine=platform.machine(), range=list(PORTS),
                   boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                   netns=os.environ['ISOLATED_NET'], sha=hashlib.sha256(exe.read_bytes()).hexdigest(),
                   driver_sha=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                   version=sp.run([a.bin, '-V'], capture_output=True, text=True).stdout.strip())
        with tempfile.TemporaryDirectory(prefix='zl4-reuse-') as td:
            try:
                dict(late=late, silent=silent, distance=distance, untrusted=untrusted, limit=limit, stop=stop,
                     untrusted_wait=lambda *x: untrusted(*x, held_s=0.7),
                     restart=lambda *x: successor(*x, kill=False), killed=lambda *x: successor(*x, kill=True),
                     beside=lambda *x: successor(*x, kill=True, beside=True),
                     **{f'heard-{e}': (lambda *x, e=e: heard(*x, end=e)) for e in ('stop', 'cut', 'kill')})[a.case](a, td, row, check)
            finally:
                sp.run(['pkill', '-KILL', '-P', str(os.getpid())])
                row['log'] = [ln for f in sorted(Path(td).glob('log*')) for ln in f.read_text(errors='replace').splitlines()
                              if 'udp source ports' in ln or '[error]' in ln][:8]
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
