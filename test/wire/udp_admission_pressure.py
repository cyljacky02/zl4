#!/usr/bin/env python3
"""Process / Wire: what refused new flows cost the flows a worker already has
(#167 G0, #168, #171).

One worker (two in `workers2`) serves an established UDP flow and an
established TCP relay in closed loops, while new flows are offered on another
listener of the same worker. Independent peers count: the pinger verifies
every echo, a backend of its own counts the new flows that reach it, and a
program outside zl4 holds the ports. zl4's own counters are read before and
after each step and must agree with what the peers offered and received.

  udp_admission_pressure.py --bin ZL4 --case CASE [--label L] | --list

Run it through udp_admission_pressure.sh: a fresh network namespace with only
`lo`, no root. Cases, by who holds the ports and in which automatic range
(small: 40000-40031; actual: the guest's own):

  held_small, held_actual    another program holds every port, spread over
                             three local addresses; UDP flows are refused
  own_actual                 zl4's own idle flows hold them
  split_actual               as held_actual for IPv4 with net.ipv6.bindv6only
                             1, so IPv6 has ports of its own: flows to an
                             IPv6 backend must all open meanwhile
  workers2_actual            as held_actual with two workers
  churn_small, churn_actual  16 or 300 ports left here and there, and flows
                             that end after 500 ms offered faster than ports
                             return: each a second after its last datagram,
                             the least `udp_reuse_after` (#187)
  churn_block_actual         the 300 are neighbours, and flows end after
                             100 ms: the kernel searches in port order, so
                             finding one takes far longer. First new flows
                             alone, as many as there are ports for: what each
                             costs the worker in CPU time is bounded, for a
                             share of the time says as much of the host
  tcp_half_actual            14,500 connections to one backend, just over half
                             the range: the kernel tries every port of one
                             parity before the other, and connections that
                             all get a port are offered
  tcp_held_actual            another program's TCP sockets hold every port
  tcp_conns_actual           connections to one backend hold every port
                             towards it; another backend stays reachable
  control                    the same offers with every port free
  contended                  every port free, and three busy loops share the
                             worker's CPU: nothing may be refused

Steps: no offer, then each rate, then no offer. `share` is a step's
exchanges per second over the mean of the two steps without an offer; the
declared floor is 0.5 for the UDP flow and for the TCP relay at every rate, in
the churn cases at every rate that refuses flows.
Recovery: while new flows are still offered and refused, the holder closes 64
ports (16 in the small range); the first flow must open within 250 ms of that
and the ports must be used, and used again as flows end.
Stop: SIGTERM comes while new flows are still offered and refused; the drain
must end with drain_timeout, 1 s, and at most 1 s more, with status 0.

Prints one JSON row. Exit 0 pass, 1 a product check failed, 2 the row says
nothing about zl4 (a precondition or the harness failed).
"""
import argparse
import hashlib
import json
import multiprocessing as mp
import os
from pathlib import Path
import platform
import random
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

CASES = ('held_small', 'held_actual', 'own_actual', 'split_actual', 'workers2_actual', 'churn_small',
         'churn_actual', 'churn_block_actual', 'tcp_half_actual', 'tcp_held_actual', 'tcp_conns_actual', 'control', 'contended')
H = '127.0.0.1'
EST_UDP, EST_TCP = (H, 2101), (H, 2102)      # listeners of the established pair
NEW_UDP, NEW_TCP, NEW_SIX = (H, 2103), (H, 2104), (H, 2106)
STATS = (H, 2105)
B_EST_UDP, B_EST_TCP = (H, 2201), (H, 2202)  # their backends
B_NEW_UDP, B_NEW_TCP, B_SIX = (H, 2203), (H, 2204), ('::1', 2206)
B_OTHER_TCP = (H, 2207)
FLOOR = 0.5          # the declared share
FIRST_OPEN_MS = 250  # the declared recovery bound
DRAIN_MS, STOP_SLACK_MS = 1000, 1000  # drain_timeout, and half the workers' grace after it
RATES = (400, 1600, 6400)
# Flows offered alone, and the CPU time each may take of the worker. It was
# 0.50 to 1.48 ms where the kernel searched for each, and is 0.08 to 0.19 (#171;
# arm64, Linux 6.12.115 and 6.18.68, ten times each), on x86_64 in CI up to
# 0.32. Asked three times, and the least is judged.
ALONE, ALONE_MS = 250, 0.35
STEP_S = 2.0
BACKLOG_S = 30  # for a worker that is behind to come to the last flow offered
now = time.monotonic
sock = socket.socket
V4, V6, DG, ST = socket.AF_INET, socket.AF_INET6, socket.SOCK_DGRAM, socket.SOCK_STREAM


class Precondition(Exception):
    pass


def require(ok, what):
    if not ok:
        raise Precondition(what)


def ports():
    return tuple(map(int, Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split()))


# --- peers, each its own process ------------------------------------------------

def child(fn, *a):
    """Run fn(conn, *a) in a process that dies with this one."""
    here, there = mp.Pipe()
    p = mp.Process(target=fn, args=(there, *a), daemon=True)
    p.start()
    there.close()
    here.proc = p
    return here


def ask(conn, *msg, timeout=30):
    if msg:
        conn.send(msg)
    require(conn.poll(timeout), f'a peer process answers {msg[:1]} in {timeout} s')
    return conn.recv()


def echo(conn):
    """The established pair's backend: echoes every datagram and every byte."""
    u = sock(V4, DG)
    u.bind(B_EST_UDP)
    ls = [socket.create_server(B_EST_TCP, backlog=64)]
    ep = select.epoll()
    by = {}
    for s in (u, *ls):
        by[s.fileno()] = s
        ep.register(s, select.EPOLLIN)
    conn.send('up')
    while True:
        for fd, _ in ep.poll():
            s = by[fd]
            if s is u:
                d, p = u.recvfrom(2048)
                u.sendto(d, p)
            elif s in ls:
                c, _ = s.accept()
                c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                by[c.fileno()] = c
                ep.register(c, select.EPOLLIN)
            else:
                try:
                    d = s.recv(65536)
                except OSError:
                    d = b''
                if d:
                    s.sendall(d)
                else:
                    ep.unregister(fd)
                    del by[fd]
                    s.close()


def pinger(conn, n):
    """n UDP flows and n TCP relays, one 64-byte exchange outstanding on each.
    `go SECS` answers, per flow, exchanges, wrong echoes, repeats after a
    silent second, and the longest wait of a finished exchange in ms."""
    us, ts = [], []
    for i in range(n):
        s = sock(V4, DG)
        s.bind((H, 2300 + i))
        s.connect(EST_UDP)
        us.append(s)
        t = sock(V4, ST)
        t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        t.bind((H, 2400 + i))
        t.settimeout(5)
        t.connect(EST_TCP)
        t.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        ts.append(t)
    fl = {}
    ep = select.epoll()
    for i, s in enumerate(us + ts):
        s.setblocking(False)
        fl[s.fileno()] = dict(s=s, udp=i < n, seq=0, at=0.0, buf=b'', idx=i)
        ep.register(s, select.EPOLLIN)

    def fire(f):
        f['seq'] += 1
        f['want'] = struct.pack('!IIQ', 0x5a4c3437, f['idx'], f['seq']) * 4
        f['at'] = now()
        f['s'].send(f['want'])
    conn.send('up')
    while True:
        secs = conn.recv()[0]
        for f in fl.values():
            f.update(ok=0, bad=0, again=0, worst=0.0)
            fire(f)
        end, stop = now() + secs, now() + secs + 3
        look = now() + 0.2
        open_ = set(fl)
        while open_ and now() < stop:
            for fd, _ in ep.poll(0.05):
                f = fl[fd]
                try:
                    d = f['s'].recv(2048)
                except OSError:
                    d = b''
                f['buf'] = d if f['udp'] else f['buf'] + d
                if not f['udp'] and d and len(f['buf']) < 64:
                    continue
                t = now()
                if f['buf'] != f['want']:
                    f['bad'] += 1
                    f['buf'] = b''
                    if not d:
                        ep.unregister(fd)
                        open_.discard(fd)
                    continue
                f['buf'] = b''
                f['worst'] = max(f['worst'], t - f['at'])
                if t < end:
                    f['ok'] += 1
                    fire(f)
                else:
                    open_.discard(fd)
            t = now()
            if t > look:
                look = t + 0.2
                for fd in list(open_):
                    f = fl[fd]
                    if f['udp'] and t - f['at'] > 1:  # UDP may lose; TCP may not
                        f['again'] += 1
                        f['s'].send(f['want'])
                        f['at'] = t
        conn.send([dict(udp=f['udp'], ok=f['ok'], bad=f['bad'], again=f['again'], late=fd in open_,
                        worst_ms=round(f['worst'] * 1e3, 1)) for fd, f in fl.items()])
        for fd in open_:  # a late echo belongs to no later step
            f = fl[fd]
            while f['udp'] and select.select([f['s']], [], [], 0.3)[0]:
                f['s'].recv(2048)


def new_backend(conn):
    """Where new flows go: counts datagrams by tag, and accepted connections;
    answers nothing. `open N` connects N times to its own TCP port first."""
    out, last = {}, {}
    u = sock(V4, DG)
    u.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
    u.bind(B_NEW_UDP)
    six = sock(V6, DG)
    six.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
    six.bind(B_SIX)
    t = socket.create_server(B_NEW_TCP, backlog=4096)
    o = socket.create_server(B_OTHER_TCP, backlog=4096)
    ep = select.epoll()
    for s in (conn, u, six, t, o):
        ep.register(s, select.EPOLLIN)
    held, holding = [], False  # the far ends of another program's connections
    conn.send('up')
    while True:
        for fd, _ in ep.poll():
            if fd == conn.fileno():
                m = conn.recv()
                if m[0] == 'counts':
                    conn.send((dict(out), dict(last)))
                elif m[0] == 'hold':  # keep, or stop keeping, what connects
                    holding = m[1]
                    conn.send(len(held))
            elif fd in (u.fileno(), six.fileno()):
                s = u if fd == u.fileno() else six
                try:
                    while True:
                        d = s.recvfrom(2048, socket.MSG_DONTWAIT)[0]
                        k = d[:6].decode()
                        out[k] = out.get(k, 0) + 1
                        last.setdefault(k, now())
                except BlockingIOError:
                    pass
            else:
                c, _ = (t if fd == t.fileno() else o).accept()
                if holding:
                    held.append(c)
                    continue
                k = 'tcp' if fd == t.fileno() else 'other'
                out[k] = out.get(k, 0) + 1
                c.close()


def offerer(conn, block=0):
    """`udp TAG RATE SECS VIP`: that many new UDP flows, each one datagram
    from an address and port never used before. `tcp` the same as connections,
    each read to its end. Answers how many were offered, when the first was,
    and how far behind schedule it ended. Offerers that run side by side need
    a `block` of addresses each."""
    conn.send('up')
    serial = block << 22
    while True:
        kind, tag, rate, secs, vip = conn.recv()
        t0, n, total = now(), 0, int(rate * secs)
        live, done, ep = {}, 0, select.epoll()
        while n < total or (live and now() < t0 + secs + 5):
            due = min(total, int((now() - t0) * rate) + 1)
            while n < due:
                serial += 1
                a = f'127.{64 + (serial >> 16) % 64}.{(serial >> 8) & 255}.{serial & 255}'
                s = sock(V4, DG if kind == 'udp' else ST)
                s.bind((a, 2500 + (serial >> 22)))
                if kind == 'udp':
                    s.sendto(tag.encode() + b':%d' % n, vip)
                    s.close()
                else:
                    s.setblocking(False)
                    s.connect_ex(vip)
                    live[s.fileno()] = s
                    ep.register(s, select.EPOLLIN)
                n += 1
            if live:
                for fd, _ in ep.poll(0):
                    s = live.pop(fd)
                    try:
                        s.recv(16)
                    except OSError:
                        pass
                    s.close()
                    done += 1
            time.sleep(0.0005)
        for s in live.values():
            s.close()
        ep.close()
        conn.send(dict(offered=n, began=t0, took=round(now() - t0, 3), ended=done))


def hog(conn, cpu):
    os.sched_setaffinity(0, {cpu})
    while True:
        pass


# --- zl4's own account ------------------------------------------------------------

SOURCE, RESTS = 'udp_flows_refused{reason="source"}', 'udp_flows_refused{reason="reuse_distance"}'
NAMES = (SOURCE, RESTS, 'udp_source_unavailable', 'udp_sessions_opened', 'udp_sessions_active',
         'udp_dropped', 'connect_failed', 'io_errors', 'udp_rejected{direction="up",reason="admission"}',
         'conns_accepted', 'conns_active', 'sq_full', 'stale_gen', 'stale_free')


scrapes = 0


def scrape():
    global scrapes
    scrapes += 1
    with sock(V4, ST) as c:  # from an explicit port: the automatic ones may all be held
        c.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        c.bind((f'127.0.1.{1 + scrapes // 1000 % 250}', 3000 + scrapes % 1000))
        c.settimeout(10)
        c.connect(STATS)
        c.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
        head, _, body = c.makefile('rb').read().partition(b'\r\n\r\n')
    m = re.search(rb'(?i)content-length: (\d+)', head)
    require(head.startswith(b'HTTP/1.1 200') and m and int(m[1]) == len(body), 'a whole /metrics answer')
    got = re.findall(r'^zl4_(\S+) (-?\d+)$', body.decode(), re.M)
    require(len(got) == len(dict(got)), 'no series twice')
    d = {k: int(v) for k, v in got}
    return {k: d[k] for k in NAMES} | {'refused_other': sum(
        v for k, v in d.items() if k.startswith('udp_flows_refused{') and k not in (SOURCE, RESTS))}


def settled(limit=20, offered=0, since=None):
    """The counters once they stand still for 100 ms. Those of a worker that
    is held up stand still as well: with `offered` new flows since the
    counters and kernel drops `since`, only once each of them is accounted
    for. If some are not by the limit, the counters are given as they are,
    for the account to be judged."""
    last, end = scrape(), now() + limit
    while now() < end:
        time.sleep(0.1)
        s = scrape()
        if s == last and (not offered or accounted(s, *since) >= offered):
            return s
        last = s
    require(offered, f'counters settle in {limit} s')
    return last


def accounted(s, s0, drops0):
    return sum(s[k] - s0[k] for k in ('udp_sessions_opened', SOURCE, RESTS, 'refused_other')) + udp_drops(NEW_UDP[1]) - drops0


def diff(a, b):
    return {k: a[k] - b[k] for k in a}


def udp_drops(port):
    """Datagrams the kernel dropped at the listeners on `port`, before zl4."""
    return sum(int(f[12]) for f in (ln.split() for ln in Path('/proc/net/udp').read_text().splitlines()[1:])
               if int(f[1].split(':')[1], 16) == port)


def thread_ns(pid):
    return {t: int(Path(f'/proc/{pid}/task/{t}/schedstat').read_text().split()[0]) for t in os.listdir(f'/proc/{pid}/task')}


def hold(kind, lo, hi, leave=()):
    """Another program's sockets on the automatic ports still free: UDP or
    TCP, spread over three local addresses, the ports in `leave` left alone."""
    out = []
    for p in range(lo, hi + 1):
        if p in leave:
            continue
        s = sock(V4, kind)
        try:
            s.bind((f'127.0.0.{1 + p % 3}', p))
            out.append(s)
        except OSError:
            s.close()
    return out


def run(a, row, check):
    lo, hi = ports()
    small, case = a.case.endswith('_small'), a.case
    tcp, churn = case.startswith('tcp_'), case.startswith('churn_')
    half = case == 'tcp_half_actual'
    free_case = case in ('control', 'contended')
    workers = 2 if case.startswith('workers2') else 1
    width = hi - lo + 1
    row.update(range=[lo, hi], workers=workers)
    require(lo > 5000, 'explicit ports lie below the automatic range')
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    require(hard >= 4 * width + 4096, f'hard nofile {hard}')
    resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
    peers = dict(echo=child(echo), new=child(new_backend), offer=child(offerer))
    for p in peers.values():
        ask(p)
    idle_ms = 0 if case == 'own_actual' else 100 if case == 'churn_block_actual' else 500
    idle = f'{idle_ms}ms' if idle_ms else '0'
    six = f'listen udp {H}:{NEW_SIX[1]} {{ idle_timeout {idle}\n server [::1]:{B_SIX[1]} }}\n' if case == 'split_actual' else ''
    second = f' server {H}:{B_OTHER_TCP[1]}\n balance round_robin\n retries 1\n' if case == 'tcp_conns_actual' else ''
    with tempfile.TemporaryDirectory(prefix='zl4-press-') as td:
        cfg, log = Path(td) / 'c', Path(td) / 'log'
        cfg.write_text(f'''workers {workers}
affinity off
stats {H}:{STATS[1]}
buffers 4096
buffer_size 2048
max_conns {2 * width + 8192}
tick 20ms
udp_reuse_after 1s
drain_timeout {DRAIN_MS}ms
listen udp {H}:{EST_UDP[1]} {{ idle_timeout 0
 server {H}:{B_EST_UDP[1]} }}
listen tcp {H}:{EST_TCP[1]} {{ idle_timeout 0
 server {H}:{B_EST_TCP[1]} }}
listen udp {H}:{NEW_UDP[1]} {{ idle_timeout {idle}
 rcvbuf 4194304
 server {H}:{B_NEW_UDP[1]} }}
listen tcp {H}:{NEW_TCP[1]} {{ server {H}:{B_NEW_TCP[1]}
{second}}}
{six}''')
        with log.open('w') as f:
            z = sp.Popen([a.bin, '-c', str(cfg)], stdout=f, stderr=f)
        try:
            end = now() + 15
            while '[info ] serving: ' not in log.read_text(errors='replace'):
                require(z.poll() is None and now() < end, 'zl4 serves: ' + log.read_text(errors='replace')[-600:])
                time.sleep(0.02)
            ping = child(pinger, 4 if workers == 2 else 1)
            ask(ping)
            ask(ping, 0.2)
            hogs = []
            if case == 'contended':
                busiest = max(thread_ns(z.pid).items(), key=lambda kv: kv[1])[0]
                for t in os.listdir(f'/proc/{z.pid}/task'):
                    os.sched_setaffinity(int(t), {1})
                row['worker_thread'] = busiest
                hogs = [child(hog, 1) for _ in range(3)]

            def full(kind, to):
                s = sock(V4, kind)
                s.setblocking(False)
                e = s.connect_ex(to)
                s.close()
                return e in (11, 99)  # EAGAIN, EADDRNOTAVAIL

            # Take the ports, and let an independent program say they are gone.
            leave = 0
            held = []
            if case in ('held_small', 'held_actual', 'split_actual', 'workers2_actual'):
                held = hold(DG, lo, hi)
            elif churn:
                leave = 16 if small else 300
                free = range(hi + 1 - leave, hi + 1) if 'block' in case else random.Random(171).sample(range(lo, hi + 1), leave)
                held = hold(DG, lo, hi, set(free))
            elif case == 'tcp_held_actual':
                held = hold(ST, lo, hi)
                # A port one connection uses cannot be bound, but a connect to
                # another address may still share it: take that too.
                s = sock(V4, ST)
                while s.connect_ex(B_NEW_TCP) == 0:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
                    held.insert(0, s)
                    s = sock(V4, ST)
                s.close()
            elif case in ('tcp_conns_actual', 'tcp_half_actual'):
                ask(peers['new'], 'hold', True)
                for _ in range(14500 if half else width):
                    s = sock(V4, ST)
                    if s.connect_ex(B_NEW_TCP) != 0:
                        s.close()
                        break
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))  # leaves no TIME_WAIT
                    held.append(s)
                time.sleep(0.3)
                ask(peers['new'], 'hold', False)
            elif case == 'own_actual':
                for k in range(30):
                    ask(peers['offer'], 'udp', f'fill{k:02}', 6000, 1.0, NEW_UDP, timeout=60)
                    settled(60)
                    if full(DG, B_NEW_UDP):
                        break
            row['held_by_another'] = len(held)

            require(not half or width / 2 < len(held) < width, f'just over half the ports are in use: {len(held)}')
            if not free_case and not churn and not half:
                require(full(ST if tcp else DG, B_NEW_TCP if tcp else B_NEW_UDP), 'no automatic port is left')

            if case == 'churn_block_actual':
                opened, each = [], []
                for n in range(3):
                    s0, d0, c0 = settled(60), udp_drops(NEW_UDP[1]), thread_ns(z.pid)
                    o = ask(peers['offer'], 'udp', f'alone{n}', RATES[0], ALONE / RATES[0], NEW_UDP)
                    opened.append(settled(BACKLOG_S, o['offered'], (s0, d0))['udp_sessions_opened'] - s0['udp_sessions_opened'])
                    each.append(round(max(v - c0.get(t, 0) for t, v in thread_ns(z.pid).items()) / 1e6 / max(1, opened[-1]), 3))
                    time.sleep(1.3)  # its ports rest
                check('new flows alone, fewer than the ports left, are all opened', opened == [ALONE] * 3, opened=opened)
                # A stalled host adds to a time and takes nothing off it.
                check('a new flow costs the worker no long search where the ports left are neighbours', min(each) <= ALONE_MS,
                      ms_each=each, bound_ms=ALONE_MS)
            before = settled(60)
            steps, kind = [], 'tcp' if tcp else 'udp'
            rates = RATES if not tcp else (400, 1000, 3000) if half else (100, 400, 1600)
            for i, rate in enumerate((0, *rates, 0)):
                tag, tag6 = f'step{i:02}', f'six_{i:02}'
                s0, n0, d0 = settled(60), ask(peers['new'], 'counts')[0], udp_drops(NEW_UDP[1])
                c0, t0 = thread_ns(z.pid), now()
                ping.send((STEP_S,))
                if rate:
                    peers['offer'].send((kind, tag, rate, STEP_S - 0.1, NEW_TCP if tcp else NEW_UDP))
                if rate and six:
                    sixer = child(offerer, i)
                    ask(sixer)
                    sixer.send(('udp', tag6, 100, STEP_S - 0.1, NEW_SIX))
                flows = ask(ping, timeout=60)
                took = now() - t0
                cpu = max(v - c0.get(t, 0) for t, v in thread_ns(z.pid).items()) / 1e9 / took
                o = ask(peers['offer'], timeout=90) if rate else dict(offered=0)
                o6 = ask(sixer, timeout=90)['offered'] if rate and six else 0
                if rate and six:
                    sixer.proc.kill()
                t1 = now()
                s1 = settled(BACKLOG_S, 0 if tcp else o['offered'] + o6, (s0, d0))
                waited = round(now() - t1, 1)
                spent = max(v - c0.get(t, 0) for t, v in thread_ns(z.pid).items())
                n1, end = ask(peers['new'], 'counts')[0], now() + 5
                while not tcp and sum(n1.values()) - sum(n0.values()) < s1['udp_sessions_opened'] - s0['udp_sessions_opened'] and now() < end:
                    time.sleep(0.1)  # its queue is still being read
                    n1 = ask(peers['new'], 'counts')[0]
                steps.append(dict(rate=rate, offered=o['offered'], offered_six=o6, behind_s=round(o.get('took', 0) - STEP_S, 2),
                                  udp_per_s=round(sum(f['ok'] for f in flows if f['udp']) / STEP_S),
                                  tcp_per_s=round(sum(f['ok'] for f in flows if not f['udp']) / STEP_S),
                                  udp_worst_ms=max(f['worst_ms'] for f in flows if f['udp']),
                                  tcp_worst_ms=max(f['worst_ms'] for f in flows if not f['udp']),
                                  wrong=sum(f['bad'] for f in flows), repeated=sum(f['again'] for f in flows),
                                  slowest_flow=min(f['ok'] for f in flows), worker_cpu=round(cpu, 2), worker_ms=round(spent / 1e6, 1),
                                  accounted_after_s=waited,
                                  kernel_dropped=udp_drops(NEW_UDP[1]) - d0, zl4=diff(s1, s0),
                                  reached={k: v - n0.get(k, 0) for k, v in n1.items() if v != n0.get(k, 0)}))
            row['steps'] = steps
            still = settled()
            base = {k: (steps[0][k] + steps[-1][k]) / 2 for k in ('udp_per_s', 'tcp_per_s')}
            require(case == 'contended' or min(base.values()) >= 200, f'the unloaded pair is live: {base}')
            offers = [s for s in steps if s['rate']]
            for s in offers:
                s['udp_share'] = round(s['udp_per_s'] / max(1, base['udp_per_s']), 3)
                s['tcp_share'] = round(s['tcp_per_s'] / max(1, base['tcp_per_s']), 3)
            floor = 0.0 if case == 'contended' else FLOOR
            # A churn step that refused nothing had a port for every flow. What
            # it cost is the price of serving them: recorded, not judged.
            judged = [s for s in offers if not churn or s['zl4'][SOURCE] + s['zl4'][RESTS]]
            check('the established UDP flow keeps its share', judged and all(s['udp_share'] >= floor for s in judged),
                  shares=[s['udp_share'] for s in offers], floor=floor, judged=[s['rate'] for s in judged])
            check('the established TCP relay keeps its share', judged and all(s['tcp_share'] >= floor for s in judged),
                  shares=[s['tcp_share'] for s in offers], floor=floor, judged=[s['rate'] for s in judged])
            if workers == 2:  # both workers have some of them
                least = (steps[0]['slowest_flow'] + steps[-1]['slowest_flow']) / 2
                check('every established flow goes on', not least or all(s['slowest_flow'] > 0 for s in offers),
                      slowest=[s['slowest_flow'] for s in offers])
                check('no established flow is left behind', all(s['slowest_flow'] >= 0.25 * least for s in offers),
                      slowest=[s['slowest_flow'] for s in offers], unloaded=least)
            check('every echo is exact and none is lost', all(s['wrong'] == 0 and s['repeated'] == 0 for s in steps))
            z4 = lambda s, k: s['zl4'][k]
            refusals = lambda s: z4(s, SOURCE) + z4(s, RESTS)
            if not tcp:
                # Where flows end, the ports they used rest: a refusal then is
                # for that. Where none has, it is for want of a port.
                check('each offered datagram is one opened flow or one refusal, for want of a port that has rested',
                      all(s['offered'] + s['offered_six'] == z4(s, 'udp_sessions_opened') + refusals(s) + s['kernel_dropped'] and
                          z4(s, 'refused_other') == 0 and (churn or six or z4(s, RESTS) == 0) for s in steps),
                      seen=[[s['offered'] + s['offered_six'], z4(s, 'udp_sessions_opened'), z4(s, SOURCE), z4(s, RESTS),
                             s['kernel_dropped']] for s in steps])
                check('each refusal is counted once everywhere it is counted',
                      all(z4(s, SOURCE) == z4(s, 'udp_source_unavailable') and refusals(s) == z4(s, 'udp_dropped') ==
                          z4(s, 'udp_rejected{direction="up",reason="admission"}') for s in steps))
                check('the backend received exactly the opened flows',
                      all(sum(s['reached'].values()) == z4(s, 'udp_sessions_opened') for s in steps))
            check('no refusal is the backend\'s', all(z4(s, 'io_errors') == 0 for s in steps) and
                  (tcp or all(z4(s, 'connect_failed') == 0 for s in steps)) and 'is DOWN' not in log.read_text(errors='replace'))
            check('no stale completion, no full ring', all(still[k] == before[k] for k in ('sq_full', 'stale_gen', 'stale_free')))
            if free_case:
                check('with ports free nothing is refused', all(refusals(s) == 0 for s in steps),
                      refused=[refusals(s) for s in steps])
            elif churn:
                # What the ports can serve: each is out for the second it rests,
                # its flow's idle time included, and up to two ticks, whatever
                # is offered.
                can = leave * (STEP_S - 0.1) / (max(idle_ms / 1e3, 1.0) + 0.05)
                least = 0.1 if 'block' in case else 0.5
                check('some flow opens at every rate while ports return', all(z4(s, 'udp_sessions_opened') > 0 for s in offers))
                check('admission goes on while ports return', all(z4(s, 'udp_sessions_opened') >= least * min(s['offered'], can) for s in offers),
                      opened=[z4(s, 'udp_sessions_opened') for s in offers], could=round(can), floor=least)
                check('the pressure is real: flows were refused', sum(refusals(s) for s in offers) > 0)
            elif not tcp:
                opened = [z4(s, 'udp_sessions_opened') for s in offers]
                check('nothing opens without a port', opened == [s['offered_six'] for s in offers], opened=opened)
            if case == 'tcp_conns_actual':
                got = [s['reached'].get('other', 0) for s in offers]
                check('the backend with ports left serves every connection', got == [s['offered'] for s in offers],
                      got=got, offered=[s['offered'] for s in offers])

            if half:
                got = [s['reached'].get('tcp', 0) for s in offers]
                check('every connection reaches the backend', got == [s['offered'] for s in offers] and
                      all(z4(s, 'connect_failed') == 0 for s in offers), got=got, offered=[s['offered'] for s in offers])

            # Ports return.
            if held and not churn and not half:
                k = 16 if small else 64
                gone = held[-k:]
                del held[-k:]
                s0 = settled()
                rate, wait, secs = 400, 0.8, 2.5 if tcp else 3.5
                peers['offer'].send(('tcp' if tcp else 'udp', 'back00', rate, secs, NEW_TCP if tcp else NEW_UDP))
                time.sleep(wait)
                for s in gone:
                    s.close()
                back_at = now()
                del gone
                o = ask(peers['offer'])
                if tcp:
                    time.sleep(0.2)
                    d = diff(settled(), s0)
                    c = ask(peers['new'], 'counts')[0].get('tcp', 0)
                    row['recovery'] = dict(freed=k, offered=o['offered'], reached=c, zl4=d)
                    # Each closes at once and gives its port back, so 64
                    # carry them all; half of them are the other backend's.
                    due = round(rate * (secs - wait - FIRST_OPEN_MS / 1e3) / (2 if case == 'tcp_conns_actual' else 1))
                    check('a connection reaches the backend once ports return', c > 0, reached=c)
                    check('connections reach the backend again once ports return', c >= 0.9 * due, reached=c, due=due)
                else:
                    d = diff(settled(), s0)
                    n, at = ask(peers['new'], 'counts')
                    first = round((at['back00'] - back_at) * 1e3, 1) if 'back00' in at else None
                    row['recovery'] = dict(freed=k, offered=o['offered'], first_ms=first, zl4=d)
                    check('a new flow opens once ports return', first is not None)
                    check('every flow opened on a returned port reached the backend', d['udp_sessions_opened'] == n.get('back00', 0),
                          opened=d['udp_sessions_opened'], reached=n.get('back00', 0))
                    check('the first new flow opens within the bound once ports return', first is not None and first <= FIRST_OPEN_MS,
                          first_ms=first, bound_ms=FIRST_OPEN_MS)
                    # Each is out for a second at a time, so in the rest of
                    # the offer it can carry two flows and more.
                    check('the returned ports are used, and used again', n.get('back00', 0) >= 2 * k and
                          d['udp_sessions_opened'] == n['back00'], opened=d['udp_sessions_opened'], freed=k)
            for h in hogs:
                h.proc.kill()
            # The stop comes while new flows are still offered and refused:
            # neither the worker's rests nor its retries may hold the drain.
            # The pinger's relay is never finished, so drain_timeout ends it.
            if not free_case and not half:
                peers['offer'].send((kind, 'stop00', rates[1], 4.0, NEW_TCP if tcp else NEW_UDP))
                time.sleep(0.5)
            z.send_signal(signal.SIGTERM)
            t0 = now()
            rc = z.wait(15)
            took = round((now() - t0) * 1e3)
            check('zl4 stops cleanly', rc == 0, exit=rc)
            check('its drain ends within the bound, offers or not', took <= DRAIN_MS + STOP_SLACK_MS, stop_ms=took,
                  bound_ms=DRAIN_MS + STOP_SLACK_MS)
        finally:
            if z.poll() is None:
                z.kill()
                z.wait()
            text = log.read_text(errors='replace')
            row['log'] = text.splitlines()[:2]
            row['log_errors'] = sorted(set(re.findall(r'(?m)^.*\[(?:error|warn).*$', text)))[:10]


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
        exe = Path(a.bin).resolve(strict=True)
        a.bin = str(exe)
        row.update(kernel=platform.release(), machine=platform.machine(), nproc=os.cpu_count(),
                   boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                   netns=os.environ['ISOLATED_NET'], sha=hashlib.sha256(exe.read_bytes()).hexdigest(),
                   driver_sha=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                   version=sp.run([a.bin, '-V'], capture_output=True, text=True).stdout.strip())
        run(a, row, check)
    except Precondition as e:
        row.update(verdict='error', precondition=str(e))
        print(json.dumps(row))
        return 2
    row['failed'] = [k for k, c in row['checks'].items() if not c['ok']]
    row['verdict'] = 'pass' if row['checks'] and not row['failed'] else 'fail'
    print(json.dumps(row))
    return 0 if row['verdict'] == 'pass' else 1


if __name__ == '__main__':
    mp.set_start_method('fork')
    sys.exit(main())
