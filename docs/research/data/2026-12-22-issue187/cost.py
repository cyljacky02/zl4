#!/usr/bin/env python3
"""What the reuse distance costs per new UDP flow (#187): worker CPU, kernel
memory, descriptors. A measurement, not a judged row; run by cost.sh.

  cost.py ROUNDS NAME=BINARY[,udp_reuse_after][,idle_timeout] ...

Each arm of each round: one worker, new flows at a steady rate, one request
and one reply each. After a warm-up of the longer of the arm's times, the
worker thread's CPU over the flows of 5 s, and Slab from /proc/meminfo against
the arm's start, per socket resting then. Prints one JSON row per arm and
round, then the medians.
"""
import json
import os
import re
import resource
import select
import signal
import socket
import statistics
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path

H, VIP, STATS, BACK = '127.0.0.1', ('127.0.0.1', 2801), ('127.0.0.1', 2803), ('127.0.0.1', 2804)
RATE, SECS = 2000, 5.0
now = time.monotonic


def scrape():
    with socket.create_connection(STATS, 5) as c:
        c.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
        return {k: int(v) for k, v in re.findall(r'^zl4_(\w+) (-?\d+)$', c.makefile('rb').read().decode(), re.M)}


def slab():
    return int(re.search(r'^Slab: +(\d+)', Path('/proc/meminfo').read_text(), re.M)[1])


def cpu(pid):
    """The busiest thread's CPU so far, ns: the one worker."""
    return max(int(Path(f'/proc/{pid}/task/{t}/schedstat').read_text().split()[0]) for t in os.listdir(f'/proc/{pid}/task'))


def ms(txt):
    return float(txt[:-2]) if txt.endswith('ms') else float(txt[:-1]) * 1000


def arm(name, spec, n0):
    binary, *rest = spec.split(',')
    after, idle = rest[0] if rest else '', rest[1] if len(rest) > 1 else '100ms'
    back = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    back.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
    back.bind(BACK)
    if not (echo := os.fork()):
        while True:
            d, p = back.recvfrom(2048)
            back.sendto(d, p)
    back.close()
    with tempfile.TemporaryDirectory(prefix='zl4-cost-') as td:
        Path(f'{td}/c').write_text(f'workers 1\naffinity off\nstats {H}:{STATS[1]}\nbuffers 1024\nbuffer_size 2048\nmax_conns 40000\ntick 20ms\n'
                                   + (f'udp_reuse_after {after}\n' if after else '')
                                   + f'listen udp {H}:{VIP[1]} {{ idle_timeout {idle}\n server {H}:{BACK[1]} }}\n')
        with open(f'{td}/log', 'w') as f:
            z = sp.Popen([binary, '-c', f'{td}/c'], stdout=f, stderr=f)
        while 'serving: ' not in Path(f'{td}/log').read_text():
            time.sleep(0.01)
        time.sleep(0.3)
        slab0, m0 = slab(), scrape()
        warm = max(ms(after or '0ms'), ms(idle)) / 1000 + 1
        live, n, replies, t0, start = {}, 0, 0, now(), None
        ep = select.epoll()
        while now() - t0 < warm + SECS:
            if start is None and now() - t0 >= warm:
                start = (cpu(z.pid), now(), n)
            while n < (now() - t0) * RATE:
                k = n0 + n
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.bind((f'127.{64 + (k >> 16)}.{k >> 8 & 255}.{k & 255}', 3500))
                s.sendto(b'x' * 64, VIP)
                live[s.fileno()] = s
                ep.register(s, select.EPOLLIN)
                n += 1
            for fd, _ in ep.poll(0.0005):
                s = live.pop(fd)
                replies += s.recv(2048) == b'x' * 64
                s.close()
        used, took = cpu(z.pid) - start[0], now() - start[1]
        m, slab1, fds = scrape(), slab(), len(os.listdir(f'/proc/{z.pid}/fd'))
        z.send_signal(signal.SIGTERM)
        t1 = now()
        rc = z.wait(20)
        stop_ms = (now() - t1) * 1e3
    os.kill(echo, signal.SIGKILL)
    os.waitpid(echo, 0)
    rests = m.get('udp_ports_resting', 0)
    return dict(arm=name, offered=n, answered=replies, flows_per_s=round((n - start[2]) / took), us_per_flow=round(used / 1e3 / (n - start[2]), 2),
                resting=rests, active=m['udp_sessions_active'], descriptors=fds, refused=n - m['udp_sessions_opened'] + m0['udp_sessions_opened'],
                slab_kb_per_held=round((slab1 - slab0) / max(1, rests + m['udp_sessions_active']), 2), stop_ms=round(stop_ms), exit=rc), n


def main():
    hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
    resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
    rows, n0 = [], 0
    arms = [a.split('=', 1) for a in sys.argv[2:]]
    for r in range(int(sys.argv[1])):
        for name, spec in arms if r % 2 == 0 else arms[::-1]:
            row, n = arm(name, spec, n0)
            n0 += n
            rows.append(dict(row, round=r))
            print(json.dumps(rows[-1]), flush=True)
    for name, _ in arms:
        mine = [r for r in rows if r['arm'] == name]
        print(json.dumps(dict(arm=name, rounds=len(mine), median={k: statistics.median(r[k] for r in mine) for k in (
            'us_per_flow', 'resting', 'descriptors', 'slab_kb_per_held', 'stop_ms', 'refused')},
            us_per_flow_range=[min(r['us_per_flow'] for r in mine), max(r['us_per_flow'] for r in mine)])))


main()
