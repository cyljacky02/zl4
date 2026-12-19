"""Isolated real-ring competition between a short queue and a long queue.
Use sudo timeout 12s unshare -n python3 -IuB fair.py BINARY short|long.
Only the return path on A is shaped. No process stop or artificial CQEs.
"""
import os
from pathlib import Path
import re
import select
import socket
import subprocess as sp
import sys
import tempfile
import time

if not __debug__ or os.readlink('/proc/1/ns/net') == os.readlink('/proc/self/ns/net') or socket.if_nameindex() != [(1, 'lo')]:
    raise SystemExit('need a fresh isolated network namespace and assertions')
binary = os.path.abspath(sys.argv[1])
uid, gid = int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID'])
assert uid and sys.argv[2] in ('short', 'long')
first = 1 if sys.argv[2] == 'short' else 2
host = '127.0.0.1'


def cmd(line):
    return sp.check_output(line.split(), text=True).strip()


def udp(ip=host):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, 0))
    s.settimeout(1)
    return s


def stats():
    with socket.create_connection((host, 28727), 1) as s:
        s.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
        out = s.makefile('rb').read()
    fields = dict(re.findall(rb'^zl4_(\w+) (\d+)$', out, re.M))
    keys = ('bufs_held', 'buf_exhausted', 'udp_packets_up', 'udp_packets_down',
            'udp_dropped', 'io_errors', 'loop_iterations', 'cq_overflow', 'sq_full')
    return {k: int(fields[k.encode()]) for k in keys}


def queued(port):
    rows = [s.split() for s in Path('/proc/net/udp').read_text().splitlines()[1:]
            if s.split()[1].endswith(':%04X' % port)]
    assert len(rows) == 1
    return int(rows[0][4].split(':')[1], 16), int(rows[0][-1])


parent = os.open('/proc/self/ns/net', os.O_RDONLY)
os.unshare(os.CLONE_NEWNET)
child = os.open('/proc/self/ns/net', os.O_RDONLY)
os.setns(parent)
cmd('ip link set lo up')
cmd('ip link add slow type veth peer name peer')
cmd(f'ip link set peer netns /proc/{os.getpid()}/fd/{child}')
cmd('ip addr add 10.52.1.1/24 dev slow')
cmd('ip link set slow up')
os.setns(child)
cmd('ip addr add 10.52.1.2/24 dev peer')
cmd('ip link set peer up')
slow = udp('10.52.1.2')
slow.connect(('10.52.1.1', 27901))
os.setns(parent)
servers = [udp() for _ in range(4)]
clients = [slow, udp(), udp(), udp()]
for i in (1, 2, 3):
    clients[i].connect((host, 27901 + i))
config = '''workers 1
affinity off
max_conns 32
buffers 64
buffer_size 4096
sq_entries 128
stats 127.0.0.1:28727
tick 100ms
'''
for i, server in enumerate(servers):
    addr = host if i else '0.0.0.0'
    knob = '' if i else 'sndbuf 1'
    config += f'listen udp {addr}:{27901 + i} {{\n idle_timeout 0\n {knob}\n server {host}:{server.getsockname()[1]}\n}}\n'

with tempfile.TemporaryDirectory() as root:
    cfg, log = Path(root) / 'cfg', Path(root) / 'log'
    cfg.write_text(config)
    os.chown(root, uid, gid)
    os.chown(cfg, uid, gid)
    with log.open('w') as out:
        p = sp.Popen([binary, '-c', cfg], stdout=out, stderr=out, user=uid, group=gid, extra_groups=[])
    try:
        deadline = time.monotonic() + 4
        while '1/1 workers running' not in log.read_text():
            assert p.poll() is None and time.monotonic() < deadline, log.read_text()[:1200]
            time.sleep(.005)
        peers = []
        for c, server in zip(clients, servers):
            c.send(b'start')
            frame, peer = server.recvfrom(128)
            assert frame == b'start'
            peers.append(peer)
        servers[0].sendto(b'hello', peers[0])
        assert slow.recv(128) == b'hello'
        cmd('tc qdisc add dev slow root tbf rate 1kbit burst 1540 limit 262144')
        sent = 0
        for step in range(6):
            pending = stats()['bufs_held']
            if pending == 61:
                break
            assert 0 <= pending < 61 and sent + 61 - pending <= 64
            for _ in range(61 - pending):
                servers[0].sendto(bytes([sent]) * 1200, peers[0])
                sent += 1
            time.sleep(.05)
        pre = stats()
        assert pre['bufs_held'] == 61 and pre['udp_packets_down'] == sent + 1, pre
        sizes = {1: 6, 2: 150}
        got = {1: set(), 2: set()}
        wiring = {servers[i]: i for i in sizes}
        start = time.monotonic()
        short_ms = None

        def drain(deadline, enough):
            global short_ms
            while not enough() and time.monotonic() < deadline:
                for s in select.select(list(wiring), [], [], max(0, deadline-time.monotonic()))[0]:
                    i = wiring[s]
                    msg, peer = s.recvfrom(128)
                    assert len(msg) == 2 and msg[0] == i and msg[1] < sizes[i] and peer == peers[i]
                    assert msg not in got[i]
                    got[i].add(msg)
                    if i == 1 and len(got[i]) == sizes[i]:
                        short_ms = round((time.monotonic()-start)*1000, 2)

        for i in (first, 3-first):
            for j in range(sizes[i]):
                clients[i].send(bytes([i, j]))
            # Establish the order: the first listener consumes its three free
            # buffers, returns them, and is waiting before sending to the other.
            drain(start + .08, lambda: len(got[i]) >= 3)
            assert len(got[i]) >= 3, got
            assert queued(27901+i)[0] > 0
        drain(start + .56, lambda: False)
        clients[3].send(b'control')
        assert servers[3].recv(128) == b'control'
        after = stats()
        queues = [queued(27901+i) for i in (1, 2)]
        print(os.uname().release, Path(binary).parents[2].name, 'first', sys.argv[2], 'short', len(got[1]),
              'long', len(got[2]), 'at_ms', round((time.monotonic()-start)*1000), 'short_complete_ms', short_ms,
              'queues(bytes,drops)', queues, 'held', after['bufs_held'], 'control ok',
              'delta', {k: after[k] - v for k, v in pre.items()})
        assert after['bufs_held'] == 61 and not any(q[1] for q in queues)
        assert after['io_errors'] == after['udp_dropped'] == after['sq_full'] == after['cq_overflow'] == 0
        cmd('tc qdisc del dev slow root')
        drain(time.monotonic()+2, lambda: all(len(got[i]) == sizes[i] for i in sizes))
        assert all(len(got[i]) == sizes[i] and queued(27901+i) == (0, 0) for i in sizes)
        print('recovered', len(got[1]), len(got[2]))
    finally:
        if p.poll() is None:
            p.terminate()
            try:
                assert p.wait(3) == 0
            except sp.TimeoutExpired:
                p.kill()
                p.wait()
                raise
