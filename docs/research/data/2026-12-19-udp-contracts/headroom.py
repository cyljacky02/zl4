"""Real-ring UDP progress check, bounded. Disposable Linux VM only.
Run via sudo timeout 15s unshare -n python3 -IuB headroom.py BINARY HELD.
Two unrelated loopback listeners share the worker with a shaped return path.
"""
import os
from pathlib import Path
import re
import select
import signal
import socket
import subprocess as sp
import sys
import tempfile
import time

if not __debug__ or os.readlink('/proc/1/ns/net') == os.readlink('/proc/self/ns/net') or socket.if_nameindex() != [(1, 'lo')]:
    raise SystemExit('need a new isolated network namespace and assertions')
binary = os.path.abspath(sys.argv[1])
held = int(sys.argv[2])
large = '--defaults' in sys.argv
count = 8192 if large else 64
assert (7168 <= held <= 8189) if large else (54 <= held <= 61)
assert '--paced' not in sys.argv or '--live' in sys.argv
uid, gid = int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID'])
assert uid != 0
host = '127.0.0.1'


def cmd(line):
    return sp.check_output(line.split(), text=True).strip()


def udp(ip=host):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, 0))
    s.settimeout(2)
    return s


def metrics():
    with socket.create_connection((host, 28727), 1) as s:
        s.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
        out = s.makefile('rb').read()
    fields = dict(re.findall(rb'^zl4_(\w+) (\d+)$', out, re.M))
    keys = ('bufs_held', 'buf_exhausted', 'udp_packets_up', 'udp_packets_down',
            'udp_dropped', 'io_errors', 'loop_iterations', 'cq_overflow', 'sq_full')
    return {k: int(fields[k.encode()]) for k in keys}


def queue():
    rows = [s.split() for s in Path('/proc/net/udp').read_text().splitlines()[1:]
            if s.split()[1].endswith(':%04X' % 27902)]
    assert len(rows) == 1
    return int(rows[0][4].split(':')[1], 16), int(rows[0][-1])


def drain(server, out, deadline):
    while len(out) < 12 and time.monotonic() < deadline:
        if select.select([server], [], [], max(0, deadline - time.monotonic()))[0]:
            frame = server.recv(128)
            assert len(frame) == 1 and frame[0] < 12 and frame not in out
            out.add(frame)


# Both ends of the veth and all routes are private to this invocation.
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
slows = [udp('10.52.1.2') for _ in range(144 if large else 1)]
for s in slows:
    s.connect(('10.52.1.1', 27901))
slow = slows[0]
os.setns(parent)
servers = [udp() for _ in range(3)]
clients = [slow, udp(), udp()]
for i in (1, 2):
    clients[i].connect((host, 27901 + i))
config = '''workers 1
affinity off
max_conns 32
buffers 64
buffer_size 4096
sq_entries 128
stats 127.0.0.1:28727
tick 20ms
'''
if large:
    config = 'workers 1\naffinity off\nstats 127.0.0.1:28727\n'
for i, server in enumerate(servers):
    addr = host if i else '0.0.0.0'
    knob = '' if i or large else 'sndbuf 1'
    config += f'listen udp {addr}:{27901 + i} {{\n idle_timeout 0\n {knob}\n server {host}:{server.getsockname()[1]}\n}}\n'

with tempfile.TemporaryDirectory() as root:
    cfg = Path(root) / 'config'
    log = Path(root) / 'log'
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
        destinations = [peers[0]]
        for c in slows[1:]:
            c.send(b'start')
            token, dst = servers[0].recvfrom(128)
            assert token == b'start'
            destinations.append(dst)
        assert len(set(destinations)) == len(slows)
        # Warm ARP before the very low rate. The qdisc's next MTU takes >8 s.
        servers[0].sendto(b'hello', peers[0])
        assert slow.recv(128) == b'hello'
        cmd('tc qdisc add dev slow root tbf rate 1kbit burst 1540 limit 262144')
        sent = 0
        for step in range(6):
            pending = metrics()['bufs_held']
            if pending == held:
                break
            assert 0 <= pending < held and sent + held - pending <= 64 * len(slows)
            for _ in range(held - pending):
                servers[0].sendto(bytes([sent % 256]) * 1200, destinations[sent % len(slows)])
                sent += 1
                if large and sent % len(slows) == 0:
                    time.sleep(.0008)
            time.sleep(.08 if large else .05)
        before = metrics()
        assert before['bufs_held'] == held and before['udp_packets_down'] == sent + 1, before
        # Default: coalesce one ingress burst, then immediately resume.
        # --live: no stop or scheduling intervention at any point.
        if '--live' not in sys.argv:
            p.send_signal(signal.SIGSTOP)
            assert os.WIFSTOPPED(os.waitpid(p.pid, os.WUNTRACED)[1])
        for j in range(12):
            clients[1].send(bytes([j]))
            if '--paced' in sys.argv:
                time.sleep(.003)
        if '--live' not in sys.argv:
            p.send_signal(signal.SIGCONT)
        seen = set()
        start = time.monotonic()
        drain(servers[1], seen, start + .4)
        clients[2].send(b'control')
        assert servers[2].recv(128) == b'control'
        time.sleep(.025)
        drain(servers[1], seen, start + 1.1)
        after = metrics()
        backlog, dropped = queue()
        mode = 'paced' if '--paced' in sys.argv else ('live' if '--live' in sys.argv else 'batched')
        print(os.uname().release, Path(binary).parents[2].name, mode, 'held', held, 'free', count - held,
              'before_release', len(seen), 'of 12', 'window_ms', round((time.monotonic()-start)*1000),
              'control', 'ok', 'rx_queue', backlog, 'rx_drops', dropped,
              'delta', {k: after[k] - v for k, v in before.items()})
        assert after['bufs_held'] == held and dropped == 0
        assert after['udp_dropped'] == after['cq_overflow'] == after['io_errors'] == after['sq_full'] == 0
        # Release the pressure, not by sending anything more to the parked port.
        cmd('tc qdisc del dev slow root')
        drain(servers[1], seen, time.monotonic() + 2)
        print('after_release', len(seen), 'of 12', 'rx_queue_and_drops', queue())
        assert len(seen) == 12 and queue() == (0, 0)
        if '--require-progress' in sys.argv and backlog:
            raise SystemExit('datagrams waited for unrelated egress despite free buffers')
    finally:
        if p.poll() is None:
            p.send_signal(signal.SIGCONT)
            p.terminate()
            try:
                assert p.wait(3) == 0
            except sp.TimeoutExpired:
                p.kill()
                p.wait()
                raise
