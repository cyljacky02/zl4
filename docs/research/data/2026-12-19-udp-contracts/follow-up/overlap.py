"""Measure overlap of generations, not UDP ordering guarantees. Disposable Linux VM.
With iproute2: sudo timeout 20s unshare -n python3 -IuB overlap.py BINARY bound|wild move|stay
"""
import hashlib
import json
import os
from pathlib import Path
import re
import select
import socket
import subprocess as sp
import sys
import tempfile
import time

if not __debug__ or socket.if_nameindex() != [(1, 'lo')] or os.readlink('/proc/self/ns/net') == os.readlink('/proc/1/ns/net'):
    raise SystemExit('requires fresh netns and assertions')
uid, gid = int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID'])
assert uid and sys.argv[2] in ('bound', 'wild') and sys.argv[3] in ('move', 'stay')
exe = Path(sys.argv[1]).resolve(strict=True)
move = sys.argv[3] == 'move'
listen = '10.59.0.40' if sys.argv[2] == 'bound' else '0.0.0.0'
probe = b'\xca\xfe'
vip = ('10.59.0.40', 27910)


def cmd(line):
    return sp.check_output(line.split(), text=True).strip()


def udp(ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, 0))
    return s


def stats():
    with socket.create_connection(('127.0.0.1', 28727), 1) as s:
        s.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
        fields = dict(re.findall(rb'^zl4_(\w+) (\d+)$', s.makefile('rb').read(), re.M))
    return {k: int(fields[k.encode()]) for k in ('bufs_held', 'udp_sessions_active', 'udp_sessions_opened',
            'udp_sessions_moved', 'udp_packets_up', 'udp_packets_down', 'udp_dropped', 'udp_refused',
            'io_errors', 'sq_full', 'cq_overflow', 'buf_exhausted')}


parent = os.open('/proc/self/ns/net', os.O_RDONLY)
os.unshare(os.CLONE_NEWNET)
child = os.open('/proc/self/ns/net', os.O_RDONLY)
os.setns(parent)
cmd('ip link set lo up')
cmd('ip link add out type veth peer name in0')
cmd(f'ip link set in0 netns /proc/{os.getpid()}/fd/{child}')
cmd('ip addr add 10.59.0.1/24 dev out')
cmd('ip addr add 10.59.0.40/32 dev out')
cmd('ip link set out up')
os.setns(child)
cmd('ip addr add 10.59.0.2/24 dev in0')
cmd('ip link set in0 up')
client = udp('10.59.0.2')
os.setns(parent)
servers = [udp('127.0.0.1') for _ in range(2)]
config = f'''workers 1
affinity off
stats 127.0.0.1:28727
buffers 256
buffer_size 4096
max_conns 32
sq_entries 128
tick 20ms
listen udp {listen}:27910 {{
 sndbuf 1
 balance round_robin
 health on
 health_send cafe
 health_interval 100ms
 health_timeout 60ms
 health_fall 2
 server 127.0.0.1:{servers[0].getsockname()[1]}
 server 127.0.0.1:{servers[1].getsockname()[1]}
}}
'''
frames = {(g, i): bytes((g, i))+bytes([g * 64 + i]) * 1198 for g in (0, 1) for i in range(48)}
seen, received, probes = [], [], [0, 0]
silent = False


def step():
    for s in select.select([client]+servers, [], [], .003)[0]:
        msg, peer = s.recvfrom(4096)
        if s is client:
            key = tuple(msg[:2])
            assert peer == vip and key not in seen and msg == frames[key]
            seen.append(key)
        else:
            idx = servers.index(s)
            if msg == probe:
                probes[idx] += 1
                if not (idx == 0 and silent):
                    s.sendto(probe, peer)
            else:
                received.append((idx, msg, peer))


def wait(condition, timeout):
    deadline = time.monotonic()+timeout
    while not condition():
        if time.monotonic() >= deadline:
            raise TimeoutError((len(seen), received, probes))
        step()


with tempfile.TemporaryDirectory() as root:
    cfg, log = Path(root)/'cfg', Path(root)/'log'
    cfg.write_text(config)
    os.chown(root, uid, gid)
    os.chown(cfg, uid, gid)
    with log.open('w') as out:
        proc = sp.Popen([exe, '-c', cfg], stdout=out, stderr=out, user=uid, group=gid, extra_groups=[])
    try:
        wait(lambda: min(probes) >= 2 and '1/1 workers running' in log.read_text(), 3)
        client.sendto(b'old', vip)
        wait(lambda: len(received) == 1, 1)
        assert received[0][:2] == (0, b'old')
        time.sleep(.01)
        cmd('tc qdisc add dev out root tbf rate 256kbit burst 1540 latency 45s')
        for j in range(48):
            servers[0].sendto(frames[0, j], received[0][2])
        wait(lambda: stats()['udp_packets_down'] == 48, .1)
        silent = move
        if move:
            wait(lambda: ' is DOWN' in log.read_text(), 1)
        else:
            until = time.monotonic()+.27
            while time.monotonic() < until:
                step()
        before = stats()
        assert before['bufs_held'] >= 30 and before['udp_sessions_active'] == 1
        client.sendto(b'new', vip)
        wait(lambda: len(received) == 2, 1)
        side, tag, peer = received[1]
        assert side == int(move) and tag == b'new'
        assert (peer != received[0][2]) == move
        prior_received = len(seen)
        for j in range(48):
            servers[side].sendto(frames[1, j], peer)
        wait(lambda: stats()['udp_packets_down'] + stats()['udp_dropped'] == 96, .5)
        sample = stats()
        wait(lambda: len(seen) == sample['udp_packets_down'], 7)
        until = time.monotonic() + .1
        while time.monotonic() < until:
            step()
        final = stats()
        assert log.read_text().count(' is DOWN') == int(move)
        assert len(received) == 2 and final['udp_sessions_moved'] == int(move)
        assert final['udp_sessions_opened'] == 1 + int(move)
        assert sample['udp_sessions_active'] == final['udp_sessions_active'] == 1
        assert final['udp_packets_down'] == len(seen) and not any(final[k] for k in ('bufs_held', 'io_errors', 'sq_full', 'cq_overflow', 'udp_refused', 'buf_exhausted'))
        qdisc = json.loads(cmd('tc -s -j qdisc show dev out'))
        assert next(r['drops'] for r in qdisc if r['kind'] == 'tbf') == 0
        first_new = next(i for i,(g,_) in enumerate(seen) if g == 1)
        print(json.dumps(dict(kernel=os.uname().release, binary=exe.parents[2].name,
                         sha=hashlib.sha256(exe.read_bytes()).hexdigest(), mode=sys.argv[3],
                         addr=sys.argv[2], before_held=before['bufs_held'], prior_received=prior_received,
                         sample=sample, final=final, old_after_first_new=sum(g == 0 for g,_ in seen[first_new+1:]),
                         receipt_order=seen), sort_keys=True))
    finally:
        proc.terminate()
        try:
            assert proc.wait(3) == 0
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise
