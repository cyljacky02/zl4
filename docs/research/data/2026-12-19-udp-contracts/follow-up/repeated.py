"""Repeated DOWN transitions for one flow while earlier replies drain.
Disposable Linux guest only: sudo timeout 30s unshare -n python3 -IuB repeated.py BINARY SPARE RATE_KBIT
RATE_KBIT=0 leaves the veth unshaped. Optional final argument: fresh or quiet.
Observational: inspect results, not just exit.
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
    raise SystemExit('requires a fresh network namespace and assertions')
uid, gid = int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID'])
exe = Path(sys.argv[1]).resolve(strict=True)
assert len(sys.argv) in (4, 5)
spare, rate = map(int, sys.argv[2:4])
assert uid and spare in (1, 2, 3) and rate in (0, 256)
variant = sys.argv[4] if len(sys.argv) == 5 else 'standard'
assert variant == 'standard' or (variant in ('fresh', 'quiet') and spare == 1 and rate == 256)


def run(cmd):
    return sp.check_output(cmd.split(), text=True)


def endpoint(ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, 0))
    return s


# Only the client-facing egress is shaped. Probe traffic and both backends use lo.
parent = os.open('/proc/self/ns/net', os.O_RDONLY)
os.unshare(os.CLONE_NEWNET)
child = os.open('/proc/self/ns/net', os.O_RDONLY)
os.setns(parent)
run('ip link set lo up')
run('ip link add edge type veth peer name clients')
run(f'ip link set clients netns /proc/{os.getpid()}/fd/{child}')
run('ip addr add 10.82.0.1/24 dev edge')
run('ip link set edge up')
os.setns(child)
run('ip addr add 10.82.0.2/24 dev clients')
run('ip link set clients up')
clients = [endpoint('10.82.0.2') for _ in range(16 if variant == 'fresh' else 15)]
os.setns(parent)
backends = [endpoint('127.0.0.1') for _ in range(2)]
vip = ('10.82.0.1', 28001)
config = f'''workers 1
affinity off
max_conns {15+spare}
buffers 512
buffer_size 4096
sq_entries 256
tick 20ms
stats 127.0.0.1:28002
listen udp 10.82.0.1:28001 {{
 sndbuf 1
 balance round_robin
 health on
 health_send abcd
 health_interval 100ms
 health_timeout 60ms
 health_rise 2
 health_fall 2
 server 127.0.0.1:{backends[0].getsockname()[1]}
 server 127.0.0.1:{backends[1].getsockname()[1]}
}}
'''
keys = ('udp_sessions_moved', 'udp_sessions_opened', 'udp_sessions_active', 'udp_packets_up',
        'conns_rejected', 'udp_dropped', 'io_errors', 'sq_full', 'cq_overflow', 'buf_exhausted', 'udp_refused')


def stats():
    with socket.create_connection(('127.0.0.1', 28002), 1) as c:
        c.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
        raw = dict(re.findall(rb'^zl4_(\w+) (\d+)$', c.makefile('rb').read(), re.M))
    return {k: int(raw[k.encode()]) for k in keys + ('bufs_held', 'udp_packets_down')}


probes = [0, 0]
silent = None
pending = set()
observed = {}
events = []


def pump():
    for s in select.select(backends + clients, [], [], .002)[0]:
        msg, peer = s.recvfrom(4096)
        if s in clients:
            assert s is clients[0] and peer == vip
            pending.remove(msg)  # Also rejects duplicate or corrupt replies.
        else:
            side = backends.index(s)
            if msg == b'\xab\xcd':
                probes[side] += 1
                if side != silent:
                    s.sendto(msg, peer)
            else:
                assert msg not in observed
                observed[msg] = (side, peer)


def wait(condition, seconds=2):
    end = time.monotonic() + seconds
    while not condition():
        if time.monotonic() >= end:
            raise TimeoutError((events, len(pending), probes))
        pump()


def send(index, tag, timeout=1):
    msg = tag.encode()
    clients[index].sendto(msg, vip)
    end = time.monotonic() + timeout
    while msg not in observed and time.monotonic() < end:
        pump()
    return observed.get(msg)


def record(tag, wanted):
    before = stats()
    index = 15 if variant == 'fresh' and tag.endswith('_retry') else 0
    got = send(index, tag, .24)
    after = stats()
    delta = {k: after[k] - before[k] for k in keys}
    assert got is None or got[0] == wanted
    assert delta['udp_packets_up'] == delta['udp_sessions_opened'] == int(got is not None)
    assert delta['conns_rejected'] == delta['udp_dropped'] == int(got is None)
    assert not any(delta[k] for k in keys[6:])
    events.append(dict(tag=tag, client=index, held=before['bufs_held'], active=before['udp_sessions_active'],
                       target=wanted, peer=got[0] if got else None, delta=delta))
    return got


with tempfile.TemporaryDirectory() as tmp:
    cfg, log = Path(tmp)/'cfg', Path(tmp)/'log'
    cfg.write_text(config)
    os.chown(tmp, uid, gid)
    os.chown(cfg, uid, gid)
    with log.open('w') as out:
        p = sp.Popen([exe, '-c', cfg], stdout=out, stderr=out, user=uid, group=gid, extra_groups=[])
    try:
        wait(lambda: min(probes) >= 2 and '1/1 workers running' in log.read_text(), 4)
        initial = [send(i, f'init:{i}') for i in range(15)]
        assert all(initial) and stats()['udp_sessions_active'] == 15
        side, peer = initial[0]
        assert side == 0
        if rate:
            run(f'tc qdisc add dev edge root tbf rate {rate}kbit burst 1540 latency 45s')
        sent = 0
        for turn in range(3):
            # In quiet the second retiring session has no backlogged replies.
            for j in range(0 if variant == 'quiet' and turn == 1 else 48):
                payload = bytes((turn, j)) * 600
                pending.add(payload)
                backends[side].sendto(payload, peer)
                sent += 1
            wait(lambda: stats()['udp_packets_down'] == sent)
            if not rate:
                wait(lambda: not pending and stats()['bufs_held'] == 0)
            silent = side
            ref = f'127.0.0.1:{backends[side].getsockname()[1]} is '
            wait(lambda: log.read_text().count(ref+'DOWN') == turn//2+1)
            got = record(f'move:{turn+1}', 1-side)
            if not got:
                record('early_retry', 1-side)
                wait(lambda: not pending and stats()['bufs_held'] == 0, 10)
                if events[-1]['peer'] is None:
                    assert record('drained_retry', 1-side)
                break
            silent = None
            wait(lambda: log.read_text().count(ref+'UP') == turn//2+1)
            side, peer = got
        wait(lambda: not pending and stats()['bufs_held'] == 0, 10)
        final = stats()
        assert final['udp_packets_up'] == len(observed) == 15 + sum(e['peer'] is not None for e in events)
        assert final['udp_sessions_active'] == 15 and final['udp_dropped'] == sum(e['peer'] is None for e in events)
        assert log.read_text().count(' is DOWN') == turn+1
        if rate:
            q = json.loads(run('tc -s -j qdisc show dev edge'))
            assert next(x['drops'] for x in q if x['kind'] == 'tbf') == 0
    finally:
        p.terminate()
        try:
            assert p.wait(3) == 0
        except sp.TimeoutExpired:
            p.kill()
            p.wait()
            raise
print(json.dumps(dict(kernel=os.uname().release, arch=os.uname().machine, sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),
                      spare=spare, rate=rate, variant=variant, events=events, final=final), sort_keys=True))
