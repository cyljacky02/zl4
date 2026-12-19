"""Receiver-side gate for #164. Linux 6.12+ in a disposable VM, Python 3.13+.
Run with: sudo timeout 30s unshare -n python3 -IuB pressure.py BINARY small|defaults|vip
No shared interfaces; the proxy runs as the invoking non-root UID. No packet order contract.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import select
import socket
import struct
import subprocess as sp
import tempfile
import time

parser = argparse.ArgumentParser()
parser.add_argument('binary', type=Path)
parser.add_argument('case', choices=['small', 'defaults', 'vip'])
args = parser.parse_args()
if not __debug__ or os.readlink('/proc/self/ns/net') == os.readlink('/proc/1/ns/net') or socket.if_nameindex() != [(1, 'lo')]:
    raise SystemExit('requires an isolated network namespace and enabled assertions')
uid, gid = int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID'])
assert uid != 0
exe = args.binary.resolve(strict=True)
large = args.case == 'defaults'
flows, per, rate = (128, 60, 10000) if large else (6, 54, 1024)
primary, client_ip, port = '10.59.0.1', '10.59.0.2', 27201


def run(command):
    return sp.check_output(command.split(), text=True).strip()


def udp(ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, 0))
    s.settimeout(2)
    return s


def stats():
    with socket.create_connection(('127.0.0.1', 28727), 1) as s:
        s.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
        out = s.makefile('rb').read()
    fields = dict(re.findall(rb'^zl4_(\w+) (\d+)$', out, re.M))
    return {k: int(fields[k.encode()]) for k in ('udp_packets_down', 'udp_dropped', 'io_errors',
             'sq_full', 'cq_overflow', 'buf_exhausted', 'bufs_held', 'udp_sessions_active')}


def frame(i, j):
    tag = struct.pack('!II', i, j)
    return tag + bytes((i + 3 * j + k) % 256 for k in range(1192))


parent = os.open('/proc/self/ns/net', os.O_RDONLY)
os.unshare(os.CLONE_NEWNET)
child = os.open('/proc/self/ns/net', os.O_RDONLY)
os.setns(parent)
run('ip link set lo up')
run('ip link add out type veth peer name in0')
run(f'ip link set in0 netns /proc/{os.getpid()}/fd/{child}')
run(f'ip addr add {primary}/24 dev out')
run('ip link set out up')
source = [primary] * flows
if args.case == 'vip':
    source = [f'10.59.0.{40+i}' for i in range(flows)]
    for addr in source:
        run(f'ip addr add {addr}/32 dev out')
os.setns(child)
run(f'ip addr add {client_ip}/24 dev in0')
run('ip link set in0 up')
# Unconnected receives expose wrong source addresses instead of hiding them as timeouts.
clients = [udp(client_ip) for _ in range(1 if args.case == 'vip' else flows)]
os.setns(parent)
backend = udp('127.0.0.1')
knobs = '' if large else 'max_conns 128\nbuffers 512\nbuffer_size 4096\nsq_entries 128\ntick 20ms'
sndbuf = '' if large else 'sndbuf 1'
config = f'''workers 1
affinity off
stats 127.0.0.1:28727
{knobs}
listen udp 0.0.0.0:{port} {{
 {sndbuf}
 server 127.0.0.1:{backend.getsockname()[1]}
}}
'''
expected = {(i, j): frame(i, j) for j in range(per) for i in range(flows)}
with tempfile.TemporaryDirectory() as root:
    cfg, log = Path(root) / 'config', Path(root) / 'log'
    cfg.write_text(config)
    os.chown(root, uid, gid)
    os.chown(cfg, uid, gid)
    with log.open('w') as output:
        proxy = sp.Popen([exe, '-c', cfg], stdout=output, stderr=output, user=uid, group=gid, extra_groups=[])
    try:
        deadline = time.monotonic() + 4
        while '1/1 workers running' not in log.read_text():
            assert proxy.poll() is None and time.monotonic() < deadline, log.read_text()[:1200]
            time.sleep(.005)
        peers = []
        for i, addr in enumerate(source):
            q = b'request' + bytes([i])
            clients[i % len(clients)].sendto(q, (addr, port))
            got, peer = backend.recvfrom(2048)
            assert got == q
            peers.append(peer)
        assert len(set(peers)) == flows, 'destinations shared a session'
        time.sleep(.025)
        before = stats()
        assert before['udp_sessions_active'] == flows and before['bufs_held'] == 0
        run(f'tc qdisc add dev out root tbf rate {rate}kbit burst {1600 if large else 1540} latency 45s')
        start = time.monotonic()
        for (i, j), payload in expected.items():
            assert backend.sendto(payload, peers[i]) == len(payload)
            if large and i == flows - 1:
                time.sleep(.0004)
        sampled_held = stats()['bufs_held']
        last = time.monotonic()
        seen = set()
        while time.monotonic() - start < 18:
            ready = select.select(clients, [], [], .05)[0]
            if not ready and time.monotonic() - last > (.2 if len(seen) == len(expected) else 1.2):
                break
            for c in ready:
                payload, src = c.recvfrom(65535)
                last = time.monotonic()
                key = struct.unpack('!II', payload[:8])
                assert key in expected and payload == expected[key], ('foreign/corrupt', key)
                i, j = key
                assert c is clients[i % len(clients)] and src == (source[i], port), ('wrong tuple', key, src)
                assert key not in seen, ('duplicate', key)
                seen.add(key)
        after = stats()
        delta = {k: after[k] - v for k, v in before.items()}
        qdisc = json.loads(run('tc -s -j qdisc show dev out'))
        drops = next(q['drops'] for q in qdisc if q['kind'] == 'tbf')
        print(json.dumps(dict(kernel=os.uname().release, arch=os.uname().machine, binary=exe.parents[2].name,
                         sha256=sha256(exe.read_bytes()).hexdigest(), case=args.case, expected=len(expected),
                         exact=len(seen), sampled_held=sampled_held, drops=drops, delta=delta), sort_keys=True))
        if sampled_held < (4096 if large else 256) or drops or delta['udp_packets_down'] != len(expected):
            raise SystemExit('invalid pressure setup, qdisc loss or incomplete intake')
        if len(seen) != len(expected) or any(v for k, v in delta.items() if k != 'udp_packets_down'):
            raise SystemExit('delivery gate failed')
    finally:
        proxy.terminate()
        try:
            assert proxy.wait(3) == 0
        except sp.TimeoutExpired:
            proxy.kill()
            proxy.wait()
            raise
