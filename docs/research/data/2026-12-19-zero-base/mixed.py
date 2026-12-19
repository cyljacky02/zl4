"""Can a retired UDP flow delay a TCP exchange? Disposable Linux network namespaces only.
Run via sudo timeout 20s unshare -n python3 -IuB mixed.py BINARY shared|spare|split|expiry|wide
"""
from contextlib import ExitStack, contextmanager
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

if not __debug__ or os.readlink('/proc/1/ns/net') == os.readlink('/proc/self/ns/net') or socket.if_nameindex() != [(1, 'lo')]:
    raise SystemExit('need an isolated netns and assertions')
exe = Path(sys.argv[1]).resolve(strict=True)
case = sys.argv[2]
uid, gid = int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID'])
defaults = case in ('default', 'default-spare')
assert uid and (defaults or case in ('shared', 'spare', 'split', 'expiry', 'wide'))
slots = 8192 if defaults else (128 if case == 'wide' else 64)
target = slots - int(case in ('spare', 'default-spare'))
matched = sys.argv[3:] == ['--matched']
assert matched or len(sys.argv) == 3
if matched:
    assert case in ('shared', 'wide', 'expiry')
local = '127.0.0.1'


def run(line):
    sp.run(line.split(), check=True)


def udp(ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, 0))
    s.settimeout(2)
    return s


def sample(port):
    with socket.create_connection((local, port), 1) as c:
        c.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
        d = dict(re.findall(rb'^zl4_(\w+) (\d+)$', c.makefile('rb').read(), re.M))
    return {k: int(d[k.encode()]) for k in ('bufs_held', 'udp_sessions_active', 'udp_packets_down', 'conns_active',
            'loop_iterations', 'buf_exhausted', 'udp_dropped', 'io_errors', 'sq_full', 'cq_overflow')}


@contextmanager
def launch(port, listeners):
    with tempfile.TemporaryDirectory() as td:
        cfg, log = Path(td)/'config', Path(td)/'log'
        knobs = '' if defaults else f'max_conns 64\nbuffers {slots}\nbuffer_size 4096\nsq_entries 256\ntick 20ms'
        cfg.write_text(f'''workers 1
affinity off
{knobs}
stats {local}:{port}
{listeners}''')
        os.chown(td, uid, gid)
        os.chown(cfg, uid, gid)
        with log.open('w') as stream:
            p = sp.Popen([exe, '-c', cfg], stdout=stream, stderr=stream, user=uid, group=gid, extra_groups=[])
        try:
            end = time.monotonic()+3
            while '1/1 workers running' not in log.read_text():
                assert p.poll() is None and time.monotonic() < end, log.read_text()
                time.sleep(.005)
            yield
        finally:
            p.terminate()
            try:
                assert p.wait(3) == 0, log.read_text()
            except sp.TimeoutExpired:
                p.kill()
                p.wait()
                raise


# Only the UDP client uses the shaped path. Both backends and TCP client use lo.
parent = os.open('/proc/self/ns/net', os.O_RDONLY)
os.unshare(os.CLONE_NEWNET)
child = os.open('/proc/self/ns/net', os.O_RDONLY)
os.setns(parent)
run('ip link set lo up')
run('ip link add slow type veth peer name peer')
run(f'ip link set peer netns /proc/{os.getpid()}/fd/{child}')
run('ip addr add 10.84.0.1/24 dev slow')
run('ip link set slow up')
os.setns(child)
run('ip addr add 10.84.0.2/24 dev peer')
run('ip link set peer up')
clients = [udp('10.84.0.2') for _ in range(144 if defaults else 4)]
os.setns(parent)
u = udp(local)
t = socket.create_server((local, 0))
t.settimeout(1)
datagrams = f'''listen udp 10.84.0.1:28004 {{
 {'' if defaults else 'sndbuf 1'}
 idle_timeout {1500 if defaults else 500}ms
 server {local}:{u.getsockname()[1]}
}}
'''
stream = f'''listen tcp {local}:28005 {{
 idle_timeout {400 if case == 'expiry' else 5000}ms
 server {local}:{t.getsockname()[1]}
}}
'''
with ExitStack() as stack:
    stats = 28801
    if case == 'split':
        stack.enter_context(launch(28801, datagrams))
        stats = 28802
        stack.enter_context(launch(stats, stream))
    else:
        stack.enter_context(launch(28801, datagrams+stream))
    peers = []
    for i,c in enumerate(clients):
        c.sendto(bytes([i]), ('10.84.0.1', 28004))
        msg, src = u.recvfrom(128)
        assert msg == bytes([i])
        peers.append(src)
    assert len(set(peers)) == len(clients)
    u.sendto(b'warm', peers[0])
    assert clients[0].recv(128) == b'warm'
    run('tc qdisc add dev slow root tbf rate 1kbit burst 1540 limit 262144')
    sent = 0
    # The discovery runs target a held count. Matched comparisons instead
    # replay the same two offered bursts on stock and the diagnostic.
    for step in range(2 if matched else 6):
        need = (slots, 3)[step] if matched else target - sample(28801)['bufs_held']
        if not need:
            break
        assert 0 < need <= target and sent + need <= 64 * len(peers)
        for j in range(need):
            u.sendto(bytes([sent%256])*1200, peers[sent%len(peers)])
            sent += 1
            if defaults and sent % len(peers) == 0:
                time.sleep(.001)
        time.sleep(.08 if defaults else .04)
    pre = sample(28801)
    if matched:
        target = pre['bufs_held']
        assert target in (slots, slots-1) and sent == slots+3
    assert pre['udp_sessions_active'] == len(clients) and pre['udp_packets_down'] + pre['udp_dropped'] == sent+1 and pre['bufs_held'] == target, pre
    end = time.monotonic()+4
    while sample(28801)['udp_sessions_active']:
        assert time.monotonic() < end
        time.sleep(.01)
    expired = sample(28801)
    assert expired['bufs_held'] == target
    c = stack.enter_context(socket.create_connection((local, 28005), 2))
    backend = stack.enter_context(t.accept()[0])
    backend.settimeout(2)
    c.sendall(b'Q')  # exactly one byte, only once, after both TCP handshakes
    time.sleep(.30 if defaults else .06)
    active = sample(stats)
    assert active['conns_active'] == 1, active
    readable = bool(select.select([backend], [], [], .65)[0])
    if readable:
        try:
            initial = backend.recv(1)
        except ConnectionResetError:
            initial = b''
    else:
        initial = None
    middle = sample(28801)
    assert middle['bufs_held'] == target and not middle['udp_sessions_active'], middle
    assert middle['udp_dropped'] == (pre['udp_dropped'] if matched else 0)
    assert not any(middle[k] for k in ('sq_full','cq_overflow','io_errors'))
    assert middle['loop_iterations'] > expired['loop_iterations']
    run('tc qdisc del dev slow root')  # not a UDP delivery oracle
    got = backend.recv(1) if initial is None else initial
    if got:
        assert got == b'Q'
        backend.sendall(b'R')
        assert c.recv(1) == b'R'
    after = sample(stats)
    result = dict(build=exe.parents[2].name, sha=hashlib.sha256(exe.read_bytes()).hexdigest(),
                  kernel=os.uname().release, case=case, sent=sent, before=pre, expired=expired,
                  tcp_active=active, before_relief=middle, after=after,
                  tcp='on-time' if initial else ('after-relief' if got else 'closed-no-byte'))
print(json.dumps(result, sort_keys=True))
