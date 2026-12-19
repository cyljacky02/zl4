"""Does a candidate that never enters Worker.run disturb an incumbent?
Non-root, isolated loopback guest. See README for invocations.
"""
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile
import time

if not __debug__ or os.getuid() == 0 or socket.if_nameindex() != [(1, 'lo')]:
    raise SystemExit('nonroot loopback sandbox required')
base, candidate = (Path(s).resolve(strict=True) for s in sys.argv[1:3])
variant = sys.argv[3:]
assert variant in ([], ['--lease'], ['--placebo'])
lease = variant == ['--lease']
# Demonstrator only. One conservative UDP port claim per network namespace.
# Cooperating launches only; no promise that process exit retires all kernel I/O.
launcher = '''
import os, socket, sys
lock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
try:
    lock.bind(b'\\x00zl4-demo:udp:' + sys.argv[1].encode())
except OSError as e:
    import errno
    if e.errno != errno.EADDRINUSE:
        raise
    print('port lease refused before bind', flush=True)
    sys.exit(3)
lock.set_inheritable(True)
os.execv(sys.argv[2], sys.argv[2:])
'''
addr = '127.0.0.1'


def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((addr, 0))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1048576)
    s.settimeout(.04)
    return s


def drain(s):
    ids = set()
    while True:
        try:
            key = int(s.recv(32))
        except TimeoutError:
            return ids
        assert key not in ids
        ids.add(key)


def start(exe, port, peer, td, role):
    cfg, log = Path(td)/(role+'.conf'), Path(td)/(role+'.log')
    knobs = 'workers 1' if role == 'base' else 'workers 4\nreuseport_steer cpu'
    cfg.write_text(f'''{knobs}
affinity off
max_conns 512
buffers 256
buffer_size 4096
sq_entries 256
listen udp {addr}:{port} {{
 server {addr}:{peer.getsockname()[1]}
}}
''')
    with log.open('w') as out:
        command = [exe, '-c', cfg]
        if variant:
            key = str(port) if lease else f'{role}:{port}'
            command = [sys.executable, '-IuB', '-c', launcher, key] + command
        return sp.Popen(command, stdout=out, stderr=out), log


def stop(p):
    if p.poll() is None:
        p.terminate()
    try:
        return p.wait(3)
    except sp.TimeoutExpired:
        p.kill()
        p.wait()
        raise


for trial, same in enumerate((False, True, True, False, True, False, False, True)):
    port = 28900 + 2*trial
    clients = [udp() for _ in range(64)]
    with tempfile.TemporaryDirectory() as td, udp() as a, udp() as b:
        old, log = start(base, port, a, td, 'base')
        try:
            bound = time.monotonic()+3
            while '1/1 workers running' not in log.read_text():
                assert old.poll() is None and time.monotonic() < bound
                time.sleep(.001)
            peers = []
            for i,c in enumerate(clients):
                c.sendto(str(i).encode(), (addr, port))
                data, peer = a.recvfrom(32)
                assert int(data) == i
                peers.append(peer)
            p, rejected = start(candidate, port if same else port+1, b, td, 'new')
            n = 0
            try:
                # Give the lease launcher time to exec; ensure probes span refusal.
                end = time.monotonic()+(.05 if variant else .03)
                while time.monotonic() < end:
                    clients[n%64].sendto(str(n).encode(), (addr, port))
                    n += 1
                    time.sleep(.0002 if variant else .0001)
                assert p.poll() is not None or not variant, 'launcher outlasted traffic'
                rc = p.wait(3)
            finally:
                stop(p)
            if lease and same:
                assert rc == 3 and 'port lease refused before bind' in rejected.read_text()
            else:
                assert rc == 1 and 'reuseport_steer cpu requires' in rejected.read_text()
            left = drain(a)
            right = drain(b)
            assert not left & right and (left | right) <= set(range(n))
            for i,c in enumerate(clients):
                tag = f'end:{i}'.encode()
                c.sendto(tag, (addr, port))
                assert a.recvfrom(32) == (tag, peers[i])
        finally:
            assert stop(old) == 0
    for c in clients:
        c.close()
    print(json.dumps(dict(kernel=os.uname().release, variant=variant, rc=rc, same=same, sent=n, incumbent=len(left),
                          candidate=len(right), missing=sorted(set(range(n))-left-right),
                          base_sha=hashlib.sha256(base.read_bytes()).hexdigest(),
                          candidate_sha=hashlib.sha256(candidate.read_bytes()).hexdigest())))
