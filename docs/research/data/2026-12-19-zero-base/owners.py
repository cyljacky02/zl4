"""Unicast UDP owner checks. One fresh loopback-only Linux netns per invocation.
Run non-root with python3 -IuB owners.py BINARY (or plain). No external traffic.
"""
from collections import Counter
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import select
import socket
import subprocess as sp
import sys
import tempfile
import time

if not __debug__ or os.getuid() == 0 or socket.if_nameindex() != [(1, 'lo')]:
    raise SystemExit('non-root, isolated loopback and assertions required')
plain = sys.argv[1] == 'plain'
exe = None if plain else Path(sys.argv[1]).resolve(strict=True)
identity = dict(kernel=os.uname().release, arch=os.uname().machine,
                build='plain' if plain else exe.parents[2].name,
                sha=None if plain else hashlib.sha256(exe.read_bytes()).hexdigest())
addr = '127.0.0.1'
vip = (addr, 27270)
other = (addr, 27271)
count = 128


def udp(port=0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if port:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    s.bind((addr, port))
    s.settimeout(1)
    return s


@contextmanager
def owner(bindings):
    if plain:
        s = udp(bindings[0][0][1])
        try:
            yield s
        finally:
            s.close()
        return
    with tempfile.TemporaryDirectory() as td:
        cfg, log = Path(td)/'config', Path(td)/'log'
        text = 'workers 1\naffinity off\nmax_conns 512\nbuffers 256\nbuffer_size 4096\nsq_entries 256\n'
        for endpoint, server in bindings:
            text += f'listen udp {addr}:{endpoint[1]} {{\n idle_timeout 0\n server {addr}:{server.getsockname()[1]}\n}}\n'
        cfg.write_text(text)
        checked = sp.run([exe, '-t', '-c', cfg], capture_output=True, timeout=3)
        assert checked.returncode == 0, checked.stderr
        with log.open('w') as out:
            p = sp.Popen([exe, '-c', cfg], stdout=out, stderr=out)
        try:
            deadline = time.monotonic()+3
            while '1/1 workers running' not in log.read_text():
                assert p.poll() is None and time.monotonic() < deadline, log.read_text()
                time.sleep(.002)
            yield bindings[0][1]
        finally:
            p.terminate()
            try:
                assert p.wait(3) == 0, log.read_text()
            except sp.TimeoutExpired:
                p.kill()
                p.wait()
                raise


def roundtrip(clients, servers, phase):
    routes = []
    for i, c in enumerate(clients):
        tag = f'{phase}:{i}'.encode()
        c.sendto(tag, vip)
        ready = select.select(servers, [], [], 1)[0]
        assert len(ready) == 1, (phase, i, ready)
        s = ready[0]
        side = servers.index(s)
        data, peer = s.recvfrom(2048)
        assert data == tag
        reply = bytes([side]) + tag
        s.sendto(reply, peer)
        assert c.recvfrom(2048) == (reply, vip)
        routes.append((side, peer))
    assert len(set(routes)) == len(clients)
    return routes


def overlap(join):
    clients = [udp() for _ in range(count)]
    with udp() as a, udp() as b, owner([(vip,a)]) as left:
        before = roundtrip(clients, [left], 'base')
        assert before == roundtrip(clients, [left], 'unchanged')
        with owner([(vip if join else other, b)]) as right:
            during = roundtrip(clients, [left,right], 'join')
            assert during == roundtrip(clients, [left,right], 'unchanged2')
            changed = [i for i, (side, _) in enumerate(during) if side == 1]
            assert all(side or before[i] == during[i] for i,(side,_) in enumerate(during))
            dual = []
            if not plain:
                # No further request. Can both upstream bindings still reply?
                for i in changed:
                    tags = {f'old:{i}'.encode(), f'new:{i}'.encode()}
                    left.sendto(f'old:{i}'.encode(), before[i][1])
                    right.sendto(f'new:{i}'.encode(), during[i][1])
                    for _ in range(2):
                        data, source = clients[i].recvfrom(2048)
                        assert source == vip
                        tags.remove(data)
                    assert not tags
                    dual.append(i)
        # Test a settled membership change, not restart latency.
        time.sleep(.1)
        after = roundtrip(clients, [left], 'leave')
        assert not select.select([left]+clients, [], [], .02)[0]
    for c in clients:
        c.close()
    print(json.dumps(dict(identity, case='join' if join else 'different-port', clients=count,
                          changed=changed, dual=None if plain else dual,
                          original_binding_after=sum(x == y for x,y in zip(before,after)))))


def duplicate():
    clients = [udp() for _ in range(count)]
    with udp() as a, udp() as b, owner([(vip,a),(vip,b)]):
        first = roundtrip(clients, [a,b], 'duplicate')
        assert first == roundtrip(clients, [a,b], 'repeat')
    for c in clients:
        c.close()
    print(json.dumps(dict(identity, case='duplicate', clients=count, routed=Counter(s for s,_ in first))))


for share in (False, True):
    overlap(share)
if not plain:
    duplicate()
