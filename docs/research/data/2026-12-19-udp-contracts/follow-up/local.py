"""A new observer for PR 162. Pure UDP health, two genuine silence episodes.
Run unprivileged in an isolated Linux loopback namespace, with a watchdog.
No client pacing, no SIGSTOP. Check the first datagram separately from a retry.
"""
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

if not __debug__ or os.getuid() == 0 or socket.if_nameindex() != [(1, 'lo')]:
    raise SystemExit('nonroot in a fresh loopback-only netns required')
exe = sys.argv[1]
local = '--local' in sys.argv
addr = '127.0.0.1'
probe = bytes.fromhex('e44b09')


def endpoint():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((addr, 0))
    s.settimeout(1)
    return s


def metrics():
    with socket.create_connection((addr, 27505), timeout=1) as s:
        s.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
        rows = dict(re.findall(rb'^zl4_(\w+) (\d+)$', s.makefile('rb').read(), re.M))
    return {k: int(rows[k.encode()]) for k in ['udp_sessions_active', 'udp_sessions_moved',
            'udp_sessions_opened', 'udp_packets_up', 'udp_dropped', 'conns_rejected', 'udp_refused',
            'sq_full', 'cq_overflow', 'io_errors']}


def scenario(live, spare):
    servers = [endpoint(), endpoint()]
    clients = [endpoint() for _ in range(live)]
    for c in clients:
        c.connect((addr, 27501))
    workers = 2 if local else 1
    cfg = f'''workers {workers}
affinity off
max_conns {live+spare}
buffers 512
buffer_size 4096
sq_entries 128
stats {addr}:27505
listen udp {addr}:27501 {{
 balance round_robin
 health on
 health_send {probe.hex()}
 health_interval 100ms
 health_timeout 60ms
 health_fall 2
 health_rise 2
 server {addr}:{servers[0].getsockname()[1]}
 server {addr}:{servers[1].getsockname()[1]}
}}
'''
    silent = None
    requests, checks = [], [0, 0]

    def serve(timeout):
        for b in select.select(servers, [], [], timeout)[0]:
            data, peer = b.recvfrom(4096)
            side = servers.index(b)
            if data == probe:
                checks[side] += 1
            else:
                requests.append((data, side))
            if side != silent:
                b.sendto(data, peer)

    def wait(until, bound=2):
        deadline = time.monotonic() + bound
        while not until():
            if time.monotonic() >= deadline:
                return False
            serve(.002)
        return True

    def exchange(index, tag, timeout=1):
        offset = len(requests)
        c = clients[index]
        c.send(tag)
        if not wait(lambda: len(requests) > offset, timeout):
            return None
        data, side = requests[offset]
        assert data == tag and len(requests) == offset+1
        if side != silent:
            assert c.recv(4096) == tag
        return side

    with tempfile.TemporaryDirectory() as tmp:
        path, log = Path(tmp)/'config', Path(tmp)/'log'
        path.write_text(cfg)
        with log.open('w') as out:
            p = sp.Popen([exe, '-c', path], stdout=out, stderr=out)
        try:
            assert wait(lambda: min(checks) >= 2 and f'{workers}/{workers} workers running' in log.read_text()), log.read_text()[:900]
            if local:
                # RECV (opcode 27) is armed once per upstream UDP session.
                # Ring counts, independent of the aggregate Stats object, let
                # us stop as soon as one worker fills. No failed opens needed.
                base = Path(f'/proc/{p.pid}')
                rings = sorted(base/'fdinfo'/fd.name for fd in (base/'fd').iterdir()
                               if os.readlink(fd) == 'anon_inode:[io_uring]')
                assert len(rings) == 2

                def occupancy(n):
                    for _ in range(80):
                        info = [r.read_text() for r in rings]
                        nums = [len(re.findall(r'^\s*op=27,', row, re.M)) for row in info]
                        if all('PollList:' in row for row in info) and sum(nums) == n:
                            return nums
                        serve(.0005)
                    raise AssertionError(('missing ring observation', nums, n))

                prev = occupancy(0)
                which = []
                for i in range(32):
                    owner = exchange(i, f'init:{i}'.encode())
                    state = occupancy(i+1)
                    change = [a-b for a,b in zip(state,prev)]
                    assert sorted(change) == [0,1]
                    which.append((change.index(1),owner))
                    prev = state
                    if max(state) == 16:
                        break
                assert min(state) < 16 and max(state) == 16 and ' is DOWN' not in log.read_text()
                full = state.index(16)
                assert metrics()['conns_rejected'] == 0
                silent = 0
                assert wait(lambda: f'{addr}:{servers[0].getsockname()[1]} is DOWN' in log.read_text())
                results = []
                order = (full, 1-full) if '--reverse' in sys.argv else (1-full, full)
                for w in order:
                    target = which.index((w, 0))
                    before = metrics()
                    assert before['udp_sessions_active'] == len(which)
                    initial = exchange(target, f'first:{w}'.encode(), .24)
                    diff = {k: v-before[k] for k,v in metrics().items()}
                    retry = exchange(target, f'second:{w}'.encode())
                    assert retry == 1 and initial in (None, 1)
                    assert diff['udp_sessions_moved'] == 1
                    assert diff['udp_sessions_opened'] == diff['udp_packets_up'] == int(initial is not None)
                    assert diff['udp_dropped'] == diff['conns_rejected'] == int(initial is None)
                    assert not any(diff[k] for k in ('sq_full','cq_overflow','udp_refused','io_errors'))
                    assert occupancy(len(which)) == state
                    results.append(dict(worker=w, first=initial, retry=retry, delta=diff))
                assert log.read_text().count(' is DOWN') == 1
                print(json.dumps(dict(kernel=os.uname().release, local=state, process=32,
                                      global_spare=32-len(which), results=results), sort_keys=True))
                return
            owners = [exchange(i, f'init:{i}'.encode()) for i in range(live)]
            assert set(owners) == {0, 1} and ' is DOWN' not in log.read_text()
            target = owners.index(0)
            for down in (0, 1):
                counts = checks.copy()
                silent = down
                ref = f'{addr}:{servers[down].getsockname()[1]}'
                assert wait(lambda: f'{ref} is DOWN' in log.read_text()), log.read_text()[:1200]
                assert checks[down] - counts[down] >= 2
                assert log.read_text().count(' is DOWN') == down + 1
                before = metrics()
                assert before['udp_sessions_active'] == live
                initial = exchange(target, f'first:{down}'.encode(), .24)
                diff = {k: v-before[k] for k, v in metrics().items()}
                retry = exchange(target, f'second:{down}'.encode())
                assert retry == 1-down and initial in (None, retry)
                assert diff['udp_sessions_moved'] == 1
                assert not any(diff[k] for k in ('sq_full','io_errors','cq_overflow','udp_refused'))
                assert diff['udp_sessions_opened'] == diff['udp_packets_up'] == int(initial is not None)
                assert diff['udp_dropped'] == diff['conns_rejected'] == int(initial is None)
                print(json.dumps(dict(kernel=os.uname().release, live=live, spare=spare,
                            silent=down, first=initial, retry=retry, delta=diff), sort_keys=True))
                silent = None
                assert wait(lambda: f'{ref} is UP' in log.read_text()), log.read_text()[:1200]
            assert log.read_text().count(' is DOWN') == 2
        finally:
            p.terminate()
            try:
                assert p.wait(3) == 0
            except sp.TimeoutExpired:
                p.kill()
                p.wait()
                raise
            for s in clients + servers:
                s.close()


if local:
    for _ in range(6):
        scenario(32, 0)
else:
    for count, reserve in [(16, 1), (16, 0), (128, 0), (128, 1)]:
        scenario(count, reserve)
