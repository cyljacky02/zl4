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
    cfg = f'''workers 1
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
            assert wait(lambda: min(checks) >= 2 and '1/1 workers running' in log.read_text()), log.read_text()[:900]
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


for count, reserve in [(16, 1), (16, 0), (128, 0), (128, 1)]:
    scenario(count, reserve)
