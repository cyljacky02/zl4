#!/usr/bin/env python3
"""#188 Process / Wire. Run via udp_accounting.sh ZL4 OUT.jsonl CASE."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import platform
import re
import select
import socket
import subprocess
import sys
import tempfile
import time


BIN, CASE = sys.argv[1:]
VIP = ('127.0.0.1', 63000)
STATS = ('127.0.0.1', 63001)
SERVER = ('127.0.0.1', 63002)
ROW = dict(case=CASE, netns=os.readlink('/proc/self/ns/net'), kernel=platform.release(),
           boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(), arch=platform.machine(),
           binary=hashlib.sha256(Path(BIN).read_bytes()).hexdigest(),
           version=subprocess.check_output([BIN, '-V'], text=True).strip(),
           driver=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), receipts=[])


def require(ok, why):
    if not ok:
        raise AssertionError(why)


def metrics(text):
    pairs = re.findall(r'^(?:\[info \] )?zl4_(udp_\S+|bytes_\w+|io_errors|bufs_held|connect_failed) (-?\d+)$', text, re.M)
    values = {k: int(v) for k, v in pairs}
    require(len(values) == len(pairs) and 'udp_packets_up' in values, 'missing/duplicate metrics')
    return values


def scrape():
    conn = http.client.HTTPConnection(*STATS, timeout=2)
    try:
        conn.request('GET', '/metrics')
        response = conn.getresponse()
        require(response.status == 200, response.status)
        return metrics(response.read().decode())
    finally:
        conn.close()


def settled():
    last = scrape()
    for _ in range(50):
        time.sleep(.05)
        new = scrape()
        if last == new:
            return new
        last = new
    raise AssertionError('traffic did not quiesce')


def expect(m, key, n):
    require(m.get(key) == n, f'{key}: expected {n}, got {m.get(key)}')


def key(name, direction, reason=None):
    label = f',reason="{reason}"' if reason else ''
    return f'udp_{name}{{direction="{direction}"{label}}}'


def check(m, direction, received, queued, completed, **rejected):
    expect(m, 'udp_packets_' + direction, queued)
    expect(m, key('received', direction), received)
    expect(m, key('local_completed', direction), completed)
    for name in ('pending', 'deferred'):
        expect(m, key(name, direction), 0)
    for reason in ('oversized', 'admission', 'malformed', 'backlog', 'closing', 'submission'):
        expect(m, key('rejected', direction, reason), rejected.get(reason, 0))
    require(received == queued + sum(rejected.values()), 'unbalanced intake')


def receive(sock, payload, source=None):
    data, peer = sock.recvfrom(65536)
    ROW['receipts'].append([time.monotonic_ns(), sock.getsockname(), peer, len(data), hashlib.sha256(data).hexdigest()])
    require(data == payload and (source is None or source == peer), 'wrong message or tuple')
    return peer


def quiet(*sockets):
    require(not select.select(sockets, [], [], .1)[0], 'unexpected datagram')


def cohort(client, server):
    peer = None
    for request, reply in [(b'first', b'response'), (b'', b''), (b'u' * 4052, b'd' * 4096)]:
        client.sendto(request, VIP)
        peer = receive(server, request, peer)
        server.sendto(reply, peer)
        receive(client, reply, VIP)
    client.sendto(b'U' * 4053, VIP)
    server.sendto(b'D' * 4097, peer)
    quiet(client, server)
    client.sendto(b'end', VIP)
    receive(server, b'end', peer)
    server.sendto(b'done', peer)
    receive(client, b'done', VIP)
    quiet(client, server)


def verify_cohort(m):
    expect(m, 'udp_dropped', 2)
    expect(m, 'udp_oversized', 2)
    expect(m, 'bytes_up', 4060)
    expect(m, 'bytes_down', 4108)
    expect(m, 'io_errors', 0)
    for d in ('up', 'down'):
        check(m, d, 5, 4, 4, oversized=1)


def main():
    require(os.geteuid() != 0 and os.getenv('ISOLATED_NET') == ROW['netns'] and
            socket.if_nameindex() == [(1, 'lo')], 'requires launcher and private netns')
    require(CASE == 'cohort', CASE)
    ROW['config'] = f'''workers 1
affinity off
stats {STATS[0]}:{STATS[1]}
buffers 128
buffer_size 4096
max_conns 16
drain_timeout 2s
listen udp {VIP[0]}:{VIP[1]} {{
 idle_timeout 0
 server {SERVER[0]}:{SERVER[1]}
}}
'''
    with tempfile.TemporaryDirectory() as td, socket.socket(type=socket.SOCK_DGRAM) as client, \
            socket.socket(type=socket.SOCK_DGRAM) as server:
        cfg, log = Path(td)/'config', Path(td)/'log'
        cfg.write_text(ROW['config'])
        server.bind(SERVER)
        client.bind(('127.0.0.1', 63003))
        client.settimeout(2)
        server.settimeout(2)
        with log.open('w') as out:
            proc = subprocess.Popen([BIN, '-c', cfg], stderr=out, stdout=out)
        try:
            deadline = time.monotonic() + 5
            while True:
                require(proc.poll() is None and time.monotonic() < deadline, log.read_text()[:600])
                try:
                    ROW['before'] = settled()
                    break
                except OSError:
                    time.sleep(.02)
            cohort(client, server)
            ROW['after'] = settled()
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                ROW['exit'] = proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
        require(ROW['exit'] == 0, 'abnormal shutdown')
        ROW['final'] = metrics(log.read_text())
        quiet(client, server)
        for side in ('after', 'final'):
            expect(ROW[side], 'bufs_held', 0)
            verify_cohort(ROW[side])
        expect(ROW['final'], 'udp_sessions_active', 0)


try:
    main()
except Exception as error:
    ROW['error'] = repr(error)
    raise
finally:
    print(json.dumps(ROW, sort_keys=True))
