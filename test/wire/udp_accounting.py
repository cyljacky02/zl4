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


def check(m, direction, received, queued, completed, failures=None, **rejected):
    expect(m, 'udp_packets_' + direction, queued)
    expect(m, key('received', direction), received)
    expect(m, key('local_completed', direction), completed)
    for name in ('pending', 'deferred'):
        expect(m, key(name, direction), 0)
    for reason in ('oversized', 'admission', 'malformed', 'backlog', 'closing', 'submission'):
        expect(m, key('rejected', direction, reason), rejected.get(reason, 0))
    require(received == queued + sum(rejected.values()), 'unbalanced intake')
    failures = failures or {}
    for reason in ('message_size', 'local_resource', 'interrupted', 'socket', 'short'):
        expect(m, key('failed', direction, reason), failures.get(reason, 0))
    expect(m, key('cancelled', direction), 0)
    require(queued == completed + sum(failures.values()), 'unbalanced terminal outcomes')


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


def too_large(client, server):
    # IPv6 permits this payload. It fits the receive buffer but cannot be
    # sent on IPv4. Catch both a wrongly counted success and a sent prefix.
    client.sendto(b'hello', VIP)
    peer = receive(server, b'hello')
    server.sendto(b'ack', peer)
    receive(client, b'ack', VIP)
    sender, destination = (client, VIP) if CASE == 'fail_up' else (server, peer)
    require(sender.sendto(b'L' * 65527, destination) == 65527, 'IPv6 send')
    quiet(client, server)
    client.sendto(b'next', VIP)
    receive(server, b'next', peer)
    server.sendto(b'ok', peer)
    receive(client, b'ok', VIP)
    quiet(client, server)


def verify_failure(m):
    expect(m, 'io_errors', 1)
    expect(m, 'udp_dropped', 0)
    expect(m, 'udp_oversized', 0)
    for d, size in [('up', 9), ('down', 5)]:
        bad = CASE == 'fail_' + d
        expect(m, 'bytes_' + d, size + 65527 * bad)
        check(m, d, 2 + bad, 2 + bad, 2, {'message_size': int(bad)})


def unreachable(client, server):
    # Independent sentinel proves the route, then close the port. Linux
    # reports ICMP on the connected receive; no second datagram existed.
    client.sendto(b'live', VIP)
    peer = receive(server, b'live')
    server.sendto(b'yes', peer)
    receive(client, b'yes', VIP)
    server.close()
    client.sendto(b'no listener', VIP)
    quiet(client)


def verify_unreachable(m):
    expect(m, 'udp_sessions_active', 0)
    expect(m, key('receive_errors', 'down', 'refused'), 1)
    check(m, 'up', 2, 2, 2)
    check(m, 'down', 1, 1, 1)
    expect(m, 'udp_dropped', 0)


def endpoint(addr):
    return f'[{addr[0]}]:{addr[1]}' if ':' in addr[0] else f'{addr[0]}:{addr[1]}'


def main():
    global VIP, SERVER
    require(os.geteuid() != 0 and os.getenv('ISOLATED_NET') == ROW['netns'] and
            socket.if_nameindex() == [(1, 'lo')], 'requires launcher and private netns')
    run, verify = {'cohort': (cohort, verify_cohort), 'fail_up': (too_large, verify_failure),
                   'fail_down': (too_large, verify_failure), 'unreachable': (unreachable, verify_unreachable)}[CASE]
    if CASE == 'fail_up':
        VIP = ('::1', VIP[1], 0, 0)
    if CASE == 'fail_down':
        SERVER = ('::1', SERVER[1], 0, 0)
    ROW['config'] = f'''workers 1
affinity off
stats {STATS[0]}:{STATS[1]}
buffers 128
buffer_size {4096 if CASE == 'cohort' else 65600}
max_conns 16
drain_timeout 2s
listen udp {endpoint(VIP)} {{
 idle_timeout 0
 server {endpoint(SERVER)}
}}
'''
    def udp(addr):
        return socket.socket(socket.AF_INET6 if ':' in addr[0] else socket.AF_INET, socket.SOCK_DGRAM)

    with tempfile.TemporaryDirectory() as td, udp(VIP) as client, udp(SERVER) as server:
        cfg, log = Path(td)/'config', Path(td)/'log'
        cfg.write_text(ROW['config'])
        server.bind(SERVER)
        client.bind((VIP[0], 63003))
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
            run(client, server)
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
        quiet(*[s for s in (client, server) if s.fileno() >= 0])
        if CASE == 'cohort':
            # Return receive retired on stop, not a cancelled datagram.
            expect(ROW['final'], key('receive_cancelled', 'down'), 1)
        for side in ('after', 'final'):
            expect(ROW[side], 'bufs_held', 0)
            verify(ROW[side])
        expect(ROW['final'], 'udp_sessions_active', 0)


try:
    main()
except Exception as error:
    ROW['error'] = repr(error)
    raise
finally:
    print(json.dumps(ROW, sort_keys=True))
