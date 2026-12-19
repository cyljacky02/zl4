"""Linux, Python 3.11+, isolated netns with lo up. Run as an unprivileged user.
Observes backend receipt independently of counters. --require-handoff makes a
missed first post-DOWN datagram fail the run, including at the session limit.
"""
import argparse
import os
from pathlib import Path
import re
import select
import signal
import socket
import subprocess
import tempfile
import time

HOST = '127.0.0.1'


def bound(kind):
    s = socket.socket(socket.AF_INET, kind)
    s.bind((HOST, 0))
    s.settimeout(1)
    return s


def metrics():
    with socket.create_connection((HOST, 28727), 1) as s:
        s.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
        raw = s.makefile('rb').read().decode()
    fields = dict(re.findall(r'^zl4_(\w+) (\d+)$', raw, re.M))
    keys = ['udp_sessions_active', 'udp_sessions_opened', 'udp_packets_up',
            'udp_dropped', 'conns_rejected', 'io_errors', 'sq_full', 'cq_overflow']
    if 'udp_sessions_moved' in fields:
        keys.append('udp_sessions_moved')
    return {k: int(fields[k]) for k in keys}


def run(binary, capacity, count, paired=False):
    servers = [bound(socket.SOCK_DGRAM) for _ in range(2)]
    checks = [bound(socket.SOCK_STREAM) for _ in range(2)]
    clients = [bound(socket.SOCK_DGRAM) for _ in range(count // 2 if paired else count)]
    targets = [('127.0.0.2' if i % 2 == 0 else '127.0.0.3', 27901) for i in range(count)]
    for s in checks:
        s.listen(128)
    if not paired:
        for c in clients:
            c.connect((HOST, 27901))
    config = f'''workers 1
affinity off
max_conns {capacity}
buffers 128
buffer_size 4096
sq_entries 128
stats 127.0.0.1:28727
tick 20ms
listen udp {'0.0.0.0' if paired else HOST}:27901 {{
 idle_timeout 0
 balance round_robin
 health on
 health_interval 100ms
 health_timeout 80ms
 health_fall 2
 health_rise 2
'''
    for s, ck in zip(servers, checks):
        config += f' server {HOST}:{s.getsockname()[1]} check={HOST}:{ck.getsockname()[1]}\n'
    config += '}\n'

    def exchange(i, token, timeout):
        c = clients[i // 2] if paired else clients[i]
        if paired:
            c.sendto(token, targets[i])
        else:
            c.send(token)
        got = select.select(servers, [], [], timeout)[0]
        if not got:
            return 'none'
        assert len(got) == 1
        data, peer = got[0].recvfrom(4096)
        assert data == token
        got[0].sendto(b'R' + token, peer)
        reply, src = c.recvfrom(4096)
        assert reply == b'R' + token and src == (targets[i] if paired else (HOST, 27901))
        return 'AB'[servers.index(got[0])]

    with tempfile.TemporaryDirectory() as root:
        cfg = Path(root) / 'config'
        log = Path(root) / 'log'
        cfg.write_text(config)
        with log.open('w') as out:
            p = subprocess.Popen([binary, '-c', cfg], stdout=out, stderr=out)
        try:
            deadline = time.monotonic() + 4
            while '1/1 workers running' not in log.read_text():
                assert p.poll() is None and time.monotonic() < deadline, log.read_text()[:900]
                time.sleep(.005)
            assignments = [exchange(i, f'first:{i}'.encode(), 1) for i in range(count)]
            assert set(assignments) == {'A', 'B'}
            a, b = assignments.index('A'), assignments.index('B')
            # Take only A's health endpoint down. Both UDP sockets still listen,
            # so sending to the old backend, a move, and no send are distinguishable.
            checks[0].close()
            deadline = time.monotonic() + 2
            while f'{HOST}:{servers[0].getsockname()[1]} is DOWN' not in log.read_text():
                assert time.monotonic() < deadline, log.read_text()[:1200]
                time.sleep(.01)
            assert log.read_text().count(' is DOWN') == 1
            assert exchange(b, b'unaffected', 1) == 'B'
            before = metrics()
            assert before['udp_sessions_active'] == count
            if paired:
                # Eight paired clients, one request per now-DOWN flow, same dispatch burst.
                assert assignments == ['A', 'B'] * len(clients)
                p.send_signal(signal.SIGSTOP)
                assert os.WIFSTOPPED(os.waitpid(p.pid, os.WUNTRACED)[1])
                for i, c in enumerate(clients):
                    c.sendto(bytes([i]), targets[2 * i])
                p.send_signal(signal.SIGCONT)
                seen = set()
                stop = time.monotonic() + .4
                while time.monotonic() < stop:
                    ready = select.select(servers, [], [], max(0, stop - time.monotonic()))[0]
                    if not ready:
                        break
                    assert ready == [servers[1]]
                    token, peer = servers[1].recvfrom(4096)
                    assert len(token) == 1 and token not in seen
                    seen.add(token)
                    servers[1].sendto(b'R' + token, peer)
                    assert clients[token[0]].recvfrom(4096) == (b'R' + token, targets[2 * token[0]])
                delta = {k: v - before[k] for k, v in metrics().items()}
                assert log.read_text().count(' is DOWN') == 1
                assert all(exchange(2*i+1, bytes([i, 1]), 1) == 'B' for i in range(len(clients)))
                print(f'paired capacity={capacity} live={count} B_received={len(seen)}/{len(clients)} other_vip=all first_delta={delta}')
                return len(seen) == len(clients)
            first = exchange(a, b'post-down-1', .35)
            after = metrics()
            delta = {k: after[k] - v for k, v in before.items()}
            second = exchange(a, b'post-down-2', 1)
            assert second != 'none'
            assert log.read_text().count(' is DOWN') == 1
            print(f'capacity={capacity} live={count} first={first} second={second} first_delta={delta}')
            return first == 'B'
        finally:
            p.terminate()
            try:
                assert p.wait(3) == 0
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
                raise
            for s in servers + clients + checks:
                s.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('binary')
    parser.add_argument('--require-handoff', action='store_true')
    parser.add_argument('--paired-burst', action='store_true')
    args = parser.parse_args()
    if not __debug__ or os.getuid() == 0 or socket.if_nameindex() != [(1, 'lo')]:
        raise SystemExit('Use python3 -IuB as non-root in a new loopback-only network namespace')
    print(os.uname().release, subprocess.check_output([args.binary, '-V'], text=True, stderr=subprocess.STDOUT).split(' -D')[0])
    if args.paired_burst:
        results = [run(args.binary, cap, 16, True) for cap in (24, 16, 17, 20, 24)]
    else:
        results = [run(args.binary, cap, live) for cap, live in [(17, 16), (16, 16), (16, 15), (16, 16), (17, 16)]]
    if args.require_handoff and not all(results):
        raise SystemExit('At least one first post-DOWN request did not reach the healthy backend')
