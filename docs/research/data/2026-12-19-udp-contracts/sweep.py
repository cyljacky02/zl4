"""Stop during a health sweep, non-root in fresh network namespace, no data traffic."""
import os
from pathlib import Path
import select
import socket
import subprocess as sp
import sys
import tempfile
import time

if not __debug__ or os.getuid() == 0 or socket.if_nameindex() != [(1, 'lo')]:
    raise SystemExit('Use an unprivileged user and isolated loopback')
exe = sys.argv[1]
print(os.uname().release, sp.check_output([exe, '-V'], stderr=sp.STDOUT, text=True).split(' -D')[0])
for groups, answer in [(1, False), (5, False), (5, True), (3, False)]:
    config = 'workers 1\naffinity off\nmax_conns 64\nbuffers 128\nbuffer_size 4096\nsq_entries 128\ndrain_timeout 100ms\ntick 10ms\n'
    endpoints = []
    for i in range(groups):
        b = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        b.bind(('127.0.0.1', 0))
        endpoints.append(b)
        config += f'''listen udp 127.0.0.1:{27800+i} {{
 health on
 health_interval 10s
 health_timeout 400ms
 health_send 0abc
 server 127.0.0.1:{b.getsockname()[1]}
}}
'''
    with tempfile.TemporaryDirectory() as root:
        cfg, log = Path(root) / 'cfg', Path(root) / 'log'
        cfg.write_text(config)
        with log.open('w') as out:
            p = sp.Popen([exe, '-c', cfg], stdout=out, stderr=out)
        try:
            events = []
            deadline = time.monotonic() + 6
            while p.poll() is None:
                assert time.monotonic() < deadline
                for b in select.select(endpoints, [], [], .005)[0]:
                    data, peer = b.recvfrom(256)
                    assert data == bytes.fromhex('0abc')
                    if not events:
                        start = time.monotonic()
                        p.terminate()
                    events.append((endpoints.index(b), round((time.monotonic()-start)*1000), 'draining' in log.read_text()))
                    if answer:
                        b.sendto(b'alive', peer)
            elapsed = round((time.monotonic()-start)*1000)
            assert p.returncode == 0 and events and 'draining 0 connections, closing 0 udp sessions' in log.read_text(), log.read_text()[:900]
            print('groups', groups, 'answer', answer, 'TERM_to_wait_ms', elapsed, 'probes(group,ms,drain_logged)', events)
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()
            for b in endpoints:
                b.close()
