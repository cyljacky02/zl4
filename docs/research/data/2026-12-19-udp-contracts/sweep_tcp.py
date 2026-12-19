"""Unmodified releases. Local TCP check targets only; no external traffic."""
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile
import time

if not __debug__ or os.getuid() == 0 or socket.if_nameindex() != [(1, 'lo')]:
    raise SystemExit('requires fresh isolated loopback as non-root')
exe = sys.argv[1]
print(os.uname().release, sp.check_output([exe, '-V'], stderr=sp.STDOUT, text=True).split(' -D')[0])
for groups in (1, 5, 3):
    config = 'workers 1\naffinity off\nmax_conns 64\nbuffers 128\nbuffer_size 4096\nsq_entries 128\ndrain_timeout 100ms\ntick 10ms\n'
    endpoints = []
    ports = []
    for i in range(groups):
        b = socket.socket()
        b.bind(('127.0.0.1', 0))
        b.listen(0)
        # Occupy the loopback check endpoint's sole queue entry before starting zl4.
        endpoints.extend([b, socket.create_connection(b.getsockname(), 1)])
        ports.append(b.getsockname()[1])
        config += f'''listen udp 127.0.0.1:{27800+i} {{
 health on
 health_interval 10s
 health_timeout 400ms
 server 127.0.0.1:{27500+i} check=127.0.0.1:{ports[-1]}
}}
'''
    with tempfile.TemporaryDirectory() as root:
        cfg, log = Path(root) / 'cfg', Path(root) / 'log'
        cfg.write_text(config)
        with log.open('w') as out:
            p = sp.Popen([exe, '-c', cfg], stdout=out, stderr=out)
        try:
            events = {}
            deadline = time.monotonic() + 6
            while p.poll() is None:
                assert time.monotonic() < deadline, log.read_text()[:800]
                for row in Path('/proc/net/tcp').read_text().splitlines()[1:]:
                    parts = row.split()
                    port = int(parts[2].split(':')[1], 16)
                    if parts[3] == '02' and port in ports and port not in events:  # SYN_SENT
                        if not events:
                            start = time.monotonic()
                            p.terminate()
                        events[port] = (ports.index(port), round((time.monotonic()-start)*1000), 'draining' in log.read_text())
                time.sleep(.004)
            assert events and p.returncode == 0 and 'draining 0 connections, closing 0 udp sessions' in log.read_text(), log.read_text()[:900]
            print('groups', groups, 'TERM_to_wait_ms', round((time.monotonic()-start)*1000), 'SYN_SENT(group,ms,drain_logged)', list(events.values()))
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()
            for b in endpoints:
                b.close()
