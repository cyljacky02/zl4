"""Test for backend effects of startup rejection. Disposable nonroot loopback only."""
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
    raise SystemExit('nonroot and loopback only')
exe = Path(sys.argv[1]).resolve(strict=True)
addr = '127.0.0.1'
for i, mode in enumerate(['syntax', 'late', 'late', 'valid', 'late', 'late', 'syntax']):
    with tempfile.TemporaryDirectory() as root, socket.socket(type=socket.SOCK_DGRAM) as peer, socket.socket(type=socket.SOCK_DGRAM) as c:
        peer.bind((addr, 0))
        peer.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,2097152)
        c.bind((addr, 0))
        cfg, log = Path(root)/'config', Path(root)/'log'
        choice = {'syntax': 'bogus on', 'late': 'reuseport_steer cpu', 'valid': ''}[mode]
        cfg.write_text(f'''workers 4
affinity off
{choice}
max_conns 128
buffers 256
buffer_size 4096
sq_entries 256
listen udp {addr}:{28200+i} {{
 server {addr}:{peer.getsockname()[1]}
}}
''')
        parsed = sp.run([exe, '-t', '-c', cfg], capture_output=True, timeout=3)
        with log.open('w') as out:
            p = sp.Popen([exe, '-c', cfg], stderr=out, stdout=out)
        sent = 0
        try:
            end = time.monotonic()+.12
            while p.poll() is None and time.monotonic() < end:
                c.sendto(f'{i}:{sent}'.encode(), (addr, 28200+i))
                sent += 1
                time.sleep(.0001)
            if mode == 'valid':
                assert p.poll() is None
                p.terminate()
            rc = p.wait(3)
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()
        text = log.read_text()
        if mode == 'late':
            assert 'reuseport_steer cpu requires' in text and 'workers running' in text and rc != 0, text
        if mode == 'valid':
            assert rc == 0
        peer.settimeout(.02)
        seen = set()
        while True:
            try:
                msg = peer.recv(128)
            except TimeoutError:
                break
            a,b = map(int,msg.split(b':'))
            assert a == i and 0 <= b < sent and b not in seen
            seen.add(b)
        print(json.dumps(dict(kernel=os.uname().release, build=exe.parents[2].name,
                              sha=hashlib.sha256(exe.read_bytes()).hexdigest(), case=mode, parse=parsed.returncode,
                              exit=rc, sent=sent, backend_received=len(seen), workers_logged='workers running' in text)))
