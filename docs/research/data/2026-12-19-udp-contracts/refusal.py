"""Bounded negative control. No traffic. Only run in an isolated loopback netns."""
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time

if not __debug__ or os.getuid() == 0 or socket.if_nameindex() != [(1, 'lo')]:
    raise SystemExit('nonroot isolated loopback required')
for build in ('barrier/candidate', 'fault'):
    with tempfile.TemporaryDirectory() as root:
        cfg, log = Path(root)/'config', Path(root)/'log'
        cfg.write_text('workers 1\naffinity off\nbuffers 64\nbuffer_size 4096\nmax_conns 128\nsq_entries 128\ntick 20ms\ndrain_timeout 100ms\nlisten udp 0.0.0.0:27020 {\n server 127.0.0.1:27021\n}\n')
        with log.open('w') as out:
            p = subprocess.Popen([f'./{build}/zig-out/bin/zl4', '-c', cfg], stdout=out, stderr=out)
        try:
            deadline = time.monotonic() + 3
            while '1/1 workers running' not in log.read_text():
                assert p.poll() is None and time.monotonic() < deadline
                time.sleep(.005)
            time.sleep(.08)
            start = time.monotonic()
            p.terminate()
            try:
                p.wait(1)
            except subprocess.TimeoutExpired:
                pass
            events = log.read_text()
            assert 'draining 0 connections, closing 0 udp sessions' in events
            faults = events.count('diagnostic: refused listener cancel')
            assert (faults > 0) == (build == 'fault')
            print(os.uname().release, build, 'refusals', faults, 'observation_ms', round(1000*(time.monotonic()-start)), 'exit', p.poll())
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()
                print('external watchdog killed the test process')
