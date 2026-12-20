"""One held-relay stop under strace (io_uring_enter only): a TCP relay held
open, SIGTERM 3.5 s after `workers running`, as control_retirement.py's
`held` case. Writes trace.txt and log.txt into argv[2]."""
import os, signal, socket, subprocess, sys, time
from pathlib import Path
zl4, out = sys.argv[1], Path(sys.argv[2])
out.mkdir(parents=True, exist_ok=True)
conf = out / 'zl4.conf'
conf.write_text('\n'.join([
    'workers 1', 'affinity off', 'buffers 64', 'buffer_size 4096', 'max_conns 128', 'sq_entries 128',
    'tick 5000ms', 'drain_timeout 3000ms', 'log info',
    'listen tcp 127.0.0.1:40900 {', '    server 127.0.0.1:40990', '}', '']))
be = socket.socket(); be.bind(('127.0.0.1', 40990)); be.listen(4)
log = open(out / 'log.txt', 'w')
p = subprocess.Popen(['strace', '-f', '-tt', '-e', 'trace=io_uring_enter', '-o', str(out / 'trace.txt'), zl4, '-c', str(conf)], stdout=log, stderr=log)
t0 = time.monotonic()
while '1/1 workers running' not in (out / 'log.txt').read_text():
    time.sleep(0.005)
    if time.monotonic() - t0 > 10: break
ready = time.monotonic()
c = socket.create_connection(('127.0.0.1', 40900)); b, _ = be.accept()
c.sendall(b'x'); b.recv(8)
time.sleep(max(0, ready + 3.5 - time.monotonic()))
# strace's child is zl4: signal it, not strace.
kids = Path(f'/proc/{p.pid}/task/{p.pid}/children').read_text().split()
os.kill(int(kids[0]), signal.SIGTERM)
tt = time.monotonic()
try:
    rc = p.wait(12)
except subprocess.TimeoutExpired:
    rc = 'hung'
    os.kill(int(kids[0]), signal.SIGKILL); p.wait()
print('rc', rc, 'term_to_exit_ms', round((time.monotonic() - tt) * 1000))
