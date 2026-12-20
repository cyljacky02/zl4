#!/usr/bin/env python3
"""#175 merge edge: a start whose soft RLIMIT_NOFILE is below the claim count,
with a hard limit startup can raise to. Runs unprivileged inside a fresh
netns (the caller checks). Prints one JSON row.

  python3 nofile_live.py <zl4> <workdir> <soft> <hard|max> <ports>
"""
import json, os, resource, signal, socket, subprocess as sp, sys, threading, time

exe, work, soft, hard_arg, nports = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4], int(sys.argv[5])
hard_now = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
hard = hard_now if hard_arg == 'max' else int(hard_arg)
os.makedirs(work)
BASE, BACK = 21000, 23000

be = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
be.bind(('127.0.0.1', BACK))
stop = threading.Event()
def echo():
    be.settimeout(0.2)
    while not stop.is_set():
        try:
            d, a = be.recvfrom(2048)
        except socket.timeout:
            continue
        be.sendto(d, a)
threading.Thread(target=echo, daemon=True).start()

cfg = os.path.join(work, 'zl4.conf')
with open(cfg, 'w') as f:
    f.write('workers 1\naffinity off\nmax_conns 256\nbuffers 256\nbuffer_size 4096\nsq_entries 256\ndrain_timeout 500ms\n')
    for i in range(nports):
        f.write(f'listen udp 127.0.0.1:{BASE + i} {{ server 127.0.0.1:{BACK} }}\n')
log = open(os.path.join(work, 'zl4.log'), 'w+')
def lim():
    resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
t0 = time.time()
p = sp.Popen([exe, '-c', cfg], stdout=log, stderr=log, preexec_fn=lim, close_fds=True)
row = {'soft': soft, 'hard': hard, 'ports': nports, 'pid': p.pid,
       'netns': os.readlink('/proc/self/ns/net'), 'uid': os.getuid()}
limits_line = None
running = False
while time.time() - t0 < 5:
    if p.poll() is not None:
        break
    try:
        for l in open(f'/proc/{p.pid}/limits'):
            if l.startswith('Max open files'):
                limits_line = ' '.join(l.split())
    except OSError:
        pass
    log.flush(); log.seek(0)
    if 'workers running' in log.read():
        running = True
        break
    time.sleep(0.05)
row['proxy_limits_after_start'] = limits_line
answered = 0
if running:
    c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    c.settimeout(1.0)
    for i in range(nports):
        tag = f't{i}'.encode()
        c.sendto(tag, ('127.0.0.1', BASE + i))
        try:
            d, a = c.recvfrom(2048)
            if d == tag and a == ('127.0.0.1', BASE + i):
                answered += 1
        except socket.timeout:
            pass
    p.send_signal(signal.SIGTERM)
try:
    rc = p.wait(timeout=10)
except sp.TimeoutExpired:
    p.kill(); rc = p.wait()
stop.set()
log.flush(); log.seek(0)
text = log.read()
row.update(running=running, answered=answered, rc=rc,
           log_tail=[l for l in text.splitlines() if 'nofile=' in l or '[error]' in l or 'fatal' in l][-6:])
if soft < nports and hard >= nports + 64:
    row['expect'] = 'serves every port, exit 0 on SIGTERM'
    row['verdict'] = 'pass' if running and answered == nports and rc == 0 else 'fail'
else:
    row['expect'] = 'refused, exit 1, a claim line naming MFILE'
    row['verdict'] = 'pass' if not running and rc == 1 and 'MFILE' in text and 'claim' in text else 'fail'
print(json.dumps(row))
