"""No proxy: connect, send at once, read the echo. Counts what is not an echo.
race.py SECONDS CLIENTS SEND_DELAY_US [PORT]   (PORT: an address served by someone else)"""
import collections, json, os, select, socket, struct, sys, time
secs, n, delay = float(sys.argv[1]), int(sys.argv[2]), float(sys.argv[3]) / 1e6
port = int(sys.argv[4]) if len(sys.argv) > 4 else 23500
back = int(sys.argv[5]) if len(sys.argv) > 5 else port
def server():
    s = socket.create_server(('0.0.0.0', back), backlog=4096); e = select.epoll(); e.register(s, 1); cs = {}
    while True:
        for fd, _ in e.poll():
            if fd == s.fileno():
                k, _ = s.accept(); cs[k.fileno()] = k; e.register(k, 1)
            else:
                k = cs[fd]
                try: d = k.recv(4096)
                except OSError: d = b''
                try:
                    if d: k.sendall(d); continue
                except OSError: pass
                e.unregister(fd); cs.pop(fd).close()
def snmp():
    L = [x.split() for x in open('/proc/net/snmp') if x.startswith('Tcp:')]; d = dict(zip(L[0][1:], L[1][1:])); return {k: int(d[k]) for k in ('OutRsts', 'EstabResets', 'AttemptFails')}
srv = os.fork()
if srv == 0: server()
time.sleep(0.5); base = snmp(); r, w = os.pipe()
for i in range(n):
    if os.fork() == 0:
        c = collections.Counter(); end = time.monotonic() + secs; k = 0
        while time.monotonic() < end:
            k += 1; s = socket.socket(); s.settimeout(5)
            try:
                s.bind((f'127.0.{2 + i}.{k % 250 + 1}', 0)); s.connect(('127.0.0.1', port))
                if delay:
                    t = time.perf_counter() + delay
                    while time.perf_counter() < t: pass
                s.sendall(b'x'); d = s.recv(1); c['echo' if d == b'x' else 'eof'] += 1
            except OSError as x: c[type(x).__name__ + ':' + str(x.errno)] += 1
            s.close()
        os.write(w, (json.dumps(c) + '\n').encode()); os._exit(0)
os.close(w); t = collections.Counter()
for line in os.fdopen(r): t.update(json.loads(line))
a = snmp(); os.kill(srv, 9)
print(json.dumps(dict(kernel=os.uname().release, clients=n, delay_us=delay * 1e6, port=port, result=t, tcp={k: a[k] - base[k] for k in a})))
