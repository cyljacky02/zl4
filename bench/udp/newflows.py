"""What does counting a listener's source ports cost, with several workers and many new flows a second?

newflows.py BINARY WORKERS LIMIT(0 = none) RATE [SECONDS] [SENDERS]      as root, in no namespace of note

SENDERS processes send one datagram each from ever new client ports to one UDP listener (`idle_timeout 1s`, `udp_reuse_after 1s`), RATE a second in
all. Its backend answers each. Beside it an established flow on the same listener and one on another listener exchange 200 messages a second.
CPU is the exact run time of the proxy's threads (schedstat). One JSON row; `ports_most` is the most the proxy's own gauge ever showed and
`sockets_most` the most connected UDP sockets the kernel listed for the listener's backend.
"""
import json, os, re, select, socket, struct, subprocess, sys, tempfile, time
exe, workers, limit, rate = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
secs = float(sys.argv[5]) if len(sys.argv) > 5 else 6
senders = int(sys.argv[6]) if len(sys.argv) > 6 else 2
sh = lambda c: subprocess.run(c, shell=True, check=True)
t = str(os.getpid()); P, C = 'P' + t, 'C' + t


def ns(name):
    fd = os.open('/run/netns/' + name, os.O_RDONLY); os.setns(fd, os.CLONE_NEWNET); os.close(fd)


def fork(f, *a):
    r, w = os.pipe(); pid = os.fork()
    if pid == 0:
        os.close(r)
        try: out = f(*a)
        except BaseException as e: out = dict(error=repr(e))
        with os.fdopen(w, 'w') as o: o.write(json.dumps(out))
        os._exit(0)
    os.close(w); return pid, r


def echo(port):
    ns(P); s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, 33, 16 << 20); s.bind(('127.0.0.1', port))
    while True: d, a = s.recvfrom(2048); s.sendto(d, a)


def flood(k, start):
    ns(C); n = 0; mine = rate / senders; late = 0
    a = ('10.7.1.1', 8100); port = 0; ips = [f'10.7.{2 + k}.{i}' for i in range(1, 9)]
    while (now := time.monotonic()) < start + secs:
        due = int((now - start) * mine) if now > start else 0; late = max(late, due - n)
        for _ in range(min(due - n, 256)):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((ips[(port // 60000) % 8], 1024 + port % 60000)); s.sendto(b'new!', a); s.close(); port += 1; n += 1
        if due <= n: time.sleep(.0003)
    return dict(sent=n, behind_most=late)


def steady(port, start):
    ns(C); s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('10.7.1.2', 0)); s.connect(('10.7.1.1', port)); s.settimeout(3)
    s.send(b'....'); s.recv(64); s.setblocking(False); p = select.poll(); p.register(s, 1)
    n = int((start + secs - time.monotonic()) * 200); at, rtt = [0] * n, [None] * n; i = 0; t0 = time.monotonic(); stop = t0 + n / 200 + 1
    while (now := time.monotonic()) < stop:
        if i < n and now >= t0 + i / 200: at[i] = time.monotonic(); s.send(struct.pack('>I', i)); i += 1; continue
        if p.poll(max(0, ((t0 + i / 200 if i < n else stop) - now) * 1000)):
            try: d = s.recv(64)
            except OSError: continue
            k = struct.unpack('>I', d)[0]; rtt[k] = time.monotonic() - at[k]
    v = sorted(x for x in rtt if x is not None); q = lambda x: round(v[int(len(v) * x)] * 1e6) if v else None
    return dict(n=n, missing=n - len(v), us=dict(p50=q(.5), p99=q(.99), max=q(.9999)))


def metrics():
    x = subprocess.run(['ip', 'netns', 'exec', P, 'curl', '-s', '-m', '2', 'http://127.0.0.1:9199/metrics'], capture_output=True, text=True).stdout
    return {k: int(v) for k, v in re.findall(r'^(zl4_\S+) (-?\d+)$', x, re.M)}


def runtime_ns(pid):
    return sum(int(open(f'/proc/{pid}/task/{x}/schedstat').read().split()[0]) for x in os.listdir(f'/proc/{pid}/task'))


tmp = tempfile.mkdtemp(prefix='zl4-newflows.', dir='/dev/shm'); z = None; pids = []
try:
    for x in (P, C): sh(f'ip netns add {x}; ip -n {x} link set lo up')
    sh(f'ip link add c{t} netns {P} type veth peer name e{t} netns {C}; ip -n {P} addr add 10.7.1.1/16 dev c{t}; ip -n {C} addr add 10.7.1.2/16 dev e{t}; ip -n {P} link set c{t} up; ip -n {C} link set e{t} up')
    for k in range(senders):
        for i in range(1, 9): sh(f'ip -n {C} addr add 10.7.{2 + k}.{i}/16 dev e{t}')
    sh(f"ip netns exec {P} sysctl -qw net.ipv4.ip_local_port_range='1024 65535'")
    pids = [fork(echo, 9101)[0], fork(echo, 9102)[0]]; cfg = tmp + '/c'
    lim = f' max_source_ports {limit}' if limit else ''
    open(cfg, 'w').write(f'workers {workers}\naffinity off\nudp_reuse_after 1s\nudp_reuse_dir {tmp}\nstats 127.0.0.1:9199\nmax_conns 200000\n'
                         f'listen udp 10.7.1.1:8100 {{ idle_timeout 1s{lim} server 127.0.0.1:9101 }}\nlisten udp 10.7.1.1:8102 {{ idle_timeout 1s server 127.0.0.1:9102 }}\n')
    z = subprocess.Popen(['ip', 'netns', 'exec', P, 'prlimit', '--nofile=1000000', exe, '-c', cfg], stdout=open(tmp + '/out', 'w'), stderr=subprocess.STDOUT); time.sleep(1.5)
    if z.poll() is not None: sys.exit('proxy did not start: ' + open(tmp + '/out').read()[-800:])
    start = time.monotonic() + 1; jobs = [fork(steady, 8100, start), fork(steady, 8102, start)] + [fork(flood, k, start) for k in range(senders)]
    time.sleep(max(0, start + 1.5 - time.monotonic())); m0, r0, t0 = metrics(), runtime_ns(z.pid), time.monotonic(); most = socks = 0
    while time.monotonic() < start + secs - .5:
        m = metrics(); most = max(most, max([v for k, v in m.items() if k.startswith('zl4_udp_source_ports{')] or [0]))
        x = subprocess.run(['ip', 'netns', 'exec', P, 'ss', '-Hun', 'dst', '127.0.0.1:9101'], capture_output=True, text=True).stdout.count('\n'); socks = max(socks, x); time.sleep(.1)
    m1, r1, t1 = metrics(), runtime_ns(z.pid), time.monotonic(); res = []
    for pid, r in jobs:
        with os.fdopen(r) as f: res.append(json.loads(f.read()))
        os.waitpid(pid, 0)
    d = lambda k: m1.get(k, 0) - m0.get(k, 0); opened = d('zl4_udp_sessions_opened'); up = d('zl4_udp_received{direction="up"}')
    refused = {k.split('"')[1]: d(k) for k in m1 if k.startswith('zl4_udp_flows_refused{') and d(k)}
    print(json.dumps(dict(bin=os.path.basename(exe), kernel=os.uname().release.split('-')[0].split('+')[0], workers=workers, limit=limit, rate=rate, seconds=round(t1 - t0, 2),
                          opened_per_s=round(opened / (t1 - t0)), refused=refused, cpu_us_per_new_datagram=round((r1 - r0) / 1000 / max(1, up), 2), cpu_us_per_opened=round((r1 - r0) / 1000 / max(1, opened), 2),
                          ports_most=most, sockets_most=socks, same_listener=res[0], other_listener=res[1], senders=res[2:], alive=z.poll() is None)), flush=True)
finally:
    if z: z.kill(); z.wait()
    for p in pids: os.kill(p, 9); os.waitpid(p, 0)
    for x in (P, C): subprocess.run(['ip', 'netns', 'del', x])
    subprocess.run(['rm', '-rf', tmp])
