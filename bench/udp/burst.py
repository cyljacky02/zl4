"""Reasonable UDP bursts through a proxy whose own egress has an ordinary rate: what is lost, how late is the rest, what does it cost?

burst.py ARM(zl4|main|nginx) BINARY DIRECTION(down|up) RATE_MBIT N [flows=16] [sndbuf=0] [rcvbuf=0] [secs=5] [load=0] [qdisc=fifo|fq_codel|fq] [dir=]
as root, in no namespace of note

Every 20 ms (or when the link has had time to drain, if that is longer) one burst of N datagrams of 1,200 B, spread over FLOWS clients:
replies (`down`, towards the clients) or requests (`up`, towards the backend). The proxy's device in that direction has RATE_MBIT and a queue
of 1 MiB (`fifo`), or that qdisc with its own defaults behind the shaper. `load` spaces the bursts so that they offer that share of the rate
(1.5: lasting overload). A datagram's delay is the receiver's kernel timestamp less the time its burst began. One JSON row.
"""
import json, os, select, socket, struct, subprocess, sys, tempfile, time
kind, exe, way, rate, n = sys.argv[1], sys.argv[2], sys.argv[3], float(sys.argv[4]), int(sys.argv[5])
opt = dict(flows='16', sndbuf='0', rcvbuf='0', secs='5', load='0', qdisc='fifo'); given = dict(x.split('=') for x in sys.argv[6:]); assert set(given) <= set(opt), given
opt.update(given); flows, sndbuf, rcvbuf, secs, load, qdisc = int(opt['flows']), int(opt['sndbuf']), int(opt['rcvbuf']), float(opt['secs']), float(opt['load']), opt['qdisc']
SIZE, STAMP = 1200, 35  # SO_TIMESTAMPNS
EVERY = n * (SIZE + 42) * 8 / (rate * 1e6 * load) if load else max(.02, 2 * n * (SIZE + 42) * 8 / (rate * 1e6))
BURSTS = int(secs / EVERY)
sh = lambda c: subprocess.run(c, shell=True, check=True)
t = str(os.getpid()); P, C, B = 'P' + t, 'C' + t, 'B' + t


def ns(name):
    fd = os.open('/run/netns/' + name, os.O_RDONLY); os.setns(fd, os.CLONE_NEWNET); os.close(fd)


def udp(addr):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, 33, 64 << 20)  # SO_RCVBUFFORCE
    s.setsockopt(socket.SOL_SOCKET, 32, 64 << 20)  # SO_SNDBUFFORCE: the generator never drops
    s.setsockopt(socket.SOL_SOCKET, STAMP, 1); s.bind(addr); return s


def fork(f, *a):
    r, w = os.pipe(); pid = os.fork()
    if pid == 0:
        os.close(r)
        try: out = f(*a)
        except BaseException as e: out = dict(error=repr(e))
        with os.fdopen(w, 'w') as o: o.write(json.dumps(out))
        os._exit(0)
    os.close(w); return pid, r


def send_bursts(plan):
    """plan: a list of (socket, address) a burst is spread over. Returns how late the worst burst began and how long the longest took."""
    late = took = 0; t0 = time.time_ns() + 50_000_000
    for b in range(BURSTS):
        due = t0 + int(b * EVERY * 1e9)
        while (left := due - time.time_ns()) > 0:
            if left > 6_000_000: time.sleep((left - 5_000_000) / 1e9)  # sleeps overrun by milliseconds in a guest; the rest is spun
        began = time.time_ns(); late = max(late, began - due)
        for i in range(n):
            s, a = plan[i % len(plan)]; s.sendto(struct.pack('>qII', began, b, i) + bytes(SIZE - 16), a)
        took = max(took, time.time_ns() - began)
    return dict(worst_start_us=late // 1000, longest_burst_us=took // 1000)


def receive(socks, until):
    p = select.poll(); by = {s.fileno(): s for s in socks}; seen = set(); delays = []; twice = 0
    for s in socks: s.setblocking(False); p.register(s, 1)
    while time.monotonic() < until:
        for fd, _ in p.poll(50):
            try:
                while True:
                    d, anc, _, _ = by[fd].recvmsg(2048, 64)
                    if len(d) != SIZE: continue
                    due, b, i = struct.unpack('>qII', d[:16]); sec, nsec = struct.unpack('qq', anc[0][2][:16])
                    if (b, i) in seen: twice += 1
                    seen.add((b, i)); delays.append((sec * 10**9 + nsec - due) / 1000)
            except BlockingIOError: pass
    delays.sort(); q = lambda x: round(delays[min(len(delays) - 1, int(len(delays) * x))], 1) if delays else None
    return dict(got=len(seen), twice=twice, us=dict(p50=q(.5), p95=q(.95), p99=q(.99), p999=q(.999), max=q(1)))


def end(name, ip, port, count, peer_first, receiving, until):
    """The clients or the backend. The clients open their flows first; then one side sends the bursts and the other receives."""
    ns(name); r, w = os.pipe()
    if name == C:
        socks = [udp((ip, 0)) for _ in range(count)]; plan = [(s, ('10.8.1.1', 8100)) for s in socks]
        for s, a in plan: s.sendto(b'open', a)
        for s in socks: s.settimeout(3); assert s.recv(64) == b'open'
    else:
        s = udp((ip, port)); socks = [s]; plan = []; s.settimeout(3)
        for _ in range(count): d, a = s.recvfrom(64); plan.append((s, a))
        for s, a in plan: s.sendto(b'open', a)
    time.sleep(max(0, peer_first - time.monotonic()))
    return receive(socks, until) if receiving else send_bursts(plan)


def cpu(pid):
    f = open(f'/proc/{pid}/stat').read().rsplit(')', 1)[1].split(); return (int(f[11]) + int(f[12])) / os.sysconf('SC_CLK_TCK')


def runtime_ns(pid):  # exact run time of every thread, from the scheduler
    return sum(int(open(f'/proc/{pid}/task/{x}/schedstat').read().split()[0]) for x in os.listdir(f'/proc/{pid}/task'))


def stats():
    if kind == 'nginx': return {}
    x = subprocess.run(['ip', 'netns', 'exec', P, 'curl', '-s', 'http://127.0.0.1:9199/metrics'], capture_output=True, text=True).stdout
    return {k[4:]: int(v) for k, v in (l.rsplit(' ', 1) for l in x.splitlines() if l.startswith(('zl4_udp_failed{', 'zl4_udp_rejected{', 'zl4_buf_exhausted', 'zl4_io_errors'))) if v != '0'}


def snmp():
    L = [x.split() for x in subprocess.check_output(['ip', 'netns', 'exec', P, 'cat', '/proc/net/snmp'], text=True).splitlines() if x.startswith('Udp:')]
    d = dict(zip(L[0][1:], L[1][1:])); return {k: int(d[k]) for k in ('SndbufErrors', 'RcvbufErrors')}


tmp = tempfile.mkdtemp(prefix='zl4-burst.', dir='/dev/shm'); z = None; kids = []
try:
    for x in (P, C, B): sh(f'ip netns add {x}; ip -n {x} link set lo up')
    sh(f'ip link add c{t} netns {P} type veth peer name e{t} netns {C}; ip link add b{t} netns {P} type veth peer name e{t} netns {B}')
    for x, d, a in ((P, 'c', '10.8.1.1'), (C, 'e', '10.8.1.2'), (P, 'b', '10.8.2.1'), (B, 'e', '10.8.2.2')):
        sh(f'ip -n {x} addr add {a}/24 dev {d}{t}; ip -n {x} link set {d}{t} up')
    dev = ('c' if way == 'down' else 'b') + t
    sh(f'tc -n {P} qdisc add dev {dev} root handle 1: tbf rate {rate}mbit burst 16000 limit 1048576')
    if qdisc != 'fifo': sh(f'tc -n {P} qdisc add dev {dev} parent 1:1 {qdisc}')
    cfg = tmp + '/c'; buf = (f' sndbuf {sndbuf}' if sndbuf else '') + (f' rcvbuf {rcvbuf}' if rcvbuf else '')
    if kind == 'nginx':
        os.mkdir(tmp + '/logs'); nb = (f' sndbuf={sndbuf}' if sndbuf else '') + (f' rcvbuf={rcvbuf}' if rcvbuf else '')
        open(cfg, 'w').write(f'user root; daemon off; master_process off; worker_processes 1; error_log {tmp}/logs/e crit; pid {tmp}/pid; events {{ worker_connections 20000; }}\n'
                             f'stream {{ proxy_timeout 60s; server {{ listen 10.8.1.1:8100 udp{nb}; proxy_pass 10.8.2.2:9100; }} }}\n'); cmd = [exe, '-p', tmp, '-c', cfg]
    else:
        own = '' if kind == 'main' else f'udp_reuse_dir {tmp}\n'
        open(cfg, 'w').write(f'workers 1\naffinity off\n{own}stats 127.0.0.1:9199\nlisten udp 10.8.1.1:8100 {{{buf} server 10.8.2.2:9100 }}\n'); cmd = [exe, '-c', cfg]
    z = subprocess.Popen(['ip', 'netns', 'exec', P, *cmd], stdout=open(tmp + '/out', 'w'), stderr=subprocess.STDOUT); time.sleep(1)
    if z.poll() is not None: sys.exit('proxy did not start: ' + open(tmp + '/out').read()[-600:])
    start = time.monotonic() + .8; until = start + BURSTS * EVERY + 1.5
    kids = [fork(end, B, '10.8.2.2', 9100, flows, start, way == 'up', until)]; time.sleep(.2)
    kids += [fork(end, C, '10.8.1.2', 0, flows, start, way == 'down', until)]
    time.sleep(max(0, start - time.monotonic())); a, r0 = snmp(), runtime_ns(z.pid)
    out = []
    for pid, r in kids:
        with os.fdopen(r) as f: out.append(json.loads(f.read()))
        os.waitpid(pid, 0)
    kids = []; b, r1 = snmp(), runtime_ns(z.pid)
    rss = int(next(x for x in open(f'/proc/{z.pid}/status') if x.startswith('VmRSS')).split()[1])
    sink, source = (out[1], out[0]) if way == 'down' else (out[0], out[1]); sent = BURSTS * n
    q = json.loads(subprocess.check_output(['tc', '-n', P, '-s', '-j', 'qdisc', 'show', 'dev', dev])); q = dict(drops=max(x.get('drops') or 0 for x in q))
    print(json.dumps(dict(arm=kind, bin=os.path.basename(exe), kernel=os.uname().release.split('-')[0].split('+')[0], way=way, mbit=rate, n=n, flows=flows, sndbuf=sndbuf, rcvbuf=rcvbuf, load=load, qdisc=qdisc, stats=stats(),
                          every_ms=round(EVERY * 1e3, 1), sent=sent, lost=round(1 - sink.get('got', 0) / sent, 5), **sink, source=source, qdisc_drops=q.get('drops'),
                          cpu_us_per_datagram=round((r1 - r0) / 1000 / sent, 3), rss_kb=rss, alive=z.poll() is None, **{k: b[k] - a[k] for k in a})), flush=True)
finally:
    if z: z.kill(); z.wait()
    for x in (P, C, B): subprocess.run(['ip', 'netns', 'del', x])
    subprocess.run(['rm', '-rf', tmp])
