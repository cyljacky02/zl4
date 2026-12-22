"""No-candidate calibration for #184 matched cost: clock, memory, socket and
qdisc accounting and probe tool error, with synthetic processes only (no
zl4 binary). Run through udp_matched_cost.sh (delegated scope, fresh netns).

    python3 -IuB udp_matched_cost_calibrate.py [--idle-s 20] [--probe-s 20]

Prints one JSON object. Exit 0 when every calibration check is within the
tolerance written in the contract, 1 when a check is outside it, 2 when the
accounting scope is unavailable (diagnostics kept; the clock is never
replaced by another).
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import udp_matched_cost_host as H  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument('--idle-s', type=float, default=20)
ap.add_argument('--probe-s', type=float, default=20)
args = ap.parse_args()
here = Path(__file__).resolve().parent
out = dict(step='calibration', kernel=os.uname().release,
           boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
           driver_sha256={p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                          for p in sorted(here.glob('udp_matched_cost*.py'))})


def done(rc):
    print(json.dumps(out))
    sys.exit(rc)


try:
    cg = H.setup_scope(['burn', 'idle', 'mem', 'sock', 'probe', 'load'])
except H.Unavailable as e:
    out['unavailable'] = str(e)
    out['proc_self_cgroup'] = Path('/proc/self/cgroup').read_text()
    done(2)
out['scope'] = str(cg['scope'])
out['controllers'] = (cg['scope'] / 'cgroup.subtree_control').read_text().split()
py = sys.executable


def child(leaf, code, *a, **kw):
    return sp.Popen([py, '-IuB', '-c', code, *map(str, a)], preexec_fn=H.joiner(cg[leaf]),
                    stdout=sp.PIPE, text=True, **kw)


# --- 1. clock -------------------------------------------------------------------
BURN = '''
import sys, time
target = float(sys.argv[1])
c0 = time.process_time_ns()
while time.process_time_ns() - c0 < target * 1e9:
    pass
print(time.process_time_ns())  # whole process, start-up included (cal1 compared the loop alone)
'''
clock = []
for target in (0.5, 0.5, 0.5, 0.005, 0.005, 0.005):
    u0 = H.cpu_usec(cg['burn'])
    p = child('burn', BURN, target)
    self_ns = int(p.communicate(timeout=30)[0])
    time.sleep(.05)
    u1 = H.cpu_usec(cg['burn'])
    clock.append(dict(target_s=target, self_us=self_ns / 1e3, cgroup_us=u1 - u0,
                      error_us=(u1 - u0) - self_ns / 1e3))
out['clock'] = clock
# Granularity: distinct positive increments of usage_usec sampled while burning.
p = child('burn', BURN, 0.3)
seen, last, t_end = [], H.cpu_usec(cg['burn']), time.monotonic() + 1.0
while p.poll() is None and time.monotonic() < t_end:
    v = H.cpu_usec(cg['burn'])
    if v != last:
        seen.append(v - last)
        last = v
p.communicate(timeout=10)
out['clock_granularity'] = dict(samples=len(seen), min_increment_us=min(seen) if seen else None,
                                median_increment_us=sorted(seen)[len(seen) // 2] if seen else None)
u0 = H.cpu_usec(cg['idle'])
p = child('idle', 'import time; time.sleep(2)')
p.communicate(timeout=10)
out['clock_idle_us'] = H.cpu_usec(cg['idle']) - u0  # includes python start-up

# --- 2. guest idle noise ----------------------------------------------------------
s0, g0 = H.cpu_usec(cg['scope']), H.proc_stat()
time.sleep(args.idle_s)
s1, g1 = H.cpu_usec(cg['scope']), H.proc_stat()
gd = H.guest_delta(g0, g1)
out['guest_idle'] = dict(seconds=args.idle_s, scope_s=(s1 - s0) / 1e6, **gd,
                         unattributed_s=round(gd['nonidle_s'] - (s1 - s0) / 1e6, 3))

# --- 3. memory ----------------------------------------------------------------------
MEM = '''
import sys, time
b = bytearray(32 << 20)
for i in range(0, len(b), 4096):
    b[i] = 1
print('ok', flush=True)
time.sleep(1.5)
'''
p0 = H.read_int(cg['mem'] / 'memory.peak')
p = child('mem', MEM)
p.stdout.readline()
cur = H.read_int(cg['mem'] / 'memory.current')
anon = H.mem_stat(cg['mem'])['anon']
p.communicate(timeout=10)
out['memory'] = dict(allocated=32 << 20, peak_before=p0, peak=H.read_int(cg['mem'] / 'memory.peak'),
                     current_while_held=cur, anon_while_held=anon)


# --- 4. socket / qdisc accounting ---------------------------------------------------------
def cmd(line):
    return sp.check_output(line.split(), text=True).strip()


parent = os.open('/proc/self/ns/net', os.O_RDONLY)
os.unshare(os.CLONE_NEWNET)
childns = os.open('/proc/self/ns/net', os.O_RDONLY)
os.setns(parent)
cmd('ip link set lo up')
cmd('ip link add slow type veth peer name peer')
cmd(f'ip link set peer netns /proc/{os.getpid()}/fd/{childns}')
cmd('sysctl -q -w net.ipv6.conf.slow.disable_ipv6=1')
cmd('ip addr add 10.52.1.1/24 dev slow')
cmd('ip link set slow up')
os.setns(childns)
cmd('ip link set lo up')
cmd('sysctl -q -w net.ipv6.conf.peer.disable_ipv6=1')
cmd('ip addr add 10.52.1.2/24 dev peer')
cmd('ip link set peer up')
sink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sink.bind(('10.52.1.2', 9000))
sink.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
os.setns(parent)
os.setns(childns)
peer_mac = json.loads(cmd('ip -j link show dev peer'))[0]['address']
os.setns(parent)
cmd(f'ip neigh replace 10.52.1.2 lladdr {peer_mac} dev slow nud permanent')
cmd('tc qdisc add dev slow root tbf rate 1024kbit burst 1540 limit 16777216')

# 4a: qdisc packets and bytes per datagram size (shaper charge != payload + 28)
qcount = []
tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
tx.bind(('10.52.1.1', 0))
for size in (0, 64, 1472, 1473, 4096):
    q0 = H.qdisc('slow')
    tx.sendto(b'x' * size, ('10.52.1.2', 9000))
    time.sleep(.15)
    q1 = H.qdisc('slow')
    qcount.append(dict(size=size, ip_equiv=size + 28, packets=q1['packets'] - q0['packets'], bytes=q1['bytes'] - q0['bytes']))
tx.close()
out['qdisc_per_datagram'] = qcount

# 4b: UDP send queue: is it charged to the sender's memcg?
SEND = '''
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 20)
s.bind(('10.52.1.1', 0)); s.setblocking(False)
n = 0
try:
    while True:
        s.sendto(b'y' * 1472, ('10.52.1.2', 9000)); n += 1
except BlockingIOError:
    pass
print(n, flush=True)
sys.stdin.readline()
'''
m0 = H.mem_stat(cg['sock'])
c0 = H.read_int(cg['sock'] / 'memory.current')
p = sp.Popen([py, '-IuB', '-c', SEND], preexec_fn=H.joiner(cg['sock']), stdout=sp.PIPE, stdin=sp.PIPE, text=True)
queued = int(p.stdout.readline())
time.sleep(.05)
sk = H.sockets([p.pid])
q = H.qdisc('slow')
m1 = H.mem_stat(cg['sock'])
c1 = H.read_int(cg['sock'] / 'memory.current')
out['udp_tx_accounting'] = dict(queued_datagrams=queued, ss=sk, qdisc_backlog=q['backlog'], qdisc_qlen=q['qlen'],
                                memcg_sock_delta=m1['sock'] - m0['sock'], memcg_current_delta=c1 - c0)
p.stdin.write('\n')
p.stdin.flush()
p.communicate(timeout=10)
# 4c: UDP receive queue (unread socket) and TCP send queue
RECV = '''
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
s.bind(('127.0.0.1', 9100))
print('ok', flush=True)
sys.stdin.readline()
'''
m0 = H.mem_stat(cg['sock'])
p = sp.Popen([py, '-IuB', '-c', RECV], preexec_fn=H.joiner(cg['sock']), stdout=sp.PIPE, stdin=sp.PIPE, text=True)
p.stdout.readline()
tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for _ in range(300):
    tx.sendto(b'z' * 1200, ('127.0.0.1', 9100))
time.sleep(.05)
sk = H.sockets([p.pid])
m1 = H.mem_stat(cg['sock'])
out['udp_rx_accounting'] = dict(sent=300, ss=sk, memcg_sock_delta=m1['sock'] - m0['sock'])
p.stdin.write('\n')
p.stdin.flush()
p.communicate(timeout=10)
time.sleep(max(1.0, q['backlog'] * 8 / 1024000 + .5))  # let the shaped queue empty

# --- 5. probe tool error: the real prober against direct echoes, with load ----------------
qe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
qe.bind(('127.0.0.1', 0))
te = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
te.bind(('127.0.0.1', 0))
te.listen(4)
stop = threading.Event()


def uecho():
    qe.settimeout(.2)
    while not stop.is_set():
        try:
            m, a = qe.recvfrom(65536)
        except socket.timeout:
            continue
        qe.sendto(m, a)


def techo():
    te.settimeout(.2)
    while not stop.is_set():
        try:
            c, _ = te.accept()
        except socket.timeout:
            continue

        def serve(c=c):
            with c:
                while True:
                    b = c.recv(65536)
                    if not b:
                        return
                    c.sendall(b)
        threading.Thread(target=serve, daemon=True).start()


for f in (uecho, techo):
    threading.Thread(target=f, daemon=True).start()
count = int(args.probe_s / .05)
start = time.monotonic() + 1.0
res = Path('/tmp') / f'z184-cal-probe-{os.getpid()}.json'
pp = sp.Popen([py, '-IuB', str(here / 'udp_matched_cost_probe.py'), f'127.0.0.1:{qe.getsockname()[1]}',
               f'127.0.0.1:{te.getsockname()[1]}', repr(start), str(count), str(res)], preexec_fn=H.joiner(cg['probe']))
# The same busy offer loop shape as the driver: bursts of 720 and a 150/s x 2 stream to a sink.
ls = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
ls.bind(('127.0.0.1', 0))
lsink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
lsink.bind(('127.0.0.1', 0))
lsink.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
lsink.setblocking(False)
t0 = time.monotonic()
sent_load = 0
while time.monotonic() - t0 < args.probe_s:
    for _ in range(720):
        ls.sendto(b'L' * 1200, lsink.getsockname())
        sent_load += 1
    try:
        while True:
            lsink.recv(65536)
    except BlockingIOError:
        pass
    for k in range(300):
        time.sleep(max(0, t0 + (time.monotonic() - t0) + 1 / 150 - time.monotonic()))
        ls.sendto(b'S' * 1200, lsink.getsockname())
        sent_load += 1
pp.wait(timeout=args.probe_s + 30)
stop.set()
r = json.loads(res.read_text())
res.unlink()


def summary(kind):
    ps = [x for x in r['probes'] if x['kind'] == kind]
    rtts = sorted(x['rtt'] for x in ps if x['rtt'] is not None)
    slips = sorted(x['sent'] - x['sched'] for x in ps if x['sent'] is not None)
    q = lambda v, f: round(v[min(len(v) - 1, int(f * len(v)))] * 1e3, 3) if v else None
    return dict(n=len(ps), answered=len(rtts), rtt_p50_ms=q(rtts, .5), rtt_p99_ms=q(rtts, .99), rtt_max_ms=q(rtts, 1.0),
                over_50ms=sum(1 for x in rtts if x > .05), slip_p99_ms=q(slips, .99), slip_max_ms=q(slips, 1.0),
                slip_over_10ms=sum(1 for x in slips if x > .010))


out['probe_tool'] = dict(udp=summary('udp'), tcp=summary('tcp'), load_datagrams=sent_load,
                         udp_stray=r['udp_stray_n'], tcp_stray=len(r['tcp_stray']), tcp_eof=r['tcp_eof'],
                         probe_cgroup_usec=H.cpu_usec(cg['probe']))

# --- checks (tolerances are in the contract) ------------------------------------------------
bad = []
for c in clock:
    tol = 2000 + 0.02 * c['self_us']
    if abs(c['error_us']) > tol:
        bad.append(f'clock error {c["error_us"]:.0f} us > {tol:.0f} at {c["target_s"]} s')
m = out['memory']
if not (0.95 * m['allocated'] <= m['anon_while_held'] <= 1.2 * m['allocated'] and m['peak'] >= m['allocated']):
    bad.append(f'memory accounting off: {m}')
for kind in ('udp', 'tcp'):
    s = out['probe_tool'][kind]
    if s['answered'] != s['n']:
        bad.append(f'probe {kind} lost {s["n"] - s["answered"]} on a direct echo')
out['violations'] = bad
done(1 if bad else 0)
