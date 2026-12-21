"""Non-candidate diagnostic for #184 matched cost: where does guest CPU
outside the row's scope go under the lab's own load? No zl4 binary runs.
Run through udp_matched_cost.sh (delegated scope, fresh netns).

    python3 -IuB udp_matched_cost_noise_diag.py [--window 60]

Phases, each one window long: `idle` (nothing), `load` and `load2` (the
row's busy schedule sent by the backends straight to the same slow/fast
client sockets through the same TBF veth, the same 50 ms ss/tc sampler and
the independent prober against direct echoes). For each phase it reports
the v1 quantity (guest non-idle - scope - softirq - irq), the root cgroup,
every other top-level cgroup and system.slice unit, and kernel threads by
their own scheduler run time. Diagnostic only: it decides nothing.
"""
import argparse
import json
import os
from pathlib import Path
import select
import socket
import subprocess as sp
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import udp_matched_cost_host as H  # noqa: E402
import udp_matched_cost_lib as L  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument('--window', type=float, default=60.0)
args = ap.parse_args()
here = Path(__file__).resolve().parent
out = dict(step='noise-diagnostic', kernel=os.uname().release,
           boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(), phases={})
try:
    cg = H.setup_scope(['probe', 'load'])
except H.Unavailable as e:
    out['unavailable'] = str(e)
    print(json.dumps(out))
    sys.exit(2)
scope = cg['scope']


def cgroup_usages():
    d = {}
    for p in H.ROOT.iterdir():
        if p.is_dir() and (p / 'cpu.stat').exists():
            d[p.name] = H.cpu_usec(p)
    for p in (H.ROOT / 'system.slice').iterdir():
        if p.is_dir() and (p / 'cpu.stat').exists():
            d['system.slice/' + p.name] = H.cpu_usec(p)
    for p in (H.ROOT / 'user.slice').rglob('cpu.stat'):
        d['user.slice/' + str(p.parent.relative_to(H.ROOT / 'user.slice'))] = H.cpu_usec(p.parent)
    d['<root>'] = H.cpu_usec(H.ROOT)
    return d


def kthreads():
    d = {}
    for p in Path('/proc').iterdir():
        if not p.name.isdigit():
            continue
        try:
            st = (p / 'stat').read_text()
            flags = int(st.rsplit(')', 1)[1].split()[6])
            if not flags & 0x00200000:   # PF_KTHREAD
                continue
            comm = st[st.index('(') + 1:st.rindex(')')]
            d[f'{comm}/{p.name}'] = int((p / 'schedstat').read_text().split()[0])
        except (OSError, ValueError, IndexError):
            continue
    return d


def snap():
    return dict(t=time.monotonic(), guest=H.proc_stat(), cg=cgroup_usages(), kt=kthreads(),
                scope=H.cpu_usec(scope), leaves={k: H.cpu_usec(v) for k, v in cg.items() if k != 'scope'})


def report(a, b):
    gd = H.guest_delta(a['guest'], b['guest'])
    scope_s = (b['scope'] - a['scope']) / 1e6
    dcg = {k: (b['cg'].get(k, 0) - v) / 1e6 for k, v in a['cg'].items()}
    ours = 'system.slice/' + scope.name
    tops = {k: v for k, v in dcg.items() if '/' not in k and k != '<root>'}
    others_top = sum(tops.values()) - scope_s
    units = sorted(((k, round(v, 3)) for k, v in dcg.items() if '/' in k and k != ours and v > 0.005), key=lambda x: -x[1])
    dkt = sorted(((k, (b['kt'].get(k, v) - v) / 1e9) for k, v in a['kt'].items()), key=lambda x: -x[1])
    kt_total = sum(v for _, v in dkt)
    return dict(seconds=round(b['t'] - a['t'], 3), guest=gd, scope_s=round(scope_s, 3),
                leaves_s={k: round((b['leaves'][k] - v) / 1e6, 3) for k, v in a['leaves'].items()},
                v1_noise_s=round(gd['nonidle_s'] - scope_s - gd['softirq_s'] - gd['irq_s'], 3),
                root_cgroup_s=round(dcg['<root>'], 3), other_top_level_s=round(others_top, 3),
                top_level_s={k: round(v, 3) for k, v in tops.items() if v > 0.0005},
                units_top=units[:12], kthreads_total_s=round(kt_total, 3),
                kthreads_top=[(k, round(v, 3)) for k, v in dkt[:15] if v > 0.001])


# --- idle ------------------------------------------------------------------------
a = snap()
time.sleep(args.window)
out['phases']['idle'] = report(a, snap())


# --- the row's load without any proxy ------------------------------------------------
def cmd(line):
    return sp.check_output(line.split(), text=True).strip()


parent = os.open('/proc/self/ns/net', os.O_RDONLY)
os.unshare(os.CLONE_NEWNET)
child = os.open('/proc/self/ns/net', os.O_RDONLY)
os.setns(parent)
cmd('ip link set lo up')
cmd('ip link add slow type veth peer name peer')
cmd(f'ip link set peer netns /proc/{os.getpid()}/fd/{child}')
cmd('sysctl -q -w net.ipv6.conf.slow.disable_ipv6=1')
cmd('ip addr add 10.52.1.1/24 dev slow')
cmd('ip link set slow up')
slow_mac = json.loads(cmd('ip -j link show dev slow'))[0]['address']
os.setns(child)
cmd('sysctl -q -w net.ipv6.conf.peer.disable_ipv6=1')
cmd('ip addr add 10.52.1.2/24 dev peer')
cmd('ip link set peer up')
peer_mac = json.loads(cmd('ip -j link show dev peer'))[0]['address']
cmd(f'ip neigh replace 10.52.1.1 lladdr {slow_mac} dev peer nud permanent')
os.setns(parent)
cmd(f'ip neigh replace 10.52.1.2 lladdr {peer_mac} dev slow nud permanent')
cmd('tc qdisc add dev slow root tbf rate 1024kbit burst 1540 limit 16777216')


def udp(ip='127.0.0.1'):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, 0))
    return s


def in_child(make):
    os.setns(child)
    try:
        return make()
    finally:
        os.setns(parent)


names = L.NAMES
backend = {n: udp('10.52.1.1') for n in names}
fastb = {n: udp() for n in names}
client = {n: in_child(lambda: [udp('10.52.1.2') for _ in range(L.SLOW)]) + [udp() for _ in range(L.FAST)] for n in names}
for n in names:
    for c in client[n]:
        c.setblocking(False)
        c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    for b in (backend[n], fastb[n]):
        b.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 << 20)
qe, te = udp(), socket.socket(socket.AF_INET, socket.SOCK_STREAM)
te.bind(('127.0.0.1', 0))
te.listen(4)


def phase(name):
    stop = threading.Event()
    got = [0]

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

    def receiver():
        socks = {c.fileno(): c for n in names for c in client[n]}
        while not stop.is_set():
            for fd in select.select(list(socks), [], [], .05)[0]:
                while True:
                    try:
                        socks[fd].recvfrom(65536)
                        got[0] += 1
                    except BlockingIOError:
                        break

    def sampler():
        pid = [str(os.getpid())]
        while not stop.is_set():
            t = time.monotonic()
            H.sockets(pid)
            H.qdisc('slow')
            time.sleep(max(0, .05 - (time.monotonic() - t)))

    threads = [threading.Thread(target=f, daemon=True) for f in (uecho, techo, receiver, sampler)]
    for t in threads:
        t.start()
    W0 = time.monotonic() + 1.0
    res = Path('/tmp') / f'z184-diag-{os.getpid()}-{name}.json'
    pp = sp.Popen([sys.executable, '-IuB', str(here / 'udp_matched_cost_probe.py'), f'127.0.0.1:{qe.getsockname()[1]}',
                   f'127.0.0.1:{te.getsockname()[1]}', repr(W0), str(int(args.window / L.PROBE_EVERY)), str(res)],
                  preexec_fn=H.joiner(cg['probe']))
    time.sleep(max(0, W0 - time.monotonic()))
    a = snap()
    sent = 0
    for c in L.cycle_plan(1):
        t_c = W0 + c['start'] * args.window / L.WINDOW
        time.sleep(max(0, t_c - time.monotonic()))
        for o in L.cycle_offers(c['scenario'], c['pattern'], c['first']):
            if o['due']:
                time.sleep(max(0, t_c + o['due'] - time.monotonic()))
            n, f = o['listener'], o['f']
            dst = client[n][f].getsockname()
            src = backend[n] if f < L.SLOW else fastb[n]
            src.sendto(L.payload(n, f, L.seq(c['cycle'], o['k']), min(o['size'], 4096)), dst)
            sent += 1
    time.sleep(max(0, W0 + args.window - time.monotonic()))
    b = snap()
    pp.wait(timeout=10)
    stop.set()
    r = json.loads(res.read_text())
    res.unlink()
    rep = report(a, b)
    rep.update(offered=sent, received=got[0], qdisc=H.qdisc('slow'),
               probe_max_ms=max((x['rtt'] or 0) for x in r['probes']) * 1e3,
               probe_missing=sum(1 for x in r['probes'] if x['rtt'] is None))
    out['phases'][name] = rep
    t_end = time.monotonic() + 30   # let the shaped queue empty before the next phase
    while H.qdisc('slow')['qlen'] and time.monotonic() < t_end:
        time.sleep(.2)
    out['phases'][name]['drained_after_s'] = round(time.monotonic() - (t_end - 30), 3)


phase('load')
phase('load2')
print(json.dumps(out))
