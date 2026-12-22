"""Process / Wire: #184 matched-cost row (60 s window), lab only. DRIVER v3 (= v2 with prober v3).

v2 differs from the frozen ab9672d driver only in its observer: every socket
and qdisc read inside the row uses one persistent netlink reader
(udp_matched_cost_observer.py, fail closed) on a constant 50 ms schedule,
instead of `ss`/`tc` subprocesses; a bracketed `ss`/`tc` check validates the
proxies' actual socket set before the window; the sample series is written
beside the row and hashed. Workload, gates, thresholds and costs are the
frozen ones (contract docs/research/2026-12-21-issue184-matched-cost-contract-v3.md).

Contract: docs/research/2026-12-21-issue184-matched-cost-contract.md,
committed before any candidate measurement. Run only through
udp_matched_cost.sh (delegated ephemeral scope, fresh netns, watchdog) in a
trusted disposable guest, as root; every proxy runs as SUDO_UID/SUDO_GID
through `setpriv --clear-groups --no-new-privs`.

    python3 -IuB udp_matched_cost.py BINARY ARM TRIAL --label L

ARM: B T0 D Dd T Td X Xm (one worker) or P1 P2 (topology block). X needs
the detach test build, Xm the mutant test build, the others the product.
Prints one JSON row; exit 0 all gates met, 1 a gate failed with valid
preconditions, 2 invalid row (kept, never a pass).
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import select
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import udp_matched_cost_host as H  # noqa: E402
import udp_matched_cost_lib as L  # noqa: E402
import udp_matched_cost_observer as O  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument('binary')
ap.add_argument('arm', choices=('B', 'T0', 'D', 'Dd', 'T', 'Td', 'X', 'Xm', 'P1', 'P2'))
ap.add_argument('trial', type=int)
ap.add_argument('--label', default='')
ap.add_argument('--series', required=True, help='directory for this row\'s observer series')
args = ap.parse_args()
here = Path(__file__).resolve().parent
row = dict(arm=args.arm, block=args.trial, label=args.label, group='topology' if args.arm in L.TOPOLOGY else 'main')


def emit(status):
    print(json.dumps(row))
    sys.exit(status)


def invalid(msg, **extra):
    row.setdefault('invalid_reasons', []).append(msg)
    row.update(extra)
    emit(2)


if not __debug__:
    invalid('assertions disabled')
if os.geteuid() != 0 or os.readlink('/proc/1/ns/net') == os.readlink('/proc/self/ns/net') \
        or socket.if_nameindex() != [(1, 'lo')]:
    invalid('need root inside a fresh isolated network namespace')
uid, gid = int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID'])
if uid == 0:
    invalid('proxy must run unprivileged')

RUNTIME = ['udp_matched_cost_v3.py', 'udp_matched_cost_lib.py', 'udp_matched_cost_host.py',
           'udp_matched_cost_probe_v3.py', 'udp_matched_cost_observer.py']
OBS_PERIOD = .050
OBS_GAP_MAX = .250

# --- predeclared resources (contract, section "Arms") ------------------------
M_MAX = 96 << 20                 # absolute total memory ceiling per arm (all proxies)
CPU_MAX_S = 6.0                  # proxy cgroup CPU-seconds per 60 s window
CPU_CONSERVATIVE_MAX_S = 12.0    # proxy + unattributed guest CPU
NOISE_MAX_S = 1.5                # unattributed non-softirq, non-irq guest CPU per window
PAYLOAD_CAP = 524288 * 1.05      # 2026-12-20 configured payload allowance (main arms except B)
PROBE_SLIP_MAX = .020
STREAM_SLIP_MAX = .050
#        workers, buffers, busy sndbuf, cell lines, detach store, busy hold cap per worker
ARMS = {
    'B':  (1, 64, None, None, 0, None),
    'T0': (1, 64, 65536, None, 0, None),
    'D':  (1, 128, 1, ('max_buffers 112',), 0, 112),
    'Dd': (1, 128, 1, ('max_buffers 112', 'max_bytes 96000'), 0, 112),
    'T':  (1, 64, 65536, ('max_buffers 48',), 0, 48),
    'Td': (1, 64, 24576, ('max_buffers 48', 'max_bytes 32000'), 0, 48),
    'X':  (1, 64, 1, ('max_buffers 48',), 512 * 512, 48),
    'Xm': (1, 64, 1, ('max_buffers 48',), 512 * 512, 48),
    'P1': (2, 128, 1, ('max_buffers 56',), 0, 56),     # one process, two workers
    'P2': (1, 128, 1, ('max_buffers 112',), 0, 112),   # busy process; protected process separate
}
BYTE_CAP = dict(Dd=96000, Td=32000)
workers, buffers, sndbuf, cell_lines, store, hold_cap = ARMS[args.arm]
enforced = cell_lines is not None
row['role'] = {'B': 'counterexample', 'T0': 'negative-control', 'Xm': 'integrity-negative'}.get(
    args.arm, 'topology' if args.arm in L.TOPOLOGY else 'candidate')

binary = Path(args.binary).resolve(strict=True)
version = sp.run([binary, '-V'], capture_output=True, text=True, check=True,
                 user=uid, group=gid, extra_groups=[]).stdout.strip()
want = {'X': 'detach-detach', 'Xm': 'detach-mutant'}.get(args.arm)
if (want and want not in version) or (not want and 'detach' in version):
    invalid('arm needs its own build and only it', version=version)

try:
    cg = H.setup_scope(['probe', 'proxy'])
    H.enable_children(cg['proxy'])
except (H.Unavailable, OSError) as e:
    invalid(f'accounting scope unavailable: {e}', proc_self_cgroup=Path('/proc/self/cgroup').read_text())
procs = ['p0', 'p1'] if args.arm == 'P2' else ['p0']
leaf = {n: cg['proxy'] / n for n in procs}
for p in leaf.values():
    p.mkdir()
total_workers = workers * len(procs)
(cg['proxy'] / 'memory.max').write_text(str(M_MAX))
(cg['proxy'] / 'cpu.max').write_text(f'{total_workers * 100000} 100000')

host = '127.0.0.1'
VIP_SLOW = '10.52.1.1'
STATS = [28747, 28748]
BUSY_PORT = 27951
Q_PORT, T_PORT = 27961, 27962


def cmd(line):
    return sp.check_output(line.split(), text=True).strip()


SERIES = re.compile(r'^(zl4_\w+)(\{[^}]*\})? (-?\d+)$', re.M)


def scrape():
    """Sum of every proxy's metrics (levels sum; peaks take the max)."""
    m = {}
    for i in range(len(procs)):
        with socket.create_connection((host, STATS[i]), 1) as s:
            s.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
            out = s.makefile('rb').read().decode()
        for name, labels, value in SERIES.findall(out):
            d = m.setdefault(name, {})
            key = labels or ''
            d[key] = max(d.get(key, 0), int(value)) if name.endswith('_peak') else d.get(key, 0) + int(value)
    return m


def val(m, name, **labels):
    want = '{' + ','.join(f'{k}="{v}"' for k, v in labels.items()) + '}' if labels else ''
    return m.get(name, {}).get(want)


def total(m, name, **labels):
    hits = [v for k, v in m.get(name, {}).items() if all(f'{a}="{b}"' in k for a, b in labels.items())]
    return sum(hits) if hits else 0


def snmp_udp():
    lines = [ln.split() for ln in Path('/proc/net/snmp').read_text().splitlines() if ln.startswith('Udp:')]
    return dict(zip(lines[0][1:], map(int, lines[1][1:])))


def mac(dev):
    return re.search(r'link/ether ([0-9a-f:]{17})', cmd(f'ip -o link show dev {dev}')).group(1)


# --- topology ------------------------------------------------------------------
parent = os.open('/proc/self/ns/net', os.O_RDONLY)
os.unshare(os.CLONE_NEWNET)
child = os.open('/proc/self/ns/net', os.O_RDONLY)
os.setns(parent)
cmd('ip link set lo up')
cmd('ip link add slow type veth peer name peer')
cmd(f'ip link set peer netns /proc/{os.getpid()}/fd/{child}')
cmd('sysctl -q -w net.ipv6.conf.slow.disable_ipv6=1')
cmd(f'ip addr add {VIP_SLOW}/24 dev slow')
cmd('ip link set slow up')
slow_mac = mac('slow')
os.setns(child)
cmd('sysctl -q -w net.ipv6.conf.peer.disable_ipv6=1')
cmd('ip addr add 10.52.1.2/24 dev peer')
cmd('ip link set peer up')
peer_mac = mac('peer')
cmd(f'ip neigh replace {VIP_SLOW} lladdr {slow_mac} dev peer nud permanent')
child_snmp0 = snmp_udp()
os.setns(parent)
cmd(f'ip neigh replace 10.52.1.2 lladdr {peer_mac} dev slow nud permanent')


def in_child(make):
    os.setns(child)
    try:
        return make()
    finally:
        os.setns(parent)


def udp(ip=host):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, 0))
    return s


names = L.NAMES
port = {n: BUSY_PORT + i for i, n in enumerate(names)}
backend = {n: udp() for n in names}
for b in backend.values():
    b.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 << 20)
# Unconnected clients: a reply from a wrong source is seen, not filtered.
client = {n: in_child(lambda: [udp('10.52.1.2') for _ in range(L.SLOW)]) + [udp() for _ in range(L.FAST)] for n in names}
# The path label is the receiving socket's own bound address, not the schedule.
path_of = {(n, f): ('slow' if c.getsockname()[0] == '10.52.1.2' else 'fast') for n in names for f, c in enumerate(client[n])}
vip = {(n, f): ((VIP_SLOW if path_of[(n, f)] == 'slow' else host), port[n]) for n in names for f in range(L.PER)}
for n in names:
    for c in client[n]:
        c.setblocking(False)
        c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
qb = udp()
tsrv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
tsrv.bind((host, 0))
tsrv.listen(4)


def head(stats, w, bufs):
    return (f'workers {w}\naffinity off\nstats {host}:{stats}\nmax_conns 64\ndrain_timeout 3s\n'
            f'buffers {bufs}\nbuffer_size {L.BUFFER_SIZE}\nsq_entries 128\ntick 5s\n')


def busy_part():
    c = ''
    if enforced:
        c += 'cell bulk {\n  guarantee enforced\n  overload shed\n' + ''.join(f'  {x}\n' for x in cell_lines) + '}\n'
    for n in names:
        c += (f'listen udp 0.0.0.0:{port[n]} {{\n' + (' cell bulk\n' if enforced else '') +
              ' idle_timeout 0\n' + (f' sndbuf {sndbuf}\n' if sndbuf else '') +
              f' server {host}:{backend[n].getsockname()[1]}\n}}\n')
    return c


def protected_part():
    return (f'listen udp {host}:{Q_PORT} {{\n idle_timeout 0\n server {host}:{qb.getsockname()[1]}\n}}\n'
            f'listen tcp {host}:{T_PORT} {{\n idle_timeout 0\n server {host}:{tsrv.getsockname()[1]}\n}}\n')


if args.arm == 'P2':
    configs = {'p0': head(STATS[0], 1, buffers) + busy_part(), 'p1': head(STATS[1], 1, buffers) + protected_part()}
else:
    configs = {'p0': head(STATS[0], workers, buffers) + busy_part() + protected_part()}

row.update(kernel=os.uname().release, boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
           driver_sha256={n: hashlib.sha256((here / n).read_bytes()).hexdigest() for n in RUNTIME},
           driver_version='v3',
           binary=str(binary), sha256=hashlib.sha256(binary.read_bytes()).hexdigest(), version=version,
           configs=configs, scope=str(cg['scope']),
           ceilings=dict(memory_max=M_MAX, cpu_max=f'{total_workers * 100000} 100000', cpu_s=CPU_MAX_S,
                         conservative_cpu_s=CPU_CONSERVATIVE_MAX_S, noise_s=NOISE_MAX_S),
           wmem_max=int(Path('/proc/sys/net/core/wmem_max').read_text()))


def unpriv(*argv):
    return ['setpriv', f'--reuid={uid}', f'--regid={gid}', '--clear-groups', '--no-new-privs', *argv]


# --- protected echo servers (driver leaf) ----------------------------------------
def tcp_echo(stop):
    tsrv.settimeout(.2)
    while not stop.is_set():
        try:
            c, _ = tsrv.accept()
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


def quiet_echo(stop):
    qb.settimeout(.2)
    while not stop.is_set():
        try:
            m, a = qb.recvfrom(65536)
        except socket.timeout:
            continue
        qb.sendto(m, a)


arrivals = []


def receiver(stop):
    socks = {c.fileno(): (n, f, c) for n in names for f, c in enumerate(client[n])}
    while not stop.is_set():
        for fd in select.select(list(socks), [], [], .05)[0]:
            n, f, c = socks[fd]
            while True:
                try:
                    m, src = c.recvfrom(65536)
                except BlockingIOError:
                    break
                arrivals.append(dict(listener=n, f=f, t=time.monotonic(), data=m, src=src, path=path_of[(n, f)]))


samples = []
pids = []
obs = dict(errors=[], manifest=None)
series = []


def sampler(stop, reader, t0):
    """Constant-rate: tick n is due at t0 + 50 ms n whatever the read took.
    A failed read is recorded and the row is invalid (fail closed); nothing
    is substituted. Peaks over these samples are sampled peaks, not maxima."""
    n = 0
    while not stop.is_set():
        due = t0 + n * OBS_PERIOD
        now = time.monotonic()
        if due > now:
            time.sleep(due - now)
        n += 1
        t = time.monotonic()
        err = None
        try:
            m = scrape()
            k = reader.sockets(pids, obs['manifest'])
            q = reader.qdisc('slow')
            cur = H.read_int(cg['proxy'] / 'memory.current')
        except (O.ReaderError, OSError, ValueError) as e:
            err = f'{type(e).__name__}: {e}'[:200]
            obs['errors'].append(dict(t=round(t, 4), error=err))
        read_ms = (time.monotonic() - t) * 1e3
        if err:
            series.append(dict(t=round(t, 4), due=round(due, 4), read_ms=round(read_ms, 3), error=err))
            continue
        busy_t = sum(v['t'] for v in k if any(v['local'].endswith(f':{port[n_]}') for n_ in names))
        s = dict(t=t, held=val(m, 'zl4_bufs_held'), cell_held=val(m, 'zl4_cell_buffers_held', cell='bulk'),
                 cell_bytes=val(m, 'zl4_cell_pending_bytes', cell='bulk'),
                 pending_down=val(m, 'zl4_udp_pending', direction='down'), busy_t=busy_t,
                 udp_t=sum(v['t'] for v in k), udp_r=sum(v['r'] for v in k),
                 qdisc_backlog=q['backlog'], mem_current=cur)
        samples.append(s)
        series.append(dict(s, t=round(t, 4), due=round(due, 4), read_ms=round(read_ms, 3), sockets=len(k),
                           qdisc={x: q[x] for x in ('packets', 'bytes', 'drops', 'qlen', 'overlimits', 'requeues')},
                           socket_d=sum(v['d'] for v in k)))


class Locked:
    """One reader shared by the sampler thread and the main thread."""
    def __init__(self, r):
        self.r, self.lock = r, threading.Lock()

    def sockets(self, *a):
        with self.lock:
            return self.r.sockets(*a)

    def qdisc(self, *a):
        with self.lock:
            return self.r.qdisc(*a)


def obs_stats(w0):
    """Observer coverage from the series alone (the offline verifier
    recomputes the same from the hashed series file)."""
    ts = [s['t'] for s in series]
    inside = [t for t in ts if w0 - .5 <= t <= w0 + L.WINDOW + 2.0]
    gaps = [b - a for a, b in zip(inside, inside[1:])]
    return dict(samples=len(series), failed=len(obs['errors']), window_samples=len(inside),
                first_ok=bool(inside) and inside[0] <= w0, last_ok=bool(inside) and inside[-1] >= w0 + L.WINDOW,
                gap_max_ms=round(max(gaps) * 1e3, 3) if gaps else None,
                read_ms_max=max((s['read_ms'] for s in series), default=None),
                read_ms_median=sorted(s['read_ms'] for s in series)[len(series) // 2] if series else None)


def bracket(reader):
    """Before the window: ss and tc around the reader. The proxies' socket set
    (local, pid), each rb/tb and per-socket d must agree; cumulative qdisc
    counters must lie within [tc before, tc after]. Returns the manifest."""
    ss_a, tc_a = H.sockets([str(p) for p in pids]), H.qdisc('slow')
    rs, rq = reader.sockets(pids), reader.qdisc('slow')
    tc_b, ss_b = H.qdisc('slow'), H.sockets([str(p) for p in pids])
    key = lambda v: (v['local'], str(v['pid']))
    sets = [sorted(map(key, x)) for x in (ss_a, rs, ss_b)]
    problems = []
    if not (sets[0] == sets[1] == sets[2]):
        problems.append(f'socket sets differ: ss {sets[0]} reader {sets[1]} ss {sets[2]}')
    else:
        a, r_, b = ({key(v): v for v in x} for x in (ss_a, rs, ss_b))
        for k_ in a:
            for f in ('rb', 'tb'):
                if not (a[k_][f] == r_[k_][f] == b[k_][f]):
                    problems.append(f'{k_} {f}')
            if not (a[k_]['d'] <= r_[k_]['d'] <= b[k_]['d']):
                problems.append(f'{k_} d')
    if tc_a is None or tc_b is None:
        problems.append('tc saw no tbf')
    else:
        for f in ('packets', 'bytes', 'drops', 'overlimits', 'requeues'):
            if not (tc_a[f] <= rq[f] <= tc_b[f]):
                problems.append(f'qdisc {f}: {tc_a[f]} <= {rq[f]} <= {tc_b[f]}')
    if any(str(v['pid']) not in {str(p) for p in pids} for v in rs):
        problems.append('reader socket owned by a non-proxy pid')
    return dict(sockets=len(rs), locals=sets[1], problems=problems), {v['inode'] for v in rs}


with tempfile.TemporaryDirectory() as root:
    os.chown(root, uid, gid)
    cfgs, logs = {}, {}
    for n, text in configs.items():
        cfgs[n], logs[n] = Path(root) / f'{n}.cfg', Path(root) / f'{n}.log'
        cfgs[n].write_text(text)
        os.chown(cfgs[n], uid, gid)
        check = sp.run(unpriv(str(binary), '-t', '-c', str(cfgs[n])), capture_output=True, text=True, timeout=20)
        if check.returncode != 0:
            row['check_log'] = (check.stdout + check.stderr)[-1500:]
            row['gate_failures'] = ['config-refused']
            row['violations'] = [f'zl4 -t refused {n} (rc {check.returncode})']
            emit(1)
    stop_srv = threading.Event()
    threading.Thread(target=tcp_echo, args=(stop_srv,), daemon=True).start()
    threading.Thread(target=quiet_echo, args=(stop_srv,), daemon=True).start()
    ps = {}
    for n in configs:
        with logs[n].open('w') as out:
            ps[n] = sp.Popen(unpriv(str(binary), '-c', str(cfgs[n])), stdout=out, stderr=out, preexec_fn=H.joiner(leaf[n]))
        pids.append(ps[n].pid)
    status = 2
    probe_proc = None
    try:
        deadline = time.monotonic() + 8
        for n, w in zip(configs, [workers] * len(configs)):
            while f'{w}/{w} workers running' not in logs[n].read_text():
                if ps[n].poll() is not None or time.monotonic() > deadline:
                    invalid('proxy did not start', log=logs[n].read_text()[-800:])
                time.sleep(.005)
        row['launch_lines'] = {n: [ln for ln in logs[n].read_text().splitlines() if ' cell ' in ln or 'resources' in ln][:12] for n in configs}

        # Open every busy session while buffers are plenty; learn each upstream tuple.
        dst = {}
        for n in names:
            dst[n] = []
            for f, c in enumerate(client[n]):
                c.sendto(b'start', vip[(n, f)])
                backend[n].settimeout(2)
                frame, d = backend[n].recvfrom(128)
                assert frame == b'start', frame
                dst[n].append(d)
            assert len(set(dst[n])) == L.PER, dst[n]

        reader = Locked(O.Reader())
        cmd('tc qdisc add dev slow root tbf rate 1024kbit burst 1540 limit 16777216')
        row['observer'] = dict(version='persistent-netlink-v2', period_ms=50, gap_max_ms=OBS_GAP_MAX * 1e3)
        row['observer']['bracket'], obs['manifest'] = bracket(reader)
        if row['observer']['bracket']['problems']:
            invalid('observer precondition: reader disagrees with ss/tc on the proxies\' sockets')
        row['observer']['manifest_inodes'] = len(obs['manifest'])
        kern0 = reader.sockets(pids, obs['manifest'])
        busy_socks = [v for v in kern0 if any(v['local'].endswith(f':{port[n]}') for n in names)]
        if len(busy_socks) != len(names) * workers:
            invalid('busy listener sockets not found in ss', sockets=kern0)
        tb = sum(v['tb'] for v in busy_socks)
        arena = buffers * L.BUFFER_SIZE * total_workers
        row['configured'] = dict(arena=arena, store=store, busy_sockets=len(busy_socks), busy_kernel_sndbuf=tb,
                                 payload_allowance=arena + store + tb, payload_cap=PAYLOAD_CAP,
                                 receive_queues_rb=sorted({v.get('rb') for v in kern0}))

        # --- window --------------------------------------------------------------
        time.sleep(2.0)   # the bracket's ss/tc subprocesses end well before the window
        W0 = time.monotonic() + 1.0
        res = Path(root) / 'probe.json'
        probe_proc = sp.Popen([sys.executable, '-IuB', str(here / 'udp_matched_cost_probe_v3.py'), f'{host}:{Q_PORT}',
                               f'{host}:{T_PORT}', repr(W0), str(int(L.WINDOW / L.PROBE_EVERY)), str(res)],
                              preexec_fn=H.joiner(cg['probe']))
        stop = threading.Event()
        threads = [threading.Thread(target=receiver, args=(stop,), daemon=True),
                   threading.Thread(target=sampler, args=(stop, reader, W0 - .5), daemon=True)]
        for t in threads:
            t.start()
        time.sleep(max(0, W0 - time.monotonic()))
        snmp0, m0, q0 = snmp_udp(), scrape(), reader.qdisc('slow')
        u0 = {k: H.cpu_usec(cg[k]) for k in ('scope', 'proxy', 'probe', 'driver')}
        g0 = H.proc_stat()
        sent, cycles = {}, []
        for c in L.cycle_plan(args.trial):
            t_c = W0 + c['start']
            time.sleep(max(0, t_c - time.monotonic()))
            info = dict(c, qdisc0=reader.qdisc('slow'), metrics0={k: total(scrape(), k) for k in ('zl4_cell_shed', 'zl4_udp_rejected')})
            slip = 0.0
            for o in L.cycle_offers(c['scenario'], c['pattern'], c['first']):
                due = t_c + o['due']
                if o['due']:
                    now = time.monotonic()
                    if due > now:
                        time.sleep(due - now)
                    slip = max(slip, time.monotonic() - due)
                j = L.seq(c['cycle'], o['k'])
                n, f = o['listener'], o['f']
                backend[n].sendto(L.payload(n, f, j, o['size']), dst[n][f])
                sent[(n, f, j)] = dict(size=o['size'], t=time.monotonic(), cycle=c['cycle'], path=path_of[(n, f)],
                                       due_rel=o['due'])
            info['offer_s'] = round(time.monotonic() - t_c, 3)
            info['stream_slip_ms'] = round(slip * 1e3, 3)
            cycles.append(info)
        time.sleep(max(0, W0 + L.RECOVERY_AT - time.monotonic()))
        q_rec = reader.qdisc('slow')
        rec = {}
        for n in names:
            for f in range(L.PER):
                j = 60000 + f
                backend[n].sendto(L.payload(n, f, j, 300), dst[n][f])
                rec[(n, f, j)] = dict(size=300, t=time.monotonic(), cycle='recovery', path=path_of[(n, f)])
        time.sleep(max(0, W0 + L.WINDOW - time.monotonic()))
        u1 = {k: H.cpu_usec(cg[k]) for k in ('scope', 'proxy', 'probe', 'driver')}
        g1 = H.proc_stat()
        q1 = reader.qdisc('slow')
        probe_proc.wait(timeout=10)
        time.sleep(max(0, W0 + L.WINDOW + 2.0 - time.monotonic()))
        stop.set()
        for t in threads:
            t.join(5)
        m2 = scrape()
        kern2 = reader.sockets(pids, obs['manifest'])
        snmp1 = snmp_udp()
        child_snmp1 = in_child(snmp_udp)
        q2 = reader.qdisc('slow')
        mem_peak = H.read_int(cg['proxy'] / 'memory.peak')
        mem_events = dict(ln.split() for ln in (cg['proxy'] / 'memory.events').read_text().splitlines())
        mstat = H.mem_stat(cg['proxy'])
        cpu_stat = H.cpu_stat(cg['proxy'])
        pr = json.loads(res.read_text())

        # --- classify ------------------------------------------------------------
        allsent = dict(sent)
        allsent.update(rec)
        got, integ = L.classify(arrivals, allsent, vip)
        main_keys = list(sent)
        row['busy_total'] = L.tally(allsent, got, main_keys)['all']
        row['busy'] = L.tally(allsent, got, main_keys)
        row['cycles'] = []
        for info in cycles:
            keys = [k for k in main_keys if sent[k]['cycle'] == info['cycle']]
            t = L.tally(allsent, got, keys)
            last = L.tally(allsent, got, [k for k in keys if sent[k]['due_rel'] >= L.STREAM_S - 1]) if info['scenario'] == 'stream' else None
            gate_bytes = (last or t)['all']['useful_ip_bytes']
            row['cycles'].append(dict(info, tally=t, last_second=last, gate_ip_bytes=gate_bytes))
        row['recovery'] = L.tally(allsent, got, list(rec))['all']
        row['integrity'] = integ
        row['qdisc'] = dict(window_packets=q1['packets'] - q0['packets'], window_bytes=q1['bytes'] - q0['bytes'],
                            drops=q2['drops'], end_qlen=q2['qlen'], end_backlog=q2['backlog'],
                            cycles=[dict(cycle=c['cycle'], packets0=c['qdisc0']['packets'], bytes0=c['qdisc0']['bytes']) for c in cycles],
                            recovery0=dict(packets=q_rec['packets'], bytes=q_rec['bytes']))
        for c in row['cycles']:
            c.pop('qdisc0', None)

        def delta(name, **lb):
            return total(m2, name, **lb) - total(m0, name, **lb)

        proxy_down = {r: delta('zl4_udp_rejected', direction='down', reason=r)
                      for r in ('oversized', 'malformed', 'admission', 'backlog', 'closing', 'submission', 'move', 'budget')}
        kernel = dict(sndbuf_errors=snmp1['SndbufErrors'] - snmp0['SndbufErrors'],
                      rcvbuf_errors=snmp1['RcvbufErrors'] - snmp0['RcvbufErrors'],
                      client_rcvbuf_errors=child_snmp1['RcvbufErrors'] - child_snmp0['RcvbufErrors'],
                      qdisc_drops=q2['drops'],
                      socket_drops=sum(v.get('d', 0) for v in kern2) - sum(v.get('d', 0) for v in kern0))
        explained = sum(proxy_down.values()) + kernel['rcvbuf_errors'] + kernel['client_rcvbuf_errors']
        absent = row['busy_total']['absent'] + row['recovery']['absent']
        row['accounting'] = dict(proxy_down=proxy_down, cell_shed=delta('zl4_cell_shed', cell='bulk'), kernel=kernel,
                                 absent=absent, explained=explained, unexplained=absent - explained,
                                 failed_down=delta('zl4_udp_failed', direction='down'),
                                 local_completed_down=delta('zl4_udp_local_completed', direction='down'))
        peak = lambda k: max((s[k] or 0) for s in samples) if samples else None
        row['retention'] = dict(peak_held=peak('held'), peak_cell_held=peak('cell_held'), peak_cell_bytes=peak('cell_bytes'),
                                peak_busy_t=peak('busy_t'), busy_tb=tb,
                                cell_buffers_peak=val(m2, 'zl4_cell_buffers_peak', cell='bulk'),
                                cell_bytes_peak=val(m2, 'zl4_cell_pending_bytes_peak', cell='bulk'),
                                end=dict(held=val(m2, 'zl4_bufs_held'), pending_down=val(m2, 'zl4_udp_pending', direction='down'),
                                         cell_bytes=val(m2, 'zl4_cell_pending_bytes', cell='bulk'),
                                         kernel_t=sum(v.get('t', 0) for v in kern2)))
        row['memory'] = dict(L.memory_total(cgroup_peak=mem_peak, peak_udp_tx=peak('udp_t'), qdisc_backlog_peak=peak('qdisc_backlog'),
                                            tx_charged=False),
                             peak_udp_r_included=peak('udp_r'), memory_events=mem_events,
                             stat_end={k: mstat.get(k) for k in ('anon', 'file', 'kernel', 'sock', 'percpu', 'slab')},
                             peak_sampled_current=peak('mem_current'))
        gd = H.guest_delta(g0, g1)
        scope_s = (u1['scope'] - u0['scope']) / 1e6
        unattributed = gd['nonidle_s'] - scope_s
        proxy_us = u1['proxy'] - u0['proxy']
        row['cost'] = dict(proxy_usec=proxy_us, conservative_usec=proxy_us + max(0, int(unattributed * 1e6)),
                           offered=row['busy_total']['offered'], probe_usec=u1['probe'] - u0['probe'],
                           driver_usec=u1['driver'] - u0['driver'], scope_usec=u1['scope'] - u0['scope'],
                           guest=gd, unattributed_s=round(unattributed, 3),
                           noise_s=round(unattributed - gd['softirq_s'] - gd['irq_s'], 3),
                           throttled_usec=cpu_stat.get('throttled_usec'), nr_throttled=cpu_stat.get('nr_throttled'))
        row['cost']['proxy_per_offered_us'] = round(proxy_us / max(1, row['cost']['offered']), 3)

        # --- protected (independent open-loop prober) ---------------------------------
        def protected(kind):
            p = [x for x in pr['probes'] if x['kind'] == kind]
            rtts = [x['rtt'] for x in p if x['rtt'] is not None]
            slips = [x['sent'] - x['sched'] for x in p if x['sent'] is not None]
            return dict(n=len(p), late=sum(1 for x in rtts if x > L.PROTECTED_DEADLINE),
                        missing=sum(1 for x in p if x['rtt'] is None),
                        unidentified=sum(1 for x in p if x.get('unidentified')),
                        max_ms=round(max(rtts) * 1e3, 3) if rtts else None,
                        slip_max_ms=round(max(slips) * 1e3, 3) if slips else None,
                        slip_over_10ms=sum(1 for s in slips if s > .010),
                        late_idx=[x['i'] for x in p if x['rtt'] is not None and x['rtt'] > L.PROTECTED_DEADLINE][:20])
        row['protected'] = dict(udp=protected('udp'), tcp=protected('tcp'), udp_stray=pr['udp_stray_n'],
                                tcp_stray=len(pr['tcp_stray']), tcp_eof=pr['tcp_eof'])

        # --- verdict ---------------------------------------------------------------
        inv = []
        if q2['drops'] != 0:
            inv.append(f'qdisc dropped {q2["drops"]}')
        for kind in ('udp', 'tcp'):
            p = row['protected'][kind]
            if p['slip_max_ms'] is None or p['slip_max_ms'] > PROBE_SLIP_MAX * 1e3 or p['slip_over_10ms'] > p['n'] // 100:
                inv.append(f'probe generator slip {kind}: max {p["slip_max_ms"]} ms, {p["slip_over_10ms"]} over 10 ms')
        if max(c['stream_slip_ms'] for c in cycles) > STREAM_SLIP_MAX * 1e3:
            inv.append('busy generator slip')
        if row['cost']['noise_s'] > NOISE_MAX_S:
            inv.append(f'guest noise {row["cost"]["noise_s"]} s > {NOISE_MAX_S}')
        if proxy_us < 100:
            inv.append('proxy CPU below 100 clock increments')
        if enforced:
            if proxy_down['budget'] == 0:
                inv.append('pressure precondition: no budget shed')
        elif (row['retention']['peak_held'] or 0) < buffers - 2:
            inv.append(f'pressure precondition: arena peak {row["retention"]["peak_held"]} of {buffers}')
        if args.arm.startswith('T') and (row['retention']['peak_busy_t'] or 0) < tb / 2:
            inv.append('pressure precondition: kernel send queue never above half its limit')
        fails, why = [], []
        for kind in ('udp', 'tcp'):
            p = row['protected'][kind]
            if p['late'] or p['missing']:
                fails.append('protected')
                why.append(f'protected {kind}: {p["late"]} late, {p["missing"]} missing (max {p["max_ms"]} ms)')
        if row['protected']['udp_stray'] or row['protected']['tcp_stray']:
            fails.append('protected')
            why.append('protected stray replies')
        if integ['corrupt_n'] or integ['wrong_n'] or integ['duplicates'] or integ['oversized_arrived'] or integ['path_mismatch'] \
                or proxy_down['oversized'] < row['busy_total']['oversized_offered']:
            fails.append('integrity')
            why.append(f'integrity: { {k: integ[k] for k in ("corrupt_n", "wrong_n", "duplicates", "oversized_arrived", "path_mismatch")} }')
        if row['accounting']['unexplained'] != 0:
            fails.append('accounting')
            why.append(f'unexplained absent {row["accounting"]["unexplained"]}')
        r = row['retention']
        if hold_cap and (r['cell_buffers_peak'] or 0) > hold_cap:
            fails.append('bounded')
            why.append(f'cell held {r["cell_buffers_peak"]} > {hold_cap}')
        if args.arm in BYTE_CAP and (r['cell_bytes_peak'] or 0) > BYTE_CAP[args.arm]:
            fails.append('bounded')
            why.append(f'cell bytes {r["cell_bytes_peak"]} > {BYTE_CAP[args.arm]}')
        if any(r['end'][k] for k in ('held', 'pending_down', 'cell_bytes', 'kernel_t')):
            fails.append('quiescent')
            why.append(f'not quiescent at window + 2 s: {r["end"]}')
        if row['recovery']['useful'] != row['recovery']['offered']:
            fails.append('recovery')
            why.append(f'recovery {row["recovery"]["useful"]}/{row["recovery"]["offered"]}')
        low = [c['cycle'] for c in row['cycles'] if c['gate_ip_bytes'] < L.USEFUL_FLOOR]
        if low:
            fails.append('useful')
            why.append(f'useful-by-deadline below {L.USEFUL_FLOOR} in cycles {low}')
        if row['group'] == 'main' and args.arm != 'B' and row['configured']['payload_allowance'] > PAYLOAD_CAP:
            fails.append('memory-cap')
            why.append('configured payload allowance over 512 KiB + 5%')
        if row['memory']['total'] > M_MAX or int(mem_events.get('oom_kill', 0)) or int(mem_events.get('max', 0)):
            fails.append('memory-ceiling')
            why.append(f'memory total {row["memory"]["total"]} / events {mem_events}')
        if proxy_us > CPU_MAX_S * 1e6 or row['cost']['conservative_usec'] > CPU_CONSERVATIVE_MAX_S * 1e6:
            fails.append('cpu-ceiling')
            why.append(f'cpu {proxy_us} us, conservative {row["cost"]["conservative_usec"]} us')
        st = obs_stats(W0)
        row['observer']['stats'] = st
        if st['failed']:
            inv.append(f'observer: {st["failed"]} failed samples')
        if not (st['first_ok'] and st['last_ok']) or st['gap_max_ms'] is None or st['gap_max_ms'] > OBS_GAP_MAX * 1e3:
            inv.append(f'observer: coverage (gap max {st["gap_max_ms"]} ms)')
        row['invalid_reasons'] = inv
        row['gate_failures'] = sorted(set(fails))
        row['violations'] = why
        row['protected_failed'] = 'protected' in fails
        row['integrity_failed'] = 'integrity' in fails
        status = 2 if inv else (1 if fails else 0)
    except O.ReaderError as e:
        row.setdefault('invalid_reasons', []).append(f'observer: main-thread read failed: {e}'[:300])
        status = 2
    except AssertionError as e:
        row.setdefault('invalid_reasons', []).append(f'harness assertion: {e!r}')
        status = 2
    finally:
        stop_srv.set()
        if 'stop' in locals():
            stop.set()
            for t in threads:
                t.join(2)
        if series:
            sdir = Path(args.series)
            sdir.mkdir(parents=True, exist_ok=True)
            blob = json.dumps(dict(label=args.label, w0=locals().get('W0'), errors=obs['errors'], series=series)).encode()
            (sdir / f'{args.label}.json').write_bytes(blob)
            os.chown(sdir / f'{args.label}.json', uid, gid)
            row.setdefault('observer', {})['series_sha256'] = hashlib.sha256(blob).hexdigest()
            row['observer']['series_file'] = f'{args.label}.json'

        if probe_proc and probe_proc.poll() is None:
            probe_proc.kill()
        row['exit'] = {}
        for n, p in ps.items():
            p.send_signal(15)
            try:
                row['exit'][n] = p.wait(8)
            except sp.TimeoutExpired:
                p.kill()
                row['exit'][n] = 'killed'
            said = [ln for ln in logs[n].read_text().splitlines() if 'zl4_' not in ln and '# TYPE' not in ln]
            row.setdefault('log_tail', {})[n] = said[-6 if row['exit'][n] == 0 else -40:]
    if any(v != 0 for v in row['exit'].values()):
        row.setdefault('gate_failures', []).append('exit')
        row.setdefault('violations', []).append(f'proxy exit {row["exit"]}')
        status = max(status, 1)
    emit(status)
