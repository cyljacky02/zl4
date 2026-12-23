"""Process / Wire: receive capacity versus retained UDP payloads (#184).

The contract is docs/research/2026-12-20-issue184-retention-contract.md,
committed before any measurement. Run only in a trusted disposable Linux
guest, as root inside a fresh network namespace (`udp_retention.sh` does that
under a watchdog and the guest's exclusive timing lock). The driver builds a
private veth into a second namespace, shapes only that veth, and launches the
proxy as SUDO_UID/SUDO_GID through `setpriv --clear-groups --no-new-privs`.

    python3 -IuB udp_retention.py BINARY ARM SCENARIO [--label L]

ARM picks one predeclared configuration (B, T0, D, Dd, T, Td, X); X needs a
binary built with udp_retention_detach.patch (test only). SCENARIO is
`burst` or `stream`. Prints one JSON row. Exit 0: every requirement met;
1: a requirement violated with valid preconditions; 2: invalid row. The row
states what it verified as well as what failed (#167): `checks` names every
rule evaluated (preconditions as `precondition.*`), true only if it held;
`violations` and `invalid_reasons` keep the message of each that did not;
`verdict` is pass, fail or error as the exit status is 0, 1 or 2.

Independent observations: each client checks exact bytes, size, its own
listener/flow/sequence, the reply's source VIP and duplicates, with its own
monotonic timestamps; the kernel's `ss -m` per-socket memory, the qdisc's
own counters and /proc/net/snmp; the proxy's metrics are compared with
those, never substituted for them.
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

ap = argparse.ArgumentParser()
ap.add_argument('binary')
ap.add_argument('arm', choices=('B', 'T0', 'D', 'Dd', 'T', 'Td', 'X'))
ap.add_argument('scenario', choices=('burst', 'stream'))
ap.add_argument('--label', default='')
args = ap.parse_args()


def invalid(msg, **extra):
    print(json.dumps(dict(invalid=msg, arm=args.arm, scenario=args.scenario, label=args.label, verdict='error', **extra)))
    sys.exit(2)


if not __debug__:
    invalid('assertions disabled')
if os.geteuid() != 0 or os.readlink('/proc/1/ns/net') == os.readlink('/proc/self/ns/net') \
        or socket.if_nameindex() != [(1, 'lo')]:
    invalid('need root inside a fresh isolated network namespace')
uid, gid = int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID'])
if uid == 0:
    invalid('proxy must run unprivileged')

# --- the predeclared contract (do not tune after observing) ------------------
SIZES = [1200, 0, 64, 1472, 1473, 1200, 512, 4096, 1200, 4097, 300, 2048]
BUFFER_SIZE = 4096
OVERSIZED = BUFFER_SIZE + 1           # replyRoom(buffer_size) + 1
SLOW, FAST = 5, 1                     # clients per busy listener
BUSY = 2
BURST_PER_CLIENT = 30
STREAM_RATE, STREAM_S = 150, 2.0      # per busy listener
RATE_BPS = 1024_000
PROTECTED_DEADLINE = .050
BUSY_DEADLINE = 1.0
CAPACITY = RATE_BPS * BUSY_DEADLINE / 8          # 128000 wire bytes in the deadline
USEFUL_FLOOR = .6 * CAPACITY
MEMORY_CAP = 524288 * 1.05
PROBE_EVERY = .050
Q_SIZES = [0, 1, 1200, 1472]
ARMS = {
    #      buffers, busy sndbuf request, cell lines,                                       detach store
    'B':  (64, None, None, 0),
    'T0': (64, 65536, None, 0),
    'D':  (128, 1, ('max_buffers 112',), 0),
    'Dd': (128, 1, ('max_buffers 112', 'max_bytes 96000'), 0),
    'T':  (64, 65536, ('max_buffers 48',), 0),
    'Td': (64, 24576, ('max_buffers 48', 'max_bytes 32000'), 0),
    'X':  (64, 1, ('max_buffers 48',), 512 * 512),
}
buffers, sndbuf, cell_lines, store = ARMS[args.arm]
enforced = cell_lines is not None
role = {'B': 'counterexample', 'T0': 'negative-control'}.get(args.arm, 'candidate')

binary = Path(args.binary).resolve(strict=True)
version = sp.run([binary, '-V'], capture_output=True, text=True, check=True,
                 user=uid, group=gid, extra_groups=[]).stdout.strip()
if (args.arm == 'X') != ('detach' in version):
    invalid('arm X needs the detach test build and only it', version=version)

host = '127.0.0.1'
VIP_SLOW = '10.52.1.1'
STATS = 28747
BUSY_PORT = 27951
Q_PORT, T_PORT = 27961, 27962


def cmd(line):
    return sp.check_output(line.split(), text=True).strip()


SERIES = re.compile(r'^(zl4_\w+)(\{[^}]*\})? (-?\d+)$', re.M)


def scrape():
    with socket.create_connection((host, STATS), 1) as s:
        s.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
        out = s.makefile('rb').read().decode()
    m = {}
    for name, labels, value in SERIES.findall(out):
        m.setdefault(name, {})[labels or ''] = int(value)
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


names = [f'A{i}' for i in range(BUSY)]
port = {n: BUSY_PORT + i for i, n in enumerate(names)}
backend = {n: udp() for n in names}
# Clients are unconnected so a reply from a wrong source is seen, not filtered.
client = {n: in_child(lambda: [udp('10.52.1.2') for _ in range(SLOW)]) + [udp() for _ in range(FAST)] for n in names}
vip = {n: [(VIP_SLOW, port[n])] * SLOW + [(host, port[n])] * FAST for n in names}
for n in names:
    for c in client[n]:
        c.setblocking(False)
        # A client must not be the bottleneck or a hidden drop.
        c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
qb, qc = udp(), udp()
tsrv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
tsrv.bind((host, 0))
tsrv.listen(4)

config = (f'workers 1\naffinity off\nstats {host}:{STATS}\nmax_conns 64\ndrain_timeout 3s\n'
          f'buffers {buffers}\nbuffer_size {BUFFER_SIZE}\nsq_entries 128\ntick 5s\n')
if enforced:
    config += 'cell bulk {\n  guarantee enforced\n  overload shed\n' + ''.join(f'  {x}\n' for x in cell_lines) + '}\n'
for n in names:
    config += (f'listen udp 0.0.0.0:{port[n]} {{\n' + (' cell bulk\n' if enforced else '') +
               ' idle_timeout 0\n' + (f' sndbuf {sndbuf}\n' if sndbuf else '') +
               f' server {host}:{backend[n].getsockname()[1]}\n}}\n')
config += f'listen udp {host}:{Q_PORT} {{\n idle_timeout 0\n server {host}:{qb.getsockname()[1]}\n}}\n'
config += f'listen tcp {host}:{T_PORT} {{\n idle_timeout 0\n server {host}:{tsrv.getsockname()[1]}\n}}\n'

row = dict(kernel=os.uname().release, boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
           driver_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
           binary=str(binary), sha256=hashlib.sha256(binary.read_bytes()).hexdigest(), version=version,
           arm=args.arm, scenario=args.scenario, label=args.label, role=role, config=config,
           wmem_max=int(Path('/proc/sys/net/core/wmem_max').read_text()),
           wmem_default=int(Path('/proc/sys/net/core/wmem_default').read_text()),
           rmem_default=int(Path('/proc/sys/net/core/rmem_default').read_text()))
row['checks'] = {}


def broken(name, cond):
    """Record rule `name` as evaluated: ok unless `cond`, its failure test,
    holds. Returns `cond`, so `if broken(...):` keeps the failure branch.
    A rule evaluated more than once is ok only if every evaluation was."""
    row['checks'][name] = row['checks'].get(name, True) and not cond
    return cond


def unpriv(*argv):
    return ['setpriv', f'--reuid={uid}', f'--regid={gid}', '--clear-groups', '--no-new-privs', *argv]


SKMEM = re.compile(r'skmem:\(([^)]*)\)')


def sockets_of(pid):
    """Kernel view of the proxy's UDP sockets: local address -> skmem fields."""
    out = sp.run(['ss', '-uamnpHO'], capture_output=True, text=True).stdout
    found = {}
    lines = out.splitlines()
    for i, ln in enumerate(lines):
        if f'pid={pid},' not in ln:
            continue
        fields = ln.split()
        local = fields[3] if fields[0] in ('UNCONN', 'ESTAB') else fields[2]
        m = SKMEM.search(ln) or (SKMEM.search(lines[i + 1]) if i + 1 < len(lines) else None)
        if m:
            found[local] = {re.match(r'[a-z]+', x).group(): int(re.sub(r'^[a-z]+', '', x)) for x in m.group(1).split(',')}
    return found


def qdisc():
    shown = json.loads(cmd('tc -s -j qdisc show dev slow'))
    q = next((x for x in shown if x['kind'] == 'tbf'), None)
    return dict(drops=q['drops'], backlog=q['backlog'], qlen=q['qlen'], packets=q['packets']) if q else None


def payload(n, f, j, size):
    if size == 0:
        return b''
    head = bytes([names.index(n), f]) + j.to_bytes(2, 'big')
    return (head + bytes([(j * 7 + f) % 251]) * size)[:size]


# --- protected class ------------------------------------------------------------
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


probes = []


def prober(stop, tcp):
    """One quiet UDP and one TCP probe every PROBE_EVERY; each waits up to 2 s
    for its exact answer, so late and missing are told apart."""
    k = 0
    qc.settimeout(None)
    while not stop.is_set():
        start = time.monotonic()
        size = Q_SIZES[k % len(Q_SIZES)]
        msg = (b'Q' + k.to_bytes(4, 'big') + bytes([k % 251]) * size)[:size] if size > 1 else bytes([k % 251]) * size
        t0 = time.monotonic()
        qc.sendto(msg, (host, Q_PORT))
        got = None
        bad = []
        while time.monotonic() - t0 < 2:
            if select.select([qc], [], [], 2 - (time.monotonic() - t0))[0]:
                m, src = qc.recvfrom(65536)
                if m == msg and src == (host, Q_PORT):
                    got = time.monotonic() - t0
                    break
                bad.append(dict(len=len(m), src=src))
        probes.append(dict(kind='udp', k=k, size=size, t=t0, rtt=got, stray=bad))
        n = 1 if k % 2 == 0 else 1000
        msg = bytes([(k + i) % 251 for i in range(n)])
        t0 = time.monotonic()
        tcp.sendall(msg)
        buf = b''
        tcp.settimeout(2)
        try:
            while len(buf) < n:
                part = tcp.recv(n - len(buf))
                if not part:
                    break
                buf += part
        except socket.timeout:
            pass
        probes.append(dict(kind='tcp', k=k, size=n, t=t0,
                           rtt=time.monotonic() - t0 if buf == msg else None, stray=[] if buf in (msg, b'') else [len(buf)]))
        k += 1
        time.sleep(max(0, PROBE_EVERY - (time.monotonic() - start)))


# --- busy class ------------------------------------------------------------------
sent = {}            # (n, f, j) -> (size, send time)
arrivals = []        # (n, f, time, bytes, src)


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
                arrivals.append((n, f, time.monotonic(), m, src))


samples = []


def sampler(stop, pid):
    while not stop.is_set():
        t = time.monotonic()
        try:
            m = scrape()
        except OSError:
            m = {}
        k = sockets_of(pid)
        busy_t = [v.get('t', 0) for a, v in k.items() if any(a.endswith(f':{port[n]}') for n in names)]
        samples.append(dict(t=t, held=val(m, 'zl4_bufs_held'), cell_held=val(m, 'zl4_cell_buffers_held', cell='bulk'),
                            cell_bytes=val(m, 'zl4_cell_pending_bytes', cell='bulk'),
                            pending_down=val(m, 'zl4_udp_pending', direction='down'), kernel_t=sum(busy_t)))
        time.sleep(max(0, .05 - (time.monotonic() - t)))


def cpu_of(pid):
    f = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
    hz = os.sysconf('SC_CLK_TCK')
    hwm = re.search(r'VmHWM:\s+(\d+) kB', Path(f'/proc/{pid}/status').read_text()).group(1)
    # Clock ticks are 10 ms: too coarse for one row. Every thread's
    # scheduler run time (ns) is the resolution the cost check needs.
    run_ns = sum(int((t / 'schedstat').read_text().split()[0]) for t in Path(f'/proc/{pid}/task').iterdir())
    return dict(cpu_s=(int(f[11]) + int(f[12])) / hz, run_ns=run_ns, vmhwm_kib=int(hwm))


with tempfile.TemporaryDirectory() as root:
    cfg, log = Path(root) / 'cfg', Path(root) / 'log'
    cfg.write_text(config)
    os.chown(root, uid, gid)
    os.chown(cfg, uid, gid)
    check = sp.run(unpriv(str(binary), '-t', '-c', str(cfg)), capture_output=True, text=True, timeout=20)
    row['check_rc'] = check.returncode
    if broken('config_accepted', check.returncode != 0):
        row['check_log'] = (check.stdout + check.stderr)[-1500:]
        row['violations'] = [f'zl4 -t refused the configuration (rc {check.returncode})']
        row['verdict'] = 'fail'
        print(json.dumps(row))
        sys.exit(1)
    stop_srv = threading.Event()
    threading.Thread(target=tcp_echo, args=(stop_srv,), daemon=True).start()
    threading.Thread(target=quiet_echo, args=(stop_srv,), daemon=True).start()
    with log.open('w') as out:
        p = sp.Popen(unpriv(str(binary), '-c', str(cfg)), stdout=out, stderr=out)
    status = 2
    try:
        deadline = time.monotonic() + 6
        while '1/1 workers running' not in log.read_text():
            if p.poll() is not None or time.monotonic() > deadline:
                invalid('proxy did not start', log=log.read_text()[-800:])
            time.sleep(.005)
        row['launch_cell_lines'] = [ln for ln in log.read_text().splitlines() if ' cell ' in ln][:20]

        # Open every session while buffers are plenty; learn each upstream tuple.
        dst = {}
        for n in names:
            dst[n] = []
            for f, c in enumerate(client[n]):
                c.sendto(b'start', vip[n][f])
                backend[n].settimeout(2)
                frame, d = backend[n].recvfrom(128)
                assert frame == b'start', frame
                dst[n].append(d)
            assert len(set(dst[n])) == len(client[n]), dst[n]
        qc.sendto(b'warm', (host, Q_PORT))
        qc.settimeout(2)
        assert qc.recvfrom(64) == (b'warm', (host, Q_PORT))
        tcp = socket.create_connection((host, T_PORT), 2)
        tcp.sendall(b'w' * 100)
        got = b''
        while len(got) < 100:
            got += tcp.recv(4096)
        assert got == b'w' * 100

        kern0 = sockets_of(p.pid)
        busy_socks = {a: v for a, v in kern0.items() if any(a.endswith(f':{port[n]}') for n in names)}
        if len(busy_socks) != BUSY:
            invalid('busy listener sockets not found in ss', sockets=kern0)
        tb = sum(v['tb'] for v in busy_socks.values())
        memory = buffers * BUFFER_SIZE + store + tb
        row['memory'] = dict(arena=buffers * BUFFER_SIZE, store=store, busy_kernel_sndbuf=tb, total=memory,
                             cap=MEMORY_CAP, receive_queues_rb=sorted({v.get('rb') for v in kern0.values()}))
        snmp0 = snmp_udp()
        m0 = scrape()
        cpu0 = cpu_of(p.pid)

        cmd('tc qdisc add dev slow root tbf rate 1024kbit burst 1540 limit 16777216')
        stop = threading.Event()
        workers = [threading.Thread(target=receiver, args=(stop,), daemon=True),
                   threading.Thread(target=sampler, args=(stop, p.pid), daemon=True)]
        stop_probe = threading.Event()
        prob = threading.Thread(target=prober, args=(stop_probe, tcp), daemon=True)
        for t in workers:
            t.start()
        prob.start()
        time.sleep(.1)

        # --- offer -----------------------------------------------------------------
        t_start = time.monotonic()
        per = BUSY_PER = SLOW + FAST
        if args.scenario == 'burst':
            for n in names:
                for k in range(BURST_PER_CLIENT * per):
                    f, j = k % per, k // per
                    size = SIZES[k % len(SIZES)]
                    backend[n].sendto(payload(n, f, j, size), dst[n][f])
                    sent[(n, f, j)] = (size, time.monotonic())
        else:
            count = int(STREAM_RATE * STREAM_S)
            for k in range(count):
                due = t_start + k / STREAM_RATE
                time.sleep(max(0, due - time.monotonic()))
                f, j = k % per, k // per
                size = SIZES[k % len(SIZES)]
                for n in names:
                    backend[n].sendto(payload(n, f, j, size), dst[n][f])
                    sent[(n, f, j)] = (size, time.monotonic())
        t_offered = time.monotonic()

        # --- drain: no qdisc deletion; wait for the slow path to empty ---------------
        quiet_since = None
        while time.monotonic() - t_offered < 14:
            time.sleep(.1)
            q = qdisc()
            last = arrivals[-1][2] if arrivals else t_start
            pend = samples[-1]['pending_down'] if samples else None
            if q['qlen'] == 0 and time.monotonic() - last > 1.0 and pend == 0:
                quiet_since = quiet_since or time.monotonic()
                if time.monotonic() - quiet_since > .3:
                    break
            else:
                quiet_since = None
        t_drained = time.monotonic()
        row['drained'] = quiet_since is not None
        q_end = qdisc()
        m1 = scrape()
        kern1 = sockets_of(p.pid)

        # --- recovery without restart ------------------------------------------------
        rec_sent = {}
        for n in names:
            for f in range(per):
                j = 60000 + f
                backend[n].sendto(payload(n, f, j, 300), dst[n][f])
                rec_sent[(n, f, j)] = (300, time.monotonic())
        time.sleep(BUSY_DEADLINE + .3)
        stop_probe.set()
        prob.join(5)
        stop.set()
        for t in workers:
            t.join(5)
        m2 = scrape()
        kern2 = sockets_of(p.pid)
        cpu1 = cpu_of(p.pid)
        snmp1 = snmp_udp()
        child_snmp1 = in_child(snmp_udp)
        sent.update(rec_sent)

        # --- classify every busy datagram ------------------------------------------
        corrupt, wrong, dup, empties = [], [], 0, {}
        got = {}
        for n, f, t, m, src in arrivals:
            if src != vip[n][f]:
                wrong.append(dict(n=n, f=f, src=src, len=len(m)))
                continue
            if not m:
                empties.setdefault((n, f), []).append(t)
                continue
            if len(m) < 4:
                corrupt.append(dict(n=n, f=f, len=len(m)))
                continue
            ln, lf, j = m[0], m[1], int.from_bytes(m[2:4], 'big')
            if ln >= BUSY or names[ln] != n or lf != f:
                wrong.append(dict(n=n, f=f, header=[ln, lf, j]))
                continue
            key = (n, f, j)
            if key not in sent or m != payload(n, f, j, sent[key][0]):
                corrupt.append(dict(n=n, f=f, j=j, len=len(m)))
                continue
            if key in got:
                dup += 1
                continue
            got[key] = t
        # An empty reply carries no identity: pair each arrival with the
        # earliest unpaired empty send to that client, which can only make
        # its measured delay longer (conservative for the deadline).
        for (n, f), times in empties.items():
            pending = sorted((v[1], k) for k, v in sent.items() if k[0] == n and k[1] == f and v[0] == 0)
            for t, (ts, key) in zip(sorted(times), pending):
                got[key] = t
            if len(times) > len(pending):
                dup += len(times) - len(pending)

        def tally(keys):
            out = dict(offered=0, useful=0, late=0, absent=0, oversized_offered=0, useful_ip_bytes=0, late_ip_bytes=0)
            for key in keys:
                size, ts = sent[key]
                out['offered'] += 1
                if size == OVERSIZED:
                    out['oversized_offered'] += 1
                if key not in got:
                    out['absent'] += 1
                elif got[key] - ts <= BUSY_DEADLINE:
                    out['useful'] += 1
                    out['useful_ip_bytes'] += size + 28
                else:
                    out['late'] += 1
                    out['late_ip_bytes'] += size + 28
            return out

        main_keys = [k for k in sent if k[2] < 60000]
        row['busy'] = tally(main_keys)
        if args.scenario == 'stream':
            row['busy_last_second'] = tally([k for k in main_keys if sent[k][1] >= t_start + STREAM_S - 1])
        row['recovery'] = tally(list(rec_sent))
        oversized_arrived = sum(1 for k in got if sent[k][0] == OVERSIZED)
        row['integrity'] = dict(corrupt=corrupt[:10], corrupt_n=len(corrupt), wrong=wrong[:10], wrong_n=len(wrong),
                                duplicates=dup, oversized_arrived=oversized_arrived)

        def delta(name, **lb):
            return total(m2, name, **lb) - total(m0, name, **lb)

        proxy_down = {r: delta('zl4_udp_rejected', direction='down', reason=r)
                      for r in ('oversized', 'malformed', 'admission', 'backlog', 'closing', 'submission', 'move', 'budget')}
        kernel = dict(sndbuf_errors=snmp1['SndbufErrors'] - snmp0['SndbufErrors'],
                      rcvbuf_errors=snmp1['RcvbufErrors'] - snmp0['RcvbufErrors'],
                      client_rcvbuf_errors=child_snmp1['RcvbufErrors'] - child_snmp0['RcvbufErrors'],
                      qdisc_drops=q_end['drops'] if q_end else None,
                      socket_drops=sum(v.get('d', 0) for v in kern2.values()) - sum(v.get('d', 0) for v in kern0.values()))
        # Udp SndbufErrors also counts every EAGAIN on a full send queue,
        # which io_uring retries on POLLOUT: a retry, not a loss (the first
        # smoke D row counted 2364 against 360 offered). Recorded, not used
        # to explain absence; qdisc drops are checked separately (must be 0).
        explained = sum(proxy_down.values()) + kernel['rcvbuf_errors'] + kernel['client_rcvbuf_errors']
        absent = row['busy']['absent'] + row['recovery']['absent']
        row['accounting'] = dict(proxy_down=proxy_down, cell_shed=delta('zl4_cell_shed', cell='bulk'), kernel=kernel,
                                 absent=absent, explained=explained, unexplained=absent - explained,
                                 failed_down=delta('zl4_udp_failed', direction='down'),
                                 local_completed_down=delta('zl4_udp_local_completed', direction='down'))
        peak = lambda k: max((s[k] or 0) for s in samples) if samples else None
        row['retention'] = dict(peak_held=peak('held'), peak_cell_held=peak('cell_held'), peak_cell_bytes=peak('cell_bytes'),
                                peak_kernel_t=peak('kernel_t'), busy_tb=tb,
                                cell_buffers_peak=val(m2, 'zl4_cell_buffers_peak', cell='bulk'),
                                cell_bytes_peak=val(m2, 'zl4_cell_pending_bytes_peak', cell='bulk'),
                                end=dict(held=val(m2, 'zl4_bufs_held'), pending_down=val(m2, 'zl4_udp_pending', direction='down'),
                                         cell_bytes=val(m2, 'zl4_cell_pending_bytes', cell='bulk'),
                                         kernel_t=sum(v.get('t', 0) for a, v in kern2.items()
                                                      if any(a.endswith(f':{port[n]}') for n in names))),
                                after_drain_held=val(m1, 'zl4_bufs_held'))
        row['cpu'] = dict(cpu_s=round(cpu1['cpu_s'] - cpu0['cpu_s'], 3), vmhwm_kib=cpu1['vmhwm_kib'],
                          run_ms=round((cpu1['run_ns'] - cpu0['run_ns']) / 1e6, 3),
                          per_offered_us=round((cpu1['run_ns'] - cpu0['run_ns']) / 1e3 / max(1, row['busy']['offered']), 2))
        row['timing'] = dict(offer_s=round(t_offered - t_start, 3), drain_s=round(t_drained - t_offered, 3))
        row['qdisc'] = q_end

        def protected(kind):
            ps = [x for x in probes if x['kind'] == kind]
            rtts = [x['rtt'] for x in ps if x['rtt'] is not None]
            return dict(n=len(ps), late=sum(1 for x in ps if x['rtt'] is not None and x['rtt'] > PROTECTED_DEADLINE),
                        missing=sum(1 for x in ps if x['rtt'] is None), stray=sum(len(x['stray']) for x in ps),
                        max_ms=round(max(rtts) * 1e3, 3) if rtts else None,
                        during=sum(1 for x in ps if t_start <= x['t'] <= t_drained))
        row['protected'] = dict(udp=protected('udp'), tcp=protected('tcp'))

        # --- verdict ---------------------------------------------------------------
        inv = []
        if broken('precondition.drained', not row['drained']):
            inv.append('slow path did not drain within 14 s')
        if broken('precondition.qdisc_no_drops', not q_end or q_end['drops'] != 0):
            inv.append(f'qdisc dropped {q_end and q_end["drops"]}: the lab link, not the proxy, lost data')
        if broken('precondition.probes_under_pressure',
                  row['protected']['udp']['during'] < 5 or row['protected']['tcp']['during'] < 5):
            inv.append('too few protected probes while under pressure')
        # Pressure precondition: retention reached its configured limit.
        shed_budget = proxy_down['budget']
        if enforced:
            if broken('precondition.budget_shed', shed_budget == 0):
                inv.append('pressure precondition: no budget shed, the busy limit never bound')
        elif broken('precondition.arena_saturated', (row['retention']['peak_held'] or 0) < buffers - 2):
            inv.append(f'pressure precondition: arena peak {row["retention"]["peak_held"]} of {buffers}')
        if args.arm.startswith('T') and broken('precondition.kernel_sndq_half',
                                               (row['retention']['peak_kernel_t'] or 0) < tb / 2):
            inv.append('pressure precondition: kernel send queue never above half its limit')
        bad = []
        for kind in ('udp', 'tcp'):
            pr = row['protected'][kind]
            if broken(f'protected_{kind}_on_time', pr['late'] or pr['missing'] or pr['stray']):
                bad.append(f'protected {kind}: {pr["late"]} late, {pr["missing"]} missing, {pr["stray"]} stray (max {pr["max_ms"]} ms)')
        it = row['integrity']
        if broken('integrity', it['corrupt_n'] or it['wrong_n'] or it['duplicates'] or it['oversized_arrived']):
            bad.append(f'integrity: {it}')
        if broken('oversized_counted', proxy_down['oversized'] < row['busy']['oversized_offered']):
            bad.append('oversized replies not all counted')
        if broken('absence_explained', row['accounting']['unexplained'] != 0):
            bad.append(f'unexplained absent {row["accounting"]["unexplained"]}')
        r = row['retention']
        if enforced:
            cap = dict(D=112, Dd=112, T=48, Td=48, X=48)[args.arm]
            if broken('cell_buffers_within_cap', (r['cell_buffers_peak'] or 0) > cap):
                bad.append(f'cell held {r["cell_buffers_peak"]} > {cap}')
            byte_cap = dict(Dd=96000, Td=32000).get(args.arm)
            if byte_cap and broken('cell_bytes_within_cap', (r['cell_bytes_peak'] or 0) > byte_cap):
                bad.append(f'cell bytes {r["cell_bytes_peak"]} > {byte_cap}')
        if broken('quiescent', any(r['end'][k] for k in ('held', 'pending_down', 'cell_bytes', 'kernel_t'))):
            bad.append(f'not quiescent: {r["end"]}')
        if broken('recovery_all_useful', row['recovery']['useful'] != row['recovery']['offered']):
            bad.append(f'recovery: {row["recovery"]}')
        if args.arm != 'B' and broken('memory_within_cap', memory > MEMORY_CAP):
            bad.append(f'memory {memory} > cap')
        useful = row['busy_last_second' if args.scenario == 'stream' else 'busy']['useful_ip_bytes']
        if broken('useful_by_deadline', useful < USEFUL_FLOOR):
            bad.append(f'useful-by-deadline {useful} IP bytes < {USEFUL_FLOOR:.0f}')
        row['invalid_reasons'] = inv
        row['violations'] = bad
        status = 2 if inv else (1 if bad else 0)
    except AssertionError as e:
        row['violations'] = [f'harness assertion: {e!r}']
        status = 2
    finally:
        # Close the protected TCP connection both ways before the stop, so
        # the stop measures this lane's work. Stopping with an idle relay
        # still open is #191's shutdown matrix (it failed WorkerUnsettled in
        # this lane's early smoke rows; receipts kept).
        tcp_eof = None
        if 'tcp' in locals():
            try:
                tcp.shutdown(socket.SHUT_WR)
                tcp.settimeout(1)
                tcp_eof = tcp.recv(1) == b''
            except OSError:
                tcp_eof = False
            tcp.close()
        row['tcp_closed_before_stop'] = tcp_eof
        stop_srv.set()
        p.send_signal(15)
        try:
            row['exit'] = p.wait(8)
        except sp.TimeoutExpired:
            p.kill()
            row['exit'] = 'killed'
        # The exit dumps every metric; keep what the proxy said otherwise.
        said = [ln for ln in log.read_text().splitlines() if 'zl4_' not in ln and '# TYPE' not in ln]
        row['log_tail'] = said[-6 if row.get('exit') == 0 else -60:]
    if broken('proxy_exit_0', row.get('exit') not in (0,)):
        row.setdefault('violations', []).append(f'proxy exit {row.get("exit")}')
        status = max(status, 1)
    row['verdict'] = 'pass' if status == 0 else 'fail' if status == 1 else 'error'
    print(json.dumps(row))
    sys.exit(status)
