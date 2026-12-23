"""Process / Wire: hierarchical resource admission for opted-in cells (#182).

Run only in a trusted disposable Linux guest, as root inside a fresh network
namespace (`cell_budget.sh` does this under a watchdog and the guest's
exclusive timing lock). The driver builds a private veth pair into a second
namespace, shapes only that veth, and launches the proxy as the calling user
(SUDO_UID/SUDO_GID) through `setpriv --clear-groups --no-new-privs`. Nothing
outside the two new namespaces is touched.

    python3 -IuB cell_budget.py BINARY SCENARIO [options]

Geometry: one 64 x 4 KiB arena per worker (`buffers 64`), `tick 5s` unless a
scenario needs idle expiry. Busy listeners answer slow clients over a 1 kbit/s
veth with `sndbuf 1`, so their pending sends hold arena buffers that do not
come back during the window. Every busy datagram carries its listener, flow
and sequence, so a client checks exact bytes, no prefix and no duplicate.

Scenarios (each prints one JSON row; exit 0 requirement met, 1 violated with
valid preconditions or a budget configuration the binary refused, 2 invalid).
The row states what it verified as well as what failed (#167): `checks`
names every rule evaluated, true only if it held; `violations` keeps the
message of each rule that did not; `verdict` is pass, fail or error as the
exit status is 0, 1 or 2.

  isolate  BUSY busy UDP listeners (cell `bulk`, `max_buffers 40`, each
           listener `max_buffers 32`) against a quiet UDP listener and an
           established TCP relay. During the window the busy cell must hold
           exactly its budget (32 with one listener, 40 with two: two
           individually compliant listeners bounded by their parent), the
           quiet burst must arrive whole and the TCP exchange complete. After
           relief: every offered busy datagram is either received exactly by
           its client or counted shed; nothing is held or pending.
  reserve  UDP only. The quiet cell has `min_buffers 16`; BUSY listeners are
           enforced with `max_buffers 40` each (`--bulk-cell enforced`) or
           in a named best-effort cell consenting to the reserve (`shared`).
           An implicit cell cannot consent (`cell_wire` negative control).
           Together they may hold 64 - 16 = 48 and no more.
  empty    Replies are empty datagrams: operations, not bytes. Cell
           `max_pending 20`, `flow_max_pending 8`. Pending sends stay at
           min(8 x flows, 20) and no buffer is held for them. With
           `--listener-pending N`, below both, listener A0 has `max_pending
           N`: it must stop at N in its own scope, and with a second busy
           listener the cell must still stop the two at 20.
  up       The client -> server direction: the backend sits behind the veth.
           Listener `max_buffers 24`.
  bytes    Two 1200-byte replies stay pending. Requests with 100/200/300
           bytes left at flow/listener/cell fit exactly, not one byte more.
           Empty requests and replies still consume an operation.
  flows    `max_flows 4` across WORKERS workers: 8 new clients, exactly 4
           admitted; the rest refused under `cell_flows`; after idle expiry
           the refused clients are admitted without a restart.
  rollback `max_flows 4`. The flow credit is claimed before the session's
           socket connects; an external control on the running workers
           (worker_trace.py) answers those connect(2) calls ENOMEM. Six new
           clients are refused that way with no flow open, then again with
           two open. Each time `zl4_cell_flows` must be what it was before
           (0, then 2), no socket or descriptor stays behind, and once
           connects work exactly the rest of the 4 is admitted: a credit
           kept would admit fewer, one returned twice more. `--connects
           allowed` is the control: traced alike, nothing refused.
  sustain  Quiet UDP and TCP services beside sustained overload, in the
           geometry `--geometry` and under the load `--load` names: #185's
           acceptance (cell_sustain.py, and the contract it names). Its peers
           are processes of their own and its rows are timed: laboratory
           rows, not a condition of the x86_64 lane.
  retire   `max_flows 1`: a flow whose binding expired while its replies are
           still pending stays charged, so a new client is refused until
           those replies complete; then it is admitted.

`--plant NAME` builds in what a defect would look like from outside; the row
must then fail. `leak` (rollback): the driver keeps a flow of its own open in
the cell. `surplus` (rollback): the cell is given `max_flows 5`. `uncapped`
(empty --listener-pending): A0's `max_pending` is left out. `cut` (sustain): one
reply of a busy flow arrives as an empty datagram. `strand` (sustain): the
backend never has one flow's exchange after the relief.

`--budget off` runs the same topology with every cell `best_effort` and no
budget directive: the baseline counterexample and the negative control.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import struct
import subprocess as sp
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cell_sustain  # noqa: E402  the scenario `sustain`
import worker_trace  # noqa: E402  the refused connects' control

SO_TIMESTAMPNS = 35  # asm-generic/socket.h

ap = argparse.ArgumentParser()
ap.add_argument('binary')
ap.add_argument('scenario', choices=('isolate', 'reserve', 'empty', 'up', 'flows', 'rollback', 'retire', 'bytes', 'sustain'))
ap.add_argument('--busy', type=int, default=1, help='busy listeners')
ap.add_argument('--flows', type=int, default=2, help='slow flows per busy listener')
ap.add_argument('--offer', type=int, default=80, help='busy datagrams per listener')
ap.add_argument('--budget', choices=('on', 'off'), default='on')
ap.add_argument('--bulk-cell', choices=('enforced', 'shared'), default='enforced')
ap.add_argument('--workers', type=int, default=1)
ap.add_argument('--window', type=float, default=1.1, help='seconds observed before relief')
ap.add_argument('--stream', type=float, default=0,
                help='isolate/reserve/up: each busy listener keeps receiving this many datagrams per second '
                     'through the window, so shedding races the protected work')
ap.add_argument('--listener-pending', type=int, default=None, help='empty: `max_pending` of listener A0')
ap.add_argument('--connects', choices=('refused', 'allowed'), default='refused', help='rollback: allowed is the control')
ap.add_argument('--plant', choices=('leak', 'surplus', 'uncapped', 'cut', 'strand'), default=None)
ap.add_argument('--geometry', choices=cell_sustain.GEOMETRIES, default='constrained', help='sustain')
ap.add_argument('--load', choices=cell_sustain.LOADS, default='two', help='sustain')
ap.add_argument('--first', action='store_true', help='probe new admission at the exhausted parent')
ap.add_argument('--move-adapter', action='store_true', help='requires cell_budget_move.patch (test build only)')
ap.add_argument('--label', default='')
ap.add_argument('--tries', type=int, default=1, help='which run of its setup this is; the runner counts')
args = ap.parse_args()
# With several workers the kernel's hash places the flows. It can leave one
# worker too few to fill its arena, and then nothing has been judged: the
# runner starts again in another namespace, SETUP_TRIES times at most.
TRY_AGAIN, SETUP_TRIES = 4, 5


def invalid(msg, **extra):
    print(json.dumps(dict(invalid=msg, scenario=args.scenario, label=args.label, verdict='error', **extra)))
    sys.exit(2)


if not __debug__:
    invalid('assertions disabled')
if os.geteuid() != 0 or os.readlink('/proc/1/ns/net') == os.readlink('/proc/self/ns/net') \
        or socket.if_nameindex() != [(1, 'lo')]:
    invalid('need root inside a fresh isolated network namespace')
uid, gid = int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID'])
if uid == 0:
    invalid('proxy must run unprivileged')

binary = Path(args.binary).resolve(strict=True)
on = args.budget == 'on'
COUNT = 64
host = '127.0.0.1'
STATS = 28737
BUSY_PORT = 27911          # busy listeners: BUSY_PORT + i
Q_PORT, T_PORT, F_PORT = 27931, 27932, 27933
SIZE = 1200
sc = args.scenario
workers = args.workers
lp = args.listener_pending
if lp is not None and not (sc == 'empty' and 0 < lp < min(8 * args.flows, 20)):
    invalid('--listener-pending is for empty, below the flows\' and the cell\'s limits')
if args.plant and (not on or not {'leak': sc == 'rollback', 'surplus': sc == 'rollback', 'uncapped': lp,
                                      **dict.fromkeys(('cut', 'strand'), sc == 'sustain' and args.load != 'quiet')}[args.plant]):
    invalid(f'--plant {args.plant} does not apply to this row')


def cmd(line):
    return sp.check_output(line.split(), text=True).strip()


def udp(ip=host, timeout=2):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, 0))
    s.settimeout(timeout)
    return s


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
    """One series; None when absent (never read as zero)."""
    want = '{' + ','.join(f'{k}="{v}"' for k, v in labels.items()) + '}' if labels else ''
    return m.get(name, {}).get(want)


def total(m, name, **labels):
    """Sum of every series of `name` whose labels include `labels`; None if none."""
    hits = [v for k, v in m.get(name, {}).items() if all(f'{a}="{b}"' in k for a, b in labels.items())]
    return sum(hits) if hits else None


def mac(dev):
    """The device's address in the current namespace (sysfs shows another)."""
    return re.search(r'link/ether ([0-9a-f:]{17})', cmd(f'ip -o link show dev {dev}')).group(1)


# --- topology ---------------------------------------------------------------
# lo for the quiet side; a private veth to a second namespace for the slow
# peers, shaped only on the proxy's side ('slow').
parent = os.open('/proc/self/ns/net', os.O_RDONLY)
os.unshare(os.CLONE_NEWNET)
child = os.open('/proc/self/ns/net', os.O_RDONLY)
os.setns(parent)
cmd('ip link set lo up')
cmd('ip link add slow type veth peer name peer')
cmd(f'ip link set peer netns /proc/{os.getpid()}/fd/{child}')
# Only the relayed datagrams may cross the shaped link: no IPv6 autoconf or
# neighbour discovery, no ARP (static neighbours), so the qdisc backlog the
# relief discards is exactly the proxy's datagrams. Namespace-local sysctls.
cmd('sysctl -q -w net.ipv6.conf.slow.disable_ipv6=1')
cmd('ip addr add 10.52.1.1/24 dev slow')
cmd('ip link set slow up')
slow_mac = mac('slow')
os.setns(child)
cmd('sysctl -q -w net.ipv6.conf.peer.disable_ipv6=1')
cmd('ip addr add 10.52.1.2/24 dev peer')
cmd('ip link set peer up')
peer_mac = mac('peer')
cmd(f'ip neigh replace 10.52.1.1 lladdr {slow_mac} dev peer nud permanent')
os.setns(parent)
cmd(f'ip neigh replace 10.52.1.2 lladdr {peer_mac} dev slow nud permanent')


QDISC_DROPPED = [0]


def relieve():
    """Remove the shaping. Deleting the qdisc discards the datagrams it still
    queues, which the proxy had already handed to the kernel: read that
    backlog first (an independent kernel observation) so reconciliation
    counts them. One tc process does both: a datagram the shaper releases
    between the two counts as received and as discarded. Changing the rate in
    place instead leaves the throttled qdisc waiting out its old timer."""
    shown = sp.check_output(['tc', '-s', '-batch', '-'], text=True, input='qdisc show dev slow\nqdisc del dev slow root\n')
    backlog = re.search(r'backlog \d+b (\d+)p', shown)
    assert backlog, shown
    QDISC_DROPPED[0] += int(backlog.group(1))


def in_child(make):
    os.setns(child)
    try:
        return make()
    finally:
        os.setns(parent)


def snmp():
    """UDP datagrams the kernel dropped at a socket, and those for no socket,
    in both namespaces."""
    def read():
        names, values = [ln.split() for ln in Path('/proc/net/snmp').read_text().splitlines() if ln.startswith('Udp:')]
        return {k: int(v) for k, v in zip(names, values) if k in ('RcvbufErrors', 'NoPorts')}
    here, there = read(), in_child(read)
    return {k: here[k] + there[k] for k in here}


busy_names = [f'A{i}' for i in range(args.busy)] if sc in ('isolate', 'reserve', 'empty', 'up') else []
if sc == 'bytes':
    if not on or workers != 1 or args.flows != 2 or args.stream:
        invalid('bytes needs one worker, two flows and enforced static budgets')
    busy_names = ['A0', 'A1']
if sc == 'retire':
    busy_names = ['A0']
    args.flows = 1
busy_port = {n: BUSY_PORT + i for i, n in enumerate(busy_names)}

# Expected budget level for the busy cell while pressure lasts.
if sc == 'isolate':
    expect_held = min(32 * args.busy, 40) if on else COUNT
elif sc == 'reserve':
    expect_held = 48 if on else COUNT
elif sc == 'bytes':
    expect_held = 2
elif sc == 'up':
    expect_held = 24 if on else COUNT
elif sc == 'retire':
    # The flow cap must bind independently of send admission. Leave at
    # least one buffer free even if all 20 replies are pending together.
    # first-on covers the opposite case (send limit alone exhausted).
    expect_held = None
else:
    expect_held = 0
if expect_held is not None:
    expect_held *= workers   # per-worker arenas and budgets; every worker saturates
expect_pending = expect_a0 = None
if sc == 'empty':
    expect_a0 = min(8 * args.flows, 20 if lp is None else lp)
    expect_pending = min(expect_a0 + 8 * args.flows * (args.busy - 1), 20)


def cell_block(name, *lines):
    return f'cell {name} {{\n' + ''.join(f'  {ln}\n' for ln in lines) + '}\n'


def enforced(*lines):
    if not on:
        return ('guarantee best_effort',)
    return ('guarantee enforced', 'overload shed') + lines


config = f'workers {workers}\naffinity off\nstats {host}:{STATS}\nmax_conns {64 * workers}\ndrain_timeout 3s\n'
config += f'buffers {COUNT}\nbuffer_size 4096\nsq_entries 128\n'
config += f'tick {"100ms" if sc in ("flows", "rollback", "retire") else "5s"}\n'
quiet_cell = ''
bulk_cell = 'bulk'
if sc == 'isolate':
    config += cell_block('bulk', *enforced('max_buffers 40'))
elif sc == 'reserve':
    config += cell_block('quiet', *enforced('min_buffers 16'))
    quiet_cell = 'quiet'
    if args.bulk_cell == 'enforced':
        config += cell_block('bulk', *enforced())
    else:
        config += cell_block('bulk', 'overload shed' if on else 'guarantee best_effort')
elif sc == 'empty':
    config += cell_block('bulk', *enforced('max_pending 20', 'flow_max_pending 8'))
elif sc == 'up':
    config += cell_block('bulk', *enforced())
elif sc == 'bytes':
    config += cell_block('bulk', *enforced('flow_max_bytes 2500', 'max_bytes 2700', 'max_pending 3'))
elif sc == 'flows':
    config += cell_block('bulk', 'guarantee enforced max_flows 4' if on else 'guarantee best_effort')
elif sc == 'rollback':
    config += cell_block('bulk', f'guarantee enforced max_flows {5 if args.plant == "surplus" else 4}'
                         if on else 'guarantee best_effort')
elif sc == 'retire':
    config += cell_block('bulk', *enforced('max_flows 1', 'max_buffers 21'))


def listener_budget(n):
    if sc == 'bytes' and n == 'A0':
        return ' max_bytes 2600\n'
    if not on or (sc == 'reserve' and args.bulk_cell == 'shared'):
        return ''
    if sc == 'empty' and n == 'A0' and lp is not None and args.plant != 'uncapped':
        return f' max_pending {lp}\n'
    if sc == 'isolate':
        return ' max_buffers 32\n'
    if sc == 'reserve':
        return ' max_buffers 40\n'
    if sc == 'up':
        return ' max_buffers 24\n'
    return ''


# A flow that idled out has rested by then, so its socket goes with it (#187):
# the cases that end flows look for exactly that.
config += 'udp_reuse_after 1s\n'
# Backends and clients.
backend, client, peer = {}, {}, {}
if sc == 'up':
    for n in busy_names:
        backend[n] = in_child(lambda: udp('10.52.1.2'))
        client[n] = [udp() for _ in range(args.flows)]
else:
    for n in busy_names:
        backend[n] = udp()
        client[n] = in_child(lambda: [udp('10.52.1.2') for _ in range(args.flows)])
for n in busy_names:
    dst = ('10.52.1.1' if sc != 'up' else host, busy_port[n])
    for s in client[n]:
        s.connect(dst)
    addr = backend[n].getsockname()
    config += (f'listen udp {"0.0.0.0" if sc != "up" else host}:{busy_port[n]} {{\n'
               f'{" cell " + bulk_cell + chr(10) if bulk_cell else ""}'
               f' idle_timeout {"1s" if sc == "retire" else "0"}\n sndbuf 1\n{listener_budget(n)}'
               f' server {addr[0]}:{addr[1]}\n}}\n')

with_quiet = sc in ('isolate', 'reserve', 'empty', 'up', 'retire', 'bytes')
with_tcp = sc in ('isolate', 'empty', 'up', 'bytes')
if with_quiet:
    backend['Q'] = udp()
    backend['Q'].setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
    client['Q'] = udp()
    client['Q'].connect((host, Q_PORT))
    config += (f'listen udp {host}:{Q_PORT} {{\n{" cell " + quiet_cell + chr(10) if quiet_cell else ""}'
               f' idle_timeout 0\n server {host}:{backend["Q"].getsockname()[1]}\n}}\n')
if with_tcp:
    tsrv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tsrv.bind((host, 0))
    tsrv.listen(4)
    config += f'listen tcp {host}:{T_PORT} {{\n idle_timeout 0\n server {host}:{tsrv.getsockname()[1]}\n}}\n'
# A third, otherwise idle listener shares the exhausted parent. Its own
# listener and flow limits cannot be the reason for a shed.
first = args.first or args.move_adapter
if first and not (sc == 'isolate' and on and workers == 1 and args.busy == 2):
    invalid('admission probes need isolate --busy 2 --budget on --workers 1')
if first:
    fresh = udp()
    fresh.connect((host, F_PORT))
if sc in ('flows', 'rollback') or first:
    backend['F'] = udp()
    extra = ''
    if args.move_adapter:
        backend['G'] = udp()
        extra = f' server {host}:{backend["G"].getsockname()[1]}\n'
    config += (f'listen udp {host}:{F_PORT} {{\n cell bulk\n idle_timeout {"0" if first else "2s"}\n'
               f' server {host}:{backend["F"].getsockname()[1]}\n{extra}}}\n')

if sc == 'sustain':
    sustained = cell_sustain.Plan(args.geometry, args.load, on, host, STATS, args.plant)
    config = sustained.config

row = dict(kernel=os.uname().release, boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
           driver_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
           binary=str(binary), sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
           version=sp.run([binary, '-V'], capture_output=True, text=True, check=True,
                          user=uid, group=gid, extra_groups=[]).stdout.strip(),
           scenario=sc, budget=args.budget, stream=args.stream, busy=len(busy_names), flows=args.flows, offer=args.offer,
           bulk_cell=args.bulk_cell if sc == 'reserve' else None, workers=workers, window_s=args.window,
           expect_held=expect_held, expect_pending=expect_pending, label=args.label, config=config,
           listener_pending=lp, connects=args.connects if sc == 'rollback' else None, plant=args.plant,
           # requirement: must pass. counterexample: best effort, expected to
           # violate the protection requirement. control: best effort, must
           # show no cell limit at work.
           role='requirement' if on and args.connects == 'refused' else
                'control' if on or sc in ('flows', 'rollback', 'retire', 'empty') else 'counterexample')
if sc == 'sustain':
    row.update(geometry=args.geometry, load=args.load, module_sha256=hashlib.sha256(Path(cell_sustain.__file__).read_bytes()).hexdigest(),
               role='control' if args.load == 'quiet' else 'requirement' if on else 'counterexample')
row['checks'] = {}
if workers > 1:
    row['tries'] = args.tries


def broken(name, cond):
    """Record rule `name` as evaluated: ok unless `cond`, its failure test,
    holds. Returns `cond`, so `if broken(...):` keeps the failure branch.
    A rule evaluated more than once is ok only if every evaluation was."""
    row['checks'][name] = row['checks'].get(name, True) and not cond
    return cond


def tcp_echo_server(stop):
    """Echo every byte back on each accepted connection until EOF."""
    def serve(c):
        with c:
            while True:
                b = c.recv(65536)
                if not b:
                    return
                c.sendall(b)
    tsrv.settimeout(.2)
    while not stop.is_set():
        try:
            c, _ = tsrv.accept()
        except socket.timeout:
            continue
        threading.Thread(target=serve, args=(c,), daemon=True).start()


def unpriv(*argv):
    return ['setpriv', f'--reuid={uid}', f'--regid={gid}', '--clear-groups', '--no-new-privs', *argv]


with tempfile.TemporaryDirectory() as root:
    cfg, log = Path(root) / 'cfg', Path(root) / 'log'
    cfg.write_text(config)
    os.chown(root, uid, gid)
    os.chown(cfg, uid, gid)
    check = sp.run(unpriv(str(binary), '-t', '-c', str(cfg)), capture_output=True, text=True, timeout=20)
    row['check_rc'] = check.returncode
    row['check_log'] = [ln for ln in (check.stdout + check.stderr).splitlines()
                        if 'cell' in ln or 'contention' in ln or 'error' in ln][:40]
    if broken('config_accepted', check.returncode != 0):
        row['violations'] = [f'zl4 -t refused the configuration (rc {check.returncode})']
        row['verdict'] = 'fail'
        print(json.dumps(row))
        sys.exit(1)
    stop_tcp = threading.Event()
    if with_tcp:
        threading.Thread(target=tcp_echo_server, args=(stop_tcp,), daemon=True).start()
    with log.open('w') as out:
        p = sp.Popen(unpriv(str(binary), '-c', str(cfg)), stdout=out, stderr=out)
    status = 2
    tc = None
    tracers = []
    try:
        deadline = time.monotonic() + 6
        while f'{workers}/{workers} workers running' not in log.read_text():
            if p.poll() is not None or time.monotonic() > deadline:
                invalid('proxy did not start', log=log.read_text()[-800:], ended=p.poll())
            time.sleep(.005)
        row['launch_cell_lines'] = [ln for ln in log.read_text().splitlines() if ' cell ' in ln or 'contention' in ln][:40]

        if sc == 'sustain':
            row['violations'], why = cell_sustain.run(sys.modules[__name__], sustained, p, row, broken, root)
            row['proxy_said'] = [ln[:300] for ln in log.read_text().splitlines() if ln.startswith(('[warn', '[error'))][:20]
            if why:
                row['invalid'] = '; '.join(why)
            status = 2 if why else 1 if row['violations'] else 0
            raise StopIteration

        # --- open sessions while buffers are plenty -------------------------
        dsts = {}
        for n in busy_names:
            dsts[n] = []
            for s in client[n]:
                s.send(b'start')
                frame, d = backend[n].recvfrom(128)
                assert frame == b'start', frame
                dsts[n].append(d)
            assert len(set(dsts[n])) == len(client[n]), dsts[n]
        if with_quiet:
            client['Q'].send(b'start')
            frame, peer['Q'] = backend['Q'].recvfrom(128)
            assert frame == b'start'
            backend['Q'].sendto(b'ok', peer['Q'])
            assert client['Q'].recv(16) == b'ok'
        tc = None
        if with_tcp:
            tc = socket.create_connection((host, T_PORT), 2)
            tc.sendall(b'w' * 100)
            got = b''
            while len(got) < 100:
                got += tc.recv(4096)
            assert got == b'w' * 100

        def busy_payload(n, f, j):
            head = bytes([busy_names.index(n), f]) + j.to_bytes(2, 'big')
            return head + bytes([(j + f) % 251]) * (SIZE - len(head))

        # --- flows / retire are their own sequences -------------------------
        if sc in ('flows', 'rollback'):
            def clients(n):
                socks = [udp() for _ in range(n)]
                for s in socks:
                    s.connect((host, F_PORT))
                return socks

            def wave(socks, tag):
                for k, s in enumerate(socks):
                    s.send(tag + bytes([k]))
                backend['F'].settimeout(.3)
                got_from = []
                try:
                    while True:
                        msg, src = backend['F'].recvfrom(64)
                        assert msg.startswith(tag) and len(msg) == len(tag) + 1, msg
                        got_from.append((msg[-1], src))
                        backend['F'].sendto(msg, src)
                except socket.timeout:
                    pass
                # While every admitted binding is surely still open.
                wave.scrape = scrape()
                echoed = []
                until = time.monotonic() + .2
                for k, s in enumerate(socks):
                    s.settimeout(max(.001, until - time.monotonic()))
                    try:
                        if s.recv(64) == tag + bytes([k]):
                            echoed.append(k)
                    except socket.timeout:
                        pass
                return got_from, echoed

        if sc == 'rollback':
            traced = args.connects == 'refused'
            to_f = f'0100007F:{backend["F"].getsockname()[1]:04X}'

            def state(m):
                # The cell's account beside what the kernel shows: sockets
                # connected to the backend, and the process's descriptors.
                return dict(flows=val(m, 'zl4_cell_flows', cell='bulk'), peak=val(m, 'zl4_cell_flows_peak', cell='bulk'),
                            active=val(m, 'zl4_udp_sessions_active'),
                            memory=val(m, 'zl4_udp_flows_refused', reason='memory'),
                            cell_flows=val(m, 'zl4_udp_flows_refused', reason='cell_flows'),
                            sockets=sum(line.split()[2] == to_f
                                        for line in Path('/proc/net/udp').read_text().splitlines()[1:]),
                            descriptors=len(os.listdir(f'/proc/{p.pid}/fd')))

            def phase(name, socks, tag, refuse=False):
                before = state(scrape())
                hit = sum(t.refused['connect'] for t in tracers)
                for t in tracers:
                    t.mode = 'refuse_connect' if refuse else 'pass'
                got, echoed = wave(socks, tag)
                for t in tracers:
                    t.mode = 'pass'
                now = state(wave.scrape)
                out = row['phases'][name] = dict(
                    asked=len(socks), admitted=sorted(k for k, _ in got), echoed=echoed,
                    connects_refused=sum(t.refused['connect'] for t in tracers) - hit,
                    memory=now.pop('memory') - before['memory'], cell_flows=now.pop('cell_flows') - before['cell_flows'],
                    descriptors_added=now.pop('descriptors') - before['descriptors'], **now)
                return out

            def expired():
                time.sleep(3.5)   # idle_timeout 2s, tick 100ms
                return state(scrape())
            row['phases'] = {}
            bad = []
            limit = 4 if on else 8

            def want(name, ok, seen):
                if broken('rollback.' + name, not ok):
                    bad.append(f'{name}: {seen}')
            row['idle'] = state(scrape())
            if args.plant == 'leak':
                hidden, = clients(1)
                hidden.send(b'hidden')
                backend['F'].settimeout(1)
                backend['F'].recvfrom(64)
            tracers += [worker_trace.WorkerTracer(t).attach() for t in worker_trace.worker_tids(p.pid, workers)]
            eight = clients(8)
            if traced:
                r = phase('refused_none_open', eight[:6], b'r1', refuse=True)
                if r['connects_refused'] != 6:
                    invalid(f'{r["connects_refused"]} connects refused, not 6', row=row)
                want('refused_none_admitted', not r['admitted'] and not r['echoed'] and r['active'] == 0, r)
                want('refused_by_reason_once', r['memory'] == 6 and r['cell_flows'] == 0, r)
                want('credits_back_to_0', r['flows'] == (0 if on else None), r)
                want('no_socket_left', r['sockets'] == 0 and r['descriptors_added'] == 0, r)
            a = phase('full_limit', eight, b'a1')
            want('then_full_limit_admitted', len(a['admitted']) == limit and a['echoed'] == a['admitted'], a)
            want('then_limit_binds', a['cell_flows'] == 8 - limit and a['memory'] == 0 and a['sockets'] == limit and
                 (a['flows'], a['peak']) == ((4, 4) if on else (None, None)), a)
            row['after_expiry'] = expired()
            want('expiry_returns_credits', row['after_expiry']['flows'] == (0 if on else None) and
                 row['after_expiry']['sockets'] == 0 and row['after_expiry']['descriptors'] == row['idle']['descriptors'],
                 row['after_expiry'])
            if traced:
                two = clients(2)
                b = phase('two_open', two, b'b1')
                if len(b['echoed']) != 2:
                    bad.append(f'two clients not admitted: {b}')
                    broken('rollback.two_open_admitted', True)
                six = clients(6)
                r = phase('refused_two_open', six, b'r2', refuse=True)
                if r['connects_refused'] != 6:
                    invalid(f'{r["connects_refused"]} connects refused, not 6', row=row)
                want('refused_two_open_none_admitted', not r['admitted'] and not r['echoed'] and
                     r['memory'] == 6 and r['cell_flows'] == 0, r)
                want('credits_back_to_2', r['flows'] == (2 if on else None) and r['active'] == 2, r)
                want('two_sockets_left', r['sockets'] == 2 and r['descriptors_added'] == 0, r)
                kept = phase('two_still_open', two, b'b2')
                want('open_flows_unaffected', kept['echoed'] == [0, 1] and kept['sockets'] == 2, kept)
                c = phase('rest_of_limit', six, b'c1')
                want('then_rest_of_limit_admitted', len(c['admitted']) == (2 if on else 6) == len(c['echoed']) and
                     c['cell_flows'] == (4 if on else 0) and c['flows'] == (4 if on else None), c)
            else:
                want('control_nothing_refused', sum(t.refused['connect'] for t in tracers) == 0, a)
            for t in tracers:
                t.detach()
            row['violations'] = bad
            status = 1 if bad else 0
            raise StopIteration

        if sc == 'flows':
            news = clients(8)
            m0 = scrape()
            first, echo1 = wave(news, b'f1')
            m1 = wave.scrape
            admitted = sorted(k for k, _ in first)
            row['first_wave'] = dict(backend=admitted, echoed=echo1,
                                     refused=(total(m1, 'zl4_udp_flows_refused', reason='cell_flows') or 0)
                                     - (total(m0, 'zl4_udp_flows_refused', reason='cell_flows') or 0),
                                     flows=val(m1, 'zl4_cell_flows', cell='bulk'),
                                     active=val(m1, 'zl4_udp_sessions_active'))
            time.sleep(3.5)   # idle_timeout 2s, tick 100ms
            m2 = scrape()
            row['after_expiry'] = dict(flows=val(m2, 'zl4_cell_flows', cell='bulk'),
                                       active=val(m2, 'zl4_udp_sessions_active'),
                                       timeouts=val(m2, 'zl4_timeouts'))
            refused_socks = [s for k, s in enumerate(news) if k not in admitted]
            second, echo2 = wave(refused_socks, b'f2')
            m3 = wave.scrape
            row['second_wave'] = dict(backend=sorted(k for k, _ in second), echoed=echo2,
                                      flows=val(m3, 'zl4_cell_flows', cell='bulk'),
                                      flows_peak=val(m3, 'zl4_cell_flows_peak', cell='bulk'))
            bad = []
            if on:
                if broken('flows.first_wave_admits_4', len(admitted) != 4 or sorted(echo1) != admitted):
                    bad.append(f'first wave admitted {admitted} echoed {echo1}, want exactly 4 echoed')
                if broken('flows.first_wave_refuses_4', row['first_wave']['refused'] != 4):
                    bad.append(f'cell_flows refusals {row["first_wave"]["refused"]} != 4')
                if broken('flows.first_wave_cell_flows_4', row['first_wave']['flows'] != 4):
                    bad.append(f'zl4_cell_flows {row["first_wave"]["flows"]} != 4')
                if broken('flows.expiry_returns_flows', row['after_expiry']['flows'] != 0):
                    bad.append(f'flows after expiry {row["after_expiry"]["flows"]} != 0')
                if broken('flows.refused_admitted_after_expiry',
                          len(second) != len(refused_socks) or len(echo2) != len(refused_socks)):
                    bad.append(f'refused clients not admitted after expiry: {row["second_wave"]}')
                if broken('flows.peak_4', row['second_wave']['flows_peak'] != 4):
                    bad.append(f'flows peak {row["second_wave"]["flows_peak"]} != 4')
            elif broken('flows.control_admits_all', len(admitted) != 8):
                bad.append(f'best effort admitted {admitted}, not all 8: the control')
            row['violations'] = bad
            status = 1 if bad else 0
            raise StopIteration

        if first:
            targets = [backend['F']]
            if args.move_adapter:
                targets.append(backend['G'])

            def exchange(payload):
                fresh.send(payload)
                ready = select.select(targets, [], [], 1)[0]
                assert len(ready) == 1, ready
                msg, src = ready[0].recvfrom(65536)
                assert msg == payload, msg
                ready[0].sendto(b'echo:' + payload, src)
                assert fresh.recv(65536) == b'echo:' + payload
                assert not select.select(targets + [fresh], [], [], .05)[0], 'duplicate'
                return targets.index(ready[0]), src

            if args.move_adapter:
                row['original'] = exchange(b'open')

        # --- pressure ---------------------------------------------------------
        sent = {n: 0 for n in busy_names}
        offer = 20 if sc == 'retire' else args.offer
        cmd('tc qdisc add dev slow root tbf rate 1kbit burst 1540 limit 262144')
        for n in busy_names:
            if sc == 'bytes' and n != 'A0':
                continue
            for j in range(offer):
                f = 0 if sc == 'bytes' else j % len(client[n])
                if sc == 'up':
                    client[n][f].send(busy_payload(n, f, j))
                elif sc == 'empty':
                    backend[n].sendto(b'', dsts[n][f])
                else:
                    backend[n].sendto(busy_payload(n, f, j), dsts[n][f])
                sent[n] += 1
                if sc == 'bytes':
                    time.sleep(.002)  # let initial kernel-accepted sends complete
            if lp is not None and on and n == 'A0' and args.busy > 1:
                # A0 meets its own limit before the others fill the cell;
                # offered together, they can fill it first.
                until = time.monotonic() + .3
                while val(scrape(), 'zl4_cell_pending', cell='bulk') < expect_a0 and time.monotonic() < until:
                    time.sleep(.005)
        time.sleep(.4)
        before = scrape()
        held0 = val(before, 'zl4_bufs_held')
        row['pressure'] = dict(bufs_held=held0, sent=sent, udp_pending=total(before, 'zl4_udp_pending'),
                               cell_held=val(before, 'zl4_cell_buffers_held', cell='bulk'),
                               cell_pending=val(before, 'zl4_cell_pending', cell='bulk'))
        # Best effort must saturate the arena (the pressure precondition).
        # With a budget, the level it settles at is the requirement itself:
        # a wrong level is a violation, never an invalid row.
        pre_bad = []
        if sc == 'empty':
            if broken('pressure.empty_holds_no_buffer', held0 != 0):
                pre_bad.append(f'empty replies held {held0} buffers')
            if on and broken('pressure.pending_at_budget', row['pressure']['cell_pending'] != expect_pending):
                pre_bad.append(f'pending {row["pressure"]["cell_pending"]} != the budget {expect_pending} under pressure')
            if on and lp is not None:
                a0 = dict(proto='udp', listener=f'0.0.0.0:{busy_port["A0"]}')
                seen = dict(now=val(before, 'zl4_listener_pending', **a0), peak=val(before, 'zl4_listener_pending_peak', **a0),
                            shed={k: total(before, 'zl4_cell_shed', cell='bulk', scope=k, kind='pending')
                                  for k in ('flow', 'listener', 'cell')})
                row['pressure']['a0_pending'] = seen
                if broken('pressure.listener_pending_at_its_limit', seen['now'] != expect_a0 or seen['peak'] != expect_a0):
                    pre_bad.append(f'A0 pending {seen}, not its limit {expect_a0}')
                # One listener never reaches the cell's 20; two do.
                if broken('pressure.shed_at_the_binding_scope',
                          not seen['shed']['listener'] or bool(seen['shed']['cell']) != (args.busy > 1)):
                    pre_bad.append(f'shed at the wrong scope: {seen["shed"]}')
        elif expect_held is not None:
            if held0 != expect_held and not on:
                if workers > 1 and args.tries < SETUP_TRIES and p.poll() is None:
                    sys.exit(TRY_AGAIN)
                invalid(f'pressure precondition: bufs_held {held0} != {expect_held}', row=row)
            # With several workers the hash decides which listeners' flows a
            # worker holds: one that holds only one listener's flows stops at
            # that listener's cap, below the cell's. The aggregate must not
            # exceed the budget; that the cell cap bound on some worker is
            # checked on its peak below.
            if broken('pressure.held_at_budget', held0 != expect_held and (workers == 1 or held0 > expect_held)):
                pre_bad.append(f'bufs_held {held0} != the budget {expect_held} under pressure')

        extra_rejected = int(first)
        if sc == 'bytes':
            def byte_use(m):
                return dict(pending=val(m, 'zl4_cell_pending', cell='bulk'),
                            payload=val(m, 'zl4_cell_pending_bytes', cell='bulk'),
                            peak=val(m, 'zl4_cell_pending_bytes_peak', cell='bulk'),
                            listeners=[val(m, 'zl4_listener_pending_bytes_peak', proto='udp',
                                           listener=f'0.0.0.0:{busy_port[n]}') for n in busy_names],
                            shed={k: v for k, v in m.get('zl4_cell_shed', {}).items() if v})

            row['held'] = byte_use(before)
            if row['held']['payload'] != 2400 or row['held']['pending'] != 2 or held0 != 2:
                invalid('two 1200-byte replies must remain pending', row=row)
            row['probes'] = []
            for n, f, room, scope in [('A0', 0, 100, 'flow'), ('A0', 1, 200, 'listener'), ('A1', 0, 300, 'cell')]:
                for size in (0, room, room + 1):
                    msg = bytes([size % 251]) * size
                    old = scrape()
                    client[n][f].send(msg)
                    ready = select.select([backend[n]], [], [], 1 if size <= room else .1)[0]
                    observed = backend[n].recvfrom(65536) if ready else None
                    now, end = scrape(), time.monotonic() + 1
                    while size > room and now['zl4_cell_shed'] == old['zl4_cell_shed'] and time.monotonic() < end:
                        now = scrape()    # refused, but not yet counted
                    delta = (val(now, 'zl4_cell_shed', cell='bulk', scope=scope, kind='bytes') -
                             val(old, 'zl4_cell_shed', cell='bulk', scope=scope, kind='bytes'))
                    row['probes'].append(dict(scope=scope, sent=size, got=len(observed[0]) if observed else None,
                                              source=observed and observed[1], denied=delta))
                    if broken(f'bytes.probe_{scope}_{size}',
                              observed != ((msg, dsts[n][f]) if size <= room else None) or delta != int(size > room)):
                        pre_bad.append(f'{scope} request {size}: wrong peer, payload or shed reason')
                extra_rejected += 1
            if broken('bytes.no_late_request', select.select(list(backend[n] for n in busy_names), [], [], .03)[0]):
                pre_bad.append('unexpected duplicate or late request')
            for _ in range(2):
                backend['A0'].sendto(b'', dsts['A0'][0])
                sent['A0'] += 1
                time.sleep(.05)
            now = scrape()
            row['mixed'] = byte_use(now)
            if broken('bytes.mixed_retained', (row['mixed']['payload'], row['mixed']['pending'], row['mixed']['peak'],
                                               row['mixed']['listeners']) != (2400, 3, 2700, [2600, 300])):
                pre_bad.append('wrong retained bytes or operation count')
            if broken('bytes.second_empty_shed', val(now, 'zl4_cell_shed', cell='bulk', scope='cell', kind='pending') != 1):
                pre_bad.append('second empty reply not shed at operation cap')

        if first:
            def bindings():
                # Namespace-local kernel sockets connected to this backend.
                remotes = [f'0100007F:{s.getsockname()[1]:04X}' for s in targets]
                return sorted(line.split()[1:3] for line in Path('/proc/net/udp').read_text().splitlines()[1:]
                              if line.split()[2] in remotes)

            def admission(m):
                return dict(opened=val(m, 'zl4_udp_sessions_opened'), active=val(m, 'zl4_udp_sessions_active'),
                            flows=val(m, 'zl4_cell_flows', cell='bulk'), peak=val(m, 'zl4_cell_flows_peak', cell='bulk'),
                            queued=val(m, 'zl4_udp_packets_up'), sockets=bindings(),
                            shed=val(m, 'zl4_cell_shed', cell='bulk', scope='cell', kind='buffers'),
                            moved=val(m, 'zl4_udp_sessions_moved'), attempts=val(m, 'zl4_udp_moves_attempted'),
                            deferred=val(m, 'zl4_udp_moves_deferred'),
                            move_budget=val(m, 'zl4_udp_moves_refused', reason='budget'),
                            rejected=val(m, 'zl4_udp_rejected', direction='up', reason='budget'))

            pre = admission(before)
            fresh.send(b'move-now' if args.move_adapter else b'never-forward')
            unexpected = select.select(targets, [], [], .1)[0]
            post = admission(scrape())
            row['first'] = dict(before=pre, after=post, arrived=bool(unexpected))
            if len(pre['sockets']) != int(args.move_adapter) or pre['flows'] != args.flows * 2 + int(args.move_adapter) or held0 != 40 or not pre['shed']:
                invalid('parent not saturated independently of new client', row=row)
            expected = dict(pre, shed=pre['shed'] + 1, rejected=pre['rejected'] + 1)
            if args.move_adapter:
                expected.update(attempts=1, deferred=1, move_budget=1)
            if broken('first.parent_shed_admits_nothing', unexpected or post != expected):
                pre_bad.append('parent shed must not open a binding, take a flow credit or queue a send')

        if sc == 'retire':
            time.sleep(1.6)   # idle_timeout 1s with tick 100ms: the binding expires
            mr = scrape()
            row['retiring'] = dict(active=val(mr, 'zl4_udp_sessions_active'), timeouts=val(mr, 'zl4_timeouts'),
                                   flows=val(mr, 'zl4_cell_flows', cell='bulk'),
                                   cell_held=val(mr, 'zl4_cell_buffers_held', cell='bulk'),
                                   bufs_held=val(mr, 'zl4_bufs_held'))
            if row['retiring']['active'] != 1 or row['retiring']['timeouts'] != 1:   # the quiet session stays
                invalid('binding did not expire while its replies were pending', row=row)
            newc = udp()
            newc.connect((host, busy_port['A0']))
            newc.send(b'new1')
            backend['A0'].settimeout(.4)
            try:
                early = backend['A0'].recvfrom(64)[0]
            except socket.timeout:
                early = None
            mr2 = scrape()
            row['new_while_retiring'] = dict(backend_got=early and early.decode(),
                                             refused=total(mr2, 'zl4_udp_flows_refused', reason='cell_flows'),
                                             rejected=val(mr2, 'zl4_udp_rejected', direction='up', reason='admission'),
                                             send_shed=total(mr2, 'zl4_udp_rejected', reason='budget'))
            relieve()
            got_slow = 0
            client['A0'][0].settimeout(.5)
            try:
                while True:
                    msg = client['A0'][0].recv(4096)
                    assert len(msg) == SIZE and msg[:2] == bytes([0, 0]), msg[:4]
                    got_slow += 1
            except socket.timeout:
                pass
            time.sleep(.3)
            mr3 = scrape()
            newc.send(b'new2')
            try:
                late, src = backend['A0'].recvfrom(64)
            except socket.timeout:
                late, src = None, None
            if late:
                backend['A0'].sendto(b'echo', src)
            newc.settimeout(.5)
            try:
                echo = newc.recv(64)
            except socket.timeout:
                echo = None
            mf = scrape()
            row['after_completion'] = dict(slow_received=got_slow, flows_before_new=val(mr3, 'zl4_cell_flows', cell='bulk'),
                                           cell_held=val(mr3, 'zl4_cell_buffers_held', cell='bulk'),
                                           backend_got=late and late.decode(), echo=echo and echo.decode(),
                                           flows=val(mf, 'zl4_cell_flows', cell='bulk'))
            bad = list(pre_bad)
            if on:
                if broken('retire.flow_charged', row['retiring']['flows'] != 1):
                    bad.append(f'retiring flow not charged: zl4_cell_flows {row["retiring"]["flows"]}')
                if broken('retire.buffers_charged',
                          row['retiring']['cell_held'] != row['retiring']['bufs_held'] or not row['retiring']['bufs_held']):
                    bad.append(f'retiring buffers not charged to the cell: {row["retiring"]}')
                if broken('retire.only_flow_refusal',
                          row['new_while_retiring'] != dict(backend_got=None, refused=1, rejected=1, send_shed=0)):
                    bad.append(f'expected only a flow-credit refusal while retiring: {row["new_while_retiring"]}')
                if broken('retire.credits_returned',
                          row['after_completion']['flows_before_new'] != 0 or row['after_completion']['cell_held'] != 0):
                    bad.append(f'credits not returned on completion: {row["after_completion"]}')
                if broken('retire.new_flow_admitted', late != b'new2' or echo != b'echo'):
                    bad.append(f'new flow not admitted after the retiring one completed: {row["after_completion"]}')
            elif broken('retire.control_admits_new_flow', early is None):
                bad.append('best effort refused the new flow: the control')
            row['violations'] = bad
            status = 1 if bad else 0
            raise StopIteration

        # --- offered protected work ------------------------------------------
        streaming = threading.Event()

        def stream():
            # Continued pressure: one datagram per listener per period, paced
            # by the clock, round robin over its flows, counted as offered.
            period, due, j = 1 / args.stream, time.monotonic(), offer
            while streaming.is_set():
                for n in busy_names:
                    f = j % len(client[n])
                    if sc == 'up':
                        client[n][f].send(busy_payload(n, f, j))
                    else:
                        backend[n].sendto(busy_payload(n, f, j), dsts[n][f])
                    sent[n] += 1
                j += 1
                due += period
                time.sleep(max(0, due - time.monotonic()))

        streamer = None
        if args.stream and sc in ('isolate', 'reserve', 'up'):
            streaming.set()
            streamer = threading.Thread(target=stream, daemon=True)
            streamer.start()
            time.sleep(.05)
        start_ns = time.time_ns()
        start = time.monotonic()

        def rel(ns):
            return round((ns - start_ns) / 1e6, 3)

        q_sent, q_got = {}, {}

        def drain_quiet(until, want):
            while len(q_got) < want and time.monotonic() < until:
                if not select.select([backend['Q']], [], [], max(0, min(.05, until - time.monotonic())))[0]:
                    continue
                msg, anc, _, src = backend['Q'].recvmsg(256, 64)
                stamp = [struct.unpack('qq', d[:16]) for lvl, typ, d in anc
                         if lvl == socket.SOL_SOCKET and typ == SO_TIMESTAMPNS]
                assert len(stamp) == 1 and src == peer['Q'], (anc, src)
                j = int.from_bytes(msg[1:3], 'big')
                assert len(msg) == 3 and msg[0] == 0x51 and j in q_sent and j not in q_got, msg
                q_got[j] = rel(stamp[0][0] * 10**9 + stamp[0][1])

        tcp_done, tcp_got = {}, bytearray()

        def tcp_exchange():
            t0 = time.monotonic()
            tc.settimeout(args.window)
            try:
                tc.sendall(b'x' * 1000)
                while len(tcp_got) < 1000:
                    b = tc.recv(4096)
                    if not b:
                        break
                    tcp_got.extend(b)
                tcp_done['ok'] = tcp_got == b'x' * 1000
            except socket.timeout:
                tcp_done['ok'] = False
            tcp_done['ms'] = round((time.monotonic() - t0) * 1000, 3)

        if with_quiet:
            p.send_signal(signal.SIGSTOP)
            assert os.WIFSTOPPED(os.waitpid(p.pid, os.WUNTRACED)[1])
            for j in range(12):
                q_sent[j] = rel(time.time_ns())
                client['Q'].send(bytes([0x51]) + j.to_bytes(2, 'big'))
            p.send_signal(signal.SIGCONT)
        th = None
        if with_tcp:
            th = threading.Thread(target=tcp_exchange)
            th.start()
        if with_quiet:
            drain_quiet(start + args.window, 12)
        if th:
            th.join()
        if streamer:
            # Pressure for the whole window, not only until the protected
            # work is done; a second quiet burst late in the window must be
            # served as the first was.
            time.sleep(max(0, start + args.window / 2 - time.monotonic()))
            late_from = len(q_sent)
            for j in range(late_from, late_from + 12):
                q_sent[j] = rel(time.time_ns())
                client['Q'].send(bytes([0x51]) + j.to_bytes(2, 'big'))
            drain_quiet(start + args.window, late_from + 12)
            time.sleep(max(0, start + args.window - time.monotonic()))
        mid = scrape()
        at_ms = rel(time.time_ns())
        row['protected'] = dict(
            quiet_before_relief=len(q_got) if with_quiet else None,
            quiet_offered=len(q_sent) if with_quiet else None,
            quiet_oldest_ms=(round(max(q_got.get(j, at_ms) - t for j, t in q_sent.items()), 3) if with_quiet else None),
            tcp=tcp_done or None)
        row['window'] = dict(bufs_held=val(mid, 'zl4_bufs_held'),
                             cell_held=val(mid, 'zl4_cell_buffers_held', cell='bulk'),
                             cell_peak=val(mid, 'zl4_cell_buffers_peak', cell='bulk'),
                             cell_pending=val(mid, 'zl4_cell_pending', cell='bulk'),
                             cell_pending_peak=val(mid, 'zl4_cell_pending_peak', cell='bulk'),
                             listener_peaks={n: val(mid, 'zl4_listener_buffers_peak', proto='udp',
                                                    listener=f'{"0.0.0.0" if sc != "up" else host}:{busy_port[n]}')
                                             for n in busy_names},
                             shed={k: v for k, v in mid.get('zl4_cell_shed', {}).items() if v})

        if streamer:
            streaming.clear()
            streamer.join()
            time.sleep(.05)
        # --- relief -------------------------------------------------------------
        relieve()
        recv = {n: 0 for n in busy_names}
        seen = set()
        socks = {}
        for n in busy_names:
            for f, s in enumerate(client[n] if sc != 'up' else [backend[n]]):
                s.setblocking(False)
                socks[s] = (n, f)
        quiet_until = time.monotonic() + 1.0
        hard_stop = time.monotonic() + 30
        while time.monotonic() < min(quiet_until, hard_stop):
            ready = select.select(list(socks), [], [], .1)[0]
            for s in ready:
                n, f = socks[s]
                while True:
                    try:
                        msg = s.recv(65536)
                    except BlockingIOError:
                        break
                    quiet_until = time.monotonic() + 1.0
                    if sc == 'empty' or (sc == 'bytes' and not msg):
                        assert msg == b'', msg[:8]
                    elif msg == b'start':
                        continue
                    else:
                        assert len(msg) == SIZE, ('prefix or oversize', len(msg))
                        key = (msg[0], msg[1], int.from_bytes(msg[2:4], 'big'))
                        assert msg == busy_payload(busy_names[key[0]], key[1], key[2]), ('corrupt', key)
                        assert key not in seen, ('duplicate', key)
                        assert sc == 'up' or key[1] == f, ('wrong flow', key, f)
                        seen.add(key)
                    recv[n] += 1
        if with_quiet:
            drain_quiet(time.monotonic() + 2, len(q_sent))
        if with_tcp and not tcp_done.get('ok'):   # late, or never: what comes of it now that nothing presses
            tc.settimeout(2)
            try:
                while len(tcp_got) < 1000 and (b := tc.recv(4096)):
                    tcp_got.extend(b)
            except OSError:
                pass
        time.sleep(.2)
        if first:
            if args.move_adapter:
                row['retained'] = exchange(b'unchanged')
                if broken('move.original_binding_kept', row['retained'] != row['original']):
                    pre_bad.append('failed move lost the original binding')
            target, src = exchange(b'move-new' if args.move_adapter else b'retry')
            retry = dict(source=src, target=target, **admission(scrape()))
            row['first']['retry'] = retry
            if args.move_adapter and broken('move.retry_commits_one_move',
                                            target == row['original'][0] or retry['moved'] != 1 or
                                            retry['attempts'] != 2 or exchange(b'stable') != (target, src)):
                pre_bad.append('retry did not commit exactly one move to the other server')
            if broken('first.one_socket_after_relief',
                      bindings() != [[f'0100007F:{src[1]:04X}', f'0100007F:{targets[target].getsockname()[1]:04X}']]):
                pre_bad.append('expected one connected socket after relief')
        fin = scrape()
        shed = total(fin, 'zl4_cell_shed') or 0
        rejected = {k: v for k, v in fin.get('zl4_udp_rejected', {}).items() if v}
        kdrops = total(fin, 'zl4_udp_kernel_drops_observed')
        row['relief'] = dict(received=recv, sent=sent, shed=shed, rejected=rejected, kernel_drops_observed=kdrops,
                             quiet_after_relief=len(q_got) if with_quiet else None)
        row['quiescent'] = dict(bufs_held=val(fin, 'zl4_bufs_held'),
                                cell_held=val(fin, 'zl4_cell_buffers_held', cell='bulk'),
                                cell_pending=val(fin, 'zl4_cell_pending', cell='bulk'),
                                cell_pending_bytes=val(fin, 'zl4_cell_pending_bytes', cell='bulk'),
                                pending=total(fin, 'zl4_udp_pending'))
        row['final'] = {k: val(fin, 'zl4_' + k) for k in ('udp_dropped', 'io_errors', 'sq_full', 'cq_overflow',
                                                           'stale_gen', 'stale_free', 'bundle_desync')}

        # --- verdict ------------------------------------------------------------
        bad = list(pre_bad)
        pr = row['protected']
        if with_quiet and broken('quiet_whole_before_relief', pr['quiet_before_relief'] != len(q_sent)):
            bad.append(f'quiet listener {pr["quiet_before_relief"]}/{len(q_sent)} before relief')
        if with_tcp and broken('tcp_done_before_relief', not tcp_done.get('ok')):
            bad.append(f'TCP exchange did not complete before relief: {tcp_done}')
        if with_quiet and broken('quiet_whole_in_the_end', len(q_got) != len(q_sent)):
            bad.append(f'quiet listener {len(q_got)}/{len(q_sent)} after relief')
        if with_tcp and broken('tcp_exact_in_the_end', tcp_got != b'x' * 1000):
            bad.append(f'TCP exchange not exact after relief: {len(tcp_got)} bytes')
        w = row['window']
        charged = not (sc == 'reserve' and args.bulk_cell == 'shared')
        if on:
            budget_held = {'isolate': 40, 'reserve': 48, 'up': 24, 'empty': 0, 'bytes': 3}[sc]
            if charged and sc == 'bytes':
                if broken('bytes.window_charges', w['cell_peak'] != 3 or w['cell_pending_peak'] != 3):
                    bad.append('empty send, operation or buffer charge missing')
            elif charged and sc != 'empty':
                if broken('cell_peak_at_budget', w['cell_peak'] is None or w['cell_peak'] > max(budget_held, 0) or
                          (sc != 'empty' and w['cell_peak'] != expect_held // workers)):
                    bad.append(f'cell peak {w["cell_peak"]} per worker (want {expect_held // workers}, at most {budget_held})')
            per_listener = {'isolate': 32, 'reserve': 40, 'up': 24}.get(sc)
            if per_listener and charged:
                for n, pk in w['listener_peaks'].items():
                    if broken(f'listener_peak_within_cap.{n}', pk is None or pk > per_listener):
                        bad.append(f'listener {n} peak {pk} > {per_listener}')
            if sc == 'empty':
                if broken('empty.pending_peak_at_budget',
                          w['cell_pending_peak'] is None or w['cell_pending_peak'] != expect_pending):
                    bad.append(f'pending peak {w["cell_pending_peak"]} != {expect_pending}')
                if broken('empty.window_holds_no_buffer', w['bufs_held'] != 0):
                    bad.append(f'empty replies held {w["bufs_held"]} buffers')
            if broken('window_held_within_budget',
                      w['bufs_held'] is None or (sc != 'empty' and w['bufs_held'] > expect_held)):
                bad.append(f'bufs_held {w["bufs_held"]} above the budget {expect_held} during the window')
            if broken('shed_counted', not shed):
                bad.append('no shedding counted although the budget bound')
            if broken('rejections_reconcile_shed',
                      total(fin, 'zl4_udp_rejected', reason='budget') != shed or sum(rejected.values()) != shed):
                bad.append('directional rejections do not reconcile with cell shedding')
        # Reconciliation: every offered datagram arrived exactly or was shed.
        row['relief']['extra_rejected_probes'] = extra_rejected
        offered = sum(sent.values()) + extra_rejected
        row['relief']['qdisc_dropped'] = QDISC_DROPPED[0]
        if broken('offered_reconciles', sum(recv.values()) + shed + QDISC_DROPPED[0] + (kdrops or 0) != offered):
            bad.append(f'reconcile: received {sum(recv.values())} + shed {shed} + qdisc {QDISC_DROPPED[0]} '
                       f'+ kernel {kdrops} != offered {offered}')
        if broken('no_kernel_drops', kdrops):
            bad.append(f'kernel drops observed {kdrops}: the proxy stopped reading')
        q = row['quiescent']
        if broken('quiescent_after_relief',
                  q['bufs_held'] != 0 or (on and charged and (q['cell_held'] != 0 or q['cell_pending'] != 0
                                                              or q['cell_pending_bytes'] != 0)) or q['pending'] != 0):
            bad.append(f'not quiescent after relief: {q}')
        if broken('no_unexpected_counters', any(row['final'][k] for k in ('io_errors', 'sq_full', 'cq_overflow',
                                                                           'stale_gen', 'stale_free', 'bundle_desync'))):
            bad.append(f'unexpected counters {row["final"]}')
        if broken('udp_dropped_is_shed', row['final']['udp_dropped'] != shed):
            bad.append(f'udp_dropped {row["final"]["udp_dropped"]} != shed {shed}')
        if not on and sc == 'empty' and broken('control.empty_exceeds_cap', (row['pressure']['udp_pending'] or 0) <= 20):
            bad.append(f'control: best effort held only {row["pressure"]["udp_pending"]} empty sends, no more than the cap')
        row['violations'] = bad
        status = 1 if bad else 0
    except StopIteration:
        pass
    except AssertionError as e:
        row['invalid'] = 'assertion: ' + repr(e)
        status = 2
    finally:
        stop_tcp.set()
        for t in tracers:
            if t.is_alive():
                t.detach()
        if with_tcp and tc is not None:
            tc.close()   # an open relay would hold the drain to drain_timeout
        if p.poll() is None:
            p.send_signal(signal.SIGCONT)
            p.terminate()
            try:
                rc = p.wait(8)
            except sp.TimeoutExpired:
                p.kill()
                rc = p.wait()
                row['exit'] = 'killed'
            row.setdefault('exit', rc)
        elif sc == 'sustain':  # by itself, whatever made the row invalid then
            row['ended'] = row['exit'] = p.returncode
        if broken('proxy_exit_0', 'ended' in row or row.get('exit') not in (0, None)):
            row['proxy_log_tail'] = log.read_text()[-800:]
            if status == 0:
                status = 1
                row.setdefault('violations', []).append(f'proxy exit {row["exit"]}')
        row['final_cell_lines'] = [ln for ln in log.read_text().splitlines() if 'zl4_cell_' in ln][:60]
row['verdict'] = 'pass' if status == 0 else 'fail' if status == 1 else 'error'
print(json.dumps(row))
sys.exit(status)
