"""Process / Wire: do returned buffer credits give parked receives a turn (#183)?

Run only in a trusted disposable Linux guest, as root inside a fresh network
namespace (`credit.sh` does this). The driver builds a private veth pair in a
second namespace, shapes only that veth, and launches the proxy as the calling
user (SUDO_UID/SUDO_GID, no supplementary groups). Nothing outside the two new
namespaces is touched.

    python3 -IuB credit.py BINARY SCENARIO [--geometry small|default] [...]

One UDP listener A answers a slow client over the shaped veth (1 kbit/s), so
its replies sit in userspace holding arena buffers: unrelated pressure that
does not go away during the observation window. Its backend sends replies
until `zl4_bufs_held` reaches the target, leaving FREE buffers of credit.

Scenarios (every one prints one JSON row; see `verdict`):

  credit   Quiet listener B gets 12 one-byte requests in one burst (or paced
           3 ms apart with --paced, the no-park control). With FREE > 0
           credit, all 12 must reach B's backend before A's pressure is
           removed, without another client send.
  fair     W short listeners (6 requests each) and one long listener (150)
           compete for FREE credits; --first picks who parks first. Every
           short queue must complete before relief. Reports oldest eligible
           age and aggregate forwarded work.
  zero     FREE = 0. B's burst must not progress and must not cost the worker
           more than a bounded number of loop turns (no futile resubmission);
           after relief every request must arrive (recovery). With more
           than one waiter, queue all listeners together behind zero credit;
           require evidence of a park and a socket backlog for each.
  nopress  No pressure at all: the harness negative control.
  strand   What happens to the waiter at the head must not strand the ones
           behind it. A second listener on its own shaped veth holds FREE
           buffers (default 3) and A holds the other 64 - FREE, so nothing is
           free. A's own return receive, idle, parks first; its turn takes
           no buffer. Then a receive with something to deliver
           parks (the head, below), then listeners B0-B2 with one request
           each. Every park is witnessed. Then CAUSE:
             none    nothing more (the partial credit alone)
             retire  the head is the return receive of a UDP session whose
                     own replies took the last buffer: it waits with nothing
                     to read, and the session expires
             reset   the heads are both receives of one TCP relay, with a
                     byte waiting each way; its client resets it. zl4 learns
                     that only from the turn it gives the first, and cancels
                     the second, still parked
             reuse   the heads are both receives of a TCP relay opened with
                     nothing free, which its peers never use; the relay
                     expires in a pool of 16 that is full, so the next
                     connection takes its slot, and its receives park at the
                     tail
             refuse  B2 is the head, then B1 and B0: against the order of
                     the listeners, so that a waiter put back by any scan
                     of them shows. Served, they must come in the order
                     they parked. As the credit returns, 64 connections
                     arrive in the same lap and fill the queue with their
                     connects and deadlines, and the next 5 enters that offer
                     entries are refused (worker_trace.py). A worker that
                     takes a turn before it has room spends A's idle
                     receive's turn and B2's on them, and the queue empties
                     before B1's
             refuse_long  the same, refused for --refuse-ms (150): longer
                     than the queue of waiters. 72 connections arrive, more
                     than the queue has room for, so connects are refused
                     too, and each must reach its server within the same
                     bound. --refusal says which enters.
                     all (default): every one that offers entries, as a
                     kernel out of memory does, so nothing can be served
                     until it ends. At most 300 ms: soon after, the worker
                     gives the ring up and the process stops, which is
                     control_retirement.py's `withhold`. submit: only those
                     that do not also wait, for as long as asked. The worker
                     waits every lap, so the queue empties all the same and
                     the refusal must cost the waiters nothing
           The FREE credits then return and nothing else does: A keeps its
           buffers and no client sends again. Every waiter behind the head
           must reach its backend within --bound ms, which is far less than
           the tick (2 s), and the return is timed right after a tick, so a
           tick cannot be what saved it. Under a refusal of every enter the
           bound runs from its end, and the head, whose turn was refused, is
           held to it like the others. While a refusal lasts the worker must
           not spin: at most 2 enters a millisecond and 5% of a CPU, beyond
           what the connections cost. The retired receive must deliver
           nothing. `--tick 250ms`, the default of a deployment, is for
           refuse_long alone: a refusal longer than the tick, which proves
           nothing about what saved the waiters.
           `--pressure off` is the control: the same steps with every buffer
           free, nothing parked, each request there within the bound of its
           send. `--plant withhold` never returns the credit and must fail
           (not for the refusals: without credit no turn is there to refuse).
           No retired UDP source tuple is used again.
  outlast  FREE = 0, for longer than `idle_timeout` (1 s; #185). With nothing
           free a TCP client sends its upload and ends its stream, its server
           the same, a UDP backend answers one session, and a client of
           another listener sends a request. zl4 can read none of it for 3.2 s,
           and nobody has been idle: once the credit returns every byte and
           both ends of stream must arrive, the reply must reach its client,
           and the request its backend from the source port the flow had. Beside
           them a TCP relay and a UDP session whose peers say nothing: they
           must end one `idle_timeout` after their last exchange, shortage or
           not, and so must the two UDP sessions after theirs, once the wait
           is over. `--pressure off` is the control.
  stuck    The same clock where the relay is itself the shortage: a TCP client
           sends to a server that reads nothing until the relay holds every
           buffer, and more bytes wait on both sides. It must end one
           `idle_timeout` after the last byte moved, counted apart from idle
           peers, give every buffer back, and a request that waited on another
           listener must then arrive. Without that end, nothing would.

  trickle  Reverse pressure from one TCP relay (#185). Its server reads
           nothing, and once the socket buffers between are full its client
           writes 32-byte messages, 2,000 a second. Each arrives alone and
           takes a buffer. With `recv_high` at an eighth of the arena the
           relay must stop short of taking all of it, and a request to a quiet
           listener must be answered as fast as before.

Every row names the rules it evaluated in `checks`, true only if held.
Exit status: 0 requirement met, 1 requirement violated with valid
preconditions, 2 invalid run (precondition or harness failure); `verdict` is
pass, fail or error accordingly.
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
import subprocess as sp
import sys
import struct
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'test' / 'wire'))
import worker_trace  # noqa: E402  strand: the refused enters' control

SO_TIMESTAMPNS = 35  # asm-generic/socket.h

ap = argparse.ArgumentParser()
ap.add_argument('binary')
ap.add_argument('scenario', choices=('credit', 'fair', 'zero', 'nopress', 'strand', 'outlast', 'stuck', 'trickle'))
ap.add_argument('--geometry', choices=('small', 'default'), default='small')
ap.add_argument('--free', type=int, default=None)
ap.add_argument('--paced', action='store_true')
ap.add_argument('--burst', choices=('live', 'stop'), default='live',
                help='stop: SIGSTOP the proxy while a burst is sent, so it arrives as one batch')
ap.add_argument('--first', choices=('short', 'long'), default='short')
ap.add_argument('--waiters', type=int, default=1, help='short listeners in fair or zero')
ap.add_argument('--stream', action='store_true', help='fair: the long listener gets a steady stream for the whole window')
ap.add_argument('--rate', type=float, default=1000, help='--stream periods per second')
ap.add_argument('--batch', type=int, default=1, help='--stream requests sent back to back each period')
ap.add_argument('--tick', default=None, help='worker tick (5s; strand 2s; outlast, stuck and trickle 100ms); long so a tick cannot be the recovery path')
ap.add_argument('--cause', choices=('none', 'retire', 'reset', 'reuse', 'refuse', 'refuse_long'), default='none', help='strand')
ap.add_argument('--pressure', choices=('on', 'off'), default='on', help='strand, outlast: off is the control')
ap.add_argument('--bound', type=float, default=250, help='strand: ms from the credit to the last waiter')
ap.add_argument('--refusal', choices=('all', 'submit'), default='all', help='strand refuse_long: which enters')
ap.add_argument('--refuse-ms', type=int, default=150, help='strand refuse_long: for how long')
ap.add_argument('--plant', choices=('withhold',), default=None, help='strand: a fault that must fail')
ap.add_argument('--window', type=float, default=1.1, help='seconds observed before relief')
ap.add_argument('--label', default='')
args = ap.parse_args()


def invalid(msg):
    print(json.dumps(dict(globals().get('row') or {}, scenario=args.scenario, label=args.label, invalid=str(msg),
                          verdict='error')))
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
large = args.geometry == 'default'
count = 8192 if large else 64
if args.free is None:
    args.free = {'credit': 7, 'fair': 3, 'nopress': count, 'strand': 3}.get(args.scenario, 0)
strand = args.scenario == 'strand'
idle = args.scenario in ('outlast', 'stuck', 'trickle')
if idle and (large or args.free or args.tick):
    invalid(f'{args.scenario}: small geometry, nothing free, its own tick')
args.tick = args.tick or ('2s' if strand else '100ms' if idle else '5s')
refuse_long = args.cause == 'refuse_long'
if strand and (large or not 0 < args.free < count // 8 or args.tick not in ('2s', '250ms')[:1 + refuse_long]):
    invalid('strand: small geometry, 0 < free < count/8, tick 2s (or, for refuse_long, 250ms)')
if not refuse_long and (args.refusal, args.refuse_ms) != ('all', 150) or args.refuse_ms <= 0 \
        or args.refusal == 'all' and args.refuse_ms > 300:
    invalid('--refusal and --refuse-ms are for refuse_long; all of them for 300 ms at most')
if not strand and (args.cause != 'none' or args.plant) or args.pressure != 'on' and not strand and args.scenario != 'outlast':
    invalid('--cause and --plant are for strand, --pressure for strand and outlast')
if args.plant and (args.pressure == 'off' or args.cause.startswith('refuse')):
    invalid('--plant withhold needs pressure and a turn that is not refused')
free = args.free
held_target = count - free
if args.scenario == 'zero' and free != 0:
    invalid('zero needs --free 0')
if args.scenario in ('credit', 'fair') and not 0 < free < count // 8:
    invalid('credit/fair test sub-threshold positive credit: 0 < free < count/8')
host = '127.0.0.1'
STATS = 28727
A_PORT = 27901
# strand's further listeners: the credit's holder, the session that expires,
# the pool's fillers and the relay that heads the queue.
A2_PORT, X_PORT, FILL_PORT, T_PORT = 27890, 27891, 27892, 27893
# outlast's further UDP listeners: a request that waits, a session left idle.
Y_PORT, Z_PORT = 27894, 27895


def cmd(line):
    return sp.check_output(line.split(), text=True).strip()


def udp(ip=host, timeout=2):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, 0))
    s.settimeout(timeout)
    return s


KEYS = ('bufs_held', 'buf_exhausted', 'udp_packets_up', 'udp_packets_down', 'udp_dropped',
        'io_errors', 'loop_iterations', 'cqes', 'sqes', 'cq_overflow', 'sq_full',
        'stale_gen', 'stale_free', 'bundle_desync')
STRAND_KEYS = KEYS + ('timeouts', 'conns_live', 'conns_accepted', 'conns_rejected', 'udp_sessions_active')


def metrics(keys=KEYS, new=()):
    """The series `keys`; of those in `new`, None for one a build lacks."""
    with socket.create_connection((host, STATS), 1) as s:
        s.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
        out = s.makefile('rb').read()
    fields = dict(re.findall(rb'^zl4_(\w+) (\d+)$', out, re.M))
    return {k: int(fields[k.encode()]) for k in keys} | {k: int(fields[k.encode()]) if k.encode() in fields else None for k in new}


def queued(port):
    """Receive-queue bytes and drops of the proxy's socket on `port`."""
    rows = [r.split() for r in Path('/proc/net/udp').read_text().splitlines()[1:]
            if r.split()[1].endswith(':%04X' % port)]
    assert len(rows) == 1, rows
    return int(rows[0][4].split(':')[1], 16), int(rows[0][-1])


# --- topology: lo for the quiet side, a private shaped veth for A's clients --
parent = os.open('/proc/self/ns/net', os.O_RDONLY)
os.unshare(os.CLONE_NEWNET)
child = os.open('/proc/self/ns/net', os.O_RDONLY)
os.setns(parent)
cmd('ip link set lo up')
cmd('ip link add slow type veth peer name peer')
cmd(f'ip link set peer netns /proc/{os.getpid()}/fd/{child}')
cmd('ip addr add 10.52.1.1/24 dev slow')
cmd('ip link set slow up')
os.setns(child)
cmd('ip addr add 10.52.1.2/24 dev peer')
cmd('ip link set peer up')
slow_flows = 144 if large else 1
slows = [udp('10.52.1.2') for _ in range(slow_flows)]
for s in slows:
    s.connect(('10.52.1.1', A_PORT))
os.setns(parent)
if strand:
    cmd('ip link add slow2 type veth peer name peer2')
    cmd(f'ip link set peer2 netns /proc/{os.getpid()}/fd/{child}')
    cmd('ip addr add 10.52.2.1/24 dev slow2')
    cmd('ip link set slow2 up')
    os.setns(child)
    cmd('ip addr add 10.52.2.2/24 dev peer2')
    cmd('ip link set peer2 up')
    slow2 = udp('10.52.2.2')
    slow2.connect(('10.52.2.1', A2_PORT))
    os.setns(parent)

# Listeners after A: the quiet ones (B, or the fair scenario's short ones and
# the long one), then a control port C that never competes.
bulk = args.scenario == 'zero' and args.waiters > 1
if bulk or strand:
    names = [f'B{i}' for i in range(3 if strand else args.waiters)]
    sizes = {n: 1 for n in names}
elif args.scenario == 'fair':
    names = [f'short{i}' for i in range(args.waiters)] + ['long']
    sizes = {n: (150 if n == 'long' else 6) for n in names}
else:
    names = ['B']
    sizes = {'B': 12}
names_all = names + ['C']
port = {n: A_PORT + 1 + i for i, n in enumerate(names_all)}
backend = {n: udp() for n in ['A'] + names_all}
client = {n: udp() for n in names_all}
for n in names_all:
    client[n].connect((host, port[n]))
by_backend = {backend[n]: n for n in names}
for n in names:
    backend[n].setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)

# A session that idled out after 1 s has rested by then, so its socket goes with
# it (#187): the scenarios that end sessions look for exactly that.
config = f'workers 1\naffinity off\nstats {host}:{STATS}\ntick {args.tick}\nudp_reuse_after 1s\n'
if not large:
    # strand: 16 is the smallest pool a worker takes; `reuse` fills it.
    pool = {'reuse': 16, 'refuse': 128, 'refuse_long': 128}.get(args.cause, 64)
    config += f'max_conns {pool}\nbuffers 64\nbuffer_size 4096\nsq_entries 128\n'
config += f'listen udp 0.0.0.0:{A_PORT} {{\n idle_timeout 0\n {"" if large else "sndbuf 1"}\n server {host}:{backend["A"].getsockname()[1]}\n}}\n'
for n in names_all:
    config += f'listen udp {host}:{port[n]} {{\n idle_timeout 0\n server {host}:{backend[n].getsockname()[1]}\n}}\n'

if strand:
    backend['A2'], backend['X'] = udp(), udp()
    os.setns(child)
    client['X'] = udp('10.52.1.2')   # behind the shaped link: its replies hold buffers
    os.setns(parent)
    client['X'].connect(('10.52.1.1', X_PORT))
    tsrv = socket.create_server((host, 0), backlog=128)
    tsrv.settimeout(2)
    config += 'drain_timeout 1s\n'
    config += f'listen udp 0.0.0.0:{A2_PORT} {{\n idle_timeout 0\n sndbuf 1\n server {host}:{backend["A2"].getsockname()[1]}\n}}\n'
    config += f'listen udp 0.0.0.0:{X_PORT} {{\n idle_timeout 1s\n sndbuf 1\n server {host}:{backend["X"].getsockname()[1]}\n}}\n'
    for tport, ends in ((FILL_PORT, '0'), (T_PORT, '1s' if args.cause == 'reuse' else '0')):
        config += f'listen tcp {host}:{tport} {{\n idle_timeout {ends}\n server {host}:{tsrv.getsockname()[1]}\n}}\n'

if idle:
    IDLE_MS, TICK_MS = 1000, 100
    tsrv = socket.create_server((host, 0))
    tsrv.settimeout(2)
    # A small send buffer, so that the server's silence reaches zl4; and for
    # trickle a relay that stays, and whose bytes would fill 8 buffers of 64.
    lines = {'outlast': f' idle_timeout {IDLE_MS}ms\n', 'stuck': f' idle_timeout {IDLE_MS}ms\n sndbuf 4096\n',
             'trickle': ' idle_timeout 0\n sndbuf 4096\n rcvbuf 16k\n recv_high 32k\n'}[args.scenario]
    config += (f'drain_timeout 1s\nlisten tcp {host}:{T_PORT} {{\n{lines} server {host}:{tsrv.getsockname()[1]}\n}}\n')
    for n, p in (('X', X_PORT), ('Y', Y_PORT), ('Z', Z_PORT)):
        backend[n], client[n] = udp(), udp()
        client[n].connect((host, p))
        config += f'listen udp {host}:{p} {{\n idle_timeout {IDLE_MS}ms\n server {host}:{backend[n].getsockname()[1]}\n}}\n'

row = dict(kernel=os.uname().release, boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
           driver_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
           binary=str(binary), sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
           version=sp.run([binary, '-V'], capture_output=True, text=True, check=True,
                          user=uid, group=gid, extra_groups=[]).stdout.strip(),
           scenario=args.scenario, geometry=args.geometry, count=count, free=free, tick=args.tick,
           paced=args.paced, burst=args.burst, first=args.first if args.scenario == 'fair' else None,
           waiters=args.waiters if args.scenario == 'fair' or bulk else None, stream=args.stream, rate=args.rate if args.stream else None, batch=args.batch if args.stream else None, window_s=args.window, label=args.label)
if strand:
    if refuse_long:
        row.update(refusal=args.refusal, refuse_ms=args.refuse_ms)
    row.update(cause=args.cause, pressure=args.pressure, bound_ms=args.bound, plant=args.plant,
               role='requirement' if args.pressure == 'on' and args.cause != 'none' else 'control')
if idle:
    row.update(pressure=args.pressure, idle_timeout_ms=IDLE_MS, role='requirement' if args.pressure == 'on' else 'control')
row['checks'] = {}
bad = []


def rule(name, ok, why):
    """Record rule `name` as evaluated; `why` is its violation if not ok. A
    rule evaluated more than once holds only if it held every time."""
    row['checks'][name] = row['checks'].get(name, True) and bool(ok)
    if not ok:
        bad.append(why)


# Times are CLOCK_REALTIME ms since `start_ns`: sends as the client made them,
# receipts as the backend's kernel stamped them (SO_TIMESTAMPNS), so harness
# scheduling does not inflate an age.
got = {n: {} for n in names}   # index -> receipt ms
sent_at = {n: {} for n in names}
peer = {}
start_ns = time.time_ns()
sent = 0   # A's replies


def rel(ns):
    return round((ns - start_ns) / 1e6, 3)


def drain(until, done=lambda: False):
    while not done() and time.monotonic() < until:
        ready = select.select(list(by_backend), [], [], max(0, min(.05, until - time.monotonic())))[0]
        for s in ready:
            n = by_backend[s]
            msg, anc, _, src = s.recvmsg(256, 64)
            stamp = [struct.unpack('qq', d[:16]) for lvl, typ, d in anc
                     if lvl == socket.SOL_SOCKET and typ == SO_TIMESTAMPNS]
            assert len(stamp) == 1, anc
            # Independent peer check: exact bytes, from the session's
            # upstream tuple, never twice.
            assert src == peer[n], (n, src, peer[n])
            j = int.from_bytes(msg[1:3], 'big')
            assert len(msg) == 3 and msg[0] == names.index(n) and j in sent_at[n], msg
            assert j not in got[n], ('duplicate', n, j)
            got[n][j] = rel(stamp[0][0] * 10**9 + stamp[0][1])


def send_one(n, j):
    sent_at[n][j] = rel(time.time_ns())
    client[n].send(bytes([names.index(n)]) + j.to_bytes(2, 'big'))


def press(dev, sock, dsts, target):
    """Shape `dev`, unless it is None and shaped already, and send replies
    from `sock` until zl4 holds `target` buffers."""
    global sent
    if dev:
        cmd(f'tc qdisc add dev {dev} root tbf rate 1kbit burst 1540 limit 262144')
    for turn in range(8):
        pending = metrics()['bufs_held']
        # What the last turn sent may still be coming in: no more for it.
        for _ in range(10 if turn else 0):
            if pending == target:
                break
            was = pending
            time.sleep(.03)
            pending = metrics()['bufs_held']
            if pending == was:
                break
        if pending == target:
            break
        if not 0 <= pending < target:
            invalid(f'held {pending} overshot target {target}')
        for _ in range(target - pending):
            sock.sendto(bytes([sent % 256]) * 1200, dsts[sent % len(dsts)])
            sent += 1
            if large and sent % len(dsts) == 0:
                time.sleep(.0008)
        time.sleep(.08 if large else .05)


socks = []       # TCP sockets to close before the stop


def reached(pred, timeout):
    """The last sample, and whether `pred` held of it in time."""
    deadline = time.monotonic() + timeout
    while True:
        m = metrics(STRAND_KEYS)
        if pred(m) or time.monotonic() > deadline:
            return m, bool(pred(m))
        time.sleep(.005)


def until(what, pred, timeout):
    m, ok = reached(pred, timeout)
    if not ok:
        invalid(f'{what}: {m}')
    return m


def relay(tport):
    c = socket.create_connection((host, tport), 2)
    far = tsrv.accept()[0]
    far.settimeout(2)
    socks.extend((c, far))
    return c, far


def echo(c, far, tag):
    c.sendall(tag)
    far.sendall(b're:' + far.recv(64))
    return c.recv(64) == b're:' + tag


def rest(s):
    """What a TCP peer still reads to its end: (bytes, how it ended)."""
    data = b''
    try:
        while True:
            b = s.recv(65536)
            if not b:
                return data, 'eof'
            data += b
    except socket.timeout:
        return data, 'open'
    except ConnectionResetError:
        return data, 'reset'


def run_strand():
    """The `strand` scenario, from sessions opened to its rules."""
    cause, pressed = args.cause, args.pressure == 'on'
    tick_s = {'2s': 2.0, '250ms': .25}[args.tick]
    crowd = {'refuse': 64, 'refuse_long': 72}.get(cause, 0)
    taken = []       # when the server took each of them
    w = row['witness'] = {}

    def next_tick():
        # Idle, or with every buffer held, only the tick turns the loop.
        laps = metrics()['loop_iterations']
        until('no tick', lambda m: m['loop_iterations'] > laps, 1.5 * tick_s)

    def park(what, n, act):
        """`act` makes `n` receives due; with nothing free each parks."""
        was = metrics()['buf_exhausted']
        act()
        if pressed:
            until(f'{what} did not park', lambda m: m['buf_exhausted'] == was + n, 1)
        w.setdefault('parked', []).append(what)

    try:
        # --- the head's owner, opened while buffers are plenty ---------------
        backend['A2'].settimeout(2)
        slow2.send(b'start')
        frame, a2 = backend['A2'].recvfrom(128)
        assert frame == b'start'
        backend['A2'].sendto(b'hello', a2)
        assert slow2.recv(128) == b'hello'
        next_tick()   # the head expires at the second tick after this, not before
        head = far = None
        fillers = []
        if cause == 'retire':
            client['X'].send(b'start')
            frame, x_peer = backend['X'].recvfrom(128)
            assert frame == b'start'
        elif cause == 'reset':
            head, far = relay(T_PORT)
            assert echo(head, far, b'T1')
        elif cause == 'reuse':
            fillers = [relay(FILL_PORT) for _ in range(pool - 1)]
        opened = metrics(STRAND_KEYS)
        # --- every buffer held, the head parked, B0-B2 parked behind it -------
        if pressed:
            # A2 first, with buffers to spare: only then can a build that
            # gives no turn below the bulk wake (before #183) get here too.
            press('slow2', backend['A2'], [a2], free)
            press('slow', backend['A'], a_dst, count - (cause == 'retire'))
            if cause == 'retire':
                press(None, backend['X'], [x_peer], count)
            if metrics()['bufs_held'] != count:
                invalid(f'pressure precondition: {metrics()}')
            # Of the sessions with replies pending only the last one's receive
            # saw the ring empty, and nothing has been free since. It is A's,
            # the one waiter ahead of the head, or for `retire` X's, the head
            # itself. It may have parked more than once while the last buffers
            # filled.
            w['idle_parks'] = metrics()['buf_exhausted'] - opened['buf_exhausted']
            if not w['idle_parks']:
                invalid('the return receive that took the last buffer did not park')
        if cause == 'retire':
            if not pressed:
                backend['X'].sendto(b'held', x_peer)
        elif cause == 'reset':
            park('relay T client receive', 1, lambda: head.sendall(b'u'))
            park('relay T server receive', 1, lambda: far.sendall(b'd'))
        elif cause == 'reuse':
            def take_last():
                nonlocal head, far
                head, far = relay(T_PORT)
            next_tick()   # the head expires at the tick after this
            park('relay T both receives', 2, take_last)
            m = until('pool not full', lambda m: m['conns_live'] == pool, 1)
            extra = socket.create_connection((host, FILL_PORT), 2)
            opened['conns_rejected'] = until('the pool took one more than its size',
                                             lambda n: n['conns_rejected'] == m['conns_rejected'] + 1, 1)['conns_rejected']
            extra.close()
        for n in reversed(names) if crowd else names:
            park(f'listener {n}', 1, lambda: send_one(n, 0))
            if not pressed:
                drain(time.monotonic() + args.bound / 1000, lambda: got[n])
        client_sends = sum(len(v) for v in sent_at.values())
        if pressed:
            w['backlog'] = {n: queued(port[n]) for n in names}
            if any(not b or d for b, d in w['backlog'].values()):
                invalid(f'a waiter has no request waiting, or lost one: {w["backlog"]}')
        # --- what happens to the head -------------------------------------------
        tracer = None
        if cause in ('retire', 'reuse'):
            now = metrics(STRAND_KEYS)
            if now['timeouts'] != opened['timeouts']:
                invalid('the head expired before the others had parked')
            until('the head did not expire', lambda m: m['timeouts'] == opened['timeouts'] + 1, 2.5 * tick_s)
        if cause == 'retire':
            # The worker counts the timeout first, and a scrape can fall between.
            until('the expired session is still counted',
                  lambda m: m['udp_sessions_active'] == opened['udp_sessions_active'] - 1, .5)
        elif cause == 'reset':
            if not pressed:
                assert (far.recv(64), head.recv(64)) == (b'u', b'd')
            head.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
            head.close()
            if pressed:
                next_tick()
                w['relay_open_after_reset'] = metrics(STRAND_KEYS)['conns_live']
                if w['relay_open_after_reset'] != 1:
                    invalid('zl4 saw the reset before it had a buffer to learn it with')
        elif cause == 'reuse':
            until('the expired relay kept its slot', lambda m: m['conns_live'] == pool - 1, .5)

            def take():
                nonlocal head2
                head2 = socket.create_connection((host, T_PORT), 2)
                head2.sendall(b't')
            head2 = None
            park('relay T2 both receives, in the slot T left', 2, take)
            far2 = tsrv.accept()[0]
            far2.settimeout(args.bound / 1000)
            socks.extend((head2, far2))
            m = metrics(STRAND_KEYS)
            if m['conns_live'] != pool or m['conns_rejected'] != opened['conns_rejected']:
                invalid(f'the slot was not taken again: {m}')
        elif cause in ('refuse', 'refuse_long'):
            if pressed:
                next_tick()
                (tid,) = worker_trace.worker_tids(row['pid'], 1)
                tracer = worker_trace.WorkerTracer(tid).attach()
                tracer.hold('entry')

            def serve():
                while len(taken) < crowd:
                    try:
                        socks.append(tsrv.accept()[0])
                    except OSError:   # closed at the end, or nothing for 2 s
                        return
                    taken.append(rel(time.time_ns()))

            threading.Thread(target=serve, daemon=True).start()
            crowd_ms = rel(time.time_ns())
            socks.extend(socket.create_connection((host, T_PORT), 2) for _ in range(crowd))
        else:
            next_tick()
        # --- the credit, and nothing else ------------------------------------------
        early = {n: len(got[n]) for n in names}
        if pressed and any(early.values()):
            invalid(f'progress with nothing free: {early}')
        credit_ms = rel(time.time_ns())
        if pressed and not args.plant:
            cmd('tc qdisc del dev slow2 root')
        if tracer:
            def spent_ns():
                return int(Path(f'/proc/{p.pid}/task/{tid}/schedstat').read_text().split()[0])

            tracer.refuse_next = 5 if cause == 'refuse' else None
            tracer.mode = 'refuse_submit' if args.refusal == 'submit' else 'refuse_all'
            tracer.release()
            deadline = time.monotonic() + 1
            if refuse_long:
                # From the first one refused: the lap that takes the
                # connections is a long one, traced.
                while not tracer.refused['enter'] and time.monotonic() < deadline:
                    time.sleep(.0005)
                began, enters, cpu = time.monotonic(), tracer.enters, spent_ns()
                time.sleep(args.refuse_ms / 1000)
                enters, cpu = tracer.enters - enters, spent_ns() - cpu
                lasted = (time.monotonic() - began) * 1000
                w['refusal'] = dict(ms=round(lasted, 1), enters=enters, cpu_ms=round(cpu / 1e6, 3))
                # Seating the connections comes on top: 150 enters, 8 ms.
                rule('strand.refusal_does_not_spin', enters <= 2 * lasted + 150 and cpu / 1e6 <= .05 * lasted + 8,
                     f'the worker entered the ring {enters} times and ran {cpu / 1e6} ms in a refusal of {lasted} ms')
                if args.refusal == 'all':
                    if any(got[n] for n in names) or select.select(list(by_backend), [], [], 0)[0]:
                        invalid('a request was submitted while the enters were refused')
                    credit_ms = rel(time.time_ns())
                tracer.mode = 'pass'
            else:
                while tracer.refused['enter'] < 5 and time.monotonic() < deadline:
                    time.sleep(.0005)
                credit_ms = rel(time.time_ns())
            tracer.detach()
            w['refused_enters'] = tracer.refused['enter']
            w['sq_full'] = metrics()['sq_full']
            if not w['refused_enters'] or not w['sq_full']:
                invalid(f'the ring refused nothing: {w}')
        drain(time.monotonic() + args.bound / 1000 + .05, lambda: all(got[n] for n in names))
        after = metrics(STRAND_KEYS)
        row['ages_ms'] = {n: round(got[n][0] - (credit_ms if pressed else sent_at[n][0]), 3) if got[n] else None
                          for n in names}
        for n in names:
            age = row['ages_ms'][n]
            rule(f'strand.{n}_served_within_bound', age is not None and age <= args.bound,
                 f'{n}: {age} ms after {"the credit returned" if pressed else "its send"}, bound {args.bound}')
        if tracer:
            order = sorted((n for n in names if got[n]), key=lambda n: got[n][0])
            rule('strand.served_in_parking_order', order == names[::-1], f'served {order}, parked {names[::-1]}')
        if refuse_long:
            since = credit_ms if pressed else crowd_ms
            while len(taken) < crowd and rel(time.time_ns()) <= since + args.bound:
                time.sleep(.002)
            row['connections'] = dict(offered=crowd, served=len(taken), last_ms=round(max(taken, default=0) - since, 3))
            in_time = len(taken)
            while len(taken) < crowd and rel(time.time_ns()) <= since + args.bound + 1000:   # late, or never
                time.sleep(.002)
            rule('strand.connections_all_served', len(taken) == crowd, f'{len(taken)} of {crowd}, {in_time} within the bound')
            rule('strand.connections_served_within_bound', in_time == crowd and max(taken) - since <= args.bound,
                 f'{row["connections"]}, bound {args.bound}')
        if tracer and bad:
            drain(time.monotonic() + tick_s + .1, lambda: all(got[n] for n in names))
            # When a waiter past the bound came after all.
            row['ages_by_next_tick_ms'] = {n: round(got[n][0] - credit_ms, 3) if got[n] else None for n in names}
        w['held_after'] = after['bufs_held']
        if pressed and not args.plant and after['bufs_held'] != held_target:
            invalid(f'A\'s pressure changed: held {after["bufs_held"]}, not {held_target}')
        rule('strand.no_request_sent_again', sum(len(v) for v in sent_at.values()) == client_sends == len(names), 'a client sent again')
        # --- the retired receive delivers nothing, its successor works -----------------
        if cause == 'retire':
            if pressed:
                # Its replies are still in flight, so its socket is still
                # there (#187). What reaches it stays unread.
                backend['X'].sendto(b'late', x_peer)
                waits = queued(x_peer[1])
                rule('strand.retired_session_reads_nothing', waits and waits[0] > 0, f'the late reply was read: {waits}')
            else:
                rule('strand.retired_session_socket_closed', udp_closes(x_peer[1], tick_s + .5), 'the expired session still has its socket')
                heard = select.select([client['X']], [], [], .1)[0] and client['X'].recv(64)
                rule('strand.control_reply_relayed', heard == b'held', f'control: the reply was {heard}, not relayed')
        elif cause == 'reset' and not args.plant:
            m, ended = reached(lambda m: m['conns_live'] == 0, 1)
            data, how = rest(far)
            rule('strand.reset_relay_ends', ended and how in ('eof', 'reset') and data in (b'', b'u'),
                 f'{m["conns_live"]} relays live after the reset; its server read {data} {how}')
        elif cause == 'reuse' and not args.plant:
            data, how = rest(far)
            rule('strand.retired_receive_delivers_nothing', (data, how) == (b'', 'eof'),
                 f'the expired relay\'s server read {data} {how}')
            try:
                first = far2.recv(64)
            except socket.timeout:
                first = None
            rule('strand.reused_slot_served', first == b't', f'the relay in the reused slot forwarded {first}')
            rule('strand.pool_was_full', all(echo(c, f, b'fill%d' % i) for i, (c, f) in enumerate(fillers)) if not pressed
                 else metrics(STRAND_KEYS)['conns_live'] == pool, 'a filler relay ended: the slot need not be the retired one')
        # --- relief ---------------------------------------------------------------------
        if pressed:
            cmd('tc qdisc del dev slow root')
            if args.plant:
                cmd('tc qdisc del dev slow2 root')
        drain(time.monotonic() + 1, lambda: all(got[n] for n in names))
        rule('strand.all_arrive_after_relief', all(got[n] for n in names), f'after relief: {got}')
        if fillers and pressed:
            rule('strand.fillers_still_relay', all(echo(c, f, b'fill%d' % i) for i, (c, f) in enumerate(fillers)),
                 'a filler relay does not echo after relief')
        final = until('buffers still held after relief', lambda m: m['bufs_held'] == 0, 3)
        if cause == 'retire' and pressed:
            # What X's backend sent before the session expired, and no more.
            told = []
            while select.select([client['X']], [], [], .2)[0]:
                told.append(client['X'].recv(4096))
            w['retired_session_relayed'] = len(told)
            rule('strand.retired_receive_delivers_nothing', told and all(len(x) == 1200 for x in told),
                 f'the expired session relayed {[len(x) for x in told]} bytes')
            # The late reply started its port's rest: 1 s, and up to a tick.
            rule('strand.retired_session_socket_closed', udp_closes(x_peer[1], 1.5 + tick_s), 'the expired session still has its socket')
        w['parks'] = final['buf_exhausted'] - opened['buf_exhausted']
        if not pressed:
            rule('strand.control_nothing_parked', w['parks'] == 0 and final['sq_full'] == 0, f'control parked: {w}')
        row['final'] = final
        rule('no_unexpected_counters', not any(final[k] for k in (
            'udp_dropped', 'io_errors', 'cq_overflow', 'stale_gen', 'stale_free', 'bundle_desync')
            + (() if tracer else ('sq_full',))), f'unexpected counters {final}')
    finally:
        for s in socks:
            s.close()


IDLE_KEYS = ('local_waits', 'local_wait_closed')


def on_time(age_ms, early=0):
    """Whether something ended one idle_timeout after its last activity: the
    timer wheel looks at most two ticks late, and one more is the guest's."""
    return age_ms is not None and IDLE_MS - early <= age_ms <= IDLE_MS + 3 * TICK_MS


def not_early(age_ms, early=0):
    """`on_time`, but for how late: whether it ended at all is another rule's."""
    return age_ms is None or age_ms >= IDLE_MS - early


def udp_open(port_no):
    """Whether a UDP socket in this namespace is bound to `port_no`."""
    return any(r.split()[1].endswith(':%04X' % port_no) for r in Path('/proc/net/udp').read_text().splitlines()[1:])


def udp_closes(port_no, timeout):
    """Whether the last socket bound to `port_no` goes within `timeout` s."""
    end = time.monotonic() + timeout
    while udp_open(port_no) and time.monotonic() < end:
        time.sleep(.01)
    return not udp_open(port_no)


def unread(local_port, peer_port):
    """Bytes the proxy's TCP socket local_port -> peer_port has yet to read."""
    for r in Path('/proc/net/tcp').read_text().splitlines()[1:]:
        f = r.split()
        if f[1].endswith(':%04X' % local_port) and f[2].endswith(':%04X' % peer_port):
            return int(f[4].split(':')[1], 16)
    return None


def far_port(far):
    """The proxy's own port on the connection its server accepted as `far`."""
    return far.getpeername()[1]


def run_outlast():
    """The `outlast` scenario, from sessions opened to its rules."""
    pressed = args.pressure == 'on'
    w = row['witness'] = {}
    before = metrics(STRAND_KEYS, IDLE_KEYS)
    up = b''.join(b'up%06d' % i for i in range(5000))
    down = b''.join(b'down%06d' % i for i in range(5000))
    flow, last, ended, got = {}, {}, {}, {}
    for n in ('X', 'Y', 'Z'):
        client[n].send(b'open')
        backend[n].settimeout(2)
        msg, flow[n] = backend[n].recvfrom(64)
        assert msg == b'open'
    last['udp'] = time.monotonic()
    head, far = relay(T_PORT)
    if pressed:
        press('slow', backend['A'], a_dst, count)
        if metrics()['bufs_held'] != count:
            invalid(f'pressure precondition: {metrics()}')
    # Opened with nothing free, its receives wait for buffers from the start.
    silent, _ = relay(T_PORT)
    last['tcp'] = time.monotonic()
    head.sendall(up)
    head.shutdown(socket.SHUT_WR)
    far.sendall(down)
    far.shutdown(socket.SHUT_WR)
    backend['X'].sendto(b'reply', flow['X'])
    client['Y'].send(b'request')
    asked = time.monotonic()
    if pressed:
        time.sleep(.05)
        w['unread'] = dict(client=unread(T_PORT, head.getsockname()[1]), server=unread(far_port(far), tsrv.getsockname()[1]),
                           reply=queued(flow['X'][1])[0], request=queued(Y_PORT)[0])
        if not all(w['unread'].values()):
            invalid(f'something was read with nothing free: {w["unread"]}')
        if asked - last['udp'] > .9 * IDLE_MS / 1000:
            invalid(f'the pressure took {asked - last["udp"]} s: the sessions were idle before anything waited')
    # --- the wait, with an eye on the two that are really idle ---------------
    silent.setblocking(False)

    def finish(name, s):
        got[name] = rest(s)
    readers = [threading.Thread(target=finish, args=a, daemon=True) for a in (('up', far), ('down', head))]
    far.settimeout(6)
    head.settimeout(6)
    for t in readers:
        t.start()
    while time.monotonic() < asked + 3.2:
        if 'tcp' not in ended and select.select([silent], [], [], 0)[0]:
            ended['tcp'] = time.monotonic()
            assert silent.recv(64) == b''
        if 'udp' not in ended and not udp_open(flow['Z'][1]):
            ended['udp'] = time.monotonic()
        time.sleep(.005)
    m = metrics(STRAND_KEYS, IDLE_KEYS)
    w['during'] = {k: (m[k] - before[k]) if m[k] is not None else None for k in ('timeouts', *IDLE_KEYS)}
    w['still_open'] = {n: udp_open(flow[n][1]) for n in ('X', 'Y', 'Z')}
    # --- the credit ------------------------------------------------------------
    if pressed:
        cmd('tc qdisc del dev slow root')
    credit = time.monotonic()
    heard = {}
    for n, s, want in (('X', client['X'], b'reply'), ('Y', backend['Y'], b'request')):
        s.settimeout(2)
        try:
            msg, src = s.recvfrom(64)
            heard[n] = dict(exact=msg == want, same_flow=src == (flow['Y'] if n == 'Y' else (host, X_PORT)),
                            after_ms=round((time.monotonic() - credit) * 1000, 3))
        except socket.timeout:
            heard[n] = None
    for t in readers:
        t.join(7)
    w['heard'] = heard
    w['stream'] = {n: dict(bytes=len(d), ended=how) for n, (d, how) in got.items()}
    rule('outlast.upload_exact_to_its_end', got.get('up') == (up, 'eof'), f'the server read {w["stream"].get("up")} of {len(up)}')
    rule('outlast.download_exact_to_its_end', got.get('down') == (down, 'eof'),
         f'the client read {w["stream"].get("down")} of {len(down)}')
    rule('outlast.reply_delivered', heard['X'] and heard['X']['exact'], f'the reply that waited: {heard["X"]}')
    rule('outlast.request_on_its_own_flow', heard['Y'] and heard['Y']['exact'] and heard['Y']['same_flow'],
         f'the request that waited: {heard["Y"]}')
    row['idle_end_ms'] = {k: round((ended[k] - last[k]) * 1000, 1) if k in ended else None for k in ('tcp', 'udp')}
    for k, age in row['idle_end_ms'].items():
        rule(f'outlast.idle_{k}_ends_no_earlier', not_early(age, 15), f'the silent {k} flow ended after {age} ms, idle_timeout {IDLE_MS}')
        rule(f'outlast.idle_{k}_ends_on_time', on_time(age, 15), f'the silent {k} flow ended after {age} ms, idle_timeout {IDLE_MS}')
    # The two UDP sessions had their datagram now: a whole idle_timeout more.
    # With the credit off they had it 3.2 s ago.
    if pressed and all(w['still_open'][n] for n in 'XY') and all(heard.values()):
        began = credit + max(h['after_ms'] for h in heard.values()) / 1000
        while any(udp_open(flow[n][1]) for n in 'XY') and time.monotonic() < began + 3:
            time.sleep(.005)
        age = row['idle_end_ms']['waiters'] = round((time.monotonic() - began) * 1000, 1)
        rule('outlast.waiters_idle_out_no_earlier', not_early(age, 15), f'{age} ms after what waited, idle_timeout {IDLE_MS}')
        rule('outlast.waiters_idle_out_on_time_afterwards', on_time(age, 15), f'{age} ms after what waited, idle_timeout {IDLE_MS}')
    final = metrics(STRAND_KEYS, IDLE_KEYS)
    moved = {k: (final[k] - before[k]) if final[k] is not None else None for k in ('timeouts', *IDLE_KEYS)}
    # Four flows went silent, two of them after the wait. Three were kept
    # meanwhile, each once an idle_timeout.
    rule('outlast.counted_apart', moved['timeouts'] == 4 and moved['local_wait_closed'] == 0 and
         (moved['local_waits'] or 0) >= (6 if pressed else 0) and (pressed or moved['local_waits'] == 0), f'counted {moved}')
    row['final'] = final
    rule('no_unexpected_counters', not any(final[k] for k in ('bufs_held', 'udp_dropped', 'io_errors', 'cq_overflow', 'sq_full',
                                                              'stale_gen', 'stale_free', 'bundle_desync')), f'counters {final}')


def run_stuck():
    """The `stuck` scenario, from the relay opened to its rules."""
    w = row['witness'] = {}
    before = metrics(STRAND_KEYS, IDLE_KEYS)
    head, far = relay(T_PORT)
    head.setblocking(False)
    pushed, full, still = 0, None, 0
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        try:
            pushed += head.send(b'p' * 65536)
            moved, still = time.monotonic(), 0
        except BlockingIOError:
            # Every buffer held once is not yet every buffer stuck: the kernel
            # may take more, and give one back for the request below.
            still = still + 1 if metrics()['bufs_held'] == count else 0
            if still == 20:
                full = moved
                break
            time.sleep(.005)
    if not full:
        invalid(f'the relay holds {metrics()["bufs_held"]} buffers after {pushed} bytes')
    far.sendall(b'd' * 1000)
    client['Y'].send(b'open')   # its listener finds nothing free
    backend['Y'].settimeout(3)
    try:
        request = backend['Y'].recvfrom(64)[0]
    except socket.timeout:
        request = None
    age = round((time.monotonic() - full) * 1000, 1)
    row['idle_end_ms'] = dict(tcp=age)
    w['pushed'] = pushed
    # The last byte zl4 moved came before the client could push no more.
    rule('stuck.ends_no_earlier', not_early(age, 150), f'after {age} ms')
    rule('stuck.ends_on_time', request is not None and on_time(age, 150), f'a request waiting on it arrived after {age} ms')
    rule('stuck.request_served_after', request == b'open', f'the request that waited: {request}')
    final, back = reached(lambda m: m['bufs_held'] == 0 and m['conns_live'] == 0, 1)
    rule('stuck.buffers_back', back, f'held {final["bufs_held"]}, relays {final["conns_live"]}')
    # Both streams are cut short: neither peer may read a clean end.
    head.settimeout(2)
    for n, s in (('client', head), ('server', far)):
        data, how = rest(s)
        w[n] = dict(bytes=len(data), ended=how)
        rule(f'stuck.{n}_sees_a_reset', how == 'reset', f'after {len(data)} bytes: {how}')
    final = metrics(STRAND_KEYS, IDLE_KEYS)
    moved = {k: (final[k] - before[k]) if final[k] is not None else None for k in ('timeouts', *IDLE_KEYS)}
    rule('stuck.counted_apart', moved == dict(timeouts=0, local_waits=0, local_wait_closed=1), f'counted {moved}')
    row['final'] = final
    rule('no_unexpected_counters', not any(final[k] for k in ('udp_dropped', 'io_errors', 'cq_overflow', 'sq_full',
                                                              'stale_gen', 'stale_free', 'bundle_desync')), f'counters {final}')


def run_trickle():
    """The `trickle` scenario, from the relay opened to its rules."""
    w = row['witness'] = {}
    client['Y'].settimeout(1)
    backend['Y'].settimeout(1)

    def ask():
        """How long a request to the quiet listener takes to arrive, or None."""
        began = time.monotonic()
        client['Y'].send(b'quiet')
        try:
            assert backend['Y'].recvfrom(64)[0] == b'quiet'
        except socket.timeout:
            return None
        return round((time.monotonic() - began) * 1000, 3)
    w['before_ms'] = ask()
    head, far = relay(T_PORT)
    head.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    head.setblocking(False)
    deadline = time.monotonic() + 3
    while not metrics()['bufs_held']:      # the buffers between first
        if time.monotonic() > deadline:
            invalid('the relay never waited for its server')
        try:
            head.send(b'f' * 8192)
        except BlockingIOError:
            pass
        time.sleep(.001)
    w['held_at_first'] = metrics()['bufs_held']
    wrote, refused, due = 0, 0, time.monotonic()
    held, ages = [], []
    for n in range(4000):
        try:
            wrote += head.send(b'm' * 32)
        except BlockingIOError:
            refused += 1
        due += .0005
        time.sleep(max(0, due - time.monotonic()))
        if n % 400 == 399:
            held.append(metrics()['bufs_held'])
            ages.append(ask())
    w.update(wrote=wrote, refused=refused, held=held, quiet_ms=ages)
    # A buffer for each 32-byte message, or most: a pace that let them gather
    # would press nothing.
    if wrote < 2000 * 32 and not refused:
        invalid(f'the client wrote only {wrote} bytes')
    rule('trickle.arena_not_taken', max(held) < count, f'one relay held {max(held)} of {count} buffers')
    rule('trickle.quiet_listener_served', all(a is not None and a <= args.bound for a in ages), f'requests took {ages} ms, bound {args.bound}')
    final = metrics(STRAND_KEYS, IDLE_KEYS)
    row['final'] = final
    rule('no_unexpected_counters', not any(final[k] for k in ('udp_dropped', 'io_errors', 'cq_overflow', 'sq_full',
                                                              'stale_gen', 'stale_free', 'bundle_desync')), f'counters {final}')


with tempfile.TemporaryDirectory() as root:
    cfg, log = Path(root) / 'cfg', Path(root) / 'log'
    cfg.write_text(config)
    os.chown(root, uid, gid)
    os.chown(cfg, uid, gid)
    with log.open('w') as out:
        p = sp.Popen([binary, '-c', cfg], stdout=out, stderr=out, user=uid, group=gid, extra_groups=[])
    status = 2
    try:
        deadline = time.monotonic() + 6
        while '1/1 workers running' not in log.read_text():
            if p.poll() is not None or time.monotonic() > deadline:
                invalid('proxy did not start: ' + log.read_text()[:800])
            time.sleep(.005)
        # Open every session first: A's (one per slow flow), each quiet
        # listener's and C's. Sessions are opened while buffers are plenty.
        for n in names_all:
            client[n].send(b'start')
            frame, peer[n] = backend[n].recvfrom(128)
            assert frame == b'start'
        a_dst = []
        for s in slows:
            s.send(b'start')
            frame, dst = backend['A'].recvfrom(128)
            assert frame == b'start'
            a_dst.append(dst)
        assert len(set(a_dst)) == len(slows)
        backend['A'].sendto(b'hello', a_dst[0])
        assert slows[0].recv(128) == b'hello'

        if strand or idle:
            row['pid'] = p.pid
            {'strand': run_strand, 'outlast': run_outlast, 'stuck': run_stuck, 'trickle': run_trickle}[args.scenario]()
            row['violations'] = bad
            status = 1 if bad else 0
            raise StopIteration

        # --- pressure: A's replies queue behind a 1 kbit/s link ------------
        if args.scenario != 'nopress':
            press('slow', backend['A'], a_dst, held_target)
        before = metrics()
        if before['bufs_held'] != (held_target if args.scenario != 'nopress' else 0):
            invalid(f'pressure precondition: held {before["bufs_held"]} != {held_target}')

        # --- offered work ---------------------------------------------------
        start_ns = time.time_ns()
        start = time.monotonic()

        def send_all(n, stop=True):
            stopped = stop and args.burst == 'stop' and not args.paced
            if stopped:
                p.send_signal(signal.SIGSTOP)
                assert os.WIFSTOPPED(os.waitpid(p.pid, os.WUNTRACED)[1])
            for j in range(sizes[n]):
                send_one(n, j)
                if args.paced:
                    time.sleep(.003)
            if stopped:
                p.send_signal(signal.SIGCONT)

        streaming = threading.Event()

        def stream():
            # A busy listener that never runs dry: one request per period for
            # the whole window, paced by the clock, not by the proxy.
            period = 1 / args.rate
            j, due = 0, time.monotonic()
            while streaming.is_set() and j + args.batch < 65535:
                for _ in range(args.batch):
                    send_one('long', j)
                    j += 1
                due += period
                time.sleep(max(0, due - time.monotonic()))

        streamer = threading.Thread(target=stream, daemon=True)
        if args.scenario == 'fair' and args.stream:
            shorts = [n for n in names if n != 'long']
            streaming.set()
            if args.first == 'long':
                streamer.start()
                drain(time.monotonic() + .1)
                for n in shorts:
                    send_all(n)
            else:
                # Every short queue is on its socket before the stream begins.
                p.send_signal(signal.SIGSTOP)
                assert os.WIFSTOPPED(os.waitpid(p.pid, os.WUNTRACED)[1])
                for n in shorts:
                    send_all(n, stop=False)
                streamer.start()
                time.sleep(.005)
                p.send_signal(signal.SIGCONT)
        elif args.scenario == 'fair':
            order = list(names) if args.first == 'short' else ['long'] + [n for n in names if n != 'long']
            for n in order:
                send_all(n)
                # Let this one consume the free credit and park before the
                # next one sends, so the parking order is the one asked for.
                drain(time.monotonic() + .08, lambda: len(got[n]) >= min(free, sizes[n]))
                # Whether it still waited when the next one sent: with turns a
                # short queue may finish first, and then it never competed.
                row.setdefault('waiting_at_handoff', {})[n] = queued(port[n])[0] > 0
        elif bulk:
            if args.burst != 'stop' or args.paced:
                invalid('many-waiter zero requires --burst stop without pacing')
            p.send_signal(signal.SIGSTOP)
            assert os.WIFSTOPPED(os.waitpid(p.pid, os.WUNTRACED)[1])
            for n in names:
                send_one(n, 0)
            p.send_signal(signal.SIGCONT)
        else:
            send_all('B')
        if args.stream:
            drain(start + args.window)
            streaming.clear()
            streamer.join()
            sizes['long'] = len(sent_at['long'])
        drain(start + args.window, lambda: all(len(got[n]) == sizes[n] for n in names))
        # Control: an unrelated listener still answers within the window.
        client['C'].send(b'control')
        # At zero credit C cannot be served either; do not wait long for it.
        backend['C'].settimeout(2 if free else .3)
        try:
            ctl = backend['C'].recv(128) == b'control'
        except socket.timeout:
            ctl = False
        drain(start + args.window)
        at_ms = rel(time.time_ns())
        after = metrics()
        backlog = {n: queued(port[n]) for n in names}
        a_received = 0
        slows[0].setblocking(False)
        row.update(before_held=before['bufs_held'], after_held=after['bufs_held'], at_ms=at_ms, control=ctl,
                   pressure_sent=sent, backlog=backlog,
                   delta={k: after[k] - before[k] for k in KEYS})
        pre = {n: dict(got[n]) for n in names}
        row['before_relief'] = {n: len(pre[n]) for n in names}
        row['complete_ms'] = {n: (max(pre[n].values()) if len(pre[n]) == sizes[n] else None) for n in names}
        # Oldest eligible age: for each request, receipt minus send, or the
        # whole window for one still waiting at relief.
        def age(n):
            return max(pre[n].get(j, at_ms) - t for j, t in sent_at[n].items())
        row['oldest_eligible_age_ms'] = round(max(age(n) for n in names), 3)
        row['oldest_age_ms_by_listener'] = {n: round(age(n), 3) for n in names}
        row['offered'] = {n: len(sent_at[n]) for n in names}
        row['aggregate_before_relief'] = sum(len(pre[n]) for n in names)

        # --- relief: remove A's pressure, send nothing more to the quiet side
        if bulk:
            # C is the additional blocked control sent just above.
            if row['delta']['buf_exhausted'] < len(names) + 1 or any(not b for b, _ in backlog.values()):
                invalid(f'not all listeners parked: {row["delta"]} {backlog}')
            row['relief_start_ms'] = rel(time.time_ns())
        if args.scenario != 'nopress':
            cmd('tc qdisc del dev slow root')
        drain(time.monotonic() + 3, lambda: all(len(got[n]) == sizes[n] for n in names))
        if bulk:
            row['recovery_ms'] = {n: round(got[n][0] - row['relief_start_ms'], 3) if got[n] else None
                                  for n in names}
        row['after_relief'] = {n: len(got[n]) for n in names}
        final = metrics()
        row['final'] = {k: final[k] for k in ('bufs_held', 'udp_dropped', 'io_errors', 'sq_full', 'cq_overflow',
                                              'stale_gen', 'stale_free', 'bundle_desync')}

        # --- verdict ---------------------------------------------------------
        if free > 0:
            rule('control_port_answers', ctl, 'control port did not answer')
        if args.scenario != 'nopress' and after['bufs_held'] != held_target:
            invalid(f'pressure changed during the window: held {after["bufs_held"]}')
        if any(v[1] for n, v in backlog.items() if n != 'long'):
            invalid(f'socket drops on a quiet listener: {backlog}')
        # The busy listener's own socket overflows only if the proxy stopped
        # reading it: with free buffers, that is the stall itself.
        long_drops = backlog['long'][1] if 'long' in backlog else 0
        rule('no_long_overflow', not long_drops,
             f'long: {long_drops} requests overflowed its socket while {free} buffers were free')
        rule('no_unexpected_counters', not any(row['final'][k] for k in ('udp_dropped', 'io_errors', 'sq_full', 'cq_overflow', 'stale_gen',
                                          'stale_free', 'bundle_desync')),
             f'unexpected counters {row["final"]}')
        rule('all_arrive_after_relief',
             all(len(got[n]) == sizes[n] - (long_drops if n == 'long' else 0) for n in names),
             'not every request arrived after relief (no recovery)')
        if args.scenario in ('credit', 'fair', 'nopress'):
            for n in names:
                if args.scenario == 'fair' and n == 'long':
                    continue
                rule(f'{n}_complete_before_relief', len(pre[n]) == sizes[n],
                     f'{n}: {len(pre[n])}/{sizes[n]} before relief with {free} free buffers')
        if args.scenario == 'zero':
            if bulk:
                rule('recovered_within_1s', all(t is not None and 0 <= t <= 1000 for t in row['recovery_ms'].values()),
                     'not every queued listener recovered within 1 s of starting relief')
            rule('no_progress_at_zero_credit', not row['aggregate_before_relief'], 'progress at zero credit')
            # Each scrape is one accept and its relay; a futile resubmission
            # loop costs a completion per lap. Allow the scrapes, the control
            # exchange and the parking itself, nothing proportional to time.
            rule('bounded_laps_at_zero_credit', row['delta']['loop_iterations'] <= 40,
                 f'{row["delta"]["loop_iterations"]} loop turns at zero credit')
        row['violations'] = bad
        status = 1 if bad else 0
    except StopIteration:
        pass
    except AssertionError as e:
        row['invalid'] = 'assertion: ' + repr(e)
        status = 2
    finally:
        for s in socks:
            s.close()
        if p.poll() is None:
            p.send_signal(signal.SIGCONT)
            p.terminate()
            try:
                rc = p.wait(3)
            except sp.TimeoutExpired:
                p.kill()
                rc = p.wait()
                row['exit'] = 'killed'
            row.setdefault('exit', rc)
        if row.get('exit') not in (0, None):
            row['proxy_log_tail'] = log.read_text()[-600:]
            status = max(status, 2) if status != 1 else status
            row.setdefault('invalid', f'proxy exit {row["exit"]}')
row['verdict'] = ('pass', 'fail', 'error')[status]
print(json.dumps(row))
sys.exit(status)
