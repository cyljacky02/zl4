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

Exit status: 0 requirement met, 1 requirement violated with valid
preconditions, 2 invalid run (precondition or harness failure).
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

SO_TIMESTAMPNS = 35  # asm-generic/socket.h

ap = argparse.ArgumentParser()
ap.add_argument('binary')
ap.add_argument('scenario', choices=('credit', 'fair', 'zero', 'nopress'))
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
ap.add_argument('--tick', default='5s', help='worker tick; long by default so a tick cannot be the recovery path')
ap.add_argument('--window', type=float, default=1.1, help='seconds observed before relief')
ap.add_argument('--label', default='')
args = ap.parse_args()


def invalid(msg):
    print(json.dumps({'invalid': msg}))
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
    args.free = {'credit': 7, 'fair': 3, 'zero': 0, 'nopress': count}[args.scenario]
free = args.free
held_target = count - free
if args.scenario == 'zero' and free != 0:
    invalid('zero needs --free 0')
if args.scenario in ('credit', 'fair') and not 0 < free < count // 8:
    invalid('credit/fair test sub-threshold positive credit: 0 < free < count/8')
host = '127.0.0.1'
STATS = 28727
A_PORT = 27901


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


def metrics():
    with socket.create_connection((host, STATS), 1) as s:
        s.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
        out = s.makefile('rb').read()
    fields = dict(re.findall(rb'^zl4_(\w+) (\d+)$', out, re.M))
    return {k: int(fields[k.encode()]) for k in KEYS}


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

# Listeners after A: the quiet ones (B, or the fair scenario's short ones and
# the long one), then a control port C that never competes.
bulk = args.scenario == 'zero' and args.waiters > 1
if bulk:
    names = [f'B{i}' for i in range(args.waiters)]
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

config = f'workers 1\naffinity off\nstats {host}:{STATS}\ntick {args.tick}\n'
if not large:
    config += 'max_conns 64\nbuffers 64\nbuffer_size 4096\nsq_entries 128\n'
config += f'listen udp 0.0.0.0:{A_PORT} {{\n idle_timeout 0\n {"" if large else "sndbuf 1"}\n server {host}:{backend["A"].getsockname()[1]}\n}}\n'
for n in names_all:
    config += f'listen udp {host}:{port[n]} {{\n idle_timeout 0\n server {host}:{backend[n].getsockname()[1]}\n}}\n'

row = dict(kernel=os.uname().release, boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
           driver_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
           binary=str(binary), sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
           version=sp.run([binary, '-V'], capture_output=True, text=True, check=True,
                          user=uid, group=gid, extra_groups=[]).stdout.strip(),
           scenario=args.scenario, geometry=args.geometry, count=count, free=free, tick=args.tick,
           paced=args.paced, burst=args.burst, first=args.first if args.scenario == 'fair' else None,
           waiters=args.waiters if args.scenario == 'fair' or bulk else None, stream=args.stream, rate=args.rate if args.stream else None, batch=args.batch if args.stream else None, window_s=args.window, label=args.label)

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
        peer = {}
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

        # --- pressure: A's replies queue behind a 1 kbit/s link ------------
        sent = 0
        if args.scenario != 'nopress':
            cmd('tc qdisc add dev slow root tbf rate 1kbit burst 1540 limit 262144')
            for _ in range(8):
                pending = metrics()['bufs_held']
                if pending == held_target:
                    break
                if not 0 <= pending < held_target:
                    invalid(f'held {pending} overshot target {held_target}')
                for _ in range(held_target - pending):
                    backend['A'].sendto(bytes([sent % 256]) * 1200, a_dst[sent % len(slows)])
                    sent += 1
                    if large and sent % len(slows) == 0:
                        time.sleep(.0008)
                time.sleep(.08 if large else .05)
        before = metrics()
        if before['bufs_held'] != (held_target if args.scenario != 'nopress' else 0):
            invalid(f'pressure precondition: held {before["bufs_held"]} != {held_target}')

        # --- offered work ---------------------------------------------------
        # Times are CLOCK_REALTIME ms since `start_ns`: sends as the client
        # made them, receipts as the backend's kernel stamped them
        # (SO_TIMESTAMPNS), so harness scheduling does not inflate an age.
        got = {n: {} for n in names}   # index -> receipt ms
        sent_at = {n: {} for n in names}
        start_ns = time.time_ns()
        start = time.monotonic()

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
        bad = []
        if not ctl and free > 0:
            bad.append('control port did not answer')
        if args.scenario != 'nopress' and after['bufs_held'] != held_target:
            invalid(f'pressure changed during the window: held {after["bufs_held"]}')
        if any(v[1] for n, v in backlog.items() if n != 'long'):
            invalid(f'socket drops on a quiet listener: {backlog}')
        # The busy listener's own socket overflows only if the proxy stopped
        # reading it: with free buffers, that is the stall itself.
        long_drops = backlog['long'][1] if 'long' in backlog else 0
        if long_drops:
            bad.append(f'long: {long_drops} requests overflowed its socket while {free} buffers were free')
        if any(row['final'][k] for k in ('udp_dropped', 'io_errors', 'sq_full', 'cq_overflow', 'stale_gen',
                                          'stale_free', 'bundle_desync')):
            bad.append(f'unexpected counters {row["final"]}')
        if any(len(got[n]) != sizes[n] - (long_drops if n == 'long' else 0) for n in names):
            bad.append('not every request arrived after relief (no recovery)')
        if args.scenario in ('credit', 'fair', 'nopress'):
            for n in names:
                if args.scenario == 'fair' and n == 'long':
                    continue
                if len(pre[n]) != sizes[n]:
                    bad.append(f'{n}: {len(pre[n])}/{sizes[n]} before relief with {free} free buffers')
        if args.scenario == 'zero':
            if bulk and any(t is None or not 0 <= t <= 1000 for t in row['recovery_ms'].values()):
                bad.append('not every queued listener recovered within 1 s of starting relief')
            if row['aggregate_before_relief']:
                bad.append('progress at zero credit')
            # Each scrape is one accept and its relay; a futile resubmission
            # loop costs a completion per lap. Allow the scrapes, the control
            # exchange and the parking itself, nothing proportional to time.
            if row['delta']['loop_iterations'] > 40:
                bad.append(f'{row["delta"]["loop_iterations"]} loop turns at zero credit')
        row['violations'] = bad
        status = 1 if bad else 0
    except AssertionError as e:
        row['invalid'] = 'assertion: ' + repr(e)
        status = 2
    finally:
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
print(json.dumps(row))
sys.exit(status)
