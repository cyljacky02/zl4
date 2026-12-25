#!/usr/bin/env python3
"""#187 Process / Wire: retiring UDP binding generations.

A replaced binding retires: it leaves lookup, but its slot, flow credit and
the sends it still owes stay charged until its last completion, and its source
port rests after that (udp_port_reuse.py has the rest's own cases).
This driver makes such sends real and checks what the proxy says about
active, retiring and allocatable capacity against independent observations: which backend saw each datagram, from which source port, which
replies of which generation reached the client and when, and the proxy's
sockets in /proc.

Topologies (one proxy per case, fresh namespace, nonroot proxy):
  repeat  one worker, 15 flows in the service cell, a sibling VIP and a
          filler VIP. Flow 0 (the slow client) is backlogged with 48 x 1200
          byte replies before each outage; its backend's TCP check is closed
          (DOWN), the flow asks to move, the other backend comes back and so
          on. After the first refused move: an early retry, an unrelated new
          client (`fresh`), an unrelated session ending (active falls), and a
          later retry once everything drained.
  simul   two workers. Two backlogged flows per worker on A; A goes DOWN and
          the four move back to back, worker by worker in `--order`.
  pinned  the product without a movement caller: nothing moves. The slow
          flow's backend refuses a request (ICMP) while eight more are in
          hand, so a binding retires without a move and still owes their
          sends. No send waits for room (the owner's decision of 2026-12-25),
          so a binding owes one only inside a lap of its worker: the worker
          is held there by its system calls (worker_trace.py). The backend's
          port opens again before it goes on: all eight must arrive, from the
          retired binding's port. `--hold 0` is the same without the hold:
          the binding owes nothing and is gone at once. `--fault read_late`
          lets the worker go before the reading, and the case must fail.
`repeat` and `simul` date from sends that waited for room: replies queued
behind a shaped path to the slow client address 127.0.0.9, a one-byte `sndbuf`.
Only `pinned` runs on the product. The product moves no flow, so `repeat` and
`simul` need #172's movement test adapter, a labelled build that this tree
does not make (docs/research/data/2026-12-22-issue187/): `--list` names the
product's rows, `--list-adapter` the others.

Modes: `control` declares the service cell with `max_flows` only; `capped`
adds the #187 overlap limits (`flow_max_retiring 1` for repeat,
`max_retiring 1` for simul). `--rate 0` leaves the path unshaped.

Exit 2 for an invalid precondition, 1 for a failed product check. A series
the build lacks is listed under `absent` and never read as zero. Run via
udp_retiring.sh in a disposable guest.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import select
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import worker_trace  # noqa: E402  pinned: the held worker

HOST = '127.0.0.1'
SLOW = '127.0.0.9'
VIP = (HOST, 62700)
SIBLING = ('127.0.0.2', 62700)
FILLER = ('127.0.0.3', 62700)
STATS = (HOST, 62702)
BACKENDS = {'A': (HOST, 62710), 'B': (HOST, 62711), 'C': (HOST, 62712), 'D': (HOST, 62713)}
CHECKS = {'A': (HOST, 62720), 'B': (HOST, 62721)}
PAYLOAD = 1200
SETUP_TRIES = 5  # of `simul`: one in about 130 leaves the flows piled up
LEGACY = ('udp_sessions_opened', 'udp_sessions_active', 'udp_packets_up', 'udp_packets_down', 'udp_dropped',
          'conns_rejected', 'io_errors', 'sq_full', 'udp_sessions_moved', 'cq_overflow', 'bufs_held',
          'stale_gen', 'stale_free', 'udp_moves_attempted', 'udp_moves_deferred', 'udp_moves_failed',
          'udp_rejected{direction="up",reason="move"}', 'udp_rejected{direction="down",reason="closing"}',
          'udp_flows_refused{reason="sessions"}', 'udp_flows_refused{reason="cell_flows"}',
          'udp_pending{direction="up"}', 'udp_pending{direction="down"}', 'cell_flows{cell="svc"}')
MOVE_REASONS = ('draining', 'no_backend', 'sessions', 'descriptors', 'memory', 'socket', 'source',
                'connect', 'cell_flows', 'reuse_distance', 'budget', 'buffers', 'submission')
# #187 series: absent before it.
RETIRING = ('udp_sessions_retiring', 'udp_sessions_allocatable', 'udp_sessions_allocatable_min',
            'udp_moves_refused{reason="retiring"}', 'cell_flows_active{cell="svc"}',
            'cell_flows_retiring{cell="svc"}', 'cell_flows_retiring_peak{cell="svc"}',
            'cell_moves_deferred{cell="svc",scope="flow"}', 'cell_moves_deferred{cell="svc",scope="cell"}',
            'udp_ports_resting', 'cell_ports_resting{cell="svc"}')
ADAPTER = 'TEST-ADAPTER-172-movement'
PRODUCT_ROWS = ('pinned:control', 'pinned:control:hold=0')
IN_HAND = 8  # requests, when `pinned` retires a binding
ADAPTER_ROWS = tuple(f'repeat:{m}:spare={s}:variant={v}:rate={r}' for m, s, v, r in (
    ('control', 1, 'fresh', 256), ('control', 2, 'fresh', 256), ('capped', 1, 'fresh', 256), ('capped', 2, 'fresh', 256),
    ('capped', 2, 'standard', 256), ('capped', 2, 'quiet', 256), ('control', 2, 'quiet', 256), ('capped', 2, 'standard', 0),
    ('control', 2, 'standard', 0))) + tuple(f'simul:{m}:order={o}' for m in ('control', 'capped') for o in ('0-first', '1-first'))
# What each kind of check says when every one of its kind held.
KINDS = dict(peer='every datagram and reply reached the peer it was for, once, and nobody else',
             ledger='zl4\'s account agrees with what the peers and the clock say',
             os='the kernel\'s socket table agrees with both')
WANTED = LEGACY + tuple(f'udp_moves_refused{{reason="{r}"}}' for r in MOVE_REASONS) + RETIRING


class Precondition(Exception):
    pass


def require(cond, what):
    if not cond:
        raise Precondition(what)


def scrape_raw():
    with socket.create_connection(STATS, 1) as s:
        s.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
        raw = s.makefile('rb').read().decode()
    return dict(re.findall(r'^zl4_(\w+(?:\{[^}]*\})?) (-?\d+)$', raw, re.M))


def scrape():
    fields = scrape_raw()
    out = {k: int(fields[k]) for k in WANTED if k in fields}
    out['_ns'] = time.monotonic_ns()
    return out


def delta(after, before):
    return {k: after[k] - before[k] for k in after if k in before and not k.startswith('_')}


def listen_tcp(addr):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(addr)
    s.listen(64)

    def drain():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            c.close()
    threading.Thread(target=drain, daemon=True).start()
    return s


def rings_for(pid, n):
    root = Path(f'/proc/{pid}')
    rings = []
    for fd in (root/'fd').iterdir():
        try:
            if os.readlink(fd) == 'anon_inode:[io_uring]':
                rings.append(root/'fdinfo'/fd.name)
        except FileNotFoundError:
            continue
    require(len(rings) == n, f'expected {n} worker rings: {rings}')
    return sorted(rings)


def recvs(rings):
    for _ in range(50):
        rows = [r.read_text() for r in rings]
        if all('PollList:' in row for row in rows):
            return [len(re.findall(r'^\s*op=27,', row, re.M)) for row in rows]
        time.sleep(.002)
    raise Precondition('fdinfo without PollList')


def udp_sockets(pid):
    """inode -> [local port, remote port] of the proxy's UDP sockets;
    [-1, -1] for a socket in no table (an unbound one)."""
    inodes = set()
    for fd in os.listdir(f'/proc/{pid}/fd'):
        try:
            link = os.readlink(f'/proc/{pid}/fd/{fd}')
        except FileNotFoundError:
            continue
        if link.startswith('socket:['):
            inodes.add(int(link[8:-1]))
    rows = {}
    for line in Path('/proc/net/udp').read_text().splitlines()[1:]:
        f = line.split()
        if int(f[9]) in inodes:
            rows[int(f[9])] = [int(f[1].rsplit(':', 1)[1], 16), int(f[2].rsplit(':', 1)[1], 16)]
    tcp = {int(line.split()[9]) for name in ('/proc/net/tcp', '/proc/net/tcp6')
           for line in Path(name).read_text().splitlines()[1:]}
    unix = {int(line.split()[6]) for line in Path('/proc/net/unix').read_text().splitlines()[1:]
            if len(line.split()) >= 7}
    for i in inodes - rows.keys() - tcp - unix:
        rows[i] = [-1, -1]
    return rows


def qdisc():
    try:
        return json.loads(sp.check_output(['tc', '-s', '-j', 'qdisc', 'show', 'dev', 'lo'], text=True))
    except (OSError, sp.SubprocessError, ValueError) as e:
        return [{'error': str(e)}]


class Lab:
    def __init__(self, args, out, tmp, shm):
        self.args, self.out, self.tmp, self.shm = args, out, tmp, shm
        self.udp = {}
        self.observers = {}
        self.clients = {}
        self.receipts = []      # [backend, hex, peer, ns]
        self.replies = []       # [client port, client ip, tag, src, ns]
        self.backlog = {}       # payload -> (gen label, client name)
        self.expect_client = {}  # client name -> set of payloads still owed
        self.check_fail = out['errors']
        self.made = dict.fromkeys(KINDS, 0)  # checks made, by kind
        self.absent = set()
        self.answer = True
        self.down = []          # [backend, DOWN ns, UP ns or None]
        self.icmp = []          # ICMP errors reported to a driver socket
        self.filler_ended = False

    def check(self, ok, cat, what):
        self.made[cat] += 1
        if not ok:
            self.check_fail.append(f'[{cat}] {what}')
        return ok

    def series(self, snap, key):
        if key not in snap:
            self.absent.add(key)
            return None
        return snap[key]

    # -- sockets ----------------------------------------------------------
    def backend(self, name):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(BACKENDS[name])
        self.udp[name] = s
        self.observers[s] = name

    def client(self, name, ip, port):
        c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        c.bind((ip, port))
        self.clients[name] = c
        return c

    def pump(self, timeout):
        socks = list(self.observers) + list(self.clients.values())
        names = {v: k for k, v in self.clients.items()}
        got = 0
        # Read every datagram already queued on each ready socket, so a
        # receipt's time is when it arrived, give or take one pass, not when
        # the driver came round to it.
        ready = select.select(socks, [], [], timeout)[0]
        batch = []
        for s in ready:
            while True:
                try:
                    data, peer = s.recvfrom(65536, socket.MSG_DONTWAIT)
                except BlockingIOError:
                    break
                except ConnectionRefusedError:
                    self.icmp.append([str(s.getsockname()), time.monotonic_ns()])
                    continue
                batch.append((s, data, peer, time.monotonic_ns()))
        for s, data, peer, now in batch:
            if s in self.observers:
                k = self.observers[s]
                self.receipts.append([k, data.hex() if len(data) <= 64 else data[:16].hex(), list(peer), now])
                if self.answer and data.startswith(b'q'):
                    s.sendto(b'R' + data, peer)
            else:
                name = names[s]
                if data in self.backlog:
                    gen, owner = self.backlog[data]
                    self.check(owner == name, 'peer', f'backlog reply for {owner} reached {name}')
                    owed = self.expect_client.get(owner, set())
                    self.check(data in owed, 'peer', f'duplicate backlog reply at {name}')
                    owed.discard(data)
                    self.replies.append([name, gen, list(peer), now])
                else:
                    self.replies.append([name, data[:40].decode('latin1'), list(peer), now])
            got += 1
        return got

    def run_for(self, seconds):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            self.pump(max(0, min(.01, end - time.monotonic())))

    def wait(self, cond, seconds, what):
        end = time.monotonic() + seconds
        self.pump(0)
        while not cond():
            require(self.proc.poll() is None, f'proxy exited while waiting for {what}')
            require(time.monotonic() < end, f'timeout: {what}')
            self.pump(.005)

    def wait_log(self, fragment, count=1, seconds=6):
        self.wait(lambda: self.log.read_text().count(fragment) >= count, seconds, 'log ' + fragment)

    def receipts_of(self, token):
        return [r for r in self.receipts if r[1] == token.hex()]

    def send(self, cname, tag, vip=VIP, window=.24):
        """Send `tag` from client `cname`; return the receipts (backend, peer)
        seen within `window`."""
        token = tag.encode()
        self.clients[cname].sendto(token, vip)
        end = time.monotonic() + window
        while time.monotonic() < end:
            self.pump(.005)
        return [(r[0], tuple(r[2])) for r in self.receipts_of(token)]

    def exchange(self, cname, tag, vip, want_backend, window=.5):
        """A request that must reach exactly `want_backend` and whose reply
        must come back from `vip`. Returns the backend's view of the
        proxy's source."""
        token = ('q' + tag).encode()
        self.clients[cname].sendto(token, vip)
        end = time.monotonic() + window
        while time.monotonic() < end:
            self.pump(.005)
            if any(r[0] == cname and r[1] == 'R' + token.decode() for r in self.replies):
                break
        got = self.receipts_of(token)
        reply = [r for r in self.replies if r[0] == cname and r[1] == 'R' + token.decode()]
        ok = (len(got) == 1 and got[0][0] == want_backend and len(reply) == 1 and tuple(reply[0][2]) == vip)
        self.check(ok, 'peer', f'{tag}: want one receipt at {want_backend} and one reply from {vip}: '
                               f'{[(g[0], g[2]) for g in got]} {[r[2] for r in reply]}')
        return tuple(got[0][2]) if got else None

    def queue_backlog(self, cname, backend, peer, label, n):
        """`backend` sends `n` distinct 1200-byte replies to the proxy socket
        `peer` that serves client `cname`."""
        owed = self.expect_client.setdefault(cname, set())
        for j in range(n):
            head = f'{label}:{cname}:{j:03d}:'.encode()
            payload = head + b'.' * (PAYLOAD - len(head))
            self.backlog[payload] = (label, cname)
            owed.add(payload)
            self.udp[backend].sendto(payload, peer)

    def owed(self, cname, label=None):
        return [p for p in self.expect_client.get(cname, ()) if label is None or self.backlog[p][0] == label]

    def arrived_after(self, label, ns):
        """Replies of generation `label` the client received after `ns`."""
        return sum(1 for r in self.replies if r[1] == label and r[3] > ns)

    # -- proxy ------------------------------------------------------------
    def start(self, config):
        cfg = self.tmp / 'zl4.conf'
        cfg.write_text(config)
        self.out['config'] = config
        self.log = self.tmp / 'zl4.log'
        with self.log.open('w') as stream:
            self.proc = sp.Popen([self.args.zl4, '-c', cfg], stdout=stream, stderr=sp.STDOUT)
        end = time.monotonic() + 6
        while time.monotonic() < end:
            text = self.log.read_text()
            if 'workers running' in text and self.proc.poll() is None:
                break
            if self.proc.poll() is not None:
                break
            time.sleep(.01)
        if self.proc.poll() is not None:
            self.out['startup_log'] = self.log.read_text().splitlines()[-20:]
            self.out['startup_exit'] = self.proc.returncode
            return False
        time.sleep(.3)
        return True

    def stop(self):
        if getattr(self, 'proc', None) is None or self.proc.poll() is not None:
            return self.proc.returncode if getattr(self, 'proc', None) else None
        self.proc.terminate()
        try:
            return self.proc.wait(5)
        except sp.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
            return 'killed'


def config_for(args, workers, per_worker):
    retire = ''
    if args.mode == 'capped':
        retire = '\n flow_max_retiring 1' if args.topology == 'repeat' else '\n max_retiring 1'
    checks = {k: f' check={CHECKS[k][0]}:{CHECKS[k][1]}' for k in CHECKS}
    # `pinned` needs neither: nothing moves, and nothing waits for room.
    cell = member = ''
    if args.topology != 'pinned':
        cell, member = f'cell svc {{\n guarantee enforced\n max_flows 1000{retire}\n}}\n', ' cell svc\n sndbuf 1\n'
    return f'''workers {workers}
affinity off
max_conns {workers * per_worker}
buffers 512
buffer_size 2048
sq_entries 256
tick 20ms
stats {STATS[0]}:{STATS[1]}
{cell}listen udp {VIP[0]}:{VIP[1]} {{
{member} idle_timeout 0
 balance round_robin
 health on
 health_interval 100ms
 health_timeout 80ms
 health_fall 2
 health_rise 2
 server {BACKENDS['A'][0]}:{BACKENDS['A'][1]}{checks['A']}
 server {BACKENDS['B'][0]}:{BACKENDS['B'][1]}{checks['B']}
}}
listen udp {SIBLING[0]}:{SIBLING[1]} {{
 idle_timeout 0
 server {BACKENDS['C'][0]}:{BACKENDS['C'][1]}
}}
listen udp {FILLER[0]}:{FILLER[1]} {{
 idle_timeout 0
 server {BACKENDS['D'][0]}:{BACKENDS['D'][1]}
}}
'''


def attempt(lab, cname, tag, want, ev):
    """One datagram that asks the slow flow to move. Classify it by the wire
    and reconcile the move ledger. Returns the receipt or None."""
    lab.pump(0)  # what has arrived is read before the reference time
    before = scrape()
    sockets = udp_sockets(lab.proc.pid)
    got = lab.send(cname, tag)
    after = scrape()
    d = delta(after, before)
    rec = dict(tag=tag, want=want, receipts=got, before=before, delta=d, sent_ns=before['_ns'])
    ev.append(rec)
    lab.check(len(got) <= 1, 'peer', f'{tag}: reached {len(got)} backends')
    reasons = {r: d.get(f'udp_moves_refused{{reason="{r}"}}', 0) for r in MOVE_REASONS + ('retiring',)}
    if got:
        lab.check(got[0][0] == want, 'peer', f'{tag}: reached {got[0][0]}, not the UP backend {want}')
        lab.check(d.get('udp_sessions_moved') == 1 and d.get('udp_moves_attempted') == 1 and
                  d.get('udp_sessions_opened') == 1 and d.get('udp_dropped') == 0, 'ledger',
                  f'{tag}: a delivered move is one committed move {d}')
        lab.check(not any(reasons.values()), 'ledger', f'{tag}: committed move also refused {reasons}')
        fresh = {i: v for i, v in udp_sockets(lab.proc.pid).items() if i not in sockets and v[1] > 0}
        lab.check(len(fresh) == 1 and list(fresh.values())[0] == [got[0][1][1], BACKENDS[want][1]], 'os',
                  f'{tag}: new socket {fresh} is not the one {want} saw')
        rec['outcome'] = 'committed'
        return got[0]
    lab.check(d.get('udp_moves_attempted') == 1 and d.get('udp_sessions_moved') == 0 and
              d.get('udp_sessions_opened') == 0 and d.get('udp_dropped') == 1 and
              d.get('udp_rejected{direction="up",reason="move"}') == 1 and
              d.get('udp_moves_deferred', 0) + d.get('udp_moves_failed', 0) == 1, 'ledger',
              f'{tag}: a refused move is one refusal and one dropped datagram {d}')
    lab.check(sum(reasons.values()) == 1, 'ledger', f'{tag}: refused under {reasons}')
    new = {i: v for i, v in udp_sockets(lab.proc.pid).items() if i not in sockets and v[1] > 0}
    lab.check(not new, 'os', f'{tag}: a refused move published a new connected socket {new}')
    rec['outcome'] = next((r for r, n in reasons.items() if n), 'unknown')
    return None


def fail_check(lab, name):
    """Close `name`'s TCP check port: a genuine failed check, not a pause."""
    s = lab.checks[name]
    s.shutdown(socket.SHUT_RDWR)
    s.close()
    lab.down.append([name, time.monotonic_ns(), None])


def restore_check(lab, name):
    lab.checks[name] = listen_tcp(CHECKS[name])


def note_up(lab, name):
    for d in lab.down:
        if d[0] == name and d[2] is None:
            d[2] = time.monotonic_ns()


def no_data_while_down(lab):
    """Both peers: no client datagram reached a backend while it was DOWN."""
    for name, start, end in lab.down:
        hits = [r for r in lab.receipts if r[0] == name and r[3] > start and (end is None or r[3] < end)]
        lab.check(not hits, 'peer', f'{name} received {len(hits)} datagrams while DOWN: {hits[:3]}')


def ports_rest(lab, snap):
    """Every binding that ended left a port that rests (none of a case's ports
    has rested by its end), charged to the cell only if the cell's flow used it."""
    total = lab.series(snap, 'udp_ports_resting')
    if total is None:
        return
    ended = snap['udp_sessions_opened'] - snap['udp_sessions_active'] - snap['udp_sessions_retiring']
    if lab.args.topology == 'pinned':
        lab.check(total == ended, 'ledger', f'{ended} bindings ended, {total} ports rest')
        return
    cell = lab.series(snap, 'cell_ports_resting{cell="svc"}')
    if cell is None:
        return
    fill = 1 if lab.filler_ended else 0
    lab.check(total == ended and cell == ended - fill, 'ledger',
              f'{ended} bindings ended, {total} ports rest, {cell} of them the cell\'s')


def alive_margin():
    # Replies that can already sit in the qdisc or the socket when the move
    # is attempted: more than that arriving later proves a send was still
    # owed to the old generation at that moment.
    return 4


def run_repeat(lab, args):
    out = lab.out
    # 15 service flows, the sibling and the filler, and the spare slots.
    per = 17 + args.spare
    if not lab.start(config_for(args, 1, per)):
        return 'startup'
    rings = rings_for(lab.proc.pid, 1)
    # Setup: the slow flow, 14 more service flows, the sibling and the filler.
    lab.client('slow', SLOW, 3000)
    for i in range(1, 15):
        lab.client(f'c{i}', HOST, 3100 + i)
    lab.client('sib', HOST, 3400)
    lab.client('fill', HOST, 3500)
    lab.client('fresh', HOST, 3300)
    first = lab.exchange('slow', 'open:slow', VIP, 'A')
    require(first is not None, 'slow flow did not open on A')
    for i in range(1, 15):
        lab.exchange(f'c{i}', f'open:c{i}', VIP, 'B' if i % 2 else 'A')
    sib = lab.exchange('sib', 'open:sib', SIBLING, 'C')
    fill = lab.exchange('fill', 'open:fill', FILLER, 'D')
    require(None not in (sib, fill) and not lab.check_fail, f'setup failed: {lab.check_fail}')
    init = scrape()
    out['initial'] = init
    require(init.get('udp_sessions_active') == 17 and recvs(rings) == [17], 'setup: 17 open sessions')
    out['slots'] = per
    side, peer = 'A', first
    gens = []           # [label, backend, peer, replies queued]
    events = out['events'] = []
    turn = 0
    refused_at = None

    def try_move(tag, want):
        got = attempt(lab, 'slow', tag, want, events)
        events[-1]['current'] = gens[-1][0]
        events[-1]['older'] = [g[0] for g in gens[:-1]]
        return got
    for turn in range(3):
        label = f'g{turn}'
        n = 0 if args.variant == 'quiet' and turn == 1 else 48
        down0 = scrape()['udp_packets_down']
        lab.queue_backlog('slow', side, peer, label, n)
        gens.append([label, side, peer, n])
        lab.wait(lambda: scrape()['udp_packets_down'] >= down0 + n, 3, 'backlog received by the proxy')
        if args.rate == 0:
            lab.wait(lambda: not lab.owed('slow'), 5, 'unshaped backlog delivered')
        other = 'B' if side == 'A' else 'A'
        fail_check(lab, side)
        lab.wait_log(f'{BACKENDS[side][0]}:{BACKENDS[side][1]} is DOWN', turn // 2 + 1)
        got = try_move(f'move:{turn + 1}', other)
        if got is None:
            refused_at = events[-1]
            break
        lab.check(got[1] != peer, 'peer', f'move:{turn + 1}: same source port after a move')
        restore_check(lab, side)
        lab.wait_log(f'{BACKENDS[side][0]}:{BACKENDS[side][1]} is UP', turn // 2 + 1)
        note_up(lab, side)
        side, peer = other, got[1]
    out['refused'] = refused_at is not None
    target = 'B' if side == 'A' else 'A'
    if refused_at is not None:
        # The flow's old generation(s) still owe replies: an early retry.
        try_move('early_retry', target)
        if args.variant == 'fresh':
            before = scrape()
            got = lab.send('fresh', 'fresh:0')
            d = delta(scrape(), before)
            events.append(dict(tag='fresh', receipts=got, before=before, delta=d,
                               outcome='admitted' if got else 'refused'))
            out['fresh'] = events[-1]['outcome']
            free = lab.series(before, 'udp_sessions_allocatable_min')
            if free is not None:
                lab.check(bool(got) == (free > 0), 'ledger',
                          f'fresh client {events[-1]["outcome"]} with {free} allocatable slots')
            if got:
                lab.check(got[0][0] == target and d.get('udp_sessions_opened') == 1, 'peer',
                          f'fresh: reached {got[0][0]} {d}')
            else:
                lab.check(d.get('udp_flows_refused{reason="sessions"}') == 1 and
                          d.get('udp_sessions_opened') == 0, 'ledger', f'fresh refused but not for a slot {d}')
        # An unrelated session ends: the active count falls, a slot returns.
        before = scrape()
        lab.udp['D'].close()
        del lab.observers[lab.udp['D']]
        lab.clients['fill'].sendto(b'end', FILLER)
        lab.wait(lambda: scrape().get('udp_sessions_active', 0) < before.get('udp_sessions_active', 0), 2,
                 'filler session ended')
        lab.filler_ended = True
        lab.run_for(.05)
        events.append(dict(tag='filler-end', delta=delta(scrape(), before)))
        lab.check(events[-1]['delta'].get('udp_sessions_active') == -1, 'ledger', 'filler end: active did not fall by one')
        try_move('active_fell_retry', target)
        # Everything drains: no reply still owed, no buffer held.
        lab.wait(lambda: not lab.owed('slow') and scrape().get('bufs_held') == 0, 20, 'backlog drained')
        lab.run_for(.2)
        quiet = scrape()
        out['drained'] = quiet
        r = lab.series(quiet, 'udp_sessions_retiring')
        if r is not None:
            lab.check(r == 0, 'ledger', f'drained: {r} retiring')
        if not any(e.get('outcome') == 'committed' for e in events if e['tag'] in ('early_retry', 'active_fell_retry')):
            try_move('later_retry', target)
            if args.mode == 'capped':
                lab.check(events[-1]['outcome'] == 'committed', 'ledger',
                          f'later retry after the drain: {events[-1]["outcome"]}')
    # Classify each attempt by independent evidence: replies of an older
    # generation of this flow that reached the client after the attempt
    # prove that generation still owed sends when it was made.
    for e in events:
        if 'sent_ns' not in e:
            continue
        proven = [g for g in e['older'] if lab.arrived_after(g, e['sent_ns']) > alive_margin()]
        e['older_proven_retiring'] = proven
        r = lab.series(e['before'], 'udp_sessions_retiring')
        if r is not None:
            lab.check(r >= len(proven), 'ledger',
                      f'{e["tag"]}: {r} retiring while {len(proven)} older generations still owed replies')
        cr = lab.series(e['before'], 'cell_flows_retiring{cell="svc"}')
        if cr is not None:
            lab.check(cr >= len(proven), 'ledger', f'{e["tag"]}: cell retiring {cr} < {len(proven)}')
        if args.mode == 'capped':
            if proven:
                lab.check(e['outcome'] == 'retiring', 'ledger',
                          f'{e["tag"]}: an older generation still retiring, move {e["outcome"]} (want retiring)')
            if not e['older']:
                lab.check(e['outcome'] != 'retiring', 'ledger', f'{e["tag"]}: refused for retiring with none')
        else:
            lab.check(e['outcome'] != 'retiring', 'ledger', f'{e["tag"]}: control refused for retiring')
    # Mode-level expectations from the scenario's own arithmetic.
    if args.mode == 'capped' and args.rate:
        lab.check(events[1]['outcome'] == 'retiring' if len(events) > 1 else False, 'ledger',
                  f'capped: the second move must wait for the first generation: {[e.get("outcome") for e in events]}')
        if args.variant == 'fresh' and args.spare == 2:
            lab.check(out.get('fresh') == 'admitted', 'peer', 'capped, two spare: the fresh client was not protected')
    if args.mode == 'control' and args.rate and args.variant == 'fresh' and args.spare == 2:
        out['counterexample_fresh_refused'] = out.get('fresh') == 'refused'
    lab.wait(lambda: not lab.owed('slow') and scrape().get('bufs_held') == 0, 20, 'final drain')
    lab.run_for(.2)
    # The first generation's port rests: still zl4's, no other binding's, and
    # a late reply to it reaches no client.
    gname, gback, gpeer, _ = gens[0]
    held = [v for v in udp_sockets(lab.proc.pid).values() if v[0] == gpeer[1]]
    if len(gens) > 1:
        lab.check(held == [[gpeer[1], BACKENDS[gback][1]]], 'os', f'the retired port {gpeer[1]} rests: {held}')
        n = len(lab.replies)
        lab.udp[gback].sendto(b'late:g0', gpeer)
        lab.run_for(.15)
        late = [r for r in lab.replies[n:] if r[1].startswith('late')]
        out['late'] = dict(port=gpeer[1], reached=late)
        lab.check(not late, 'peer', f'a late reply on a retired generation reached {late}')
    # Final reconciliation.
    lab.check(lab.exchange('sib', 'sib:after', SIBLING, 'C') == sib, 'peer', 'sibling VIP binding changed')
    no_data_while_down(lab)
    if any(e.get('outcome') == 'committed' for e in events):
        last = [e for e in events if e.get('outcome') == 'committed'][-1]
        final_side = last['want']
    else:
        final_side = 'A'
    lab.exchange('slow', 'slow:after', VIP, final_side, window=2)
    final = scrape()
    out['final'] = final
    total = delta(final, init)
    out['total'] = total
    moves = [e for e in events if 'sent_ns' in e]
    committed = sum(e['outcome'] == 'committed' for e in moves)
    lab.check(total.get('udp_moves_attempted') == len(moves) and total.get('udp_sessions_moved') == committed,
              'ledger', f'attempted/moved {total.get("udp_moves_attempted")}/{total.get("udp_sessions_moved")} '
                        f'!= {len(moves)}/{committed}')
    lab.check(total.get('udp_moves_attempted') == total.get('udp_sessions_moved', 0) + total.get('udp_moves_deferred', 0)
              + total.get('udp_moves_failed', 0), 'ledger', 'attempted != moved + deferred + failed')
    r = lab.series(final, 'udp_sessions_retiring')
    a = lab.series(final, 'udp_sessions_allocatable')
    if r is not None and a is not None:
        lab.check(r == 0 and a == per - final['udp_sessions_active'], 'ledger',
                  f'final: retiring {r}, allocatable {a}, active {final["udp_sessions_active"]} of {per}')
    ca, cr = lab.series(final, 'cell_flows_active{cell="svc"}'), lab.series(final, 'cell_flows_retiring{cell="svc"}')
    if ca is not None and cr is not None:
        lab.check(cr == 0 and ca == final.get('cell_flows{cell="svc"}'), 'ledger',
                  f'final cell: active {ca}, retiring {cr}, flows {final.get("cell_flows{cell=\"svc\"}")}')
    ports_rest(lab, final)
    # Both peers: nothing reached a backend while its check was closed.
    seen = [r[1] for r in lab.receipts]
    lab.check(len(seen) == len(set(seen)), 'peer', 'a datagram reached a backend twice')
    return None


def place(lab, per, n):
    """Flows from new clients until each ring has two bound to A and four free
    slots: (that, ring -> [(client, backend, peer)], RECVs). The kernel's hash
    can pile them onto one ring instead; a full ring would refuse its moves
    for want of a slot, which is not the case under test."""
    rings = rings_for(lab.proc.pid, 2)
    state = recvs(rings)
    on = {0: [], 1: []}
    for i in range(40):
        ready = all(len([x for x in on[w] if x[1] == 'A']) >= 2 for w in (0, 1))
        if ready or any(per - s < 4 for s in state):
            break
        name = f's{n}.{i}'
        lab.client(name, SLOW, 3000 + 40 * n + i)
        before = state
        token = f'qopen:{name}'
        lab.clients[name].sendto(token.encode(), VIP)
        lab.wait(lambda: lab.receipts_of(token.encode()), 1, f'setup {name}')
        lab.run_for(.03)
        state = recvs(rings)
        change = [a - b for a, b in zip(state, before)]
        require(sorted(change) == [0, 1], f'ambiguous owner {change}')
        r = lab.receipts_of(token.encode())[0]
        on[change.index(1)].append((name, r[0], tuple(r[2])))
    return ready and all(per - s >= 4 for s in state), on, state


def run_simul(lab, args):
    out = lab.out
    # Each worker maps max_conns / workers slots, at least 16.
    per = 16
    # Only this setup is tried again, with another proxy, other clients and a
    # port record of its own, so that nothing of an earlier try is counted.
    for n in range(SETUP_TRIES):
        out['tries'] = n + 1
        record = ''
        if n:
            (lab.shm / str(n)).mkdir(0o700)
            record = f'udp_reuse_dir {lab.shm / str(n)}\n'
        if not lab.start(record + config_for(args, 2, per)):
            return 'startup'
        placed, on, state = place(lab, per, n)
        if placed:
            break
        rc = lab.stop()
        if rc != 0:
            out['errors'].append(f'[exit] proxy exit {rc} after try {n + 1}')
    require(placed, f'setup, {SETUP_TRIES} times: two flows on A and four free slots on each ring, last {state} of {per}, {on}')
    lab.client('sib', HOST, 3400)
    sib = lab.exchange('sib', 'open:sib', SIBLING, 'C')
    out['placement'] = on
    init = scrape()
    out['initial'] = init
    movers = {w: [x for x in on[w] if x[1] == 'A'][:2] for w in (0, 1)}
    # The first key on each worker is backlogged deeper, so its old
    # generation still provably retires when the second key asks.
    for w in (0, 1):
        for k, (name, _, peer) in enumerate(movers[w]):
            lab.queue_backlog(name, 'A', peer, f'g:{name}', 48 if k == 0 else 8)
    lab.wait(lambda: scrape()['udp_packets_down'] >= init['udp_packets_down'] + 112, 3, 'backlog received')
    if args.rate == 0:
        lab.wait(lambda: not any(lab.owed(n) for w in (0, 1) for n, _, _ in movers[w]), 5, 'unshaped drain')
    fail_check(lab, 'A')
    lab.wait_log(f'{BACKENDS["A"][0]}:{BACKENDS["A"][1]} is DOWN')
    order = [0, 1] if args.order == '0-first' else [1, 0]
    events = out['events'] = []
    for k in (0, 1):
        for w in order:
            name, _, peer = movers[w][k]
            e_tag = f'move:{name}:ring{w}:{k}'
            attempt(lab, name, e_tag, 'B', events)
            events[-1]['ring'] = w
            events[-1]['key'] = name
    # Everything drains first: only then do the client's receipts show which
    # old generation still owed replies when each move was asked for.
    lab.wait(lambda: not any(lab.owed(n) for w in (0, 1) for n, _, _ in movers[w]) and
             scrape().get('bufs_held') == 0, 20, 'drained')
    lab.run_for(.2)
    # Classify: the second key on a ring, while the first key's old
    # generation provably still owes replies, is over the cell's limit.
    for e in events:
        w = e['ring']
        first = movers[w][0][0]
        alive = lab.arrived_after(f'g:{first}', e['sent_ns']) > alive_margin()
        e['ring_first_alive'] = alive
        proven = sum(lab.arrived_after(f'g:{movers[r][0][0]}', e['sent_ns']) > alive_margin()
                     for r in (0, 1) if any(x['key'] == movers[r][0][0] and x['outcome'] == 'committed'
                                            and x['sent_ns'] < e['sent_ns'] for x in events))
        cr = lab.series(e['before'], 'cell_flows_retiring{cell="svc"}')
        if cr is not None:
            lab.check(cr >= proven, 'ledger', f'{e["tag"]}: cell retiring {cr} < {proven} proven')
        if e['key'] == first:
            lab.check(e['outcome'] == 'committed', 'ledger', f'{e["tag"]}: the first move on ring {w} {e["outcome"]}')
            continue
        if args.mode == 'capped':
            committed_first = any(x['key'] == first and x['outcome'] == 'committed' for x in events)
            if committed_first and alive:
                lab.check(e['outcome'] == 'retiring', 'ledger',
                          f'{e["tag"]}: ring {w} already retires one, move {e["outcome"]} (want retiring)')
        else:
            lab.check(e['outcome'] != 'retiring', 'ledger', f'{e["tag"]}: control refused for retiring')
    if args.rate:
        second = [e for e in events if e['key'] != movers[e['ring']][0][0]]
        require(all(e['ring_first_alive'] for e in second),
                f'pressure precondition: a first key generation drained before the second key asked {second}')
    if args.mode == 'capped' and args.rate:
        refused = [e for e in events if e['outcome'] == 'retiring']
        lab.check(len(refused) == 2, 'ledger', f'capped: one move per ring waits: {[e["outcome"] for e in events]}')
        d = lab.series(scrape(), 'cell_moves_deferred{cell="svc",scope="cell"}')
        if d is not None:
            lab.check(d == len(refused), 'ledger', f'cell-scope deferrals {d} != {len(refused)}')
    for e in [x for x in events if x['outcome'] != 'committed']:
        attempt(lab, e['key'], e['tag'] + ':later', 'B', events)
        lab.check(events[-1]['outcome'] == 'committed', 'ledger', f'{e["tag"]}: later retry {events[-1]["outcome"]}')
    lab.run_for(.2)
    # Unaffected: the sibling VIP and the B-bound slow flows.
    after = lab.exchange('sib', 'sib:after', SIBLING, 'C')
    lab.check(after == sib, 'peer', 'sibling VIP binding changed')
    for w in (0, 1):
        for name, backend, peer in on[w]:
            if backend == 'B':
                lab.check(lab.exchange(name, f'stay:{name}', VIP, 'B') == peer, 'peer', f'{name}: B binding changed')
    final = scrape()
    out['final'] = final
    total = delta(final, init)
    out['total'] = total
    lab.check(total.get('udp_moves_attempted') == len(events), 'ledger', 'attempts')
    r = lab.series(final, 'udp_sessions_retiring')
    a = lab.series(final, 'udp_sessions_allocatable')
    if r is not None and a is not None:
        lab.check(r == 0 and a == 2 * per - final['udp_sessions_active'], 'ledger',
                  f'final: retiring {r}, allocatable {a}, active {final["udp_sessions_active"]}')
    ports_rest(lab, final)
    no_data_while_down(lab)
    return None


def run_pinned(lab, args):
    """The product: a binding retires without a move."""
    out = lab.out
    per = 20
    if not lab.start(config_for(args, 1, per)):
        return 'startup'
    lab.client('slow', SLOW, 3000)
    lab.client('c1', HOST, 3101)
    lab.client('sib', HOST, 3400)
    peer = lab.exchange('slow', 'open:slow', VIP, 'A')
    lab.exchange('c1', 'open:c1', VIP, 'B')
    sib = lab.exchange('sib', 'open:sib', SIBLING, 'C')
    require(peer is not None and sib is not None, 'setup')
    init = scrape()
    out['initial'] = init
    lab.queue_backlog('slow', 'A', peer, 'g0', 48)
    lab.wait(lambda: not lab.owed('slow'), 3, 'the replies before the close arrive')
    lab.run_for(.05)
    # A's datagram port closes; the slow flow's next request draws ICMP and
    # its binding retires.
    before = scrape()
    late = [b'late:%d' % i for i in range(IN_HAND if args.hold else 0)]
    if args.hold:
        (tid,) = worker_trace.worker_tids(lab.proc.pid, 1)
        tracer = worker_trace.WorkerTracer(tid).attach()
        tracer.hold('entry')
    lab.udp['A'].close()
    del lab.observers[lab.udp['A']]
    lab.clients['slow'].sendto(b'end', VIP)
    if args.hold:
        tracer.hold('exit')    # the kernel has put it into a buffer
        tracer.hold('entry')   # and zl4 has queued its send
        for payload in late:
            lab.clients['slow'].sendto(payload, VIP)
        # One enter sends it, which A's host refuses at once, and takes in the
        # eight: zl4 finds them, and then the refusal.
        tracer.hold('exit')
        lab.backend('A')
        if args.fault == 'read_late':
            tracer.detach()
            lab.run_for(.1)
        else:
            tracer.hold('entry')
    else:
        lab.wait(lambda: scrape().get('udp_sessions_active') == before['udp_sessions_active'] - 1, 2, 'slow binding closed')
        lab.wait(lambda: scrape().get('udp_sessions_retiring', 0) == 0, 2, 'slow binding gone')
        lab.backend('A')
    mid = scrape()
    out['mid'] = mid
    owes = [v for v in udp_sockets(lab.proc.pid).values() if v[0] == peer[1]]
    if args.hold and args.fault != 'read_late':
        tracer.detach()
    lab.wait(lambda: scrape().get('udp_sessions_retiring', 0) == 0 and scrape().get('bufs_held') == 0, 2, 'drained')
    lab.run_for(.2)
    quiet = scrape()
    out['drained'] = quiet
    lab.check(mid['udp_sessions_active'] == before['udp_sessions_active'] - 1, 'ledger', f'the refused binding is still active: {mid}')
    r_mid, r_q = lab.series(mid, 'udp_sessions_retiring'), lab.series(quiet, 'udp_sessions_retiring')
    a_mid, a_q = lab.series(mid, 'udp_sessions_allocatable'), lab.series(quiet, 'udp_sessions_allocatable')
    held, pending = mid['bufs_held'], lab.series(mid, 'udp_pending{direction="up"}')
    lab.check(held == pending == len(late), 'ledger', f'{len(late)} requests in hand, {held} buffers held and {pending} sends pending')
    if None not in (r_mid, r_q, a_mid, a_q):
        lab.check(r_mid == bool(late), 'ledger', f'closed binding still owing {len(late)} sends, {r_mid} retiring')
        lab.check(a_mid == per - mid['udp_sessions_active'] - bool(late), 'ledger',
                  f'allocatable {a_mid}, active {mid["udp_sessions_active"]}, {r_mid} slots still retiring')
        lab.check(r_q == 0 and a_q == per - quiet['udp_sessions_active'], 'ledger',
                  f'drained: retiring {r_q} allocatable {a_q}')
    lab.check(owes == [[peer[1], BACKENDS['A'][1]]], 'os', f'the binding\'s port {peer[1]} is not its own any more: {owes}')
    # What it owed went out, whole, once, and from its own port.
    for payload in late:
        got = [(r[0], tuple(r[2])) for r in lab.receipts_of(payload)]
        lab.check(got == [('A', peer)], 'peer', f'{payload}: want one receipt at A from {peer}: {got}')
    ports_rest(lab, mid)
    ports_rest(lab, quiet)
    # A reply to the port at rest reaches nobody.
    n = len(lab.replies)
    lab.udp['A'].sendto(b'late reply', peer)
    lab.run_for(.15)
    lab.check(len(lab.replies) == n, 'peer', f'a reply to a retired binding reached {lab.replies[n:]}')
    total = delta(quiet, init)
    out['total'] = total
    lab.check(total.get('udp_moves_attempted') == 0 and total.get('udp_sessions_moved') == 0, 'ledger',
              'the product moved a flow')
    lab.check(lab.exchange('sib', 'sib:after', SIBLING, 'C') == sib, 'peer', 'sibling VIP binding changed')
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('zl4', type=Path, nargs='?')
    ap.add_argument('--list', action='store_true')
    ap.add_argument('--list-adapter', action='store_true')
    ap.add_argument('--topology', choices=('repeat', 'simul', 'pinned'))
    ap.add_argument('--mode', choices=('control', 'capped'))
    ap.add_argument('--spare', type=int, choices=(1, 2), default=2)
    ap.add_argument('--variant', choices=('standard', 'fresh', 'quiet'), default='standard')
    ap.add_argument('--rate', type=int, choices=(0, 256), default=256)
    ap.add_argument('--order', choices=('0-first', '1-first'), default='0-first')
    ap.add_argument('--hold', type=int, choices=(0, 1), default=1, help='pinned: whether the worker is held')
    ap.add_argument('--fault', choices=('read_late',), help='pinned')
    ap.add_argument('--case', default='', help='what the row says it is')
    args = ap.parse_args()
    if args.list or args.list_adapter:
        print('\n'.join(ADAPTER_ROWS if args.list_adapter else PRODUCT_ROWS))
        return 0
    require(args.zl4 and args.topology and args.mode, 'a binary, a topology and a mode')
    out = {'issue': 187, 'case': args.case, 'topology': args.topology, 'mode': args.mode, 'spare': args.spare,
           'variant': args.variant, 'rate': args.rate, 'order': args.order, 'hold': args.hold, 'checks': {}, 'errors': []}
    status = 2
    lab = None
    try:
        require(os.getuid() != 0, 'must not run as root')
        require(socket.if_nameindex() == [(1, 'lo')], 'needs a fresh netns with only lo')
        require(os.environ.get('ISOLATED_NET') == os.readlink('/proc/self/ns/net'), 'not the wrapper netns')
        q = qdisc()
        out['qdisc_before'] = q
        tbf = [x for x in q if x.get('kind') == 'tbf']
        require(bool(tbf) == bool(args.rate), f'shaping precondition: rate {args.rate}, qdisc {q}')
        lo, hi = map(int, Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split())
        explicit = [p for _, p in (VIP, STATS, *BACKENDS.values(), *CHECKS.values())] + [3000, 3600]
        require(all(not lo <= p <= hi for p in explicit), 'clients and servers outside the automatic range')
        zl4 = args.zl4.resolve()
        out['identity'] = {
            'uname': ' '.join(platform.uname()), 'uid': os.getuid(), 'netns': os.environ['ISOLATED_NET'],
            'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            'zl4_sha256': hashlib.sha256(zl4.read_bytes()).hexdigest(),
            'driver_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            'zl4_version': sp.check_output([zl4, '-V'], stderr=sp.STDOUT, text=True).strip(),
            'port_range': [lo, hi], 'init_port_range': os.environ.get('INIT_PORT_RANGE'),
            'python': platform.python_version(),
        }
        labelled = ADAPTER in out['identity']['zl4_version']
        require(labelled == (args.topology != 'pinned'), f'{args.topology} runs on the {"product" if labelled else "labelled adapter"} alone')
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory(dir='/dev/shm') as shm:
            args.zl4 = zl4
            lab = Lab(args, out, Path(tmp), Path(shm))
            for k in 'ABCD':
                lab.backend(k)
            lab.checks = {k: listen_tcp(a) for k, a in CHECKS.items()}
            try:
                why = {'repeat': run_repeat, 'simul': run_simul, 'pinned': run_pinned}[args.topology](lab, args)
                if why == 'startup':
                    out['errors'].append('[startup] the proxy refused the configuration or failed to start')
            finally:
                rc = lab.stop()
                out['exit'] = rc
                if rc != 0 and 'startup_exit' not in out:
                    out['errors'].append(f'[exit] proxy exit {rc}')
                out['absent'] = sorted(lab.absent)
                if lab.absent:
                    out['errors'].append(f'[ledger] missing series: {sorted(lab.absent)}')
                out['receipts'] = lab.receipts
                out['replies'] = lab.replies
                out['icmp'] = lab.icmp
                if getattr(lab, 'log', None) is not None and lab.log.exists():
                    out['log_events'] = [x for x in lab.log.read_text().splitlines()
                                         if 'zl4_' not in x and '# ' not in x][-80:]
        out['qdisc_after'] = qdisc()
        tbf = [x for x in out['qdisc_after'] if x.get('kind') == 'tbf']
        require(not (tbf and tbf[0].get('drops')), f'the slow path dropped nothing: {tbf}')
        bad = {e[1:e.index(']')] for e in out['errors']}
        out['checks'] = {KINDS[k]: dict(ok=k not in bad, checks=n) for k, n in lab.made.items() if n or k in bad}
        out['checks']['zl4 started, and stopped cleanly'] = dict(ok=not bad & {'startup', 'exit'}, checks=1)
        status = int(bool(out['errors']))
    except (Precondition, OSError, sp.SubprocessError) as e:
        out['precondition'] = f'{type(e).__name__}: {e}'
        status = 2
        if lab is not None:
            out['receipts'] = lab.receipts
            out['replies'] = lab.replies
    cats = {}
    for e in out['errors']:
        cats.setdefault(e[1:e.index(']')], []).append(e)
    out['errors_by_category'] = cats
    out['status'] = status
    print(json.dumps(out, sort_keys=True, default=str))
    return status


if __name__ == '__main__':
    sys.exit(main())
