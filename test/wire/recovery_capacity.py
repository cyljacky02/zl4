#!/usr/bin/env python3
"""#173 Process / Wire: capacity a UDP binding replacement holds for itself.

  product                     the only case for the product: it refuses
                              `min_moves`, and serves the same configuration
                              without it, moving nothing off a DOWN backend.

The product has no movement caller, so every other case runs on #172's
labelled movement test adapter (docs/research/data/2026-12-22-issue172-tip/),
whose plan accepts `min_moves` and whose flows on a DOWN backend ask for a
move with their next datagram. ORDER is the declaration order of backends A,
which answers, and B, which goes silent; RANGE is `small` (40000-40031) or
`actual` (the namespace's default, the guest's own).

  move-ORDER-RANGE-FREE-PHASE one flow on B asks once, with FREE (1, 2, 3)
                              automatic UDP ports left by data and by another
                              program, while B's check is in flight (`probe`:
                              a UDP check holds a source port) or between its
                              checks (`gap`)
  unfunded-ORDER-RANGE        the counterexample: move-..-1-probe without
                              `min_moves`. It must fail: the check in flight
                              holds the port the replacement needs
  silent-ORDER-RANGE          a planted fault: move-..-1-probe in which, from
                              the outage on, the driver forgets the checks A
                              received and leaves what zl4 said of A as it was.
                              It must fail: A went unchecked and nothing said so
  short-ORDER-RANGE           zl4 starts with no port left, so it holds no
                              reservation. Two requests are refused; then a
                              port comes back and the next request moves
  simul-ORDER-RANGE           two reservations, no free port; four flows on B
                              ask in one batch
  ingress-ORDER-RANGE         the backends and a stranger send to the held
                              port before anything has asked to move
  rollback-ORDER-RANGE        connect(2) of the held socket is refused once
  families-ORDER-RANGE        A is IPv4 and B IPv6: a flow moves to A and,
                              with the outage reversed, back to B

The adapter's UDP checks are never funded, so with one port free the two
backends' checks contend for it, and one may go without for as long as that
lasts (#171). It must then be said, for each backend by itself: within the
freshness bound either a check reached it or a turn is counted as an unknown for
want of a source port, and a last result older than the bound is reported stale.
Funded checks, which have ports of their own, are the product's TCP ones
(control_capacity.py).

Seen independently of zl4: every datagram at the backends with its source
port, every reply at the clients, and the kernel's table of UDP sockets with
their inodes, peers and drop counts, matched to zl4's descriptors. A held
reservation is an unconnected zl4 socket in the automatic range. Only then
are zl4's counters compared. Every datagram sent is unique, and must have been
received exactly once, or never if its move was refused.

Prints one JSON row: `checks` name every rule evaluated. Exit 0 pass, 1 a
check failed, 2 the case could not be set up. Run via recovery_capacity.sh.
"""
import argparse
import collections
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import resource
import select
import signal
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import wire_verdict as wv
from control_retirement import NR_CONNECT, Child, Supervisor, launch
from udp_move_transactional import MOVE_REASONS, Precondition, listen_tcp, require

LABEL = 'TEST-ADAPTER-172-movement'
HOST = '127.0.0.1'
VIP = (HOST, 62600)
STATS = (HOST, 62602)
PORTS = {'A': 62610, 'B': 62611}
CHECK_PORTS = {'A': 62620, 'B': 62621}
CLIENT_BASE = 3000
PROBE = bytes.fromhex('f00d')
INTERVAL_MS, TIMEOUT_MS, GAP_MS = 300, 120, 170
# zl4's documented bound on a real result's age (README, "Health checking"), and
# what this driver's own looks may be late by.
FRESH_S, LOOK_S, SLACK_S = (2 * INTERVAL_MS + TIMEOUT_MS) / 1000, .05, .1
DRAIN_MS = 3000
SQ_ENTRIES = 4
RANGES = {'small': (40000, 40031), 'actual': (32768, 60999)}
PLAIN = ('udp_sessions_opened', 'udp_sessions_active', 'udp_sessions_moved', 'udp_moves_attempted', 'udp_moves_deferred',
         'udp_moves_failed', 'udp_dropped', 'conns_rejected', 'connect_failed', 'udp_source_unavailable', 'io_errors',
         'sq_full', 'cq_overflow', 'stale_gen', 'stale_free')
REASONS = tuple(MOVE_REASONS) + ('cell_flows', 'budget')
PAIRS = [f'{o}-{r}' for r in RANGES for o in ('AB', 'BA')]
DIAGONAL = ['AB-small', 'BA-actual']
PRODUCT = ['product']
ADAPTER = ([f'move-{p}-{n}-{phase}' for p in PAIRS for n in (1, 2, 3) for phase in ('probe', 'gap')]
           + [f'{k}-{p}' for k in ('short', 'simul') for p in PAIRS]
           + [f'{k}-{p}' for k in ('ingress', 'rollback', 'families') for p in DIAGONAL])
COUNTEREXAMPLES = [f'{k}-{p}' for k in ('unfunded', 'silent') for p in PAIRS]

Sock = collections.namedtuple('Sock', 'inode family port peer connected queued drops')


def udp_table(but=()):
    """This namespace's UDP sockets, from the kernel, but those on the ports
    `but`: inode -> Sock. The kernel hands a long table out in pieces and can
    skip a socket when another one closes meanwhile, so it is read three
    times; what each socket is comes from the last read that had it."""
    out = {}
    for _ in range(3):
        for family, table in ((4, 'udp'), (6, 'udp6')):
            for line in Path('/proc/net', table).read_text().splitlines()[1:]:
                port = int(line.split(None, 2)[1].rsplit(':', 1)[1], 16)
                if port not in but:
                    f = line.split()
                    out[int(f[9])] = Sock(int(f[9]), family, port, int(f[2].rsplit(':', 1)[1], 16), f[3] == '01',
                                          int(f[4].split(':')[1], 16), int(f[12]))
    return out


class ConnectGate(Supervisor):
    """The supervisor with one more mode: `deny_connect` answers connect(2)
    of the socket with inode `target` with ENETUNREACH."""

    def __init__(self, fd, pid):
        super().__init__(fd)
        self.pid, self.target, self.denied = pid, None, 0

    def refusal(self, mode, nr, args):
        if nr != NR_CONNECT[platform.machine()]:
            return super().refusal(mode, nr, args)
        if mode != 'deny_connect' or os.readlink(f'/proc/{self.pid}/fd/{args[0]}') != f'socket:[{self.target}]':
            return 0
        self.denied += 1
        return errno.ENETUNREACH


class Backend(threading.Thread):
    """A UDP server on a thread of its own: answers data at once while
    `answers`, and a check too. Every receipt is kept."""

    def __init__(self, name, host):
        super().__init__(daemon=True)
        self.host, self.port, self.answers = host, PORTS[name], True
        self.sock = socket.socket(socket.AF_INET6 if ':' in host else socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((host, self.port))
        self.data, self.probes = [], []
        self.start()

    def run(self):
        while True:
            data, peer = self.sock.recvfrom(4096)
            (self.probes if data == PROBE else self.data).append((time.monotonic(), data, peer[1]))
            if self.answers:
                self.sock.sendto(data if data == PROBE else b'R' + data, peer)

    def at(self, token):
        return [port for _, data, port in self.data if data == token]

    def addr(self, port):
        return f'[{self.host}]:{port}' if ':' in self.host else f'{self.host}:{port}'


class Holder:
    """Another program's sockets, on automatic ports of the namespace."""

    def __init__(self, span):
        self.span, self.socks = span, {}

    def take(self, ports):
        for p in ports:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.bind(('0.0.0.0', p))
                self.socks[p] = s
            except OSError as e:
                s.close()
                if e.errno != errno.EADDRINUSE:
                    raise

    def give(self, n):
        ports = sorted(self.socks)[:n]
        for p in ports:
            self.socks.pop(p).close()
        return ports


class Run:
    def __init__(self, zl4, tmp, out):
        self.zl4, self.tmp, self.out = zl4, tmp, out
        self.kind, _, rest = out['case'].partition('-')
        self.order, self.range, *more = (rest or 'AB-small').split('-')
        self.free = int(more[0]) if more else {'unfunded': 1, 'silent': 1, 'ingress': 1, 'rollback': 1, 'families': 3}.get(self.kind, 0)
        self.phase = more[1] if more else 'probe'
        self.moves = {'simul': 2, 'unfunded': 0, 'product': 0}.get(self.kind, 1)
        # A UDP check takes an automatic UDP port while it is in flight, as
        # nothing else of zl4's Control does. A TCP one leaves them alone.
        self.udp_checks = self.kind in ('move', 'unfunded', 'silent')
        self.span = range(RANGES[self.range][0], RANGES[self.range][1] + 1)
        self.sent, self.refused, self.flows, self.replies = [], set(), [], collections.defaultdict(list)
        self.holder = Holder(self.span)
        self.child = self.gate = self.why = None
        self.log = tmp / 'zl4.log'
        self.bindings = set()  # inodes that ever carried a flow
        self.said = None       # what zl4 says of each backend's checks, while watched

    def check(self, name, ok, **seen):
        """One rule; evaluated twice, it must hold twice."""
        prior = self.out['checks'].get(name, {'ok': True})
        self.out['checks'][name] = dict(seen, ok=bool(ok)) if prior['ok'] else prior
        if not ok:
            self.out['failed'] = sorted({*self.out['failed'], name})
        return bool(ok)

    # --- peers -----------------------------------------------------------------
    def pump(self, seconds, enough=lambda: False):
        end = time.monotonic() + seconds
        poll = select.poll()
        for f in self.flows:
            poll.register(f['sock'], select.POLLIN)
        while not enough() and (left := end - time.monotonic()) > 0:
            if self.said is not None and time.monotonic() - self.said[-1][0] >= LOOK_S:
                self.said.append(self.evidence())
            poll.poll(min(left, .005) * 1000)
            for f in self.flows:
                while True:
                    try:
                        data, peer = f['sock'].recvfrom(4096)
                    except BlockingIOError:
                        break
                    self.replies[f['n']].append((data, peer == VIP))
        return enough()

    def wait_for(self, what, seconds, cond):
        if not self.pump(seconds, cond):
            raise Precondition(f'{what} within {seconds} s; log: {self.log.read_text()[-600:]}')

    def wait_log(self, text, count=1):
        self.wait_for(f'log: {text}', 6, lambda: self.log.read_text().count(text) >= count)

    def new_flow(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((HOST, CLIENT_BASE + len(self.flows)))
        s.setblocking(False)
        f = {'n': len(self.flows), 'sock': s, 'at': None, 'port': None}
        self.flows.append(f)
        return f

    def send(self, f, token):
        assert token not in self.sent
        self.sent.append(token)
        f['sock'].sendto(token, VIP)

    def where(self, token):
        return [(k, port) for k, b in self.backends.items() for port in b.at(token)]

    def answered(self, f, token):
        return self.replies[f['n']].count((b'R' + token, True)) == 1

    def exchange(self, f, token):
        """Send, wait for the one answer and 20 ms more. Where it was
        received, if exactly once and answered from the VIP."""
        self.send(f, token)
        self.pump(.6, lambda: self.answered(f, token))
        self.pump(.02)
        got = self.where(token)
        return got[0] if len(got) == 1 and self.answered(f, token) else None

    def on(self, name):
        return [f for f in self.flows if f['at'] == name]

    # --- what the kernel says -----------------------------------------------------
    def inodes(self):
        out = set()
        for fd in os.listdir(f'/proc/{self.pid}/fd'):
            try:
                m = re.match(r'socket:\[(\d+)\]', os.readlink(f'/proc/{self.pid}/fd/{fd}'))
            except OSError:
                continue
            if m:
                out.add(int(m[1]))
        return out

    def look(self):
        """zl4's lasting UDP sockets in the automatic range by inode, and the
        range's ports that nothing lasting holds. A check's own socket comes
        and goes with the check and is neither: it is connected and never
        carried a flow."""
        table = udp_table(self.holder.socks)
        own = self.inodes()
        data = {f['port'] for f in self.flows}
        mine = {i: s for i, s in table.items() if i in own and s.port in self.span}
        self.bindings |= {i for i, s in mine.items() if s.connected and s.port in data}
        passing = {i for i, s in mine.items() if s.connected} - self.bindings
        lasting = {i: s for i, s in mine.items() if i not in passing}
        return lasting, set(self.span) - self.holder.socks.keys() - {s.port for s in lasting.values()}

    def held(self):
        return {i: s for i, s in self.look()[0].items() if not s.connected}

    def in_flight(self, port):
        """Whether a socket on `port` to B's address exists: B's check, still
        waiting. One filtered query, short against the check's timeout."""
        got = sp.run(['ss', '-uanH', 'sport', '=', f':{port}', 'and', 'dport', '=', f':{PORTS["B"]}'],
                     capture_output=True, text=True, timeout=2, check=True)
        return bool(got.stdout.strip())

    def leave_free(self, n):
        """Another program takes every automatic port but `n`. One a check is
        using is had when the check has settled."""
        for _ in range(60):
            left = self.look()[1]
            if not left:
                break
            self.holder.take(left)
            self.pump(.03)
        require(not left, 'the other program could not take every free port')
        self.holder.give(n)
        free = self.look()[1]
        require(len(free) == n, f'{len(free)} free ports, want {n}')
        return len(free)

    # --- zl4 ------------------------------------------------------------------------
    def scrape(self):
        """Every series compared; a missing one is an error, never 0."""
        with socket.create_connection(STATS, 1) as s:
            s.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
            series = wv.samples(wv.document(s.makefile('rb').read()))
        out = {k: wv.value(series, 'zl4_' + k) for k in PLAIN}
        out.update({f'refused.{r}': wv.value(series, 'zl4_udp_moves_refused', reason=r) for r in REASONS})
        out['early'] = wv.value(series, 'zl4_udp_rejected', direction='down', reason='early')
        if self.moves:
            out['refused.recovery'] = wv.value(series, 'zl4_udp_moves_refused', reason='recovery')
            for state in ('requested', 'held', 'outstanding'):
                out[f'recovery.{state}'] = wv.value(series, 'zl4_recovery_reservations', cell='rec', state=state)
            for name in ('granted', 'returned'):
                out[f'recovery.{name}'] = wv.value(series, f'zl4_recovery_{name}', cell='rec')
            out['recovery.port_refused'] = wv.value(series, 'zl4_recovery_acquire_refused', cell='rec', reason='source_port')
            self.why, = (dict(lab)['reason'] for lab in wv.labelled(series, 'zl4_recovery_unavailable', cell='rec'))
        else:
            require(not [n for n, _ in series if n.startswith('zl4_recovery_')], 'recovery series without min_moves')
        return {k: int(v) for k, v in out.items()}

    def evidence(self):
        """(when asked, when answered, {backend: (stale, turns not checked for
        want of a port)}), from one document."""
        t0 = time.monotonic()
        with socket.create_connection(STATS, 1) as s:
            s.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
            series = wv.samples(wv.document(s.makefile('rb').read()))
        of = {k: dict(listener=f'udp/{VIP[0]}:{VIP[1]}', server=i) for i, k in enumerate(self.order)}
        return t0, time.monotonic(), {k: (wv.value(series, 'zl4_health_stale', **lab),
                                          wv.value(series, 'zl4_health_unissued', reason='source_port', **lab)) for k, lab in of.items()}

    @staticmethod
    def changed(after, before):
        return {k: after[k] - before[k] for k in after if after[k] != before[k]}

    def config(self, min_moves=None):
        n = self.moves if min_moves is None else min_moves
        servers = '\n '.join(f'server {self.backends[k].addr(PORTS[k])}'
                             + ('' if self.udp_checks else f' check={self.backends[k].addr(CHECK_PORTS[k])}') for k in self.order)
        return f'''workers 1
affinity off
max_conns 64
buffers 256
buffer_size 2048
sq_entries 256
stats {STATS[0]}:{STATS[1]}
tick {'1s' if self.kind == 'short' else '100ms'}
udp_reuse_after 3s
drain_timeout {DRAIN_MS}ms
cell rec {{
 protect recovery
{f' min_moves {n}' if n else ''}
}}
listen udp {VIP[0]}:{VIP[1]} {{
 cell rec
 idle_timeout 0
 balance round_robin
 health on
 health_interval {INTERVAL_MS}ms
 health_timeout {TIMEOUT_MS}ms
 health_fall 2
 health_rise 2
 {'health_send f00d' if self.udp_checks else ''}
 {servers}
}}
'''

    def start(self):
        cfg = self.tmp / 'zl4.conf'
        cfg.write_text(self.config())
        self.out['config'] = cfg.read_text()
        deny = self.kind == 'rollback'
        self.pid, fd = launch(str(self.zl4), cfg, self.log, notify=deny, connects=deny)
        self.child = Child(self.pid)
        if deny:
            self.gate = ConnectGate(fd, self.pid)
            self.gate.start()
        end = time.monotonic() + 6
        while '1/1 workers running' not in self.log.read_text():
            require(self.child.wait(0)[0] is None and time.monotonic() < end, 'not serving: ' + self.log.read_text()[-900:])
            time.sleep(.005)

    def outage(self, name):
        """`name` stops answering; zl4 says it is DOWN."""
        self.backends[name].answers = False
        if not self.udp_checks:
            self.checks[name].shutdown(socket.SHUT_RDWR)
            self.checks[name].close()
        self.wait_log(f':{PORTS[name]} is DOWN', self.downs[name] + 1)
        self.downs[name] += 1

    def restore(self, name):
        self.backends[name].answers = True
        if not self.udp_checks:
            self.checks[name] = listen(self.backends[name].host, CHECK_PORTS[name])
        self.wait_log(f':{PORTS[name]} is UP', self.downs[name])

    def open_flows(self, n):
        for _ in range(n):
            f = self.new_flow()
            got = self.exchange(f, b'open:%d' % f['n'])
            require(got, f"flow {f['n']} opened nowhere: {self.where(b'open:%d' % f['n'])}")
            f['at'], f['port'] = got
        require(self.on('A') and self.on('B'), 'flows on both backends')

    # --- the rules --------------------------------------------------------------------
    def holds(self, name, n, granted, port=None):
        """`n` whole reservations: as many unconnected zl4 sockets, and the
        counters say so, with `granted` moves given back."""
        held, m = self.held(), self.scrape()
        seen = {k.removeprefix('recovery.'): v for k, v in m.items() if k.startswith('recovery.') and k != 'recovery.port_refused'}
        self.check(name, len(held) == n and (port is None or [s.port for s in held.values()] == [port]) and
                   seen == dict(requested=self.moves, held=n, outstanding=0, granted=granted, returned=granted) and
                   (self.why == 'none') == (n == self.moves), ports=sorted(s.port for s in held.values()), seen=seen, why=self.why)
        return held

    def refuse(self, tag, f, reason='recovery', failed=False, during=lambda: None):
        """One request refused: no peer has it, the binding, its socket and
        every other one stay, and it is counted once."""
        before, (socks, _) = self.scrape(), self.look()
        token = b'refused:' + tag.encode()
        self.refused.add(token)
        self.send(f, token)
        self.pump(.15)
        during()
        delta, (now, _) = self.changed(self.scrape(), before), self.look()
        want = {'udp_moves_attempted': 1, 'udp_moves_failed' if failed else 'udp_moves_deferred': 1, 'udp_dropped': 1,
                f'refused.{reason}': 1, **({'connect_failed': 1} if failed else {})}
        delta.pop('recovery.port_refused', None)  # the tick's own attempts
        self.check('refused.reaches_no_peer', not self.where(token) and not self.answered(f, token), at=self.where(token))
        self.check('refused.counted_once', delta == want, seen=delta, want=want)
        self.check('refused.binding_kept', [s.port for s in now.values() if s.connected] == [s.port for s in socks.values() if s.connected]
                   and any(s.port == f['port'] and s.peer == PORTS[f['at']] for s in now.values()), port=f['port'])
        return socks, now

    def move(self, f, to, granted, ask=None):
        """One request that moves `f` to `to` on a held socket."""
        before, (socks, _) = self.scrape(), self.look()
        held = {i: s for i, s in socks.items() if not s.connected}
        token = b'move:%d' % len(self.sent)
        old = f['port']
        if ask:
            ask(f, token)
        else:
            self.send(f, token)
        self.pump(.4, lambda: self.answered(f, token))
        self.pump(.03)
        at, m = self.where(token), self.scrape()
        self.check('moved.at_the_live_backend_once', len(at) == 1 and at[0][0] == to and self.answered(f, token),
                   at=at, replies=len(self.replies[f['n']]))
        delta = {k: v for k, v in self.changed(m, before).items() if not k.startswith('recovery.')}
        self.check('moved.counted_once', delta == {'udp_moves_attempted': 1, 'udp_sessions_moved': 1, 'udp_sessions_opened': 1}, seen=delta)
        if len(at) != 1:
            return
        f['at'], f['port'] = at[0]
        mine = [i for i, s in held.items() if s.port == f['port']]
        now = self.look()[0]
        self.check('moved.on_the_held_socket', len(mine) == 1 and mine[0] in now and now[mine[0]].connected and
                   now[mine[0]].peer == PORTS[to], port=f['port'], held=sorted(s.port for s in held.values()))
        self.check('moved.next_uses_it', self.exchange(f, b'after:%d' % len(self.sent)) == (to, f['port']))
        self.rested(socks, [old], granted)

    def rested(self, socks, olds, granted):
        """The old bindings' ports rest (`udp_reuse_after`), each still a
        zl4 socket. Only as one is let go does a reservation take a port, so
        the moves cost the others none; then every reservation is whole."""
        most, end = 0, time.monotonic() + 5
        while True:
            now = self.look()[0]
            gone, new = set(socks) - set(now), set(now) - set(socks)
            most = max(most, len(new) - len(gone))
            # Of one look: it reads the ports, then whose they are, and a port
            # let go in between is in neither its old place nor its new one.
            if len(gone) == len(olds) and sum(not s.connected for s in now.values()) == self.moves:
                break
            require(time.monotonic() < end, f'the old ports {olds} rest and are let go: {gone} {new}')
            self.pump(.05)
        self.check('retired.old_socket_gone_one_held_anew', sorted(socks[i].port for i in gone) == sorted(olds) and
                   len(new) == len(olds) and not any(now[i].connected for i in new),
                   gone=[socks[i].port for i in gone], new=[now[i].port for i in new])
        self.check('retired.takes_no_port_before', most <= 0, most=most)
        self.holds('retired.reservation_whole_again', self.moves, granted)

    def unrelated(self, moved):
        """Every flow that did not ask is where it was, B's once it answers
        again, and a flow that moved stays where it moved."""
        self.restore('B')
        for f in self.flows:
            got = self.exchange(f, b'later:%d' % f['n'])
            name = 'moved.stays' if f in moved else 'unrelated.same_binding'
            self.check(name, got == (f['at'], f['port']), flow=f['n'], had=(f['at'], f['port']), got=got)

    # --- the cases ---------------------------------------------------------------------
    def asked_in_phase(self, f, token):
        """Send `token` in the case's phase of B's check, and show the phase
        held until A had it: `probe`, B's check still has its socket after
        that, and B has seen no other; `gap`, its socket was gone before the
        request, and A had it before B's next check. How long this driver's
        own looks take on a busy guest then decides nothing."""
        b = self.backends['B']
        n = len(b.probes)
        self.wait_for("B's next check", 2, lambda: len(b.probes) > n)
        t0, _, port = b.probes[n]
        gap = self.phase == 'gap'
        if gap:
            self.pump(t0 + GAP_MS / 1000 - time.monotonic())
            during = self.in_flight(port)
        asked = time.monotonic()
        self.send(f, token)
        self.pump(.02, lambda: self.answered(f, token))
        if not gap:
            during = self.in_flight(port)
        looked = time.monotonic()
        at_a = next((t for t, data, _ in self.backends['A'].data if data == token), None)
        later = [t for t, _, _ in b.probes[n + 1:]]
        ms = {k: t and round((t - t0) * 1000, 1) for k, t in (('asked', asked), ('at_a', at_a), ('looked', looked))}
        self.out['phases']['ask'] = {'after_check_ms': ms, 'check_in_flight': during}
        until = (at_a or looked) if gap else looked
        require(during != gap and not [t for t in later if t < until] and (not gap or ms['asked'] > TIMEOUT_MS),
                f'the request missed its phase: {ms} ms after the check, in flight {during}')

    def probes_since(self, t0):
        return {k: sum(t0 <= t < t0 + 1 for t, _, _ in b.probes) for k, b in self.backends.items()}

    def judge_evidence(self):
        """Each backend by itself, from its own receipts and what zl4 said
        meanwhile: no longer than the freshness bound without a check or a turn
        counted as unknown, and stale once no check can be younger than that."""
        said, self.said = self.said, None
        if self.kind == 'silent':
            self.forget('A')
            said = [(t0, t1, dict(e, A=said[0][2]['A'])) for t0, t1, e in said]
        out = {}
        for k, b in self.backends.items():
            at = [t for t, _, _ in b.probes]
            silent, unsaid, n = [], [], 0
            for i, (_, asked, now) in enumerate(said):
                until = next(((t, e) for t, _, e in said[i:] if t - asked >= FRESH_S + SLACK_S), None)
                if until and until[1][k][1] == now[k][1] and not any(asked - SLACK_S <= t <= until[0] for t in at):
                    silent.append(round(asked - said[0][0], 2))
            for t0, _, e in said:
                # A check left unanswered is a result only at its timeout.
                last = max((t for t in at if t <= t0), default=0)
                if t0 - last > FRESH_S + TIMEOUT_MS / 1000 + SLACK_S:
                    n += 1
                    if e[k][0] != 1:
                        unsaid.append(round(t0 - said[0][0], 2))
            out[k] = dict(checks=sum(t >= said[0][0] for t in at), unknown=said[-1][2][k][1] - said[0][2][k][1], old=n,
                          silent=silent[:5], unsaid=unsaid[:5])
        self.out['phases']['evidence'] = dict(looks=len(said), seconds=round(said[-1][0] - said[0][0], 2), **out)
        self.check('probes.no_gap_unaccounted', len(said) >= 10 and not any(x['silent'] for x in out.values()), seen=out)
        self.check('probes.old_result_said_stale', not any(x['unsaid'] for x in out.values()), seen=out)

    def forget(self, name):
        """The planted fault: the checks this backend received since the outage."""
        self.backends[name].probes = [p for p in self.backends[name].probes if p[0] < self.watched]

    def case_move(self):
        if self.moves:
            self.holds('start.reservation_held', 1, 0)
        self.open_flows(10)
        free = self.leave_free(self.free)
        f = self.on('B')[0]
        # Silence is no outage yet: B still gets its client's datagram.
        self.backends['B'].answers = False
        self.send(f, b'silent')
        self.pump(.05)
        self.check('outage.silence_moves_nothing', self.where(b'silent') == [('B', f['port'])] and
                   self.scrape()['udp_moves_attempted'] == 0, at=self.where(b'silent'))
        self.wait_log(f':{PORTS["B"]} is DOWN')
        self.downs['B'] = 1
        self.said = [self.evidence()]
        t0 = self.watched = time.monotonic()
        self.pump(1)
        before = self.probes_since(t0)
        t0 = time.monotonic()
        self.move(f, 'A', 1, self.asked_in_phase)
        self.pump(t0 + 1.05 - time.monotonic())
        after = self.probes_since(t0)
        self.judge_evidence()
        self.out['phases']['probes_in_1s'] = {'before': before, 'after': after}
        now_free = len(self.look()[1])
        # The replacement and the refill took none of the ports the checks
        # share. With one, two unfunded checks contend for it whether or not
        # anything moves (#171's subject): at least half of the checks go on,
        # and `judge_evidence` holds zl4 to saying which backend went without.
        self.check('probes.ports_left_as_before', now_free == free, before=free, after=now_free)
        self.check('probes.go_on', min(after.values()) >= 2 if self.free > 1 else sum(after.values()) >= max(2, sum(before.values()) / 2),
                   before=before, after=after)
        self.unrelated([f])

    case_unfunded = case_silent = case_move

    def case_short(self):
        m = self.scrape()
        self.holds('start.none_held', 0, 0)
        self.check('start.shortage_said', self.why == 'source_port' and
                   'recovery: cell rec worker 0 holds 0 of 1' in self.log.read_text(), why=self.why)
        # Data takes exactly the ports given back: zl4 is stopped just after
        # Recovery's own attempt, whose next is a tick of 1 s away.
        self.check('start.asked_again_from_the_tick', self.pump(
            3, lambda: self.scrape()['recovery.port_refused'] > m['recovery.port_refused']))
        os.kill(self.pid, signal.SIGSTOP)
        self.holder.give(6)
        for _ in range(6):
            f = self.new_flow()
            self.send(f, b'open:%d' % f['n'])
        os.kill(self.pid, signal.SIGCONT)
        self.pump(.5, lambda: all(self.answered(f, b'open:%d' % f['n']) for f in self.flows))
        for f in self.flows:
            got = self.where(b'open:%d' % f['n'])
            require(len(got) == 1, f"flow {f['n']}: {got}")
            f['at'], f['port'] = got[0]
        require(not self.held() and not self.look()[1], 'a port is free or held')
        self.outage('B')
        f = self.on('B')[0]
        for tag in ('first', 'second'):
            socks, now = self.refuse(tag, f)
            self.check('refused.no_socket_left', set(socks) == set(now), before=len(socks), after=len(now))
        port, = self.holder.give(1)
        self.pump(3, lambda: len(self.held()) == 1)
        self.holds('returned.port_is_held', 1, 0, port)
        self.move(f, 'A', 1)
        self.check('returned.moved_through_it', f['port'] == port, port=port)
        self.unrelated([f])

    def case_simul(self):
        self.holds('start.reservation_held', 2, 0)
        self.open_flows(12)
        self.leave_free(0)
        self.outage('B')
        movers = self.on('B')[:4]
        require(len(movers) == 4, 'four flows on B')
        before, (socks, _) = self.scrape(), self.look()
        held = sorted(s.port for s in socks.values() if not s.connected)
        os.kill(self.pid, signal.SIGSTOP)
        for f in movers:
            self.send(f, b'burst:%d' % f['n'])
        os.kill(self.pid, signal.SIGCONT)
        self.pump(.4)
        at = {f['n']: self.where(b'burst:%d' % f['n']) for f in movers}
        moved = [f for f in movers if at[f['n']]]
        waiting = [f for f in movers if not at[f['n']]]
        self.refused |= {b'burst:%d' % f['n'] for f in waiting}
        self.check('burst.as_many_as_held_each_once_at_A', len(moved) == 2 and
                   sorted(p for f in moved for p in [w[1] for w in at[f['n']] if w[0] == 'A']) == held and
                   all(len(at[f['n']]) == 1 and self.answered(f, b'burst:%d' % f['n']) for f in moved), at=at, held=held)
        delta = {k: v for k, v in self.changed(self.scrape(), before).items() if not k.startswith('recovery.')}
        self.check('burst.rest_refused_as_recovery', delta == {
            'udp_moves_attempted': 4, 'udp_sessions_moved': 2, 'udp_sessions_opened': 2, 'udp_moves_deferred': 2,
            'refused.recovery': 2, 'udp_dropped': 2}, seen=delta)
        olds = [f['port'] for f in moved]
        for f in moved:
            f['at'], f['port'] = at[f['n']][0]
        now = self.look()[0]
        self.check('burst.rest_keep_their_bindings', all(any(s.port == f['port'] and s.peer == PORTS['B'] for s in now.values())
                                                         for f in waiting) and len(now) == len(socks), before=len(socks), after=len(now))
        self.rested(socks, olds, 2)
        for n, f in enumerate(waiting):
            self.move(f, 'A', 3 + n)
        self.unrelated(movers)

    def case_ingress(self):
        (inode, was), = self.holds('start.reservation_held', 1, 0).items()
        self.open_flows(4)
        self.leave_free(1)
        self.outage('B')
        stranger = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        stranger.bind((HOST, 2999))
        to = (HOST, was.port)
        for s, data in ((self.backends['A'].sock, b'early'), (self.backends['A'].sock, b''), (self.backends['B'].sock, b'early'),
                        (stranger, b'early')):
            s.sendto(data, to)
        self.pump(.05)
        now = self.held()[inode]
        self.check('held.drops_what_arrives', (now.drops - was.drops, now.queued) == (4, 0), dropped=now.drops - was.drops, queued=now.queued)
        f = self.on('B')[0]
        self.move(f, 'A', 1)
        strays = [d.decode() for got in self.replies.values() for d, _ in got if b'early' in d or not d]
        self.check('held.none_reaches_a_client', not strays, got=strays)
        # Nor did any get as far as the look before the first request.
        early = self.scrape()['early']
        self.check('held.none_left_for_the_request', early == 0, seen=early)
        self.unrelated([f])

    def case_rollback(self):
        (inode, _), = self.holds('start.reservation_held', 1, 0).items()
        self.open_flows(4)
        self.leave_free(1)
        self.outage('B')
        f = self.on('B')[0]
        self.gate.target = inode
        self.gate.switch('deny_connect')
        socks, now = self.refuse('connect', f, 'connect', failed=True, during=lambda: self.gate.switch('pass'))
        require(self.gate.denied == 1, f'{self.gate.denied} connects of the held socket denied, want 1')
        self.check('rollback.socket_never_used_again', inode in socks and inode not in now and len(now) == len(socks),
                   had=inode, held=[i for i, s in now.items() if not s.connected])
        self.holds('rollback.reservation_whole', 1, 0)
        self.move(f, 'A', 1)
        self.unrelated([f])

    def case_families(self):
        held = self.held()
        if not self.check('start.one_socket_per_family', sorted(s.family for s in held.values()) == [4, 6] and
                          len({s.port for s in held.values()}) == 2, held=[(s.family, s.port) for s in held.values()]):
            return
        self.open_flows(4)
        self.leave_free(self.free)
        f = self.on('B')[0]
        for n, (down, up, family) in enumerate((('B', 'A', 4), ('A', 'B', 6))):
            if n:
                self.restore('B')
            self.outage(down)
            mine, = [s for s in self.held().values() if s.family == family]
            token = b'family:%d' % family
            got = self.exchange(f, token)
            self.check(f'moved.to_ipv{family}_on_its_held_port', got == (up, mine.port), got=got, held=mine.port)
            if got:
                f['at'], f['port'] = got
            self.wait_for('the old port to rest', 5, lambda: len(self.held()) == 2)
            now = self.held()
            self.check('retired.one_socket_per_family_again', sorted(s.family for s in now.values()) == [4, 6] and
                       mine.inode not in now, held=[(s.family, s.port) for s in now.values()])
        m = self.scrape()
        self.check('moved.reconcile', (m['udp_moves_attempted'], m['udp_sessions_moved'], m['recovery.granted'],
                                       m['recovery.returned'], m['recovery.held']) == (2, 2, 2, 2, 1))
        self.restore('A')

    def case_product(self):
        """The refusal is the plan's, before anything is bound: the ports are
        free afterwards. The same configuration without the line serves."""
        cfg = self.tmp / 'refused.conf'
        cfg.write_text(self.config(1))
        said = {}
        for how, argv in (('check', ['-t']), ('start', [])):
            p = sp.run([self.zl4, *argv, '-c', cfg], capture_output=True, text=True, timeout=10)
            text = p.stdout + p.stderr
            why = [x for x in text.splitlines() if 'min_moves 1 is not supported: this build moves no flow' in x]
            said[how] = {'exit': p.returncode, 'why': why}
            self.check(f'refused.{how}_exits_2_and_says_why', p.returncode == 2 and len(why) == 1 and 'cell rec' in why[0], **said[how])
        self.check('refused.nothing_bound', not [s for s in udp_table().values() if s.port == VIP[1]])
        self.start()
        self.open_flows(6)
        self.check('serves.holds_nothing', not self.held(), held=len(self.held()))
        self.outage('B')
        before = self.scrape()
        for f in self.on('B'):
            self.send(f, b'pinned:%d' % f['n'])
        self.pump(.2)
        self.check('serves.moves_nothing', all(self.where(b'pinned:%d' % f['n']) == [('B', f['port'])] for f in self.on('B')) and
                   not self.changed(self.scrape(), before), delta=self.changed(self.scrape(), before))
        self.unrelated([])

    # --- one run ------------------------------------------------------------------------
    def run(self):
        hosts = {'A': HOST, 'B': '::1' if self.kind == 'families' else HOST}
        self.backends = {k: Backend(k, h) for k, h in hosts.items()}
        self.checks, self.downs = {}, {'A': 0, 'B': 0}
        if not self.udp_checks:
            self.checks = {k: listen(b.host, CHECK_PORTS[k]) for k, b in self.backends.items()}
        if self.kind == 'short':
            self.holder.take(self.span)
            require(len(self.holder.socks) == len(self.span), 'every automatic port')
        try:
            if self.kind != 'product':
                self.start()
            getattr(self, 'case_' + self.kind)()
            counts = collections.Counter(d for b in self.backends.values() for _, d, _ in b.data)
            wrong = {t.decode(): counts[t] for t in self.sent if counts[t] != (t not in self.refused)}
            self.check('run.each_datagram_once_or_refused', not wrong and not counts.keys() - set(self.sent), wrong=wrong,
                       sent=len(self.sent), refused=len(self.refused))
            self.stop()
        finally:
            if self.gate:
                self.gate.done = True
            if self.child:
                self.child.kill()
            self.out['phases']['flows'] = [(f['n'], f['at'], f['port']) for f in self.flows]
            if self.log.exists():
                self.out['log_events'] = [x for x in self.log.read_text().splitlines() if 'zl4_' not in x and '# ' not in x][-40:]

    def stop(self):
        """A held reservation keeps no drain waiting: the run is over at once,
        far from `drain_timeout`, with every reservation given back."""
        t0 = time.monotonic()
        os.kill(self.pid, signal.SIGTERM)
        status, _ = self.child.wait(DRAIN_MS / 1000 + 3)
        ms = round((time.monotonic() - t0) * 1000)
        code = None if status is None else os.waitstatus_to_exitcode(status)
        self.check('stop.clean_at_once', code == 0 and ms < DRAIN_MS / 3, exit=code, ms=ms)
        log = self.log.read_text()
        self.check('stop.counts_flows_alone', f'closing {len(self.flows)} udp sessions' in log)
        said = re.findall(r'recovery: cell rec worker 0 returned (\d+) of (\d+) reservations at stop; granted=(\d+) returned=(\d+)', log)
        self.check('stop.reservations_returned', len(said) == bool(self.moves) and
                   all(int(a) == int(b) == self.moves and c == d for a, b, c, d in said), said=said)


def listen(host, port):
    """`listen_tcp`, for an IPv6 address too."""
    if ':' not in host:
        return listen_tcp((host, port))
    s = socket.socket(socket.AF_INET6)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port))
    s.listen(64)

    def drain():
        while True:
            try:
                s.accept()[0].close()
            except OSError:
                return
    threading.Thread(target=drain, daemon=True).start()
    return s


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--list', action='store_true', help="the product's cases")
    ap.add_argument('--list-adapter', action='store_true', help="the movement adapter's cases")
    ap.add_argument('zl4', type=Path, nargs='?')
    ap.add_argument('--case', choices=PRODUCT + ADAPTER + COUNTEREXAMPLES)
    args = ap.parse_args()
    if args.list or args.list_adapter:
        print('\n'.join(PRODUCT if args.list else ADAPTER))
        return 0
    out = {'issue': 173, 'case': args.case, 'checks': {}, 'failed': [], 'phases': {}}
    status = 2
    try:
        require(os.getuid() != 0, 'must not run as root')
        require(socket.if_nameindex() == [(1, 'lo')], 'needs a fresh netns with only lo')
        require(os.environ.get('ISOLATED_NET') == os.readlink('/proc/self/ns/net'), 'not the wrapper netns')
        zl4 = args.zl4.resolve()
        version = sp.check_output([zl4, '-V'], stderr=sp.STDOUT, text=True).strip()
        out['identity'] = {
            'uname': ' '.join(platform.uname()), 'uid': os.getuid(), 'netns': os.environ['ISOLATED_NET'],
            'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(), 'zl4_version': version,
            'zl4_sha256': hashlib.sha256(zl4.read_bytes()).hexdigest(),
            'driver_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        }
        require((LABEL in version) == (args.case not in PRODUCT), f'{args.case} on the wrong build: {version}')
        # The holder binds every port of the range.
        resource.setrlimit(resource.RLIMIT_NOFILE, (65536, resource.getrlimit(resource.RLIMIT_NOFILE)[1]))
        with tempfile.TemporaryDirectory() as tmp:
            r = Run(zl4, Path(tmp), out)
            got = tuple(map(int, Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split()))
            require(got == RANGES[r.range], f'automatic port range {got}')
            r.run()
        status = int(bool(out['failed']))
    except (Precondition, OSError, ValueError, sp.SubprocessError, wv.MetricsError) as e:
        out['precondition'] = f'{type(e).__name__}: {e}'
    out['verdict'] = ('pass', 'fail', 'error')[status]
    print(json.dumps(out, sort_keys=True))
    return status


if __name__ == '__main__':
    sys.exit(main())
