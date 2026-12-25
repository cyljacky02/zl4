#!/usr/bin/env python3
"""Process / Wire: quiet services beside UDP whose way out of this host is
congested (#167). Run through udp_isolation.sh:

    udp_isolation.py ZL4 SCRATCH --case NAME [--fault NAME] | --list

A UDP datagram gets one send attempt, in either direction. Without room in its
socket's send buffer it is dropped whole and counted in
zl4_udp_failed{direction,reason="send_buffer_full"}. Datagrams that waited
there instead held the worker's relay buffers behind this host's own
congested egress, until no other service had one to receive into.

Four namespaces: C, the busy flows' clients; S, their backend; Q, the clients
and the backends of the quiet services; H, zl4 alone. A row congests H's link
to C (replies), to S (requests) or both. The link to Q is never shaped.

  replies         256 flows of one listener, whose replies all leave by its one
                  socket
  requests_deep   160 flows, each with a socket of its own whose send buffer has
                  room for 92 datagrams, over a 64 MiB device queue that takes
                  all of them
  requests_small  the same flows with `sndbuf 4k`
  two_listeners   two busy listeners of 256 flows each and two workers
  both_mixed      both links at once, 160 flows; datagrams of 0, 64, 1,200, the
                  most that is relayed whole, and one byte more
  stuck_tcp       `replies`, beside TCP relays whose clients do not read before
                  the relief
  burst           none of the above: an ordinary burst is not lost. Bursts of 256
                  replies of 1,200 bytes over 100 Mbit/s, 128 to each of two
                  listeners and all at once, whose `sndbuf` has room for 184;
                  then the same through two listeners with `sndbuf 1`

Phases of all rows but `burst`, from t0:
  quiet      1 s: the flows are open, nothing is offered
  overload   5 s: 12,000 datagrams a second are offered, where the link carries
             51. A worker's 8,192 buffers are gone within 2 s if sends wait
  blocked    1 s: nothing is offered, and the queue of the link still stands
  relief     1 s: the link opens to 200 Mbit/s, which empties the deepest queue
             in under a second and gives no peer more than it can take
  after      1.5 s: one request and its answer with every busy flow
Then the flows end by `idle_timeout`, and zl4 is stopped.

Every datagram carries whose it is and bytes that only it has, except the
empty ones, which are counted by flow. Checks named down_* are about replies,
up_* about requests; the quiet UDP service's datagrams are among them.

A loss that is counted is still a loss: *_goodput asks that what arrives whole
and in its place during the overload, a second after its start, fills the
congested link, whose rate the row sets itself.

A run whose link was not congested throughout, or whose own path lost a
datagram, proves nothing: `error`, never a pass. A row that is red for zl4's
part is `fail` all the same, if the link was congested.

Planted faults, and the checks each turns red, are in FAULTS (--faults).
Prints one JSON row. Exit 0 pass, 1 a check failed, 2 the row says nothing.
"""
import argparse
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import resource
import select
import shutil
import socket
import struct
import sys
import tempfile
import time
import traceback

sys.path.insert(0, str(Path(__file__).resolve().parent))
from udp_reply_identity import Lab, Proxy  # noqa: E402
import wire_verdict as wv  # noqa: E402

QUIET_S, LOAD_S, BLOCKED_S, RELIEF_S, AFTER_S = 1.0, 5.0, 1.0, 1.0, 1.5
LOADED, RELIEVED = QUIET_S + LOAD_S, QUIET_S + LOAD_S + BLOCKED_S     # the ends of `overload` and of `blocked`
END = RELIEVED + RELIEF_S + AFTER_S
PHASES = dict(quiet=(0, QUIET_S), overload=(QUIET_S, LOADED), blocked=(LOADED, RELIEVED),
              relief=(RELIEVED, RELIEVED + RELIEF_S), after=(RELIEVED + RELIEF_S, END))
PROBE_EVERY = .010
ON_TIME = .250          # of a quiet exchange
GOODPUT = .90           # of what the link carries
IDLE_S = 3
EXCHANGE_S = 1.0        # of a busy flow's one exchange after the relief
RATE = 512_000          # bits a second of a congested link
STATS = 28731
VIPS = [('10.61.1.1', 27301 + i) for i in range(4)]
BACKS = [('10.61.2.2', 31301 + i) for i in range(4)]
QUDP, QTCP, STUCK = ('10.61.3.1', 27311), ('10.61.3.1', 27312), ('10.61.3.1', 27313)
STUCK_BYTES, RELAYS = 8 << 20, 4

# `sndbuf` values that every host grants (net.core.wmem_max is 212,992 or more);
# the kernel doubles them and charges 2,304 bytes for a datagram of 1,200.
KERNEL, ROOMY = 106_496, 212_992     # room for 92, as the kernel's own default, and for 184
BURSTS, TINY_BURSTS = 100, 30

CASES = {
    'replies': dict(flows=256, down=12000),
    'requests_deep': dict(flows=160, up=12000, sndbuf=KERNEL),
    'requests_small': dict(flows=160, up=12000, sndbuf='4k'),
    'two_listeners': dict(flows=512, down=12000, listeners=2, workers=2),
    'both_mixed': dict(flows=160, up=5000, down=5000, mixed=True, size=4096, sndbuf=KERNEL),
    'stuck_tcp': dict(flows=256, down=12000, stuck=True),
    'burst': dict(flows=8, listeners=4, idle='60s'),
}
TIMELY = ' '.join(f'quiet_{kind}_on_time.{phase}' for kind in ('udp', 'tcp') for phase in PHASES)
# fault: (its case, the checks it turns red, all and no others; or, after `?`, the preconditions it breaks)
FAULTS = {
    'no_pressure': ('replies', '? congested, down_refused_by_a_full_send_buffer'),
    'path_loss': ('replies', '? down_refused_by_a_full_send_buffer, path_lost_nothing'),
    'late': ('replies', TIMELY),
    'swallow': ('replies', 'quiet_udp_exact quiet_udp_on_time.overload every_loss_counted'),
    'cut_stream': ('replies', 'quiet_tcp_exact'),
    'alter': ('both_mixed', 'down_whole up_whole'),
    'misdeliver': ('both_mixed', 'down_right_peer up_right_peer'),
    'twice': ('both_mixed', 'down_once up_once down_delivered_is_completed up_delivered_is_completed every_loss_counted'),
    'forget': ('both_mixed', 'down_delivered_is_completed up_delivered_is_completed every_loss_counted'),
    'misread': ('replies', 'down_ledger_adds_up up_ledger_adds_up dropped_adds_up one_attempt_each every_loss_counted'),
    'half_rate': ('both_mixed', 'down_goodput up_goodput'),
    'hold': ('replies', 'buffers_back_while_blocked'),
    'mute': ('replies', 'every_flow_exchanges'),
    'slow': ('replies', 'every_exchange_on_time'),
    'linger': ('replies', 'no_descriptor_left nothing_held_at_the_end'),
    'no_route': ('replies', 'io_errors_0 one_attempt_each'),
    'killed': ('replies', 'exit_0'),
    'cut_stuck': ('stuck_tcp', 'stuck_tcp_exact'),
    'kernel_buffer': ('burst', 'burst_all_arrive burst_none_refused'),
    'roomy_control': ('burst', 'tiny_buffer_loses'),
    'uncounted': ('burst', 'tiny_buffer_losses_counted'),
}
now = time.monotonic


class Precondition(Exception):
    pass


def require(ok, what):
    if not ok:
        raise Precondition(what)


# ---------------------------------------------------------------------------
# datagrams
# ---------------------------------------------------------------------------

HEAD = struct.Struct('!BBHII')      # kind, listener, flow, number, size
BODY = [memoryview(hashlib.shake_256(b'body%d' % i).digest(9000)) for i in range(251)]
# A kind is one series of numbers in one direction. Requests: o opens the flow,
# q is offered, x is the exchange after the relief. Replies: O, r, X.
UP, DOWN = b'oqx', b'OrX'
OWN = 64            # size of all but the offered ones


def datagram(kind, k, flow, seq, size):
    if size < HEAD.size:
        return b''
    return HEAD.pack(kind, k, flow, seq, size) + BODY[(seq * 7 + flow * 13 + kind) % 251][:size - HEAD.size]


def on_wire(size):
    """What the link's shaper counts for a datagram: each packet's Ethernet and
    IPv4 headers, and the UDP header once."""
    return size + 8 + 34 * -(-(size + 8) // 1480)


class Received:
    """What one side received, held against what can have been sent to it."""

    def __init__(self, kinds, sizes, window, fault):
        self.kinds, self.sizes, self.window, self.fault = kinds, {OWN, *sizes}, window, fault
        self.n = 0                              # all of it, empty ones too
        self.seen, self.empty = set(), {}       # flow -> how many
        self.damaged, self.astray, self.twice = [], [], []
        self.useful = [0, 0]                    # bytes in the window: of payload, on the wire

    def take(self, m, src, listener, flow, right=True):
        """One datagram on a socket of `listener`. `flow` is whose it is by the
        address it came to or from, None for nobody's. True for one that was
        sent, for the first time, to whom it was meant."""
        self.n += 1
        if self.fault and self.n > 200 and len(m) > HEAD.size:      # as if zl4 had done it, once
            fault, self.fault = self.fault, None
            if fault == 'forget':
                self.n -= 1
            elif fault == 'alter':
                m = m[:-1] + bytes([m[-1] ^ 1])
            elif fault == 'misdeliver':
                kind, k, f, seq, size = HEAD.unpack_from(m)
                m = datagram(kind, k, f + 1, seq, size)
            elif fault == 'twice':
                self.take(m, src, listener, flow, right)
        if not right or flow is None:
            self.astray.append(('address', src, len(m)))
            return False
        t = now()
        inside = self.window[0] <= t < self.window[1]
        if not m:
            self.empty[flow] = self.empty.get(flow, 0) + 1
            self.useful[1] += inside * on_wire(0)
            return True
        kind, k, f, seq, size = HEAD.unpack_from(m) if len(m) >= HEAD.size else (0,) * 5
        if kind not in self.kinds or size not in self.sizes or m != datagram(kind, k, f, seq, size):
            self.damaged.append((flow, len(m), m[:HEAD.size].hex()))
            return False
        if (k, f) != (listener, flow):
            self.astray.append(('flow', flow, f, k))
            return False
        if (kind, f, seq) in self.seen:
            self.twice.append((kind, f, seq))
            return False
        self.seen.add((kind, f, seq))
        if inside:
            self.useful[0] += size
            self.useful[1] += on_wire(size)
        return True

    def said(self):
        return dict(n=self.n, damaged=self.damaged[:5], astray=self.astray[:5], twice=self.twice[:5], empty=self.empty, useful=self.useful)


def many(s):
    """What waits on `s`, and from whom."""
    while True:
        try:
            yield s.recvfrom(65536, socket.MSG_DONTWAIT)
        except BlockingIOError:
            return


# ---------------------------------------------------------------------------
# peers, each a process of its own that knows only what it sent and received
# ---------------------------------------------------------------------------

class Offer:
    """`pps` datagrams a second through the overload, over all flows in turn."""

    def __init__(self, pps, t0, flows, sizes):
        self.pps, self.t0, self.flows, self.sizes, self.i = pps or 0, t0 + QUIET_S, flows, sizes, 0
        self.want = round(self.pps * LOAD_S)
        self.empty = {}             # flow -> how many of its were empty

    def ready(self):
        """How many are due and not sent. After the overload, none."""
        t = now() - self.t0
        return min(self.want, int(t * self.pps)) - self.i if 0 < t < LOAD_S + .05 else 0

    def due(self):
        """(flow, number, size) of the next few."""
        for _ in range(min(32, self.ready())):
            i, self.i = self.i, self.i + 1
            f, size = i % self.flows, self.sizes[i % len(self.sizes)]
            if not size:
                self.empty[f] = self.empty.get(f, 0) + 1
            yield f, i, size


def clients(ctl, socks, plan, window, fault):
    """The busy flows' clients: a socket each, flow f on listener f % n."""
    n, ls = len(socks), plan['listeners']
    vip = [VIPS[f % ls] for f in range(n)]
    poll = select.epoll()
    of = {s.fileno(): f for f, s in enumerate(socks)}
    for fd in of:
        poll.register(fd, select.EPOLLIN)
    opened, exchanged, asked, sent = set(), {}, {}, 0
    got = Received(DOWN, plan['down_whole'], window, None)

    def send(kind, f, seq, size):
        nonlocal sent
        socks[f].sendto(datagram(kind, f % ls, f, seq, size), vip[f])
        sent += 1

    def read(wait):
        for fd, _ in poll.poll(wait):
            f = of[fd]
            for m, src in many(socks[f]):
                if got.take(m, src, f % ls, f, src == vip[f]) and m:
                    if m[0] == DOWN[0]:
                        opened.add(f)
                    elif m[0] == DOWN[2]:
                        exchanged.setdefault(f, now())
    # Every flow is open before anything is congested.
    for attempt in range(20):
        for f in sorted(set(range(n)) - opened):
            send(UP[0], f, attempt, OWN)
            if f % 32 == 31:
                read(.002)
        end = now() + .25
        while len(opened) < n and now() < end:
            read(.01)
        if len(opened) == n:
            break
    ctl.send(len(opened))
    t0 = ctl.recv()
    got.window, got.fault = window, fault
    window[:] = [t0 + QUIET_S + 1, t0 + LOADED]
    offer = Offer(plan['up'], t0, n, plan['up_sizes'])
    while not ctl.poll():
        for f, i, size in offer.due():
            send(UP[1], f, i, size)
        if len(asked) < n and now() >= t0 + RELIEVED + RELIEF_S + len(asked) * .3 / n:
            f = len(asked)
            asked[f] = now() - (EXCHANGE_S if fault == 'slow' else 0)
            if not (fault == 'mute' and f == 7):
                send(UP[2], f, 0, OWN)
        elif fault == 'linger' and now() > t0 + END:
            send(UP[2], 0, sent, OWN)
            time.sleep(.2)
        read(0 if offer.ready() > 0 else .001)
    ctl.recv()
    waits = [exchanged[f] - t for f, t in asked.items() if f in exchanged]
    ctl.send(dict(got.said(), sent=sent, offered=offer.i, want=offer.want, empties=offer.empty, asked=len(asked),
                  exchanged=len(waits), slowest_ms=round(max(waits, default=0) * 1e3, 1)))


def backend(ctl, socks, plan, window, fault):
    """The busy listeners' backend, a socket each. It answers `o` and `x`, and
    offers replies to the flows it has heard of."""
    got, sent, offer = Received(UP, plan['up_whole'], window, None), 0, None
    flows, home = {}, {}            # (listener, source) -> flow; flow -> (socket, source)
    shared = []                     # a flow that came from two sources, or two from one
    ctl.send('ready')
    while True:
        busy = offer and offer.ready() > 0
        for s in select.select([*socks, ctl], [], [], 0 if busy else .001 if offer and offer.i < offer.want else .01)[0]:
            if s is ctl:
                t0 = ctl.recv()
                if t0 == 'stop':
                    ctl.send(dict(got.said(), sent=sent, offered=offer.i, want=offer.want, empties=offer.empty, shared=shared[:5]))
                    return
                got.fault = fault
                window[:] = [t0 + QUIET_S + 1, t0 + LOADED]
                offer = Offer(plan['down'], t0, plan['flows'], plan['down_sizes'])
                continue
            k = socks.index(s)
            for m, src in many(s):
                if len(m) >= HEAD.size and m[0] == UP[0]:
                    f = HEAD.unpack_from(m)[2]
                    if flows.setdefault((k, src), f) != f or home.setdefault(f, (s, src)) != (s, src):
                        shared.append((f, src, home[f][1]))
                f = flows.get((k, src))
                if got.take(m, src, k, f) and m and m[0] != UP[1]:
                    s.sendto(datagram(DOWN[UP.index(m[0])], k, f, HEAD.unpack_from(m)[3], OWN), src)
                    sent += 1
        for f, i, size in offer.due() if offer else ():
            s, src = home[f]
            s.sendto(datagram(DOWN[1], f % plan['listeners'], f, i, size), src)
            sent += 1


Q_SIZES, T_SIZES = (12, 64, 1200, 1472), (16, 1000)


def quiet_udp(i):
    return i.to_bytes(4, 'big') + BODY[i % 251][:Q_SIZES[i % 4] - 4]


def quiet_tcp(i):
    return bytes(BODY[i % 251][:T_SIZES[i % 2]])


def quiet_backend(ctl, udp, listener, fault):
    """Echoes both quiet services."""
    seen, strange, n = {}, 0, 0
    conns, streams, held = {}, [], []       # held: what the fault keeps back, in order of time
    while True:
        for s in select.select([ctl, udp, listener, *conns], [], [], max(0, held[0][0] - now()) if held else 1)[0]:
            if s is ctl:
                ctl.recv()
                ctl.send(dict(n=sum(seen.values()), distinct=len(seen), strange=strange, streams=[(c[0], c[1].hexdigest()) for c in streams]))
                return
            if s is udp:
                for m, a in many(udp):
                    n += 1
                    i = int.from_bytes(m[:4], 'big')
                    seen[i] = seen.get(i, 0) + 1
                    strange += m != quiet_udp(i)
                    if fault == 'late' and n % 10 == 0:
                        held.append((now() + ON_TIME + .05, udp.sendto, m, a))
                    elif not (fault == 'swallow' and i == 300):
                        udp.sendto(m, a)
            elif s is listener:
                c = listener.accept()[0]
                c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                conns[c] = [0, hashlib.sha256()]
                streams.append(conns[c])
            else:
                m = s.recv(65536)
                if not m:
                    s.close()
                    del conns[s]
                    continue
                conns[s][0] += len(m)
                conns[s][1].update(m)
                if fault == 'cut_stream' and conns[s][0] > 200_000:
                    m, fault = m[:-1] + bytes([m[-1] ^ 1]), None
                if fault == 'late':         # a second in three; a stream keeps its order
                    held.append((max(now() + (ON_TIME + .05 if now() % .9 < .3 else 0), held[-1][0] if held else 0), s.sendall, m))
                else:
                    s.sendall(m)
        while held and held[0][0] <= now():
            _, send, *what = held.pop(0)
            send(*what)


def prober(ctl, udp, tcp):
    """The quiet client. Sends by the clock and never waits for an answer."""
    ctl.send('ready')
    t0 = ctl.recv()
    n = round(END / PROBE_EVERY)
    sent, back = [[0.0] * n, [0.0] * n], [[None] * n, [None] * n]
    due = [(t0 + (i + kind / 2) * PROBE_EVERY, kind, i) for i in range(n) for kind in (0, 1)]
    at, strange, twice, slip, out, ends, got, offered = 0, 0, 0, 0, b'', [], 0, 0
    want, answered = hashlib.sha256(), hashlib.sha256()
    tcp.setblocking(False)
    while at < len(due) or now() < t0 + END + 2 and (ends or None in back[0]):
        while at < len(due) and due[at][0] <= now():
            t, kind, i = due[at]
            at += 1
            sent[kind][i] = now()
            slip = max(slip, sent[kind][i] - t)
            if kind == 0:
                udp.sendto(quiet_udp(i), QUDP)
            else:
                m = quiet_tcp(i)
                want.update(m)
                out += m
                offered += len(m)
                ends.append((offered, i))
        if out:
            try:
                out = out[tcp.send(out):]
            except BlockingIOError:
                pass
        until = due[at][0] if at < len(due) else t0 + END + 2
        for s in select.select([udp, tcp], [tcp] if out else [], [], max(0, min(.05, until - now())))[0]:
            t = now()
            if s is udp:
                for m, a in many(udp):
                    i = int.from_bytes(m[:4], 'big')
                    if a != QUDP or i >= n or not sent[0][i] or m != quiet_udp(i):
                        strange += 1
                    elif back[0][i]:
                        twice += 1
                    else:
                        back[0][i] = t
                continue
            m = tcp.recv(65536)
            if not m:
                ends = []
                break
            answered.update(m)
            got += len(m)
            while ends and ends[0][0] <= got:
                back[1][ends.pop(0)[1]] = t
    tcp.setblocking(True)
    tcp.settimeout(2)
    eof = False
    try:
        tcp.shutdown(socket.SHUT_WR)
        eof = tcp.recv(1) == b''
    except OSError:
        pass
    tcp.close()
    waits = [[(s - t0, None if b is None else b - s) for s, b in zip(*x)] for x in zip(sent, back)]
    ctl.send(dict(waits=waits, strange=strange, twice=twice, slip_ms=round(slip * 1e3, 1), sent=n, received=sum(b is not None for b in back[0]) + twice + strange,
                  exact=eof and offered == got and want.digest() == answered.digest(), stream=(offered, want.hexdigest())))


def stuck(ctl, listener, begin, ns, fault):
    """TCP relays whose servers write all they have, and whose clients read
    nothing before the relief."""
    os.setns(ns, os.CLONE_NEWNET)
    data = hashlib.shake_256(b'stuck').digest(1 << 20) * (STUCK_BYTES >> 20)
    pairs = []

    def connect():
        for _ in range(RELAYS):
            c = socket.create_connection(STUCK, 2)
            s = listener.accept()[0]
            s.setblocking(False)
            pairs.append(dict(c=c, s=s, left=memoryview(data), got=0, sha=hashlib.sha256(), eof=False))

    def write():
        for p in pairs:
            try:
                while p['left']:
                    p['left'] = p['left'][p['s'].send(p['left'][:1 << 17]):]
                    if not p['left']:
                        p['s'].shutdown(socket.SHUT_WR)
            except BlockingIOError:
                pass
    if not begin:
        connect()
        for _ in range(20):
            write()
            time.sleep(.02)
    ctl.send('ready')
    t0 = ctl.recv()
    while now() < t0 + RELIEVED:
        if not pairs and now() > t0 + begin:
            connect()
        write()
        time.sleep(.01)
    unread = [len(p['left']) for p in pairs]
    while not all(p['eof'] for p in pairs) and now() < t0 + END + 1:
        write()
        for c in select.select([p['c'] for p in pairs if not p['eof']], [], [], .01)[0]:
            p = next(p for p in pairs if p['c'] is c)
            m = c.recv(1 << 18)
            if fault == 'cut_stuck' and p['got'] > 1 << 20 and m:
                m, fault = m[1:], None
            p['got'] += len(m)
            p['sha'].update(m)
            p['eof'] = not m
    ctl.send(dict(unwritten_at_relief=unread, exact=[p['eof'] and p['got'] == len(data) and p['sha'].digest() == hashlib.sha256(data).digest() for p in pairs]))
    for p in pairs:
        p['c'].close()
        p['s'].close()


# ---------------------------------------------------------------------------
# what zl4 and the kernel say
# ---------------------------------------------------------------------------

def scrape():
    with socket.create_connection(('127.0.0.1', STATS), 5) as c:
        c.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
        return wv.samples(wv.document(c.makefile('rb').read()))


def total(m, name, **match):
    return int(sum(wv.labelled(m, 'zl4_' + name, **match).values()))


def snmp(lab, ns):
    lab.enter(ns)
    lines = [ln.split() for ln in Path('/proc/thread-self/net/snmp').read_text().splitlines()]
    return {f'{a[0]}{k}': int(v) for a, b in zip(lines[::2], lines[1::2]) for k, v in zip(a[1:], b[1:])}


def link_drops(lab, ns):
    lab.enter(ns)
    lines = Path('/proc/thread-self/net/dev').read_text().splitlines()[2:]
    return sum(int(f[3]) + int(f[11]) for f in (ln.split(':')[1].split() for ln in lines))


def shaper(lab, dev):
    q = json.loads(lab.sh('H', f'tc -s -j qdisc show dev {dev}0'))[0]
    return dict(queued=q['qlen'], bytes=q['backlog'], drops=q['drops'], sent=q['packets'])


def fds(pid):
    return len(os.listdir(f'/proc/{pid}/fd'))


# ---------------------------------------------------------------------------
# a row
# ---------------------------------------------------------------------------

def topology(lab):
    for n in 'HCSQ':
        lab.add(n)
    for i, (n, dev) in enumerate((('C', 'down0'), ('S', 'up0'), ('Q', 'quiet0')), 1):
        lab.veth('H', dev, n, 'eth0')
        lab.addr('H', dev, f'10.61.{i}.1/24')
        lab.addr(n, 'eth0', f'10.61.{i}.2/24')
    lab.sh('C', 'ip addr add 10.61.1.3/24 dev eth0')
    for n in 'HQ':      # so that no kernel's buffers take in all that a stuck relay is sent
        lab.sh(n, 'sysctl -q -w net.ipv4.tcp_rmem="4096 131072 1048576" net.ipv4.tcp_wmem="4096 16384 1048576"')


def config(plan):
    ls = plan['listeners']
    text = f"""workers {plan.get('workers', 1)}
affinity off
stats 127.0.0.1:{STATS}
tick 20ms
drain_timeout 1s
udp_reuse_after 1s
udp_reuse_dir {plan['shm']}
"""
    if 'size' in plan:
        text += f'buffer_size {plan["size"]}\n'
    for i, ((h, p), (bh, bp)) in enumerate(list(zip(VIPS, BACKS))[:ls]):
        size = plan['sndbufs'][i] if 'sndbufs' in plan else plan.get('sndbuf')
        sndbuf = f' sndbuf {size}\n' if size else ''
        text += f'listen udp {h}:{p} {{\n idle_timeout {plan.get("idle", f"{IDLE_S}s")}\n{sndbuf} server {bh}:{bp}\n}}\n'
    return text + f"""listen udp {QUDP[0]}:{QUDP[1]} {{
 idle_timeout {IDLE_S}s
 server 10.61.3.2:31311
}}
listen tcp {QTCP[0]}:{QTCP[1]} {{ server 10.61.3.2:31312 }}
listen tcp {STUCK[0]}:{STUCK[1]} {{ server 10.61.3.2:31313 }}
"""


class Roles:
    """The peers' processes."""

    def __init__(self):
        self.mp, self.p, self.ctl = multiprocessing.get_context('fork'), {}, {}

    def start(self, name, f, *args):
        mine, theirs = self.mp.Pipe()

        def body():
            try:
                f(theirs, *args)
            except BaseException:  # noqa: BLE001 - the row says it
                theirs.send(dict(crashed=traceback.format_exc()[-1500:]))
        self.p[name], self.ctl[name] = self.mp.Process(target=body, daemon=True), mine
        self.p[name].start()

    def hear(self, name, timeout):
        require(self.ctl[name].poll(timeout), f'{name} said nothing in {timeout} s')
        got = self.ctl[name].recv()
        if isinstance(got, dict) and 'crashed' in got:
            raise RuntimeError(f'{name} crashed: {got["crashed"]}')
        return got

    def ask(self, name, timeout=5):
        self.ctl[name].send('stop')
        return self.hear(name, timeout)

    def end(self):
        for p in self.p.values():
            p.kill()
            p.join()


def start(lab, a, plan, uid, gid):
    """zl4, with room for 4,096 threads: where sends wait the kernel can make one
    for each, until the guest has none left for this driver's own programs."""
    was = resource.getrlimit(resource.RLIMIT_NPROC)
    resource.setrlimit(resource.RLIMIT_NPROC, (4096, 4096))
    try:
        return Proxy(lab, 'H', a.binary, a.scratch, config(plan), uid, gid, STATS, plan.get('workers', 1))
    finally:
        resource.setrlimit(resource.RLIMIT_NPROC, was)


def lost_on_the_way(lab, links):
    """What the path lost of itself, by the kernel's counts."""
    host = snmp(lab, 'H')
    return dict(shaper=sum(q['drops'] for q in links.values()), links=sum(link_drops(lab, n) for n in 'HCSQ'),
                peers=sum(x[k] for x in (snmp(lab, n) for n in 'CSQ') for k in ('Udp:InErrors', 'Udp:NoPorts', 'Ip:ReasmFails')),
                host=host['Ip:ReasmFails'] + host['Udp:InCsumErrors'])


def burst(lab, row, a, uid, gid, shm):
    """One burst after another, each read to its end before the next."""
    fault, checks, pre = a.fault, row['checks'], row['preconditions']
    roomy, tiny = KERNEL if fault == 'kernel_buffer' else ROOMY, ROOMY if fault == 'roomy_control' else 1
    plan = dict(CASES['burst'], shm=shm, sndbufs=[roomy, roomy, tiny, tiny])
    n, per = plan['flows'], 16
    topology(lab)
    backs = [lab.udp('S', socket.AF_INET, b) for b in BACKS]
    got = Received(DOWN, [1200], (0, 0), None)
    poll, socks, home = select.epoll(), {}, {}

    def read(want, quiet):
        """How many more came, until `want` have or none does for `quiet` seconds."""
        before = got.n
        while got.n - before < want and (ready := poll.poll(quiet)):
            for fd, _ in ready:
                s, k, f = socks[fd]
                for m, src in many(s):
                    got.take(m, src, k, f, src == VIPS[k])
        return got.n - before
    proxy = start(lab, a, plan, uid, gid)
    try:
        require(proxy.wait_ready(), 'zl4 serves: ' + proxy.log()[-1500:])
        for k, back in enumerate(backs):
            back.settimeout(2)
            back.setsockopt(socket.SOL_SOCKET, 32, 8 << 20)     # SO_SNDBUFFORCE
            for f in range(k * n, k * n + n):
                s = lab.udp('C', socket.AF_INET, ('10.61.1.2', 0))
                s.setsockopt(socket.SOL_SOCKET, 33, 8 << 20)     # SO_RCVBUFFORCE
                poll.register(s.fileno(), select.EPOLLIN)
                socks[s.fileno()] = s, k, f
                s.sendto(datagram(UP[0], k, f, 0, OWN), VIPS[k])
                m, home[f] = back.recvfrom(65536)
                require(m == datagram(UP[0], k, f, 0, OWN), 'every flow opens')
            back.setsockopt(socket.SOL_UDP, 103, 1200)      # UDP_SEGMENT: a flow's part leaves in one call
        lab.sh('H', f'tc qdisc add dev down0 root tbf rate 100mbit burst 15400 limit {64 << 20}')     # 25 ms a burst: no sender is slower
        lab.enter('H')
        full = [0]
        for first, bursts in ((0, BURSTS), (2, TINY_BURSTS)):
            before, arrived, size = got.n, [], 2 * n * per
            for b in range(bursts):
                began = now()
                for f in range(first * n, (first + 2) * n):
                    k = f // n
                    backs[k].sendto(b''.join(datagram(DOWN[1], k, f, b * per + i, 1200) for i in range(per)), home[f])
                arrived.append(read(size, .05))
                time.sleep(max(0, began + .04 - now()))
            read(size, .3)
            m = scrape()
            full.append(total(m, 'udp_failed', direction='down', reason='send_buffer_full'))
            row['tiny' if first else 'roomy'] = dict(bursts=bursts, size=size, least=min(arrived), most=max(arrived), sent=bursts * size,
                                                     arrived=got.n - before, refused=full[-1] - full[-2])
        row['link'] = dict(down=shaper(lab, 'down'))
        lost = row['lost_on_the_way'] = lost_on_the_way(lab, row['link'])
        row['exit'] = proxy.stop()
    finally:
        if proxy.p.poll() is None:
            proxy.p.kill()
            proxy.p.wait()
    pre['path_lost_nothing'], pre['congested'] = not any(lost.values()), True
    roomy, tiny = row['roomy'], row['tiny']
    checks['burst_all_arrive'] = roomy['arrived'] == roomy['sent']
    checks['burst_none_refused'] = roomy['refused'] == 0
    checks['tiny_buffer_loses'] = tiny['arrived'] < .9 * tiny['sent']
    checks['tiny_buffer_losses_counted'] = tiny['sent'] - tiny['arrived'] == tiny['refused'] + (fault == 'uncounted')
    checks['down_whole'], checks['down_right_peer'], checks['down_once'] = not got.damaged, not got.astray, not got.twice
    checks['io_errors_0'] = total(m, 'io_errors') == 0
    checks['exit_0'] = row['exit'] == 0


def exercise(case, lab, row, a, uid, gid, shm, roles):
    plan = dict(dict(listeners=1, up=None, down=None, shm=shm), **CASES[case])
    fault, checks, pre = a.fault, row['checks'], row['preconditions']
    topology(lab)
    shaped = [d for d in ('down', 'up') if plan[d]]

    def udp(ns, addr, room=0):
        s = lab.udp(ns, socket.AF_INET, addr)
        s.setblocking(True)
        if room:
            s.setsockopt(socket.SOL_SOCKET, 33, room)       # SO_RCVBUFFORCE: the peers are not where it is lost
        return s
    flows = [udp('C', (f'10.61.1.{3 if f < 8 else 2}', 0), 8 << 20) for f in range(plan['flows'])]
    backs = [udp('S', b, 128 << 20) for b in BACKS[:plan['listeners']]]
    lab.enter('Q')
    q_tcp, s_tcp = (socket.create_server(('10.61.3.2', p), backlog=16) for p in (31312, 31313))
    q_udp, probe = udp('Q', ('10.61.3.2', 31311), 4 << 20), udp('Q', ('10.61.3.2', 0), 4 << 20)
    proxy = start(lab, a, plan, uid, gid)
    try:
        require(proxy.wait_ready(), 'zl4 serves: ' + proxy.log()[-1500:])
        up_max, down_max = proxy.limits()[f'{VIPS[0][0]}:{VIPS[0][1]}']
        row['limits'] = dict(up=up_max, down=down_max)
        for d, most in (('up', up_max), ('down', down_max)):
            # Seven sizes, over a number of flows that seven does not divide.
            plan[d + '_sizes'] = (1200, 0, 64, most, 1200, most + 1, 300) if plan.get('mixed') else (1200,)
            plan[d + '_whole'] = [s for s in plan[d + '_sizes'] if s <= most]
        lab.enter('H')
        fds0 = fds(proxy.p.pid)
        window = [0, 0]
        roles.start('backend', backend, backs, plan, window, fault)
        roles.hear('backend', 5)
        roles.start('clients', clients, flows, plan, window, fault)
        require(roles.hear('clients', 10) == plan['flows'], 'every busy flow opens')
        roles.start('quiet_backend', quiet_backend, q_udp, q_tcp, fault)
        lab.enter('Q')
        tcp = socket.create_connection(QTCP, 2)
        tcp.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        roles.start('prober', prober, probe, tcp)
        tcp.close()
        roles.hear('prober', 5)
        others = ['prober']
        if plan.get('stuck') or fault == 'hold':
            roles.start('stuck', stuck, s_tcp, 0 if plan.get('stuck') else QUIET_S + 2, lab.fds['Q'], fault)
            roles.hear('stuck', 5)
            others.append('stuck')
        t0 = now() + .1
        for name in ('backend', 'clients', *others):
            roles.ctl[name].send(t0)

        # -- watched from outside ------------------------------------------------
        lab.enter('H')
        looks, queues = [], {d: [] for d in shaped}

        def look():
            m = scrape()
            looks.append(dict(t=round(now() - t0, 3), held=total(m, 'bufs_held'), pending=total(m, 'udp_pending')))
            return looks[-1]

        def watch(until, queue=False):
            while now() < t0 + until:
                look()
                for d in shaped if queue else ():
                    queues[d].append(shaper(lab, d))
                time.sleep(max(0, min(.1, t0 + until - now())))
        watch(QUIET_S - .1)
        # What the stuck relays hold stays held: that much is not UDP's.
        base = row['held_by_tcp'] = min(x['held'] for x in looks[-3:])
        rate = RATE * (1000 if fault == 'no_pressure' else .5 if fault == 'half_rate' else 1)
        for d in shaped:
            lab.sh('H', f'tc qdisc add dev {d}0 root tbf rate {rate:.0f} burst 1540 limit {20000 if fault == "path_loss" else 64 << 20}')
        watch(QUIET_S + .5)
        if fault == 'no_route':
            lab.sh('H', 'ip route add unreachable 10.61.1.3')
            watch(QUIET_S + 1)
            lab.sh('H', 'ip route del unreachable 10.61.1.3')
        watch(LOADED, queue=True)
        # Nothing is offered any more, and the link is as slow as it was.
        time.sleep(.05)
        back = None
        while now() < t0 + RELIEVED - .1:
            x = look()
            if x['held'] <= base and x['pending'] == 0:
                back = x['t'] - LOADED
                break
            time.sleep(.01)
        still = {d: shaper(lab, d) for d in shaped}
        row['blocked'] = dict(looks[-1], back_after_s=back, link=still)
        time.sleep(max(0, t0 + RELIEVED - now()))
        for d in shaped:
            lab.sh('H', f'tc qdisc change dev {d}0 root tbf rate 200mbit burst 65536 limit {64 << 20}')
        watch(END)
        probes = roles.hear('prober', 5)
        relays = roles.hear('stuck', 5) if 'stuck' in others else None
        # The flows end by their idle_timeout, and their ports have rested then.
        end = now() + IDLE_S + 4
        while True:
            m = scrape()
            left = row['at_the_end'] = dict(held=total(m, 'bufs_held'), pending=total(m, 'udp_pending'), sessions=total(m, 'udp_sessions_active'),
                                            relays=total(m, 'conns_active'), descriptors=fds(proxy.p.pid) - fds0)
            if not any(left.values()) or now() > end:
                break
            time.sleep(.05)
        read = dict(down=roles.ask('clients'), up=roles.ask('backend'))
        echoed = roles.ask('quiet_backend')
        links = {d: shaper(lab, d) for d in shaped}
        host, lost = snmp(lab, 'H'), lost_on_the_way(lab, links)
        if fault == 'killed':
            proxy.p.kill()
        row['exit'] = proxy.stop()
    finally:
        if proxy.p.poll() is None:
            proxy.p.kill()
            proxy.p.wait()

    # -- the quiet services ------------------------------------------------------
    row['quiet'] = {}
    for kind, waits in zip(('udp', 'tcp'), probes['waits']):
        for phase, (a0, a1) in PHASES.items():
            mine = [END if w is None else w for t, w in waits if a0 <= t < a1]
            row['quiet'][f'{kind}.{phase}'] = [len(mine), sum(w <= .05 for w in mine), sum(w <= ON_TIME for w in mine),
                                               round(sorted(mine)[len(mine) // 2] * 1e3, 2), round(max(mine) * 1e3, 2)]
            checks[f'quiet_{kind}_on_time.{phase}'] = len(mine) > 0 and max(mine) <= ON_TIME
    row['probe_slip_ms'] = probes['slip_ms']
    checks['quiet_udp_exact'] = (probes['strange'], probes['twice'], probes['received']) == (0, 0, probes['sent']) and \
        (echoed['strange'], echoed['n'], echoed['distinct']) == (0, probes['sent'], probes['sent'])
    checks['quiet_tcp_exact'] = probes['exact'] and [tuple(s) for s in echoed['streams']] == [tuple(probes['stream'])]
    if relays:
        row['stuck'] = relays
        if plan.get('stuck'):
            checks['stuck_tcp_exact'] = relays['exact'] == [True] * RELAYS
            pre['relays_stuck'] = base > 0 and all(x > 0 for x in relays['unwritten_at_relief'])

    # -- the busy ones -------------------------------------------------------------
    pre['path_lost_nothing'] = not any(lost.values())
    pre['congested'] = all(len(q) > 5 and all(x['queued'] for x in q) for q in queues.values()) and all(x['queued'] for x in still.values())
    row['lost_on_the_way'], row['link'], row['ledger'] = lost, links, {}
    sent = dict(up=read['down']['sent'] + probes['sent'], down=read['up']['sent'] + echoed['n'])
    unread = host['Udp:RcvbufErrors']
    arrived = dict(up=read['up']['n'] + echoed['n'], down=read['down']['n'] + probes['received'])
    missing = 0
    for d in ('down', 'up'):
        r, other = read[d], read['up' if d == 'down' else 'down']
        x = {k: total(m, f'udp_{k}', direction=d) for k in ('received', 'rejected', 'local_completed', 'cancelled', 'failed', 'pending')}
        x.update(queued=total(m, f'udp_packets_{d}'), full=total(m, 'udp_failed', direction=d, reason='send_buffer_full'), sent=sent[d], arrived=arrived[d],
                 oversized=total(m, 'udp_rejected', direction=d, reason='oversized'), offered=other['offered'], useful=r['useful'])
        if fault == 'misread' and d == 'down':
            x['full'] += 1
        if fault == 'misread':
            x['rejected'] += 1
        row['ledger'][d] = x
        checks[f'{d}_whole'] = not r['damaged']
        checks[f'{d}_right_peer'] = not r['astray'] and not r.get('shared')
        checks[f'{d}_once'] = not r['twice'] and all(n <= other['empties'].get(f, 0) for f, n in r['empty'].items())
        checks[f'{d}_ledger_adds_up'] = x['received'] == x['rejected'] + x['queued'] and \
            x['queued'] == x['local_completed'] + x['failed'] + x['cancelled'] + x['pending']
        # The path lost nothing, or this says nothing.
        if pre['path_lost_nothing']:
            checks[f'{d}_delivered_is_completed'] = x['arrived'] == x['local_completed']
        missing += x['sent'] - x['arrived'] - x['rejected'] - x['failed'] - x['cancelled']
        if plan[d]:
            carried = RATE / 8 * (LOAD_S - 1)
            x['goodput'] = round(r['useful'][1] / carried, 4)
            x['goodput_bytes_s'] = round(r['useful'][0] / (LOAD_S - 1))
            if pre['congested'] and pre['path_lost_nothing']:
                checks[f'{d}_goodput'] = x['goodput'] >= GOODPUT
            pre[f'{d}_offered'] = other['offered'] >= .9 * other['want'] and (x['oversized'] > 0) == bool(plan.get('mixed'))
            pre[f'{d}_refused_by_a_full_send_buffer'] = x['full'] > 100
        if r['damaged'] or r['astray'] or r['twice'] or r.get('shared'):
            row.setdefault('wrong', {})[d] = {k: r.get(k) for k in ('damaged', 'astray', 'twice', 'shared')}
    # What is missing and zl4 did not count, the kernel did, at a socket of
    # zl4's that had no room for it.
    row['ledger'].update(unread_drops=unread, unnamed=missing - unread)
    full = sum(row['ledger'][d]['full'] for d in ('down', 'up'))
    if pre['path_lost_nothing']:
        checks['every_loss_counted'] = row['ledger']['unnamed'] == 0
        checks['every_flow_exchanges'] = read['down']['exchanged'] == read['down']['asked'] == plan['flows']
        checks['every_exchange_on_time'] = read['down']['slowest_ms'] <= EXCHANGE_S * 1e3
        # The kernel counts each attempt it refuses for want of room.
        checks['one_attempt_each'] = host['Udp:SndbufErrors'] == full
    row['exchange'] = {k: read['down'][k] for k in ('asked', 'exchanged', 'slowest_ms')}
    dropped = row['ledger']['dropped'] = total(m, 'udp_dropped')
    checks['dropped_adds_up'] = dropped == sum(row['ledger'][d]['rejected'] for d in ('down', 'up')) + full + total(m, 'udp_failed', reason='interrupted')
    row['ledger']['refused_attempts'] = host['Udp:SndbufErrors']
    checks['io_errors_0'] = total(m, 'io_errors') == 0
    row['peaks'] = dict(held=max(x['held'] for x in looks), pending=max(x['pending'] for x in looks))
    checks['buffers_back_while_blocked'] = back is not None
    checks['nothing_held_at_the_end'] = left['held'] == left['pending'] == left['sessions'] == left['relays'] == 0
    checks['no_descriptor_left'] = left['descriptors'] == 0
    checks['exit_0'] = row['exit'] == 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('binary', type=Path)
    ap.add_argument('scratch', type=Path)
    ap.add_argument('--case', choices=CASES, required=True)
    ap.add_argument('--fault', choices=tuple(FAULTS))
    a = ap.parse_args()
    a.binary, a.scratch = a.binary.resolve(strict=True), a.scratch.resolve(strict=True)
    uid, gid = int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID'])
    row = dict(case=a.case, fault=a.fault, kernel=os.uname().release, sha256=hashlib.sha256(a.binary.read_bytes()).hexdigest(),
               driver_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
               boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(), verdict='error', checks={}, preconditions={})
    lab, roles, began = Lab(), Roles(), now()
    # On tmpfs whatever /tmp is: where zl4 keeps its ports' last uses.
    shm = tempfile.mkdtemp(prefix='zl4-isolation-', dir='/dev/shm')
    os.chown(shm, uid, gid)
    try:
        require(uid and os.readlink('/proc/self/ns/net') != os.readlink('/proc/1/ns/net'), 'an unprivileged user and a namespace of its own')
        require(Path('/sys/module/sch_tbf').exists(), 'sch_tbf must be preloaded')
        require(a.fault is None or FAULTS[a.fault][0] == a.case, f'--fault {a.fault} is for another case')
        if a.case == 'burst':
            burst(lab, row, a, uid, gid, shm)
        else:
            exercise(a.case, lab, row, a, uid, gid, shm, roles)
        row['failed'] = sorted(k for k, v in row['checks'].items() if v is not True)
        lacks = sorted(k for k, v in row['preconditions'].items() if v is not True)
        if row['failed'] and row['preconditions']['congested']:
            row['verdict'] = 'fail'
        elif lacks or row['failed']:
            row['error'] = 'precondition: ' + ', '.join(lacks)
        else:
            row['verdict'] = 'pass'
    except Precondition as e:
        row['error'] = f'precondition: {e}'
    except Exception:  # noqa: BLE001 - the row says why, and is not a pass
        row['error'] = traceback.format_exc()[-1500:]
    finally:
        roles.end()
        lab.close()
        shutil.rmtree(shm, ignore_errors=True)
    row['seconds'] = round(now() - began, 1)
    print(json.dumps(row, sort_keys=True, default=str), flush=True)
    return {'pass': 0, 'fail': 1, 'error': 2}[row['verdict']]


if __name__ == '__main__':
    if sys.argv[1:] == ['--list']:
        print('\n'.join(CASES))
        sys.exit(0)
    if sys.argv[1:] == ['--faults']:
        print(json.dumps(FAULTS))
        sys.exit(0)
    sys.exit(main())
