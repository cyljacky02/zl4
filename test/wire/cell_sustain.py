"""The `sustain` scenario of cell_budget.py: quiet services beside sustained
overload (#185). Its contract, committed before any counted row, is
docs/research/2026-12-22-issue185-contract.md; the numbers below are that
file's and are not tuned after a counted row.

cell_budget.py owns the namespaces, the proxy, its exit and the verdict. This
module gives it the configuration of a row (`Plan`) and the run (`run`).

One worker serves a quiet UDP listener, a quiet TCP listener and the busy
ones. Every peer is a process of its own, and knows only what it sent and
received:

  prober          the quiet client: one UDP message and one message on an
                  established TCP relay every 10 ms, whatever was answered
  quiet_backend   echoes both
  busy_backend    answers the busy listeners' flows, on a fixed schedule
  busy_clients    behind the shaped link, reads those replies
  stuck_peer      (load tcp) the clients, and in another process the servers,
                  of relays that write all they have and read nothing until
                  the relief

Loads: `quiet` no busy traffic, the control; `one` and `two` busy UDP
listeners; `retired` two, whose flows end every second with replies still
pending; `tcp` two, and a TCP listener whose relays are stuck both ways.

Time, from t0: 2 s quiet, then 4 s each of 1, 4 and 32 times what the shaped
link carries, then the relief: offers stop and the shaping goes. The quiet
offers go on for 4 s more; 2 s after the relief the backend answers the busy
flows again for 1 s, and after that every one of them has an exchange of its own.
"""
import array
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import re
import select
import socket
import struct
import time
import traceback

LOADS = ('quiet', 'one', 'two', 'retired', 'tcp')
GEOMETRIES = ('constrained', 'default')

# --- the contract's numbers --------------------------------------------------
QUIET_S, STEP_S, STEPS = 2.0, 4.0, (1, 4, 32)
LOAD_S = QUIET_S + STEP_S * len(STEPS)      # the relief, from t0
AFTER_S = 4.0
AGAIN_AT, AGAIN_S = 2.0, 1.0
EXCHANGE_AT, EXCHANGE_S = 3.0, .8          # one with every busy flow, spread over this
PROBE_EVERY = .010
DEADLINE = .050
ON_TIME = .999
RECOVERED_S, QUIESCENT_S = 1.0, 10.0
BUSY_DEADLINE = 1.0
PLATEAU = 1.10
SLIP_MAX, SLIP_10MS = .020, .01
# A busy datagram's payload sizes, in turn: empty, small, one packet, two.
SIZES = (1200, 0, 64, 1200, 1472, 512, 1200, 1200, 300, 1200, 2048, 1200)
Q_SIZES = (8, 64, 1200, 1472)
T_SIZES = (16, 1000)
MEAN_WIRE = sum(s + 28 + 14 + (34 if s > 1472 else 0) for s in SIZES) / len(SIZES)
RATE = 1024_000     # of the shaped link, bits a second

GEOMETRY = {
    # How many buffers, and their size, None for the defaults; the stuck
    # relays of load `tcp` and their listener's lines. Beside them the small
    # arena has 512 buffers: a turn of the ring brings each of a relay's
    # directions up to 32, and it takes two to stop one past its bound of 8,
    # so two relays may take 288, and the cell its 112.
    'constrained': dict(count=128, size=4096, tcp_count=512, relays=2, stuck_lines=' recv_high 8k\n'),
    'default': dict(count=8192, size=None, tcp_count=8192, relays=4, stuck_lines=''),
}
CAP = 112           # of the busy cell, `max_buffers`
STUCK = 16 << 20    # bytes each peer of a stuck relay has to write: more than the sockets hold
# Flows per busy listener: enough that the relay's own bound of 64 replies a
# flow is not what limits them. Flows that retire come 16 a second instead.
FLOWS, RETIRING_FLOWS = 128, 16
IDLE = {'retired': '250ms'}


def pattern(seed, n):
    """`n` bytes only `seed` gives."""
    block = hashlib.sha256(seed).digest() * 8
    return (block * (n // len(block) + 1))[:n]


def busy_payload(listener, flow, seq):
    """Reply `seq` of a listener's schedule, for `flow`. An empty one says
    nothing of itself: only the socket it came to says whose it is."""
    size = SIZES[seq % len(SIZES)]
    if not size:
        return b''
    head = bytes([0xB0 | listener]) + flow.to_bytes(3, 'big') + seq.to_bytes(4, 'big')
    return head + bytes([(seq * 7 + flow) % 251]) * (size - len(head))


def quiet_udp(i):
    size = Q_SIZES[i % len(Q_SIZES)]
    return i.to_bytes(8, 'big') + pattern(b'q%d' % i, size - 8)


def quiet_tcp(i):
    return pattern(b't%d' % i, T_SIZES[i % len(T_SIZES)])


# ---------------------------------------------------------------------------
# the peers, each in a process of its own
# ---------------------------------------------------------------------------

def quiet_backend(ctl, udp, listener):
    """Echo both quiet services. Reports what arrived, by message."""
    seen, strange, streams = {}, 0, []
    listener.setblocking(False)
    udp.setblocking(False)
    conns = {}
    while True:
        ready = select.select([ctl, udp, listener, *conns], [], [], 1)[0]
        for s in ready:
            if s is ctl:
                ctl.recv()
                ctl.send(dict(udp=seen, strange=strange, tcp=[(n, h.hexdigest(), eof) for n, h, eof in streams]))
                return
            if s is udp:
                while True:
                    try:
                        m, a = udp.recvfrom(65536)
                    except BlockingIOError:
                        break
                    i = int.from_bytes(m[:8], 'big')
                    if len(m) >= 8 and m == quiet_udp(i):
                        seen[i] = seen.get(i, 0) + 1
                    elif m != b'warm':
                        strange += 1
                    udp.sendto(m, a)
            elif s is listener:
                c = listener.accept()[0]
                c.setblocking(True)
                conns[c] = [0, hashlib.sha256(), False]
                streams.append(conns[c])
            else:
                m = s.recv(65536)
                if m:
                    conns[s][0] += len(m)
                    conns[s][1].update(m)
                    s.sendall(m)
                else:
                    conns.pop(s)[2] = True
                    s.shutdown(socket.SHUT_WR)


def prober(ctl, udp, tcp, vip):
    """The quiet client. Sends by the clock and never waits for an answer."""
    ctl.send('ready')
    t0 = ctl.recv()
    n = round((LOAD_S + AFTER_S) / PROBE_EVERY)
    due = [(t0 + i * PROBE_EVERY + kind * PROBE_EVERY / 2, kind, i) for i in range(n) for kind in (0, 1)]
    sent = [array.array('d', [0.0] * n) for _ in range(2)]
    back = [array.array('d', [0.0] * n) for _ in range(2)]
    slips = array.array('d')
    strange = twice = 0
    out, offered, answered, waiting = b'', hashlib.sha256(), hashlib.sha256(), []
    got = 0          # bytes the stream has answered
    end = 0          # and where each message waiting ends
    udp.setblocking(False)
    tcp.setblocking(False)
    at, last = 0, t0 + LOAD_S + AFTER_S
    while at < len(due) or time.monotonic() < last + 2 and (waiting or not all(back[0])):
        now = time.monotonic()
        while at < len(due) and due[at][0] <= now:
            t, kind, i = due[at]
            at += 1
            slips.append(now - t)
            sent[kind][i] = now
            if kind == 0:
                udp.send(quiet_udp(i))
            else:
                m = quiet_tcp(i)
                offered.update(m)
                out += m
                end += len(m)
                waiting.append((end, i))
        if out:
            try:
                out = out[tcp.send(out):]
            except BlockingIOError:
                pass
        until = due[at][0] if at < len(due) else last + 2
        ready = select.select([udp, tcp], [tcp] if out else [], [], max(0, min(.1, until - time.monotonic())))[0]
        now = time.monotonic()
        if udp in ready:
            while True:
                try:
                    m, a = udp.recvfrom(65536)
                except BlockingIOError:
                    break
                i = int.from_bytes(m[:8], 'big')
                if a != vip or i >= n or m != quiet_udp(i) or not sent[0][i]:
                    strange += 1
                elif back[0][i]:
                    twice += 1
                else:
                    back[0][i] = now
        if tcp in ready:
            m = tcp.recv(65536)
            if not m:
                break
            answered.update(m)
            got += len(m)
            while waiting and waiting[0][0] <= got:
                back[1][waiting.pop(0)[1]] = now
    # The stream's own end, both ways.
    tcp.setblocking(True)
    tcp.settimeout(2)
    eof = False
    try:
        tcp.shutdown(socket.SHUT_WR)
        eof = tcp.recv(1) == b''
    except OSError:
        pass
    ctl.send(dict(sent=sent, back=back, slips=slips, strange=strange, twice=twice, end=time.monotonic(), eof=eof,
                  stream=dict(offered=end, answered=got, sha_offered=offered.hexdigest(), sha_answered=answered.hexdigest())))


def busy_schedule(rate):
    """(when from t0, datagrams a second and listener) for each step."""
    out = [(QUIET_S + k * STEP_S, STEP_S, rate * x) for k, x in enumerate(STEPS)]
    return out + [(LOAD_S + AGAIN_AT, AGAIN_S, rate / 2)]


def busy_backend(ctl, socks, rate, last_tag, plant):
    """Answer each busy listener's flows on the schedule, round robin over
    those of the newest cohort that have asked. A tagged request is sent back
    at once, whenever it comes."""
    ctl.send('ready')
    t0 = ctl.recv()
    newest = [(-1, {}, []) for _ in socks]   # cohort, its flows, and in turn
    seq = [0] * len(socks)
    log = [(array.array('d'), array.array('l')) for _ in socks]   # when, flow
    slip = skipped = asked = 0
    for s in socks:
        s.setblocking(False)

    def listen():
        nonlocal asked, plant
        for k, s in enumerate(socks):
            while True:
                try:
                    m, a = s.recvfrom(64)
                except BlockingIOError:
                    break
                if m[:4] == b'tag:':
                    if plant == 'strand':
                        plant = None
                    else:
                        s.sendto(m, a)
                    continue
                asked += 1
                flow = int.from_bytes(m[4:8], 'big')
                if flow // 1000 > newest[k][0]:
                    newest[k] = (flow // 1000, {}, [])
                cohort, known, turn = newest[k]
                if flow // 1000 == cohort and flow not in known:
                    known[flow] = a
                    turn.append((flow, a))

    for start, length, pps in busy_schedule(rate):
        began, n = t0 + start, round(pps * length)
        for j in range(n):
            when = began + j / pps
            now = time.monotonic()
            if j % 16 == 0 or now < when:
                listen()
            while now < when:
                time.sleep(min(.01, when - now))
                listen()
                now = time.monotonic()
            slip = max(slip, now - when)
            for k, s in enumerate(socks):
                turn = newest[k][2]
                if not turn:
                    skipped += 1
                    continue
                flow, upstream = turn[seq[k] % len(turn)]
                m = busy_payload(k, flow, seq[k])
                s.sendto(m, upstream)
                log[k][0].append(now)
                log[k][1].append(flow)
                seq[k] += 1
    # Until the last tag's own deadline, by when it was sent, not was to be.
    while time.monotonic() < (last_tag.value + BUSY_DEADLINE if last_tag.value else t0 + LOAD_S + QUIESCENT_S):
        listen()
        time.sleep(.005)
    ctl.send(dict(log=log, slip=slip, skipped=skipped, asked=asked))


def busy_clients(ctl, vips, per, cohorts, ns, last_tag, plant):
    """The busy listeners' clients, in the namespace behind the shaped link."""
    os.setns(ns)

    def flow_socket():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        s.bind(('10.52.1.2', 0))
        s.setblocking(False)
        return s
    seen = [array.array('l') for _ in vips]
    when = [array.array('d') for _ in vips]
    empties = [(array.array('d'), array.array('l')) for _ in vips]     # when, flow
    wrong, asks = [], 0
    exchange = {}           # (listener, flow) -> [asked, answered, answers]
    poll = select.epoll()
    of = {}                 # fd -> [socket, listener, flow, answered]

    def open_cohort(c):
        fresh = []
        for k in range(len(vips)):
            for f in range(per):
                s = flow_socket()
                of[s.fileno()] = e = [s, k, c * 1000 + f, False]
                poll.register(s.fileno(), select.EPOLLIN)
                fresh.append(e)
        return fresh

    def ask(entries):
        """A flow's request, sent again until something answers it: the busy
        cell sheds requests too."""
        nonlocal asks
        for s, k, flow, answered in entries:
            if not answered:
                s.sendto(b'ask:' + flow.to_bytes(4, 'big'), vips[k])
                asks += 1

    fresh = open_cohort(0)
    ctl.send('ready')
    t0 = ctl.recv()
    ask(fresh)
    cohort, asked = 0, time.monotonic()
    while True:
        now = time.monotonic()
        # A cohort's flows are answered for one second and silent after it.
        # The first opens before the load, the last one after the relief.
        c = int(max(0, now - t0 - QUIET_S)) if cohorts else 0
        if c >= LOAD_S - QUIET_S:
            c = int(LOAD_S - QUIET_S) - 1 + (now >= t0 + LOAD_S + AGAIN_AT - .5)
        if c != cohort:
            cohort, fresh = c, open_cohort(c)
            asked = 0
        if now - asked > .1:
            if cohorts and now > t0 + LOAD_S:
                for e in fresh:      # kept open: answered twice a second at most
                    e[3] = False
            ask(fresh)
            asked = now
        # The flows there are after the relief, whatever each was offered. The
        # tag names the flow, so only its own answer is one.
        upto = len(fresh) * (now - t0 - LOAD_S - EXCHANGE_AT) / EXCHANGE_S
        for s, k, flow, _ in fresh[len(exchange):max(0, int(upto))]:
            exchange[k, flow] = [now, 0, 0]
            s.sendto(b'tag:' + flow.to_bytes(4, 'big') + bytes([k]), vips[k])
            if len(exchange) == len(fresh):
                last_tag.value = now
        if ctl.poll():
            ctl.recv()
            ctl.send(dict(seen=seen, when=when, empties=empties, wrong=wrong[:20], wrong_n=len(wrong), asks=asks,
                          exchange=list(exchange.values())))
            return
        for fd, _ in poll.poll(.01):
            e = of[fd]
            s, k, flow, _ = e
            while True:
                try:
                    m, src = s.recvfrom(65536)
                except BlockingIOError:
                    break
                now = time.monotonic()
                e[3] = True
                if plant == 'cut' and m and flow % 4 == 1:     # a flow that is sent empty ones too
                    m = plant = b''
                if src != vips[k]:
                    wrong.append(('source', src, len(m)))
                elif m == b'tag:' + flow.to_bytes(4, 'big') + bytes([k]) and (k, flow) in exchange:
                    x = exchange[k, flow]
                    x[1], x[2] = x[1] or now, x[2] + 1
                elif not m:
                    empties[k][0].append(now)
                    empties[k][1].append(flow)
                else:
                    seq = int.from_bytes(m[4:8], 'big')
                    if len(m) < 8 or m != busy_payload(k, flow, seq):
                        wrong.append(('payload', k, flow, len(m), m[:8].hex()))
                    else:
                        seen[k].append(seq)
                        when[k].append(now)


def stuck_peer(ctl, make, tag, other, size):
    """One end of every stuck relay: writes `size` bytes of its own and its
    end of stream, and reads nothing before the relief; then reads the other
    end's to its end."""
    conns = make()
    ctl.send('ready')
    t0 = ctl.recv()
    state = {}
    for k, c in enumerate(conns):
        c.setblocking(False)
        state[c] = dict(k=k, out=memoryview(pattern(b'%s%d' % (tag, k), size)), got=0, sha=hashlib.sha256(), eof=False)
    stopped = None
    while not all(x['eof'] and x['out'] is None for x in state.values()) and time.monotonic() < t0 + LOAD_S + QUIESCENT_S:
        relieved = time.monotonic() >= t0 + LOAD_S
        if relieved and stopped is None:
            stopped = [size - len(x['out']) if x['out'] is not None else size for x in state.values()]
        r, w, _ = select.select([c for c, x in state.items() if relieved and not x['eof']],
                                [c for c, x in state.items() if x['out'] is not None], [], .05)
        for c in w:
            x = state[c]
            try:
                if len(x['out']):
                    x['out'] = x['out'][c.send(x['out'][:1 << 18]):]
                if not len(x['out']):
                    c.shutdown(socket.SHUT_WR)
                    x['out'] = None
            except BlockingIOError:
                pass
            except OSError as e:
                x.update(out=None, eof=True, error=repr(e))
        for c in r:
            x = state[c]
            try:
                m = c.recv(1 << 18)
            except OSError as e:
                x.update(out=None, eof=True, error=repr(e))
                continue
            x['got'] += len(m)
            x['sha'].update(m)
            x['eof'] = x['eof'] or not m
    ctl.send(dict(written_before_relief=stopped, end=time.monotonic(), relays=[dict(
        got=x['got'], exact=x['got'] == size and x['sha'].digest() == hashlib.sha256(pattern(b'%s%d' % (other, x['k']), size)).digest(),
        eof=x['eof'], error=x.get('error')) for x in state.values()]))


# ---------------------------------------------------------------------------
# the row
# ---------------------------------------------------------------------------

class Plan:
    """One row's sockets and configuration, made before the proxy starts."""

    def __init__(self, geometry, load, on, host, stats, plant=None):
        self.plant = plant
        self.g, self.geometry, self.load, self.on, self.host = GEOMETRY[geometry], geometry, load, on, host
        self.busy = {'quiet': 0, 'one': 1}.get(load, 2)
        self.count = self.g['tcp_count' if load == 'tcp' else 'count']
        self.vips = [('10.52.1.1', 27971 + k) for k in range(self.busy)]
        self.q, self.t, self.p = (host, 27981), (host, 27982), (host, 27983)
        self.rate = RATE / 8 / MEAN_WIRE / max(1, self.busy)   # what the link carries, per listener

        def udp():
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
            s.bind((host, 0))
            return s
        self.quiet_udp, self.quiet_tcp = udp(), socket.create_server((host, 0))
        self.backends = [udp() for _ in range(self.busy)]
        self.stuck = socket.create_server((host, 0))
        # A port rests for a second, not the default minute (#187): a datagram for
        # a flow that has ended waits unread that long, and is no backlog.
        text = f'workers 1\naffinity off\nstats {host}:{stats}\ntick 100ms\ndrain_timeout 3s\nudp_reuse_after 1s\n'
        if self.g['size']:
            text += f'buffers {self.count}\nbuffer_size {self.g["size"]}\n'
        if on and self.busy:
            text += f'cell bulk {{\n guarantee enforced\n overload shed\n max_buffers {CAP}\n}}\n'
        for (_, port), s in zip(self.vips, self.backends):
            text += (f'listen udp 0.0.0.0:{port} {{\n' + (' cell bulk\n sndbuf 1\n' if on else '') +
                     f' idle_timeout {IDLE.get(load, "60s")}\n server {host}:{s.getsockname()[1]}\n}}\n')
        text += f'listen udp {host}:{self.q[1]} {{\n server {host}:{self.quiet_udp.getsockname()[1]}\n}}\n'
        text += f'listen tcp {host}:{self.t[1]} {{\n server {host}:{self.quiet_tcp.getsockname()[1]}\n}}\n'
        if load == 'tcp':
            text += f'listen tcp {host}:{self.p[1]} {{\n{self.g["stuck_lines"]} server {host}:{self.stuck.getsockname()[1]}\n}}\n'
        self.config = text


SKMEM = ('r', 'rb', 't', 'tb', 'f', 'w', 'o', 'bl', 'd')     # INET_DIAG_SKMEMINFO, as `ss -m` names them
TCP_LISTEN = 10


def sockets(diag, pid):
    """The proxy's sockets as the kernel accounts them (sock_diag(7), which is
    what `ss -m` asks): one record each, with its local port, unread bytes
    and memory. Asked here because `ss` is a process: without the profile the
    kernel makes a thread for every reply that waits, and the guest may have
    no room for one more process."""
    own = set()
    for fd in os.listdir(f'/proc/{pid}/fd'):
        try:
            own.add(os.readlink(f'/proc/{pid}/fd/{fd}'))
        except OSError:
            pass
    out = []
    for proto, number in (('u', 17), ('t', 6)):
        # SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP, every state.
        body = struct.pack('BBBBI', socket.AF_INET, number, 1 << 6, 0, 0xffffffff) + bytes(48)
        diag.send(struct.pack('IHHII', 16 + len(body), 20, 0x301, 0, 0) + body)
        over = False
        while not over:
            data, at = diag.recv(1 << 20), 0
            while at < len(data):
                size, kind = struct.unpack_from('IH', data, at)
                assert kind in (3, 20), f'netlink answered {kind}'
                over = kind == 3
                m, at = data[at + 16:at + size], at + (size + 3 & ~3)
                if over or f'socket:[{struct.unpack_from("I", m, 68)[0]}]' not in own:
                    continue
                one = dict(proto=proto, port=struct.unpack_from('>H', m, 4)[0], listen=proto == 't' and m[1] == TCP_LISTEN,
                           unread=struct.unpack_from('I', m, 56)[0])
                a = 72
                while a < len(m):
                    n, attr = struct.unpack_from('HH', m, a)
                    if attr == 7:
                        one.update(zip(SKMEM, struct.unpack_from('9I', m, a + 4)))
                    a += n + 3 & ~3
                out.append(one)
    return out


def armed_receives(pid):
    """RECVMSG and RECV operations the kernel holds waiting on the worker's
    ring, one for each UDP listener, UDP flow and direction of a TCP relay
    whose receive is with the kernel; None if it could not look."""
    for fd in os.listdir(f'/proc/{pid}/fd'):
        try:
            if os.readlink(f'/proc/{pid}/fd/{fd}') != 'anon_inode:[io_uring]':
                continue
            for _ in range(20):
                text = Path(f'/proc/{pid}/fdinfo/{fd}').read_text()
                if 'PollList:' in text:     # left out while the ring is in use
                    return len(re.findall(r'^\s*op=(?:10|27),', text, re.M))
                time.sleep(.001)
        except OSError:
            pass
    return None


def run_later(ctl, argv, out):
    """Become `argv` when told: a process made before there may be no room
    for one."""
    ctl.recv()
    if out:
        os.dup2(os.open(out, os.O_WRONLY | os.O_CREAT, 0o600), 1)
    os.execvp(argv[0], argv)


def run(lab, plan, p, row, broken, scratch):
    """Run the row and record its rules. `lab` is cell_budget.py: its scrape,
    val, total, cmd and child namespace. Returns (violations, why invalid)."""
    scrape, val, total = lab.scrape, lab.val, lab.total
    mp = multiprocessing.get_context('fork')
    roles, ends = {}, {}
    cohorts = plan.load == 'retired'

    def role(name, f, *args):
        mine, theirs = mp.Pipe()

        def body():
            try:
                f(theirs, *args)
            except BaseException:
                theirs.send(dict(crashed=traceback.format_exc()[-1500:]))
        roles[name] = mp.Process(target=body, name=name, daemon=True)
        roles[name].start()
        ends[name] = mine

    def hear(name, timeout):
        if not ends[name].poll(timeout):
            raise AssertionError(f'{name} said nothing in {timeout} s')
        got = ends[name].recv()
        if isinstance(got, dict) and 'crashed' in got:
            raise AssertionError(f'{name} crashed: {got["crashed"]}')
        return got

    role('quiet_backend', quiet_backend, plan.quiet_udp, plan.quiet_tcp)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind((plan.host, 0))
    udp.settimeout(2)
    udp.connect(plan.q)
    udp.send(b'warm')
    assert udp.recv(64) == b'warm', 'damaged: the first answer'
    tcp = socket.create_connection(plan.t, 2)
    tcp.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    if plan.busy:
        lab.cmd(f'tc qdisc add dev slow root tbf rate {RATE} burst 1540 limit 16777216')
        role('relief', run_later, 'tc qdisc change dev slow root tbf rate 10gbit burst 1048576 limit 16777216'.split(), None)
        role('qdisc', run_later, 'tc -s -j qdisc show dev slow'.split(), f'{scratch}/qdisc')
        last_tag = mp.Value('d', 0, lock=False)     # when the clients sent it
        role('busy_backend', busy_backend, plan.backends, plan.rate, last_tag, plan.plant)
        role('busy_clients', busy_clients, plan.vips, RETIRING_FLOWS if cohorts else FLOWS, cohorts, lab.child, last_tag, plan.plant)
    if plan.load == 'tcp':
        size = STUCK
        role('stuck_servers', stuck_peer, lambda: [plan.stuck.accept()[0] for _ in range(plan.g['relays'])], b's', b'c', size)
        # One after the other, each accepted before the next: relay k is the
        # same relay to both ends.
        clients = []
        for _ in range(plan.g['relays']):
            clients.append(socket.create_connection(plan.p, 2))
            time.sleep(.05)
        role('stuck_clients', stuck_peer, lambda: clients, b'c', b's', size)
        for c in clients:
            c.close()
    role('prober', prober, udp, tcp, plan.q)
    udp.close()
    tcp.close()
    started = [n for n in roles if n not in ('quiet_backend', 'relief', 'qdisc')]
    for n in started:
        hear(n, 10)
    m0 = scrape()
    snmp0 = lab.snmp()
    t0 = time.monotonic() + .3
    for n in started:
        ends[n].send(t0)

    # --- watch, from outside ------------------------------------------------
    def spent():
        """CPU time of every thread the proxy has had, in ms. The kernel's
        own workers come and go, and only this total keeps theirs; it counts
        in ticks of 10 ms."""
        f = Path(f'/proc/{p.pid}/stat').read_text().rsplit(')', 1)[1].split()
        return (int(f[11]) + int(f[12])) * 1000 / os.sysconf('SC_CLK_TCK')

    samples, cpu = [], {}
    diag = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 4)
    diag.settimeout(2)

    def status(name):
        return int(re.search(rf'^{name}:\s+(\d+)', Path(f'/proc/{p.pid}/status').read_text(), re.M).group(1))

    def look(receives=False):
        m, socks = scrape(), sockets(diag, p.pid)
        udp_t = sum(s['t'] for s in socks if s['proto'] == 'u')
        # Receives zl4 should have with the kernel and has not. Not asked
        # during the load: the look holds the ring's lock.
        due = 1 + plan.busy + val(m, 'zl4_udp_sessions_active') + 2 * val(m, 'zl4_conns_active')
        armed = armed_receives(p.pid) if receives else None
        samples.append(dict(
            t=round(time.monotonic() - t0, 3), receives_missing=None if armed is None else due - armed,
            held=val(m, 'zl4_bufs_held'), pending=total(m, 'zl4_udp_pending'),
            cell_held=val(m, 'zl4_cell_buffers_held', cell='bulk'), cell_pending=val(m, 'zl4_cell_pending', cell='bulk'),
            cell_flows=val(m, 'zl4_cell_flows', cell='bulk'), cell_active=val(m, 'zl4_cell_flows_active', cell='bulk'), sessions=val(m, 'zl4_udp_sessions_active'), udp_sendq=udp_t,
            tcp_sendq=sum(s['w'] for s in socks if s['proto'] == 't'), receiveq=sum(s['r'] for s in socks),
            unread=sum(s['unread'] for s in socks if not s['listen']),
            threads=status('Threads'), quiet_drops=sum(s['d'] for s in socks if s['proto'] == 'u' and s['port'] == plan.q[1]),
            busy_tb=[s['tb'] for s in socks if s['proto'] == 'u' and s['port'] in [v[1] for v in plan.vips]]))
        return samples[-1]

    def watch(until):
        while time.monotonic() < until:
            began = time.monotonic()
            look()
            time.sleep(max(0, min(until, began + .1) - time.monotonic()))

    watch(t0 + QUIET_S)
    cpu['load'] = -spent()
    watch(t0 + LOAD_S)
    qdisc = None
    if plan.busy:
        ends['relief'].send('go')
        roles['relief'].join(5)
        assert roles['relief'].exitcode == 0, 'the shaping was not lifted'
    cpu['load'] += spent()
    relief = time.monotonic() - t0
    quiescent = None
    while time.monotonic() < t0 + LOAD_S + QUIESCENT_S:
        s = look(receives=True)
        # What the quiet offers and the last answers hold comes and goes in
        # these samples: quiescent is the first of three clear ones after the
        # last offer has gone.
        clear = not (s['held'] or s['pending'] or s['cell_held'] or s['cell_pending'] or s['udp_sendq'] or s['unread'] or
                     s['receives_missing'] != 0)
        quiescent = (quiescent or s['t']) if clear else None
        if quiescent and s['t'] - quiescent > .25 and s['t'] > LOAD_S + AFTER_S + 1:
            break
        time.sleep(.1)
    probe = hear('prober', 15)
    if plan.busy:
        ends['qdisc'].send('go')
        roles['qdisc'].join(5)
        shown = json.loads(Path(f'{scratch}/qdisc').read_text())
        qdisc = next(dict(drops=q['drops'], backlog=q['qlen']) for q in shown if q['kind'] == 'tbf')
        sent = hear('busy_backend', 10)
        ends['busy_clients'].send('stop')
        read = hear('busy_clients', 10)
    stuck = {n: hear(n, 15) for n in roles if n.startswith('stuck')}
    ends['quiet_backend'].send('stop')
    echoed = hear('quiet_backend', 10)
    m1 = scrape()
    snmp1 = lab.snmp()
    hwm = status('VmHWM')
    row['samples'] = samples[::5]

    # --- what the peers say ---------------------------------------------------
    bad, inv = [], []

    def rule(name, ok, why):
        if broken(name, not ok):
            bad.append(f'{name}: {why}')

    def valid(name, ok, why):
        if broken('precondition.' + name, not ok):
            inv.append(f'{name}: {why}')

    slips = sorted(probe['slips'])
    row['probe_slip_ms'] = dict(max=round(slips[-1] * 1e3, 3), over_10ms=sum(x > .01 for x in slips), n=len(slips))
    valid('probe_sent_on_time', slips[-1] <= SLIP_MAX and row['probe_slip_ms']['over_10ms'] <= SLIP_10MS * len(slips),
          f'the prober fell behind its clock: {row["probe_slip_ms"]}')
    row['protected'] = {}
    for kind, name in enumerate(('udp', 'tcp')):
        ages = [(s - t0, (b or probe['end']) - s, bool(b)) for s, b in zip(probe['sent'][kind], probe['back'][kind])]
        load = [(a, ok) for t, a, ok in ages if QUIET_S <= t < LOAD_S]
        after = [(a, ok) for t, a, ok in ages if t >= LOAD_S + RECOVERED_S]
        late = [t for t, a, ok in ages if t >= LOAD_S and not (ok and a <= DEADLINE)]
        waits = sorted(a for a, _ in load)
        row['protected'][name] = r = dict(
            offered=len(load), answered=sum(ok for _, ok in load), on_time=sum(ok and a <= DEADLINE for a, ok in load),
            median_ms=round(waits[len(waits) // 2] * 1e3, 3), oldest_wait_ms=round(waits[-1] * 1e3, 3),
            missing_in_row=sum(not ok for _, _, ok in ages), late_before_load=sum(a > DEADLINE for t, a, _ in ages if t < QUIET_S),
            after_offered=len(after), after_on_time=sum(ok and a <= DEADLINE for a, ok in after),
            on_time_again_ms=round((max(late) - LOAD_S) * 1e3, 1) if late else 0)
        rule(f'protected_{name}_all_answered', r['missing_in_row'] == 0, r)
        rule(f'protected_{name}_on_time', r['on_time'] >= ON_TIME * r['offered'], r)
        rule(f'recovered_{name}_within_1s', r['after_on_time'] == r['after_offered'] > 0, r)
    rule('protected_udp_whole_and_once', not probe['strange'] and not probe['twice'] and not echoed['strange'] and
         set(echoed['udp'].values()) == {1},
         f'client: {probe["strange"]} strange, {probe["twice"]} twice; backend: {echoed["strange"]} strange, {sum(n > 1 for n in echoed["udp"].values())} twice')
    s = probe['stream']
    rule('protected_tcp_exact_both_ways', s['offered'] == s['answered'] and s['sha_offered'] == s['sha_answered'] and
         echoed['tcp'] == [(s['offered'], s['sha_offered'], True)] and probe['eof'], f'{s}, server {echoed["tcp"]}, end {probe["eof"]}')

    def moved(name, **labels):
        return (total(m1, name, **labels) or 0) - (total(m0, name, **labels) or 0)

    # --- the busy service -------------------------------------------------------
    shed = moved('zl4_cell_shed', cell='bulk')
    rejected = {k: v - m0['zl4_udp_rejected'].get(k, 0) for k, v in m1['zl4_udp_rejected'].items()}
    rejected = {k: v for k, v in rejected.items() if v}
    failed = {k: v for k, v in m1.get('zl4_udp_failed', {}).items() if v}
    row['shed'] = dict(by_scope={k: v for k, v in m1.get('zl4_cell_shed', {}).items() if v}, rejected=rejected, failed=failed)
    peak = max(s['held'] for s in samples)
    during = [s for s in samples if QUIET_S <= s['t'] < LOAD_S]
    if plan.busy:
        steps, carried = [], [0] * len(STEPS)
        # The counters below are of the whole worker. Of the quiet service's
        # own replies its two peers know how many went missing.
        quiet_lost = sum(echoed['udp'].values()) - sum(map(bool, probe['back'][0])) - probe['twice']
        ledger = dict(offered=0, received=0, twice=0, empty_not_offered=0, quiet_replies_lost=quiet_lost)
        again = dict(offered=0, on_time=0)
        for k in range(plan.busy):
            when, flows = sent['log'][k]
            first = {}
            for q, t in zip(read['seen'][k], read['when'][k]):
                ledger['twice'] += q in first
                first.setdefault(q, t)
            empty = {}
            for q, f in enumerate(flows):
                if not SIZES[q % len(SIZES)]:
                    empty.setdefault(f, []).append(q)
            # Empty replies carry nothing to tell them by: each is taken for
            # the oldest one its flow was offered and has not had, which can
            # only make it older. One too many was another's, or a longer reply
            # cut to nothing. The cell sheds for want of buffers, and an empty
            # one holds none, so the flow has all the others.
            for t, f in zip(*read['empties'][k]):
                if empty.get(f) and when[empty[f][0]] <= t:
                    first[empty[f].pop(0)] = t
                else:
                    ledger['empty_not_offered'] += 1
            for q, t in first.items():
                n = int((t - t0 - QUIET_S) // STEP_S)
                if 0 <= n < len(STEPS):
                    carried[n] += SIZES[q % len(SIZES)] + 28
            ledger['offered'] += len(when)
            ledger['received'] += len(read['seen'][k]) + len(read['empties'][k][0])
            for n, (start, length, _) in enumerate(busy_schedule(plan.rate)):
                mine = [q for q, t in enumerate(when) if start <= t - t0 < start + length + .5 and
                        (n == len(STEPS) or t - t0 < start + length)]
                late = sum(q in first and first[q] - when[q] > BUSY_DEADLINE for q in mine)
                useful = [SIZES[q % len(SIZES)] + 28 for q in mine if q in first and first[q] - when[q] <= BUSY_DEADLINE]
                if n == len(STEPS):
                    # An empty one might be paired with an earlier one that
                    # was shed, and look late.
                    named = [q for q in mine if SIZES[q % len(SIZES)]]
                    again['offered'] += len(named)
                    again['on_time'] += sum(q in first and first[q] - when[q] <= BUSY_DEADLINE for q in named)
                else:
                    steps.append(dict(listener=k, step=STEPS[n], offered=len(mine), useful=len(useful), late=late,
                                      missing=len(mine) - len(useful) - late, useful_ip_bytes=sum(useful),
                                      oldest_ms=round(max([first[q] - when[q] for q in mine if q in first], default=0) * 1e3, 1)))
        row['busy_service'] = dict(steps=steps, slip_ms=round(sent['slip'] * 1e3, 2), skipped=sent['skipped'],
                           requests=dict(sent=read['asks'], arrived=sent['asked']), again=again, wrong=read['wrong'])
        kernel = {k: snmp1[k] - snmp0[k] for k in snmp0}
        ledger.update(shed_down=moved('zl4_udp_rejected', direction='down'), kernel=kernel, qdisc=qdisc)
        row['ledger'] = ledger
        row['plateau'] = dict(ip_bytes_arrived_in_step=carried,
                              useful_ip_bytes_of_step=[sum(x['useful_ip_bytes'] for x in steps if x['step'] == f) for f in STEPS])
        valid('past_the_plateau', carried[2] <= PLATEAU * carried[1], f'offering twice as much still carried more: {carried}')
        valid('shaped_link_lost_nothing', qdisc['drops'] == 0, qdisc)
        valid('offers_on_schedule', sent['slip'] <= .5 and sent['skipped'] <= .02 * ledger['offered'], row['busy_service'])
        rule('busy_whole_and_once', not read['wrong_n'] and not ledger['twice'] and not ledger['empty_not_offered'],
             f'{read["wrong_n"]} wrong, {ledger["twice"]} twice, {ledger["empty_not_offered"]} empty and not offered: {read["wrong"][:3]}')
        # What zl4 did not reject the kernel must have counted: at the full
        # receive queue of a flow's socket, which its workers do not read
        # while the arena is exhausted, or for a flow that had ended. Only a
        # reply that reaches a flow's socket in the lap that closes it is
        # counted nowhere: one a flow at most.
        ended = moved('zl4_timeouts') if cohorts else 0
        ledger['failed_down'] = moved('zl4_udp_failed', direction='down')
        # Fewer than none: something was counted as lost and came, or came twice.
        ledger['unnamed'] = ledger['offered'] + quiet_lost - ledger['received'] - ledger['shed_down'] - ledger['failed_down']
        rule('busy_loss_all_named', 0 <= ledger['unnamed'] <= kernel['RcvbufErrors'] + kernel['NoPorts'] + ended, ledger)
        # And each flow there is after the relief, whatever the backend had for
        # it: a receive that nobody submitted again fails here, though nothing
        # waits for it to show.
        x = read['exchange']
        row['busy_service']['exchange'] = e = dict(
            flows=plan.busy * (RETIRING_FLOWS if cohorts else FLOWS), asked=len(x), twice=sum(n > 1 for _, _, n in x),
            on_time=sum(bool(b) and b - a <= BUSY_DEADLINE for a, b, _ in x), oldest_ms=round(max([b - a for a, b, _ in x if b], default=0) * 1e3, 1))
        rule('every_busy_flow_exchanges', e['flows'] == e['asked'] == e['on_time'] and not e['twice'], e)
        rule('busy_service_back', again['offered'] and again['on_time'] == again['offered'], again)
        if plan.on:
            own = val(m1, 'zl4_cell_buffers_peak', cell='bulk')
            row['cell'] = dict(cap=CAP, buffers_peak=own, pending_peak=val(m1, 'zl4_cell_pending_peak', cell='bulk'))
            rule('cell_within_its_cap', own is not None and own <= CAP, f'{own} buffers held at most, cap {CAP}')
            valid('cell_at_its_cap', own == CAP and shed, f'{row["cell"]}, shed {shed}')
            rule('positive_credit_throughout', peak < plan.count, f'{peak} of {plan.count} buffers held')
            # A flow that ends has nowhere to send a reply that comes just
            # then. And where a few flows carry the whole offer, one can have
            # the 64 replies under way that zl4 allows a flow (MAX_INFLIGHT)
            # before the cell is at its cap. Neither is the cell's to count.
            flows_own = ('{direction="down",reason="closing"}', '{direction="down",reason="backlog"}') if cohorts else ()
            own = {k: v for k, v in rejected.items() if k not in flows_own}
            # The reason names no cell. So every flow but the quiet one is the
            # cell's. A flow lasts over a second, ten looks; one look, and the
            # next, can fall amid the end of a whole cohort.
            outside = [s['sessions'] - (s['cell_active'] or 0) for s in samples]
            outside = max(min(outside[i:i + 5]) for i in range(len(outside) - 4))
            rule('shed_only_for_the_cell', shed == sum(own.values()) and all('reason="budget"' in k for k in own) and outside <= 1,
                 f'cell shed {shed}, rejected {rejected}, UDP flows outside the cell {outside}')
        else:
            valid('arena_exhausted', peak == plan.count, f'{peak} of {plan.count} buffers held at most')
        if cohorts:
            retiring = max((s['cell_flows'] or 0) - s['sessions'] + 1 for s in during) if plan.on else None
            row['retired_with_replies_pending'] = retiring
            valid('flows_retired_with_replies_pending', not plan.on or retiring > 0, retiring)
    else:
        rule('nothing_shed', not rejected, rejected)
    if stuck:
        row['stuck'] = stuck
        beside = max(s['held'] - (s['cell_held'] or 0) for s in during)
        row['stuck']['buffers_held'] = beside
        valid('relays_stuck', beside > 0 and all(b < STUCK for x in ('stuck_clients', 'stuck_servers')
                                                 for b in stuck[x]['written_before_relief']), row['stuck'])
        rule('stuck_tcp_exact_both_ways', all(r['exact'] and r['eof'] and not r['error'] for x in ('stuck_clients', 'stuck_servers')
                                              for r in stuck[x]['relays']), row['stuck'])
    rule('protected_sockets_dropped_nothing', not max(s['quiet_drops'] for s in samples), 'drops on a quiet socket')
    row['quiescent_ms'] = round((quiescent - relief) * 1e3, 1) if quiescent else None
    rule('nothing_held_after_10s', quiescent is not None and quiescent - relief <= QUIESCENT_S, samples[-1])
    rule('no_receive_parked', samples[-1]['receives_missing'] == 0, samples[-1])
    final = {k: val(m1, 'zl4_' + k) for k in ('io_errors', 'sq_full', 'cq_overflow', 'stale_gen', 'stale_free', 'bundle_desync',
                                              'local_waits', 'local_wait_closed', 'timeouts', 'buf_exhausted', 'conns_rejected')}
    row['final'] = final
    # A reply the kernel refused to send is a failed send, by its reason, and
    # an I/O error; nothing else may be one.
    rule('io_errors_are_failed_sends', final['io_errors'] == sum(failed.values()), f'{final["io_errors"]} errors, failed {failed}')
    rule('no_unexpected_counters', not any(final[k] for k in ('sq_full', 'cq_overflow', 'stale_gen', 'stale_free',
                                                              'bundle_desync', 'local_wait_closed', 'conns_rejected')), final)
    # --- what it cost -------------------------------------------------------------
    sendq = max(s['udp_sendq'] for s in samples)
    row['cost'] = dict(
        cpu_ms=round(cpu['load']), cpu_us_per_busy_offer=round(cpu['load'] * 1e3 / row['ledger']['offered'], 1) if plan.busy else None,
        threads_peak=max(s['threads'] for s in samples),
        vmhwm_kib=hwm, udp_send_queue_peak=sendq, tcp_send_queue_peak=max(s['tcp_sendq'] for s in samples),
        receive_queue_peak=max(s['receiveq'] for s in samples), busy_sndbuf=samples[0]['busy_tb'], buffers_held_peak=peak,
        total_peak=hwm * 1024 + max(s['udp_sendq'] + s['tcp_sendq'] + s['receiveq'] for s in samples))
    return bad, inv
