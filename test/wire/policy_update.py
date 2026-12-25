#!/usr/bin/env python3
"""Process / Wire acceptance for #179: routing-policy updates for new assignments.

Runs the real zl4 binary, unprivileged, alone in a fresh network namespace
(`policy_update.sh` sets that up), against independent peers on `lo`. Every
backend answers with its own name and the source tuple it saw, so a client
learns which backend served it and which upstream tuple the proxy used.

Policy A: TCP 7101 -> s1 (s2 assign=off); UDP 7201 -> b1 (b2 assign=off);
an unrelated UDP listener 7301 -> c1. Policy B swaps s1/s2 and b1/b2 and
leaves 7301 alone. The update is submitted the operator's way:
`zl4 -c <file> --update <policy_socket>`.

Cases (one JSON row each):
  restart_counterexample  the baseline way to change policy, a restart: the
                          warm TCP stream ends and warm UDP clients get a new
                          upstream tuple. Configs any build accepts. This is
                          the counterexample the update path must not repeat,
                          and the negative control for the tuple checks.
  identical               an identical update: 'unchanged', every warm UDP
                          client keeps its upstream tuple, the TCP stream
                          carries bytes both ways and both EOFs, new keys
                          still use A.
  a_to_b                  A -> B: 'applied generation=2'; new TCP and UDP keys
                          use B; warm UDP clients keep backend and tuple
                          (pinned); the established TCP stream stays on s1;
                          the unrelated listener's client keeps its tuple.
  rejected                unsupported or failed updates (listener added,
                          server address changed, a valid TCP change mixed
                          with an unsupported UDP one, truncated file,
                          oversized, every server assign=off, balance
                          changed, log changed): each answered 'rejected'
                          with its reason and exit 1, generation 1 kept, new
                          keys still use A, warm tuples kept; then a valid B
                          still applies.
  health_delay            a health check of s1 issued under A settles (fail)
                          after B is published, then s1 passes again: s1 never
                          takes a new assignment under B, s2 keeps taking all
                          of them and is never marked DOWN.
  socket_exists           a file already at policy_socket refuses the start,
                          before serving, and is left in place.
  rollback_cohorts        #180: A -> B -> A with three cohorts observed
                          independently (old A, newly admitted B, post-
                          rollback): exact backends, upstream tuples, payloads
                          and both TCP streams in both directions; then B
                          goes away: B's flows get the documented outcome
                          (TCP ended by B, UDP unanswered, never moved to A,
                          nothing counted as moved) while A's cohorts and the
                          unrelated listener keep working; /metrics states
                          the generation and update outcomes, and every error
                          series' change across the outage is accounted for
                          by direction (`outage_directions`). Every cohort
                          answer comes from the VIP, and each cohort's
                          ledger reconciles with every receipt carrying its
                          tag, at every peer: each UDP payload exactly once
                          at its peer on the admitted tuple and at no other,
                          none past the ledger, exactly one TCP stream with
                          its bytes, at its peer, one answer per request at
                          the client. `--fault vip_spoof|unrecorded|
                          stray_stream|direction_swap` are its negative
                          controls (OBSERVER_FAULTS).
  held_retirement         #180: a worker keeps borrowing B's generation after
                          the rollback. Needs the labelled test adapter
                          (-Dpolicy-hold-test, the borrow is held while
                          <policy_socket>.hold exists); on any other binary
                          the case is the negative control (the hold file
                          does nothing, the next update applies). Adapter:
                          the next update is refused busy within the bound
                          with nothing published, /metrics shows the retiring
                          borrower, every cohort keeps working; once released
                          the slot is reclaimed, the update applies and B then
                          A serve again.
  rollback_late           #180: a check of s2 issued under B settles (fail)
                          after the rollback, and a reply b2 owes a B client
                          arrives after it: s2's own state only (s1 never
                          DOWN, new keys on A, B's TCP stream kept on s2), the
                          reply reaches the B client on its tuple; then B and
                          A again, each serving.
  identical_traffic       #179 'during': three identical updates while tagged
  rejected_traffic        traffic runs on every listener (`Steady`), and the
                          eight unsupported updates of `rejected` the same
                          way: completed exchanges inside every update's
                          window, every exchange exactly A's, no gap,
                          generation 1 and the outcome counts on /metrics.
  held_borrow             #180 on the unmodified binary: the driver holds one
                          of two workers inside a real borrow of B's
                          generation by ptrace (`BorrowHold`): the
                          next update is refused busy within the bound, the
                          other worker serves, the slot is reclaimed when
                          the worker is let go, then B and A serve.
  send_refusal            #180, B's flows after the rollback, a real send-
                          only refusal (route lookup refuses one flow's
                          sends to b2, then is restored): counted once
                          upstream, binding and tuple kept, the next
                          datagram delivered once, nothing replayed. Not in
                          --list: run by policy_send_refusal.sh, which owns
                          the route control (WRAPPED_CASES).
  together                #193: the nine acceptance groups of #167 in one run
                          of one process (`Together`): no free source port
                          and an overloaded UDP listener while an update, a
                          rejected one and a rollback happen, a health outage
                          and its recovery, a refused second start beside it,
                          then a stop with work pending, both half-close
                          orders and a UDP reply in flight, and a successor.
                          Not in --list: suite `together` of
                          .github/process_wire.py runs it, and each of
                          TOGETHER_FAULTS, one negative control per group.

The driver keeps one ledger of every exchange (`Ledger`), and the cases
that follow cohorts end with `Run.final`: every client socket drained, then
every peer's receipts and every client's answers reconciled with it as
exact multisets over every peer at once (`reconcile_ledger`).

Prints one JSON row with --case. Verdict pass only if every check passed and
no observer thread (peer, check target, helper) died of an exception: that
makes the row an error (`--fault peer_thread_error` is its negative control,
on rollback_late). A UDP peer's thread ends quietly only when the driver
withdraws the peer (`outage`).
"""
import argparse
import errno
import json
import os
import re
import platform
import select
import signal
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import wire_verdict as wv  # noqa: E402  strict /metrics

H = '127.0.0.1'
T, U, X = 7101, 7201, 7301
S1, S2, B1, B2, C1 = 9101, 9102, 9201, 9202, 9301
CHK1, CHK2 = 9111, 9112
CASES = ('restart_counterexample', 'identical', 'a_to_b', 'rejected', 'health_delay', 'socket_exists',
         'cli_exclusive', 'unrelated_rr_state', 'hash_weights', 'memory_churn', 'client_bounded', 'socket_dir_untrusted',
         'rollback_cohorts', 'held_retirement', 'rollback_late', 'identical_traffic', 'rejected_traffic', 'held_borrow')
# Cases `--list` leaves out (`--list-wrapped` names them): they need a wrapper of their own.
WRAPPED_CASES = {'send_refusal': 'run policy_send_refusal.sh (root route control in the case namespace)',
                 'together': 'name it: policy_update.sh ZL4 DIR LABEL together (it shapes lo and narrows the port range)'}
STATS = 7901
RR, HASH = 7401, 7501
U1, U2, H1, H2 = 9401, 9402, 9501, 9502


OBSERVER_ERRORS = []  # 'thread: exception' for every observer thread that died of one


def _observer_excepthook(args):
    name = args.thread.name if args.thread else '?'
    OBSERVER_ERRORS.append(f'{name}: {args.exc_type.__name__}: {args.exc_value}')
    threading.__excepthook__(args)  # the traceback still goes to stderr


threading.excepthook = _observer_excepthook


# The most new connections or flows asked where one of several backends or
# workers must take one.
DRAWS = 60


class Precondition(Exception):
    pass


def require(c, what):
    if not c:
        raise Precondition(what)


# --- peers ------------------------------------------------------------------

class TcpBackend(threading.Thread):
    """Answers each read with b'<name>:' + data; closes its side on EOF.
    `streams` holds the bytes each accepted connection carried to this peer,
    in order: the peer's own receipt of a TCP stream."""

    def __init__(self, name, port):
        super().__init__(daemon=True)
        self.name, self.accepted = name, 0
        self.s = socket.create_server((H, port), backlog=64)
        self.conns = []
        self.streams = []
        self.servers = []
        self.withdrawn = threading.Event()

    def run(self):
        """Accepts until `outage` withdraws the peer; any other end of the
        accept raises (and fails the row closed, see OBSERVER_ERRORS)."""
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                if self.withdrawn.is_set():
                    return
                raise
            self.accepted += 1
            self.conns.append(c)
            got = bytearray()
            self.streams.append(got)
            t = threading.Thread(target=self.serve, args=(c, got), daemon=True, name=f'{self.name}-conn')
            self.servers.append(t)
            t.start()

    def outage(self):
        """The backend goes away: no listener, every connection reset, and
        nothing received after this returns. A socket a thread still waits
        on outlives close(), so each one is shut down first (that wakes its
        receive and ends listening), and its thread, which then closes it
        with a zero linger (a reset), must have ended."""
        self.withdrawn.set()
        try:
            self.s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.s.close()
        self.join(2)
        for c in list(self.conns):
            try:
                c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b'\x01\x00\x00\x00\x00\x00\x00\x00')
                c.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        for t in list(self.servers):
            t.join(2)
        if self.is_alive() or any(t.is_alive() for t in self.servers):
            raise RuntimeError(f'peer {self.name} still running 2 s after its withdrawal')

    def serve(self, c, got):
        try:
            while True:
                d = c.recv(65536)
                if not d or self.withdrawn.is_set():
                    if not self.withdrawn.is_set():
                        c.shutdown(socket.SHUT_WR)
                    break
                got += d
                c.sendall(self.name.encode() + b':' + d)
        except OSError:
            pass
        finally:
            if not self.withdrawn.is_set():
                time.sleep(0.2)
            c.close()


def end_receive(s):
    """shutdown() of a UDP socket, which wakes a thread blocked in its
    receive. Linux answers ENOTCONN for an unconnected UDP socket and still
    marks it shut down and wakes the receiver; any other error raises."""
    try:
        s.shutdown(socket.SHUT_RDWR)
    except OSError as e:
        if e.errno != errno.ENOTCONN:
            raise


class UdpBackend(threading.Thread):
    """Answers b'<name>|<ip:port seen>|' + payload."""

    def __init__(self, name, port):
        super().__init__(daemon=True)
        self.name, self.seen = name, 0
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.bind((H, port))
        self.port = port
        self.receipts = []  # (upstream tuple, payload) as this peer saw it
        self.withdrawn = threading.Event()

    def run(self):
        """Serves until `outage` withdraws the peer. A datagram always has a
        sender, an empty one too; a receive that returns no sender is the
        receive ended by shutdown(). The thread ends quietly only for the
        withdrawal it was asked for: any other end, or any error, raises (and
        fails the row closed, see OBSERVER_ERRORS)."""
        while True:
            try:
                d, a = self.s.recvfrom(65536)
                if a is None:
                    if self.withdrawn.is_set():
                        return
                    raise RuntimeError(f'peer {self.name}: receive ended without a withdrawal')
                self.seen += 1
                self.receipts.append((f'{a[0]}:{a[1]}', d))
                self.answer(d, a)
            except OSError:
                if self.withdrawn.is_set():  # the socket went away under a withdrawal
                    return
                raise

    def answer(self, d, a):
        self.s.sendto(f'{self.name}|{a[0]}:{a[1]}|'.encode() + d, a)

    def outage(self):
        """Deliberate withdrawal: declared first, then the blocked receive is
        woken (a socket a thread still waits on stays bound after close()),
        and the thread must have ended."""
        self.withdrawn.set()
        end_receive(self.s)
        self.s.close()
        self.join(2)
        if self.is_alive():
            raise RuntimeError(f'peer {self.name} still running 2 s after its withdrawal')


class CheckTarget(threading.Thread):
    """A health-check target that can stop accepting: with its one-slot
    accept queue full, the kernel drops further SYNs, so a check hangs until
    zl4's health_timeout. Two listeners that check it at once need a longer
    `queue`, or the second check finds it full while this thread is on its way
    to the first."""

    def __init__(self, port, queue=0):
        super().__init__(daemon=True)
        self.s = socket.socket()
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.s.bind((H, port))
        self.s.listen(queue)
        self.frozen, self.gone = threading.Event(), threading.Event()

    def outage(self):
        """No listener any more: a check is refused."""
        self.gone.set()
        self.join(2)
        self.s.close()

    def run(self):
        while not self.gone.is_set():
            if self.frozen.is_set():
                time.sleep(0.02)
                continue
            r, _, _ = select.select([self.s], [], [], 0.05)
            if r and not self.frozen.is_set():
                try:
                    c, _ = self.s.accept()
                    c.close()
                except OSError:
                    return


# --- the driver's ledger ------------------------------------------------------

class Ledger:
    """The driver's own record of every exchange it started through the
    proxy, and of every datagram each of its client sockets received. A
    case's last step (`Run.final`) holds every peer's receipts and every
    client socket to it after the last traffic (`reconcile_ledger`).

    UDP: one entry per datagram sent to a VIP, with the client port that
    sent it, the VIP, the payload (unique in the run: a second send of the
    same payload is a driver error), the peer and upstream tuple the case
    expects when it knows them, and every answer that client socket got for
    it. A datagram a socket receives is the answer to that socket's own
    entry whose payload it echoes, else a stray at that socket. Every client
    socket stays open until the case ends, so a late or misdelivered answer
    still lands somewhere that is read. TCP: one entry per connection to a
    VIP, with the bytes sent, the bytes the peer must have (a send after the
    peer went away is not), and each request's answer. `direct` holds the
    observer's own probes straight to a UDP peer (`peer_empty_datagram`),
    which the peer's receipts must also show exactly once."""

    def __init__(self):
        self.udp, self.tcp, self.direct = [], [], []
        self.by_payload = {}
        self.socks = {}  # client port -> socket
        self.strays = {}  # client port -> datagrams that answer no entry of that socket
        self.conns = {}  # TCP client socket -> entry

    def udp_send(self, s, vip, payload, want=None, tuple_=None):
        if payload in self.by_payload:
            raise RuntimeError(f'driver: payload {payload!r} sent twice')
        port = s.getsockname()[1]
        self.socks.setdefault(port, s)
        e = dict(port=port, vip=vip, payload=payload, want=want, tuple=tuple_, replies=[], at=time.monotonic())
        self.udp.append(e)
        self.by_payload[payload] = e
        s.sendto(payload, (H, vip))
        return e

    def note(self, port, d, src):
        """One datagram client socket `port` received."""
        parts = d.split(b'|', 2)
        e = self.by_payload.get(parts[2]) if len(parts) == 3 else None
        if e is not None and e['port'] == port:
            e['replies'].append(dict(backend=parts[0].decode(errors='replace'), upstream=parts[1].decode(errors='replace'),
                                     src=[src[0], src[1]], at=time.monotonic()))
        else:
            self.strays.setdefault(port, []).append([d[:80].decode(errors='replace'), [src[0], src[1]]])
        return parts

    def udp_recv(self, s, timeout):
        """The next datagram at `s` within `timeout`, noted; None if none."""
        s.settimeout(timeout)
        try:
            d, src = s.recvfrom(65536)
        except TimeoutError:
            return None
        parts = self.note(s.getsockname()[1], d, src)
        if len(parts) != 3:
            return dict(backend=None, upstream=None, body=d, reply_from=list(src))
        return dict(backend=parts[0].decode(errors='replace'), upstream=parts[1].decode(errors='replace'), body=parts[2],
                    reply_from=list(src))

    def drain(self, settle=0.3):
        """Every datagram still queued at any client socket, until `settle`
        passes with none arriving."""
        live = {p: s for p, s in self.socks.items() if s.fileno() >= 0}
        end = time.monotonic() + settle
        while (left := end - time.monotonic()) > 0 and live:
            ready, _, _ = select.select(list(live.values()), [], [], left)
            for s in ready:
                d, src = s.recvfrom(65536)
                self.note(s.getsockname()[1], d, src)
                end = time.monotonic() + settle

    def tcp_open(self, port, want=None):
        c = socket.create_connection((H, port), 2)
        self.conns[c] = dict(vip=port, want=want, sent=bytearray(), expect=bytearray(), asks=[])
        self.tcp.append(self.conns[c])
        return c


LEDGER = Ledger()  # replaced by each Run


def udp_ask(sock, port, payload, timeout=2.0, want=None, tuple_=None):
    """One recorded exchange: the first datagram back is returned as the
    answer, whatever it is (the ledger files it where it belongs)."""
    LEDGER.udp_send(sock, port, payload, want, tuple_)
    got = LEDGER.udp_recv(sock, timeout)
    if got is None:
        raise TimeoutError(f'no answer to {payload!r}')
    return dict(backend=got['backend'], upstream=got['upstream'], echo_ok=got['body'] == payload, reply_from=got['reply_from'])


def raw_udp_ask(sock, port, payload, timeout=2.0):
    """An exchange the ledger never hears of: observer faults only."""
    sock.settimeout(timeout)
    sock.sendto(payload, (H, port))
    return sock.recvfrom(65536)


def udp_client(cport):
    """A client socket (port 0: a fresh key), read until the case ends."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((H, cport))
    LEDGER.socks[s.getsockname()[1]] = s
    return s


def tcp_read(c, payload, timeout):
    want = len(payload)
    buf = b''
    end = time.monotonic() + timeout
    c.settimeout(timeout)
    while time.monotonic() < end:
        try:
            d = c.recv(65536)
        except TimeoutError:
            break
        if not d:
            break
        buf += d
        if b':' in buf and len(buf.split(b':', 1)[1]) >= want:
            break
    return buf


def tcp_note(c, payload, buf, reached=True):
    """Files one request and its answer under the connection's entry (a
    connection the ledger does not know is an observer fault's own)."""
    e = LEDGER.conns.get(c)
    if e is None:
        return
    e['sent'] += payload
    if reached:
        e['expect'] += payload
    name, _, body = buf.partition(b':')
    e['asks'].append(dict(payload=payload.decode(errors='replace'), backend=name.decode(errors='replace'), echo_ok=body == payload,
                          reached=reached))


def tcp_ask(c, payload, timeout=2.0):
    c.settimeout(timeout)
    c.sendall(payload)
    buf = tcp_read(c, payload, timeout)
    tcp_note(c, payload, buf)
    name, _, body = buf.partition(b':')
    return dict(backend=name.decode(), echo_ok=body == payload)


def new_tcp_backend(payload):
    """A new TCP key: its own connection carrying one unique request."""
    c = LEDGER.tcp_open(T)
    try:
        return tcp_ask(c, payload)
    finally:
        c.close()


def reconcile_ledger(udp, direct, receipts, tcp, streams, strays):
    """The ledger against every peer's own receipts and every client's
    answers, over every peer at once; pure, so the selftest can plant
    defects. `udp`/`tcp`: Ledger entries; `direct`: (peer, tuple, payload)
    observer probes; `receipts`: {UDP peer: [(tuple, payload)]};
    `streams`: {TCP peer: [bytes of one accepted connection]}; `strays`:
    {client port: datagrams that answered none of its own entries}.
    Returns {check: (ok, what was seen)}:
      udp_receipts_exact   the receipts at every UDP peer are exactly, as a
                           multiset of (peer, tuple, payload), the answered
                           datagrams (at the peer and on the tuple each answer
                           names) and the direct probes: a duplicate, a
                           datagram nobody was answered for, a receipt at an
                           unrelated peer or a missing one all fail;
      udp_answers_exact    each datagram answered at most once, at the socket
                           that sent it, from the VIP it was sent to, by the
                           peer and on the tuple the case expected;
      udp_no_stray         no client socket holds a datagram that answers
                           none of its own requests (a swapped recipient, a
                           foreign or altered payload);
      tcp_streams_exact    the streams at every TCP peer are exactly, as a
                           multiset of (peer, bytes), each connection's
                           bytes that reached its peer, at that peer;
      tcp_answers_exact    every request that reached a peer got exactly its
                           own echo, from the connection's one peer.
    An unanswered datagram is accounted only as received nowhere."""
    from collections import Counter
    have = Counter((peer, t, d) for peer, rs in receipts.items() for t, d in rs)
    want = Counter((p, t, d) for p, t, d in direct)
    answers = []
    for e in udp:
        reps = e['replies']
        if reps:
            want[(reps[0]['backend'], reps[0]['upstream'], e['payload'])] += 1
        bad = (len(reps) > 1 or any(r['src'] != [H, e['vip']] for r in reps)
               or any(e['want'] is not None and r['backend'] != e['want'] for r in reps)
               or any(e['tuple'] is not None and r['upstream'] != e['tuple'] for r in reps))
        if bad:
            answers.append(dict(payload=e['payload'][:60].decode(errors='replace'), port=e['port'], want=e['want'],
                                tuple=e['tuple'], replies=[[r['backend'], r['upstream'], r['src']] for r in reps]))

    def show(c):
        return [[p, t, d[:60].decode(errors='replace'), n] for (p, t, d), n in sorted(c.items())][:12]
    extra, missing = have - want, want - have
    out = dict(udp_receipts_exact=(not extra and not missing, dict(receipts=sum(have.values()), extra=show(extra), missing=show(missing),
                                                                     unanswered=sum(1 for e in udp if not e['replies']))),
               udp_answers_exact=(not answers, dict(datagrams=len(udp), bad=answers[:12])),
               udp_no_stray=(not any(strays.values()), dict(strays={p: v[:4] for p, v in strays.items() if v})))
    shave = Counter((peer, bytes(s)) for peer, ss in streams.items() for s in ss)
    swant, tbad = Counter(), []
    for e in tcp:
        names = {a['backend'] for a in e['asks'] if a['reached']}
        peer = e['want'] if e['want'] is not None else (next(iter(names)) if len(names) == 1 else None)
        if e['expect']:
            swant[(peer, bytes(e['expect']))] += 1
        if len(names) > 1 or any(a['reached'] and (a['backend'] != peer or not a['echo_ok']) for a in e['asks']):
            tbad.append(dict(vip=e['vip'], want=e['want'], asks=e['asks'][:6]))
    sx, sm = shave - swant, swant - shave
    out['tcp_streams_exact'] = (not sx and not sm, dict(streams=sum(shave.values()), extra=[[p, b[:60].decode(errors='replace'), n] for (p, b), n in sx.items()][:8],
                                                         missing=[[p, b[:60].decode(errors='replace'), n] for (p, b), n in sm.items()][:8]))
    out['tcp_answers_exact'] = (not tbad, dict(connections=len(tcp), bad=tbad[:8]))
    return out


# --- proxy ------------------------------------------------------------------

def conf(sock, a=True, assign=True, extra_udp='', balance='round_robin', health=False, log='', workers=2, extra='', stats=False):
    """Policy A (a=True) or B. `assign=False` drops the assign attribute and
    lists only the chosen servers: a form every build parses."""
    off = ' assign=off'
    if assign:
        tcp = f'  server {H}:{S1}{"" if a else off}' + (f' check={H}:{CHK1}' if health else '') + '\n' + \
              f'  server {H}:{S2}{off if a else ""}' + (f' check={H}:{CHK2}' if health else '') + '\n'
        udp = f'  server {H}:{B1}{"" if a else off}\n  server {H}:{B2}{off if a else ""}\n'
    else:
        tcp = f'  server {H}:{S1 if a else S2}\n'
        udp = f'  server {H}:{B1 if a else B2}\n'
    hc = '  health on\n  health_interval 500ms\n  health_timeout 1500ms\n  health_rise 1\n  health_fall 1\n' if health else ''
    head = f'workers {workers}\naffinity off\nmax_conns 1024\nbuffers 256\nbuffer_size 4096\nsq_entries 256\ndrain_timeout 1s\n' + log
    if sock:
        head += f'policy_socket {sock}\n'
    if stats:
        head += f'stats {H}:{STATS}\n'
    return (head +
            f'listen tcp {H}:{T} {{\n  balance {balance}\n{tcp}{hc}}}\n' +
            f'listen udp {H}:{U} {{\n  balance round_robin\n  idle_timeout 60s\n{udp}{extra_udp}}}\n' +
            f'listen udp {H}:{X} {{\n  server {H}:{C1}\n}}\n' + extra)


def served(text):
    """The serving receipt line, not the refusal that says 'before serving:'."""
    return re.search(r'^\[info \] serving: ', text, re.M) is not None


CASE_PROXIES = []  # every proxy this case started: run_case stops those still running


class Proxy:
    def __init__(self, binary, d, text, tag):
        self.binary, self.d, self.tag = binary, d, tag
        self.cfg = d / f'{tag}.conf'
        self.cfg.write_text(text)
        self.log = d / f'{tag}.log'
        self.lf = open(self.log, 'wb')
        self.p = sp.Popen([binary, '-c', str(self.cfg)], stdout=self.lf, stderr=sp.STDOUT)
        CASE_PROXIES.append(self)

    def wait_serving(self, timeout=10):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if served(self.text()):
                return True
            if self.p.poll() is not None:
                return False
            time.sleep(0.05)
        return False

    def text(self):
        return self.log.read_text(errors='replace')

    def stop(self):
        if self.p.poll() is None:
            self.p.send_signal(signal.SIGTERM)
        try:
            rc = self.p.wait(15)
        except sp.TimeoutExpired:
            self.p.kill()
            rc = 'killed'
        self.lf.close()
        return rc


def stop_case_proxies(term_s=5.0, kill_s=2.0):
    """The case's own proxies still running, stopped: SIGTERM, then SIGKILL
    after `term_s`, each waited for within a bound. Only the children this
    case started (CASE_PROXIES), by their own handles, never by name. Returns
    what was done to each, and the pids that outlived even SIGKILL."""
    done, survivors = [], []
    for px in CASE_PROXIES:
        if px.p.poll() is not None:
            if not px.lf.closed:
                px.lf.close()
            continue
        how = 'SIGTERM'
        px.p.send_signal(signal.SIGTERM)
        try:
            rc = px.p.wait(term_s)
        except sp.TimeoutExpired:
            how = 'SIGKILL'
            px.p.kill()
            try:
                rc = px.p.wait(kill_s)
            except sp.TimeoutExpired:
                rc = None
                survivors.append(px.p.pid)
        if not px.lf.closed:
            px.lf.close()
        done.append(dict(tag=px.tag, pid=px.p.pid, stopped_by=how, rc=rc))
    return done, survivors


def update(binary, d, text, sock, tag):
    f = d / f'update-{tag}.conf'
    f.write_bytes(text if isinstance(text, bytes) else text.encode())
    r = sp.run([binary, '-c', str(f), '--update', sock], capture_output=True, timeout=20)
    return dict(rc=r.returncode, out=r.stdout.decode(errors='replace').strip(), err=r.stderr.decode(errors='replace').strip()[-300:])


# --- cases ------------------------------------------------------------------

class Run:
    def __init__(self, binary):
        global LEDGER
        LEDGER = Ledger()
        self.binary = binary
        self.d = Path(tempfile.mkdtemp(prefix='z179-'))
        self.sock = str(self.d / 'zl4.policy')
        self.checks = {}
        self.fault = self.timed = None
        self.peers = dict(s1=TcpBackend('s1', S1), s2=TcpBackend('s2', S2),
                          b1=UdpBackend('b1', B1), b2=UdpBackend('b2', B2), c1=UdpBackend('c1', C1))
        self.retired = []  # peers a case replaced: their receipts still count
        for p in self.peers.values():
            p.start()

    def check(self, name, ok, **seen):
        self.checks[name] = dict(ok=bool(ok), **seen)

    def final(self, when='end', settle=0.3):
        """After the last traffic: every client socket drained, then every
        peer's receipts and every client's answers held to the ledger
        (`reconcile_ledger`), every cohort and listener at once."""
        LEDGER.drain(settle)
        receipts, streams = {}, {}
        for p in self.retired + list(self.peers.values()):
            if isinstance(p, UdpBackend):
                receipts.setdefault(p.name, []).extend(list(p.receipts))
            elif isinstance(p, TcpBackend):
                streams.setdefault(p.name, []).extend(bytes(s) for s in list(p.streams))
        for name, (ok, seen) in reconcile_ledger(LEDGER.udp, LEDGER.direct, receipts, LEDGER.tcp, streams, LEDGER.strays).items():
            self.check(f'final.{when}.{name}', ok, **seen)

    def warm(self):
        """Three UDP clients on 7201, one on 7301, one TCP stream on 7101."""
        self.wu = {p: udp_client(p) for p in (5001, 5002, 5003)}
        self.wx = udp_client(5101)
        before = {p: udp_ask(s, U, f'warm{p}'.encode()) for p, s in self.wu.items()}
        bx = udp_ask(self.wx, X, b'warmx')
        self.tcp = LEDGER.tcp_open(T)
        bt = tcp_ask(self.tcp, b'first')
        return before, bx, bt

    def after_warm(self, tag, before, bx, bt, expect_tcp='s1'):
        after = {p: udp_ask(s, U, f'{tag}-again{p}'.encode(), want=before[p]['backend'], tuple_=before[p]['upstream'])
                 for p, s in self.wu.items()}
        ax = udp_ask(self.wx, X, f'{tag}-againx'.encode(), want='c1', tuple_=bx['upstream'])
        self.check(f'{tag}.udp_warm_tuples_kept',
                   all(after[p]['upstream'] == before[p]['upstream'] and after[p]['backend'] == before[p]['backend']
                       and after[p]['echo_ok'] for p in after),
                   before={p: [v['backend'], v['upstream']] for p, v in before.items()},
                   after={p: [v['backend'], v['upstream']] for p, v in after.items()})
        self.check(f'{tag}.unrelated_listener_kept', ax['upstream'] == bx['upstream'] and ax['backend'] == 'c1' and ax['echo_ok'],
                   before=bx['upstream'], after=ax['upstream'])
        at = tcp_ask(self.tcp, f'after-{tag}'.encode())
        self.check(f'{tag}.tcp_stream_both_ways', at['backend'] == expect_tcp == bt['backend'] and at['echo_ok'], before=bt, after=at)

    def new_keys(self, tag, tcp_want, udp_want, n=6):
        """`n` new TCP and `n` new UDP keys, each with its own payload: the
        expected backend, the whole payload echoed, a UDP answer from the
        VIP. Client sockets stay open (fresh ports) for `final`."""
        tb = [new_tcp_backend(f'{tag}-newt-{i}'.encode()) for i in range(n)]
        ub = [udp_ask(udp_client(0), U, f'{tag}-newu-{i}'.encode(), want=udp_want) for i in range(n)]
        self.check(f'{tag}.new_tcp_keys', all(t['backend'] == tcp_want and t['echo_ok'] for t in tb), seen=tb)
        self.check(f'{tag}.new_udp_keys', all(u['backend'] == udp_want and u['echo_ok'] and u['reply_from'] == [H, U] for u in ub),
                   seen=[[u['backend'], u['upstream'], u['echo_ok'], u['reply_from']] for u in ub])

    def tcp_eofs(self, tag):
        """Client half-closes: the backend's EOF comes back as ours."""
        self.tcp.shutdown(socket.SHUT_WR)
        self.tcp.settimeout(3)
        try:
            rest = self.tcp.recv(100)
        except OSError as e:
            rest = repr(e)
        self.check(f'{tag}.tcp_both_eofs', rest == b'', got=repr(rest))
        self.tcp.close()


def case_restart(r):
    px = Proxy(r.binary, r.d, conf(None, a=True, assign=False), 'a')
    require(px.wait_serving(), 'proxy A serves')
    before, bx, bt = r.warm()
    rc = px.stop()
    py = Proxy(r.binary, r.d, conf(None, a=False, assign=False), 'b')
    require(py.wait_serving(), 'proxy B serves after the restart')
    after = {}
    for p, s in r.wu.items():
        try:
            after[p] = udp_ask(s, U, f'restart-again{p}'.encode())
        except OSError as e:
            after[p] = dict(backend=None, upstream=repr(e))
    changed = [p for p in after if after[p]['upstream'] != before[p]['upstream']]
    r.check('counterexample.udp_tuples_changed_by_restart', len(changed) == len(after),
            before={p: v['upstream'] for p, v in before.items()}, after={p: v['upstream'] for p, v in after.items()})
    r.tcp.settimeout(3)
    try:
        r.tcp.sendall(b'after-restart')
        got = r.tcp.recv(100)
    except OSError as e:
        got = repr(e)
    r.check('counterexample.tcp_stream_ended_by_restart', got in (b'',) or 'Error' in str(got), got=repr(got), first_stop_rc=rc)
    r.check('counterexample.clean_stop', py.stop() == 0 and rc == 0)


def start_a(r, **kw):
    px = Proxy(r.binary, r.d, conf(r.sock, a=True, **kw), 'a')
    if not px.wait_serving():
        raise Precondition('proxy with policy A serves: ' + px.text()[-600:])
    return px


def case_identical(r):
    px = start_a(r)
    before, bx, bt = r.warm()
    u = update(r.binary, r.d, conf(r.sock, a=True), r.sock, 'same')
    r.check('identical.answer', u['rc'] == 0 and u['out'] == 'unchanged generation=1', **u)
    r.after_warm('identical', before, bx, bt)
    r.new_keys('identical', 's1', 'b1')
    r.final()
    r.tcp_eofs('identical')
    r.check('identical.logged', 'policy update: unchanged generation=1' in px.text())
    r.check('identical.clean_stop', px.stop() == 0)


def listening(pid):
    """OS state: the inodes of the proxy's sockets on the three VIP ports
    (listening TCP, bound UDP), from /proc/net of this namespace, and its
    thread count."""
    own = set()
    for fd in os.listdir(f'/proc/{pid}/fd'):
        try:
            t = os.readlink(f'/proc/{pid}/fd/{fd}')
        except OSError:
            continue
        if t.startswith('socket:['):
            own.add(t[8:-1])
    found = []
    for f, want_state in (('tcp', '0A'), ('udp', '07')):
        for line in Path(f'/proc/net/{f}').read_text().splitlines()[1:]:
            col = line.split()
            port = int(col[1].split(':')[1], 16)
            if port in (T, U, X) and col[3] == want_state and col[9] in own:
                found.append(f'{f}:{port}:{col[9]}')
    threads = [l for l in Path(f'/proc/{pid}/status').read_text().splitlines() if l.startswith('Threads:')]
    return sorted(found), threads


def case_a_to_b(r):
    px = start_a(r)
    before, bx, bt = r.warm()
    r.new_keys('a', 's1', 'b1')
    os_before = listening(px.p.pid)
    u = update(r.binary, r.d, conf(r.sock, a=False), r.sock, 'b')
    os_after = listening(px.p.pid)
    r.check('a_to_b.same_listening_sockets_and_threads', os_before == os_after and len(os_before[0]) == 6,
            before=os_before, after=os_after)
    r.check('a_to_b.answer', u['rc'] == 0 and u['out'] == 'applied generation=2', **u)
    r.after_warm('a_to_b', before, bx, bt)
    r.new_keys('b', 's2', 'b2')
    # A new key on the unrelated listener still reaches c1.
    nx = udp_ask(udp_client(0), X, b'newx', want='c1')
    r.check('a_to_b.unrelated_new_key', nx['backend'] == 'c1' and nx['echo_ok'] and nx['reply_from'] == [H, X], seen=nx)
    r.final()
    r.tcp_eofs('a_to_b')
    r.check('a_to_b.logged', 'policy update: applied generation=2' in px.text())
    r.check('a_to_b.clean_stop', px.stop() == 0)


def unsupported_updates(sock, **kw):
    """Updates that must be rejected under policy A, with what each answer
    must name."""
    a = conf(sock, a=True, **kw)
    b = conf(sock, a=False, **kw)
    return {
        'listener_added': (a + f'listen udp {H}:7401 {{\n  server {H}:{C1}\n}}\n', 'listeners (count 3 -> 4)'),
        'address_changed': (a.replace(f'{H}:{B2} assign=off', f'{H}:9203 assign=off'), 'listeners[1].servers[1].addr differs'),
        'mixed_valid_and_unsupported': (b.replace(f'{H}:{B2}\n', f'{H}:9203\n'), 'listeners[1].servers[1].addr differs'),
        'truncated': (b[:len(b) - 30], 'does not parse'),
        'oversized': (b + '#' + 'x' * 70000 + '\n', 'larger than 65536 bytes'),
        'all_assign_off': (a.replace(f'{H}:{B1}\n', f'{H}:{B1} assign=off\n'), 'the plan refused'),
        'balance_changed': (conf(sock, a=False, balance='least_conn', **kw), 'listeners[0].balance differs'),
        'log_changed': (conf(sock, a=False, log='log debug\n', **kw), 'log_level differs'),
    }


def case_rejected(r):
    px = start_a(r)
    before, bx, bt = r.warm()
    a = conf(r.sock, a=True)
    b = conf(r.sock, a=False)
    bad = unsupported_updates(r.sock)
    for i, (name, (text, says)) in enumerate(bad.items()):
        require(text != a, f'{name} differs from A')
        u = update(r.binary, r.d, text, r.sock, name)
        r.check(f'rejected.{name}.answer', u['rc'] == 1 and u['out'].startswith('rejected generation=1 reason=') and says in u['out'], **u)
        r.new_keys(f'rejected.{name}', 's1', 'b1', n=2)
    r.after_warm('rejected', before, bx, bt)
    u = update(r.binary, r.d, b, r.sock, 'b')
    r.check('rejected.then_valid_applies', u['rc'] == 0 and u['out'] == 'applied generation=2', **u)
    r.new_keys('rejected.then_b', 's2', 'b2')
    r.check('rejected.logged', px.text().count('policy update: rejected generation=1') == len(bad))
    r.final()
    r.tcp_eofs('rejected')
    r.check('rejected.clean_stop', px.stop() == 0)


class Steady(threading.Thread):
    """Continuous tagged traffic through every listener while updates are
    submitted (#179 'during'): each round, every warm UDP client on 7201
    and the one on 7301 exchange a new payload on their admitted tuples, the
    established TCP stream carries a new request both ways, and every
    sixteenth round a new UDP key and a new TCP key are admitted. Each
    exchange goes through the ledger (`Run.final` reconciles it) and is
    logged with when it was sent and answered and whether the answer was
    exactly the one expected under policy A; a wrong or missing answer is
    kept, never retried."""

    def __init__(self, tag, r, first, xfirst):
        super().__init__(daemon=True, name=f'steady-{tag}')
        self.tag, self.r, self.first, self.xfirst = tag, r, first, xfirst
        self.log = []
        self.halt = threading.Event()

    def one(self, kind, f):
        t0 = time.monotonic()
        try:
            ok, seen = f()
        except OSError as e:
            ok, seen = False, repr(e)
        self.log.append(dict(kind=kind, t0=t0, t1=time.monotonic(), ok=ok, seen=seen))

    def run(self):
        k = 0
        while not self.halt.is_set():
            for p, s in self.r.wu.items():
                def u(p=p, s=s):
                    a = udp_ask(s, U, f'{self.tag}-{k}-{p}'.encode(), want='b1', tuple_=self.first[p])
                    return (a['backend'] == 'b1' and a['upstream'] == self.first[p] and a['echo_ok'] and a['reply_from'] == [H, U]), a
                self.one(f'udp{p}', u)

            def x():
                a = udp_ask(self.r.wx, X, f'{self.tag}-{k}-x'.encode(), want='c1', tuple_=self.xfirst)
                return (a['backend'] == 'c1' and a['upstream'] == self.xfirst and a['echo_ok'] and a['reply_from'] == [H, X]), a
            self.one('unrelated', x)

            def t():
                a = tcp_ask(self.r.tcp, f'{self.tag}-{k}'.encode())
                return a['backend'] == 's1' and a['echo_ok'], a
            self.one('tcp_stream', t)
            if k % 16 == 0:
                def nu():
                    a = udp_ask(udp_client(0), U, f'{self.tag}-{k}-newu'.encode(), want='b1')
                    return a['backend'] == 'b1' and a['echo_ok'] and a['reply_from'] == [H, U], a
                self.one('new_udp', nu)

                def nt():
                    a = new_tcp_backend(f'{self.tag}-{k}-newt'.encode())
                    return a['backend'] == 's1' and a['echo_ok'], a
                self.one('new_tcp', nt)
            k += 1


def steady_updates(r, kind):
    """#179: identical or rejected updates submitted while tagged traffic
    runs on every listener (`Steady`). Each update is answered as its kind
    demands; completed exchanges fall inside every update's window; every
    exchange before, during and after is exactly A's (backend, admitted
    tuple, payload, VIP) with no gap; generation 1 and the outcome counts
    on /metrics; then every receipt reconciles over every peer."""
    tag = f'{kind}_traffic'
    px = Proxy(r.binary, r.d, conf(r.sock, a=True, stats=True), 'a')
    require(px.wait_serving(), 'proxy with policy A and /metrics serves: ' + px.text()[-600:])
    before, bx, bt = r.warm()
    first = {p: v['upstream'] for p, v in before.items()}
    tr = Steady(tag, r, first, bx['upstream'])
    # The traffic thread must run while the main thread waits on each update
    # (a millisecond or two): switch threads every 0.2 ms, not every 5.
    switch = sys.getswitchinterval()
    sys.setswitchinterval(0.0002)
    tr.start()
    time.sleep(0.3)
    a = conf(r.sock, a=True, stats=True)
    if kind == 'identical':
        todo = {f'identical{i}': (a, None) for i in range(3)}
    else:
        todo = unsupported_updates(r.sock, stats=True)
    windows = {}
    for name, (text, says) in todo.items():
        t0 = time.monotonic()
        u = update(r.binary, r.d, text, r.sock, f'{tag}-{name}')
        t1 = time.monotonic()
        windows[name] = (t0, t1)
        if kind == 'identical':
            r.check(f'{tag}.{name}.answer', u['rc'] == 0 and u['out'] == 'unchanged generation=1', **u)
        else:
            r.check(f'{tag}.{name}.answer', u['rc'] == 1 and u['out'].startswith('rejected generation=1 reason=') and says in u['out'], **u)
        time.sleep(0.1)
    time.sleep(0.3)
    tr.halt.set()
    tr.join(10)
    sys.setswitchinterval(switch)
    require(not tr.is_alive(), 'the traffic thread ended')
    log = tr.log
    # An exchange in flight while the update was submitted and answered.
    inside = {n: sum(1 for e in log if e['t0'] <= t1 and e['t1'] >= t0) for n, (t0, t1) in windows.items()}
    span = (min(e['t0'] for e in log), max(e['t1'] for e in log)) if log else (0, 0)
    r.check(f'{tag}.exchanges_inside_every_update', all(v >= 1 for v in inside.values())
            and span[0] < min(t0 for t0, _ in windows.values()) and span[1] > max(t1 for _, t1 in windows.values()),
            inside=inside, window_ms={n: round(1000 * (t1 - t0), 2) for n, (t0, t1) in windows.items()})
    bad = [dict(kind=e['kind'], seen=e['seen']) for e in log if not e['ok']]
    r.check(f'{tag}.every_exchange_exactly_a', log and not bad, exchanges=len(log),
            kinds=sorted({e['kind'] for e in log}), bad=bad[:8])
    ends = sorted(e['t1'] for e in log)
    gap = max((b - a for a, b in zip(ends, ends[1:])), default=None)
    r.check(f'{tag}.no_gap', gap is not None and gap < 0.5, max_gap_ms=None if gap is None else round(1000 * gap, 1))
    pm = policy_metrics()
    want = dict(unchanged=len(todo) if kind == 'identical' else 0, rejected=len(todo) if kind == 'rejected' else 0)
    r.check(f'{tag}.metrics', pm.get('zl4_policy_generation') == 1 and pm.get('zl4_policy_updates{outcome="applied"}') == 0
            and pm.get('zl4_policy_updates{outcome="unchanged"}') == want['unchanged']
            and pm.get('zl4_policy_updates{outcome="rejected"}') == want['rejected']
            and pm.get('zl4_policy_updates{outcome="busy"}') == 0 and pm.get('zl4_udp_sessions_moved') == 0, metrics=pm)
    word = 'unchanged' if kind == 'identical' else 'rejected'
    r.check(f'{tag}.logged', px.text().count(f'policy update: {word} generation=1') == len(todo)
            and 'policy update: applied' not in px.text())
    r.after_warm(tag, before, bx, bt)
    r.new_keys(f'{tag}.after', 's1', 'b1', n=3)
    r.final()
    r.tcp_eofs(tag)
    r.check(f'{tag}.clean_stop', px.stop() == 0)


def case_identical_traffic(r):
    steady_updates(r, 'identical')


def case_rejected_traffic(r):
    steady_updates(r, 'rejected')


def case_health_delay(r):
    t1, t2 = CheckTarget(CHK1), CheckTarget(CHK2)
    t1.start()
    t2.start()
    px = start_a(r, health=True)
    time.sleep(1.2)  # both checked UP at least once
    r.new_keys('health_a', 's1', 'b1', n=3)
    # Stop accepting and fill the one-slot accept queue at once (the filler,
    # or a check that got there first): from here every check of s1 hangs
    # until health_timeout (1.5 s). Checks fall due every 500 ms, so one
    # leaves in the next 0.8 s, before the update, and settles after it.
    t1.frozen.set()
    filler = socket.socket()
    filler.settimeout(0.3)
    try:
        filler.connect((H, CHK1))
    except OSError:
        pass
    time.sleep(0.8)
    pub = time.monotonic()
    u = update(r.binary, r.d, conf(r.sock, a=False, health=True), r.sock, 'b')
    r.check('health_delay.answer', u['rc'] == 0 and u['out'] == 'applied generation=2', **u)
    end = time.monotonic() + 4
    while time.monotonic() < end and f'backend {H}:{S1} is DOWN' not in px.text():
        time.sleep(0.05)
    text = px.text()
    i_pub = text.find('policy update: applied generation=2')
    i_down = text.find(f'backend {H}:{S1} is DOWN')
    down_after = time.monotonic() - pub
    # The check that failed began health_timeout (1.5 s) before it settled:
    # seen DOWN less than 1.5 s after the update was sent, it left before it.
    r.check('health_delay.s1_marked_down', i_down >= 0)
    r.check('health_delay.old_check_settled_after_publication', 0 <= i_pub < i_down and down_after < 1.45,
            i_pub=i_pub, i_down=i_down, down_after_s=round(down_after, 2))
    r.new_keys('health_delay.s1_down', 's2', 'b2', n=4)
    t1.frozen.clear()
    end = time.monotonic() + 5
    while time.monotonic() < end and f'backend {H}:{S1} is UP' not in px.text()[i_down:]:
        time.sleep(0.05)
    r.check('health_delay.s1_up_again', f'backend {H}:{S1} is UP' in px.text()[i_down:])
    r.new_keys('health_delay.s1_up', 's2', 'b2', n=4)
    r.check('health_delay.s2_never_down', f'backend {H}:{S2} is DOWN' not in px.text())
    filler.close()
    r.check('health_delay.clean_stop', px.stop() == 0)


def case_socket_exists(r):
    Path(r.sock).write_text('not mine\n')
    px = Proxy(r.binary, r.d, conf(r.sock, a=True), 'a')
    try:
        rc = px.p.wait(10)
    except sp.TimeoutExpired:
        rc = None
    text = px.text()
    r.check('socket_exists.refused', rc == 1 and not served(text) and 'start refused before serving' in text and 'policy_socket' in text, rc=rc, log=text[-400:])
    r.check('socket_exists.file_left', Path(r.sock).read_text() == 'not mine\n')
    px.stop()


def tcp_backend_of(port, src=None):
    c = socket.socket()
    if src:
        c.bind((src, 0))
    c.settimeout(2)
    c.connect((H, port))
    try:
        return tcp_ask(c, b'k')['backend']
    finally:
        c.close()


def case_cli_exclusive(r):
    """-t, -w and --evidence-dir are start options: with --update, in either
    order, the client refuses with status 2 and submits nothing."""
    px = start_a(r)
    two = r.d / 'two.conf'
    two.write_text(conf(r.sock, a=False))
    for i, args in enumerate((['-t', '-c', str(two), '--update', r.sock], ['-c', str(two), '--update', r.sock, '-t'],
                              ['--update', r.sock, '-t', '-c', str(two)], ['-w', '3', '-c', str(two), '--update', r.sock])):
        res = sp.run([r.binary, *args], capture_output=True, timeout=20)
        r.check(f'cli_exclusive.{i}.status_2', res.returncode == 2 and b'applied' not in res.stdout,
                args=args, rc=res.returncode, out=res.stdout.decode(errors='replace')[:200], err=res.stderr.decode(errors='replace')[:300])
    r.new_keys('cli_exclusive', 's1', 'b1', n=3)
    u = update(r.binary, r.d, conf(r.sock, a=True), r.sock, 'same')
    r.check('cli_exclusive.generation_still_1', u['rc'] == 0 and u['out'] == 'unchanged generation=1', **u)
    r.check('cli_exclusive.nothing_logged', 'policy update: applied' not in px.text())
    res = sp.run([r.binary, '-t', '-c', str(two)], capture_output=True, timeout=20)
    r.check('cli_exclusive.t_alone_still_checks', res.returncode == 0, rc=res.returncode)
    r.check('cli_exclusive.clean_stop', px.stop() == 0)


RR_EXTRA = f'listen tcp {H}:{RR} {{\n  balance round_robin\n  server {H}:{U1}\n  server {H}:{U2}\n}}\n'


def case_unrelated_rr_state(r):
    """One worker, so the smooth round robin of an unrelated listener is one
    sequence: an update elsewhere must not restart it."""
    u1, u2 = TcpBackend('u1', U1), TcpBackend('u2', U2)
    u1.start()
    u2.start()
    px = Proxy(r.binary, r.d, conf(r.sock, a=True, workers=1, extra=RR_EXTRA), 'a')
    require(px.wait_serving(), 'proxy serves')
    before = [tcp_backend_of(RR) for _ in range(3)]
    u = update(r.binary, r.d, conf(r.sock, a=False, workers=1, extra=RR_EXTRA), r.sock, 'b')
    r.check('unrelated_rr_state.answer', u['rc'] == 0 and u['out'] == 'applied generation=2', **u)
    after = [tcp_backend_of(RR) for _ in range(3)]
    r.check('unrelated_rr_state.sequence_continues', before + after == ['u1', 'u2', 'u1', 'u2', 'u1', 'u2'], before=before, after=after)
    r.new_keys('unrelated_rr_state.b', 's2', 'b2', n=2)
    r.check('unrelated_rr_state.clean_stop', px.stop() == 0)


def hash_extra(w2):
    return f'listen tcp {H}:{HASH} {{\n  balance hash\n  server {H}:{H1} weight=1\n  server {H}:{H2} weight={w2}\n}}\n'


def case_hash_weights(r):
    """A weight change on a hash listener: new keys (40 source addresses)
    follow the new table, the same key keeps its backend within a policy, and
    both listeners of the update publish together."""
    h1, h2 = TcpBackend('h1', H1), TcpBackend('h2', H2)
    h1.start()
    h2.start()
    px = Proxy(r.binary, r.d, conf(r.sock, a=True, extra=hash_extra(1)), 'a')
    require(px.wait_serving(), 'proxy serves')
    srcs = [f'127.0.0.{i}' for i in range(2, 42)]
    a1 = [tcp_backend_of(HASH, s) for s in srcs]
    a2 = [tcp_backend_of(HASH, s) for s in srcs]
    r.check('hash_weights.a_stable_per_key', a1 == a2)
    r.check('hash_weights.a_spread', a1.count('h1') >= 8 and a1.count('h2') >= 8, h1=a1.count('h1'), h2=a1.count('h2'))
    u = update(r.binary, r.d, conf(r.sock, a=False, extra=hash_extra(200)), r.sock, 'b')
    r.check('hash_weights.answer', u['rc'] == 0 and u['out'] == 'applied generation=2', **u)
    b1 = [tcp_backend_of(HASH, s) for s in srcs]
    r.check('hash_weights.b_follows_weights', b1.count('h2') >= 37, h1=b1.count('h1'), h2=b1.count('h2'))
    r.check('hash_weights.b_keeps_h1_keys_only_where_h1_wins', all(x == 'h1' for x, y in zip(b1, a1) if x == 'h1' and y == 'h1') and
            all(not (y == 'h2' and x == 'h1') for x, y in zip(b1, a1)))
    r.new_keys('hash_weights.same_update_other_listeners', 's2', 'b2', n=3)
    r.check('hash_weights.clean_stop', px.stop() == 0)


def rss_anon(pid):
    for line in Path(f'/proc/{pid}/status').read_text().splitlines():
        if line.startswith('RssAnon:'):
            return int(line.split()[1])
    raise Precondition('RssAnon readable')


def case_memory_churn(r):
    """600 updates over a 192-server listener, a third applied, a third
    unchanged, a third rejected (parse, shape, plan): anonymous memory after
    the first 60 may grow by at most 2 MiB."""
    many = ''.join(f'  server {H}:{25000 + i} weight=1\n' for i in range(192))
    big = f'listen tcp {H}:7601 {{\n{many}}}\n'
    a = conf(r.sock, a=True, extra=big)
    b = conf(r.sock, a=True, extra=big.replace('weight=1', 'weight=2'))
    texts = [a, b, a[:len(a) - 40], a.replace(f'{H}:{B2} assign=off', f'{H}:9203 assign=off'),
             a.replace(f'{H}:{B1}\n', f'{H}:{B1} assign=off\n'), a]
    px = Proxy(r.binary, r.d, a, 'a')
    require(px.wait_serving(), 'proxy serves')
    cl = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    cl.bind(str(r.d / 'churn-client'))
    cl.settimeout(5)
    cl.connect(r.sock)
    counts, samples = {}, {}
    for i in range(600):
        if i in (60, 300, 599):
            samples[i] = rss_anon(px.p.pid)
        cl.send(texts[i % len(texts)].encode())
        ans = cl.recv(600).split(b' ')[0].decode()
        counts[ans] = counts.get(ans, 0) + 1
    cl.close()
    r.check('memory_churn.outcomes', counts.get('applied', 0) >= 100 and counts.get('rejected', 0) >= 290 and counts.get('unchanged', 0) >= 1,
            counts=counts)
    r.check('memory_churn.bounded', samples[599] - samples[60] <= 2048, rss_anon_kb=samples)
    r.new_keys('memory_churn.still_routes', 's1', 'b1', n=2)
    r.check('memory_churn.clean_stop', px.stop() == 0)


def case_client_bounded(r):
    """The --update client fails honestly and in bounded time: a peer whose
    queue is full (not submitted), a peer that never answers, and an answer
    sent from another socket (not the peer it submitted to)."""
    full = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    full_path = str(r.d / 'full.sock')
    full.bind(full_path)
    filler = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    filler.setblocking(False)
    n = 0
    while n < 10000:
        try:
            filler.sendto(b'x', full_path)
            n += 1
        except BlockingIOError:
            break
    require(n < 10000, 'the peer queue fills')
    (r.d / 'x.conf').write_text(conf(r.sock))
    t0 = time.monotonic()
    try:
        res = sp.run([r.binary, '-c', str(r.d / 'x.conf'), '--update', full_path], capture_output=True, timeout=25)
        got = (res.returncode, res.stderr.decode(errors='replace')[-300:])
    except sp.TimeoutExpired:
        got = ('timeout', '')
    r.check('client_bounded.queue_full_exit_2', got[0] == 2, got=got)
    r.check('client_bounded.queue_full_exit_2_promptly', got[0] == 2 and time.monotonic() - t0 < 5, got=got,
            took_s=round(time.monotonic() - t0, 2))

    silent = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    silent_path = str(r.d / 'silent.sock')
    silent.bind(silent_path)
    spoofer = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)

    def answer_from_elsewhere():
        silent.settimeout(5)
        try:
            _, addr = silent.recvfrom(70000)
            try:
                spoofer.sendto(b'applied generation=99', addr)
                spoof['sent'] = True
            except OSError as e:
                spoof['sent'] = repr(e)
        except OSError as e:
            spoof['err'] = repr(e)
    spoof = {}
    th = threading.Thread(target=answer_from_elsewhere, daemon=True)
    th.start()
    t0 = time.monotonic()
    try:
        res = sp.run([r.binary, '-c', str(r.d / 'x.conf'), '--update', silent_path], capture_output=True, timeout=25)
        got = (res.returncode, res.stdout.decode(errors='replace')[:100], res.stderr.decode(errors='replace')[-300:])
    except sp.TimeoutExpired:
        got = ('timeout', '', '')
    took = time.monotonic() - t0
    r.check('client_bounded.no_answer_or_foreign_answer_exit_2', got[0] == 2 and 'generation=99' not in got[1] and 8 < took < 13,
            got=got, took_s=round(took, 2), spoof=spoof)


def case_socket_dir_untrusted(r):
    """A policy_socket in a directory others may write is refused before
    serving; in a private one the socket is created 0600."""
    shared = r.d / 'shared'
    shared.mkdir()
    os.chmod(shared, 0o777)
    path = str(shared / 'zl4.policy')
    px = Proxy(r.binary, r.d, conf(path, a=True), 'shared')
    try:
        rc = px.p.wait(10)
    except sp.TimeoutExpired:
        rc = None
    text = px.text()
    r.check('socket_dir_untrusted.refused', rc == 1 and not served(text) and 'policy_socket' in text, rc=rc, log=text[-400:])
    r.check('socket_dir_untrusted.nothing_left', not os.path.exists(path))
    px.stop()
    py = start_a(r)
    st = os.stat(r.sock)
    r.check('socket_dir_untrusted.private_socket_0600', (st.st_mode & 0o777) == 0o600 and st.st_uid == os.getuid(), mode=oct(st.st_mode))
    r.check('socket_dir_untrusted.clean_stop', py.stop() == 0)


# --- #180: rollback cohorts ------------------------------------------------

class MetricsEvidence(wv.MetricsError):
    """A snapshot that cannot be taken as the proxy's account: like an
    unreadable scrape (`wire_verdict.MetricsError`), the row is an error,
    never a pass."""


def read_metrics(raw):
    """One /metrics answer as {'name{label="value",...}': number}, read by
    the wire drivers' one strict reader (`wire_verdict.document`,
    `samples`); labels in name order."""
    return {name + ('{%s}' % ','.join(f'{k}="{v}"' for k, v in labels) if labels else ''): int(v) if v.is_integer() else v
            for (name, labels), v in wv.samples(wv.document(raw)).items()}


def metrics():
    """/metrics as {series with labels: value}; the proxy's own account,
    compared with the peers' receipts, never a substitute for them. The
    whole answer, to the proxy's close, read by `read_metrics`."""
    c = socket.create_connection((H, STATS), 2)
    c.settimeout(3)
    c.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
    buf = b''
    while True:
        d = c.recv(65536)
        if not d:
            break
        buf += d
    c.close()
    return read_metrics(buf)


def policy_metrics():
    m = metrics()
    return {k: v for k, v in m.items() if k.startswith('zl4_policy') or k == 'zl4_udp_sessions_moved'}


ERROR_SERIES = re.compile(r'error|fail|refus|reset|drop|reject')


def error_counters():
    """Every /metrics series that counts an error, a failure, a refusal, a
    reset, a drop or a rejection (`counter_deltas` checks the values). Not the kernel drop samples:
    they count readings taken (each flow's close takes one), not drops; the
    drops they observed and the sampling errors are kept."""
    out = {}
    for k, v in metrics().items():
        if ERROR_SERIES.search(k.split('{', 1)[0]) and not k.startswith('zl4_udp_kernel_drop_samples'):
            out[k] = v
    return out


RECV_REFUSED = 'zl4_udp_receive_errors{direction="%s",reason="refused"}'
SEND_SOCKET = 'zl4_udp_failed{direction="%s",reason="socket"}'


def _each(name, label, values, directions=('down', 'up')):
    if directions:
        return tuple(f'{name}{{direction="{d}",{label}="{v}"}}' for d in directions for v in values)
    return tuple(f'{name}{{{label}="{v}"}}' for v in values)


# The complete named set of error series an outage account compares: what
# the README names (`readme_outage_series`; the selftest holds the two equal,
# naming any difference) and what the proxy publishes (`counter_deltas`
# refuses a snapshot with one missing, which is no account, not a zero, or
# with one more that this set does not name).
FLOW_REASONS = ('cell_flows', 'connect', 'descriptors', 'draining', 'memory', 'no_backend', 'reuse_distance', 'sessions',
                'socket', 'source')
OUTAGE_SERIES = (('zl4_connect_failed', 'zl4_conns_rejected', 'zl4_io_errors', 'zl4_peer_resets', 'zl4_udp_dropped', 'zl4_udp_moves_failed')
                 + _each('zl4_udp_failed', 'reason', ('interrupted', 'local_resource', 'message_size', 'send_buffer_full', 'short', 'socket'))
                 + _each('zl4_udp_receive_errors', 'reason', ('buffers', 'interrupted', 'refused', 'socket'))
                 + _each('zl4_udp_rejected', 'reason', ('admission', 'backlog', 'budget', 'closing', 'early', 'malformed', 'move', 'oversized', 'submission'))
                 + _each('zl4_udp_flows_refused', 'reason', FLOW_REASONS, None)
                 + _each('zl4_udp_moves_refused', 'reason', FLOW_REASONS + ('budget', 'buffers', 'recovery', 'retiring', 'submission'), None)
                 + tuple(f'zl4_udp_kernel_drop_sample_errors{{direction="{d}"}}' for d in ('down', 'up')))


# Error series the README names that these cases' proxies never publish.
NOT_PUBLISHED_HERE = {'zl4_cell_flows_refused': 'only with an enforced cell', 'zl4_control_acquire_refused': 'only with control slots',
                      'zl4_recovery_acquire_refused': 'only with Recovery reservations, which the product refuses',
                      'zl4_listener_fail_open': 'only with health checks'}


def readme_outage_series(text):
    """The error series the README `text` names, as OUTAGE_SERIES spells
    them. Families: every `zl4_...` name `error_counters` would select, and
    the accounting section's kernel_drop ones. Reasons: that section's
    lists and the series table's, and every reason named in full elsewhere
    (`zl4_udp_rejected{direction,reason="budget"}`). MetricsEvidence if a
    list is not found where it is expected, once."""
    flat = ' '.join(text.split())

    def listed(what, pattern):
        found = re.findall(pattern, flat)
        if len(found) != 1:
            raise MetricsEvidence(f'README: {len(found)} lists of the reasons of {what}, want 1: reworded? see readme_outage_series')
        return set(re.findall(r'`([a-z_]+)`', re.sub(r'\([^()]*\)', '', found[0])))

    flows = listed('zl4_udp_flows_refused', r'one series per bounded reason: (.*?)\. The reasons are disjoint')
    reasons = {
        'zl4_udp_rejected': listed('zl4_udp_rejected', r'`rejected\{direction,reason\}` partitions pre-queue losses into (.*?)\.'),
        'zl4_udp_failed': listed('zl4_udp_failed', r'`failed\{direction,reason\}` partitions terminal send failures into (.*?)\.'),
        'zl4_udp_receive_errors': listed('zl4_udp_receive_errors', r'`receive_errors\{direction,reason\}` \((.*?)\)'),
        'zl4_udp_flows_refused': flows,
        'zl4_udp_moves_refused': listed('zl4_udp_moves_refused', r'the new-flow reasons of `zl4_udp_flows_refused`, [^,]*, plus (.*?)\. Only'),
    }
    for name, reason in re.findall(r'`(zl4_[a-z_]+)\{[^}`]*reason="([a-z_]+)"[^}`]*\}`', flat):
        reasons.setdefault(name, set()).add(reason)
    reasons['zl4_udp_moves_refused'] |= flows
    families = {n for n in re.findall(r'`(zl4_[a-z_]+)[`{]', flat) if ERROR_SERIES.search(n)}
    families |= {'zl4_udp_' + n for n in re.findall(r'`(kernel_drop[a-z_]*)`', flat)}
    out = set()
    for n in families - set(NOT_PUBLISHED_HERE) - {'zl4_udp_kernel_drop_samples', LATE_SERIES.rstrip('{')}:
        if n == 'zl4_udp_kernel_drop_sample_errors':
            out |= {f'{n}{{direction="{d}"}}' for d in ('down', 'up')}
        elif n in reasons:
            out |= set(_each(n, 'reason', sorted(reasons[n]), None if n.endswith('s_refused') else ('down', 'up')))
        else:
            out.add(n)
    return out


def readme_agrees(text=None):
    """OUTAGE_SERIES is exactly what the README names; else MetricsEvidence
    with the difference."""
    path = Path(__file__).resolve().parents[2] / 'README.md'
    if text is None and not path.is_file():
        raise MetricsEvidence(f'{path} not found: the error series are held to the README, so copy it along with test/wire')
    named = readme_outage_series(path.read_text() if text is None else text)
    if named != set(OUTAGE_SERIES):
        raise MetricsEvidence(f'the README and OUTAGE_SERIES differ: only the README {sorted(named - set(OUTAGE_SERIES))}, '
                              f'only OUTAGE_SERIES {sorted(set(OUTAGE_SERIES) - named)}')
    return len(named)


# The one series zl4 publishes only once a direction's kernel drops have
# been sampled (metrics.zig emitUdpWork): absent means not yet observed.
LATE_SERIES = 'zl4_udp_kernel_drops_observed{'


def counter_deltas(before, after):
    """Each counter's change between two snapshots of the same series: every
    OUTAGE_SERIES and, once sampled, LATE_SERIES. A series in one snapshot
    only, a mandatory one missing, one that OUTAGE_SERIES does not name, a value that is not a non-negative integer, or a counter
    that went backwards (reset) raises MetricsEvidence. The exception is a
    LATE_SERIES that first appears after, and then only reading 0: its
    first sample saw no drop. Appearing with drops, it raises too."""
    late = {k for k in set(after) - set(before) if k.startswith(LATE_SERIES) and after[k] == 0}
    if set(before) != set(after) - late:
        raise MetricsEvidence(f'series only before {sorted(set(before) - set(after))}, only after {sorted(set(after) - set(before))}')
    after = {k: v for k, v in after.items() if k not in late}
    missing = [k for k in OUTAGE_SERIES if k not in before]
    if missing:
        raise MetricsEvidence(f'mandatory series missing {missing}')
    unnamed = sorted(k for k in set(before) - set(OUTAGE_SERIES) if not k.startswith(LATE_SERIES))
    if unnamed:
        raise MetricsEvidence(f'published error series that OUTAGE_SERIES does not name {unnamed}')
    bad = {k: (before[k], after[k]) for k in before
           if not all(type(v) is int and v >= 0 for v in (before[k], after[k])) or after[k] < before[k]}
    if bad:
        raise MetricsEvidence(f'negative, non-integer or reset counters {bad}')
    return {k: after[k] - before[k] for k in before}


def outage_directions(r, before, after, flows, lost_sends):
    """B's outage in the proxy's own account, by direction. The documented
    outcome: the port-unreachable reaches each B flow's return receive
    (direction down, reason refused), which ends that flow, once per flow.
    A refusal the kernel reports to a send instead (direction up, reason
    socket, also an io error) fails that one datagram and keeps the flow;
    the client then sees it unanswered, so there are at most as many as the
    retries that timed out. Nothing else moves: no reply to a client fails
    (direction down sends), no other receive error in either direction, no
    flow or move refused, no connect failed. A TCP stream B resets may count
    once as a peer reset. Observer fault `direction_swap` expects the
    directions the other way round. Snapshots that cannot be compared
    (`counter_deltas`) make the row an error."""
    down, up = ('up', 'down') if r.fault == 'direction_swap' else ('down', 'up')
    delta = counter_deltas(before, after)
    moved = {k: v for k, v in delta.items() if v}
    send_refused = delta[SEND_SOCKET % up]
    explained = {RECV_REFUSED % down, SEND_SOCKET % up, 'zl4_io_errors', 'zl4_peer_resets'}
    r.check('b_outage.receive_refused_once_per_b_flow', delta[RECV_REFUSED % down] == flows,
            want=flows, series=RECV_REFUSED % down, deltas=moved)
    r.check('b_outage.send_refusals_only_as_lost_datagrams', send_refused <= lost_sends
            and delta['zl4_io_errors'] == send_refused,
            send_refused=send_refused, lost_sends=lost_sends, io_errors=delta['zl4_io_errors'])
    r.check('b_outage.tcp_reset_at_most_once', delta['zl4_peer_resets'] <= 1, peer_resets=delta['zl4_peer_resets'])
    r.check('b_outage.no_other_error_moved', not {k: v for k, v in moved.items() if k not in explained},
            unexplained={k: v for k, v in moved.items() if k not in explained})
    r.checks['metrics.b_outage_deltas'] = dict(ok=True, deltas=moved)


class Cohort:
    """Clients admitted under one generation: UDP clients on 7201 and one
    TCP stream on 7101, with what each peer answered at admission.

    The cohort keeps its own ledger of what it sent: every tagged UDP
    payload (with the client that sent it) and every byte of its TCP
    stream. `reconcile` holds the peers' receipts and the clients' sockets
    to it: each payload reached the expected peer exactly once, on the
    member's admitted tuple, and no other peer; the expected TCP peer
    received exactly the stream's bytes on one connection; each request got
    exactly one answer, from the VIP."""

    def __init__(self, r, tag, ports, tcp_want, udp_want):
        self.tag, self.r = tag, r
        self.udp_want, self.tcp_want = udp_want, tcp_want
        self.sent = []  # (client port, payload), in order
        self.tsent = bytearray()
        self.udp = {p: udp_client(p) for p in ports}
        self.first = {}
        for p in self.udp:
            self.first[p] = self.ask(p, f'{tag}-admit-{p}'.encode())
        self.tcp = LEDGER.tcp_open(T, want=tcp_want)
        self.tfirst = self.tcp_ask(f'{tag}-admit'.encode())
        r.check(f'{tag}.admitted_udp', all(v['backend'] == udp_want and v['echo_ok'] for v in self.first.values()),
                seen={p: [v['backend'], v['upstream']] for p, v in self.first.items()})
        r.check(f'{tag}.admitted_udp_from_vip', all(v['reply_from'] == [H, U] for v in self.first.values()),
                seen={p: v['reply_from'] for p, v in self.first.items()})
        r.check(f'{tag}.admitted_tcp', self.tfirst['backend'] == tcp_want and self.tfirst['echo_ok'], seen=self.tfirst)

    def ask(self, p, payload, timeout=2.0):
        """One recorded exchange: the ledger expects the cohort's peer and,
        after admission, the member's admitted tuple."""
        self.sent.append((p, payload))
        tup = self.first[p]['upstream'] if p in self.first else None
        return udp_ask(self.udp[p], U, payload, timeout, want=self.udp_want, tuple_=tup)

    def tcp_ask(self, payload):
        self.tsent += payload
        return tcp_ask(self.tcp, payload)

    def forge(self, when):
        """Observer fault `vip_spoof`: before `when`'s exchange, a datagram
        shaped exactly like the expected answer (backend, admitted tuple,
        payload) reaches the first member from a port that is not the VIP."""
        p = next(iter(self.udp))
        f = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        f.bind((H, 0))
        f.sendto(f'{self.udp_want}|{self.first[p]["upstream"]}|{self.tag}-{when}-{p}'.encode(), (H, p))
        f.close()
        time.sleep(0.05)

    def still(self, when, ports=None, tcp=True):
        """Every member (or those in `ports`) keeps its backend and upstream
        tuple, whole payloads both ways, each answer from the VIP; the TCP
        stream carries bytes both ways."""
        got = {}
        for p in (ports or self.udp):
            try:
                got[p] = self.ask(p, f'{self.tag}-{when}-{p}'.encode())
            except OSError as e:
                got[p] = dict(backend=None, upstream=repr(e), echo_ok=False, reply_from=None)
        self.r.check(f'{self.tag}.{when}.udp_kept',
                     all(got[p]['backend'] == self.udp_want and got[p]['upstream'] == self.first[p]['upstream'] and got[p]['echo_ok']
                         for p in got),
                     first={p: v['upstream'] for p, v in self.first.items()}, now={p: [v['backend'], v['upstream']] for p, v in got.items()})
        self.r.check(f'{self.tag}.{when}.udp_from_vip', all(v['reply_from'] == [H, U] for v in got.values()),
                     seen={p: v['reply_from'] for p, v in got.items()})
        if not tcp:
            return
        try:
            t = self.tcp_ask(f'{self.tag}-{when}'.encode())
        except OSError as e:
            t = dict(backend=None, echo_ok=False, err=repr(e))
        self.r.check(f'{self.tag}.{when}.tcp_both_ways', t['backend'] == self.tcp_want and t['echo_ok'], seen=t)

    def reconcile(self, when):
        """The ledger against the peers' own receipts and the clients'
        sockets (see the class doc). Call while the clients are open."""
        udp_peers = {n: p for n, p in self.r.peers.items() if isinstance(p, UdpBackend)}
        bad = []
        for p, payload in self.sent:
            at = {n: sum(1 for _, d in peer.receipts if d == payload) for n, peer in udp_peers.items()}
            on_tuple = sum(1 for t, d in udp_peers[self.udp_want].receipts if d == payload and t == self.first[p]['upstream'])
            if on_tuple != 1 or sum(at.values()) != 1:
                bad.append(dict(payload=payload.decode(errors='replace'), on_admitted_tuple=on_tuple, at={n: c for n, c in at.items() if c}))
        self.r.check(f'{self.tag}.{when}.udp_each_payload_once_at_peer', not bad, peer=self.udp_want, payloads=len(self.sent), bad=bad[:8])
        # Every receipt that carries this cohort's tag, at any peer, whatever
        # its prefix: a datagram past the ledger, or a stream holding only
        # continuation bytes, is the cohort's too.
        tag = f'{self.tag}-'.encode()
        ledger = {payload for _, payload in self.sent}
        unledgered = [[n, d[:80].decode(errors='replace')] for n, peer in udp_peers.items()
                      for _, d in list(peer.receipts) if tag in d and d not in ledger]
        self.r.check(f'{self.tag}.{when}.udp_no_tagged_payload_past_ledger', not unledgered, unledgered=unledgered[:8])
        mine = [(n, bytes(s)) for n, peer in self.r.peers.items() if isinstance(peer, TcpBackend)
                for s in list(peer.streams) if tag in bytes(s)]
        self.r.check(f'{self.tag}.{when}.tcp_stream_exact_at_peer',
                     len(mine) == 1 and mine[0][0] == self.tcp_want and mine[0][1] == bytes(self.tsent),
                     peer=self.tcp_want, sent_bytes=len(self.tsent), streams=[[n, len(b)] for n, b in mine])
        strays = {}
        end = time.monotonic() + 0.3
        while (left := end - time.monotonic()) > 0:
            ready, _, _ = select.select(list(self.udp.values()), [], [], left)
            for s in ready:
                d, src = s.recvfrom(65536)
                LEDGER.note(s.getsockname()[1], d, src)  # `final` still sees it
                strays.setdefault(s.getsockname()[1], []).append([d[:80].decode(errors='replace'), list(src)])
        self.r.check(f'{self.tag}.{when}.udp_one_answer_each', not strays, strays=strays)

    def eofs(self):
        self.tcp.shutdown(socket.SHUT_WR)
        self.tcp.settimeout(3)
        try:
            rest = self.tcp.recv(100)
        except OSError as e:
            rest = repr(e)
        self.r.check(f'{self.tag}.tcp_both_eofs', rest == b'', got=repr(rest))
        self.tcp.close()


def unrelated(r, when):
    """The unrelated listener's client: same backend and tuple, the answer
    from its VIP, the payload at c1 exactly once on that tuple and at no
    other peer."""
    payload = f'x-{when}'.encode()
    ax = udp_ask(r.wx, X, payload, want='c1', tuple_=r.x_first['upstream'])
    r.check(f'unrelated.{when}', ax['backend'] == 'c1' and ax['upstream'] == r.x_first['upstream'] and ax['echo_ok'],
            first=r.x_first['upstream'], now=ax['upstream'])
    at = {n: sum(1 for _, d in p.receipts if d == payload) for n, p in r.peers.items() if isinstance(p, UdpBackend)}
    on_tuple = sum(1 for t, d in r.peers['c1'].receipts if d == payload and t == r.x_first['upstream'])
    r.check(f'unrelated.{when}.from_vip_once_at_c1', ax['reply_from'] == [H, X] and on_tuple == 1 and sum(at.values()) == 1,
            reply_from=ax['reply_from'], on_tuple=on_tuple, at={n: c for n, c in at.items() if c})


def peer_empty_datagram(r, name, when):
    """Observer self-check: an empty datagram is a datagram, not the end of
    the peer's receive. Sent straight to the peer, it is recorded, answered
    and the peer keeps serving."""
    peer = r.peers[name]
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((H, 0))
    s.settimeout(2)
    me = f'{H}:{s.getsockname()[1]}'
    s.sendto(b'', (H, peer.port))
    LEDGER.direct.append((name, me, b''))
    try:
        got = s.recvfrom(65536)[0]
    except TimeoutError:
        got = 'timeout'
    s.close()
    r.check(f'observer.{name}.{when}.empty_datagram_answered',
            got == f'{name}|{me}|'.encode() and (me, b'') in peer.receipts and peer.is_alive(), got=repr(got), alive=peer.is_alive())


def rollback_setup(r, workers=2):
    px = Proxy(r.binary, r.d, conf(r.sock, a=True, workers=workers, stats=True), 'a')
    require(px.wait_serving(), 'proxy with policy A and /metrics serves: ' + px.text()[-600:])
    r.wx = udp_client(5101)
    r.x_first = udp_ask(r.wx, X, b'x-admit', want='c1')
    old = Cohort(r, 'old_a', (5001, 5002, 5003), 's1', 'b1')
    u = update(r.binary, r.d, conf(r.sock, a=False, workers=workers, stats=True), r.sock, 'b')
    r.check('to_b.answer', u['rc'] == 0 and u['out'] == 'applied generation=2', **u)
    newb = Cohort(r, 'new_b', (5011, 5012, 5013), 's2', 'b2')
    old.still('under_b')
    return px, old, newb


def udp_sessions():
    m = metrics()
    want = {k: f'zl4_udp_sessions_{k}' for k in ('opened', 'active', 'moved')}
    if not all(type(m.get(s)) is int and m[s] >= 0 for s in want.values()):
        raise MetricsEvidence(f'session series {[[s, m.get(s)] for s in want.values()]}')
    return {k: m[s] for k, s in want.items()}


def rollback(r, tag, workers=2):
    u = update(r.binary, r.d, conf(r.sock, a=True, workers=workers, stats=True), r.sock, tag)
    r.check(f'{tag}.answer', u['rc'] == 0 and u['out'] == 'applied generation=3', **u)


def case_rollback_cohorts(r):
    px, old, newb = rollback_setup(r)
    if r.fault == 'driver_error':
        raise MetricsEvidence('controlled driver error (observer fault driver_error), with the proxy serving')
    rollback(r, 'rollback')
    post = Cohort(r, 'post_a', (5021, 5022, 5023), 's1', 'b1')
    for c in (old, newb, post):
        c.still('after_rollback')
    sessions = udp_sessions
    if r.fault == 'unrecorded':
        # Observer fault: old_a's first payload after the rollback goes to b1
        # a second time and its stream carries bytes, both past the ledger.
        raw_udp_ask(old.udp[5001], U, b'old_a-after_rollback-5001')
        old.tcp.sendall(b'old_a-unrecorded')
        tcp_read(old.tcp, b'old_a-unrecorded', 2.0)
    if r.fault == 'stray_stream':
        # Observer fault: a second stream, continuation bytes only (no
        # admission prefix), from the driver's own client straight to s2,
        # the peer old_a's stream must never reach.
        stray = socket.create_connection((H, S2), 2)
        tcp_ask(stray, b'old_a-under_b')
        stray.close()
    unrelated(r, 'after_rollback')
    r.new_keys('after_rollback', 's1', 'b1')
    pm = policy_metrics()
    r.check('metrics.after_rollback', pm.get('zl4_policy_generation') == 3 and pm.get('zl4_policy_updates{outcome="applied"}') == 2
            and pm.get('zl4_policy_borrowers{generation="retiring"}') == 0 and pm.get('zl4_udp_sessions_moved') == 0, metrics=pm)
    # B's receipts: each new_b member's admission and later payloads reached
    # b2 from the tuple it was admitted with; none of them reached b1.
    b1p = [d for _, d in r.peers['b1'].receipts]
    r.check('receipts.new_b_only_at_b2', all(any(d == f'new_b-admit-{p}'.encode() and t == newb.first[p]['upstream'] for t, d in r.peers['b2'].receipts)
                                              for p in newb.udp) and not any(d.startswith(b'new_b') for d in b1p))
    r.check('receipts.old_and_post_only_at_b1', not any(d.startswith((b'old_a', b'post_a')) for _, d in r.peers['b2'].receipts))
    newb.reconcile('before_outage')
    # B goes away after the rollback.
    s0 = sessions()
    e0 = error_counters()
    n_b1 = len(r.peers['b1'].receipts)
    peer_empty_datagram(r, 'b2', 'before_outage')
    r.peers['s2'].outage()
    r.peers['b2'].outage()
    time.sleep(0.3)
    lost = {}
    for p, s in newb.udp.items():
        LEDGER.udp_send(s, U, f'new_b-outage-{p}'.encode())
        got = LEDGER.udp_recv(s, 1.0)
        # The only expected outcome: lost at B, received nowhere (`final`).
        lost[p] = 'timeout' if got is None else dict(answered=got['body'].decode(errors='replace'), src=got['reply_from'])
    r.check('b_outage.udp_unanswered', all(v == 'timeout' for v in lost.values()), seen=lost)
    time.sleep(0.5)
    s1 = sessions()
    r.check('b_outage.refusal_opens_and_moves_nothing', s1['opened'] == s0['opened'] and s1['moved'] == s0['moved'] == 0
            and s0['active'] - 3 <= s1['active'] <= s0['active'], before=s0, after_refusal=s1)
    # The documented outcome: the port-unreachable ends B's flow once it
    # reaches the flow's receive (a refusal reported to a send fails only
    # that datagram, and the flow stays); the member's next datagram after
    # the end is a new flow assigned by the current policy (A). A datagram
    # may still reach the old flow before its end is seen and is lost there,
    # so up to three tries, each a new payload; the lost outage datagram is
    # never replayed.
    again, tries = {}, {}
    for p, s in newb.udp.items():
        tries[p] = []
        for k in range(3):
            payload = f'new_b-retry{k}-{p}'.encode()
            LEDGER.udp_send(s, U, payload)
            got = LEDGER.udp_recv(s, 1.0)
            if got is None:
                tries[p].append('timeout')
                continue
            again[p] = dict(backend=got['backend'], upstream=got['upstream'], body=got['body'], src=tuple(got['reply_from']), payload=payload)
            tries[p].append([got['backend'], got['upstream'], got['reply_from']])
            break
    r.checks['b_outage.retry_attempts'] = dict(ok=True, tries=tries)
    b1r = r.peers['b1'].receipts[n_b1:]
    r.check('b_outage.retry_is_a_new_flow_under_a',
            len(again) == len(newb.udp) and all(
                v['backend'] == 'b1' and v['body'] == v['payload'] and v['src'] == (H, U)
                and sum(1 for t, d in b1r if d == v['payload']) == 1
                and any(t == v['upstream'] and d == v['payload'] for t, d in b1r) for v in again.values()),
            retry={p: [v['backend'], v['upstream'], list(v['src'])] for p, v in again.items()})
    answered = {v['payload'] for v in again.values()}
    r.check('b_outage.lost_datagrams_never_replayed', not any(d.startswith(b'new_b-outage') or (d.startswith(b'new_b-retry') and d not in answered)
                                                            for _, d in r.peers['b1'].receipts[n_b1:]))
    s2 = sessions()
    r.check('b_outage.retry_opens_one_flow_each_moves_none', s2['opened'] - s0['opened'] == len(newb.udp) and s2['moved'] == 0
            and s2['active'] == s0['active'], before=s0, after_refusal=s1, after_retry=s2)
    newb.tcp.settimeout(3)
    try:
        newb.tcp.sendall(b'new_b-outage')
        got = newb.tcp.recv(100)
    except (ConnectionResetError, BrokenPipeError) as e:
        got = type(e).__name__
    tcp_note(newb.tcp, b'new_b-outage', b'', reached=False)  # s2 is gone: these bytes reach no peer
    r.check('b_outage.tcp_ended_by_b', got in (b'', 'ConnectionResetError', 'BrokenPipeError'), got=repr(got))
    newb.tcp.close()
    if r.fault == 'vip_spoof':
        post.forge('during_b_outage')
    for c in (old, post):
        c.still('during_b_outage')
    unrelated(r, 'during_b_outage')
    r.new_keys('during_b_outage', 's1', 'b1')
    pm = policy_metrics()
    r.check('metrics.b_outage_not_reported_recovered', pm.get('zl4_udp_sessions_moved') == 0 and pm.get('zl4_policy_generation') == 3, metrics=pm)
    outage_directions(r, e0, error_counters(), flows=len(newb.udp),
                      lost_sends=sum(t.count('timeout') for t in tries.values()))
    for c in (old, post):
        c.reconcile('end')
    if r.fault == 'late_extra_receipt':
        # Observer fault: after the last traffic, new_b's admission payload
        # reaches c1, the unrelated listener's peer, from the driver's own
        # socket: a late receipt no exchange accounts for.
        f = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        f.bind((H, 0))
        f.sendto(b'new_b-admit-5011', (H, C1))
        time.sleep(0.05)
        f.close()
    # Every cohort (old_a, new_b with its outage datagrams and retries,
    # post_a, the new keys) and the unrelated listener, over every peer.
    r.final()
    for c in (old, post):
        c.eofs()
    r.check('rollback_cohorts.clean_stop', px.stop() == 0)


def case_held_retirement(r):
    adapter = '-Dpolicy-hold-test' in sp.run([r.binary, '-V'], capture_output=True, timeout=10).stdout.decode()
    r.checks['role'] = dict(ok=True, adapter=adapter)
    hold = Path(r.sock + '.hold')
    px = Proxy(r.binary, r.d, conf(r.sock, a=True, workers=1, stats=True), 'a')
    require(px.wait_serving(), 'proxy with policy A and /metrics serves: ' + px.text()[-600:])
    r.wx = udp_client(5101)
    r.x_first = udp_ask(r.wx, X, b'x-admit', want='c1')
    old = Cohort(r, 'old_a', (5001, 5002), 's1', 'b1')
    hold.write_text('hold\n')  # from here a selector that copies keeps its borrow
    u = update(r.binary, r.d, conf(r.sock, a=False, workers=1, stats=True), r.sock, 'b')
    r.check('to_b.answer', u['rc'] == 0 and u['out'] == 'applied generation=2', **u)
    newb = Cohort(r, 'new_b', (5011, 5012), 's2', 'b2')  # copies generation 2 on 7101 and 7201
    unrelated(r, 'under_b')  # and on 7301
    udp_ask(udp_client(0), X, b'x-new-under-b', want='c1')
    rollback(r, 'rollback', workers=1)
    post = Cohort(r, 'post_a', (5021, 5022), 's1', 'b1')
    pm = policy_metrics()
    want_retiring = 3 if adapter else 0
    r.check('held.metrics_retiring_borrowers', pm.get('zl4_policy_borrowers{generation="retiring"}') == want_retiring
            and pm.get('zl4_policy_generation') == 3, metrics=pm, adapter=adapter)
    t0 = time.monotonic()
    u = update(r.binary, r.d, conf(r.sock, a=False, workers=1, stats=True), r.sock, 'b-held')
    took = time.monotonic() - t0
    if adapter:
        r.check('held.refused_busy_within_bound', u['rc'] == 1 and u['out'].startswith('rejected generation=3 reason=generation 2 still has 3 borrowers')
                and took < 5.0, took_s=round(took, 3), **u)  # bounded, under the client's 10 s; 20 ms is a retry budget, not a promise
        r.new_keys('held.still_a', 's1', 'b1', n=4)
        for c in (old, newb, post):
            c.still('while_held')
        unrelated(r, 'while_held')
        pm = policy_metrics()
        r.check('held.metrics_busy_counted', pm.get('zl4_policy_updates{outcome="busy"}') == 1 and pm.get('zl4_policy_generation') == 3
                and pm.get('zl4_policy_updates{outcome="rejected"}') == 0, metrics=pm)
        # The borrow is settled: each holding selector releases on its next turn.
        hold.unlink()
        r.new_keys('released', 's1', 'b1', n=2)
        udp_ask(udp_client(0), X, b'x-new-release', want='c1')
        pm = policy_metrics()
        r.check('released.metrics_reclaimed', pm.get('zl4_policy_borrowers{generation="retiring"}') == 0, metrics=pm)
        u = update(r.binary, r.d, conf(r.sock, a=False, workers=1, stats=True), r.sock, 'b-again')
    else:
        # Negative control: an unmodified binary has no hold; nothing withholds B.
        r.check('control.no_refusal', 'still has' not in u['out'], took_s=round(took, 3), **u)
        hold.unlink()
    r.check('reapply.answer', u['rc'] == 0 and u['out'] == 'applied generation=4', **u)
    r.new_keys('reapply_b', 's2', 'b2', n=4)
    u = update(r.binary, r.d, conf(r.sock, a=True, workers=1, stats=True), r.sock, 'a-again')
    r.check('reapply_a.answer', u['rc'] == 0 and u['out'] == 'applied generation=5', **u)
    r.new_keys('reapply_a', 's1', 'b1', n=4)
    for c in (old, newb, post):
        c.still('after_reapply')
    unrelated(r, 'after_reapply')
    pm = policy_metrics()
    r.check('final.metrics', pm.get('zl4_policy_generation') == 5 and pm.get('zl4_policy_updates{outcome="applied"}') == 4
            and pm.get('zl4_policy_updates{outcome="busy"}') == (1 if adapter else 0) and pm.get('zl4_udp_sessions_moved') == 0, metrics=pm)
    for c in (old, newb, post):
        c.reconcile('end')
    r.final()
    for c in (old, newb, post):
        c.eofs()
    r.check('held_retirement.clean_stop', px.stop() == 0)


def route_ctl(cmd, timeout=5.0):
    """One fixed command to the trusted wrapper (`policy_send_refusal.sh`,
    root in this case's own network namespace, never beyond it): `block
    <port>` makes every send from that local UDP port to b2 fail at route
    lookup (an `ip rule ... prohibit` for exactly that source and peer);
    `restore` removes it. Returns the wrapper's answer: its status and the
    namespace's rules after the change."""
    d = Path(os.environ['ZL4_ROUTE_CTL'])
    route_ctl.n = getattr(route_ctl, 'n', 0) + 1
    ack = d / f'ack.{route_ctl.n}'
    fd = os.open(d / 'ctl', os.O_WRONLY | os.O_NONBLOCK)
    try:
        os.write(fd, f'{route_ctl.n} {cmd}\n'.encode())
    finally:
        os.close(fd)
    end = time.monotonic() + timeout
    while not ack.exists():
        if time.monotonic() > end:
            raise Precondition(f'the route wrapper answers {cmd!r} within {timeout} s')
        time.sleep(0.01)
    return ack.read_text().strip()


def case_send_refusal(r):
    """#180, B's existing flows after the rollback, the send-only refusal
    (README, UDP: a refused send 'fails that one datagram ... and nothing
    else: the backend is not blamed and the flow keeps its binding'). A real
    send-side failure on the unmodified binary: after A -> B -> A, the
    trusted wrapper makes route lookup refuse every send from one B flow's
    upstream socket to b2 (its admitted source port; `route_ctl`), in this
    case's own namespace. That flow's next datagram is lost: unanswered,
    received nowhere, counted once as a send failure upstream (reason
    socket, one io error) and nothing else; no session opens, ends or
    moves. Meanwhile B's other members, its TCP stream, old A, post A, new
    keys and the unrelated listener are served exactly. Once restored, the
    same flow's next datagram reaches b2 on the same tuple, exactly once,
    and is answered from the VIP; the lost one is never replayed; nothing
    more is counted. Every receipt then reconciles over every peer."""
    require(os.environ.get('ZL4_ROUTE_CTL'), 'run by policy_send_refusal.sh (the route wrapper)')
    px, old, newb = rollback_setup(r)
    rollback(r, 'rollback')
    post = Cohort(r, 'post_a', (5021, 5022, 5023), 's1', 'b1')
    unrelated(r, 'after_rollback')
    victim = 5011
    tup = newb.first[victim]['upstream']
    sport = tup.rsplit(':', 1)[1]
    s0, e0 = udp_sessions(), error_counters()
    ack = route_ctl(f'block {sport}')
    r.check('refusal.rule_in_place', ack.startswith('rc=0 ') and f'sport {sport} dport {B2} prohibit' in ack, ack=ack)
    lost = b'new_b-refused-5011'  # the run's ledger: unanswered, so it must be received nowhere (`final`)
    LEDGER.udp_send(newb.udp[victim], U, lost, want='b2', tuple_=tup)
    got = LEDGER.udp_recv(newb.udp[victim], 1.0)
    r.check('refusal.datagram_unanswered', got is None, got=got and got['body'].decode(errors='replace'))
    time.sleep(0.2)
    s_refused = udp_sessions()
    newb.still('during_refusal', ports=(5012, 5013))
    for c in (old, post):
        c.still('during_refusal')
    unrelated(r, 'during_refusal')
    new = 3
    r.new_keys('during_refusal', 's1', 'b1', n=new)
    s1, e1 = udp_sessions(), error_counters()
    ack = route_ctl('restore')
    r.check('refusal.rule_removed', ack.startswith('rc=0 ') and 'prohibit' not in ack, ack=ack)
    after = newb.ask(victim, b'new_b-after_relief-5011')
    r.check('refusal.binding_kept_after_relief', after['backend'] == 'b2' and after['upstream'] == tup and after['echo_ok']
            and after['reply_from'] == [H, U], admitted=tup, after=after)
    s2, e2 = udp_sessions(), error_counters()
    d1 = {k: v for k, v in counter_deltas(e0, e1).items() if v}
    d2 = {k: v for k, v in counter_deltas(e1, e2).items() if v}
    r.check('refusal.counted_once_as_an_upstream_send_failure', d1 == {SEND_SOCKET % 'up': 1, 'zl4_io_errors': 1}, deltas=d1)
    r.check('refusal.nothing_counted_after_relief', not d2, deltas=d2)
    # The refusal opens, ends and moves nothing; afterwards only the new
    # keys opened sessions.
    grown = dict(s_refused, opened=s_refused['opened'] + new, active=s_refused['active'] + new)
    r.check('refusal.flow_kept_nothing_opened_ended_or_moved', s0 == s_refused and s1 == s2 == grown and s0['moved'] == 0,
            before=s0, refused=s_refused, during=s1, after=s2, new_keys=new)
    r.check('refusal.lost_datagram_never_replayed', not any(d == lost for p in r.peers.values() if isinstance(p, UdpBackend)
                                                             for _, d in p.receipts))
    for c in (old, newb, post):
        c.still('end')
    unrelated(r, 'end')
    pm = policy_metrics()
    r.check('metrics.end', pm.get('zl4_policy_generation') == 3 and pm.get('zl4_udp_sessions_moved') == 0, metrics=pm)
    for c in (old, newb, post):
        c.reconcile('end')
    r.final()
    for c in (old, newb, post):
        c.eofs()
    r.check('send_refusal.clean_stop', px.stop() == 0)


def arm64_ldadd32(insn, reg):
    """(is `insn` a 32-bit LSE ldadd, what its operand register holds,
    signed, and the address in its base register)."""
    rs = reg[(insn >> 16) & 31] & 0xffffffff if (insn >> 16) & 31 != 31 else 0
    return (insn & 0x3F20FC00) == 0x38200000 and insn >> 30 == 2, rs - (1 << 32) if rs >> 31 else rs, reg[(insn >> 5) & 31]


class BorrowHold:
    """Holds one worker thread of the unmodified proxy inside a real policy
    borrow, from outside (#180 'withhold retirement'), with nothing built in:
    the driver is the proxy's parent, same uid, so it may ptrace it (Yama
    scope 0 or 1, no capability, no setting changed). This class is arm64's;
    `BorrowHoldX86` is x86_64's, whose debug registers trap after the store
    instead of before it.

    `locate` finds the run's one `upstream.Policy` by reading the process's
    memory (/proc/<pid>/mem): its two weight slots are two slices of the
    same allocation, [ptr, n, ptr + 2n, n], whose u16 weights are policy
    A's; the active word (`generation << 1 | slot`) reads 2 next to them,
    and the reader counts (the only 4-byte-aligned field) follow the 8-byte
    fields, so they are at one of at most two offsets. `arm` seizes one
    worker (PTRACE_O_EXITKILL: if the driver dies, so does the proxy, never
    left half held) and sets a hardware store watchpoint on the second
    slot's reader count at each candidate offset (NT_ARM_HW_WATCH).
    Generation 2 is published into that slot, so the worker's first new
    assignment after it copies it and traps before its `fetchAdd`: the
    instruction must be an LSE `ldadd` adding +1 at the watched address.
    One single step takes the count, the watchpoint is set again on the
    address that trapped, and the worker runs to the next store there, its
    own release (`ldadd` adding -1), and stops before it: the borrow is
    held, the copy done, and the count reads 1 in the process's memory.
    `release` clears the watchpoint and detaches; the worker then executes
    the release itself."""

    PTRACE_CONT, PTRACE_SINGLESTEP, PTRACE_DETACH = 7, 9, 17
    PTRACE_GETSIGINFO, PTRACE_GETREGSET, PTRACE_SETREGSET, PTRACE_SEIZE, PTRACE_INTERRUPT = 0x4202, 0x4204, 0x4205, 0x4206, 0x4207
    PTRACE_O_EXITKILL, NT_PRSTATUS, NT_ARM_HW_WATCH, WALL = 0x100000, 1, 0x403, 0x40000000
    # enabled, EL0, store, 4 bytes (BAS 0x0f; the kernel shifts it to the offset)
    WATCH_CTRL = (0x0f << 5) | (2 << 3) | (2 << 1) | 1
    IO_URING_ENTER = '426'  # arm64 and x86_64; a worker idles in it

    def __init__(self, pid):
        import ctypes
        self.ct = ctypes
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
        self.libc.ptrace.restype = ctypes.c_long
        self.pid, self.tid, self.traced, self.stopped = pid, None, False, False
        self.addr, self.cands = None, []
        self.ev = dict(machine=platform.machine())

    def pt(self, req, addr=0, data=0):
        if self.libc.ptrace(req, self.tid, self.ct.c_void_p(addr), self.ct.c_void_p(data)) == -1:
            e = self.ct.get_errno()
            raise OSError(e, f'ptrace {req:#x} tid {self.tid}: {os.strerror(e)}')

    def regset(self, nt, raw, write=False):
        class Iov(self.ct.Structure):
            _fields_ = [('base', self.ct.c_void_p), ('len', self.ct.c_size_t)]
        buf = self.ct.create_string_buffer(raw, len(raw))
        io = Iov(self.ct.cast(buf, self.ct.c_void_p), len(raw))
        self.pt(self.PTRACE_SETREGSET if write else self.PTRACE_GETREGSET, nt, self.ct.addressof(io))
        return buf.raw[:io.len]

    def mem(self, addr, n):
        fd = os.open(f'/proc/{self.pid}/mem', os.O_RDONLY)
        try:
            return os.pread(fd, n, addr)
        finally:
            os.close(fd)

    def u32(self, addr):
        return int.from_bytes(self.mem(addr, 4), 'little')

    def threads(self):
        out = {}
        for t in sorted(os.listdir(f'/proc/{self.pid}/task'), key=int):
            try:
                out[int(t)] = Path(f'/proc/{self.pid}/task/{t}/syscall').read_text().split()[0]
            except OSError as e:
                out[int(t)] = repr(e)
        return out

    def state(self, tid):
        return Path(f'/proc/{self.pid}/task/{tid}/stat').read_text().rsplit(')', 1)[1].split()[0]

    def locate(self, weights):
        n = len(weights)
        pat = re.compile(rb'(?s)(.{8})' + n.to_bytes(8, 'little') + rb'(.{8})' + n.to_bytes(8, 'little'))
        want = b''.join(w.to_bytes(2, 'little') for w in weights) * 2
        hits = []
        for line in Path(f'/proc/{self.pid}/maps').read_text().splitlines():
            cols = line.split()
            lo, hi = (int(x, 16) for x in cols[0].split('-'))
            if cols[1] != 'rw-p' or hi - lo > (64 << 20) or (len(cols) > 5 and cols[5].startswith('[v')):
                continue
            try:
                data = self.mem(lo, hi - lo)
            except OSError:
                continue
            for m in pat.finditer(data):
                at = lo + m.start()
                p0, p1 = int.from_bytes(m.group(1), 'little'), int.from_bytes(m.group(2), 'little')
                if at % 8 == 0 and p1 == p0 + 2 * n:
                    try:
                        if self.mem(p0, 4 * n) == want:
                            hits.append(at)
                    except OSError:
                        pass
        self.ev['slots_found'] = [hex(h) for h in hits]
        if len(hits) != 1:
            return False
        s = hits[0]
        near = self.mem(s - 64, 160)
        act = [s - 64 + 8 * i for i in range(20) if int.from_bytes(near[8 * i:8 * i + 8], 'little') == 2]
        # active's offset from the slots -> the reader counts' (see the class doc)
        layout = {32: (64, 40), 56: (64,), -8: (56, 32), -32: (32,)}
        cands = sorted({s + o for a in act for o in layout.get(a - s, ())})
        self.slots, self.active, self.cands = s, act, cands
        self.ev.update(active_offsets=[a - s for a in act], reader_offsets=[c - s for c in cands])
        return bool(cands) and len(act) == 1 and all(self.u32(c) == 0 and self.u32(c + 4) == 0 for c in cands)

    def active_word(self):
        return int.from_bytes(self.mem(self.active[0], 8), 'little')

    def wait(self, timeout):
        end = time.monotonic() + timeout
        while True:
            pid, st = os.waitpid(self.tid, os.WNOHANG | self.WALL)
            if pid:
                return st
            if time.monotonic() >= end:
                return None
            time.sleep(0.001)

    def slots_available(self):
        return self.regset(self.NT_ARM_HW_WATCH, bytes(8 + 16 * 16))[0]

    def watch(self, addrs):
        raw = bytes(8) + b''.join(a.to_bytes(8, 'little') + (self.WATCH_CTRL if a else 0).to_bytes(4, 'little') + bytes(4) for a in addrs)
        self.regset(self.NT_ARM_HW_WATCH, raw, write=True)

    def arm(self, tid):
        self.tid = tid
        self.pt(self.PTRACE_SEIZE, 0, self.PTRACE_O_EXITKILL)
        self.traced = True
        self.pt(self.PTRACE_INTERRUPT)
        st = self.wait(2)
        if st is None or not os.WIFSTOPPED(st):
            raise RuntimeError(f'worker {tid} did not stop for the watchpoint: {st}')
        self.ev['watchpoints_available'] = self.slots_available()
        self.watch([c + 4 for c in self.cands])
        self.pt(self.PTRACE_CONT)

    def siginfo(self):
        """What stopped the worker: signal, si_code, address."""
        b = self.ct.create_string_buffer(128)
        self.pt(self.PTRACE_GETSIGINFO, 0, self.ct.addressof(b))
        signo, _, code = (int.from_bytes(b.raw[i:i + 4], 'little', signed=True) for i in (0, 4, 8))
        return signo, code, int.from_bytes(b.raw[16:24], 'little')

    def trap(self):
        """What stopped the worker (`siginfo`); the PC, the instruction there
        and, for an LSE ldadd, its operand and address."""
        signo, code, addr = self.siginfo()
        regs = self.regset(self.NT_PRSTATUS, bytes(34 * 8))
        reg = [int.from_bytes(regs[8 * i:8 * i + 8], 'little') for i in range(34)]
        pc = reg[32]
        insn = int.from_bytes(self.mem(pc, 4), 'little')
        ldadd32, operand, base = arm64_ldadd32(insn, reg)
        return dict(signo=signo, si_code=code, addr=addr, pc=hex(pc), insn=hex(insn),
                    ldadd32=ldadd32, operand=operand, base=base)

    def poll_hit(self):
        """True once the armed worker trapped on the watchpoint. Any other
        stop (a signal meant for it) is passed on and recorded."""
        st = self.wait(0)
        if st is None:
            return False
        if not os.WIFSTOPPED(st):
            raise RuntimeError(f'worker {self.tid} ended under the watchpoint: {st}')
        if os.WSTOPSIG(st) == signal.SIGTRAP and st >> 16 == 0:
            t = self.trap()
            if t['si_code'] == 4:  # TRAP_HWBKPT
                self.ev['hit_take'] = t
                self.stopped = True
                return True
        self.ev.setdefault('other_stops', []).append(hex(st))
        self.pt(self.PTRACE_CONT, 0, 0 if st >> 16 else os.WSTOPSIG(st))
        return False

    def take(self):
        """From the trap before the borrow's +1 to the stop before its -1."""
        t = self.ev['hit_take']
        addr = self.addr = t['addr']
        ok = t['ldadd32'] and t['operand'] == 1 and t['base'] == addr and addr - 4 in self.cands
        self.watch([0] * len(self.cands))
        self.pt(self.PTRACE_SINGLESTEP)
        st = self.wait(2)
        self.ev['count_after_take'] = self.u32(addr) if st is not None else None
        self.watch([addr])
        self.pt(self.PTRACE_CONT)
        self.stopped = False
        st = self.wait(2)
        if st is None or not os.WIFSTOPPED(st):
            self.ev['hit_release'] = dict(status=st)
            return False
        self.stopped = True
        t2 = self.trap()
        self.ev['hit_release'] = t2
        self.ev['count_held'] = self.u32(addr)
        self.ev['reader_offset'] = addr - 4 - self.slots
        return (ok and st is not None and t2['si_code'] == 4 and t2['ldadd32'] and t2['operand'] == -1 and t2['addr'] == addr
                and self.ev['count_after_take'] == 1 and self.ev['count_held'] == 1)

    def release(self):
        """Clear the watchpoint and let the worker go; it executes its own
        release. Safe to call more than once, and on any failure path."""
        if not self.traced:
            return
        if not self.stopped:
            self.pt(self.PTRACE_INTERRUPT)
            self.wait(2)
        try:
            self.watch([0] * len(self.cands))
        finally:
            self.pt(self.PTRACE_DETACH)
            self.traced = self.stopped = False


X86_REGS = ('r15', 'r14', 'r13', 'r12', 'rbp', 'rbx', 'r11', 'r10', 'r9', 'r8', 'rax', 'rcx', 'rdx', 'rsi', 'rdi', 'orig_rax',
            'rip', 'cs', 'eflags', 'rsp', 'ss', 'fs_base', 'gs_base', 'ds', 'es', 'fs', 'gs')  # struct user_regs_struct
X86_NUMBER = ('rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi', 'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15')


def x86_locked_add(code, regs, start):
    """(what it adds, to which address, its length) if `code`, the bytes at
    `start`, begins with a locked 32-bit add, sub, inc or dec of a constant
    in memory; else None. That is how a `fetchAdd` or `fetchSub` whose
    result is not used is compiled for x86_64."""
    try:
        i, rex = 1, 0
        if code[0] != 0xF0:
            return None
        if code[i] & 0xF0 == 0x40:
            rex, i = code[i], i + 1
        op, modrm, i = code[i], code[i + 1], i + 2
        mod, reg, rm = modrm >> 6, modrm >> 3 & 7, modrm & 7
        if rex & 8 or mod == 3 or (op, reg) not in ((0x83, 0), (0x83, 5), (0x81, 0), (0x81, 5), (0xFF, 0), (0xFF, 1)):
            return None
        base, index = regs[X86_NUMBER[rm | (rex & 1) << 3]], 0
        rip = rm == 5 and mod == 0
        if rm == 4:
            sib, i = code[i], i + 1
            base = regs[X86_NUMBER[sib & 7 | (rex & 1) << 3]]
            if sib & 7 == 5 and mod == 0:
                base, mod = 0, 2
            x = sib >> 3 & 7 | (rex & 2) << 2
            index = regs[X86_NUMBER[x]] << (sib >> 6) if x != 4 else 0
        size = 4 if rip else (0, 1, 4)[mod]
        disp, i = int.from_bytes(code[i:i + size], 'little', signed=True), i + size
        size = {0x83: 1, 0x81: 4, 0xFF: 0}[op]
        n, i = int.from_bytes(code[i:i + size], 'little', signed=True) if size else 1, i + size
        if i > len(code):
            return None
    except IndexError:
        return None
    if rip:
        base = start + i
    return (n if (op, reg) in ((0x83, 0), (0x81, 0), (0xFF, 0)) else -n), (base + index + disp) % (1 << 64), i


class BorrowHoldX86(BorrowHold):
    """The same hold on x86_64. The watchpoint is a debug register, set
    through struct user, and it traps after the store: the worker's +1 is
    done, by the locked add that ends at its PC (its registers still give
    the address), and the count reads 1. Watching for the release's -1 the
    same way would stop the worker after it, with the borrow gone, so the
    worker is single-stepped from there to the locked add of -1 on that
    address and stops before it. Between them it copies the generation:
    a few dozen instructions, no system call."""

    PTRACE_POKEUSER, PTRACE_PEEKUSER = 6, 3
    DEBUGREG = 848  # offsetof(struct user, u_debugreg)
    DR6_NONE = 0xFFFF0FF0  # no breakpoint hit, as the CPU leaves it
    STEPS = 50000

    def slots_available(self):
        return 4

    def poke_dr(self, n, value):
        self.pt(self.PTRACE_POKEUSER, self.DEBUGREG + 8 * n, value)

    def watch(self, addrs):
        self.poke_dr(7, 0)
        live = [a for a in addrs if a]
        for i, a in enumerate(live):
            self.poke_dr(i, a)
        self.watched = live
        self.poke_dr(6, self.DR6_NONE)
        if live:  # each: local enable; on writes (01), of 4 bytes (11)
            self.poke_dr(7, sum(1 << 2 * i | 0b1101 << 16 + 4 * i for i in range(len(live))))

    def regs(self):
        raw = self.regset(self.NT_PRSTATUS, bytes(8 * len(X86_REGS)))
        return {r: int.from_bytes(raw[8 * i:8 * i + 8], 'little') for i, r in enumerate(X86_REGS)}

    def trap(self):
        signo, code, _ = self.siginfo()  # si_addr is the PC here
        self.ct.set_errno(0)
        dr6 = self.libc.ptrace(self.PTRACE_PEEKUSER, self.tid, self.ct.c_void_p(self.DEBUGREG + 48), None)
        hit = [a for i, a in enumerate(self.watched) if dr6 >> i & 1]
        regs = self.regs()
        pc, before = regs['rip'], self.mem(regs['rip'] - 15, 15)
        # The instruction that ends at the PC and writes what trapped.
        ends = [(before[-n:].hex(), got[0]) for n in range(4, 16)
                for got in [x86_locked_add(before[-n:], regs, pc - n)] if got and got[2] == n and [got[1]] == hit]
        return dict(signo=signo, si_code=code, addr=hit[0] if len(hit) == 1 else 0, pc=hex(pc), dr6=hex(dr6),
                    before=before.hex(), insn=[e[0] for e in ends], adds=[e[1] for e in ends])

    def take(self):
        t = self.ev['hit_take']
        addr = self.addr = t['addr']
        ok = t['adds'] == [1] and addr - 4 in self.cands
        self.watch([])
        self.ev['count_after_take'] = self.u32(addr) if addr else None
        found, steps, end = None, 0, time.monotonic() + 10
        while ok and found is None and steps < self.STEPS and time.monotonic() < end:
            self.pt(self.PTRACE_SINGLESTEP)
            steps += 1
            pid = 0
            while not pid and time.monotonic() < end:
                pid, st = os.waitpid(self.tid, os.WNOHANG | self.WALL)
            if not pid or not os.WIFSTOPPED(st) or os.WSTOPSIG(st) != signal.SIGTRAP:
                self.ev['hit_release'] = dict(status=st, steps=steps)
                self.stopped = bool(pid) and os.WIFSTOPPED(st)
                return False
            regs = self.regs()
            code = self.mem(regs['rip'], 15)
            if code[:1] == b'\xf0':
                got = x86_locked_add(code, regs, regs['rip'])
                if got and got[:2] == (-1, addr):
                    found = dict(pc=hex(regs['rip']), insn=code[:got[2]].hex(), adds=got[0], addr=got[1])
        self.ev['hit_release'] = dict(found or {}, steps=steps)
        self.ev['count_held'] = self.u32(addr) if addr else None
        self.ev['reader_offset'] = addr - 4 - self.slots
        return ok and found is not None and self.ev['count_after_take'] == 1 and self.ev['count_held'] == 1


# The hold for each architecture it is written for. What differs is how a
# watchpoint is set (`slots_available`, `watch`), what a stop there says
# (`trap`: registers, instruction decoding) and, as arm64 traps before the
# store and x86_64 after it, how `take` gets from the +1 to the -1. On any
# other machine the case is an error row, never a skip.
BORROW_HOLD = {'aarch64': BorrowHold, 'x86_64': BorrowHoldX86}


def borrow_hold(machine):
    require(machine in BORROW_HOLD, f'a watchpoint this driver can set: {sorted(BORROW_HOLD)}, not {machine}')
    return BORROW_HOLD[machine]


def case_held_borrow(r):
    """#180 'withhold retirement' on the unmodified binary: one of two
    workers held inside a real borrow of generation 2 (B) from outside
    (`BorrowHold`), proven by the trapped instructions, the count in the
    process's memory and /metrics (active borrower 1; after the rollback,
    retiring 1). The next update, which needs B's slot, is refused busy
    within the bound with nothing published, while the other worker keeps
    serving every listener: old A's flows it owns, new keys and the
    unrelated listener answer exactly as A at once; what the held worker
    owns queues in the kernel and is answered after the release, exactly
    once, as the generation it was assigned under. Once released the slot
    is reclaimed (retiring 0) and B then A apply and serve; every receipt
    reconciles over every peer."""
    hold_class = borrow_hold(platform.machine())
    px = Proxy(r.binary, r.d, conf(r.sock, a=True, workers=2, stats=True), 'a')
    require(px.wait_serving(), 'proxy with policy A and /metrics serves: ' + px.text()[-600:])
    r.wx = udp_client(5101)
    r.x_first = udp_ask(r.wx, X, b'x-admit', want='c1')
    # The kernel spreads these over the two workers. With four, all were the
    # held worker's about one run in sixteen, and none was left to show the
    # other one serving old A.
    old = Cohort(r, 'old_a', tuple(range(5001, 5013)), 's1', 'b1')
    hold = hold_class(px.p.pid)
    time.sleep(0.2)
    # A worker in its tick is not idle at that instant: look again, for 2 s.
    end, tries, workers = time.monotonic() + 2, 0, []
    while len(workers) != 2 and time.monotonic() < end:
        time.sleep(0.01 if tries else 0)
        th, tries = hold.threads(), tries + 1
        workers = [t for t, s in th.items() if s == hold.IO_URING_ENTER and t != px.p.pid]
    r.checks['held.threads'] = dict(ok=True, threads=th, workers=workers, tries=tries)
    require(len(workers) == 2, f'two worker threads idle in io_uring_enter: {th}')
    require(hold.locate([1, 0, 1, 0, 1]), f'the policy found once in the process memory: {hold.ev}')
    w, other = workers
    pending = []  # (ledger entry or TCP socket, what it must be answered as)
    try:
        hold.arm(w)
        u = update(r.binary, r.d, conf(r.sock, a=False, workers=2, stats=True), r.sock, 'b')
        r.check('to_b.answer', u['rc'] == 0 and u['out'] == 'applied generation=2' and hold.active_word() == 5, active=hold.active_word(), **u)
        # New keys under B until the held worker assigns one: it copies
        # generation 2 then. Each is answered by B at once (the other
        # worker) or owed by the held one.
        triggers = []
        for k in range(48):
            if k % 2 == 0:
                e = LEDGER.udp_send(udp_client(0), U, f'trigger-{k}'.encode(), want='b2')
                got = LEDGER.udp_recv(LEDGER.socks[e['port']], 0.2)
                triggers.append(['udp', k, got and [got['backend'], got['body'].decode(errors='replace')]])
                if got is None:
                    pending.append(('udp', e, 'b2'))
            else:
                c = LEDGER.tcp_open(T, want='s2')
                c.sendall(f'trigger-{k}'.encode())
                buf = tcp_read(c, f'trigger-{k}'.encode(), 0.2)
                triggers.append(['tcp', k, buf.decode(errors='replace')])
                if buf:
                    tcp_note(c, f'trigger-{k}'.encode(), buf)
                else:
                    pending.append(('tcp', (c, f'trigger-{k}'.encode()), 's2'))
            if hold.poll_hit():
                break
        r.checks['held.triggers'] = dict(ok=True, triggers=triggers)
        require(hold.stopped, f'a new key reached the armed worker within 48 tries: {triggers}')
        r.check('held.trigger_answers_b', all(t[2] is None or t[2] == '' or (t[0] == 'udp' and t[2][0] == 'b2') or
                                              (t[0] == 'tcp' and t[2] == f'''s2:trigger-{t[1]}''') for t in triggers), triggers=triggers)
        took = hold.take()
        r.check('held.borrow_witnessed', took, ptrace=hold.ev)
        pm = policy_metrics()
        r.check('held.metrics_active_borrower', pm.get('zl4_policy_borrowers{generation="active"}') == 1
                and pm.get('zl4_policy_generation') == 2, metrics=pm)
        rollback(r, 'rollback')
        pm = policy_metrics()
        r.check('held.metrics_retiring_borrower', pm.get('zl4_policy_borrowers{generation="retiring"}') == 1
                and pm.get('zl4_policy_borrowers{generation="active"}') == 0 and pm.get('zl4_policy_generation') == 3, metrics=pm)
        t0 = time.monotonic()
        u = update(r.binary, r.d, conf(r.sock, a=False, workers=2, stats=True), r.sock, 'b-held')
        took_s = time.monotonic() - t0
        r.check('held.refused_busy_within_bound', u['rc'] == 1 and u['out'].startswith(
            'rejected generation=3 reason=generation 2 still has 1 borrower (') and took_s < 5.0, took_s=round(took_s, 3), **u)
        pm = policy_metrics()
        r.check('held.nothing_published', pm.get('zl4_policy_generation') == 3 and pm.get('zl4_policy_updates{outcome="busy"}') == 1
                and pm.get('zl4_policy_updates{outcome="rejected"}') == 0 and pm.get('zl4_policy_updates{outcome="applied"}') == 2
                and pm.get('zl4_policy_borrowers{generation="retiring"}') == 1, metrics=pm)
        # Serving while held: every request either answered at once, exactly
        # as A, or owed by the held worker.
        now, newu = [], []
        for p in old.udp:
            pl = f'old_a-while_held-{p}'.encode()
            old.sent.append((p, pl))
            e = LEDGER.udp_send(old.udp[p], U, pl, want='b1', tuple_=old.first[p]['upstream'])
            now.append(('old_a', e, 'b1', LEDGER.udp_recv(old.udp[p], 0.4)))
        # Eight new keys, and more until the worker that is not held has one.
        while len(newu) < 8 or len(newu) < DRAWS and all(x[3] is None for x in newu):
            e = LEDGER.udp_send(udp_client(0), U, f'while_held-newu-{len(newu)}'.encode(), want='b1')
            newu.append(('new_udp', e, 'b1', LEDGER.udp_recv(LEDGER.socks[e['port']], 0.4)))
        now += newu
        e = LEDGER.udp_send(r.wx, X, b'x-while_held', want='c1', tuple_=r.x_first['upstream'])
        now.append(('unrelated', e, 'c1', LEDGER.udp_recv(r.wx, 0.4)))
        answered = []
        for kind, e, want, got in now:
            if got is None:
                pending.append(('udp', e, want))
            else:
                answered.append([kind, got['backend'], got['upstream'], got['body'].decode(errors='replace'), got['reply_from'],
                                 got['backend'] == want and got['body'] == e['payload'] and got['reply_from'] == [H, e['vip']]
                                 and (e['tuple'] is None or got['upstream'] == e['tuple'])])
        tcp_now = []
        for k in range(4):
            c = LEDGER.tcp_open(T, want='s1')
            pl = f'while_held-newt-{k}'.encode()
            c.sendall(pl)
            buf = tcp_read(c, pl, 0.4)
            if buf:
                tcp_note(c, pl, buf)
                tcp_now.append([buf.decode(errors='replace'), buf == b's1:' + pl])
            else:
                pending.append(('tcp', (c, pl), 's1'))
        old.tsent += b'old_a-while_held'
        old.tcp.sendall(b'old_a-while_held')
        buf = tcp_read(old.tcp, b'old_a-while_held', 0.4)
        if buf:
            tcp_note(old.tcp, b'old_a-while_held', buf)
            tcp_now.append([buf.decode(errors='replace'), buf == b's1:old_a-while_held'])
        else:
            pending.append(('tcp', (old.tcp, b'old_a-while_held'), 's1'))
        held_state = hold.state(w)
        r.check('held.other_worker_serves', all(a[-1] for a in answered) and all(t[1] for t in tcp_now)
                and any(a[0] == 'old_a' for a in answered) and any(a[0] == 'new_udp' for a in answered),
                worker_held=w, worker_serving=other, held_state=held_state, other_state=hold.state(other),
                answered=answered, asked=len(newu), tcp=tcp_now, owed=len(pending))
        r.check('held.worker_stayed_stopped', held_state == 't' and hold.stopped, state=held_state)
    finally:
        hold.release()
    # Released: the worker executes its own release; the slot is reclaimed.
    end = time.monotonic() + 3
    while True:
        pm = policy_metrics()
        if pm.get('zl4_policy_borrowers{generation="retiring"}') == 0 or time.monotonic() > end:
            break
        time.sleep(0.05)
    count = hold.u32(hold.addr) if hold.addr else None
    r.check('released.metrics_reclaimed', pm.get('zl4_policy_borrowers{generation="retiring"}') == 0 and count == 0,
            metrics=pm, count=count)
    # What the held worker owed: answered now, once, as assigned.
    late = []
    for kind, what, want in pending:
        if kind == 'udp':
            got = LEDGER.udp_recv(LEDGER.socks[what['port']], 2.0)
            ok = got is not None and got['backend'] == want and got['body'] == what['payload'] and got['reply_from'] == [H, what['vip']] \
                and (what['tuple'] is None or got['upstream'] == what['tuple'])
            late.append([what['payload'].decode(errors='replace'), got and [got['backend'], got['upstream'], got['reply_from']], ok])
        else:
            c, pl = what
            buf = tcp_read(c, pl, 2.0)
            tcp_note(c, pl, buf)
            late.append([pl.decode(errors='replace'), buf.decode(errors='replace'), buf == want.encode() + b':' + pl])
    r.check('released.owed_answered_once_as_assigned', all(x[-1] for x in late), owed=late)
    u = update(r.binary, r.d, conf(r.sock, a=False, workers=2, stats=True), r.sock, 'b-again')
    r.check('reapply.answer', u['rc'] == 0 and u['out'] == 'applied generation=4', **u)
    r.new_keys('reapply_b', 's2', 'b2', n=6)
    u = update(r.binary, r.d, conf(r.sock, a=True, workers=2, stats=True), r.sock, 'a-again')
    r.check('reapply_a.answer', u['rc'] == 0 and u['out'] == 'applied generation=5', **u)
    r.new_keys('reapply_a', 's1', 'b1', n=6)
    old.still('after_release')
    unrelated(r, 'after_release')
    pm = policy_metrics()
    r.check('final.metrics', pm.get('zl4_policy_generation') == 5 and pm.get('zl4_policy_updates{outcome="applied"}') == 4
            and pm.get('zl4_policy_updates{outcome="busy"}') == 1 and pm.get('zl4_policy_borrowers{generation="retiring"}') == 0
            and pm.get('zl4_udp_sessions_moved') == 0, metrics=pm)
    old.reconcile('end')
    r.final()
    old.eofs()
    r.check('held_borrow.clean_stop', px.stop() == 0)


class BarrierUdpBackend(UdpBackend):
    """Answers like UdpBackend, except a payload starting b'hold:': its
    receipt sets `got`, and its answer waits for `release` (a pending reply
    withheld for as long as the driver says)."""

    def __init__(self, name, port):
        super().__init__(name, port)
        self.got, self.release = threading.Event(), threading.Event()

    def answer(self, d, a):
        if d.startswith(b'hold:'):
            self.got.set()
            msg = f'{self.name}|{a[0]}:{a[1]}|'.encode() + d
            threading.Thread(target=self.answer_later, args=(msg, a), daemon=True).start()
        else:
            super().answer(d, a)

    def answer_later(self, msg, a):
        if self.release.wait(15):
            self.s.sendto(msg, a)


def case_rollback_late(r):
    """A check of s2 issued under B settles (fail) after the rollback to A,
    and a reply b2 owes a B client arrives after the rollback: the check moves
    s2's own state only (s1 never DOWN, new keys on A), and the reply reaches
    the B client that asked, from b2 on its admitted tuple. Then the change is
    repeated (B, A) and serves."""
    peer_empty_datagram(r, 'b2', 'before_withdrawal')
    r.peers['b2'].outage()
    r.retired.append(r.peers['b2'])
    slow = r.peers['b2'] = BarrierUdpBackend('b2', B2)
    slow.start()
    peer_empty_datagram(r, 'b2', 'barrier')
    t1, t2 = CheckTarget(CHK1), CheckTarget(CHK2)
    t1.start()
    t2.start()
    px = Proxy(r.binary, r.d, conf(r.sock, a=True, health=True, stats=True), 'a')
    require(px.wait_serving(), 'proxy with policy A, health and /metrics serves: ' + px.text()[-600:])
    time.sleep(1.2)
    old = Cohort(r, 'old_a', (5001, 5002), 's1', 'b1')
    r.wx = udp_client(5101)
    r.x_first = udp_ask(r.wx, X, b'x-admit', want='c1')
    u = update(r.binary, r.d, conf(r.sock, a=False, health=True, stats=True), r.sock, 'b')
    r.check('to_b.answer', u['rc'] == 0 and u['out'] == 'applied generation=2', **u)
    nb = udp_client(5011)
    first = udp_ask(nb, U, b'new_b-admit', timeout=3, want='b2')
    r.check('new_b.admitted', first['backend'] == 'b2' and first['echo_ok'], seen=first)
    tb = LEDGER.tcp_open(T, want='s2')
    r.check('new_b.tcp_admitted', tcp_ask(tb, b'new_b-admit')['backend'] == 's2')
    t2.frozen.set()
    filler = socket.socket()
    filler.settimeout(0.3)
    try:
        filler.connect((H, CHK2))
    except OSError:
        pass
    time.sleep(0.8)
    # A request b2 has received, and withholds its answer to, before the
    # rollback is submitted; released only once generation 3 is applied.
    pending = b'hold:new_b-pending'
    LEDGER.udp_send(nb, U, pending, want='b2', tuple_=first['upstream'])
    r.check('pending.b_received_before_rollback', slow.got.wait(2.0) and any(d == pending and t == first['upstream'] for t, d in slow.receipts),
            receipts=[[t, d.decode(errors='replace')] for t, d in slow.receipts])
    pub = time.monotonic()
    u = update(r.binary, r.d, conf(r.sock, a=True, health=True, stats=True), r.sock, 'rollback')
    r.check('rollback.answer', u['rc'] == 0 and u['out'] == 'applied generation=3', **u)
    early, _, _ = select.select([nb], [], [], 0)
    r.check('pending.withheld_through_publication', not early and not slow.release.is_set())
    slow.release.set()
    got = LEDGER.udp_recv(nb, 3)
    if got is None:
        pend = dict(backend=None, err='timeout')
    else:
        pend = dict(backend=got['backend'], upstream=got['upstream'], body=got['body'], src=tuple(got['reply_from']))
    r.check('pending_reply.to_its_b_client', pend.get('backend') == 'b2' and pend.get('upstream') == first['upstream'] and pend.get('body') == pending
            and pend.get('src') == (H, U) and sum(1 for _, x in slow.receipts if x == pending) == 1
            and not any(x == pending for _, x in r.peers['b1'].receipts),
            seen={k: (v.decode(errors='replace') if isinstance(v, bytes) else v) for k, v in pend.items()}, first=first['upstream'])
    old.still('after_pending')
    unrelated(r, 'after_pending')
    post = Cohort(r, 'post_a', (5021,), 's1', 'b1')
    end = time.monotonic() + 4
    while time.monotonic() < end and f'backend {H}:{S2} is DOWN' not in px.text():
        time.sleep(0.05)
    text = px.text()
    i_pub = text.find('policy update: applied generation=3')
    i_down = text.find(f'backend {H}:{S2} is DOWN')
    down_after = time.monotonic() - pub
    r.check('late_check.s2_marked_down', i_down >= 0)
    r.check('late_check.settled_after_rollback', 0 <= i_pub < i_down and down_after < 1.45, i_pub=i_pub, i_down=i_down, down_after_s=round(down_after, 2))
    r.new_keys('late_check.s2_down', 's1', 'b1', n=4)
    r.check('late_check.s1_never_down', f'backend {H}:{S1} is DOWN' not in px.text())
    t = tcp_ask(tb, b'new_b-while-s2-down')
    r.check('late_check.b_tcp_stream_kept_on_s2', t['backend'] == 's2' and t['echo_ok'], seen=t)
    t2.frozen.clear()
    filler.close()
    end = time.monotonic() + 5
    while time.monotonic() < end and f'backend {H}:{S2} is UP' not in px.text()[i_down:]:
        time.sleep(0.05)
    r.check('late_check.s2_up_again', f'backend {H}:{S2} is UP' in px.text()[i_down:])
    # Repeat the change after retirement: B then A, each serving.
    u = update(r.binary, r.d, conf(r.sock, a=False, health=True, stats=True), r.sock, 'b-again')
    r.check('repeat_b.answer', u['rc'] == 0 and u['out'] == 'applied generation=4', **u)
    tb2 = [new_tcp_backend(f'repeat_b-newt-{i}'.encode()) for i in range(4)]
    r.check('repeat_b.new_tcp_keys', all(t['backend'] == 's2' and t['echo_ok'] for t in tb2), seen=tb2)
    u = update(r.binary, r.d, conf(r.sock, a=True, health=True, stats=True), r.sock, 'a-again')
    r.check('repeat_a.answer', u['rc'] == 0 and u['out'] == 'applied generation=5', **u)
    r.new_keys('repeat_a', 's1', 'b1', n=4)
    pm = policy_metrics()
    r.check('metrics.final', pm.get('zl4_policy_generation') == 5 and pm.get('zl4_policy_updates{outcome="applied"}') == 4
            and pm.get('zl4_policy_borrowers{generation="retiring"}') == 0 and pm.get('zl4_udp_sessions_moved') == 0, metrics=pm)
    old.still('end')
    post.still('end')
    # B's client after everything: its flow is still b2's, on its tuple.
    nb_end = udp_ask(nb, U, b'new_b-end', want='b2', tuple_=first['upstream'])
    t = tcp_ask(tb, b'new_b-end')
    r.check('new_b.end_kept_on_b', nb_end['backend'] == 'b2' and nb_end['upstream'] == first['upstream'] and nb_end['echo_ok']
            and nb_end['reply_from'] == [H, U] and t['backend'] == 's2' and t['echo_ok'], udp=nb_end, tcp=t)
    unrelated(r, 'end')
    old.reconcile('end')
    post.reconcile('end')
    # Every cohort over every peer: old_a, new_b's client (its pending
    # answer once, nothing duplicated), post_a, the new keys and c1.
    r.final()
    old.eofs()
    post.eofs()
    tb.close()
    r.check('rollback_late.clean_stop', px.stop() == 0)

# --- #193: the acceptance groups of #167 together ----------------------------

BUSY, CTL, WEB, MOVE = 7801, 7411, 7451, 7461  # an overloaded listener; both ends the driver's; two checked listeners
BUSY_B, CTL_B, G1, G2, M1, M2 = 9801, 9411, 9451, 9452, 9461, 9462
WITHIN_MS, SHARE, RECOVER_S, QUIET_S = 50, 0.999, 1.0, 10.0  # docs/research/2026-12-22-issue193-contract.md
TOGETHER_FAULTS = {  # group: the check that must go red, and what is planted
    'port_left': (r'admission\.every_new_flow_refused', 'the port holder leaves one port free: one of the flows is admitted'),
    'no_outage': (r'health\.outage_seen', 'the checked backend never goes away'),
    'worked_twice': (r'movement\.under_the_limit', "a pinned flow's datagram also reaches the other backend, as a move that kept "
                     'its old binding would'),
    'second_serves': (r'startup\.second_start_refused', 'the second start is given ports of its own, and serves'),
    'update_withheld': (r'updates\.to_b', 'policy A is submitted again in place of B'),
    'no_overload': (r'isolation\.dropped_for_want_of_room', 'the busy clients ask for what their path carries'),
    'cut_reply': (r'wire\.busy_replies_whole', 'the busy backend answers every fifth request with a prefix: most replies are dropped, and one must arrive'),
    'squatter': (r'shutdown\.successor_serves', 'another program binds the UDP port between the two runs'),
    'other_digest': (r'evidence\.image_is_the_named_binary', 'the digest expected is not the binary\'s'),
}


FULL = 'zl4_udp_failed{direction="down",reason="send_buffer_full"}'


class Caught(Exception):
    """A check failed that the rest of the run stands on, or for which its
    fault was planted: the rest says nothing more."""


def tcp_key(port, payload, held=None):
    """One new connection asked once, then closed, or kept open in `held`."""
    c = LEDGER.tcp_open(port)
    try:
        return tcp_ask(c, payload)
    finally:
        if held is None:
            c.close()
        else:
            held.append(c)


def until(cond, timeout):
    """Seconds until `cond()`, None if not within `timeout`."""
    t0 = time.monotonic()
    while not cond():
        if time.monotonic() - t0 > timeout:
            return None
        time.sleep(0.01)
    return round(time.monotonic() - t0, 3)


class Beat(Steady):
    """The protected services while everything else happens: every warm UDP
    flow, the unrelated listener and the established TCP stream, on their
    admitted tuples, whatever the policy is meanwhile."""

    def run(self):
        k = 0
        while not self.halt.is_set():
            for p, s in self.r.wu.items():
                self.one('udp', lambda p=p, s=s: self.udp(s, U, f'{self.tag}-{k}-{p}', 'b1', self.first[p]))
            self.one('unrelated', lambda: self.udp(self.r.wx, X, f'{self.tag}-{k}-x', 'c1', self.xfirst))
            self.one('tcp', self.stream(f'{self.tag}-{k}'))
            k += 1

    def udp(self, s, vip, text, want, tup):
        a = udp_ask(s, vip, text.encode(), want=want, tuple_=tup)
        return a['backend'] == want and a['upstream'] == tup and a['echo_ok'] and a['reply_from'] == [H, vip], a

    def stream(self, text):
        def f():
            a = tcp_ask(self.r.tcp, text.encode())
            return a['backend'] == 's1' and a['echo_ok'], a
        return f


class Busy(threading.Thread):
    """The overloaded listener: eight clients behind a path that carries a
    tenth of what they ask for. No reply waits for room there: each is received
    whole, or dropped and counted. Every datagram is numbered."""
    SIZE, RATE = 1200, 300

    def __init__(self, cut, rate):
        super().__init__(daemon=True, name='busy')
        self.rate = rate
        self.cut, self.on, self.halt = cut, threading.Event(), threading.Event()
        self.sent, self.worked, self.got = [], [], []
        self.socks = []
        for i in range(8):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind((H, 5801 + i))
            self.socks.append(s)
        self.b = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.b.bind((H, BUSY_B))

    def ask(self):
        n = len(self.sent)
        d = b'busy-%06d-' % n
        self.sent.append(d + b'.' * (self.SIZE - len(d)))
        self.socks[n % 8].sendto(self.sent[n], (H, BUSY))

    def run(self):
        due = time.monotonic()
        while not self.halt.is_set():
            ready, _, _ = select.select([self.b, *self.socks], [], [], 0.002)
            for s in ready:
                d, a = s.recvfrom(65536)
                if s is self.b:
                    self.worked.append(d)
                    s.sendto(d[:600] if self.cut and len(self.worked) % 5 == 0 else d, a)
                else:
                    self.got.append((s.getsockname()[1] - 5801, d, a))
            due = max(due, time.monotonic() - 0.02)
            while self.on.is_set() and time.monotonic() >= due:
                self.ask()
                due += 1 / self.rate

    def bad(self):
        """Replies that are not the whole answer, once, to the client that
        asked, from the address it asked."""
        seen, out = set(), []
        for i, d, a in list(self.got):
            m = re.match(rb'busy-(\d{6})-', d)
            n = int(m[1]) if m else -1
            if n not in range(len(self.sent)) or d != self.sent[n] or n % 8 != i or n in seen or a != (H, BUSY):
                out.append([i, d[:20].decode(), len(d), list(a)])
            seen.add(n)
        return out[:8]


def series(m, prefix):
    return {k: v for k, v in m.items() if k.startswith(prefix)}


def changed(prefix, before, after):
    return {k: v - before.get(k, 0) for k, v in series(after, prefix).items() if v != before.get(k, 0)}


class Together:
    """One run of one process, by phases; `case_together` is their order. A
    check is named after the group of #167 it speaks for. Bounds in time are
    checked on arm64 only, and `timed` holds the figures on either."""

    def __init__(self, r):
        self.r, self.fault = r, r.fault
        self.adapter = 'TEST-ADAPTER-172-movement' in sp.run([r.binary, '-V'], capture_output=True, timeout=10).stdout.decode()
        self.claims_time = platform.machine() == 'aarch64'
        r.timed = dict(claimed=self.claims_time)
        checked = '  health on\n  health_interval 100ms\n  health_timeout 300ms\n  health_rise 2\n  health_fall 2\n'
        self.extra = (
            f'listen udp 0.0.0.0:{BUSY} {{\n  sndbuf 1\n  server {H}:{BUSY_B}\n}}\n'
            f'listen tcp {H}:{CTL} {{\n  server {H}:{CTL_B}\n}}\nlisten udp {H}:{CTL} {{\n  server {H}:{CTL_B}\n}}\n'
            f'listen tcp {H}:{WEB} {{\n{checked}  server {H}:{G1} check={H}:{CHK1}\n  server {H}:{G2} check={H}:{CHK2}\n}}\n'
            f'listen udp {H}:{MOVE} {{\n{checked}  server {H}:{M1} check={H}:{CHK1}\n  server {H}:{M2} check={H}:{CHK2}\n}}\n')
        self.kw = dict(stats=True, extra=self.extra)
        more = dict(g1=TcpBackend('g1', G1), g2=TcpBackend('g2', G2), m1=UdpBackend('m1', M1), m2=UdpBackend('m2', M2))
        for p in more.values():
            p.start()
        r.peers.update(more)
        self.chk = [CheckTarget(CHK1, 8), CheckTarget(CHK2, 8)]
        for t in self.chk:
            t.start()
        self.tl = socket.create_server((H, CTL_B), backlog=8)
        self.tl.settimeout(2)
        self.ul = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.ul.bind((H, CTL_B))
        self.ul.settimeout(2)
        self.n = 5200

    def check(self, name, ok, **seen):
        self.r.check(name, ok, **seen)
        if not ok and self.fault and re.search(TOGETHER_FAULTS[self.fault][0], name):
            raise Caught(name)

    def bound(self, name, what, ok, **seen):
        """A bound in time: judged on arm64, reported anywhere."""
        self.r.timed[name] = what
        if self.claims_time:
            self.check(name, ok, seen=what, **seen)

    def client(self):
        """A client outside the automatic range, all of which is held."""
        self.n += 1
        return udp_client(self.n)

    def submit(self, name, a, says, rc=0):
        t0 = time.monotonic()
        u = update(self.r.binary, self.r.d, conf(self.r.sock, a=a, **self.kw) if isinstance(a, bool) else a, self.r.sock, name)
        self.windows[name] = (t0, time.monotonic())
        m = metrics()
        self.shed.append(m[FULL] - self.m0[FULL])
        self.check(f'updates.{name}', u['rc'] == rc and says in u['out'], want=says, **u)

    def tcp_keys(self, name, port, want, n=6):
        """New connections, every one answered exactly and by one of `want`,
        and each of `want` answers: `n` of them if it is one backend. Which of
        several takes a connection is a draw that the busier one mostly loses,
        so then as many as it takes, up to DRAWS, and they stay open until
        then: the one that took the last is the busier for it."""
        seen, took, held = [], set(), None if len(want) == 1 else []
        while len(seen) < n if held is None else len(seen) < DRAWS and not want <= took:
            seen.append(tcp_key(port, f'{name}-{len(seen)}'.encode(), held))
            took.add(seen[-1]['backend'])
        for c in held or ():
            c.close()
        self.check(name, took == want and all(t['echo_ok'] for t in seen), want=sorted(want), asked=len(seen), seen=seen)

    # -- phases

    def start(self):
        r = self.r
        self.px = Proxy(r.binary, r.d, conf(r.sock, a=True, **self.kw), 'a')
        require(self.px.wait_serving(), 'the proxy serves: ' + self.px.text()[-600:])
        import hashlib
        image = hashlib.sha256(Path(f'/proc/{self.px.p.pid}/exe').read_bytes()).hexdigest()
        want = 'other' if self.fault == 'other_digest' else hashlib.sha256(Path(r.binary).read_bytes()).hexdigest()
        r.timed['sha256'] = image
        self.check('evidence.image_is_the_named_binary', image == want, want=want, seen=image)
        # Eligible, not only up: what the workers choose from.
        up = [f'zl4_backend_eligible{{addr="{H}:{p}",listener="{v}",server="{i}"}}' for v, ps in (
            (f'tcp/{H}:{WEB}', (G1, G2)), (f'udp/{H}:{MOVE}', (M1, M2))) for i, p in enumerate(ps)]
        self.up = up
        require(until(lambda: all(metrics().get(k) == 1 for k in up), 3) is not None, f'both checked backends are up: {series(metrics(), "zl4_backend_")}')
        time.sleep(0.3)
        self.before, self.bx, self.bt = r.warm()
        # Round robin is each worker's own: ask until each backend has two.
        self.flows = {'m1': [], 'm2': []}
        for k in range(24):
            s = self.client()
            a = udp_ask(s, MOVE, b'move-admit-%d' % k)
            if len(self.flows[a['backend']]) < 2:
                self.flows[a['backend']].append((s, a['upstream']))
        require(all(len(v) == 2 for v in self.flows.values()), f'two flows on each checked UDP backend: {self.flows}')
        self.web = LEDGER.tcp_open(WEB)
        for k in range(DRAWS):
            if tcp_ask(self.web, b'web-admit-%d' % k)['backend'] == 'g1':
                break
            self.web.close()
            self.web = LEDGER.tcp_open(WEB)
        # Both ends the driver's: relays to half-close, UDP replies to owe.
        self.relays = []
        for _ in range(2):
            c = socket.create_connection((H, CTL), 2)
            b, _ = self.tl.accept()
            for s in (c, b):
                s.settimeout(3)
            self.relays.append((c, b))
        self.owed = []
        for i in range(2):
            c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            c.bind((H, 5901 + i))
            c.settimeout(2)
            c.sendto(b'owed-%d' % i, (H, CTL))
            d, up = self.ul.recvfrom(100)
            require(d == b'owed-%d' % i, 'a request whose reply the driver owes')
            self.owed.append((c, up))
        self.windows, self.shed = {}, [0]
        self.beat = Beat('beat', r, {p: v['upstream'] for p, v in self.before.items()}, self.bx['upstream'])
        self.switch = sys.getswitchinterval()
        sys.setswitchinterval(0.0002)
        self.beat.start()

    def overload(self):
        m0 = metrics()
        self.m0 = m0
        self.busy = Busy(self.fault == 'cut_reply', Busy.RATE / 100 if self.fault == 'no_overload' else Busy.RATE)
        self.busy.on.set()
        self.busy.start()
        # Before `limit` takes the ports that these flows need.
        require(until(lambda: len({int(d[5:11]) % 8 for d in list(self.busy.worked)}) == 8, 5) is not None, 'every busy client has its flow')
        full = until(lambda: metrics()[FULL] > m0[FULL], 1)
        self.check('isolation.dropped_for_want_of_room', full is not None, seen=changed('zl4_udp_failed', m0, metrics()))
        # A datagram on its way through holds a buffer for a moment: not every
        # time that one looks.
        was = metrics()[FULL]
        none = [not any(self.holds().values()) for _ in range(20)].count(True)
        self.check('isolation.the_overload_holds_nothing', none >= 10, count=none, seen=self.holds())
        if none < 10:
            raise Caught('what follows needs the buffers that the overload holds')
        self.check('isolation.overloaded_meanwhile', until(lambda: metrics()[FULL] > was, 1) is not None)

    @staticmethod
    def holds():
        m = metrics()
        return {k: m[k] for k in ('zl4_bufs_held', 'zl4_udp_pending{direction="down"}')}

    def refuse(self, when):
        """New flows on two listeners with no source port left: refused under
        that name, and nothing opened, moved or worked."""
        m0 = metrics()
        asked = []
        for vip in (U, X) * 6:
            s = self.client()
            asked.append((s, LEDGER.udp_send(s, vip, f'refused-{when}-{len(asked)}-{vip}'.encode())))
        time.sleep(0.2)
        m1 = metrics()
        why = changed('zl4_udp_flows_refused', m0, m1)
        moved = {k: m1[k] - m0[k] for k in ('zl4_udp_sessions_opened', 'zl4_udp_sessions_active', 'zl4_udp_sessions_moved', 'zl4_connect_failed')}
        answers = [LEDGER.udp_recv(s, 0.001) for s, _ in asked]
        named = sum(why.values()) == len(asked) and all('"source"' in k or '"reuse_distance"' in k for k in why)
        self.check(f'admission.every_new_flow_refused.{when}', named and not any(moved.values()) and not any(answers), want=len(asked), seen=[why, moved],
                   got=[a and a['backend'] for a in answers])
        self.refused = getattr(self, 'refused', 0) + len(asked)

    def limit(self):
        lo, hi = map(int, Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split())
        require(hi - lo < 512, f'the automatic range is small: {lo}-{hi}')
        self.held = []
        for p in range(lo, hi + 1):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.bind(('0.0.0.0', p))
                self.held.append(s)
            except OSError:
                s.close()
        if self.fault == 'port_left':
            self.held.pop().close()
        else:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            require(s.connect_ex((H, B1)) == errno.EAGAIN, 'the kernel has no UDP port left')
            s.close()
        self.refuse('under_a')

    def second_start(self):
        text = conf(None, a=False, **self.kw)
        if self.fault == 'second_serves':
            text = re.sub(r'(listen \w+ [\d.]+:|stats [\d.]+:)(\d+)', lambda m: m[1] + str(int(m[2]) + 3000), text)
        p = Proxy(self.r.binary, self.r.d, text, 'second')
        try:
            rc = p.p.wait(5)
        except sp.TimeoutExpired:
            rc = None
        said = p.text()
        self.check('startup.second_start_refused', rc == 1 and not served(said) and 'start refused before serving' in said, rc=rc, log=said[-400:])

    def outage(self):
        """The first check target goes away: seen, new work elsewhere, and
        what is bound stays bound (or, on the labelled adapter, asks to move
        and waits, because no port is left for its replacement)."""
        m0 = metrics()
        if self.fault != 'no_outage':
            self.chk[0].outage()
        took = until(lambda: metrics().get(self.up[0]) == 0 and metrics().get(self.up[2]) == 0, 2)
        self.check('health.outage_seen', took is not None, seen=series(metrics(), 'zl4_backend_'))
        self.bound('health.outage_seen_in_time', took, took is not None and took <= 2 * 0.1 + 0.3 + 0.3)
        self.tcp_keys('health.new_work_elsewhere', WEB, {'g2'})
        t = tcp_ask(self.web, b'web-during-outage')
        self.check('health.established_stream_kept', t['backend'] == 'g1' and t['echo_ok'], seen=t)
        seen = []
        for i, (s, up) in enumerate(self.flows['m1']):
            payload = f'move-outage-{i}'.encode()
            LEDGER.udp_send(s, MOVE, payload)
            a = LEDGER.udp_recv(s, 0.3)
            seen.append(a and [a['backend'], a['upstream'] == up, a['body'] == payload])
            if self.fault == 'worked_twice' and i == 0:
                f = self.client()
                f.sendto(payload, (H, M2))
                until(lambda: any(d == payload for _, d in self.r.peers['m2'].receipts), 1)
            seen[-1] = [seen[-1], [sum(d == payload for _, d in self.r.peers[m].receipts) for m in ('m1', 'm2')]]
        m1 = metrics()
        moves = {k: m1.get(k, 0) - m0.get(k, 0) for k in ('zl4_udp_moves_attempted', 'zl4_udp_moves_deferred', 'zl4_udp_sessions_moved')}
        if self.adapter:
            ok = seen == [[None, [0, 0]]] * 2 and list(moves.values()) == [2, 2, 0]
        else:
            ok = seen == [[['m1', True, True], [1, 0]]] * 2 and not any(moves.values())
        self.check('movement.under_the_limit', ok, seen=seen, counts=moves, mode='adapter' if self.adapter else 'product')

    def release(self):
        """The ports come back: admission within the bound, no refused
        datagram replayed; the adapter's flows move now, the product's never."""
        for s in self.held:
            s.close()
        # A worker that found no port may refuse a little longer without
        # asking again, and which worker a flow meets is the kernel's choice:
        # new flows for all of the bound, then until eight in a row serve.
        m0, t0, since, row, tries, lost = metrics(), time.monotonic(), None, 0, 0, []
        while (row < 8 or time.monotonic() - t0 < RECOVER_S) and time.monotonic() - t0 < 5:
            tries, at = tries + 1, round(time.monotonic() - t0, 3)
            s = self.client()
            LEDGER.udp_send(s, U, f'recover-{tries}'.encode(), want='b1')
            if LEDGER.udp_recv(s, 0.1):
                row, since = row + 1, at if since is None else since
            else:
                row, since = 0, None
                lost.append(s)
            time.sleep(0.03)
        # An answer that took longer than the 0.1 s is late, not lost.
        time.sleep(0.3 if lost else 0)
        lost = sum(LEDGER.udp_recv(s, 0.001) is None for s in lost)
        why = changed('zl4_udp_flows_refused', m0, metrics())
        self.check('admission.recovered', row >= 8 and sum(why.values()) == lost, seen=why, count=lost, tries=tries)
        self.bound('admission.recovered_in_time', since, since is not None and since <= RECOVER_S)
        seen = []
        for k in range(6):
            for vip, want in ((U, 'b1'), (X, 'c1')):
                a = udp_ask(self.client(), vip, f'recovered-{k}-{vip}'.encode(), want=want)
                seen.append([a['backend'] == want, a['echo_ok'], a['reply_from'] == [H, vip]])
        self.check('admission.new_flows_serve_again', all(all(x) for x in seen), seen=seen)
        m0, seen = metrics(), []
        for name in ('m1', 'm2'):
            for i, (s, up) in enumerate(self.flows[name]):
                got = [udp_ask(s, MOVE, f'move-after-{name}-{i}-{j}'.encode()) for j in range(2)]
                moves = self.adapter and name == 'm1'
                seen.append([name, *[a['backend'] for a in got], got[0]['upstream'] == got[1]['upstream'], got[0]['upstream'] != up,
                             all(a['echo_ok'] and a['reply_from'] == [H, MOVE] for a in got)])
                if seen[-1] != [name, *['m2' if moves else name] * 2, True, moves, True]:
                    seen[-1].append('WRONG')
        n = metrics()['zl4_udp_sessions_moved'] - m0['zl4_udp_sessions_moved']
        self.check('movement.after_the_limit', n == (2 if self.adapter else 0) and not any('WRONG' in x for x in seen), count=n, seen=seen,
                   mode='adapter' if self.adapter else 'product')

    def recover_health(self):
        self.chk[0] = CheckTarget(CHK1, 8)
        self.chk[0].start()
        m0 = metrics()
        took = until(lambda: metrics().get(self.up[0]) == 1 and metrics().get(self.up[2]) == 1, 5)
        self.check('health.recovery_seen', took is not None, seen=series(metrics(), 'zl4_backend_'))
        self.bound('health.recovery_seen_in_time', took, took is not None and took <= RECOVER_S,
                   counts=changed('zl4_health_checks', m0, metrics()))
        self.tcp_keys('health.both_take_new_work', WEB, {'g1', 'g2'})

    def relieve(self):
        """The offers stop: nothing held or pending, the listener serves
        again, and every datagram of the overload is accounted for."""
        b = self.busy
        b.on.clear()
        took = until(lambda: not any(self.holds().values()), 15)
        self.check('isolation.backlog_gone', took is not None, seen=self.holds())
        self.bound('isolation.backlog_gone_in_time', took, took is not None and took <= QUIET_S)
        until(lambda: False, 0.5)  # what the slow path still carries
        n = len(b.sent)
        b.ask()
        self.check('isolation.busy_listener_serves_again', until(lambda: any(d == b.sent[n] for _, d, _ in list(b.got)), 5) is not None)
        m = metrics()
        lost = {k: v for p in ('zl4_udp_rejected', 'zl4_udp_failed', 'zl4_udp_cancelled') for k, v in changed(p, self.m0, m).items()
                if '"admission"' not in k and '"move"' not in k}
        up, down = (sum(v for k, v in lost.items() if f'"{d}"' in k) for d in ('up', 'down'))
        counts = dict(offered=len(b.sent), worked=len(b.worked), received=len(b.got), lost_up=up, lost_down=down)
        self.check('wire.busy_replies_whole', not b.bad(), bad=b.bad())
        self.check('isolation.every_datagram_received_or_named', len(b.sent) == len(b.worked) + up and len(b.worked) == len(b.got) + down,
                   counts=counts, seen=lost)
        self.check('isolation.lost_only_for_want_of_room', list(lost) == [FULL], seen=lost)
        self.check('isolation.overloaded_through_every_update', len(self.shed) == 4 and 0 < self.shed[1] < self.shed[3], seen=self.shed)
        # The reply owed since before the pressure, to the client that asked.
        c, up = self.owed[0]
        self.ul.sendto(b'reply-0', up)
        got = c.recvfrom(100)
        self.check('wire.owed_reply_to_its_client', got == (b'reply-0', (H, CTL)), got=repr(got))

    def protected(self):
        r, t = self.r, self.beat
        t.halt.set()
        t.join(10)
        sys.setswitchinterval(self.switch)
        require(not t.is_alive(), 'the traffic thread ended')
        bad = [dict(kind=e['kind'], seen=e['seen']) for e in t.log if not e['ok']]
        self.check('isolation.every_protected_exchange_exact', t.log and not bad, exchanges=len(t.log), bad=bad[:8])
        ms = sorted(1000 * (e['t1'] - e['t0']) for e in t.log)
        share = sum(x <= WITHIN_MS for x in ms) / len(ms)
        self.bound('isolation.protected_on_time', dict(share=round(share, 5), p50_ms=round(ms[len(ms) // 2], 2), max_ms=round(ms[-1], 1), exchanges=len(ms)),
                   share >= SHARE)
        inside = {n: sum(e['t0'] <= b and e['t1'] >= a for e in t.log) for n, (a, b) in self.windows.items()}
        self.check('updates.traffic_inside_every_update', all(inside.values()), inside=inside)
        m = metrics()
        self.check('updates.counted', m['zl4_policy_generation'] == 3 and m['zl4_policy_updates{outcome="applied"}'] == 2
                   and m['zl4_policy_updates{outcome="rejected"}'] == 1 and m['zl4_policy_borrowers{generation="retiring"}'] == 0, metrics=series(m, 'zl4_policy'))
        r.after_warm('updates.pinned', self.before, self.bx, self.bt)

    def stop(self):
        """SIGTERM in the middle of the overload, two relays open, a UDP reply
        owed and an established stream."""
        r, b = self.r, self.busy
        b.on.set()
        was = metrics()[FULL]
        require(until(lambda: metrics()[FULL] > was + 8, 5) is not None, 'the overload is back')
        text = self.px.text()
        mark, t0 = len(text), time.monotonic()
        self.px.p.send_signal(signal.SIGTERM)
        gone = until(lambda: self.px.text()[mark:].count('listeners withdrawn') == 2, 1)
        b.on.clear()
        self.check('shutdown.listeners_withdrawn', gone is not None)
        self.ul.sendto(b'reply-1', self.owed[1][1])

        def half(a, z, data):
            a.sendall(data)
            a.shutdown(socket.SHUT_WR)
            got = b''
            while d := z.recv(65536):
                got += d
            return got == data
        seen = {}
        for tag, (c, s) in zip(('client_first', 'server_first'), self.relays):
            x, y = (c, s) if tag == 'client_first' else (s, c)
            try:
                seen[tag] = half(x, y, b'%s 1 ' % tag.encode() * 4000) and half(y, x, b'%s 2 ' % tag.encode() * 4000)
            except OSError as e:
                seen[tag] = repr(e)
        self.check('wire.half_close_in_both_orders_during_the_drain', seen == dict(client_first=True, server_first=True), seen=seen)
        self.web.close()
        r.tcp_eofs('wire.warm_stream')
        try:
            rc = self.px.p.wait(12)
        except sp.TimeoutExpired:
            rc = None
        took = round(time.monotonic() - t0, 3)
        self.exited, old = time.monotonic(), self.px
        if self.fault == 'squatter':
            self.sq = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.sq.bind((H, U))
        self.px = Proxy(r.binary, r.d, conf(r.sock, a=True, **self.kw), 'successor')  # at once: what is judged below can wait
        self.serve()
        self.check('shutdown.clean_exit', rc == 0, rc=rc)
        # Each says it once; that both did within a second is asked above.
        self.check('shutdown.both_listeners_withdrawn', old.text()[mark:].count('listeners withdrawn') >= 2)
        self.bound('shutdown.exit_in_time', took, took <= 1.0 + 0.5)  # drain_timeout, and the forced close after it
        self.owed[1][0].settimeout(0.2)
        try:
            late = self.owed[1][0].recvfrom(100)
        except TimeoutError:
            late = None
        self.check('wire.reply_after_the_stop_is_cut_off', late is None, got=repr(late))
        last = {k: int(v) for k, v in re.findall(r'^\[info \] (zl4_\S+) (\d+)$', old.text()[mark:], re.M)}
        total = {n: sum(v for k, v in last.items() if k.startswith(f'zl4_udp_{n}{{direction="down"')) for n in (
            'received', 'rejected', 'local_completed', 'failed', 'cancelled', 'pending')}
        self.check('shutdown.pending_work_settled_and_counted', total['pending'] == 0 and total['received'] > 0
                   and total['received'] == sum(v for k, v in total.items() if k != 'received'), counts=total)

    def serve(self):
        """The successor's first correct answers, asked for from its launch."""
        first = {}
        while time.monotonic() - self.exited < 6 and len(first) < 2 and self.px.p.poll() is None:
            for kind, f in (('udp', lambda k: udp_ask(self.client(), U, k, timeout=0.05)), ('tcp', lambda k: tcp_key(T, k))):
                if kind not in first:
                    try:
                        a = f(f'successor-{kind}-{self.n}-{time.monotonic_ns()}'.encode())
                        if a['echo_ok']:
                            first[kind] = [a['backend'], round(time.monotonic() - self.exited, 3)]
                    except OSError:
                        pass
        self.first = first

    def successor(self):
        r, first = self.r, self.first
        ok = {k: v[0] for k, v in first.items()} == dict(udp='b1', tcp='s1')
        self.check('shutdown.successor_serves', ok, seen=first, log='' if ok else self.px.text()[-600:])
        self.bound('shutdown.successor_serves_at_once', first, all(t <= RECOVER_S for _, t in first.values()))
        r.new_keys('shutdown.successor', 's1', 'b1', n=3)

    def finish(self):
        self.busy.halt.set()
        self.busy.join(2)
        self.check('wire.busy_replies_whole_to_the_end', not self.busy.bad(), bad=self.busy.bad())
        self.r.final()
        self.check('shutdown.successor_stops_clean', self.px.stop() == 0)


def case_together(r):
    """What no other suite shows: the groups' demands on one process at once
    (docs/research/2026-12-22-issue193-contract.md). The same case runs on
    the product, which moves no flow, and on #172's labelled movement
    adapter, where the flows of the lost backend move once ports return."""
    g = Together(r)
    try:
        g.start()
        g.overload()
        g.limit()
        g.second_start()
        g.submit('to_b', g.fault == 'update_withheld', 'applied generation=2')
        g.tcp_keys('updates.new_work_under_b', T, {'s2'})
        g.submit('rejected', conf(r.sock, a=True, balance='least_conn', **g.kw), 'rejected generation=2 reason=listeners[0].balance differs', rc=1)
        g.outage()
        g.refuse('under_b')
        g.submit('rollback', True, 'applied generation=3')
        g.tcp_keys('updates.new_work_after_the_rollback', T, {'s1'})
        g.release()
        g.recover_health()
        g.relieve()
        g.protected()
        g.stop()
        g.successor()
        g.finish()
    except Caught:
        pass
    finally:
        if hasattr(g, 'beat'):
            g.beat.halt.set()
        if hasattr(g, 'busy'):
            g.busy.halt.set()


# Controlled faults, each proving that a check can go RED. Observer faults
# perturb only the driver's own clients, ledger and expectations, never the
# proxy, and never edit a peer's receipts (a driver client may add one by
# talking to a peer itself): a faulted row must fail, and fail on the checks
# named.
# Runner faults misreport the driver's own status or output: the runner must
# turn the row into an error. None changes the binary under test.
OBSERVER_FAULTS = {
    'vip_spoof': ('rollback_cohorts', 'an answer-shaped datagram from a non-VIP port reaches post_a before its '
                  'during_b_outage exchange: post_a.during_b_outage.udp_from_vip, post_a.end.udp_one_answer_each '
                  'and final.end.udp_answers_exact'),
    'unrecorded': ('rollback_cohorts', 'old_a sends one payload to b1 again and stream bytes past its ledger: '
                   'old_a.end.udp_each_payload_once_at_peer, old_a.end.tcp_stream_exact_at_peer, '
                   'final.end.udp_receipts_exact and final.end.tcp_streams_exact'),
    'stray_stream': ('rollback_cohorts', "a stream carrying only old_a's continuation bytes reaches s2 from the "
                     "driver's own client, beside old_a's real stream at s1: old_a.end.tcp_stream_exact_at_peer "
                     'and final.end.tcp_streams_exact'),
    'direction_swap': ('rollback_cohorts', "the driver expects B's outage refusals in the opposite directions "
                       '(receive refusals up, send failures down): b_outage.receive_refused_once_per_b_flow '
                       'and b_outage.no_other_error_moved'),
    'driver_error': ('rollback_cohorts', 'the driver raises MetricsEvidence while its proxy serves two cohorts: '
                     'an error row naming it, the proxy stopped by the case cleanup, none left running'),
    'late_extra_receipt': ('rollback_cohorts', "after the last traffic, new_b's admission payload reaches c1 from the "
                           "driver's own socket: final.end.udp_receipts_exact"),
    'peer_thread_error': ('rollback_late', "after the case, c1's receive is ended without a withdrawal, so its "
                          'thread raises: an error row naming the observer thread, whatever the checks say'),
}
OBSERVER_FAULTS |= {f: ('together', what) for f, (_, what) in TOGETHER_FAULTS.items()}
RUNNER_FAULTS = {
    'status_contradicts': 'the driver exits 1 on a pass row (0 otherwise)',
    'extra_row': 'the driver prints its row twice',
}


def selftest():
    """Offline checks of the evidence rules (no proxy, no network): every
    malformed /metrics answer is refused, outage snapshots that cannot be
    compared raise instead of reading as zero, the error series are the
    README's, and a borrow is held only on an architecture with a hold.
    Prints 'ok <name>' or
    'FAIL <name>'; status 1 on any FAIL."""
    results = []

    def expect(name, refused, f):
        try:
            got = f()
            ok, seen = not refused, got
        except wv.MetricsError as e:
            ok, seen = refused, str(e)
        results.append(ok)
        print('ok' if ok else 'FAIL', name, '' if ok else repr(seen)[:200])

    body = b'# HELP x\nzl4_io_errors 0\nzl4_peer_resets 1\n'

    def http(b, head=b'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n', length=None):
        n = len(b) if length is None else length
        return head + b'Content-Length: %d\r\n\r\n' % n + b

    expect('scrape.valid', False, lambda: read_metrics(http(body)))
    expect('scrape.truncated_body', True, lambda: read_metrics(http(body)[:-3]))
    expect('scrape.longer_body', True, lambda: read_metrics(http(body) + b'zl4_x 1\n'))
    expect('scrape.status_500', True, lambda: read_metrics(http(body, head=b'HTTP/1.1 500 Internal Server Error\r\n')))
    expect('scrape.no_content_length', True, lambda: read_metrics(b'HTTP/1.1 200 OK\r\n\r\n' + body))
    expect('scrape.two_content_lengths', True,
           lambda: read_metrics(http(body, head=b'HTTP/1.1 200 OK\r\nContent-Length: %d\r\n' % len(body))))
    expect('scrape.content_length_not_digits', True,
           lambda: read_metrics(b'HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n' + body))
    expect('scrape.no_head_end', True, lambda: read_metrics(body))
    expect('scrape.duplicate_series', True, lambda: read_metrics(http(body + b'zl4_peer_resets 2\n')))
    expect('scrape.line_without_value', True, lambda: read_metrics(http(body + b'zl4_alone\n')))
    expect('scrape.not_a_number', True, lambda: read_metrics(http(body + b'zl4_y x\n')))
    for v in (b'NaN', b'nan', b'+Inf', b'inf', b'-Inf', b'1e999'):
        expect(f'scrape.non_finite_{v.decode()}', True, lambda v=v: read_metrics(http(body + b'zl4_y ' + v + b'\n')))
    expect('scrape.inf_label_is_not_a_value', False,
           lambda: read_metrics(http(body + b'zl4_b_bucket{le="+Inf"} 2\n')))

    full = dict.fromkeys(OUTAGE_SERIES, 0)
    after = dict(full, **{RECV_REFUSED % 'down': 3})
    late = 'zl4_udp_kernel_drops_observed{direction="up"}'
    expect('counters.complete', False, lambda: counter_deltas(full, after))
    for k in OUTAGE_SERIES:
        expect(f'counters.missing_both.{k}', True,
               lambda k=k: counter_deltas({x: v for x, v in full.items() if x != k}, {x: v for x, v in after.items() if x != k}))
    expect('counters.unnamed_series_published', True,
           lambda: counter_deltas(dict(full, zl4_new_failed=0), dict(after, zl4_new_failed=0)))
    expect('counters.vanished_after', True, lambda: counter_deltas(full, {k: v for k, v in after.items() if k != 'zl4_peer_resets'}))
    expect('counters.appeared_after', True, lambda: counter_deltas(full, dict(after, **{'zl4_udp_flows_refused{reason="other"}': 0})))
    expect('counters.reset', True, lambda: counter_deltas(dict(full, zl4_peer_resets=5), dict(after, zl4_peer_resets=4)))
    expect('counters.negative', True, lambda: counter_deltas(dict(full, zl4_io_errors=-1), dict(after, zl4_io_errors=-1)))
    expect('counters.not_integer', True, lambda: counter_deltas(dict(full, zl4_io_errors=1.5), dict(after, zl4_io_errors=2)))
    expect('counters.non_finite', True, lambda: counter_deltas(dict(full, zl4_io_errors=float('inf')), dict(after, zl4_io_errors=float('inf'))))
    expect('counters.late_drops_series_zero', False, lambda: counter_deltas(full, dict(after, **{late: 0})))
    expect('counters.late_drops_series_nonzero', True, lambda: counter_deltas(full, dict(after, **{late: 2})))
    expect('counters.late_drops_series_before_only', True, lambda: counter_deltas(dict(full, **{late: 0}), after))

    # The instructions as an x86_64 build of zl4 has them and as objdump
    # reads them; the address is worked out by hand from its operand.
    regs = dict.fromkeys(X86_REGS, 0) | dict(rax=0x10, rcx=3, rdx=0x7000, rbx=0x9000, rsi=1, rsp=0x5000, r8=0x20, r9=0x100, r12=2, r15=0x6000)
    for name, code, want in (
            ('addl $1, 0x40(%rdx,%rcx,4)', 'f083448a4001', (1, 0x704C, 6)),
            ('subl $1, 0x40(%rdx,%rsi,4)', 'f0836cb24001', (-1, 0x7044, 6)),
            ('subl $1, 0x40(%rbx,%r12,4)', 'f042836ca34001', (-1, 0x9048, 7)),
            ('subl $1, (%rcx)', 'f0832901', (-1, 3, 4)), ('subl $1, 0x58(%r15)', 'f041836f5801', (-1, 0x6058, 6)),
            ('subl $1, 0x10(%r8,%r9)', 'f043836c081001', (-1, 0x130, 7)),
            ('incl 0x40(%rsp)', 'f0ff442440', (1, 0x5040, 5)), ('decl (%rdx)', 'f0ff0a', (-1, 0x7000, 3)),
            ('addl $1, 0x100(%rip) at 0x401000', 'f0830500010000' + '01', (1, 0x401108, 8)),
            ('addl $-1, (%rdx)', 'f08302ff', (-1, 0x7000, 4)),
            ('addq is 64-bit', 'f0488344c12801', None), ('xaddl returns the count', 'f00fc1540814', None),
            ('addl without lock', '83448a4001', None), ('cut off', 'f083448a40', None), ('register form', 'f083c001', None)):
        got = x86_locked_add(bytes.fromhex(code), regs, 0x401000)
        results.append(got == want)
        print('ok' if got == want else 'FAIL', f'x86.{name}', '' if got == want else repr(got))

    expect('readme.names_exactly_these_series', False, readme_agrees)
    try:
        readme = ' '.join((Path(__file__).resolve().parents[2] / 'README.md').read_text().split())
    except OSError:
        readme = ''  # the check above has failed and says why
    into = 'partitions pre-queue losses into '
    for name, refused, text in (
            ('budget_in_the_rejected_list_too', False, readme.replace(into, into + '`budget`, ')),
            ('new_reason', True, readme.replace(into, into + '`novel`, ')),
            ('reason_dropped', True, readme.replace('`backlog`,', '')),
            ('new_error_series', True, readme + ' `zl4_novel_failed`'),
            ('list_reworded', True, readme.replace(into, 'splits losses into ')),
            ('series_dropped', True, readme.replace('`zl4_peer_resets`', 'resets'))):
        if text == readme:
            results.append(False)
            print('FAIL', f'readme.{name}', 'nothing was planted: the README is missing or reworded, update this control')
            continue
        expect(f'readme.{name}', refused, lambda text=text: readme_agrees(text))

    # The arm64 instructions a held borrow trapped on (1f48e6f), and near misses.
    regs = [0] * 34
    regs[8], regs[9], regs[10], regs[11] = 0x7044, 0xffffffff, 1, 0x7044
    for name, insn, want in (('ldaddal_plus_one', 0xb8ea016d, (True, 1, 0x7044)), ('ldaddal_minus_one', 0xb8e90108, (True, -1, 0x7044)),
                             ('ldaddal_64_bit', 0xf8ea016d, (False, 1, 0x7044)), ('swpal', 0xb8ea816d, (False, 1, 0x7044)),
                             ('str', 0xb900016a, (False, 0, 0x7044))):
        results.append(arm64_ldadd32(insn, regs) == want)
        print('ok' if results[-1] else 'FAIL', f'arm64.{name}', '' if results[-1] else arm64_ldadd32(insn, regs))

    def held_on(machine):
        try:
            return borrow_hold(machine).__name__
        except Precondition as e:
            raise MetricsEvidence(str(e)) from None

    for machine in BORROW_HOLD:
        expect(f'held_borrow.{machine}', False, lambda machine=machine: held_on(machine))
    expect('held_borrow.unported_machine', True, lambda: held_on('riscv64'))

    class Stub:
        fault = None

        def __init__(self):
            self.checks = {}

        def check(self, name, ok, **seen):
            self.checks[name] = dict(ok=bool(ok), **seen)

    def directions(before, aft):
        s = Stub()
        outage_directions(s, before, aft, flows=3, lost_sends=0)
        failed = [k for k, v in s.checks.items() if not v['ok']]
        if failed:
            raise MetricsEvidence(f'checks failed {failed}')
        return s.checks

    expect('outage.complete_passes', False, lambda: directions(full, after))
    expect('outage.missing_send_and_io_errors', True,
           lambda: directions({k: v for k, v in full.items() if 'failed' not in k and k != 'zl4_io_errors'},
                              {k: v for k, v in after.items() if 'failed' not in k and k != 'zl4_io_errors'}))
    expect('outage.unexplained_send_refusal', True, lambda: directions(full, dict(after, **{SEND_SOCKET % 'up': 1})))
    expect('outage.missing_connect_failed_and_udp_dropped', True,
           lambda: directions({k: v for k, v in full.items() if k not in ('zl4_connect_failed', 'zl4_udp_dropped')},
                              {k: v for k, v in after.items() if k not in ('zl4_connect_failed', 'zl4_udp_dropped')}))
    ledger_selftest(expect)
    draws_selftest(expect)
    return 0 if all(results) else 1


def draws_selftest(expect):
    """`Together.tcp_keys` on planted answers: a backend that is only late in
    the draw passes; one that takes nothing, a stranger and a wrong echo fail,
    and the row says how many were asked."""
    def ask(answers, want=('g1', 'g2'), n=12):
        t, row, left = Together.__new__(Together), {}, iter(answers)
        t.check = lambda name, ok, **seen: row.update(seen, ok=ok)
        with mock.patch.object(sys.modules[__name__], 'tcp_key', lambda port, payload, held: dict(zip(('backend', 'echo_ok'), next(left)))):
            t.tcp_keys('x', 0, set(want), n=n)
        if not row['ok']:
            raise MetricsEvidence(f"{len(row['seen'])} asked")
        return row.get('asked')
    g1, g2 = ('g1', True), ('g2', True)
    expect('draws.second_backend_after_twenty', False, lambda: ask([g2] * 20 + [g1] + [g2] * 60))
    expect('draws.one_backend_takes_nothing', True, lambda: ask([g2] * 61))
    expect('draws.a_stranger_takes_one', True, lambda: ask([g2, ('x', True), g1] + [g2] * 60))
    expect('draws.one_echo_is_wrong', True, lambda: ask([g2, ('g2', False), g1] + [g2] * 60))
    expect('draws.one_wanted_is_asked_n_times', False, lambda: ask([g2] * 6, want=['g2'], n=6))
    expect('draws.one_wanted_and_another_answers', True, lambda: ask([g2] * 5 + [g1], want=['g2'], n=6))


def ledger_selftest(expect):
    """Planted defects against `reconcile_ledger`: a clean run passes; a
    swapped recipient, a duplicate at the peer, a late duplicate after the
    final traffic, an extra receipt at an unrelated peer, a wrong payload,
    a wrong VIP, a reply from the wrong peer or tuple, a missing probe, and
    an extra, moved or altered TCP stream each fail."""
    import copy

    def entry(port, vip, payload, backend, tup, want=None, tuple_=None, src_port=None):
        return dict(port=port, vip=vip, payload=payload, want=want, tuple=tuple_, replies=[
            dict(backend=backend, upstream=tup, src=[H, src_port or vip])] if backend else [])

    def clean():
        udp = [entry(5001, U, b'old_a-admit-5001', 'b1', f'{H}:40001', want='b1'),
               entry(5001, U, b'old_a-end-5001', 'b1', f'{H}:40001', want='b1', tuple_=f'{H}:40001'),
               entry(5011, U, b'new_b-admit-5011', 'b2', f'{H}:40011', want='b2'),
               entry(5012, U, b'new_b-admit-5012', 'b2', f'{H}:40012', want='b2'),
               entry(5011, U, b'new_b-outage-5011', None, None),
               entry(5011, U, b'new_b-retry1-5011', 'b1', f'{H}:41011'),
               entry(5101, X, b'x-admit', 'c1', f'{H}:40101', want='c1')]
        receipts = dict(b1=[(f'{H}:40001', b'old_a-admit-5001'), (f'{H}:40001', b'old_a-end-5001'), (f'{H}:41011', b'new_b-retry1-5011')],
                        b2=[(f'{H}:40011', b'new_b-admit-5011'), (f'{H}:40012', b'new_b-admit-5012'), (f'{H}:30000', b'')],
                        c1=[(f'{H}:40101', b'x-admit')])
        direct = [('b2', f'{H}:30000', b'')]
        tcp = [dict(vip=T, want='s1', sent=bytearray(b'old_a-admitold_a-end'), expect=bytearray(b'old_a-admitold_a-end'),
                    asks=[dict(payload='old_a-admit', backend='s1', echo_ok=True, reached=True),
                          dict(payload='old_a-end', backend='s1', echo_ok=True, reached=True)]),
               dict(vip=T, want='s2', sent=bytearray(b'new_b-admitnew_b-outage'), expect=bytearray(b'new_b-admit'),
                    asks=[dict(payload='new_b-admit', backend='s2', echo_ok=True, reached=True),
                          dict(payload='new_b-outage', backend='', echo_ok=False, reached=False)])]
        streams = dict(s1=[b'old_a-admitold_a-end'], s2=[b'new_b-admit'])
        return dict(udp=udp, direct=direct, receipts=receipts, tcp=tcp, streams=streams, strays={})

    def judge(plant=None):
        w = clean()
        if plant:
            plant(w)
        out = reconcile_ledger(w['udp'], w['direct'], w['receipts'], w['tcp'], w['streams'], w['strays'])
        failed = sorted(k for k, (ok, _) in out.items() if not ok)
        if failed:
            raise MetricsEvidence(f'failed {failed}')
        return out

    def swapped(w):  # new_b 5011's answer delivered to 5012's socket
        e = w['udp'][2]
        w['strays'][5012] = [[f"b2|{e['replies'][0]['upstream']}|new_b-admit-5011", [H, U]]]
        e['replies'] = []

    def late_dup(w):  # after the final traffic: b1 works old_a's payload again and answers it again
        w['receipts']['b1'].append((f'{H}:40001', b'old_a-end-5001'))
        w['udp'][1]['replies'].append(copy.deepcopy(w['udp'][1]['replies'][0]))

    def wrong_payload(w):  # the answer echoes a payload the client never sent
        w['udp'][3]['replies'] = []
        w['strays'][5012] = [[f'b2|{H}:40012|new_b-admit-5012x', [H, U]]]

    def wrong_vip(w):
        w['udp'][6]['replies'][0]['src'] = [H, U]

    def lost_received(w):  # the unanswered outage datagram reached b1 after all
        w['receipts']['b1'].append((f'{H}:41011', b'new_b-outage-5011'))

    def wrong_peer(w):  # answered as b1, but the case expected b2
        w['udp'][3]['replies'][0]['backend'] = 'b1'
        w['receipts']['b2'].remove((f'{H}:40012', b'new_b-admit-5012'))
        w['receipts']['b1'].append((f'{H}:40012', b'new_b-admit-5012'))

    def wrong_tuple(w):  # old_a's later datagram left from another source tuple
        w['udp'][1]['replies'][0]['upstream'] = f'{H}:49999'
        w['receipts']['b1'][1] = (f'{H}:49999', b'old_a-end-5001')

    expect('ledger.clean_passes', False, lambda: judge())
    for name, plant in dict(
            swapped_recipient=swapped,
            duplicate_at_peer=lambda w: w['receipts']['b2'].append((f'{H}:40011', b'new_b-admit-5011')),
            late_duplicate_after_final=late_dup,
            extra_receipt_at_unrelated_peer=lambda w: w['receipts']['c1'].append((f'{H}:40101', b'x-admit')),
            foreign_receipt_at_unrelated_peer=lambda w: w['receipts']['c1'].append((f'{H}:40102', b'new_b-retry0-5011')),
            wrong_payload=wrong_payload,
            wrong_vip=wrong_vip,
            unanswered_but_received=lost_received,
            reply_from_wrong_peer=wrong_peer,
            reply_on_wrong_tuple=wrong_tuple,
            missing_receipt=lambda w: w['receipts']['c1'].clear(),
            missing_direct_probe=lambda w: w['receipts']['b2'].remove((f'{H}:30000', b'')),
            extra_tcp_stream=lambda w: w['streams']['s2'].append(b'old_a-end'),
            tcp_stream_at_wrong_peer=lambda w: w['streams'].update(s1=[], s2=[b'new_b-admit', b'old_a-admitold_a-end']),
            tcp_stream_altered=lambda w: w['streams'].update(s1=[b'old_a-admitold_a-endX']),
            tcp_wrong_echo=lambda w: w['tcp'][0]['asks'][1].update(echo_ok=False),
    ).items():
        expect(f'ledger.{name}', True, lambda plant=plant: judge(plant))


def run_case(binary, case, fault=None):
    version = sp.run([binary, '-V'], capture_output=True, timeout=10).stdout.decode(errors='replace').strip()
    row = dict(case=case, kernel=platform.release(), machine=platform.machine(), binary_version=version,
               role='labelled test adapter (-Dpolicy-hold-test), not a release build' if '-Dpolicy-hold-test' in version else 'unmodified binary',
               boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
               netns=os.readlink('/proc/self/ns/net'), uid=os.getuid())
    CASE_PROXIES.clear()
    # Every client socket stays open until the case ends (`Ledger`): the
    # driver's own descriptor limit, raised to its hard limit (no privilege),
    # never the proxy's. The proxy's children inherit only what Popen gives.
    import resource
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
    row['driver_nofile'] = [soft, hard]
    try:
        require(os.getuid() != 0, 'not root')
        require(os.environ.get('ISOLATED_NET') == row['netns'], 'in the launcher netns')
        r = Run(binary)
        if fault in OBSERVER_FAULTS:
            require(OBSERVER_FAULTS[fault][0] == case, f'observer fault {fault} applies to {OBSERVER_FAULTS[fault][0]} only')
            r.fault = fault
        row['dir'] = str(r.d)
        dict(restart_counterexample=case_restart, identical=case_identical, a_to_b=case_a_to_b,
             rejected=case_rejected, health_delay=case_health_delay, socket_exists=case_socket_exists,
             cli_exclusive=case_cli_exclusive, unrelated_rr_state=case_unrelated_rr_state, hash_weights=case_hash_weights,
             memory_churn=case_memory_churn, client_bounded=case_client_bounded,
             socket_dir_untrusted=case_socket_dir_untrusted, rollback_cohorts=case_rollback_cohorts,
             held_retirement=case_held_retirement, rollback_late=case_rollback_late,
             identical_traffic=case_identical_traffic, rejected_traffic=case_rejected_traffic,
             held_borrow=case_held_borrow, send_refusal=case_send_refusal, together=case_together)[case](r)
        if r.fault == 'peer_thread_error':
            # An undeclared end of c1's receive: no withdrawal was asked for.
            end_receive(r.peers['c1'].s)
            r.peers['c1'].join(2)
        if r.timed is not None:
            row['timed'] = r.timed
        row['checks'] = r.checks
        row['failed'] = [k for k, v in r.checks.items() if not v['ok']]
        row['verdict'] = 'pass' if r.checks and not row['failed'] else 'fail'
        for log in sorted(r.d.glob('*.log')):
            row.setdefault('logs', {})[log.name] = log.read_text(errors='replace')[-3000:]
    except Precondition as e:
        row.update(verdict='error', error=f'precondition: {e}')
    except Exception as e:  # a crash is an error row, never a pass
        row.update(verdict='error', error=f'{type(e).__name__}: {e}')
    finally:
        # A case that ended early (an error, a failed precondition) may leave
        # its proxies running: stop them, keeping the row's own error.
        stopped, survivors = stop_case_proxies()
        row['cleanup'] = dict(stopped=stopped, survivors=survivors)
        if survivors and row.get('verdict') != 'error':
            row.update(verdict='error', error=f'proxies outlived SIGKILL: {survivors}')
    # Fail closed: an observer (peer, check target, helper) thread that died
    # of an exception makes the row an error, whatever its checks say.
    row['observer_errors'] = list(OBSERVER_ERRORS)
    if OBSERVER_ERRORS and row['verdict'] != 'error':
        row.update(verdict='error', error=f'observer thread raised: {OBSERVER_ERRORS[0]}')
    return row


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--bin')
    ap.add_argument('--case')
    ap.add_argument('--label', default='')
    ap.add_argument('--list', action='store_true')
    ap.add_argument('--list-wrapped', action='store_true', help='the cases --list leaves out, and their runner')
    ap.add_argument('--selftest', action='store_true', help='offline checks of the /metrics evidence rules')
    ap.add_argument('--fault', choices=sorted(OBSERVER_FAULTS) + sorted(RUNNER_FAULTS))
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if a.list:
        print('\n'.join(CASES))
        return 0
    if a.list_wrapped:
        print('\n'.join(f'{c}: {how}' for c, how in WRAPPED_CASES.items()))
        return 0
    row = run_case(a.bin, a.case, a.fault)
    row['label'] = a.label
    if a.fault:
        row['fault'] = dict(name=a.fault, expect=OBSERVER_FAULTS.get(a.fault, (None, RUNNER_FAULTS.get(a.fault)))[1])
    print(json.dumps(row, sort_keys=True))
    if a.fault == 'extra_row':
        print(json.dumps(row, sort_keys=True))
    rc = 0 if row['verdict'] == 'pass' else 1
    return 1 - rc if a.fault == 'status_contradicts' else rc


if __name__ == '__main__':
    sys.exit(main())
