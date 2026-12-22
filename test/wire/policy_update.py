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

Prints one JSON row with --case. Verdict pass only if every check passed and
no observer thread (peer, check target, helper) died of an exception: that
makes the row an error (`--fault peer_thread_error` is its negative control,
on rollback_late). A UDP peer's thread ends quietly only when the driver
withdraws the peer (`outage`).
"""
import argparse
import errno
import json
import math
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

sys.path.insert(0, str(Path(__file__).resolve().parent))
import plan_wire as pw  # noqa: E402  the runners' shared row validation

H = '127.0.0.1'
T, U, X = 7101, 7201, 7301
S1, S2, B1, B2, C1 = 9101, 9102, 9201, 9202, 9301
CHK1, CHK2 = 9111, 9112
CASES = ('restart_counterexample', 'identical', 'a_to_b', 'rejected', 'health_delay', 'socket_exists',
         'cli_exclusive', 'unrelated_rr_state', 'hash_weights', 'memory_churn', 'client_bounded', 'socket_dir_untrusted',
         'rollback_cohorts', 'held_retirement', 'rollback_late')
STATS = 7901
RR, HASH = 7401, 7501
U1, U2, H1, H2 = 9401, 9402, 9501, 9502


OBSERVER_ERRORS = []  # 'thread: exception' for every observer thread that died of one


def _observer_excepthook(args):
    name = args.thread.name if args.thread else '?'
    OBSERVER_ERRORS.append(f'{name}: {args.exc_type.__name__}: {args.exc_value}')
    threading.__excepthook__(args)  # the traceback still goes to stderr


threading.excepthook = _observer_excepthook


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

    def run(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            self.accepted += 1
            self.conns.append(c)
            got = bytearray()
            self.streams.append(got)
            threading.Thread(target=self.serve, args=(c, got), daemon=True).start()

    def outage(self):
        """The backend goes away: no listener, every connection reset."""
        self.s.close()
        for c in self.conns:
            try:
                c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b'\x01\x00\x00\x00\x00\x00\x00\x00')
                c.close()
            except OSError:
                pass

    def serve(self, c, got):
        try:
            while True:
                d = c.recv(65536)
                if not d:
                    c.shutdown(socket.SHUT_WR)
                    break
                got += d
                c.sendall(self.name.encode() + b':' + d)
        except OSError:
            pass
        finally:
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
    zl4's health_timeout."""

    def __init__(self, port):
        super().__init__(daemon=True)
        self.s = socket.socket()
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.s.bind((H, port))
        self.s.listen(0)
        self.frozen = threading.Event()

    def run(self):
        while True:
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
        self.fault = None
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


def case_rejected(r):
    px = start_a(r)
    before, bx, bt = r.warm()
    a = conf(r.sock, a=True)
    b = conf(r.sock, a=False)
    bad = {
        'listener_added': (a + f'listen udp {H}:7401 {{\n  server {H}:{C1}\n}}\n', 'listeners (count 3 -> 4)'),
        'address_changed': (a.replace(f'{H}:{B2} assign=off', f'{H}:9203 assign=off'), 'listeners[1].servers[1].addr differs'),
        'mixed_valid_and_unsupported': (b.replace(f'{H}:{B2}\n', f'{H}:9203\n'), 'listeners[1].servers[1].addr differs'),
        'truncated': (b[:len(b) - 30], 'does not parse'),
        'oversized': (b + '#' + 'x' * 70000 + '\n', 'larger than 65536 bytes'),
        'all_assign_off': (a.replace(f'{H}:{B1}\n', f'{H}:{B1} assign=off\n'), 'the plan refused'),
        'balance_changed': (conf(r.sock, a=False, balance='least_conn'), 'listeners[0].balance differs'),
        'log_changed': (conf(r.sock, a=False, log='log debug\n'), 'log_level differs'),
    }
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

class MetricsEvidence(Exception):
    """A scrape or a snapshot that cannot be taken as the proxy's account:
    the row is an error, never a pass."""


def parse_metrics(raw):
    """One whole /metrics answer, as {series with labels: value}. Only a
    complete `HTTP/1.1 200 OK` with exactly one Content-Length that the
    body matches exactly; each series once, each value a number. Anything
    else raises MetricsEvidence."""
    head, sep, body = raw.partition(b'\r\n\r\n')
    if not sep:
        raise MetricsEvidence(f'no end of head in {len(raw)} bytes')
    lines = head.decode('ascii').split('\r\n')
    if lines[0] != 'HTTP/1.1 200 OK':
        raise MetricsEvidence(f'status {lines[0]!r}')
    lengths = [v.strip() for k, _, v in (h.partition(':') for h in lines[1:]) if k.strip().lower() == 'content-length']
    if len(lengths) != 1 or not lengths[0].isdigit():
        raise MetricsEvidence(f'Content-Length {lengths!r}')
    if int(lengths[0]) != len(body):
        raise MetricsEvidence(f'Content-Length {lengths[0]}, body {len(body)} bytes')
    out = {}
    for line in body.decode('utf-8').split('\n'):
        if not line or line.startswith('#'):
            continue
        k, sp_, v = line.rpartition(' ')
        if not sp_ or not k:
            raise MetricsEvidence(f'line {line[:80]!r}')
        if k in out:
            raise MetricsEvidence(f'series {k} twice')
        try:
            finite = math.isfinite(float(v))
        except ValueError:
            finite = False
        if not finite:
            raise MetricsEvidence(f'series {k} value {v!r}')
        out[k] = v
    return out


def metrics():
    """/metrics as {series with labels: value}; the proxy's own account,
    compared with the peers' receipts, never a substitute for them. The
    whole answer, to the proxy's close, verified by `parse_metrics`."""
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
    return parse_metrics(buf)


def policy_metrics():
    m = metrics()
    return {k: v for k, v in m.items() if k.startswith('zl4_policy') or k == 'zl4_udp_sessions_moved'}


ERROR_SERIES = re.compile(r'error|fail|refus|reset|drop|reject')


def error_counters():
    """Every /metrics series that counts an error, a failure, a refusal, a
    reset, a drop or a rejection, as integers. Not the kernel drop samples:
    they count readings taken (each flow's close takes one), not drops; the
    drops they observed and the sampling errors are kept."""
    out = {}
    for k, v in metrics().items():
        if ERROR_SERIES.search(k.split('{', 1)[0]) and not k.startswith('zl4_udp_kernel_drop_samples'):
            if not v.isdigit():
                raise MetricsEvidence(f'counter {k} value {v!r}')
            out[k] = int(v)
    return out


RECV_REFUSED = 'zl4_udp_receive_errors{direction="%s",reason="refused"}'
SEND_SOCKET = 'zl4_udp_failed{direction="%s",reason="socket"}'


def _each(name, label, values, directions=('down', 'up')):
    if directions:
        return tuple(f'{name}{{direction="{d}",{label}="{v}"}}' for d in directions for v in values)
    return tuple(f'{name}{{{label}="{v}"}}' for v in values)


# The complete named set of error series an outage account compares: every
# series this build publishes that `error_counters` selects, as named by the
# README's UDP accounting section and the series table (failed, receive
# errors, rejected, flows and moves refused), and read from a real scrape
# of the 1f48e6f release binary. `zl4_udp_rejected`'s `budget` reason is
# published though the README's list omits it. Absent from either snapshot,
# there is no account, not a zero (`counter_deltas`).
FLOW_REASONS = ('cell_flows', 'connect', 'descriptors', 'draining', 'memory', 'no_backend', 'sessions', 'socket', 'source')
OUTAGE_SERIES = (('zl4_connect_failed', 'zl4_conns_rejected', 'zl4_io_errors', 'zl4_peer_resets', 'zl4_udp_dropped', 'zl4_udp_moves_failed')
                 + _each('zl4_udp_failed', 'reason', ('interrupted', 'local_resource', 'message_size', 'short', 'socket'))
                 + _each('zl4_udp_receive_errors', 'reason', ('buffers', 'interrupted', 'refused', 'socket'))
                 + _each('zl4_udp_rejected', 'reason', ('admission', 'backlog', 'budget', 'closing', 'malformed', 'move', 'oversized', 'submission'))
                 + _each('zl4_udp_flows_refused', 'reason', FLOW_REASONS, None)
                 + _each('zl4_udp_moves_refused', 'reason', FLOW_REASONS + ('budget', 'buffers', 'submission'), None)
                 + tuple(f'zl4_udp_kernel_drop_sample_errors{{direction="{d}"}}' for d in ('down', 'up')))


# The one series zl4 publishes only once a direction's kernel drops have
# been sampled (metrics.zig emitUdpWork): absent means not yet observed.
LATE_SERIES = 'zl4_udp_kernel_drops_observed{'


def counter_deltas(before, after):
    """Each counter's change between two snapshots of the same series, every
    OUTAGE_SERIES among them. A series in one snapshot only, a mandatory
    one missing, a value that is not a non-negative integer, or a counter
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
    r.check('metrics.after_rollback', pm.get('zl4_policy_generation') == '3' and pm.get('zl4_policy_updates{outcome="applied"}') == '2'
            and pm.get('zl4_policy_borrowers{generation="retiring"}') == '0' and pm.get('zl4_udp_sessions_moved') == '0', metrics=pm)
    # B's receipts: each new_b member's admission and later payloads reached
    # b2 from the tuple it was admitted with; none of them reached b1.
    b1p = [d for _, d in r.peers['b1'].receipts]
    r.check('receipts.new_b_only_at_b2', all(any(d == f'new_b-admit-{p}'.encode() and t == newb.first[p]['upstream'] for t, d in r.peers['b2'].receipts)
                                              for p in newb.udp) and not any(d.startswith(b'new_b') for d in b1p))
    r.check('receipts.old_and_post_only_at_b1', not any(d.startswith((b'old_a', b'post_a')) for _, d in r.peers['b2'].receipts))
    newb.reconcile('before_outage')
    # B goes away after the rollback.
    def sessions():
        m = metrics()
        want = {k: f'zl4_udp_sessions_{k}' for k in ('opened', 'active', 'moved')}
        if not all(m.get(s, '').isdigit() for s in want.values()):
            raise MetricsEvidence(f'session series {[[s, m.get(s)] for s in want.values()]}')
        return {k: int(m[s]) for k, s in want.items()}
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
    r.check('metrics.b_outage_not_reported_recovered', pm.get('zl4_udp_sessions_moved') == '0' and pm.get('zl4_policy_generation') == '3', metrics=pm)
    outage_directions(r, e0, error_counters(), flows=len(newb.udp),
                      lost_sends=sum(t.count('timeout') for t in tries.values()))
    for c in (old, post):
        c.reconcile('end')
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
    want_retiring = '3' if adapter else '0'
    r.check('held.metrics_retiring_borrowers', pm.get('zl4_policy_borrowers{generation="retiring"}') == want_retiring
            and pm.get('zl4_policy_generation') == '3', metrics=pm, adapter=adapter)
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
        r.check('held.metrics_busy_counted', pm.get('zl4_policy_updates{outcome="busy"}') == '1' and pm.get('zl4_policy_generation') == '3'
                and pm.get('zl4_policy_updates{outcome="rejected"}') == '0', metrics=pm)
        # The borrow is settled: each holding selector releases on its next turn.
        hold.unlink()
        r.new_keys('released', 's1', 'b1', n=2)
        udp_ask(udp_client(0), X, b'x-new-release', want='c1')
        pm = policy_metrics()
        r.check('released.metrics_reclaimed', pm.get('zl4_policy_borrowers{generation="retiring"}') == '0', metrics=pm)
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
    r.check('final.metrics', pm.get('zl4_policy_generation') == '5' and pm.get('zl4_policy_updates{outcome="applied"}') == '4'
            and pm.get('zl4_policy_updates{outcome="busy"}') == ('1' if adapter else '0') and pm.get('zl4_udp_sessions_moved') == '0', metrics=pm)
    for c in (old, newb, post):
        c.reconcile('end')
    r.final()
    for c in (old, newb, post):
        c.eofs()
    r.check('held_retirement.clean_stop', px.stop() == 0)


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
    r.check('metrics.final', pm.get('zl4_policy_generation') == '5' and pm.get('zl4_policy_updates{outcome="applied"}') == '4'
            and pm.get('zl4_policy_borrowers{generation="retiring"}') == '0' and pm.get('zl4_udp_sessions_moved') == '0', metrics=pm)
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


# Controlled faults, each proving that a check can go RED. Observer faults
# perturb only the driver's own clients, ledger and expectations, never the
# proxy, and never edit a peer's receipts (a driver client may add one by
# talking to a peer itself): a faulted row must fail, and fail on the checks
# named.
# Runner faults misreport the driver's own status or output: the runner must
# turn the row into an error. None changes the binary under test.
OBSERVER_FAULTS = {
    'vip_spoof': ('rollback_cohorts', 'an answer-shaped datagram from a non-VIP port reaches post_a before its '
                  'during_b_outage exchange: post_a.during_b_outage.udp_from_vip and post_a.end.udp_one_answer_each'),
    'unrecorded': ('rollback_cohorts', 'old_a sends one payload to b1 again and stream bytes past its ledger: '
                   'old_a.end.udp_each_payload_once_at_peer and old_a.end.tcp_stream_exact_at_peer'),
    'stray_stream': ('rollback_cohorts', "a stream carrying only old_a's continuation bytes reaches s2 from the "
                     "driver's own client, beside old_a's real stream at s1: old_a.end.tcp_stream_exact_at_peer"),
    'direction_swap': ('rollback_cohorts', "the driver expects B's outage refusals in the opposite directions "
                       '(receive refusals up, send failures down): b_outage.receive_refused_once_per_b_flow '
                       'and b_outage.no_other_error_moved'),
    'driver_error': ('rollback_cohorts', 'the driver raises MetricsEvidence while its proxy serves two cohorts: '
                     'an error row naming it, the proxy stopped by the case cleanup, none left running'),
    'peer_thread_error': ('rollback_late', "after the case, c1's receive is ended without a withdrawal, so its "
                          'thread raises: an error row naming the observer thread, whatever the checks say'),
}
RUNNER_FAULTS = {
    'status_contradicts': 'the driver exits 1 on a pass row (0 otherwise)',
    'extra_row': 'the driver prints its row twice',
}


def selftest():
    """Offline checks of the evidence rules (no proxy, no network): every
    malformed /metrics answer is refused, and outage snapshots that cannot
    be compared raise instead of reading as zero. Prints 'ok <name>' or
    'FAIL <name>'; status 1 on any FAIL."""
    results = []

    def expect(name, refused, f):
        try:
            got = f()
            ok, seen = not refused, got
        except MetricsEvidence as e:
            ok, seen = refused, str(e)
        results.append(ok)
        print('ok' if ok else 'FAIL', name, '' if ok else repr(seen)[:200])

    body = b'# HELP x\nzl4_io_errors 0\nzl4_peer_resets 1\n'

    def http(b, head=b'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n', length=None):
        n = len(b) if length is None else length
        return head + b'Content-Length: %d\r\n\r\n' % n + b

    expect('scrape.valid', False, lambda: parse_metrics(http(body)))
    expect('scrape.truncated_body', True, lambda: parse_metrics(http(body)[:-3]))
    expect('scrape.longer_body', True, lambda: parse_metrics(http(body) + b'zl4_x 1\n'))
    expect('scrape.status_500', True, lambda: parse_metrics(http(body, head=b'HTTP/1.1 500 Internal Server Error\r\n')))
    expect('scrape.http_1_0', True, lambda: parse_metrics(http(body, head=b'HTTP/1.0 200 OK\r\n')))
    expect('scrape.no_content_length', True, lambda: parse_metrics(b'HTTP/1.1 200 OK\r\n\r\n' + body))
    expect('scrape.two_content_lengths', True,
           lambda: parse_metrics(http(body, head=b'HTTP/1.1 200 OK\r\nContent-Length: %d\r\n' % len(body))))
    expect('scrape.content_length_not_digits', True,
           lambda: parse_metrics(b'HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n' + body))
    expect('scrape.no_head_end', True, lambda: parse_metrics(body))
    expect('scrape.duplicate_series', True, lambda: parse_metrics(http(body + b'zl4_peer_resets 2\n')))
    expect('scrape.line_without_value', True, lambda: parse_metrics(http(body + b'zl4_alone\n')))
    expect('scrape.not_a_number', True, lambda: parse_metrics(http(body + b'zl4_y x\n')))
    for v in (b'NaN', b'nan', b'+Inf', b'inf', b'-Inf', b'1e999'):
        expect(f'scrape.non_finite_{v.decode()}', True, lambda v=v: parse_metrics(http(body + b'zl4_y ' + v + b'\n')))
    expect('scrape.inf_label_is_not_a_value', False,
           lambda: parse_metrics(http(body + b'zl4_b_bucket{le="+Inf"} 2\n')))

    full = dict.fromkeys(OUTAGE_SERIES, 0)
    after = dict(full, **{RECV_REFUSED % 'down': 3})
    late = 'zl4_udp_kernel_drops_observed{direction="up"}'
    expect('counters.complete', False, lambda: counter_deltas(full, after))
    for k in OUTAGE_SERIES:
        expect(f'counters.missing_both.{k}', True,
               lambda k=k: counter_deltas({x: v for x, v in full.items() if x != k}, {x: v for x, v in after.items() if x != k}))
    expect('counters.vanished_after', True, lambda: counter_deltas(full, {k: v for k, v in after.items() if k != 'zl4_peer_resets'}))
    expect('counters.appeared_after', True, lambda: counter_deltas(full, dict(after, **{'zl4_udp_flows_refused{reason="other"}': 0})))
    expect('counters.reset', True, lambda: counter_deltas(dict(full, zl4_peer_resets=5), dict(after, zl4_peer_resets=4)))
    expect('counters.negative', True, lambda: counter_deltas(dict(full, zl4_io_errors=-1), dict(after, zl4_io_errors=-1)))
    expect('counters.not_integer', True, lambda: counter_deltas(dict(full, zl4_io_errors=1.5), dict(after, zl4_io_errors=2)))
    expect('counters.non_finite', True, lambda: counter_deltas(dict(full, zl4_io_errors=float('inf')), dict(after, zl4_io_errors=float('inf'))))
    expect('counters.late_drops_series_zero', False, lambda: counter_deltas(full, dict(after, **{late: 0})))
    expect('counters.late_drops_series_nonzero', True, lambda: counter_deltas(full, dict(after, **{late: 2})))
    expect('counters.late_drops_series_before_only', True, lambda: counter_deltas(dict(full, **{late: 0}), after))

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
    return 0 if all(results) else 1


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
             held_retirement=case_held_retirement, rollback_late=case_rollback_late)[case](r)
        if r.fault == 'peer_thread_error':
            # An undeclared end of c1's receive: no withdrawal was asked for.
            end_receive(r.peers['c1'].s)
            r.peers['c1'].join(2)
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
    ap.add_argument('--summary', action='store_true')
    ap.add_argument('--selftest', action='store_true', help='offline checks of the /metrics evidence rules')
    ap.add_argument('--fault', choices=sorted(OBSERVER_FAULTS) + sorted(RUNNER_FAULTS))
    ap.add_argument('--validate', nargs=3, metavar=('CASE', 'LABEL', 'STATUS'),
                    help="the runner's judgement of one driver invocation's stdout (on stdin) and exit status")
    a = ap.parse_args()
    if a.validate:
        print(json.dumps(pw.validate_row(sys.stdin.read(), *a.validate), sort_keys=True))
        return 0
    if a.selftest:
        return selftest()
    if a.list:
        print('\n'.join(CASES))
        return 0
    if a.summary:
        row = json.loads(sys.stdin.read())
        print(row['case'], row['verdict'], row.get('error', ''), ' '.join(row.get('failed', [])))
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
