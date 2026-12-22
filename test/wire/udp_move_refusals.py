#!/usr/bin/env python3
"""#172 Process / Wire: a move that local resources refuse, and a move while
the old binding's send is still pending.

Runs only on the labelled movement test adapter (see
docs/research/data/2026-12-22-issue172-tip/): the product has no movement
caller. udp_move_transactional.py covers the worker table, the source range
and a failed connect; this driver adds the refusals it cannot force and the
flow credit of an enforced cell (#182).

One worker with 20 session slots. The listener under test is in an enforced
cell, `max_flows 11`, with servers A and B on explicit TCP checks. Nine filler
listeners outside the cell, one flow each, hold the other nine slots, so the
cell's last credit and the worker's last slot are the same flow: a claim or a
slot given back not at all, or twice, shows as the wrong refusal at the end.

Cases, by what refuses the move:
  socket       socket(2) for the replacement answers EPERM
  memory       socket(2) for the replacement answers ENOBUFS
  descriptors  the proxy's RLIMIT_NOFILE is at its lowest free descriptor
  submission   the ring holds 125 unsubmitted sends of 128 entries, and every
               enter that only submits answers EAGAIN
  pending      as socket, while the kernel holds the old binding's earlier
               sends back (a shaped path to A); then the move commits while
               they are still held

Each case: open A, B and A flows; stop A's checks. Refuse both A flows'
moves; let the second one move; restore A and use the first again; fill the
cell to `max_flows`; ask for one flow more. The faults are an external
supervisor's (control_retirement.Supervisor) or the kernel's own, never a
patched binary's.

Every datagram sent is unique, and at the end each must have been received
exactly once across A, B and D, or not at all if it was refused. A retired
binding's source port is held by the driver from its retirement on, so no
later flow can be given it, and nothing is ever sent to a retired port.

Prints one JSON row: `checks` name every rule evaluated. Exit 0 pass, 1 a
check failed, 2 the case could not be set up. Run via udp_move_refusals.sh.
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
from control_retirement import NR_IO_URING_ENTER, Child, Supervisor, launch
from udp_move_transactional import (FLOW_REASONS, MOVE_REASONS, Precondition, listen_tcp, lowest_free_fd, require,
                                    stable_sockets)

LABEL = 'TEST-ADAPTER-172-movement'
HOST = '127.0.0.1'
VIP = (HOST, 62600)
STATS = (HOST, 62602)
# The kernel takes at most 32 datagrams of one multishot receive before it lets
# the others in, a count it keeps from one turn to the next. Nine listeners
# take 14 or fewer a turn, so the trigger, sent last, is served last twice.
FILLERS = [(HOST, 62640 + i) for i in range(9)]
BACKENDS = {'A': (HOST, 62610), 'B': (HOST, 62611), 'D': (HOST, 62613)}
CHECKS = {'A': (HOST, 62620), 'B': (HOST, 62621)}
CLIENT_BASE = 3000
SLOTS, SQ = 20, 128
MAX_FLOWS = SLOTS - len(FILLERS)
# Leaves 3 free entries, one fewer than a move needs.
QUEUED = SQ - 3
HELD_SENDS = 12
# Case -> (the refusal's reason, the errno socket(2) answers).
CASES = {'socket': ('socket', errno.EPERM), 'memory': ('memory', errno.ENOBUFS), 'descriptors': ('descriptors', None),
         'submission': ('submission', None), 'pending': ('socket', errno.EPERM)}
MOVE = tuple(MOVE_REASONS) + ('cell_flows', 'budget')
FLOW = tuple(FLOW_REASONS) + ('cell_flows',)
PLAIN = ('udp_sessions_opened', 'udp_sessions_active', 'udp_sessions_moved', 'udp_moves_attempted', 'udp_moves_deferred',
         'udp_moves_failed', 'udp_dropped', 'conns_rejected', 'connect_failed', 'udp_source_unavailable', 'io_errors',
         'sq_full', 'cq_overflow', 'stale_gen', 'stale_free', 'buf_exhausted')


class Gate(Supervisor):
    """The supervisor with two more modes: `deny_socket` answers a datagram
    socket(2) with `errno`; `hold` keeps the worker's next enter waiting until
    `go`, then lets it through."""

    def __init__(self, fd):
        super().__init__(fd)
        self.errno = 0
        self.denied = 0
        self.held, self.go = threading.Event(), threading.Event()

    def refusal(self, mode, nr, args):
        if nr != NR_IO_URING_ENTER:
            if mode != 'deny_socket':
                return 0
            self.denied += 1
            return self.errno
        if mode == 'hold' and not self.held.is_set():
            self.held.set()
            self.go.wait(5)
            return 0
        return super().refusal(mode, nr, args)


def scrape():
    """Every series this driver compares; a missing one is an error, never 0."""
    with socket.create_connection(STATS, 1) as s:
        s.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
        series = wv.samples(wv.document(s.makefile('rb').read()))
    out = {k: wv.value(series, 'zl4_' + k) for k in PLAIN}
    out.update({f'moves_refused.{r}': wv.value(series, 'zl4_udp_moves_refused', reason=r) for r in MOVE})
    out.update({f'flows_refused.{r}': wv.value(series, 'zl4_udp_flows_refused', reason=r) for r in FLOW})
    out['rejected.move'] = wv.value(series, 'zl4_udp_rejected', direction='up', reason='move')
    out['pending'] = wv.value(series, 'zl4_udp_pending', direction='up')
    out['cell_flows'] = wv.value(series, 'zl4_cell_flows', cell='moved')
    out['cell_flows_peak'] = wv.value(series, 'zl4_cell_flows_peak', cell='moved')
    return {k: int(v) for k, v in out.items()}


def changed(after, before):
    return {k: after[k] - before[k] for k in after if after[k] != before[k]}


def polled(ring):
    """(sends, receives) the kernel holds armed on the ring, from its fdinfo."""
    for _ in range(100):
        text = ring.read_text()
        if 'PollList:' in text:
            return tuple(len(re.findall(rf'^\s*op={op},', text, re.M)) for op in (26, 27))
        time.sleep(.002)
    raise Precondition('fdinfo without PollList')


def bound_ports():
    return {int(line.split()[1].rsplit(':', 1)[1], 16) for line in Path('/proc/net/udp').read_text().splitlines()[1:]}


class Run:
    def __init__(self, zl4, tmp, out):
        self.zl4, self.tmp, self.out, self.case = zl4, tmp, out, out['case']
        self.reason, self.errno = CASES[self.case]
        self.receipts, self.replies = [], []
        self.sent, self.refused = [], []
        self.parked = []

    def check(self, name, ok, **seen):
        """One rule; evaluated twice, it must hold twice."""
        prior = self.out['checks'].get(name, {'ok': True})
        self.out['checks'][name] = dict(seen, ok=bool(ok)) if prior['ok'] else prior
        if not ok:
            self.out['failed'] = sorted({*self.out['failed'], name})

    # --- peers ---------------------------------------------------------------
    def pump(self, until, enough=lambda: False):
        """Take in what peers receive until `until` or `enough`. Backends
        answer, except A's held sends: their binding may have retired."""
        while (left := until - time.monotonic()) > 0 and not enough():
            for s in select.select([*self.observers, *self.clients], [], [], min(left, .02))[0]:
                data, peer = s.recvfrom(4096)
                name = self.observers.get(s)
                if name is None:
                    self.replies.append((s.getsockname()[1], data, peer))
                    continue
                self.receipts.append((name, data, peer[1], time.monotonic()))
                if not data.startswith((b'held', b'fill')):
                    s.sendto(b'R' + data, peer)

    def at(self, token):
        return [(r[0], r[2]) for r in self.receipts if r[1] == token]

    def send(self, client, token, to=VIP):
        assert token not in self.sent
        self.sent.append(token)
        client.sendto(token, to)

    def exchange(self, client, token, to=VIP):
        """Send, and wait for the reply and 20 ms more. The one (backend,
        source port) that received it, if exactly one did and answered."""
        self.send(client, token, to)
        want = (client.getsockname()[1], b'R' + token, to)
        self.pump(time.monotonic() + .6, lambda: want in self.replies)
        self.pump(time.monotonic() + .02)
        got = self.at(token)
        return got[0] if len(got) == 1 and self.replies.count(want) == 1 else None

    def client(self):
        c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        c.bind((HOST, CLIENT_BASE + len(self.clients)))
        self.clients.append(c)
        return c

    def wait_log(self, fragment, count=1):
        end = time.monotonic() + 6
        while self.log.read_text().count(fragment) < count:
            require(self.child.wait(0)[0] is None and time.monotonic() < end, 'missing log: ' + fragment)
            self.pump(time.monotonic() + .005)

    def park(self, port):
        """Hold a retired binding's source port for the rest of the run."""
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.bind((HOST, port))
        except OSError as e:
            raise Precondition(f'retired port {port} not free: {e}') from None
        self.parked.append(s)

    # --- the faults ------------------------------------------------------------
    def ask(self, client, token):
        """Ask for a move with `token` under the case's fault, and lift the
        fault. Returns what shows the fault was met."""
        gate = self.gate
        if self.errno:
            gate.errno, before = self.errno, gate.denied
            gate.switch('deny_socket')
            self.send(client, token)
            self.pump(time.monotonic() + .12)
            gate.switch('pass')
            met = gate.denied - before
            require(met >= 1, 'the replacement asked for no datagram socket')
            return {'socket_calls_denied': met}
        if self.case == 'descriptors':
            soft = resource.prlimit(self.pid, resource.RLIMIT_NOFILE)
            free = min(lowest_free_fd(self.pid) for _ in range(50))
            resource.prlimit(self.pid, resource.RLIMIT_NOFILE, (free, soft[1]))
            try:
                self.send(client, token)
                self.pump(time.monotonic() + .12)
                require(lowest_free_fd(self.pid) >= free, 'proxy not at its descriptor limit')
            finally:
                resource.prlimit(self.pid, resource.RLIMIT_NOFILE, soft)
            return {'soft_limit': free}
        # submission: with the worker held at an enter, let one turn's worth
        # of filler datagrams and then the trigger queue up in the kernel.
        gate.held.clear()
        gate.go.clear()
        refused = gate.counts['refused']
        gate.switch('hold')
        require(gate.held.wait(2), 'the worker made no enter to hold')
        n = len(self.sent)
        for i in range(QUEUED):
            self.send(self.fillers[i % len(FILLERS)], b'fill:%d' % (n + i), FILLERS[i % len(FILLERS)])
        self.send(client, token)
        gate.switch('refuse_submit')
        gate.go.set()
        self.pump(time.monotonic() + .15)
        gate.switch('pass')
        met = gate.counts['refused'] - refused
        require(met >= 1, 'no submission was refused')
        fills = [t for t in self.sent[n:] if t.startswith(b'fill')]
        require(all(len(self.at(t)) == 1 for t in fills), 'the filler sends were not all queued ahead of the trigger')
        return {'enters_refused': met, 'queued': QUEUED}

    # --- the run -----------------------------------------------------------------
    def refuse(self, tag, client, port):
        before, sockets, armed = scrape(), stable_sockets(self.pid), polled(self.ring)[1]
        token = b'move:' + tag.encode()
        self.refused.append(token)
        fault = self.ask(client, token)
        after = scrape()
        delta = changed(after, before)
        want = {'udp_moves_attempted': 1, 'udp_moves_deferred': 1, 'udp_dropped': 1, 'rejected.move': 1,
                f'moves_refused.{self.reason}': 1}
        if self.case == 'submission':
            want['sq_full'] = 1
        # Judged by claims_returned, and pending sends settle meanwhile.
        seen = {k: v for k, v in delta.items() if k not in ('cell_flows', 'cell_flows_peak', 'pending')}
        self.out['phases'][tag] = {'fault': fault, 'delta': delta}
        self.check('refused.reaches_no_peer', not self.at(token), at=self.at(token))
        self.check('refused.counted_once', seen == want, seen=seen, want=want)
        self.check('refused.sockets_kept', stable_sockets(self.pid) == sockets and
                   [p for p, r in sockets.values() if r == BACKENDS['A'][1]].count(port) == 1, port=port)
        self.check('refused.receives_kept', polled(self.ring)[1] == armed, before=armed)
        self.check('refused.claim_returned', after['cell_flows'] == before['cell_flows'],
                   before=before['cell_flows'], after=after['cell_flows'])
        # Without this the rule above could hold for want of a claim.
        self.check('refused.claim_was_taken', after['cell_flows_peak'] == before['cell_flows'] + 1,
                   peak=after['cell_flows_peak'], live=before['cell_flows'])

    def commit(self, client, port):
        before, sockets = scrape(), stable_sockets(self.pid)
        token = b'move:again'
        got = self.exchange(client, token)
        moved = time.monotonic()
        after, now, sends = scrape(), stable_sockets(self.pid), polled(self.ring)[0]
        new = got[1] if got else None
        self.check('moved.trigger_once_at_B', got is not None and got[0] == 'B' and new != port, at=self.at(token))
        fresh = [v for i, v in now.items() if i not in sockets]
        gone = [v for i, v in sockets.items() if i not in now]
        self.check('moved.one_socket_for_another', fresh == [[new, BACKENDS['B'][1]]] and gone == [[port, BACKENDS['A'][1]]],
                   fresh=fresh, gone=gone)
        delta = changed(after, before)
        held = self.case == 'pending'
        seen = {k: v for k, v in delta.items() if k not in ('cell_flows', 'cell_flows_peak', 'pending')}
        want = {'udp_moves_attempted': 1, 'udp_sessions_moved': 1, 'udp_sessions_opened': 1}
        self.check('moved.counted_once', seen == want, seen=seen, want=want)
        # A retiring binding keeps its credit until its last send settles (#182).
        self.check('moved.credit_follows_binding', after['cell_flows'] == before['cell_flows'] + held,
                   before=before['cell_flows'], after=after['cell_flows'])
        self.out['phases']['commit'] = {'delta': delta, 'old_port': port, 'new_port': new, 'kernel_sends_held': sends}
        self.check('moved.next_uses_it', self.exchange(client, b'next') == ('B', new), at=self.at(b'next'))
        if held:
            require(sends > 0 and after['pending'] > 0, 'no old send was pending when the move committed')
            self.pump(time.monotonic() + 9, lambda: scrape()['pending'] == 0)
            late = [r for r in self.receipts if r[1].startswith(b'held') and r[3] > moved]
            require(late, 'A received no held send after the move')
            self.out['phases']['commit']['received_after_move'] = len(late)
            self.check('held.settle_on_old_binding', {(r[0], r[2]) for r in late} == {('A', port)},
                       at=sorted({(r[0], r[2]) for r in late}))
            settled = scrape()
            self.check('held.credit_returned', settled['cell_flows'] == before['cell_flows'], after=settled['cell_flows'])
        self.check('moved.old_port_released', port not in bound_ports(), port=port)
        if port not in bound_ports():
            self.park(port)

    def fill(self):
        live = scrape()['cell_flows']
        room = MAX_FLOWS - 3
        got = [self.exchange(self.client(), b'new:%d' % i) for i in range(room)]
        before = scrape()
        self.check('fill.every_last_flow_admitted', None not in got and live == 3 and before['cell_flows'] == MAX_FLOWS and
                   before['udp_sessions_active'] == SLOTS, live=live, got=got, cell_flows=before['cell_flows'])
        self.refused.append(b'one-more')
        self.send(self.client(), b'one-more')
        self.pump(time.monotonic() + .12)
        delta = changed(scrape(), before)
        self.check('fill.one_more_refused_by_cell', delta == {'flows_refused.cell_flows': 1, 'udp_dropped': 1} and
                   not self.at(b'one-more'), delta=delta)

    def body(self):
        self.wait_log('1/1 workers running')
        rings = [fd for fd in Path(f'/proc/{self.pid}/fd').iterdir() if os.readlink(fd) == 'anon_inode:[io_uring]']
        require(len(rings) == 1, f'one worker ring: {rings}')
        self.ring = Path(f'/proc/{self.pid}/fdinfo') / rings[0].name
        self.fillers = [self.client() for _ in FILLERS]
        for i, (c, to) in enumerate(zip(self.fillers, FILLERS)):
            require((self.exchange(c, b'open:filler:%d' % i, to) or '?')[0] == 'D', 'filler flow')
        flows = [self.client() for _ in range(3)]
        got = [self.exchange(c, b'open:%d' % i) for i, c in enumerate(flows)]
        require([g and g[0] for g in got] == ['A', 'B', 'A'], f'flows on A, B and A: {got}')
        start = self.out['start'] = scrape()
        require((start['cell_flows'], start['udp_sessions_active']) == (3, 3 + len(FILLERS)), f'open flows {start}')
        if self.case == 'pending':
            for i in range(HELD_SENDS):
                self.send(flows[2], b'held:%02d:' % i + b'.' * 1191)
            self.pump(time.monotonic() + .02)
            held = polled(self.ring)[0]
            require(held > 0 and scrape()['pending'] > 0, 'the shaped path held no send back')
            self.out['phases']['held'] = {'kernel_sends_held': held, 'sent': HELD_SENDS}
        self.checks['A'].shutdown(socket.SHUT_RDWR)
        self.checks['A'].close()
        self.wait_log(f'{HOST}:{BACKENDS["A"][1]} is DOWN')
        self.refuse('kept', flows[0], got[0][1])
        self.refuse('retried', flows[2], got[2][1])
        if self.case == 'pending':
            require(polled(self.ring)[0] > 0, 'the held sends settled before the refusals')
        self.commit(flows[2], got[2][1])
        self.checks['A'] = listen_tcp(CHECKS['A'])
        self.wait_log(f'{HOST}:{BACKENDS["A"][1]} is UP')
        back = self.exchange(flows[0], b'back')
        self.check('kept.same_binding_when_A_returns', back == got[0], opened=got[0], back=back)
        self.check('sibling.same_binding', self.exchange(flows[1], b'sibling') == got[1], opened=got[1])
        self.fill()
        self.pump(time.monotonic() + .1)
        counts = collections.Counter(r[1] for r in self.receipts)
        wrong = {t.decode()[:16]: counts[t] for t in self.sent if counts[t] != (t not in self.refused)}
        self.check('run.each_datagram_once_or_refused', not wrong and not counts.keys() - set(self.sent), wrong=wrong,
                   sent=len(self.sent), refused=len(self.refused), received=sum(counts.values()))
        total = self.out['total'] = changed(scrape(), start)
        self.check('run.moves_reconcile', (total.get('udp_moves_attempted'), total.get('udp_sessions_moved'),
                                           total.get('udp_moves_deferred'), total.get('udp_moves_failed', 0)) == (3, 1, 2, 0))

    def run(self):
        self.observers = {}
        self.clients = []
        for name, addr in BACKENDS.items():
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind(addr)
            self.observers[s] = name
        self.checks = {k: listen_tcp(a) for k, a in CHECKS.items()}
        cfg, self.log = self.tmp / 'zl4.conf', self.tmp / 'zl4.log'
        servers = '\n '.join(f'server {HOST}:{BACKENDS[k][1]} check={HOST}:{CHECKS[k][1]}' for k in 'AB')
        cfg.write_text(f'''workers 1
affinity off
max_conns {SLOTS}
buffers 256
buffer_size 2048
sq_entries {SQ}
stats {STATS[0]}:{STATS[1]}
tick 100ms
cell moved {{
 guarantee enforced
 max_flows {MAX_FLOWS}
}}
listen udp {VIP[0]}:{VIP[1]} {{
 cell moved
 idle_timeout 0
 balance round_robin
 sndbuf {1 if self.case == 'pending' else 0}
 health on
 health_interval 100ms
 health_timeout 80ms
 health_fall 2
 health_rise 2
 {servers}
}}
''' + ''.join(f'listen udp {h}:{p} {{\n idle_timeout 0\n server {HOST}:{BACKENDS["D"][1]}\n}}\n' for h, p in FILLERS))
        self.out['config'] = cfg.read_text()
        self.pid, fd = launch(str(self.zl4), cfg, self.log, notify=True, dgram_sockets=True)
        self.child = Child(self.pid)
        self.gate = Gate(fd)
        self.gate.start()
        try:
            self.body()
            os.kill(self.pid, signal.SIGTERM)
            status, _ = self.child.wait(5)
            self.out['exit'] = None if status is None else os.waitstatus_to_exitcode(status)
            self.check('stop.clean', self.out['exit'] == 0, exit=self.out['exit'])
            final = re.findall(r'zl4_cell_flows\{cell="moved"\} (\S+)', self.log.read_text())
            self.check('stop.no_credit_left', final[-1:] == ['0'], final=final[-1:])
        finally:
            self.gate.go.set()
            self.child.kill()
            self.gate.done = True
            self.gate.join(1)
            os.close(fd)
            self.out['supervisor'] = dict(self.gate.counts, sockets_denied=self.gate.denied)
            self.out['receipts'] = [(n, d[:16].decode(), p, round(t, 4)) for n, d, p, t in self.receipts
                                    if not d.startswith(b'fill')]
            self.out['log_events'] = [x for x in self.log.read_text().splitlines() if 'zl4_' not in x and '# ' not in x][-40:]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('zl4', type=Path)
    ap.add_argument('--case', choices=CASES, required=True)
    args = ap.parse_args()
    out = {'issue': 172, 'case': args.case, 'checks': {}, 'failed': [], 'phases': {}}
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
        require(LABEL in version, f'not the labelled movement test adapter: {version}')
        with tempfile.TemporaryDirectory() as tmp:
            Run(zl4, Path(tmp), out).run()
        status = int(bool(out['failed']))
    except (Precondition, OSError, sp.SubprocessError, wv.MetricsError) as e:
        out['precondition'] = f'{type(e).__name__}: {e}'
    out['verdict'] = ('pass', 'fail', 'error')[status]
    print(json.dumps(out, sort_keys=True))
    return status


if __name__ == '__main__':
    sys.exit(main())
