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

Prints one JSON row with --case. Verdict pass only if every check passed.
"""
import argparse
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

H = '127.0.0.1'
T, U, X = 7101, 7201, 7301
S1, S2, B1, B2, C1 = 9101, 9102, 9201, 9202, 9301
CHK1, CHK2 = 9111, 9112
CASES = ('restart_counterexample', 'identical', 'a_to_b', 'rejected', 'health_delay', 'socket_exists',
         'cli_exclusive', 'unrelated_rr_state', 'hash_weights', 'memory_churn', 'client_bounded', 'socket_dir_untrusted')
RR, HASH = 7401, 7501
U1, U2, H1, H2 = 9401, 9402, 9501, 9502


class Precondition(Exception):
    pass


def require(c, what):
    if not c:
        raise Precondition(what)


# --- peers ------------------------------------------------------------------

class TcpBackend(threading.Thread):
    """Answers each read with b'<name>:' + data; closes its side on EOF."""

    def __init__(self, name, port):
        super().__init__(daemon=True)
        self.name, self.accepted = name, 0
        self.s = socket.create_server((H, port), backlog=64)

    def run(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            self.accepted += 1
            threading.Thread(target=self.serve, args=(c,), daemon=True).start()

    def serve(self, c):
        try:
            while True:
                d = c.recv(65536)
                if not d:
                    c.shutdown(socket.SHUT_WR)
                    break
                c.sendall(self.name.encode() + b':' + d)
        except OSError:
            pass
        finally:
            time.sleep(0.2)
            c.close()


class UdpBackend(threading.Thread):
    """Answers b'<name>|<ip:port seen>|' + payload."""

    def __init__(self, name, port):
        super().__init__(daemon=True)
        self.name, self.seen = name, 0
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.bind((H, port))

    def run(self):
        while True:
            try:
                d, a = self.s.recvfrom(65536)
            except OSError:
                return
            self.seen += 1
            self.s.sendto(f'{self.name}|{a[0]}:{a[1]}|'.encode() + d, a)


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


def udp_ask(sock, port, payload, timeout=2.0):
    sock.settimeout(timeout)
    sock.sendto(payload, (H, port))
    d, src = sock.recvfrom(65536)
    name, tup, body = d.split(b'|', 2)
    return dict(backend=name.decode(), upstream=tup.decode(), echo_ok=body == payload, reply_from=list(src))


def udp_client(cport):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((H, cport))
    return s


def tcp_ask(c, payload, timeout=2.0):
    c.settimeout(timeout)
    c.sendall(payload)
    want = len(payload)
    buf = b''
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        d = c.recv(65536)
        if not d:
            break
        buf += d
        if b':' in buf and len(buf.split(b':', 1)[1]) >= want:
            break
    name, _, body = buf.partition(b':')
    return dict(backend=name.decode(), echo_ok=body == payload)


def new_tcp_backend():
    c = socket.create_connection((H, T), 2)
    try:
        return tcp_ask(c, b'new')['backend']
    finally:
        c.close()


# --- proxy ------------------------------------------------------------------

def conf(sock, a=True, assign=True, extra_udp='', balance='round_robin', health=False, log='', workers=2, extra=''):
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
    return (head +
            f'listen tcp {H}:{T} {{\n  balance {balance}\n{tcp}{hc}}}\n' +
            f'listen udp {H}:{U} {{\n  balance round_robin\n  idle_timeout 60s\n{udp}{extra_udp}}}\n' +
            f'listen udp {H}:{X} {{\n  server {H}:{C1}\n}}\n' + extra)


def served(text):
    """The serving receipt line, not the refusal that says 'before serving:'."""
    return re.search(r'^\[info \] serving: ', text, re.M) is not None


class Proxy:
    def __init__(self, binary, d, text, tag):
        self.binary, self.d = binary, d
        self.cfg = d / f'{tag}.conf'
        self.cfg.write_text(text)
        self.log = d / f'{tag}.log'
        self.lf = open(self.log, 'wb')
        self.p = sp.Popen([binary, '-c', str(self.cfg)], stdout=self.lf, stderr=sp.STDOUT)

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


def update(binary, d, text, sock, tag):
    f = d / f'update-{tag}.conf'
    f.write_bytes(text if isinstance(text, bytes) else text.encode())
    r = sp.run([binary, '-c', str(f), '--update', sock], capture_output=True, timeout=20)
    return dict(rc=r.returncode, out=r.stdout.decode(errors='replace').strip(), err=r.stderr.decode(errors='replace').strip()[-300:])


# --- cases ------------------------------------------------------------------

class Run:
    def __init__(self, binary):
        self.binary = binary
        self.d = Path(tempfile.mkdtemp(prefix='z179-'))
        self.sock = str(self.d / 'zl4.policy')
        self.checks = {}
        self.peers = dict(s1=TcpBackend('s1', S1), s2=TcpBackend('s2', S2),
                          b1=UdpBackend('b1', B1), b2=UdpBackend('b2', B2), c1=UdpBackend('c1', C1))
        for p in self.peers.values():
            p.start()

    def check(self, name, ok, **seen):
        self.checks[name] = dict(ok=bool(ok), **seen)

    def warm(self):
        """Three UDP clients on 7201, one on 7301, one TCP stream on 7101."""
        self.wu = {p: udp_client(p) for p in (5001, 5002, 5003)}
        self.wx = udp_client(5101)
        before = {p: udp_ask(s, U, f'warm{p}'.encode()) for p, s in self.wu.items()}
        bx = udp_ask(self.wx, X, b'warmx')
        self.tcp = socket.create_connection((H, T), 2)
        bt = tcp_ask(self.tcp, b'first')
        return before, bx, bt

    def after_warm(self, tag, before, bx, bt, expect_tcp='s1'):
        after = {p: udp_ask(s, U, f'again{p}'.encode()) for p, s in self.wu.items()}
        ax = udp_ask(self.wx, X, b'againx')
        self.check(f'{tag}.udp_warm_tuples_kept',
                   all(after[p]['upstream'] == before[p]['upstream'] and after[p]['backend'] == before[p]['backend']
                       and after[p]['echo_ok'] for p in after),
                   before={p: [v['backend'], v['upstream']] for p, v in before.items()},
                   after={p: [v['backend'], v['upstream']] for p, v in after.items()})
        self.check(f'{tag}.unrelated_listener_kept', ax['upstream'] == bx['upstream'] and ax['backend'] == 'c1' and ax['echo_ok'],
                   before=bx['upstream'], after=ax['upstream'])
        at = tcp_ask(self.tcp, f'after-{tag}'.encode())
        self.check(f'{tag}.tcp_stream_both_ways', at['backend'] == expect_tcp == bt['backend'] and at['echo_ok'], before=bt, after=at)

    def new_keys(self, tag, tcp_want, udp_want, n=6, base=6000):
        tb = [new_tcp_backend() for _ in range(n)]
        ub = []
        for i in range(n):
            s = udp_client(base + i)
            try:
                ub.append(udp_ask(s, U, b'new')['backend'])
            finally:
                s.close()
        self.check(f'{tag}.new_tcp_keys', tb == [tcp_want] * n, seen=tb)
        self.check(f'{tag}.new_udp_keys', ub == [udp_want] * n, seen=ub)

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
            after[p] = udp_ask(s, U, b'again')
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
    r.new_keys('a', 's1', 'b1', base=6100)
    os_before = listening(px.p.pid)
    u = update(r.binary, r.d, conf(r.sock, a=False), r.sock, 'b')
    os_after = listening(px.p.pid)
    r.check('a_to_b.same_listening_sockets_and_threads', os_before == os_after and len(os_before[0]) == 6,
            before=os_before, after=os_after)
    r.check('a_to_b.answer', u['rc'] == 0 and u['out'] == 'applied generation=2', **u)
    r.after_warm('a_to_b', before, bx, bt)
    r.new_keys('b', 's2', 'b2', base=6200)
    # A new key on the unrelated listener still reaches c1.
    s = udp_client(6300)
    nx = udp_ask(s, X, b'newx')
    s.close()
    r.check('a_to_b.unrelated_new_key', nx['backend'] == 'c1' and nx['echo_ok'])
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
        r.new_keys(f'rejected.{name}', 's1', 'b1', n=2, base=6400 + 10 * i)
    r.after_warm('rejected', before, bx, bt)
    u = update(r.binary, r.d, b, r.sock, 'b')
    r.check('rejected.then_valid_applies', u['rc'] == 0 and u['out'] == 'applied generation=2', **u)
    r.new_keys('rejected.then_b', 's2', 'b2', base=6600)
    r.check('rejected.logged', px.text().count('policy update: rejected generation=1') == len(bad))
    r.tcp_eofs('rejected')
    r.check('rejected.clean_stop', px.stop() == 0)


def case_health_delay(r):
    t1, t2 = CheckTarget(CHK1), CheckTarget(CHK2)
    t1.start()
    t2.start()
    px = start_a(r, health=True)
    time.sleep(1.2)  # both checked UP at least once
    r.new_keys('health_a', 's1', 'b1', n=3, base=6700)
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
    r.new_keys('health_delay.s1_down', 's2', 'b2', n=4, base=6800)
    t1.frozen.clear()
    end = time.monotonic() + 5
    while time.monotonic() < end and f'backend {H}:{S1} is UP' not in px.text()[i_down:]:
        time.sleep(0.05)
    r.check('health_delay.s1_up_again', f'backend {H}:{S1} is UP' in px.text()[i_down:])
    r.new_keys('health_delay.s1_up', 's2', 'b2', n=4, base=6900)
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


def run_case(binary, case):
    row = dict(case=case, kernel=platform.release(), machine=platform.machine(),
               boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
               netns=os.readlink('/proc/self/ns/net'), uid=os.getuid())
    try:
        require(os.getuid() != 0, 'not root')
        require(os.environ.get('ISOLATED_NET') == row['netns'], 'in the launcher netns')
        r = Run(binary)
        row['dir'] = str(r.d)
        dict(restart_counterexample=case_restart, identical=case_identical, a_to_b=case_a_to_b,
             rejected=case_rejected, health_delay=case_health_delay, socket_exists=case_socket_exists,
             cli_exclusive=case_cli_exclusive, unrelated_rr_state=case_unrelated_rr_state, hash_weights=case_hash_weights,
             memory_churn=case_memory_churn, client_bounded=case_client_bounded,
             socket_dir_untrusted=case_socket_dir_untrusted)[case](r)
        row['checks'] = r.checks
        row['failed'] = [k for k, v in r.checks.items() if not v['ok']]
        row['verdict'] = 'pass' if r.checks and not row['failed'] else 'fail'
        for log in sorted(r.d.glob('*.log')):
            row.setdefault('logs', {})[log.name] = log.read_text(errors='replace')[-3000:]
    except Precondition as e:
        row.update(verdict='error', error=f'precondition: {e}')
    except Exception as e:  # a crash is an error row, never a pass
        row.update(verdict='error', error=f'{type(e).__name__}: {e}')
    return row


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--bin')
    ap.add_argument('--case')
    ap.add_argument('--label', default='')
    ap.add_argument('--list', action='store_true')
    ap.add_argument('--summary', action='store_true')
    a = ap.parse_args()
    if a.list:
        print('\n'.join(CASES))
        return 0
    if a.summary:
        row = json.loads(sys.stdin.read())
        print(row['case'], row['verdict'], row.get('error', ''), ' '.join(row.get('failed', [])))
        return 0
    row = run_case(a.bin, a.case)
    row['label'] = a.label
    print(json.dumps(row, sort_keys=True))
    return 0 if row['verdict'] == 'pass' else 1


if __name__ == '__main__':
    sys.exit(main())
