#!/usr/bin/env python3
"""Process / Wire regression for #174 and #179: a duration or size outside
its field's range is refused by `-t`, by a start and by a live update.

Runs the real zl4 binary, unprivileged, alone in a fresh loopback-only
network namespace (`config_range.sh` sets that up), against independent
peers on `lo`. Every backend answers with its own name, so a client learns
which backend served it; a UDP backend also returns the source tuple it saw.

Each out-of-range value below is either a number times its unit past
2^64 - 1, or a number too large for the field. Without a range check that
arithmetic is illegal behaviour in Zig: a checked build stops, and what an
unchecked build reads is undefined. Which value it reads is therefore not
asserted; the checks are only the observable refusal or its absence.
Several are chosen so that the low bits of the result equal the running
value, so a build that kept those bits would answer `unchanged`.

Controls: the largest values that fit, and an explicit `weight=0`, which
the parser reads as weight 1 (its existing behaviour), are accepted and
serve; the successful live update uses the largest weight, 65535.

Cases (one JSON row each):
  check_and_start  every out-of-range file: `-t` and a start both exit 2
                   with the same `[error]` lines, which name the value, the
                   start never serves and no peer receives anything; then
                   the largest values that fit and an explicit weight=0
                   pass `-t`, and a start with them serves every tagged
                   exchange at the intended backend (the weight=0 server
                   among them, so it is assignable) and stops 0.
  update_refused   a serving proxy on policy A, warm UDP clients and a TCP
                   stream. Every out-of-range update is answered
                   `rejected generation=1 ... does not parse` with exit 1;
                   after each, /metrics still says generation 1 and new keys
                   still reach A. Then an identical update is `unchanged
                   generation=1`, as is A with an explicit weight=0 on its
                   assignable servers (read as 1, the running weight); warm
                   tuples and the stream are kept. Then a valid A->B update
                   with weight=65535 on B is `applied generation=2` and new
                   keys reach B, with the warm flows still pinned.

Prints one JSON row with --case. Verdict pass only if every check passed;
a failed precondition or a crash is an error row, never a pass.
"""
import argparse
import hashlib
import json
import os
import re
import signal
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time
from pathlib import Path

H = '127.0.0.1'
T, U, STATS = 7111, 7211, 7911  # VIPs: TCP, UDP; stats
S1, S2, B1, B2 = 9111, 9112, 9211, 9212
CASES = ('check_and_start', 'update_refused')

# (what it exercises, global lines, TCP listener lines, UDP listener lines,
#  the value the refusal must name). `_over_u32`: 2^32 or more for a u32
#  field; `_overflow`: the number times its unit exceeds 2^64 - 1.
BAD = {
    'tick_over_u32': ('tick 4294967296ms\n', '', '', '4294967296ms'),
    'drain_over_u32': ('drain_timeout 4294968296ms\n', '', '', '4294968296ms'),
    'drain_seconds_overflow': ('drain_timeout 2305843009213693953s\n', '', '', '2305843009213693953s'),
    'drain_hours_overflow': ('drain_timeout 18446744073709551615h\n', '', '', '18446744073709551615h'),
    'connect_over_u32': ('', '  connect_timeout 4294969296ms\n', '', '4294969296ms'),
    'defer_accept_over_u32': ('', '  defer_accept 4294967296s\n', '', '4294967296s'),
    'idle_over_u32': ('', '', '  idle_timeout 4295027296ms\n', '4295027296ms'),
    'health_interval_over_u32': ('', '  health_interval 4294967296ms\n', '', '4294967296ms'),
    'health_timeout_over_u32': ('', '  health_timeout 4294967296ms\n', '', '4294967296ms'),
    'max_conns_overflow': ('max_conns 18014398509481984k\n', '', '', '18014398509481984k'),
    'recv_high_overflow': ('', '', '  recv_high 18014398509481984k\n', '18014398509481984k'),
    'weight_overflow': ('', '', 'weight', '18014398509481984k'),  # policy B, see bad_conf
}
OVERFLOW_WEIGHT = '18014398509481984k'  # 2^54 * 1024 = 2^64, one past the largest u64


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


def udp_ask(sock, payload, timeout=2.0):
    sock.settimeout(timeout)
    sock.sendto(payload, (H, U))
    d, src = sock.recvfrom(65536)
    name, tup, body = d.split(b'|', 2)
    return dict(backend=name.decode(), upstream=tup.decode(), echo_ok=body == payload, reply_from=f'{src[0]}:{src[1]}')


def udp_client(cport):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((H, cport))
    return s


def tcp_ask(c, payload, timeout=2.0):
    c.settimeout(timeout)
    c.sendall(payload)
    buf, end = b'', time.monotonic() + timeout
    while time.monotonic() < end:
        d = c.recv(65536)
        if not d:
            break
        buf += d
        if b':' in buf and len(buf.split(b':', 1)[1]) >= len(payload):
            break
    name, _, body = buf.partition(b':')
    return dict(backend=name.decode(), echo_ok=body == payload)


def new_keys(n, base):
    """n new TCP connections and n new UDP clients (fresh source ports):
    the backend each reached, or the error it met."""
    tcp, udp = [], []
    for i in range(n):
        try:
            with socket.create_connection((H, T), 2) as c:
                r = tcp_ask(c, f'new{i}'.encode())
                tcp.append(r['backend'] if r['echo_ok'] else f"bad echo from {r['backend']}")
        except OSError as e:
            tcp.append(repr(e))
        s = udp_client(base + i)
        try:
            r = udp_ask(s, f'new{i}'.encode())
            ok = r['echo_ok'] and r['reply_from'] == f'{H}:{U}'
            udp.append(r['backend'] if ok else f"bad reply {r}")
        except OSError as e:
            udp.append(repr(e))
        finally:
            s.close()
    return tcp, udp


# --- proxy ------------------------------------------------------------------

def conf(sock=None, a=True, glob='', tcp_extra='', udp_extra='', weight='', stats=False):
    """Policy A (s1, b1 take new work; s2, b2 assign=off) or B (swapped).
    `weight`, when given, is written on each assignable server."""
    off = ' assign=off'
    w = f' weight={weight}' if weight else ''
    head = ('workers 2\naffinity off\nmax_conns 1024\nbuffers 256\nbuffer_size 4096\nsq_entries 256\n'
            'drain_timeout 1s\n' + glob)
    if sock:
        head += f'policy_socket {sock}\n'
    if stats:
        head += f'stats {H}:{STATS}\n'
    return (head +
            f'listen tcp {H}:{T} {{\n  balance round_robin\n{tcp_extra}'
            f'  server {H}:{S1}{w if a else off}\n  server {H}:{S2}{off if a else w}\n}}\n'
            f'listen udp {H}:{U} {{\n  balance round_robin\n  idle_timeout 60s\n{udp_extra}'
            f'  server {H}:{B1}{w if a else off}\n  server {H}:{B2}{off if a else w}\n}}\n')


def bad_conf(name, sock=None, stats=False):
    """Policy A with one out-of-range value; `weight_overflow` is policy B
    with the out-of-range weight on its assignable servers."""
    glob, tcp, udp, _ = BAD[name]
    if name == 'weight_overflow':
        return conf(sock, a=False, weight=OVERFLOW_WEIGHT, stats=stats)
    return conf(sock, glob=glob, tcp_extra=tcp, udp_extra=udp, stats=stats)


def served(text):
    return re.search(r'^\[info \] serving: ', text, re.M) is not None


def errors(text):
    return [l for l in text.splitlines() if l.startswith('[error]')]


class Proxy:
    def __init__(self, binary, d, text, tag):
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
            self.p.wait()
            rc = 'killed'
        self.lf.close()
        return rc


def check_only(binary, d, text, tag):
    f = d / f'check-{tag}.conf'
    f.write_text(text)
    r = sp.run([binary, '-t', '-c', str(f)], capture_output=True, timeout=20)
    return r.returncode, (r.stdout + r.stderr).decode(errors='replace')


def update(binary, d, text, sock, tag):
    f = d / f'update-{tag}.conf'
    f.write_text(text)
    r = sp.run([binary, '-c', str(f), '--update', sock], capture_output=True, timeout=20)
    return dict(rc=r.returncode, out=r.stdout.decode(errors='replace').strip(), err=r.stderr.decode(errors='replace').strip()[-300:])


def metrics():
    with socket.create_connection((H, STATS), 2) as c:
        c.settimeout(3)
        c.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
        buf = b''
        while True:
            d = c.recv(65536)
            if not d:
                break
            buf += d
    out = {}
    for line in buf.decode(errors='replace').split('\r\n\r\n', 1)[-1].splitlines():
        if line and not line.startswith('#'):
            k, _, v = line.rpartition(' ')
            out[k] = v
    return {k: v for k, v in out.items() if k.startswith('zl4_policy')}


# --- cases ------------------------------------------------------------------

class Run:
    def __init__(self, binary):
        self.binary = binary
        self.d = Path(tempfile.mkdtemp(prefix='zrange-'))
        self.sock = str(self.d / 'zl4.policy')
        self.checks = {}
        self.peers = dict(s1=TcpBackend('s1', S1), s2=TcpBackend('s2', S2),
                          b1=UdpBackend('b1', B1), b2=UdpBackend('b2', B2))
        for p in self.peers.values():
            p.start()

    def check(self, name, ok, **seen):
        self.checks[name] = dict(ok=bool(ok), **seen)

    def received(self):
        return {k: (p.accepted if isinstance(p, TcpBackend) else p.seen) for k, p in self.peers.items()}


def case_check_and_start(r):
    for i, name in enumerate(BAD):
        value = BAD[name][3]
        text = bad_conf(name)
        t_rc, t_out = check_only(r.binary, r.d, text, name)
        before = r.received()
        px = Proxy(r.binary, r.d, text, f'start-{name}')
        px.wait_serving()  # returns at exit, at the serving receipt or after 10 s
        # A start that is still running is tried, then asked to stop.
        tcp, udp = new_keys(1, 6000 + 10 * i) if px.p.poll() is None else ([], [])
        s_rc = px.stop()
        s_out = px.text()
        r.check(f'{name}.check_refused', t_rc == 2 and 'configuration OK' not in t_out and value in t_out,
                rc=t_rc, out=t_out[-400:])
        r.check(f'{name}.start_refused', s_rc == 2 and not served(s_out) and value in s_out,
                rc=s_rc, out=s_out[-400:], tcp=tcp, udp=udp)
        r.check(f'{name}.same_words', errors(t_out) == errors(s_out) and len(errors(t_out)) > 0,
                check=errors(t_out), start=errors(s_out))
        r.check(f'{name}.no_peer_reached', r.received() == before, before=before, after=r.received())
    # Controls: the largest values that fit, everywhere the refusals were,
    # weight=65535 on s1 and an explicit weight=0 on b1, the UDP listener's
    # only assignable server: read as 1 it serves; read as unassignable the
    # plan would refuse the file. `-t` checks all of them; the start leaves
    # out the ones that would stall it (a 49-day tick or drain).
    serve_tcp = '  connect_timeout 4294967295ms\n  defer_accept 4294967295s\n'
    serve_udp = '  idle_timeout 4294967295ms\n  recv_high 4194303k\n'
    every = conf(glob='tick 4294967295ms\ndrain_timeout 4294967295ms\nmax_conns 4194303k\n',
                 tcp_extra=serve_tcp + '  health_interval 4294967295ms\n  health_timeout 4294967295ms\n  health off\n',
                 udp_extra=serve_udp)
    every = every.replace(f'{H}:{S1}\n', f'{H}:{S1} weight=65535\n').replace(f'{H}:{B1}\n', f'{H}:{B1} weight=0\n')
    require('weight=65535' in every and 'weight=0' in every, 'control weights written')
    t_rc, t_out = check_only(r.binary, r.d, every, 'fit')
    r.check('fit.check_ok', t_rc == 0 and 'configuration OK' in t_out, rc=t_rc, out=t_out[-400:])
    fit = conf(tcp_extra=serve_tcp, udp_extra=serve_udp)
    fit = fit.replace(f'{H}:{S1}\n', f'{H}:{S1} weight=65535\n').replace(f'{H}:{B1}\n', f'{H}:{B1} weight=0\n')
    require('weight=65535' in fit and 'weight=0' in fit, 'control weights written')
    t_rc, t_out = check_only(r.binary, r.d, fit, 'fit-start')
    r.check('fit.start_file_check_ok', t_rc == 0 and 'configuration OK' in t_out, rc=t_rc, out=t_out[-400:])
    px = Proxy(r.binary, r.d, fit, 'start-fit')
    require(px.wait_serving(), 'the largest values that fit serve: ' + px.text()[-600:])
    tcp, udp = new_keys(4, 6500)
    r.check('fit.routes', tcp == ['s1'] * 4 and udp == ['b1'] * 4, tcp=tcp, udp=udp, file=fit)
    rc = px.stop()
    r.check('fit.clean_stop', rc == 0, rc=rc)


def case_update_refused(r):
    px = Proxy(r.binary, r.d, conf(r.sock, stats=True), 'a')
    require(px.wait_serving(), 'proxy with policy A serves: ' + px.text()[-600:])
    warm = {p: udp_client(p) for p in (5001, 5002, 5003)}
    w0 = {p: udp_ask(s, f'warm{p}'.encode()) for p, s in warm.items()}
    require(all(v['backend'] == 'b1' and v['echo_ok'] for v in w0.values()), f'warm UDP clients on A: {w0}')
    stream = socket.create_connection((H, T), 2)
    t0 = tcp_ask(stream, b'first')
    require(t0 == dict(backend='s1', echo_ok=True), f'TCP stream on A: {t0}')
    m0 = metrics()
    require(m0.get('zl4_policy_generation') == '1', f'generation 1 at start: {m0}')
    u = update(r.binary, r.d, conf(r.sock, stats=True), r.sock, 'same-before')
    r.check('control.identical_before', u['rc'] == 0 and u['out'] == 'unchanged generation=1', **u)

    for i, name in enumerate(BAD):
        u = update(r.binary, r.d, bad_conf(name, r.sock, stats=True), r.sock, name)
        r.check(f'{name}.answer', u['rc'] == 1 and u['out'].startswith('rejected generation=1 reason=the update does not parse'), **u)
        alive = px.p.poll() is None
        r.check(f'{name}.serving_kept', alive, rc=px.p.poll())
        require(alive, f'the proxy survives the {name} update: ' + px.text()[-600:])
        m = metrics()
        r.check(f'{name}.generation_kept', m.get('zl4_policy_generation') == '1', metrics=m)
        tcp, udp = new_keys(3, 6000 + 10 * i)
        r.check(f'{name}.new_keys_on_a', tcp == ['s1'] * 3 and udp == ['b1'] * 3, tcp=tcp, udp=udp)

    w1 = {p: udp_ask(s, f'again{p}'.encode()) for p, s in warm.items()}
    r.check('refused.warm_udp_kept', all(w1[p]['upstream'] == w0[p]['upstream'] and w1[p]['backend'] == 'b1'
                                         and w1[p]['echo_ok'] for p in w1),
            before={p: v['upstream'] for p, v in w0.items()}, after={p: v['upstream'] for p, v in w1.items()})
    t1 = tcp_ask(stream, b'after-refusals')
    r.check('refused.tcp_stream_kept', t1 == dict(backend='s1', echo_ok=True), got=t1)
    u = update(r.binary, r.d, conf(r.sock, stats=True), r.sock, 'same-after')
    r.check('control.identical_after', u['rc'] == 0 and u['out'] == 'unchanged generation=1', **u)
    # An explicit weight=0 is read as 1, the weight A runs with.
    u = update(r.binary, r.d, conf(r.sock, weight='0', stats=True), r.sock, 'zero-weight')
    r.check('control.zero_weight_unchanged', u['rc'] == 0 and u['out'] == 'unchanged generation=1', **u)
    tcp, udp = new_keys(3, 6700)
    r.check('control.zero_weight_new_keys_on_a', tcp == ['s1'] * 3 and udp == ['b1'] * 3, tcp=tcp, udp=udp)
    m = metrics()
    r.check('refused.counted', m.get('zl4_policy_generation') == '1' and m.get('zl4_policy_updates{outcome="rejected"}') == str(len(BAD))
            and m.get('zl4_policy_updates{outcome="applied"}') == '0' and m.get('zl4_policy_updates{outcome="unchanged"}') == '3', metrics=m)

    # The successful control: a valid A -> B, with the largest weight.
    u = update(r.binary, r.d, conf(r.sock, a=False, weight='65535', stats=True), r.sock, 'b')
    r.check('control.a_to_b_applied', u['rc'] == 0 and u['out'] == 'applied generation=2', **u)
    m = metrics()
    r.check('control.generation_2', m.get('zl4_policy_generation') == '2', metrics=m)
    tcp, udp = new_keys(4, 6800)
    r.check('control.new_keys_on_b', tcp == ['s2'] * 4 and udp == ['b2'] * 4, tcp=tcp, udp=udp)
    w2 = {p: udp_ask(s, f'pinned{p}'.encode()) for p, s in warm.items()}
    r.check('control.warm_udp_pinned', all(w2[p]['upstream'] == w0[p]['upstream'] and w2[p]['backend'] == 'b1'
                                           and w2[p]['echo_ok'] for p in w2),
            after={p: [v['backend'], v['upstream']] for p, v in w2.items()})
    t2 = tcp_ask(stream, b'after-b')
    r.check('control.tcp_stream_pinned', t2 == dict(backend='s1', echo_ok=True), got=t2)
    stream.shutdown(socket.SHUT_WR)
    stream.settimeout(3)
    try:
        rest = stream.recv(100)
    except OSError as e:
        rest = repr(e)
    r.check('control.tcp_both_eofs', rest == b'', got=repr(rest))
    stream.close()
    r.check('logged', px.text().count('policy update: rejected generation=1') == len(BAD)
            and 'policy update: applied generation=2' in px.text())
    rc = px.stop()
    r.check('clean_stop', rc == 0, rc=rc)


def run_case(binary, case):
    exe = Path(binary).resolve(strict=True)
    version = sp.run([exe, '-V'], capture_output=True, timeout=10).stdout.decode(errors='replace').strip()
    row = dict(case=case, kernel=os.uname().release, machine=os.uname().machine, binary_version=version,
               binary_sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),
               driver_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
               boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
               netns=os.readlink('/proc/self/ns/net'), uid=os.getuid())
    try:
        require(os.getuid() != 0, 'not root')
        require(os.environ.get('ISOLATED_NET') == row['netns'], 'in the launcher netns')
        require([n for _, n in socket.if_nameindex()] == ['lo'], 'loopback-only namespace')
        r = Run(exe)
        row['dir'] = str(r.d)
        dict(check_and_start=case_check_and_start, update_refused=case_update_refused)[case](r)
        row['checks'] = r.checks
        row['failed'] = [k for k, v in r.checks.items() if not v['ok']]
        row['verdict'] = 'pass' if r.checks and not row['failed'] else 'fail'
        for log in sorted(r.d.glob('*.log')):
            row.setdefault('logs', {})[log.name] = log.read_text(errors='replace')[-2000:]
    except Precondition as e:
        row.update(verdict='error', error=f'precondition: {e}')
    except Exception as e:  # a crash is an error row, never a pass
        row.update(verdict='error', error=f'{type(e).__name__}: {e}')
    return row


def validate(raw, case, label, rc):
    """The runner's judgement of one invocation: exactly one JSON row for
    `case`, and a pass only with driver status 0."""
    rc, lines = int(rc), raw.splitlines()

    def bad(why):
        return dict(case=case, label=label, verdict='error', error=why, driver_rc=rc, lines=len(lines))
    if len(lines) != 1:
        return bad(f'{len(lines)} output lines, want exactly 1 row (watchdog, crash or extra output)')
    try:
        r = json.loads(lines[0])
    except ValueError:
        return bad('invalid JSON row')
    if not isinstance(r, dict) or r.get('case') != case or r.get('verdict') not in ('pass', 'fail', 'error'):
        return bad('the row is not this case, or has no verdict')
    if (r['verdict'] == 'pass') != (rc == 0):
        r.update(verdict='error', error=f"driver status {rc} contradicts verdict {r['verdict']}")
    r['driver_rc'] = rc
    return r


def main():
    if sys.argv[1:2] == ['--validate']:
        print(json.dumps(validate(sys.stdin.read(), *sys.argv[2:5]), sort_keys=True))
        return 0
    ap = argparse.ArgumentParser()
    ap.add_argument('--bin')
    ap.add_argument('--case', choices=CASES)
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
