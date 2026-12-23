"""Process / Wire acceptance for #181: declared service cells and resource receipts.

One case per invocation, in a fresh network namespace (loopback only except
for a local dummy link in cells_scopes), as a non-root user without
capabilities (see cell_wire.sh). Each case prints one
JSON row: the identity of the binary and booted kernel, what the peers
observed, what the OS observed (bind syscalls under strace, /proc) and the
verdict. A failed precondition or a driver error is an error row, never a pass.

Contract (#181):
- serve: `-t` exits 0; `-t` and the launch log both name each endpoint's
  effective cell (`cell=<name>`), the stats endpoint reports the same mapping
  (`zl4_listener_cell`), every tagged exchange reaches exactly its intended
  backend with an exact echo, and SIGTERM ends the proxy 0. A configuration
  without `cell` directives is one implicit cell `default`, best effort,
  `overload refuse_new`, `recovery pinned`.
- refuse: `-t` and launch exit with the same nonzero status and the same
  `[error]` lines; the lines carry the case's reason; no AF_INET/AF_INET6
  bind() and no backend receipt.
- objectives: a deadline with an unknown link rate is reported `unverified`,
  with an operator-declared link rate `declared`; neither is a guarantee.
- receipts: requested, estimated and acquired resources are reported
  separately. The acquired figures agree with /proc and the namespace's
  sysctl, and the number of relays the peers actually observe held at once
  agrees with the acquired bound, not with the requested `max_conns`.
"""
import argparse
import json
import os
import re
import resource
import socket
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import plan_wire as pw  # noqa: E402  (shared peers and process harness)

L4 = pw.L4
P = 21000
A, B, S = pw.A, pw.B, pw.S
STATS = 21900
HEAD = 'max_conns 256\nbuffers 256\nbuffer_size 4096\nsq_entries 256\ndrain_timeout 500ms\n'


def block(proto, addr, servers, lines=()):
    body = ''.join(f'  {x}\n' for x in lines) + ''.join(f'  server {s}\n' for s in servers)
    return f'listen {proto} {addr} {{\n{body}}}\n'


def cell(name, *lines):
    return f'cell {name} {{\n' + ''.join(f'  {x}\n' for x in lines) + '}\n'


a, b, s = f'{L4}:{A}', f'{L4}:{B}', f'{L4}:{S}'


class HoldBackend:
    """TCP backend that echoes one tagged line and keeps the connection open."""

    def __init__(self, port):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((L4, port))
        self.sock.listen(1024)
        self.sock.settimeout(0.05)
        self.held, self.tags = [], []
        self.lock = threading.Lock()
        self.stop = False
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while not self.stop:
            try:
                c, _ = self.sock.accept()
            except (TimeoutError, socket.timeout):
                continue
            except OSError:
                return
            c.settimeout(2)
            try:
                data = b''
                while not data.endswith(b'\n'):
                    got = c.recv(256)
                    if not got:
                        break
                    data += got
                if data:
                    tag = data.strip().decode()
                    c.sendall(f'H:{tag}\n'.encode())
                    with self.lock:
                        self.tags.append(tag)
            except OSError:
                pass
            with self.lock:
                self.held.append(c)


def hold_until_refused(port, prefix, limit, timeout=0.6):
    """Open relays one at a time, each held open after its exact echo, until
    one is not served. Returns (served, held client sockets, first failure)."""
    clients, served, failure = [], 0, None
    for k in range(limit):
        tag = f'{prefix}-{k}'
        try:
            c = socket.create_connection((L4, port), timeout=timeout)
            c.settimeout(timeout)
            c.sendall(f'{tag}\n'.encode())
            data = b''
            while not data.endswith(b'\n'):
                got = c.recv(256)
                if not got:
                    break
                data += got
            clients.append(c)
            if data.strip().decode() != f'H:{tag}':
                failure = dict(at=k, reply=data.decode(errors='replace'))
                break
            served += 1
        except OSError as e:
            failure = dict(at=k, error=type(e).__name__)
            break
    return served, clients, failure


def listen_sockets(port):
    """LISTEN sockets on `port` in this namespace, from /proc (IPv4 and IPv6)."""
    n = 0
    for f in ('/proc/net/tcp', '/proc/net/tcp6'):
        try:
            rows = Path(f).read_text().splitlines()[1:]
        except OSError:
            continue
        for r in rows:
            cols = r.split()
            if cols[3] == '0A' and int(cols[1].rsplit(':', 1)[1], 16) == port:
                n += 1
    return n


def fields(text, prefix):
    """key=value tokens of the first log line containing `prefix`."""
    for line in text.splitlines():
        if prefix in line:
            return dict(re.findall(r'(\w+)=([^\s,;]+)', line.split(prefix, 1)[1])), line
    return {}, None


def listener_cells(text):
    """{(proto, addr): cell} from the `listen <proto> <addr> ... cell=<name>` lines."""
    out = {}
    for m in re.finditer(r'\[info *\] listen (tcp|udp) (\S+)\s.*\bcell=(\S+)', text):
        out[(m.group(1), m.group(2))] = m.group(3)
    return out


def cell_lines(text, name):
    return [ln for ln in text.splitlines() if re.search(rf'\bcell {re.escape(name)}\b', ln)]


def scrape(port):
    try:
        with urllib.request.urlopen(f'http://{L4}:{port}/metrics', timeout=2) as r:
            return r.read().decode()
    except OSError:
        return ''


def metric_cells(body):
    out = {}
    for m in re.finditer(r'zl4_listener_cell\{proto="(\w+)",listener="([^"]+)",cell="([^"]+)"\} 1', body):
        out[(m.group(1), m.group(2))] = m.group(3)
    return out


def final_counter(text, name):
    m = re.findall(rf'\b{re.escape(name)} (\d+)', text)
    return int(m[-1]) if m else None


class Proxy(pw.Proxy):
    def __init__(self, exe, root, conf, nofile=None, deny_fd_count=False):
        super().__init__(exe, root, conf)
        self.nofile = nofile
        self.deny_fd_count = deny_fd_count

    def launch(self):
        if self.nofile is None:
            return super().launch()
        # pw.Proxy.launch with the proxy (and the strace in front of it)
        # under RLIMIT_NOFILE soft = hard = `nofile`, set in the child only.
        # The proxy is identified and held by pw.Proxy's pidfd (#174), so
        # /proc/<pid> reads and every signal reach the proxy, never one of
        # strace's probe children or a reused pid.
        limit = self.nofile
        fault = ['-e', 'inject=getdents64:error=EACCES'] if self.deny_fd_count else []
        return super().launch(trace='bind,getdents64', strace_args=fault,
                              preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (limit, limit)))


# ---------------------------------------------------------------------------
# cases
# ---------------------------------------------------------------------------

def cells_conf():
    return ('workers 2\naffinity off\n' + HEAD + f'stats {L4}:{STATS}\n' +
            cell('dns_a', 'protect data') +
            cell('dns_b', 'protect data', 'max_flows 64') +
            cell('app', 'protect data', 'protect control') +
            block('udp', f'{L4}:{P}', [a], ['cell dns_a']) +
            block('udp', f'{L4}:{P + 1}', [b], ['cell dns_b']) +
            block('tcp', f'{L4}:{P + 2}', [s], ['cell app']) +
            block('udp', f'{L4}:{P + 2}', [s], ['cell app']) +
            block('tcp', f'{L4}:{P + 3}', [a]))


CELLS_PROBES = [('udp', L4, P, 'A', 'dns_a'), ('udp', L4, P + 1, 'B', 'dns_b'),
                ('tcp', L4, P + 2, 'S', 'app'), ('udp', L4, P + 2, 'S', 'app'),
                ('tcp', L4, P + 3, 'A', 'default')]

DEFAULT_PROBES = [('tcp', L4, P, 'A', 'default'), ('udp', L4, P, 'B', 'default')]


def default_conf():
    # An existing configuration: no `cell` anywhere.
    return 'workers 2\naffinity off\n' + HEAD + f'stats {L4}:{STATS}\n' + \
        block('tcp', f'{L4}:{P}', [a]) + block('udp', f'{L4}:{P}', [b])


def peers(probes):
    made = {}
    for proto, _, _, want, _ in probes:
        port = {'A': A, 'B': B, 'S': S}[want]
        if (proto, port) not in made:
            made[(proto, port)] = (pw.UdpBackend if proto == 'udp' else pw.TcpBackend)(want, port)
    return made


def run_serve(exe, root, name, text, probes, extra_checks=None):
    made = peers(probes)
    px = Proxy(exe, root, text)
    t_rc, t_out = px.check()
    px.launch()
    up = pw.ready([p[:3] for p in probes])
    wrong, missing = [], []
    for k in range(16):
        for proto, host, port, want, _ in probes:
            tag = f'{name}-{proto}-{port}-{k}'
            reply, _ = pw.exchange(proto, host, port, tag)
            if reply is None:
                missing.append(tag)
            elif reply != f'{want}:{tag}':
                wrong.append((tag, reply))
    body = scrape(STATS)
    listens = {p[2]: listen_sockets(p[2]) for p in probes if p[0] == 'tcp'}
    rc = px.stop()
    l_out = px.text()
    measured = {f'{p}:{bk.name}': [t for t in bk.tags() if not t.startswith('warm-')] for (p, _), bk in made.items()}
    expected = {}
    for proto, host, port, want, _ in probes:
        expected.setdefault(f'{proto}:{want}', set()).update(f'{name}-{proto}-{port}-{k}' for k in range(16))
    backend_ok = all(set(measured.get(k, [])) == v for k, v in expected.items()) and all(
        len(v) == len(set(v)) for v in measured.values())
    want_cells = {(proto, f'{host}:{port}'): c for proto, host, port, _, c in probes}
    t_cells, l_cells, m_cells = listener_cells(t_out), listener_cells(l_out), metric_cells(body)
    acq, acq_line = fields(l_out, 'resources acquired:')
    checks = dict(
        check_ok=t_rc == 0, became_ready=up, all_answered=not missing, right_backend=not wrong,
        backend_receipts=backend_ok, clean_exit=rc == 0,
        check_reports_cells=all(t_cells.get(k) == v for k, v in want_cells.items()),
        launch_reports_cells=all(l_cells.get(k) == v for k, v in want_cells.items()),
        metrics_report_cells=m_cells == want_cells,
        contention_reported=any(re.match(r'\[info *\] contention:', ln) and 'not enforced' in ln for ln in l_out.splitlines()),
        # One LISTEN socket per running worker on each TCP endpoint: an
        # independent count of the workers the receipt says it acquired.
        acquired_workers_match_os=bool(acq) and all(
            n == int(acq.get('workers', '0/0').split('/')[0]) for n in listens.values()),
    )
    for key, (cellname, needles) in (extra_checks or {}).items():
        lines = cell_lines(t_out, cellname)
        llines = cell_lines(l_out, cellname)
        checks[key] = all(any(n in ln for ln in lines) for n in needles) and \
            all(any(n in ln for ln in llines) for n in needles)
    return dict(kind='serve', check_rc=t_rc, launch_rc=rc, missing=len(missing), wrong=wrong[:4],
                cells_check=sorted(f'{p} {a_}={c}' for (p, a_), c in t_cells.items()),
                cells_launch=sorted(f'{p} {a_}={c}' for (p, a_), c in l_cells.items()),
                cells_metrics=sorted(f'{p} {a_}={c}' for (p, a_), c in m_cells.items()),
                listen_sockets=listens, acquired=acq_line,
                backend={k: len(v) for k, v in measured.items()},
                cell_report=[ln for ln in t_out.splitlines() if ' cell ' in ln or 'contention' in ln or 'resources' in ln][:24],
                errors=pw.errors(l_out), checks=checks), checks


def run_listener_identity(exe, root, addresses, labels):
    # Identical cell, protocol and host. Compare lists, not dicts: a duplicate
    # sample makes an invalid scrape even if both say the same thing.
    conf = ('workers 1\naffinity off\n' + HEAD + f'stats {L4}:{STATS}\n' +
            ''.join(block('tcp', addr, [a], ['health on']) for addr in addresses))
    px = Proxy(exe, root, conf)
    t_rc, t_out = px.check()
    px.launch()
    end = time.monotonic() + 2
    body = ''
    while not body and px.p.poll() is None and time.monotonic() < end:
        body = scrape(STATS)
        if not body:
            time.sleep(0.02)
    rc = px.stop()
    log = px.text()
    binds = pw.inet_binds(px.trace.read_text())
    metric = r'zl4_listener_cell\{proto="tcp",listener="([^"]+)",cell="default"\} 1'
    plan = r'\[info *\] listen tcp (\S+) .*cell=default'
    reports = dict(plan=re.findall(plan, t_out), startup=re.findall(plan, log),
                   scrape=re.findall(metric, body), shutdown=re.findall(metric, log))
    health = re.findall(r'zl4_listener_fail_open\{listener="tcp/([^"]+)"\}', body)
    checks = dict(valid=t_rc == 0, clean_exit=rc == 0, stats_ready=bool(body),
                  health=sorted(health) == sorted(labels),
                  bound=sum(ln.endswith('= 0') for ln in binds) >= len(addresses) + 1)
    checks.update({k: sorted(v) == sorted(labels) for k, v in reports.items()})
    return dict(kind='identity', reports=reports, health=health, expected=labels, binds=binds,
                errors=pw.errors(log), checks=checks), checks


def run_scopes(exe, root):
    scopes = [socket.if_nametoindex(dev) for dev in ('lo', 'scope2')]
    return run_listener_identity(exe, root, [f'[fe80::abcd%{i}]:{P}' for i in scopes],
                                 [f'[fe80:0:0:0:0:0:0:abcd%{i}]:{P}' for i in scopes])


def run_cells_capacity(exe, root, health):
    """Exercise full scrape cardinality without allocating 262144 sockets.

    The current startup contract can serve with fewer workers than planned;
    RLIMIT_NOFILE bounds the actual start, not the configured series count.
    """
    cname = 'c' * 64
    addresses = [f'{L4}:{P + i}' for i in range(256)]
    conf = ('workers 1024\naffinity off\n' + HEAD + f'stats {L4}:{STATS}\n' + cell(cname) +
            ''.join(block('tcp', addr, [a], [f'cell {cname}'] + (['health on'] if health and i == 0 else []))
                    for i, addr in enumerate(addresses)))
    px = Proxy(exe, root, conf, nofile=640)
    t_rc, _ = px.check()
    px.launch()
    end = time.monotonic() + 5
    body = ''
    while not body and px.p.poll() is None and time.monotonic() < end:
        body = scrape(STATS)
        if not body:
            time.sleep(0.02)
    listeners = listen_sockets(P)
    rc = px.stop()
    log = px.text()
    acq, line = fields(log, 'resources acquired:')
    samples = [ln for ln in body.splitlines() if ln.startswith('zl4_listener_cell{')]
    workers = re.findall(r'^zl4_worker_conns_active\{worker="(\d+)"\} \d+$', body, re.M)
    checks = dict(valid=t_rc == 0, clean_exit=rc == 0, stats_ready=bool(body),
                  bounded_start=listeners == 1 and acq.get('workers') == '1/1024',
                  cells=len(samples) == 256 and metric_cells(body) == {('tcp', addr): cname for addr in addresses},
                  health=(f'zl4_listener_fail_open{{listener="tcp/{addresses[0]}"}} ' in body) == health,
                  all_worker_series=sorted(map(int, workers)) == list(range(1024)))
    return dict(kind='capacity', acquired=line, os_listeners=listeners, bytes=len(body),
                cells=len(samples), workers=len(workers), last_line=body.splitlines()[-1:],
                errors=pw.errors(log)[:3], checks=checks), checks


def run_refuse(exe, root, name, text, needles, probes):
    # Every refused configuration names server A; record both transports.
    made = {('udp', A): pw.UdpBackend('A', A), ('tcp', A): pw.TcpBackend('A', A)}
    px = Proxy(exe, root, text)
    t_rc, t_out = px.check()
    p = px.launch()
    answered, n = [], 0
    end = time.monotonic() + 1.0
    while time.monotonic() < end:
        for proto, port in probes:
            reply, _ = pw.exchange(proto, L4, port, f'{name}-{n}', timeout=0.1)
            n += 1
            if reply:
                answered.append(reply)
        if p.poll() is not None and time.monotonic() > end - 0.8:
            break
        time.sleep(0.01)
    alive = p.poll() is None
    rc = px.stop()
    trace = px.trace.read_text() if px.trace.exists() else ''
    l_out = px.text()
    t_err, l_err = pw.errors(t_out), pw.errors(l_out)
    reasons = [ln for ln in t_err if not ln.startswith('[error] configuration error')]
    got = {f'{k[0]}:{k[1]}': len(v.tags()) for k, v in made.items()}
    checks = dict(
        check_refused=t_rc != 0, same_status=rc == t_rc, exited_by_itself=not alive,
        same_error_lines=bool(t_err) and t_err == l_err,
        names_reason=bool(reasons) and all(any(x in ln for ln in reasons) for x in needles),
        no_inet_bind=not pw.inet_binds(trace), no_client_answered=not answered,
        no_backend_receipt=not any(got.values()),
    )
    return dict(kind='refuse', check_rc=t_rc, launch_rc=rc, check_errors=t_err, launch_errors=l_err,
                needles=needles, inet_binds=pw.inet_binds(trace), answered=len(answered), backend=got,
                checks=checks), checks


def one(proto, *lines, port=P, servers=(a,)):
    return block(proto, f'{L4}:{port}', servers, lines)


BASE = 'workers 2\naffinity off\n' + HEAD
REFUSE = {
    'undefined_cell': (BASE + one('udp', 'cell nope'), ['cell nope', 'not declared']),
    'two_cells': (BASE + cell('alpha') + cell('beta') + one('udp', 'cell alpha', 'cell beta'),
                  ['alpha', 'beta', 'one cell']),
    'dup_cell': (BASE + cell('alpha') + cell('alpha', 'max_flows 8') + one('udp', 'cell alpha'),
                 ['cell alpha', 'declared twice']),
    'empty_cell': (BASE + cell('alpha') + cell('idle') + one('udp', 'cell alpha'), ['cell idle', 'no listener']),
    'reserved_default': (BASE + cell('default') + one('udp', 'cell default'), ['default', 'implicit']),
    'min_over_max': (BASE + cell('alpha', 'min_flows 100', 'max_flows 10') + one('udp', 'cell alpha'),
                     ['cell alpha', 'min_flows 100', 'max_flows 10']),
    'minima_over_capacity': (BASE + cell('alpha', 'min_flows 200') + cell('beta', 'min_flows 200') +
                             one('udp', 'cell alpha') + one('tcp', 'cell beta', port=P + 1),
                             ['400', 'max_conns 256']),
    'guarantee_enforced': (BASE + cell('alpha', 'guarantee enforced', 'min_flows 8') + one('udp', 'cell alpha'),
                           ['cell alpha', 'guarantee enforced', 'not supported']),
    'overload_unapproved': (BASE + cell('alpha', 'overload shed') + one('udp', 'cell alpha'),
                            ['cell alpha', 'overload shed', 'not supported']),
    'implicit_shed': (BASE + cell('alpha', 'guarantee enforced', 'max_buffers 8') + one('udp', 'cell alpha'),
                      ['cell alpha', 'overload shed']),
    'refuse_new_shed': (BASE + cell('alpha', 'guarantee enforced', 'overload refuse_new') +
                        one('udp', 'cell alpha', 'max_pending 8'), ['cell alpha', 'overload shed']),
    'reserve_implicit': (BASE + cell('alpha', 'guarantee enforced', 'overload shed', 'min_buffers 8') +
                         one('udp', 'cell alpha') + one('udp', port=P + 1), ['default', 'overload shed']),
    'reserve_nonconsenting': (BASE + cell('alpha', 'guarantee enforced', 'overload shed', 'min_buffers 8') +
                              cell('beta', 'overload refuse_new') + one('udp', 'cell alpha') +
                              one('udp', 'cell beta', port=P + 1), ['cell beta', 'overload shed']),
    'caps_leave_nothing': (BASE + cell('alpha', 'guarantee enforced', 'overload shed', 'max_buffers 256') +
                           one('udp', 'cell alpha') + one('udp', port=P + 1), ['cell default', 'left no relay buffer', '256']),
    'caps_bound_nothing': (BASE + cell('alpha', 'guarantee enforced', 'overload shed', 'max_bytes 4k') +
                           one('udp', 'cell alpha') + one('udp', port=P + 1), ['cell alpha', 'bound no number', 'max_pending']),
    'recovery_move': (BASE + cell('alpha', 'recovery move') + one('udp', 'cell alpha'),
                      ['cell alpha', 'recovery move', 'not supported']),
    # 323 x 1200 B in 500 ms on a declared 1024 kbit/s link (#167 prior art):
    # at most 65,536 bytes fit, so the objective is impossible, not deferred.
    'deadline_impossible': (BASE + cell('alpha', 'link_rate 1024k', 'deadline 500ms', 'burst 387600') +
                            one('udp', 'cell alpha'), ['cell alpha', '387600', '65536']),
}
REFUSE_PROBES = {k: [('udp', P)] + ([('tcp', P + 1)] if k == 'minima_over_capacity' else []) for k in REFUSE}

for name in ('reserve_implicit', 'reserve_nonconsenting', 'caps_leave_nothing', 'caps_bound_nothing'):
    REFUSE_PROBES[name].append(('udp', P + 1))

OBJECTIVE = {
    'deadline_unknown': ('alpha', ['deadline 500ms', 'burst 64k'],
                         ['status=unverified', 'link_rate=unknown']),
    'deadline_declared': ('alpha', ['link_rate 10m', 'deadline 500ms', 'burst 64k'],
                          ['status=declared', 'link_rate=10485760']),
}


def run_objective(exe, root, name):
    cname, lines, needles = OBJECTIVE[name]
    text = BASE + f'stats {L4}:{STATS}\n' + cell(cname, *lines) + one('udp', f'cell {cname}')
    probes = [('udp', L4, P, 'A', cname)]
    obs, checks = run_serve(exe, root, name, text, probes, {'objective_reported': (cname, needles)})
    # Neither an unknown nor a declared link rate is a bound zl4 verified.
    rep = '\n'.join(obs['cell_report'])
    checks['not_claimed_verified'] = 'status=verified' not in rep and 'status=enforced' not in rep
    return obs, checks


def run_receipts_slots(exe, root):
    """workers 1, max_conns 40: exactly 40 relays held at once, the 41st refused."""
    hb = HoldBackend(A)
    px = Proxy(exe, root, 'workers 1\naffinity off\nmax_conns 40\nbuffers 256\nbuffer_size 4096\nsq_entries 256\ndrain_timeout 500ms\n' +
               block('tcp', f'{L4}:{P}', [a]))
    t_rc, t_out = px.check()
    px.launch()
    time.sleep(0.3)
    served, clients, failure = hold_until_refused(P, 'slot', 80)
    rc = px.stop()
    for c in clients:
        c.close()
    l_out = px.text()
    req, req_line = fields(t_out, 'resources requested:')
    est, est_line = fields(t_out, 'resources estimated:')
    t_acq, t_acq_line = fields(t_out, 'resources acquired:')
    acq, acq_line = fields(l_out, 'resources acquired:')
    lest, _ = fields(l_out, 'resources estimated:')
    rejected = final_counter(l_out, 'zl4_conns_rejected')
    checks = dict(
        check_ok=t_rc == 0, clean_exit=rc == 0,
        requested_reported=req.get('max_conns') == '40',
        estimated_reported=est.get('tcp_slots') == '40' and est.get('per_worker_tcp_slots') == '40',
        check_acquired_nothing=t_acq_line is not None and 'none' in t_acq_line,
        launch_estimates_same=lest == est,
        acquired_reported=acq.get('workers') == '1/1' and acq.get('tcp_slots') == '40',
        peers_served_exactly_slots=served == 40 and failure is not None,
        refusal_counted=rejected is not None and rejected >= 1,
    )
    return dict(kind='receipts', served=served, failure=failure, rejected=rejected, check_rc=t_rc,
                launch_rc=rc, requested=req_line, estimated=est_line, check_acquired=t_acq_line,
                acquired=acq_line, checks=checks), checks


def run_receipts_nofile(exe, root):
    """max_conns 4096 requested under RLIMIT_NOFILE 128: the receipt names the
    descriptor bound, and the peers see that bound, not 4096."""
    hb = HoldBackend(A)
    px = Proxy(exe, root, 'workers 1\naffinity off\nmax_conns 4096\nbuffers 256\nbuffer_size 4096\nsq_entries 256\ndrain_timeout 500ms\n' +
               block('tcp', f'{L4}:{P}', [a]), nofile=128)
    t_rc, t_out = px.check()
    px.launch()
    time.sleep(0.3)
    limits = ''
    if px.pid:
        try:
            limits = next((ln for ln in Path(f'/proc/{px.pid}/limits').read_text().splitlines()
                           if ln.startswith('Max open files')), '')
        except OSError:
            pass
    served, clients, failure = hold_until_refused(P, 'fd', 200)
    rc = px.stop()
    for c in clients:
        c.close()
    l_out = px.text()
    req, _ = fields(t_out, 'resources requested:')
    acq, acq_line = fields(l_out, 'resources acquired:')
    os_soft = limits.split()[3] if limits else None
    at_most = int(acq['tcp_relays_at_most']) if acq.get('tcp_relays_at_most', '').isdigit() else None
    checks = dict(
        check_ok=t_rc == 0, clean_exit=rc == 0,
        requested_reported=req.get('max_conns') == '4096',
        nofile_matches_os=acq.get('nofile') is not None and acq.get('nofile') == os_soft,
        bound_below_request=at_most is not None and at_most < 4096,
        says_fewer_than_requested='fewer than the 4096' in l_out,
        peers_within_bound=at_most is not None and failure is not None and at_most - 2 <= served <= at_most,
    )
    return dict(kind='receipts', served=served, failure=failure, os_limits=limits, at_most=at_most,
                acquired=acq_line, launch_rc=rc, checks=checks), checks


def run_receipts_blind(exe, root):
    """Deny directory reads in the proxy alone. The observer can still count fds."""
    px = Proxy(exe, root, BASE + one('tcp'), nofile=128, deny_fd_count=True)
    px.launch()
    time.sleep(0.3)
    observed = len(os.listdir(f'/proc/{px.pid}/fd'))
    rc = px.stop()
    acq, line = fields(px.text(), 'resources acquired:')
    denied = [ln for ln in px.trace.read_text().splitlines() if 'getdents64(' in ln and 'EACCES' in ln]
    checks = dict(denied=bool(denied), observer_sees_open_fds=0 < observed < 128, clean_exit=rc == 0,
                  usage_unknown=acq.get('descriptors_in_use') == 'unknown',
                  free_unknown=acq.get('descriptors_free') == 'unknown',
                  limit_only=acq.get('descriptor_ceiling') == 'limit_only',
                  limit_known=acq.get('nofile') == '128')
    return dict(kind='receipts', acquired=line, denied=denied, os_open=observed, checks=checks), checks


def run_receipts_aux(exe, root):
    """Two completed health checks consume no descriptors between sweeps."""
    backends = [pw.TcpBackend('A', A), pw.TcpBackend('B', B)]
    px = Proxy(exe, root, BASE + one('tcp', 'health on', 'health_interval 30s', servers=(a, b)), nofile=128)
    t_rc, t_out = px.check()
    px.launch()
    end = time.monotonic() + 2
    while not all(bk.events for bk in backends) and time.monotonic() < end:
        time.sleep(0.01)
    observed = len(os.listdir(f'/proc/{px.pid}/fd'))
    rc = px.stop()
    acq, line = fields(px.text(), 'resources acquired:')
    est, estimate = fields(t_out, 'resources estimated:')
    probes = [sum(event == 'probe' for _, event, _ in bk.events) for bk in backends]
    checks = dict(check_ok=t_rc == 0, both_probed=probes == [1, 1], clean_exit=rc == 0,
                  snapshot=acq.get('descriptor_ceiling') == 'snapshot',
                  observed_usage=acq.get('descriptors_in_use') == str(observed),
                  free_matches_os=acq.get('descriptors_free') == str(128 - observed),
                  tcp_ceiling=acq.get('tcp_relays_at_most') == str((128 - observed) // 2),
                  estimated_probes=est.get('probe_targets') == '2')
    return dict(kind='receipts', acquired=line, estimated=estimate, os_open=observed, probes=probes, checks=checks), checks


def run_receipts_ports(exe, root):
    """A UDP listener in a namespace whose automatic port range has 32 ports."""
    lo, hi = (int(x) for x in Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split())
    ub = pw.UdpBackend('A', A)
    # No `cell` here: the receipt is what is under test, and the baseline
    # must be able to run the same configuration.
    px = Proxy(exe, root, 'workers 1\naffinity off\nmax_conns 256\nbuffers 256\nbuffer_size 4096\nsq_entries 256\ndrain_timeout 500ms\n' +
               block('udp', f'{L4}:{P}', [a]))
    t_rc, t_out = px.check()
    px.launch()
    time.sleep(0.3)
    answered, socks = 0, []
    for k in range(48):
        c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        c.bind((L4, 30000 + k))  # clients outside the automatic range
        c.settimeout(0.3)
        socks.append(c)
        c.sendto(f'port-{k}'.encode(), (L4, P))
        try:
            data, _ = c.recvfrom(2048)
            answered += data.decode() == f'A:port-{k}'
        except OSError:
            pass
    rc = px.stop()
    for c in socks:
        c.close()
    l_out = px.text()
    acq, acq_line = fields(l_out, 'resources acquired:')
    checks = dict(
        precondition_small_range=(lo, hi) == (40000, 40031),
        check_ok=t_rc == 0, clean_exit=rc == 0,
        range_matches_sysctl=acq.get('source_ports') == f'{lo}-{hi}' and acq.get('source_port_count') == str(hi - lo + 1),
        udp_bound_reported=acq.get('udp_sessions_at_most') == str(hi - lo + 1),
        peers_served_bound=answered == hi - lo + 1,
        backend_saw_exactly=len([t for t in ub.tags() if t.startswith('port-')]) == hi - lo + 1,
    )
    return dict(kind='receipts', range=[lo, hi], answered=answered, acquired=acq_line, launch_rc=rc,
                checks=checks), checks


CASES = (['cells_serve', 'default_cell', 'cells_scopes', 'cells_ephemeral', 'cells_capacity', 'cells_with_health'] + sorted(REFUSE) + sorted(OBJECTIVE) +
         ['receipts_slots', 'receipts_nofile', 'receipts_ports', 'receipts_blind', 'receipts_aux'])


def main():
    if sys.argv[1:] == ['--list']:
        print('\n'.join(CASES))
        return 0
    if sys.argv[1:] == ['--summary']:
        for line in sys.stdin:
            r = json.loads(line)
            print(f"{r['case']:22} {r['verdict']:6} {r.get('failed') or r.get('error') or ''}")
        return 0
    ap = argparse.ArgumentParser()
    ap.add_argument('--bin', required=True)
    ap.add_argument('--case', required=True, choices=CASES)
    ap.add_argument('--label', default='')
    args = ap.parse_args()
    expected = {'lo', 'scope2'} if args.case == 'cells_scopes' else {'lo'}
    if not __debug__ or os.getuid() == 0 or {n for _, n in socket.if_nameindex()} != expected:
        raise SystemExit('non-root, isolated network namespace and assertions required')
    exe = Path(args.bin).resolve(strict=True)
    row = dict(pw.identity(exe, __file__), label=args.label, case=args.case,
               netns=os.environ.get('ISOLATED_NET'), started=time.time())
    with tempfile.TemporaryDirectory() as root:
        try:
            c = args.case
            if c == 'cells_serve':
                obs, checks = run_serve(exe, root, c, cells_conf(), CELLS_PROBES, {
                    'cell_policy_reported': ('dns_a', ['guarantee best_effort', 'overload refuse_new', 'recovery pinned']),
                    'default_reported': ('default', ['implicit']),
                })
            elif c in ('cells_capacity', 'cells_with_health'):
                obs, checks = run_cells_capacity(exe, root, c == 'cells_with_health')
            elif c == 'cells_ephemeral':
                obs, checks = run_listener_identity(exe, root, [f'{L4}:0'] * 2, [f'{L4}:0#1', f'{L4}:0#2'])
            elif c == 'cells_scopes':
                obs, checks = run_scopes(exe, root)
            elif c == 'default_cell':
                obs, checks = run_serve(exe, root, c, default_conf(), DEFAULT_PROBES, {
                    'existing_interpretation': ('default', ['implicit', 'guarantee best_effort', 'overload refuse_new', 'recovery pinned']),
                })
            elif c in REFUSE:
                obs, checks = run_refuse(exe, root, c, REFUSE[c][0], REFUSE[c][1], REFUSE_PROBES[c])
            elif c in OBJECTIVE:
                obs, checks = run_objective(exe, root, c)
            elif c == 'receipts_slots':
                obs, checks = run_receipts_slots(exe, root)
            elif c == 'receipts_nofile':
                obs, checks = run_receipts_nofile(exe, root)
            elif c == 'receipts_aux':
                obs, checks = run_receipts_aux(exe, root)
            elif c == 'receipts_blind':
                obs, checks = run_receipts_blind(exe, root)
            else:
                obs, checks = run_receipts_ports(exe, root)
            row.update(obs, verdict='pass' if all(checks.values()) else 'fail',
                       failed=[k for k, v in checks.items() if not v])
        except Exception as e:  # an error row is never a pass
            row.update(verdict='error', error=f'{type(e).__name__}: {e}')
        row['runner'], problem = pw.runner_audit()
        if problem and row['verdict'] != 'error':
            row.update(verdict='error', error=problem)
    print(json.dumps(row), flush=True)
    return 0 if row['verdict'] == 'pass' else 1


if __name__ == '__main__':
    sys.exit(main())
