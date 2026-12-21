"""Process / Wire acceptance for #177: required facilities work, or the start
is refused.

One case per invocation, in a fresh loopback-only network namespace, as a
non-root user with no-new-privs (see aux_startup.sh). Each case prints one
JSON row: the identity of the binary and the booted kernel, what the peers
observed, what the log and the OS observed (the proxy under `strace -f`,
launched, identified and signalled through a pidfd by plan_wire.Proxy), and
the verdict against the contract below. A failed precondition is an error
row, never a pass.

Faults are injected from outside the binary: an address no interface has, a
privileged port, strace's fault injection (`signalfd4` answers EMFILE; the
k-th `clone` answers EAGAIN), a missing CAP_NET_ADMIN (IP_TRANSPARENT answers
EPERM) and a seccomp filter that answers `setsockopt(SOL_TCP, TCP_FASTOPEN)`
with ENOPROTOOPT. The peers are two TCP backends that record tagged requests
and health probes (connections that carry no bytes), a tagged client and a
metrics scraper that both keep trying throughout every attempt.

Contract (#177, decisions 2026-12-21):
- refused (stats_absent, stats_denied, signals_refused, thread_spawn's three
  refusals, transparent): the proxy exits by itself, nonzero, and one
  `[error]` line names the facility and the reason. It never logs `workers
  running` or `stats endpoint on`; the metrics address never answers; no
  tagged client is answered; neither backend sees a request or a probe.
  strace shows every thread it created exiting and every inet socket it
  bound closed before `exit_group`, and both ports are free afterwards.
  A retry in the same namespace with the fault removed serves.
- thread_spawn: with one worker, `health on` and `stats`, the fault-free run
  creates exactly three threads; refusing each `clone` in turn refuses the
  start, and across the three refusals the worker, the health checker and
  the stats endpoint are each named exactly once.
- transparent, positive control: with CAP_NET_ADMIN a listener on 192.0.2.1,
  which no interface has, binds; that bind succeeds only if IP_TRANSPARENT
  took effect.
- valid: `zl4_conns_accepted` rises by exactly the tagged connections made;
  each backend gets 6 to 14 probes in 1 s at `health_interval 100ms`; every
  echo is exact and each request reaches exactly one backend; SIGTERM with an
  idle metrics client and an open relayed stream ends the proxy with status
  0 within 4.5 s; a replacement can then bind the VIP and the stats port.
- tuning_denied: the refused best-effort setting is a named deviation: the
  kernel refusal is in strace, the start serves, and one `[warn ]` line names
  `fastopen`, the listener and NOPROTOOPT.
"""
import argparse
import ctypes
import json
import os
import re
import socket
import struct
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import plan_wire as pw  # noqa: E402  Proxy (pidfd runner), backends, identity

P, S, A, B = 21000, 21090, 22001, 22002
L4 = '127.0.0.1'
ABSENT = '192.0.2.1'  # TEST-NET-1: no interface in the namespace has it
PRIV = 81  # below ip_unprivileged_port_start, which the runner sets to 1024
TRACE = 'clone,clone3,bind,close,exit,exit_group,signalfd4,setsockopt'
SOL_TCP, TCP_FASTOPEN, ENOPROTOOPT = 6, 23, 92
CAP_NET_ADMIN = 12
PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL = 47, 4


def conf(stats=f'{L4}:{S}', health=True, listeners=None, extra=(), workers=1):
    text = f'workers {workers}\naffinity off\nmax_conns 256\nbuffers 64\nbuffer_size 4096\nsq_entries 256\ndrain_timeout 500ms\n'
    if stats:
        text += f'stats {stats}\n'
    for addr in listeners or [f'{L4}:{P}']:
        text += f'listen tcp {addr} {{\n'
        if health:
            text += '  health_interval 100ms\n  health_timeout 80ms\n'
        text += ''.join(f'  {e}\n' for e in extra)
        text += f'  server {L4}:{A}\n  server {L4}:{B}\n}}\n'
    return text


def http_get(port, timeout=0.3):
    """(status, body) of GET /metrics, or (None, error name)."""
    try:
        with socket.create_connection((L4, port), timeout=timeout) as c:
            c.settimeout(2)
            c.sendall(b'GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n')
            data = b''
            while True:
                got = c.recv(65536)
                if not got:
                    break
                data += got
        head, _, body = data.partition(b'\r\n\r\n')
        m = re.match(rb'HTTP/1\.[01] (\d+)', head)
        return (int(m.group(1)) if m else None), body.decode(errors='replace')
    except OSError as e:
        return None, type(e).__name__


def metric(body, name):
    return sum(float(m.group(1)) for m in re.finditer(rf'^{name}(?:{{[^}}]*}})? (\S+)$', body, re.M))


class Watch:
    """Throughout an attempt: a tagged TCP client and a metrics scraper."""

    def __init__(self, tag, every=0.02):
        self.tag, self.every = tag, every
        self.tcp, self.scrapes = [], []
        self.running = True
        self.threads = [threading.Thread(target=self.clients, daemon=True),
                        threading.Thread(target=self.scraper, daemon=True)]
        for t in self.threads:
            t.start()

    def clients(self):
        k = 0
        while self.running:
            tag = f'{self.tag}-w{k}'
            reply, _ = pw.exchange('tcp', L4, P, tag, timeout=0.3)
            self.tcp.append((tag, reply))
            k += 1
            time.sleep(self.every)

    def scraper(self):
        while self.running:
            self.scrapes.append(http_get(S)[0])
            time.sleep(self.every)

    def finish(self):
        self.running = False
        for t in self.threads:
            t.join(5)
        return dict(tagged=len(self.tcp), answered=sum(1 for _, r in self.tcp if r),
                    scrapes=len(self.scrapes), metrics_200=sum(1 for s in self.scrapes if s == 200))


def backends():
    return pw.TcpBackend('A', A), pw.TcpBackend('B', B)


def events(be):
    with be.lock:
        return list(be.events)


def port_free(port, host=L4):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind((host, port))
        s.listen(1)
        return True
    except OSError:
        return False
    finally:
        s.close()


def trace_facts(trace):
    """From strace -f: threads created (clone with CLONE_THREAD, by result),
    whether each exited before exit_group, and whether every inet socket bound
    with success was closed before exit_group."""
    lines = trace.splitlines()
    pid_of = [ln.split(None, 1)[0] if ln[:1].isdigit() else '' for ln in lines]
    end = next((i for i, ln in enumerate(lines) if 'exit_group(' in ln), len(lines))
    threads, pending = [], set()
    for i, ln in enumerate(lines):
        if re.search(r'\bclone\(.*CLONE_THREAD', ln) and '<unfinished' in ln:
            pending.add(pid_of[i])
            continue
        m = re.search(r'\bclone\(.*CLONE_THREAD.*\)\s+= (\d+)', ln)
        if not m and pid_of[i] in pending and '<... clone resumed>' in ln:
            pending.discard(pid_of[i])
            m = re.search(r'\)\s+= (\d+)', ln)
        if m:
            threads.append(m.group(1))
    exited = [t for t in threads if any(pid_of[i] == t and re.search(r'\bexit\(', lines[i]) for i in range(end))]
    bound = []
    for i, ln in enumerate(lines[:end]):
        m = re.search(r'bind\((\d+), \{sa_family=AF_INET6?,', ln)
        if m and re.search(r'= 0$', ln.rstrip()):
            bound.append((i, m.group(1)))
    closed = 0
    for i, fd in bound:
        for ln in lines[i + 1:end]:
            if re.search(rf'\bclose\({fd}(\)\s+= 0|\s+<unfinished)', ln):
                closed += 1
                break
    refusals = [ln.split(None, 1)[1] for ln in lines if re.search(r'= -1 E[A-Z]+', ln) and
                re.search(r'(clone|signalfd4|setsockopt|bind)\(', ln) and ln[:1].isdigit()]
    return dict(threads=len(threads), threads_exited=len(exited), inet_bound=len(bound), inet_closed=closed,
                exit_group=end < len(lines), refusals=refusals[:6])


def launch(root, name, text, strace_args=(), preexec_fn=None):
    d = Path(root) / name
    d.mkdir()
    px = pw.Proxy(EXE, d, text)
    px.launch(trace=TRACE, strace_args=strace_args, preexec_fn=preexec_fn)
    px.t0 = time.monotonic()
    return px


def refused(root, name, text, words, strace_args=(), preexec_fn=None, ports=(P, S)):
    """An attempt that must be refused, under tagged traffic and scrapes."""
    a, b = BACKENDS
    before = len(events(a)), len(events(b))
    w = Watch(name)
    time.sleep(0.05)
    px = launch(root, name, text, strace_args, preexec_fn)
    try:
        px.p.wait(8)
        by_itself = True
    except Exception:
        by_itself = False
    secs = round(time.monotonic() - px.t0, 3)
    rc = px.stop()
    time.sleep(0.2)
    seen = w.finish()
    log = px.text()
    err = pw.errors(log)
    facts = trace_facts(px.trace.read_text() if px.trace.exists() else '')
    got = [e[1] for e in events(a)[before[0]:]] + [e[1] for e in events(b)[before[1]:]]
    obs = dict(rc=rc, seconds=secs, errors=err[-3:], **seen, backend_data=got.count('data'),
               backend_probes=got.count('probe'), trace=facts, ports_free=[port_free(p) for p in ports])
    checks = dict(
        exited_by_itself=by_itself and isinstance(rc, int) and rc != 0,
        names_facility_and_reason=any(all(x in line for x in words) for line in err),
        no_readiness_line='workers running' not in log,
        no_stats_line='stats endpoint on' not in log,
        no_metrics_answer=seen['metrics_200'] == 0,
        no_client_answered=seen['answered'] == 0,
        no_backend_effect=obs['backend_data'] == 0 and obs['backend_probes'] == 0,
        threads_joined_before_exit=facts['exit_group'] and facts['threads'] == facts['threads_exited'],
        sockets_closed_before_exit=facts['inet_bound'] == facts['inet_closed'],
        ports_free_after=all(obs['ports_free']),
        traffic_was_offered=seen['tagged'] > 0 and seen['scrapes'] > 0,
    )
    return obs, checks, log


def serves(root, name, text, strace_args=(), preexec_fn=None, stats=True, full=False):
    """An attempt that must serve: exact echoes, metrics, probes, clean stop."""
    a, b = BACKENDS
    px = launch(root, name, text, strace_args, preexec_fn)
    end = time.monotonic() + 6
    while 'workers running' not in px.text() and time.monotonic() < end and px.p.poll() is None:
        time.sleep(0.01)
    serving = 'workers running' in px.text()
    obs = dict(serving=serving)
    m0 = http_get(S) if stats else (None, '')
    tags, exact, wrong = [], 0, []
    for k in range(24):
        tag = f'{name}-x{k}'
        reply, _ = pw.exchange('tcp', L4, P, tag)
        tags.append(tag)
        if reply in (f'A:{tag}', f'B:{tag}'):
            exact += 1
        else:
            wrong.append((tag, reply))
    once = all((a.tags() + b.tags()).count(t) == 1 for t in tags)
    m1 = http_get(S) if stats else (None, '')
    obs.update(exact=exact, wrong=wrong[:3], each_once=once, metrics=[m0[0], m1[0]])
    if stats and m0[0] == 200 and m1[0] == 200:
        obs['accepted_delta'] = metric(m1[1], 'zl4_conns_accepted') - metric(m0[1], 'zl4_conns_accepted')
    if full:
        pa, pb = [len([e for e in events(x) if e[1] == 'probe']) for x in (a, b)]
        time.sleep(1.0)
        obs['probes_1s'] = [len([e for e in events(x) if e[1] == 'probe']) - n for x, n in ((a, pa), (b, pb))]
        idle = socket.create_connection((L4, S), timeout=1)  # sends nothing
        stream = socket.create_connection((L4, P), timeout=1)
        stream.sendall(b'open-stream')  # no newline: the backend keeps waiting
        time.sleep(0.2)
    t = time.monotonic()
    rc = px.stop(wait=8)
    obs.update(rc=rc, stop_seconds=round(time.monotonic() - t, 3), warns=[ln for ln in px.text().splitlines() if ln.startswith('[warn')],
               errors=pw.errors(px.text())[-3:], stats_line='stats endpoint on' in px.text(),
               trace=trace_facts(px.trace.read_text()))
    if full:
        idle.close()
        stream.close()
    obs['ports_free'] = [port_free(P)] + ([port_free(S)] if stats else [])
    return obs


def served(obs, stats=True):
    c = dict(serves=obs['serving'] and obs['exact'] == 24 and obs['each_once'], clean_exit=obs['rc'] == 0,
             ports_free_after=all(obs['ports_free']))
    if stats:
        c['metrics_answer'] = obs['metrics'] == [200, 200] and obs['stats_line']
    return c


# ---------------------------------------------------------------------------
# cases
# ---------------------------------------------------------------------------

def case_valid(root):
    obs = serves(root, 'valid', conf(), full=True)
    checks = dict(served(obs),
                  conns_accepted_exact=obs.get('accepted_delta') == 24,
                  probes_each_6_to_14=len(obs.get('probes_1s', [])) == 2 and all(6 <= n <= 14 for n in obs['probes_1s']),
                  stop_within_4_5s=obs['rc'] == 0 and obs['stop_seconds'] <= 4.5)
    return obs, checks


def with_retry(root, name, bad, words, retry_text=None, **kw):
    obs, checks, _ = refused(root, name, bad, words, **kw)
    again = serves(root, name + '-retry', retry_text or conf())
    checks.update({f'retry_{k}': v for k, v in served(again).items()})
    return dict(refused=obs, retry=again), checks


def case_stats_absent(root):
    return with_retry(root, 'stats_absent', conf(stats=f'{ABSENT}:{S}'), ['stats', 'ADDRNOTAVAIL'], ports=(P,))


def case_stats_denied(root):
    probe = socket.socket()
    try:
        probe.bind((L4, PRIV))
        raise RuntimeError(f'precondition: port {PRIV} is not privileged here')
    except PermissionError:
        pass
    finally:
        probe.close()
    obs, checks, _ = refused(root, 'stats_denied', conf(stats=f'{L4}:{PRIV}'), ['stats', 'ACCES'], ports=(P,))
    again = serves(root, 'stats_denied-retry', conf())
    checks.update({f'retry_{k}': v for k, v in served(again).items()})
    return dict(refused=obs, retry=again), checks


def case_signals_refused(root):
    return with_retry(root, 'signals_refused', conf(), ['signalfd', 'MFILE'],
                      strace_args=['-e', 'inject=signalfd4:error=EMFILE'])


def case_thread_spawn(root):
    facility = {1: 'worker 0', 2: 'health checker', 3: 'stats endpoint'}
    runs, checks, named = {}, {}, {k: 0 for k in facility.values()}
    for k in (1, 2, 3):
        # Zig's Thread.spawn reports clone's EAGAIN as ThreadQuotaExceeded.
        obs, c, _ = refused(root, f'clone{k}', conf(), [facility[k], 'ThreadQuotaExceeded'] if k > 1 else [facility[k]],
                            strace_args=['-e', f'inject=clone:error=EAGAIN:when={k}'])
        for f in facility.values():
            named[f] += sum(1 for line in obs['errors'] if f in line) > 0
        runs[f'clone{k}'] = obs
        checks.update({f'clone{k}_{n}': v for n, v in c.items()})
    control = serves(root, 'control', conf())
    runs['control'] = control
    checks.update({f'control_{k}': v for k, v in served(control).items()})
    checks['control_three_threads'] = control['trace']['threads'] == 3
    checks['each_facility_named_once'] = all(v == 1 for v in named.values())
    runs['named'] = named
    return runs, checks


def ambient_net_admin():
    for line in Path('/proc/self/status').read_text().splitlines():
        if line.startswith('CapAmb:'):
            return bool(int(line.split()[1], 16) >> CAP_NET_ADMIN & 1)
    return False


def drop_ambient():
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != 0:
        os._exit(97)


def case_transparent(root):
    if not ambient_net_admin():
        raise RuntimeError('precondition: the runner did not grant an ambient CAP_NET_ADMIN for this case')
    bad = conf(stats=None, health=False, extra=['transparent on'])
    obs, checks, _ = refused(root, 'transparent', bad, ['IP_TRANSPARENT', 'PERM', f'{L4}:{P}'],
                             preexec_fn=drop_ambient, ports=(P,))
    good = conf(stats=None, health=False, extra=['transparent on'], listeners=[f'{L4}:{P}', f'{ABSENT}:{P + 1}'])
    again = serves(root, 'transparent-retry', good, stats=False)
    trace = (Path(root) / 'transparent-retry' / 'bind.trace').read_text()
    checks.update({f'retry_{k}': v for k, v in served(again, stats=False).items()})
    checks['retry_absent_address_bound'] = bool(re.search(rf'bind\(\d+, \{{sa_family=AF_INET, sin_port=htons\({P + 1}\), sin_addr=inet_addr\("{ABSENT}"\)\}}, \d+\) = 0', trace))
    return dict(refused=obs, retry=again), checks


def seccomp_program(level, opt, errno):
    arch = {'aarch64': 0xC00000B7, 'x86_64': 0xC000003E}[os.uname().machine]
    nr = {'aarch64': 208, 'x86_64': 54}[os.uname().machine]
    ld, jeq, ret = 0x20, 0x15, 0x06
    prog = [(ld, 0, 0, 4), (jeq, 1, 0, arch), (ret, 0, 0, 0x80000000),
            (ld, 0, 0, 0), (jeq, 0, 5, nr),
            (ld, 0, 0, 16 + 8 * 1), (jeq, 0, 3, level),
            (ld, 0, 0, 16 + 8 * 2), (jeq, 0, 1, opt),
            (ret, 0, 0, 0x00050000 | errno), (ret, 0, 0, 0x7fff0000)]
    raw = b''.join(struct.pack('HBBI', *f) for f in prog)
    buf = ctypes.create_string_buffer(raw)

    class Fprog(ctypes.Structure):
        _fields_ = [('len', ctypes.c_ushort), ('filter', ctypes.c_void_p)]

    return buf, Fprog(len(prog), ctypes.addressof(buf))


def case_tuning_denied(root):
    buf, fp = seccomp_program(SOL_TCP, TCP_FASTOPEN, ENOPROTOOPT)
    libc = ctypes.CDLL(None, use_errno=True)
    nr_seccomp = {'aarch64': 277, 'x86_64': 317}[os.uname().machine]

    def install():
        if libc.prctl(38, 1, 0, 0, 0) != 0 or libc.syscall(nr_seccomp, 1, 0, ctypes.byref(fp)) != 0:
            os._exit(98)

    obs = serves(root, 'tuning_denied', conf(extra=['fastopen 16']), preexec_fn=install)
    trace = (Path(root) / 'tuning_denied' / 'bind.trace').read_text()
    named = [w for w in obs['warns'] if 'fastopen' in w and f'{L4}:{P}' in w and 'NOPROTOOPT' in w]
    checks = dict(served(obs),
                  kernel_refused=bool(re.search(r'setsockopt\(\d+, SOL_TCP, TCP_FASTOPEN, .*= -1 ENOPROTOOPT', trace)),
                  one_named_warning=len(named) == 1,
                  no_bare_error=not any('setsockopt' in e and 'fastopen' not in e for e in obs['errors']))
    return obs, checks


CASES = dict(valid=case_valid, stats_absent=case_stats_absent, stats_denied=case_stats_denied,
             signals_refused=case_signals_refused, thread_spawn=case_thread_spawn,
             transparent=case_transparent, tuning_denied=case_tuning_denied)
EXE = None
BACKENDS = None


def main():
    global EXE, BACKENDS
    if sys.argv[1:] == ['--list']:
        print('\n'.join(CASES))
        return 0
    if sys.argv[1:] == ['--summary']:
        for line in sys.stdin:
            r = json.loads(line)
            print(f"{r['case']:16} {r['verdict']:6} {r.get('failed') or r.get('error') or ''}")
        return 0
    if not __debug__ or os.getuid() == 0 or [n for _, n in socket.if_nameindex()] != ['lo']:
        raise SystemExit('non-root, isolated loopback-only namespace and assertions required')
    ap = argparse.ArgumentParser()
    ap.add_argument('--bin', required=True)
    ap.add_argument('--case', required=True, choices=list(CASES))
    ap.add_argument('--label', default='')
    args = ap.parse_args()
    EXE = Path(args.bin).resolve(strict=True)
    row = dict(pw.identity(EXE, __file__), label=args.label, case=args.case,
               netns=os.environ.get('ISOLATED_NET'), started=time.time())
    keep = os.environ.get('KEEP_DIR')
    with tempfile.TemporaryDirectory() as root:
        try:
            BACKENDS = backends()
            obs, checks = CASES[args.case](root)
            row.update(obs=obs, checks=checks, verdict='pass' if all(checks.values()) else 'fail',
                       failed=[k for k, v in checks.items() if not v])
        except Exception as e:  # an error row is never a pass
            row.update(verdict='error', error=f'{type(e).__name__}: {e}')
        row['runner'], problem = pw.runner_audit()
        if problem and row['verdict'] != 'error':
            row.update(verdict='error', error=problem)
        if keep:
            dest = Path(keep) / args.case
            for d in Path(root).iterdir():
                (dest / d.name).mkdir(parents=True, exist_ok=True)
                for f in d.iterdir():
                    (dest / d.name / f.name).write_bytes(f.read_bytes())
    print(json.dumps(row, default=str), flush=True)
    return 0 if row['verdict'] == 'pass' else 1


if __name__ == '__main__':
    sys.exit(main())
