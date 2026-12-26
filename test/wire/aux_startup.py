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
- start_time: nine untraced starts; the median first correct reply comes
  within 100 ms of exec.
- tuning_denied: the refused best-effort setting is a named deviation: the
  kernel refusal is in strace, the start serves, and one `[warn ]` line names
  `fastopen`, the listener and NOPROTOOPT.
"""
import argparse
import ctypes
import json
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import plan_wire as pw  # noqa: E402  Proxy (pidfd runner), backends, identity
import wire_verdict as wv  # noqa: E402  strict /metrics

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
        if m and m.group(1) == b'200':
            # A 200 counts only as one complete answer (wire_verdict.document).
            return 200, wv.document(data)
        return (int(m.group(1)) if m else None), body.decode(errors='replace')
    except OSError as e:
        return None, type(e).__name__
    except (wv.MetricsError, UnicodeError) as e:
        return None, f'incomplete answer: {e}'


def metric(body, name):
    """The one unlabelled sample `name` of a /metrics body, read strictly
    (wire_verdict.samples); MetricsError when it is absent or the body is
    malformed or repeats a series. Never a default of 0."""
    return wv.value(wv.samples(body), name)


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


RELEVANT = ('bind', 'close', 'clone', 'exit', 'exit_group')


def calls(trace):
    """strace -f lines as whole calls, (index, tid, name, text), in order of
    completion. A call another thread's line split (`<unfinished ...>`, then
    `<... name resumed>`) is joined again by TID before anything is counted.
    Returns the calls and how many relevant ones could not be joined: an
    unfinished call never resumed, or a resumption with nothing pending."""
    out, pending, unresolved = [], {}, 0
    for i, ln in enumerate(trace.splitlines()):
        m = re.match(r'(\d+)\s+(.*)$', ln)
        if not m:
            continue
        tid, rest = m.groups()
        r = re.match(r'<\.\.\. (\w+) resumed>(.*)$', rest)
        if r:
            name, tail = r.groups()
            head = pending.pop((tid, name), None)
            if head is None:
                unresolved += name in RELEVANT
                continue
            if name not in ('exit', 'exit_group'):  # already counted at its start
                out.append((i, tid, name, head + tail))
            continue
        u = re.match(r'(\w+)\((.*) <unfinished \.\.\.>$', rest)
        if u:
            if u.group(1) in ('exit', 'exit_group'):  # never returns: the call is its start
                out.append((i, tid, u.group(1), f'{u.group(1)}({u.group(2)}'))
            pending[(tid, u.group(1))] = f'{u.group(1)}({u.group(2)}'
            continue
        n = re.match(r'(\w+)\(', rest)
        if n:
            out.append((i, tid, n.group(1), rest))
    # exit and exit_group never return: strace may leave them unresumed.
    unresolved += sum(1 for (_, name) in pending if name in ('bind', 'close', 'clone'))
    return out, unresolved


def trace_facts(trace):
    """From strace -f, joined by TID (`calls`): threads created (clone with
    CLONE_THREAD, by result) and whether each called exit before exit_group;
    every inet socket whose bind succeeded and whether its descriptor's next
    close completed with 0 before exit_group. A failed or missing close does
    not count, and an unjoined bind, close or clone makes the facts unusable
    (`unresolved`), which the checks treat as a failure."""
    cs, unresolved = calls(trace)
    end = next((i for i, (_, _, name, _) in enumerate(cs) if name == 'exit_group'), len(cs))
    threads = [m.group(1) for _, _, name, text in cs[:end] if name == 'clone'
               for m in [re.search(r'CLONE_THREAD.*\)\s+= (\d+)$', text.rstrip())] if m]
    exited = [t for t in threads if any(tid == t and name == 'exit' for _, tid, name, _ in cs[:end])]
    bound = []
    for k, (_, _, name, text) in enumerate(cs[:end]):
        m = re.match(r'bind\((\d+), \{sa_family=AF_INET6?,', text)
        if name == 'bind' and m and re.search(r'\)\s+= 0$', text.rstrip()):
            bound.append((k, m.group(1)))
    closed = 0
    for k, fd in bound:
        for _, _, name, text in cs[k + 1:end]:
            if name == 'close' and re.match(rf'close\({fd}\)', text):
                closed += bool(re.search(r'\)\s+= 0$', text.rstrip()))
                break
    refusals = [text for _, _, name, text in cs if name in ('clone', 'signalfd4', 'setsockopt', 'bind')
                and re.search(r'= -1 E[A-Z]+', text)]
    return dict(threads=len(threads), threads_exited=len(exited), inet_bound=len(bound), inet_closed=closed,
                exit_group=end < len(cs), unresolved=unresolved, refusals=refusals[:6])


SELFTEST = [
    # (name, trace, expected (inet_bound, inet_closed, unresolved, sockets_ok))
    ('split close failing EBADF', '101 bind(7, {sa_family=AF_INET, sin_port=htons(21000)}, 16) = 0\n'
     '101 close(7 <unfinished ...>\n101 <... close resumed>) = -1 EBADF (Bad file descriptor)\n101 exit_group(1) = ?\n',
     (1, 0, 0, False)),
    ('split bind, never closed', '101 bind(7, {sa_family=AF_INET, sin_port=htons(21000)} <unfinished ...>\n'
     '102 close(9) = 0\n101 <... bind resumed>, 16) = 0\n101 exit_group(1) = ?\n', (1, 0, 0, False)),
    ('bind never resumed', '101 bind(7, {sa_family=AF_INET, sin_port=htons(21000)} <unfinished ...>\n'
     '102 exit_group(1) = ?\n', (0, 0, 1, False)),
    ('close resumed with nothing pending', '101 bind(7, {sa_family=AF_INET, sin_port=htons(21000)}, 16) = 0\n'
     '102 <... close resumed>) = 0\n101 exit_group(1) = ?\n', (1, 0, 1, False)),
    ('close after exit_group', '101 bind(7, {sa_family=AF_INET, sin_port=htons(21000)}, 16) = 0\n'
     '101 exit_group(1) = ?\n102 close(7) = 0\n', (1, 0, 0, False)),
    ('split close by another thread, completed', '101 bind(7, {sa_family=AF_INET, sin_port=htons(21000)}, 16) = 0\n'
     '102 close(7 <unfinished ...>\n101 close(8) = 0\n102 <... close resumed>) = 0\n101 exit_group(1) = ?\n',
     (1, 1, 0, True)),
    ('plain bind and close', '101 bind(7, {sa_family=AF_INET6, sin6_port=htons(21000)}, 28) = 0\n101 close(7) = 0\n'
     '101 exit_group(1) = ?\n', (1, 1, 0, True)),
    ('exit_group left unfinished', '101 bind(7, {sa_family=AF_INET, sin_port=htons(21000)}, 16) = 0\n101 close(7) = 0\n'
     '101 exit_group(1 <unfinished ...>\n', (1, 1, 0, True)),
    ('thread exit split by another thread', '101 bind(7, {sa_family=AF_INET, sin_port=htons(21000)}, 16) = 0\n'
     '102 exit(0 <unfinished ...>\n101 close(7 <unfinished ...>\n102 <... exit resumed>) = ?\n'
     '101 <... close resumed>) = 0\n101 exit_group(1) = ?\n', (1, 1, 0, True)),
]


def sockets_ok(facts):
    return facts['exit_group'] and facts['unresolved'] == 0 and facts['inet_bound'] == facts['inet_closed']


def selftest():
    bad = []
    for name, trace, want in SELFTEST:
        f = trace_facts(trace)
        got = (f['inet_bound'], f['inet_closed'], f['unresolved'], sockets_ok(f))
        print(f"{'ok  ' if got == want else 'FAIL'} {name}: {got}")
        if got != want:
            bad.append(name)
    # The decision-poll injection must be the decision's (#178).
    for name, trace, syscall, scenario, want in DECISION_SELFTEST:
        got = decision_injected(decision_polls(trace, syscall), scenario)
        print(f"{'ok  ' if got == want else 'FAIL'} decision {name}: {got}")
        if got != want:
            bad.append(f'decision {name}')
    for name, trace, syscall, want in ORDINAL_SELFTEST:
        got = calibrated(decision_polls(trace, syscall))
        print(f"{'ok  ' if got == want else 'FAIL'} calibration {name}: {got}")
        if got != want:
            bad.append(f'calibration {name}')
    for name, trace, syscall, want in PROBED_SELFTEST:
        got = probed_once(stop_signal_polls(trace, syscall))
        print(f"{'ok  ' if got == want else 'FAIL'} probed once, {name}: {got}")
        if got != want:
            bad.append(f'probed once, {name}')
    for m, want in (('aarch64', 'ppoll'), ('x86_64', 'poll'), ('riscv64', None)):
        got = POLL_BY_ARCH.get(m)
        print(f"{'ok  ' if got == want else 'FAIL'} poll syscall on {m}: {got}")
        if got != want:
            bad.append(f'poll on {m}')
    return 1 if bad else 0


def launch(root, name, text, strace_args=(), preexec_fn=None, trace_poll=False, trace_extra=''):
    d = Path(root) / name
    d.mkdir()
    px = pw.Proxy(EXE, d, text)
    # strace injects only into traced syscalls (a ppoll left untraced was
    # never faulted: the first #178 follow-up RED was void for that reason).
    # `trace_poll` traces it with nothing injected (the decision calibration).
    trace = TRACE + f',{POLL}' if trace_poll or any(a.startswith(f'inject={POLL}:') for a in strace_args) else TRACE
    # `trace_extra`: more syscalls to trace, the faulted one of a case
    # included, so the trace can show the fault met the intended call.
    trace += f',{trace_extra}' if trace_extra else ''
    px.launch(trace=trace, strace_args=strace_args, preexec_fn=preexec_fn)
    px.t0 = time.monotonic()
    return px


def refused(root, name, text, words, strace_args=(), preexec_fn=None, ports=(P, S), stop_signal_at=None, trace_poll=False,
            trace_extra=''):
    """An attempt that must be refused, under tagged traffic and scrapes.
    With `stop_signal_at`, SIGTERM goes to the proxy (by its pidfd) that
    many seconds after launch, while it is staged: it must then stop
    before serving, by itself with status 0, under the same observations."""
    a, b = BACKENDS
    before = len(events(a)), len(events(b))
    w = Watch(name)
    time.sleep(0.05)
    px = launch(root, name, text, strace_args, preexec_fn, trace_poll, trace_extra)
    signalled = None
    if stop_signal_at is not None:
        time.sleep(stop_signal_at)
        staged_at_signal = 'workers running' not in px.text() and '] serving:' not in px.text()
        signalled = bool(px.pidfd is not None and staged_at_signal and pw._signal(px.pidfd, signal.SIGTERM))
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
    raw = px.trace.read_text() if px.trace.exists() else ''
    facts = trace_facts(raw)
    got = [e[1] for e in events(a)[before[0]:]] + [e[1] for e in events(b)[before[1]:]]
    obs = dict(rc=rc, seconds=secs, errors=err[-3:], **seen, backend_data=got.count('data'),
               backend_probes=got.count('probe'), trace=facts, ports_free=[port_free(p) for p in ports],
               decision=decision_polls(raw), trace_file=str(px.trace), pid=px.pid)
    if signalled is not None:
        obs['signalled_while_staged'] = signalled
    checks = dict(
        # Status 1 with a `fatal:` line is zl4's controlled refusal; a crash
        # or a signal is not one.
        refused_with_status_1=by_itself and rc == 1 and any(line.startswith('[error] fatal: ') for line in err),
        names_facility_and_reason=any(all(x in line for x in words) for line in err),
        no_readiness_line='workers running' not in log and '] serving:' not in log,
        no_stats_line='stats endpoint on' not in log,
        no_metrics_answer=seen['metrics_200'] == 0,
        no_client_answered=seen['answered'] == 0,
        no_backend_effect=obs['backend_data'] == 0 and obs['backend_probes'] == 0,
        threads_joined_before_exit=facts['exit_group'] and facts['unresolved'] == 0 and facts['threads'] == facts['threads_exited'],
        sockets_closed_before_exit=sockets_ok(facts),
        ports_free_after=all(obs['ports_free']),
        traffic_was_offered=seen['tagged'] > 0 and seen['scrapes'] > 0,
    )
    if signalled is not None:  # a requested stop, not a refusal
        del checks['refused_with_status_1'], checks['names_facility_and_reason']
        checks.update(signalled_while_staged=signalled, stopped_by_itself_status_0=by_itself and rc == 0,
                      says_stopped_before_serving=any('stopped before serving' in ln for ln in log.splitlines()),
                      no_fatal=not any(line.startswith('[error] fatal: ') for line in err))
    return obs, checks, log


def serves(root, name, text, strace_args=(), preexec_fn=None, stats=True, full=False, trace_poll=False, trace_extra=''):
    """An attempt that must serve: exact echoes, metrics, probes, clean stop."""
    a, b = BACKENDS
    px = launch(root, name, text, strace_args, preexec_fn, trace_poll, trace_extra)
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
        try:
            obs['accepted_delta'] = metric(m1[1], 'zl4_conns_accepted') - metric(m0[1], 'zl4_conns_accepted')
        except wv.MetricsError as e:
            obs['metrics_error'] = str(e)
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
    raw = px.trace.read_text()
    obs.update(rc=rc, stop_seconds=round(time.monotonic() - t, 3), warns=[ln for ln in px.text().splitlines() if ln.startswith('[warn')],
               errors=pw.errors(px.text())[-3:], stats_line='stats endpoint on' in px.text(),
               trace=trace_facts(raw), decision=decision_polls(raw), trace_file=str(px.trace), pid=px.pid)
    if full:
        idle.close()
        stream.close()
    obs['ports_free'] = [port_free(P)] + ([port_free(S)] if stats else [])
    return obs


def served(obs, stats=True):
    c = dict(serves=obs['serving'] and obs['exact'] == 24 and obs['each_once'], clean_exit=obs['rc'] == 0,
             ports_free_after=all(obs['ports_free']))
    if stats:
        # Two complete answers whose zl4_conns_accepted rose by exactly the
        # tagged connections made between them: an absent series is no 0.
        c['metrics_answer'] = obs['metrics'] == [200, 200] and obs['stats_line'] \
            and obs.get('accepted_delta') == obs['exact'] == 24
    return c


# ---------------------------------------------------------------------------
# cases
# ---------------------------------------------------------------------------

def case_valid(root):
    obs = serves(root, 'valid', conf(), full=True)
    checks = dict(served(obs),
                  conns_accepted_exact=obs.get('accepted_delta') == 24,
                  probes_each_6_to_14=len(obs.get('probes_1s', [])) == 2 and all(6 <= n <= 14 for n in obs['probes_1s']),
                  stop_status_0=obs['rc'] == 0, stop_within_4_5s=obs['rc'] == 0 and obs['stop_seconds'] <= 4.5)
    return obs, checks


def with_retry(root, name, bad, words, retry_text=None, retry_trace_poll=False, **kw):
    obs, checks, _ = refused(root, name, bad, words, **kw)
    again = serves(root, name + '-retry', retry_text or conf(), trace_poll=retry_trace_poll)
    checks.update({f'retry_{k}': v for k, v in served(again).items()})
    return dict(refused=obs, retry=again), checks


def case_stats_absent(root):
    return with_retry(root, 'stats_absent', conf(stats=f'{ABSENT}:{S}'), ['stats', 'ADDRNOTAVAIL'], ports=(P,))


def case_stats_taken(root):
    """The stats address itself held by a socket that is not zl4's: a plain
    listening socket of this driver, which takes no zl4 claim. Released, the
    very same address must serve on retry."""
    holder = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    # As any server would: without it, the TIME_WAIT of a connection it
    # accepted would block the retry's bind for a minute after the release.
    # A listening socket conflicts with a bind whatever its options.
    holder.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    holder.bind((L4, S))
    holder.listen(4)
    if port_free(S):
        raise RuntimeError('precondition: the held stats port is still bindable')
    try:
        obs, checks, _ = refused(root, 'stats_taken', conf(), ['stats', f'{L4}:{S}', 'ADDRINUSE'], ports=(P,))
        # The holder still owns its port: the refused start took nothing from
        # it. The scraper's connections queued on it are drained first.
        holder.settimeout(0.05)
        while True:
            try:
                holder.accept()[0].close()
            except OSError:
                break
        holder.settimeout(1)
        try:
            probe = socket.create_connection((L4, S), timeout=1)
            c, _ = holder.accept()
            c.close()
            probe.close()
            checks['holder_still_owns_port'] = True
        except OSError:
            checks['holder_still_owns_port'] = False
    finally:
        holder.close()
    checks['port_free_after_release'] = port_free(S)
    again = serves(root, 'stats_taken-retry', conf())
    checks.update({f'retry_{k}': v for k, v in served(again).items()})
    return dict(refused=obs, retry=again), checks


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


# #178: the activation decision reads the stop signals once more. Zig's
# `linux.poll` is the `poll` syscall where the arch has one (x86_64) and
# `ppoll` where it has not (aarch64). `StopSignals.open`'s probe is the
# wait's own poll (two descriptors and the wait's timeout), told apart from
# the wait only by its second descriptor: a number never open, so the poll
# answers POLLNVAL at once, where the wait has -1 or the policy socket. The
# main thread's first zero-timeout one-descriptor poll on the signalfd
# after it is the decision's. Other polls of the main thread come before or between them
# (the stats endpoint's start-up test of a scrape's client I/O), and strace
# counts `when` per thread over every call of the syscall, so each case
# first calibrates: an unmodified run of the same configuration with the
# poll traced gives the decision poll's ordinal among the main thread's
# polls (`decision_ordinal`). The faulted run injects at that ordinal and
# requires the trace to show that very call injected. The number of polls
# before it is not quite fixed: now and then a run has one more or less.
# Such a run injected something else and says nothing, so it is made again,
# calibration included, twice at most (`missed`). A third miss fails the row.
POLL_BY_ARCH = {'aarch64': 'ppoll', 'x86_64': 'poll'}
POLL = POLL_BY_ARCH.get(os.uname().machine, '')
NEVER_OPEN = 2**31 - 1  # the probe's second descriptor (main.zig `never_open`)
# The arguments after the descriptors of the probe and of the wait, as strace
# prints them: two descriptors, 200 ms.
WAIT_ARGS = {'ppoll': r'2, \{tv_sec=0, tv_nsec=200000000\}, ', 'poll': r'2, 200\)'}
# The injected decision poll's result, as strace prints it.
DECISION_RESULT = {'fault': r'^-1 EPERM \(.*\(INJECTED\)$', 'unreadable': r'^1 .*\(INJECTED\)$',
                   'eintr': r'^-1 EINTR \(.*\(INJECTED\)$'}


def decision_polls(trace, name=None):
    """The main thread's one-descriptor polls on its signalfd (the thread and
    descriptor of the successful `signalfd4`), in order: zero timeout,
    injected, result; its first poll there of the probe's shape (`open`'s
    probe) and whether that answered at once; and how many calls of that syscall were injected anywhere."""
    name = name or POLL
    cs, _ = calls(trace)
    sfd = main = None
    for _, tid, n, text in cs:
        m = re.search(r'\)\s+= (\d+)$', text.rstrip()) if n == 'signalfd4' else None
        if m:
            sfd, main = m.group(1), tid
            break
    polls, injected, main_injected, ordinal, injected_ordinals, probe = [], 0, 0, 0, [], None
    for _, tid, n, text in cs:
        if n != name:
            continue
        inj = text.rstrip().endswith('(INJECTED)')
        injected += inj
        main_injected += inj and tid == main
        if main is not None and tid == main:
            ordinal += 1  # this call's `when` for strace
            if inj:
                injected_ordinals.append(ordinal)
        if sfd is not None and tid == main and probe is None and \
                re.match(rf'{name}\(\[\{{fd={sfd}, events=POLLIN\}}, \{{fd={NEVER_OPEN}, events=POLLIN\}}\], {WAIT_ARGS[name]}', text):
            res = re.search(r'\)\s+= (.*)$', text.rstrip())
            probe = dict(injected=inj, ordinal=ordinal, result=res.group(1) if res else None,
                         at_once=re.search(rf'\)\s+= 1 \(\[\{{fd={NEVER_OPEN}, revents=POLLNVAL\}}\]', text) is not None)
            continue
        if sfd is None or tid != main or not text.startswith(f'{name}([{{fd={sfd}, events=POLLIN}}], 1, '):
            continue
        if name == 'ppoll':
            zero = text.startswith(f'ppoll([{{fd={sfd}, events=POLLIN}}], 1, {{tv_sec=0, tv_nsec=0}}, ')
        else:
            zero = text.startswith(f'poll([{{fd={sfd}, events=POLLIN}}], 1, 0)')
        res = re.search(r'\)\s+= (.*)$', text.rstrip())
        polls.append(dict(zero=zero, injected=inj, result=res.group(1) if res else None, ordinal=ordinal))
    zeros = [q['ordinal'] for q in polls if q['zero'] and probe is not None and q['ordinal'] > probe['ordinal']]
    return dict(syscall=name, signalfd=sfd, main=main, probe=probe, polls=polls[:4], injected_total=injected,
                injected_main=main_injected, injected_ordinals=injected_ordinals,
                main_polls=ordinal, decision_ordinal=zeros[0] if zeros else None)


def calibrated(d):
    """The decision poll's ordinal from an unmodified run's `decision_polls`:
    the probe (two descriptors, answered at once), then the decision poll as the first
    one-descriptor poll on the signalfd, zero-timeout, and nothing injected
    anywhere. None when the trace does not show that."""
    p, pr = d['polls'], d.get('probe')
    ok = (d['signalfd'] is not None and d['injected_total'] == 0 and pr is not None and pr['at_once'] and len(p) >= 1 and p[0]['zero']
          and p[0]['ordinal'] > pr['ordinal'] and d['decision_ordinal'] == p[0]['ordinal'])
    return d['decision_ordinal'] if ok else None


def decision_injected(d, scenario):
    """Exactly one injection on the main thread, and it is the decision's
    poll: the first one-descriptor poll on the signalfd, zero-timeout,
    after an uninjected probe, answering as `scenario` expects; for
    `eintr`, a second such poll, uninjected (the retry). strace counts
    `when` per thread, so a thread that lives long enough to poll twice is
    injected too: only a run that serves (`eintr`) gets there, and its
    other injections are EINTR, reported in the row (`injected_total`); a
    refused run must show none."""
    p, pr = d['polls'], d.get('probe')
    others = d['injected_total'] - d['injected_main']
    ok = (d['signalfd'] is not None and d['injected_main'] == 1 and pr is not None and not pr['injected'] and pr['at_once'] and len(p) >= 1
          and p[0]['ordinal'] > pr['ordinal']
          and d.get('injected_ordinals') == [p[0].get('ordinal')] and (others == 0 or scenario == 'eintr')
          and p[0]['zero'] and p[0]['injected']
          and re.search(DECISION_RESULT[scenario], p[0]['result'] or '') is not None)
    if scenario == 'eintr':
        ok = ok and len(p) >= 2 and p[1]['zero'] and not p[1]['injected']
    return bool(ok)


def need_poll():
    if not POLL:
        raise RuntimeError(f'no poll syscall known for {os.uname().machine}: the decision cases cannot target it')


_SIG = '{pid} signalfd4(-1, [INT QUIT TERM], 8, SFD_CLOEXEC) = 5\n'
_PP = '{pid} ppoll([{{fd={fd}, events=POLLIN}}], 1, {{tv_sec=0, tv_nsec={ns}}}, NULL, 8) = {res}\n'
_PX = '{pid} poll([{{fd={fd}, events=POLLIN}}], 1, {ms}) = {res}\n'
# `StopSignals.open`'s probe, the wait's own poll: written as a poll whose
# timeout is 'P' in the builders below.
_PP2 = '{pid} ppoll([{{fd={fd}, events=POLLIN}}, {{fd=2147483647, events=POLLIN}}], 2, {{tv_sec=0, tv_nsec=200000000}}, NULL, 8) = {res}\n'
_PX2 = '{pid} poll([{{fd={fd}, events=POLLIN}}, {{fd=2147483647, events=POLLIN}}], 2, 200) = {res}\n'
EPERM_I, EINTR_I = '-1 EPERM (Operation not permitted) (INJECTED)', '-1 EINTR (Interrupted system call) (INJECTED)'


def _arm(*polls, pid=101):
    """An aarch64 trace: signalfd 5 on `pid`, then (pid, fd, ns, result) ppolls."""
    return _SIG.format(pid=pid) + ''.join((_PP2 if n == 'P' else _PP).format(pid=p, fd=f, ns=n, res=r) for p, f, n, r in polls)


def _x86(*polls, pid=101):
    return _SIG.format(pid=pid) + ''.join((_PX2 if m == 'P' else _PX).format(pid=p, fd=f, ms=m, res=r) for p, f, m, r in polls)


T0, PROBED = '0 (Timeout)', '1 ([{fd=2147483647, revents=POLLNVAL}])'
DECISION_SELFTEST = [
    # (name, trace, syscall, scenario, expected decision_injected)
    ('arm fault, as on the floor', _arm((101, 5, 'P', PROBED), (101, 5, 0, EPERM_I)), 'ppoll', 'fault', True),
    ('arm unreadable', _arm((101, 5, 'P', PROBED), (101, 5, 0, '1 (left {tv_sec=0, tv_nsec=0}) (INJECTED)')), 'ppoll', 'unreadable', True),
    ('arm eintr then retry', _arm((101, 5, 'P', PROBED), (101, 5, 0, EINTR_I), (101, 5, 0, T0)), 'ppoll', 'eintr', True),
    ('x86 fault', _x86((101, 5, 'P', PROBED), (101, 5, 0, EPERM_I)), 'poll', 'fault', True),
    ('x86 unreadable', _x86((101, 5, 'P', PROBED), (101, 5, 0, '1 (INJECTED)')), 'poll', 'unreadable', True),
    ('x86 eintr then retry', _x86((101, 5, 'P', PROBED), (101, 5, 0, EINTR_I), (101, 5, 0, T0)), 'poll', 'eintr', True),
    ('absent injection', _arm((101, 5, 'P', PROBED), (101, 5, 0, T0)), 'ppoll', 'fault', False),
    ('x86 trace read as ppoll (wrong syscall)', _x86((101, 5, 'P', PROBED), (101, 5, 0, EPERM_I)), 'ppoll', 'fault', False),
    ('arm trace read as poll (wrong syscall)', _arm((101, 5, 'P', PROBED), (101, 5, 0, EPERM_I)), 'poll', 'fault', False),
    ('injected on a worker thread', _arm((101, 5, 'P', PROBED), (102, 7, 50000000, EPERM_I), (101, 5, 0, T0)), 'ppoll', 'fault', False),
    ('injected into the open probe', _arm((101, 5, 'P', EPERM_I), (101, 5, 0, T0)), 'ppoll', 'fault', False),
    ('the probe sat out its timeout', _arm((101, 5, 'P', T0), (101, 5, 0, EPERM_I)), 'ppoll', 'fault', False),
    ('injected on another descriptor', _arm((101, 5, 'P', PROBED), (101, 9, 0, EPERM_I)), 'ppoll', 'fault', False),
    ('injected into a waiting poll', _arm((101, 5, 'P', PROBED), (101, 5, 200000000, EPERM_I)), 'ppoll', 'fault', False),
    ('x86 injected into a waiting poll', _x86((101, 5, 'P', PROBED), (101, 5, 200, EPERM_I)), 'poll', 'fault', False),
    ('a refused run with another thread injected', _arm((101, 5, 'P', PROBED), (101, 5, 0, EPERM_I), (102, 7, 0, EPERM_I)), 'ppoll', 'fault', False),
    ('two injections on the main thread', _arm((101, 5, 'P', PROBED), (101, 5, 0, EINTR_I), (101, 5, 0, EINTR_I), (101, 5, 0, T0)), 'ppoll', 'eintr', False),
    ('eintr, a serving aux thread injected too (as on the floor)', _arm((101, 5, 'P', PROBED), (101, 5, 0, EINTR_I), (101, 5, 0, T0), (103, 6, 200000000, EINTR_I)), 'ppoll', 'eintr', True),
    ('eintr never retried', _arm((101, 5, 'P', PROBED), (101, 5, 0, EINTR_I)), 'ppoll', 'eintr', False),
    ('wrong result for the scenario', _arm((101, 5, 'P', PROBED), (101, 5, 0, EINTR_I), (101, 5, 0, T0)), 'ppoll', 'fault', False),
    ('no signalfd', _PP.format(pid=101, fd=5, ns=0, res=T0) + _PP.format(pid=101, fd=5, ns=0, res=EPERM_I), 'ppoll', 'fault', False),
    # The main thread polls other descriptors before and between (as with
    # the stats endpoint's start-up test, fd 7): the decision is still its
    # first zero-timeout one-descriptor signalfd poll after the probe, at
    # whatever ordinal.
    ('arm fault, extra polls before and between',
     _arm((101, 9, 0, T0), (101, 5, 'P', PROBED), (101, 7, 200000000, '1 ([{fd=7, revents=POLLIN}], left {tv_sec=0, tv_nsec=199999000})'),
          (101, 5, 0, EPERM_I)), 'ppoll', 'fault', True),
    ('x86 eintr, extra polls before and between',
     _x86((101, 9, 0, T0), (101, 5, 'P', PROBED), (101, 7, 200, '1 ([{fd=7, revents=POLLIN}])'), (101, 5, 0, EINTR_I), (101, 5, 0, T0)),
     'poll', 'eintr', True),
    ('arm injected into the poll between (the old when=2, as on the merge)',
     _arm((101, 5, 'P', PROBED), (101, 7, 200000000, EPERM_I), (101, 5, 0, T0)), 'ppoll', 'fault', False),
    ('x86 injected into the poll between',
     _x86((101, 5, 'P', PROBED), (101, 7, 200, EPERM_I), (101, 5, 0, T0)), 'poll', 'fault', False),
]

# (name, unmodified trace, syscall, expected calibrated ordinal)
ORDINAL_SELFTEST = [
    ('arm, nothing between', _arm((101, 5, 'P', PROBED), (101, 5, 0, T0)), 'ppoll', 2),
    ('arm, stats test between, as on the merge',
     _arm((101, 5, 'P', PROBED), (101, 7, 200000000, '1 ([{fd=7, revents=POLLIN}], left {tv_sec=0, tv_nsec=199999000})'),
          (101, 5, 0, T0)), 'ppoll', 3),
    ('x86, polls before and between, a worker polling meanwhile',
     _x86((101, 9, 0, T0), (101, 5, 'P', PROBED), (102, 5, 0, T0), (101, 7, 200, '1 ([{fd=7, revents=POLLIN}])'), (101, 5, 0, T0)),
     'poll', 4),
    ('a waiting signalfd poll between: not the shape the cases verify',
     _arm((101, 5, 'P', PROBED), (101, 5, 200000000, T0), (101, 5, 0, T0)), 'ppoll', None),
    ('only the probe', _arm((101, 5, 'P', PROBED), (101, 7, 0, T0)), 'ppoll', None),
    ('something injected: not a calibration', _arm((101, 5, 'P', PROBED), (101, 5, 0, EINTR_I)), 'ppoll', None),
    ('no signalfd', _PP.format(pid=101, fd=5, ns=0, res=T0) * 2, 'ppoll', None),
    ('the probe sat out its timeout', _arm((101, 5, 'P', T0), (101, 5, 0, T0)), 'ppoll', None),
    ('the wait itself (second descriptor -1) is not the probe',
     (_arm((101, 5, 'P', T0)) + _PP.format(pid=101, fd=5, ns=0, res=T0)).replace('{fd=2147483647, events=POLLIN}', '{fd=-1}'), 'ppoll', None),
    ('a one-descriptor probe, as before #177 asked the wait\'s shape: no probe',
     _arm((101, 5, 0, T0), (101, 5, 0, T0)), 'ppoll', None),
]


RESTARTED = '? ERESTARTSYS (To be restarted if SA_RESTART is set)'
# (name, trace, syscall, whether the start's probe is one call answered at once)
PROBED_SELFTEST = [
    ('one probe', _arm((101, 5, 'P', PROBED)), 'ppoll', True),
    ('one that the kernel began twice, as on a busy host', _arm((101, 5, 'P', RESTARTED), (101, 5, 'P', PROBED)), 'ppoll', True),
    ('the same on x86', _x86((101, 5, 'P', RESTARTED), (101, 5, 'P', PROBED)), 'poll', True),
    ('two probes', _arm((101, 5, 'P', PROBED), (101, 5, 'P', PROBED)), 'ppoll', False),
    ('one that was begun and never answered', _arm((101, 5, 'P', RESTARTED)), 'ppoll', False),
    ('one that sat out its timeout', _arm((101, 5, 'P', T0)), 'ppoll', False),
]


def calibrate(root, name):
    """An unmodified, serving run of the decision cases' configuration with
    the poll traced: its checks and the decision poll's ordinal."""
    need_poll()
    obs = serves(root, f'{name}-calibration', conf(), trace_poll=True)
    k = calibrated(obs['decision'])
    if k is None:
        raise RuntimeError(f"calibration: no decision poll in an unmodified run: {obs['decision']}")
    return obs, k, {f'calibration_{c}': v for c, v in served(obs).items()}


def decision_case(root, name, inject, scenario, words=None):
    missed = []
    while True:
        out, checks, d, k = decision_run(root, name + (f'-again{len(missed)}' if missed else ''), inject, words)
        hit = d['injected_ordinals'] == [k] and d['decision_ordinal'] == k
        if hit or len(missed) == 2:
            break
        missed.append(dict(calibrated=k, injected=d['injected_ordinals'], decision=d['decision_ordinal']))
    out['missed'] = missed
    # What zl4 made of the fault: asked where the fault met its call. Where it
    # did not, that is what the row failed.
    checks['decision_poll_injected'] = not hit or decision_injected(d, scenario)
    checks['injected_at_calibrated_ordinal'] = hit
    return out, checks


def decision_run(root, name, inject, words):
    """A calibration and the faulted run at its ordinal: what was seen, its
    checks, the faulted run's trace, and the ordinal."""
    cal, k, checks = calibrate(root, name)
    args = ['-e', f'inject={POLL}:{inject}:when={k}']
    if words is None:  # the run serves (eintr)
        obs = serves(root, name, conf(), strace_args=args)
        checks.update(served(obs))
        d, out = obs['decision'], dict(obs, calibration=cal['decision'], when=k)
    else:
        out, more = with_retry(root, name, conf(), words, strace_args=args)
        checks.update(more)
        d = out['refused']['decision']
        out.update(calibration=cal['decision'], when=k)
    return out, checks, d, k


def case_decision_poll_fault(root):
    """The decision's poll on the signalfd fails: the stop signals cannot be
    verified, so the start is refused before serving, named."""
    return decision_case(root, 'decision_poll_fault', 'error=EPERM', 'fault', ['activation decision', 'PERM'])


def case_decision_poll_unreadable(root):
    """The decision's poll answers ready without POLLIN (retval 1, revents
    left 0): nothing verifiable to read, so refused, named; a blocking
    read there would hang the start."""
    return decision_case(root, 'decision_poll_unreadable', 'retval=1', 'unreadable', ['activation decision', 'POLLIN'])


def case_decision_poll_eintr(root):
    """An interrupted decision poll is asked again: the run serves."""
    out, checks = decision_case(root, 'decision_poll_eintr', 'error=EINTR', 'eintr')
    checks['decision_poll_injected_and_retried'] = checks.pop('decision_poll_injected')
    return out, checks


def case_signal_staged(root):
    """SIGTERM while staged with health and stats configured: the health
    thread's spawn (the main thread's second clone, one worker) is held
    1.5 s; the signal comes 0.7 s in. Nothing served: no data, no probe,
    no scrape answered."""
    obs, checks, _ = refused(root, 'signal_staged', conf(), [], stop_signal_at=0.7,
                             strace_args=['-e', 'inject=clone:delay_enter=1500000:when=2'])
    return obs, checks


def case_signal_at_probe(root):
    """SIGTERM queued while the start's probe of the stop signals is held
    1.5 s (at its calibrated ordinal): the probe sees it, takes nothing, and
    the activation decision finds it, so the run stops before serving."""
    cal, _, checks = calibrate(root, 'signal_at_probe')
    k = cal['decision']['probe']['ordinal']
    obs, more, _ = refused(root, 'signal_at_probe', conf(), [], stop_signal_at=0.7,
                           strace_args=['-e', f'inject={POLL}:delay_enter=1500000:when={k}'])
    checks.update(more)
    d = obs['decision']
    sfd, pr, p = d['signalfd'], d['probe'] or {}, d['polls']
    checks['held_probe_saw_the_signal'] = (pr.get('ordinal') == k and (pr.get('result') or '').endswith('(DELAYED)')
                                           and pr['result'].startswith(f'2 ([{{fd={sfd}, revents=POLLIN}}, '))
    checks['decision_found_it_still_queued'] = (len(p) == 1 and p[0]['zero']
                                                and (p[0]['result'] or '').startswith(f'1 ([{{fd={sfd}, revents=POLLIN}}]'))
    return dict(stopped=obs, calibration=cal['decision']), checks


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


# Syscall numbers for the seccomp filters below: Zig's `linux.poll` is
# `ppoll` on aarch64 and `poll` on x86_64 (POLL_BY_ARCH).
SYSCALL_NR = dict(seccomp={'aarch64': 277, 'x86_64': 317}, connect={'aarch64': 203, 'x86_64': 42},
                  accept4={'aarch64': 242, 'x86_64': 288}, read={'aarch64': 63, 'x86_64': 0},
                  write={'aarch64': 64, 'x86_64': 1}, poll={'aarch64': 73, 'x86_64': 7})
RET_ERRNO, RET_USER_NOTIF, RET_ALLOW = 0x00050000, 0x7fc00000, 0x7fff0000
EPERM, EIO, EPIPE = 1, 5, 32


def seccomp_arg(call, action, arg=None, value=None, listener=None):
    """preexec_fn installing a filter that answers `call` with `action`,
    only where argument `arg` (its low 32 bits) is `value` when given, and
    lets everything else through. With `listener` (a socket), the filter's
    user-notification descriptor is sent over it."""
    m = os.uname().machine
    arch = {'aarch64': 0xC00000B7, 'x86_64': 0xC000003E}[m]
    ld, jeq, ret = 0x20, 0x15, 0x06
    prog = [(ld, 0, 0, 4), (jeq, 1, 0, arch), (ret, 0, 0, 0x80000000), (ld, 0, 0, 0)]
    if arg is None:
        prog += [(jeq, 0, 1, SYSCALL_NR[call][m]), (ret, 0, 0, action), (ret, 0, 0, RET_ALLOW)]
    else:
        prog += [(jeq, 0, 3, SYSCALL_NR[call][m]), (ld, 0, 0, 16 + 8 * arg), (jeq, 0, 1, value),
                 (ret, 0, 0, action), (ret, 0, 0, RET_ALLOW)]
    raw = b''.join(struct.pack('HBBI', *f) for f in prog)
    buf = ctypes.create_string_buffer(raw)

    class Fprog(ctypes.Structure):
        _fields_ = [('len', ctypes.c_ushort), ('filter', ctypes.c_void_p)]
    fp = Fprog(len(prog), ctypes.addressof(buf))
    libc = ctypes.CDLL(None, use_errno=True)
    flags = 1 << 3 if listener else 0  # SECCOMP_FILTER_FLAG_NEW_LISTENER

    def install():
        if libc.prctl(38, 1, 0, 0, 0) != 0:
            os._exit(98)
        fd = libc.syscall(SYSCALL_NR['seccomp'][m], 1, flags, ctypes.byref(fp))
        if fd < 0:
            os._exit(98)
        if listener:
            socket.send_fds(listener, [b'L'], [fd])
            os.close(fd)
    install.keep = (buf, fp)
    return install


def stop_signal_polls(trace, poll=POLL):
    """The main thread's two-descriptor polls whose first descriptor is its
    signalfd (the wait's shape, and #177's start-up probe of it), in order:
    the second descriptor, whether the other arguments are the wait's, and
    the result (a call the kernel restarted, after ERESTARTNOHAND, shows the
    time that was left, and is the same call); and the one-descriptor polls
    of any thread that returned an error."""
    cs, _ = calls(trace)
    sfd = main = None
    for _, tid, n, text in cs:
        m = re.search(r'\)\s+= (\d+)$', text.rstrip()) if n == 'signalfd4' else None
        if m:
            sfd, main = m.group(1), tid
            break
    two, one_refused = [], []
    for _, tid, n, text in cs:
        if n != poll:
            continue
        res = re.search(r'\)\s+= (.*)$', text.rstrip())
        res = res.group(1) if res else None
        if re.match(rf'{poll}\(\[\{{fd={sfd}, events=POLLIN\}}, \{{fd=-?\d+[^\]]*\], 2, ', text) and tid == main:
            two.append(dict(second=int(re.search(r', \{fd=(-?\d+)', text).group(1)), result=res,
                            wait_args=re.search(rf'\], {WAIT_ARGS[poll]}', text) is not None
                            or bool(two) and (two[-1]['result'] or '').startswith('? ERESTARTNOHAND')))
        elif re.search(r'\], 1, ', text) and res and res.startswith('-1 E'):
            one_refused.append(text[:120])
    waits = [c for c in two if c['second'] != NEVER_OPEN]
    return dict(signalfd=sfd, main=main, two_fd=two[:6], two_fd_n=len(two), one_fd_refused=one_refused[:3],
                probes=[c for n, c in enumerate(two) if c['second'] == NEVER_OPEN and not restarted(two[n:n + 2])], waits_n=len(waits),
                waits_refused=sum((c['result'] or '').startswith('-1 EPERM') for c in waits),
                same_args=bool(two) and all(c['wait_args'] for c in two))


def restarted(two):
    """Whether the first of these two calls is the second as the kernel began
    it: a signal came, and it made the same call again by itself."""
    return len(two) == 2 and (two[0]['result'] or '').startswith('? ERESTARTSYS') and \
        all(two[0][k] == two[1][k] for k in ('second', 'wait_args'))


def probed_once(p):
    """The start's one probe answered at once, before every wait."""
    return (len(p['probes']) == 1 and p['two_fd'][0]['second'] == NEVER_OPEN
            and (p['probes'][0]['result'] or '').startswith(f'1 ([{{fd={NEVER_OPEN}, revents=POLLNVAL}}]'))


def case_signals_wait_refused(root):
    """From exec, a seccomp filter answers EPERM to every poll of two
    descriptors, the shape of the stop signals' wait (the signalfd and the
    policy socket, or -1), and to nothing else. The refused call must be the
    start's probe, and the retry's trace must show the probe and the waits
    with the same arguments but for the second descriptor's number. A run could never read a stop
    signal, so the start is refused before serving, named; a retry without
    the filter serves."""
    need_poll()
    install = seccomp_arg('poll', RET_ERRNO | EPERM, arg=1, value=2)
    out, checks = with_retry(root, 'signals_wait_refused', conf(health=False), ['signalfd', 'poll', 'PERM'],
                             retry_text=conf(health=False), retry_trace_poll=True, preexec_fn=install, trace_poll=True)
    p = stop_signal_polls(Path(out['refused']['trace_file']).read_text())
    out['refused']['stop_signal_polls'] = p
    checks['probe_refused_in_trace'] = (p['two_fd_n'] == 1 and len(p['probes']) == 1 and p['same_args']
                                        and (p['probes'][0]['result'] or '').startswith('-1 EPERM'))
    checks['no_one_fd_poll_refused'] = p['one_fd_refused'] == []
    q = stop_signal_polls(Path(out['retry']['trace_file']).read_text())
    out['retry']['stop_signal_polls'] = q
    checks['retry_probe_answered_at_once'] = probed_once(q)
    checks['retry_waits_make_the_probed_call'] = q['waits_n'] >= 1 and q['same_args']
    return out, checks


def case_signals_wait_fault(root):
    """After the serving receipt, a seccomp user-notification supervisor
    answers the stop signals' two-descriptor poll with EPERM for 1.2 s, then
    lets it through again. Meanwhile the run serves; the log names the
    failed wait once (not once per poll), and says when it works again; the
    run's stop policy is unchanged, and SIGTERM after the fault stops it with
    status 0."""
    need_poll()
    import stats_endpoint as se  # its Supervisor; imported here, it imports this module
    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    sup = se.Supervisor(parent)
    sup.errno = EPERM
    try:
        px = launch(root, 'signals_wait_fault', conf(health=False), trace_poll=True,
                    preexec_fn=seccomp_arg('poll', RET_USER_NOTIF, arg=1, value=2, listener=child))
    finally:
        child.close()
    sup.pid = px.pid
    obs = {}
    try:
        end = time.monotonic() + 6
        while '] serving:' not in px.text() and time.monotonic() < end and px.p.poll() is None:
            time.sleep(0.01)
        obs['serving'] = '] serving:' in px.text()
        if obs['serving']:
            time.sleep(0.3)
            obs['before'] = dict(sup.counts)
            sup.fault = True
            t = time.monotonic()
            exact = 0
            for k in range(12):
                tag = f'signals_wait_fault-d{k}'
                exact += pw.exchange('tcp', L4, P, tag)[0] in (f'A:{tag}', f'B:{tag}')
            obs['during_scrape'] = http_get(S)[0]
            time.sleep(max(0, 1.2 - (time.monotonic() - t)))
            obs['during_exact'] = exact
            obs['during'] = dict(sup.counts)
            obs['log_during'] = [ln for ln in px.text().splitlines() if 'signalfd' in ln][-3:]
            sup.fault = False
            time.sleep(0.01)  # one more may have failed since the count
            obs['during']['faulted'] = sup.counts['faulted']
            time.sleep(0.6)
            obs['after'] = dict(sup.counts)
        t = time.monotonic()
        obs['rc'] = px.stop(wait=5)
        obs['stop_seconds'] = round(time.monotonic() - t, 3)
    finally:
        sup.done.set()
        sup.thread.join(2)
        obs['supervisor'] = dict(joined=not sup.thread.is_alive(), error=sup.error)
        parent.close()
        if sup.fd is not None:
            os.close(sup.fd)
    log = px.text()
    named = [ln for ln in log.splitlines() if 'signalfd' in ln and 'PERM' in ln]
    again = [ln for ln in log.splitlines() if 'signalfd' in ln and 'again' in ln]
    obs.update(named=named[:3], again=again[:3], errors=pw.errors(log)[-3:])
    b, d, a = (obs.get(k) or {} for k in ('before', 'during', 'after'))
    p = obs['stop_signal_polls'] = stop_signal_polls(px.trace.read_text())
    checks = dict(supervised=sup.fd is not None and px.pid is not None,
                  supervisor_alive_throughout=obs['supervisor'] == dict(joined=True, error=None),
                  serves=obs['serving'],
                  supervisor_passed_before=b.get('continued', 0) >= 1 and b.get('faulted') == 0,
                  supervisor_faulted_during=d.get('faulted', 0) >= 3,
                  probe_untouched=probed_once(p) and p['same_args'],
                  every_fault_met_the_wait=d.get('faulted', 0) > 0 and p['waits_refused'] == a.get('faulted'),
                  relays_exact_during=obs.get('during_exact') == 12,
                  metrics_during=obs.get('during_scrape') == 200,
                  named_during=len([ln for ln in obs.get('log_during', []) if 'PERM' in ln]) == 1,
                  named_once=len(named) == 1,
                  says_again=len(again) == 1,
                  supervisor_passed_after=a.get('continued', 0) > d.get('continued', 0) and a.get('faulted') == d.get('faulted'),
                  stop_status_0=obs.get('rc') == 0, stop_within_1_5s=obs.get('stop_seconds', 9) <= 1.5)
    return obs, checks


START_ROUNDS, START_BOUND_MS = 9, 100


def first_reply(root, k):
    """One start without strace: ms from just before fork and exec to the
    first correct reply, a client asking all along; and the exit status."""
    d = Path(root) / f'start{k}'
    d.mkdir()
    (d / 'zl4.conf').write_text(conf())
    libc = ctypes.CDLL(None)
    with (d / 'zl4.log').open('w') as out:
        t0 = time.monotonic()
        p = subprocess.Popen([EXE, '-c', d / 'zl4.conf'], stdout=out, stderr=out,
                             preexec_fn=lambda: libc.prctl(1, signal.SIGKILL, 0, 0, 0))  # PR_SET_PDEATHSIG
    ms, n, wrong = None, 0, []
    try:
        while ms is None and time.monotonic() < t0 + 5 and p.poll() is None:
            tag = f'start{k}-{n}'
            n += 1
            reply, _ = pw.exchange('tcp', L4, P, tag)
            if reply in (f'A:{tag}', f'B:{tag}'):
                ms = round((time.monotonic() - t0) * 1000, 2)
            elif reply:
                wrong.append(reply)
            else:
                time.sleep(0.0005)
        p.send_signal(signal.SIGTERM)
        rc = p.wait(5)
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()
    return dict(ms=ms, asked=n, wrong=wrong[:3], rc=rc)


def case_start_time(root):
    """No start-up check sits out a timeout: with health and stats on, the
    median of nine starts answers a client within 100 ms of exec. #177's
    first probe of the stop signals' wait slept that poll's whole 200 ms in
    every start, twice this bound."""
    rounds = [first_reply(root, k) for k in range(START_ROUNDS)]
    ms = sorted(r['ms'] for r in rounds if r['ms'] is not None)
    obs = dict(rounds=rounds, bound_ms=START_BOUND_MS)
    if ms:
        obs.update(min_ms=ms[0], median_ms=ms[len(ms) // 2], max_ms=ms[-1])
    return obs, dict(every_start_answers=len(ms) == START_ROUNDS and not any(r['wrong'] for r in rounds),
                     clean_stops=all(r['rc'] == 0 for r in rounds),
                     median_within_bound=len(ms) == START_ROUNDS and obs['median_ms'] <= START_BOUND_MS)


def case_health_connect_denied(root):
    """From exec, a seccomp filter answers every connect(2) with EPERM. With
    a TCP listener only connect(2) is the health checker's alone (relays
    connect through io_uring). No check could ever be issued, so the start
    is refused before serving, naming the checker; a retry without the
    filter serves and probes both backends."""
    install = seccomp_arg('connect', RET_ERRNO | EPERM)
    obs, checks, _ = refused(root, 'health_connect_denied', conf(), ['health checker', 'connect', 'PERM'],
                             preexec_fn=install, trace_extra='connect')
    cs, _ = calls(Path(obs['trace_file']).read_text())
    conns = [(tid, text[:140]) for _, tid, n, text in cs if n == 'connect']
    obs['connects'] = conns[:4]
    checks['connect_refused_in_trace'] = bool(conns) and all(re.search(r'= -1 EPERM', t) for _, t in conns)
    again = serves(root, 'health_connect_denied-retry', conf(), full=True, trace_extra='connect')
    checks.update({f'retry_{k}': v for k, v in served(again).items()})
    checks['retry_probes_each_6_to_14'] = len(again.get('probes_1s', [])) == 2 and all(6 <= n <= 14 for n in again['probes_1s'])
    return dict(refused=obs, retry=again), checks


CASES = dict(valid=case_valid, stats_taken=case_stats_taken, stats_absent=case_stats_absent, stats_denied=case_stats_denied,
             signals_refused=case_signals_refused, thread_spawn=case_thread_spawn,
             transparent=case_transparent, tuning_denied=case_tuning_denied,
             decision_poll_fault=case_decision_poll_fault, decision_poll_unreadable=case_decision_poll_unreadable,
             decision_poll_eintr=case_decision_poll_eintr, signal_staged=case_signal_staged, signal_at_probe=case_signal_at_probe,
             signals_wait_refused=case_signals_wait_refused, signals_wait_fault=case_signals_wait_fault,
             health_connect_denied=case_health_connect_denied, start_time=case_start_time)
EXE = None
BACKENDS = None


def main():
    global EXE, BACKENDS
    if sys.argv[1:] == ['--selftest']:
        return selftest()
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
