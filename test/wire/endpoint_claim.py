"""Process / Wire acceptance for #175: claim endpoint ownership before bind.

One case per invocation, in a fresh loopback-only network namespace, as a
non-root user without capabilities (see endpoint_claim.sh; CAP_NET_ADMIN in
`residual_transparent`). Every case prints
one JSON row: the identity of the binary and the booted kernel, what the peers
observed, what the OS observed, and the verdict. A failed precondition or a
driver error is an error row, never a pass.

Independent observers, none of them zl4's own accounting:
- tagged persistent UDP clients (unconnected sockets with a fixed source
  port) that record every request with the socket that sent it and every
  datagram with the socket that received it;
- backend recorders that log each tag with the source tuple they saw, so a
  client that changed upstream binding shows up as a changed tuple;
- after the last traffic has settled, `reconcile` holds both to one
  account: each request answered exactly once, at the socket that sent it,
  '<backend>:<tag>' from the VIP; no datagram at a socket that answers none
  of its own requests; and each recorder worked exactly the multiset of
  requests it was expected to (a swapped recipient, duplicate backend work
  or a request worked elsewhere fails; `--selftest` plants each);
- strace of every bind() a launched proxy makes;
- the kernel's own tables: /proc/net/udp{,6} for sockets bound to a port, a
  plain replacement bind without SO_REUSEPORT, and /proc/net/unix plus
  /proc/<pid>/fd for which process holds which abstract Unix name.

Contract (#175):
- refuse: with a real incumbent serving, a cooperating second zl4 whose plan
  intersects the incumbent's transport and port exits nonzero by itself
  before any AF_INET/AF_INET6 bind, and says which endpoint and which owner.
  Every tagged request sent before, during and after the attempt is answered
  exactly by the incumbent's backend from the address the client contacted,
  each client keeps the upstream tuple its backend saw at warm-up, and the
  contender's backend receives nothing.
- controls: another port and the other transport serve beside the incumbent
  without disturbing it; of two simultaneous starts exactly one serves; a
  multi-endpoint plan whose last claim fails releases the ones it took; after
  a verified withdrawal (process reaped, no socket on the port in the kernel
  table, no claim held) a successor serves the same clients.
- residual: a socket still bound to the port without holding a claim (what a
  retiring predecessor's listener looks like) refuses the start, so a freed
  claim is never taken as proof that the kernel has retired the old sockets;
  so does one on an address only a `transparent` listener can bind.
- limit: a process that does not take the claim can still join zl4's
  SO_REUSEPORT group after zl4 has bound. Recorded, not hidden: the claim
  coordinates zl4 runs, it does not fence other programs.
"""
import json
import os
import re
import selectors
import signal
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import plan_wire as pw  # noqa: E402  Proxy, conf, recorders, identity

P = 21000  # the incumbent's port; every case has its own namespace
A, B, R = 22001, 22002, 22003
L4 = '127.0.0.1'
CLIENTS = 64


def fam(host):
    return socket.AF_INET6 if ':' in host else socket.AF_INET


def norm(host):
    return host.split('%')[0]


class UdpRecorder:
    """A UDP backend that logs (tag, source tuple) and answers `name:tag`.
    With `reuseport` it is a same-user socket outside any claim."""

    def __init__(self, name, port, host=L4, reuseport=False):
        self.name = name
        self.seen = []
        self.lock = threading.Lock()
        self.sock = socket.socket(fam(host), socket.SOCK_DGRAM)
        if reuseport:
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        self.sock.bind((host, port))
        self.sock.settimeout(0.05)
        self.stop = False
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while not self.stop:
            try:
                data, peer = self.sock.recvfrom(2048)
            except (TimeoutError, socket.timeout):
                continue
            except OSError:
                return
            tag = data.decode(errors='replace')
            with self.lock:
                self.seen.append((tag, peer[:2]))
            try:
                self.sock.sendto(f'{self.name}:{tag}'.encode(), peer)
            except OSError:
                pass

    def tags(self):
        with self.lock:
            return [t for t, _ in self.seen]

    def tuples(self):
        """client index -> set of source tuples seen for its tags."""
        out = {}
        with self.lock:
            for tag, peer in self.seen:
                m = re.match(r'c(\d+)-', tag)
                if m:
                    out.setdefault(int(m.group(1)), set()).add(peer)
        return out

    def close(self):
        self.stop = True
        self.sock.close()


CLIENT_TAG = re.compile(r'c\d+-')


def reconcile(sent, got, vip, expect, worked):
    """The clients' ledger against every client socket and every backend
    recorder, after the last traffic; pure, so the selftest can plant
    defects. `sent`: (client index, tag) for every request; `got`: (index of
    the socket that received it, text, source) for every datagram any
    client socket received; `expect`: tag -> the backend that must work and
    answer it; `worked`: recorder name -> every client tag that recorder
    received. Returns the problems, each a list (all empty: exact):
      missing   a request with no answer at the socket that sent it;
      wrong     an answer at the sending socket that is not exactly
                '<backend>:<tag>' from the VIP;
      dup       a request answered more than once at its socket;
      stray     a datagram at a socket that answers none of that socket's
                own requests (a swapped recipient, a foreign or altered
                payload);
      work      a recorder whose client tags differ, as a multiset, from
                exactly the requests it was expected to work (duplicate
                backend work, a request worked elsewhere, or not at all)."""
    from collections import Counter
    mine = {}
    for i, tag in sent:
        mine.setdefault(i, set()).add(tag)
    answers, stray = {}, []
    for i, text, src in got:
        tag = text.split(':', 1)[-1]
        if tag in mine.get(i, ()):
            answers.setdefault((i, tag), []).append((text, src))
        else:
            stray.append((i, text, list(src)))
    missing, wrong, dup = [], [], []
    for i, tag in sent:
        a = answers.get((i, tag), [])
        if not a:
            missing.append(tag)
            continue
        if len(a) > 1:
            dup.append(tag)
        wrong += [(tag, text, list(src)) for text, src in a
                  if text != f'{expect.get(tag)}:{tag}' or (norm(src[0]), src[1]) != vip]
    work = []
    for name in sorted(set(worked) | set(expect.values())):
        have = Counter(worked.get(name, []))
        want = Counter(tag for _, tag in sent if expect.get(tag) == name)
        if have != want:
            work.append(dict(recorder=name, extra=sorted((have - want).elements())[:6], missing=sorted((want - have).elements())[:6]))
    return dict(missing=missing, wrong=wrong, dup=dup, stray=stray, work=work)


class Clients:
    """Persistent unconnected UDP clients, one fixed source port each. Every
    request is recorded with the socket that sent it, and every datagram
    with the socket that received it (`reconcile`)."""

    def __init__(self, host, port, n=CLIENTS):
        self.vip = (norm(host), port)
        self.socks = []
        self.sent = []  # (client index, tag)
        self.tagset = set()
        self.got = []  # (receiving client index, text, source)
        self.lock = threading.Lock()
        self.sel = selectors.DefaultSelector()
        for i in range(n):
            s = socket.socket(fam(host), socket.SOCK_DGRAM)
            s.bind(('::1' if ':' in host else L4, 0))
            s.setblocking(False)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
            self.sel.register(s, selectors.EVENT_READ, i)
            self.socks.append(s)
        self.stop = False
        self.thread = threading.Thread(target=self.loop, daemon=True)
        self.thread.start()

    def loop(self):
        while not self.stop:
            for key, _ in self.sel.select(0.05):
                while True:
                    try:
                        data, src = key.fileobj.recvfrom(2048)
                    except (BlockingIOError, InterruptedError):
                        break
                    except OSError:
                        break
                    text = data.decode(errors='replace')
                    with self.lock:
                        self.got.append((key.data, text, src[:2]))

    def send(self, i, label):
        tag = f'c{i}-{label}'
        with self.lock:
            if tag in self.tagset:
                raise RuntimeError(f'driver: tag {tag} sent twice')
            self.tagset.add(tag)
            self.sent.append((i, tag))
        try:
            self.socks[i].sendto(tag.encode(), self.vip)
        except OSError:
            pass
        return tag

    def round(self, label):
        return [self.send(i, label) for i in range(len(self.socks))]

    def answered(self):
        with self.lock:
            return {text.split(':', 1)[-1] for _, text, _ in self.got}

    def wait(self, tags, timeout=1.0):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if set(tags) <= self.answered():
                return True
            time.sleep(0.005)
        return False

    def settle(self, quiet=0.3, most=2.0):
        """After the last traffic: until no datagram has arrived for `quiet`
        seconds, so a late duplicate is counted."""
        end = time.monotonic() + most
        n = -1
        while time.monotonic() < end:
            with self.lock:
                now = len(self.got)
            if now == n:
                return
            n = now
            time.sleep(quiet)

    def audit(self, expect, recorders):
        """`reconcile` over every request these clients sent: `expect` maps
        each tag to the backend that must answer it (a name for all of
        them, or a dict), `recorders` names every backend recorder that
        could have received one. Call after `settle`."""
        with self.lock:
            sent, got = list(self.sent), list(self.got)
        if isinstance(expect, str):
            expect = {tag: expect for _, tag in sent}
        worked = {name: [t for t in r.tags() if CLIENT_TAG.match(t)] for name, r in recorders.items()}
        return reconcile(sent, got, self.vip, expect, worked)

    def close(self):
        self.stop = True
        self.thread.join(1)
        for s in self.socks:
            s.close()


# ---------------------------------------------------------------------------
# kernel-side observers
# ---------------------------------------------------------------------------

def sockets_on(port, proto='udp'):
    found = []
    for table in (f'/proc/net/{proto}', f'/proc/net/{proto}6'):
        try:
            rows = Path(table).read_text().splitlines()[1:]
        except FileNotFoundError:
            continue
        for row in rows:
            cols = row.split()
            if int(cols[1].rsplit(':', 1)[1], 16) == port:
                if proto == 'tcp' and cols[3] != '0A':  # LISTEN only
                    continue
                found.append(int(cols[9]))
    return found


def plain_bind_ok(port, proto='udp', host=L4):
    s = socket.socket(fam(host), socket.SOCK_DGRAM if proto == 'udp' else socket.SOCK_STREAM)
    try:
        if proto == 'tcp':
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, port))
        if proto == 'tcp':
            s.listen(1)
        return True
    except OSError:
        return False
    finally:
        s.close()


def abstract_names():
    """Abstract Unix names in this namespace -> pids holding them."""
    inodes = {}
    for row in Path('/proc/net/unix').read_text().splitlines()[1:]:
        cols = row.split()
        if len(cols) >= 8 and cols[7].startswith('@'):
            inodes[int(cols[6])] = cols[7]
    held = {}
    for pid in os.listdir('/proc'):
        if not pid.isdigit():
            continue
        try:
            fds = os.listdir(f'/proc/{pid}/fd')
        except OSError:
            continue
        for fd in fds:
            try:
                link = os.readlink(f'/proc/{pid}/fd/{fd}')
            except OSError:
                continue
            m = re.match(r'socket:\[(\d+)\]', link)
            if m and int(m.group(1)) in inodes:
                held.setdefault(inodes[int(m.group(1))], []).append(int(pid))
    for ino, name in inodes.items():
        held.setdefault(name, [])
    return held


def names_for(held, pid):
    return sorted(n for n, pids in held.items() if pid in pids)


def ok_binds(trace):
    return [line for line in pw.inet_binds(trace) if re.search(r'\)\s*=\s*0\s*$', line)]


# ---------------------------------------------------------------------------
# a launched proxy
# ---------------------------------------------------------------------------

GATE = '''import fcntl, os, sys
with open(sys.argv[1]) as f:
    fcntl.flock(f, fcntl.LOCK_SH)
os.execv(sys.argv[2], sys.argv[2:])
'''


class Run:
    """A proxy under strace. With `gate`, it execs zl4 only once the driver
    drops its exclusive flock on that file, so gated runs start together."""

    def __init__(self, exe, root, name, listeners, head='workers 2\naffinity off\n', gate=None):
        d = Path(root) / name
        d.mkdir()
        self.px = pw.Proxy(exe, d, pw.conf(listeners, head))
        if gate is None:
            self.p = self.px.launch()
        else:
            self.p = self.gated(gate)
        self.rc = None

    def gated(self, gate):
        # The gate process execs zl4, so its pid is the proxy's.
        px = self.px
        return px.launch(inner=[sys.executable, '-IB', '-c', GATE, gate, px.exe, '-c', px.cfg])

    @property
    def pid(self):
        return self.px.pid

    def alive(self):
        return self.p.poll() is None

    def stop(self):
        if self.rc is None:
            self.rc = self.px.stop()
        return self.rc

    def wait_exit(self, seconds):
        try:
            self.p.wait(seconds)
        except sp.TimeoutExpired:
            return False
        return True

    def log(self):
        return self.px.text()

    def trace(self):
        return self.px.trace.read_text() if self.px.trace.exists() else ''

    def refusal(self, port, owner_pid=None, words=()):
        """Facts about a run that should have refused before any bind."""
        errs = pw.errors(self.log())
        text = '\n'.join(errs)
        out = dict(
            refused=isinstance(self.rc, int) and self.rc != 0,
            no_inet_bind=not pw.inet_binds(self.trace()),
            names_port=str(port) in text,
        )
        if owner_pid is not None:
            out['names_owner'] = f'pid {owner_pid}' in text
        for w in words:
            out[f'says_{w.replace(" ", "_")}'] = w.lower() in text.lower()
        return out, errs


def exact(who, res):
    """The checks `reconcile`'s problems give for `who`."""
    return {f'{who}_exact': not res['missing'] and not res['wrong'] and not res['dup'],
            f'{who}_no_stray_at_clients': not res['stray'], f'{who}_backend_work_exact': not res['work']}


def shown(res, who=''):
    return {f'{who}missing': len(res['missing']), f'{who}wrong': res['wrong'][:4], f'{who}duplicates': len(res['dup']),
            f'{who}strays': res['stray'][:4], f'{who}work': res['work'][:4]}


def warm(cl, label='w', timeout=2.0):
    tags = cl.round(label)
    return tags, cl.wait(tags, timeout)


def ready_udp(host, port, want, deadline=4.0):
    end = time.monotonic() + deadline
    k = 0
    while time.monotonic() < end:
        reply, _ = pw.exchange('udp', norm(host), port, f'ready-{k}', timeout=0.2)
        if reply == f'{want}:ready-{k}':
            return True
        k += 1
        time.sleep(0.02)
    return False


def traffic(cl, contender, label, least=0.3, most=1.2, gap=0.0002):
    """Round-robin tagged sends while the contender starts, until it has
    exited and `least` has passed, or `most` has passed."""
    tags = []
    t0 = time.monotonic()
    n = 0
    while True:
        now = time.monotonic() - t0
        if now >= most or (now >= least and not contender.alive()):
            break
        tags.append(cl.send(n % len(cl.socks), f'{label}{n}'))
        n += 1
        time.sleep(gap)
    return tags, round(time.monotonic() - t0, 3)


# ---------------------------------------------------------------------------
# cases
# ---------------------------------------------------------------------------

def udp_l(addr, *servers):
    return pw.udp(addr, *servers)


def tcp_l(addr, *servers):
    return pw.tcp(addr, *servers)


a, b = f'{L4}:{A}', f'{L4}:{B}'

# name -> (incumbent listen addr, client host, contender listen addr, incumbent head)
ALIASES = {
    'same_port_udp': (f'{L4}:{P}', L4, f'{L4}:{P}'),
    # the contender's specific address would win every IPv4 datagram
    'alias_specific_over_wild': (f'0.0.0.0:{P}', L4, f'{L4}:{P}'),
    'alias_wild4': (f'{L4}:{P}', L4, f'0.0.0.0:{P}'),
    'alias_wild6': (f'{L4}:{P}', L4, f'[::]:{P}'),
    'alias_mapped': (f'{L4}:{P}', L4, f'[::ffff:127.0.0.1]:{P}'),
    # Linux ignores a %scope on ::1: the same SO_REUSEPORT group (#174)
    'alias_scoped6': (f'[::1]:{P}', '::1', f'[::1%1]:{P}'),
    # conservative: one zl4 run owns a transport and port across addresses
    'conservative_other_addr': (f'{L4}:{P}', L4, f'127.0.0.2:{P}'),
}


def run_contended(exe, root, name):
    inc_addr, host, con_addr = ALIASES[name]
    ra, rb = UdpRecorder('A', A), UdpRecorder('B', B)
    inc = Run(exe, root, 'incumbent', [udp_l(inc_addr, a)])
    try:
        up = ready_udp(host, P, 'A')
        cl = Clients(host, P)
        wtags, warmed = warm(cl)
        tuples = {i: set(v) for i, v in ra.tuples().items()}
        held_before = abstract_names()
        con = Run(exe, root, 'contender', [udp_l(con_addr, b)])
        tags, window = traffic(cl, con, 'd')
        exited = not con.alive()
        con.stop()
        etags = cl.round('end')
        cl.wait(tags + etags, 1.0)
        cl.settle()
        res = cl.audit('A', dict(A=ra, B=rb))
        after = {i: set(v) for i, v in ra.tuples().items()}
        changed = sorted(i for i in after if after[i] != tuples.get(i))
        refusal, errs = con.refusal(P, inc.pid, words=('udp',))
        held_after = abstract_names()
        inc_rc = inc.stop()
        checks = dict(precondition_ready=up and warmed and len(tuples) == CLIENTS,
                      exited_by_itself=exited, **refusal, **exact('incumbent', res),
                      tuples_kept=not changed, nothing_diverted=not rb.tags(),
                      incumbent_kept_claim=bool(names_for(held_after, inc.pid)),
                      incumbent_clean_exit=inc_rc == 0)
        obs = dict(kind='refuse', incumbent=inc_addr, contender=con_addr, window_s=window, sent=len(tags),
                   contender_rc=con.rc, contender_errors=errs, inet_binds=pw.inet_binds(con.trace())[:6],
                   **shown(res), changed_tuples=changed[:16],
                   backend=dict(A=len(ra.tags()), B=len(rb.tags())),
                   claims_before=held_before, claims_after=held_after, incumbent_pid=inc.pid, incumbent_rc=inc_rc)
        cl.close()
        return obs, checks
    finally:
        inc.stop()
        ra.close()
        rb.close()


def run_same_port_tcp(exe, root):
    ta, tb = pw.TcpBackend('A', A), pw.TcpBackend('B', B)
    inc = Run(exe, root, 'incumbent', [tcp_l(f'{L4}:{P}', a)])
    try:
        up = pw.ready([('tcp', L4, P)])
        con = Run(exe, root, 'contender', [tcp_l(f'{L4}:{P}', b)])
        replies, t0, n = [], time.monotonic(), 0
        while True:
            el = time.monotonic() - t0
            if el >= 1.2 or (el >= 0.3 and not con.alive()):
                break
            tag = f'tcp-{n}'
            replies.append((tag, pw.exchange('tcp', L4, P, tag, timeout=0.5)[0]))
            n += 1
        exited = not con.alive()
        con.stop()
        after = [(f'end-{k}', pw.exchange('tcp', L4, P, f'end-{k}')[0]) for k in range(16)]
        bad = [(t, r) for t, r in replies + after if r != f'A:{t}']
        refusal, errs = con.refusal(P, inc.pid, words=('tcp',))
        inc_rc = inc.stop()
        checks = dict(precondition_ready=up, exited_by_itself=exited, **refusal, incumbent_exact=not bad,
                      nothing_diverted=not tb.tags(), incumbent_clean_exit=inc_rc == 0)
        return dict(kind='refuse', sent=len(replies), bad=bad[:4], contender_rc=con.rc, contender_errors=errs,
                    inet_binds=pw.inet_binds(con.trace())[:6], backend=dict(A=len(ta.tags()), B=len(tb.tags())),
                    incumbent_rc=inc_rc), checks
    finally:
        inc.stop()


def metrics_ok(port):
    try:
        with socket.create_connection((L4, port), timeout=0.5) as c:
            c.settimeout(0.5)
            c.sendall(b'GET /metrics HTTP/1.0\r\nHost: zl4\r\n\r\n')
            data = b''
            while True:
                got = c.recv(65536)
                if not got:
                    break
                data += got
        return b' 200 ' in data.split(b'\r\n', 1)[0] and b'zl4_' in data
    except OSError:
        return False


def run_stats_port(exe, root):
    """The stats endpoint is a TCP bind: a listener on its port is the same
    claim."""
    ra = UdpRecorder('A', A)
    tb = pw.TcpBackend('B', B)
    inc = Run(exe, root, 'incumbent', [udp_l(f'{L4}:{P}', a)], head=f'workers 2\naffinity off\nstats {L4}:{P}\n')
    try:
        t0 = time.monotonic()
        while not metrics_ok(P) and time.monotonic() - t0 < 4:
            time.sleep(0.05)
        up = metrics_ok(P)
        con = Run(exe, root, 'contender', [tcp_l(f'{L4}:{P}', b)])
        scrapes, t0 = [], time.monotonic()
        while True:
            el = time.monotonic() - t0
            if el >= 1.2 or (el >= 0.3 and not con.alive()):
                break
            scrapes.append(metrics_ok(P))
        exited = not con.alive()
        con.stop()
        scrapes += [metrics_ok(P) for _ in range(8)]
        refusal, errs = con.refusal(P, inc.pid, words=('tcp',))
        inc_rc = inc.stop()
        checks = dict(precondition_ready=up, exited_by_itself=exited, **refusal, every_scrape_served=all(scrapes),
                      nothing_diverted=not tb.tags(), incumbent_clean_exit=inc_rc == 0)
        return dict(kind='refuse', scrapes=len(scrapes), failed_scrapes=scrapes.count(False), contender_rc=con.rc,
                    contender_errors=errs, inet_binds=pw.inet_binds(con.trace())[:6],
                    backend=dict(B=len(tb.tags())), incumbent_rc=inc_rc), checks
    finally:
        inc.stop()
        ra.close()


def run_control(exe, root, name):
    """Disjoint claims serve beside the incumbent without disturbing it."""
    ra = UdpRecorder('A', A)
    if name == 'other_port':
        con_l, probe, rb = udp_l(f'{L4}:{P + 1}', b), ('udp', L4, P + 1), UdpRecorder('B', B)
    else:  # cross_proto
        con_l, probe, rb = tcp_l(f'{L4}:{P}', b), ('tcp', L4, P), pw.TcpBackend('B', B)
    inc = Run(exe, root, 'incumbent', [udp_l(f'{L4}:{P}', a)])
    try:
        up = ready_udp(L4, P, 'A')
        cl = Clients(L4, P)
        wtags, warmed = warm(cl)
        tuples = {i: set(v) for i, v in ra.tuples().items()}
        con = Run(exe, root, 'contender', [con_l])
        tags, _ = traffic(cl, con, 'd', least=0.3, most=0.3)
        con_up = pw.ready([probe])
        con_replies = [(f'b-{k}', pw.exchange(probe[0], L4, probe[2], f'b-{k}')[0]) for k in range(16)]
        etags = cl.round('end')
        cl.wait(tags + etags, 1.0)
        cl.settle()
        res = cl.audit('A', dict(A=ra, B=rb))
        after = {i: set(v) for i, v in ra.tuples().items()}
        changed = sorted(i for i in after if after[i] != tuples.get(i))
        con_rc = con.stop()
        inc_rc = inc.stop()
        con_bad = [(t, r) for t, r in con_replies if r != f'B:{t}']
        checks = dict(precondition_ready=up and warmed, contender_served=con_up and not con_bad,
                      contender_clean_exit=con_rc == 0, **exact('incumbent', res),
                      tuples_kept=not changed, incumbent_clean_exit=inc_rc == 0)
        obs = dict(kind='control', contender=con_l[:2], **shown(res), changed_tuples=changed[:16],
                   contender_bad=con_bad[:4], contender_rc=con_rc, incumbent_rc=inc_rc,
                   contender_errors=pw.errors(con.log()), backend=dict(A=len(ra.tags()), B=len(rb.tags())))
        cl.close()
        return obs, checks
    finally:
        inc.stop()
        ra.close()


def withdrawn(port, proto='udp', bound=3.0):
    """Wait for the kernel to retire every socket on `port`; seconds or None."""
    t0 = time.monotonic()
    while time.monotonic() - t0 < bound:
        if not sockets_on(port, proto) and plain_bind_ok(port, proto):
            return round(time.monotonic() - t0, 4)
        time.sleep(0.002)
    return None


def run_simultaneous(exe, root, trials=16):
    """Two zl4 runs with the same two ports, declared in opposite orders,
    launched back to back: exactly one serves, the other refuses unbound."""
    ra, rb = UdpRecorder('A', A), UdpRecorder('B', B)
    rows, ok = [], True
    import fcntl
    try:
        for t in range(trials):
            gate = Path(root) / f'gate{t}'
            gate.write_text('')
            with open(gate) as g:
                fcntl.flock(g, fcntl.LOCK_EX)
                x = Run(exe, root, f'x{t}', [udp_l(f'{L4}:{P}', a), udp_l(f'{L4}:{P + 1}', a)], gate=str(gate))
                y = Run(exe, root, f'y{t}', [udp_l(f'{L4}:{P + 1}', b), udp_l(f'{L4}:{P}', b)], gate=str(gate))
                time.sleep(0.2)  # both are waiting at the gate
                waiting = x.alive() and y.alive() and x.pid and y.pid
                fcntl.flock(g, fcntl.LOCK_UN)
            if not waiting:
                raise RuntimeError('precondition: both runs were not waiting at the gate')
            end = time.monotonic() + 1.5
            while time.monotonic() < end and x.alive() and y.alive():
                time.sleep(0.01)
            time.sleep(0.3)  # a second refusal, if any, has time to land
            alive = [r for r in (x, y) if r.alive()]
            dead = [r for r in (x, y) if not r.alive()]
            row = dict(trial=t, alive=[('x' if r is x else 'y') for r in alive])
            if len(alive) == 1 and len(dead) == 1:
                win, lose = alive[0], dead[0]
                want = 'A' if win is x else 'B'
                lose.stop()
                served = ready_udp(L4, P, want) and ready_udp(L4, P + 1, want)
                bad = []
                for k in range(16):
                    for port in (P, P + 1):
                        tag = f't{t}-{port}-{k}'
                        r, _ = pw.exchange('udp', L4, port, tag)
                        if r != f'{want}:{tag}':
                            bad.append((tag, r))
                refusal, errs = lose.refusal(P, win.pid)
                win_rc = win.stop()
                gone = withdrawn(P) is not None and withdrawn(P + 1) is not None
                row.update(winner='x' if win is x else 'y', loser_rc=lose.rc, loser_errors=errs, served=served,
                           bad=bad[:4], winner_rc=win_rc, withdrawn=gone, **refusal)
                good = served and not bad and win_rc == 0 and gone and all(refusal.values())
            else:
                for r in (x, y):
                    r.stop()
                row.update(rcs=[x.rc, y.rc], inet_binds=[len(ok_binds(x.trace())), len(ok_binds(y.trace()))],
                           errors=[pw.errors(x.log())[:2], pw.errors(y.log())[:2]])
                withdrawn(P)
                withdrawn(P + 1)
                good = False
            row['ok'] = good
            ok = ok and good
            rows.append(row)
        winners = [r.get('winner') for r in rows]
        checks = dict(every_trial_one_winner=ok)
        return dict(kind='control', trials=rows, winners=winners,
                    backend=dict(A=len(ra.tags()), B=len(rb.tags()))), checks
    finally:
        ra.close()
        rb.close()


def run_final_claim_fails(exe, root):
    """The contender's last claim (sorted by port) is the incumbent's: the
    ones it took first must be released, and then usable by another run."""
    ra, rb = UdpRecorder('A', A), UdpRecorder('B', B)
    tb = pw.TcpBackend('B', B)
    inc = Run(exe, root, 'incumbent', [udp_l(f'{L4}:{P + 2}', a)])
    try:
        up = ready_udp(L4, P + 2, 'A')
        cl = Clients(L4, P + 2)
        wtags, warmed = warm(cl)
        tuples = {i: set(v) for i, v in ra.tuples().items()}
        con_ls = [udp_l(f'{L4}:{P}', b), tcp_l(f'{L4}:{P + 1}', b), udp_l(f'{L4}:{P + 2}', b)]
        con = Run(exe, root, 'contender', con_ls)
        tags, _ = traffic(cl, con, 'd')
        exited = not con.alive()
        con.stop()
        held = abstract_names()
        leftovers = sorted(n for n, pids in held.items() if pids != [inc.pid] and (str(P) in n or str(P + 1) in n))
        # Released means usable: a later legitimate run takes both ports.
        ctl = Run(exe, root, 'control', [udp_l(f'{L4}:{P}', b), tcp_l(f'{L4}:{P + 1}', b)])
        ctl_up = ready_udp(L4, P, 'B') and pw.ready([('tcp', L4, P + 1)])
        ctl_ok = all(pw.exchange('udp', L4, P, f'u{k}')[0] == f'B:u{k}' and
                     pw.exchange('tcp', L4, P + 1, f't{k}')[0] == f'B:t{k}' for k in range(8))
        ctl_rc = ctl.stop()
        etags = cl.round('end')
        cl.wait(tags + etags, 1.0)
        cl.settle()
        res = cl.audit('A', dict(A=ra, B=rb, B_tcp=tb))
        after = {i: set(v) for i, v in ra.tuples().items()}
        changed = sorted(i for i in after if after[i] != tuples.get(i))
        refusal, errs = con.refusal(P + 2, inc.pid)
        inc_rc = inc.stop()
        diverted = [t for t in rb.tags() if t.startswith('c')]
        checks = dict(precondition_ready=up and warmed, exited_by_itself=exited, **refusal,
                      no_claim_left=not leftovers, later_run_served=ctl_up and ctl_ok, later_clean_exit=ctl_rc == 0,
                      **exact('incumbent', res), tuples_kept=not changed,
                      nothing_diverted=not diverted, incumbent_clean_exit=inc_rc == 0)
        obs = dict(kind='refuse', contender_rc=con.rc, contender_errors=errs, inet_binds=pw.inet_binds(con.trace())[:6],
                   claims_after_refusal=held, leftovers=leftovers, **shown(res),
                   changed_tuples=changed[:16], diverted=len(diverted), control_rc=ctl_rc, incumbent_rc=inc_rc)
        cl.close()
        return obs, checks
    finally:
        inc.stop()
        ra.close()
        rb.close()


def run_withdrawal(exe, root):
    """Refused while the incumbent serves; after the incumbent is reaped and
    the kernel shows its sockets gone, a successor serves the same clients."""
    ra, rb = UdpRecorder('A', A), UdpRecorder('B', B)
    inc = Run(exe, root, 'incumbent', [udp_l(f'{L4}:{P}', a)])
    succ = None
    try:
        up = ready_udp(L4, P, 'A')
        cl = Clients(L4, P)
        wtags, warmed = warm(cl)
        early = Run(exe, root, 'early', [udp_l(f'{L4}:{P}', b)])
        tags, _ = traffic(cl, early, 'd')
        early_exited = not early.alive()
        early.stop()
        refusal, errs = early.refusal(P, inc.pid)
        cl.wait(tags, 1.0)
        cl.settle()
        inc_rc = inc.stop()  # returns once the process is reaped
        at_reap = dict(sockets=sockets_on(P), claims=abstract_names())
        retired_after = withdrawn(P)
        claims_left = sorted(n for n in abstract_names() if str(P) in n)
        succ = Run(exe, root, 'successor', [udp_l(f'{L4}:{P}', b)])
        s_up = ready_udp(L4, P, 'B')
        stags = cl.round('s')
        cl.wait(stags, 1.0)
        cl.settle()
        # One account over both phases: the incumbent's requests worked and
        # answered by A only, the successor's by B only.
        expect = dict.fromkeys(wtags + tags, 'A') | dict.fromkeys(stags, 'B')
        res = cl.audit(expect, dict(A=ra, B=rb))
        a_bad = [t for k in ('missing', 'dup') for t in res[k] if expect[t] == 'A'] + [w for w in res['wrong'] if expect[w[0]] == 'A']
        b_bad = [t for k in ('missing', 'dup') for t in res[k] if expect[t] == 'B'] + [w for w in res['wrong'] if expect[w[0]] == 'B']
        succ_claims = names_for(abstract_names(), succ.pid)
        succ_rc = succ.stop()
        checks = dict(precondition_ready=up and warmed, early_exited_by_itself=early_exited,
                      **{f'early_{k}': v for k, v in refusal.items()},
                      incumbent_exact_while_contended=not a_bad,
                      incumbent_clean_exit=inc_rc == 0, kernel_retired_sockets=retired_after is not None,
                      no_claim_left=not claims_left, successor_served=s_up and not b_bad,
                      no_stray_at_clients=not res['stray'], backend_work_exact=not res['work'],
                      successor_holds_claim=bool(succ_claims), successor_clean_exit=succ_rc == 0)
        obs = dict(kind='control', early_rc=early.rc, early_errors=errs, incumbent_rc=inc_rc, at_reap=at_reap,
                   retired_after_s=retired_after, successor_claims=succ_claims, successor_rc=succ_rc,
                   incumbent_bad=a_bad[:4], successor_bad=b_bad[:4], **shown(res),
                   backend=dict(A=len(ra.tags()), B=len(rb.tags())))
        cl.close()
        return obs, checks
    finally:
        inc.stop()
        if succ:
            succ.stop()
        ra.close()
        rb.close()


def run_residual(exe, root):
    """A same-user SO_REUSEPORT socket still bound to the port, holding no
    claim: a predecessor's listener the kernel has not retired looks so."""
    held = UdpRecorder('R', P, reuseport=True)
    ra = UdpRecorder('A', A)
    run = None
    try:
        cl = Clients(L4, P)
        wtags, warmed = warm(cl)
        run = Run(exe, root, 'start', [udp_l(f'{L4}:{P}', a)])
        tags, _ = traffic(cl, run, 'd')
        exited = not run.alive()
        run.stop()
        etags = cl.round('end')
        cl.wait(tags + etags, 1.0)
        cl.settle()
        res = cl.audit('R', dict(R=held, A=ra))
        refusal, errs = run.refusal(P, words=('ADDRINUSE',))
        checks = dict(precondition_ready=warmed, exited_by_itself=exited, refused=refusal['refused'],
                      no_successful_inet_bind=not ok_binds(run.trace()), names_port=refusal['names_port'],
                      says_ADDRINUSE=refusal['says_ADDRINUSE'], **exact('holder', res),
                      nothing_diverted=not ra.tags())
        cl.close()
        return dict(kind='refuse', rc=run.rc, errors=errs, binds=pw.inet_binds(run.trace())[:6], **shown(res),
                    backend=dict(A=len(ra.tags()), R=len(held.tags()))), checks
    finally:
        if run:
            run.stop()
        held.close()
        ra.close()


ABSENT = '192.0.2.1'  # TEST-NET-1: no interface in the namespace has it


def run_residual_transparent(exe, root):
    """The same on an address no interface has, which only a `transparent`
    listener can bind: refused while the socket is there, and served once it
    has left. CAP_NET_ADMIN (endpoint_claim.sh)."""
    held = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    held.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    held.setsockopt(socket.IPPROTO_IP, 19, 1)  # IP_TRANSPARENT
    held.bind((ABSENT, P))
    runs = []
    try:
        ls = [pw.udp(f'{ABSENT}:{P}', a, extra=('transparent on',))]
        run = Run(exe, root, 'start', ls)
        runs.append(run)
        exited = run.wait_exit(4)
        run.stop()
        refusal, errs = run.refusal(P, words=('ADDRINUSE',))
        held.close()
        ctl = Run(exe, root, 'control', ls)
        runs.append(ctl)
        end = time.monotonic() + 4
        while '] serving: ' not in ctl.log() and ctl.alive() and time.monotonic() < end:
            time.sleep(0.01)
        served = '] serving: ' in ctl.log() and any(ABSENT in b for b in ok_binds(ctl.trace()))
        ctl_rc = ctl.stop()
        checks = dict(exited_by_itself=exited, refused=refusal['refused'], no_successful_inet_bind=not ok_binds(run.trace()),
                      names_port=refusal['names_port'], says_ADDRINUSE=refusal['says_ADDRINUSE'],
                      served_once_it_left=served, control_clean_exit=ctl_rc == 0)
        return dict(kind='refuse', rc=run.rc, errors=errs, binds=pw.inet_binds(run.trace())[:6], control_rc=ctl_rc), checks
    finally:
        for r in runs:
            r.stop()
        held.close()


def run_limit(exe, root):
    """The documented limit: after zl4 has bound, a same-user process that
    takes no claim can join its SO_REUSEPORT group."""
    ra = UdpRecorder('A', A)
    run = Run(exe, root, 'serving', [udp_l(f'{L4}:{P}', a)])
    other = None
    try:
        up = ready_udp(L4, P, 'A')
        try:
            other = UdpRecorder('R', P, reuseport=True)
            joined = True
        except OSError as e:
            joined = repr(e)
        cl = Clients(L4, P)
        tags = cl.round('x')
        cl.wait(tags, 1.0)
        got = {}
        with cl.lock:
            for _, text, _ in cl.got:
                got[text.split(':', 1)[0]] = got.get(text.split(':', 1)[0], 0) + 1
        rc = run.stop()
        cl.close()
        checks = dict(precondition_ready=up, nonparticipant_could_join=joined is True, clean_exit=rc == 0)
        return dict(kind='limit', joined=joined, answered_by=got, rc=rc), checks
    finally:
        run.stop()
        if other:
            other.close()
        ra.close()


CASES = sorted(ALIASES) + ['same_port_tcp', 'stats_port', 'final_claim_fails', 'other_port', 'cross_proto',
                           'simultaneous', 'withdrawal', 'residual_socket', 'residual_transparent', 'limit_after_start']


def selftest():
    """Offline planted defects against `reconcile` (no proxy, no network):
    the clean account passes; a swapped recipient, duplicate backend work,
    a late duplicate answer, a request worked at an unrelated recorder, a
    wrong payload, a wrong VIP, a wrong backend and a missing answer each
    fail. Prints 'ok <name>' or 'FAIL <name>'; status 1 on any FAIL."""
    vip = (L4, P)
    results = []

    def clean():
        sent = [(i, f'c{i}-{k}') for k in ('w', 'd0', 'end') for i in range(4)]
        got = [(i, f'A:{t}', vip) for i, t in sent]
        worked = dict(A=[t for _, t in sent], B=[])
        return dict(sent=sent, got=got, worked=worked)

    def judge(name, refused, plant=None):
        w = clean()
        if plant:
            plant(w)
        res = reconcile(w['sent'], w['got'], vip, {t: 'A' for _, t in w['sent']}, w['worked'])
        bad = any(res.values())
        ok = bad == refused
        results.append(ok)
        print('ok' if ok else 'FAIL', name, '' if ok else json.dumps(res, default=list)[:200])

    def swap(w):  # c1's and c2's answers delivered to each other's socket
        w['got'][1], w['got'][2] = (2, 'A:c1-w', vip), (1, 'A:c2-w', vip)

    judge('reconcile.clean_passes', False)
    judge('reconcile.swapped_recipient', True, swap)
    judge('reconcile.duplicate_backend_work', True, lambda w: w['worked']['A'].append('c3-d0'))
    judge('reconcile.late_duplicate_answer', True, lambda w: w['got'].append((0, 'A:c0-end', vip)))
    judge('reconcile.worked_at_unrelated_recorder', True, lambda w: w['worked']['B'].append('c2-end'))
    judge('reconcile.answer_copied_to_another_client', True, lambda w: w['got'].append((3, 'A:c0-w', vip)))
    judge('reconcile.wrong_payload', True, lambda w: w['got'].__setitem__(5, (1, 'A:c1-d0x', vip)))
    judge('reconcile.wrong_vip', True, lambda w: w['got'].__setitem__(5, (1, 'A:c1-d0', (L4, P + 1))))
    judge('reconcile.wrong_backend', True, lambda w: w['got'].__setitem__(5, (1, 'B:c1-d0', vip)))
    judge('reconcile.missing_answer', True, lambda w: w['got'].pop(7))
    judge('reconcile.request_never_worked', True, lambda w: w['worked']['A'].remove('c0-w'))
    return 0 if all(results) else 1


def main():
    if sys.argv[1:] == ['--list']:
        print('\n'.join(CASES))
        return 0
    if sys.argv[1:] == ['--selftest']:
        return selftest()
    if sys.argv[1:] == ['--summary']:
        for line in sys.stdin:
            r = json.loads(line)
            print(f"{r['case']:26} {r['verdict']:6} {r.get('failed') or r.get('error') or ''}")
        return 0
    if not __debug__ or os.getuid() == 0 or [n for _, n in socket.if_nameindex()] != ['lo']:
        raise SystemExit('non-root, isolated loopback-only namespace and assertions required')
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument('--bin', required=True)
    ap.add_argument('--case', required=True, choices=CASES)
    ap.add_argument('--label', default='')
    args = ap.parse_args()
    exe = Path(args.bin).resolve(strict=True)
    row = dict(pw.identity(exe, __file__), label=args.label, case=args.case,
               netns=os.environ.get('ISOLATED_NET'), started=time.time())
    with tempfile.TemporaryDirectory() as root:
        try:
            c = args.case
            if c in ALIASES:
                obs, checks = run_contended(exe, root, c)
            elif c == 'same_port_tcp':
                obs, checks = run_same_port_tcp(exe, root)
            elif c == 'stats_port':
                obs, checks = run_stats_port(exe, root)
            elif c in ('other_port', 'cross_proto'):
                obs, checks = run_control(exe, root, c)
            elif c == 'simultaneous':
                obs, checks = run_simultaneous(exe, root)
            elif c == 'final_claim_fails':
                obs, checks = run_final_claim_fails(exe, root)
            elif c == 'withdrawal':
                obs, checks = run_withdrawal(exe, root)
            elif c == 'residual_socket':
                obs, checks = run_residual(exe, root)
            elif c == 'residual_transparent':
                obs, checks = run_residual_transparent(exe, root)
            else:
                obs, checks = run_limit(exe, root)
            row.update(obs, checks=checks, verdict='pass' if all(checks.values()) else 'fail',
                       failed=[k for k, v in checks.items() if not v])
        except Exception as e:  # an error row is never a pass
            import traceback
            row.update(verdict='error', error=f'{type(e).__name__}: {e}', trace=traceback.format_exc()[-1500:])
        row['runner'], problem = pw.runner_audit()
        if problem and row['verdict'] != 'error':
            row.update(verdict='error', error=problem)
    print(json.dumps(row, default=list), flush=True)
    return 0 if row['verdict'] == 'pass' else 1


if __name__ == '__main__':
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    sys.exit(main())
