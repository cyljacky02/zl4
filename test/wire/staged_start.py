"""Process / Wire acceptance for #176: workers are staged before traffic.

One case per invocation, in a fresh loopback-only network namespace, as a
non-root user (see staged_start.sh). Every case prints one JSON row: the
identity of the binary and the booted kernel, what the peers observed, what
the log and the OS observed (strace of the proxy) and the verdict against the
contract below. A failed precondition is an error row, never a pass.

Tagged TCP and UDP clients run throughout startup. strace delays the main
thread's second `clone`, which spawns worker 1, by HOLD seconds: worker 0 has
then initialized and its listening sockets have been bound for that long, so
a TCP handshake completes in the kernel and datagrams queue, while the run as
a whole has not been decided yet. Faults come from outside the binary: a
seccomp filter that refuses every thread's CPU pin or the steering socket
option, a descriptor limit lowered with prlimit during the hold so that
worker 1 fails `init`, and strace's fault injection.

Contract (#176):
- A late steering rejection, a required socket-option refusal, or a worker
  initialization failure that rejects the run (here under `reuseport_steer
  cpu`, which refuses a partial start), has zero backend effects: no tag
  reaches either backend and no client is answered, the proxy exits nonzero
  by itself naming the reason, it never logs `workers running`, every
  listening socket it bound is closed before it exits, and the port is free
  afterwards.
- valid: no backend receipt precedes the serving line (`N/N workers running`)
  by more than SLACK; arrivals queued during the hold are relayed after it;
  every planned endpoint then answers exactly; SIGTERM ends the proxy 0.
- partial_spawn: the existing partial-start policy (a run may serve with
  fewer workers than configured outside evidence builds) is kept, and said:
  the serving line counts serving workers against the configured ones, never
  `1/1` for a two-worker configuration.
- incumbent: a real incumbent on another port keeps answering every tagged
  request, unchanged, across three rejected candidates in a row; none of them
  leaves a listener behind; then a valid successor on the candidate's port
  serves every planned endpoint.

Contract (#178, one activation decision):
- signal_staging: a stop signal that arrives while the run is staged ends
  it before it serves: status 0 by itself, `stopped before serving` said,
  never `workers running`, no tag reaches either backend, no client is
  answered, every listener it bound is closed before it exits, the port is
  free afterwards.
- fixed_partial_spawn / fixed_partial_init: a plan with an enforced cell
  (per-worker budgets) needs every configured worker; worker 1's thread
  refused, or its `init` failing, refuses the start with the reject
  contract above. fixed_full is the positive control: the same plan with
  every worker serves 2/2; partial_spawn stays the control without a fixed
  entitlement.
- receipt: with health and stats configured, exactly one `serving:` line,
  naming the workers serving against the configured, the health checks,
  the stats endpoint, the stop signals and the kernel's ingress while
  staged; no backend receipt precedes it.
- incumbent_signal: a real incumbent on another port keeps every tagged
  request across a candidate stopped by a signal while staged, a fixed-
  capacity partial candidate and a candidate for the incumbent's own port;
  then a valid successor on the candidate's port serves.
"""
import argparse
import ctypes
import hashlib
import json
import os
import re
import resource
import signal
import socket
import struct
import subprocess as sp
import sys
import tempfile
import threading
import time
from pathlib import Path

P = 21000  # the candidate's VIP, TCP and UDP; every case has its own namespace
Q = 21100  # the incumbent's VIP, a different port
A, B, I = 22001, 22002, 22003  # candidate TCP backend, UDP backend, incumbent's
L4 = '127.0.0.1'
HOLD = 1.5  # seconds strace holds worker 1's spawn
SLACK = 0.25  # how far a receipt may precede the serving line as observed
SOL_SOCKET, SO_ATTACH_REUSEPORT_CBPF, EPERM, EINVAL = 1, 51, 1, 22


class TcpBackend:
    """Records every accepted connection's tag and when it arrived."""

    def __init__(self, name, port):
        self.name, self.port = name, port
        self.events = []  # (monotonic, tag)
        self.lock = threading.Lock()
        self.stop = False
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((L4, port))
        s.listen(512)
        s.settimeout(0.05)
        self.sock = s
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while not self.stop:
            try:
                c, _ = self.sock.accept()
            except (TimeoutError, socket.timeout):
                continue
            except OSError:
                return
            threading.Thread(target=self.serve, args=(c,), daemon=True).start()

    def serve(self, c):
        c.settimeout(3)
        data = b''
        try:
            while not data.endswith(b'\n'):
                got = c.recv(256)
                if not got:
                    break
                data += got
        except OSError:
            pass
        with self.lock:
            self.events.append((time.monotonic(), data.strip().decode(errors='replace') if data else None))
        if data.endswith(b'\n'):
            try:
                c.sendall(f'{self.name}:{data.strip().decode()}\n'.encode())
            except OSError:
                pass
        c.close()

    def receipts(self):
        with self.lock:
            return list(self.events)


class UdpBackend:
    def __init__(self, name, port):
        self.name = name
        self.events = []
        self.lock = threading.Lock()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((L4, port))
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
            with self.lock:
                self.events.append((time.monotonic(), data.decode(errors='replace')))
            self.sock.sendto(f'{self.name}:'.encode() + data, peer)

    def receipts(self):
        with self.lock:
            return list(self.events)


class Tagger:
    """Tagged clients for one VIP throughout a window: a new TCP connection
    every `every` seconds, each in its own thread, and a tagged datagram from
    a fresh socket every `every` seconds. Records when each TCP handshake
    completed, each datagram was sent, and every reply."""

    def __init__(self, name, port, every=0.01, udp=True):
        self.name, self.port, self.every, self.udp = name, port, every, udp
        self.tcp = []  # dicts: tag, sent, connected, reply, replied
        self.dgrams = []  # dicts: tag, sent, reply, replied
        self.lock = threading.Lock()
        self.running = False
        self.threads = []

    def start(self):
        self.running = True
        t = threading.Thread(target=self.loop, daemon=True)
        t.start()
        self.threads.append(t)

    def finish(self, linger=4.0):
        self.running = False
        end = time.monotonic() + linger
        for t in list(self.threads):
            t.join(max(0.0, end - time.monotonic()))

    def loop(self):
        k = 0
        while self.running:
            t = threading.Thread(target=self.one_tcp, args=(f'{self.name}-t{k}',), daemon=True)
            t.start()
            self.threads.append(t)
            if self.udp:
                u = threading.Thread(target=self.one_udp, args=(f'{self.name}-u{k}',), daemon=True)
                u.start()
                self.threads.append(u)
            k += 1
            time.sleep(self.every)

    def one_tcp(self, tag):
        rec = dict(tag=tag, sent=time.monotonic(), connected=None, reply=None, replied=None, error=None)
        with self.lock:
            self.tcp.append(rec)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as c:
                c.settimeout(0.3)
                c.connect((L4, self.port))
                rec['connected'] = time.monotonic()
                c.settimeout(5)
                c.sendall(f'{tag}\n'.encode())
                data = b''
                while not data.endswith(b'\n'):
                    got = c.recv(256)
                    if not got:
                        break
                    data += got
                if data:
                    rec['reply'], rec['replied'] = data.strip().decode(errors='replace'), time.monotonic()
        except OSError as e:
            rec['error'] = type(e).__name__

    def one_udp(self, tag):
        rec = dict(tag=tag, sent=None, reply=None, replied=None)
        with self.lock:
            self.dgrams.append(rec)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as c:
                c.settimeout(5)
                rec['sent'] = time.monotonic()
                c.sendto(tag.encode(), (L4, self.port))
                data, _ = c.recvfrom(2048)
                rec['reply'], rec['replied'] = data.decode(errors='replace'), time.monotonic()
        except OSError:
            pass


def exchange(proto, port, tag, timeout=1.0):
    try:
        if proto == 'tcp':
            with socket.create_connection((L4, port), timeout=timeout) as c:
                c.settimeout(timeout)
                c.sendall(f'{tag}\n'.encode())
                data = b''
                while not data.endswith(b'\n'):
                    got = c.recv(256)
                    if not got:
                        break
                    data += got
                return data.strip().decode() or None
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as c:
            c.settimeout(timeout)
            c.sendto(tag.encode(), (L4, port))
            data, _ = c.recvfrom(2048)
            return data.decode()
    except OSError:
        return None


def port_free(port):
    """Whether a replacement can bind the TCP and the UDP port now."""
    ok = True
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        s = socket.socket(socket.AF_INET, kind)
        if kind == socket.SOCK_STREAM:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((L4, port))
            if kind == socket.SOCK_STREAM:
                s.listen(1)
        except OSError:
            ok = False
        finally:
            s.close()
    return ok


def listening_sockets(port):
    """Sockets in this namespace bound to `port`: TCP in LISTEN, any UDP."""
    found = []
    for table, want in (('/proc/net/tcp', '0A'), ('/proc/net/udp', None)):
        for line in Path(table).read_text().splitlines()[1:]:
            f = line.split()
            if int(f[1].split(':')[1], 16) == port and (want is None or f[3] == want):
                found.append(f'{table.rsplit("/", 1)[1]}:{f[1]}:{f[3]}')
    return found


def errors(text):
    return [line for line in text.splitlines() if line.startswith('[error]')]


def warns(text):
    return [line for line in text.splitlines() if line.startswith('[warn')]


# ---------------------------------------------------------------------------
# A seccomp filter that refuses one syscall with an errno, optionally only
# when some of its arguments' low 32 bits match, installed in a wrapper that
# then execs the rest of its command line.
# ---------------------------------------------------------------------------

SECCOMP_ARCH = {'aarch64': (0xC00000B7, 277), 'x86_64': (0xC000003E, 317)}
NR = {'aarch64': dict(setsockopt=208, sched_setaffinity=122), 'x86_64': dict(setsockopt=54, sched_setaffinity=203)}


def seccomp_exec(name, errno, args, argv):
    """`args`: {argument index: value}. Matching calls answer `errno`."""
    arch, nr_seccomp = SECCOMP_ARCH[os.uname().machine]
    nr = NR[os.uname().machine][name]
    ld, jeq, ret = 0x20, 0x15, 0x06
    allow, kill = 0x7fff0000, 0x80000000
    match = [(ld, 0, 0, 0), (jeq, 0, 2 * len(args) + 1, nr)]
    for k, (index, value) in enumerate(sorted(args.items())):
        left = len(args) - k - 1  # argument checks after this one
        match += [(ld, 0, 0, 16 + 8 * index), (jeq, 0, 2 * left + 1, value)]
    prog = [(ld, 0, 0, 4), (jeq, 1, 0, arch), (ret, 0, 0, kill)]  # wrong arch: kill
    prog += match + [(ret, 0, 0, 0x00050000 | errno), (ret, 0, 0, allow)]
    raw = b''.join(struct.pack('HBBI', *f) for f in prog)
    buf = ctypes.create_string_buffer(raw)

    class Fprog(ctypes.Structure):
        _fields_ = [('len', ctypes.c_ushort), ('filter', ctypes.c_void_p)]

    fp = Fprog(len(prog), ctypes.addressof(buf))
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
        raise SystemExit('no_new_privs refused')
    if libc.syscall(nr_seccomp, 1, 0, ctypes.byref(fp)) != 0:
        raise SystemExit(f'seccomp refused: {ctypes.get_errno()}')
    os.execvp(argv[0], argv)


# ---------------------------------------------------------------------------
# The proxy under strace
# ---------------------------------------------------------------------------

TRACE = 'trace=clone,clone3,bind,listen,close,setsockopt,sched_setaffinity,exit_group'
MARKS = ('workers running', '[error]', 'shutting down')


class Proxy:
    def __init__(self, exe, root, conf, name):
        self.exe, self.root = exe, Path(root)
        self.cfg = self.root / f'{name}.conf'
        self.cfg.write_text(conf)
        self.log = self.root / f'{name}.log'
        self.trace = self.root / f'{name}.trace'
        self.seen = {}

    def launch(self, inject=(), wrap=()):
        self.out = self.log.open('w')
        death = ['setpriv', '--pdeathsig', 'KILL']
        inner = death + list(wrap) + [str(self.exe), '-c', str(self.cfg)]
        cmd = death + ['strace', '-f', '-qq', '-tt', '-e', TRACE] + [a for i in inject for a in ('-e', i)]
        self.p = sp.Popen(cmd + ['-o', str(self.trace)] + inner, stdout=self.out, stderr=self.out)
        self.t0 = time.monotonic()
        self.pid = None
        # The proxy is the child of strace that runs this binary; strace may
        # fork short-lived probes of its own first.
        end = time.monotonic() + 3
        while self.pid is None and time.monotonic() < end and self.p.poll() is None:
            try:
                kids = Path(f'/proc/{self.p.pid}/task/{self.p.pid}/children').read_text().split()
            except OSError:
                kids = []
            for k in kids:
                try:
                    if os.readlink(f'/proc/{k}/exe') == str(self.exe):
                        self.pid = int(k)
                except OSError:
                    pass
            time.sleep(0.002)
        threading.Thread(target=self.watch, daemon=True).start()
        return self.p

    def watch(self):
        """First time each mark appears in the log, on this clock."""
        while True:
            try:
                text = self.log.read_text()
            except OSError:
                text = ''
            now = time.monotonic()
            for m in MARKS:
                if m in text and m not in self.seen:
                    self.seen[m] = now
            if self.p.poll() is not None:
                return
            time.sleep(0.002)

    def wait_exit(self, timeout):
        try:
            return self.p.wait(timeout)
        except sp.TimeoutExpired:
            return None

    def stop(self, wait=8):
        """SIGTERM to the proxy itself (strace would only detach): its status
        and how long it took, or ('killed', ...) past `wait`."""
        t = time.monotonic()
        if self.p.poll() is None and self.pid:
            try:
                os.kill(self.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        try:
            rc = self.p.wait(wait)
        except sp.TimeoutExpired:
            if self.pid:
                try:
                    os.kill(self.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            self.p.kill()
            rc = ('killed', self.p.wait())
        self.out.close()
        return rc, round(time.monotonic() - t, 3)

    def text(self):
        return self.log.read_text()

    def listeners_closed_before_exit(self, port):
        """Every socket the proxy bound to `port` closed before exit_group:
        a later `close` of the same descriptor number. Which threads closed
        them: `main` is the process's first thread, `other` any other."""
        lines = self.trace.read_text().splitlines() if self.trace.exists() else []
        bound, closed, exited, main, by = [], 0, False, None, dict(main=0, other=0)
        for i, line in enumerate(lines):
            main = main or line.split()[0]
            m = re.search(rf'bind\((\d+), \{{sa_family=AF_INET, sin_port=htons\({port}\)', line)
            if m and line.rstrip().endswith('= 0'):
                bound.append((i, m.group(1)))
            if 'exit_group(' in line:
                exited = True
        for i, fd in bound:
            for line in lines[i + 1:]:
                # `close(7)   = 0`, or `close(7 <unfinished ...>` when
                # another thread's line came between.
                if re.search(rf'\bclose\({fd}(\)\s+= 0|\s+<unfinished)', line):
                    closed += 1
                    by['main' if line.split()[0] == main else 'other'] += 1
                    break
                if 'exit_group(' in line:
                    break
        return dict(bound=len(bound), closed=closed, exited=exited, closed_by=by)


def conf(head, listeners):
    # Room for every tagged flow: each tagged datagram comes from a socket of
    # its own, so a session each, and a full table would refuse the exact
    # exchanges at the end for a reason that is not under test.
    text = head + 'max_conns 4096\nbuffers 256\nbuffer_size 4096\nsq_entries 256\ndrain_timeout 500ms\n'
    for proto, addr, server, *extra in listeners:
        text += f'listen {proto} {addr} {{\n  server {server}\n' + ''.join(f'  {x}\n' for x in extra) + '}\n'
    return text


CANDIDATE = [('tcp', f'{L4}:{P}', f'{L4}:{A}'), ('udp', f'{L4}:{P}', f'{L4}:{B}')]
VALID_HEAD = 'workers 2\naffinity off\n'
STEER_HEAD = 'workers 2\naffinity on\nreuseport_steer cpu\n'
HOLD_SPAWN = f'inject=clone:delay_enter={int(HOLD * 1e6)}:when=2'
# Held as long, then refused: worker 1's thread is never created.
HOLD_REFUSE_SPAWN = f'inject=clone:delay_enter={int(HOLD * 1e6)}:error=EAGAIN:when=2'
# A plan that depends on fixed capacity: an enforced UDP cell whose budgets
# bind on each worker (#182), the TCP listener in the implicit cell.
FIXED_HEAD = VALID_HEAD + 'cell fixed {\n  guarantee enforced\n  overload shed\n  max_buffers 128\n  max_pending 64\n}\n'
FIXED = [CANDIDATE[0], CANDIDATE[1] + ('cell fixed',)]


def selfexec(*args):
    """This driver as a wrapper that installs a fault and execs the rest."""
    return [sys.executable, '-IB', os.path.abspath(__file__), *args, '--']


def starve_descriptors(px):
    """Halfway through the hold: no descriptor number is left below the
    proxy's soft RLIMIT_NOFILE, so worker 1, spawned after the hold, cannot
    open its ring and fails `init`; worker 0 had initialized already."""
    time.sleep(HOLD / 2)
    held = {int(n) for n in os.listdir(f'/proc/{px.pid}/fd')}
    low = next(n for n in range(len(held) + 1) if n not in held)
    _, hard = resource.prlimit(px.pid, resource.RLIMIT_NOFILE)
    resource.prlimit(px.pid, resource.RLIMIT_NOFILE, (low, hard))
    return dict(nofile_soft=low, open_descriptors=len(held))


# name -> (head, inject, wrap, words the refusal must name, action during the hold)
REJECT = {
    # No worker can pin itself (sched_setaffinity answers EINVAL, as for a
    # CPU outside the process's cpuset), so `reuseport_steer cpu` is refused,
    # after every worker has initialized.
    'steer_unpinned': (STEER_HEAD, [HOLD_SPAWN], selfexec('--seccomp-exec', 'sched_setaffinity', str(EINVAL)),
                       ['not pinned'], None),
    # The steering program is a required socket option: refused, the run is.
    'steer_attach_refused': (STEER_HEAD, [HOLD_SPAWN],
                             selfexec('--seccomp-exec', 'setsockopt', str(EPERM),
                                      f'1={SOL_SOCKET}', f'2={SO_ATTACH_REUSEPORT_CBPF}'),
                             ['SO_ATTACH_REUSEPORT_CBPF'], None),
    # Worker 1 fails `init` after binding: `reuseport_steer cpu` needs every
    # worker that bound a socket, so this partial start is refused.
    'steer_worker_init_failed': (STEER_HEAD, [HOLD_SPAWN], [], ['every worker'], starve_descriptors),
    # #178: a plan with an enforced cell needs every configured worker.
    'fixed_partial_spawn': (FIXED_HEAD, [HOLD_REFUSE_SPAWN], [], ['every worker'], None),
    'fixed_partial_init': (FIXED_HEAD, [HOLD_SPAWN], [], ['every worker'], starve_descriptors),
}
LISTENERS = {'fixed_partial_spawn': FIXED, 'fixed_partial_init': FIXED}


def identity(exe, driver):
    version = sp.run([exe, '-V'], capture_output=True, text=True, timeout=5).stdout.strip()
    return dict(kernel=os.uname().release, kversion=os.uname().version, arch=os.uname().machine,
                boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                exe=str(exe), sha=hashlib.sha256(exe.read_bytes()).hexdigest(), version=version,
                driver_sha=hashlib.sha256(Path(driver).read_bytes()).hexdigest(), nproc=os.cpu_count(),
                allowed_cpus=sorted(os.sched_getaffinity(0)))


def summary(tagger, a, b):
    tcp_tags = [r for r in tagger.tcp]
    return dict(tcp_attempts=len(tcp_tags), tcp_connected=sum(1 for r in tcp_tags if r['connected']),
                tcp_answered=sum(1 for r in tcp_tags if r['reply']), udp_sent=len(tagger.dgrams),
                udp_answered=sum(1 for r in tagger.dgrams if r['reply']),
                backend_tcp=len([e for e in a.receipts() if e[1]]), backend_udp=len(b.receipts()))


def reject_once(exe, root, name, tag_prefix, a, b):
    head, inject, wrap, names, during = REJECT[name]
    tagger = Tagger(tag_prefix, P)
    tagger.start()
    time.sleep(0.1)  # clients already trying before the proxy exists
    px = Proxy(exe, root, conf(head, LISTENERS.get(name, CANDIDATE)), tag_prefix)
    px.launch(inject, wrap)
    fault = during(px) if during else {}
    rc = px.wait_exit(HOLD + 6)
    alive = rc is None
    if alive:
        rc, _ = px.stop()
    else:
        px.out.close()
    t_exit = time.monotonic()
    time.sleep(0.3)
    tagger.finish()
    text = px.text()
    err = errors(text)
    queued = [r for r in tagger.tcp if r['connected'] and r['connected'] < t_exit - 0.5]
    obs = dict(rc=rc, alive_after_deadline=alive, seconds=round(t_exit - px.t0, 3), errors=err[-4:], fault=fault,
               closed=px.listeners_closed_before_exit(P), stale=listening_sockets(P), **summary(tagger, a, b))
    checks = dict(
        # Preconditions: the hold produced a window in which the kernel
        # completed handshakes on the candidate's sockets.
        held_window=obs['seconds'] >= HOLD,
        queued_arrivals=len(queued) > 0,
        refused_by_itself=not alive and rc not in (0, None),
        names_reason=any(any(w in line for w in names) for line in err),
        never_claimed_serving='workers running' not in text,
        no_backend_receipt=obs['backend_tcp'] == 0 and obs['backend_udp'] == 0,
        no_client_answered=obs['tcp_answered'] == 0 and obs['udp_answered'] == 0,
        listeners_closed=obs['closed']['bound'] >= 2 and obs['closed']['bound'] == obs['closed']['closed'],
        port_free_after=port_free(P) and not obs['stale'],
    )
    return obs, checks


def run_reject(exe, root, name):
    a, b = TcpBackend('A', A), UdpBackend('B', B)
    obs, checks = reject_once(exe, root, name, name, a, b)
    return dict(kind='reject', **obs, checks=checks), checks


def serve_staged(exe, root, name, head, inject, a, b, listeners=CANDIDATE):
    """A valid start held at worker 1's spawn, under tagged traffic."""
    tagger = Tagger(name, P)
    tagger.start()
    time.sleep(0.1)
    px = Proxy(exe, root, conf(head, listeners), name)
    px.launch(inject)
    end = time.monotonic() + HOLD + 6
    while 'workers running' not in px.seen and time.monotonic() < end and px.p.poll() is None:
        time.sleep(0.01)
    t_serving = px.seen.get('workers running')
    time.sleep(1.0)
    tagger.finish()
    exact, wrong = 0, []
    for k in range(8):
        for proto, want in (('tcp', 'A'), ('udp', 'B')):
            tag = f'{name}-x{proto}{k}'
            reply = exchange(proto, P, tag)
            if reply == f'{want}:{tag}':
                exact += 1
            else:
                wrong.append((tag, reply))
    rc, stop_s = px.stop()
    text = px.text()
    receipts = sorted([t for t, tag in a.receipts() if tag] + [t for t, _ in b.receipts()])
    early = [round(t - t_serving, 3) for t in receipts if t_serving is not None and t < t_serving - SLACK]
    tcp_q = [r for r in tagger.tcp if t_serving and r['connected'] and r['connected'] < t_serving - 0.5]
    udp_q = [r for r in tagger.dgrams if t_serving and r['sent'] and r['sent'] < t_serving - 0.5]
    m = re.search(r'(\d+)/(\d+) workers running', text)
    obs = dict(rc=rc, stop_seconds=stop_s, serving_after=round(t_serving - px.t0, 3) if t_serving else None, t_serving=t_serving,
               serving_line=m.group(0) if m else None, early_receipts=len(early), earliest=min(early) if early else None,
               queued_tcp=len(tcp_q), queued_tcp_relayed=sum(1 for r in tcp_q if r['reply'] == f'A:{r["tag"]}'),
               queued_udp=len(udp_q), queued_udp_relayed=sum(1 for r in udp_q if r['reply'] == f'B:{r["tag"]}'),
               exact=exact, wrong=wrong[:4], warns=warns(text)[-4:], errors=errors(text)[-4:],
               **summary(tagger, a, b))
    return obs, text


def run_valid(exe, root):
    a, b = TcpBackend('A', A), UdpBackend('B', B)
    obs, _ = serve_staged(exe, root, 'valid', VALID_HEAD, [HOLD_SPAWN], a, b)
    checks = dict(
        held_window=obs['serving_after'] is not None and obs['serving_after'] >= HOLD,
        queued_arrivals=obs['queued_tcp'] > 0 and obs['queued_udp'] > 0,
        serving_line_full=obs['serving_line'] == '2/2 workers running',
        no_receipt_before_serving=obs['early_receipts'] == 0,
        queued_tcp_relayed_after=obs['queued_tcp_relayed'] > 0,
        queued_udp_relayed_after=obs['queued_udp_relayed'] > 0,
        every_endpoint_exact=obs['exact'] == 16,
        clean_exit=obs['rc'] == 0,
    )
    return dict(kind='valid', **obs, checks=checks), checks


def run_partial_spawn(exe, root):
    """Worker 1's thread cannot be created: a partial start, as permitted."""
    a, b = TcpBackend('A', A), UdpBackend('B', B)
    obs, text = serve_staged(exe, root, 'partial', VALID_HEAD, ['inject=clone:error=EAGAIN:when=2'], a, b)
    checks = dict(
        spawn_refused=any('worker 1' in line for line in obs['errors'] + obs['warns']),
        serves_partially=obs['exact'] == 16,
        counts_configured=obs['serving_line'] == '1/2 workers running',
        not_full_readiness='1/1 workers running' not in text and '2/2 workers running' not in text,
        names_partial=any('partial' in line for line in obs['warns'] + obs['errors']),
        no_receipt_before_serving=obs['early_receipts'] == 0,
        clean_exit=obs['rc'] == 0,
    )
    return dict(kind='partial', **obs, checks=checks), checks


def run_incumbent(exe, root):
    ib = TcpBackend('I', I)
    a, b = TcpBackend('A', A), UdpBackend('B', B)
    inc = Proxy(exe, root, conf('workers 1\naffinity off\n', [('tcp', f'{L4}:{Q}', f'{L4}:{I}')]), 'incumbent')
    inc.launch()
    end = time.monotonic() + 4
    while exchange('tcp', Q, 'inc-warm', timeout=0.3) is None and time.monotonic() < end:
        time.sleep(0.05)
    before = len(ib.receipts())
    steady = Tagger('inc', Q, every=0.02, udp=False)
    steady.start()
    rounds = []
    for r in range(3):
        obs, checks = reject_once(exe, root, 'steer_unpinned', f'cand{r}', a, b)
        rounds.append(dict(rc=obs['rc'], failed=[k for k, v in checks.items() if not v],
                           backend_tcp=obs['backend_tcp'], backend_udp=obs['backend_udp'], stale=obs['stale']))
    # A real successor on the port the rejected candidates tried.
    succ_obs, _ = serve_staged(exe, root, 'successor', VALID_HEAD, [], a, b)
    steady.finish()
    inc_rc, inc_stop = inc.stop()
    inc_sent = [r for r in steady.tcp]
    inc_ok = sum(1 for r in inc_sent if r['reply'] == f'I:{r["tag"]}')
    inc_tags = [tag for _, tag in ib.receipts()[before:] if tag and tag.startswith('inc-')]
    checks = dict(
        incumbent_unchanged=len(inc_sent) > 0 and inc_ok == len(inc_sent),
        incumbent_receipts_match=sorted(inc_tags) == sorted(r['tag'] for r in inc_sent),
        rejected_rounds_harmless=all(not x['failed'] for x in rounds),
        successor_serves=succ_obs['exact'] == 16 and succ_obs['serving_line'] == '2/2 workers running',
        successor_clean_exit=succ_obs['rc'] == 0,
        incumbent_clean_exit=inc_rc == 0,
    )
    return dict(kind='incumbent', incumbent_sent=len(inc_sent), incumbent_ok=inc_ok, incumbent_stop=inc_stop,
                rounds=rounds, successor=dict((k, succ_obs[k]) for k in ('rc', 'stop_seconds', 'serving_line', 'exact', 'wrong')),
                checks=checks), checks


def signal_staged(exe, root, tag_prefix, a, b, port=P):
    """A valid start held at worker 1's spawn; SIGTERM halfway through."""
    tagger = Tagger(tag_prefix, port)
    tagger.start()
    time.sleep(0.1)
    px = Proxy(exe, root, conf(VALID_HEAD, CANDIDATE), tag_prefix)
    px.launch([HOLD_SPAWN])
    time.sleep(HOLD / 2)
    t_signal = time.monotonic()
    serving_at_signal = 'workers running' in px.seen
    if px.pid:
        os.kill(px.pid, signal.SIGTERM)
    rc = px.wait_exit(HOLD + 6)
    alive = rc is None
    if alive:
        rc, _ = px.stop()
    else:
        px.out.close()
    t_exit = time.monotonic()
    time.sleep(0.3)
    tagger.finish()
    text = px.text()
    queued = [r for r in tagger.tcp if r['connected'] and r['connected'] < t_signal]
    obs = dict(rc=rc, alive_after_deadline=alive, signalled_after=round(t_signal - px.t0, 3),
               seconds=round(t_exit - px.t0, 3), errors=errors(text)[-4:],
               lines=[ln for ln in text.splitlines() if 'serving' in ln or 'stop' in ln][-4:],
               closed=px.listeners_closed_before_exit(P), stale=listening_sockets(P), **summary(tagger, a, b))
    checks = dict(
        signalled_while_staged=px.pid is not None and not serving_at_signal and obs['signalled_after'] < HOLD,
        queued_arrivals=len(queued) > 0,
        exits_by_itself_clean=not alive and rc == 0,
        says_stopped_before_serving='stopped before serving' in text,
        never_claimed_serving='workers running' not in text and '] serving:' not in text,
        no_backend_receipt=obs['backend_tcp'] == 0 and obs['backend_udp'] == 0,
        no_client_answered=obs['tcp_answered'] == 0 and obs['udp_answered'] == 0,
        listeners_closed=obs['closed']['bound'] >= 2 and obs['closed']['bound'] == obs['closed']['closed'],
        port_free_after=port_free(P) and not obs['stale'],
    )
    return obs, checks


def run_signal_staging(exe, root):
    a, b = TcpBackend('A', A), UdpBackend('B', B)
    obs, checks = signal_staged(exe, root, 'sig', a, b)
    return dict(kind='signal', **obs, checks=checks), checks


def run_fixed_full(exe, root):
    """Positive control: the fixed-capacity plan with every worker serves."""
    a, b = TcpBackend('A', A), UdpBackend('B', B)
    obs, _ = serve_staged(exe, root, 'fixed', FIXED_HEAD, [HOLD_SPAWN], a, b, FIXED)
    checks = dict(
        held_window=obs['serving_after'] is not None and obs['serving_after'] >= HOLD,
        serving_line_full=obs['serving_line'] == '2/2 workers running',
        no_receipt_before_serving=obs['early_receipts'] == 0,
        every_endpoint_exact=obs['exact'] == 16,
        clean_exit=obs['rc'] == 0,
    )
    return dict(kind='fixed_full', **obs, checks=checks), checks


def run_receipt(exe, root):
    """One coherent serving receipt, with health and stats configured."""
    a, b = TcpBackend('A', A), UdpBackend('B', B)
    stats = P + 50
    head = VALID_HEAD + f'stats {L4}:{stats}\n'
    listeners = [CANDIDATE[0] + ('health_interval 200ms',), CANDIDATE[1]]
    # A real scraper throughout: (when, answered with 200).
    scrapes, scraping = [], [True]

    def scraper():
        while scraping[0]:
            ok = False
            try:
                with socket.create_connection((L4, stats), timeout=0.3) as c:
                    c.settimeout(0.3)
                    c.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
                    ok = b' 200 ' in c.recv(64)[:16]
            except OSError:
                pass
            scrapes.append((time.monotonic(), ok))
            time.sleep(0.02)
    th = threading.Thread(target=scraper, daemon=True)
    th.start()
    obs, text = serve_staged(exe, root, 'receipt', head, [HOLD_SPAWN], a, b, listeners)
    scraping[0] = False
    th.join(2)
    t_s = obs['t_serving']
    probes = [t for t, tag in a.receipts() if tag is None]
    obs.update(scrapes=len(scrapes), scrapes_ok=sum(1 for _, ok in scrapes if ok),
               scrapes_ok_before=sum(1 for t, ok in scrapes if ok and t_s and t < t_s - SLACK),
               probes=len(probes), probes_before=sum(1 for t in probes if t_s and t < t_s - SLACK))
    lines = [ln for ln in text.splitlines() if '] serving:' in ln]
    line = lines[0] if lines else ''
    first_receipt = min([t for t, tag in a.receipts() if tag] + [t for t, _ in b.receipts()], default=None)
    checks = dict(
        held_window=obs['serving_after'] is not None and obs['serving_after'] >= HOLD,
        one_receipt=len(lines) == 1,
        names_workers='2/2 workers running' in line,
        names_health='health' in line,
        names_stats=f'stats endpoint on http://{L4}:{stats}/metrics' in line,
        names_signals='signal' in line,
        names_kernel_ingress='kernel' in line,
        no_receipt_before_serving=obs['early_receipts'] == 0 and first_receipt is not None,
        no_probe_before_serving=obs['probes_before'] == 0 and obs['probes'] > 0,
        no_scrape_answered_before_serving=obs['scrapes_ok_before'] == 0 and obs['scrapes_ok'] > 0,
        every_endpoint_exact=obs['exact'] == 16,
        clean_exit=obs['rc'] == 0,
    )
    return dict(kind='receipt', receipt=line, **obs, checks=checks), checks


def run_incumbent_signal(exe, root):
    ib = TcpBackend('I', I)
    a, b = TcpBackend('A', A), UdpBackend('B', B)
    inc = Proxy(exe, root, conf('workers 1\naffinity off\n', [('tcp', f'{L4}:{Q}', f'{L4}:{I}')]), 'incumbent')
    inc.launch()
    end = time.monotonic() + 4
    while exchange('tcp', Q, 'inc-warm', timeout=0.3) is None and time.monotonic() < end:
        time.sleep(0.05)
    before = len(ib.receipts())
    steady = Tagger('inc', Q, every=0.02, udp=False)
    steady.start()
    rounds = []
    obs, checks = signal_staged(exe, root, 'cand-sig', a, b)
    rounds.append(dict(kind='signal', rc=obs['rc'], failed=[k for k, v in checks.items() if not v],
                       backend_tcp=obs['backend_tcp'], backend_udp=obs['backend_udp'], stale=obs['stale']))
    obs, checks = reject_once(exe, root, 'fixed_partial_spawn', 'cand-fixed', a, b)
    rounds.append(dict(kind='fixed', rc=obs['rc'], failed=[k for k, v in checks.items() if not v],
                       backend_tcp=obs['backend_tcp'], backend_udp=obs['backend_udp'], stale=obs['stale']))
    # A candidate for the incumbent's own port: refused before it binds.
    same = Proxy(exe, root, conf(VALID_HEAD, [('tcp', f'{L4}:{Q}', f'{L4}:{A}')]), 'cand-same')
    same.launch()
    same_rc = same.wait_exit(6)
    if same_rc is None:
        same_rc, _ = same.stop()
    else:
        same.out.close()
    same_text = same.text()
    rounds.append(dict(kind='same_port', rc=same_rc, errors=errors(same_text)[-2:],
                       failed=[] if same_rc not in (0, None) and 'workers running' not in same_text else ['served']))
    succ_obs, _ = serve_staged(exe, root, 'successor', VALID_HEAD, [], a, b)
    steady.finish()
    inc_rc, inc_stop = inc.stop()
    inc_sent = [r for r in steady.tcp]
    inc_ok = sum(1 for r in inc_sent if r['reply'] == f'I:{r["tag"]}')
    inc_tags = [tag for _, tag in ib.receipts()[before:] if tag and tag.startswith('inc-')]
    cand_at_incumbent = [tag for _, tag in ib.receipts() if tag and not tag.startswith('inc-')]
    checks = dict(
        incumbent_unchanged=len(inc_sent) > 0 and inc_ok == len(inc_sent),
        incumbent_receipts_match=sorted(inc_tags) == sorted(r['tag'] for r in inc_sent),
        no_candidate_tag_at_incumbent=not cand_at_incumbent,
        rejected_rounds_harmless=all(not x['failed'] for x in rounds),
        successor_serves=succ_obs['exact'] == 16 and succ_obs['serving_line'] == '2/2 workers running',
        successor_clean_exit=succ_obs['rc'] == 0,
        incumbent_clean_exit=inc_rc == 0,
    )
    return dict(kind='incumbent_signal', incumbent_sent=len(inc_sent), incumbent_ok=inc_ok, incumbent_stop=inc_stop,
                rounds=rounds, successor=dict((k, succ_obs[k]) for k in ('rc', 'stop_seconds', 'serving_line', 'exact', 'wrong')),
                checks=checks), checks


RUN178 = dict(signal_staging=run_signal_staging, fixed_full=run_fixed_full, receipt=run_receipt,
              incumbent_signal=run_incumbent_signal)
CASES = sorted(REJECT) + ['valid', 'partial_spawn', 'incumbent'] + sorted(RUN178)


def main():
    if sys.argv[1:2] == ['--seccomp-exec']:
        cut = sys.argv.index('--')
        name, errno, *args = sys.argv[2:cut]
        seccomp_exec(name, int(errno), dict((int(k), int(v)) for k, v in (a.split('=') for a in args)), sys.argv[cut + 1:])
    if sys.argv[1:] == ['--list']:
        print('\n'.join(CASES))
        return 0
    if sys.argv[1:] == ['--summary']:
        for line in sys.stdin:
            r = json.loads(line)
            print(f"{r['case']:22} {r['verdict']:6} {r.get('failed') or r.get('error') or ''}")
        return 0
    if not __debug__ or os.getuid() == 0 or [n for _, n in socket.if_nameindex()] != ['lo']:
        raise SystemExit('non-root, isolated loopback-only namespace and assertions required')
    ap = argparse.ArgumentParser()
    ap.add_argument('--bin', required=True)
    ap.add_argument('--case', required=True, choices=CASES)
    ap.add_argument('--label', default='')
    args = ap.parse_args()
    exe = Path(args.bin).resolve(strict=True)
    row = dict(identity(exe, __file__), label=args.label, case=args.case,
               netns=os.environ.get('ISOLATED_NET'), started=time.time())
    keep = os.environ.get('KEEP_DIR')
    with tempfile.TemporaryDirectory() as root:
        try:
            if args.case in RUN178:
                obs, checks = RUN178[args.case](exe, root)
            elif args.case in REJECT:
                obs, checks = run_reject(exe, root, args.case)
            elif args.case == 'valid':
                obs, checks = run_valid(exe, root)
            elif args.case == 'partial_spawn':
                obs, checks = run_partial_spawn(exe, root)
            else:
                obs, checks = run_incumbent(exe, root)
            row.update(obs, verdict='pass' if all(checks.values()) else 'fail',
                       failed=[k for k, v in checks.items() if not v])
        except Exception as e:  # an error row is never a pass
            row.update(verdict='error', error=f'{type(e).__name__}: {e}')
        if keep:
            dest = Path(keep) / args.case
            dest.mkdir(parents=True, exist_ok=True)
            for f in Path(root).iterdir():
                (dest / f.name).write_bytes(f.read_bytes())
    print(json.dumps(row), flush=True)
    return 0 if row['verdict'] == 'pass' else 1


if __name__ == '__main__':
    sys.exit(main())
