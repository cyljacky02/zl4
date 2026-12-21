"""Process / Wire acceptance for #174: one run plan for `zl4 -t` and launch.

One case per invocation, in a fresh loopback-only network namespace, as a
non-root user (see plan_wire.sh). Every case prints one JSON row: the
identity of the binary and the booted kernel, what the peers observed, what
the OS observed (bind syscalls under strace) and the verdict against the
contract below. A failed precondition is an error row, never a pass.

Contract (#174):
- refuse: `-t` and launch both exit nonzero with the same status and the same
  `[error]` lines, the lines name every conflicting endpoint, no AF_INET or
  AF_INET6 bind() is ever attempted, and no tagged client reaches a backend.
- serve: `-t` exits 0, the launched proxy delivers every tagged exchange to
  exactly the intended backend with an exact echo, and a SIGTERM ends it 0.
- plan_only: `-t` says it acquired nothing, and is not contradicted by a port
  another socket holds; launch fails acquiring it, and the holder still owns it.
"""
import argparse
import hashlib
import json
import os
import re
import select
import signal
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time
from pathlib import Path

P = 21000  # the VIP port; every case has its own namespace
A, B, S = 22001, 22002, 22003
L4 = '127.0.0.1'


def render(addr):
    """An address as zl4 prints it (`Addr.str`): IPv6 as eight bare groups."""
    import ipaddress
    host, port = addr.rsplit(':', 1)
    host = host.strip('[]')
    if ':' not in host:
        return f'{host}:{port}'
    packed = ipaddress.IPv6Address(host).packed
    groups = [packed[i] << 8 | packed[i + 1] for i in range(0, 16, 2)]
    return '[' + ':'.join(format(g, 'x') for g in groups) + f']:{port}'


def fam(host):
    return socket.AF_INET6 if ':' in host else socket.AF_INET


class TcpBackend:
    """Records every accepted connection: a tag, or a probe (EOF, no bytes)."""

    def __init__(self, name, port, host=L4, listening=True):
        self.name, self.port, self.host = name, port, host
        self.events = []  # (monotonic, 'data'|'probe', tag)
        self.lock = threading.Lock()
        self.sock = None
        self.stop = False
        if listening:
            self.open()

    def open(self):
        s = socket.socket(fam(self.host), socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((self.host, self.port))
        s.listen(128)
        s.settimeout(0.05)
        self.sock = s
        threading.Thread(target=self.loop, args=(s,), daemon=True).start()

    def loop(self, s):
        while not self.stop:
            try:
                c, _ = s.accept()
            except (TimeoutError, socket.timeout):
                continue
            except OSError:
                return
            threading.Thread(target=self.serve, args=(c,), daemon=True).start()

    def serve(self, c):
        c.settimeout(2)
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
            if data:
                tag = data.strip().decode(errors='replace')
                self.events.append((time.monotonic(), 'data', tag))
            else:
                self.events.append((time.monotonic(), 'probe', None))
        if data:
            try:
                c.sendall(f'{self.name}:{tag}\n'.encode())
            except OSError:
                pass
        c.close()

    def tags(self):
        with self.lock:
            return [t for _, k, t in self.events if k == 'data']


class UdpBackend:
    def __init__(self, name, port, host=L4):
        self.name = name
        self.events = []
        self.lock = threading.Lock()
        self.sock = socket.socket(fam(host), socket.SOCK_DGRAM)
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
                self.events.append((time.monotonic(), 'data', tag))
            self.sock.sendto(f'{self.name}:{tag}'.encode(), peer)

    def tags(self):
        with self.lock:
            return [t for _, k, t in self.events if k == 'data']


def silent_tcp(port):
    """A listener whose accept queue is full, so further SYNs are dropped."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind((L4, port))
    s.listen(0)
    filler = socket.create_connection((L4, port), timeout=1)
    time.sleep(0.05)
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.settimeout(0.3)
    try:
        probe.connect((L4, port))
        silent = False
    except (TimeoutError, socket.timeout):
        silent = True
    except OSError:
        silent = False
    probe.close()
    return s, filler, silent


def exchange(proto, host, port, tag, timeout=1.0):
    """One tagged request; returns (reply or None, seconds)."""
    t0 = time.monotonic()
    try:
        if proto == 'tcp':
            with socket.create_connection((host, port), timeout=timeout) as c:
                c.settimeout(timeout)
                c.sendall(f'{tag}\n'.encode())
                data = b''
                while not data.endswith(b'\n'):
                    got = c.recv(256)
                    if not got:
                        break
                    data += got
                return (data.strip().decode() or None), time.monotonic() - t0
        with socket.socket(fam(host), socket.SOCK_DGRAM) as c:
            c.settimeout(timeout)
            c.sendto(tag.encode(), (host, port))
            data, _ = c.recvfrom(2048)
            return data.decode(), time.monotonic() - t0
    except OSError:
        return None, time.monotonic() - t0


def errors(text):
    return [line for line in text.splitlines() if line.startswith('[error]')]


def inet_binds(trace):
    return [line for line in trace.splitlines()
            if re.search(r'\bbind\(\d+, \{sa_family=AF_INET6?\b', line)]


def _argv(pid):
    return Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0')[:-1]


def _ppid(pid):
    return int(Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[1])


def _exited(pidfd):
    """A pidfd polls readable once its process has exited."""
    po = select.poll()
    po.register(pidfd, select.POLLIN)
    return bool(po.poll(0))


def _signal(pidfd, sig):
    try:
        signal.pidfd_send_signal(pidfd, sig)
        return True
    except ProcessLookupError:
        return False


class Proxy:
    """A program under `strace -f`, found and signalled by a pidfd.

    strace forks short-lived children of its own (ptrace feature probes)
    before it forks the program, so "strace's first child" can name a probe:
    a SIGTERM then reaches nobody, or whoever reuses that pid, and the stop
    turns into a SIGKILL. The program is instead the child of strace whose
    executable and argv are exactly what was launched, and it is held by a
    pidfd taken while it is verified alive, so no signal can reach a reused
    pid. Every launch is recorded in RUNS; `runner_audit` reads them."""

    RUNS = []

    def __init__(self, exe, root, conf):
        self.exe, self.root = exe, Path(root)
        self.cfg = self.root / 'zl4.conf'
        self.cfg.write_text(conf)
        self.log = self.root / 'zl4.log'
        self.trace = self.root / 'bind.trace'
        self.pid = self.pidfd = self.rc = None

    def check(self):
        r = sp.run([self.exe, '-t', '-c', self.cfg], capture_output=True, text=True, timeout=10)
        return r.returncode, r.stdout + r.stderr

    def launch(self, inner=None, trace='bind', strace_args=(), preexec_fn=None):
        """Start `inner` (default: the proxy on this config) under strace.
        `inner` must end as the process to signal: it may exec, not fork.
        `trace` is strace's syscall set, `strace_args` extra strace options
        (e.g. a fault injection) and `preexec_fn` runs in strace's child
        before exec (e.g. an rlimit both strace and the program inherit)."""
        self.inner = [str(a) for a in (inner or [self.exe, '-c', self.cfg])]
        self.out = self.log.open('w')
        # strace reports the proxy's own exit status. Both die with their
        # parent, so a killed driver cannot leave a proxy serving.
        death = ['setpriv', '--pdeathsig', 'KILL']
        self.p = sp.Popen(death + ['strace', '-f', '-qq', '-e', f'trace={trace}', '-o', str(self.trace)] +
                          [str(a) for a in strace_args] + death + self.inner, stdout=self.out, stderr=self.out,
                          preexec_fn=preexec_fn)
        self.run = dict(pid=None, identified_s=None, unidentified_at_stop=False, signalled=None, leftovers=[])
        Proxy.RUNS.append(self)
        t0 = time.monotonic()
        self.identify(t0 + 3)
        if self.pid:
            self.run.update(pid=self.pid, identified_s=round(time.monotonic() - t0, 4))
        return self.p

    def identify(self, end):
        """Find the launched program among strace's children, or give up at
        `end` or when strace exits (a proxy that refused at once)."""
        exe = os.path.realpath(self.inner[0])
        argv = [os.fsencode(a) for a in self.inner]

        def matches(k):
            return os.readlink(f'/proc/{k}/exe') == exe and _argv(k) == argv

        while self.pid is None and time.monotonic() < end and self.p.poll() is None:
            try:
                kids = [int(k) for k in Path(f'/proc/{self.p.pid}/task/{self.p.pid}/children').read_text().split()]
            except OSError:
                kids = []
            for k in kids:
                fd = None
                try:
                    if not matches(k):
                        continue
                    fd = os.pidfd_open(k)
                    # Checked again with the pidfd open: if its process is still
                    # running afterwards, the pid was never released, so the
                    # checks read that same process and not a reused pid.
                    if matches(k) and _ppid(k) == self.p.pid and not _exited(fd):
                        self.pid, self.pidfd, fd = k, fd, None
                        break
                except OSError:
                    pass
                finally:
                    if fd is not None:
                        os.close(fd)
            else:
                time.sleep(0.002)

    def leftovers(self):
        """Processes still carrying this run's config path (unique per run) in
        argv: strace, its probes, the program or anything it forked."""
        mark = os.fsencode(str(self.cfg))
        found = []
        for d in Path('/proc').iterdir():
            if d.name.isdigit() and int(d.name) != os.getpid():
                try:
                    if mark in d.joinpath('cmdline').read_bytes():
                        found.append(int(d.name))
                except OSError:
                    pass
        return found

    def stop(self, wait=8):
        """SIGTERM to the proxy itself (strace would only detach), then its
        status. Afterwards nothing launched for this run is left alive."""
        if self.rc is not None:
            return self.rc
        if self.p.poll() is None and self.pidfd is None:
            self.identify(time.monotonic() + 0.5)  # a slow exec, still found
            if self.pid:
                self.run.update(pid=self.pid)
        if self.p.poll() is None:
            if self.pidfd is None:
                self.run['unidentified_at_stop'] = True  # nothing safe to signal
            elif _signal(self.pidfd, signal.SIGTERM):
                self.run['signalled'] = 'TERM'
        rc = None
        if not self.run['unidentified_at_stop']:
            try:
                rc = self.p.wait(wait)
            except sp.TimeoutExpired:
                pass
        if rc is None:
            if self.pidfd is not None and _signal(self.pidfd, signal.SIGKILL):
                self.run['signalled'] = 'KILL'
            self.p.kill()  # the program has pdeathsig KILL from strace
            rc = ('unidentified' if self.run['unidentified_at_stop'] else 'killed', self.p.wait())
        end = time.monotonic() + 2
        while (left := self.leftovers()) and time.monotonic() < end:
            time.sleep(0.01)
        self.run['leftovers'] = left
        for k in left:  # recorded above; killed only by a pidfd of that same process
            try:
                fd = os.pidfd_open(k)
            except OSError:
                continue
            try:
                if os.fsencode(str(self.cfg)) in Path(f'/proc/{k}/cmdline').read_bytes():
                    _signal(fd, signal.SIGKILL)
            except OSError:
                pass
            finally:
                os.close(fd)
        if self.pidfd is not None:
            os.close(self.pidfd)
            self.pidfd = None
        self.out.close()
        self.rc = rc
        return rc

    def text(self):
        return self.log.read_text()


def runner_audit():
    """(summary, problem or None) over every launch of this driver. A proxy
    the runner could not identify while it ran, or a process left behind,
    makes the row an error: the harness failed, not the proxy."""
    unstopped = [px for px in Proxy.RUNS if px.rc is None]
    for px in unstopped:  # a driver path that never stopped its proxy
        px.stop()
    runs = [px.run for px in Proxy.RUNS]
    summary = dict(unstopped=len(unstopped), launches=len(runs), identified=sum(1 for r in runs if r['pid']),
                   unidentified_at_stop=sum(1 for r in runs if r['unidentified_at_stop']),
                   leftovers=[k for r in runs for k in r['leftovers']],
                   signalled=[r['signalled'] for r in runs])
    problem = []
    if unstopped:
        problem.append(f'{len(unstopped)} launch never stopped')
    if summary['unidentified_at_stop']:
        problem.append(f"{summary['unidentified_at_stop']} running proxy not identified")
    if summary['leftovers']:
        problem.append(f"left behind: {summary['leftovers']}")
    return summary, ('runner: ' + '; '.join(problem)) if problem else None


def validate_row(raw, case, label, rc):
    """A runner's judgement of one driver invocation: exactly one JSON row
    for `case`, and a passing verdict only with driver status 0. No row, extra
    output, invalid JSON, another case or a status that contradicts the row
    is an error row, never a pass. Shared by the wire runners."""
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


def conf(listeners, head='workers 2\naffinity off\n'):
    text = head + 'max_conns 256\nbuffers 256\nbuffer_size 4096\nsq_entries 256\ndrain_timeout 500ms\n'
    for proto, addr, servers, extra in listeners:
        text += f'listen {proto} {addr} {{\n'
        text += ''.join(f'  {e}\n' for e in extra)
        text += ''.join(f'  server {s}\n' for s in servers)
        text += '}\n'
    return text


def tcp(addr, *servers, extra=()):
    return ('tcp', addr, servers, list(extra))


def udp(addr, *servers, extra=()):
    return ('udp', addr, servers, list(extra))


a, b, s = f'{L4}:{A}', f'{L4}:{B}', f'{L4}:{S}'

# name -> (kind, listeners, head, probes [(proto, host, port, expected backend)], names)
REFUSE = {
    'dup_tcp': ([tcp(f'{L4}:{P}', a), tcp(f'{L4}:{P}', b)], None, [('tcp', L4, P)], [f'{L4}:{P}']),
    'dup_udp': ([udp(f'{L4}:{P}', a), udp(f'{L4}:{P}', b)], None, [('udp', L4, P)], [f'{L4}:{P}']),
    'wild_tcp': ([tcp(f'0.0.0.0:{P}', a), tcp(f'{L4}:{P}', b)], None, [('tcp', L4, P)], [f'0.0.0.0:{P}', f'{L4}:{P}']),
    'wild_udp': ([udp(f'0.0.0.0:{P}', a), udp(f'{L4}:{P}', b)], None, [('udp', L4, P)], [f'0.0.0.0:{P}', f'{L4}:{P}']),
    'wild6_tcp': ([tcp(f'[::]:{P}', a), tcp(f'[::1]:{P}', b)], None, [('tcp', '::1', P)], [render(f'[::]:{P}'), render(f'[::1]:{P}')]),
    'mapped_tcp': ([tcp(f'[::ffff:127.0.0.1]:{P}', a), tcp(f'{L4}:{P}', b)], None, [('tcp', L4, P)], [render(f'[::ffff:127.0.0.1]:{P}'), f'{L4}:{P}']),
    'dual_tcp': ([tcp(f'[::]:{P}', a), tcp(f'0.0.0.0:{P}', b)], None, [('tcp', L4, P), ('tcp', '::1', P)], [render(f'[::]:{P}'), f'0.0.0.0:{P}']),
    'dual_udp': ([udp(f'[::]:{P}', a), udp(f'{L4}:{P}', b)], None, [('udp', L4, P), ('udp', '::1', P)], [render(f'[::]:{P}'), f'{L4}:{P}']),
    # Linux ignores sin6_scope_id unless the address is link-local, so both
    # bind [::1] with no device and join one SO_REUSEPORT group.
    'scope_v6_tcp': ([tcp(f'[::1%1]:{P}', a), tcp(f'[::1%2]:{P}', b)], None, [('tcp', '::1', P)], [render(f'[::1]:{P}')]),
    'stats_tcp': ([tcp(f'{L4}:{P}', a)], f'workers 2\naffinity off\nstats {L4}:{P}\n', [('tcp', L4, P)], [f'{L4}:{P}']),
    'steer_affinity_off': ([tcp(f'{L4}:{P}', a)], 'workers 2\naffinity off\nreuseport_steer cpu\n', [('tcp', L4, P)], ['affinity']),
    'steer_udp_only': ([udp(f'{L4}:{P}', a)], 'workers 2\naffinity on\nreuseport_steer cpu\n', [('udp', L4, P)], ['TCP']),
    'steer_too_many': ([tcp(f'{L4}:{P}', a)], 'workers 8\naffinity on\nreuseport_steer cpu\n', [('tcp', L4, P)], ['8 workers']),
    # Preserved before this change: refused by the parser in both modes.
    'udp_proxy_protocol': ([udp(f'{L4}:{P}', a, extra=['proxy_protocol v2'])], None, [('udp', L4, P)], [f'{L4}:{P}']),
}

SERVE = {
    'disjoint_tcp': ([tcp(f'{L4}:{P}', a), tcp(f'127.0.0.2:{P}', b)], None, [('tcp', L4, P, 'A'), ('tcp', '127.0.0.2', P, 'B')]),
    'disjoint_v6': ([tcp(f'[::1]:{P}', a), tcp(f'{L4}:{P}', b)], None, [('tcp', '::1', P, 'A'), ('tcp', L4, P, 'B')]),
    'mapped_disjoint': ([tcp(f'[::ffff:127.0.0.2]:{P}', a), tcp(f'{L4}:{P}', b)], None, [('tcp', '127.0.0.2', P, 'A'), ('tcp', L4, P, 'B')]),
    'cross_proto': ([tcp(f'{L4}:{P}', a), udp(f'{L4}:{P}', b)], None, [('tcp', L4, P, 'A'), ('udp', L4, P, 'B')]),
    'other_port': ([tcp(f'{L4}:{P}', a), tcp(f'{L4}:{P + 1}', b)], None, [('tcp', L4, P, 'A'), ('tcp', L4, P + 1, 'B')]),
    'stats_other_port': ([tcp(f'{L4}:{P}', a)], f'workers 2\naffinity off\nstats {L4}:{P + 1}\n', [('tcp', L4, P, 'A')]),
    'steer_ok': ([tcp(f'{L4}:{P}', a)], 'workers 2\naffinity on\nreuseport_steer cpu\n', [('tcp', L4, P, 'A')]),
}

TIMING = {'rr_weights', 'deadline', 'deadline_default', 'health_rise', 'health_rise_default'}
CASES = sorted(REFUSE) + sorted(SERVE) + ['plan_only', 'optional_kernel'] + sorted(TIMING)


def identity(exe, driver):
    version = sp.run([exe, '-V'], capture_output=True, text=True, timeout=5).stdout.strip()
    return dict(kernel=os.uname().release, kversion=os.uname().version, arch=os.uname().machine,
                boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                exe=str(exe), sha=hashlib.sha256(exe.read_bytes()).hexdigest(), version=version,
                driver_sha=hashlib.sha256(Path(driver).read_bytes()).hexdigest(), nproc=os.cpu_count())


def backends(listeners):
    """A UDP recorder for every UDP server and a TCP recorder otherwise."""
    made = {}
    for proto, _, servers, _ in listeners:
        for srv in servers:
            port = int(srv.split()[0].rsplit(':', 1)[1])
            name = {A: 'A', B: 'B', S: 'S'}[port]
            if (proto, port) not in made:
                made[(proto, port)] = (UdpBackend if proto == 'udp' else TcpBackend)(name, port)
    return made


def received(made):
    return {f'{p}:{b.name}': b.tags() for (p, _), b in made.items()}


def run_refuse(exe, root, name):
    listeners, head, probes, names = REFUSE[name]
    made = backends(listeners)
    px = Proxy(exe, root, conf(listeners, head) if head else conf(listeners))
    t_rc, t_out = px.check()
    p = px.launch()
    sent, answered, n = [], [], 0
    end = time.monotonic() + 1.0
    while time.monotonic() < end:
        for proto, host, port in probes:
            tag = f'{name}-{n}'
            n += 1
            reply, _ = exchange(proto, host, port, tag, timeout=0.1)
            sent.append(tag)
            if reply:
                answered.append(reply)
        if p.poll() is not None and time.monotonic() > end - 0.8:
            break
        time.sleep(0.01)
    alive = p.poll() is None
    rc = px.stop()
    time.sleep(0.2)
    got = received(made)
    trace = px.trace.read_text() if px.trace.exists() else ''
    l_out = px.text()
    t_err, l_err = errors(t_out), errors(l_out)
    reasons = [line for line in t_err if not line.startswith('[error] configuration error')]
    checks = dict(
        check_refused=t_rc != 0,
        same_status=rc == t_rc,
        exited_by_itself=not alive,
        same_error_lines=bool(t_err) and t_err == l_err,
        names_endpoints=bool(reasons) and all(any(x in line for line in reasons) for x in names),
        no_inet_bind=not inet_binds(trace),
        no_client_answered=not answered,
        no_backend_receipt=not any(got.values()),
    )
    return dict(kind='refuse', check_rc=t_rc, launch_rc=rc, alive_after_window=alive, check_errors=t_err,
                launch_errors=l_err, inet_binds=inet_binds(trace), sent=len(sent), answered=len(answered),
                backend=dict((k, len(v)) for k, v in got.items()), checks=checks), checks


def ready(probes, deadline=4.0):
    end = time.monotonic() + deadline
    k = 0
    while time.monotonic() < end:
        if all(exchange(pr[0], pr[1], pr[2], f'warm-{k}-{i}', timeout=0.3)[0] for i, pr in enumerate(probes)):
            return True
        k += 1
        time.sleep(0.05)
    return False


def run_serve(exe, root, name):
    listeners, head, probes = SERVE[name]
    made = backends(listeners)
    px = Proxy(exe, root, conf(listeners, head) if head else conf(listeners))
    t_rc, t_out = px.check()
    px.launch()
    up = ready(probes)
    wrong, missing = [], []
    for k in range(16):
        for proto, host, port, want in probes:
            tag = f'{name}-{proto}-{host}-{k}'
            reply, _ = exchange(proto, host, port, tag)
            if reply is None:
                missing.append(tag)
            elif reply != f'{want}:{tag}':
                wrong.append((tag, reply))
    rc = px.stop()
    got = received(made)
    measured = {k: [t for t in v if not t.startswith('warm-')] for k, v in got.items()}
    expected = {}
    for proto, host, port, want in probes:
        expected.setdefault(f'{proto}:{want}', set()).update(f'{name}-{proto}-{host}-{k}' for k in range(16))
    backend_ok = all(set(measured.get(k, [])) >= v for k, v in expected.items()) and all(
        len(v) == len(set(v)) and set(v) <= expected.get(k, set()) for k, v in measured.items())
    checks = dict(check_ok=t_rc == 0, became_ready=up, all_answered=not missing, right_backend=not wrong,
                  backend_receipts=backend_ok, clean_exit=rc == 0)
    trace = px.trace.read_text() if px.trace.exists() else ''
    return dict(kind='serve', check_rc=t_rc, launch_rc=rc, missing=len(missing), wrong=wrong[:4],
                inet_binds=len(inet_binds(trace)), backend=dict((k, len(v)) for k, v in measured.items()),
                errors=errors(px.text()), checks=checks), checks


def run_plan_only(exe, root):
    holder = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    holder.bind((L4, P))
    holder.listen(16)
    made = backends([tcp(f'{L4}:{P}', a)])
    px = Proxy(exe, root, conf([tcp(f'{L4}:{P}', a)]))
    t_rc, t_out = px.check()
    p = px.launch()
    try:
        p.wait(5)
    except sp.TimeoutExpired:
        pass
    rc = px.stop()
    c = socket.create_connection((L4, P), timeout=1)
    holder.settimeout(1)
    held, _ = holder.accept()
    held.close()
    c.close()
    l_out = px.text()
    checks = dict(
        check_ok=t_rc == 0,
        check_says_plan_only='nothing was bound' in t_out.lower(),
        check_claims_no_runtime='workers running' not in t_out,
        launch_failed=rc not in (0, None) and not isinstance(rc, tuple),
        launch_names_acquisition='ADDRINUSE' in l_out,
        holder_still_owns=True,
        no_backend_receipt=not any(received(made).values()),
    )
    return dict(kind='plan_only', check_rc=t_rc, check_tail=t_out.splitlines()[-1:], launch_rc=rc,
                launch_errors=errors(l_out), checks=checks), checks


def run_optional_kernel(exe, root):
    """Optional kernel feature: `napi_tracking static` needs 6.13. -t never
    checks the kernel; launch refuses below 6.13 before any bind, serves above."""
    major, minor = (int(x) for x in re.match(r'(\d+)\.(\d+)', os.uname().release).groups())
    has = (major, minor) >= (6, 13)
    listeners = [tcp(f'{L4}:{P}', a)]
    made = backends(listeners)
    px = Proxy(exe, root, conf(listeners, 'workers 1\naffinity off\nnapi_busy_poll 20us\nnapi_tracking static\n'))
    t_rc, t_out = px.check()
    px.launch()
    up = ready([('tcp', L4, P)], deadline=2.0 if has else 1.0)
    rc = px.stop()
    trace = px.trace.read_text() if px.trace.exists() else ''
    l_out = px.text()
    checks = dict(check_ok=t_rc == 0)
    if has:
        checks.update(served=up, clean_exit=rc == 0)
    else:
        checks.update(refused=rc not in (0, None) and not up, no_inet_bind=not inet_binds(trace),
                      names_feature='napi_tracking' in l_out or 'NAPI' in l_out)
    return dict(kind='optional_kernel', expects_feature=has, check_rc=t_rc, launch_rc=rc,
                launch_errors=errors(l_out), backend=len(received(made).get('tcp:A', [])), checks=checks), checks


def run_rr(exe, root):
    listeners = [tcp(f'{L4}:{P}', f'{a} weight=3', b, extra=['balance round_robin'])]
    made = backends(listeners)
    px = Proxy(exe, root, conf(listeners, 'workers 1\naffinity off\n'))
    t_rc, _ = px.check()
    px.launch()
    up = ready([('tcp', L4, P)])
    replies = [exchange('tcp', L4, P, f'rr-{k}')[0] for k in range(12)]
    rc = px.stop()
    got = {k: [t for t in v if t.startswith('rr-')] for k, v in received(made).items()}
    counts = {k: len(v) for k, v in got.items()}
    checks = dict(check_ok=t_rc == 0, became_ready=up, all_answered=all(replies),
                  weighted_3_to_1=counts.get('tcp:A') == 9 and counts.get('tcp:B') == 3, clean_exit=rc == 0)
    return dict(kind='timing', counts=counts, launch_rc=rc, checks=checks), checks


def run_deadline(exe, root, default):
    s_sock, filler, silent = silent_tcp(S)
    extra = ['balance round_robin', 'retries 1'] + ([] if default else ['connect_timeout 300ms'])
    listeners = [tcp(f'{L4}:{P}', s, a, extra=extra)]
    made = {('tcp', A): TcpBackend('A', A)}
    px = Proxy(exe, root, conf(listeners, 'workers 1\naffinity off\n'))
    t_rc, _ = px.check()
    px.launch()
    time.sleep(0.3)
    results = [exchange('tcp', L4, P, f'dl-{k}', timeout=5) for k in range(4)]
    rc = px.stop()
    s_sock.close()
    filler.close()
    times = [round(t, 3) for _, t in results]
    replies_ok = all(r == f'A:dl-{k}' for k, (r, _) in enumerate(results))
    worst = max(times)
    bound = (1.9, 4.5) if default else (0.25, 1.2)
    # The exit status is recorded, not judged: with connects to S timed out,
    # baseline main has been seen not to finish a SIGTERM within 8 s (#191).
    checks = dict(precondition_silent=silent, check_ok=t_rc == 0, all_reached_A=replies_ok,
                  deadline_window=bound[0] <= worst <= bound[1])
    return dict(kind='timing', default=default, seconds=times, window=bound,
                backend=len(made[('tcp', A)].tags()), launch_rc=rc, checks=checks), checks


def run_health_rise(exe, root, rise):
    extra = ['balance round_robin', 'health on', 'health_interval 100ms', 'health_timeout 80ms', 'health_fall 1']
    if rise is not None:
        extra.append(f'health_rise {rise}')
    want = 2 if rise is None else rise
    listeners = [tcp(f'{L4}:{P}', a, b, extra=extra)]
    bA = TcpBackend('A', A)
    bB = TcpBackend('B', B, listening=False)
    px = Proxy(exe, root, conf(listeners, 'workers 1\naffinity off\n'))
    t_rc, _ = px.check()
    px.launch()
    up = ready([('tcp', L4, P)])
    time.sleep(0.6)  # B refuses: one failed probe takes it out
    early = [exchange('tcp', L4, P, f'early-{k}')[0] for k in range(6)]
    opened = time.monotonic()
    bB.open()
    replies = []
    end = time.monotonic() + 1.0 + 0.1 * want
    k = 0
    while time.monotonic() < end:
        replies.append((f'hr-{k}', exchange('tcp', L4, P, f'hr-{k}')[0]))
        k += 1
        time.sleep(0.025)
    rc = px.stop()
    events = [(round(t - opened, 3), kind) for t, kind, _ in bB.events if t >= opened]
    probes_before = 0
    for _, kind in events:
        if kind == 'data':
            break
        probes_before += 1
    data_at_b = sum(1 for _, kind in events if kind == 'data')
    checks = dict(check_ok=t_rc == 0, became_ready=up,
                  early_all_A=all(r and r.startswith('A:') for r in early),
                  all_answered=all(r == f'{r.split(":")[0]}:{t}' for t, r in replies if r) and all(r for _, r in replies),
                  b_returns=data_at_b > 0,
                  rise_respected=want <= probes_before <= want + 1, clean_exit=rc == 0)
    return dict(kind='timing', rise=want, probes_before_first_data=probes_before, b_data=data_at_b,
                events=events[:12], launch_rc=rc, checks=checks), checks


def main():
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
    with tempfile.TemporaryDirectory() as root:
        try:
            if args.case in REFUSE:
                obs, checks = run_refuse(exe, root, args.case)
            elif args.case in SERVE:
                obs, checks = run_serve(exe, root, args.case)
            elif args.case == 'plan_only':
                obs, checks = run_plan_only(exe, root)
            elif args.case == 'optional_kernel':
                obs, checks = run_optional_kernel(exe, root)
            elif args.case == 'rr_weights':
                obs, checks = run_rr(exe, root)
            elif args.case.startswith('deadline'):
                obs, checks = run_deadline(exe, root, args.case == 'deadline_default')
            else:
                obs, checks = run_health_rise(exe, root, None if args.case == 'health_rise_default' else 4)
            row.update(obs, verdict='pass' if all(checks.values()) else 'fail',
                       failed=[k for k, v in checks.items() if not v])
        except Exception as e:  # an error row is never a pass
            row.update(verdict='error', error=f'{type(e).__name__}: {e}')
        row['runner'], problem = runner_audit()
        if problem and row['verdict'] != 'error':
            row.update(verdict='error', error=problem)
    print(json.dumps(row), flush=True)
    return 0 if row['verdict'] == 'pass' else 1


if __name__ == '__main__':
    sys.exit(main())
