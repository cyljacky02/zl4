"""Process / Wire acceptance for #178's lifecycle receipts.

One case per invocation, in a fresh loopback-only network namespace, as a
non-root user without capabilities (see lifecycle_receipts.sh). Each case
prints one JSON row: binary and kernel identity, what the peers, the kernel
and the log showed, the checks and the verdict. A failed precondition or a
driver error is an error row, never a pass.

Outcomes are judged by independent observers first: tagged TCP clients that
check every reply byte for byte, backend recorders, the HTTP metrics
document, `zl4 --update`'s own answer and exit status, connect refusals and
the exit status through a pidfd. The log is checked only for what the
contract says it carries.

Stalled stderr: zl4's stderr is a pipe the driver also holds and fills to
capacity, so nothing more fits until the driver reads. The driver does not
read it until the outcome has been observed. The observation windows below
are this lab's, not a product deadline: zl4 promises no stop or update time.

Cases:
  stalled_activation  the pipe is full before zl4 starts: zl4 still serves
                      (relays, answers metrics) and stops on SIGTERM, exit 0,
                      while nothing was read.
  stalled_stop        the pipe fills after the serving receipt: SIGTERM still
                      withdraws the listener and the process exits 0.
  stalled_update      the pipe is full: `--update` still gets its answer
                      (applied generation=2, exit 0); the next connection goes
                      to B and the metrics say generation 2.
  stalled_then_read   the pipe is full across an update, then the driver
                      reads while zl4 still serves: the kept update line
                      arrives, in order, without another line being written,
                      and the stop and withdrawal receipts follow.
  log_err_receipts    `log err`: the serving receipt, the rcvbuf adjustment
                      (3g asked, more than setsockopt's int holds), the stop
                      receipt and the withdrawal receipt are all written;
                      relays and metrics confirm the run served 2/2.
  log_err_refused     `log err`, stats port taken: exit 1, `fatal:` and `start
                      refused before serving`; the listener is not serving.
  log_err_partial     `log err`, worker 1's thread refused (strace inject):
                      `partial start` and `1/2 workers running` are written,
                      and the one worker relays.
  upstream_tuning     `log err`, `rcvbuf`/`sndbuf` 3g on a TCP and a UDP
                      listener and `notsent_lowat` 3g on the TCP one: it
                      serves, every flow relays, every such setsockopt the
                      kernel sees (strace -y) asks 2147483647, never a
                      wrapped int, and is taken: each knob asked exactly once
                      on each listener and on every flow's upstream socket
                      (counted as sockets, not calls); each upstream adjustment is named
                      once per run however many flows; SIGTERM exits 0.
                      Control: `nodelay` (default on) and `keepalive on` are
                      asked on every TCP flow's upstream socket, and so is
                      IP_LOCAL_PORT_RANGE as 1 to 65535; the kernel takes
                      them, so no line names them and no `[error]` line is
                      written.
  upstream_refused    `log err`, in-range `rcvbuf`/`sndbuf`/`notsent_lowat`
                      and `keepalive on` on a TCP listener; after startup
                      every setsockopt is refused (strace inject, counted per
                      thread, so the first flow's first options pass): every
                      call from the planned one on carries strace's injection
                      marker and no other call is refused, every flow but
                      the first is refused every option (counted as sockets),
                      every flow still relays, and each refused upstream kernel option
                      (the three knobs, TCP_NODELAY, SO_KEEPALIVE, the three
                      keepalive timers and IP_LOCAL_PORT_RANGE) is named once, with its errno,
                      not per flow, and as not applied: no line says or
                      implies any part took effect; no `[error]` line is
                      written.
  clamped_refused     `rcvbuf 3g` on a TCP listener, every SO_RCVBUF refused
                      from exec (seccomp): flows relay, and the listener's
                      and the upstream line each name 3221225472 and the
                      2147483647 actually asked and refused, once.
"""
import argparse, fcntl, hashlib, json, os, platform, re, select, signal, socket as s, subprocess as sp, sys, termios, struct, threading, time
from pathlib import Path as P

sys.path.insert(0, str(P(__file__).resolve().parent))
import wire_verdict as wv  # noqa: E402  strict /metrics

H = '127.0.0.1'
T, A_PORT, B_PORT, STATS = 24991, 24992, 24993, 24995
clock = time.monotonic
CASES = ['stalled_activation', 'stalled_stop', 'stalled_update', 'stalled_then_read', 'log_err_receipts', 'log_err_refused', 'log_err_partial',
         'overflow_pipe', 'overflow_socket', 'control_pipe', 'control_socket', 'partial_init_stalled', 'statx_refused', 'reopen_refused',
         'first_scrape_counts', 'upstream_tuning', 'upstream_refused', 'clamped_refused']
U_PORT, UB_PORT = 24996, 24997


class Backend:
    """Echoes `<ident>:<payload>` once per connection and records it."""

    def __init__(self, ident, port):
        self.ident, self.seen = ident, []
        self.ls = s.socket()
        self.ls.setsockopt(s.SOL_SOCKET, s.SO_REUSEADDR, 1)
        self.ls.bind((H, port))
        self.ls.listen(64)
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                c, _ = self.ls.accept()
            except OSError:
                return
            with c:
                c.settimeout(2)
                try:
                    data = c.makefile('rb').read()
                    self.seen.append(data.decode())
                    c.sendall(self.ident.encode() + b':' + data)
                    c.shutdown(s.SHUT_WR)
                except OSError:
                    pass


def trip(tag, timeout=1.0):
    """The reply to one tagged connection, or an error name."""
    try:
        with s.create_connection((H, T), timeout) as c:
            c.settimeout(timeout)
            c.sendall(tag.encode())
            c.shutdown(s.SHUT_WR)
            return c.makefile('rb').read().decode()
    except OSError as e:
        return f'error:{type(e).__name__}'


def scrape(timeout=1.0):
    try:
        with s.create_connection((H, STATS), timeout) as c:
            c.settimeout(timeout)
            c.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
            return c.makefile('rb').read().decode(errors='replace')
    except OSError as e:
        return f'error:{type(e).__name__}'


def metric(doc, name):
    """The one unlabelled sample `name` of a complete /metrics answer `doc`
    (HTTP head included), read strictly by wire_verdict: None, never a
    default, when the answer is incomplete, malformed, repeats a series or
    lacks this one."""
    try:
        return int(wv.value(wv.samples(wv.document(doc.encode())), name))
    except (wv.MetricsError, UnicodeError):
        return None


def refused():
    try:
        with s.create_connection((H, T), 0.3):
            return False
    except ConnectionRefusedError:
        return True
    except OSError:
        return False


def conf(log='log info', workers=1, a=True, sock=None, stats=True, extra=''):
    off = ' assign=off'
    head = f'workers {workers}\naffinity off\nbuffers 64\nbuffer_size 4096\nmax_conns 64\ndrain_timeout 0ms\n{log}\n'
    if stats:
        head += f'stats {H}:{STATS}\n'
    if sock:
        head += f'policy_socket {sock}\n'
    return head + (f'listen tcp {H}:{T} {{\n{extra}  server {H}:{A_PORT}{"" if a else off}\n'
                   f'  server {H}:{B_PORT}{off if a else ""}\n}}\n')


class Proxy:
    """zl4 with stderr on a pipe (or a Unix stream socket) this driver holds
    both ends of. The driver never changes the status flags of the end zl4
    inherits: it fills a pipe through a description of its own and a socket
    with MSG_DONTWAIT, so `w_flags` reports zl4's doing alone."""

    def __init__(self, exe, root, text, name, wrap=(), kind='pipe', limits=None, preexec=None):
        self.exe, self.root, self.name, self.kind = exe, root, name, kind
        self.cfg = root / f'{name}.conf'
        self.cfg.write_text(text)
        if kind == 'socket':
            rs, ws = s.socketpair(s.AF_UNIX, s.SOCK_STREAM)
            self.r, self.w = rs.detach(), ws.detach()
            self.capacity = None
        else:
            self.r, self.w = os.pipe()
            self.capacity = fcntl.fcntl(self.w, fcntl.F_GETPIPE_SZ)
        os.set_blocking(self.r, False)
        self.flags_before = fcntl.fcntl(self.w, fcntl.F_GETFL)
        self.buf = bytearray()
        self.wrap = list(wrap)
        self.limits = limits
        self.preexec = preexec

    def w_flags(self):
        """O_NONBLOCK on the inherited end: must stay as the driver set it."""
        return fcntl.fcntl(self.w, fcntl.F_GETFL) == self.flags_before and not self.flags_before & os.O_NONBLOCK

    def fill(self):
        """Fill until zl4's next write finds no room."""
        if self.kind == 'socket':
            ws = s.socket(fileno=os.dup(self.w))
            try:
                while True:
                    ws.send(b'~' * 4096, s.MSG_DONTWAIT)
            except BlockingIOError:
                pass
            finally:
                ws.close()
            return self.depth()
        own = os.open(f'/proc/self/fd/{self.w}', os.O_WRONLY | os.O_NONBLOCK)
        try:
            room = self.capacity - self.depth()
            if room > 0:
                os.write(own, b'~' * room)
        except BlockingIOError:
            pass
        finally:
            os.close(own)
        return self.depth()

    def full(self):
        """No room for one more byte (a pipe at capacity, a socket refusing)."""
        if self.kind == 'pipe':
            return self.depth() == self.capacity
        ws = s.socket(fileno=os.dup(self.w))
        try:
            ws.send(b'~', s.MSG_DONTWAIT)  # filler if it fits, stripped like the rest
            return False
        except BlockingIOError:
            return True
        finally:
            ws.close()

    def depth(self):
        return struct.unpack('i', fcntl.ioctl(self.r, termios.FIONREAD, bytes(4)))[0]

    def launch(self):
        pre = None
        if self.limits:
            import resource
            lim = self.limits
            pre = lambda: resource.setrlimit(resource.RLIMIT_AS, (lim, lim))
        if self.preexec:
            pre = self.preexec
        self.p = sp.Popen(self.wrap + [str(self.exe), '-c', str(self.cfg)], stderr=self.w, stdout=sp.DEVNULL, cwd=self.root, preexec_fn=pre)
        self.pidfd = os.pidfd_open(self.p.pid)
        self.t0 = clock()

    def target_pid(self):
        """zl4's pid: the child of strace when wrapped."""
        if not self.wrap:
            return self.p.pid
        end = clock() + 3
        while clock() < end:
            for t in P(f'/proc/{self.p.pid}/task').iterdir():
                kids = (t / 'children').read_text().split()
                if kids:
                    return int(kids[0])
            time.sleep(0.01)
        raise RuntimeError('no traced child')

    def drain(self):
        while True:
            try:
                d = os.read(self.r, 65536)
            except BlockingIOError:
                return
            if not d:
                return
            self.buf.extend(d)

    def text(self):
        return bytes(self.buf).replace(b'~', b'').decode(errors='replace')

    def exited(self, timeout):
        return bool(select.select([self.pidfd], [], [], timeout)[0])

    def wait_text(self, needle, timeout=5):
        end = clock() + timeout
        while clock() < end:
            self.drain()
            if needle in self.text():
                return True
            if self.p.poll() is not None:
                self.drain()
                return needle in self.text()
            select.select([self.r, self.pidfd], [], [], 0.02)
        return False

    def wait_serving(self, timeout=5):
        """Without reading stderr: until the port takes a connection. The run
        may still be staged then, and a client of a worker that does not
        start is reset: a partial start's case waits for the activation."""
        end = clock() + timeout
        while clock() < end and self.p.poll() is None:
            if refused():
                time.sleep(0.02)
                continue
            return True
        return False

    def close(self):
        if self.p.poll() is None:
            self.p.kill()
        self.p.wait(5)
        self.drain()
        (self.root / f'{self.name}.stderr').write_bytes(bytes(self.buf))
        for fd in (self.pidfd, self.r, self.w):
            try:
                os.close(fd)
            except OSError:
                pass


def stop_observed(px, window=3.0):
    """SIGTERM, then the exit through the pidfd, without reading stderr."""
    t = clock()
    os.kill(px.target_pid(), signal.SIGTERM)
    gone = px.exited(window)
    elapsed = round(clock() - t, 3)
    depth = px.depth()
    after_refused = refused()
    rc = px.p.wait(5) if gone else None
    return dict(exited_in_window=gone, stop_s=elapsed, rc=rc, pipe_depth_at_exit=depth, refused_after=after_refused)


def case_stalled_activation(exe, root):
    a = Backend('A', A_PORT)
    px = Proxy(exe, root, conf(), 'stalled_activation')
    try:
        full = px.fill()
        px.launch()
        up = px.wait_serving(3)
        reply = trip('act1', 2.0) if up else 'not serving'
        doc = scrape() if up else ''
        depth = px.depth()
        stop = stop_observed(px)
        px.drain()
        text = px.text()
        obs = dict(pipe_full_before=full, capacity=px.capacity, reply=reply, metrics_200='200 OK' in doc, pipe_depth_while_serving=depth, **stop,
                   receipts=dict(serving='] serving: ' in text, shutting_down='shutting down' in text, dropped=re.findall(r'.*log line\(s\) were dropped.*', text)[:2]))
        checks = dict(pipe_full_before=full == px.capacity, relays=reply == 'A:act1' and a.seen.count('act1') == 1, metrics_200=obs['metrics_200'],
                      stderr_unread_while_serving=depth == px.capacity, stops=stop['exited_in_window'] and stop['rc'] == 0, listener_withdrawn=stop['refused_after'])
        return obs, checks
    finally:
        px.close()


def case_stalled_stop(exe, root):
    a = Backend('A', A_PORT)
    px = Proxy(exe, root, conf(), 'stalled_stop')
    try:
        px.launch()
        served = px.wait_text('] serving: ', 5)
        reply = trip('stop1')
        time.sleep(0.05)
        px.drain()
        full = px.fill()
        stop = stop_observed(px)
        px.drain()
        text = px.text()
        obs = dict(served=served, reply=reply, pipe_full=full, capacity=px.capacity, **stop,
                   receipts=dict(shutting_down='shutting down' in text, withdrawn='listeners withdrawn' in text, dropped=re.findall(r'.*log line\(s\) were dropped.*', text)[:2]))
        checks = dict(served=served, relays=reply == 'A:stop1' and a.seen.count('stop1') == 1, pipe_full=full == px.capacity,
                      stops=stop['exited_in_window'] and stop['rc'] == 0, pipe_still_full_at_exit=stop['pipe_depth_at_exit'] == px.capacity,
                      listener_withdrawn=stop['refused_after'])
        return obs, checks
    finally:
        px.close()


def case_stalled_update(exe, root):
    a, b = Backend('A', A_PORT), Backend('B', B_PORT)
    sockdir = root / 'ctl'
    sockdir.mkdir(mode=0o700)
    sock = sockdir / 'policy.sock'
    px = Proxy(exe, root, conf(sock=sock), 'stalled_update')
    (root / 'B.conf').write_text(conf(sock=sock, a=False))
    try:
        px.launch()
        served = px.wait_text('] serving: ', 5)
        before = trip('upd1')
        gen1 = metric(scrape(), 'zl4_policy_generation')
        time.sleep(0.05)
        px.drain()
        full = px.fill()
        t = clock()
        cli = sp.run([str(exe), '-c', str(root / 'B.conf'), '--update', str(sock)], capture_output=True, text=True, timeout=20)
        cli_s = round(clock() - t, 3)
        after = trip('upd2')
        gen2 = metric(scrape(), 'zl4_policy_generation')
        depth = px.depth()
        stop = stop_observed(px)
        obs = dict(served=served, before=before, gen1=gen1, pipe_full=full, cli_rc=cli.returncode, cli_out=cli.stdout.strip(), cli_err=cli.stderr.strip()[-300:],
                   cli_s=cli_s, after=after, gen2=gen2, pipe_depth_after_update=depth, **stop)
        checks = dict(served=served, a_before=before == 'A:upd1' and gen1 == 1, pipe_full=full == px.capacity,
                      acknowledged=cli.returncode == 0 and cli.stdout.strip() == 'applied generation=2',
                      b_after=after == 'B:upd2' and b.seen.count('upd2') == 1 and 'upd2' not in a.seen, generation_2=gen2 == 2,
                      stderr_unread=depth == px.capacity, stops=stop['exited_in_window'] and stop['rc'] == 0)
        return obs, checks
    finally:
        px.close()


def case_stalled_then_read(exe, root):
    a, b = Backend('A', A_PORT), Backend('B', B_PORT)
    sockdir = root / 'ctl'
    sockdir.mkdir(mode=0o700)
    sock = sockdir / 'policy.sock'
    px = Proxy(exe, root, conf(sock=sock), 'stalled_then_read')
    (root / 'B.conf').write_text(conf(sock=sock, a=False))
    try:
        px.launch()
        served = px.wait_text('] serving: ', 5)
        time.sleep(0.05)
        px.drain()
        mark = len(px.buf)
        full = px.fill()
        cli = sp.run([str(exe), '-c', str(root / 'B.conf'), '--update', str(sock)], capture_output=True, text=True, timeout=20)
        after = trip('later1')
        held = px.depth() == px.capacity
        # Read the filler and whatever zl4 kept, while it serves.
        kept = px.wait_text('policy update: applied generation=2', 3)
        stop = stop_observed(px)
        px.drain()
        text = bytes(px.buf[mark:]).replace(b'~', b'').decode(errors='replace')
        order = [text.find(k) for k in ('policy update: applied generation=2', 'shutting down', 'listeners withdrawn')]
        obs = dict(served=served, pipe_full=full, cli_rc=cli.returncode, cli_out=cli.stdout.strip(), after=after, held_until_read=held,
                   kept_line_arrived=kept, order=order, dropped=re.findall(r'.*log line\(s\) were dropped.*', text)[:2], **stop)
        checks = dict(served=served, acknowledged=cli.returncode == 0 and cli.stdout.strip() == 'applied generation=2',
                      b_after=after == 'B:later1' and b.seen.count('later1') == 1, held_until_read=held, kept_line_arrived=kept,
                      in_order=all(i >= 0 for i in order) and order == sorted(order), nothing_dropped=not obs['dropped'],
                      stops=stop['exited_in_window'] and stop['rc'] == 0)
        return obs, checks
    finally:
        px.close()


def case_log_err_receipts(exe, root):
    a = Backend('A', A_PORT)
    px = Proxy(exe, root, conf(log='log err', workers=2, extra='  rcvbuf 3g\n'), 'log_err_receipts')
    try:
        px.launch()
        up = px.wait_serving(3)
        replies = [trip(f'err{i}') for i in range(4)]
        doc = scrape()
        stop = stop_observed(px)
        px.drain()
        text = px.text()
        m = re.search(r'(?m)^\[info \] serving: (\d+)/(\d+) workers running', text)
        adj = [l for l in text.splitlines() if 'rcvbuf 3221225472' in l]
        obs = dict(up=up, replies=replies, workers_metric=metric(doc, 'zl4_workers'), serving=m.group(0) if m else None, rcvbuf_lines=adj[:2], **stop,
                   shutting_down='shutting down' in text, withdrawn=text.count('listeners withdrawn'), tail=text.splitlines()[-3:])
        checks = dict(relays=all(r == f'A:err{i}' for i, r in enumerate(replies)) and all(a.seen.count(f'err{i}') == 1 for i in range(4)),
                      metrics_two_workers=obs['workers_metric'] == 2,
                      started_serving_2=(metric(doc, 'zl4_workers_started'), metric(doc, 'zl4_workers_serving')) == (2, 2), serving_receipt=m is not None and m.group(1, 2) == ('2', '2'),
                      rcvbuf_adjustment_named=len(adj) > 0 and all('2147483647' in l for l in adj),
                      stop_receipt=obs['shutting_down'], withdrawal_receipts=obs['withdrawn'] == 2, stops=stop['exited_in_window'] and stop['rc'] == 0)
        return obs, checks
    finally:
        px.close()


def case_log_err_refused(exe, root):
    a = Backend('A', A_PORT)
    taken = s.socket()
    taken.bind((H, STATS))
    taken.listen(1)
    px = Proxy(exe, root, conf(log='log err'), 'log_err_refused')
    try:
        px.launch()
        gone = px.exited(5)
        rc = px.p.wait(5) if gone else None
        px.drain()
        text = px.text()
        obs = dict(exited=gone, rc=rc, refused_after=refused(), backend_seen=len(a.seen), lines=text.splitlines()[-4:])
        checks = dict(exit_1=rc == 1, fatal='[error] fatal: ' in text, refusal_receipt='start refused before serving' in text,
                      not_serving=obs['refused_after'] and not a.seen)
        return obs, checks
    finally:
        taken.close()
        px.close()


def case_log_err_partial(exe, root):
    a = Backend('A', A_PORT)
    wrap = ['strace', '-f', '-qq', '-o', '/dev/null', '-e', 'trace=clone', '-e', 'inject=clone:error=EAGAIN:when=2']
    px = Proxy(exe, root, conf(log='log err', workers=2), 'log_err_partial', wrap=wrap)
    try:
        px.launch()
        up = px.wait_text('] serving: ', 5)
        replies = [trip(f'part{i}') for i in range(4)]
        doc = scrape()
        stop = stop_observed(px)
        px.drain()
        text = px.text()
        m = re.search(r'(?m)^\[info \] serving: (\d+)/(\d+) workers running', text)
        obs = dict(up=up, replies=replies, serving=m.group(0) if m else None, partial=[l for l in text.splitlines() if 'partial start' in l][:1],
                   workers_metric=metric(doc, 'zl4_workers'), **stop)
        obs['started_serving'] = (metric(doc, 'zl4_workers_configured'), metric(doc, 'zl4_workers_started'), metric(doc, 'zl4_workers_serving'))
        checks = dict(relays=all(r == f'A:part{i}' for i, r in enumerate(replies)), metrics_2_1_1=obs['started_serving'] == (2, 1, 1), serving_receipt_1_of_2=m is not None and m.group(1, 2) == ('1', '2'),
                      partial_named=len(obs['partial']) == 1, stops=stop['exited_in_window'] and stop['rc'] == 0)
        return obs, checks
    finally:
        px.close()


REJECT_LINE = 'reason=the update does not parse'
NOTE = re.compile(r'\[warn \] (\d+) log line\(s\) were dropped here')


def bad_updates(sock, n, tag):
    """n updates that do not parse, each sent as `--update` does and its
    answer read before the next: (answers that are a rejection, total)."""
    c = s.socket(s.AF_UNIX, s.SOCK_DGRAM)
    c.bind(f'\0z178-{tag}-{os.getpid()}'.encode())
    c.connect(str(sock))
    c.settimeout(2)
    ok = 0
    try:
        for _ in range(n):
            c.send(b'this is not a configuration\n')
            ok += c.recv(4096).startswith(b'rejected generation=')
    finally:
        c.close()
    return ok


def labelled(doc, name, label):
    m = re.search(rf'(?m)^{name}\{{{label}\}} (\d+)$', doc)
    return int(m.group(1)) if m else None


def policy_proxy(exe, root, name, kind):
    sockdir = root / 'ctl'
    sockdir.mkdir(mode=0o700)
    sock = sockdir / 'policy.sock'
    (root / 'B.conf').write_text(conf(sock=sock, a=False))
    return Proxy(exe, root, conf(sock=sock), name, kind=kind), sock


def overflow(exe, root, kind):
    """A stalled reader, then more log than zl4 keeps: every answer still
    comes, the metrics count every update, the reader later gets each kept
    line in order and one count for the gap, kept + dropped = written; then
    an unfaulted update, and the stop."""
    N = 3000
    a, b = Backend('A', A_PORT), Backend('B', B_PORT)
    px, sock = policy_proxy(exe, root, f'overflow_{kind}', kind)
    try:
        px.launch()
        served = px.wait_text('] serving: ', 5)
        time.sleep(0.05)
        px.drain()
        mark = len(px.buf)
        px.fill()
        stalled = px.full()
        # The update first: its log line is kept while there is room.
        cli = sp.run([str(exe), '-c', str(root / 'B.conf'), '--update', str(sock)], capture_output=True, text=True, timeout=20)
        t = clock()
        acked = bad_updates(sock, N, kind)
        burst_s = round(clock() - t, 3)
        after = trip('ovf1')
        doc = scrape()
        rejected = labelled(doc, 'zl4_policy_updates', 'outcome="rejected"')
        still = px.full()
        flags = px.w_flags()
        # Recovery: read while zl4 serves, until the applied line arrives.
        got_applied = px.wait_text('policy update: applied generation=2', 5)
        # The gap's count comes once everything kept before it is read.
        px.wait_text('were dropped here', 10)
        text = bytes(px.buf[mark:]).replace(b'~', b'').decode(errors='replace')
        lines = text.splitlines()
        kept = sum(1 for l in lines if REJECT_LINE in l)
        notes = [int(m.group(1)) for l in lines if (m := NOTE.search(l))]
        first_note = next((i for i, l in enumerate(lines) if NOTE.search(l)), None)
        last_kept = max((i for i, l in enumerate(lines) if REJECT_LINE in l), default=None)
        applied_at = next((i for i, l in enumerate(lines) if 'applied generation=2' in l), None)
        burst_lines = first_note - applied_at - 1 if first_note is not None and applied_at is not None else None
        # Unfaulted afterwards: one more update, read whole; its lines say
        # how many lines one update writes (the parse error, the rejection).
        size = len(px.buf)
        acked2 = bad_updates(sock, 1, kind + 'x')
        end = clock() + 3
        while clock() < end and REJECT_LINE not in bytes(px.buf[size:]).decode(errors='replace'):
            px.drain()
            time.sleep(0.02)
        time.sleep(0.05)
        px.drain()
        per_update = len(bytes(px.buf[size:]).replace(b'~', b'').decode(errors='replace').splitlines())
        stop = stop_observed(px)
        px.drain()
        tail = bytes(px.buf[mark:]).replace(b'~', b'').decode(errors='replace')
        obs = dict(kind=kind, served=served, stalled=stalled, n=N, acked=acked, burst_s=burst_s, cli_rc=cli.returncode, cli_out=cli.stdout.strip(),
                   after=after, rejected_metric=rejected, still_stalled=still, flags_untouched=flags, got_applied=got_applied, kept=kept, notes=notes,
                   first_note_line=first_note, last_kept_line=last_kept, applied_line=applied_at, burst_lines=burst_lines, per_update_lines=per_update, after_recovery=tail.count(REJECT_LINE), notes_total=len(NOTE.findall(tail)), **stop,
                   receipts=dict(shutting_down='shutting down' in tail, withdrawn='listeners withdrawn' in tail))
        checks = dict(served=served, stalled=stalled, every_answer=acked == N and acked2 == 1, metrics_count_all=rejected == N,
                      ack_while_stalled=cli.returncode == 0 and cli.stdout.strip() == 'applied generation=2',
                      b_after=after == 'B:ovf1' and b.seen.count('ovf1') == 1, stayed_stalled=still, flags_untouched=flags,
                      overflowed=kept > 0 and len(notes) == 1 and notes[0] > 0,
                      accounting=per_update >= 1 and burst_lines is not None and burst_lines + sum(notes) == per_update * N,
                      note_after_kept=first_note is not None and last_kept is not None and first_note > last_kept,
                      applied_line_first=got_applied and text.find('applied generation=2') < text.find(REJECT_LINE),
                      unfaulted_after=obs['after_recovery'] == kept + 1 and obs['notes_total'] == 1,
                      stops=stop['exited_in_window'] and stop['rc'] == 0, stop_receipts=obs['receipts']['shutting_down'] and obs['receipts']['withdrawn'])
        return obs, checks
    finally:
        px.close()


def case_overflow_pipe(exe, root):
    return overflow(exe, root, 'pipe')


def case_overflow_socket(exe, root):
    return overflow(exe, root, 'socket')


def control(exe, root, kind):
    """No fault: a reader that keeps reading gets every one of N lines and
    no drop count, on the same burst."""
    N = 3000
    a = Backend('A', A_PORT)
    px, sock = policy_proxy(exe, root, f'control_{kind}', kind)
    stop_reading = threading.Event()

    def reader():
        while not stop_reading.is_set():
            select.select([px.r], [], [], 0.01)
            px.drain()
    try:
        px.launch()
        served = px.wait_text('] serving: ', 5)
        th = threading.Thread(target=reader, daemon=True)
        th.start()
        acked = bad_updates(sock, N, kind)
        end = clock() + 5
        while clock() < end and px.text().count(REJECT_LINE) < N:
            time.sleep(0.02)
        reply = trip('ctl1')
        stop = stop_observed(px)
        stop_reading.set()
        th.join(1)
        px.drain()
        text = px.text()
        obs = dict(kind=kind, served=served, acked=acked, lines=text.count(REJECT_LINE), notes=len(NOTE.findall(text)), reply=reply, flags_untouched=px.w_flags(), **stop)
        checks = dict(served=served, every_answer=acked == N, every_line=obs['lines'] == N, no_drop=obs['notes'] == 0, relays=reply == 'A:ctl1',
                      flags_untouched=obs['flags_untouched'], stops=stop['exited_in_window'] and stop['rc'] == 0, stop_receipt='shutting down' in text)
        return obs, checks
    finally:
        px.close()


def case_control_pipe(exe, root):
    return control(exe, root, 'pipe')


def case_control_socket(exe, root):
    return control(exe, root, 'socket')


def vm_peak(pid):
    for line in P(f'/proc/{pid}/status').read_text().splitlines():
        if line.startswith('VmPeak:'):
            return int(line.split()[1]) * 1024
    raise RuntimeError('no VmPeak')


def case_partial_init_stalled(exe, root):
    """A real 1/2: both worker threads start, one cannot map its buffer arena
    under an address-space limit sized for one, with the reader stalled from
    the start. Only the metrics and the peers can tell: configured 2,
    started 2, serving 1, and the one worker relays."""
    a = Backend('A', A_PORT)
    big = 'buffers 2048\nbuffer_size 64k\n'
    one = conf(workers=1).replace('buffers 64\nbuffer_size 4096\n', big)
    probe = Proxy(exe, root, one, 'partial_probe')
    try:
        probe.launch()
        assert probe.wait_text('] serving: ', 5), probe.text()[-400:]
        peak1 = vm_peak(probe.p.pid)
        os.kill(probe.p.pid, signal.SIGTERM)
        probe.exited(3)
    finally:
        probe.close()
    limit = peak1 + 48 * 1024 * 1024  # room for a second thread and ring, not a 128 MiB arena
    px = Proxy(exe, root, conf(workers=2).replace('buffers 64\nbuffer_size 4096\n', big), 'partial_init_stalled', limits=limit)
    try:
        full = px.fill()
        px.launch()
        up = px.wait_serving(5) and metric(scrape(5.0), 'zl4_workers_serving') == 1  # answered only once activated
        replies = [trip(f'pi{i}', 2.0) for i in range(6)]
        doc = scrape(2.0)
        counts = {k: metric(doc, f'zl4_workers{k}') for k in ('', '_configured', '_started', '_serving')}
        stalled = px.depth() == px.capacity
        stop = stop_observed(px)
        px.drain()
        text = px.text()
        obs = dict(peak1=peak1, limit=limit, pipe_full_before=full, up=up, replies=replies, counts=counts, stderr_unread=stalled, **stop,
                   failed=[l for l in text.splitlines() if 'failed to start' in l][:2], serving=re.findall(r'serving: \d+/\d+ workers running', text)[:1])
        checks = dict(pipe_full_before=full == px.capacity, relays=all(r == f'A:pi{i}' for i, r in enumerate(replies)),
                      configured_2=counts[''] == 2 and counts['_configured'] == 2, started_2=counts['_started'] == 2, serving_1=counts['_serving'] == 1,
                      stderr_unread=stalled, stops=stop['exited_in_window'] and stop['rc'] == 0)
        return obs, checks
    finally:
        px.close()


def traced_index(exe, root, syscall, needle):
    """Which of the main thread's `syscall` calls is the one naming `needle`
    (stderr's detach), from a plain traced start: the index to inject at."""
    log = root / f'trace-{syscall}.txt'
    px = Proxy(exe, root, conf(), f'trace_{syscall}', wrap=['strace', '-qq', '-o', str(log), '-e', f'trace={syscall}'])
    try:
        px.launch()
        assert px.wait_text('] serving: ', 5), px.text()[-400:]
        os.kill(px.target_pid(), signal.SIGTERM)
        px.exited(3)
    finally:
        px.close()
    calls = [l for l in log.read_text().splitlines() if l.startswith(syscall + '(')]
    return next(i + 1 for i, l in enumerate(calls) if needle in l), len(calls)


def refused_detach(exe, root, syscall, needle, errno, says):
    """The detach's own call is refused: zl4 says its stderr stays blocking,
    and still serves and stops; nothing silent."""
    a = Backend('A', A_PORT)
    k, total = traced_index(exe, root, syscall, needle)
    wrap = ['strace', '-qq', '-o', '/dev/null', '-e', f'trace={syscall}', '-e', f'inject={syscall}:error={errno}:when={k}']
    px = Proxy(exe, root, conf(log='log err'), f'{syscall}_refused', wrap=wrap)
    try:
        px.launch()
        named = px.wait_text(says, 5)
        served = px.wait_text('] serving: ', 5)
        reply = trip('det1')
        stop = stop_observed(px)
        px.drain()
        obs = dict(index=k, calls=total, named=named, reply=reply, **stop, lines=[l for l in px.text().splitlines() if 'stderr' in l][:2])
        obs['served'] = served
        checks = dict(named=named, served=served, relays=reply == 'A:det1' and a.seen.count('det1') == 1, stops=stop['exited_in_window'] and stop['rc'] == 0)
        return obs, checks
    finally:
        px.close()


def case_statx_refused(exe, root):
    return refused_detach(exe, root, 'statx', 'statx(2, ""', 'EPERM', 'what stderr is could not be read')


def case_reopen_refused(exe, root):
    return refused_detach(exe, root, 'openat', '/proc/self/fd/2', 'ENOENT', 'could not open a non-blocking description')


WRITE_LINE = re.compile(r'^(\d+\.\d+) write\(\d+, "(.*?)"(?:\.\.\.)?, \d+\) = (-?\d+) \(DELAYED\) <(\d+\.\d+)>$')


def held_writes(log, ks, kp):
    """From the retained strace of the real run (main thread only, -ttt -T):
    the held serving-receipt write and partial-start write, as (start, end)
    in CLOCK_REALTIME seconds, or None unless both are found at the injected
    indices, name what they should, carry strace's (DELAYED) mark and were
    each held about a second."""
    writes = [l for l in log.read_text().splitlines() if ' write(' in l]
    if len(writes) < kp:
        return None
    out = []
    for k, needle in ((ks, '] serving: '), (kp, 'partial start')):
        m = WRITE_LINE.match(writes[k - 1])
        if not m or needle not in m.group(2) or float(m.group(4)) < 0.9:
            return None
        start = float(m.group(1))
        out.append((start, start + float(m.group(4))))
    return out


def bracketed(conn, first_byte, held):
    """The scrape's connection was established before the serving receipt's
    held write returned, so before main could open the stats gate (the gate
    opens after that write), and its first byte came after that write
    returned and before the held partial-start write returned: a queued
    scrape got the gate's first answer, inside the window."""
    if held is None or conn is None or first_byte is None:
        return False
    (s0, s1), (p0, p1) = held
    return conn < s1 and s1 <= first_byte <= p1 and s1 <= p0


def scrape_timed(timeout=6):
    """(connected, first byte, body) in CLOCK_REALTIME, or Nones."""
    try:
        c = s.create_connection((H, STATS), 0.2)
    except OSError:
        return None, None, None
    with c:
        connected = time.time()
        c.settimeout(timeout)
        c.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
        f = c.makefile('rb')
        one = f.read(1)
        first = time.time()
        return connected, first, (one + f.read()).decode(errors='replace')


def case_first_scrape_counts(exe, root):
    """A scrape queued on the stats port while the run is staged gets the
    endpoint's very first answer, and it already carries the activation's
    worker counts. Controlled scheduling, on the main thread only: worker
    1's clone is refused (a partial start), and strace holds main 1 s in
    each of two consecutive writes, the serving receipt (before the stats
    gate opens) and the `partial start` line (after it, before the workers'
    gate). The real run's strace is kept (-ttt -T) and the scrape must be
    bracketed by it: connected before the first hold ended, first byte
    between the end of the first hold and the end of the second. A scrape
    made after both holds is the negative: the same bracket must reject it.
    Anything unparsed or out of order fails closed."""
    a = Backend('A', A_PORT)
    head = ['strace', '-qq', '-s', '64']
    refuse = ['-e', 'inject=clone:error=EAGAIN:when=2']
    text = conf(log='log err', workers=2)
    log = root / 'trace-write.txt'
    tr = Proxy(exe, root, text, 'first_scrape_trace', wrap=head + ['-o', str(log), '-e', 'trace=write,clone'] + refuse)
    try:
        tr.launch()
        assert tr.wait_text('] serving: ', 5), tr.text()[-400:]
        os.kill(tr.target_pid(), signal.SIGTERM)
        tr.exited(3)
    finally:
        tr.close()
    writes = [l for l in log.read_text().splitlines() if l.startswith('write(')]
    ks = next(i + 1 for i, l in enumerate(writes) if '] serving: ' in l)
    kp = next(i + 1 for i, l in enumerate(writes) if 'partial start' in l)
    first = {}

    def scraper():
        end = clock() + 8
        while clock() < end and 'body' not in first:
            conn, byte, body = scrape_timed()
            if conn is None:
                time.sleep(0.001)
                continue
            first.update(connected=conn, first_byte=byte, body=body or '')
    real = root / 'trace-real.txt'
    hold = ['-e', f'inject=write:delay_enter=1000000:when={ks}..{kp}']
    px = Proxy(exe, root, text, 'first_scrape_counts', wrap=head + ['-ttt', '-T', '-o', str(real), '-e', 'trace=write,clone'] + refuse + hold)
    th = threading.Thread(target=scraper, daemon=True)
    try:
        th.start()
        px.launch()
        th.join(10)
        served = px.wait_text('] serving: ', 5)
        delayed = px.wait_text('partial start', 5)
        late_conn, late_byte, late_body = scrape_timed()
        reply = trip('fs1')
        stop = stop_observed(px)
        px.drain()
        held = held_writes(real, ks, kp) if kp == ks + 1 else None
        body = first.get('body', '')
        counts = tuple(metric(body, f'zl4_workers{x}') for x in ('_configured', '_started', '_serving'))
        late = tuple(metric(late_body or '', f'zl4_workers{x}') for x in ('_configured', '_started', '_serving'))
        obs = dict(serving_write=ks, partial_write=kp, held=held, scrape=dict(connected=first.get('connected'), first_byte=first.get('first_byte')),
                   late=dict(connected=late_conn, first_byte=late_byte), first_200='200 OK' in body, first_counts=counts, late_counts=late,
                   served=served, delayed_line=delayed, reply=reply, **stop)
        checks = dict(consecutive_holds=kp == ks + 1, holds_witnessed=held is not None,
                      queued_scrape_bracketed=bracketed(first.get('connected'), first.get('first_byte'), held),
                      late_scrape_rejected=held is not None and late_conn is not None and not bracketed(late_conn, late_byte, held),
                      first_answer=obs['first_200'], first_counts=counts == (2, 1, 1), late_counts=late == (2, 1, 1),
                      relays=reply == 'A:fs1', stops=stop['exited_in_window'] and stop['rc'] == 0)
        return obs, checks
    finally:
        px.close()


class UdpEcho:
    """Answers each datagram with `B:<payload>` and records it."""

    def __init__(self, port):
        self.seen = []
        self.s = s.socket(s.AF_INET, s.SOCK_DGRAM)
        self.s.bind((H, port))
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                d, peer = self.s.recvfrom(2048)
            except OSError:
                return
            self.seen.append(d.decode())
            self.s.sendto(b'B:' + d, peer)


def udp_trip(tag, timeout=1.0):
    """One datagram from a fresh source port (a new flow), and its reply."""
    with s.socket(s.AF_INET, s.SOCK_DGRAM) as c:
        c.settimeout(timeout)
        try:
            c.sendto(tag.encode(), (H, U_PORT))
            return c.recv(2048).decode()
        except OSError as e:
            return f'error:{type(e).__name__}'


# The best-effort options zl4 asks on each TCP flow's upstream socket, with
# what `nodelay on` and `keepalive on` ask (the keepalive timers' defaults).
# IP_LOCAL_PORT_RANGE is asked whatever the settings: 1 to 65535.
UPSTREAM_OPTS = ('SO_RCVBUF', 'SO_SNDBUF', 'TCP_NOTSENT_LOWAT', 'TCP_NODELAY', 'SO_KEEPALIVE', 'TCP_KEEPIDLE', 'TCP_KEEPINTVL', 'TCP_KEEPCNT', 'IP_LOCAL_PORT_RANGE')
FLOW_ASKS = dict(TCP_NODELAY=1, SO_KEEPALIVE=1, TCP_KEEPIDLE=60, TCP_KEEPINTVL=10, TCP_KEEPCNT=3)
KNOBS = ('SO_RCVBUF', 'SO_SNDBUF', 'TCP_NOTSENT_LOWAT')
# `strace -f -y`: `<tid> setsockopt(<fd><socket:[<inode>]>, <level>, <opt>, [<v>], 4) = <rc>[ <errno> (...)][ (INJECTED)]`
SETSOCKOPT = re.compile(r'^(\d+) +setsockopt\(\d+<[^>]*\[(\d+)\]>, (?:SOL_SOCKET|SOL_TCP|IPPROTO_TCP|SOL_IP|IPPROTO_IP), (\w+), \[(-?\w+)(?: /\*[^*]*\*/)?\], 4\) = (-?\d+)(.*)$')


def setsockopts(path):
    """Every setsockopt call of a `strace -f -y` trace, in order: tid,
    socket inode, option, value, rc, whether strace injected the result, and
    the call's ordinal on its own thread (strace's inject `when=` counts per
    thread). A setsockopt line it cannot parse is an error, never skipped."""
    calls, per_tid = [], {}
    for line in path.read_text().splitlines():
        if 'setsockopt(' not in line:
            continue
        m = SETSOCKOPT.match(line)
        assert m, f'unparsed strace line: {line[:160]}'
        tid = int(m.group(1))
        per_tid[tid] = per_tid.get(tid, 0) + 1
        calls.append(dict(tid=tid, sock=m.group(2), opt=m.group(3), val=int(m.group(4), 0), rc=int(m.group(5)),
                          injected='(INJECTED)' in m.group(6), nth=per_tid[tid]))
    return calls


def by_socket(calls):
    """{inode: {option: [values asked]}} and each socket's role: a
    listener (asked SO_REUSEPORT), a TCP flow (asked TCP_NODELAY), a UDP
    flow (asked a buffer size only) or other (e.g. SO_REUSEADDR alone)."""
    socks = {}
    for c in calls:
        socks.setdefault(c['sock'], {}).setdefault(c['opt'], []).append(c['val'])

    def role(v):
        if 'SO_REUSEPORT' in v:
            return 'listener'
        if 'TCP_NODELAY' in v:
            return 'tcp_flow'
        return 'udp_flow' if {'SO_RCVBUF', 'SO_SNDBUF'} & set(v) else 'other'
    return socks, {k: role(v) for k, v in socks.items()}


def errors(out):
    """The `[error]` lines a run wrote."""
    return [l for l in out.splitlines() if l.startswith('[error]')]


def case_upstream_tuning(exe, root):
    """Tuning above setsockopt's int on listeners and upstream sockets."""
    a, b = Backend('A', A_PORT), UdpEcho(UB_PORT)
    text = (f'workers 1\naffinity off\nbuffers 64\nbuffer_size 4096\nmax_conns 64\ndrain_timeout 0ms\nlog err\n'
            f'listen tcp {H}:{T} {{\n  rcvbuf 3g\n  sndbuf 3g\n  notsent_lowat 3g\n  keepalive on\n  server {H}:{A_PORT}\n}}\n'
            f'listen udp {H}:{U_PORT} {{\n  rcvbuf 3g\n  sndbuf 3g\n  server {H}:{UB_PORT}\n}}\n')
    log = root / 'trace-setsockopt.txt'
    px = Proxy(exe, root, text, 'upstream_tuning', wrap=['strace', '-f', '-qq', '-y', '-o', str(log), '-e', 'trace=setsockopt'])
    n = 3
    try:
        px.launch()
        up = px.wait_serving(5)
        tcp = [trip(f'tt{i}') for i in range(n)]
        udp = [udp_trip(f'ut{i}') for i in range(n)]
        try:
            stop = stop_observed(px)
        except RuntimeError as e:  # zl4 already gone, strace with it
            stop = dict(exited_in_window=False, rc=px.p.poll(), stop_error=str(e))
        px.drain()
        out = px.text()
    finally:
        px.close()
    calls = setsockopts(log)
    # An ended UDP flow's socket, whose port rests, is given the least receive
    # buffer (#187): no tuning, and the only call that asks for 1.
    quieted = [c for c in calls if c['opt'] == 'SO_RCVBUF' and c['val'] == 1]
    calls = [c for c in calls if c not in quieted]
    socks, role = by_socket(calls)
    tuned = [c for c in calls if c['opt'] in KNOBS]
    asked = {o: [c['val'] for c in tuned if c['opt'] == o] for o in KNOBS}
    upstream = [l for l in out.splitlines() if l.startswith('[warn ] upstream sockets:')]
    # Successful control: TCP_NODELAY (listener 1, each flow 1) and the
    # keepalive options (each flow 1), asked as `on` asks and taken.
    flow = [c for c in calls if c['opt'] in FLOW_ASKS]
    roles = {r: [k for k, v in role.items() if v == r] for r in ('listener', 'tcp_flow', 'udp_flow')}
    # The sockets each knob was asked on (not calls): a socket asked twice
    # cannot stand in for a flow that was never asked.
    sockets = {o: {r: sum(1 for k in roles[r] if o in socks[k]) for r in roles} for o in KNOBS}
    obs = dict(up=up, tcp=tcp, udp=udp, asked={k: sorted(set(v)) for k, v in asked.items()}, counts={k: len(v) for k, v in asked.items()},
               sockets=sockets, roles={r: len(v) for r, v in roles.items()},
               asked_twice=sorted({(role[k], o) for k, v in socks.items() for o, vals in v.items() if len(vals) > 1}),
               refused=[c for c in tuned if c['rc'] != 0][:8], upstream_lines=upstream, panic=[l for l in out.splitlines() if ' panic: ' in l][:1],
               flow_asked={o: sorted({c['val'] for c in flow if c['opt'] == o}) for o in FLOW_ASKS},
               flow_counts={o: sum(c['opt'] == o for c in flow) for o in FLOW_ASKS}, flow_refused=[c for c in flow if c['rc'] != 0][:8],
               errors=errors(out)[:5], tail=out.splitlines()[-4:], **stop)
    # Listener sockets: TCP 3 knobs, UDP 2; each TCP flow 3 (the readiness
    # probe is a TCP flow too), each UDP flow 2.
    want = dict(SO_RCVBUF=dict(listener=2, tcp_flow=n, udp_flow=n), SO_SNDBUF=dict(listener=2, tcp_flow=n, udp_flow=n),
                TCP_NOTSENT_LOWAT=dict(listener=1, tcp_flow=n, udp_flow=0))
    checks = dict(serving=up,
                  relays_tcp=all(r == f'A:tt{i}' for i, r in enumerate(tcp)) and all(a.seen.count(f'tt{i}') == 1 for i in range(n)),
                  relays_udp=all(r == f'B:ut{i}' for i, r in enumerate(udp)) and all(b.seen.count(f'ut{i}') == 1 for i in range(n)),
                  every_socket_asked=len(roles['listener']) == 2 and len(roles['tcp_flow']) >= n and len(roles['udp_flow']) >= n
                  and all(sockets[o]['listener'] == w['listener'] and sockets[o]['tcp_flow'] == len(roles['tcp_flow']) * (w['tcp_flow'] > 0)
                          and sockets[o]['udp_flow'] == len(roles['udp_flow']) * (w['udp_flow'] > 0) for o, w in want.items()),
                  no_socket_asked_twice=not obs['asked_twice'],
                  only_ended_udp_flows_quieted=sorted(c['sock'] for c in quieted) == sorted(roles['udp_flow'])
                  and all(c['rc'] == 0 for c in quieted),
                  none_refused=not obs['refused'],
                  only_int_max_asked=all(v == [2147483647] for v in obs['asked'].values()),
                  upstream_named_once=sorted(l.split('`')[1].split()[0] for l in upstream) == ['notsent_lowat', 'rcvbuf', 'sndbuf']
                  and all('3221225472` adjusted' in l and '2147483647' in l for l in upstream),
                  flow_options_taken=all(obs['flow_asked'][o] == [v] for o, v in FLOW_ASKS.items()) and not obs['flow_refused']
                  and all(sum(1 for k in roles['tcp_flow'] if o in socks[k]) == len(roles['tcp_flow']) for o in FLOW_ASKS),
                  every_port_searched=all(c['rc'] == 0 for c in calls if c['opt'] == 'IP_LOCAL_PORT_RANGE')
                  and all((socks[k].get('IP_LOCAL_PORT_RANGE') == [0xffff0001]) == (r == 'tcp_flow') for k, r in role.items()),
                  no_errors=not obs['errors'],
                  stops=stop['exited_in_window'] and stop['rc'] == 0)
    return obs, checks


def case_upstream_refused(exe, root):
    """Upstream tuning refused by the kernel, flow after flow."""
    a = Backend('A', A_PORT)
    text = (f'workers 1\naffinity off\nbuffers 64\nbuffer_size 4096\nmax_conns 64\ndrain_timeout 0ms\nlog err\n'
            f'listen tcp {H}:{T} {{\n  rcvbuf 64k\n  sndbuf 64k\n  notsent_lowat 16k\n  keepalive on\n  server {H}:{A_PORT}\n}}\n')
    # Startup's own setsockopt calls, from a plain traced start: injection
    # begins after them. strace counts `when=` per thread, so the worker's
    # own first k-1 calls pass too; the checks below hold it to that plan.
    log = root / 'trace-startup.txt'
    px = Proxy(exe, root, text, 'startup', wrap=['strace', '-f', '-qq', '-y', '-o', str(log), '-e', 'trace=setsockopt'])
    try:
        px.launch()
        assert px.wait_text('] serving: ', 5), px.text()[-400:]
        os.kill(px.target_pid(), signal.SIGTERM)
        px.exited(3)
    finally:
        px.close()
    k = sum('setsockopt(' in l for l in log.read_text().splitlines()) + 1
    log = root / 'trace-setsockopt.txt'
    wrap = ['strace', '-f', '-qq', '-y', '-o', str(log), '-e', 'trace=setsockopt', '-e', f'inject=setsockopt:error=ENOPROTOOPT:when={k}+']
    px = Proxy(exe, root, text, 'upstream_refused', wrap=wrap)
    n = 12
    try:
        px.launch()
        up = px.wait_text('] serving: ', 5)
        tcp = [trip(f'rf{i}') for i in range(n)]
        try:
            stop = stop_observed(px)
        except RuntimeError as e:
            stop = dict(exited_in_window=False, rc=px.p.poll(), stop_error=str(e))
        px.drain()
        out = px.text()
    finally:
        px.close()
    calls = setsockopts(log)
    socks, role = by_socket(calls)
    flows = [x for x, r in role.items() if r == 'tcp_flow']
    injected = [c['opt'] for c in calls if c['injected']]
    # strace counts `when=` per thread: on every thread, its k-th call on is
    # injected and nothing before; every refusal carries strace's marker.
    off_plan = [c for c in calls if c['injected'] != (c['nth'] >= k) or (c['rc'] != 0) != c['injected']]
    # Refused flows counted as sockets, not calls. The worker's first k-1
    # calls (the first flow's options) precede injection; every later flow
    # is refused every option.
    refused_flows = {o: len({c['sock'] for c in calls if c['opt'] == o and c['injected'] and role[c['sock']] == 'tcp_flow'})
                     for o in UPSTREAM_OPTS}
    upstream = [l for l in out.splitlines() if l.startswith('[warn ] upstream sockets:')]
    named = {o: [l for l in upstream if f'setsockopt {o} ' in l] for o in UPSTREAM_OPTS}
    knobs = sorted(l.split('`')[1] for o in ('SO_RCVBUF', 'SO_SNDBUF', 'TCP_NOTSENT_LOWAT') for l in named[o])
    obs = dict(k=k, up=up, tcp=tcp, injected={o: injected.count(o) for o in UPSTREAM_OPTS}, refused_flows=refused_flows,
               flows=len(flows), off_plan=off_plan[:6], upstream_lines=upstream,
               errors=errors(out)[:5], error_count=len(errors(out)),
               not_opened=[l for l in out.splitlines() if 'not opened' in l][:1], tail=out.splitlines()[-3:], **stop)
    checks = dict(served=up and not obs['not_opened'],
                  relays=all(r == f'A:rf{i}' for i, r in enumerate(tcp)) and all(a.seen.count(f'rf{i}') == 1 for i in range(n)),
                  injected_as_planned=bool(calls) and not off_plan,
                  refused_flow_after_flow=len(flows) == n and all(v >= n - 1 for v in refused_flows.values()),
                  each_named_once=all(len(v) == 1 for v in named.values()) and len(upstream) == len(UPSTREAM_OPTS)
                  and all('ENOPROTOOPT' not in l and 'NOPROTOOPT (errno 92)' in l and 'named once per run' in l for l in upstream),
                  tuned_knobs_named=knobs == ['notsent_lowat 16384', 'rcvbuf 65536', 'sndbuf 65536']
                  and all('not applied' in l for o in ('SO_RCVBUF', 'SO_SNDBUF', 'TCP_NOTSENT_LOWAT') for l in named[o]),
                  flow_knobs_named=all(len(named[o]) == 1 for o in FLOW_ASKS) and all('`nodelay on`' in l for l in named['TCP_NODELAY'])
                  and all('`keepalive on`' in l for o in ('SO_KEEPALIVE', 'TCP_KEEPIDLE', 'TCP_KEEPINTVL', 'TCP_KEEPCNT') for l in named[o])
                  and all(f'setsockopt {o} {FLOW_ASKS[o]} refused' in named[o][0] for o in ('TCP_KEEPIDLE', 'TCP_KEEPINTVL', 'TCP_KEEPCNT') if named[o]),
                  # Every option was refused, SO_KEEPALIVE included: no line
                  # may say or imply that any part of it took effect.
                  none_implies_success=all('not applied' in l and not re.search(r"partly|adjusted|kernel's default|is on|enabled", l) for l in upstream),
                  no_errors=not obs['errors'],
                  stops=stop['exited_in_window'] and stop['rc'] == 0)
    return obs, checks


def case_clamped_refused(exe, root):
    """`rcvbuf 3g` on a TCP listener: more than setsockopt's int, so
    2147483647 is asked, and a seccomp filter installed before exec answers
    every setsockopt(SOL_SOCKET, SO_RCVBUF) with ENOPROTOOPT, the listener's
    and each upstream socket's. Every flow relays; the listener's line and
    the upstream line each name the configured value and the value actually
    asked and refused, once; strace shows the kernel refused 2147483647."""
    import aux_startup as ax  # its seccomp filter
    buf_fp = ax.seccomp_program(1, 8, 92)  # SOL_SOCKET, SO_RCVBUF, ENOPROTOOPT
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    nr_seccomp = {'aarch64': 277, 'x86_64': 317}[platform.machine()]

    def install():
        if libc.prctl(38, 1, 0, 0, 0) != 0 or libc.syscall(nr_seccomp, 1, 0, ctypes.byref(buf_fp[1])) != 0:
            os._exit(98)
    a = Backend('A', A_PORT)
    text = (f'workers 1\naffinity off\nbuffers 64\nbuffer_size 4096\nmax_conns 64\ndrain_timeout 0ms\nlog err\n'
            f'listen tcp {H}:{T} {{\n  rcvbuf 3g\n  server {H}:{A_PORT}\n}}\n')
    log = root / 'trace-setsockopt.txt'
    px = Proxy(exe, root, text, 'clamped_refused', wrap=['strace', '-f', '-qq', '-y', '-o', str(log), '-e', 'trace=setsockopt'],
               preexec=install)
    n = 4
    try:
        px.launch()
        up = px.wait_text('] serving: ', 5)
        tcp = [trip(f'cr{i}') for i in range(n)]
        try:
            stop = stop_observed(px)
        except RuntimeError as e:
            stop = dict(exited_in_window=False, rc=px.p.poll(), stop_error=str(e))
        px.drain()
        out = px.text()
    finally:
        px.close()
    rcv = [(c['val'], c['rc']) for c in setsockopts(log) if c['opt'] == 'SO_RCVBUF']
    lines = [l for l in out.splitlines() if 'rcvbuf' in l]
    listener = [l for l in lines if f'{H}:{T}' in l]
    upstream = [l for l in lines if l.startswith('[warn ] upstream sockets:')]
    obs = dict(up=up, tcp=tcp, rcvbuf_calls=rcv[:6], listener_lines=listener, upstream_lines=upstream,
               errors=errors(out)[:5], **stop)
    names = lambda l: '3221225472' in l and '2147483647' in l and 'NOPROTOOPT' in l and 'not applied' in l
    checks = dict(served=up, relays=all(r == f'A:cr{i}' for i, r in enumerate(tcp)),
                  kernel_refused_int_max=len(rcv) >= 1 + n and all(v == 2147483647 and r == -1 for v, r in rcv),
                  listener_named_once_with_value_asked=len(listener) == 1 and names(listener[0]),
                  upstream_named_once_with_value_asked=len(upstream) == 1 and names(upstream[0]),
                  no_errors=not obs['errors'],
                  stops=stop['exited_in_window'] and stop['rc'] == 0)
    return obs, checks


def identity(exe):
    return dict(sha256=hashlib.sha256(P(exe).read_bytes()).hexdigest(), boot=P('/proc/sys/kernel/random/boot_id').read_text().strip(),
                kernel=platform.release(), uid=os.getuid(), version=sp.run([exe, '-V'], capture_output=True, text=True).stdout.strip())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--list', action='store_true')
    ap.add_argument('--summary', action='store_true')
    ap.add_argument('--bin')
    ap.add_argument('--case')
    ap.add_argument('--label', default='')
    ap.add_argument('--root')
    a = ap.parse_args()
    if a.list:
        print('\n'.join(CASES))
        return 0
    if a.summary:
        row = json.loads(sys.stdin.read())
        bad = [k for k, v in row.get('checks', {}).items() if not v]
        print(f"{row['case']}: {row['verdict']}" + (f" failed={bad}" if bad else '') + (f" error={row['error']}" if row.get('error') else ''), file=sys.stderr)
        return 0
    row = dict(case=a.case, label=a.label)
    try:
        assert os.geteuid() != 0 and {n for _, n in s.if_nameindex()} == {'lo'}
        assert 'NoNewPrivs:\t1' in P('/proc/self/status').read_text()
        root = P(a.root)
        root.mkdir(parents=True)
        row['identity'] = identity(a.bin)
        obs, checks = globals()[f'case_{a.case}'](P(a.bin), root)
        row.update(observed=obs, checks=checks, verdict='pass' if all(checks.values()) else 'fail')
    except Exception as e:
        row.update(verdict='error', error=f'{type(e).__name__}: {e}')
    print(json.dumps(row))
    return 0 if row['verdict'] == 'pass' else 1


if __name__ == '__main__':
    sys.exit(main())
