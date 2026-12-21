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
"""
import argparse, fcntl, hashlib, json, os, platform, re, select, signal, socket as s, subprocess as sp, sys, termios, struct, threading, time
from pathlib import Path as P

sys.path.insert(0, str(P(__file__).resolve().parent))
import plan_wire as pw  # noqa: E402  the wire runners' shared row validation

H = '127.0.0.1'
T, A_PORT, B_PORT, STATS = 24991, 24992, 24993, 24995
clock = time.monotonic
CASES = ['stalled_activation', 'stalled_stop', 'stalled_update', 'stalled_then_read', 'log_err_receipts', 'log_err_refused', 'log_err_partial']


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
    m = re.search(rf'(?m)^{name} (\d+)$', doc)
    return int(m.group(1)) if m else None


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
    """zl4 with stderr on a pipe this driver holds both ends of."""

    def __init__(self, exe, root, text, name, wrap=()):
        self.exe, self.root, self.name = exe, root, name
        self.cfg = root / f'{name}.conf'
        self.cfg.write_text(text)
        self.r, self.w = os.pipe()
        os.set_blocking(self.r, False)
        self.buf = bytearray()
        self.capacity = fcntl.fcntl(self.w, fcntl.F_GETPIPE_SZ)
        self.wrap = list(wrap)

    def fill(self):
        """Fill the pipe to capacity: zl4's next write finds no room."""
        room = self.capacity - self.depth()
        if room > 0:
            os.set_blocking(self.w, False)
            try:
                os.write(self.w, b'~' * room)
            except BlockingIOError:
                pass
            os.set_blocking(self.w, True)
        return self.depth()

    def depth(self):
        return struct.unpack('i', fcntl.ioctl(self.r, termios.FIONREAD, bytes(4)))[0]

    def launch(self):
        self.p = sp.Popen(self.wrap + [str(self.exe), '-c', str(self.cfg)], stderr=self.w, stdout=sp.DEVNULL, cwd=self.root)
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
        """Without reading stderr: until a tagged trip relays."""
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
                      metrics_two_workers=obs['workers_metric'] == 2, serving_receipt=m is not None and m.group(1, 2) == ('2', '2'),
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
        up = px.wait_serving(5)
        replies = [trip(f'part{i}') for i in range(4)]
        doc = scrape()
        stop = stop_observed(px)
        px.drain()
        text = px.text()
        m = re.search(r'(?m)^\[info \] serving: (\d+)/(\d+) workers running', text)
        obs = dict(up=up, replies=replies, serving=m.group(0) if m else None, partial=[l for l in text.splitlines() if 'partial start' in l][:1],
                   workers_metric=metric(doc, 'zl4_workers'), **stop)
        checks = dict(relays=all(r == f'A:part{i}' for i, r in enumerate(replies)), serving_receipt_1_of_2=m is not None and m.group(1, 2) == ('1', '2'),
                      partial_named=len(obs['partial']) == 1, stops=stop['exited_in_window'] and stop['rc'] == 0)
        return obs, checks
    finally:
        px.close()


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
    ap.add_argument('--validate', nargs=3, metavar=('CASE', 'LABEL', 'RC'))
    a = ap.parse_args()
    if a.validate:
        print(json.dumps(pw.validate_row(sys.stdin.read(), *a.validate)))
        return 0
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
