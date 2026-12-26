"""Process / Wire acceptance for the required stats endpoint (#177, #178).

One case per invocation, in a fresh loopback-only network namespace, as a
non-root user with no-new-privs (run by aux_startup.sh with
DRIVER=stats_endpoint.py). Each case prints one JSON row like aux_startup.py:
identity, what the peers, the log and the OS observed, and the verdict. A
failed precondition is an error row, never a pass.

Contract:
- port_zero: `stats 127.0.0.1:0` serves; the serving receipt names the port
  the kernel gave it, never `:0`; that port is a listening socket of the
  proxy and answers GET /metrics with real values: `zl4_conns_accepted`
  rises by exactly the tagged connections relayed between two scrapes.
- timeouts_refused: a seccomp filter answers every
  `setsockopt(SOL_SOCKET, SO_RCVTIMEO|SO_SNDTIMEO)` with EPERM. A run that
  says it serves with a stats endpoint must answer every scrape with the
  real counters; otherwise the start is refused with one `[error]` line
  naming the stats endpoint, and no serving receipt.
- silent_stop: a client the proxy has accepted on the stats port (its
  socket is in the proxy's descriptor table) sends nothing. A scrape made
  meanwhile is still answered, and SIGTERM ends the proxy with status 0
  within 1 s, as a control run without the silent client does: the stats
  endpoint's wait for that client does not hold the stop.
- accept_retry: lowering the running proxy's RLIMIT_NOFILE below its open
  descriptors makes the stats endpoint's accepts fail; the log names the
  refusal and its reason once, and no scrape is answered while it lasts.
  Restoring the limit answers the queued scrape and later ones with real
  counters, and the log says accepts work again.
- client_io_failure: a seccomp filter, installed before exec, answers the
  stats endpoint's request read (`read` of exactly 1024 bytes, which
  nothing else in a run asks for) with EIO. The endpoint could never answer
  a scrape, so the start is refused (aux_startup.refused: status 1, an
  `[error]` line naming the stats endpoint, the read and IO, no serving
  receipt, no relay, no answer to the tagged traffic and scrapes offered),
  and a retry without the filter serves with real counters.
- client_io_after: the same read goes to a seccomp user-notification
  supervisor in this driver, which lets it through until the run has
  served complete scrapes, then answers it with EIO, then lets it through
  again. Before: complete scrapes with exact counters. During: no scrape
  gets a document, relays stay exact, the supervisor faulted the proxy's
  reads, and one `[error]` line names the read and IO. After: complete
  scrapes with exact counters and one line saying answers work again. The
  stop is clean.

- client_io_eof, client_io_eintr: the same read answered with 0 (end of
  file) or EINTR. The start-up test of a scrape's client I/O must see its
  own request read back, so each start is refused within the client bound
  (not hung by the interrupted reads), naming the request bytes read; a
  retry without the filter serves.

- accept_denied, accept_short: the start-up accept on the stats listener
  answered EPERM from exec (seccomp) or EMFILE (strace): refused, named
  (a shortage said as one), the fault shown on that call; a retry serves.
- accept_early: a scrape queued before that accept is kept and answered
  after the serving receipt.
- client_io_readback, client_io_reply: the start-up test's read-back (EIO)
  or its answer's write (EPIPE) refused from exec: the refusal names the
  call, the errno and the bytes; a retry serves.

--probe-timeo (internal) installs the timeout-option filter in its own
process and reports, as JSON, what setsockopt answers: timeouts_refused
runs it as a plain child, with no Python code between fork and exec.

Every answer counted as a scrape is a complete HTTP/1.1 200 document: a
Content-Length header, exactly that many body bytes before the server's
close, and a `zl4_conns_accepted` sample (`document`, checked offline by
--selftest against truncated, unsized and status-only answers).
"""
import errno
import json
import os
import re
import resource
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aux_startup as ax  # noqa: E402  conf, http_get, metric, launch, seccomp
import plan_wire as pw  # noqa: E402
import wire_verdict as wv  # noqa: E402  strict /metrics

L4, P = ax.L4, ax.P
SOL_SOCKET, EPERM = 1, 1
TIMEO = (20, 21, 66, 67)  # SO_RCVTIMEO(_OLD), SO_SNDTIMEO(_OLD), *_NEW: aarch64 and x86_64


def receipt(log):
    return next((ln for ln in log.splitlines() if '] serving:' in ln), '')


def receipt_port(line):
    m = re.search(r'stats endpoint on http://127\.0\.0\.1:(\d+)/metrics', line)
    return int(m.group(1)) if m else None


def wait_serving(px, secs=6):
    end = time.monotonic() + secs
    while '] serving:' not in px.text() and time.monotonic() < end and px.p.poll() is None:
        time.sleep(0.01)
    return '] serving:' in px.text()


def relay(name, n=12):
    exact = 0
    for k in range(n):
        tag = f'{name}-x{k}'
        reply, _ = pw.exchange('tcp', L4, P, tag)
        exact += reply in (f'A:{tag}', f'B:{tag}')
    return exact


def document(raw):
    """(200, body) when `raw`, everything read up to the server's close, is
    one complete HTTP/1.1 200 answer read strictly (wire_verdict: one
    Content-Length and exactly that many body bytes, every line a comment or
    a sample, no series twice) with a zl4_conns_accepted sample. (None, why)
    otherwise."""
    try:
        body = wv.document(raw)
        wv.value(wv.samples(body), 'zl4_conns_accepted')
    except (wv.MetricsError, UnicodeError) as e:
        return None, str(e)
    return 200, body


def read_to_close(c):
    data = b''
    while True:
        got = c.recv(65536)
        if not got:
            return data
        data += got


def scrape(port, secs=2):
    """One GET /metrics read to the server's close, waiting up to `secs`
    for each read: `document`'s (status, body or why)."""
    try:
        with socket.create_connection((L4, port), timeout=1) as c:
            c.settimeout(secs)
            c.sendall(b'GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n')
            return document(read_to_close(c))
    except OSError as e:
        return None, type(e).__name__


def scraped_delta(port, name, n=12):
    """Two complete scrapes around n tagged relays: statuses, relays echoed
    exactly, and the rise of zl4_conns_accepted between the scrapes."""
    m0 = scrape(port)
    exact = relay(name, n)
    m1 = scrape(port)
    delta = None
    if m0[0] == 200 and m1[0] == 200:  # both read strictly by `document`
        delta = wv.value(wv.samples(m1[1]), 'zl4_conns_accepted') - wv.value(wv.samples(m0[1]), 'zl4_conns_accepted')
    return dict(metrics=[m0[0], m1[0]], exact=exact, accepted_delta=delta,
                why=[m[1] for m in (m0, m1) if m[0] != 200][:2])


SELFTEST = [
    ('complete', b'HTTP/1.1 200 OK\r\nContent-Length: 22\r\n\r\nzl4_conns_accepted 12\n', 200),
    ('status only', b'HTTP/1.1 200 OK\r\nContent', None),
    ('truncated body', b'HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\nzl4_conns_accepted 12\n', None),
    ('body past length', b'HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nzl4_conns_accepted 12\n', None),
    ('no Content-Length', b'HTTP/1.1 200 OK\r\n\r\nzl4_conns_accepted 12\n', None),
    ('no metric', b'HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nhello\n', None),
    ('not 200', b'HTTP/1.1 503 X\r\nContent-Length: 22\r\n\r\nzl4_conns_accepted 12\n', None),
    ('empty', b'', None),
    ('repeated Content-Length', b'HTTP/1.1 200 OK\r\nContent-Length: 22\r\nContent-Length: 22\r\n\r\nzl4_conns_accepted 12\n', None),
    ('conflicting Content-Length', b'HTTP/1.1 200 OK\r\nContent-Length: 22\r\nContent-Length: 9\r\n\r\nzl4_conns_accepted 12\n', None),
    ('duplicate counter', b'HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\nzl4_conns_accepted 9\nzl4_conns_accepted 3\n', None),
    ('malformed line', b'HTTP/1.1 200 OK\r\nContent-Length: 38\r\n\r\nzl4_conns_accepted 12\nzl4_udp_dropped\n', None),
]


def selftest():
    bad = 0
    for name, raw, want in SELFTEST:
        got = document(raw)[0]
        print(f"{'ok  ' if got == want else 'FAIL'} document {name}: {got}")
        bad += got != want
    return 1 if bad else 0


def socket_inodes(pid):
    out = set()
    for fd in Path(f'/proc/{pid}/fd').iterdir():
        try:
            m = re.match(r'socket:\[(\d+)\]', os.readlink(fd))
        except OSError:
            continue
        if m:
            out.add(m.group(1))
    return out


def tcp_rows():
    rows = []
    for ln in Path('/proc/net/tcp').read_text().splitlines()[1:]:
        f = ln.split()
        lport, rport = int(f[1].split(':')[1], 16), int(f[2].split(':')[1], 16)
        rows.append(dict(lport=lport, rport=rport, state=f[3], inode=f[9]))
    return rows


def proxy_listens_on(pid, port):
    mine = socket_inodes(pid)
    return any(r['lport'] == port and r['state'] == '0A' and r['inode'] in mine for r in tcp_rows())


def proxy_accepted(pid, port, client_port):
    """The proxy's own end of a client's connection to `port` is in its
    descriptor table: accepted, not only queued."""
    mine = socket_inodes(pid)
    return any(r['lport'] == port and r['rport'] == client_port and r['state'] == '01' and r['inode'] in mine
               for r in tcp_rows())


# ---------------------------------------------------------------------------
# cases
# ---------------------------------------------------------------------------

def case_port_zero(root):
    px = ax.launch(root, 'port_zero', ax.conf(stats=f'{L4}:0', health=False))
    serving = wait_serving(px)
    line = receipt(px.text())
    port = receipt_port(line)
    obs = dict(serving=serving, receipt=line[:200], receipt_port=port)
    if serving and port:
        obs['listening'] = proxy_listens_on(px.pid, port)
        obs.update(scraped_delta(port, 'port_zero'))
    obs['rc'] = px.stop()
    checks = dict(serves=serving, receipt_names_a_port=bool(port), receipt_not_port_zero=port not in (None, 0),
                  receipt_port_is_proxy_listener=obs.get('listening') is True,
                  metrics_answer=obs.get('metrics') == [200, 200], relays_exact=obs.get('exact') == 12,
                  conns_accepted_exact=obs.get('accepted_delta') == 12, clean_exit=obs['rc'] == 0)
    return obs, checks


def timeo_filter():
    """A function installing the filter that answers
    setsockopt(SOL_SOCKET, SO_RCVTIMEO|SO_SNDTIMEO) with EPERM."""
    import ctypes
    import struct
    m = os.uname().machine
    arch = {'aarch64': 0xC00000B7, 'x86_64': 0xC000003E}[m]
    nr = {'aarch64': 208, 'x86_64': 54}[m]
    ld, jeq, ret = 0x20, 0x15, 0x06
    n = len(TIMEO)
    prog = [(ld, 0, 0, 4), (jeq, 1, 0, arch), (ret, 0, 0, 0x80000000),
            (ld, 0, 0, 0), (jeq, 0, 3 + n, nr),
            (ld, 0, 0, 16 + 8 * 1), (jeq, 0, 1 + n, SOL_SOCKET),
            (ld, 0, 0, 16 + 8 * 2)]
    prog += [(jeq, n - i, 0, opt) for i, opt in enumerate(TIMEO)]
    prog += [(ret, 0, 0, 0x7fff0000), (ret, 0, 0, 0x00050000 | EPERM)]
    raw = b''.join(struct.pack('HBBI', *f) for f in prog)
    buf = ctypes.create_string_buffer(raw)

    class Fprog(ctypes.Structure):
        _fields_ = [('len', ctypes.c_ushort), ('filter', ctypes.c_void_p)]
    fp = Fprog(len(prog), ctypes.addressof(buf))
    libc = ctypes.CDLL(None, use_errno=True)
    nr_seccomp = {'aarch64': 277, 'x86_64': 317}[m]

    def install():
        if libc.prctl(38, 1, 0, 0, 0) != 0 or libc.syscall(nr_seccomp, 1, 0, ctypes.byref(fp)) != 0:
            os._exit(98)
    install.keep = (buf, fp)
    return install


def case_timeouts_refused(root):
    n = len(TIMEO)
    install = timeo_filter()
    # Precondition: the filter refuses exactly these options, installed by
    # a child in itself.
    kid = subprocess.run([sys.executable, '-IB', __file__, '--probe-timeo'], capture_output=True, timeout=20)
    if kid.returncode != 0:
        raise RuntimeError(f'precondition: --probe-timeo exited {kid.returncode}: {kid.stderr[-200:]!r}')
    pre = json.loads(kid.stdout or b'[]')
    if pre != [EPERM] * n + [0]:
        raise RuntimeError(f'precondition: the filter answered {pre}')

    px = ax.launch(root, 'timeouts_refused', ax.conf(health=False), preexec_fn=install)
    serving = wait_serving(px)
    obs = dict(serving=serving, filter_precondition=pre)
    if serving:
        scrapes = [scrape(ax.S)[0] for _ in range(3)]
        obs['scrapes'] = scrapes
        obs.update(scraped_delta(ax.S, 'timeouts_refused'))
    else:
        try:
            px.p.wait(8)
        except Exception:
            pass
    obs['rc'] = px.stop()
    log = px.text()
    obs['errors'] = pw.errors(log)[-3:]
    obs['receipt'] = receipt(log)[:200]
    trace = px.trace.read_text() if px.trace.exists() else ''
    obs['kernel_refusals'] = len(re.findall(r'SO_(?:RCV|SND)TIMEO\w*, .*= -1 EPERM', trace))
    if serving:
        checks = dict(says_stats_endpoint='stats endpoint on' in obs['receipt'],
                      every_scrape_answered=obs['scrapes'] == [200, 200, 200] and obs['metrics'] == [200, 200],
                      conns_accepted_exact=obs.get('accepted_delta') == 12, relays_exact=obs.get('exact') == 12,
                      clean_exit=obs['rc'] == 0)
    else:
        checks = dict(refused_with_status_1=obs['rc'] == 1,
                      names_stats_endpoint=any('stats' in e for e in obs['errors']),
                      no_receipt=obs['receipt'] == '')
    return obs, checks


def silent_run(root, name, silent):
    px = ax.launch(root, name, ax.conf(health=False))
    serving = wait_serving(px)
    obs = dict(serving=serving)
    idle = None
    if serving:
        obs['before'] = scrape(ax.S)[0]
        if silent:
            idle = socket.create_connection((L4, ax.S), timeout=1)  # sends nothing, reads nothing
            cport = idle.getsockname()[1]
            end = time.monotonic() + 1
            while not (acc := proxy_accepted(px.pid, ax.S, cport)) and time.monotonic() < end:
                time.sleep(0.005)
            obs['silent_accepted'] = acc
            t = time.monotonic()
            # Answered once the silent client's own bound (2 s) has passed.
            obs['scrape_meanwhile'] = scrape(ax.S, 4)[0]
            obs['scrape_meanwhile_s'] = round(time.monotonic() - t, 3)
            # The silent client is accepted again: the server is in its wait
            # for that client when the stop arrives.
            idle.close()
            idle = socket.create_connection((L4, ax.S), timeout=1)
            cport = idle.getsockname()[1]
            end = time.monotonic() + 1
            while not (acc := proxy_accepted(px.pid, ax.S, cport)) and time.monotonic() < end:
                time.sleep(0.005)
            obs['silent_accepted_at_stop'] = acc
            time.sleep(0.1)
    t = time.monotonic()
    obs['rc'] = px.stop(wait=8)
    obs['stop_seconds'] = round(time.monotonic() - t, 3)
    if idle:
        idle.close()
    obs['errors'] = pw.errors(px.text())[-3:]
    return obs


def case_silent_stop(root):
    control = silent_run(root, 'silent_stop-control', silent=False)
    silent = silent_run(root, 'silent_stop', silent=True)
    checks = dict(control_serves=control['serving'] and control['before'] == 200,
                  control_stop_status_0=control['rc'] == 0, control_stop_within_1s=control['rc'] == 0 and control['stop_seconds'] <= 1.0,
                  serves=silent['serving'] and silent['before'] == 200,
                  silent_client_accepted=silent.get('silent_accepted') is True,
                  scrape_answered_meanwhile=silent.get('scrape_meanwhile') == 200,
                  silent_client_accepted_at_stop=silent.get('silent_accepted_at_stop') is True,
                  stop_status_0=silent['rc'] == 0, stop_within_1s=silent['stop_seconds'] <= 1.0)
    return dict(control=control, silent=silent), checks


def case_accept_retry(root):
    px = ax.launch(root, 'accept_retry', ax.conf(health=False))
    serving = wait_serving(px)
    obs = dict(serving=serving)
    if not serving:
        obs['rc'] = px.stop()
        return obs, dict(serves=False)
    obs['before'] = scraped_delta(ax.S, 'accept_retry-before')
    soft, hard = resource.prlimit(px.pid, resource.RLIMIT_NOFILE)
    # What stays: the last relay's and the scrape's own may still be closing.
    nfds = len(os.listdir(f'/proc/{px.pid}/fd'))
    for _ in range(50):
        time.sleep(0.002)
        nfds = min(nfds, len(os.listdir(f'/proc/{px.pid}/fd')))
    obs.update(nofile=[soft, hard], open_fds=nfds)
    resource.prlimit(px.pid, resource.RLIMIT_NOFILE, (nfds - 1, hard))
    queued = socket.create_connection((L4, ax.S), timeout=1)
    queued.sendall(b'GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n')
    queued.settimeout(0.05)
    during = []
    t_end = time.monotonic() + 0.8
    while time.monotonic() < t_end:
        try:
            got = queued.recv(64)
            during.append(got[:16].decode(errors='replace'))
            break
        except socket.timeout:
            pass
        except OSError as e:
            during.append(type(e).__name__)
            break
    obs['during'] = during
    log_during = px.text()
    resource.prlimit(px.pid, resource.RLIMIT_NOFILE, (soft, hard))
    queued.settimeout(2)
    try:
        obs['queued_answer'] = document(read_to_close(queued))
    except OSError as e:
        obs['queued_answer'] = (None, type(e).__name__)
    queued.close()
    obs['after'] = scraped_delta(ax.S, 'accept_retry-after')
    obs['rc'] = px.stop()
    log = px.text()
    refusals = [ln for ln in log.splitlines() if 'stats endpoint' in ln and 'accept' in ln and 'MFILE' in ln]
    again = [ln for ln in log.splitlines() if 'stats endpoint' in ln and 'accepting again' in ln]
    obs.update(refusal_lines=refusals[:3], again_lines=again[:3])
    obs['queued_answer'] = [obs['queued_answer'][0], obs['queued_answer'][1][:80] if obs['queued_answer'][0] != 200 else 'complete']
    checks = dict(serves=True, before_real=obs['before']['accepted_delta'] == 12,
                  no_answer_during=during == [], refusal_named_once_during=len(
                      [ln for ln in log_during.splitlines() if 'stats endpoint' in ln and 'MFILE' in ln]) == 1,
                  queued_scrape_answered=obs['queued_answer'][0] == 200,
                  after_real=obs['after']['metrics'] == [200, 200] and obs['after']['accepted_delta'] == 12,
                  says_accepting_again=len(again) == 1, clean_exit=obs['rc'] == 0)
    return obs, checks


def probe_timeo():
    timeo_filter()()
    s = socket.socket()
    res = []
    for opt in (*TIMEO, 2):  # SO_REUSEADDR must still work
        try:
            s.setsockopt(SOL_SOCKET, opt, b'\0' * 16 if opt != 2 else b'\1\0\0\0')
            res.append(0)
        except OSError as e:
            res.append(e.errno)
    print(json.dumps(res))
    return 0


SECCOMP_RET_USER_NOTIF, SECCOMP_FILTER_FLAG_NEW_LISTENER = 0x7fc00000, 1 << 3
NOTIF_RECV, NOTIF_SEND = 0xC0502100, 0xC0182101  # _IOWR('!', 0|1, struct seccomp_notif|_resp)
USER_NOTIF_FLAG_CONTINUE = 1


def seccomp_read_1024(action, listener=None):
    """preexec_fn installing a filter that answers read(fd, buf, 1024) with
    `action` and lets everything else through. With `listener` (a socket),
    the filter's user-notification descriptor is sent over it. The loader of
    glibc 2.44 reads 1024 bytes of each library too, so there strace itself
    does not start (status 127): these cases need an older one."""
    return ax.seccomp_arg('read', action, arg=2, value=1024, listener=listener)


class Supervisor:
    """Answers the proxy's read(fd, buf, 1024) notifications: lets them
    through, or answers EIO while `fault` is set. Counts what it did to the
    proxy's own threads (thread group `pid`) apart from anything else."""

    def __init__(self, sock):
        self.sock, self.fd, self.pid, self.fault = sock, None, None, False
        self.counts = dict(continued=0, faulted=0, other=0, unanswered=0)
        self.send_errors = []
        # What a faulted call answers (EIO unless a case says otherwise).
        self.errno = 5
        self.error = None
        self.done = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def tgid(self, tid):
        try:
            return int(re.search(r'^Tgid:\s*(\d+)', Path(f'/proc/{tid}/status').read_text(), re.M).group(1))
        except (OSError, AttributeError):
            return None

    def run(self):
        try:
            self.serve()
        except BaseException as e:  # a dead supervisor fails the row
            self.error = f'{type(e).__name__}: {e}'
            raise

    def serve(self):
        import fcntl
        import select
        import struct
        # Received at once, so nothing the launch reads waits on a
        # supervisor that is not there yet.
        self.sock.settimeout(5)
        try:
            _, fds, _, _ = socket.recv_fds(self.sock, 1, 1)
        except OSError:
            fds = []
        if len(fds) != 1:
            return
        self.fd = fds[0]
        poller = select.poll()
        poller.register(self.fd, select.POLLIN)
        while not self.done.is_set():
            if not poller.poll(50):
                continue
            req = bytearray(80)
            try:
                fcntl.ioctl(self.fd, NOTIF_RECV, req)
            except OSError:
                if self.done.is_set():
                    return
                continue
            nid, tid = struct.unpack_from('QI', req)
            mine = self.pid is not None and self.tgid(tid) == self.pid
            fault = mine and self.fault
            key = 'faulted' if fault else 'continued' if mine else 'other'
            resp = struct.pack('QqiI', nid, 0, -self.errno if fault else 0, 0 if fault else USER_NOTIF_FLAG_CONTINUE)
            try:
                fcntl.ioctl(self.fd, NOTIF_SEND, resp)
            except OSError as e:
                # Not answered: the read was interrupted meanwhile (ENOENT),
                # or the supervisor failed. Never counted as let through or
                # faulted; the row names every such error.
                self.counts['unanswered'] += 1
                self.send_errors.append(errno.errorcode.get(e.errno, str(e.errno)))
                continue
            self.counts[key] += 1  # only an answer the kernel took


def case_client_io_failure(root):
    obs, checks, _ = ax.refused(root, 'client_io_failure', ax.conf(health=False), ['stats endpoint', 'read', 'IO'],
                                preexec_fn=seccomp_read_1024(0x00050000 | 5))
    again = ax.serves(root, 'client_io_failure-retry', ax.conf(health=False))
    checks.update({f'retry_{k}': v for k, v in ax.served(again).items()})
    return dict(refused=obs, retry=again), checks


def refused_read(root, name, action):
    obs, checks, _ = ax.refused(root, name, ax.conf(health=False), ['stats endpoint', 'read 0 of', 'request bytes'],
                                preexec_fn=seccomp_read_1024(action))
    checks['refused_within_bound'] = obs['seconds'] <= 2 + 2
    again = ax.serves(root, f'{name}-retry', ax.conf(health=False))
    checks.update({f'retry_{k}': v for k, v in ax.served(again).items()})
    return dict(refused=obs, retry=again), checks


def case_client_io_eof(root):
    return refused_read(root, 'client_io_eof', 0x00050000 | 0)


def case_client_io_eintr(root):
    return refused_read(root, 'client_io_eintr', 0x00050000 | 4)


def case_client_io_after(root):
    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    sup = Supervisor(parent)
    try:
        px = ax.launch(root, 'client_io_after', ax.conf(health=False),
                    preexec_fn=seccomp_read_1024(SECCOMP_RET_USER_NOTIF, child))
    finally:
        child.close()
    sup.pid = px.pid
    obs = {}
    try:
        serving = wait_serving(px)
        obs['serving'] = serving
        if serving:
            obs['before'] = scraped_delta(ax.S, 'client_io_after-before')
            obs['passed_before'] = dict(sup.counts)
            sup.fault = True
            obs['during_scrapes'] = [scrape(ax.S)[0] for _ in range(3)]
            obs['during_exact'] = relay('client_io_after-during')
            obs['during_counts'] = dict(sup.counts)
            obs['log_during'] = [ln for ln in px.text().splitlines() if 'stats endpoint' in ln][-3:]
            sup.fault = False
            obs['after'] = scraped_delta(ax.S, 'client_io_after-after')
            obs['after_counts'] = dict(sup.counts)
        obs['rc'] = px.stop()
    finally:
        sup.done.set()
        sup.thread.join(2)
        obs['supervisor'] = dict(joined=not sup.thread.is_alive(), error=sup.error)
        obs['send_errors'] = sup.send_errors[:10]
        parent.close()
        if sup.fd is not None:
            os.close(sup.fd)
    log = px.text()
    named = [ln for ln in log.splitlines() if ln.startswith('[error] stats endpoint') and 'read' in ln and '(IO)' in ln]
    again = [ln for ln in log.splitlines() if 'stats endpoint' in ln and 'answering again' in ln]
    obs.update(errors=pw.errors(log)[-3:], named=named[:3], again=again[:3])
    b, d, a = (obs.get(k) or {} for k in ('passed_before', 'during_counts', 'after_counts'))
    checks = dict(supervised=sup.fd is not None and px.pid is not None,
                  supervisor_joined_alive_throughout=obs['supervisor'] == dict(joined=True, error=None),
                  supervisor_sends_only_interrupted=all(e == 'ENOENT' for e in obs['send_errors']),
                  serves=obs['serving'],
                  before_complete_and_exact=obs.get('before', {}).get('accepted_delta') == 12
                  and obs['before']['exact'] == 12,
                  supervisor_passed_reads_before=b.get('continued', 0) >= 2 and b.get('faulted') == 0,
                  no_document_during=obs.get('during_scrapes') == [None] * 3,
                  relays_exact_during=obs.get('during_exact') == 12,
                  supervisor_faulted_during=d.get('faulted', 0) >= 3,
                  named_during=any('read' in ln and '(IO)' in ln for ln in obs.get('log_during', [])),
                  after_complete_and_exact=obs.get('after', {}).get('accepted_delta') == 12
                  and obs['after']['exact'] == 12,
                  supervisor_passed_reads_after=a.get('continued', 0) >= b.get('continued', 0) + 2
                  and a.get('faulted') == d.get('faulted'),
                  one_named_error=len(named) == 1, says_answering_again=len(again) == 1,
                  no_other_error=len(pw.errors(log)) == 1, clean_exit=obs.get('rc') == 0)
    return obs, checks


def accepts(trace):
    """Every accept4 a run made, whole (split lines joined): (tid, text)."""
    cs, _ = ax.calls(trace)
    return [(tid, text) for _, tid, n, text in cs if n == 'accept4']


def accept_result(text):
    m = re.search(r'\)\s+= (.*)$', text.rstrip())
    return m.group(1) if m else None


def case_accept_denied(root):
    """From exec, a seccomp filter answers every accept4 with EPERM. No
    scrape could ever be accepted, so the start is refused before serving,
    naming the stats endpoint, the accept and the errno; a retry without the
    filter serves, and its start-up accept on the stats listener is the main
    thread's, answered EAGAIN (nothing queued) or a client."""
    install = ax.seccomp_arg('accept4', ax.RET_ERRNO | ax.EPERM)
    obs, checks, _ = ax.refused(root, 'accept_denied', ax.conf(health=False), ['stats endpoint', 'accept', 'PERM'],
                                preexec_fn=install, trace_extra='accept4')
    acc = accepts(Path(obs['trace_file']).read_text())
    obs['accept4'] = [(t, x[:120]) for t, x in acc[:3]]
    checks['accept_refused_in_trace'] = bool(acc) and all((accept_result(x) or '').startswith('-1 EPERM') for _, x in acc)
    again = ax.serves(root, 'accept_denied-retry', ax.conf(health=False), trace_extra='accept4')
    checks.update({f'retry_{k}': v for k, v in ax.served(again).items()})
    first = accepts(Path(again['trace_file']).read_text())[:1]
    again['first_accept4'] = [(t, x[:120]) for t, x in first]
    checks['retry_startup_accept_by_main_thread'] = bool(first) and first[0][0] == str(again['pid']) and \
        re.match(r'(-1 EAGAIN|\d+)', accept_result(first[0][1]) or '') is not None
    return dict(refused=obs, retry=again), checks


def case_accept_short(root):
    """strace answers each thread's first accept4 with EMFILE: the start-up
    accept on the stats listener meets a shortage. Not verified is not
    working: the start is refused, naming the accept, the errno and that it is
    a shortage; a retry without the fault serves."""
    obs, checks, _ = ax.refused(root, 'accept_short', ax.conf(health=False),
                                ['stats endpoint', 'accept', 'MFILE', 'shortage'],
                                strace_args=['-e', 'inject=accept4:error=EMFILE:when=1'], trace_extra='accept4')
    acc = accepts(Path(obs['trace_file']).read_text())
    obs['accept4'] = [(t, x[:120]) for t, x in acc[:3]]
    checks['injected_into_main_thread_accept'] = bool(acc) and acc[0][0] == str(obs['pid']) and \
        (accept_result(acc[0][1]) or '').startswith('-1 EMFILE') and acc[0][1].rstrip().endswith('(INJECTED)')
    again = ax.serves(root, 'accept_short-retry', ax.conf(health=False))
    checks.update({f'retry_{k}': v for k, v in ax.served(again).items()})
    return dict(refused=obs, retry=again), checks


def case_accept_early(root):
    """A scrape that connects while the start is staged, before the start-up
    accept (held 1 s at entry by strace), is the one that accept returns: it
    is kept, answered after the serving receipt with a complete document,
    and later scrapes count exactly."""
    got = {}

    def early():
        end = time.monotonic() + 5
        while time.monotonic() < end:
            try:
                c = socket.create_connection((L4, ax.S), timeout=0.2)
            except OSError:
                time.sleep(0.002)
                continue
            got['connected'] = time.monotonic()
            try:
                c.settimeout(8)
                c.sendall(b'GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n')
                got['answer'] = document(read_to_close(c))
            except OSError as e:
                got['answer'] = (None, type(e).__name__)
            got['answered'] = time.monotonic()
            c.close()
            return

    t = threading.Thread(target=early, daemon=True)
    t.start()
    px = ax.launch(root, 'accept_early', ax.conf(health=False), trace_extra='accept4',
                strace_args=['-e', 'inject=accept4:delay_enter=1000000:when=1'])
    serving = wait_serving(px)
    t.join(10)
    obs = dict(serving=serving, early_connected=got.get('connected') is not None,
               early_answer=[got.get('answer', (None, 'none'))[0], got.get('answer', (None, 'none'))[1][:80] if got.get('answer', (None,))[0] != 200 else 'complete'])
    if serving:
        obs.update(scraped_delta(ax.S, 'accept_early'))
    obs['rc'] = px.stop()
    acc = accepts(px.trace.read_text())
    obs['accept4'] = [(tid, x[:120]) for tid, x in acc[:3]]
    first = acc[0] if acc else (None, '')
    checks = dict(serves=serving, early_client_connected=obs['early_connected'],
                  early_client_answered=obs['early_answer'][0] == 200,
                  startup_accept_returned_it=first[0] == str(px.pid) and re.fullmatch(r'\d+ \(DELAYED\)', accept_result(first[1]) or '') is not None,
                  metrics_after=obs.get('metrics') == [200, 200] and obs.get('accepted_delta') == 12,
                  relays_exact=obs.get('exact') == 12, clean_exit=obs['rc'] == 0)
    return obs, checks


def refused_preflight(root, name, call, count, errno, words, pattern):
    """The start-up test of a scrape's client I/O, faulted from exec at one
    call of a size nothing else in a run asks for: refused, naming the call
    with its errno and byte counts; the trace shows the fault met that call;
    a retry without it serves."""
    install = ax.seccomp_arg(call, ax.RET_ERRNO | errno, arg=2, value=count)
    obs, checks, _ = ax.refused(root, name, ax.conf(health=False), words, preexec_fn=install, trace_extra=call)
    hit = [ln[:160] for ln in Path(obs['trace_file']).read_text().splitlines() if re.search(pattern, ln)]
    obs['faulted_calls'] = hit[:3]
    checks['fault_met_the_call'] = len(hit) >= 1
    checks['refused_within_bound'] = obs['seconds'] <= 2 + 2
    again = ax.serves(root, f'{name}-retry', ax.conf(health=False))
    checks.update({f'retry_{k}': v for k, v in ax.served(again).items()})
    return dict(refused=obs, retry=again), checks


# The start-up test's answer, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection:
# close\r\n\r\n", is 57 bytes; it is read back with one read of 58.
REPLY_LEN = 57


def case_client_io_readback(root):
    """The read that takes the test answer back answers EIO."""
    return refused_preflight(root, 'client_io_readback', 'read', REPLY_LEN + 1, ax.EIO,
                             ['stats endpoint', 'read back 0 of', f'{REPLY_LEN}', 'IO'],
                             rf'\bread\(\d+, .*, {REPLY_LEN + 1}\)\s+= -1 EIO')


def case_client_io_reply(root):
    """The write of the test answer answers EPIPE."""
    return refused_preflight(root, 'client_io_reply', 'write', REPLY_LEN, ax.EPIPE,
                             ['stats endpoint', 'write', 'PIPE', f'0 of {REPLY_LEN}'],
                             rf'\bwrite\(\d+, "HTTP/1\.1 200 OK.*, {REPLY_LEN}\)\s+= -1 EPIPE')


CASES = dict(port_zero=case_port_zero, timeouts_refused=case_timeouts_refused, silent_stop=case_silent_stop,
             accept_retry=case_accept_retry, client_io_failure=case_client_io_failure,
             client_io_after=case_client_io_after, client_io_eof=case_client_io_eof,
             client_io_eintr=case_client_io_eintr, accept_denied=case_accept_denied, accept_short=case_accept_short,
             accept_early=case_accept_early, client_io_readback=case_client_io_readback,
             client_io_reply=case_client_io_reply)


def main():
    if sys.argv[1:] == ['--selftest']:
        return selftest()
    if sys.argv[1:] == ['--probe-timeo']:
        return probe_timeo()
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
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument('--bin', required=True)
    ap.add_argument('--case', required=True, choices=list(CASES))
    ap.add_argument('--label', default='')
    args = ap.parse_args()
    ax.EXE = Path(args.bin).resolve(strict=True)
    row = dict(pw.identity(ax.EXE, __file__), label=args.label, case=args.case,
               netns=os.environ.get('ISOLATED_NET'), started=time.time())
    keep = os.environ.get('KEEP_DIR')
    with tempfile.TemporaryDirectory() as root:
        try:
            ax.BACKENDS = ax.backends()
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
