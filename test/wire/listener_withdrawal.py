"""Process / Wire acceptance for #190: withdraw listeners without damaging successors.

One case per invocation, in a fresh loopback-only network namespace, as a
non-root user without capabilities (see listener_withdrawal.sh). Every case
prints one JSON row: the identity of the binary and the booted kernel, what
the peers and the kernel observed, the checks and the verdict. A failed
precondition or a driver error is an error row, never a pass.

Two kinds of listener:
- owned: zl4 bound it. Its withdrawal takes the socket out of service
  whoever else holds a reference (ADR-0008: shutdown, then close).
- borrowed: a holder (here the driver, as a supervisor would) bound and
  listens on the socket and passes it to zl4 with the sd_listen_fds protocol
  (LISTEN_FDS=count, LISTEN_PID=<zl4's pid>, descriptors from 3). zl4
  borrows a reference. Its withdrawal stops its own operations and closes
  its own references; the socket stays listening for the holder and for a
  real successor, which inherits it the same way.

Independent observers, none of them zl4's own accounting:
- tagged TCP clients that check every reply byte for byte, and backend
  recorders, one per zl4 run, so a reply says which run relayed it;
- queued clients that connect and send while no zl4 run accepts: they sit
  in the holder's backlog and must be answered by whichever run accepts;
- the kernel: /proc/net/tcp{,6} listening sockets on a port and their
  inodes, /proc/<pid>/fd for which process still references which socket,
  SO_ACCEPTCONN on the holder's own descriptor, a plain replacement
  bind/listen, a connect's ECONNREFUSED, exit status through a pidfd;
- for the refused-cancel and fatal cases, the seccomp user-notification
  supervisor of control_retirement.py (#189) on io_uring_enter, with its own
  count of refused enters as the pressure precondition.

Cases:
  inherit_control      no zl4: a child that inherited a listener closes it, or
                       shuts it down. close keeps the parent's echo; shutdown
                       disables it (ECONNREFUSED, SO_ACCEPTCONN 0).
  own_stray            zl4 owns its listener; the driver takes a reference to
                       it (pidfd_getfd). Stop: the owner still takes the socket
                       out of service (the reference sees SO_ACCEPTCONN 0).
  own_withdraw         zl4 owns TCP and UDP on one port, with an active TCP
                       connection keeping it alive. After the withdrawal
                       receipt, while zl4 still runs: new connects refused, no
                       socket on the port, an immediate plain same-port
                       replacement listens and echoes at the first attempt, a
                       plain UDP bind succeeds, a zl4 replacement is refused
                       by the claim (the documented interruption), a zl4 on
                       another port serves; then the active connection
                       completes exactly, zl4 exits 0 and a successor serves.
  borrow_idle          a borrowed listener, idle old run, real zl4 successor.
                       Clients sent right after the stop race the withdrawal:
                       each must be answered exactly once, by either run.
                       Clients sent after the withdrawal receipt wait in the
                       holder's backlog and must be answered by the successor
  borrow_active        as idle, with an active connection draining
  borrow_refused       the old run's listener cancel is refused (130 owned UDP
                       listeners fill a 128-entry queue while every enter is
                       refused for 150 ms)
  borrow_fatal         every enter refused from the stop on: the fail-stop
  borrow_claimed       a successor started while the old run serves is refused
                       by the claim; the incumbent keeps serving
  borrow_late_failure  a successor whose workers fail to start (RLIMIT_AS
                       below the buffer arena) exits 1
  borrow_mismatch      the inherited socket matches no listener: refused
  borrow_udp           an inherited UDP socket is refused (no UDP takeover)
  borrow_v6only        [::] must cover IPv4 too; refusal preserves a queued client
  borrow_dual          [::] serves both families through the same inherited socket
  borrow_v6_bound      [::1] needs only IPv6 coverage
  borrow_mptcp         a listening INET stream is not necessarily TCP
  borrow_unreadable_*  deny one option read in the child, not the holder
  borrow_cloexec_refused  deny fcntl(F_SETFD) on the second inherited
                       descriptor in the child: refused, naming it
"""
import argparse
import ctypes
import errno
import fcntl
import hashlib
import json
import os
import platform
import re
import resource
import select
import signal
import socket
import subprocess as sp
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import control_retirement as cr  # noqa: E402  seccomp notify supervisor (#189)

P, P2 = 21000, 21001
A_PORT, B_PORT, C_PORT, U_PORT = 22001, 22002, 22003, 22004
UDP_BASE = 41000
L4 = '127.0.0.1'
QUEUED = 8
LATE = 4
libc = ctypes.CDLL(None, use_errno=True)
NR_PIDFD_GETFD = 438
PR_SET_PDEATHSIG = 1
RECEIPT = re.compile(r'worker (\d+): listeners withdrawn')
DRAINING = re.compile(r'worker (\d+): draining')


# ---------------------------------------------------------------------------
# peers
# ---------------------------------------------------------------------------

class Backend:
    """TCP: reads `tag\\n`, answers `name:tag\\n` and closes. Records tags."""

    def __init__(self, name, port):
        self.name = name
        self.tags = []
        self.lock = threading.Lock()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((L4, port))
        self.sock.listen(256)
        self.sock.settimeout(0.05)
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
            threading.Thread(target=self.serve, args=(c,), daemon=True).start()

    def serve(self, c):
        c.settimeout(15)
        data = b''
        try:
            while not data.endswith(b'\n'):
                got = c.recv(256)
                if not got:
                    break
                data += got
        except OSError:
            pass
        if data.endswith(b'\n'):
            tag = data.strip().decode(errors='replace')
            with self.lock:
                self.tags.append(tag)
            try:
                c.sendall(f'{self.name}:{tag}\n'.encode())
            except OSError:
                pass
        c.close()


def read_line(c, timeout):
    c.settimeout(timeout)
    data = b''
    try:
        while not data.endswith(b'\n'):
            got = c.recv(256)
            if not got:
                return data.decode(errors='replace').strip() or 'eof'
            data += got
    except ConnectionResetError:
        return 'reset'
    except (TimeoutError, socket.timeout):
        return 'timeout'
    except OSError as e:
        return f'errno{e.errno}'
    return data.decode(errors='replace').strip()


def exchange(port, tag, timeout=1.5):
    """One tagged request: the reply line, or what went wrong."""
    try:
        c = socket.create_connection((L4, port), timeout=timeout)
    except ConnectionRefusedError:
        return 'refused'
    except (TimeoutError, socket.timeout):
        return 'timeout'
    except OSError as e:
        return f'errno{e.errno}'
    with c:
        try:
            c.sendall(f'{tag}\n'.encode())
        except OSError as e:
            return f'send-errno{e.errno}'
        return read_line(c, timeout)


class Pending:
    """A client that connects and sends now and reads its reply later."""

    def __init__(self, port, tag):
        self.tag = tag
        self.error = None
        self.c = None
        try:
            self.c = socket.create_connection((L4, port), timeout=1.0)
            self.c.sendall(f'{tag}\n'.encode())
        except ConnectionRefusedError:
            self.error = 'refused'
        except OSError as e:
            self.error = f'errno{e.errno}'

    def reply(self, timeout):
        if self.c is None:
            return self.error
        out = read_line(self.c, timeout)
        self.c.close()
        return out


class Active:
    """A relayed connection held mid-request: the backend has half a line."""

    def __init__(self, port, tag='act'):
        self.tag = tag
        self.c = socket.create_connection((L4, port), timeout=1.0)
        self.c.sendall(tag.encode())

    def finish(self, timeout=3.0):
        try:
            self.c.sendall(b'\n')
        except OSError as e:
            return f'send-errno{e.errno}'
        out = read_line(self.c, timeout)
        self.c.close()
        return out


def wait_reply(port, want, deadline=4.0, prefix='ready'):
    """Exchanges until one is answered by backend `want`."""
    end = time.monotonic() + deadline
    k = 0
    last = None
    while time.monotonic() < end:
        tag = f'{prefix}-{k}'
        last = exchange(port, tag, timeout=0.3)
        if last == f'{want}:{tag}':
            return True, last
        k += 1
        time.sleep(0.02)
    return False, last


# ---------------------------------------------------------------------------
# kernel-side observers
# ---------------------------------------------------------------------------

def listen_inodes(port, proto='tcp'):
    """Inodes of sockets on `port`: TCP in LISTEN, or any bound UDP socket."""
    found = []
    for table in (f'/proc/net/{proto}', f'/proc/net/{proto}6'):
        try:
            rows = Path(table).read_text().splitlines()[1:]
        except FileNotFoundError:
            continue
        for row in rows:
            cols = row.split()
            if int(cols[1].rsplit(':', 1)[1], 16) != port:
                continue
            if proto == 'tcp' and cols[3] != '0A':
                continue
            found.append(int(cols[9]))
    return sorted(found)


def inode_of(sock):
    return os.fstat(sock.fileno()).st_ino


def fds_on(pid, inode):
    """Descriptors of process `pid` that name socket `inode`."""
    out = []
    try:
        names = os.listdir(f'/proc/{pid}/fd')
    except OSError:
        return None
    for fd in names:
        try:
            if os.readlink(f'/proc/{pid}/fd/{fd}') == f'socket:[{inode}]':
                out.append(int(fd))
        except OSError:
            continue
    return out


def accepting(sock):
    try:
        return sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)
    except OSError as e:
        return f'errno{e.errno}'


def plain_listen(port):
    """A plain replacement listener (no SO_REUSEPORT): the socket, or the errno."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind((L4, port))
        s.listen(16)
        return s
    except OSError as e:
        s.close()
        return e.errno


def plain_udp_bind(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind((L4, port))
        return True
    except OSError as e:
        return e.errno
    finally:
        s.close()


def self_echo(listener, port, tag):
    """The listener's own process accepts one client and echoes it."""
    try:
        c = socket.create_connection((L4, port), timeout=1.0)
    except OSError as e:
        return f'connect-errno{e.errno}'
    with c:
        listener.settimeout(1.0)
        try:
            s, _ = listener.accept()
        except OSError as e:
            return f'accept-{type(e).__name__}'
        with s:
            c.sendall(f'{tag}\n'.encode())
            got = read_line(s, 1.0)
            s.sendall(f'holder:{got}\n'.encode())
        return read_line(c, 1.0)


def pidfd_getfd(pidfd, fd):
    got = libc.syscall(NR_PIDFD_GETFD, pidfd, fd, 0)
    if got < 0:
        raise OSError(ctypes.get_errno(), 'pidfd_getfd')
    return got


def holder(port, nodelay=True):
    """What a supervisor passes on: a bound, listening TCP socket."""
    h = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    h.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if nodelay:
        h.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    h.bind((L4, port))
    h.listen(128)
    return h


# ---------------------------------------------------------------------------
# a launched zl4
# ---------------------------------------------------------------------------

def conf(listeners, workers=2, drain='3s', sq=256, buffers=256, buffer_size=4096):
    text = (f'workers {workers}\naffinity off\nmax_conns 256\nbuffers {buffers}\nbuffer_size {buffer_size}\n'
            f'sq_entries {sq}\ntick 20ms\ndrain_timeout {drain}\nlog info\n')
    for proto, port, backend in listeners:
        text += f'listen {proto} {L4}:{port} {{\n  server {L4}:{backend}\n}}\n'
    return text


OPTIONS = {
    'SO_TYPE': (socket.SOL_SOCKET, socket.SO_TYPE),
    'SO_DOMAIN': (socket.SOL_SOCKET, socket.SO_DOMAIN),
    'SO_PROTOCOL': (socket.SOL_SOCKET, socket.SO_PROTOCOL),
    'SO_ACCEPTCONN': (socket.SOL_SOCKET, socket.SO_ACCEPTCONN),
    'IPV6_V6ONLY': (socket.IPPROTO_IPV6, socket.IPV6_V6ONLY),
    'TCP_NODELAY': (socket.IPPROTO_TCP, socket.TCP_NODELAY),
}


SETFD = 'F_SETFD'


def deny_option(fd, name):
    """Child only: deny one descriptor's option read, or its F_SETFD, and
    verify the fault."""
    class Arg(ctypes.Structure):  # libseccomp scmp_arg_cmp
        _fields_ = [('arg', ctypes.c_uint), ('op', ctypes.c_int),
                    ('a', ctypes.c_uint64), ('b', ctypes.c_uint64)]

    lib = ctypes.CDLL('libseccomp.so.2')
    lib.seccomp_init.restype = ctypes.c_void_p
    ctx = ctypes.c_void_p(lib.seccomp_init(0x7fff0000))  # SCMP_ACT_ALLOW
    call, args = (b'fcntl', (fd, fcntl.F_SETFD)) if name == SETFD else (b'getsockopt', (fd, *OPTIONS[name]))
    nr = lib.seccomp_syscall_resolve_name(call)
    match = (Arg * len(args))(*(Arg(i, 4, v, 0) for i, v in enumerate(args)))  # SCMP_CMP_EQ
    if not ctx or nr < 0 or lib.seccomp_rule_add_array(ctx, 0x50000 | errno.EPERM, nr, len(args), match) != 0:
        raise RuntimeError('seccomp rule failed')
    if lib.seccomp_load(ctx) != 0:
        raise RuntimeError('seccomp load failed')
    lib.seccomp_release(ctx)
    value = ctypes.c_int()
    length = ctypes.c_uint(ctypes.sizeof(value))
    # The denied F_SETFD asks for the flags the descriptor already has (none).
    denied = (libc.fcntl(*args, 0) if name == SETFD
              else libc.getsockopt(*args, ctypes.byref(value), ctypes.byref(length)))
    if denied != -1 or ctypes.get_errno() != errno.EPERM:
        raise RuntimeError('expected EPERM')
    os.write(2, f'launcher: denied {name} on fd {fd}: EPERM\n'.encode())


class Zl4:
    """zl4 forked and exec'd directly, so its pid is known before exec:
    LISTEN_PID names it. Dies with the driver (PR_SET_PDEATHSIG)."""

    def __init__(self, exe, root, name, text, inherit=None, notify=False, rlimit_as=None, deny=None):
        d = Path(root) / name
        d.mkdir()
        self.dir = d
        self.cfg = d / 'zl4.conf'
        self.cfg.write_text(text)
        self.logf = d / 'zl4.log'
        self.status = None
        self.sup = None
        self.t_exit = None
        parent_sock, child_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        pid = os.fork()
        if pid == 0:
            try:
                libc.prctl(PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0)
                parent_sock.close()
                # Keep everything the child still needs above the descriptors
                # reserved for the inherited listeners (3 and 4).
                cs = fcntl.fcntl(child_sock.fileno(), fcntl.F_DUPFD_CLOEXEC, 200)
                child_sock.close()
                if inherit is not None:
                    fds = inherit if isinstance(inherit, tuple) else (inherit,)
                    keep = [fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 210) for fd in fds]
                out = os.open(self.logf, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_CLOEXEC, 0o600)
                os.dup2(out, 1)
                os.dup2(out, 2)
                os.close(out)
                env = {'PATH': '/usr/bin:/bin'}
                if rlimit_as is not None:
                    resource.setrlimit(resource.RLIMIT_AS, (rlimit_as, rlimit_as))
                if notify:
                    nfd = cr.install_notify_filter()
                    socket.send_fds(socket.socket(fileno=cs), [b'n'], [nfd])
                    os.close(nfd)
                else:
                    os.close(cs)
                if inherit is not None:
                    for i, fd in enumerate(keep, 3):
                        os.dup2(fd, i)  # inheritable, unlike every other descriptor
                    env['LISTEN_FDS'] = str(len(keep))
                    env['LISTEN_PID'] = str(os.getpid())
                if deny:
                    deny_option(*deny)
                os.execve(exe, [exe, '-c', str(self.cfg)], env)
            except BaseException as e:  # noqa: BLE001 - the child must never return
                os.write(2, f'launcher: {e!r}\n'.encode())
            os._exit(127)
        child_sock.close()
        self.pid = pid
        self.pidfd = os.pidfd_open(pid)
        if notify:
            _, fds, _, _ = socket.recv_fds(parent_sock, 1, 1)
            self.sup = cr.Supervisor(fds[0])
            self.sup.start()
        parent_sock.close()

    def log(self):
        try:
            return self.logf.read_text(errors='replace')
        except FileNotFoundError:
            return ''

    def errors(self):
        return [line for line in self.log().splitlines() if line.startswith('[error]')]

    def wait_log(self, pattern, count=1, timeout=2.0):
        end = time.monotonic() + timeout
        while True:
            seen = {m.group(1) if m.groups() else m.group(0) for m in pattern.finditer(self.log())}
            if len(seen) >= count:
                return True
            if time.monotonic() >= end or not self.alive():
                return len({m.group(1) if m.groups() else m.group(0) for m in pattern.finditer(self.log())}) >= count
            time.sleep(0.002)

    def alive(self):
        if self.status is not None:
            return False
        ready, _, _ = select.select([self.pidfd], [], [], 0)
        return not ready

    def wait(self, timeout):
        """Reap within `timeout` s: the exit code (negative: signal) or None."""
        if self.status is None:
            ready, _, _ = select.select([self.pidfd], [], [], timeout)
            if ready:
                _, st = os.waitpid(self.pid, 0)
                self.t_exit = time.monotonic()
                self.status = os.waitstatus_to_exitcode(st)
        return self.status

    def term(self):
        if self.status is None:
            try:
                os.kill(self.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass

    def stop(self, timeout=6.0):
        self.term()
        rc = self.wait(timeout)
        if rc is None:
            os.kill(self.pid, signal.SIGKILL)
            self.wait(2)
            rc = 'killed'
        return rc

    def close(self):
        if self.status is None:
            try:
                os.kill(self.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            self.wait(2)
        if self.sup is not None:
            self.sup.done = True
        os.close(self.pidfd)


# ---------------------------------------------------------------------------
# cases
# ---------------------------------------------------------------------------

INHERIT_CHILD = '''import socket, sys
s = socket.socket(fileno=int(sys.argv[1]))
if sys.argv[2] == "shutdown":
    s.shutdown(socket.SHUT_RDWR)
s.close()
'''


def case_inherit_control(exe, root):
    """The prior inherit.py control (c24d70a), unchanged in substance."""
    obs, checks = {}, {}
    for action in ('close', 'shutdown'):
        with socket.create_server((L4, 0)) as h:
            port = h.getsockname()[1]
            before = self_echo(h, port, 'pre')
            fd = h.fileno()
            os.set_inheritable(fd, True)
            sp.run([sys.executable, '-IuB', '-c', INHERIT_CHILD, str(fd), action], pass_fds=(fd,), check=True, timeout=3)
            after = self_echo(h, port, 'post')
            obs[action] = dict(before=before, accepting=accepting(h), after=after)
    pre = obs['close']['before'] == 'holder:pre' and obs['shutdown']['before'] == 'holder:pre'
    checks['close_keeps_listener'] = obs['close']['accepting'] == 1 and obs['close']['after'] == 'holder:post'
    checks['shutdown_disables_listener'] = obs['shutdown']['accepting'] == 0 and obs['shutdown']['after'] == 'connect-errno111'
    return obs, checks, dict(echo_before=pre)


def case_own_stray(exe, root):
    obs, checks, pre = {}, {}, {}
    a = Backend('a', A_PORT)
    z = Zl4(exe, root, 'old', conf([('tcp', P, A_PORT)], workers=1, drain='500ms'))
    try:
        pre['old_serves'], obs['ready'] = wait_reply(P, 'a')
        inodes = listen_inodes(P)
        obs['listen_inodes'] = len(inodes)
        fds = fds_on(z.pid, inodes[0]) if len(inodes) == 1 else []
        pre['found_listener_fd'] = bool(fds)
        if not fds:
            return obs, checks, pre
        stray = socket.socket(fileno=pidfd_getfd(z.pidfd, fds[0]))
        pre['stray_accepting_before'] = accepting(stray) == 1
        z.term()
        rc = z.wait(5)
        obs.update(rc=rc, stray_accepting=accepting(stray), connect=exchange(P, 'after'))
        obs['receipt_logged'] = bool(RECEIPT.search(z.log()))
        checks['exit0'] = rc == 0
        checks['owner_withdraws_despite_reference'] = obs['stray_accepting'] == 0
        checks['new_connect_refused'] = obs['connect'] == 'refused'
        stray.close()
        return obs, checks, pre
    finally:
        z.close()


def case_own_withdraw(exe, root):
    obs, checks, pre = {}, {}, {}
    a = Backend('a', A_PORT)
    b = Backend('b', B_PORT)
    c = Backend('c', C_PORT)
    ub = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ub.bind((L4, U_PORT))
    ub.settimeout(0.05)
    stop_u = []

    def udp_echo():
        while not stop_u:
            try:
                data, peer = ub.recvfrom(2048)
            except (TimeoutError, socket.timeout):
                continue
            except OSError:
                return
            ub.sendto(b'u:' + data, peer)
    threading.Thread(target=udp_echo, daemon=True).start()
    old = Zl4(exe, root, 'old', conf([('tcp', P, A_PORT), ('udp', P, U_PORT)], workers=2, drain='4s'))
    runs = [old]
    try:
        pre['old_serves'], _ = wait_reply(P, 'a')
        uc = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        uc.settimeout(1)
        uc.sendto(b'sess', (L4, P))
        try:
            pre['udp_session'] = uc.recvfrom(2048)[0] == b'u:sess'
        except OSError:
            pre['udp_session'] = False
        pre['plain_bind_refused_while_serving'] = isinstance(plain_listen(P), int)
        other = plain_listen(P2)
        pre['plain_bind_other_port_ok'] = not isinstance(other, int)
        if not isinstance(other, int):
            other.close()
        act = Active(P)
        time.sleep(0.05)  # the relay is established before the stop
        t0 = time.monotonic()
        old.term()
        # Diagnostic only: `draining` is printed before the listeners are
        # withdrawn, so a replacement attempted there races the withdrawal.
        obs['draining_logged'] = old.wait_log(DRAINING, count=2, timeout=2.0)
        early = plain_listen(P)
        obs['at_draining'] = dict(replacement='ok' if not isinstance(early, int) else early,
                                  tcp_listen_inodes=len(listen_inodes(P, 'tcp')))
        if not isinstance(early, int):
            early.close()
        obs['receipt'] = old.wait_log(RECEIPT, count=2, timeout=2.0)
        t1 = time.monotonic()
        obs['trigger_ms'] = round((t1 - t0) * 1000, 1)
        obs['alive_at_trigger'] = old.alive()
        obs['new_connect'] = exchange(P, 'late')
        obs['tcp_listen_inodes'] = listen_inodes(P, 'tcp')
        obs['udp_inodes'] = listen_inodes(P, 'udp')
        rep = plain_listen(P)
        obs['replacement_first_attempt'] = 'ok' if not isinstance(rep, int) else rep
        if not isinstance(rep, int):
            obs['replacement_echo'] = self_echo(rep, P, 'rep')
            rep.close()
        obs['udp_replacement_first_attempt'] = plain_udp_bind(P)
        contender = Zl4(exe, root, 'contender', conf([('tcp', P, B_PORT)], workers=1))
        runs.append(contender)
        obs['contender_rc'] = contender.wait(4)
        cerr = '\n'.join(contender.errors())
        obs['contender_names_owner'] = f'pid {old.pid}' in cerr
        obs['b_tags_during'] = list(b.tags)
        other = Zl4(exe, root, 'other_port', conf([('tcp', P2, C_PORT)], workers=1))
        runs.append(other)
        obs['other_port_serves'], _ = wait_reply(P2, 'c')
        obs['other_port_rc'] = other.stop()
        obs['alive_after_checks'] = old.alive()
        obs['active'] = act.finish()
        obs['old_rc'] = old.wait(6)
        obs['old_exit_ms'] = round((old.t_exit - t0) * 1000, 1) if old.t_exit else None
        succ = Zl4(exe, root, 'successor', conf([('tcp', P, B_PORT)], workers=1))
        runs.append(succ)
        obs['successor_serves'], _ = wait_reply(P, 'b')
        obs['successor_rc'] = succ.stop()
        checks['withdrawal_receipt'] = obs['receipt']
        checks['withdrawn_before_exit'] = obs['alive_at_trigger'] and obs['alive_after_checks']
        checks['new_connect_refused'] = obs['new_connect'] == 'refused'
        checks['no_socket_on_port'] = obs['tcp_listen_inodes'] == [] and obs['udp_inodes'] == []
        checks['replacement_first_attempt'] = obs['replacement_first_attempt'] == 'ok' and obs.get('replacement_echo') == 'holder:rep'
        checks['udp_replacement_first_attempt'] = obs['udp_replacement_first_attempt'] is True
        checks['zl4_replacement_fenced'] = obs['contender_rc'] == 1 and obs['contender_names_owner'] and not obs['b_tags_during']
        checks['other_port_serves'] = obs['other_port_serves'] and obs['other_port_rc'] == 0
        checks['active_completed'] = obs['active'] == 'a:act'
        checks['old_exit0'] = obs['old_rc'] == 0
        checks['successor_serves'] = obs['successor_serves'] and obs['successor_rc'] == 0
        return obs, checks, pre
    finally:
        stop_u.append(1)
        for r in runs:
            r.close()


def borrow(exe, root, variant):
    """A borrowed listener handed from an old zl4 run to a real successor."""
    obs, checks, pre = {}, {}, {}
    h = holder(P)
    hin = inode_of(h)
    a = Backend('a', A_PORT)
    b = Backend('b', B_PORT)
    runs = []
    try:
        if variant == 'refused':
            ls = [('udp', UDP_BASE + i, U_PORT) for i in range(130)] + [('tcp', P, A_PORT)]
            text = conf(ls, workers=1, drain='3s', sq=128, buffers=64)
        elif variant == 'fatal':
            text = conf([('tcp', P, A_PORT)], workers=1, drain='3s')
        else:
            text = conf([('tcp', P, A_PORT)], workers=2, drain='4s')
        old = Zl4(exe, root, 'old', text, inherit=h.fileno(), notify=variant in ('refused', 'fatal'))
        runs.append(old)
        ok, last = wait_reply(P, 'a', deadline=4.0)
        obs['old_started'] = ok
        if not ok:
            obs['old_rc'] = old.wait(2)
            obs['old_errors'] = old.errors()[:4]
            obs['last'] = last
            checks['old_adopts_and_serves'] = False
            return obs, checks, pre
        obs['listen_inodes_is_holder'] = listen_inodes(P) == [hin]
        obs['old_refs'] = len(fds_on(old.pid, hin) or [])
        warm = [exchange(P, f'w{i}') for i in range(8)]
        obs['warm_exact'] = all(r == f'a:w{i}' for i, r in enumerate(warm))
        act = Active(P) if variant == 'active' else None
        if act:
            time.sleep(0.05)
        if variant == 'refused':
            old.sup.switch('refuse_window', window_ms=150)
        elif variant == 'fatal':
            old.sup.switch('refuse_all')
        t0 = time.monotonic()
        old.term()
        if variant == 'fatal':
            # Until an enter has been refused the worker may still be inside
            # one that was let through, where its armed accept takes clients
            # that then die with the run.
            end = time.monotonic() + 2
            while not old.sup.counts['refused'] and time.monotonic() < end:
                time.sleep(0.0005)
        queued = [Pending(P, f'q{i}') for i in range(QUEUED)]
        if variant == 'fatal':
            obs['fatal_logged'] = old.wait_log(re.compile(r'ring unusable'), timeout=3.0)
        else:
            obs['receipt'] = old.wait_log(RECEIPT, count=1 if variant == 'refused' else 2, timeout=3.0)
        # Clients that arrive once the old run has withdrawn (or, fatal, once
        # its ring is unusable): nothing of the old run may take them, so only
        # the successor can answer them, from the holder's backlog.
        late = [Pending(P, f'late{i}') for i in range(LATE)]
        obs['alive_at_receipt'] = old.alive()
        obs['old_refs_at_receipt'] = fds_on(old.pid, hin) if old.alive() else 'exited'
        obs['holder_accepting_mid'] = accepting(h)
        if act:
            obs['active'] = act.finish()
        obs['old_rc'] = old.wait(6)
        obs['old_exit_ms'] = round((old.t_exit - t0) * 1000, 1) if old.t_exit else None
        if old.sup is not None:
            obs['supervisor'] = dict(old.sup.counts)
            obs['sq_exhausted_after_drain'] = bool(re.search(r'draining[\s\S]*submission queue exhausted', old.log()))
        obs['old_errors'] = old.errors()[:6]
        obs['holder_accepting_after_old'] = accepting(h)
        obs['listen_inodes_after_old'] = listen_inodes(P) == [hin]
        succ = Zl4(exe, root, 'successor', conf([('tcp', P, B_PORT)], workers=2), inherit=h.fileno())
        runs.append(succ)
        replies = [q.reply(4.0) for q in queued]
        obs['queued'] = replies
        served_a = sum(r == f'a:{q.tag}' for q, r in zip(queued, replies))
        served_b = sum(r == f'b:{q.tag}' for q, r in zip(queued, replies))
        obs['queued_by_old'], obs['queued_by_successor'] = served_a, served_b
        late_replies = [q.reply(4.0) for q in late]
        obs['late'] = late_replies
        obs['late_by_successor'] = sum(r == f'b:{q.tag}' for q, r in zip(late, late_replies))
        obs['successor_fresh'], _ = wait_reply(P, 'b', deadline=2.0, prefix='fresh')
        obs['successor_refs'] = len(fds_on(succ.pid, hin) or [])
        obs['successor_rc'] = succ.stop()
        obs['holder_accepting_end'] = accepting(h)
        obs['holder_self_echo'] = self_echo(h, P, 'end')
        checks['old_adopts_and_serves'] = obs['listen_inodes_is_holder'] and obs['old_refs'] >= 1 and obs['warm_exact']
        if variant == 'fatal':
            checks['fatal_stop_named'] = obs['fatal_logged'] and isinstance(obs['old_rc'], int) and obs['old_rc'] != 0
            checks['fatal_borrowed_explicit'] = any('borrowed' in e for e in obs['old_errors'])
        else:
            checks['withdrawal_receipt'] = obs['receipt']
            checks['old_exit0'] = obs['old_rc'] == 0
        if variant == 'active':
            checks['released_before_exit'] = obs['alive_at_receipt'] and obs['old_refs_at_receipt'] == []
            checks['active_completed'] = obs['active'] == 'a:act'
        checks['holder_still_listening'] = (obs['holder_accepting_mid'] == 1 and obs['holder_accepting_after_old'] == 1
                                            and obs['listen_inodes_after_old'])
        checks['queued_all_served'] = served_a + served_b == QUEUED
        checks['late_served_by_successor'] = obs['late_by_successor'] == LATE
        checks['successor_serves'] = obs['successor_fresh'] and obs['successor_refs'] >= 1 and obs['successor_rc'] == 0
        checks['holder_listening_at_end'] = obs['holder_accepting_end'] == 1 and obs['holder_self_echo'] == 'holder:end'
        if variant == 'refused':
            pre['cancel_refused'] = obs['supervisor']['refused'] > 0 and obs['sq_exhausted_after_drain']
        return obs, checks, pre
    finally:
        for r in runs:
            r.close()
        h.close()


def borrow_failed_start(exe, root, variant):
    obs, checks, pre = {}, {}, {}
    proto = 'udp' if variant == 'udp' else 'tcp'
    if proto == 'udp':
        h = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        h.bind((L4, P))
    else:
        h = holder(P)
    hin = inode_of(h)
    a = Backend('a', A_PORT)
    b = Backend('b', B_PORT)
    runs = []
    try:
        incumbent = None
        if variant == 'claimed':
            incumbent = Zl4(exe, root, 'incumbent', conf([('tcp', P, A_PORT)], workers=2), inherit=h.fileno())
            runs.append(incumbent)
            pre['incumbent_serves'], _ = wait_reply(P, 'a')
        if variant == 'late':
            # 32768 x 64 KiB buffer arena per worker against a 1 GiB address
            # space: the worker's own initialization fails, after the listener
            # rows were prepared.
            text = conf([('tcp', P, B_PORT)], workers=2, buffers=32768, buffer_size=65536)
            cand = Zl4(exe, root, 'candidate', text, inherit=h.fileno(), rlimit_as=1 << 30)
        elif variant == 'mismatch':
            cand = Zl4(exe, root, 'candidate', conf([('tcp', P2, B_PORT)], workers=1), inherit=h.fileno())
        elif variant == 'udp':
            cand = Zl4(exe, root, 'candidate', conf([('udp', P, B_PORT)], workers=1), inherit=h.fileno())
        else:
            cand = Zl4(exe, root, 'candidate', conf([('tcp', P, B_PORT)], workers=2), inherit=h.fileno())
        runs.append(cand)
        traffic = []
        if incumbent:
            end = time.monotonic() + 1.0
            k = 0
            while time.monotonic() < end and (cand.alive() or k < 8):
                traffic.append((f't{k}', exchange(P, f't{k}', timeout=1.0)))
                k += 1
        obs['candidate_rc'] = cand.wait(5)
        errs = cand.errors()
        obs['candidate_errors'] = errs[:6]
        obs['candidate_log_tail'] = cand.log().splitlines()[-6:]
        obs['b_tags'] = list(b.tags)
        if proto == 'tcp':
            obs['holder_accepting'] = accepting(h)
            obs['listen_inodes_is_holder'] = listen_inodes(P) == [hin]
            obs['p2_listeners'] = listen_inodes(P2)
        else:
            c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            c.sendto(b'still', (L4, P))
            h.settimeout(1)
            try:
                obs['holder_udp_receives'] = h.recvfrom(64)[0] == b'still'
            except OSError:
                obs['holder_udp_receives'] = False
            c.close()
        text = '\n'.join(errs).lower()
        if variant == 'claimed':
            obs['traffic_exact'] = all(r == f'a:{t}' for t, r in traffic)
            obs['traffic_n'] = len(traffic)
            obs['incumbent_after'], _ = wait_reply(P, 'a', prefix='after')
            obs['incumbent_rc'] = incumbent.stop()
            checks['refused_by_claim'] = obs['candidate_rc'] == 1 and f'pid {incumbent.pid}' in '\n'.join(errs)
            checks['incumbent_unharmed'] = obs['traffic_exact'] and obs['incumbent_after'] and obs['incumbent_rc'] == 0
        elif variant == 'late':
            pre['failed_in_worker_start'] = 'worker' in text and 'claim' not in text
            checks['failed_explicitly'] = obs['candidate_rc'] == 1
        elif variant == 'mismatch':
            checks['refused_explicitly'] = obs['candidate_rc'] == 2 and 'inherited' in text
            checks['bound_nothing_else'] = obs['p2_listeners'] == []
        else:
            checks['refused_explicitly'] = obs['candidate_rc'] == 2 and 'inherited' in text and 'udp' in text
            checks['holder_udp_unharmed'] = obs['holder_udp_receives']
        checks['candidate_backend_untouched'] = not obs['b_tags']
        if proto == 'tcp':
            checks['holder_still_listening'] = obs['holder_accepting'] == 1 and obs['listen_inodes_is_holder']
            queued = Pending(P, 'q0')
            succ = Zl4(exe, root, 'successor', conf([('tcp', P, B_PORT)], workers=2), inherit=h.fileno())
            runs.append(succ)
            obs['queued_after_failure'] = queued.reply(4.0)
            obs['successor_rc'] = succ.stop()
            checks['successor_serves_queued'] = obs['queued_after_failure'] == 'b:q0' and obs['successor_rc'] == 0
        return obs, checks, pre
    finally:
        for r in runs:
            r.close()
        h.close()


def borrow_coverage(exe, root, addr='::', only=False, protocol=socket.IPPROTO_TCP, deny=None):
    """Queue requests before launch, including on a valid first listener.
    Even a brief partial start must not take either from the holder.
    """
    obs, checks, pre = {}, {}, {}
    reason = deny
    if addr == '::' and only:
        reason = 'IPV6_V6ONLY'
    if protocol != socket.IPPROTO_TCP:
        reason = 'SO_PROTOCOL'
    with holder(P2) as sibling, socket.socket(socket.AF_INET6, socket.SOCK_STREAM, protocol) as h:
        sibling.settimeout(1)
        h.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, only)
        h.bind((addr, P))
        h.listen(8)
        h.settimeout(1)

        def options():
            return dict(accepting=accepting(h), inode=inode_of(h),
                        protocol=h.getsockopt(socket.SOL_SOCKET, socket.SO_PROTOCOL),
                        v6only=h.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY),
                        nodelay=h.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY))

        obs['before'] = options()
        pre['configured_holder'] = (obs['before']['v6only'] == only and obs['before']['nodelay'] == 0
                                    and obs['before']['protocol'] == protocol)
        if only:
            obs['v4_before'] = exchange(P, 'probe')
            pre['ipv6_only'] = obs['v4_before'] == 'refused'
        backend = Backend('candidate', B_PORT)
        text = conf([('tcp', P2, B_PORT)], workers=1)
        text += f'listen tcp [{addr}]:{P} {{\n  nodelay off\n  server {L4}:{B_PORT}\n}}\n'
        with (socket.create_connection(('::1', P), timeout=1) as queued,
              socket.create_connection((L4, P2), timeout=1) as other):
            for client, tag in ((queued, b'queued\n'), (other, b'other\n')):
                client.sendall(tag)
                client.shutdown(socket.SHUT_WR)
            run = Zl4(exe, root, 'candidate', text, inherit=(sibling.fileno(), h.fileno()),
                      deny=(4, deny) if deny else None)
            try:
                if reason:
                    obs['exit'] = run.wait(2)
                    obs['errors'] = run.errors()
                    if deny:
                        pre['fault_verified'] = f'launcher: denied {deny} on fd 4: EPERM' in run.log()
                    checks['named_refusal'] = obs['exit'] == 2 and reason in '\n'.join(obs['errors'])
                    if deny == SETFD:
                        named = [e for e in obs['errors'] if reason in e]
                        checks['names_descriptor_and_errno'] = (len(named) == 1 and 'descriptor 4 ' in named[0]
                                                                and 'PERM (errno 1)' in named[0])
                    if obs['exit'] is not None:
                        for listener in (sibling, h):
                            with listener.accept()[0] as peer:
                                peer.sendall(f'holder:{read_line(peer, 1)}\n'.encode())
                    obs['other'] = read_line(other, 2)
                    checks['sibling_queue_intact'] = obs['other'] == 'holder:other'
                    obs['queued'] = read_line(queued, 2)
                    checks['holder_served_queue'] = obs['queued'] == 'holder:queued'
                else:
                    obs['other'] = read_line(other, 3)
                    checks['served_sibling'] = obs['other'] == 'candidate:other'
                    obs['queued'] = read_line(queued, 3)
                    checks['served_ipv6'] = obs['queued'] == 'candidate:queued'
                    if not only:
                        obs['v4'] = exchange(P, 'v4')
                        checks['served_ipv4'] = obs['v4'] == 'candidate:v4'
                    obs['exit'] = run.stop()
                    checks['clean_stop'] = obs['exit'] == 0
                obs['tags'] = list(backend.tags)
                expected = ['other', 'queued'] if only else ['other', 'queued', 'v4']
                checks['exact_recipient'] = sorted(obs['tags']) == ([] if reason else expected)
                obs['after'] = options()
                checks['intact'] = obs['before'] == obs['after'] and obs['after']['accepting'] == 1
                return obs, checks, pre
            finally:
                run.close()


CASES = {
    'borrow_mptcp': lambda e, r: borrow_coverage(e, r, protocol=socket.IPPROTO_MPTCP),
    'borrow_v6only': lambda e, r: borrow_coverage(e, r, only=True),
    'borrow_dual': borrow_coverage,
    'borrow_v6_bound': lambda e, r: borrow_coverage(e, r, '::1', True),
    'inherit_control': case_inherit_control,
    'own_stray': case_own_stray,
    'own_withdraw': case_own_withdraw,
    'borrow_idle': lambda e, r: borrow(e, r, 'idle'),
    'borrow_active': lambda e, r: borrow(e, r, 'active'),
    'borrow_refused': lambda e, r: borrow(e, r, 'refused'),
    'borrow_fatal': lambda e, r: borrow(e, r, 'fatal'),
    'borrow_claimed': lambda e, r: borrow_failed_start(e, r, 'claimed'),
    'borrow_late_failure': lambda e, r: borrow_failed_start(e, r, 'late'),
    'borrow_mismatch': lambda e, r: borrow_failed_start(e, r, 'mismatch'),
    'borrow_udp': lambda e, r: borrow_failed_start(e, r, 'udp'),
    **{f'borrow_unreadable_{name.lower()}': lambda e, r, n=name: borrow_coverage(e, r, deny=n)
       for name in OPTIONS},
    'borrow_cloexec_refused': lambda e, r: borrow_coverage(e, r, deny=SETFD),
}


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def identity(exe):
    return dict(
        kernel=os.uname().release,
        machine=platform.machine(),
        boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
        binary_sha256=sha(exe),
        driver_sha256=sha(__file__),
        netns=os.readlink('/proc/self/ns/net'),
        uid=os.getuid(),
    )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--bin')
    ap.add_argument('--case')
    ap.add_argument('--label', default='')
    ap.add_argument('--root')
    ap.add_argument('--list', action='store_true')
    ap.add_argument('--summary', action='store_true')
    args = ap.parse_args()
    if args.list:
        print('\n'.join(CASES))
        return 0
    if args.summary:
        row = json.loads(sys.stdin.read())
        bad = [k for k, v in row.get('checks', {}).items() if v is not True]
        badp = [k for k, v in row.get('preconditions', {}).items() if v is not True]
        print(f"{row.get('case'):22} {row.get('verdict'):5} {' '.join(bad)}{' precondition:' + ','.join(badp) if badp else ''}{' ' + row.get('error', '') if row.get('error') else ''}")
        return 0
    if os.getuid() == 0 or socket.if_nameindex() != [(1, 'lo')]:
        raise SystemExit('nonroot in a private loopback-only namespace required')
    exe = os.path.realpath(args.bin)
    root = Path(args.root)
    root.mkdir(parents=True)
    row = dict(case=args.case, label=args.label, identity=identity(exe))
    t0 = time.monotonic()
    try:
        obs, checks, pre = CASES[args.case](exe, root)
        row.update(observed=obs, checks=checks, preconditions=pre)
        if not all(v is True for v in pre.values()):
            row['verdict'] = 'error'
            row['error'] = 'precondition failed'
        elif checks and all(v is True for v in checks.values()):
            row['verdict'] = 'pass'
        else:
            row['verdict'] = 'fail'
    except Exception as e:  # noqa: BLE001 - a driver error is an error row
        import traceback
        row.update(verdict='error', error=f'{type(e).__name__}: {e}', trace=traceback.format_exc()[-1500:])
    row['seconds'] = round(time.monotonic() - t0, 2)
    print(json.dumps(row, default=str))
    return 0 if row['verdict'] == 'pass' else 1


if __name__ == '__main__':
    sys.exit(main())
