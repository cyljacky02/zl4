#!/usr/bin/env python3
"""Process / Wire delivery gate for UDP datagrams and reply identity (#186).

Runs the real binary, unprivileged, in fresh network namespaces built here,
and judges it only by what independent peers observe: exact bytes and length,
the socket a datagram reached, the source address, port and scope it came
from, duplicates and frames nobody expected. The proxy's counters are a
second witness. They can make a result contradictory; they can never excuse a
datagram that did not arrive.

Run it inside a trusted, disposable Linux guest, as root in a private network
namespace, from a directory you own:

    sudo -n timeout 900 unshare -n python3 -IB udp_reply_identity.py \
        --binary ./zl4 --out run.jsonl [--expect-sha256 HEX] \
        [--expect-kernel RELEASE] [--expect-boot-id ID] [--phases wire,refusal,pressure]

or through udp_reply_identity.sh, which adds the namespace and the watchdog.
The driver keeps root inside the namespaces it builds (veth links, routes,
qdiscs); the proxy is the part that runs unprivileged.

Nothing outside the namespaces this process creates is changed. Every
namespace is anonymous: it is held by a descriptor and disappears with the
process. The proxy runs as $SUDO_UID:$SUDO_GID with no supplementary groups.

Exit status: 0 every check passed; 1 a check failed (the product is wrong);
2 a precondition, identity or harness check failed, or the usage was wrong
(the run proves nothing). A phase that was not run is not a pass: the
summary names it, and the status is then 2.
UDP promises no order, so no check here infers or requires one.
"""
import argparse
import hashlib
import ipaddress
import json
import os
import re
import select
import signal
import socket
import struct
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path

PASS, FAIL, INVALID = 0, 1, 2
MAGIC = b'Z186'
IPV4_MAX, IPV6_MAX = 65507, 65527
# What the documented contracts allow a listener's limits to be (README "UDP"
# at main; #164's "Merge Danger"): requests lose at most 112 bytes of
# `buffer_size` to the receive header, replies none.
REQUEST_HEADROOM_MAX = 112
BUFFER_SIZE = 4096


class Invalid(Exception):
    """The run cannot judge the product: a precondition or the harness failed."""


class Watchdog(Exception):
    pass


def run(cmd, check=True):
    p = sp.run(cmd, shell=True, capture_output=True, text=True)
    if check and p.returncode:
        raise Invalid('command failed: %s: %s' % (cmd, p.stderr.strip()))
    return p.stdout


# ---------------------------------------------------------------------------
# results
# ---------------------------------------------------------------------------

class Ledger:
    def __init__(self, out):
        self.out = open(out, 'a', buffering=1)
        self.failed = 0
        self.invalid = 0
        self.passed = 0
        self.phase = None

    def write(self, rec):
        self.out.write(json.dumps(rec, sort_keys=True, default=str) + '\n')

    def check(self, case, name, ok, **detail):
        rec = dict(kind='check', phase=self.phase, case=case, check=name, ok=bool(ok), **detail)
        self.write(rec)
        if ok:
            self.passed += 1
        else:
            self.failed += 1
            print('FAIL %s %s %s %s' % (self.phase, case, name, json.dumps(detail, default=str)[:400]), flush=True)
        return ok

    def pre(self, case, name, ok, **detail):
        """A precondition: false makes the whole run invalid, not failed."""
        self.write(dict(kind='precondition', phase=self.phase, case=case, check=name, ok=bool(ok), **detail))
        if not ok:
            self.invalid += 1
            print('INVALID %s %s %s %s' % (self.phase, case, name, json.dumps(detail, default=str)[:400]), flush=True)
        return ok

    def info(self, case, name, **detail):
        self.write(dict(kind='observation', phase=self.phase, case=case, check=name, **detail))


# ---------------------------------------------------------------------------
# namespaces
# ---------------------------------------------------------------------------

class Lab:
    """Anonymous network namespaces, each held by a descriptor."""

    def __init__(self):
        self.home = os.open('/proc/self/ns/net', os.O_RDONLY)
        self.fds = {}

    def add(self, name):
        os.setns(self.home, os.CLONE_NEWNET)
        os.unshare(os.CLONE_NEWNET)
        self.fds[name] = os.open('/proc/self/ns/net', os.O_RDONLY)
        os.setns(self.home, os.CLONE_NEWNET)
        self.sh(name, 'ip link set lo up')

    def enter(self, name):
        os.setns(self.fds[name], os.CLONE_NEWNET)

    def sh(self, name, cmd, check=True):
        self.enter(name)
        return run(cmd, check)

    def sysctl(self, name, key, value):
        self.enter(name)
        path = Path('/proc/sys') / key.replace('.', '/')
        path.write_text(str(value))
        got = path.read_text().strip()
        if got != str(value):
            raise Invalid('sysctl %s in %s reads %s, not %s' % (key, name, got, value))

    def veth(self, a, dev_a, b, dev_b):
        self.enter(a)
        run('ip link add %s type veth peer name %s' % (dev_a, dev_b))
        run('ip link set %s netns /proc/%d/fd/%d' % (dev_b, os.getpid(), self.fds[b]))

    def addr(self, name, dev, *cidrs):
        for c in cidrs:
            if ':' in c:
                self.sh(name, 'ip -6 addr add %s dev %s nodad' % (c, dev))
            else:
                self.sh(name, 'ip addr add %s brd + dev %s' % (c, dev))
        self.sh(name, 'ip link set %s up' % dev)

    def ifindex(self, name, dev):
        self.enter(name)
        return socket.if_nametoindex(dev)

    def udp(self, name, family, bind, freebind=False):
        self.enter(name)
        s = socket.socket(family, socket.SOCK_DGRAM)
        if freebind:
            # An AnyIP address is local by route, not by interface: IPv6
            # will not bind it without this.
            s.setsockopt(socket.SOL_IP, 15, 1)  # IP_FREEBIND
        s.bind(bind)
        s.setblocking(False)
        return s

    def close(self):
        os.setns(self.home, os.CLONE_NEWNET)
        for fd in self.fds.values():
            os.close(fd)
        self.fds.clear()


def neutral_sysctls(lab, name, devs=()):
    """Routing prerequisites, inside one namespace only: loose source
    validation so the asymmetric path is legal, and no duplicate address
    detection so addresses are usable at once."""
    for k in ('all', 'default') + tuple(devs):
        lab.sysctl(name, 'net.ipv4.conf.%s.rp_filter' % k, 0)
    for k in ('all', 'default') + tuple(devs):
        lab.sysctl(name, 'net.ipv6.conf.%s.accept_dad' % k, 0)


# ---------------------------------------------------------------------------
# observation
# ---------------------------------------------------------------------------

def norm(src):
    """A received address as (ip, port, scope): scope is 0 unless link-local."""
    ip = ipaddress.ip_address(src[0].split('%')[0])
    scope = src[3] if len(src) > 3 and ip.version == 6 and ip.is_link_local else 0
    return (str(ip), src[1], scope)


class Event:
    __slots__ = ('who', 'data', 'src', 't')

    def __init__(self, who, data, src, t):
        self.who, self.data, self.src, self.t = who, data, src, t

    def brief(self):
        return dict(at=self.who, len=len(self.data), src=norm(self.src), head=self.data[:16].hex())


class Observer:
    """Every socket a peer owns. Every datagram that reaches any of them must
    be claimed by exactly one expectation, or it is foreign or a duplicate."""

    def __init__(self):
        self.by_sock = {}
        self.by_name = {}
        self.pending = []

    def add(self, name, s):
        self.by_sock[s] = name
        self.by_name[name] = s
        return s

    def sock(self, name):
        return self.by_name[name]

    def pump(self, timeout):
        ready = select.select(list(self.by_sock), [], [], max(0.0, timeout))[0]
        for s in ready:
            while True:
                try:
                    data, src = s.recvfrom(70000)
                except BlockingIOError:
                    break
                except ConnectionRefusedError:
                    continue
                self.pending.append(Event(self.by_sock[s], data, src, time.monotonic()))

    def take(self, pred, timeout):
        deadline = time.monotonic() + timeout
        while True:
            for i, e in enumerate(self.pending):
                if pred(e):
                    return self.pending.pop(i)
            left = deadline - time.monotonic()
            if left <= 0:
                return None
            self.pump(min(left, 0.05))

    def drain(self, quiet):
        end = time.monotonic() + quiet
        while time.monotonic() < end:
            self.pump(end - time.monotonic())
        out, self.pending = self.pending, []
        return out

    def close(self):
        for s in self.by_sock:
            s.close()
        self.by_sock.clear()
        self.by_name.clear()


def udp_socket_drops():
    """Datagrams the kernel dropped at any UDP socket of the current namespace."""
    total = 0
    for name in ('udp', 'udp6'):
        lines = Path('/proc/thread-self/net/' + name).read_text().splitlines()[1:]
        total += sum(int(l.split()[-1]) for l in lines if l.strip())
    return total


def send_all(s, data, addr):
    while True:
        try:
            return s.sendto(data, addr)
        except BlockingIOError:
            select.select([], [s], [], 1.0)


def tagged(n, size, salt=b''):
    """`size` bytes that carry a unique tag when there is room for one."""
    if size < 12:
        return os.urandom(size)
    head = MAGIC + struct.pack('!Q', n)
    body = hashlib.shake_256(head + salt).digest(size - 12) if size > 12 else b''
    return head + body


def tag_of(data):
    if len(data) >= 12 and data[:4] == MAGIC:
        return struct.unpack('!Q', data[4:12])[0]
    return None


# ---------------------------------------------------------------------------
# the proxy process
# ---------------------------------------------------------------------------

class Proxy:
    def __init__(self, lab, ns, binary, workdir, config, uid, gid, stats, workers):
        self.lab, self.ns, self.stats, self.workers = lab, ns, stats, workers
        self.dir = Path(tempfile.mkdtemp(prefix='proxy-', dir=workdir))
        os.chown(self.dir, uid, gid)
        self.cfg = self.dir / 'zl4.conf'
        self.cfg.write_text(config)
        os.chown(self.cfg, uid, gid)
        self.logpath = self.dir / 'zl4.log'
        lab.enter(ns)
        with self.logpath.open('w') as log:
            self.p = sp.Popen([str(binary), '-c', str(self.cfg)], stdout=log, stderr=log,
                              user=uid, group=gid, extra_groups=[], cwd=self.dir,
                              start_new_session=True)

    def log(self):
        return self.logpath.read_text(errors='replace')

    def wait_ready(self, timeout=5):
        want = '%d/%d workers running' % (self.workers, self.workers)
        deadline = time.monotonic() + timeout
        while want not in self.log():
            if self.p.poll() is not None or time.monotonic() > deadline:
                return False
            time.sleep(0.01)
        return True

    def metrics(self):
        if self.stats is None:
            return {}
        self.lab.enter(self.ns)
        with socket.create_connection(('127.0.0.1', self.stats), 2) as c:
            c.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
            body = c.makefile('rb').read()
        return {k.decode(): int(v) for k, v in re.findall(rb'^zl4_(\S+) (-?\d+)$', body, re.M)}

    def stop(self, timeout=5):
        if self.p.poll() is None:
            self.p.send_signal(signal.SIGTERM)
        try:
            return self.p.wait(timeout)
        except sp.TimeoutExpired:
            os.killpg(self.p.pid, signal.SIGKILL)
            self.p.wait()
            return 'killed'

    def limits(self):
        """Each UDP listener's declared limits, in configuration order."""
        out, current = {}, None
        for line in self.log().splitlines():
            m = re.search(r'listen udp (\S+)', line)
            if m:
                current = m.group(1)
                continue
            m = re.search(r'relayed whole up to (\d+) bytes from clients and (\d+) from servers', line)
            if m and current:
                out[current] = (int(m.group(1)), int(m.group(2)))
        return out


def delta(before, after, keys):
    return {k: after.get(k, 0) - before.get(k, 0) for k in keys}


ERROR_COUNTERS = ('io_errors', 'sq_full', 'cq_overflow')


# ---------------------------------------------------------------------------
# phase: wire (identity, sizes, sibling, group observation)
# ---------------------------------------------------------------------------

H_A4P, H_A4V, H_B4, H_ANY4 = '10.9.0.1', '10.9.0.100', '10.8.0.1', '10.99.0.7'
H_A6P, H_A6V, H_B6, H_ANY6 = 'fd00:9::1', 'fd00:9::100', 'fd00:8::1', 'fd00:99::7'
H_LL, R_LL = 'fe80::1', 'fe80::fe'
C4, C4_SIB, C6 = '10.7.0.2', '10.7.0.3', 'fd00:7::2'
S4, S6 = '10.6.0.2', 'fd00:6::2'
# Explicit client ports, outside every automatic range used here.
CPORT = 20000


def wire_topology(lab):
    """C (clients) -- R (router) == H (proxy host) -- S (servers).

    H has a primary and a secondary address on net A (the second is a VIP),
    an address on net B whose return route leaves through net A (asymmetric),
    an AnyIP prefix routed to it, and a fixed link-local address on net A
    that R, an on-link neighbour, can reach with a scope."""
    for n in ('H', 'R', 'C', 'S'):
        lab.add(n)
    lab.veth('H', 'ha', 'R', 'ra')
    lab.veth('H', 'hb', 'R', 'rb')
    lab.veth('R', 'rc', 'C', 'c0')
    lab.veth('H', 'hs', 'S', 's0')
    neutral_sysctls(lab, 'H', ('ha', 'hb', 'hs'))
    neutral_sysctls(lab, 'R', ('ra', 'rb', 'rc'))
    neutral_sysctls(lab, 'C', ('c0',))
    neutral_sysctls(lab, 'S', ('s0',))
    lab.sysctl('R', 'net.ipv4.ip_forward', 1)
    lab.sysctl('R', 'net.ipv6.conf.all.forwarding', 1)
    lab.addr('H', 'ha', H_A4P + '/24', H_A4V + '/24', H_A6P + '/64', H_A6V + '/64', H_LL + '/64')
    lab.addr('H', 'hb', H_B4 + '/24', H_B6 + '/64')
    lab.addr('H', 'hs', '10.6.0.1/24', 'fd00:6::1/64')
    lab.addr('R', 'ra', '10.9.0.254/24', 'fd00:9::254/64', R_LL + '/64')
    lab.addr('R', 'rb', '10.8.0.254/24', 'fd00:8::254/64')
    lab.addr('R', 'rc', '10.7.0.254/24', 'fd00:7::254/64')
    lab.addr('C', 'c0', C4 + '/24', C4_SIB + '/24', C6 + '/64')
    lab.addr('S', 's0', S4 + '/24', S6 + '/64')
    lab.sh('C', 'ip route add default via 10.7.0.254')
    lab.sh('C', 'ip -6 route add default via fd00:7::254')
    lab.sh('H', 'ip route add 10.7.0.0/24 via 10.9.0.254 dev ha')
    lab.sh('H', 'ip -6 route add fd00:7::/64 via fd00:9::254 dev ha')
    lab.sh('H', 'ip route add local 10.99.0.0/24 dev lo')
    lab.sh('H', 'ip -6 route add local fd00:99::/64 dev lo')
    lab.sh('R', 'ip route add 10.99.0.0/24 via %s' % H_A4P)
    lab.sh('R', 'ip -6 route add fd00:99::/64 via %s' % H_A6P)
    for _ in range(100):
        if 'tentative' not in ''.join(lab.sh(n, 'ip -6 addr') for n in ('H', 'R', 'C', 'S')):
            break
        time.sleep(0.05)
    lab.ifs = dict(ha=lab.ifindex('H', 'ha'), ra=lab.ifindex('R', 'ra'))


class Listener:
    def __init__(self, key, listen, port, backend_family, family_note):
        self.key, self.listen, self.port = key, listen, port
        self.bfam = backend_family
        self.note = family_note
        self.bport = 9000 + port % 1000

    def backend_addr(self):
        return (S4, self.bport) if self.bfam == socket.AF_INET else (S6, self.bport)

    def config(self):
        b = self.backend_addr()
        server = '%s:%d' % b if self.bfam == socket.AF_INET else '[%s]:%d' % b
        return 'listen udp %s:%d {\n idle_timeout 60s\n server %s\n}\n' % (self.listen, self.port, server)


def wire_listeners(ll_ifindex):
    return [
        Listener('W4', '0.0.0.0', 7001, socket.AF_INET, 'wildcard IPv4'),
        Listener('W6', '[::]', 7002, socket.AF_INET6, 'wildcard IPv6, dual-stack'),
        Listener('WM', '[::ffff:0.0.0.0]', 7003, socket.AF_INET, 'wildcard, IPv4-mapped'),
        Listener('B4', H_A4V, 7004, socket.AF_INET, 'bound IPv4 secondary'),
        Listener('B6', '[%s]' % H_A6V, 7005, socket.AF_INET6, 'bound IPv6 secondary'),
        Listener('BM', '[::ffff:%s]' % H_A4V, 7006, socket.AF_INET, 'bound IPv4-mapped'),
        Listener('BS', '[%s%%%d]' % (H_LL, ll_ifindex), 7007, socket.AF_INET6, 'bound link-local, scoped'),
        Listener('SIB', H_A4P, 7008, socket.AF_INET, 'bound sibling on the primary'),
    ]


class Wire:
    """Shared state for the wire phase: peers, proxy and the exchange rules."""

    def __init__(self, g, lab, proxy, listeners, obs):
        self.g, self.lab, self.proxy, self.obs = g, lab, proxy, obs
        self.L = {l.key: l for l in listeners}
        self.n = 0
        self.claimed = []

    def next_tag(self):
        self.n += 1
        return self.n

    def client(self, ns, family, ip, port=0, scope=0, connect=None):
        name = 'client:%s:%s:%d:%d' % (ns, ip, port, self.next_tag())
        addr = (ip, port) if family == socket.AF_INET else (ip, port, 0, scope)
        s = self.lab.udp(ns, family, addr)
        if connect:
            s.connect(connect)
        return self.obs.add(name, s), name

    def dest(self, family, ip, port, scope=0):
        return (ip, port) if family == socket.AF_INET else (ip, port, 0, scope)

    def exchange(self, case, csock, cname, dst, lkey, req, rep, want_src, connected=False):
        """One request and one reply, in lockstep, judged at both peers."""
        g = self.g
        bname = 'backend:' + lkey
        if connected:
            csock.send(req)
        else:
            csock.sendto(req, dst)
        ev = self.obs.take(lambda e: e.who.startswith('backend:'), 1.0)
        if ev is None:
            g.check(case, 'request.delivered', False, size=len(req))
            return None
        self.claimed.append(ev)
        ok = g.check(case, 'request.exact', ev.who == bname and ev.data == req,
                     want_at=bname, at=ev.who, sent=len(req), got=len(ev.data),
                     prefix=len(ev.data) < len(req) and req.startswith(ev.data))
        if not ok:
            return None
        upstream = ev.src
        self.obs.sock(bname).sendto(rep, upstream)
        ev2 = self.obs.take(lambda e: e.who.startswith('client:'), 1.0)
        if ev2 is None:
            g.check(case, 'reply.delivered', False, size=len(rep), want_src=want_src)
            return upstream
        self.claimed.append(ev2)
        got_src = norm(ev2.src)
        g.check(case, 'reply.exact', ev2.who == cname and ev2.data == rep and got_src == want_src,
                want_at=cname, at=ev2.who, sent=len(rep), got=len(ev2.data),
                prefix=len(ev2.data) < len(rep) and rep.startswith(ev2.data),
                want_src=want_src, src=got_src)
        return upstream

    def nothing_arrives(self, case, name, where, quiet=0.35):
        ev = self.obs.take(lambda e: e.who.startswith(where), quiet)
        if ev is not None:
            self.claimed.append(ev)
        return self.g.check(case, name, ev is None, arrived=None if ev is None else ev.brief())

    def settle(self, case, quiet=0.25):
        """Anything still arriving is a duplicate or a foreign frame."""
        extra = self.obs.drain(quiet)
        rows = []
        for e in extra:
            dup = any(c.data == e.data and c.who == e.who for c in self.claimed)
            rows.append(dict(e.brief(), duplicate=dup))
        self.claimed = []
        return self.g.check(case, 'no-duplicate-or-foreign', not rows, extra=rows)


def ll_src(ip, port, scope):
    return (ip, port, scope)


def wire_phase(g, args, lab, workdir, uid, gid):
    wire_topology(lab)
    ha, ra = lab.ifs['ha'], lab.ifs['ra']
    listeners = wire_listeners(ha)
    # Routing prerequisites, proved with plain sockets before the proxy runs:
    # a socket bound to each reached address answers from it on every path.
    obs = Observer()
    controls = [
        ('C', socket.AF_INET, C4, H_A4P, 0, 0), ('C', socket.AF_INET, C4, H_A4V, 0, 0),
        ('C', socket.AF_INET, C4, H_B4, 0, 0), ('C', socket.AF_INET, C4, H_ANY4, 0, 0),
        ('C', socket.AF_INET6, C6, H_A6P, 0, 0), ('C', socket.AF_INET6, C6, H_A6V, 0, 0),
        ('C', socket.AF_INET6, C6, H_B6, 0, 0), ('C', socket.AF_INET6, C6, H_ANY6, 0, 0),
        ('R', socket.AF_INET6, R_LL, H_LL, ra, ha),
    ]
    for ns, fam, cip, hip, cscope, hscope in controls:
        bind = (hip, 6999) if fam == socket.AF_INET else (hip, 6999, 0, hscope)
        srv = lab.udp('H', fam, bind, freebind=True)
        cli = lab.udp(ns, fam, (cip, 0) if fam == socket.AF_INET else (cip, 0, 0, cscope))
        obs.add('srv', srv)
        obs.add('cli', cli)
        dst = (hip, 6999) if fam == socket.AF_INET else (hip, 6999, 0, cscope)
        cli.sendto(b'control', dst)
        ev = obs.take(lambda e: e.who == 'srv', 1.0)
        ok = ev is not None and ev.data == b'control'
        if ok:
            srv.sendto(b'answer', ev.src)
            ev2 = obs.take(lambda e: e.who == 'cli', 1.0)
            ok = ev2 is not None and ev2.data == b'answer' and norm(ev2.src)[:2] == (hip, 6999)
        g.pre('routing', 'path-to-%s' % hip, ok, client=cip)
        obs.close()
        obs = Observer()
    if g.invalid:
        return
    g.info('routing', 'prerequisites', rp_filter=0, accept_dad=0, forwarding='router only',
           asymmetric='net B address, return via net A', anyip=['10.99.0.0/24', 'fd00:99::/64'])

    stats = 9186
    config = ('workers 2\naffinity off\nmax_conns 1024\nbuffers 256\nbuffer_size %d\n'
              'sq_entries 256\ntick 20ms\ndrain_timeout 1s\nstats 127.0.0.1:%d\nlog info\n'
              % (BUFFER_SIZE, stats)) + ''.join(l.config() for l in listeners)
    for l in listeners:
        b = lab.udp('S', l.bfam, l.backend_addr() if l.bfam == socket.AF_INET else l.backend_addr() + (0, 0))
        obs.add('backend:' + l.key, b)
    proxy = Proxy(lab, 'H', args.binary, workdir, config, uid, gid, stats, workers=2)
    try:
        if not g.pre('start', 'ready', proxy.wait_ready(), log=proxy.log()[-2000:]):
            return
        w = Wire(g, lab, proxy, listeners, obs)
        limits = proxy.limits()
        g.info('start', 'declared-limits', limits=limits)
        m0 = proxy.metrics()
        oversized_sent = wire_identity(w, ha, ra)
        oversized_sent += wire_sizes(w, limits, ha, ra)
        wire_persistent(w)
        m1 = proxy.metrics()
        d = delta(m0, m1, ('udp_oversized',) + ERROR_COUNTERS)
        g.check('counters', 'oversized-matches-wire', d['udp_oversized'] == oversized_sent,
                counted=d['udp_oversized'], dropped_on_wire=oversized_sent)
        g.check('counters', 'no-io-errors', not any(d[k] for k in ERROR_COUNTERS), delta=d)
        for ns in ('C', 'R', 'S'):
            lab.enter(ns)
            drops = udp_socket_drops()
            g.pre('observers', 'dropped-nothing-in-' + ns, drops == 0, socket_drops=drops)
        wire_groups(w, ha, ra)
    finally:
        status = proxy.stop()
        g.check('stop', 'exit-zero', status == 0, status=status, log_tail=proxy.log()[-1500:])
        obs.close()


def wire_identity(w, ha, ra):
    """Every listener kind, every way of reaching it, unconnected and connected."""
    g, L = w.g, w.L
    F4, F6 = socket.AF_INET, socket.AF_INET6
    rows = [
        # case, listener, client ns, family, client ip, client scope, reached ip, dst scope, want scope
        ('W4.primary', 'W4', 'C', F4, C4, 0, H_A4P, 0, 0),
        ('W4.secondary-vip', 'W4', 'C', F4, C4, 0, H_A4V, 0, 0),
        ('W4.other-interface', 'W4', 'C', F4, C4, 0, H_B4, 0, 0),
        ('W4.anyip', 'W4', 'C', F4, C4, 0, H_ANY4, 0, 0),
        ('W6.primary', 'W6', 'C', F6, C6, 0, H_A6P, 0, 0),
        ('W6.secondary-vip', 'W6', 'C', F6, C6, 0, H_A6V, 0, 0),
        ('W6.other-interface', 'W6', 'C', F6, C6, 0, H_B6, 0, 0),
        ('W6.anyip', 'W6', 'C', F6, C6, 0, H_ANY6, 0, 0),
        ('W6.mapped-primary', 'W6', 'C', F4, C4, 0, H_A4P, 0, 0),
        ('W6.mapped-vip', 'W6', 'C', F4, C4, 0, H_A4V, 0, 0),
        ('W6.link-local', 'W6', 'R', F6, R_LL, ra, H_LL, ra, ra),
        ('WM.primary', 'WM', 'C', F4, C4, 0, H_A4P, 0, 0),
        ('WM.secondary-vip', 'WM', 'C', F4, C4, 0, H_A4V, 0, 0),
        ('WM.other-interface', 'WM', 'C', F4, C4, 0, H_B4, 0, 0),
        ('B4.bound', 'B4', 'C', F4, C4, 0, H_A4V, 0, 0),
        ('B6.bound', 'B6', 'C', F6, C6, 0, H_A6V, 0, 0),
        ('BM.bound-mapped', 'BM', 'C', F4, C4, 0, H_A4V, 0, 0),
        ('BS.bound-link-local', 'BS', 'R', F6, R_LL, ra, H_LL, ra, ra),
        ('SIB.bound-primary', 'SIB', 'C', F4, C4_SIB, 0, H_A4P, 0, 0),
    ]
    for case, key, ns, fam, cip, cscope, hip, dscope, wscope in rows:
        port = L[key].port
        dst = w.dest(fam, hip, port, dscope)
        want = (str(ipaddress.ip_address(hip)), port, wscope)
        for mode in ('unconnected', 'connected'):
            c, cname = w.client(ns, fam, cip, 0, cscope, connect=dst if mode == 'connected' else None)
            for r in range(3):
                t = w.next_tag()
                w.exchange('%s.%s' % (case, mode), c, cname, dst, key,
                           tagged(t, 64, b'q'), tagged(t, 80, b'r'), want, connected=mode == 'connected')
            w.settle('%s.%s' % (case, mode))
    return 0


def wire_sizes(w, limits, ha, ra):
    """Empty, smallest, exact-limit and over-limit datagrams, both directions."""
    g, L = w.g, w.L
    F4, F6 = socket.AF_INET, socket.AF_INET6
    rows = [
        ('W4@vip', 'W4', 'C', F4, C4, 0, H_A4V, 0),
        ('W6@vip', 'W6', 'C', F6, C6, 0, H_A6V, 0),
        ('W6@mapped-vip', 'W6', 'C', F4, C4, 0, H_A4V, 0),
        ('W6@link-local', 'W6', 'R', F6, R_LL, ra, H_LL, ra),
        ('WM@vip', 'WM', 'C', F4, C4, 0, H_A4V, 0),
        ('B4', 'B4', 'C', F4, C4, 0, H_A4V, 0),
        ('B6', 'B6', 'C', F6, C6, 0, H_A6V, 0),
        ('BM', 'BM', 'C', F4, C4, 0, H_A4V, 0),
        ('BS', 'BS', 'R', F6, R_LL, ra, H_LL, ra),
    ]
    dropped = 0
    for case, key, ns, fam, cip, cscope, hip, scope in rows:
        l = L[key]
        declared = None
        for name, lim in limits.items():
            if name.endswith(':%d' % l.port):
                declared = lim
        if not g.pre(case, 'limits-declared', declared is not None, listener=l.listen):
            continue
        up, down = declared
        g.check(case, 'limits-within-contract',
                BUFFER_SIZE - REQUEST_HEADROOM_MAX <= up <= BUFFER_SIZE and down == BUFFER_SIZE,
                request_limit=up, reply_limit=down, buffer_size=BUFFER_SIZE)
        dst = w.dest(fam, hip, l.port, scope)
        want = (str(ipaddress.ip_address(hip)), l.port, scope if ipaddress.ip_address(hip).is_link_local else 0)
        c, cname = w.client(ns, fam, cip, 0, cscope)
        ipmax = IPV4_MAX if fam == F4 else IPV6_MAX
        for size in (0, 1, 12, up - 1, up):
            t = w.next_tag()
            w.exchange('%s.request-%d' % (case, size), c, cname, dst, key,
                       tagged(t, size, b'q'), tagged(t, 24, b'r'), want)
        for size in (0, 1, 12, down - 1, down):
            t = w.next_tag()
            w.exchange('%s.reply-%d' % (case, size), c, cname, dst, key,
                       tagged(t, 24, b'q'), tagged(t, size, b'r'), want)
        for size in (up + 1, ipmax):
            t = w.next_tag()
            c.sendto(tagged(t, size, b'q'), dst)
            dropped += 1
            w.nothing_arrives('%s.request-%d' % (case, size), 'over-limit-not-delivered', 'backend:')
            t = w.next_tag()
            w.exchange('%s.after-request-%d' % (case, size), c, cname, dst, key,
                       tagged(t, 40, b'q'), tagged(t, 40, b'r'), want)
        # An over-limit reply on the session the last exchange used.
        t = w.next_tag()
        c.sendto(tagged(t, 40, b'q'), dst)
        ev = w.obs.take(lambda e: e.who.startswith('backend:'), 1.0)
        if g.check('%s.reply-%d' % (case, down + 1), 'request.delivered', ev is not None):
            w.claimed.append(ev)
            w.obs.sock(ev.who).sendto(tagged(t, down + 1, b'r'), ev.src)
            dropped += 1
            w.nothing_arrives('%s.reply-%d' % (case, down + 1), 'over-limit-not-delivered', 'client:')
        t = w.next_tag()
        w.exchange('%s.after-reply-%d' % (case, down + 1), c, cname, dst, key,
                   tagged(t, 40, b'q'), tagged(t, 40, b'r'), want)
        w.settle(case)
    return dropped


def wire_persistent(w):
    """One persistent client reaching several VIPs at once, with a sibling
    client and a sibling listener in flight, replies answered out of order."""
    g, L = w.g, w.L
    F4, F6 = socket.AF_INET, socket.AF_INET6
    p4, p4name = w.client('C', F4, C4, CPORT + 1)
    p6, p6name = w.client('C', F6, C6, CPORT + 2)
    sib, sibname = w.client('C', F4, C4_SIB, CPORT + 3)
    plan = [(p4, p4name, 'W4', F4, ip) for ip in (H_A4P, H_A4V, H_B4, H_ANY4)]
    plan += [(p4, p4name, 'W6', F4, ip) for ip in (H_A4P, H_A4V)]
    plan += [(p4, p4name, 'WM', F4, ip) for ip in (H_A4P, H_A4V, H_B4)]
    plan += [(p6, p6name, 'W6', F6, ip) for ip in (H_A6P, H_A6V, H_B6, H_ANY6)]
    plan += [(sib, sibname, 'W4', F4, H_A4P), (sib, sibname, 'SIB', F4, H_A4P)]
    for rnd in range(4):
        case = 'persistent.round-%d' % rnd
        sent = {}
        for sock, name, key, fam, ip in plan:
            t = w.next_tag()
            req = tagged(t, 100 + t % 50, b'q')
            sock.sendto(req, (ip, L[key].port))
            sent[t] = (name, key, ip, req)
        got = {}
        deadline = time.monotonic() + 1.5
        while len(got) < len(sent) and time.monotonic() < deadline:
            ev = w.obs.take(lambda e: e.who.startswith('backend:'), deadline - time.monotonic())
            if ev is None:
                break
            w.claimed.append(ev)
            t = tag_of(ev.data)
            if t not in sent or t in got:
                g.check(case, 'request.foreign-or-duplicate', False, arrived=ev.brief())
                continue
            name, key, ip, req = sent[t]
            g.check(case, 'request.exact', ev.who == 'backend:' + key and ev.data == req,
                    tag=t, want_at='backend:' + key, at=ev.who)
            got[t] = ev
        missing = sorted(set(sent) - set(got))
        g.check(case, 'requests.all-delivered', not missing,
                missing=[dict(tag=t, client=sent[t][0], listener=sent[t][1], reached=sent[t][2]) for t in missing])
        for t in sorted(got, reverse=True):
            ev = got[t]
            w.obs.sock(ev.who).sendto(tagged(t, 120 + t % 40, b'r'), ev.src)
        answered = {}
        deadline = time.monotonic() + 1.5
        while len(answered) < len(got) and time.monotonic() < deadline:
            ev = w.obs.take(lambda e: e.who.startswith('client:'), deadline - time.monotonic())
            if ev is None:
                break
            w.claimed.append(ev)
            t = tag_of(ev.data)
            if t not in got or t in answered:
                g.check(case, 'reply.foreign-or-duplicate', False, arrived=ev.brief())
                continue
            name, key, ip, req = sent[t]
            want = (str(ipaddress.ip_address(ip)), L[key].port, 0)
            g.check(case, 'reply.exact', ev.who == name and ev.data == tagged(t, 120 + t % 40, b'r')
                    and norm(ev.src) == want, tag=t, listener=key, reached=ip,
                    want_at=name, at=ev.who, want_src=want, src=norm(ev.src))
            answered[t] = ev
        missing = sorted(set(got) - set(answered))
        g.check(case, 'replies.all-delivered', not missing,
                missing=[dict(tag=t, client=sent[t][0], listener=sent[t][1], reached=sent[t][2]) for t in missing])
        w.settle(case)


def wire_groups(w, ha, ra):
    """Group destinations (#165) are observed and recorded, never judged as
    unicast and never mixed with the unicast checks above."""
    g = w.g
    rows = [
        ('broadcast-subnet', 'R', socket.AF_INET, '10.9.0.254', '10.9.0.255', 'W4', 0),
        ('broadcast-limited', 'R', socket.AF_INET, '10.9.0.254', '255.255.255.255', 'W4', 0),
        ('multicast-all-hosts', 'R', socket.AF_INET, '10.9.0.254', '224.0.0.1', 'W4', 0),
        ('multicast-v6-all-nodes', 'R', socket.AF_INET6, R_LL, 'ff02::1', 'W6', ra),
    ]
    for case, ns, fam, cip, gip, key, scope in rows:
        c, cname = w.client(ns, fam, cip, 0, scope)
        if fam == socket.AF_INET:
            c.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            if gip.startswith('224.') or gip == '255.255.255.255':
                c.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(cip))
                c.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b'ra')
        else:
            c.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, ra)
        dst = (gip, w.L[key].port) if fam == socket.AF_INET else (gip, w.L[key].port, 0, scope)
        c.sendto(b'group:' + case.encode(), dst)
        copies = w.obs.drain(0.4)
        upstream = [e for e in copies if e.who.startswith('backend:')]
        for e in upstream:
            w.obs.sock(e.who).sendto(b'group-reply', e.src)
        replies = w.obs.drain(0.4)
        g.info('group.' + case, 'group-traffic-observed', unicast_verdict='excluded (#165)',
               upstream_copies=len(upstream), replies=[e.brief() for e in replies],
               other=[e.brief() for e in copies if not e.who.startswith('backend:')])


# ---------------------------------------------------------------------------
# phase: refusal (#150)
# ---------------------------------------------------------------------------

def refusal_phase(g, args, lab, workdir, uid, gid):
    lab.add('H')
    control = ('workers 1\naffinity off\nbuffers 64\nbuffer_size 4096\nsq_entries 64\n'
               'listen udp 127.0.0.1:7101 {\n server 127.0.0.1:9101\n}\n')
    proxy = Proxy(lab, 'H', args.binary, workdir, control, uid, gid, None, workers=1)
    ready = proxy.wait_ready()
    status = proxy.stop()
    if not g.pre('udp-proxy-protocol', 'control-starts-without-it', ready and status == 0,
                 status=status, log_tail=proxy.log()[-600:]):
        return
    # Recorded, not judged here: whether the control's port is free the
    # moment its process has exited (#142 tracks listener retention).
    lab.enter('H')
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.bind(('127.0.0.1', 7101))
        free = True
    except OSError as e:
        free = repr(e)
    probe.close()
    g.info('udp-proxy-protocol', 'control-port-free-after-exit', port_free=free, tracked_by='#142')
    for version, port in (('v1', 7102), ('v2', 7103)):
        config = ('workers 1\naffinity off\nbuffers 64\nbuffer_size 4096\nsq_entries 64\n'
                  'listen udp 127.0.0.1:%d {\n proxy_protocol %s\n server 127.0.0.1:9101\n}\n' % (port, version))
        proxy = Proxy(lab, 'H', args.binary, workdir, config, uid, gid, None, workers=1)
        try:
            status = proxy.p.wait(5)
        except sp.TimeoutExpired:
            status = 'still running'
        proxy.stop()
        lab.enter('H')
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.bind(('127.0.0.1', port))
            free = True
        except OSError as e:
            free = repr(e)
        probe.close()
        g.check('udp-proxy-protocol-' + version, 'refused-exit-2', status == 2 and free is True,
                status=status, port_free=free, log_tail=proxy.log()[-600:])


# ---------------------------------------------------------------------------
# phase: pressure (more replies than their path takes)
# ---------------------------------------------------------------------------
# A reply does not wait for room in its listener's send buffer: the kernel
# takes it, or it is dropped whole and counted (the owner's decision of
# 2026-12-25). The rates leave the path blocked for most of a second after a
# burst: that is when nothing may be held.

PRESSURE = {
    # name: clients, replies per client, rate kbit, knobs, sndbuf, listener, VIPs
    'small': dict(flows=6, per=54, rate=16, burst=1540, large=False, listen='0.0.0.0', vips=False),
    'vip': dict(flows=6, per=54, rate=16, burst=1540, large=False, listen='0.0.0.0', vips=True),
    'bound': dict(flows=6, per=54, rate=16, burst=1540, large=False, listen='10.59.0.1', vips=False),
    'defaults': dict(flows=128, per=60, rate=1000, burst=1600, large=True, listen='0.0.0.0', vips=False),
}


SETTLED = 0.5  # s after a burst for the proxy to owe nothing of it
DOWN = '{direction="down"}'
FULL = 'udp_failed{direction="down",reason="send_buffer_full"}'
FAILED = tuple('udp_failed{direction="down",reason="%s"}' % r
               for r in ('message_size', 'local_resource', 'interrupted', 'socket', 'short'))


def tbf_of(lab):
    tbf = [x for x in json.loads(lab.sh('H', 'tc -s -j qdisc show dev out')) if x.get('kind') == 'tbf']
    return tbf[0] if tbf else dict(qlen=0, drops=None)


def pressure_case(g, args, lab, workdir, uid, gid, name, shaped):
    spec = PRESSURE[name]
    case = '%s.%s' % (name, 'pressure' if shaped else 'no-pressure-control')
    lab.add('H')
    lab.add('C')
    lab.veth('H', 'out', 'C', 'in0')
    neutral_sysctls(lab, 'H', ('out',))
    neutral_sysctls(lab, 'C', ('in0',))
    primary, cip, port = '10.59.0.1', '10.59.0.2', 27201
    lab.addr('H', 'out', primary + '/24')
    flows = spec['flows']
    sources = [primary] * flows
    if spec['vips']:
        sources = ['10.59.0.%d' % (40 + i) for i in range(flows)]
        for a in sources:
            lab.sh('H', 'ip addr add %s/32 dev out' % a)
    lab.addr('C', 'in0', cip + '/24')
    obs = Observer()
    nclients = 1 if spec['vips'] else flows
    clients = [obs.add('client:%d' % i, lab.udp('C', socket.AF_INET, (cip, CPORT + i))) for i in range(nclients)]
    for c in clients:
        # The observer must not be the bottleneck: room for the whole burst.
        c.setsockopt(socket.SOL_SOCKET, 33, 32 << 20)  # SO_RCVBUFFORCE
    backend = obs.add('backend', lab.udp('H', socket.AF_INET, ('127.0.0.1', 0)))
    knobs = '' if spec['large'] else 'max_conns 128\nbuffers 512\nbuffer_size 4096\nsq_entries 128\ntick 20ms\n'
    sndbuf = '' if spec['large'] else ' sndbuf 1\n'
    stats = 28727
    config = ('workers 1\naffinity off\ndrain_timeout 1s\nstats 127.0.0.1:%d\n%s'
              'listen udp %s:%d {\n%s idle_timeout 60s\n server 127.0.0.1:%d\n}\n'
              % (stats, knobs, spec['listen'], port, sndbuf, backend.getsockname()[1]))
    proxy = Proxy(lab, 'H', args.binary, workdir, config, uid, gid, stats, workers=1)
    try:
        if not g.pre(case, 'ready', proxy.wait_ready(), log=proxy.log()[-1500:]):
            return
        peers = []
        for i, a in enumerate(sources):
            q = b'open' + struct.pack('!I', i)
            clients[i % nclients].sendto(q, (a, port))
            ev = obs.take(lambda e: e.who == 'backend', 2.0)
            if not g.pre(case, 'session-%d-opened' % i, ev is not None and ev.data == q):
                return
            peers.append(ev.src)
        # A proxy that gives several destinations one session is judged by
        # where its replies come from, not excused here.
        g.info(case, 'upstreams', destinations=flows, upstreams=len(set(peers)))
        # The last request's send may not have completed yet.
        end = time.monotonic() + 1
        while True:
            time.sleep(0.03)
            before = proxy.metrics()
            idle = before.get('bufs_held') == 0 and before.get('udp_sessions_active') == len(set(peers))
            if idle or time.monotonic() > end:
                break
        if not g.pre(case, 'idle-before-burst', before.get('bufs_held') == 0 and
                     before.get('udp_sessions_active') == len(set(peers)), metrics=before):
            return
        if shaped:
            if not g.pre(case, 'tbf-available-without-guest-change',
                         args.allow_module_autoload or Path('/sys/module/sch_tbf').exists()):
                return
            lab.sh('H', 'tc qdisc add dev out root tbf rate %dkbit burst %d latency 45s' % (spec['rate'], spec['burst']))
        expected = {}
        for j in range(spec['per']):
            for i in range(flows):
                t = (i << 16) | j
                expected[t] = (i, tagged(t, 1200, b'pressure'))
        start = time.monotonic()
        lab.enter('H')
        for t, (i, payload) in expected.items():
            send_all(backend, payload, peers[i])
            if spec['large'] and i == flows - 1:
                time.sleep(0.0004)
        # When the proxy has taken the burst in and owes nothing of it, and
        # whether the path was still blocked then.
        burst_end = time.monotonic()
        while True:
            now = proxy.metrics()
            owed = dict(taken_in=now['udp_packets_down'] - before['udp_packets_down'], held=now['bufs_held'],
                        pending=now['udp_pending' + DOWN])
            settled = owed == dict(taken_in=len(expected), held=0, pending=0)
            if settled or time.monotonic() > burst_end + SETTLED:
                break
            time.sleep(0.005)
        owed.update(settled_ms=round((time.monotonic() - burst_end) * 1000, 1), qlen=tbf_of(lab)['qlen'] if shaped else None)
        seen, bad = set(), []
        last = time.monotonic()
        while time.monotonic() - start < 30:
            ev = obs.take(lambda e: e.who.startswith('client:'), 0.05)
            if ev is None:
                obs.pump(0)
                if time.monotonic() - last > (0.2 if len(seen) == len(expected) else 1.5):
                    break
                continue
            last = time.monotonic()
            t = tag_of(ev.data)
            if t not in expected:
                bad.append(dict(ev.brief(), why='foreign'))
                continue
            i, payload = expected[t]
            want_src = (sources[i], port, 0)
            if t in seen:
                bad.append(dict(ev.brief(), why='duplicate'))
            elif ev.data != payload:
                bad.append(dict(ev.brief(), why='corrupt or prefix', sent=len(payload)))
            elif ev.who != 'client:%d' % (i % nclients):
                bad.append(dict(ev.brief(), why='wrong recipient'))
            elif norm(ev.src) != want_src:
                bad.append(dict(ev.brief(), why='wrong source', want=want_src))
            else:
                seen.add(t)
        elapsed = time.monotonic() - start
        after = proxy.metrics()
        completed = 'udp_local_completed' + DOWN
        d = delta(before, after, ('udp_packets_down', 'udp_dropped', 'udp_oversized', 'buf_exhausted', completed, FULL) + FAILED + ERROR_COUNTERS)
        qdrops = None
        if shaped:
            qdrops = tbf_of(lab)['drops']
            g.pre(case, 'no-qdisc-loss', qdrops == 0, qdisc_drops=qdrops)
        lab.enter('C')
        client_drops = udp_socket_drops()
        g.pre(case, 'observer-dropped-nothing', client_drops == 0, client_socket_drops=client_drops)
        if len(set(peers)) < flows:
            # The proxy gave several destinations one session and shed at
            # intake: its own doing, judged by the replies below, not a
            # reason to call the run invalid.
            g.info(case, 'intake-preconditions-not-applicable', reason='destinations merged into fewer sessions',
                   taken_in=d['udp_packets_down'], offered=len(expected))
        else:
            if shaped:
                # Either way the pressure can show: replies dropped for want
                # of room, or, in a proxy that is wrong, waiting for it.
                g.pre(case, 'pressure-engaged', owed['qlen'] > 0 and (d[FULL] > 0 or owed['held'] > 0), delta=d, owed=owed)
            g.pre(case, 'whole-burst-taken-in', d['udp_packets_down'] == len(expected),
                  taken_in=d['udp_packets_down'], offered=len(expected))
        missing = len(expected) - len(seen)
        g.info(case, 'outcome', expected=len(expected), exact=len(seen), not_arrived=missing,
               owed=owed, elapsed_s=round(elapsed, 3), delta=d, qdisc_drops=qdrops)
        if shaped:
            g.check(case, 'nothing-held-or-pending-while-blocked', settled, owed=owed)
            g.check(case, 'every-arrival-exact-and-once', seen and not bad, bad=bad[:20], bad_total=len(bad))
            g.check(case, 'arrivals-are-the-completed', len(seen) == d[completed], exact=len(seen), delta=d)
            g.check(case, 'every-missing-one-counted-full-and-dropped', missing == d[FULL] == d['udp_dropped']
                    and not any(d[k] for k in FAILED), missing=[] if missing == d[FULL] else [missing], delta=d)
            g.check(case, 'no-local-errors', not any(d[k] for k in ERROR_COUNTERS), delta=d)
        else:
            g.check(case, 'every-reply-delivered-exactly', missing == 0 and not bad,
                    missing=missing, counted_errors=sum(d[k] for k in ('udp_dropped',) + ERROR_COUNTERS),
                    bad=bad[:20], bad_total=len(bad))
            g.check(case, 'no-local-errors', not any(d[k] for k in ('udp_dropped',) + ERROR_COUNTERS), delta=d)
        # Every flow goes on, over the session it had.
        wrong = []
        for i, a in enumerate(sources):
            q, r = b'after' + struct.pack('!I', i), tagged(1 << 24 | i, 200, b'after')
            clients[i % nclients].sendto(q, (a, port))
            ev = obs.take(lambda e: e.who == 'backend', 1.0)
            if ev is None or ev.data != q or ev.src != peers[i]:
                wrong.append(dict(flow=i, request=None if ev is None else ev.brief()))
                continue
            lab.enter('H')
            send_all(backend, r, ev.src)
            ev = obs.take(lambda e: e.who.startswith('client:'), 5.0)
            if ev is None or ev.data != r or ev.who != 'client:%d' % (i % nclients) or norm(ev.src) != (a, port, 0):
                wrong.append(dict(flow=i, reply=None if ev is None else ev.brief()))
        g.check(case, 'every-flow-served-afterwards', not wrong, bad=wrong[:20], bad_total=len(wrong))
        obs.drain(0.1)
    finally:
        status = proxy.stop()
        g.check(case, 'stop.exit-zero', status == 0, status=status)
        obs.close()


# ---------------------------------------------------------------------------
# driver
# ---------------------------------------------------------------------------

def identity(args, uid, gid):
    exe = args.binary
    digest = hashlib.sha256(exe.read_bytes()).hexdigest()
    v = sp.run([str(exe), '-V'], capture_output=True, text=True, user=uid, group=gid, extra_groups=[])
    u = os.uname()
    return dict(
        binary=str(exe), sha256=digest, version=(v.stdout + v.stderr).strip(),
        kernel=u.release, kernel_version=u.version, arch=u.machine,
        boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
        cmdline=Path('/proc/cmdline').read_text().strip(),
        python=sys.version.split()[0], gate_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        uid=uid, gid=gid,
    )


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--binary', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    ap.add_argument('--label', default='')
    ap.add_argument('--expect-sha256')
    ap.add_argument('--expect-kernel')
    ap.add_argument('--expect-boot-id')
    ap.add_argument('--expect-version')
    ap.add_argument('--phases', default='wire,refusal,pressure')
    ap.add_argument('--pressure-cases', default='small,vip,bound,defaults')
    ap.add_argument('--budget', type=int, default=600, help='seconds before the watchdog fails the run')
    ap.add_argument('--allow-module-autoload', action='store_true',
                    help='let tc load sch_tbf if it is not loaded (a guest-wide change)')
    args = ap.parse_args()
    phases = [p for p in args.phases.split(',') if p]
    if set(phases) - {'wire', 'refusal', 'pressure'}:
        ap.error('unknown phase')
    cases = [c for c in args.pressure_cases.split(',') if c]
    if set(cases) - set(PRESSURE):
        ap.error('unknown pressure case')

    if sys.platform != 'linux':
        print('INVALID: Linux only', file=sys.stderr)
        return INVALID
    if os.geteuid() != 0 or 'SUDO_UID' not in os.environ:
        print('INVALID: run as root through sudo, in a private namespace', file=sys.stderr)
        return INVALID
    if os.readlink('/proc/self/ns/net') == os.readlink('/proc/1/ns/net'):
        print('INVALID: not in a private network namespace (use unshare -n)', file=sys.stderr)
        return INVALID
    uid, gid = int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID'])
    if uid == 0:
        print('INVALID: the proxy must run unprivileged', file=sys.stderr)
        return INVALID
    args.binary = args.binary.resolve(strict=True)

    g = Ledger(args.out)
    g.phase = 'identity'
    ident = identity(args, uid, gid)
    g.write(dict(kind='identity', label=args.label, phases=phases, pressure_cases=cases, **ident))
    for want, have, name in ((args.expect_sha256, ident['sha256'], 'binary-sha256'),
                             (args.expect_kernel, ident['kernel'], 'kernel-release'),
                             (args.expect_boot_id, ident['boot_id'], 'boot-id')):
        if want is not None:
            g.pre('identity', name, want == have, want=want, have=have)
    if args.expect_version is not None:
        g.pre('identity', 'version', args.expect_version in ident['version'], want=args.expect_version,
              have=ident['version'])
    if g.invalid:
        return finish(g, phases, [])

    def alarm(*_):
        raise Watchdog()
    signal.signal(signal.SIGALRM, alarm)
    signal.alarm(args.budget)
    workdir = Path(tempfile.mkdtemp(prefix='gate-', dir=os.environ.get('GATE_TMP', '/tmp')))
    os.chown(workdir, uid, gid)
    done = []
    try:
        for phase in phases:
            g.phase = phase
            if phase == 'pressure':
                for name in cases:
                    for shaped in (False, True):
                        lab = Lab()
                        try:
                            pressure_case(g, args, lab, workdir, uid, gid, name, shaped)
                        finally:
                            lab.close()
            else:
                lab = Lab()
                try:
                    (wire_phase if phase == 'wire' else refusal_phase)(g, args, lab, workdir, uid, gid)
                finally:
                    lab.close()
            done.append(phase)
    except Watchdog:
        g.pre(g.phase, 'watchdog', False, budget_s=args.budget)
    except Exception as e:
        import traceback
        g.pre(g.phase, 'harness', False, error=repr(e), trace=traceback.format_exc()[-1500:])
    finally:
        signal.alarm(0)
    g.write(dict(kind='workdir', path=str(workdir)))
    return finish(g, phases, done)


def finish(g, phases, done):
    not_run = [p for p in phases if p not in done]
    status = INVALID if g.invalid or not_run else (FAIL if g.failed else PASS)
    summary = dict(kind='summary', status={0: 'pass', 1: 'fail', 2: 'invalid'}[status],
                   passed=g.passed, failed=g.failed, invalid=g.invalid, phases_done=done, phases_not_run=not_run)
    g.write(summary)
    print(json.dumps(summary), flush=True)
    return status


if __name__ == '__main__':
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except BaseException:
        # A harness crash proves nothing about the product.
        import traceback
        traceback.print_exc()
        print('INVALID: harness error', file=sys.stderr)
        sys.exit(INVALID)
