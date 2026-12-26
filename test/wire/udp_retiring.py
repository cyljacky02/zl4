#!/usr/bin/env python3
"""#187 Process / Wire: a UDP binding that retires.

A binding that ends retires: it leaves lookup, but its slot stays taken until
the last completion that it still owes, and its source port rests after that
(udp_port_reuse.py has the rest's own cases). This driver ends one by its
backend's refusal and checks what the proxy says about active, retiring and
allocatable capacity against independent observations: which backend saw each
datagram, from which source port, which replies reached which client, and the
proxy's sockets in /proc. Sibling flows, on the same VIP and on another, must
not notice.

  in_hand  the backend refuses a request (ICMP) while eight more are in hand,
           so the binding owes their sends when it retires. No send waits for
           room (the owner's decision of 2026-12-25), so a binding owes one
           only inside a lap of its worker: the worker is held there by its
           system calls (worker_trace.py). The backend's port opens again
           before it goes on: all eight must arrive, from the retired
           binding's port. `--fault read_late` lets the worker go before the
           reading, and the case must fail.
  idle     the same without the eight: the binding owes nothing and is gone at
           once

Exit 2 for an invalid precondition, 1 for a failed product check. A series
the build lacks is listed under `absent` and never read as zero. Run via
udp_retiring.sh in a disposable guest.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import select
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import worker_trace  # noqa: E402  pinned: the held worker

HOST = '127.0.0.1'
SLOW = '127.0.0.9'
VIP = (HOST, 62700)
SIBLING = ('127.0.0.2', 62700)
STATS = (HOST, 62702)
BACKENDS = {'A': (HOST, 62710), 'B': (HOST, 62711), 'C': (HOST, 62712)}
PAYLOAD = 1200
SLOTS = 20
CASES = ('in_hand', 'idle')
IN_HAND = 8  # requests, when the binding retires
WANTED = ('udp_sessions_opened', 'udp_sessions_active', 'udp_sessions_retiring', 'udp_sessions_allocatable', 'udp_ports_resting',
          'udp_packets_up', 'udp_packets_down', 'bufs_held', 'udp_pending{direction="up"}', 'udp_pending{direction="down"}')
# What each kind of check says when every one of its kind held.
KINDS = dict(peer='every datagram and reply reached the peer it was for, once, and nobody else',
             ledger='zl4\'s account agrees with what the peers and the clock say',
             os='the kernel\'s socket table agrees with both')


class Precondition(Exception):
    pass


def require(cond, what):
    if not cond:
        raise Precondition(what)


def scrape_raw():
    with socket.create_connection(STATS, 1) as s:
        s.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
        raw = s.makefile('rb').read().decode()
    return dict(re.findall(r'^zl4_(\w+(?:\{[^}]*\})?) (-?\d+)$', raw, re.M))


def scrape():
    fields = scrape_raw()
    out = {k: int(fields[k]) for k in WANTED if k in fields}
    out['_ns'] = time.monotonic_ns()
    return out


def udp_sockets(pid):
    """inode -> [local port, remote port] of the proxy's UDP sockets;
    [-1, -1] for a socket in no table (an unbound one)."""
    inodes = set()
    for fd in os.listdir(f'/proc/{pid}/fd'):
        try:
            link = os.readlink(f'/proc/{pid}/fd/{fd}')
        except FileNotFoundError:
            continue
        if link.startswith('socket:['):
            inodes.add(int(link[8:-1]))
    rows = {}
    for line in Path('/proc/net/udp').read_text().splitlines()[1:]:
        f = line.split()
        if int(f[9]) in inodes:
            rows[int(f[9])] = [int(f[1].rsplit(':', 1)[1], 16), int(f[2].rsplit(':', 1)[1], 16)]
    tcp = {int(line.split()[9]) for name in ('/proc/net/tcp', '/proc/net/tcp6')
           for line in Path(name).read_text().splitlines()[1:]}
    unix = {int(line.split()[6]) for line in Path('/proc/net/unix').read_text().splitlines()[1:]
            if len(line.split()) >= 7}
    for i in inodes - rows.keys() - tcp - unix:
        rows[i] = [-1, -1]
    return rows


class Lab:
    def __init__(self, args, out, tmp):
        self.args, self.out, self.tmp = args, out, tmp
        self.udp = {}
        self.observers = {}
        self.clients = {}
        self.receipts = []      # [backend, hex, peer, ns]
        self.replies = []       # [client, what, src, ns]
        self.owed = {}          # replies on their way: payload -> its client
        self.came = set()       # and those that have come
        self.check_fail = out['errors']
        self.made = dict.fromkeys(KINDS, 0)  # checks made, by kind
        self.absent = set()
        self.icmp = []          # ICMP errors reported to a driver socket

    def check(self, ok, cat, what):
        self.made[cat] += 1
        if not ok:
            self.check_fail.append(f'[{cat}] {what}')
        return ok

    def series(self, snap, key):
        if key not in snap:
            self.absent.add(key)
            return None
        return snap[key]

    # -- sockets ----------------------------------------------------------
    def backend(self, name):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(BACKENDS[name])
        self.udp[name] = s
        self.observers[s] = name

    def client(self, name, ip, port):
        c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        c.bind((ip, port))
        self.clients[name] = c
        return c

    def pump(self, timeout):
        socks = list(self.observers) + list(self.clients.values())
        names = {v: k for k, v in self.clients.items()}
        got = 0
        # Read every datagram already queued on each ready socket, so a
        # receipt's time is when it arrived, give or take one pass, not when
        # the driver came round to it.
        ready = select.select(socks, [], [], timeout)[0]
        batch = []
        for s in ready:
            while True:
                try:
                    data, peer = s.recvfrom(65536, socket.MSG_DONTWAIT)
                except BlockingIOError:
                    break
                except ConnectionRefusedError:
                    self.icmp.append([str(s.getsockname()), time.monotonic_ns()])
                    continue
                batch.append((s, data, peer, time.monotonic_ns()))
        for s, data, peer, now in batch:
            if s in self.observers:
                k = self.observers[s]
                self.receipts.append([k, data.hex() if len(data) <= 64 else data[:16].hex(), list(peer), now])
                if data.startswith(b'q'):
                    s.sendto(b'R' + data, peer)
            else:
                name = names[s]
                if data in self.owed:
                    self.check(self.owed.pop(data) == name, 'peer', f'a reply reached {name}, not its client')
                    self.came.add(data)
                    self.replies.append([name, data[:9].decode(), list(peer), now])
                else:
                    self.check(data not in self.came, 'peer', f'a reply came to {name} twice')
                    self.replies.append([name, data[:40].decode('latin1'), list(peer), now])
            got += 1
        return got

    def run_for(self, seconds):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            self.pump(max(0, min(.01, end - time.monotonic())))

    def wait(self, cond, seconds, what):
        end = time.monotonic() + seconds
        self.pump(0)
        while not cond():
            require(self.proc.poll() is None, f'proxy exited while waiting for {what}')
            require(time.monotonic() < end, f'timeout: {what}')
            self.pump(.005)

    def receipts_of(self, token):
        return [r for r in self.receipts if r[1] == token.hex()]

    def exchange(self, cname, tag, vip, want_backend, window=.5):
        """A request that must reach exactly `want_backend` and whose reply
        must come back from `vip`. Returns the backend's view of the
        proxy's source."""
        token = ('q' + tag).encode()
        self.clients[cname].sendto(token, vip)
        end = time.monotonic() + window
        while time.monotonic() < end:
            self.pump(.005)
            if any(r[0] == cname and r[1] == 'R' + token.decode() for r in self.replies):
                break
        got = self.receipts_of(token)
        reply = [r for r in self.replies if r[0] == cname and r[1] == 'R' + token.decode()]
        ok = (len(got) == 1 and got[0][0] == want_backend and len(reply) == 1 and tuple(reply[0][2]) == vip)
        self.check(ok, 'peer', f'{tag}: want one receipt at {want_backend} and one reply from {vip}: '
                               f'{[(g[0], g[2]) for g in got]} {[r[2] for r in reply]}')
        return tuple(got[0][2]) if got else None

    def queue_replies(self, cname, backend, peer, n):
        """`backend` sends `n` distinct replies to the proxy's socket `peer`,
        which serves client `cname`."""
        for j in range(n):
            payload = f'{cname}:{j:03d}:'.encode().ljust(PAYLOAD, b'.')
            self.owed[payload] = cname
            self.udp[backend].sendto(payload, peer)

    # -- proxy ------------------------------------------------------------
    def start(self, config):
        cfg = self.tmp / 'zl4.conf'
        cfg.write_text(config)
        self.out['config'] = config
        self.log = self.tmp / 'zl4.log'
        with self.log.open('w') as stream:
            self.proc = sp.Popen([self.args.zl4, '-c', cfg], stdout=stream, stderr=sp.STDOUT)
        end = time.monotonic() + 6
        while time.monotonic() < end:
            text = self.log.read_text()
            if 'workers running' in text and self.proc.poll() is None:
                break
            if self.proc.poll() is not None:
                break
            time.sleep(.01)
        if self.proc.poll() is not None:
            self.out['startup_log'] = self.log.read_text().splitlines()[-20:]
            self.out['startup_exit'] = self.proc.returncode
            return False
        time.sleep(.3)
        return True

    def stop(self):
        if getattr(self, 'proc', None) is None or self.proc.poll() is not None:
            return self.proc.returncode if getattr(self, 'proc', None) else None
        self.proc.terminate()
        try:
            return self.proc.wait(5)
        except sp.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
            return 'killed'


def config():
    return f'''workers 1
affinity off
max_conns {SLOTS}
buffers 512
buffer_size 2048
sq_entries 256
tick 20ms
stats {STATS[0]}:{STATS[1]}
listen udp {VIP[0]}:{VIP[1]} {{
 idle_timeout 0
 balance round_robin
 server {BACKENDS['A'][0]}:{BACKENDS['A'][1]}
 server {BACKENDS['B'][0]}:{BACKENDS['B'][1]}
}}
listen udp {SIBLING[0]}:{SIBLING[1]} {{
 idle_timeout 0
 server {BACKENDS['C'][0]}:{BACKENDS['C'][1]}
}}
'''


def ports_rest(lab, snap):
    """Every binding that ended left a port that rests: none of a case's ports
    has rested by its end."""
    total = lab.series(snap, 'udp_ports_resting')
    ended = snap['udp_sessions_opened'] - snap['udp_sessions_active'] - snap['udp_sessions_retiring']
    lab.check(total == ended, 'ledger', f'{ended} bindings ended, {total} ports rest')


def run(lab, args):
    out, per, held = lab.out, SLOTS, args.case == 'in_hand'
    if not lab.start(config()):
        return 'startup'
    lab.client('slow', SLOW, 3000)
    lab.client('c1', HOST, 3101)
    lab.client('sib', HOST, 3400)
    peer = lab.exchange('slow', 'open:slow', VIP, 'A')
    other = lab.exchange('c1', 'open:c1', VIP, 'B')
    sib = lab.exchange('sib', 'open:sib', SIBLING, 'C')
    require(None not in (peer, other, sib), 'setup')
    lab.queue_replies('slow', 'A', peer, 48)
    lab.wait(lambda: not lab.owed, 3, 'the replies before the close arrive')
    lab.run_for(.05)
    # A's datagram port closes; the slow flow's next request draws ICMP and
    # its binding retires.
    before = scrape()
    late = [b'late:%d' % i for i in range(IN_HAND if held else 0)]
    if held:
        (tid,) = worker_trace.worker_tids(lab.proc.pid, 1)
        tracer = worker_trace.WorkerTracer(tid).attach()
        tracer.hold('entry')
    lab.udp['A'].close()
    del lab.observers[lab.udp['A']]
    lab.clients['slow'].sendto(b'end', VIP)
    if held:
        tracer.hold('exit')    # the kernel has put it into a buffer
        tracer.hold('entry')   # and zl4 has queued its send
        for payload in late:
            lab.clients['slow'].sendto(payload, VIP)
        # One enter sends it, which A's host refuses at once, and takes in the
        # eight: zl4 finds them, and then the refusal.
        tracer.hold('exit')
        lab.backend('A')
        if args.fault == 'read_late':
            tracer.detach()
            lab.run_for(.1)
        else:
            tracer.hold('entry')
    else:
        lab.wait(lambda: scrape().get('udp_sessions_active') == before['udp_sessions_active'] - 1, 2, 'slow binding closed')
        lab.wait(lambda: scrape().get('udp_sessions_retiring', 0) == 0, 2, 'slow binding gone')
        lab.backend('A')
    mid = scrape()
    out['mid'] = mid
    owes = [v for v in udp_sockets(lab.proc.pid).values() if v[0] == peer[1]]
    if held and args.fault != 'read_late':
        tracer.detach()
    lab.wait(lambda: scrape().get('udp_sessions_retiring', 0) == 0 and scrape().get('bufs_held') == 0, 2, 'drained')
    lab.run_for(.2)
    quiet = scrape()
    out['drained'] = quiet
    lab.check(mid['udp_sessions_active'] == before['udp_sessions_active'] - 1, 'ledger', f'the refused binding is still active: {mid}')
    r_mid, r_q = lab.series(mid, 'udp_sessions_retiring'), lab.series(quiet, 'udp_sessions_retiring')
    a_mid, a_q = lab.series(mid, 'udp_sessions_allocatable'), lab.series(quiet, 'udp_sessions_allocatable')
    buffers, pending = mid['bufs_held'], lab.series(mid, 'udp_pending{direction="up"}')
    lab.check(buffers == pending == len(late), 'ledger', f'{len(late)} requests in hand, {buffers} buffers held and {pending} sends pending')
    if None not in (r_mid, r_q, a_mid, a_q):
        lab.check(r_mid == bool(late), 'ledger', f'closed binding still owing {len(late)} sends, {r_mid} retiring')
        lab.check(a_mid == per - mid['udp_sessions_active'] - bool(late), 'ledger',
                  f'allocatable {a_mid}, active {mid["udp_sessions_active"]}, {r_mid} slots still retiring')
        lab.check(r_q == 0 and a_q == per - quiet['udp_sessions_active'], 'ledger',
                  f'drained: retiring {r_q} allocatable {a_q}')
    lab.check(owes == [[peer[1], BACKENDS['A'][1]]], 'os', f'the binding\'s port {peer[1]} is not its own any more: {owes}')
    # What it owed went out, whole, once, and from its own port.
    for payload in late:
        got = [(r[0], tuple(r[2])) for r in lab.receipts_of(payload)]
        lab.check(got == [('A', peer)], 'peer', f'{payload}: want one receipt at A from {peer}: {got}')
    ports_rest(lab, mid)
    ports_rest(lab, quiet)
    # A reply to the port at rest reaches nobody.
    n = len(lab.replies)
    lab.udp['A'].sendto(b'late reply', peer)
    lab.run_for(.15)
    lab.check(len(lab.replies) == n, 'peer', f'a reply to a retired binding reached {lab.replies[n:]}')
    lab.check(lab.exchange('c1', 'c1:after', VIP, 'B') == other, 'peer', 'the other flow of the VIP has another binding')
    lab.check(lab.exchange('sib', 'sib:after', SIBLING, 'C') == sib, 'peer', 'sibling VIP binding changed')
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('zl4', type=Path, nargs='?')
    ap.add_argument('--list', action='store_true')
    ap.add_argument('--case', choices=CASES)
    ap.add_argument('--fault', choices=('read_late',), help='in_hand')
    args = ap.parse_args()
    if args.list:
        print('\n'.join(CASES))
        return 0
    require(args.zl4 and args.case, 'a binary and a case')
    out = {'issue': 187, 'case': args.case, 'checks': {}, 'errors': []}
    status = 2
    lab = None
    try:
        require(os.getuid() != 0, 'must not run as root')
        require(socket.if_nameindex() == [(1, 'lo')], 'needs a fresh netns with only lo')
        require(os.environ.get('ISOLATED_NET') == os.readlink('/proc/self/ns/net'), 'not the wrapper netns')
        lo, hi = map(int, Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split())
        explicit = [p for _, p in (VIP, STATS, *BACKENDS.values())] + [3000, 3600]
        require(all(not lo <= p <= hi for p in explicit), 'clients and servers outside the automatic range')
        zl4 = args.zl4.resolve()
        out['identity'] = {
            'uname': ' '.join(platform.uname()), 'uid': os.getuid(), 'netns': os.environ['ISOLATED_NET'],
            'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            'zl4_sha256': hashlib.sha256(zl4.read_bytes()).hexdigest(),
            'driver_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            'zl4_version': sp.check_output([zl4, '-V'], stderr=sp.STDOUT, text=True).strip(),
            'port_range': [lo, hi], 'python': platform.python_version(),
        }
        with tempfile.TemporaryDirectory() as tmp:
            args.zl4 = zl4
            lab = Lab(args, out, Path(tmp))
            for k in BACKENDS:
                lab.backend(k)
            try:
                if run(lab, args) == 'startup':
                    out['errors'].append('[startup] the proxy refused the configuration or failed to start')
            finally:
                rc = lab.stop()
                out['exit'] = rc
                if rc != 0 and 'startup_exit' not in out:
                    out['errors'].append(f'[exit] proxy exit {rc}')
                out['absent'] = sorted(lab.absent)
                if lab.absent:
                    out['errors'].append(f'[ledger] missing series: {sorted(lab.absent)}')
                out['receipts'] = lab.receipts
                out['replies'] = lab.replies
                out['icmp'] = lab.icmp
        bad = {e[1:e.index(']')] for e in out['errors']}
        out['checks'] = {KINDS[k]: dict(ok=k not in bad, checks=n) for k, n in lab.made.items() if n or k in bad}
        out['checks']['zl4 started, and stopped cleanly'] = dict(ok=not bad & {'startup', 'exit'}, checks=1)
        status = int(bool(out['errors']))
    except (Precondition, OSError, sp.SubprocessError) as e:
        out['precondition'] = f'{type(e).__name__}: {e}'
        status = 2
    out['status'] = status
    print(json.dumps(out, sort_keys=True, default=str))
    return status


if __name__ == '__main__':
    sys.exit(main())
