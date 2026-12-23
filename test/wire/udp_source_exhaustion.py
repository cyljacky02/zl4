#!/usr/bin/env python3
"""Process / Wire acceptance for #168: no UDP association without a usable upstream.

Runs the real zl4 binary against independent peers and reads every outcome at
the peers, in the proxy's metrics and log, and in the kernel's socket tables.
It must run as a non-root user alone in a fresh network namespace whose only
interface is `lo`: `udp_source_exhaustion.sh` sets that up, and nothing here
changes anything outside the namespace.

  udp_source_exhaustion.py ZL4 --order retry-first|fresh-first [--refusals N]

Scenario. Two UDP backends and every client bind explicit ports outside the
namespace's automatic port range. One unrelated socket holds one automatic
port, and one verified client exchange per remaining automatic port fills the
rest with zl4's upstream sockets. With the range exhausted (checked with an
independent connect), one more client must be refused locally: neither backend
receives it, and no success or session counter moves for it. More refusals,
from the same key and from fresh keys, must leave nothing behind. Releasing the
unrelated port gives exactly one eligible claimant a connected upstream: the
retried key first or a fresh key first (`--order`), and the other is refused.
An original key keeps its original backend and source port. A TCP listener with
active health checks on every backend is the nonblocking TCP connect control.
A clean stop must leave no automatic UDP port held.

Prints one JSON object. Exit 0: every check passed. Exit 1: a product check
failed. Exit 2: a precondition failed, so the run says nothing about zl4.
"""
import argparse
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import resource
import select
import signal
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time

HOST = '127.0.0.1'
VIP = (HOST, 62500)
STATS = (HOST, 62501)
TCP_VIP = (HOST, 62502)
UDP_BACKENDS = [(HOST, 62510), (HOST, 62511)]
TCP_BACKEND = (HOST, 62520)
CLIENT_BASE = 3000
TCP_CLIENT_BASE = 2000
QUIET_MS = 300
COUNTERS = ('udp_sessions_opened', 'udp_sessions_active', 'udp_packets_up', 'bytes_up',
            'udp_dropped', 'udp_source_unavailable', 'conns_rejected', 'connect_failed',
            'io_errors', 'udp_sessions_moved', 'sq_full', 'stale_gen', 'stale_free')


class Precondition(Exception):
    pass


def require(cond, what):
    if not cond:
        raise Precondition(what)


def port_range():
    lo, hi = map(int, Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split())
    return lo, hi


def udp_table():
    """(local_port, remote 'ADDR:PORT' hex, inode) for every UDP socket in this namespace."""
    rows = []
    for name in ('/proc/net/udp', '/proc/net/udp6'):
        for line in Path(name).read_text().splitlines()[1:]:
            f = line.split()
            rows.append((int(f[1].rsplit(':', 1)[1], 16), f[2], int(f[9])))
    return rows


def socket_inodes(pid):
    out = set()
    for fd in os.listdir(f'/proc/{pid}/fd'):
        try:
            link = os.readlink(f'/proc/{pid}/fd/{fd}')
        except FileNotFoundError:
            continue
        m = re.fullmatch(r'socket:\[(\d+)\]', link)
        if m:
            out.add(int(m.group(1)))
    return out


def lasting_inodes(pid):
    """Without a health check's own socket, which is there for a moment."""
    first = socket_inodes(pid)
    time.sleep(.005)
    return first & socket_inodes(pid)


def scrape():
    with socket.create_connection(STATS, 2) as c:
        c.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
        body = c.makefile('rb').read()
    fields = dict(re.findall(rb'^zl4_(\w+) (-?\d+)$', body, re.M))
    # A counter this build does not have is recorded as absent, never as zero.
    return {k: (int(fields[k.encode()]) if k.encode() in fields else None) for k in COUNTERS}


def settled():
    """Counters once two scrapes 100 ms apart agree: the worker has finished
    what the harness gave it, so a later change belongs to a later step."""
    last, end = scrape(), time.monotonic() + 5
    while time.monotonic() < end:
        time.sleep(0.1)
        now = scrape()
        if now == last:
            return now
        last = now
    raise Precondition('counters settle within 5 s')


def delta(after, before):
    return {k: (None if after[k] is None or before[k] is None else after[k] - before[k]) for k in COUNTERS}


class HealthListener(threading.Thread):
    """A backend's TCP check port: counts the active checks it accepts."""

    def __init__(self, addr):
        super().__init__(daemon=True)
        self.s = socket.create_server(addr, backlog=256)
        self.accepted = 0

    def run(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            self.accepted += 1
            c.close()


class TcpEcho(threading.Thread):
    def __init__(self, addr):
        super().__init__(daemon=True)
        self.s = socket.create_server(addr, backlog=64)

    def run(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            # Active checks connect and close: nothing to answer.
            with c:
                try:
                    c.settimeout(2)
                    data = b''
                    while not data.endswith(b'\n'):
                        chunk = c.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                    if data:
                        c.sendall(b'echo:' + data)
                except OSError:
                    pass


def tcp_exchange(k):
    """A TCP request through zl4: its upstream connect is a nonblocking TCP connect."""
    c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    c.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    c.bind((HOST, TCP_CLIENT_BASE + k))
    c.settimeout(3)
    try:
        c.connect(TCP_VIP)
        msg = f'tcp:{k}\n'.encode()
        c.sendall(msg)
        c.shutdown(socket.SHUT_WR)
        got = b''
        while True:
            chunk = c.recv(4096)
            if not chunk:
                break
            got += chunk
        return got == b'echo:' + msg
    except OSError:
        return False
    finally:
        c.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('zl4')
    ap.add_argument('--order', choices=('retry-first', 'fresh-first'), required=True)
    ap.add_argument('--refusals', type=int, default=24)
    args = ap.parse_args()

    result = dict(order=args.order, checks={}, kernel=platform.release(), machine=platform.machine(),
                  boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                  python=platform.python_version(), init_port_range=os.environ.get('INIT_PORT_RANGE'))
    checks = result['checks']

    def check(name, ok, **seen):
        checks[name] = dict(ok=bool(ok), **seen)

    try:
        require(os.getuid() != 0 and os.geteuid() != 0, 'run as non-root')
        require(socket.if_nameindex() == [(1, 'lo')], 'only lo in this namespace')
        require(os.environ.get('ISOLATED_NET') == os.readlink('/proc/self/ns/net'), 'launcher namespace')
        lo, hi = port_range()
        width = hi - lo + 1
        result.update(port_range=[lo, hi], width=width, netns=os.readlink('/proc/self/ns/net'))
        explicit = [VIP[1], STATS[1], TCP_VIP[1], TCP_BACKEND[1]] + [p for _, p in UDP_BACKENDS]
        clients_needed = width + 2 + args.refusals
        explicit += [CLIENT_BASE, CLIENT_BASE + clients_needed, TCP_CLIENT_BASE, TCP_CLIENT_BASE + 8]
        require(all(not lo <= p <= hi for p in explicit), 'explicit ports outside the automatic range')
        require(CLIENT_BASE + clients_needed < lo or CLIENT_BASE > hi, 'client ports clear of the range')
        require(TCP_CLIENT_BASE + 8 < CLIENT_BASE, 'TCP clients clear of UDP clients')
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        need = 2 * width + args.refusals + 4096
        require(hard >= need, f'hard nofile {hard} >= {need}')
        resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
        require(not any(lo <= p <= hi for p, _, _ in udp_table()), 'automatic UDP range empty at start')

        exe = Path(args.zl4).resolve(strict=True)
        result['binary'] = dict(path=str(exe), sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),
                                version=sp.run([exe, '--version'], capture_output=True, text=True).stdout.strip())

        def udp(port=None):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            if port is not None:
                s.bind((HOST, port))
            return s

        backends = [udp(p) for _, p in UDP_BACKENDS]
        health = [HealthListener(a) for a in UDP_BACKENDS]
        echo = TcpEcho(TCP_BACKEND)
        for t in (*health, echo):
            t.start()
        # The unrelated consumer: one automatic port, bound explicitly.
        other = udp(lo)
        clients = [udp(CLIENT_BASE + i) for i in range(clients_needed)]
        poll = select.poll()
        for s in backends:
            poll.register(s, select.POLLIN)

        def backend_receipts(ms):
            """Every datagram at either backend within `ms`, then quiet."""
            got, end = [], time.monotonic() + ms / 1000
            while True:
                left = max(0, int((end - time.monotonic()) * 1000))
                ready = poll.poll(left)
                if not ready:
                    return got
                for fd, _ in ready:
                    s = next(b for b in backends if b.fileno() == fd)
                    msg, peer = s.recvfrom(65536)
                    got.append([backends.index(s), msg.decode(errors='replace'), list(peer)])

        def exchange(index, tag, timeout_ms):
            """One request from client `index`; the receiving backend echoes it.
            Returns [backend, proxy source port] after an exact echo, or the
            reason it is not one."""
            c = clients[index]
            c.sendto(tag, VIP)
            ready = poll.poll(timeout_ms)
            if not ready:
                return None
            if len(ready) != 1:
                return 'two backends'
            s = next(b for b in backends if b.fileno() == ready[0][0])
            msg, peer = s.recvfrom(65536)
            if msg != tag or peer[0] != HOST or not lo <= peer[1] <= hi:
                return f'backend got {msg!r} from {peer}'
            s.sendto(tag, peer)
            c.settimeout(2)
            try:
                got = c.recvfrom(65536)
            except socket.timeout:
                return 'no echo'
            if got != (tag, VIP):
                return f'client got {got!r}'
            return [backends.index(s), peer[1]]

        with tempfile.TemporaryDirectory(prefix='zl4-168-') as td:
            cfg, log = Path(td) / 'zl4.conf', Path(td) / 'zl4.log'
            cfg.write_text(f'''workers 1
affinity off
stats {STATS[0]}:{STATS[1]}
buffers 512
buffer_size 4096
max_conns {width + clients_needed + 1024}
drain_timeout 2s
listen udp {VIP[0]}:{VIP[1]} {{
 idle_timeout 0
 balance round_robin
 health on
 health_interval 300ms
 health_timeout 500ms
 health_rise 1
 health_fall 1
 server {UDP_BACKENDS[0][0]}:{UDP_BACKENDS[0][1]}
 server {UDP_BACKENDS[1][0]}:{UDP_BACKENDS[1][1]}
}}
listen tcp {TCP_VIP[0]}:{TCP_VIP[1]} {{
 health on
 health_interval 300ms
 health_timeout 500ms
 server {TCP_BACKEND[0]}:{TCP_BACKEND[1]}
}}
''')
            result['config_sha256'] = hashlib.sha256(cfg.read_bytes()).hexdigest()
            with log.open('w') as out:
                proc = sp.Popen([exe, '-c', cfg], stdout=out, stderr=out)
            result['pid'] = proc.pid
            try:
                end = time.monotonic() + 10
                while True:
                    require(proc.poll() is None, 'zl4 running: ' + log.read_text()[-800:])
                    require(time.monotonic() < end, 'zl4 ready in 10 s')
                    try:
                        scrape()
                        break
                    except OSError:
                        time.sleep(0.02)
                require(tcp_exchange(0), 'TCP relay before any pressure')

                # Positive control and pressure: one verified association per
                # free automatic port.
                first = []
                for i in range(width - 1):
                    r = exchange(i, f'normal:{i}'.encode(), 2000)
                    require(isinstance(r, list), f'warm exchange {i}: {r}')
                    first.append(r)
                require(len({p for _, p in first}) == width - 1, 'warm source ports distinct')
                require({b for b, _ in first} == {0, 1}, 'both backends in use')
                result['backend_counts'] = [sum(b == i for b, _ in first) for i in range(2)]
                require(backend_receipts(50) == [], 'no stray warm datagrams')
                warm = settled()
                inodes_warm = socket_inodes(proc.pid)
                result['warm'] = dict(counters=warm, sockets=len(inodes_warm))

                # Pressure precondition, independent of zl4: the range is full.
                probe = udp()
                probe.setblocking(False)
                probe_errno = probe.connect_ex(UDP_BACKENDS[0])
                probe.close()
                result['exhaustion_probe_errno'] = errno.errorcode.get(probe_errno, probe_errno)
                require(probe_errno == errno.EAGAIN, 'automatic range exhausted before the rejected request')

                # G0: the rejected request.
                rejected = width - 1
                clients[rejected].sendto(b'full', VIP)
                seen = backend_receipts(QUIET_MS)
                at_full = settled()
                d = delta(at_full, warm)
                inodes_full = lasting_inodes(proc.pid)
                result['full'] = dict(backends=seen, delta=d, sockets=len(inodes_full))
                check('exhausted: neither backend receives the rejected request', seen == [], seen=seen)
                check('exhausted: no opened, active or upstream success for it',
                      d['udp_sessions_opened'] == 0 and d['udp_sessions_active'] == 0
                      and d['udp_packets_up'] == 0 and d['bytes_up'] == 0
                      and d['udp_sessions_moved'] in (0, None), delta=d)
                check('exhausted: one local rejection and one whole-datagram drop',
                      d['udp_source_unavailable'] == 1 and d['udp_dropped'] == 1, delta=d)
                check('exhausted: no backend penalty or I/O error',
                      d['connect_failed'] == 0 and d['io_errors'] == 0, delta=d)
                check('exhausted: no new proxy socket', inodes_full <= inodes_warm,
                      new=len(inodes_full - inodes_warm))

                # Repeated refusals: the same key again and fresh keys.
                fresh_pool = list(range(width + 1, width + 1 + args.refusals))
                for k in range(args.refusals):
                    idx = rejected if k % 2 == 0 else fresh_pool.pop()
                    clients[idx].sendto(f'again:{k}'.encode(), VIP)
                seen = backend_receipts(QUIET_MS)
                at_again = settled()
                d = delta(at_again, at_full)
                inodes_again = lasting_inodes(proc.pid)
                result['repeated'] = dict(backends=seen, delta=d, sockets=len(inodes_again))
                check('repeated refusals: nothing reaches a backend', seen == [], seen=seen)
                check('repeated refusals: each counted once, no claim left',
                      d['udp_source_unavailable'] == args.refusals and d['udp_dropped'] == args.refusals
                      and d['udp_sessions_opened'] == 0 and d['udp_sessions_active'] == 0
                      and d['udp_packets_up'] == 0 and d['connect_failed'] == 0 and d['io_errors'] == 0
                      and inodes_again <= inodes_warm, delta=d, new=len(inodes_again - inodes_warm))

                # Release one automatic port; one eligible claimant gets it.
                other.close()
                taken = [(rem, inode) for p, rem, inode in udp_table() if p == lo]
                stolen = [t for t in taken if t[1] in socket_inodes(proc.pid)]
                check('released: no zl4 socket takes the freed port before a claimant asks', stolen == [],
                      stolen=stolen)
                require(len(taken) == len(stolen), 'released port is free of other owners')
                fresh = width
                phases = [('retry', rejected), ('fresh', fresh)]
                if args.order == 'fresh-first':
                    phases.reverse()
                before_release = settled()
                outcomes = {}
                for n, (phase, idx) in enumerate(phases):
                    route = exchange(idx, f'released:{phase}'.encode(), QUIET_MS)
                    late = backend_receipts(50)
                    outcomes[phase] = dict(route=route, late=late, position=n)
                after_release = settled()
                d = delta(after_release, before_release)
                owner = [(rem, inode) for p, rem, inode in udp_table() if p == lo]
                proxy_inodes = socket_inodes(proc.pid)
                result['release'] = dict(outcomes=outcomes, delta=d, freed_port=owner)
                first_phase, second_phase = phases[0][0], phases[1][0]
                won = outcomes[first_phase]['route']
                check('released: the first eligible claimant gets an exact echo on the freed port',
                      isinstance(won, list) and won[1] == lo, outcome=outcomes[first_phase])
                check('released: the other claimant is refused and reaches no backend',
                      outcomes[second_phase]['route'] is None and outcomes[second_phase]['late'] == []
                      and outcomes[first_phase]['late'] == [], outcome=outcomes[second_phase])
                backend_hex = {f'0100007F:{p:04X}' for _, p in UDP_BACKENDS}
                check('released: the freed port belongs to a zl4 socket connected to a backend',
                      len(owner) == 1 and owner[0][0] in backend_hex and owner[0][1] in proxy_inodes,
                      freed_port=owner)
                check('released: one session opened, one refusal, nothing else',
                      d['udp_sessions_opened'] == 1 and d['udp_sessions_active'] == 1
                      and d['udp_packets_up'] == 1 and d['udp_source_unavailable'] == 1
                      and d['udp_dropped'] == 1 and d['connect_failed'] == 0 and d['io_errors'] == 0, delta=d)

                # Existing keys keep their original upstream tuple.
                kept = {}
                for idx in (0, (width - 1) // 2, width - 2):
                    kept[idx] = dict(before=first[idx], now=exchange(idx, f'old:{idx}'.encode(), 2000))
                result['existing'] = kept
                check('existing keys keep their original backend and source port',
                      all(v['before'] == v['now'] for v in kept.values()), kept=kept)

                # The TCP connect contract: relay and active checks.
                tcp_ok = tcp_exchange(1)
                time.sleep(0.4)
                log_text = log.read_text()
                result['health_accepts'] = [h.accepted for h in health]
                down = re.findall(r'backend \S+ is DOWN', log_text)
                check('nonblocking TCP connects still complete: relay and active checks',
                      tcp_ok and all(h.accepted >= 2 for h in health),
                      tcp_relay=tcp_ok, accepts=result['health_accepts'])
                check('no backend marked DOWN by a local refusal', down == [], down=down)
                result['before_stop'] = scrape()
            finally:
                if proc.poll() is None:
                    proc.send_signal(signal.SIGTERM)
                try:
                    result['exit'] = proc.wait(15)
                except sp.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    result['exit'] = 'killed after 15 s'
                log_text = log.read_text()
                result['log_head'] = log_text.splitlines()[:3]
                result['log_errors'] = sorted(set(re.findall(r'(?m)^.*(?:error|warn).*$', log_text)))[:20]
                final = dict(re.findall(r'zl4_(udp_sessions_active|conns_active|udp_sessions_opened) (-?\d+)', log_text))
                result['final_log'] = final

            if 'checks' in result and checks:
                check('stop: clean exit, no session left', result['exit'] == 0
                      and final.get('udp_sessions_active') == '0', exit=result['exit'], final=final)
                held = [(p, rem) for p, rem, _ in udp_table() if lo <= p <= hi]
                result['held_after_stop'] = held[:8]
                check('stop: no automatic UDP port held after exit', held == [], held=len(held))
    except Precondition as e:
        result['precondition_failed'] = str(e)
        print(json.dumps(result))
        return 2
    result['ok'] = bool(checks) and all(c['ok'] for c in checks.values())
    print(json.dumps(result))
    return 0 if result['ok'] else 1


if __name__ == '__main__':
    sys.exit(main())
