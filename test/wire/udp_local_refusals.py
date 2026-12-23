#!/usr/bin/env python3
"""Process / Wire acceptance for #188: local refusals of new UDP flows, by reason.

Runs the real zl4 binary against independent peers and compares what the peers
saw with the proxy's metrics and log. It must run as a non-root user alone in a
fresh network namespace whose only interface is `lo`: `udp_local_refusals.sh`
sets that up, and nothing here changes anything outside the namespace except
the proxy's own descriptor limit (`prlimit` on the child, same user).

  udp_local_refusals.py ZL4 [--refusals N]

Phases, one cohort of datagrams each, every datagram sent by a client bound to
an explicit port:
  control     exact exchanges, an empty datagram both ways, one oversized
              datagram (rejected before queue: oversized, not a flow refusal).
  descriptors the proxy's RLIMIT_NOFILE lowered to its lowest free descriptor:
              a new flow's socket() fails (EMFILE). The established flow keeps
              working; the refused key is admitted once the limit is restored.
  sessions    the session table filled with verified flows; the next is refused.
Each refusal must reach no backend, open nothing, count once under exactly one
bounded reason and once in `udp_dropped`, and penalise no backend. At the end
every datagram the clients sent is reconciled against the counters.

Prints one JSON object. Exit 0: every check passed. Exit 1: a product check
failed. Exit 2: a precondition failed, so the run says nothing about zl4.
"""
import argparse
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
VIP = (HOST, 62600)
STATS = (HOST, 62602)
BACKENDS = [(HOST, 62610), (HOST, 62611)]
CLIENT_BASE = 5000
BUFFER_SIZE = 4096
QUIET_MS = 300
# #182 adds `cell_flows` (an enforced cell's max_flows) and #187 `reuse_distance`;
# none of these cases has an enforced cell or uses a source port twice, so both
# must stay present at zero.
REASONS = ('draining', 'no_backend', 'sessions', 'descriptors', 'memory', 'socket', 'source', 'connect', 'cell_flows',
           'reuse_distance')
COUNTERS = ('udp_sessions_opened', 'udp_sessions_active', 'udp_packets_up', 'udp_packets_down',
            'bytes_up', 'udp_dropped', 'udp_oversized', 'udp_source_unavailable', 'conns_rejected',
            'connect_failed', 'io_errors', 'sq_full')


class Precondition(Exception):
    pass


def require(cond, what):
    if not cond:
        raise Precondition(what)


def scrape():
    with socket.create_connection(STATS, 2) as c:
        c.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
        body = c.makefile('rb').read()
    flat = dict(re.findall(rb'^zl4_(\w+) (-?\d+)$', body, re.M))
    out = {k: (int(flat[k.encode()]) if k.encode() in flat else None) for k in COUNTERS}
    refused = dict(re.findall(rb'^zl4_udp_flows_refused\{reason="(\w+)"\} (\d+)$', body, re.M))
    # A series this build does not have is recorded as absent, never as zero.
    for r in REASONS:
        out['refused.' + r] = int(refused[r.encode()]) if r.encode() in refused else None
    out['refused.unknown_reasons'] = sorted(k.decode() for k in refused if k.decode() not in REASONS)
    return out


def settled():
    last, end = scrape(), time.monotonic() + 5
    while time.monotonic() < end:
        time.sleep(0.1)
        now = scrape()
        if now == last:
            return now
        last = now
    raise Precondition('counters settle within 5 s')


def delta(after, before):
    return {k: (None if not isinstance(after[k], int) or not isinstance(before[k], int) else after[k] - before[k])
            for k in after if k != 'refused.unknown_reasons'}


def refusals_only(d, reason, n):
    """Exactly `n` under `reason` and zero under every other reason."""
    return all(d['refused.' + r] == (n if r == reason else 0) for r in REASONS)


class HealthListener(threading.Thread):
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


def lowest_lasting_fd(pid):
    """The lowest descriptor that nothing holds for good: a health check's
    brief socket is there at some of fifty looks over 0.1 s, not at all."""
    low = lowest_free_fd(pid)
    for _ in range(50):
        time.sleep(.002)
        low = min(low, lowest_free_fd(pid))
    return low


def lowest_free_fd(pid):
    used = {int(fd) for fd in os.listdir(f'/proc/{pid}/fd')}
    n = 0
    while n in used:
        n += 1
    return n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('zl4')
    ap.add_argument('--refusals', type=int, default=24)
    args = ap.parse_args()

    result = dict(case='udp_local_refusals', checks={}, kernel=platform.release(), machine=platform.machine(),
                  boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                  python=platform.python_version())
    checks = result['checks']
    sent = dict(n=0)  # every datagram a client sent to a VIP

    def check(name, ok, **seen):
        checks[name] = dict(ok=bool(ok), **seen)

    try:
        require(os.getuid() != 0 and os.geteuid() != 0, 'run as non-root')
        require(socket.if_nameindex() == [(1, 'lo')], 'only lo in this namespace')
        require(os.environ.get('ISOLATED_NET') == os.readlink('/proc/self/ns/net'), 'launcher namespace')
        result['netns'] = os.readlink('/proc/self/ns/net')
        lo, hi = map(int, Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split())
        result['port_range'] = [lo, hi]
        explicit = [VIP[1], STATS[1], CLIENT_BASE, CLIENT_BASE + 200]
        explicit += [p for _, p in BACKENDS]
        require(all(not lo <= p <= hi for p in explicit), 'explicit ports outside the automatic range')

        exe = Path(args.zl4).resolve(strict=True)
        result['binary'] = dict(path=str(exe), sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),
                                version=sp.run([exe, '--version'], capture_output=True, text=True).stdout.strip())

        def udp(port=None):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            if port is not None:
                s.bind((HOST, port))
            return s

        backends = [udp(p) for _, p in BACKENDS]
        health = [HealthListener(a) for a in BACKENDS]
        for t in health:
            t.start()
        clients = {}

        def client(k):
            if k not in clients:
                clients[k] = udp(CLIENT_BASE + k)
            return clients[k]

        poll = select.poll()
        for s in backends:
            poll.register(s, select.POLLIN)

        def receipts(ms):
            got, end = [], time.monotonic() + ms / 1000
            while True:
                ready = poll.poll(max(0, int((end - time.monotonic()) * 1000)))
                if not ready:
                    return got
                for fd, _ in ready:
                    s = next(b for b in backends if b.fileno() == fd)
                    msg, peer = s.recvfrom(65536)
                    got.append([backends.index(s), msg[:40].decode(errors='replace'), len(msg), list(peer)])

        def send(k, payload, vip=VIP):
            client(k).sendto(payload, vip)
            sent['n'] += 1

        def exchange(k, payload, vip=VIP, timeout_ms=2000):
            """One request from client `k`, echoed by the backend that gets
            it. [backend, proxy source port] after an exact echo, or why not."""
            send(k, payload, vip)
            ready = poll.poll(timeout_ms)
            if not ready:
                return None
            if len(ready) != 1:
                return 'two backends'
            s = next(b for b in backends if b.fileno() == ready[0][0])
            msg, peer = s.recvfrom(65536)
            if msg != payload:
                return f'backend got {len(msg)} bytes'
            s.sendto(payload, peer)
            c = client(k)
            c.settimeout(2)
            try:
                got = c.recvfrom(65536)
            except socket.timeout:
                return 'no echo'
            if got != (payload, vip):
                return f'client got {len(got[0])} bytes from {got[1]}'
            return [backends.index(s), peer[1]]

        with tempfile.TemporaryDirectory(prefix='zl4-188-') as td:
            cfg, log = Path(td) / 'zl4.conf', Path(td) / 'zl4.log'
            cfg.write_text(f'''workers 1
affinity off
stats {STATS[0]}:{STATS[1]}
buffers 256
buffer_size {BUFFER_SIZE}
max_conns 16
drain_timeout 2s
listen udp {VIP[0]}:{VIP[1]} {{
 idle_timeout 0
 balance round_robin
 health on
 health_interval 300ms
 health_timeout 500ms
 health_rise 1
 health_fall 1
 server {BACKENDS[0][0]}:{BACKENDS[0][1]}
 server {BACKENDS[1][0]}:{BACKENDS[1][1]}
}}
''')
            result['config_sha256'] = hashlib.sha256(cfg.read_bytes()).hexdigest()
            with log.open('w') as out:
                proc = sp.Popen([exe, '-c', cfg], stdout=out, stderr=out)
            result['pid'] = proc.pid
            limit = resource.prlimit(proc.pid, resource.RLIMIT_NOFILE)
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
                limit = resource.prlimit(proc.pid, resource.RLIMIT_NOFILE)
                result['proxy_nofile'] = list(limit)
                start = settled()
                result['start'] = start

                # control: exact exchanges, empty both ways, one oversized.
                r0 = exchange(0, b'control:0')
                r1 = exchange(1, b'control:1')
                send(0, b'')
                empty_up = receipts(QUIET_MS)
                empty_down = None
                if len(empty_up) == 1 and empty_up[0][2] == 0:
                    backends[empty_up[0][0]].sendto(b'', tuple(empty_up[0][3]))
                    client(0).settimeout(2)
                    try:
                        empty_down = list(client(0).recvfrom(65536))
                        empty_down = [len(empty_down[0]), list(empty_down[1])]
                    except socket.timeout:
                        empty_down = 'none'
                send(0, b'x' * (BUFFER_SIZE + 1000))
                oversized_seen = receipts(QUIET_MS)
                ctl = settled()
                d = delta(ctl, start)
                result['control'] = dict(routes=[r0, r1], empty_up=empty_up, empty_down=empty_down,
                                         oversized_seen=oversized_seen, delta=d)
                require(isinstance(r0, list) and isinstance(r1, list), f'control exchanges {r0} {r1}')
                check('control: exact exchanges on both backends', {r0[0], r1[0]} == {0, 1}, routes=[r0, r1])
                check('control: an empty datagram is relayed both ways',
                      len(empty_up) == 1 and empty_up[0][2] == 0 and empty_down == [0, list(VIP)],
                      up=empty_up, down=empty_down)
                check('control: oversized dropped whole, counted once, not a flow refusal',
                      oversized_seen == [] and d['udp_oversized'] == 1 and d['udp_dropped'] == 1
                      and refusals_only(d, None, 0), delta=d)
                check('control: series present with every bounded reason and nothing else',
                      all(isinstance(ctl['refused.' + r], int) for r in REASONS)
                      and ctl['refused.unknown_reasons'] == [], snapshot={k: v for k, v in ctl.items()
                                                                         if k.startswith('refused.')})

                # descriptors: socket() for a new flow fails with EMFILE.
                before = settled()
                log_before = log.read_text().count('\n')
                free = lowest_lasting_fd(proc.pid)
                resource.prlimit(proc.pid, resource.RLIMIT_NOFILE, (free, limit[1]))
                result['descriptors_soft_limit'] = free
                # Pressure precondition, independent of zl4's counters: the
                # proxy has no descriptor below its soft limit.
                require(lowest_free_fd(proc.pid) >= free, 'proxy at its descriptor limit')
                during_established = exchange(0, b'established:during-emfile')
                for k in range(args.refusals):
                    send(2 if k % 2 == 0 else 30 + k, f'nofd:{k}'.encode())
                seen = receipts(QUIET_MS)
                fds_during = lowest_free_fd(proc.pid)
                resource.prlimit(proc.pid, resource.RLIMIT_NOFILE, limit)
                after = settled()
                d = delta(after, before)
                log_lines = log.read_text().splitlines()[log_before:]
                retried = exchange(2, b'nofd:retry')
                after_retry = settled()
                d_retry = delta(after_retry, after)
                result['descriptors'] = dict(seen=seen, delta=d, established=during_established,
                                             log_lines=log_lines[:10], log_line_count=len(log_lines),
                                             retried=retried, retry_delta=d_retry, fds_during=fds_during)
                check('descriptors: the established flow keeps its tuple',
                      during_established == r0, now=during_established, before=r0)
                check('descriptors: no refused datagram reaches a backend, nothing opens',
                      seen == [] and d['udp_sessions_opened'] == 0 and d['udp_sessions_active'] == 0
                      and d['udp_packets_up'] == 1, seen=seen, delta=d)
                check('descriptors: each refusal counted once under descriptors and in udp_dropped',
                      refusals_only(d, 'descriptors', args.refusals) and d['udp_dropped'] == args.refusals
                      and d['udp_source_unavailable'] == 0, delta=d)
                check('descriptors: no backend penalty or I/O error',
                      d['connect_failed'] == 0 and d['io_errors'] == 0
                      and not any('DOWN' in line for line in log_lines), delta=d)
                # The active checks' own sockets fail too while the limit
                # holds (a few per health interval): those are the probes',
                # not the flows'. One line per refused datagram is the flood.
                socket_lines = sum('socket' in line for line in log_lines)
                check('descriptors: refusals are counted, not logged once per datagram',
                      socket_lines < args.refusals // 2, socket_lines=socket_lines, lines=log_lines[:5])
                check('descriptors: the refused key is admitted after the limit returns',
                      isinstance(retried, list) and d_retry['udp_sessions_opened'] == 1
                      and refusals_only(d_retry, None, 0), retried=retried, delta=d_retry)

                # sessions: fill the table with verified flows; the next is refused.
                before = settled()
                opened_keys, refused_key = [], None
                for k in range(40, 120):
                    r = exchange(k, f'fill:{k}'.encode(), timeout_ms=QUIET_MS)
                    if r is None:
                        refused_key = k
                        break
                    require(isinstance(r, list), f'fill exchange {k}: {r}')
                    opened_keys.append(k)
                late = receipts(50)
                after = settled()
                d = delta(after, before)
                result['sessions'] = dict(opened=len(opened_keys), refused_key=refused_key, late=late,
                                          delta=d, active=after['udp_sessions_active'])
                require(refused_key is not None, 'session table fills within 80 flows')
                check('sessions: the refused flow reaches no backend', late == [], late=late)
                check('sessions: counted once under sessions, in conns_rejected and udp_dropped',
                      refusals_only(d, 'sessions', 1) and d['conns_rejected'] == 1 and d['udp_dropped'] == 1
                      and d['udp_sessions_opened'] == len(opened_keys), delta=d)
                check('sessions: established flows unaffected', exchange(1, b'control:1:again') == r1)

                # Reconcile the whole cohort: every datagram a client sent was
                # submitted upstream or dropped once, never both, never twice.
                final = settled()
                d = delta(final, start)
                refused_total = sum(d['refused.' + r] or 0 for r in REASONS)
                result['reconcile'] = dict(sent=sent['n'], delta=d, refused_total=refused_total)
                check('reconcile: sent = submitted upstream + dropped',
                      sent['n'] == d['udp_packets_up'] + d['udp_dropped'], sent=sent['n'], delta=d)
                check('reconcile: refusals by reason are a subset of udp_dropped, disjoint from oversized',
                      refused_total + d['udp_oversized'] <= d['udp_dropped']
                      and refused_total == args.refusals + 1, refused=refused_total, delta=d)
                check('reconcile: source_unavailable agrees with its reason series (#168)',
                      d['udp_source_unavailable'] == d['refused.source'] == 0, delta=d)
                result['health_accepts'] = [h.accepted for h in health]
                check('active checks reach both backends', all(result['health_accepts']), accepts=result['health_accepts'])
                check('active checks kept reaching both backends', all(a >= 2 for a in result['health_accepts']),
                      accepts=result['health_accepts'])
                result['before_stop'] = scrape()
            finally:
                if proc.poll() is None:
                    try:
                        resource.prlimit(proc.pid, resource.RLIMIT_NOFILE, limit)
                    except (OSError, TypeError):
                        pass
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
                result['final_refused'] = re.findall(r'zl4_udp_flows_refused\{reason="\w+"\} \d+', log_text)
            if checks:
                down = re.findall(r'backend \S+ is DOWN', log_text)
                check('no backend is ever DOWN', down == [], down=down)
                check('stop: clean exit, refusals in the final counters',
                      result['exit'] == 0 and len(result['final_refused']) == len(REASONS),
                      exit=result['exit'], final=result['final_refused'])
    except Precondition as e:
        result['precondition_failed'] = str(e)
        print(json.dumps(result))
        return 2
    result['ok'] = bool(checks) and all(c['ok'] for c in checks.values())
    print(json.dumps(result))
    return 0 if result['ok'] else 1


if __name__ == '__main__':
    sys.exit(main())
