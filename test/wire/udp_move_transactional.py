#!/usr/bin/env python3
"""#172 Process / Wire, for the held #162 health candidate only.

Two real worker rings in one process, one full, with an unrelated VIP from
one of the same clients. Stop A's TCP checks but keep listening for UDP on
A, B and C. Distinguish forwarding to a DOWN peer, eviction without a move,
and an actual new binding. Exit 2 for invalid preconditions, 1 for a failed
product check. Run via udp_move_transactional.sh in a disposable guest.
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

HOST = '127.0.0.1'
VIP = (HOST, 62600)
SIBLING = ('127.0.0.2', 62600)
STATS = (HOST, 62602)
BACKENDS = {'A': (HOST, 62610), 'B': (HOST, 62611), 'C': (HOST, 62612)}
CHECKS = {'A': (HOST, 62620), 'B': (HOST, 62621)}
CLIENT_BASE = 3000
PER_WORKER = 16
COUNTERS = ('udp_sessions_opened', 'udp_sessions_active', 'udp_packets_up', 'udp_dropped',
            'conns_rejected', 'connect_failed', 'udp_source_unavailable', 'io_errors',
            'sq_full', 'udp_sessions_moved', 'udp_moves_attempted', 'udp_moves_deferred',
            'udp_moves_failed', 'cq_overflow', 'udp_refused', 'stale_free', 'stale_gen')


class Precondition(Exception):
    pass


def require(cond, what):
    if not cond:
        raise Precondition(what)


def scrape():
    with socket.create_connection(STATS, 1) as s:
        s.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
        raw = s.makefile('rb').read().decode()
    fields = dict(re.findall(r'^zl4_(\w+) (-?\d+)$', raw, re.M))
    return {k: int(fields[k]) for k in COUNTERS if k in fields}


def delta(after, before):
    return {k: after[k] - before[k] for k in after}


def listen_tcp(addr):
    # Drain the check endpoint: a full backlog is not the intended outage.
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(addr)
    s.listen(64)

    def drain():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            c.close()
    threading.Thread(target=drain, daemon=True).start()
    return s


def rings_for(pid):
    root = Path(f'/proc/{pid}')
    rings = []
    for fd in (root/'fd').iterdir():
        try:
            if os.readlink(fd) == 'anon_inode:[io_uring]':
                rings.append(root/'fdinfo'/fd.name)
        except FileNotFoundError:  # a concurrent health check ended
            continue
    require(len(rings) == 2, f'expected two worker rings: {rings}')
    return sorted(rings)


def occupancy(rings, count):
    # c24d70a follow-up/local.py: each idle upstream has one RECV;
    # listener RECVMSGs and the stats/health sockets are not counted.
    for _ in range(100):
        rows = [r.read_text() for r in rings]
        sizes = [len(re.findall(r'^\s*op=27,', row, re.M)) for row in rows]
        if all('PollList:' in row for row in rows) and sum(sizes) == count:
            return sizes
        time.sleep(.002)
    raise Precondition(f'expected {count} RECVs, saw {sizes}')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('zl4', type=Path)
    ap.add_argument('--order', choices=('full-first', 'nonfull-first'), required=True)
    args = ap.parse_args()
    out = {'issue': 172, 'order': args.order, 'errors': [], 'events': []}
    try:
        require(os.getuid() != 0, 'must not run as root')
        require(socket.if_nameindex() == [(1, 'lo')], 'needs a fresh netns with only lo')
        require(os.environ.get('ISOLATED_NET') == os.readlink('/proc/self/ns/net'), 'not the wrapper netns')
        zl4 = args.zl4.resolve()
        out['identity'] = {
            'uname': ' '.join(platform.uname()), 'uid': os.getuid(), 'netns': os.environ['ISOLATED_NET'],
            'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            'zl4_sha256': hashlib.sha256(zl4.read_bytes()).hexdigest(),
            'driver_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            'zl4_version': sp.check_output([zl4, '-V'], stderr=sp.STDOUT, text=True).strip(),
            'port_range': Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split(),
        }
        with tempfile.TemporaryDirectory() as tmp:
            run(zl4, Path(tmp), out)
        status = int(bool(out['errors']))
    except (Precondition, OSError, sp.SubprocessError) as e:
        out['precondition'] = str(e)
        status = 2
    out['status'] = status
    print(json.dumps(out, sort_keys=True))
    return status


def run(zl4, tmp, out):
    udp = {k: socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for k in BACKENDS}
    for k, s in udp.items():
        s.bind(BACKENDS[k])
    checks = {k: listen_tcp(a) for k, a in CHECKS.items()}
    cfg = tmp / 'zl4.conf'
    log = tmp / 'zl4.log'
    cfg.write_text(f'''workers 2
affinity off
max_conns {2 * PER_WORKER}
buffers 128
buffer_size 2048
sq_entries 128
stats {STATS[0]}:{STATS[1]}
tick 20ms
listen udp {VIP[0]}:{VIP[1]} {{
 idle_timeout 0
 balance round_robin
 health on
 health_interval 100ms
 health_timeout 80ms
 health_fall 2
 health_rise 2
 server {BACKENDS['A'][0]}:{BACKENDS['A'][1]} check={CHECKS['A'][0]}:{CHECKS['A'][1]}
 server {BACKENDS['B'][0]}:{BACKENDS['B'][1]} check={CHECKS['B'][0]}:{CHECKS['B'][1]}
}}
listen udp {SIBLING[0]}:{SIBLING[1]} {{
 idle_timeout 0
 server {BACKENDS['C'][0]}:{BACKENDS['C'][1]}
}}
''')
    clients = []
    observers = {s: k for k, s in udp.items()}

    def check(ok, what):
        if not ok:
            out['errors'].append(what)

    def wait_for(fragment, count=1):
        end = time.monotonic() + 4
        while log.read_text().count(fragment) < count:
            require(p.poll() is None and time.monotonic() < end, 'missing log: ' + fragment)
            time.sleep(.005)

    def exchange(client, tag, expected=None, vip=VIP, quiet=.004):
        token = tag.encode()
        client.sendto(token, vip)
        event = dict(tag=tag, client=client.getsockname()[1], vip=vip, ns=time.monotonic_ns(),
                     receipts=[], replies=[])
        out['events'].append(event)
        deadline = time.monotonic() + (.12 if expected == '-' else .5)
        while True:
            ready = select.select([*observers, *clients], [], [], max(0, deadline-time.monotonic()))[0]
            if not ready:
                break
            for s in ready:
                data, peer = s.recvfrom(4096)
                if s in observers:
                    event['receipts'].append([observers[s], data.hex(), peer, time.monotonic_ns()])
                    s.sendto(b'R' + data, peer)
                else:
                    event['replies'].append([s.getsockname()[1], data.hex(), peer, time.monotonic_ns()])
                    deadline = min(deadline, time.monotonic() + quiet)
        got, replies = event['receipts'], event['replies']
        exact = (len(got) == len(replies) == 1 and got[0][1] == token.hex() and
                 replies[0][:3] == [event['client'], (b'R'+token).hex(), vip])
        if expected is None:
            require(exact, f'setup exchange failed: {tag}')
        elif expected == '-':
            check(not got and not replies, tag + ': unexpected forwarding')
        else:
            check(exact and got[0][0] == expected, tag + ': wrong peer, bytes or count')
        return (got[0][0], got[0][2]) if got else (None, None)

    with log.open('w') as stream:
        p = sp.Popen([zl4, '-c', cfg], stdout=stream, stderr=sp.STDOUT)
    try:
        wait_for('2/2 workers running')
        time.sleep(.3)
        rings = rings_for(p.pid)
        out['rings'] = [r.name for r in rings]
        state = occupancy(rings, 0)
        bindings = [[], []]
        for i in range(2 * PER_WORKER):
            client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            client.bind((HOST, CLIENT_BASE+i))
            clients.append(client)
            for vip in ([VIP, SIBLING] if i == 0 else [VIP]):
                name, peer = exchange(client, f'open:{i}:{vip[0]}', vip=vip)
                after = occupancy(rings, sum(state)+1)
                change = [a-b for a, b in zip(after, state)]
                require(sorted(change) == [0, 1], f'ambiguous owner: {change}')
                state = after
                out['events'][-1]['recv'] = state
                if vip == SIBLING:
                    require(name == 'C', 'wrong sibling backend')
                    sibling = peer
                else:
                    bindings[change.index(1)].append((name, client, peer))
            if max(state) == PER_WORKER:
                break
        full = state.index(PER_WORKER)
        out['occupancy'] = state
        out['global_spare'] = 2 * PER_WORKER - sum(state)
        out['initial'] = scrape()
        require(out['global_spare'] > 0 and out['initial']['udp_sessions_active'] == sum(state)
                and out['initial']['conns_rejected'] == 0 and ' is DOWN' not in log.read_text(), 'invalid setup')
        require(all({b[0] for b in group} == {'A', 'B'} for group in bindings), 'need A and B on both workers')
        checks['A'].shutdown(socket.SHUT_RDWR)
        checks['A'].close()
        wait_for('127.0.0.1:62610 is DOWN')
        check(exchange(clients[0], 'sibling-down', 'C', SIBLING)[1] == sibling, 'sibling moved')
        order = [full, 1-full] if out['order'] == 'full-first' else [1-full, full]
        for w in order:
            _, client, old = next(b for b in bindings[w] if b[0] == 'A')
            before = scrape()
            _, new = exchange(client, f'move:{w}', '-' if w == full else 'B', quiet=.12)
            d = delta(scrape(), before)
            out['events'][-1]['delta'] = d
            moved = int(w != full)
            want = dict.fromkeys(COUNTERS, 0)
            want.update(udp_moves_attempted=1, udp_sessions_moved=moved, udp_sessions_opened=moved,
                        udp_packets_up=moved, udp_dropped=1-moved, conns_rejected=1-moved,
                        udp_moves_deferred=1-moved)
            check(d == want, f'worker {w}: move accounting or occupancy')
            if w == full:
                preserved = (client, old)
            else:
                check(new != old and exchange(client, 'next', 'B')[1] == new, 'new binding changed')
        checks['A'] = listen_tcp(CHECKS['A'])
        wait_for('127.0.0.1:62610 is UP')
        check(exchange(preserved[0], 'back', 'A')[1] == preserved[1], 'prior binding not preserved')
        for w, group in enumerate(bindings):
            _, client, peer = next(b for b in group if b[0] == 'B')
            check(exchange(client, f'B:{w}', 'B')[1] == peer, f'B:{w} binding changed')
        check(exchange(clients[0], 'sibling-after', 'C', SIBLING, .2)[1] == sibling, 'sibling changed')
        out['final'] = scrape()
        check(log.read_text().count(' is DOWN') == 1, 'unexpected health transitions')
        check(out['final']['udp_sessions_active'] == sum(state), 'wrong final session count')
    finally:
        p.terminate()
        try:
            rc = p.wait(5)
        except sp.TimeoutExpired:
            p.kill()
            rc = p.wait()
        out['exit'] = rc
        out['log_events'] = [x for x in log.read_text().splitlines() if 'zl4_' not in x and '# ' not in x][-40:]
    check(rc == 0, 'unclean stop')


if __name__ == '__main__':
    sys.exit(main())
