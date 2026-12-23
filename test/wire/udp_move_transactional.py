#!/usr/bin/env python3
"""#172 Process / Wire, for a build with a movement policy (the held #162
health candidate, or the local adapter that puts #172 under it).

Two real worker rings in one process, one with a full session table, an
unrelated sibling VIP and a filler VIP from the same clients. Stop A's TCP
checks but keep A, B, C and D listening for UDP. Distinguish forwarding to a
DOWN peer, eviction counted as a move, and an actual new binding.

Phases (the first two in the order given by --order):
  full      a move on the full worker: refused (sessions); the prior binding,
            its socket and its source port stay; nothing reaches any peer.
  nonfull   a move on the other worker: B sees the datagram once, the next
            one uses the same new binding, a late reply on the old binding
            reaches no client.
  descriptors  the proxy's RLIMIT_NOFILE lowered below its lowest free
            descriptor: a move is refused, the binding stays; restored, the
            same key's next datagram moves (no replay of the refused one).
  source    every free port of the namespace's automatic range occupied: a
            move is refused (for the ports of the earlier moves, which rest;
            #187), the binding stays and no socket leaks; one port released,
            the next datagram moves through exactly that port.
  slot      a second move on the full worker is refused; a filler session on
            that worker ends (its backend's port closed, ICMP refused) and the
            same key's next datagram moves.
  back      A's checks restored: the binding kept by the full worker's first
            refusal reaches A from its original source port; B's bindings and
            the sibling VIP never changed.

Observations, each checked on its own: the backends' receipts (A, B, C, D)
and the clients' replies; the kernel's view of the proxy (each ring's armed
RECVs from fdinfo, the proxy's UDP sockets with their ports from /proc/net);
and the proxy's counters. A counter series the build does not have is listed
under `absent`, never compared as zero, so a baseline without the #172/#188
series still fails or passes on what its peers and the kernel show.

Exit 2 for invalid preconditions, 1 for a failed product check. Run via
udp_move_transactional.sh in a disposable guest.

--wildcard runs the same phases on one wildcard listener with #162 native
health_send checks. One client reaches several local addresses. On each
worker its first A and B are separate bindings; the B sibling stays put
through the refusal or replacement of A. --pinned tests the product without
the held policy on the same topology, using explicit TCP checks. The separate connect-failure
case gives B a reachable check port but no UDP route: one real failed
replacement, distinct from a local deferral.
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
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time

PROBE = bytes.fromhex('f00d')
HOST = '127.0.0.1'
VIP = (HOST, 62600)
SIBLING = ('127.0.0.2', 62600)
FILLER = ('127.0.0.3', 62600)
STATS = (HOST, 62602)
BACKENDS = {'A': (HOST, 62610), 'B': (HOST, 62611), 'C': (HOST, 62612), 'D': (HOST, 62613)}
CHECKS = {'A': (HOST, 62620), 'B': (HOST, 62621)}
CLIENT_BASE = 3000
FILLER_BASE = 3500
MAX_CLIENTS = 120
PER_WORKER = 16
# Present in every build under test (4ca9552 and later).
LEGACY = ('udp_sessions_opened', 'udp_sessions_active', 'udp_packets_up', 'udp_dropped',
          'conns_rejected', 'connect_failed', 'udp_source_unavailable', 'io_errors',
          'sq_full', 'udp_sessions_moved', 'cq_overflow', 'udp_refused')
MOVE_REASONS = ('draining', 'no_backend', 'sessions', 'descriptors', 'memory', 'socket',
                'source', 'connect', 'buffers', 'submission', 'reuse_distance')
FLOW_REASONS = MOVE_REASONS[:8]
# #172 and #188 series: absent from the baseline.
LEDGER = (('udp_moves_attempted', 'udp_moves_deferred', 'udp_moves_failed',
           'udp_rejected{direction="up",reason="move"}',
           'udp_rejected{direction="up",reason="admission"}')
          + tuple(f'udp_moves_refused{{reason="{r}"}}' for r in MOVE_REASONS)
          + tuple(f'udp_flows_refused{{reason="{r}"}}' for r in FLOW_REASONS))


class Precondition(Exception):
    pass


def require(cond, what):
    if not cond:
        raise Precondition(what)


def scrape(health=None):
    with socket.create_connection(STATS, 1) as s:
        s.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
        raw = s.makefile('rb').read().decode()
    fields = dict(re.findall(r'^zl4_(\w+(?:\{[^}]*\})?) (-?\d+)$', raw, re.M))
    if health is not None:
        health.update({k: int(v) for k, v in fields.items()
                       if k.startswith(('health_last_result{', 'backend_up{'))})
    return {k: int(fields[k]) for k in LEGACY + LEDGER if k in fields}


def delta(after, before):
    return {k: after[k] - before[k] for k in after if k in before}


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


def rings_for(pid, workers=2):
    root = Path(f'/proc/{pid}')
    rings = []
    for fd in (root/'fd').iterdir():
        try:
            if os.readlink(fd) == 'anon_inode:[io_uring]':
                rings.append(root/'fdinfo'/fd.name)
        except FileNotFoundError:  # a concurrent health check ended
            continue
    require(len(rings) == workers, f'expected {workers} worker rings: {rings}')
    return sorted(rings)


def recvs(rings):
    # c24d70a follow-up/local.py: each idle upstream has one armed RECV;
    # listener RECVMSGs and the stats/health sockets are not counted.
    for _ in range(50):
        rows = [r.read_text() for r in rings]
        if all('PollList:' in row for row in rows):
            return [len(re.findall(r'^\s*op=27,', row, re.M)) for row in rows]
        time.sleep(.002)
    raise Precondition('fdinfo without PollList')


def occupancy(rings, count):
    sizes = None
    for _ in range(100):
        sizes = recvs(rings)
        if sum(sizes) == count:
            return sizes
        time.sleep(.002)
    raise Precondition(f'expected {count} RECVs, saw {sizes}')


def endpoint_claims(pid):
    """Match #175 Unix endpoints to owned fds. Never ignore unknown sockets."""
    links = set()
    for fd in Path(f'/proc/{pid}/fd').iterdir():
        try:
            links.add(os.readlink(fd))
        except FileNotFoundError:
            pass
    return {int(f[6]): f[7] for line in Path('/proc/net/unix').read_text().splitlines()[1:]
            if len(f := line.split()) == 8 and f[7].startswith('@zl4/endpoint/')
            and f'socket:[{f[6]}]' in links}


def udp_sockets(pid):
    """The proxy's sockets other than TCP and endpoint claims: inode ->
    [local port, remote port] for a UDP socket (remote 0: a listener), [-1, -1]
    for a socket in no table (an unbound one, such as a datagram socket whose
    connect found no source port: /proc/net/udp lists only bound sockets)."""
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
    for i in inodes - rows.keys() - tcp - endpoint_claims(pid).keys():
        rows[i] = [-1, -1]
    return rows


def stable_sockets(pid):
    """udp_sockets twice alike, 5 ms apart: a health check's TCP socket can be
    in no table for the moment before its connect or after its close."""
    seen = udp_sockets(pid)
    for _ in range(200):
        time.sleep(.005)
        again = udp_sockets(pid)
        if again == seen:
            return seen
        seen = again
    raise Precondition('proxy sockets never settled')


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
    ap.add_argument('zl4', type=Path)
    ap.add_argument('--order', choices=('full-first', 'nonfull-first', 'connect-failure'), required=True)
    ap.add_argument('--wildcard', action='store_true')
    ap.add_argument('--pinned', action='store_true')
    args = ap.parse_args()
    if args.order == 'connect-failure' and (not args.wildcard or args.pinned):
        ap.error('connect-failure requires --wildcard and the held policy')
    if args.pinned and not args.wildcard:
        ap.error('--pinned requires --wildcard')
    out = {'issue': 172, 'order': args.order, 'checks': {}, 'errors': [], 'events': [], 'phases': {},
           'wildcard': args.wildcard, 'pinned': args.pinned, 'probes': []}
    try:
        require(os.getuid() != 0, 'must not run as root')
        require(socket.if_nameindex() == [(1, 'lo')], 'needs a fresh netns with only lo')
        require(os.environ.get('ISOLATED_NET') == os.readlink('/proc/self/ns/net'), 'not the wrapper netns')
        zl4 = args.zl4.resolve()
        lo, hi = map(int, Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split())
        explicit = [p for _, p in (VIP, STATS, *BACKENDS.values(), *CHECKS.values())]
        explicit += [CLIENT_BASE - PER_WORKER, CLIENT_BASE + MAX_CLIENTS, FILLER_BASE, FILLER_BASE + PER_WORKER, 62601]
        require(all(not lo <= p <= hi for p in explicit), 'clients and servers outside the automatic range')
        require(hi - lo + 1 >= 4 * PER_WORKER, 'automatic range has room for the sessions')
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        require(hard >= hi - lo + 1 + 1024, 'driver can hold the whole automatic range')
        resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
        out['identity'] = {
            'uname': ' '.join(platform.uname()), 'uid': os.getuid(), 'netns': os.environ['ISOLATED_NET'],
            'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            'zl4_sha256': hashlib.sha256(zl4.read_bytes()).hexdigest(),
            'driver_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            'zl4_version': sp.check_output([zl4, '-V'], stderr=sp.STDOUT, text=True).strip(),
            'port_range': [lo, hi], 'init_port_range': os.environ.get('INIT_PORT_RANGE'),
            'python': platform.python_version(),
        }
        with tempfile.TemporaryDirectory() as tmp:
            run(zl4, Path(tmp), out, lo, hi)
        status = int(bool(out['errors']))
    except (Precondition, OSError, sp.SubprocessError) as e:
        out['precondition'] = f'{type(e).__name__}: {e}'
        status = 2
    out['status'] = status
    print(json.dumps(out, sort_keys=True))
    return status


def run(zl4, tmp, out, lo, hi):
    wildcard, pinned = out['wildcard'], out['pinned']
    failed = out['order'] == 'connect-failure'
    native = wildcard and not (pinned or failed)
    targets = BACKENDS.copy()
    udp = {k: socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for k in BACKENDS}
    if failed:
        # No external route exists in this namespace. Bind the observer
        # without installing a local route or changing any network setting.
        targets['B'] = ('192.0.2.1', BACKENDS['B'][1])
        udp['B'].setsockopt(socket.IPPROTO_IP, getattr(socket, 'IP_FREEBIND', 15), 1)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
            out['connect_errno'] = control.connect_ex(targets['B'])
            require(out['connect_errno'] == errno.ENETUNREACH, 'B must have no UDP route')
    for k, s in udp.items():
        s.bind(targets[k])
    filler_vip = (FILLER[0], 62601) if wildcard else FILLER
    listener = '0.0.0.0' if wildcard else VIP[0]
    checks = {} if native else {k: listen_tcp(a) for k, a in CHECKS.items()}
    answering = {'A', 'B'}
    # The long interval gives the movement phases a quiet window between
    # probes. The port refusal here is the move's, not a probe collision.
    settings = ('health_interval 2500ms\n health_timeout 80ms\n health_fall 1\n health_rise 1\n health_send f00d'
                if native else 'health_interval 100ms\n health_timeout 80ms\n health_fall 3\n health_rise 2')
    servers = '\n '.join(f'server {targets[k][0]}:{targets[k][1]}' + ('' if native else f' check={HOST}:{CHECKS[k][1]}')
                         for k in 'AB')
    sibling_listener = '' if wildcard else f'''listen udp {SIBLING[0]}:{SIBLING[1]} {{
 idle_timeout 0
 server {BACKENDS['C'][0]}:{BACKENDS['C'][1]}
}}
'''
    cfg = tmp / 'zl4.conf'
    log = tmp / 'zl4.log'
    # health_fall 3: the descriptor phase holds the proxy's limit for about
    # 130 ms, so at most two of B's 100 ms checks fall inside it. The held
    # candidate skips a check whose socket() fails (it logs `socket: MFILE`)
    # rather than failing it; the margin keeps B up if a build did not.
    cfg.write_text(f'''workers 2
affinity off
max_conns {2 * PER_WORKER}
buffers 128
buffer_size 2048
sq_entries 128
stats {STATS[0]}:{STATS[1]}
tick 20ms
listen udp {listener}:{VIP[1]} {{
 idle_timeout 0
 balance round_robin
 health on
 {settings}
 {servers}
}}
{sibling_listener}listen udp {filler_vip[0]}:{filler_vip[1]} {{
 idle_timeout 0
 server {BACKENDS['D'][0]}:{BACKENDS['D'][1]}
}}
''')
    out['config'] = cfg.read_text()
    clients = []
    observers = {s: k for k, s in udp.items()}
    absent = set()
    refused_tokens = []

    def check(ok, cat, what):
        # Every check made is named in the row; one made twice must hold twice.
        name = f'[{cat}] {what}'
        out['checks'][name] = out['checks'].get(name, True) and bool(ok)
        if not ok:
            out['errors'].append(name)

    def probe_ready(timeout):
        """While waiting for health, do not discard a late data datagram."""
        for s in select.select([udp['A'], udp['B']], [], [], timeout)[0]:
            payload, peer = s.recvfrom(4096)
            k = observers[s]
            require(payload == PROBE, f'stray data at {k} during health check: {payload!r}')
            out['probes'].append([k, payload.hex(), peer, time.monotonic_ns(), k in answering])
            if k in answering:
                s.sendto(payload, peer)

    def wait_for(fragment, count=1):
        end = time.monotonic() + 6
        while log.read_text().count(fragment) < count:
            require(p.poll() is None and time.monotonic() < end, 'missing log: ' + fragment)
            if native:
                probe_ready(.005)
            else:
                time.sleep(.005)

    def exchange(client, tag, expected=None, vip=VIP, quiet=.004):
        """Send `tag`; collect every backend receipt and client reply until
        quiet. expected None: a setup exchange; '-': nothing may arrive
        anywhere; 'X': exactly one receipt at X and the reply from `vip`."""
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
            refused_tokens.append(token.hex())
            check(not got and not replies, 'peer', tag + ': a refused datagram reached a peer or client')
        else:
            check(exact and got[0][0] == expected, 'peer', tag + f': want exactly one at {expected} and its reply')
        return (got[0][0], got[0][2]) if got else (None, None)

    def counters(d, legacy, ledger, what):
        """Compare a counter delta: every LEGACY series against `legacy`
        (default 0), every LEDGER series present against `ledger` (default 0)."""
        for k in LEGACY:
            check(k in d and d[k] == legacy.get(k, 0), 'legacy', f'{what}: {k} {d.get(k)} != {legacy.get(k, 0)}')
        for k in LEDGER:
            if k not in d:
                absent.add(k)
                continue
            check(d[k] == ledger.get(k, 0), 'ledger', f'{what}: {k} {d[k]} != {ledger.get(k, 0)}')

    def settle_sockets(want, what):
        end = time.monotonic() + 1
        while (seen := udp_sockets(p.pid)) != want and time.monotonic() < end:
            time.sleep(.005)
        check(seen == want, 'os', f'{what}: proxy UDP sockets {seen} != {want}')
        return seen

    def binding_of(sockets, local_port):
        hits = [i for i, (lp, rp) in sockets.items() if lp == local_port and rp > 0]
        return hits[0] if len(hits) == 1 else None

    def refusal(w, client, old, tag, reason, legacy_extra=None, apply=None, relieve=None, vip=VIP):
        """A move that must be refused: nothing reaches any peer, the ring and
        the proxy's sockets are unchanged, counted once under `reason`.
        `apply` sets up the shortage after the first scrape and `relieve`
        ends it before the second (the stats endpoint needs a descriptor)."""
        before, sockets, ring = scrape(), stable_sockets(p.pid), recvs(rings)
        extra = apply() if apply else None
        try:
            exchange(client, tag, '-', vip)
        finally:
            if relieve:
                relieve()
        d = delta(scrape(), before)
        legacy = dict(udp_dropped=1, **(legacy_extra or {}))
        outcome = 'udp_moves_failed' if reason == 'connect' else 'udp_moves_deferred'
        counters(d, legacy, {'udp_moves_attempted': 1, outcome: 1,
                             'udp_rejected{direction="up",reason="move"}': 1,
                             f'udp_moves_refused{{reason="{reason}"}}': 1}, tag)
        check(binding_of(sockets, old[1]) is not None, 'os', f'{tag}: prior binding absent before the move')
        settle_sockets(sockets, tag + ': binding and sockets kept')
        check(recvs(rings) == ring, 'os', f'{tag}: ring RECVs changed {ring} -> {recvs(rings)}')
        return {'delta': d, 'sockets_before': sockets, 'recv': ring, 'pressure': extra}

    def commit(w, client, old, tag, vip=VIP):
        """A move that must commit: B sees the datagram once, the proxy has
        exactly one socket more, whose port B saw, and the next datagram uses
        it. The old socket stays connected to A: its port rests (#187)."""
        before, sockets, ring = scrape(), stable_sockets(p.pid), recvs(rings)
        old_ino = binding_of(sockets, old[1])
        check(old_ino is not None and sockets[old_ino][1] == BACKENDS['A'][1], 'os', f'{tag}: prior binding not on A')
        name, new = exchange(client, tag, 'B', vip, quiet=.12)
        d = delta(scrape(), before)
        counters(d, dict(udp_sessions_moved=1, udp_sessions_opened=1, udp_packets_up=1),
                 {'udp_moves_attempted': 1}, tag)
        phase = {'delta': d, 'sockets_before': sockets, 'recv': ring}
        if name != 'B':
            return phase, old
        check(new != old, 'peer', f'{tag}: B saw the old source port')
        want = dict(sockets)
        fresh = {i: v for i, v in stable_sockets(p.pid).items() if i not in sockets and v[1] > 0}
        check(len(fresh) == 1 and list(fresh.values())[0] == [new[1], BACKENDS['B'][1]],
              'os', f'{tag}: new socket {fresh} is not the binding B saw')
        want.update(fresh)
        phase['sockets_after'] = settle_sockets(want, tag + ': one new socket, and the old port rests')
        check(recvs(rings) == ring, 'os', f'{tag}: ring RECVs changed {ring} -> {recvs(rings)}')
        check(exchange(client, tag + ':next', 'B', vip)[1] == new, 'peer', f'{tag}: next datagram left the new binding')
        return phase, new

    with log.open('w') as stream:
        p = sp.Popen([zl4, '-c', cfg], stdout=stream, stderr=sp.STDOUT)
    limit = None
    try:
        wait_for('2/2 workers running')
        if native:
            end = time.monotonic() + 1
            while len(out['probes']) < 2 and time.monotonic() < end:
                probe_ready(.01)
            require(sorted(e[0] for e in out['probes']) == ['A', 'B'], 'missing initial UDP checks')
        else:
            time.sleep(.3)
        rings = rings_for(p.pid)
        out['rings'] = [r.name for r in rings]
        state = occupancy(rings, 0)

        def open_one(client, tag, vip):
            """A setup flow. Returns the ring that gained its RECV, or None if
            it was refused because that ring was full (allowed only then)."""
            nonlocal state
            token = tag.encode()
            client.sendto(token, vip)
            end = time.monotonic() + .3
            got = None
            while time.monotonic() < end and got is None:
                for s in select.select(list(observers), [], [], max(0, end - time.monotonic()))[0]:
                    data, peer = s.recvfrom(4096)
                    require(data == token, f'setup {tag}: stray {data!r}')
                    got = (observers[s], peer)
                    s.sendto(b'R' + data, peer)
            if got is None:
                require(PER_WORKER in state, f'setup {tag}: refused with no full ring {state}')
                require(recvs(rings) == state, f'setup {tag}: refused but RECVs changed')
                out['events'].append(dict(tag=tag, client=client.getsockname()[1], vip=vip, refused=True))
                return None, None, None
            r, = select.select([client], [], [], .5)[0] or [None]
            require(r is not None and client.recvfrom(4096) == (b'R' + token, vip), f'setup {tag}: wrong reply')
            after = occupancy(rings, sum(state) + 1)
            change = [a - b for a, b in zip(after, state)]
            require(sorted(change) == [0, 1], f'ambiguous owner: {change}')
            state = after
            out['events'].append(dict(tag=tag, client=client.getsockname()[1], vip=vip, backend=got[0],
                                      peer=got[1], recv=state, worker=change.index(1)))
            return change.index(1), got[0], got[1]

        def new_client(port):
            c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            c.bind((HOST, port))
            clients.append(c)
            return c

        bindings = [[], []]
        c0 = new_client(CLIENT_BASE)
        if failed:
            addr = ('127.0.0.4', VIP[1])
            w, name, old = open_one(c0, 'open:failed', addr)
            require(name == 'A', 'primary was not A')
            checks['A'].shutdown(socket.SHUT_RDWR)
            checks['A'].close()
            wait_for(f'{HOST}:{BACKENDS["A"][1]} is DOWN')
            out['health_down'] = {}
            out['initial'] = scrape(out['health_down'])
            require(any('transport="tcp",target="127.0.0.1:62621",result="pass"' in metric
                        for metric in out['health_down']), 'B check port not healthy')
            out['phases']['connect'] = refusal(w, c0, old, 'move:no-route', 'connect', {'connect_failed': 1}, vip=addr)
            checks['A'] = listen_tcp(CHECKS['A'])
            wait_for(f'{HOST}:{BACKENDS["A"][1]} is UP')
            check(exchange(c0, 'back', 'A', addr, .2)[1] == old, 'peer', 'failed move lost the prior binding')
            out['final'] = scrape()
            out['total'] = delta(out['final'], out['initial'])
            check(out['total'].get('udp_sessions_moved') == 0, 'ledger', 'failure counted as movement')
            return
        twins = [None, None]
        if wildcard:
            # The reuseport hash may differ across reached addresses. Require
            # both keys on the SAME ring, not just two workers with one each.
            for i in range(PER_WORKER):
                client = c0 if not i else new_client(CLIENT_BASE - i)
                addr = ('127.0.0.4', VIP[1])
                w, name, peer = open_one(client, f'twin:{i}:primary', addr)
                require(w is not None and name in ('A', 'B'), 'invalid primary')
                primary = (name, client, peer, addr)
                if name == 'A' and twins[w] is None:
                    other, target, source = open_one(client, f'twin:{i}:sibling', SIBLING)
                    require(other is not None and target in ('A', 'B'), 'invalid sibling')
                    bindings[other].append((target, client, source, SIBLING))
                    if other == w and target == 'B':
                        twins[w] = (client, source)
                        bindings[w].insert(0, primary)
                        if None not in twins:
                            break
                        continue
                bindings[w].append(primary)
            require(None not in twins, 'need A and B on both rings')
        else:
            w, name, peer = open_one(c0, 'open:0:vip', VIP)
            bindings[w].append((name, c0, peer, VIP))
            _, name, sibling = open_one(c0, 'open:0:sibling', SIBLING)
            require(name == 'C', 'wrong sibling backend')
        filler = [None, None]
        for j in range(PER_WORKER):
            if None not in filler:
                break
            c = new_client(FILLER_BASE + j)
            w, name, peer = open_one(c, f'open:filler:{j}', filler_vip)
            require(name == 'D', 'wrong filler backend')
            if filler[w] is None:
                filler[w] = (c, peer)
        require(None not in filler, 'a filler session on each worker')

        def setup_done():
            if PER_WORKER not in state or 2 * PER_WORKER - sum(state) <= 0:
                return False
            f = state.index(PER_WORKER)
            a = [len([b for b in g if b[0] == 'A']) for g in bindings]
            b = [len([b for b in g if b[0] == 'B']) for g in bindings]
            return a[f] >= 2 and a[1 - f] >= 3 and min(b) >= 1
        for i in range(1, MAX_CLIENTS):
            if setup_done():
                break
            require(state.count(PER_WORKER) < 2, f'both workers full {state}')
            c = new_client(CLIENT_BASE + i)
            w, name, peer = open_one(c, f'open:{i}:vip', VIP)
            if w is not None:
                bindings[w].append((name, c, peer, VIP))
        require(setup_done(), f'setup: {state}, bindings {[[b[0] for b in g] for g in bindings]}')
        full = state.index(PER_WORKER)
        nonfull = 1 - full
        out['occupancy'] = state
        out['full_worker'] = full
        out['global_spare'] = 2 * PER_WORKER - sum(state)
        out['initial'] = scrape()
        out['claims'] = endpoint_claims(p.pid)
        if wildcard:
            require(set(out['claims'].values()) == {'@zl4/endpoint/udp/62600', '@zl4/endpoint/udp/62601',
                                                   '@zl4/endpoint/tcp/62602'}, 'expected three endpoint claims')
        out['initial_sockets'] = stable_sockets(p.pid)
        require(all(lp >= 0 for lp, _ in out['initial_sockets'].values()), 'unaccounted socket at setup')
        require(out['initial']['udp_sessions_active'] == sum(state) and ' is DOWN' not in log.read_text()
                and len([v for v in out['initial_sockets'].values() if v[1] > 0]) == sum(state), 'invalid setup')
        fa = [b for b in bindings[full] if b[0] == 'A']
        na = [b for b in bindings[nonfull] if b[0] == 'A']

        # A is DOWN for the checks; its UDP port stays open and is observed.
        if native:
            answering.remove('A')
        else:
            checks['A'].shutdown(socket.SHUT_RDWR)
            checks['A'].close()
        wait_for(f'{HOST}:{BACKENDS["A"][1]} is DOWN')
        if wildcard:
            health = out['health_down'] = {}
            scrape(health)
            for i, k in enumerate('AB'):
                target = (BACKENDS if native else CHECKS)[k]
                result = 'fail' if k == 'A' else 'pass'
                transport = 'udp' if native else 'tcp'
                label = f'listener="udp/{listener}:{VIP[1]}",server="{i}"'
                metric = (f'health_last_result{{{label},transport="{transport}",'
                          f'target="{target[0]}:{target[1]}",result="{result}"}}')
                require(health.get(metric) == 1, f'missing probe evidence {metric}')
            for w, (client, peer) in enumerate(twins):
                check(exchange(client, f'sibling-down:{w}', 'B', SIBLING)[1] == peer, 'peer', 'sibling moved')
        else:
            check(exchange(c0, 'sibling-down', 'C', SIBLING)[1] == sibling, 'peer', 'sibling moved')
        down_from = len(out['events'])

        order = [full, nonfull] if out['order'] == 'full-first' else [nonfull, full]
        if pinned:
            for w in order:
                _, client, old, addr = bindings[w][0]
                check(exchange(client, f'pin:{w}', 'A', addr)[1] == old, 'peer', 'default binding changed')
            out['final'] = scrape()
            out['total'] = delta(out['final'], out['initial'])
            for k in ('udp_sessions_moved', 'udp_moves_attempted', 'udp_sessions_opened', 'udp_sessions_active'):
                check(out['total'].get(k) == 0, 'ledger', f'pin: {k} changed or absent')
            settle_sockets(out['initial_sockets'], 'pinned sockets')
            return
        for w in order:
            if w == full:
                _, client, old, addr = fa[0]
                out['phases']['full'] = refusal(w, client, old, 'move:full', 'sessions',
                                                {'conns_rejected': 1}, vip=addr)
            else:
                _, client, old, addr = na[0]
                phase, new = commit(w, client, old, 'move:nonfull', addr)
                # A late reply on the retired binding reaches no client.
                udp['A'].sendto(b'late:A', old)
                ready_c = select.select(clients, [], [], .12)[0]
                check(not ready_c, 'peer', 'late reply on the retired binding reached a client')
                out['phases']['nonfull'] = phase

        # descriptors: no socket() for the proxy while its limit is held.
        _, client, old, addr = na[1]
        limit = resource.prlimit(p.pid, resource.RLIMIT_NOFILE)

        def lower():
            free = lowest_lasting_fd(p.pid)
            resource.prlimit(p.pid, resource.RLIMIT_NOFILE, (free, limit[1]))
            # Pressure precondition, independent of zl4's counters.
            require(lowest_free_fd(p.pid) >= free, 'proxy at its descriptor limit')
            return {'soft_limit': free, 'limit': list(limit)}

        def restore():
            phase_fds.append(lowest_free_fd(p.pid))
            resource.prlimit(p.pid, resource.RLIMIT_NOFILE, limit)
        phase_fds = []
        phase = refusal(nonfull, client, old, 'move:nofd', 'descriptors', apply=lower, relieve=restore, vip=addr)
        phase['lowest_free_at_restore'] = phase_fds
        phase['recovery'], _ = commit(nonfull, client, old, 'move:nofd:retry', addr)
        out['phases']['descriptors'] = phase

        # source: every free port of the automatic range held by the driver.
        _, client, old, addr = na[2]
        held = {}
        for port in range(lo, hi + 1):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.bind((HOST, port))
                held[port] = s
            except OSError:
                s.close()
        try:
            taken = {lp for lp, _ in udp_sockets(p.pid).values()}
            require(all(port in held or port in taken for port in range(lo, hi + 1)), 'automatic range full')
            phase = refusal(nonfull, client, old, 'move:nosrc', 'reuse_distance', vip=addr)
            phase['held'] = len(held)
            port = min(held)
            held.pop(port).close()
            phase['released'] = port
            phase['recovery'], new = commit(nonfull, client, old, 'move:nosrc:retry', addr)
            check(new is None or new[1] == port, 'os', f'nosrc: the retry did not take the released port {port}')
        finally:
            for s in held.values():
                s.close()
        out['phases']['source'] = phase

        # slot: refused while full, then a filler session on the full worker
        # ends and the same key moves.
        _, client, old, addr = fa[1]
        phase = refusal(full, client, old, 'move:slot', 'sessions', {'conns_rejected': 1}, vip=addr)
        fc, fpeer = filler[full]
        del observers[udp['D']]
        udp['D'].close()
        ring = recvs(rings)
        before, sockets = scrape(), stable_sockets(p.pid)
        fc.sendto(b'filler-close', filler_vip)
        want = ring[:]
        want[full] -= 1
        end = time.monotonic() + 2
        while recvs(rings) != want and time.monotonic() < end:
            time.sleep(.005)
        require(recvs(rings) == want, f'filler session on the full worker ended: {recvs(rings)} != {want}')
        check(binding_of(sockets, fpeer[1]) is not None, 'os', 'filler binding absent before its end')
        settle_sockets(sockets, 'filler socket rests')
        phase['filler_end'] = delta(scrape(), before)
        check(not select.select(clients, [], [], .05)[0], 'peer', 'filler-close produced a reply')
        phase['recovery'], _ = commit(full, client, old, 'move:slot:retry', addr)
        out['phases']['slot'] = phase
        down_to = len(out['events'])

        if native:
            for w, (client, peer) in enumerate(twins):
                check(exchange(client, f'sibling-moved:{w}', 'B', SIBLING)[1] == peer, 'peer', 'sibling moved')
            answering.add('A')
        else:
            checks['A'] = listen_tcp(CHECKS['A'])
        wait_for(f'{HOST}:{BACKENDS["A"][1]} is UP')
        if native:
            # Both checks must be drained even if the UP log raced B's probe.
            probe_ready(.02)
            for k in 'AB':
                check([p[4] for p in out['probes'] if p[0] == k] == [True, k == 'B', True],
                      'peer', f'{k}: wrong probe sequence or pressure not between probes')
        _, client, old, addr = fa[0]
        check(exchange(client, 'back', 'A', addr)[1] == old, 'peer', 'prior binding not preserved')
        for w, group in enumerate(bindings):
            if wildcard:
                client, peer = twins[w]
                addr = SIBLING
            else:
                _, client, peer, addr = next(b for b in group if b[0] == 'B')
            check(exchange(client, f'B:{w}', 'B', addr)[1] == peer, 'peer', f'B:{w} binding changed')
        if not wildcard:
            check(exchange(c0, 'sibling-after', 'C', SIBLING, .2)[1] == sibling, 'peer', 'sibling changed')

        # Whole-run reconciliation against both backend observers.
        window = out['events'][down_from:down_to]
        at = {k: [r for e in window for r in e.get('receipts', []) if r[0] == k] for k in BACKENDS}
        check(not at['A'], 'peer', f'A received {len(at["A"])} datagrams while DOWN')
        seen = [r[1] for e in out['events'] for r in e.get('receipts', [])]
        check(len(seen) == len(set(seen)), 'peer', 'a datagram reached a backend twice')
        check(not set(refused_tokens) & set(seen), 'peer', 'a refused datagram was relayed later')
        out['final'] = scrape()
        total = delta(out['final'], out['initial'])
        out['total'] = total
        moved = 4  # nonfull, nofd:retry, nosrc:retry, slot:retry
        check(total.get('udp_sessions_moved') == moved, 'legacy', f'total moved {total.get("udp_sessions_moved")} != {moved}')
        check(len(at['B']) == 2 * moved, 'peer', f'B received {len(at["B"])} != {2 * moved} while A was DOWN')
        if 'udp_moves_attempted' in total:
            check(total['udp_moves_attempted'] == moved + len(refused_tokens) and
                  total['udp_moves_deferred'] == len(refused_tokens) and total['udp_moves_failed'] == 0,
                  'ledger', f'attempted/deferred/failed {total["udp_moves_attempted"]}/'
                  f'{total["udp_moves_deferred"]}/{total["udp_moves_failed"]}')
        check(log.read_text().count(' is DOWN') == 1, 'peer', 'unexpected health transitions')
        check(out['final']['udp_sessions_active'] == sum(state) - 1, 'legacy', 'wrong final session count')
        final_sockets = stable_sockets(p.pid)
        out['final_sockets'] = final_sockets
        check(endpoint_claims(p.pid) == out['claims'], 'os', 'endpoint claims changed')
        # Every flow's, and those whose ports rest: the moved ones' and the filler's.
        check(len([v for v in final_sockets.values() if v[1] > 0]) == sum(state) - 1 + moved + 1, 'os',
              'wrong final upstream socket count')
        check(not [v for v in final_sockets.values() if v[0] < 0], 'os', 'proxy holds a socket in no table')
    finally:
        if limit is not None:
            try:
                resource.prlimit(p.pid, resource.RLIMIT_NOFILE, limit)
            except OSError:
                pass
        p.terminate()
        try:
            rc = p.wait(5)
        except sp.TimeoutExpired:
            p.kill()
            rc = p.wait()
        out['exit'] = rc
        check(rc == 0, 'peer', 'unclean stop')
        if wildcard and not pinned:
            check(not absent, 'ledger', f'missing series: {sorted(absent)}')
        out['absent'] = sorted(absent)
        out['log_events'] = [x for x in log.read_text().splitlines() if 'zl4_' not in x and '# ' not in x][-60:]
    cats = {}
    for e in out['errors']:
        cats.setdefault(e[1:e.index(']')], []).append(e)
    out['errors_by_category'] = cats


if __name__ == '__main__':
    sys.exit(main())
