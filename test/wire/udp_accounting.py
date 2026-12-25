#!/usr/bin/env python3
"""#188 Process / Wire. Run via udp_accounting.sh ZL4 OUT.jsonl CASE [FAULT].

`delayed` reads the account while 16 replies are between their receive and
their completion. No send waits for room (the owner's decision of 2026-12-25),
so nothing on the wire keeps them there: the worker is held at its system calls
(worker_trace.py), first with the 16 sends queued, then with them delivered and
their completions unread. FAULT `released` lets it go before the first reading,
and the case must fail.

`ring_full` fills the submission queue while the kernel takes no entry from it:
160 replies of five flows come in one lap, and behind them a new client's first
datagram. Without room for a flow's first three entries none is opened: the
datagram is rejected as `submission`, and no session, and no socket with a
source port, is there for a client that nobody heard. Its next datagram opens
one. FAULT `roomy` leaves the ring to the kernel, and the case must fail.
"""
import ctypes
import errno
import hashlib
import http.client
import json
import os
from pathlib import Path
import platform
import re
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import worker_trace  # noqa: E402  delayed: the held worker


BIN, CASE, FAULT = (sys.argv[1:] + [''])[:3]
VIP = ('127.0.0.1', 63000)
STATS = ('127.0.0.1', 63001)
SERVER = ('127.0.0.1', 63002)
ROW = dict(case=CASE, netns=os.readlink('/proc/self/ns/net'), kernel=platform.release(),
           boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(), arch=platform.machine(),
           binary=hashlib.sha256(Path(BIN).read_bytes()).hexdigest(),
           version=subprocess.check_output([BIN, '-V'], text=True).strip(),
           driver=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), receipts=[])


def require(ok, why):
    """One named check: recorded in the row (a check made twice must hold
    both times), and the first that fails ends the case."""
    checks = ROW.setdefault('checks', {})
    checks[str(why)] = checks.get(str(why), True) and bool(ok)
    if not ok:
        raise AssertionError(why)


def metrics(text):
    pairs = re.findall(r'^(?:\[info \] )?zl4_(udp_\S+|bytes_\w+|io_errors|bufs_held|connect_failed) (-?\d+)$', text, re.M)
    values = {k: int(v) for k, v in pairs}
    require(len(values) == len(pairs) and 'udp_packets_up' in values, 'missing/duplicate metrics')
    return values


def scrape():
    conn = http.client.HTTPConnection(*STATS, timeout=2)
    try:
        conn.request('GET', '/metrics')
        response = conn.getresponse()
        require(response.status == 200, f'stats answered {response.status}')
        return metrics(response.read().decode())
    finally:
        conn.close()


def settled():
    last = scrape()
    for _ in range(50):
        time.sleep(.05)
        new = scrape()
        stable = lambda m: {k: v for k, v in m.items() if not k.startswith('udp_kernel_drop_sample')}
        if stable(last) == stable(new):
            return new
        last = new
    raise AssertionError('traffic did not quiesce')


def expect(m, key, n):
    require(m.get(key) == n, f'{key}: expected {n}, got {m.get(key)}')


def key(name, direction, reason=None):
    label = f',reason="{reason}"' if reason else ''
    return f'udp_{name}{{direction="{direction}"{label}}}'


def check(m, direction, received, queued, completed, failures=None, **rejected):
    expect(m, 'udp_packets_' + direction, queued)
    expect(m, key('received', direction), received)
    expect(m, key('local_completed', direction), completed)
    for name in ('pending', 'deferred'):
        expect(m, key(name, direction), 0)
    for reason in ('oversized', 'admission', 'malformed', 'closing', 'submission', 'early'):
        expect(m, key('rejected', direction, reason), rejected.get(reason, 0))
    require(received == queued + sum(rejected.values()), 'unbalanced intake')
    failures = failures or {}
    for reason in ('message_size', 'send_buffer_full', 'local_resource', 'interrupted', 'socket', 'short'):
        expect(m, key('failed', direction, reason), failures.get(reason, 0))
    expect(m, key('cancelled', direction), 0)
    require(queued == completed + sum(failures.values()), 'unbalanced terminal outcomes')


def receive(sock, payload, source=None):
    data, peer = sock.recvfrom(65536)
    ROW['receipts'].append([time.monotonic_ns(), sock.getsockname(), peer, len(data), hashlib.sha256(data).hexdigest()])
    require(data == payload and (source is None or source == peer), 'wrong message or tuple')
    return peer


def quiet(*sockets):
    require(not select.select(sockets, [], [], .1)[0], 'unexpected datagram')


def cohort(client, server):
    peer = None
    for request, reply in [(b'first', b'response'), (b'', b''), (b'u' * 4052, b'd' * 4096)]:
        client.sendto(request, VIP)
        peer = receive(server, request, peer)
        server.sendto(reply, peer)
        receive(client, reply, VIP)
    client.sendto(b'U' * 4053, VIP)
    server.sendto(b'D' * 4097, peer)
    quiet(client, server)
    client.sendto(b'end', VIP)
    receive(server, b'end', peer)
    server.sendto(b'done', peer)
    receive(client, b'done', VIP)
    quiet(client, server)


def verify_cohort(m):
    expect(m, 'udp_dropped', 2)
    expect(m, 'udp_oversized', 2)
    expect(m, 'bytes_up', 4060)
    expect(m, 'bytes_down', 4108)
    expect(m, 'io_errors', 0)
    for d in ('up', 'down'):
        check(m, d, 5, 4, 4, oversized=1)


def too_large(client, server):
    # IPv6 permits this payload. It fits the receive buffer but cannot be
    # sent on IPv4. Catch both a wrongly counted success and a sent prefix.
    client.sendto(b'hello', VIP)
    peer = receive(server, b'hello')
    server.sendto(b'ack', peer)
    receive(client, b'ack', VIP)
    sender, destination = (client, VIP) if CASE == 'fail_up' else (server, peer)
    require(sender.sendto(b'L' * 65527, destination) == 65527, 'IPv6 send')
    quiet(client, server)
    client.sendto(b'next', VIP)
    receive(server, b'next', peer)
    server.sendto(b'ok', peer)
    receive(client, b'ok', VIP)
    quiet(client, server)


def verify_failure(m):
    expect(m, 'io_errors', 1)
    expect(m, 'udp_dropped', 0)
    expect(m, 'udp_oversized', 0)
    for d, size in [('up', 9), ('down', 5)]:
        bad = CASE == 'fail_' + d
        expect(m, 'bytes_' + d, size + 65527 * bad)
        check(m, d, 2 + bad, 2 + bad, 2, {'message_size': int(bad)})


def deny_syscall(name, err):
    # Fault injection confined to the unprivileged child, before exec. The
    # peers still use normal sockets and independently verify non-delivery.
    lib = ctypes.CDLL('libseccomp.so.2')
    lib.seccomp_init.restype = ctypes.c_void_p
    ctx = ctypes.c_void_p(lib.seccomp_init(0x7fff0000))  # SCMP_ACT_ALLOW
    nr = lib.seccomp_syscall_resolve_name(name.encode())
    require(ctx and nr >= 0, 'seccomp setup')
    require(lib.seccomp_rule_add(ctx, 0x50000 | err, nr, 0) == 0, 'seccomp errno rule')
    require(lib.seccomp_load(ctx) == 0, 'seccomp load')
    lib.seccomp_release(ctx)


def kernel_drops(client, server):
    client.sendto(b'open', VIP)
    peer = receive(server, b'open')
    server.sendto(b'warm', peer)
    receive(client, b'warm', VIP)
    pid = ROW['pid']
    os.kill(pid, signal.SIGSTOP)
    try:
        _, status = os.waitpid(pid, os.WUNTRACED)
        require(os.WIFSTOPPED(status), 'not stopped')
        for i in range(300):
            payload = i.to_bytes(2, 'big') * 500
            client.sendto(payload, VIP)
            server.sendto(payload, peer)
        rows = [line.split() for line in Path('/proc/net/udp').read_text().splitlines()[1:]]
        ROW['proc_drops'] = {}
        for d, port in [('up', VIP[1]), ('down', peer[1])]:
            (drops,) = [int(r[-1]) for r in rows if int(r[1].split(':')[1], 16) == port]
            require(0 < drops < 300, 'did not overflow socket')
            ROW['proc_drops'][d] = drops
    finally:
        os.kill(pid, signal.SIGCONT)
    for d, sock, sender in [('up', server, peer), ('down', client, VIP)]:
        seq = set()
        for _ in range(300 - ROW['proc_drops'][d]):
            data, addr = sock.recvfrom(65536)
            i = int.from_bytes(data[:2], 'big')
            require(addr == sender and i < 300 and i not in seq and data == data[:2] * 500, 'corrupt or duplicate')
            seq.add(i)
            ROW['receipts'].append([time.monotonic_ns(), d, addr, i])
    quiet(client, server)
    # Allow repeated tick observations, then another one during shutdown.
    time.sleep(.35)


def verify_kernel(m):
    for d in ('up', 'down'):
        dropped = ROW['proc_drops'][d]
        n = 301 - dropped
        check(m, d, n, n, n)
        if CASE == 'unknown':
            require(key('kernel_drops_observed', d) not in m, 'fabricated observation')
            require(m[key('kernel_drop_sample_errors', d)] > 0, 'missing observation error')
        else:
            expect(m, key('kernel_drops_observed', d), dropped)
            require(m[key('kernel_drop_samples', d)] >= 2, 'missing repeat sample')
    expect(m, 'udp_dropped', 0)


def local_connect(client, server):
    for i in range(3):
        client.sendto(bytes([i]), VIP)
    quiet(client, server)


def verify_local_connect(m):
    expect(m, 'connect_failed', 0)
    expect(m, 'udp_sessions_opened', 0)
    expect(m, 'udp_dropped', 3)
    expect(m, 'udp_flows_refused{reason="memory"}', 3)
    expect(m, 'udp_flows_refused{reason="connect"}', 0)
    check(m, 'up', 3, 0, 0, admission=3)
    check(m, 'down', 0, 0, 0)


def between(m):
    """All 16 taken in and none settled: each holds its buffer."""
    expect(m, 'udp_packets_down', 16)
    for name, n in (('received', 16), ('pending', 16), ('local_completed', 0), ('deferred', 0)):
        expect(m, key(name, 'down'), n)
    expect(m, 'bufs_held', 16)


def delayed(client, server):
    client.sendto(b'open', VIP)
    peer = receive(server, b'open')
    (tid,) = worker_trace.worker_tids(ROW['pid'], 1)
    tracer = worker_trace.WorkerTracer(tid).attach()
    try:
        # Whatever the request still owed is settled before the 16 are sent.
        tracer.hold('entry')
        require(scrape()[key('local_completed', 'up')] == 1, 'the request has settled')
        for i in range(16):
            server.sendto(bytes([i]) * 1200, peer)
        tracer.hold('exit')    # the kernel has put them into 16 buffers
        if FAULT == 'released':
            tracer.release()
            time.sleep(.1)
        else:
            tracer.hold('entry')   # and zl4 has queued their sends
        ROW['during'] = [scrape()]
        between(ROW['during'][0])
        require(not select.select([client], [], [], 0)[0], 'delayed completion precondition')
        tracer.hold('exit')    # the kernel has sent them, which zl4 has not read
        remaining = set(range(16))
        while remaining:
            data, addr = client.recvfrom(65536)
            require(addr == VIP and len(data) == 1200 and data == data[:1] * len(data), 'wrong reply or source')
            remaining.remove(data[0])
            ROW['receipts'].append([time.monotonic_ns(), addr, len(data), data[0]])
        ROW['during'].append(scrape())
        between(ROW['during'][1])
    finally:
        tracer.detach()
    quiet(client, server)


def verify_delayed(m):
    check(m, 'up', 1, 1, 1)
    check(m, 'down', 16, 16, 16)
    expect(m, 'udp_dropped', 0)
    expect(m, 'io_errors', 0)


def flows_to_server():
    """zl4's sockets connected to the server: one source port each."""
    rows = [line.split() for line in Path('/proc/net/udp').read_text().splitlines()[1:]]
    return sum(int(r[2].split(':')[1], 16) == SERVER[1] for r in rows)


def ring_full(client, server):
    flows = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(5)]
    peers = []
    for i, c in enumerate(flows):
        c.settimeout(2)
        c.sendto(b'open%d' % i, VIP)
        peers.append(receive(server, b'open%d' % i))
    (tid,) = worker_trace.worker_tids(ROW['pid'], 1)
    tracer = worker_trace.WorkerTracer(tid).attach()
    try:
        tracer.hold('entry')
        for i, peer in enumerate(peers):
            for j in range(32):
                server.sendto(b'%d/%02d' % (i, j), peer)
        client.sendto(b'unheard', VIP)
        # An enter that offers nothing still runs, and brings all of it in.
        tracer.mode = 'pass' if FAULT == 'roomy' else 'refuse_all'
        tracer.hold('exit')
        tracer.release()
        time.sleep(.05)
        ROW['during'] = [scrape()]
        ROW['refused_enters'] = tracer.refused['enter']
        full = ROW['during'][0]
        require(full[key('rejected', 'down', 'submission')] > 0 and ROW['refused_enters'] > 0, 'the ring was full')
        expect(full, key('rejected', 'up', 'submission'), 1)
        expect(full, 'udp_sessions_opened', 5)
        expect(full, 'udp_sessions_active', 5)
        expect(full, 'udp_ports_resting', 0)
        require(flows_to_server() == 5, 'a source port for a flow that never opened')
        tracer.mode = 'pass'
    finally:
        tracer.mode = 'pass'
        tracer.detach()
    # Whole, once and to its own client, or rejected and counted.
    came = []
    for i, c in enumerate(flows):
        while select.select([c], [], [], .1)[0]:
            data, addr = c.recvfrom(65536)
            require(addr == VIP and data[:2] == b'%d/' % i and len(data) == 4, 'wrong reply or source')
            came.append(data)
    ROW['came'] = len(came)
    require(len(set(came)) == len(came), 'a reply came twice')
    quiet(client, server)
    client.sendto(b'heard', VIP)
    peer = receive(server, b'heard')
    require(peer not in peers and flows_to_server() == 6, 'the next datagram opens a flow of its own')
    server.sendto(b'answer', peer)
    receive(client, b'answer', VIP)
    for c in flows:
        c.close()


def verify_ring_full(m):
    lost = m[key('rejected', 'down', 'submission')]
    require(ROW['came'] == 160 - lost, 'every reply arrived or was counted')
    check(m, 'up', 7, 6, 6, submission=1)
    check(m, 'down', 161, 161 - lost, 161 - lost, submission=lost)
    expect(m, 'udp_dropped', lost + 1)
    expect(m, 'udp_sessions_opened', 6)
    expect(m, 'io_errors', 0)


def unreachable(client, server):
    # Independent sentinel proves the route, then close the port. Linux
    # reports ICMP on the connected receive; no second datagram existed.
    client.sendto(b'live', VIP)
    peer = receive(server, b'live')
    server.sendto(b'yes', peer)
    receive(client, b'yes', VIP)
    server.close()
    client.sendto(b'no listener', VIP)
    quiet(client)


def verify_unreachable(m):
    expect(m, 'udp_sessions_active', 0)
    expect(m, key('receive_errors', 'down', 'refused'), 1)
    check(m, 'up', 2, 2, 2)
    check(m, 'down', 1, 1, 1)
    expect(m, 'udp_dropped', 0)


def endpoint(addr):
    return f'[{addr[0]}]:{addr[1]}' if ':' in addr[0] else f'{addr[0]}:{addr[1]}'


def main():
    global VIP, SERVER
    require(os.geteuid() != 0 and os.getenv('ISOLATED_NET') == ROW['netns'] and
            socket.if_nameindex() == [(1, 'lo')], 'requires launcher and private netns')
    run, verify = {'cohort': (cohort, verify_cohort), 'fail_up': (too_large, verify_failure),
                   'kernel': (kernel_drops, verify_kernel), 'unknown': (kernel_drops, verify_kernel),
                   'local_connect': (local_connect, verify_local_connect),
                   'delayed': (delayed, verify_delayed), 'ring_full': (ring_full, verify_ring_full),
                   'fail_down': (too_large, verify_failure), 'unreachable': (unreachable, verify_unreachable)}[CASE]
    if CASE == 'fail_up':
        VIP = ('::1', VIP[1], 0, 0)
    if CASE == 'fail_down':
        SERVER = ('::1', SERVER[1], 0, 0)
    ROW['config'] = f'''workers 1
affinity off
stats {STATS[0]}:{STATS[1]}
{'udp_reuse_after 1s' if CASE == 'unknown' else ''}
buffers {256 if CASE == 'ring_full' else 128}
tick 20ms
buffer_size {4096 if CASE in ('cohort', 'ring_full') else 65600}
{'sq_entries 128' if CASE == 'ring_full' else ''}
max_conns 16
drain_timeout 2s
listen udp {endpoint(VIP)} {{
 idle_timeout 0
 rcvbuf {4096 if CASE in ('kernel', 'unknown') else 0}
 server {endpoint(SERVER)}
}}
'''
    def udp(addr):
        return socket.socket(socket.AF_INET6 if ':' in addr[0] else socket.AF_INET, socket.SOCK_DGRAM)

    with tempfile.TemporaryDirectory() as td, udp(VIP) as client, udp(SERVER) as server:
        cfg, log = Path(td)/'config', Path(td)/'log'
        cfg.write_text(ROW['config'])
        server.bind(SERVER)
        client.bind((VIP[0], 63003))
        client.settimeout(2)
        server.settimeout(2)
        fault = {'local_connect': lambda: deny_syscall('connect', errno.ENOMEM),
                 'unknown': lambda: deny_syscall('getsockopt', errno.ENOPROTOOPT)}.get(CASE)
        with log.open('w') as out:
            proc = subprocess.Popen([BIN, '-c', cfg], stderr=out, stdout=out, preexec_fn=fault)
        ROW['pid'] = proc.pid
        try:
            deadline = time.monotonic() + 5
            while True:
                if proc.poll() is not None or time.monotonic() >= deadline:
                    ROW['log'] = log.read_text()[:600]
                    require(False, 'proxy not serving')
                try:
                    ROW['before'] = settled()
                    require(proc.poll() is None, 'proxy running')
                    break
                except OSError:
                    time.sleep(.02)
            if CASE == 'unknown':
                # Without getsockopt zl4 cannot tell which network namespace
                # it is in, nor so which ports an earlier run used: it opens
                # no flow for `udp_reuse_after` (#187).
                time.sleep(1.2)
            run(client, server)
            ROW['after'] = settled()
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                ROW['exit'] = proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
        require(ROW['exit'] == 0, 'abnormal shutdown')
        ROW['final'] = metrics(log.read_text())
        quiet(*[s for s in (client, server) if s.fileno() >= 0])
        if CASE == 'cohort':
            # Return receive retired on stop, not a cancelled datagram.
            expect(ROW['final'], key('receive_cancelled', 'down'), 1)
        for side in ('after', 'final'):
            expect(ROW[side], 'bufs_held', 0)
            verify(ROW[side])
        expect(ROW['final'], 'udp_sessions_active', 0)


try:
    main()
    ROW['verdict'] = 'pass'
except AssertionError as error:  # a check failed
    ROW.update(verdict='fail', failed=[str(error)])
    raise
except Exception as error:  # the harness failed: never a pass
    ROW.update(verdict='error', error=repr(error))
    raise
finally:
    print(json.dumps(ROW, sort_keys=True))
