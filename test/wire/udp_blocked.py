#!/usr/bin/env python3
"""#186/#190 Process / Wire: replies in hand when their session or the proxy ends.
Run through udp_blocked.sh:

    udp_blocked.py ZL4 SCRATCH [--case NAME] [--fault NAME]     (default: every case)

One JSON row per case, with every requirement it verified under `checks`.

A shaped return path holds SENDMSGs while the issuer must keep making progress:

  release  the path opens again: all 40 replies arrive
  expire   the session is retired while its sends still borrow it, then the
           path opens: all 40 arrive
  stop     SIGTERM without relief. A reply whose send the kernel had not taken
           may be lost (ADR-0008: not a delivery guarantee), but the ledger
           must say so: once the path opens after the exit, the replies that
           arrive are exactly as many as zl4 counted locally completed.

The documented UDP cutoff (README "Graceful drain", ADR-0008): a reply zl4 has
already received is sent before the listeners close, one the server sends
afterwards is not delivered.

  cutoff          the worker is held as its io_uring_enter returns with 8
                  replies in its completion queue, none of them dispatched
                  (worker_trace.py). SIGTERM is taken, then the worker goes
                  on. All 8 must arrive, and by the time `listeners
                  withdrawn` is seen. A reply sent after that line must not
                  arrive. An idle TCP relay keeps the process draining
                  meanwhile and must still echo.
  cutoff_control  the same without the hold: the 8 replies have left before
                  SIGTERM.

Planted faults, each of which must turn its case's checks red:
  --fault discard     stop: the path's backlog is discarded, not delivered
  --fault lossy       cutoff: the return path drops some of the 8 replies
  --fault late_early  cutoff: the "late" reply is sent before SIGTERM
"""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import struct
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from udp_reply_identity import Lab, Proxy, tagged  # noqa: E402
import worker_trace  # noqa: E402

VIP = ('10.59.0.40', 27201)
STATS = 28727
N = 40
CUTOFF_N = 8
SO_TIMESTAMPNS = 35  # asm-generic/socket.h
CASES = ('release', 'expire', 'stop', 'cutoff', 'cutoff_control')
FAULTS = {'discard': 'stop', 'lossy': 'cutoff', 'late_early': 'cutoff'}


def require(ok, reason):
    """A precondition or an exact observation: the first that fails ends the
    case, which is then an error, not a judged failure."""
    if not ok:
        raise AssertionError(reason)


def ledger(text):
    items = re.findall(r'^(?:\[info \] )?zl4_(\S+) (-?\d+)$', text, re.M)
    values = {k: int(v) for k, v in items}
    require(len(values) == len(items), 'duplicate counters')
    return dict(held=values['bufs_held'], active=values['udp_sessions_active'],
                queued=values['udp_packets_down'],
                failed=sum(v for k, v in values.items() if k.startswith('udp_failed{direction="down"')),
                **{k: values['udp_' + k + '{direction="down"}'] for k in
                   ('pending', 'local_completed', 'cancelled', 'receive_cancelled')})


def scrape():
    c = http.client.HTTPConnection('127.0.0.1', STATS, timeout=1)
    try:
        c.request('GET', '/metrics')
        r = c.getresponse()
        require(r.status == 200, 'metrics unavailable')
        return ledger(r.read().decode())
    finally:
        c.close()


def modes(pid):
    # Read the actual file flags, not the socket type requested in source.
    by_inode = {}
    for fd in Path(f'/proc/{pid}/fd').iterdir():
        target = os.readlink(fd)
        if target.startswith('socket:['):
            info = (fd.parent.parent / 'fdinfo' / fd.name).read_text()
            flags = int(re.search(r'^flags:\s+(\d+)', info, re.M)[1], 8)
            by_inode[target[8:-1]] = bool(flags & os.O_NONBLOCK)
    result = {}
    for table in ('udp', 'udp6', 'tcp'):
        for line in Path('/proc/net/' + table).read_text().splitlines()[1:]:
            fields = line.split()
            if fields[9] in by_inode:
                port = int(fields[1].split(':')[1], 16)
                if port == 27204:
                    # Distinguish the IPv4-only mapped wildcard from ::1.
                    addr = fields[1].split(':')[0]
                    key = 'mapped' if addr == '0000000000000000FFFF000000000000' else 'loopback6'
                else:
                    key = f'{table}:{port}'
                result[key] = by_inode[fields[9]]
    return result


def topology(lab):
    lab.add('H')
    lab.add('C')
    lab.veth('H', 'out', 'C', 'in0')
    lab.addr('H', 'out', '10.59.0.1/24', VIP[0] + '/32')
    lab.addr('C', 'in0', '10.59.0.2/24')


def exercise(case, lab, row, binary, uid, gid, scratch, fault):
    check = row['checks'].__setitem__
    topology(lab)
    with lab.udp('C', socket.AF_INET, ('10.59.0.2', 31001)) as client, \
         lab.udp('H', socket.AF_INET, ('127.0.0.1', 31002)) as backend:
        config = f'''workers 1
affinity off
stats 127.0.0.1:{STATS}
buffers 128
buffer_size 4096
max_conns 16
tick 20ms
drain_timeout 200ms
listen udp 0.0.0.0:{VIP[1]} {{
 idle_timeout {'400ms' if case == 'expire' else '0'}
 sndbuf 1
 server 127.0.0.1:31002
}}
listen udp 127.0.0.1:27202 {{ server 127.0.0.1:31002 }}
listen udp [::]:27203 {{ server 127.0.0.1:31002 }}
listen udp [::ffff:0.0.0.0]:27204 {{ server 127.0.0.1:31002 }}
listen udp [::1]:27204 {{ server 127.0.0.1:31002 }}
listen tcp 0.0.0.0:27205 {{ server 127.0.0.1:31002 }}
'''
        proxy = Proxy(lab, 'H', binary, scratch, config, uid, gid, STATS, 1)
        row['dir'] = str(proxy.dir)
        try:
            require(proxy.wait_ready(), proxy.log())
            backend.settimeout(2)
            client.sendto(b'open', VIP)
            data, upstream = backend.recvfrom(65536)
            require(data == b'open', 'upstream request')
            flags = row['nonblocking'] = modes(proxy.p.pid)
            for key, want in [('mapped', False), ('loopback6', True),
                              ('udp:27201', False), ('udp:27202', True), ('udp6:27203', False),
                              ('tcp:27205', True), ('udp:' + str(upstream[1]), True)]:
                require(flags.get(key) is want, (key, flags))
            lab.sh('H', 'tc qdisc add dev out root tbf rate 32kbit burst 1540 limit 1048576')
            expected = {tagged(i, 1200, b'stall'): i for i in range(N)}
            for payload in expected:
                backend.sendto(payload, upstream)
            deadline = time.monotonic() + 1
            while True:
                sample = row['blocked'] = scrape()
                if sample['queued'] == N and sample['held'] == sample['pending'] >= 24:
                    break
                require(time.monotonic() < deadline, sample)
                time.sleep(.01)
            if case == 'expire':
                deadline = time.monotonic() + 2
                while True:
                    sample = row['expired'] = scrape()
                    if sample['active'] == 0 and sample['receive_cancelled'] == 1:
                        break
                    require(time.monotonic() < deadline, sample)
                    time.sleep(.02)
                require(sample['pending'] >= 24, 'retirement did not overlap sends')
            if case != 'stop':
                lab.sh('H', 'tc qdisc change dev out root tbf rate 10mbit burst 16000 limit 1048576')
                deadline = time.monotonic() + 3
                while scrape()['pending']:
                    require(time.monotonic() < deadline, 'sends stuck after relief')
                    time.sleep(.01)
            started = time.monotonic()
            row['exit'] = proxy.stop(timeout=5)
            row['stop_ms'] = round((time.monotonic() - started) * 1000, 2)
            log = proxy.log()
            row['unsettled'] = 'retaining worker memory and failing the stop' in log
            seen = row['exact_ids'] = []
            if case == 'stop':
                # Datagrams the kernel took wait in the shaper: let them go.
                row['qdisc_at_exit'] = json.loads(lab.sh('H', 'tc -s -j qdisc show dev out'))
                lab.sh('H', 'tc qdisc del dev out root' if fault == 'discard' else
                       'tc qdisc change dev out root tbf rate 10mbit burst 16000 limit 1048576')
            while select.select([client], [], [], .4)[0]:
                payload, src = client.recvfrom(65536)
                require(src == VIP and payload in expected, (src, len(payload)))
                seen.append(expected.pop(payload))
            row['qdisc'] = json.loads(lab.sh('H', 'tc -s -j qdisc show dev out'))
            require(fault or (row['qdisc'][0]['drops'] == 0 and row['qdisc'][0]['qlen'] == 0), 'qdisc drops or backlog')
            final = row['final'] = ledger(log)
            check('delivered_equals_local_completed', len(seen) == final['local_completed'])
            if row['unsettled']:
                check('unsettled_stop_is_bounded_and_nonzero', case == 'stop' and row['exit'] == 1 and row['stop_ms'] < 5000)
            else:
                check('exit_0', row['exit'] == 0)
                check('nothing_held_or_pending', final['active'] == final['held'] == final['pending'] == 0)
                check('return_receive_cancelled_once', final['receive_cancelled'] == 1)
                check('every_send_settled_once',
                      final['queued'] == N == final['local_completed'] + final['cancelled'] + final['failed'])
                if case != 'stop':
                    check('all_delivered', not expected and final['local_completed'] == N)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as successor:
                    successor.bind(('0.0.0.0', VIP[1]))
                check('port_rebinds', True)
        finally:
            if proxy.p.poll() is None:
                proxy.stop()


def udp_rx_queue(port):
    """Receive-queue bytes of the one UDP socket on `port` in this
    namespace; None when there is no such socket."""
    rows = [r.split() for r in Path('/proc/thread-self/net/udp').read_text().splitlines()[1:]]
    rows = [r for r in rows if int(r[1].split(':')[1], 16) == port]
    require(len(rows) <= 1, rows)
    return int(rows[0][4].split(':')[1], 16) if rows else None


def cutoff(case, lab, row, binary, uid, gid, scratch, fault):
    check = row['checks'].__setitem__
    hold = case == 'cutoff'
    topology(lab)
    tcp_backend = lab.enter('H') or socket.create_server(('127.0.0.1', 31002))
    with tcp_backend, lab.udp('C', socket.AF_INET, ('10.59.0.2', 31001)) as client, \
            lab.udp('H', socket.AF_INET, ('127.0.0.1', 31002)) as backend:
        client.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
        config = f'''workers 1
affinity off
stats 127.0.0.1:{STATS}
buffers 128
buffer_size 4096
max_conns 16
tick 20ms
drain_timeout 3s
listen udp 0.0.0.0:{VIP[1]} {{
 idle_timeout 0
 server 127.0.0.1:31002
}}
listen tcp 0.0.0.0:27205 {{ server 127.0.0.1:31002 }}
'''
        proxy = Proxy(lab, 'H', binary, scratch, config, uid, gid, STATS, 1)
        row['dir'] = str(proxy.dir)
        relay = far = tracer = None
        got = []   # (id, receipt ns, payload matches)

        payloads = {tagged(i, 1200, b'cutoff'): i for i in range(CUTOFF_N)}
        late = tagged(CUTOFF_N, 1200, b'late')
        payloads[late] = 'late'

        def collect(quiet):
            while select.select([client], [], [], quiet)[0]:
                data, anc, _, src = client.recvmsg(65536, 64)
                (stamp,) = [struct.unpack('qq', d[:16]) for lvl, typ, d in anc
                            if lvl == socket.SOL_SOCKET and typ == SO_TIMESTAMPNS]
                require(src == VIP and data in payloads, ('foreign datagram', src, len(data)))
                got.append((payloads[data], stamp[0] * 10**9 + stamp[1]))

        def wait_log(text):
            deadline = time.monotonic() + 3
            while text not in proxy.log():
                require(proxy.p.poll() is None and time.monotonic() < deadline, f'no {text!r}: ' + proxy.log()[-600:])
                time.sleep(.0005)
            return time.time_ns()

        def echo(tag):
            relay.sendall(tag)
            data = far.recv(64)
            far.sendall(b're:' + data)
            return data == tag and relay.recv(64) == b're:' + tag
        try:
            require(proxy.wait_ready(), proxy.log())
            backend.settimeout(2)
            client.sendto(b'open', VIP)
            data, upstream = backend.recvfrom(65536)
            require(data == b'open', 'upstream request')
            # Positive control: a reply on this tuple reaches this client.
            backend.sendto(b'warm', upstream)
            require(select.select([client], [], [], 2)[0] and client.recvfrom(64) == (b'warm', VIP), 'warm reply')
            lab.enter('C')
            relay = socket.create_connection((VIP[0], 27205), 2)
            lab.enter('H')
            tcp_backend.settimeout(2)
            far = tcp_backend.accept()[0]
            far.settimeout(2)
            require(echo(b'before'), 'TCP relay echo')
            if fault == 'lossy':
                lab.sh('H', 'tc qdisc add dev out root tbf rate 32kbit burst 1540 limit 3000')
            if hold:
                (tid,) = worker_trace.worker_tids(proxy.p.pid, 1)
                tracer = worker_trace.WorkerTracer(tid).attach()
                tracer.hold('entry')
            for payload, i in payloads.items():
                if i != 'late' or fault == 'late_early':
                    backend.sendto(payload, upstream)
            sample = scrape()
            if hold:
                require(udp_rx_queue(upstream[1]) > 0, 'the replies are not waiting in the kernel')
                tracer.hold('exit')
                # zl4 has them: the kernel moved each from the session's
                # socket into a buffer and posted its completion. It has
                # acted on none: its counters stand and the client has none.
                row['at_term'] = dict(socket_queue=udp_rx_queue(upstream[1]), ledger=scrape())
                require(row['at_term']['socket_queue'] == 0, row['at_term'])
                require(row['at_term']['ledger'] == sample and sample['queued'] == 1, row['at_term'])
                require(not select.select([client], [], [], .05)[0], 'a held reply already left')
            else:
                deadline = time.monotonic() + 2
                while scrape()['local_completed'] != CUTOFF_N + 1:
                    require(time.monotonic() < deadline, scrape())
                    time.sleep(.002)
                row['at_term'] = dict(socket_queue=udp_rx_queue(upstream[1]), ledger=scrape())
            proxy.p.send_signal(signal.SIGTERM)
            wait_log('shutting down')
            if hold:
                time.sleep(.02)   # the stop flag is set; let its wake land too
                require(not select.select([client], [], [], 0)[0], 'a held reply left before the worker went on')
                tracer.detach()
            withdrawn_ns = wait_log('listeners withdrawn')
            # The session is over; its socket stays, connected and unread, for
            # as long as its port rests (#187) or the process lives.
            require(scrape()['active'] == 0, 'the session outlived the withdrawal')
            require(udp_rx_queue(upstream[1]) == 0, 'the port of an ended session is not held')
            if fault != 'late_early':
                backend.sendto(late, upstream)
            check('tcp_relay_echoes_after_withdrawal', echo(b'draining'))
            require(proxy.p.poll() is None, 'the process ended before the late reply')
            collect(.3)
            relay.close()
            far.close()
            row['exit'] = proxy.stop(timeout=5)
            collect(.3)
            row['received'] = [[i, round((ns - withdrawn_ns) / 1e6, 3)] for i, ns in got]
            ids = [i for i, _ in got if i != 'late']
            check('received_replies_delivered_exactly_once', sorted(ids) == list(range(CUTOFF_N)))
            check('delivered_before_withdrawal_was_seen', all(ns <= withdrawn_ns for i, ns in got if i != 'late'))
            check('late_reply_not_delivered', 'late' not in [i for i, _ in got])
            final = row['final'] = ledger(proxy.log())
            check('delivered_equals_local_completed', len(got) + 1 == final['local_completed'])
            check('nothing_cancelled_or_failed', final['cancelled'] == final['failed'] == 0)
            check('nothing_held_or_pending', final['active'] == final['held'] == final['pending'] == 0)
            check('exit_0', row['exit'] == 0)
        finally:
            for s in (relay, far):
                if s is not None:
                    s.close()
            if proxy.p.poll() is None:
                proxy.p.kill()
                proxy.p.wait()


def main():
    uid, gid = int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID'])
    require(uid and os.readlink('/proc/self/ns/net') != os.readlink('/proc/1/ns/net'), 'isolation')
    require(Path('/sys/module/sch_tbf').exists(), 'sch_tbf must be preloaded')
    ap = argparse.ArgumentParser()
    ap.add_argument('binary', type=Path)
    ap.add_argument('scratch', type=Path)
    ap.add_argument('--case', choices=CASES)
    ap.add_argument('--fault', choices=tuple(FAULTS))
    args = ap.parse_args()
    binary, scratch, fault = args.binary, args.scratch, args.fault
    cases = (args.case,) if args.case else CASES
    require(fault is None or cases == (FAULTS[fault],), f'--fault {fault} is for --case {FAULTS.get(fault)}')
    status = 0
    for case in cases:
        row = dict(case=case, kernel=os.uname().release, uid=uid,
                   sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                   driver_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                   boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(), fault=fault,
                   verdict='error', checks={})
        lab = Lab()
        try:
            (cutoff if case.startswith('cutoff') else exercise)(case, lab, row, binary, uid, gid, scratch, fault)
            row['failed'] = [k for k, v in row['checks'].items() if v is not True]
            row['verdict'] = 'pass' if row['checks'] and not row['failed'] else 'fail'
        except Exception as e:  # noqa: BLE001 - the row says why, and is not a pass
            row['error'] = repr(e)
        finally:
            print(json.dumps(row, sort_keys=True, default=str), flush=True)
            lab.close()
        status = max(status, {'pass': 0, 'fail': 1, 'error': 2}[row['verdict']])
    return status


if __name__ == '__main__':
    if sys.argv[1:] == ['--list']:
        print('\n'.join(CASES))
        sys.exit(0)
    sys.exit(main())
