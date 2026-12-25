#!/usr/bin/env python3
"""#167/#186/#190 Process / Wire: datagrams for a blocked path, and replies in
hand when the proxy ends. Run through udp_blocked.sh:

    udp_blocked.py ZL4 SCRATCH [--case NAME] [--fault NAME]     (default: every case)

One JSON row per case, with every requirement it verified under `checks`.

A shaped path takes a datagram a second or so, and the socket behind it has
room for a few (`sndbuf 1`). 40 whole datagrams are sent for it at once. None
may wait for room (the owner's decision of 2026-12-25): each is taken by the
kernel or dropped whole and counted `send_buffer_full`, and while the path is
still blocked, which its queue shows, zl4 holds no buffer and owes no send, and
another UDP listener and a TCP one on the same worker answer. What arrives once
the path opens is whole, from the right address, never twice, and exactly as
many as zl4 counted locally completed.

  release     replies; the path opens again, and the same flow goes on
  release_up  the same of requests, on their flow's own socket
  expire      replies; the session ends at its `idle_timeout` with the path
              still blocked, and the client's next request opens another
  stop        replies; SIGTERM with the path still blocked. Nothing is owed,
              so the end waits for nothing; the path opens after it

The documented UDP cutoff (README "Graceful drain", ADR-0008): a reply zl4 has
already received is sent before the listeners close, one the server sends
afterwards is not delivered.

  cutoff          the worker is held as its io_uring_enter returns with 8
                  replies in its completion queue, none of them dispatched
                  (worker_trace.py). SIGTERM is taken, then the worker goes
                  on. It is held once more when it has closed the session: the
                  8 sends still borrow it, their completions unread, and it is
                  counted retiring until they are. All 8 must arrive, and by
                  the time `listeners withdrawn` is seen. A reply sent after
                  that line must not arrive. An idle TCP relay keeps the
                  process draining meanwhile and must still echo.
  cutoff_control  the same without the hold: the 8 replies have left before
                  SIGTERM.

Planted faults, each of which must turn its case's checks red:
  --fault held        release: the worker is held with the sends in hand, as
                      if they waited for room
  --fault discard     stop: the path's backlog is discarded, not delivered
  --fault lossy       cutoff: the return path drops some of the 8 replies
  --fault late_early  cutoff: the "late" reply is sent before SIGTERM
And one that must make the row an error, for want of what it is to test:
  --fault open        release: the path is not blocked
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
UP = ('127.0.0.1', 27206)
STATS = 28727
N = 40
DRAIN_MS = 2000
CUTOFF_N = 8
SO_TIMESTAMPNS = 35  # asm-generic/socket.h
PROMPT = .5  # s for the 40 to be taken in and settled, the path blocked
CASES = ('release', 'release_up', 'expire', 'stop', 'cutoff', 'cutoff_control')
FAULTS = {'held': 'release', 'open': 'release', 'discard': 'stop', 'lossy': 'cutoff', 'late_early': 'cutoff'}


def require(ok, reason):
    """A precondition or an exact observation: the first that fails ends the
    case, which is then an error, not a judged failure."""
    if not ok:
        raise AssertionError(reason)


def ledger(text, way='down'):
    items = re.findall(r'^(?:\[info \] )?zl4_(\S+) (-?\d+)$', text, re.M)
    values = {k: int(v) for k, v in items}
    require(len(values) == len(items), 'duplicate counters')

    def every_reason(name):
        return sum(v for k, v in values.items() if k.startswith(f'udp_{name}{{direction="{way}"'))
    return dict(held=values['bufs_held'], active=values['udp_sessions_active'], retiring=values['udp_sessions_retiring'],
                opened=values['udp_sessions_opened'], dropped=values['udp_dropped'], io_errors=values['io_errors'],
                queued=values['udp_packets_' + way], failed=every_reason('failed'), rejected=every_reason('rejected'),
                full=values.get(f'udp_failed{{direction="{way}",reason="send_buffer_full"}}'),   # None: a build without it
                receive_cancelled=values['udp_receive_cancelled{direction="down"}'],
                **{k: values[f'udp_{k}{{direction="{way}"}}'] for k in ('received', 'pending', 'local_completed', 'cancelled')})


def scrape(way='down'):
    c = http.client.HTTPConnection('127.0.0.1', STATS, timeout=1)
    try:
        c.request('GET', '/metrics')
        r = c.getresponse()
        require(r.status == 200, 'metrics unavailable')
        return ledger(r.read().decode(), way)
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
    way = 'up' if case == 'release_up' else 'down'
    topology(lab)
    with lab.udp('C', socket.AF_INET, ('10.59.0.2', 31001)) as client, \
         lab.udp('C', socket.AF_INET, ('10.59.0.2', 31002)) as far_backend, \
         lab.udp('H', socket.AF_INET, ('127.0.0.1', 31002)) as backend, \
         lab.udp('H', socket.AF_INET, ('127.0.0.1', 31003)) as near, \
         lab.udp('H', socket.AF_INET, ('127.0.0.1', 31004)) as other, \
         socket.create_server(('127.0.0.1', 31002)) as tcp_backend:
        config = f'''workers 1
affinity off
stats 127.0.0.1:{STATS}
buffers 128
buffer_size 4096
max_conns 16
tick 20ms
drain_timeout {DRAIN_MS}ms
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
listen udp 127.0.0.1:{UP[1]} {{ idle_timeout 0 sndbuf 1 server 10.59.0.2:31002 }}
'''
        proxy = Proxy(lab, 'H', binary, scratch, config, uid, gid, STATS, 1)
        row['dir'] = str(proxy.dir)
        tracer = None
        for s in (client, far_backend, backend, near, other, tcp_backend):
            s.settimeout(2)

        def shape(rate, burst, do='change'):
            lab.sh('H', f'tc qdisc {do} dev out root tbf rate {rate} burst {burst} limit 1048576')

        def path():
            return json.loads(lab.sh('H', 'tc -s -j qdisc show dev out'))

        def others_served():
            """One round trip over another UDP listener and one over TCP."""
            try:
                other.sendto(b'other', ('127.0.0.1', 27202))
                data, peer = backend.recvfrom(64)
                backend.sendto(b're:' + data, peer)
                udp = other.recvfrom(64)
                with socket.create_connection(('127.0.0.1', 27205), 2) as c:
                    c.sendall(b'tcp')
                    with tcp_backend.accept()[0] as t:
                        t.settimeout(2)
                        t.sendall(b're:' + t.recv(64))
                        return dict(udp=udp == (b're:other', ('127.0.0.1', 27202)), tcp=c.recv(64) == b're:tcp')
            except OSError as e:
                return dict(error=repr(e))
        try:
            require(proxy.wait_ready(), proxy.log())
            asker, listener, answerer = (near, UP, far_backend) if way == 'up' else (client, VIP, backend)
            asker.sendto(b'open', listener)
            data, upstream = answerer.recvfrom(65536)
            require(data == b'open', 'upstream request')
            sender, to, receiver, seen_from = (near, UP, far_backend, upstream) if way == 'up' else (backend, upstream, client, VIP)
            flags = row['nonblocking'] = modes(proxy.p.pid)
            for key, want in [('mapped', False), ('loopback6', True),
                              ('udp:27201', False), ('udp:27202', True), ('udp6:27203', False),
                              ('tcp:27205', True), ('udp:' + str(upstream[1]), True)]:
                require(flags.get(key) is want, (key, flags))
            if fault != 'open':
                shape('8kbit', 1540, 'add')
            before = scrape(way)
            if fault == 'held':
                (tid,) = worker_trace.worker_tids(proxy.p.pid, 1)
                tracer = worker_trace.WorkerTracer(tid).attach()
                tracer.hold('entry')
            expected = {tagged(i, 1200, b'stall'): i for i in range(N)}
            started = time.monotonic()
            for payload in expected:
                sender.sendto(payload, to)
            if tracer:
                tracer.hold('exit')
                tracer.hold('entry')
            # --- the path is blocked, and nothing waits for it -------------
            while True:
                sample = row['blocked'] = scrape(way)
                settled = sample['queued'] - before['queued'] == N and sample['held'] == sample['pending'] == 0
                if settled or time.monotonic() > started + PROMPT:
                    break
                time.sleep(.005)
            row['settled_ms'] = round((time.monotonic() - started) * 1000, 2)
            check('nothing_held_or_pending_while_blocked', settled)
            if tracer:
                tracer.detach()
            served = row['others'] = others_served()
            check('other_listeners_answer_while_blocked', served == dict(udp=True, tcp=True))
            if case == 'expire':
                # The other listener's session stays; this one's goes.
                deadline = time.monotonic() + 1
                while (sample := scrape())['active'] != 1 or sample['retiring']:
                    if time.monotonic() > deadline:
                        break
                    time.sleep(.01)
                row['expired'] = sample
                check('session_expires_while_blocked', sample['active'] == 1 and sample['retiring'] == 0 and sample['receive_cancelled'] == 1)
            # Read last: the path was blocked all the while. A build whose
            # sends wait has no drop to show; it has failed above.
            row['path_blocked'] = path()
            require(row['path_blocked'][0].get('kind') == 'tbf' and row['path_blocked'][0]['qlen'] > 0, 'the path is not blocked')
            require(not settled or (row['blocked']['full'] or 0) > 0, 'no datagram found the send buffer full')

            def relieve():
                # A shaper that sleeps until its next packet is due wakes
                # then, whatever its new rate.
                shape('10mbit', 16000)
                deadline = time.monotonic() + 5
                while path()[0]['qlen'] or proxy.p.poll() is None and scrape(way)['pending']:
                    require(time.monotonic() < deadline, 'sends stuck after relief')
                    time.sleep(.01)
            seen, wrong = [], []

            def collect(quiet):
                while select.select([receiver], [], [], quiet)[0]:
                    payload, src = receiver.recvfrom(65536)
                    if src == seen_from and payload in expected:
                        seen.append(expected.pop(payload))
                    else:
                        wrong.append([list(src), len(payload), payload[:16].hex()])
            others = 1 if way == 'down' else 2   # that listener's reply; or its request, and `open`
            if case != 'stop':
                relieve()
                collect(.4)
                # The flow goes on: the same one, or after `expire` another.
                asker.sendto(b'again', listener)
                data, peer = answerer.recvfrom(65536)
                after = tagged(N, 1200, b'after')
                if way == 'down':
                    answerer.sendto(after, peer)
                    got = receiver.recvfrom(65536)
                else:
                    got = (after, seen_from) if data == b'again' else None
                others += 1
                check('the_flow_goes_on_after_relief', data == b'again' and got == (after, seen_from) and (case == 'expire' or peer == upstream))
            started = time.monotonic()
            row['exit'] = proxy.stop(timeout=5)
            row['stop_ms'] = round((time.monotonic() - started) * 1000, 2)
            if case == 'stop':
                # Datagrams the kernel took wait in the shaper: let them go.
                row['qdisc_at_exit'] = path()
                require(row['qdisc_at_exit'][0]['qlen'] > 0, 'the path opened before the end')
                if fault == 'discard':
                    lab.sh('H', 'tc qdisc del dev out root')
                else:
                    relieve()
                check('stop_waits_for_nothing', row['stop_ms'] < DRAIN_MS / 2)
            collect(.4)
            row['exact_ids'], row['wrong'] = seen, wrong
            row['qdisc'] = path()
            require(fault or (row['qdisc'][0]['drops'] == 0 and row['qdisc'][0]['qlen'] == 0), 'qdisc drops or backlog')
            final = row['final'] = ledger(proxy.log(), way)
            check('arrivals_whole_from_the_right_source_once', bool(seen) and not wrong)
            check('delivered_equals_local_completed', len(seen) + others == final['local_completed'])
            check('every_missing_one_counted_full_and_dropped', len(expected) == final['full'] == final['failed'] == final['dropped'])
            check('no_io_errors', final['io_errors'] == 0)
            check('exit_0', row['exit'] == 0)
            check('nothing_held_or_pending', final['active'] == final['retiring'] == final['held'] == final['pending'] == 0)
            check('return_receive_cancelled_once', final['receive_cancelled'] == final['opened'] == (3 if case == 'expire' else 2))
            check('every_send_settled_once',
                  final['received'] == final['queued'] + final['rejected'] and
                  final['queued'] == N + others == final['local_completed'] + final['cancelled'] + final['failed'])
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as successor:
                successor.bind(('0.0.0.0', VIP[1]))
            check('port_rebinds', True)
        finally:
            if tracer is not None and tracer.is_alive():
                tracer.detach()   # or nobody could reap the process
            if proxy.p.poll() is None:
                proxy.stop()


def udp_rx_queue(port):
    """Receive-queue bytes of the one UDP socket on `port` in this
    namespace; None when there is no such socket."""
    rows = [r.split() for r in Path('/proc/thread-self/net/udp').read_text().splitlines()[1:]]
    rows = [r for r in rows if int(r[1].split(':')[1], 16) == port]
    require(len(rows) <= 1, rows)
    return int(rows[0][4].split(':')[1], 16) if rows else None


def ring(pid):
    """Of the one worker's ring, as the kernel shows it: the results it has
    not read yet, and how many cancels it has queued."""
    (text,) = [(fd.parent.parent / 'fdinfo' / fd.name).read_text() for fd in Path(f'/proc/{pid}/fd').iterdir()
               if os.readlink(fd) == 'anon_inode:[io_uring]']
    return dict(unread=[int(r) for r in re.findall(r'^\s*\d+: user_data:\d+, res:(-?\d+)', text, re.M)],
                cancels=len(re.findall(r'opcode:ASYNC_CANCEL', text)))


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
                # Its next enters: one that submits the 8 sends, and one after
                # it closed the session that they borrow.
                tracer.hold('entry')
                tracer.hold('entry')
                row['retired'] = ring(proxy.p.pid)
                # Queued: the cancels of the wake read, of the two listeners
                # and of the session's receive, so the session is closed.
                check('session_retires_with_its_sends_outstanding', row['retired'] == dict(unread=[1200] * CUTOFF_N, cancels=4))
                tracer.detach()
            withdrawn_ns = wait_log('listeners withdrawn')
            # The session is over (`nothing_held_or_pending`, below). Its socket
            # stays, connected and unread, while its port rests (#187).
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
            if tracer is not None and tracer.is_alive():
                tracer.detach()   # or nobody could reap the process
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
