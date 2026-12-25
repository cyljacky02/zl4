#!/usr/bin/env python3
"""Process / Wire: a datagram that reached a UDP flow's upstream socket before
the flow's first request was sent is never a reply (#167).

The kernel gives a new upstream socket its port before it connects it, and
delivers to that port from then on. Each case puts datagrams there before any
request exists, from a third program or from the backend itself, and reads at
the client what came out. No reply is ever delayed, and no backend ever
answers a port it was not asked from: the strays are sent unasked.

  udp_early_datagram.py --bin ZL4 --case CASE [--label L] | --list

Run it through udp_early_datagram.sh: a fresh network namespace with only
`lo`, no root, and the traffic shaper or port range a case needs.

  stranger     twenty automatic ports, and a third program that sends to
               all of them all the time. It can only get in between the port
               and the connect, about a microsecond of each new flow, so many
               flows are opened. Each port carries one a second, the least
               `udp_reuse_after` (#187); it was one port that carried them all.
               A datagram the kernel had begun to deliver before the connect
               can reach the socket after the request was sent, and nothing
               in userspace can tell: with plain sockets, this flood and the
               same steps, up to 5 flows in 100 met one, each stamped by the
               kernel before the connect returned. zl4 met one in at most 1
               flow in 200 so far, and the case allows 1 in 40. The release
               before the look relayed more strays than it opened flows.
  connected    strace holds the worker at the return of its connect while the
               backend sends three datagrams, the second one empty
  submitted    the same, held at the entry of io_uring_enter: the flow is
               published, its receive and its request are queued
  empty_first  as submitted, the first of three empty: it ends a receive
  many         as submitted, a hundred of them: more than one receive takes
  dry          as submitted, with every relay buffer held, so that the flow's
               receive finds none and sees no datagram before the request. A
               TCP relay whose client does not read holds all but one, and the
               request takes that. `--fault undry` leaves out the relay, and
               the case must fail
  bound        where a search for a port took long, the next flow binds the
               port behind the one it found before it connects (#171). strace,
               under which every search takes long, holds the worker between
               the two, while a third program sends to that port. For an IPv4
               backend, an IPv6 one and an IPv4-mapped one
  at_once      no stray: new flows from a backend that answers at once, as
               many as the ports can carry with `udp_reuse_after` 1s, less a
               quarter. Not one reply may be taken for a stray.

Prints one JSON row. Exit 0 pass, 1 a product check failed, 2 the row says
nothing about zl4 (a precondition or the harness failed).
"""
import argparse
import hashlib
import json
import multiprocessing as mp
import os
from pathlib import Path
import platform
import re
import select
import signal
import socket
import subprocess as sp
import sys
import tempfile
import time

CASES = ('stranger', 'connected', 'submitted', 'empty_first', 'many', 'dry', 'bound', 'at_once')
H = '127.0.0.1'
VIP, STATS, BACK, HOLD_VIP, HOLD_BACK = (H, 2801), (H, 2802), (H, 2803), (H, 2804), (H, 2805)
STRAYS = dict(connected=[b'stray0', b'', b'stray2'], submitted=[b'stray0', b'', b'stray2'],
              empty_first=[b'', b'stray1', b'stray2'], many=[b'stray%d' % i for i in range(100)],
              dry=[b'stray0', b'stray1', b'stray2'])
BOUND = [((H, 2801), (H, 2803), [H]), ((H, 2811), ('::1', 2813), ['::1', H]), ((H, 2821), ('::ffff:127.0.0.1', 2823), [H])]
HELD_MS = 250  # how long strace holds each traced call
STRANGER_PORTS = 20
now = time.monotonic


class Precondition(Exception):
    pass


def require(ok, what):
    if not ok:
        raise Precondition(what)


def udp(port=0, host=H):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if port:
        s.bind((host, port))
    return s


scrapes = 0


def scrape():
    global scrapes
    scrapes += 1
    with socket.socket() as c:  # an explicit port: `stranger` leaves one automatic port
        c.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        c.bind((H, 3000 + scrapes % 1000))
        c.settimeout(5)
        c.connect(STATS)
        c.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
        head, _, body = c.makefile('rb').read().partition(b'\r\n\r\n')
    m = re.search(rb'(?i)content-length: (\d+)', head)
    require(head.startswith(b'HTTP/1.1 200') and m and int(m[1]) == len(body), 'a whole /metrics answer')
    got = re.findall(r'^zl4_(\S+) (-?\d+)$', body.decode(), re.M)
    require(len(got) == len(dict(got)), 'no series twice')
    return {k: int(v) for k, v in got}


def settled(limit=10):
    last, end = scrape(), now() + limit
    while now() < end:
        time.sleep(0.1)
        s = scrape()
        keep = lambda m: {k: v for k, v in m.items() if k.startswith('udp_') and 'kernel' not in k}
        if keep(s) == keep(last):
            return s
        last = s
    raise Precondition(f'counters settle in {limit} s')


def down(m, what):
    """{reason: count} of one `down` series, zeros left out."""
    return {k.split('reason="')[1][:-2]: v for k, v in m.items()
            if k.startswith(f'udp_{what}{{direction="down",reason=') and v}


def account(m):
    """zl4's ledger of what its upstream sockets received, closed or not."""
    got, rej = m['udp_received{direction="down"}'], down(m, 'rejected')
    return dict(received=got, relayed=m['udp_packets_down'], rejected=rej,
                closes=got == m['udp_packets_down'] + sum(rej.values()))


def drain(s, wait):
    out = []
    while select.select([s], [], [], wait)[0]:
        out.append(s.recvfrom(65536)[0].decode(errors='replace'))
        wait = 0.2
    return out


def new_sockets():
    """Local ports of sockets connected to the backend."""
    rows = [ln.split() for ln in Path('/proc/net/udp').read_text().splitlines()[1:]]
    return [p for p in (int(f[1].split(':')[1], 16) for f in rows if int(f[2].split(':')[1], 16) == BACK[1])]


def flood(conn, lo, hi):
    """The third program: `stray` to each port in turn, on and on, from a port
    of its own."""
    s = udp(2950)
    s.setblocking(False)
    conn.send('up')
    while True:
        for port in range(lo, hi + 1):
            try:
                s.sendto(b'stray', (H, port))
            except OSError:
                pass


def churn(conn, k, secs, rate):
    """One request and one reply per flow, 24 flows at a time and `rate` a
    second at most, each from an address and port never used before. What a
    stall of this process kept it from offering is not made up for: a burst
    of it would ask for more ports than have rested (#187), and flows refused
    for that are not this case's question."""
    ep, live, n, bad, lost = select.epoll(), {}, 0, 0, 0
    began = now()
    end = began + secs
    while now() < end or live:
        began = max(began, now() - n / rate - 0.02)
        while len(live) < 24 and n < (now() - began) * rate and now() < end:
            n += 1
            s = udp(3500 + (n >> 16), f'127.{64 + k}.{(n >> 8) & 255}.{n & 255}')
            s.setblocking(False)
            tag = b'%d/%d' % (k, n)
            s.sendto(tag, VIP)
            live[s.fileno()] = (s, tag, now())
            ep.register(s, select.EPOLLIN)
        ready = ep.poll(0.2 if len(live) == 24 or now() >= end else 0.001)
        for fd, _ in ready:
            s, tag, _ = live.pop(fd)
            bad += s.recvfrom(2048) != (b're:' + tag, VIP)
            s.close()
        if not ready:
            for fd in [f for f, v in live.items() if now() - v[2] > 1]:
                live.pop(fd)[0].close()
                lost += 1
    conn.send((n, bad, lost))


def responder(conn):
    s = udp(BACK[1])
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
    conn.send('up')
    while True:
        d, p = s.recvfrom(2048)
        s.sendto(b're:' + d, p)


def child(fn, *a):
    here, there = mp.Pipe()
    p = mp.Process(target=fn, args=(there, *a), daemon=True)
    p.start()
    here.proc = p
    return here


def hold_buffers(row):
    """A TCP relay whose client does not read, once it holds all of zl4's 64
    relay buffers but one."""
    with socket.create_server(HOLD_BACK) as srv:
        srv.settimeout(5)
        client = socket.socket()
        client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        client.settimeout(5)
        client.connect(HOLD_VIP)
        far, _ = srv.accept()
    far.settimeout(5)
    end = now() + 40
    def settled():
        # zl4 reads a stream over several laps (tcp.recv_turn), each held here.
        have = None
        while have != (have := scrape()['bufs_held']):
            require(now() < end, f'the held buffers come to rest: {have}')
            time.sleep(3.2 * HELD_MS / 1e3)
        return have
    # Each 2,048 bytes take a buffer once the sockets on the way are full. The
    # last few one by one: a stream may be read in other pieces than it was sent.
    while (have := settled()) != 63:
        require(have < 63 and now() < end, f'63 of 64 buffers are held: {have}')
        far.sendall(b'h' * 2048 * (max(1, 60 - have) if have < 60 else 1))
        time.sleep(3.2 * HELD_MS / 1e3)
    row['buffers_held'] = have
    return client, far


def held_case(a, row, check, pid_text):
    """One flow, its worker held in one system call while the backend sends
    datagrams nobody asked for to the port it just took."""
    back, c = udp(BACK[1]), udp(2900)
    keep = hold_buffers(row) if a.case == 'dry' and a.fault != 'undry' else ()
    before = scrape() if a.case == 'dry' else None
    c.sendto(b'request', VIP)
    end = now() + 5
    while not (ports := new_sockets()):
        require(now() < end, 'the flow takes a port')
    require(not select.select([back], [], [], 0)[0], 'no request has left when the strays are sent')
    for d in STRAYS[a.case]:
        back.sendto(d, (H, ports[0]))
    sent = now()
    require(not select.select([back], [], [], 0)[0], 'no request has left once the strays are sent')
    row.update(strays_sent=len(STRAYS[a.case]))
    back.settimeout(5)
    d, up = back.recvfrom(99)
    row['request_after_strays_ms'] = round((now() - sent) * 1e3, 1)
    require(d == b'request' and up[1] == ports[0], f'the request comes from the port the strays were sent to: {d!r} {up}')
    back.sendto(b'reply', up)
    got = drain(c, 1.5)
    again = []
    if got != ['reply']:  # the flow was given up: a UDP client asks once more
        c.sendto(b'again', VIP)
        d, up2 = back.recvfrom(99)
        back.sendto(b'reply2', up2)
        again = drain(c, 3)
    m = settled(20)
    acc = account(m)
    row.update(client_got=got, client_got_again=again, ledger=acc)
    check('no datagram from before the request reaches the client', not [d for d in got + again if d not in ('reply', 'reply2')], got=got, again=again)
    check('the client is served: its reply, or the next request\'s', got == ['reply'] or again == ['reply2'], got=got, again=again)
    check('what was dropped for it is counted as early', acc['rejected'].get('early', 0) >= 1 and
          set(acc['rejected']) <= {'early', 'closing'}, rejected=acc['rejected'])
    check('the ledger of received datagrams closes', acc['closes'], ledger=acc)
    check('every rejection is in udp_dropped', m['udp_dropped'] == sum(acc['rejected'].values()), dropped=m['udp_dropped'])
    if before is not None:
        check('the buffers were all held: a receive found none', m['buf_exhausted'] > before['buf_exhausted'])
        check('the relay kept what it held, and nothing else did', m['bufs_held'] == 63, held=m['bufs_held'])
    for s in keep:
        s.close()


def unconnected(port):
    """How many sockets hold `port` and have no peer yet."""
    rows = [ln.split() for f in ('udp', 'udp6') for ln in Path(f'/proc/net/{f}').read_text().splitlines()[1:]]
    return sum(int(f[1].split(':')[1], 16) == port and int(f[2].split(':')[1], 16) == 0 for f in rows)


def bound_case(a, row, check):
    row['backends'] = []
    for i, (vip, at, hosts) in enumerate(BOUND):
        back = socket.socket(socket.AF_INET6 if ':' in at[0] else socket.AF_INET, socket.SOCK_DGRAM)
        back.bind(at)
        back.settimeout(5)
        for n in range(5):
            first = udp(2900 + 10 * i + n)
            first.sendto(b'first', vip)
            port = back.recvfrom(99)[1][1] + 1
            c = udp(3000 + 10 * i + n, '127.0.0.2')
            c.sendto(b'request', vip)
            end = now() + HELD_MS / 2e3
            while not (held := unconnected(port)) and now() < end:
                pass
            if held:
                break
            back.recvfrom(99)  # the port was another flow's, or the range's end
        require(held == 1, f'the flow behind one on port {port - 1} to {at[0]} holds the next port, not yet connected')
        for host in hosts:
            with socket.socket(socket.AF_INET6 if ':' in host else socket.AF_INET, socket.SOCK_DGRAM) as s:
                for d in (b'stray0', b'', b'stray2'):
                    s.sendto(d, (host, port))
        require(unconnected(port) == 1, 'it is not connected yet once the strays are sent')
        d, up = back.recvfrom(99)
        require(d == b'request' and up[1] == port, f'the request comes from the port the strays were sent to: {d!r} {up}')
        back.sendto(b'reply', up)
        got, again = drain(c, 1.5), []
        if got != ['reply']:  # the flow was given up: a UDP client asks once more
            c.sendto(b'again', vip)
            back.sendto(b'reply2', back.recvfrom(99)[1])
            again = drain(c, 3)
        row['backends'].append(dict(backend=at[0], got=got, again=again))
    m = settled(20)
    acc = account(m)
    row.update(ledger=acc)
    seen = [(b['got'], b['again']) for b in row['backends']]
    check('no datagram from before the request reaches the client', all(set(g + n) <= {'reply', 'reply2'} for g, n in seen), got=seen)
    check('the client is served: its reply, or the next request\'s', all(g == ['reply'] or n == ['reply2'] for g, n in seen), got=seen)
    check('what was dropped for it is counted as early', acc['rejected'].get('early', 0) >= len(BOUND) and
          set(acc['rejected']) <= {'early', 'closing'}, rejected=acc['rejected'])
    check('the ledger of received datagrams closes', acc['closes'], ledger=acc)
    check('every rejection is in udp_dropped', m['udp_dropped'] == sum(acc['rejected'].values()), dropped=m['udp_dropped'])


FLOODS = 5  # none got in on 1 run in 39 of the first 45 s


def stranger_case(a, row, check):
    lo, hi = map(int, Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split())
    require(hi - lo + 1 == STRANGER_PORTS, f'{STRANGER_PORTS} automatic ports')
    back, c = udp(BACK[1]), udp(2900)
    f = child(flood, lo, hi)
    f.recv()
    time.sleep(0.2)
    back.settimeout(2)
    strays = replies = other = asked = opened = 0
    due = set()
    end = now() + 45  # the flood takes the guest's CPU: some flows a second
    # It gets in on a few flows of a hundred. Where it has not by then, the
    # case has seen nothing yet, and goes on with another third program.
    row['tries'] = 1
    while asked < 1500:
        if now() >= end:
            if row['tries'] == FLOODS or down(scrape(), 'rejected').get('early'):
                break
            f.proc.kill()
            f.proc.join()
            f = child(flood, lo, hi)
            f.recv()
            row['tries'] += 1
            end = now() + 45
        asked += 1
        c.sendto(b'q%d' % asked, VIP)
        try:
            d, up = back.recvfrom(99)
        except socket.timeout:
            continue
        opened += d == b'q%d' % asked
        back.sendto(b'r' + d, up)
        due.add(f'r{d.decode()}')
        # A port is out for a second, the flow's own idle time included.
        time.sleep(1.2 / STRANGER_PORTS)
        for g in drain(c, 0):
            strays += g == 'stray'
            replies += g in due
            other += g != 'stray' and g not in due  # a reply twice too
            due.discard(g)
    f.proc.kill()
    for g in drain(c, 0.3):
        strays += g == 'stray'
        replies += g in due
        other += g != 'stray' and g not in due
        due.discard(g)
    m = settled()
    acc = account(m)
    row.update(asked=asked, requests_at_backend=opened, replies=replies, strays_at_client=strays, ledger=acc,
               sessions=m['udp_sessions_opened'])
    require(m['udp_sessions_opened'] >= 100 and opened >= 100, f'enough flows were opened: {opened}')
    require(strays + acc['rejected'].get('early', 0) > 0, 'the third program got in at least once')
    check('the third program reaches the client in at most 1 flow of 40', strays <= opened / 40 and other == 0,
          strays=strays, other=other, opened=opened)
    check('what it got in is counted as early', acc['rejected'].get('early', 0) >= 1 and set(acc['rejected']) <= {'early', 'closing'},
          rejected=acc['rejected'])
    check('the ledger of received datagrams closes', acc['closes'], ledger=acc)
    check('every flow nothing got in on is answered', replies + acc['rejected'].get('early', 0) >= opened,
          replies=replies, opened=opened)


def at_once_case(a, row, check):
    r = child(responder)
    r.recv()
    lo, hi = map(int, Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split())
    rate = (hi - lo + 1) * 0.75
    ks = [child(churn, k, a.secs, rate / 2) for k in range(2)]
    res = [k.recv() for k in ks]
    m = settled()
    acc = account(m)
    n, bad, lost = map(sum, zip(*res))
    row.update(flows=n, unanswered=lost, ledger=acc, sessions=m['udp_sessions_opened'],
               refused={k.split('"')[1]: v for k, v in m.items() if k.startswith('udp_flows_refused{') and v},
               listener_drops=m.get('udp_kernel_drops_observed{direction="up"}'))
    require(n >= 50000, f'enough flows: {n}')
    check('no reply is taken for an early datagram', acc['rejected'] == {}, rejected=acc['rejected'])
    check('every reply is its own flow\'s, whole', bad == 0, wrong=bad)
    check('every flow is answered', lost == 0, unanswered=lost)
    check('the ledger of received datagrams closes', acc['closes'], ledger=acc)


def run(a, row, check):
    strace = {'connected': ('connect', 'delay_exit'), 'bound': ('bind', 'delay_exit')}.get(
        a.case, ('io_uring_enter', 'delay_enter')) if a.case in STRAYS or a.case == 'bound' else None
    with tempfile.TemporaryDirectory(prefix='zl4-early-') as td:
        cfg, log = Path(td) / 'c', Path(td) / 'log'
        # Long enough that a reply held up on a busy guest finds its flow. A
        # port rests from the last datagram, so it costs none.
        idle = {'stranger': '200ms', 'at_once': '300ms'}.get(a.case, '0')
        reuse = 'udp_reuse_after 1s\n' if a.case in ('stranger', 'at_once') else ''
        cfg.write_text(f'''workers {2 if a.case == 'at_once' else 1}
affinity off
stats {STATS[0]}:{STATS[1]}
buffers {64 if a.case == 'dry' else 4096}
buffer_size 2048
max_conns 40000
tick 10ms
drain_timeout 500ms
{reuse}listen udp {H}:{VIP[1]} {{ idle_timeout {idle}
 server {BACK[0]}:{BACK[1]} }}
''' + ''.join(f'listen udp {v[0]}:{v[1]} {{ idle_timeout 0\n server [{b[0]}]:{b[1]} }}\n' for v, b, _ in BOUND[1:] if a.case == 'bound')
            + (f'listen tcp {H}:{HOLD_VIP[1]} {{ idle_timeout 0\n sndbuf 4096\n server {H}:{HOLD_BACK[1]} }}\n' if a.case == 'dry' else ''))
        wrap = ()
        if strace:
            wrap = ('strace', '-f', '-qq', '-o', '/dev/null', '-e', f'trace={strace[0]}',
                    '-e', f'inject={strace[0]}:{strace[1]}={HELD_MS * 1000}')
            row['held_at'] = ' '.join(strace)
        with log.open('w') as f:
            z = sp.Popen([*wrap, a.bin, '-c', str(cfg)], stdout=f, stderr=f)
        try:
            end = now() + 20
            while '[info ] serving: ' not in log.read_text(errors='replace'):
                require(z.poll() is None and now() < end, 'zl4 serves: ' + log.read_text(errors='replace')[-600:])
                time.sleep(0.02)
            pid = z.pid
            if wrap:
                pid = int(Path(f'/proc/{z.pid}/task/{z.pid}/children').read_text().split()[0])
            {'stranger': stranger_case, 'at_once': at_once_case, 'bound': bound_case}.get(a.case, lambda *x: held_case(*x, pid))(a, row, check)
            m = scrape()
            check('no backend is blamed, no completion stale', all(m[k] == 0 for k in ('connect_failed', 'stale_gen', 'stale_free', 'sq_full'))
                  and 'is DOWN' not in log.read_text(errors='replace'))
            os.kill(pid, signal.SIGTERM)
            rc = z.wait(20)
            check('zl4 stops cleanly', rc == 0, exit=rc)
        finally:
            if z.poll() is None:
                if wrap:
                    sp.run(['pkill', '-KILL', '-P', str(z.pid)])
                z.kill()
                z.wait()
            row['log'] = log.read_text(errors='replace').splitlines()[:2]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--bin')
    ap.add_argument('--case', choices=CASES)
    ap.add_argument('--label', default='')
    ap.add_argument('--secs', type=float, default=15, help='at_once only')
    ap.add_argument('--fault', choices=('undry',), help='dry only')
    ap.add_argument('--list', action='store_true')
    a = ap.parse_args()
    if a.list:
        print('\n'.join(CASES))
        return 0
    row = dict(case=a.case, label=a.label, checks={})

    def check(name, ok, **seen):
        row['checks'][name] = dict(ok=bool(ok), **seen)
    try:
        require(os.geteuid() != 0, 'not root')
        require(os.environ.get('ISOLATED_NET') == os.readlink('/proc/self/ns/net'), 'the launcher\'s own namespace')
        require(socket.if_nameindex() == [(1, 'lo')], 'only lo')
        exe = Path(a.bin).resolve(strict=True)
        a.bin = str(exe)
        row.update(kernel=platform.release(), machine=platform.machine(), nproc=os.cpu_count(),
                   boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                   netns=os.environ['ISOLATED_NET'], sha=hashlib.sha256(exe.read_bytes()).hexdigest(),
                   driver_sha=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                   version=sp.run([a.bin, '-V'], capture_output=True, text=True).stdout.strip())
        run(a, row, check)
    except (Precondition, OSError) as e:
        row.update(verdict='error', precondition=f'{type(e).__name__}: {e}')
        print(json.dumps(row))
        return 2
    row['failed'] = [k for k, c in row['checks'].items() if not c['ok']]
    row['verdict'] = 'pass' if row['checks'] and not row['failed'] else 'fail'
    print(json.dumps(row))
    return 0 if row['verdict'] == 'pass' else 1


if __name__ == '__main__':
    mp.set_start_method('fork')
    sys.exit(main())
