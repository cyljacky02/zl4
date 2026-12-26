#!/usr/bin/env python3
"""Process / Wire: a UDP listener's own limit of source ports, `max_source_ports`
(#167), and one client network's rate of new flows, `net_new_flows`. Run through
udp_port_limit.sh:

    udp_port_limit.py ZL4 SCRATCH --case NAME [--fault NAME] | --list

Every UDP flow has a source port of its own towards the backend, and the port
rests for `udp_reuse_after` once the flow has ended. So a flood of new clients
at one service can take every port there is. The limit is the listener's total
over all workers, of ports in use, retiring and at rest.

Two namespaces: H, zl4 alone, with a small automatic port range; P, clients
and backends. How many ports a listener has is counted from outside zl4: the
sockets in H's /proc/net/udp that are connected to that listener's backend.
Sockets that two readings in a row both show existed at one time, so what the
readings share is never more than there were at once.

  flood_1w, flood_2w, flood_4w
                  1, 2 and 4 workers and 1,000 ports. For 3 s 3,000 new clients
                  a second ask a listener limited to 200. Meanwhile its 32
                  established flows exchange, and another UDP listener and a TCP
                  listener get new clients. Then every flow ends and every port
                  comes to rest
  flood_unlimited the control: the same flood without the limit leaves the other
                  UDP listener no port
  cycles          two workers. Three times as many new clients as the limit of
                  32, four times over: each time 32 are let in; once their flows
                  have ended and only the ports rest, none is; and when the
                  ports have rested, 32 again
  refused_connect new flows that fail behind the limit, at connect(2) for want
                  of a route and at socket(2) for want of a descriptor, take
                  nothing from it: afterwards it lets in as many as ever
  earlier_run     64 ports, all just used by a run that has ended. Its successor
                  draws them, finds them too young and lets them rest, and those
                  count: the listener has its 8 without a flow. When they have
                  rested it lets in 8
  net_refused     300 ports, and 10 new flows a second for one network, 100 of
                  them at once. A /24 opens 400: its burst and what the time
                  allows get in, the others are refused before they take a port.
                  Then 50 clients of another /24 all get in, and a flow the first
                  had open goes on
  net_counted     the control: the same, only counted. The first network gets
                  every port, and the other none
  refused_config  0, and a limit on a TCP listener, end the start with status 2
                  before anything is bound

Planted faults, and the checks each turns red, are in FAULTS (--faults).
Prints one JSON row. Exit 0 pass, 1 a check failed, 2 the row says nothing.
"""
import argparse
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import re
import resource
import select
import shutil
import socket
import subprocess as sp
import sys
import tempfile
import time
import traceback

sys.path.insert(0, str(Path(__file__).resolve().parent))
from udp_reply_identity import Lab, Proxy  # noqa: E402
import wire_verdict as wv  # noqa: E402

H, P = '10.62.0.1', '10.62.0.2'
LIMITED, OTHER, TCP = (H, 27401), (H, 27402), (H, 27403)
BACK, BACK_OTHER, BACK_TCP = ('10.62.0.4', 9001), (P, 9002), (P, 9003)
STATS = 28741
ESTABLISHED, FLOOD, FLOOD_S = 32, 3000, 3.0
ON_TIME = .250          # of an exchange beside the flood
CASES = {
    'flood_1w': dict(workers=1, limit=200, ports=1000),
    'flood_2w': dict(workers=2, limit=200, ports=1000),
    'flood_4w': dict(workers=4, limit=200, ports=1000),
    'flood_unlimited': dict(workers=1, limit=None, ports=1000),
    'cycles': dict(workers=2, limit=32, ports=1000, idle='300ms', after='2s'),
    'refused_connect': dict(workers=1, limit=32, ports=1000, idle='10s'),
    'earlier_run': dict(workers=1, limit=8, ports=64, idle='10s', after='3s'),
    'net_refused': dict(workers=2, limit=None, ports=300, idle='20s', after='60s', net='on'),
    'net_counted': dict(workers=2, limit=None, ports=300, idle='20s', after='60s', net='off'),
    'refused_config': dict(workers=1, limit=0, ports=1000),
}
NET_RATE, NET_BURST, NET_FLOOD, NET_QUIET = 10, 100, 400, 50
FLOODING, FLOODING_TOO, QUIET = '10.62.7.1', '10.62.7.200', '10.62.8.1'
# fault: (its case, the checks it turns red, all and no others); none where the row is an error
FAULTS = {
    'one_more': ('flood_2w', 'never_more_ports_than_the_limit gauge_never_above_the_limit gauges_say_the_limit'),
    'no_flood': ('flood_2w', '? flooded, limit_reached'),
    'stranger': ('flood_2w', 'gauge_is_the_count_at_rest'),
    'swallow': ('flood_2w', 'other_udp_listener_serves_new_clients tcp_listener_serves_new_clients established_flows_keep_exchanging'),
    'late': ('flood_2w', 'other_udp_listener_on_time tcp_listener_on_time established_flows_on_time'),
    'alter': ('flood_2w', 'answers_whole_and_to_whom_they_belong'),
    'uncounted': ('flood_2w', 'every_new_flow_served_or_refused_for_the_limit'),
    'linger': ('flood_2w', 'every_port_comes_back'),
    'killed': ('flood_2w', 'exit_0'),
    'no_route': ('flood_2w', 'io_errors_0 established_flows_keep_exchanging'),
    'wide_range': ('flood_unlimited', 'without_the_limit_the_other_is_starved'),
    'one_less': ('cycles', 'the_limit_is_let_in_each_time resting_ports_count'),
    'rested': ('cycles', '? asked_while_the_ports_rested'),
    'leak': ('refused_connect', 'nothing_held_after_the_refusals the_limit_is_let_in_after_them'),
    'other_reason': ('refused_connect', 'refused_for_their_own_reasons'),
    'none_too_young': ('earlier_run', 'too_young_ports_count refused_while_they_rest'),
    'fewer': ('earlier_run', 'too_young_ports_count the_limit_is_let_in_once_they_have_rested'),
    'net_only_counts': ('net_refused', 'its_burst_and_its_rate_get_in the_others_are_refused_for_their_network another_network_gets_in'),
    'net_the_same': ('net_refused', 'another_network_gets_in'),
    'net_uncounted': ('net_refused', 'the_others_are_refused_for_their_network'),
    'net_room': ('net_counted', 'only_counted_it_starves_another_network'),
    'valid': ('refused_config', 'exit_2 says_why nothing_bound'),
}
now = time.monotonic


class Precondition(Exception):
    pass


def require(ok, what):
    if not ok:
        raise Precondition(what)


# ---------------------------------------------------------------------------
# the peers and the watcher, each a process of its own
# ---------------------------------------------------------------------------

def message(service, n, nth=0):
    """Client `n`'s datagram to `service`, its `nth`: bytes that no other has."""
    head = service + n.to_bytes(4, 'big') + nth.to_bytes(4, 'big')
    return head + hashlib.shake_256(head).digest(200)


def backends(ctl, udp, listener, fault):
    """Echo all three services; `seen` is who reached the limited one, and from
    which port. `fault` holds back, drops or alters one answer of each."""
    seen, planted, held, conns = [], {}, [], {}
    names = {udp[0]: 'limited', udp[1]: 'other'}
    for s in udp:
        s.setblocking(False)

    def answer(name, send, m, *to):
        planted[name] = planted.get(name, 0) + 1
        if planted[name] == 100 and fault in ('swallow', 'late', 'alter'):
            if fault == 'late':
                held.append((now() + ON_TIME + .05, send, m, *to))
            if fault != 'alter':
                return
            m = m[:-1] + bytes([m[-1] ^ 1])
        send(m, *to)
    while True:
        for s in select.select([ctl, *udp, listener, *conns], [], [], max(0, held[0][0] - now()) if held else 1)[0]:
            if s is ctl:
                if ctl.recv() == 'stop':
                    return
                ctl.send(seen)
            elif s in names:
                while True:
                    try:
                        m, a = s.recvfrom(4096)
                    except BlockingIOError:
                        break
                    if s is udp[0]:
                        seen.append((m[:1].decode(), int.from_bytes(m[1:5], 'big'), a[1]))
                    if m[:1] == b'f':       # one of the flood: nobody waits for the answer
                        s.sendto(m, a)
                    else:
                        answer(names[s], s.sendto, m, a)
            elif s is listener:
                conns[s.accept()[0]] = True
            else:
                try:
                    m = s.recv(4096)
                except ConnectionResetError:
                    m = b''
                if m:
                    answer('tcp', s.sendall, m)
                else:
                    del conns[s]
                    s.close()
        while held and held[0][0] <= now():
            _, send, *what = held.pop(0)
            send(*what)


def sockets_to(addr):
    """The UDP sockets of this namespace connected to `addr`, by inode."""
    want = f'{int.from_bytes(socket.inet_aton(addr[0]), sys.byteorder):08X}:{addr[1]:04X}'
    return {f[9] for f in (ln.split() for ln in Path('/proc/thread-self/net/udp').read_text().splitlines()[1:]) if f[2] == want}


def watcher(ctl, ns):
    """The most sockets there were at once towards the limited listener's backend."""
    os.setns(ns, os.CLONE_NEWNET)
    before, most, looks = sockets_to(BACK), 0, 0
    ctl.send('ready')
    while not ctl.poll():
        both = sockets_to(BACK)
        most, before, looks = max(most, len(before & both)), both, looks + 1
        time.sleep(.001)
    ctl.recv()
    ctl.send((most, looks))


# ---------------------------------------------------------------------------
# a run of zl4
# ---------------------------------------------------------------------------

class Bench:
    """The namespaces, the backends, and one zl4 after another."""

    def __init__(self, lab, a, row, plan, shm):
        self.lab, self.a, self.row, self.plan, self.shm = lab, a, row, plan, shm
        self.uid, self.gid = int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID'])
        self.mp, self.procs, self.port = multiprocessing.get_context('fork'), {}, 10000
        for n in 'HP':
            lab.add(n)
        lab.veth('H', 'peers', 'P', 'eth0')
        lab.addr('H', 'peers', f'{H}/24')
        lab.sh('H', 'sysctl -q -w net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.peers.rp_filter=0')
        lab.addr('P', 'eth0', f'{P}/24', '10.62.0.3/24', f'{BACK[0]}/24', f'{FLOODING}/24', f'{FLOODING_TOO}/24', f'{QUIET}/24')
        for ip in (FLOODING, QUIET):
            lab.sh('H', f'ip route add {ip.rsplit(".", 1)[0]}.0/24 via {P} dev peers')
        last = 40000 + (20000 if a.fault in ('wide_range', 'net_room') else plan['ports']) - 1
        lab.sh('H', f'sysctl -q -w net.ipv4.ip_local_port_range="40000 {last}"')
        udp = [lab.udp('P', socket.AF_INET, b) for b in (BACK, BACK_OTHER)]
        for s in udp:
            s.setsockopt(socket.SOL_SOCKET, 33, 16 << 20)       # SO_RCVBUFFORCE
        tcp = socket.create_server(BACK_TCP, backlog=256)
        self.start('backends', backends, udp, tcp, a.fault)
        for s in (*udp, tcp):
            s.close()

    def start(self, name, f, *args):
        mine, theirs = self.mp.Pipe()
        self.procs[name] = self.mp.Process(target=f, args=(theirs, *args), daemon=True), mine
        self.procs[name][0].start()

    def ask(self, name, what='report'):
        ctl = self.procs[name][1]
        if what:
            ctl.send(what)
        require(ctl.poll(5), f'{name} said nothing in 5 s')
        return ctl.recv()

    def zl4(self, limit):
        plan = self.plan
        text = f"""workers {plan['workers']}
affinity off
stats 127.0.0.1:{STATS}
tick 20ms
drain_timeout 1s
max_conns 16384
udp_reuse_after {plan.get('after', '1s')}
udp_reuse_dir {self.shm}
listen udp {LIMITED[0]}:{LIMITED[1]} {{
 idle_timeout {plan.get('idle', '500ms')}
{f' max_source_ports {limit}' if limit is not None else ''}
{f' net_new_flows {NET_RATE} net_new_flows_refuse {"off" if self.a.fault == "net_only_counts" else plan["net"]}' if 'net' in plan else ''}
 server {BACK[0]}:{BACK[1]}
}}
listen udp {OTHER[0]}:{OTHER[1]} {{
 idle_timeout {plan.get('idle', '500ms')}
 server {BACK_OTHER[0]}:{BACK_OTHER[1]}
}}
listen tcp {TCP[0]}:{TCP[1]} {{ server {BACK_TCP[0]}:{BACK_TCP[1]} }}
"""
        self.proxy = Proxy(self.lab, 'H', self.a.binary, self.a.scratch, text, self.uid, self.gid, STATS, plan['workers'])
        require(self.proxy.wait_ready(), 'zl4 serves: ' + self.proxy.log()[-1500:])
        return self.proxy

    def client(self, ip=P):
        """A client that zl4 has not seen: a port not used before."""
        self.port += 1
        return self.lab.udp('P', socket.AF_INET, (ip, self.port)), self.port

    def offer(self, clients, service=b'a', to=LIMITED, ip=P):
        """One datagram from each of `clients` new clients."""
        for _ in range(clients):
            s, n = self.client(ip)
            s.sendto(message(service, n), to)
            s.close()
            time.sleep(.0005)

    def scrape(self):
        self.lab.enter('H')
        with socket.create_connection(('127.0.0.1', STATS), 5) as c:
            c.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
            m = wv.samples(wv.document(c.makefile('rb').read()))
        got = {dict(lab)['reason']: int(v) for lab, v in wv.labelled(m, 'zl4_udp_flows_refused').items()}
        one = {k: int(wv.value(m, 'zl4_' + k)) for k in ('udp_sessions_active', 'udp_sessions_retiring', 'udp_sessions_opened', 'udp_ports_resting', 'io_errors')}
        ports = [{dict(lab)['listener']: int(v) for lab, v in wv.labelled(m, name).items()} for name in ('zl4_udp_source_ports', 'zl4_udp_source_ports_max')]
        over = {dict(lab)['listener']: int(v) for lab, v in wv.labelled(m, 'zl4_udp_net_new_flows_over').items()}
        return dict(one, refused={k: v for k, v in got.items() if v}, gauge=ports[0].get(LABEL), gauges=ports, net_over=over.get(LABEL))

    def outside(self):
        self.lab.enter('H')
        return sockets_to(BACK)

    def at_rest(self, sessions=0):
        """(gauge, sockets) read while neither changed, or None."""
        before = self.outside()
        m = self.scrape()
        return (m['gauge'], len(before)) if before == self.outside() and m['udp_sessions_active'] == sessions and not m['udp_sessions_retiring'] else None

    def until(self, what, limit, cond):
        end = now() + limit
        while not (got := cond()):
            require(now() < end, f'{what} within {limit} s')
            time.sleep(.01)
        return got

    def all_back(self, limit):
        """Whether the listener has no port left, by either count, within `limit` seconds."""
        end = now() + limit
        while self.outside() or self.scrape()['gauge']:
            if now() > end:
                return False
            time.sleep(.01)
        return True

    def settled(self):
        """The state once every datagram offered has been dealt with."""
        def same():
            a = self.scrape()
            time.sleep(.05)
            return a if a == self.scrape() else None
        return self.until('zl4 is done with what it was offered', 3, same)

    def arrived(self):
        return self.ask('backends')

    def udp_drops(self):
        """Datagrams the kernel dropped at a socket of zl4's."""
        self.lab.enter('H')
        head, line = (ln.split() for ln in Path('/proc/thread-self/net/snmp').read_text().splitlines() if ln.startswith('Udp:'))
        return int(line[head.index('RcvbufErrors')])

    def end(self):
        for p, _ in self.procs.values():
            p.kill()
            p.join()
        if getattr(self, 'proxy', None) and self.proxy.p.poll() is None:
            self.proxy.p.kill()
            self.proxy.p.wait()


LABEL = f'udp/{LIMITED[0]}:{LIMITED[1]}'


# ---------------------------------------------------------------------------
# the rows
# ---------------------------------------------------------------------------

class Exchanges:
    """New clients beside the flood, and the established flows: who asked, when,
    and what came back."""

    def __init__(self, b):
        self.b, self.poll, self.open = b, select.epoll(), {}       # descriptor -> [socket, kind, client, {asked: when}]
        self.asked, self.waits, self.wrong = {}, {}, []

    def ask(self, s, kind, n, m, events):
        if s.fileno() not in self.open:
            self.poll.register(s.fileno(), events)
            self.open[s.fileno()] = s, kind, n, {}
        self.open[s.fileno()][3][m] = now()
        self.asked[kind] = self.asked.get(kind, 0) + 1

    def udp(self, kind, s, n, to, nth=0):
        m = message(kind[:1].encode(), n, nth)
        self.ask(s, kind, n, m, select.EPOLLIN)
        s.sendto(m, to)

    def tcp(self, n):
        self.b.lab.enter('P')
        s = socket.socket()
        s.setblocking(False)
        s.connect_ex(TCP)
        self.ask(s, 'tcp', n, message(b't', n), select.EPOLLOUT)

    def read(self, wait):
        for fd, ev in self.poll.poll(wait):
            s, kind, n, asked = self.open[fd]
            if kind == 'tcp' and ev == select.EPOLLOUT:
                s.sendall(*asked)
                self.poll.modify(fd, select.EPOLLIN)
                continue
            try:
                got, src = s.recvfrom(4096)
            except OSError as e:
                got, src = repr(e).encode(), None
            right = got in asked
            t = asked.pop(got if right else next(iter(asked), None), now())     # a wrong one is taken for the oldest
            if not right or kind != 'tcp' and src != (OTHER if kind == 'other' else LIMITED):
                self.wrong.append((kind, n, str(src), got[:40].hex()))
            self.waits.setdefault(kind, []).append(now() - t)
            if kind != 'established':
                self.poll.unregister(fd)
                del self.open[fd]
                s.close()

    def said(self, kind):
        w = sorted(self.waits.get(kind, []))
        return dict(asked=self.asked.get(kind, 0), answered=len(w), median_ms=round(w[len(w) // 2] * 1e3, 2) if w else None,
                    slowest_ms=round(w[-1] * 1e3, 2) if w else None)


def flood(b, row, check, pre, fault):
    limit = b.plan['limit']
    b.zl4(None if limit is None else limit + (fault == 'one_more'))
    e = Exchanges(b)
    kept = [b.client() for _ in range(ESTABLISHED)]
    if fault == 'no_route':
        kept[0] = b.lab.udp('P', socket.AF_INET, ('10.62.0.3', 9999)), 9999
    for s, n in kept:
        e.udp('established', s, n, LIMITED)
    end = now() + 2
    while len(e.waits.get('established', [])) < ESTABLISHED and now() < end:
        e.read(.01)
    require(len(e.waits.get('established', [])) == ESTABLISHED, 'the established flows open')
    homes = {n: port for _, n, port in b.arrived()}
    b.start('watcher', watcher, b.lab.fds['H'])
    b.ask('watcher', None)
    t0, gauges, sent, last_look, slip = now(), [], 0, 0, 0
    due = dict(other=[.010, 0], tcp=[.020, 0], established=[.050 / ESTABLISHED, 0])      # one every so long, and how many were
    while (t := now() - t0) < FLOOD_S:
        while sent < t * FLOOD and fault != 'no_flood':
            s, n = b.client()
            s.sendto(message(b'f', n), LIMITED)
            s.close()
            sent += 1
        for kind, x in due.items():
            while x[1] * x[0] <= t:
                slip = max(slip, t - x[1] * x[0])
                if kind == 'other':
                    s, n = b.client()
                    e.udp('other', s, n, OTHER)
                elif kind == 'tcp':
                    e.tcp(x[1])
                else:
                    s, n = kept[x[1] % ESTABLISHED]
                    e.udp('established', s, n, LIMITED, 1 + x[1])
                x[1] += 1
        if t - last_look >= .1:
            last_look = t
            gauges.append(b.scrape()['gauge'])
            if fault == 'no_route' and len(gauges) in (10, 11):
                b.lab.sh('H', f'ip route {"add" if len(gauges) == 10 else "del"} unreachable 10.62.0.3', check=False)
        e.read(.0005)
    end = now() + ON_TIME + .1
    while now() < end:
        e.read(.01)
    # Nothing is asked any more. The flows end, their ports rest, and then go.
    keep = b.lab.udp('H', socket.AF_INET, (H, 0)) if fault == 'stranger' else None
    if keep:
        keep.connect(BACK)
    if limit is not None:
        rest = b.until('every flow has ended and its port rests', 3, lambda: (r := b.at_rest()) and r[1] > 0 and r)
        if keep:
            keep.close()
        row['at_rest'] = dict(gauge=rest[0], sockets=rest[1])
        check('gauge_is_the_count_at_rest', rest[0] == rest[1])
    late, n = b.client()
    end = now() + 3
    while (last := (len(b.outside()), b.scrape()['udp_ports_resting'], b.scrape()['gauge'] or 0)) != (0, 0, 0) and now() < end:
        if fault == 'linger':
            late.sendto(message(b'l', n), LIMITED)
        time.sleep(.02)
    row['most_at_once'], row['looks'] = b.ask('watcher', 'stop')
    seen, m, drops = b.arrived(), b.scrape(), b.udp_drops()
    if fault == 'killed':
        b.proxy.p.kill()
    row['exit'] = b.proxy.stop()
    row['beside'] = {k: e.said(k) for k in due}
    row['refused'], row['flood'], row['slip_ms'] = m['refused'], dict(sent=sent, served=sum(s == 'f' for s, _, _ in seen), drops=drops), round(slip * 1e3, 1)
    row['gauge_most'], row['wrong'] = max([g for g in gauges if g is not None], default=None), e.wrong[:5]
    check('answers_whole_and_to_whom_they_belong', not e.wrong)
    check('established_flows_keep_exchanging', row['beside']['established']['answered'] == row['beside']['established']['asked'] and
          all(homes[n] == port for s, n, port in seen if s == 'e'))
    check('established_flows_on_time', row['beside']['established']['slowest_ms'] <= ON_TIME * 1e3)
    check('tcp_listener_serves_new_clients', row['beside']['tcp']['answered'] == row['beside']['tcp']['asked'])
    check('tcp_listener_on_time', row['beside']['tcp']['slowest_ms'] <= ON_TIME * 1e3)
    check('every_port_comes_back', last == (0, 0, 0))
    check('io_errors_0', m['io_errors'] == 0)
    check('exit_0', row['exit'] == 0)
    other = row['beside']['other']
    pre['flooded'] = sent >= .9 * FLOOD * FLOOD_S
    if limit is None:
        check('without_the_limit_the_other_is_starved', other['answered'] < .5 * other['asked'])
        return
    pre['limit_reached'] = row['most_at_once'] >= limit
    check('never_more_ports_than_the_limit', row['most_at_once'] <= limit)
    check('gauge_never_above_the_limit', row['gauge_most'] <= limit)
    check('gauges_say_the_limit', m['gauges'][1] == {LABEL: limit} and set(m['gauges'][0]) == {LABEL})
    check('other_udp_listener_serves_new_clients', other['answered'] == other['asked'])
    check('other_udp_listener_on_time', other['slowest_ms'] <= ON_TIME * 1e3)
    refused = m['refused'].get('source_port_limit', 0) + (fault == 'uncounted')
    check('every_new_flow_served_or_refused_for_the_limit', set(m['refused']) <= {'source_port_limit'} and
          sent == row['flood']['served'] + refused + drops)


def let_in(b, clients):
    """(served, refused by reason) of so many new clients."""
    served, before = len(b.arrived()), b.scrape()['refused']
    b.offer(clients)
    m = b.settled()
    return len(b.arrived()) - served, {k: v - before.get(k, 0) for k, v in m['refused'].items() if v != before.get(k, 0)}


def cycles(b, row, check, pre, fault):
    limit, got = b.plan['limit'], []
    b.zl4(limit - (fault == 'one_less'))
    b.start('watcher', watcher, b.lab.fds['H'])
    b.ask('watcher', None)
    for _ in range(4):
        x = dict(let_in=let_in(b, 3 * limit))
        rest = b.until('every flow has ended and its port rests', 2, lambda: (r := b.at_rest()) and r[1] > 0 and r)
        if fault == 'rested':
            time.sleep(2)
        held = b.outside()
        x['while_they_rest'] = let_in(b, limit)
        # Asked while the same ports rested, or it was no question.
        pre['asked_while_the_ports_rested'] = pre.get('asked_while_the_ports_rested', True) and len(held) > 0 and held <= b.outside()
        x.update(gauge=rest[0], sockets=rest[1])
        x['all_back'] = b.all_back(4)
        got.append(x)
    row['cycles'], (row['most_at_once'], row['looks']) = got, b.ask('watcher', 'stop')
    row['exit'] = b.proxy.stop()
    check('the_limit_is_let_in_each_time', [x['let_in'] for x in got] == [(limit, dict(source_port_limit=2 * limit))] * 4)
    check('resting_ports_count', all((x['gauge'], x['sockets']) == (limit, limit) for x in got))
    check('every_port_comes_back', all(x['all_back'] for x in got))
    check('refused_while_they_rest', all(x['while_they_rest'] == (0, dict(source_port_limit=limit)) for x in got))
    check('never_more_ports_than_the_limit', row['most_at_once'] <= limit)
    check('exit_0', row['exit'] == 0)


def refused_connect(b, row, check, pre, fault):
    limit = b.plan['limit']
    b.zl4(limit)
    b.lab.sh('H', f'ip route add unreachable {BACK[0]}/32')
    refused = row['refused'] = {}
    refused['route'] = let_in(b, 3 * limit)
    b.lab.sh('H', f'ip route del unreachable {BACK[0]}/32')
    held = [b.at_rest()]
    fds = {int(x) for x in os.listdir(f'/proc/{b.proxy.p.pid}/fd')}
    was = resource.prlimit(b.proxy.p.pid, resource.RLIMIT_NOFILE)
    lowest = next(n for n in range(max(fds) + 2) if n not in fds)
    before = b.scrape()['refused']      # not while it lacks a descriptor for the scrape
    served = len(b.arrived())
    resource.prlimit(b.proxy.p.pid, resource.RLIMIT_NOFILE, (lowest, was[1]))
    b.offer(3 * limit)
    time.sleep(.3)
    resource.prlimit(b.proxy.p.pid, resource.RLIMIT_NOFILE, was)
    after = b.settled()['refused']
    refused['descriptor'] = len(b.arrived()) - served, {k: v - before.get(k, 0) for k, v in after.items() if v != before.get(k, 0)}
    held.append(b.at_rest())
    if fault == 'leak':         # as if one had kept its port
        s, n = b.client()
        s.sendto(message(b'a', n), LIMITED)
        b.settled()
        held.append(b.at_rest(1))
    if fault == 'other_reason':
        refused['route'] = refused['route'][0], dict(source_port_limit=3 * limit)
    row['held'] = held
    row['let_in'] = let_in(b, 3 * limit)
    row['at_the_limit'] = b.at_rest(limit)
    row['exit'] = b.proxy.stop()
    check('refused_for_their_own_reasons', refused == dict(route=(0, dict(connect=3 * limit)), descriptor=(0, dict(descriptors=3 * limit))))
    check('nothing_held_after_the_refusals', held == [(0, 0)] * 2)
    check('the_limit_is_let_in_after_them', row['let_in'] == (limit, dict(source_port_limit=2 * limit)))
    check('gauge_is_the_count_at_the_limit', row['at_the_limit'] == (limit, limit))
    check('exit_0', row['exit'] == 0)


def earlier_run(b, row, check, pre, fault):
    limit, ports = b.plan['limit'], b.plan['ports']
    b.zl4(None)
    row['earlier'] = let_in(b, ports)
    require(row['earlier'][0] == ports, f'the earlier run uses every port: {row["earlier"]}')
    require(b.proxy.stop() == 0, 'the earlier run ends')
    if fault == 'none_too_young':
        time.sleep(3)
    began = now()
    b.zl4(limit - (fault == 'fewer'))
    b.start('watcher', watcher, b.lab.fds['H'])
    b.ask('watcher', None)
    row['at_first'] = let_in(b, 3 * limit)
    row['too_young'] = b.until('no flow is open or ending', 2, lambda: b.at_rest(row['at_first'][0]))
    row['asked_after_s'] = round(now() - began, 2)
    pre['asked_while_they_were_too_young'] = row['asked_after_s'] < 2
    row['all_back'] = fault == 'none_too_young' or b.all_back(6)
    row['let_in'] = let_in(b, 3 * limit) if fault != 'none_too_young' else row['at_first']
    row['most_at_once'], row['looks'] = b.ask('watcher', 'stop')
    row['exit'] = b.proxy.stop()
    check('too_young_ports_count', row['too_young'] == (limit, limit) and row['at_first'][0] == 0)
    check('refused_while_they_rest', row['at_first'] == (0, dict(source_port_limit=3 * limit)))
    check('every_port_comes_back', row['all_back'])
    check('the_limit_is_let_in_once_they_have_rested', row['let_in'] == (limit, dict(source_port_limit=2 * limit)))
    check('never_more_ports_than_the_limit', row['most_at_once'] <= limit)
    check('exit_0', row['exit'] == 0)


def net(b, row, check, pre, fault):
    b.zl4(None)
    # Its first flow, which stays open.
    old, n = b.client(FLOODING)
    old.settimeout(1)
    old.sendto(message(b'e', n), LIMITED)
    pre['its_first_flow_is_served'] = old.recvfrom(4096) == (message(b'e', n), LIMITED)
    began, before = now(), len(b.arrived())
    # From two addresses of the /24: it is the network that has the rate.
    for ip in (FLOODING, FLOODING_TOO):
        b.offer(NET_FLOOD // 2, ip=ip)
    m = b.settled()
    took = now() - began
    flooded = len(b.arrived()) - before
    b.offer(NET_QUIET, ip=FLOODING if fault == 'net_the_same' else QUIET)
    after = b.settled()
    quiet = len(b.arrived()) - before - flooded
    old.sendto(message(b'e', n, 1), LIMITED)
    try:
        goes_on = old.recvfrom(4096) == (message(b'e', n, 1), LIMITED)
    except TimeoutError:
        goes_on = False
    row['beside'] = dict(flooding=flooded, quiet=quiet, over=m['net_over'], seconds=round(took, 2))
    row['refused'] = m['refused']
    refused = m['refused'].get('net_limit', 0) + (fault == 'net_uncounted')
    row['exit'] = b.proxy.stop()
    if b.plan['net'] == 'on':
        pre['the_ports_were_enough'] = set(m['refused']) <= {'net_limit'} or fault == 'net_only_counts'
        # What the first flow took, and what came while the flood went on.
        check('its_burst_and_its_rate_get_in', NET_BURST - 1 <= flooded <= NET_BURST + NET_RATE * took + b.plan['workers'])
        check('the_others_are_refused_for_their_network', m['refused'].keys() == {'net_limit'} and refused == NET_FLOOD - flooded == m['net_over'])
        check('another_network_gets_in', quiet == NET_QUIET and after['refused'] == m['refused'])
    else:
        check('counted_beyond_the_rate', NET_FLOOD - NET_BURST - NET_RATE * took - b.plan['workers'] <= m['net_over'] <= NET_FLOOD - NET_BURST + 1)
        check('none_refused_for_its_network', 'net_limit' not in after['refused'])
        check('only_counted_it_starves_another_network', flooded >= b.plan['ports'] - 1 and quiet == 0)
    check('its_open_flow_goes_on', goes_on)
    check('io_errors_0', after['io_errors'] == 0)
    check('exit_0', row['exit'] == 0)


def refused_config(b, row, check, pre, fault):
    udp, tcp = f'listen udp {H}:27401 {{{{ {{}} server {P}:9001 }}}}\n', f'listen tcp {H}:27403 {{{{ {{}} server {P}:9003 }}}}\n'
    limit = 'max_source_ports 0' if fault != 'valid' else 'max_source_ports 5'
    configs = dict(zero=udp.format(limit) + tcp.format(''),
                   tcp=udp.format('') + tcp.format('max_source_ports 5' if fault != 'valid' else ''),
                   control=udp.format('max_source_ports 1') + tcp.format(''))
    row['starts'] = {}
    b.lab.enter('H')
    for name, text in configs.items():
        d = Path(tempfile.mkdtemp(prefix='config-', dir=b.shm))
        os.chown(d, b.uid, b.gid)
        (d / 'c').write_text(f'workers 1\naffinity off\nudp_reuse_dir {b.shm}\n' + text)
        with (d / 'log').open('w') as log:
            p = sp.Popen(['strace', '-f', '-qq', '-e', 'trace=bind', '-o', d / 'binds', b.a.binary, '-c', d / 'c'], stdout=log, stderr=log,
                         user=b.uid, group=b.gid, extra_groups=[], start_new_session=True)
        end = now() + 10
        while p.poll() is None and '1/1 workers running' not in (d / 'log').read_text() and now() < end:
            time.sleep(.01)
        rc = p.poll()
        if rc is None:
            os.killpg(p.pid, 15)
            p.wait(5)
        said = [ln for ln in (d / 'log').read_text().splitlines() if 'max_source_ports' in ln and 'error' in ln]
        row['starts'][name] = dict(exit=rc, binds=len(re.findall(r'\bbind\(.*sin_port', (d / 'binds').read_text())), says=said[:2])
    bad = [row['starts'][n] for n in ('zero', 'tcp')]
    pre['the_control_serves'] = row['starts']['control']['exit'] is None and row['starts']['control']['binds'] >= 2
    check('exit_2', all(x['exit'] == 2 for x in bad))
    check('says_why', all(len(x['says']) == 1 for x in bad))
    check('nothing_bound', not any(x['binds'] for x in bad))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('binary', type=Path)
    ap.add_argument('scratch', type=Path)
    ap.add_argument('--case', choices=CASES, required=True)
    ap.add_argument('--fault', choices=tuple(FAULTS))
    a = ap.parse_args()
    a.binary, a.scratch = a.binary.resolve(strict=True), a.scratch.resolve(strict=True)
    row = dict(case=a.case, fault=a.fault, kernel=os.uname().release, sha256=hashlib.sha256(a.binary.read_bytes()).hexdigest(),
               driver_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
               boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(), verdict='error', checks={}, preconditions={})
    lab, b, began = Lab(), None, now()
    # On tmpfs whatever /tmp is: where zl4 keeps its ports' last uses.
    shm = tempfile.mkdtemp(prefix='zl4-limit-', dir='/dev/shm')
    try:
        require(int(os.environ['SUDO_UID']) and os.readlink('/proc/self/ns/net') != os.readlink('/proc/1/ns/net'), 'an unprivileged user and a namespace of its own')
        require(a.fault is None or FAULTS[a.fault][0] == a.case, f'--fault {a.fault} is for another case')
        os.chown(shm, int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID']))
        b = Bench(lab, a, row, CASES[a.case], shm)
        {'flood': flood, 'net': net}.get(a.case.split('_')[0], globals().get(a.case))(b, row, row['checks'].__setitem__, row['preconditions'], a.fault)
        row['failed'] = sorted(k for k, v in row['checks'].items() if v is not True)
        lacks = sorted(k for k, v in row['preconditions'].items() if v is not True)
        if lacks:
            row['error'] = 'precondition: ' + ', '.join(lacks)
        else:
            row['verdict'] = 'fail' if row['failed'] or not row['checks'] else 'pass'
    except Precondition as e:
        row['error'] = f'precondition: {e}'
    except Exception:  # noqa: BLE001 - the row says why, and is not a pass
        row['error'] = traceback.format_exc()[-1500:]
    finally:
        if b:
            b.end()
        lab.close()
        shutil.rmtree(shm, ignore_errors=True)
    row['seconds'] = round(now() - began, 1)
    print(json.dumps(row, sort_keys=True, default=str), flush=True)
    return {'pass': 0, 'fail': 1, 'error': 2}[row['verdict']]


if __name__ == '__main__':
    if sys.argv[1:] == ['--list']:
        print('\n'.join(CASES))
        sys.exit(0)
    if sys.argv[1:] == ['--faults']:
        print(json.dumps(FAULTS))
        sys.exit(0)
    sys.exit(main())
