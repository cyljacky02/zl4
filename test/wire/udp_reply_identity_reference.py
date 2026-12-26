#!/usr/bin/env python3
"""A second, independent UDP relay for the gate's own controls (#186).

It reads the subset of zl4's configuration the gate writes, answers every
datagram from the address its client reached (IP_PKTINFO / IPV6_PKTINFO on
wildcard listeners), relays datagrams whole or not at all, and serves the
handful of zl4-style counters the gate reads. It is not zl4 and is not a
product: it shows that the gate can pass, and, with --plant, that each
defect the gate exists to catch makes it fail.

    udp_reply_identity_reference.py [--plant NAME] -c CONFIG | -V

Plants: truncate, wrong-source, wrong-recipient, duplicate, foreign,
drop-counted, prefix-request.
"""
import ipaddress
import re
import select
import signal
import socket
import struct
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

PLANTS = ('truncate', 'wrong-source', 'wrong-recipient', 'duplicate', 'foreign', 'drop-counted', 'prefix-request')
IP_PKTINFO = 8
IPV6_RECVPKTINFO = 49
IPV6_PKTINFO = 50
REQUEST_HEADROOM = 100  # declared, deliberately not zl4's, so the gate must read it

counters = dict(udp_oversized=0, udp_dropped=0, io_errors=0, sq_full=0, cq_overflow=0,
                bufs_held=0, udp_sessions_active=0, udp_packets_down=0, udp_packets_up=0)


def parse_addr(text):
    m = re.fullmatch(r'\[(.*)\]:(\d+)', text) or re.fullmatch(r'(.*):(\d+)', text)
    host, port = m.group(1), int(m.group(2))
    scope = 0
    if '%' in host:
        host, s = host.split('%')
        scope = int(s)
    ip = ipaddress.ip_address(host)
    return ip, port, scope


def parse(text):
    glob, listeners, cur = {}, [], None
    for raw in text.splitlines():
        line = raw.split('#')[0].strip()
        if not line:
            continue
        if line.startswith('listen '):
            _, proto, addr, _ = line.split()
            cur = dict(proto=proto, addr=addr, servers=[], opts={})
            continue
        if line == '}':
            listeners.append(cur)
            cur = None
            continue
        key, _, val = line.partition(' ')
        if cur is None:
            glob[key] = val.strip()
        elif key == 'server':
            cur['servers'].append(val.split()[0])
        else:
            cur['opts'][key] = val.strip()
    return glob, listeners


class Relay:
    def __init__(self, cfg_text, plant):
        self.plant = plant
        glob, ls = parse(cfg_text)
        size = glob.get('buffer_size', '32k').lower()
        self.bs = int(size[:-1]) * 1024 if size.endswith('k') else int(size)
        self.up_limit = self.bs - REQUEST_HEADROOM
        self.workers = int(glob.get('workers', '1'))
        self.stats = glob.get('stats')
        self.listeners = []
        self.sessions = {}
        self.by_upstream = {}
        self.replies = 0
        self.last_client = None
        for l in ls:
            if l['proto'] != 'udp':
                continue
            if 'proxy_protocol' in l['opts']:
                print('proxy_protocol is not supported on a UDP listener', flush=True)
                sys.exit(2)
            ip, port, scope = parse_addr(l['addr'])
            wildcard = ip.is_unspecified or (ip.version == 6 and ip.ipv4_mapped is not None
                                              and ip.ipv4_mapped.is_unspecified)
            fam = socket.AF_INET if ip.version == 4 else socket.AF_INET6
            s = socket.socket(fam, socket.SOCK_DGRAM)
            if fam == socket.AF_INET6:
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            if wildcard:
                if fam == socket.AF_INET:
                    s.setsockopt(socket.SOL_IP, IP_PKTINFO, 1)
                else:
                    s.setsockopt(socket.IPPROTO_IPV6, IPV6_RECVPKTINFO, 1)
                    # IPv6 refuses a source address no interface carries
                    # (an AnyIP prefix) unless the socket may bind it.
                    s.setsockopt(socket.SOL_IP, 15, 1)  # IP_FREEBIND
            s.bind((str(ip), port) if fam == socket.AF_INET else (str(ip), port, 0, scope))
            s.setblocking(False)
            sip, sport, _ = parse_addr(l['servers'][0])
            self.listeners.append(dict(sock=s, wildcard=wildcard, fam=fam, server=(sip, sport), name=l['addr']))
            print('listen udp %s' % l['addr'], flush=True)
            print('    datagrams are relayed whole up to %d bytes from clients and %d from servers'
                  % (self.up_limit, self.bs), flush=True)

    def reached(self, lst, anc):
        """The local address a datagram was sent to, from its control data."""
        for level, typ, data in anc:
            if level == socket.SOL_IP and typ == IP_PKTINFO:
                ifindex, spec, addr = struct.unpack('=i4s4s', data[:12])
                return (socket.inet_ntop(socket.AF_INET, addr), ifindex, 4)
            if level == socket.IPPROTO_IPV6 and typ == IPV6_PKTINFO:
                addr, ifindex = struct.unpack('=16sI', data[:20])
                return (socket.inet_ntop(socket.AF_INET6, addr), ifindex, 6)
        return None

    def session(self, li, client, local):
        key = (li, client[:2] + (client[3] if len(client) > 3 else 0,), local)
        s = self.sessions.get(key)
        if s is None:
            lst = self.listeners[li]
            sip, sport = lst['server']
            u = socket.socket(socket.AF_INET if sip.version == 4 else socket.AF_INET6, socket.SOCK_DGRAM)
            u.connect((str(sip), sport))
            u.setblocking(False)
            s = dict(up=u, client=client, local=local, li=li)
            self.sessions[key] = s
            self.by_upstream[u] = s
            counters['udp_sessions_active'] = len(self.sessions)
        return s

    def on_listener(self, li):
        lst = self.listeners[li]
        sock = lst['sock']
        while True:
            try:
                data, anc, flags, client = sock.recvmsg(65536, 256)
            except BlockingIOError:
                return
            local = self.reached(lst, anc) if lst['wildcard'] else None
            if len(data) > self.up_limit or flags & socket.MSG_TRUNC:
                if self.plant == 'prefix-request':
                    data = data[:self.up_limit]
                else:
                    counters['udp_oversized'] += 1
                    counters['udp_dropped'] += 1
                    continue
            s = self.session(li, client, local)
            s['up'].send(data)
            counters['udp_packets_up'] += 1

    def on_upstream(self, u):
        s = self.by_upstream[u]
        while True:
            try:
                data, _, flags, _ = u.recvmsg(self.bs + 1)
            except BlockingIOError:
                return
            except ConnectionRefusedError:
                continue
            if len(data) > self.bs or flags & socket.MSG_TRUNC:
                counters['udp_oversized'] += 1
                counters['udp_dropped'] += 1
                continue
            counters['udp_packets_down'] += 1
            self.reply(s, data)

    def reply(self, s, data):
        self.replies += 1
        n = self.replies
        p = self.plant
        if p == 'drop-counted' and n % 10 == 0:
            counters['udp_dropped'] += 1
            return
        if p == 'truncate' and len(data) > 1000:
            data = data[:-1]
        client = s['client']
        # The previous client of the same listener, so the address fits the socket.
        last = self.last_client.get(s['li']) if self.last_client else None
        if p == 'wrong-recipient' and n % 10 == 0 and last and last != client:
            client = last
        else:
            self.last_client = self.last_client or {}
            self.last_client[s['li']] = client
        self.send(s, data, client)
        if p == 'duplicate' and n % 10 == 0:
            self.send(s, data, client)
        if p == 'foreign' and n % 10 == 0:
            self.send(s, b'not a reply anyone asked for', client)

    def send(self, s, data, client):
        lst = self.listeners[s['li']]
        sock = lst['sock']
        local = s['local']
        if local is None or self.plant == 'wrong-source':
            try:
                sock.sendto(data, client)
            except OSError:
                counters['io_errors'] += 1
            return
        addr, ifindex, ver = local
        ip = ipaddress.ip_address(addr)
        # Name the interface only where the address needs it: an asymmetric
        # return route must stay free to leave by another interface.
        oif = ifindex if ip.is_link_local else 0
        if lst['fam'] == socket.AF_INET:
            anc = [(socket.SOL_IP, IP_PKTINFO, struct.pack('=i4s4s', oif, ip.packed, b'\0' * 4))]
        else:
            anc = [(socket.IPPROTO_IPV6, IPV6_PKTINFO, struct.pack('=16sI', ip.packed, oif))]
        try:
            sock.sendmsg([data], anc, 0, client)
        except OSError:
            counters['io_errors'] += 1

    def loop(self):
        index = {l['sock']: i for i, l in enumerate(self.listeners)}
        while True:
            ready = select.select(list(index) + list(self.by_upstream), [], [], 1.0)[0]
            for r in ready:
                if r in index:
                    self.on_listener(index[r])
                else:
                    self.on_upstream(r)


class Metrics(BaseHTTPRequestHandler):
    def do_GET(self):
        body = ''.join('zl4_%s %d\n' % kv for kv in counters.items()).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def main(argv):
    plant = 'clean'
    if argv[:1] == ['--plant']:
        plant = argv[1]
        assert plant in PLANTS, plant
        argv = argv[2:]
    if argv[:1] == ['-V']:
        print('reference-relay (%s)' % plant)
        return 0
    assert argv[:1] == ['-c'], 'usage: udp_reply_identity_reference.py [--plant NAME] -c CONFIG | -V'
    relay = Relay(open(argv[1]).read(), plant)
    if relay.stats:
        host, port = relay.stats.rsplit(':', 1)
        srv = HTTPServer((host, int(port)), Metrics)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    # Only now may the gate scrape it or stop it.
    print('reference relay, plant=%s' % plant, flush=True)
    print('%d/%d workers running' % (relay.workers, relay.workers), flush=True)
    relay.loop()


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
