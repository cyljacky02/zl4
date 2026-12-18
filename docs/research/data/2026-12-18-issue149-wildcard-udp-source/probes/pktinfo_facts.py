#!/usr/bin/env python3
"""What the kernel tells a wildcard UDP socket about where a datagram was sent,
and what each way of answering then does. No zl4 here: plain sockets, so the
facts stand apart from the proxy.

  sudo python3 pktinfo_facts.py

Part 1 prints the control messages a wildcard socket receives for each kind
of destination. Part 2 answers each request under several policies and
prints the source address the client saw. Part 3 removes an address and
answers from it.
"""
import errno, os, socket, struct, sys
import netlab
from netlab import NS

IP_PKTINFO, IPV6_RECVPKTINFO, IPV6_PKTINFO, IPV6_V6ONLY, IP_FREEBIND = 8, 49, 50, 26, 15
SOL_IP, SOL_IPV6 = 0, 41
MSG_CTRUNC = 8
PORT = 24861
MC4, MC6 = "239.1.2.3", "ff02::1234"


def dec(level, typ, data):
    want = {(SOL_IP, IP_PKTINFO): 12, (SOL_IPV6, IPV6_PKTINFO): 20}.get((level, typ))
    if want and len(data) < want:
        return "%s cut to %d of %d bytes" % ("IP_PKTINFO" if level == SOL_IP else "IPV6_PKTINFO", len(data), want)
    if level == SOL_IP and typ == IP_PKTINFO:
        ifi, spec, addr = struct.unpack("=I4s4s", data[:12])
        return "IP_PKTINFO(if=%s spec_dst=%s addr=%s)" % (netlab.ifname("H", ifi), socket.inet_ntoa(spec), socket.inet_ntoa(addr))
    if level == SOL_IPV6 and typ == IPV6_PKTINFO:
        addr, ifi = struct.unpack("=16sI", data[:20])
        return "IPV6_PKTINFO(addr=%s if=%s)" % (socket.inet_ntop(socket.AF_INET6, addr), netlab.ifname("H", ifi))
    return "cmsg(level=%d type=%d len=%d)" % (level, typ, len(data))


def servers():
    """Three wildcard sockets in H: IPv4; IPv6 taking IPv4 with IPV6_RECVPKTINFO;
    the same with IP_PKTINFO as well."""
    ha = netlab.ifindex("H", "ha")
    s4 = netlab.sock("H", socket.AF_INET, ("0.0.0.0", PORT), sockopts={(SOL_IP, IP_PKTINFO): 1})
    s4.setsockopt(SOL_IP, socket.IP_ADD_MEMBERSHIP, struct.pack("=4s4sI", socket.inet_aton(MC4), socket.inet_aton("0.0.0.0"), ha))
    s6 = netlab.sock("H", socket.AF_INET6, ("::", PORT + 1), sockopts={(SOL_IPV6, IPV6_V6ONLY): 0, (SOL_IPV6, IPV6_RECVPKTINFO): 1})
    s6b = netlab.sock("H", socket.AF_INET6, ("::", PORT + 2), sockopts={(SOL_IPV6, IPV6_V6ONLY): 0, (SOL_IPV6, IPV6_RECVPKTINFO): 1, (SOL_IP, IP_PKTINFO): 1})
    s6f = netlab.sock("H", socket.AF_INET6, ("::", PORT + 3), sockopts={(SOL_IPV6, IPV6_V6ONLY): 0, (SOL_IPV6, IPV6_RECVPKTINFO): 1, (SOL_IP, IP_FREEBIND): 1})
    for s in (s6, s6b, s6f):
        s.setsockopt(SOL_IPV6, socket.IPV6_JOIN_GROUP, socket.inet_pton(socket.AF_INET6, MC6) + struct.pack("=I", ha))
    for s in (s4, s6, s6b, s6f):
        s.settimeout(1.0)
    return {"v4 socket": s4, "v6 socket, RECVPKTINFO": s6, "v6 socket, RECVPKTINFO+IP_PKTINFO": s6b, "v6 socket, RECVPKTINFO+IP_FREEBIND": s6f}


def client(kind):
    """A client socket for destination kind `kind`, and how to address `dst`."""
    ra = netlab.ifindex("R", "ra")
    if kind == "remote4":
        return netlab.sock("C", socket.AF_INET), lambda d, p: (d, p)
    if kind == "remote6":
        return netlab.sock("C", socket.AF_INET6), lambda d, p: (d, p)
    if kind == "onlink4":
        c = netlab.sock("R", socket.AF_INET, sockopts={(socket.SOL_SOCKET, socket.SO_BROADCAST): 1, (socket.SOL_SOCKET, socket.SO_BINDTODEVICE): b"ra\0"})
        c.setsockopt(SOL_IP, socket.IP_MULTICAST_IF, socket.inet_aton("10.9.0.254"))
        return c, lambda d, p: (d, p)
    if kind == "onlink6":
        c = netlab.sock("R", socket.AF_INET6)
        return c, lambda d, p: (d, p, 0, ra)
    if kind == "onlink6g":
        c = netlab.sock("R", socket.AF_INET6, ("fd00:9::254", 0))
        return c, lambda d, p: (d, p, 0, ra)
    raise ValueError(kind)


CASES4 = [
    ("unicast, primary", "remote4", "10.9.0.1"),
    ("unicast, secondary (VIP)", "remote4", "10.9.0.100"),
    ("unicast, arrives on net B, route back on net A", "remote4", "10.8.0.1"),
    ("unicast, AnyIP prefix", "remote4", "10.99.0.7"),
    ("limited broadcast", "onlink4", "255.255.255.255"),
    ("subnet broadcast", "onlink4", "10.9.0.255"),
    ("multicast", "onlink4", MC4),
    # Every IPv4 host is in this group: nothing has to join it.
    ("multicast, all hosts", "onlink4", "224.0.0.1"),
]
CASES6 = [
    ("unicast, first address", "remote6", "fd00:9::1"),
    ("unicast, second address", "remote6", "fd00:9::100"),
    ("unicast, arrives on net B, route back on net A", "remote6", "fd00:8::1"),
    ("unicast, AnyIP prefix", "remote6", "fd00:99::7"),
    ("link-local", "onlink6", None),
    ("link-local, from a client with a global source", "onlink6g", None),
    ("multicast", "onlink6", MC6),
    # Every IPv6 node is in this one.
    ("multicast, all nodes", "onlink6", "ff02::1"),
]


def request(srv, kind, dst, port, anc=128):
    """Send one request; return (client socket, peer as the server saw it, cmsgs, flags)."""
    c, to = client(kind)
    c.settimeout(0.4)
    c.sendto(b"ping", to(dst, port))
    try:
        data, ancdata, flags, peer = srv.recvmsg(64, anc)
    except socket.timeout:
        c.close()
        return None, None, None, None
    return c, peer, ancdata, flags


def seen(c):
    try:
        data, src = c.recvfrom(64)
        return src[0] + ("%%%s" % netlab.ifname("R", src[3]) if len(src) == 4 and src[3] else "")
    except socket.timeout:
        return "LOST"
    finally:
        c.close()


def part1(srvs):
    print("## Part 1: what a wildcard socket learns about each datagram\n")
    ll = netlab.linklocal("H", "ha")
    for sname, port, cases in (("v4 socket", PORT, CASES4),
                               ("v6 socket, RECVPKTINFO", PORT + 1, CASES4 + CASES6),
                               ("v6 socket, RECVPKTINFO+IP_PKTINFO", PORT + 2, CASES4 + CASES6)):
        print("### %s\n" % sname)
        print("| Sent to | Client as seen | Control messages, in order |")
        print("|---|---|---|")
        for label, kind, dst in cases:
            dst = dst or ll
            c, peer, anc, flags = request(srvs[sname], kind, dst, port)
            if c is None:
                print("| %s `%s` | not delivered | |" % (label, dst))
                continue
            c.close()
            who = peer[0] + ("%%%s" % netlab.ifname("H", peer[3]) if len(peer) == 4 and peer[3] else "")
            print("| %s `%s` | %s | %s%s |" % (label, dst, who, "; ".join(dec(*a) for a in anc), " **MSG_CTRUNC**" if flags & MSG_CTRUNC else ""))
        print()
    print("### Control space: does one message fit a buffer of exactly its length?\n")
    print("| Socket | Datagram | Control buffer | Got |")
    print("|---|---|---|---|")
    for sname, port, kind, dst, sizes in (("v4 socket", PORT, "remote4", "10.9.0.100", (28, 32)),
                                          ("v6 socket, RECVPKTINFO", PORT + 1, "remote6", "fd00:9::100", (36, 40)),
                                          ("v6 socket, RECVPKTINFO", PORT + 1, "remote4", "10.9.0.100", (36, 40)),
                                          ("v6 socket, RECVPKTINFO+IP_PKTINFO", PORT + 2, "remote4", "10.9.0.100", (36, 40, 64, 68, 72))):
        for anc in sizes:
            c, peer, ancdata, flags = request(srvs[sname], kind, dst, port, anc)
            c.close()
            print("| %s | to `%s` | %d bytes | %s%s |" % (sname, dst, anc, "; ".join(dec(*a) for a in ancdata) or "nothing", " **MSG_CTRUNC**" if flags & MSG_CTRUNC else ""))
    print()


def answer(srv, peer, anc):
    try:
        srv.sendmsg([b"pong"], anc, 0, peer)
        return None
    except OSError as e:
        return errno.errorcode.get(e.errno, str(e.errno))


def policies4(anc):
    """Ways an IPv4 socket can answer, from the IP_PKTINFO it received."""
    ifi, spec, addr = struct.unpack("=I4s4s", [d for (l, t, d) in anc if (l, t) == (SOL_IP, IP_PKTINFO)][0][:12])
    z = b"\0" * 4
    return [
        ("no control message (today)", []),
        ("source = spec_dst, ifindex 0", [(SOL_IP, IP_PKTINFO, struct.pack("=I4s4s", 0, spec, z))]),
        ("source = header destination, ifindex 0", [(SOL_IP, IP_PKTINFO, struct.pack("=I4s4s", 0, addr, z))]),
        ("source = spec_dst, arrival ifindex", [(SOL_IP, IP_PKTINFO, struct.pack("=I4s4s", ifi, spec, z))]),
    ]


def policies6(anc):
    """Ways an IPv6 socket can answer, from what it received."""
    addr, ifi = struct.unpack("=16sI", [d for (l, t, d) in anc if (l, t) == (SOL_IPV6, IPV6_PKTINFO)][0][:20])
    out = [
        ("no control message (today)", []),
        ("IPV6_PKTINFO source = destination, ifindex 0", [(SOL_IPV6, IPV6_PKTINFO, struct.pack("=16sI", addr, 0))]),
        ("IPV6_PKTINFO source = destination, arrival ifindex", [(SOL_IPV6, IPV6_PKTINFO, struct.pack("=16sI", addr, ifi))]),
    ]
    v4 = [d for (l, t, d) in anc if (l, t) == (SOL_IP, IP_PKTINFO)]
    if v4:
        _, spec, _ = struct.unpack("=I4s4s", v4[0][:12])
        out.append(("IP_PKTINFO source = spec_dst, ifindex 0", [(SOL_IP, IP_PKTINFO, struct.pack("=I4s4s", 0, spec, b"\0" * 4))]))
        out.append(("IPV6_PKTINFO source = mapped spec_dst, ifindex 0", [(SOL_IPV6, IPV6_PKTINFO, struct.pack("=16sI", b"\0" * 10 + b"\xff\xff" + spec, 0))]))
    return out


def part2(srvs):
    print("## Part 2: the source address the client saw, for each way of answering\n")
    ll = netlab.linklocal("H", "ha")
    for sname, port, cases, pol in (("v4 socket", PORT, CASES4, policies4),
                                    ("v6 socket, RECVPKTINFO", PORT + 1, CASES4 + CASES6, policies6),
                                    ("v6 socket, RECVPKTINFO+IP_PKTINFO", PORT + 2, CASES4, policies6),
                                    ("v6 socket, RECVPKTINFO+IP_FREEBIND", PORT + 3, CASES6, policies6)):
        print("### %s\n" % sname)
        rows, names = [], None
        for label, kind, dst in cases:
            dst = dst or ll
            c, peer, anc, flags = request(srvs[sname], kind, dst, port)
            if c is None:
                continue
            c.close()
            ps = pol(anc)
            if names is None or len(ps) > len(names):
                names = [n for n, _ in ps]
            row = []
            for pname, out_anc in ps:
                c, peer, _, _ = request(srvs[sname], kind, dst, port)
                err = answer(srvs[sname], peer, out_anc)
                row.append(err if err else seen(c))
                if err:
                    c.close()
            rows.append((label, dst, row))
        print("| Sent to | " + " | ".join(names) + " |")
        print("|---|" + "---|" * len(names))
        for label, dst, row in rows:
            print("| %s `%s` | %s |" % (label, dst, " | ".join(row + [""] * (len(names) - len(row)))))
        print()


def part3(srvs):
    print("## Part 3: the address is removed from the host, then named as the source\n")
    print("| Socket | Source named | Result |")
    print("|---|---|---|")
    for sname, port, kind, dst, cmd in (("v4 socket", PORT, "remote4", "10.9.0.100", "ip addr del 10.9.0.100/24 dev ha"),
                                        ("v6 socket, RECVPKTINFO", PORT + 1, "remote6", "fd00:9::100", "ip -6 addr del fd00:9::100/64 dev ha"),
                                        ("v6 socket, RECVPKTINFO+IP_FREEBIND", PORT + 3, "remote6", "fd00:9::100", "ip -6 addr del fd00:9::100/64 dev ha")):
        if "FREEBIND" in sname:
            netlab.ns("H", "ip -6 addr add fd00:9::100/64 dev ha nodad")
        c, peer, anc, _ = request(srvs[sname], kind, dst, port)
        netlab.ns("H", cmd)
        pol = (policies4 if sname == "v4 socket" else policies6)(anc)[1]
        err = answer(srvs[sname], peer, pol[1])
        print("| %s | `%s` after `%s` | %s |" % (sname, dst, cmd, err if err else "sent; client saw " + seen(c)))
        if err:
            c.close()
    print()


def main():
    if os.geteuid() != 0:
        sys.exit("needs root")
    try:
        netlab.up()
        print("# kernel=%s\n" % os.uname().release)
        srvs = servers()
        part1(srvs)
        part2(srvs)
        part3(srvs)
    finally:
        netlab.down()


if __name__ == "__main__":
    main()
