#!/usr/bin/env python3
"""Socket-level probes for issue 149 (council panelist "opus").

Runs inside a privileged Linux container (needs ip netns, tc, iptables).
Every probe prints one line per observation, prefixed with its probe name.
No zl4 code is involved: these are facts about the kernel's UDP stack that a
fix would rely on.
"""
import ctypes, errno, os, socket, struct, subprocess, sys, time

SOL_IP, SOL_IPV6 = 0, 41
IP_PKTINFO, IP_TRANSPARENT, IP_MULTICAST_ALL = 8, 19, 49
IPV6_RECVPKTINFO, IPV6_PKTINFO = 49, 50
SO_REUSEPORT = 15
P = 5300


def sh(cmd, check=True):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise SystemExit(f"FAILED: {cmd}\n{r.stdout}{r.stderr}")
    return r.stdout


class Netns:
    """Create sockets inside a named network namespace."""
    def __init__(self, name):
        self.name = name
    def __enter__(self):
        self.home = os.open("/proc/self/ns/net", os.O_RDONLY)
        fd = os.open(f"/var/run/netns/{self.name}", os.O_RDONLY)
        os.setns(fd, os.CLONE_NEWNET); os.close(fd)
    def __exit__(self, *a):
        os.setns(self.home, os.CLONE_NEWNET); os.close(self.home)


def in_ns(ns, family, **kw):
    with Netns(ns):
        return socket.socket(family, socket.SOCK_DGRAM)


def wildcard(family, port=P, v4info=False, v6info=False, transparent=False, reuseport=False):
    s = socket.socket(family, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if reuseport:
        s.setsockopt(socket.SOL_SOCKET, SO_REUSEPORT, 1)
    if family == socket.AF_INET6:
        s.setsockopt(SOL_IPV6, socket.IPV6_V6ONLY, 0)
    if v4info:
        s.setsockopt(SOL_IP, IP_PKTINFO, 1)
    if v6info:
        s.setsockopt(SOL_IPV6, IPV6_RECVPKTINFO, 1)
    if transparent:
        s.setsockopt(SOL_IP, IP_TRANSPARENT, 1)
    s.bind(("::" if family == socket.AF_INET6 else "0.0.0.0", port))
    s.settimeout(2)
    return s


def parse_cmsgs(anc):
    out = []
    for lvl, typ, data in anc:
        if (lvl == SOL_IP and typ == IP_PKTINFO and len(data) < 12) or (lvl == SOL_IPV6 and typ == IPV6_PKTINFO and len(data) < 20):
            out.append(("TRUNCATED", lvl, typ, len(data)))
        elif lvl == SOL_IP and typ == IP_PKTINFO:
            ifi, spec, addr = struct.unpack("=i4s4s", data)
            out.append(("IP_PKTINFO", ifi, socket.inet_ntop(socket.AF_INET, spec), socket.inet_ntop(socket.AF_INET, addr), len(data)))
        elif lvl == SOL_IPV6 and typ == IPV6_PKTINFO:
            addr, ifi = struct.unpack("=16si", data)
            out.append(("IPV6_PKTINFO", ifi, socket.inet_ntop(socket.AF_INET6, addr), len(data)))
        else:
            out.append(("other", lvl, typ, len(data)))
    return out


def v4info_cmsg(spec, ifindex=0):
    return [(SOL_IP, IP_PKTINFO, struct.pack("=i4s4s", ifindex, socket.inet_pton(socket.AF_INET, spec), b"\0" * 4))]


def v6info_cmsg(addr, ifindex=0):
    return [(SOL_IPV6, IPV6_PKTINFO, struct.pack("=16si", socket.inet_pton(socket.AF_INET6, addr), ifindex))]


def recv_one(s, anc=256):
    data, ancdata, flags, src = s.recvmsg(2048, anc)
    return data, parse_cmsgs(ancdata), flags, src


def try_send(s, payload, dst, cmsgs):
    try:
        if cmsgs is None:
            s.sendto(payload, dst)
        else:
            s.sendmsg([payload], cmsgs, 0, dst)
        return "sent"
    except OSError as e:
        return f"errno {errno.errorcode.get(e.errno, e.errno)}"


def client_sees(c, timeout=0.6):
    c.settimeout(timeout)
    try:
        d, src = c.recvfrom(2048)
        return f"got {d!r} from {src[0]}"
    except socket.timeout:
        return "nothing"
    except OSError as e:
        return f"error {e}"


def setup_vip():
    sh("ip netns add zc")
    sh("ip link add vzh type veth peer name vzc")
    sh("ip link set vzc netns zc")
    sh("ip addr add 10.9.0.1/24 dev vzh && ip addr add 10.9.0.100/24 dev vzh")
    sh("ip -6 addr add fd00:9::1/64 dev vzh nodad && ip -6 addr add fd00:9::100/64 dev vzh nodad")
    sh("ip link set vzh up && ip link set lo up")
    sh("ip netns exec zc sh -c 'ip addr add 10.9.0.2/24 dev vzc && ip -6 addr add fd00:9::2/64 dev vzc nodad && ip link set vzc up && ip link set lo up'")
    time.sleep(2.5)  # link-local DAD


def ifindex(name, ns=None):
    pre = f"ip netns exec {ns} " if ns else ""
    return int(sh(f"{pre}cat /sys/class/net/{name}/ifindex").strip())


# ---------------------------------------------------------------------------

def probe_vip():
    """Unicast to the primary and the secondary, v4 socket and dual-stack socket."""
    tag = "vip"
    for fam, label, dsts in [
        (socket.AF_INET, "0.0.0.0 IP_PKTINFO", ["10.9.0.1", "10.9.0.100"]),
        (socket.AF_INET6, "[::] IPV6_RECVPKTINFO", ["10.9.0.1", "10.9.0.100", "fd00:9::1", "fd00:9::100"]),
    ]:
        srv = wildcard(fam, v4info=(fam == socket.AF_INET), v6info=(fam == socket.AF_INET6))
        for dst in dsts:
            cfam = socket.AF_INET6 if ":" in dst else socket.AF_INET
            for mode in ["sendto", "pktinfo"]:
                c = in_ns("zc", cfam)
                c.connect((dst, P))
                c.send(b"q")
                data, info, flags, src = recv_one(srv)
                if mode == "sendto":
                    res = try_send(srv, b"r", src, None)
                else:
                    if fam == socket.AF_INET:
                        cm = v4info_cmsg(info[0][2])  # spec_dst
                    else:
                        cm = v6info_cmsg(info[0][2])
                    res = try_send(srv, b"r", src, cm)
                print(f"{tag}: listener {label:24} client->{dst:12} cmsg={info} reply={mode:8} {res:10} connected client: {client_sees(c)}")
                c.close()
        srv.close()


def probe_layout():
    """What arrives, and its size, with each option set; and truncation."""
    tag = "layout"
    cases = [
        (socket.AF_INET, dict(v4info=True), "10.9.0.100"),
        (socket.AF_INET6, dict(v6info=True), "10.9.0.100"),
        (socket.AF_INET6, dict(v6info=True), "fd00:9::100"),
        (socket.AF_INET6, dict(v6info=True, v4info=True), "10.9.0.100"),
        (socket.AF_INET6, dict(v6info=True, v4info=True), "fd00:9::100"),
        (socket.AF_INET6, dict(v4info=True), "10.9.0.100"),
    ]
    for fam, opts, dst in cases:
        srv = wildcard(fam, **opts)
        cfam = socket.AF_INET6 if ":" in dst else socket.AF_INET
        c = in_ns("zc", cfam)
        for anc in [256, 32, 16, 0]:
            c.sendto(b"x", (dst, P))
            data, ancdata, flags, src = srv.recvmsg(2048, anc)
            total = sum(socket.CMSG_SPACE(len(d)) for _, _, d in ancdata)
            print(f"{tag}: {'v4' if fam == socket.AF_INET else 'dual'} opts={opts} dst={dst:12} ancbuf={anc:3} cmsgs={parse_cmsgs(ancdata)} space_used={total} MSG_CTRUNC={(flags & socket.MSG_CTRUNC) != 0}")
        c.close(); srv.close()


def probe_broadcast_multicast():
    tag = "bcast"
    # A second, unrelated socket on the host joins a group on the same port.
    joiner = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    joiner.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    joiner.bind(("239.1.2.3", P))
    mreq = struct.pack("=4s4s", socket.inet_aton("239.1.2.3"), socket.inet_aton("10.9.0.1"))
    joiner.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
    for fam, label in [(socket.AF_INET, "0.0.0.0+IP_PKTINFO"), (socket.AF_INET6, "[::]+IPV6_RECVPKTINFO"), (socket.AF_INET6, "[::]+both")]:
        srv = wildcard(fam, v4info=(fam == socket.AF_INET or label.endswith("both")), v6info=(fam == socket.AF_INET6))
        for dst in ["10.9.0.255", "255.255.255.255", "239.1.2.3"]:
            for mode in ["sendto", "spec_dst", "header_dst"]:
                c = in_ns("zc", socket.AF_INET)
                c.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                c.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton("10.9.0.2"))
                c.bind(("10.9.0.2", 0))
                c.sendto(b"b", (dst, P))
                try:
                    data, info, flags, src = recv_one(srv)
                except socket.timeout:
                    print(f"{tag}: {label:22} client->{dst:15} listener received nothing"); c.close(); continue
                v4 = [i for i in info if i[0] == "IP_PKTINFO"]
                v6 = [i for i in info if i[0] == "IPV6_PKTINFO"]
                if mode == "sendto":
                    cm = None
                elif mode == "spec_dst":
                    if v4:
                        cm = v4info_cmsg(v4[0][2]) if fam == socket.AF_INET else v6info_cmsg("::ffff:" + v4[0][2])
                    else:
                        print(f"{tag}: {label:22} client->{dst:15} spec_dst: not available (no IP_PKTINFO)"); c.close(); continue
                else:  # the header's destination
                    if v4:
                        hdr = v4[0][3]
                        cm = v4info_cmsg(hdr) if fam == socket.AF_INET else v6info_cmsg("::ffff:" + hdr)
                    else:
                        cm = v6info_cmsg(v6[0][2])
                res = try_send(srv, b"r", src, cm)
                print(f"{tag}: {label:22} client->{dst:15} cmsg={info} reply={mode:10} {res:14} client sees: {client_sees(c)}")
                c.close()
        srv.close()
    joiner.close()


def probe_removed_and_nonlocal():
    tag = "removed"
    for fam, dst, local in [(socket.AF_INET, "10.9.0.100", "10.9.0.100"), (socket.AF_INET6, "fd00:9::100", "fd00:9::100")]:
        srv = wildcard(fam, v4info=(fam == socket.AF_INET), v6info=(fam == socket.AF_INET6))
        c = in_ns("zc", fam)
        c.sendto(b"q", (dst, P))
        data, info, flags, src = recv_one(srv)
        if fam == socket.AF_INET:
            sh("ip addr del 10.9.0.100/24 dev vzh")
            cm = v4info_cmsg(local)
        else:
            sh("ip -6 addr del fd00:9::100/64 dev vzh")
            cm = v6info_cmsg(local)
        print(f"{tag}: {local} removed after the request: pktinfo reply {try_send(srv, b'r', src, cm)}; sendto reply {try_send(srv, b'r', src, None)}")
        if fam == socket.AF_INET:
            sh("ip addr add 10.9.0.100/24 dev vzh")
        else:
            sh("ip -6 addr add fd00:9::100/64 dev vzh nodad")
        c.close(); srv.close()
    # non-local source: plain, ip_nonlocal_bind, transparent
    for nb in [0, 1]:
        sh(f"sysctl -qw net.ipv4.ip_nonlocal_bind={nb} net.ipv6.ip_nonlocal_bind={nb}")
        for transparent in [False, True]:
            for fam, src_addr, cdst in [(socket.AF_INET, "10.77.0.1", ("10.9.0.2", 9)), (socket.AF_INET6, "fd00:77::1", ("fd00:9::2", 9))]:
                s = wildcard(fam, port=P + 1, transparent=transparent)
                cm = v4info_cmsg(src_addr) if fam == socket.AF_INET else v6info_cmsg(src_addr)
                print(f"nonlocal: ip_nonlocal_bind={nb} IP_TRANSPARENT={int(transparent)} source {src_addr:11}: {try_send(s, b'r', cdst, cm)}")
                s.close()
    sh("sysctl -qw net.ipv4.ip_nonlocal_bind=0 net.ipv6.ip_nonlocal_bind=0")


def probe_linklocal():
    tag = "linklocal"
    host_ll = sh("ip -6 addr show dev vzh scope link | awk '/inet6/{print $2}' | cut -d/ -f1").strip()
    zc_if = ifindex("vzc", "zc")
    vzh_if = ifindex("vzh")
    srv = wildcard(socket.AF_INET6, v6info=True)
    c = in_ns("zc", socket.AF_INET6)
    c.bind(("fd00:9::2", 0))
    c.sendto(b"q", (host_ll, P, 0, zc_if))
    data, info, flags, src = recv_one(srv)
    for ifi in [0, info[0][1]]:
        res = try_send(srv, b"r", src, v6info_cmsg(info[0][2], ifi))
        print(f"{tag}: global client {src[0]} -> host link-local {host_ll}: pktinfo ifindex={ifi}: {res}; client sees {client_sees(c)}")
    c.close(); srv.close()


def probe_asymmetric():
    """Request arrives on link A, the route back to the client is via link B."""
    tag = "asym"
    sh("ip netns add zr")
    sh("ip link add vah type veth peer name vac && ip link add vbh type veth peer name vbc")
    sh("ip link set vac netns zr && ip link set vbc netns zr")
    sh("ip addr add 10.1.0.1/24 dev vah && ip addr add 10.2.0.1/24 dev vbh && ip link set vah up && ip link set vbh up")
    sh("ip link add vip0 type dummy && ip addr add 10.9.9.9/32 dev vip0 && ip link set vip0 up")
    sh("ip route add 192.168.50.0/24 via 10.2.0.2")
    sh("ip netns exec zr sh -c 'ip addr add 10.1.0.2/24 dev vac && ip addr add 10.2.0.2/24 dev vbc && ip link set vac up && ip link set vbc up && ip link set lo up && ip addr add 192.168.50.2/32 dev lo && ip route add 10.9.9.9/32 via 10.1.0.1'")
    for k in ["all", "default", "vah", "vbh"]:
        sh(f"sysctl -qw net.ipv4.conf.{k}.rp_filter=0")
    sh("ip netns exec zr sh -c 'for k in all default vac vbc lo; do sysctl -qw net.ipv4.conf.$k.rp_filter=0; done; sysctl -qw net.ipv4.conf.vac.arp_ignore=1 net.ipv4.conf.all.arp_ignore=1 net.ipv4.conf.all.arp_announce=2 net.ipv4.conf.vac.arp_announce=2 net.ipv4.conf.vbc.arp_announce=2'")
    srv = wildcard(socket.AF_INET, port=P + 2, v4info=True)
    for mode in ["sendto", "spec ifindex=0", "spec ifindex=echo"]:
        c = in_ns("zr", socket.AF_INET)
        c.bind(("192.168.50.2", 0))
        c.connect(("10.9.9.9", P + 2))
        c.send(b"q")
        data, info, flags, src = recv_one(srv)
        cm = None if mode == "sendto" else v4info_cmsg(info[0][2], info[0][1] if mode.endswith("echo") else 0)
        res = try_send(srv, b"r", src, cm)
        print(f"{tag}: request in on vah(ifindex {ifindex('vah')}), route back via vbh; cmsg={info} reply={mode:18} {res:8} connected client: {client_sees(c, 1.5)}")
        c.close()
    srv.close()


def probe_dnat():
    tag = "dnat"
    sh("iptables -t nat -A PREROUTING -i vzh -d 10.9.0.200 -p udp --dport %d -j DNAT --to-destination 10.9.0.100" % P)
    sh("ip netns exec zc ip route add 10.9.0.200/32 via 10.9.0.1")
    srv = wildcard(socket.AF_INET, v4info=True)
    for mode in ["sendto", "pktinfo"]:
        c = in_ns("zc", socket.AF_INET)
        c.connect(("10.9.0.200", P))
        c.send(b"q")
        data, info, flags, src = recv_one(srv)
        res = try_send(srv, b"r", src, None if mode == "sendto" else v4info_cmsg(info[0][2]))
        print(f"{tag}: client->10.9.0.200 DNAT to .100; cmsg={info} reply={mode:8} {res}; connected client: {client_sees(c)}")
        c.close()
    srv.close()
    sh("iptables -t nat -F PREROUTING")


def probe_reuseport():
    """Does one client reaching two local addresses land on one group member?"""
    tag = "reuseport"
    for fam, csrc, dsts in [(socket.AF_INET, "10.9.0.2", ["10.9.0.1", "10.9.0.100"]),
                            (socket.AF_INET6, "fd00:9::2", ["fd00:9::1", "fd00:9::100"])]:
        socks = [wildcard(fam, port=P + 3, reuseport=True) for _ in range(4)]
        for s in socks:
            s.setblocking(False)
        split = 0
        n = 64
        for i in range(n):
            c = in_ns("zc", fam)
            c.bind((csrc, 40000 + i))
            where = []
            for dst in dsts:
                c.sendto(b"x", (dst, P + 3))
                time.sleep(0.005)
                for k, s in enumerate(socks):
                    try:
                        s.recvfrom(64); where.append(k)
                    except BlockingIOError:
                        pass
            if len(where) != 2:
                print(f"{tag}: lost a datagram: {where}")
            elif where[0] != where[1]:
                split += 1
            c.close()
        print(f"{tag}: 4 wildcard sockets in one group; of {n} client ports each sending to {dsts}, {split} landed on different members")
        for s in socks:
            s.close()


def probe_loopback_unpriv():
    """The bug and the fix on 127.0.0.0/8, which needs no privilege."""
    tag = "loopback"
    for fam, label in [(socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "[::]")]:
        srv = wildcard(fam, port=P + 4, v4info=(fam == socket.AF_INET), v6info=(fam == socket.AF_INET6))
        for mode in ["sendto", "pktinfo"]:
            c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            c.connect(("127.0.0.2", P + 4))
            c.send(b"q")
            data, info, flags, src = recv_one(srv)
            cm = None
            if mode == "pktinfo":
                cm = v4info_cmsg(info[0][2]) if fam == socket.AF_INET else v6info_cmsg(info[0][2])
            res = try_send(srv, b"r", src, cm)
            # what an unconnected client sees
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            u.sendto(b"q", ("127.0.0.2", P + 4))
            d2, info2, _, src2 = recv_one(srv)
            try_send(srv, b"r", src2, None if mode == "sendto" else (v4info_cmsg(info2[0][2]) if fam == socket.AF_INET else v6info_cmsg(info2[0][2])))
            print(f"{tag}: uid={os.getuid()} listener {label:8} client 127.0.0.1->127.0.0.2 reply={mode:8} {res}; connected client: {client_sees(c)}; unconnected client: {client_sees(u)}")
            c.close(); u.close()
        srv.close()


if __name__ == "__main__":
    which = sys.argv[1:] or ["all"]
    print(f"# kernel {os.uname().release} python {sys.version.split()[0]}")
    if which == ["loopback"]:
        probe_loopback_unpriv(); sys.exit(0)
    setup_vip()
    probe_loopback_unpriv()
    probe_vip()
    probe_layout()
    probe_broadcast_multicast()
    probe_linklocal()
    probe_dnat()
    probe_reuseport()
    probe_removed_and_nonlocal()
    probe_asymmetric()
