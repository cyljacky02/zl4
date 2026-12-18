#!/usr/bin/env python3
"""Does a wildcard UDP socket receive datagrams sent to the groups the kernel
itself joins (224.0.0.1 all-hosts, ff02::1 all-nodes), with no socket on the
host joining anything? And how does a reply using the header destination as
its source fare? Uses the topology helpers of opus-socket-probe.py."""
import sys
sys.argv = ["x"]
src = open("/c/opus-socket-probe.py").read().split("if __name__")[0]
exec(src)

setup_vip()
zc_if = ifindex("vzc", "zc")
for fam, dst, label in [(socket.AF_INET, ("224.0.0.1", P), "0.0.0.0"), (socket.AF_INET6, ("ff02::1", P, 0, zc_if), "[::]")]:
    srv = wildcard(fam, v4info=(fam == socket.AF_INET), v6info=(fam == socket.AF_INET6))
    for mode in ["sendto", "header_dst", "no_source"]:
        c = in_ns("zc", fam)
        if fam == socket.AF_INET:
            c.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton("10.9.0.2"))
            c.bind(("10.9.0.2", 0))
        else:
            c.setsockopt(SOL_IPV6, socket.IPV6_MULTICAST_IF, zc_if)
            c.bind(("fd00:9::2", 0))
        c.sendto(b"m", dst)
        try:
            data, info, flags, peer = recv_one(srv)
        except socket.timeout:
            print(f"allnodes: {label} listener, client->{dst[0]}: listener received nothing"); c.close(); continue
        if mode == "sendto":
            cm = None
        elif mode == "header_dst":
            cm = v4info_cmsg(info[0][3]) if fam == socket.AF_INET else v6info_cmsg(info[0][2])
        else:
            cm = v4info_cmsg("0.0.0.0") if fam == socket.AF_INET else v6info_cmsg("::")
        print(f"allnodes: {label} listener, client->{dst[0]} (no socket joined): cmsg={info} reply={mode:10} {try_send(srv, b'r', peer, cm):12} client sees {client_sees(c)}")
        c.close()
    srv.close()
