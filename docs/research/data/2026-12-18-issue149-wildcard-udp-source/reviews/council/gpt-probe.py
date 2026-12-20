#!/usr/bin/env python3
"""Manual Linux socket probe, no io_uring. In a disposable Linux namespace:
  python3 gpt-probe.py 4 127.0.0.1 127.0.0.2
  python3 gpt-probe.py dual 127.0.0.1 127.0.0.2
  python3 gpt-probe.py 6 fd00::1 fd00::2   # assign both on one interface first
For the veth/VIP or asymmetric case set up external clients separately; this
probe's clients are local. Linux UAPI constants and native ABI formats below.
"""
import argparse
import ipaddress
import platform
import socket
import struct

IP_PKTINFO = 8
IPV6_RECVPKTINFO = 49
IPV6_PKTINFO = 50
V4 = struct.Struct('=I4s4s')
V6 = struct.Struct('=16sI')


def normalized(address):
    ip = ipaddress.ip_address(address.split('%', 1)[0])
    return str(getattr(ip, 'ipv4_mapped', None) or ip)


def run_listener(mode, ips):
    af = socket.AF_INET if mode == '4' else socket.AF_INET6
    with socket.socket(af, socket.SOCK_DGRAM) as server:
        if mode != '4':
            server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, int(mode == '6'))
            server.setsockopt(socket.IPPROTO_IPV6, IPV6_RECVPKTINFO, 1)
        if mode != '6':
            server.setsockopt(socket.IPPROTO_IP, IP_PKTINFO, 1)
        server.bind(('0.0.0.0' if mode == '4' else '::', 0))
        server.settimeout(1)
        port = server.getsockname()[1]
        family = socket.AF_INET6 if mode == '6' else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as client:
            client.settimeout(0.25)
            client.bind(('::' if mode == '6' else '0.0.0.0', 0))
            # This single source port sends to both targets. Socket replies
            # alternate payload shapes, including an empty request.
            failed = False
            for ip, token in zip(ips, (b'primary', b'')):
                client.sendto(token, (ip, port))
                room = (socket.CMSG_SPACE(V4.size) + socket.CMSG_SPACE(V6.size)
                        if mode == 'dual' else socket.CMSG_SPACE(V4.size if mode == '4' else V6.size))
                payload, anc, flags, peer = server.recvmsg(256, room)
                assert len(payload) == len(token) and payload == token
                assert not flags & (socket.MSG_CTRUNC | socket.MSG_TRUNC)
                if mode != '6':
                    (raw,) = [b for level, ty, b in anc if (level, ty) == (socket.IPPROTO_IP, IP_PKTINFO)]
                    index, spec, dst = V4.unpack(raw)
                    print('v4 receive', index, socket.inet_ntop(socket.AF_INET, spec), socket.inet_ntop(socket.AF_INET, dst))
                    assert ipaddress.ip_address(dst) == ipaddress.ip_address(ip) and spec == dst
                    ctrl = (socket.IPPROTO_IP, IP_PKTINFO, V4.pack(0, dst, bytes(4)))
                else:
                    (raw,) = [b for level, ty, b in anc if (level, ty) == (socket.IPPROTO_IPV6, IPV6_PKTINFO)]
                    dst, index = V6.unpack(raw)
                    print('v6 receive', index, socket.inet_ntop(socket.AF_INET6, dst))
                    assert normalized(ip) == normalized(socket.inet_ntop(socket.AF_INET6, dst))
                    is_scoped = ipaddress.ip_address(dst).is_link_local or ipaddress.ip_address(peer[0]).is_link_local
                    ctrl = (socket.IPPROTO_IPV6, IPV6_PKTINFO, V6.pack(dst, index if is_scoped else 0))
                if mode == 'dual':
                    (raw,) = [b for level, ty, b in anc if (level, ty) == (socket.IPPROTO_IPV6, IPV6_PKTINFO)]
                    mapped, mapped_index = V6.unpack(raw)
                    assert mapped_index == index and ipaddress.ip_address(mapped).ipv4_mapped.packed == dst
                server.sendto(b'legacy', peer)
                legacy, legacy_src = client.recvfrom(256)
                assert legacy == b'legacy' and legacy_src[1] == port
                assert server.sendmsg([payload], [ctrl], 0, peer) == len(payload)
                got, src = client.recvfrom(256)
                print('sent_to', ip, 'listener_peer', peer, 'legacy_src', legacy_src, 'pinned_src', src, 'len', len(got))
                failed |= not (got == token and normalized(src[0]) == normalized(ip) and src[1] == port)
                with socket.socket(family, socket.SOCK_DGRAM) as connected:
                    connected.settimeout(0.25)
                    connected.connect((ip, port))
                    connected.send(b'connected')
                    packet, _, connected_flags, connected_peer = server.recvmsg(256, room)
                    assert packet == b'connected' and not connected_flags & socket.MSG_CTRUNC
                    server.sendto(b'legacy-connected-control', connected_peer)
                    try:
                        assert connected.recv(256) == b'legacy-connected-control'
                        print('connected client accepted legacy source')
                    except TimeoutError:
                        print('connected client did not receive legacy reply')
                    server.sendmsg([packet], [ctrl], 0, connected_peer)
                    assert connected.recv(256) == packet
            if failed:
                raise SystemExit('FAIL: incorrect pinned source, port, or payload')


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument('mode', choices=['4', '6', 'dual'])
    args.add_argument('addresses', nargs=2)
    ns = args.parse_args()
    if platform.system() != 'Linux':
        raise SystemExit('Requires a Linux kernel; refusing to substitute another OS')
    print(platform.release(), platform.machine())
    run_listener(ns.mode, ns.addresses)


if __name__ == '__main__':
    main()
