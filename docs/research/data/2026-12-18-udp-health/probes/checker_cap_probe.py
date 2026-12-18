#!/usr/bin/env python3
"""Run only in an isolated, disposable zl4 lab.sh container."""
import contextlib
import errno
import pathlib
import platform
import select
import socket
import struct
import subprocess
import sys
import tempfile
import time


@contextlib.contextmanager
def firewall(binary, chain, *spec):
    subprocess.run([binary, "-I", chain, *spec], check=True)
    try:
        yield
    finally:
        subprocess.run([binary, "-D", chain, *spec], check=True)


def udp_trial(af, address, case, recverr):
    socklevel, option = (socket.IPPROTO_IP, 11) if af == socket.AF_INET else (socket.IPPROTO_IPV6, 25)
    with socket.socket(af, socket.SOCK_DGRAM) as probe, socket.socket(af, socket.SOCK_DGRAM) as srv:
        srv.bind((address, 0))
        peer = srv.getsockname()
        if case in ("closed", "filter-drop", "filter-reject"):
            srv.close()
        ff = contextlib.nullcontext()
        if case.startswith("filter"):
            binname = "iptables" if af == socket.AF_INET else "ip6tables"
            reason = "icmp-host-prohibited" if af == socket.AF_INET else "icmp6-adm-prohibited"
            action = ("DROP",) if case == "filter-drop" else ("REJECT", "--reject-with", reason)
            ff = firewall(binname, "INPUT", "-i", "lo", "-p", "udp", "--dport", str(peer[1]), "-j", *action)
        if recverr:
            probe.setsockopt(socklevel, option, 1)
        probe.settimeout(0.12)
        with ff:
            probe.connect(peer)
            assert probe.send(b"") == 0  # a complete zero-payload UDP datagram
            if case in ("echo", "silent"):
                srv.settimeout(0.12)
                data, who = srv.recvfrom(16)
                assert data == b""
                if case == "echo":
                    srv.sendto(data, who)
            try:
                result = f"reply={probe.recv(16)!r}"
            except TimeoutError:
                result = "timeout"
            except OSError as exc:
                result = errno.errorcode[exc.errno]
            extra = ""
            if recverr:
                probe.setblocking(False)
                try:
                    _, ancillary, _, _ = probe.recvmsg(32, 128, socket.MSG_ERRQUEUE | socket.MSG_DONTWAIT)
                    for level, opt, raw in ancillary:
                        if (level, opt) == (socklevel, option):
                            eno, origin, icmp_type, code, _, _, _ = struct.unpack_from("=IBBBBII", raw)
                            extra = f" errqueue={errno.errorcode[eno]}/origin{origin}/type{icmp_type}/code{code}"
                except BlockingIOError:
                    extra = " errqueue=empty"
            return result + extra


def cap_trial(zl4, count):
    with socket.socket() as ok, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as temp, tempfile.TemporaryDirectory() as td:
        ok.bind(("127.0.0.1", 0))
        ok.listen()
        temp.bind(("127.0.0.1", 0))
        listener_port = temp.getsockname()[1]
        temp.close()
        good_port = ok.getsockname()[1]
        drop_port = 29999 if good_port != 29999 else 29998
        path = pathlib.Path(td) / "zl4.conf"
        path.write_text(f"workers 1\naffinity off\nbuffers 64\nbuffer_size 4096\nmax_conns 128\n"
                        f"listen udp 127.0.0.1:{listener_port} {{\nhealth on\nhealth_interval 200ms\n"
                        "health_timeout 100ms\nhealth_rise 1\nhealth_fall 1\n"
                        + "".join(f"server 127.0.0.1:{20000 + i} check=127.0.0.1:{drop_port}\n" for i in range(count))
                        + f"server 127.0.0.1:{20000 + count} check=127.0.0.1:{good_port}\n}}\n")
        with firewall("iptables", "OUTPUT", "-o", "lo", "-p", "tcp", "--dport", str(drop_port), "--syn", "-j", "DROP"):
            proc = subprocess.Popen([zl4, "-c", str(path)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            deadline = time.monotonic() + 1.4
            accepts = 0
            while (remaining := deadline - time.monotonic()) > 0:
                if select.select([ok], [], [], remaining)[0]:
                    conn, _ = ok.accept()
                    conn.close()
                    accepts += 1
            proc.terminate()
            output, _ = proc.communicate(timeout=15)
        if proc.returncode != 0:
            raise RuntimeError(output)
        print(f"zl4 earlier filtered TCP checks={count}; last target accepts={accepts}; DOWN logs={output.count('is DOWN')}", flush=True)
        assert output.count("is DOWN") == count
        assert (accepts > 0) == (count < 256)


def rate_trial():
    def ip(*args):
        return subprocess.check_output(["ip", *args], text=True).strip()

    netns, peer, link = "zl4sol", "solpeer", "solprobe"
    ip("netns", "add", netns)
    try:
        ip("link", "add", link, "type", "veth", "peer", "name", peer, "netns", netns)
        ip("address", "add", "192.0.2.1/30", "dev", link)
        ip("link", "set", link, "up")
        ip("-n", netns, "addr", "add", "192.0.2.2/30", "dev", peer)
        ip("-n", netns, "link", "set", peer, "up")
        rate = ip("netns", "exec", netns, "sysctl", "-n", "net.ipv4.icmp_ratelimit")
        def burst():
            trials = []
            for _ in range(20):
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.settimeout(0.025)
                    s.connect(("192.0.2.2", 29999))
                    s.send(b"")
                    try:
                        s.recv(16)
                    except ConnectionRefusedError:
                        trials.append("R")
                    except TimeoutError:
                        trials.append("-")
            return "".join(trials)
        normal = burst()
        ip("netns", "exec", netns, "sysctl", "-w", "net.ipv4.icmp_ratelimit=0")
        unthrottled = burst()
        print(f"veth closed UDP port: icmp_ratelimit={rate}: {normal}; ratelimit=0: {unthrottled} (R=refused, -=timeout)", flush=True)
        assert normal.count("-") > 0 and unthrottled == "R" * 20
    finally:
        ip("netns", "del", netns)


def main():
    print(platform.release(), flush=True)
    for af, address in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
        for case in ("echo", "silent", "closed", "filter-drop", "filter-reject"):
            result = " | ".join(udp_trial(af, address, case, errq) for errq in (False, True))
            print(f"{address} {case}: connect and send OK; {result}", flush=True)
    rate_trial()
    for count in (255, 256):
        cap_trial(sys.argv[1], count)


if __name__ == "__main__":
    main()
