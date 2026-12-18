#!/usr/bin/env python3
"""What a connected UDP socket learns about a backend, over a veth pair (not loopback).

Two network namespaces: the prober in one (10.9.0.1), a backend host in the
other (10.9.0.2). Nothing of zl4 runs; this asks the kernel.

Part 1, one empty datagram per target, with and without IP_RECVERR:
  open        a port something is bound to and never answers
  closed      a port nothing is bound to                      (ICMP port unreachable)
  rejected    a port the backend's firewall rejects           (ICMP host prohibited)
  dropped     a port the backend's firewall drops
  no_host     10.9.0.3: an address on the link nobody holds   (neighbour resolution fails)
  no_route    10.77.0.5, routed through the backend host, which has no route to it

Part 2, ICMP rate limiting: one probe a second at the closed port, alone and
then while another socket sends 2,000 datagrams a second to the same port.
How many probes still learn the port is closed?

  sudo python3 kernel_udp_errors.py
"""
import errno, os, select, socket, subprocess, sys, threading, time

A, B = "zk156a", "zk156b"
IP_RECVERR = 11


def sh(cmd, check=True):
    return subprocess.run(cmd, shell=True, check=check, capture_output=True, text=True).stdout.strip()


def setup():
    teardown()
    sh("ip netns add %s && ip netns add %s" % (A, B))
    sh("ip link add vk156a type veth peer name vk156b")
    sh("ip link set vk156a netns %s && ip link set vk156b netns %s" % (A, B))
    sh("ip -n %s addr add 10.9.0.1/24 dev vk156a && ip -n %s link set vk156a up && ip -n %s link set lo up" % (A, A, A))
    sh("ip -n %s addr add 10.9.0.2/24 dev vk156b && ip -n %s link set vk156b up && ip -n %s link set lo up" % (B, B, B))
    sh("ip -n %s route add 10.77.0.0/24 via 10.9.0.2" % A)
    sh("ip netns exec %s sysctl -qw net.ipv4.ip_forward=1" % B)
    sh("ip netns exec %s iptables -A INPUT -p udp --dport 7003 -j REJECT --reject-with icmp-host-prohibited" % B)
    sh("ip netns exec %s iptables -A INPUT -p udp --dport 7004 -j DROP" % B)


def teardown():
    sh("ip netns del %s" % A, check=False); sh("ip netns del %s" % B, check=False)


def probe(addr, recverr, wait):
    """One empty datagram on a connected socket. Returns (what, seconds)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if recverr: s.setsockopt(socket.IPPROTO_IP, IP_RECVERR, 1)
    s.setblocking(False)
    t0 = time.time()
    try:
        s.connect(addr); s.send(b"")
    except OSError as e:
        s.close(); return "send: " + errno.errorcode.get(e.errno, str(e.errno)), time.time() - t0
    p = select.poll(); p.register(s, select.POLLIN)       # POLLERR is always reported
    ev = p.poll(int(wait * 1000)); dt = time.time() - t0
    if not ev:
        s.close(); return "silence", dt
    e = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
    s.close()
    return (errno.errorcode.get(e, str(e)) if e else "reply or event %#x" % ev[0][1]), dt


def inner():
    targets = [("open", ("10.9.0.2", 7001)), ("closed", ("10.9.0.2", 7002)), ("rejected", ("10.9.0.2", 7003)),
               ("dropped", ("10.9.0.2", 7004)), ("no_host", ("10.9.0.3", 7001)), ("no_route", ("10.77.0.5", 7001))]
    print("# part 1: one empty datagram, 5 s wait")
    print("%-9s | %-28s | %s" % ("target", "plain connected socket", "with IP_RECVERR"))
    for name, addr in targets:
        a, ta = probe(addr, False, 5.0); b, tb = probe(addr, True, 5.0)
        print("%-9s | %-28s | %s" % (name, "%s (%.2f s)" % (a, ta), "%s (%.2f s)" % (b, tb)))
    sys.stdout.flush()

    def round(label, flood):
        stop = threading.Event(); sent = [0]
        def blast():
            f = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); f.connect(("10.9.0.2", 7002))
            while not stop.is_set():
                for _ in range(20):
                    try: f.send(b"x"); sent[0] += 1
                    except OSError: pass
                time.sleep(0.01)
        if flood: threading.Thread(target=blast, daemon=True).start(); time.sleep(2.0)
        refused = 0
        for _ in range(10):
            t = time.time(); what, _dt = probe(("10.9.0.2", 7002), False, 0.5)
            if what == "ECONNREFUSED": refused += 1
            time.sleep(max(0, 1.0 - (time.time() - t)))
        stop.set()
        print("%-34s | probes that learned the port is closed: %d of 10%s" % (label, refused, ", flood sent %d" % sent[0] if flood else ""))
        sys.stdout.flush()

    print("# part 2: ICMP rate limiting at the backend host (icmp_ratelimit there: %s ms)" % open("/tmp/zk156-ratelimit").read().strip())
    time.sleep(7)                                           # let the token bucket refill after part 1
    round("one probe a second, alone", False)
    round("the same beside 2,000 datagrams/s", True)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "inner":
        inner(); sys.exit(0)
    if os.geteuid() != 0: raise SystemExit("needs root")
    print("# kernel=%s" % os.uname().release)
    setup()
    try:
        open("/tmp/zk156-ratelimit", "w").write(sh("ip netns exec %s sysctl -n net.ipv4.icmp_ratelimit" % B))
        # a bound, silent socket on 10.9.0.2:7001
        holder = subprocess.Popen(["ip", "netns", "exec", B, "python3", "-c",
                                   "import socket,time;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('10.9.0.2',7001));time.sleep(600)"])
        time.sleep(0.5)
        subprocess.run(["ip", "netns", "exec", A, "python3", os.path.abspath(__file__), "inner"])
        holder.kill()
    finally:
        teardown()
