#!/usr/bin/env python3
"""The network the Issue 149 probes run in: three namespaces, built and removed here.

    C (client) ---- R (router) ==== H (the proxy's host)

    net C  10.7.0.0/24  fd00:7::/64   C .2          R .254
    net A  10.9.0.0/24  fd00:9::/64   H .1 and .100 R .254   H's route back to C
    net B  10.8.0.0/24  fd00:8::/64   H .1          R .254   R's only way to H's net-B address
    AnyIP  10.99.0.0/24 fd00:99::/64  local to H through `ip route add local ... dev lo`

H has two addresses on net A: .1 is the primary and .100 a secondary, as
keepalived would add a VIP. A datagram from C to H's net-B address arrives
on H's net-B interface, and H's route back to C leaves on net A: the
asymmetric case. R is also the on-link neighbour that sends H broadcast,
multicast and link-local datagrams.

Needs root and Python 3.12 (os.setns).
"""
import os, secrets, socket, subprocess, time

_TAG = "z149-%d-%s" % (os.getpid(), secrets.token_hex(4))
NS = {"H": _TAG + "-h", "R": _TAG + "-r", "C": _TAG + "-c"}
_OWNED = []


def sh(cmd, check=True):
    return subprocess.run(cmd, shell=True, check=check, capture_output=True, text=True).stdout


def ns(name, cmd, check=True):
    return sh("ip netns exec %s %s" % (NS[name], cmd), check)


def down():
    while _OWNED:
        n = _OWNED.pop()
        sh("ip netns del %s" % n, check=False)


def up():
    for n in NS.values():
        if os.path.exists("/run/netns/%s" % n):
            raise RuntimeError("namespace %s already exists; refusing to clobber unowned namespace" % n)
    try:
        for n in NS.values():
            sh("ip netns add %s" % n)
            _OWNED.append(n)
            sh("ip netns exec %s ip link set lo up" % n)
        sh("ip link add ha netns %s type veth peer name ra netns %s" % (NS["H"], NS["R"]))
        sh("ip link add hb netns %s type veth peer name rb netns %s" % (NS["H"], NS["R"]))
        sh("ip link add c0 netns %s type veth peer name rc netns %s" % (NS["C"], NS["R"]))
        for n in NS:
            for k in ("all", "default"):
                ns(n, "sysctl -qw net.ipv4.conf.%s.rp_filter=0" % k)
                ns(n, "sysctl -qw net.ipv6.conf.%s.accept_dad=0" % k)
        ns("R", "sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1")
        plan = [
            ("H", "ha", ["10.9.0.1/24", "10.9.0.100/24"], ["fd00:9::1/64", "fd00:9::100/64"]),
            ("H", "hb", ["10.8.0.1/24"], ["fd00:8::1/64"]),
            ("R", "ra", ["10.9.0.254/24"], ["fd00:9::254/64"]),
            ("R", "rb", ["10.8.0.254/24"], ["fd00:8::254/64"]),
            ("R", "rc", ["10.7.0.254/24"], ["fd00:7::254/64"]),
            ("C", "c0", ["10.7.0.2/24"], ["fd00:7::2/64"]),
        ]
        for n, dev, v4, v6 in plan:
            ns(n, "sysctl -qw net.ipv4.conf.%s.rp_filter=0" % dev)
            for a in v4:
                ns(n, "ip addr add %s brd + dev %s" % (a, dev))
            for a in v6:
                ns(n, "ip -6 addr add %s dev %s nodad" % (a, dev))
            ns(n, "ip link set %s up" % dev)
        ns("C", "ip route add default via 10.7.0.254")
        ns("C", "ip -6 route add default via fd00:7::254")
        ns("H", "ip route add 10.7.0.0/24 via 10.9.0.254 dev ha")
        ns("H", "ip -6 route add fd00:7::/64 via fd00:9::254 dev ha")
        # AnyIP: a whole prefix is local to H, and no interface carries an address in it.
        ns("H", "ip route add local 10.99.0.0/24 dev lo")
        ns("H", "ip -6 route add local fd00:99::/64 dev lo")
        ns("R", "ip route add 10.99.0.0/24 via 10.9.0.1")
        ns("R", "ip -6 route add fd00:99::/64 via fd00:9::1")
        # Let the link-local addresses and the neighbour tables settle.
        for _ in range(50):
            if "tentative" not in ns("H", "ip -6 addr") + ns("R", "ip -6 addr") + ns("C", "ip -6 addr"):
                break
            time.sleep(0.1)
        ns("C", "ping -c1 -W1 10.9.0.1", check=False)
        ns("C", "ping -6 -c1 -W1 fd00:9::1", check=False)
    except BaseException:
        down()
        raise


def enter(name):
    """Sockets made after this call live in namespace `name`."""
    fd = os.open("/run/netns/%s" % NS[name], os.O_RDONLY)
    os.setns(fd, os.CLONE_NEWNET)
    os.close(fd)


def sock(name, family, bind=None, **opts):
    """A UDP socket in namespace `name`. Never SO_REUSEADDR: on UDP it lets the
    kernel give two sockets the same ephemeral port, and then two clients are
    one client to everything that looks at their address."""
    enter(name)
    s = socket.socket(family, socket.SOCK_DGRAM)
    for (level, opt), v in opts.get("sockopts", {}).items():
        s.setsockopt(level, opt, v)
    if bind is not None:
        s.bind(bind)
    return s


def ifindex(name, dev):
    enter(name)
    return socket.if_nametoindex(dev)


def ifname(name, idx):
    enter(name)
    try:
        return socket.if_indextoname(idx)
    except OSError:
        return "if%d" % idx


def linklocal(name, dev):
    for line in ns(name, "ip -6 -o addr show dev %s scope link" % dev).splitlines():
        return line.split()[3].split("/")[0]
    raise RuntimeError("no link-local address on %s" % dev)


if __name__ == "__main__":
    import sys
    if sys.argv[1:] == ["down"]:
        sys.exit("refusing blind cross-process teardown: netlab.py creates per-run owned namespaces and removes only those it created")
    try:
        up()
        print(ns("H", "ip -br addr"), ns("H", "ip route"), ns("H", "ip -6 route"), sep="\n")
    finally:
        down()
