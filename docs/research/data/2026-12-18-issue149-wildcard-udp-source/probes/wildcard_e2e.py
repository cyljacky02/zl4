#!/usr/bin/env python3
"""A real zl4 on a host with several addresses: which address does each reply
come from, and does a client that connected its socket get it?

  sudo python3 wildcard_e2e.py <zl4> [--workers N]

zl4 runs in namespace H of netlab.py with three UDP listeners, on 0.0.0.0,
on [::] and on one address, in front of one echo backend. Clients in C (and,
for on-link destinations, in R) send to every kind of address H can be
reached on.

- Part 1: one request per listener and destination. The source an unconnected
  client saw, and whether a connected client received anything.
- Part 2: one client socket sends to two of H's addresses. Which address
  answered each, and through which of the proxy's upstream sockets.
- Part 3: many clients at once, so every worker takes some.
- Part 4: a burst of replies through a slow link and a small send buffer, so
  most of them wait in the ring for room before they are sent.
- Part 5: a NAT rule and a TPROXY rule in front of the proxy.
- Part 6: the address is removed while a reply to it is still owed.
"""
import argparse, os, re, select, shutil, signal, socket, struct, subprocess, sys, tempfile, threading, time
import netlab
import pktinfo_facts as facts

P_ANY4, P_ANY6, P_BOUND, P_SLOW, P_TPROXY = 24881, 24882, 24883, 24884, 24885
BACKEND, STATS = 24981, 24890


def backend():
    """Echo with the peer's port, which names the session's upstream socket.
    `burst:N:SIZE` is answered with N datagrams of SIZE bytes instead, and
    `later:S` with one datagram S seconds later."""
    s = netlab.sock("H", socket.AF_INET, ("127.0.0.1", BACKEND))

    def loop():
        while True:
            data, peer = s.recvfrom(65536)
            if data.startswith(b"burst:"):
                _, n, size = data.split(b":")[:3]
                for i in range(int(n)):
                    s.sendto((b"b%03d:" % i).ljust(int(size), b"."), peer)
            elif data.startswith(b"later:"):
                threading.Timer(float(data.split(b":")[1]), s.sendto, (b"late", peer)).start()
            else:
                s.sendto(b"pong:" + data + b"|%d" % peer[1], peer)

    threading.Thread(target=loop, daemon=True).start()


def start(zl4, workers, d):
    conf = os.path.join(d, "zl4.conf")
    with open(conf, "w") as f:
        f.write("workers %d\naffinity off\nbuffers 256\nbuffer_size 4096\nstats 127.0.0.1:%d\n" % (workers, STATS))
        for addr, port, extra in (("0.0.0.0", P_ANY4, ""), ("[::]", P_ANY6, ""), ("10.9.0.100", P_BOUND, ""), ("0.0.0.0", P_SLOW, "  sndbuf 1\n"),
                                  ("0.0.0.0", P_TPROXY, "  transparent on\n")):
            f.write("listen udp %s:%d {\n%s  server 127.0.0.1:%d\n}\n" % (addr, port, extra, BACKEND))
    log = open(os.path.join(d, "zl4.log"), "w")
    p = subprocess.Popen(["ip", "netns", "exec", netlab.NS["H"], zl4, "-c", conf], stdout=log, stderr=subprocess.STDOUT)
    time.sleep(0.8)
    if p.poll() is not None:
        sys.exit("zl4 did not start:\n" + open(os.path.join(d, "zl4.log")).read())
    return p


def metrics():
    netlab.enter("H")
    s = socket.create_connection(("127.0.0.1", STATS), timeout=2)
    s.sendall(b"GET /metrics HTTP/1.0\r\n\r\n")
    out = b""
    while True:
        chunk = s.recv(65536)
        if not chunk:
            break
        out += chunk
    return {m.group(1): int(m.group(2)) for m in re.finditer(rb"^(zl4_\w+) (\d+)$", out, re.M)}


def counters(keys=(b"zl4_udp_sessions_opened", b"zl4_udp_packets_down", b"zl4_udp_dropped", b"zl4_io_errors")):
    m = metrics()
    return " ".join("%s=%d" % (k.decode()[4:], m.get(k, -1)) for k in keys)


def unconnected(kind, dst, port, payload=b"ping"):
    c, to = facts.client(kind)
    c.settimeout(0.5)
    c.sendto(payload, to(dst, port))
    try:
        data, src = c.recvfrom(4096)
        return src[0] + ("%%%s" % netlab.ifname("R", src[3]) if len(src) == 4 and src[3] else ""), data
    except socket.timeout:
        return "nothing", b""
    finally:
        c.close()


def connected(kind, dst, port):
    c, to = facts.client(kind)
    c.settimeout(0.5)
    try:
        c.connect(to(dst, port))
        c.send(b"ping")
        return "received" if c.recv(4096).startswith(b"pong:ping") else "garbled"
    except socket.timeout:
        return "TIMEOUT"
    except OSError as e:
        return "error %s" % e.strerror
    finally:
        c.close()


def part1():
    print("## Part 1: each listener, each kind of destination\n")
    ll = netlab.linklocal("H", "ha")
    print("| Listener | Sent to | Reply came from | Connected client |")
    print("|---|---|---|---|")
    bound = [c for c in facts.CASES4 if c[2] == "10.9.0.100"]
    for name, port, cases in (("`0.0.0.0`", P_ANY4, facts.CASES4), ("`[::]`", P_ANY6, facts.CASES4 + facts.CASES6), ("`10.9.0.100`", P_BOUND, bound)):
        for label, kind, dst in cases:
            dst = dst or ll
            group = "broadcast" in label or "multicast" in label
            src, _ = unconnected(kind, dst, port)
            print("| %s | %s `%s` | %s | %s |" % (name, label, dst, src, "(a group: nothing to connect to)" if group else connected(kind, dst, port)))
    print("\n`%s`\n" % counters())


def part2():
    print("## Part 2: one client socket, two of the host's addresses\n")
    print("| Listener | Request sent to | Answered from | Proxy's upstream port |")
    print("|---|---|---|---|")
    for name, port, family, pair in (("`0.0.0.0`", P_ANY4, socket.AF_INET, ("10.9.0.1", "10.9.0.100")),
                                     ("`[::]`", P_ANY6, socket.AF_INET6, ("fd00:9::1", "fd00:9::100"))):
        c = netlab.sock("C", family)
        c.settimeout(0.5)
        for dst in pair:
            c.sendto(b"to " + dst.encode(), (dst, port))
        got = {}
        for _ in pair:
            try:
                data, src = c.recvfrom(4096)
                body, upstream = data.decode().split("|")
                got[body[len("pong:to "):]] = (src[0], upstream)
            except socket.timeout:
                pass
        for dst in pair:
            src, upstream = got.get(dst, ("nothing", ""))
            print("| %s | `%s` | %s | %s |" % (name, dst, src, upstream))
        c.close()
    print()


def part3(workers, rounds):
    print("## Part 3: %d rounds of 64 connected clients per destination, %d workers\n" % (rounds, workers))
    print("Each client is a new socket, so a new session, and sends one request. The counters are zl4's own, for this row.\n")
    print("| Listener | Sent to | Clients answered | Sessions opened | Replies sent | dropped | io_errors | Receive errors at clients | Clients sharing a port |")
    print("|---|---|---|---|---|---|---|---|---|")
    for name, port, kind, dst in (("`0.0.0.0`", P_ANY4, "remote4", "10.9.0.1"), ("`0.0.0.0`", P_ANY4, "remote4", "10.9.0.100"),
                                  ("`0.0.0.0`", P_ANY4, "remote4", "10.8.0.1"), ("`[::]`", P_ANY6, "remote6", "fd00:9::1"),
                                  ("`[::]`", P_ANY6, "remote4", "10.9.0.100")):
        before, ok, errors, shared = metrics(), 0, {}, 0
        for _ in range(rounds):
            socks = []
            for _ in range(64):
                c, to = facts.client(kind)
                c.connect(to(dst, port))
                c.send(b"ping")
                socks.append(c)
            # Two sockets of one round on one port are one client to the proxy, and the
            # kernel hands both replies to one of them. That must not happen here.
            shared += 64 - len({s.getsockname()[1] for s in socks})
            deadline = time.time() + 2
            pending = set(socks)
            while pending and time.time() < deadline:
                r, _, _ = select.select(list(pending), [], [], 0.2)
                for s in r:
                    try:
                        ok += s.recv(4096).startswith(b"pong:ping")
                    except OSError as e:
                        errors[e.strerror] = errors.get(e.strerror, 0) + 1
                    pending.discard(s)
            for s in socks:
                s.close()
        after = metrics()
        d = lambda k: after.get(k, 0) - before.get(k, 0)
        print("| %s | `%s` | %d of %d | %d | %d | %d | %d | %s | %d |" % (name, dst, ok, 64 * rounds, d(b"zl4_udp_sessions_opened"), d(b"zl4_udp_packets_down"), d(b"zl4_udp_dropped"), d(b"zl4_io_errors"), ", ".join("%s x%d" % kv for kv in errors.items()) or "none", shared))
    print()


def part4():
    print("## Part 4: 40 replies of 1200 bytes through a 64 kbit/s link and the smallest send buffer\n")
    print("The send buffer holds two such datagrams while the link holds them, so most of the sends wait in the ring.")
    print("Each client's socket is connected, so what it counts came from the address it sent to. In the last row")
    print("two clients, each at another of the host's addresses, are answered at once through the one socket.\n")
    print("| Clients connected to | Replies sent to each | Arrived at each | Order of arrival | Seconds | dropped | io_errors |")
    print("|---|---|---|---|---|---|---|")
    for dsts in (("10.9.0.1",), ("10.9.0.100",), ("10.9.0.1", "10.9.0.100")):
        netlab.ns("H", "tc qdisc add dev ha root tbf rate 64kbit burst 1540 latency 600s")
        before = metrics()
        clients = []
        for dst in dsts:
            c, to = facts.client("remote4")
            c.connect(to(dst, P_SLOW))
            c.send(b"burst:40:1200")
            clients.append(c)
        got, t0, last = {c: [] for c in clients}, time.time(), time.time()
        while min(len(g) for g in got.values()) < 40 and time.time() - last < 5:
            r, _, _ = select.select(clients, [], [], 0.5)
            for c in r:
                got[c].append(int(c.recv(4096)[1:4]))
                last = time.time()
        took = last - t0
        for c in clients:
            c.close()
        netlab.ns("H", "tc qdisc del dev ha root")
        after = metrics()
        d = lambda k: after.get(k, 0) - before.get(k, 0)
        orders = ["as sent" if g == sorted(g) else " ".join(str(i) for i in g) for g in got.values()]
        order = orders[0] if len(set(orders)) == 1 else "; ".join(orders)
        if len(dsts) > 1 and order != "as sent":
            order = "not as sent, %s" % ("the same for both" if len(set(orders)) == 1 else "and not the same for both")
        print("| %s | 40 | %s | %s | %.1f | %d | %d |" % (", ".join("`%s`" % x for x in dsts), ", ".join(str(len(g)) for g in got.values()), order, took, d(b"zl4_udp_dropped"), d(b"zl4_io_errors")))
    print()


def part5():
    print("## Part 5: rules in front of the proxy\n")
    if not shutil.which("iptables"):
        print("Not run: no iptables on this machine.\n")
        return
    # Three destinations the host does not own, routed to it by R.
    for net in ("10.66.0.0/24", "10.55.0.0/24"):
        netlab.ns("R", "ip route add %s via 10.9.0.1" % net)
    netlab.ns("H", "iptables -t nat -A PREROUTING -p udp -d 10.66.0.1 --dport %d -j DNAT --to-destination 10.9.0.1:%d" % (P_ANY4, P_ANY4))
    netlab.ns("H", "iptables -t nat -A PREROUTING -p udp -d 10.66.0.2 --dport %d -j DNAT --to-destination 10.9.0.100:%d" % (P_ANY4, P_ANY4))
    netlab.ns("H", "iptables -t mangle -A PREROUTING -p udp -d 10.55.0.0/24 --dport %d -j TPROXY --on-port %d --tproxy-mark 1" % (P_TPROXY, P_TPROXY))
    netlab.ns("H", "ip rule add fwmark 1 lookup 100")
    netlab.ns("H", "ip route add local 0.0.0.0/0 dev lo table 100")
    print("| Rule on the host | Client sent to | Reply came from | Connected client |")
    print("|---|---|---|---|")
    for rule, dst, port in (("DNAT to the first address, `10.9.0.1`", "10.66.0.1", P_ANY4),
                            ("DNAT to the second address, `10.9.0.100`", "10.66.0.2", P_ANY4),
                            ("TPROXY to a listener with `transparent on`, same port", "10.55.0.9", P_TPROXY)):
        src, _ = unconnected("remote4", dst, port)
        print("| %s | `%s` | %s | %s |" % (rule, dst, src, connected("remote4", dst, port)))
    print("\n`%s`\n" % counters())


def part6():
    print("## Part 6: the address is removed while a reply to it is still owed\n")
    print("The backend answers one second after the request. The address goes in between.\n")
    print("| Listener | Address | Reply | io_errors, before and after |")
    print("|---|---|---|---|")
    for name, port, family, dst, cmd in (("`0.0.0.0`", P_ANY4, socket.AF_INET, "10.9.0.100", "ip addr del 10.9.0.100/24 dev ha"),
                                         ("`[::]`", P_ANY6, socket.AF_INET6, "fd00:9::100", "ip -6 addr del fd00:9::100/64 dev ha")):
        c = netlab.sock("C", family)
        c.settimeout(2.5)
        e0 = metrics().get(b"zl4_io_errors", -1)
        c.sendto(b"later:1", (dst, port))
        time.sleep(0.3)
        netlab.ns("H", cmd)
        try:
            data, src = c.recvfrom(4096)
            got = "arrived from %s" % src[0]
        except socket.timeout:
            got = "nothing arrived"
        print("| %s | `%s`, then `%s` | %s | %d, %d |" % (name, dst, cmd, got, e0, metrics().get(b"zl4_io_errors", -1)))
        c.close()
    print()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("zl4")
    ap.add_argument("--workers", type=int, default=1)
    ap.add_argument("--rounds", type=int, default=5)
    a = ap.parse_args()
    if os.geteuid() != 0:
        sys.exit("needs root")
    zl4 = os.path.abspath(a.zl4)
    p = None
    try:
        netlab.up()
        backend()
        # zl4 joins no group. Another socket on the host does, as mDNS or a routing daemon would,
        # and a wildcard socket on any port is then handed that group's datagrams too.
        ha = netlab.ifindex("H", "ha")
        j4 = netlab.sock("H", socket.AF_INET, ("0.0.0.0", 24998))
        j4.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, struct.pack("=4s4sI", socket.inet_aton(facts.MC4), socket.inet_aton("0.0.0.0"), ha))
        j6 = netlab.sock("H", socket.AF_INET6, ("::", 24997))
        j6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, socket.inet_pton(socket.AF_INET6, facts.MC6) + struct.pack("=I", ha))
        d = tempfile.mkdtemp(prefix="zl4-e2e-")
        p = start(zl4, a.workers, d)
        version = subprocess.run([zl4, "--version"], capture_output=True, text=True).stdout.split(" -D")[0].strip()
        print("# kernel=%s  %s  workers=%d\n" % (os.uname().release, version, a.workers))
        for line in open(os.path.join(d, "zl4.log")):
            if "wildcard" in line or "datagrams are relayed" in line:
                print("    " + line.strip())
        print()
        part1()
        part2()
        part3(a.workers, a.rounds)
        part4()
        part5()
        part6()
        alive = p.poll() is None
        p.send_signal(signal.SIGTERM)
        try:
            rc = p.wait(timeout=20)
        except subprocess.TimeoutExpired:
            p.kill()
            rc = "TIMEOUT (killed: %s)" % p.wait()
        print("zl4 still running at the end: %s; exit status after SIGTERM: %s" % ("yes" if alive else "NO", rc))
    finally:
        if p and p.poll() is None:
            p.kill()
            p.wait()
        netlab.down()


if __name__ == "__main__":
    main()
