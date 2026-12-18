#!/usr/bin/env python3
"""Does a reply that names its source still get out when the host has to find
its next hop first?

  sudo python3 neighbour_flush.py <zl4>

A reply from an address of another interface is the first packet the host
sends from that address through the route's interface. If the neighbour
entry for the next hop is gone, the host asks for it, and the question it
puts on the wire can carry the reply's source address. Every neighbour table
is emptied before each request here, so the named reply is what triggers the
question. The second half repeats it with strict reverse-path filtering on
the router, which then refuses an ARP request from an address it routes
elsewhere.
"""
import os, signal, subprocess, sys, tempfile, time
import netlab
import wildcard_e2e as e2e

CASES = [("`0.0.0.0`", e2e.P_ANY4, "remote4", "10.9.0.100"), ("`0.0.0.0`", e2e.P_ANY4, "remote4", "10.8.0.1"),
         ("`0.0.0.0`", e2e.P_ANY4, "remote4", "10.99.0.7"), ("`[::]`", e2e.P_ANY6, "remote6", "fd00:9::1"),
         ("`[::]`", e2e.P_ANY6, "remote6", "fd00:8::1"), ("`[::]`", e2e.P_ANY6, "remote6", "fd00:99::7")]


def flush():
    for n in netlab.NS:
        netlab.ns(n, "ip neigh flush all", check=False)
        netlab.ns(n, "ip -6 neigh flush all", check=False)


def main():
    if os.geteuid() != 0:
        sys.exit("needs root")
    zl4 = os.path.abspath(sys.argv[1])
    p = None
    try:
        netlab.up()
        e2e.backend()
        p = e2e.start(zl4, 1, tempfile.mkdtemp(prefix="zl4-nd-"))
        print("# kernel=%s\n" % os.uname().release)
        print("| Router's reverse-path filter | Listener | Client sent to | Connected client, first request after the flush | Second request |")
        print("|---|---|---|---|---|")
        for rp in (0, 1):
            for k in ("all", "default", "ra", "rb", "rc"):
                netlab.ns("R", "sysctl -qw net.ipv4.conf.%s.rp_filter=%d" % (k, rp))
            for name, port, kind, dst in CASES:
                flush()
                first = e2e.connected(kind, dst, port)
                second = e2e.connected(kind, dst, port)
                print("| %s | %s | `%s` | %s | %s |" % ("strict" if rp else "off", name, dst, first, second))
        print("\n`%s`" % e2e.counters())
    finally:
        if p and p.poll() is None:
            p.send_signal(signal.SIGTERM)
            try:
                p.wait(timeout=20)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        netlab.down()


if __name__ == "__main__":
    main()
