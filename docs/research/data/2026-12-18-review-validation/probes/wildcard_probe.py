#!/usr/bin/env python3
"""Does a wildcard-bound UDP listener answer from the address the client used?

A client sends to <alt>:port (an address the host owns that is not the one the
kernel would pick as source for the route back). A connected client socket only
accepts a reply whose source is <alt>:port; an unconnected one reports what
source it saw.

  wildcard_probe.py <zl4> [--family 4|6]
"""
import argparse, os, signal, socket, subprocess, sys, tempfile, threading, time


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("zl4")
    ap.add_argument("--family", type=int, default=4)
    ap.add_argument("--alt", default=None)
    a = ap.parse_args()
    fam = socket.AF_INET6 if a.family == 6 else socket.AF_INET
    lo = "::1" if a.family == 6 else "127.0.0.1"
    wild = "[::]" if a.family == 6 else "0.0.0.0"
    alt = a.alt or ("::1" if a.family == 6 else "127.0.0.2")
    lop = "[::1]" if a.family == 6 else lo

    be = socket.socket(fam, socket.SOCK_DGRAM)
    be.bind((lo, 0))

    def echo():
        while True:
            d, addr = be.recvfrom(65536)
            be.sendto(b"pong:" + d, addr)

    threading.Thread(target=echo, daemon=True).start()
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.bind((lo, 0))
    lport = s.getsockname()[1]
    s.close()
    d = tempfile.mkdtemp(prefix="zl4wild-")
    conf = os.path.join(d, "zl4.conf")
    open(conf, "w").write("workers 1\naffinity off\nbuffers 64\nbuffer_size 4096\nlisten udp %s:%d {\n  server %s:%d\n}\n" % (wild, lport, lop, be.getsockname()[1]))
    p = subprocess.Popen([a.zl4, "-c", conf], stdout=open(os.path.join(d, "log"), "w"), stderr=subprocess.STDOUT)
    time.sleep(0.6)
    if p.poll() is not None:
        print("zl4 failed:", open(os.path.join(d, "log")).read())
        return 2
    print("# kernel=%s listener=%s:%d client sends to %s:%d" % (os.uname().release, wild, lport, alt, lport))
    for dst in (lo, alt):
        # unconnected: what source does the reply carry?
        c = socket.socket(fam, socket.SOCK_DGRAM)
        c.settimeout(1.0)
        c.sendto(b"ping", (dst, lport))
        try:
            data, src = c.recvfrom(100)
            seen = "%s:%d" % (src[0], src[1])
        except socket.timeout:
            seen = "nothing"
        c.close()
        # connected: the usual client; the kernel filters on the peer address.
        c = socket.socket(fam, socket.SOCK_DGRAM)
        c.settimeout(1.0)
        c.connect((dst, lport))
        c.send(b"ping")
        try:
            got = c.recv(100)
            conn = "received %r" % got
        except socket.timeout:
            conn = "TIMEOUT (reply did not come from %s)" % dst
        except OSError as e:
            conn = "error %s" % e
        c.close()
        print("sent to %-12s unconnected client saw reply from %-22s connected client: %s" % (dst, seen, conn))
    p.send_signal(signal.SIGTERM)
    p.wait(timeout=15)
    return 0


if __name__ == "__main__":
    sys.exit(main())
