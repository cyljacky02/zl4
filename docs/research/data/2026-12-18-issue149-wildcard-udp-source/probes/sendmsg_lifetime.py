#!/usr/bin/env python3
"""Runs sendmsg_lifetime.c: which user memory does io_uring read again when a
SENDMSG had to wait for room in the send buffer?

  cc -O2 sendmsg_lifetime.c -o /tmp/sendmsg_lifetime -luring
  sudo python3 sendmsg_lifetime.py /tmp/sendmsg_lifetime

H's link to R is slowed to one datagram about every 1.2 s, so the datagrams
that fill the send buffer stay charged to the socket and the SENDMSG parks.
The receiver in C listens on two ports and reports the datagram that is not
one of the fillers: its source address, the port it came to, and its bytes.
"""
import os, select, socket, subprocess, sys, time
import netlab

PORT = 24871
NAMED, OTHER = "10.9.0.100", "10.9.0.1"


def main():
    if os.geteuid() != 0:
        sys.exit("needs root")
    exe = os.path.abspath(sys.argv[1])
    try:
        netlab.up()
        # A token bucket slow enough that the fillers queue; any qdisc that holds packets would do.
        netlab.ns("H", "tc qdisc add dev ha root tbf rate 8kbit burst 1540 latency 60s")
        print("# kernel=%s  named source %s, other source %s, destination port %d\n" % (os.uname().release, NAMED, OTHER, PORT))
        print("| Overwritten while parked | Sender | Arrived from | On port | Payload |")
        print("|---|---|---|---|---|")
        for which in ("none", "control", "name", "iov", "hdr", "payload"):
            rx = [netlab.sock("C", socket.AF_INET, ("10.7.0.2", PORT + i)) for i in (0, 1)]
            netlab.enter("H")
            out = subprocess.run([exe, "10.7.0.2", str(PORT), NAMED, OTHER, which], capture_output=True, text=True, timeout=120).stdout.strip()
            # The datagram waits behind the fillers still queued on the slow link.
            got, deadline = [], time.time() + 30
            while time.time() < deadline:
                r, _, _ = select.select(rx, [], [], 0.2)
                for s in r:
                    data, src = s.recvfrom(2048)
                    if data[:1] != b"F":
                        got.append((src[0], s.getsockname()[1], data[:1].decode() * 2 + ".. (%d bytes)" % len(data)))
                        deadline = min(deadline, time.time() + 0.5)
            for s in rx:
                s.close()
            if not got:
                got = [("nothing", "", "")]
            for g in got:
                print("| %s | %s | %s | %s | %s |" % (which, out, g[0], g[1], g[2]))
            # Let the fillers of this round leave the link before the next.
            time.sleep(4)
    finally:
        netlab.down()


if __name__ == "__main__":
    main()
