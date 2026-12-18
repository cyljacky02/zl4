#!/usr/bin/env python3
"""Replies that name their source, under the two things loopback never does:
a send buffer that is full, and a submission queue that wraps while the
sends it carried are still waiting.

  sudo python3 reply_pressure.py <zl4>

zl4 runs with the smallest submission queue it accepts (128 entries) and a
wildcard listener with the smallest send buffer, behind a 256 kbit/s link.
Three clients, each connected to another of the host's addresses, each ask
for 60 replies of 1,200 bytes at once: 180 sends through one socket, of
which the buffer holds two. The rest wait in the ring, and the queue's 128
entries, each with the header of the reply it carried beside it
(`Worker.replyMsg`), are handed out again while they wait.

Every reply carries its session's tag and its own number. A client counts a
reply only if it came from the address it connected to (the kernel sees to
that), carries its own tag, and has not been seen before.
"""
import os, select, signal, socket, subprocess, sys, tempfile, threading, time
import netlab
import pktinfo_facts as facts
import wildcard_e2e as e2e

PORT, N, SIZE = 24886, 60, 1200
DSTS = ("10.9.0.1", "10.9.0.100", "10.99.0.7")


def backend():
    s = netlab.sock("H", socket.AF_INET, ("127.0.0.1", e2e.BACKEND))

    def loop():
        while True:
            tag, peer = s.recvfrom(65536)
            for i in range(N):
                s.sendto((b"%s|%03d|" % (tag, i)).ljust(SIZE, b"."), peer)

    threading.Thread(target=loop, daemon=True).start()


def main():
    if os.geteuid() != 0:
        sys.exit("needs root")
    zl4 = os.path.abspath(sys.argv[1])
    p = None
    try:
        netlab.up()
        backend()
        d = tempfile.mkdtemp(prefix="zl4-pressure-")
        conf = os.path.join(d, "zl4.conf")
        open(conf, "w").write("workers 1\naffinity off\nbuffers 256\nbuffer_size 4096\nsq_entries 128\nstats 127.0.0.1:%d\n"
                              "listen udp 0.0.0.0:%d {\n  sndbuf 1\n  server 127.0.0.1:%d\n}\n" % (e2e.STATS, PORT, e2e.BACKEND))
        p = subprocess.Popen(["ip", "netns", "exec", netlab.NS["H"], zl4, "-c", conf], stdout=open(os.path.join(d, "log"), "w"), stderr=subprocess.STDOUT)
        time.sleep(0.8)
        version = subprocess.run([zl4, "--version"], capture_output=True, text=True).stdout.split(" -D")[0].strip()
        print("# kernel=%s  %s  sq_entries=128, %d replies of %d bytes to each of %d clients\n" % (os.uname().release, version, N, SIZE, len(DSTS)))
        netlab.ns("H", "tc qdisc add dev ha root tbf rate 256kbit burst 1540 latency 600s")
        before = e2e.metrics()
        clients = {}
        for dst in DSTS:
            c, to = facts.client("remote4")
            c.connect(to(dst, PORT))
            c.send(b"tag-" + dst.encode())
            clients[c] = dst
        got = {dst: [] for dst in DSTS}
        wrong = {dst: 0 for dst in DSTS}
        t0 = last = time.time()
        while min(len(set(g)) for g in got.values()) < N and time.time() - last < 6:
            r, _, _ = select.select(list(clients), [], [], 0.5)
            for c in r:
                dst = clients[c]
                data = c.recv(4096)
                tag, num = data.split(b"|")[:2]
                if tag != b"tag-" + dst.encode() or len(data) != SIZE:
                    wrong[dst] += 1
                else:
                    got[dst].append(int(num))
                last = time.time()
        after = e2e.metrics()
        delta = lambda k: after.get(k, 0) - before.get(k, 0)
        print("| Client connected to | Replies sent to it | Arrived from that address, intact, its own | Seen twice | Another session's, or cut | In the order sent |")
        print("|---|---|---|---|---|---|")
        for dst in DSTS:
            g = got[dst]
            print("| `%s` | %d | %d | %d | %d | %s |" % (dst, N, len(set(g)), len(g) - len(set(g)), wrong[dst], "yes" if g == sorted(g) else "no"))
        print("\nzl4, for the whole run: replies sent %d, sqes %d, dropped %d, io_errors %d, sq_full %d; %.1f s" % (
            delta(b"zl4_udp_packets_down"), delta(b"zl4_sqes"), delta(b"zl4_udp_dropped"), delta(b"zl4_io_errors"), delta(b"zl4_sq_full"), last - t0))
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
