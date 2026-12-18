#!/usr/bin/env python3
"""Established UDP flows when a backend dies, over a link where ICMP is rate-limited.

Loopback answers every datagram to a closed port with an ICMP error. A real
link does not: Linux sends a burst of six and then about one a second to each
destination (icmp_ratelimit). This probe puts the backends in another network
namespace, behind a veth pair, so the limit applies.

200 client sockets each send every 200 ms through zl4 (round robin over two
backends, so 100 flows each). Then backend 2 dies, in one of two ways:

  closed   its UDP port closes (and its TCP port, where the build checks that)
  silent   it stops answering; its UDP port stays open

How many of backend 2's flows are being answered again 1, 2, 5, 10 and 20
seconds later?

  sudo python3 udp_flows_veth.py <zl4> closed|silent [--no-tcp] [--health-send] [--workers N]

--no-tcp: the backends accept no TCP at all (UDP-only servers).
--health-send: the listener names `health_send 70696e67` (ADR-0029). Without it the
block says `health on` alone, which is what a build before the fix checks over TCP
and a build with the fix refuses.
"""
import os, re, select, signal, socket, subprocess, sys, tempfile, time

A, B = "zf156a", "zf156b"
P1, P2, LP = 7101, 7102, 5300
FLOWS, EVERY = 200, 0.2


def sh(cmd, check=True):
    return subprocess.run(cmd, shell=True, check=check, capture_output=True, text=True).stdout.strip()


def teardown():
    sh("ip netns del %s" % A, check=False); sh("ip netns del %s" % B, check=False)


def setup():
    teardown()
    sh("ip netns add %s && ip netns add %s" % (A, B))
    sh("ip link add vf156a type veth peer name vf156b")
    sh("ip link set vf156a netns %s && ip link set vf156b netns %s" % (A, B))
    sh("ip -n %s addr add 10.9.1.1/24 dev vf156a && ip -n %s link set vf156a up && ip -n %s link set lo up" % (A, A, A))
    sh("ip -n %s addr add 10.9.1.2/24 dev vf156b && ip -n %s link set vf156b up && ip -n %s link set lo up" % (B, B, B))


def backend(flag, tcp):
    """Runs in namespace B: two UDP servers that answer with their port, until the flag file says how backend 2 dies."""
    u = {}
    t = {}
    for p in (P1, P2):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("10.9.1.2", p)); u[p] = s
        if tcp:
            l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); l.bind(("10.9.1.2", p)); l.listen(64); t[p] = l
    silent = False
    while True:
        r, _, _ = select.select(list(u.values()), [], [], 0.02)
        for s in r:
            d, a = s.recvfrom(2048)
            p = s.getsockname()[1]
            if not (silent and p == P2): s.sendto(b"r%d" % p, a)
        if os.path.exists(flag) and P2 in u and not silent:
            how = open(flag).read().strip()
            if P2 in t: t.pop(P2).close()
            if how == "closed": u.pop(P2).close()
            else: silent = True


def inner(zl4, how, tcp, flag, probe, workers):
    d = tempfile.mkdtemp(prefix="zl4flows-")
    conf = d + "/conf"; log = d + "/log"
    open(conf, "w").write(
        "workers %s\naffinity off\nbuffers 1024\nbuffer_size 4096\n" % workers +
        "listen udp 10.9.1.1:%d {\n  balance round_robin\n  health on\n%s  health_interval 1s\n  health_timeout 500ms\n"
        "  health_rise 2\n  health_fall 2\n  server 10.9.1.2:%d\n  server 10.9.1.2:%d\n}\n" % (LP, "  health_send 70696e67\n" if probe else "", P1, P2))
    z = subprocess.Popen([zl4, "-c", conf], stdout=open(log, "w"), stderr=subprocess.STDOUT)
    time.sleep(1.0)
    if z.poll() is not None: raise SystemExit("zl4 did not start:\n" + open(log).read())

    socks = []
    for _ in range(FLOWS):
        c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.setblocking(False); c.connect(("10.9.1.1", LP)); socks.append(c)
    last = [None] * FLOWS          # (time, port) of each flow's latest reply
    by_fd = {c.fileno(): i for i, c in enumerate(socks)}
    p = select.poll()
    for c in socks: p.register(c, select.POLLIN)

    def turn(seconds):
        end = time.time() + seconds
        while time.time() < end:
            for c in socks:
                try: c.send(b"q")
                except OSError: pass
            stop = time.time() + EVERY
            while True:
                left = stop - time.time()
                if left <= 0: break
                for fd, _ev in p.poll(int(left * 1000)):
                    try: data = socks[by_fd[fd]].recv(64)
                    except OSError: continue
                    last[by_fd[fd]] = (time.time(), int(data[1:]))

    turn(3.0)
    on2 = [i for i in range(FLOWS) if last[i] and last[i][1] == P2]
    on1 = [i for i in range(FLOWS) if last[i] and last[i][1] == P1]
    downs0 = open(log).read().count("is DOWN")
    print("before: %d flows answered by backend 1, %d by backend 2, %d by nobody; DOWN lines so far %d"
          % (len(on1), len(on2), FLOWS - len(on1) - len(on2), downs0)); sys.stdout.flush()
    open(flag, "w").write(how); t0 = time.time()
    done = 0.0
    for mark in (1, 2, 5, 10, 20):
        turn(mark - done); done = mark
        fresh = time.time() - 3 * EVERY
        moved = sum(1 for i in on2 if last[i][0] > t0 and last[i][1] == P1 and last[i][0] >= fresh)
        ok1 = sum(1 for i in on1 if last[i][0] >= fresh)
        txt = open(log).read()
        print("%2d s after backend 2 %s: %3d of its %d flows are answered again; backend 1's own flows still answered: %d of %d; DOWN lines %d, UP lines %d"
              % (mark, "went silent" if how == "silent" else "closed its port", moved, len(on2), ok1, len(on1),
                 txt.count("is DOWN") - downs0, txt.count("is UP"))); sys.stdout.flush()
    print("zl4 log, health lines: " + " | ".join(l.split("] ", 1)[-1] for l in open(log).read().splitlines() if "is DOWN" in l or "is UP" in l)[:400])
    z.send_signal(signal.SIGTERM)
    try: z.wait(timeout=15)
    except subprocess.TimeoutExpired: z.kill()


if __name__ == "__main__":
    if sys.argv[1] == "backend":
        backend(sys.argv[2], sys.argv[3] == "tcp"); sys.exit(0)
    if sys.argv[1] == "inner":
        inner(sys.argv[2], sys.argv[3], sys.argv[4] == "tcp", sys.argv[5], sys.argv[6] == "probe", sys.argv[7]); sys.exit(0)
    if os.geteuid() != 0: raise SystemExit("needs root")
    zl4, how = sys.argv[1], sys.argv[2]; tcp = "--no-tcp" not in sys.argv; probe = "--health-send" in sys.argv
    workers = sys.argv[sys.argv.index("--workers") + 1] if "--workers" in sys.argv else "1"
    ver = subprocess.run([zl4, "-V"], capture_output=True, text=True).stdout.strip().split(" -D")[0]
    print("# kernel=%s %s; backends %s; health: %s; backend 2 dies: %s" % (os.uname().release, ver, "also accept TCP" if tcp else "UDP only", "health_send" if probe else "health on alone", how) + ("" if workers == "1" else "; workers %s" % workers)); sys.stdout.flush()
    setup()
    flag = "/tmp/zf156-flag"
    if os.path.exists(flag): os.unlink(flag)
    me = os.path.abspath(__file__)
    b = subprocess.Popen(["ip", "netns", "exec", B, "python3", me, "backend", flag, "tcp" if tcp else "notcp"])
    try:
        time.sleep(0.5)
        subprocess.run(["ip", "netns", "exec", A, "python3", me, "inner", zl4, how, "tcp" if tcp else "notcp", flag, "probe" if probe else "plain", workers])
    finally:
        b.kill(); teardown()
        if os.path.exists(flag): os.unlink(flag)
