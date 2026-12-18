#!/usr/bin/env python3
"""A wrong DOWN under overload: what it does to established flows, and how it ends.

A `health_send` probe is one more datagram to its backend. A backend that is
dropping datagrams because it has more than it can serve drops probes too,
and `health_fall` of them in a row mark it DOWN though it is alive. Since
ADR-0029 that moves its established flows onto the other backends.

Two backends, each a process that serves at most `capacity` datagrams a
second from a small receive buffer (what does not fit is dropped by the
kernel, probes included). 100 client sockets send 400 datagrams a second in
all through zl4: `balance round_robin`, one worker, `health_send`,
`health_interval 1s`, `health_timeout 500ms`, `health_rise 2`, `health_fall 3`.

Three phases: 15 s with capacity 450 each (load 200 each); 60 s of overload;
45 s with capacity 450 each again.

  one   backend 2's capacity falls to 60. Backend 1 could serve every flow.
  all   both fall to 150. Together they can serve 300 of the 400.

  udp_overload.py <zl4> one|all

Run it on a build with the change and on one in which sessions do not move
(mutate.py move), to see what moving them costs or saves.
"""
import multiprocessing as mp, os, re, select, signal, socket, subprocess, sys, tempfile, time, urllib.request

ZL4, SHAPE = sys.argv[1], sys.argv[2]
FLOWS, RATE = 100, 400
NORMAL, PHASES = 450.0, [("normal", 15), ("overload", 60), ("recovery", 45)]
OVER = {"one": (450.0, 60.0), "all": (150.0, 150.0)}[SHAPE]


def backend(sock, capacity, served):
    while True:
        d, a = sock.recvfrom(256)
        time.sleep(1.0 / capacity.value)
        served.value += 1
        try: sock.sendto(b"r%d" % sock.getsockname()[1], a)
        except OSError: pass


def main():
    ctx = mp.get_context("fork")
    socks, caps, served, procs = [], [], [], []
    for _ in range(2):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16 * 1024)
        s.bind(("127.0.0.1", 0)); socks.append(s)
        caps.append(ctx.Value("d", NORMAL)); served.append(ctx.Value("L", 0))
        p = ctx.Process(target=backend, args=(s, caps[-1], served[-1]), daemon=True); p.start(); procs.append(p)
    ports = [s.getsockname()[1] for s in socks]

    t = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); t.bind(("127.0.0.1", 0)); lp = t.getsockname()[1]; t.close()
    t = socket.socket(); t.bind(("127.0.0.1", 0)); sp = t.getsockname()[1]; t.close()
    d = tempfile.mkdtemp(prefix="zl4over-"); conf, log = d + "/conf", d + "/log"
    open(conf, "w").write(
        "workers 1\naffinity off\nbuffers 1024\nbuffer_size 4096\nstats 127.0.0.1:%d\nlisten udp 127.0.0.1:%d {\n  balance round_robin\n"
        "  health on\n  health_send 70696e67\n  health_interval 1s\n  health_timeout 500ms\n  health_rise 2\n  health_fall 3\n"
        "  server 127.0.0.1:%d\n  server 127.0.0.1:%d\n}\n" % (sp, lp, ports[0], ports[1]))
    z = subprocess.Popen([ZL4, "-c", conf], stdout=open(log, "w"), stderr=subprocess.STDOUT); time.sleep(1.5)
    if z.poll() is not None: raise SystemExit("zl4 did not start: " + open(log).read()[:300])

    def moved():
        try: txt = urllib.request.urlopen("http://127.0.0.1:%d/metrics" % sp, timeout=2).read().decode()
        except Exception: return "?"
        m = re.search(r"^zl4_udp_sessions_moved (\d+)$", txt, re.M); return int(m.group(1)) if m else "?"

    clients = []
    for _ in range(FLOWS):
        c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.setblocking(False); c.connect(("127.0.0.1", lp)); clients.append(c)
    by_fd = {c.fileno(): i for i, c in enumerate(clients)}
    poll = select.poll()
    for c in clients: poll.register(c, select.POLLIN)
    home = [None] * FLOWS          # the backend that last answered each flow

    ver = subprocess.run([ZL4, "-V"], capture_output=True, text=True).stdout.strip().split(" -D")[0]
    print("# kernel=%s %s; shape %s: capacities in the overload %d and %d datagrams/s; load %d/s over %d flows"
          % (os.uname().release, ver, SHAPE, OVER[0], OVER[1], RATE, FLOWS))
    print("%-9s %5s | %-17s | %-13s | %-9s | %s" % ("phase", "t", "answered of sent", "flows on 1 / 2", "DOWN / UP", "moved"))
    start = time.perf_counter(); nxt = start; k = 0; totals = {}
    for phase, seconds in PHASES:
        a, b = (NORMAL, NORMAL) if phase != "overload" else OVER
        caps[0].value, caps[1].value = a, b
        end = time.perf_counter() + seconds; mark = time.perf_counter() + 5; sent = ans = psent = pans = 0
        while True:
            now = time.perf_counter()
            if now >= nxt:
                try: clients[k % FLOWS].send(b"q"); sent += 1
                except OSError: pass
                k += 1; nxt += 1.0 / RATE
                if nxt < now - 0.5: nxt = now      # fell behind: do not burst to catch up
            for fd, _ev in poll.poll(max(0, int((nxt - time.perf_counter()) * 1000))):
                try: data = clients[by_fd[fd]].recv(64)
                except OSError: continue
                ans += 1; home[by_fd[fd]] = int(data[1:])
            if now >= mark or now >= end:
                txt = open(log).read()
                print("%-9s %5.0f | %5d of %5d %3d%% | %5d / %-5d | %4d / %-2d | %s"
                      % (phase, now - start, ans, sent, 100 * ans // max(1, sent), home.count(ports[0]), home.count(ports[1]),
                         txt.count("is DOWN"), txt.count("is UP"), moved())); sys.stdout.flush()
                psent += sent; pans += ans; sent = ans = 0; mark += 5
                if now >= end: break
        totals[phase] = (pans, psent)
    for phase, _s in PHASES:
        print("# %-8s answered %5d of %5d: %d%%" % ((phase,) + totals[phase] + (100 * totals[phase][0] // max(1, totals[phase][1]),)))
    print("# health lines: " + " | ".join(l.split("] ", 1)[-1].replace("backend 127.0.0.1:%d" % ports[0], "backend 1").replace("backend 127.0.0.1:%d" % ports[1], "backend 2")
                                        for l in open(log).read().splitlines() if " is DOWN" in l or " is UP" in l)[:900])
    z.send_signal(signal.SIGTERM)
    try: z.wait(timeout=15)
    except subprocess.TimeoutExpired: z.kill()
    for p in procs: p.kill()


if __name__ == "__main__":
    main()
