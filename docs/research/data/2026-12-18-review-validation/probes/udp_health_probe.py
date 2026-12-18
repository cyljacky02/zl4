#!/usr/bin/env python3
"""What `health on` does on a UDP listener whose backends speak only UDP.

Two UDP backends, both answering. Only the first also has a TCP listener on
its port. With `health on`, where do 40 new flows go?

  udp_health_probe.py <zl4>
"""
import os, signal, socket, subprocess, sys, tempfile, threading, time

ZL4 = sys.argv[1]
D = tempfile.mkdtemp(prefix="zl4health-")


def backend():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 0))
    count = [0]
    def loop():
        while True:
            d, a = s.recvfrom(100); count[0] += 1; s.sendto(b"ok", a)
    threading.Thread(target=loop, daemon=True).start()
    return s.getsockname()[1], count


def run(health):
    p1, c1 = backend(); p2, c2 = backend()
    tcp = socket.socket(); tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); tcp.bind(("127.0.0.1", p1)); tcp.listen(8)   # only backend 1 accepts TCP
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 0)); lp = s.getsockname()[1]; s.close()
    conf = D + "/c-%s" % health
    open(conf, "w").write("workers 1\naffinity off\nbuffers 64\nbuffer_size 4096\nlisten udp 127.0.0.1:%d {\n  balance round_robin\n%s  server 127.0.0.1:%d\n  server 127.0.0.1:%d\n}\n"
                          % (lp, "  health on\n  health_interval 200ms\n  health_timeout 100ms\n  health_fall 2\n" if health else "", p1, p2))
    log = D + "/log-%s" % health
    p = subprocess.Popen([ZL4, "-c", conf], stdout=open(log, "w"), stderr=subprocess.STDOUT)
    time.sleep(2.0)
    answered = 0
    for _ in range(40):
        c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.settimeout(0.5)
        c.sendto(b"q", ("127.0.0.1", lp))
        try: c.recv(10); answered += 1
        except socket.timeout: pass
        c.close()
    p.send_signal(signal.SIGTERM); p.wait(timeout=15); tcp.close()
    down = [l for l in open(log).read().splitlines() if "DOWN" in l]
    print("health %-3s: 40 new flows -> backend 1 (also accepts TCP): %2d, backend 2 (UDP only): %2d, answered %d; log: %s"
          % ("on" if health else "off", c1[0], c2[0], answered, down[0] if down else "no backend marked down"))


print("# kernel=%s zl4=%s" % (os.uname().release, subprocess.run([ZL4, "-V"], capture_output=True, text=True).stdout.strip()[:36]))
run(False)
run(True)
