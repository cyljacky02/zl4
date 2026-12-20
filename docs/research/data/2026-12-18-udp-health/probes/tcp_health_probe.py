#!/usr/bin/env python3
"""A TCP listener's health check, before and after the change for Issue 156: it should not differ.

Two TCP echo backends, `health on`, `balance round_robin`, one worker. 40
connections; then backend 2 stops listening and 40 more; then it listens
again and 40 more. Prints who took what and the DOWN and UP lines.

  tcp_health_probe.py <zl4>
"""
import os, signal, socket, subprocess, sys, tempfile, threading, time

ZL4 = sys.argv[1]
D = tempfile.mkdtemp(prefix="zl4tcp-")


class Backend:
    def __init__(self, port=0):
        self.count = 0; self.open(port)

    def open(self, port=0):
        self.l = socket.socket(); self.l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.l.bind(("127.0.0.1", port)); self.l.listen(64); self.port = self.l.getsockname()[1]
        threading.Thread(target=self.loop, args=(self.l,), daemon=True).start()

    def loop(self, l):
        while True:
            try: c, _ = l.accept()
            except OSError: return
            try:
                d = c.recv(64)
                if d == b"q": self.count += 1; c.sendall(b"r%d" % self.port)   # a health check sends nothing
            except OSError: pass
            c.close()

    def close(self):
        try: self.l.shutdown(socket.SHUT_RDWR)
        except OSError: pass
        self.l.close()


def conns(lp, n):
    ok = 0
    for _ in range(n):
        try:
            c = socket.create_connection(("127.0.0.1", lp), timeout=1); c.sendall(b"q")
            if c.recv(64): ok += 1
            c.close()
        except OSError: pass
    return ok


def health_lines(log):
    return [l.split("] ", 1)[-1].split(":")[0].replace(l.split("backend ")[-1].split(" is ")[0], "<addr>") for l in open(log).read().splitlines() if " is DOWN" in l or " is UP" in l]


def until(cond, seconds):
    end = time.time() + seconds
    while time.time() < end:
        if cond(): return True
        time.sleep(0.05)
    return cond()


b1, b2 = Backend(), Backend()
s = socket.socket(); s.bind(("127.0.0.1", 0)); lp = s.getsockname()[1]; s.close()
conf = D + "/conf"; log = D + "/log"
open(conf, "w").write("workers 1\naffinity off\nbuffers 64\nbuffer_size 4096\nlisten tcp 127.0.0.1:%d {\n  balance round_robin\n  health on\n"
                      "  health_interval 200ms\n  health_timeout 100ms\n  health_rise 2\n  health_fall 2\n  server 127.0.0.1:%d\n  server 127.0.0.1:%d\n}\n" % (lp, b1.port, b2.port))
z = subprocess.Popen([ZL4, "-c", conf], stdout=open(log, "w"), stderr=subprocess.STDOUT); time.sleep(1.5)
print("# kernel=%s %s" % (os.uname().release, subprocess.run([ZL4, "-V"], capture_output=True, text=True).stdout.split(" -D")[0].strip()))
a = conns(lp, 40); print("both listening:        %d of 40 answered, backend 1 took %d, backend 2 took %d, health lines %r" % (a, b1.count, b2.count, health_lines(log)))
c1, c2 = b1.count, b2.count; b2.close(); until(lambda: len(health_lines(log)) >= 1, 3.0)
a = conns(lp, 40); print("backend 2 not listening: %d of 40 answered, backend 1 took %d, backend 2 took %d, health lines %r" % (a, b1.count - c1, b2.count - c2, health_lines(log)))
c1, c2 = b1.count, b2.count; b2.open(b2.port); until(lambda: len(health_lines(log)) >= 2, 3.0)
a = conns(lp, 40); print("backend 2 listening again: %d of 40 answered, backend 1 took %d, backend 2 took %d, health lines %r" % (a, b1.count - c1, b2.count - c2, health_lines(log)))
z.send_signal(signal.SIGTERM); z.wait(timeout=15)
