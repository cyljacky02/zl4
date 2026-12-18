#!/usr/bin/env python3
"""How long does a stop take with one live UDP session?  drain_time.py <zl4> [drain_timeout_s]"""
import os, signal, socket, subprocess, sys, tempfile, time
zl4 = sys.argv[1]; dt = int(sys.argv[2]) if len(sys.argv) > 2 else 4
d = tempfile.mkdtemp(prefix="zl4dt-")
be = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); be.bind(("127.0.0.1", 0)); be.settimeout(1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 0)); lp = s.getsockname()[1]; s.close()
open(d + "/c", "w").write("workers 1\naffinity off\nbuffers 64\nbuffer_size 4096\ndrain_timeout %ds\nlisten udp 127.0.0.1:%d {\n  server 127.0.0.1:%d\n}\n" % (dt, lp, be.getsockname()[1]))
times = []
for _ in range(5):
    p = subprocess.Popen([zl4, "-c", d + "/c"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); time.sleep(0.5)
    c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.sendto(b"x", ("127.0.0.1", lp)); be.recvfrom(10)
    t0 = time.time(); p.send_signal(signal.SIGTERM); rc = p.wait(timeout=dt + 10); times.append(time.time() - t0); c.close()
print("%s kernel=%s drain_timeout=%ds, one live UDP session, 5 stops: min %.3fs max %.3fs exit=%s" % (os.path.basename(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(zl4))))), os.uname().release, dt, min(times), max(times), rc))
