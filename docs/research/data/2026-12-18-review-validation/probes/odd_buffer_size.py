#!/usr/bin/env python3
"""Does a UDP listener survive a buffer_size that is not a multiple of four?
Run against a Debug build: odd_buffer_size.py <zl4> <buffer_size>"""
import os, signal, socket, subprocess, sys, tempfile, time
zl4, bs = sys.argv[1], int(sys.argv[2])
d = tempfile.mkdtemp()
be = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); be.bind(("127.0.0.1", 0)); be.settimeout(0.5)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 0)); lp = s.getsockname()[1]; s.close()
open(d + "/c", "w").write("workers 1\naffinity off\nbuffers 64\nbuffer_size %d\nlisten udp 127.0.0.1:%d {\n  server 127.0.0.1:%d\n}\n" % (bs, lp, be.getsockname()[1]))
p = subprocess.Popen([zl4, "-c", d + "/c"], stdout=open(d + "/log", "w"), stderr=subprocess.STDOUT); time.sleep(0.6)
c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); got = 0
for i in range(4):
    c.sendto(b"datagram %d" % i, ("127.0.0.1", lp))
    try: be.recvfrom(100); got += 1
    except socket.timeout: pass
alive = p.poll() is None
if alive: p.send_signal(signal.SIGTERM)
rc = p.wait(timeout=15)
log = open(d + "/log").read()
print("buffer_size %d: %d of 4 requests relayed, alive after=%s exit=%s panic=%s" % (bs, got, alive, rc, [l for l in log.splitlines() if "panic" in l or "alignment" in l][:1]))
