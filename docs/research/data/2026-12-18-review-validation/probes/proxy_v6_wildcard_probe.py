#!/usr/bin/env python3
"""The PROXY v2 header a TCP listener on [::] sends, for a client that arrives
over IPv6 and for one that arrives over IPv4 on the same dual-stack socket.
  proxy_v6_wildcard_probe.py <zl4>
"""
import ipaddress, os, signal, socket, struct, subprocess, sys, tempfile, time

ZL4 = sys.argv[1]
d = tempfile.mkdtemp(prefix="zl4pp6-")
be = socket.socket(); be.bind(("127.0.0.1", 0)); be.listen(8)
s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM); s.bind(("::1", 0)); lp = s.getsockname()[1]; s.close()
open(d + "/c", "w").write("workers 1\naffinity off\nbuffers 64\nbuffer_size 4096\nmax_conns 64\nlisten tcp [::]:%d {\n  proxy_protocol v2\n  server 127.0.0.1:%d\n}\n" % (lp, be.getsockname()[1]))
p = subprocess.Popen([ZL4, "-c", d + "/c"], stdout=open(d + "/log", "w"), stderr=subprocess.STDOUT)
time.sleep(0.6)
assert p.poll() is None, open(d + "/log").read()
name = os.path.basename(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(ZL4)))))
print("# %s kernel=%s listener=[::]:%d" % (name, os.uname().release, lp))
for fam, host in ((socket.AF_INET6, "::1"), (socket.AF_INET, "127.0.0.1"), (socket.AF_INET, "127.0.0.2")):
    c = socket.socket(fam, socket.SOCK_STREAM); c.settimeout(2); c.connect((host, lp))
    u, _ = be.accept(); u.settimeout(2)
    c.sendall(b"x")
    h = b""
    while len(h) < 16: h += u.recv(16 - len(h))
    ln = struct.unpack("!H", h[14:16])[0]
    body = b""
    while len(body) < ln: body += u.recv(ln - len(body))
    kind = {0x11: "TCP4", 0x21: "TCP6", 0x00: "LOCAL/UNSPEC"}.get(h[13], hex(h[13]))
    if h[13] == 0x21:
        src, dst = ipaddress.IPv6Address(body[0:16]), ipaddress.IPv6Address(body[16:32]); sp, dp = struct.unpack("!HH", body[32:36])
    elif h[13] == 0x11:
        src, dst = ipaddress.IPv4Address(body[0:4]), ipaddress.IPv4Address(body[4:8]); sp, dp = struct.unpack("!HH", body[8:12])
    else:
        src = dst = sp = dp = None
    print("client connected to %-10s header: %s src=%s:%s dst=%s:%s" % (host, kind, src, sp, dst, dp))
    c.close(); u.close()
p.send_signal(signal.SIGTERM); p.wait(timeout=15)
