#!/usr/bin/env python3
"""`health_send` against a real server: two dnsmasq instances behind zl4.

The other probes use a backend written for them, which answers anything. This
one asks whether the datagram the README gives for DNS is one a DNS server
answers, and whether zl4's check follows a real server going away and coming
back.

  dns_probe.py <zl4>          (needs dnsmasq on PATH)
"""
import os, signal, socket, subprocess, sys, tempfile, time

ZL4 = sys.argv[1]
QUERY = bytes.fromhex("5a4c010000010000000000000000020001")     # id 5a4c, RD, one question: . NS IN
D = tempfile.mkdtemp(prefix="zl4dns-")


def port():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def dnsmasq(p):
    return subprocess.Popen(["dnsmasq", "--keep-in-foreground", "--port=%d" % p, "--listen-address=127.0.0.1", "--bind-interfaces",
                             "--no-resolv", "--no-hosts", "--pid-file=", "--user=root"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def ask(p, n=1):
    got = 0; last = b""
    for _ in range(n):
        c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.settimeout(0.5); c.sendto(QUERY, ("127.0.0.1", p))
        try: last = c.recv(512); got += 1
        except socket.timeout: pass
        c.close()
    return got, last


def lines(log, word):
    return [l.split("] ", 1)[-1] for l in open(log).read().splitlines() if word in l]


def until(cond, seconds):
    end = time.time() + seconds
    while time.time() < end:
        if cond(): return True
        time.sleep(0.05)
    return cond()


print("# kernel=%s %s; %s" % (os.uname().release, subprocess.run([ZL4, "-V"], capture_output=True, text=True).stdout.split(" -D")[0].strip(),
                               subprocess.run(["dnsmasq", "--version"], capture_output=True, text=True).stdout.splitlines()[0]))
p1, p2, lp = port(), port(), port()
d1, d2 = dnsmasq(p1), dnsmasq(p2); time.sleep(0.5)
got, reply = ask(p1)
print("the README's DNS datagram, sent straight to dnsmasq: %d answer, %d bytes, same id: %s, QR bit set: %s, rcode %d"
      % (got, len(reply), reply[:2] == QUERY[:2], bool(reply[2] & 0x80) if reply else None, reply[3] & 15 if reply else -1))
conf = D + "/conf"; log = D + "/log"
open(conf, "w").write("workers 1\naffinity off\nbuffers 64\nbuffer_size 4096\nlisten udp 127.0.0.1:%d {\n  balance round_robin\n  health on\n"
                      "  health_send %s\n  health_interval 200ms\n  health_timeout 100ms\n  health_rise 2\n  health_fall 2\n"
                      "  server 127.0.0.1:%d\n  server 127.0.0.1:%d\n}\n" % (lp, QUERY.hex(), p1, p2))
z = subprocess.Popen([ZL4, "-c", conf], stdout=open(log, "w"), stderr=subprocess.STDOUT); time.sleep(2.0)
ok = True
a, _ = ask(lp, 20); down = len(lines(log, "is DOWN"))
print("both servers running, 2 s of checks: %d of 20 queries through zl4 answered, DOWN lines %d" % (a, down)); ok &= a == 20 and down == 0
d2.send_signal(signal.SIGTERM); d2.wait()
gone = until(lambda: len(lines(log, "is DOWN")) == 1, 3.0); a, _ = ask(lp, 20)
print("one dnsmasq stopped: %s; %d of 20 queries answered" % ((lines(log, "is DOWN") or ["no DOWN line"])[0], a)); ok &= gone and a == 20
d2 = dnsmasq(p2)
back = until(lambda: len(lines(log, "is UP")) == 1, 3.0); a, _ = ask(lp, 20)
print("it is started again: %s; %d of 20 queries answered" % ((lines(log, "is UP") or ["no UP line"])[0], a)); ok &= back and a == 20
z.send_signal(signal.SIGTERM); z.wait(timeout=15); d1.kill(); d2.kill()
print("# %s" % ("OK" if ok else "NOT OK"))
sys.exit(0 if ok else 1)
