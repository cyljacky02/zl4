#!/usr/bin/env python3
"""Reproduce, with code of my own, two leads the independent verifier raised:
  1. UDP during a graceful drain: are replies delivered, how long does the stop take?
  2. PROXY protocol: what goes on the wire for UDP, and what destination address
     does a wildcard listener announce (TCP and UDP)?
  drain_proxy_probe.py <zl4>
"""
import os, re, signal, socket, struct, subprocess, sys, tempfile, time

ZL4 = sys.argv[1]
D = tempfile.mkdtemp(prefix="zl4drain-")


def port(kind):
    s = socket.socket(socket.AF_INET, kind); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def start(name, body, may_refuse=False):
    conf = os.path.join(D, name + ".conf"); log = os.path.join(D, name + ".log")
    open(conf, "w").write("workers 1\naffinity off\nbuffers 64\nbuffer_size 4096\nmax_conns 64\n" + body)
    p = subprocess.Popen([ZL4, "-c", conf], stdout=open(log, "w"), stderr=subprocess.STDOUT)
    time.sleep(0.6)
    if p.poll() is not None and may_refuse:
        return None, log
    assert p.poll() is None, open(log).read()
    return p, log


def final(log, name):
    m = re.findall(r"zl4_%s (\d+)" % name, open(log).read())
    return int(m[-1]) if m else None


def udp_drain(drain_s):
    be = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); be.bind(("127.0.0.1", 0)); be.settimeout(1)
    lp = port(socket.SOCK_DGRAM)
    p, log = start("udpdrain", "drain_timeout %ds\nlisten udp 127.0.0.1:%d {\n  idle_timeout 60s\n  server 127.0.0.1:%d\n}\n" % (drain_s, lp, be.getsockname()[1]))
    c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.settimeout(0.7)
    c.sendto(b"request-1", ("127.0.0.1", lp)); _, up = be.recvfrom(100)
    be.sendto(b"reply-before", up); before = c.recvfrom(100)[0]
    c.sendto(b"request-2", ("127.0.0.1", lp)); be.recvfrom(100)     # a request whose reply is still owed
    t0 = time.time(); p.send_signal(signal.SIGTERM); time.sleep(0.3)
    be.sendto(b"reply-during-drain", up)
    try: during = c.recvfrom(100)[0]
    except socket.timeout: during = None
    rc = p.wait(timeout=drain_s + 10); took = time.time() - t0
    print("UDP drain (drain_timeout %ds): reply before stop=%r, reply owed at stop=%r, exit=%s after %.2fs; final packets_down=%s io_errors=%s udp_dropped=%s"
          % (drain_s, before, during, rc, took, final(log, "udp_packets_down"), final(log, "io_errors"), final(log, "udp_dropped")))


def tcp_drain_control(drain_s):
    be = socket.socket(); be.bind(("127.0.0.1", 0)); be.listen(4)
    lp = port(socket.SOCK_STREAM)
    p, log = start("tcpdrain", "drain_timeout %ds\nlisten tcp 127.0.0.1:%d {\n  server 127.0.0.1:%d\n}\n" % (drain_s, lp, be.getsockname()[1]))
    c = socket.create_connection(("127.0.0.1", lp)); s, _ = be.accept(); c.settimeout(1)
    c.sendall(b"q"); s.recv(10)
    t0 = time.time(); p.send_signal(signal.SIGTERM); time.sleep(0.3)
    s.sendall(b"reply-during-drain"); got = c.recv(100)
    c.close(); s.close()
    rc = p.wait(timeout=drain_s + 10)
    print("TCP drain control           : reply owed at stop=%r, exit=%s after %.2fs" % (got, rc, time.time() - t0))


def parse_v2(d):
    if not d.startswith(b"\r\n\r\n\x00\r\nQUIT\n"): return None
    fam = d[13]; ln = struct.unpack("!H", d[14:16])[0]
    if fam >> 4 == 1:
        src = socket.inet_ntoa(d[16:20]); dst = socket.inet_ntoa(d[20:24]); sp, dp = struct.unpack("!HH", d[24:28])
        return {"proto": {1: "STREAM", 2: "DGRAM"}.get(fam & 15), "src": "%s:%d" % (src, sp), "dst": "%s:%d" % (dst, dp), "payload": d[16 + ln:]}
    return {"fam": hex(fam), "payload": d[16 + ln:]}


def proxy_udp(listen_host, send_to):
    be = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); be.bind(("127.0.0.1", 0)); be.settimeout(0.5)
    lp = port(socket.SOCK_DGRAM)
    p, log = start("ppudp", "listen udp %s:%d {\n  proxy_protocol v2\n  server 127.0.0.1:%d\n}\n" % (listen_host, lp, be.getsockname()[1]), may_refuse=True)
    if p is None:
        said = [l for l in open(log).read().splitlines() if "proxy_protocol" in l]
        print("PROXY v2 over UDP, listener %s: zl4 refuses to start: %s" % (listen_host, (said or ["(no message)"])[0][:118]))
        return
    c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for m in (b"A", b"B"): c.sendto(m, (send_to, lp)); time.sleep(0.05)
    got = []
    try:
        while True: got.append(be.recvfrom(4096)[0])
    except socket.timeout: pass
    p.send_signal(signal.SIGKILL); p.wait()
    print("PROXY v2 over UDP, listener %s, client sent 2 datagrams (A, B) to %s: backend received %d datagrams:" % (listen_host, send_to, len(got)))
    for g in got:
        h = parse_v2(g)
        print("    %3d bytes: %s" % (len(g), ("header %s payload=%r" % ({k: v for k, v in h.items() if k != "payload"}, h["payload"])) if h else "no PROXY header, payload=%r" % g))


def proxy_tcp(listen_host, send_to):
    be = socket.socket(); be.bind(("127.0.0.1", 0)); be.listen(4)
    lp = port(socket.SOCK_STREAM)
    p, log = start("pptcp", "listen tcp %s:%d {\n  proxy_protocol v2\n  server 127.0.0.1:%d\n}\n" % (listen_host, lp, be.getsockname()[1]))
    c = socket.create_connection((send_to, lp)); s, _ = be.accept(); s.settimeout(1)
    c.sendall(b"x"); d = s.recv(4096)
    h = parse_v2(d)
    p.send_signal(signal.SIGKILL); p.wait()
    print("PROXY v2 over TCP, listener %s, client connected to %s:%d -> header says dst=%s (src=%s)" % (listen_host, send_to, lp, h["dst"], h["src"]))


print("# kernel=%s zl4=%s" % (os.uname().release, subprocess.run([ZL4, "-V"], capture_output=True, text=True).stdout.strip()[:40]))
udp_drain(4)
tcp_drain_control(4)
proxy_udp("127.0.0.1", "127.0.0.1")
proxy_tcp("127.0.0.1", "127.0.0.1")
proxy_tcp("0.0.0.0", "127.0.0.2")
proxy_udp("0.0.0.0", "127.0.0.2")
