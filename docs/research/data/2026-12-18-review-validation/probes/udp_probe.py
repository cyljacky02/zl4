#!/usr/bin/env python3
"""Independent check of whole-datagram relay through zl4 (written for this
review; shares no code with the discovery tarball's udp-check.c / udp-sizing.py).

Method: every probe uses a fresh client socket (so a fresh zl4 session) and a
quiet window, not marker datagrams. A backend thread records every datagram it
receives and answers "R <n> <seed>" requests with an n-byte reply.

  udp_probe.py <zl4> [--buffer-size N] [--family 4|6] [--tag T]
"""
import argparse, hashlib, os, queue, random, re, signal, socket, subprocess, sys, tempfile, threading, time

QUIET = 0.25


def payload(n, seed):
    return random.Random(seed).randbytes(n)


class Backend(threading.Thread):
    def __init__(self, fam, host):
        super().__init__(daemon=True)
        self.s = socket.socket(fam, socket.SOCK_DGRAM)
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 8 << 20)
        self.s.bind((host, 0))
        self.port = self.s.getsockname()[1]
        self.q = queue.Queue()
        self.sent = queue.Queue()

    def run(self):
        while True:
            data, _anc, flags, addr = self.s.recvmsg(70000)
            m = re.fullmatch(rb"R (\d+) (\d+)", data) if len(data) < 40 else None
            if m:
                n, seed = int(m.group(1)), int(m.group(2))
                try:
                    self.sent.put(self.s.sendto(payload(n, seed), addr))
                except OSError as e:
                    self.sent.put(e)
            else:
                self.q.put((data, flags))


def drain(q, wait):
    out, end = [], time.time() + wait
    while True:
        try:
            out.append(q.get(timeout=max(0.0, end - time.time())))
            end = time.time() + QUIET
        except queue.Empty:
            return out


def client(fam):
    c = socket.socket(fam, socket.SOCK_DGRAM)
    c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
    c.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 8 << 20)
    return c


def verdict(sent, got):
    """got: list of (bytes, flags)."""
    if not got:
        return "LOST"
    if len(got) > 1:
        return "EXTRA x%d" % len(got)
    data, flags = got[0]
    if flags & socket.MSG_TRUNC:
        return "CLIENT_TRUNC"
    if data == sent:
        return "ok"
    if sent.startswith(data):
        return "SHORT %d" % len(data)
    return "CORRUPT %d" % len(data)


def probe_request(fam, target, be, n, seed):
    c = client(fam)
    data = payload(n, seed)
    drain(be.q, 0)
    c.sendto(data, target)
    got = drain(be.q, QUIET)
    c.close()
    return verdict(data, got)


def probe_reply(fam, target, be, n, seed):
    c = client(fam)
    c.settimeout(QUIET)
    drain(be.sent, 0)
    c.sendto(b"R %d %d" % (n, seed), target)
    got = []
    end = time.time() + 1.0
    while time.time() < end:
        try:
            data, _a, flags, _src = c.recvmsg(70000)
            got.append((data, flags))
            c.settimeout(QUIET)
        except socket.timeout:
            break
    c.close()
    sent = drain(be.sent, 0)
    if not sent:
        return "BACKEND_NEVER_ASKED"
    if isinstance(sent[0], OSError):
        return "BACKEND_SEND_ERR %s" % sent[0].errno
    return verdict(payload(n, seed), got)


def metrics(port):
    s = socket.create_connection(("127.0.0.1", port), timeout=2)
    s.sendall(b"GET /metrics HTTP/1.0\r\n\r\n")
    buf = b""
    while True:
        d = s.recv(65536)
        if not d:
            break
        buf += d
    out = {}
    for line in buf.decode().splitlines():
        m = re.match(r"^(zl4_\w+)(?:\{[^}]*\})? (-?\d+)", line)
        if m:
            out[m.group(1)] = out.get(m.group(1), 0) + int(m.group(2))
    return out


def free_port(fam, kind):
    s = socket.socket(fam, kind)
    s.bind(("::1" if fam == socket.AF_INET6 else "127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("zl4")
    ap.add_argument("--buffer-size", type=int, default=0, help="0 = leave default")
    ap.add_argument("--buffers", type=int, default=0)
    ap.add_argument("--family", type=int, default=4)
    ap.add_argument("--tag", default="")
    a = ap.parse_args()

    fam = socket.AF_INET6 if a.family == 6 else socket.AF_INET
    host = "::1" if a.family == 6 else "127.0.0.1"
    hostp = "[::1]" if a.family == 6 else "127.0.0.1"
    be = Backend(fam, host)
    be.start()
    lport = free_port(fam, socket.SOCK_DGRAM)
    sport = free_port(socket.AF_INET, socket.SOCK_STREAM)
    d = tempfile.mkdtemp(prefix="zl4probe-")
    conf = os.path.join(d, "zl4.conf")
    with open(conf, "w") as f:
        f.write("workers 1\naffinity off\nstats 127.0.0.1:%d\n" % sport)
        if a.buffer_size:
            f.write("buffer_size %d\n" % a.buffer_size)
        if a.buffers:
            f.write("buffers %d\n" % a.buffers)
        f.write("listen udp %s:%d {\n  idle_timeout 60s\n  server %s:%d\n}\n" % (hostp, lport, hostp, be.port))
    log = open(os.path.join(d, "zl4.log"), "w")
    p = subprocess.Popen([a.zl4, "-c", conf], stdout=log, stderr=subprocess.STDOUT)
    time.sleep(0.8)
    if p.poll() is not None:
        print("zl4 failed to start:", open(log.name).read())
        return 2
    bs = a.buffer_size or 32768
    maxp = 65527 if a.family == 6 else 65507
    sizes = sorted({0, 1, 512, 1472, bs - 45, bs - 44, bs - 43, bs - 17, bs - 16, bs - 15, bs - 1, bs, bs + 1, min(bs + bs // 2, maxp), maxp})
    sizes = [s for s in sizes if 0 <= s <= maxp]
    print("# %s kernel=%s family=v%d buffer_size=%d(%s) zl4=%s" % (
        a.tag, os.uname().release, a.family, bs, "explicit" if a.buffer_size else "default",
        subprocess.run([a.zl4, "-V"], capture_output=True, text=True).stdout.strip()))
    print("%-7s %12s %12s %12s %12s" % ("bytes", "direct-req", "proxy-req", "direct-rep", "proxy-rep"))
    bad = {"request": 0, "reply": 0}
    silent_short = 0
    seed = 1000
    for n in sizes:
        seed += 1
        row = [
            probe_request(fam, (host, be.port), be, n, seed),
            probe_request(fam, (host, lport), be, n, seed),
            probe_reply(fam, (host, be.port), be, n, seed),
            probe_reply(fam, (host, lport), be, n, seed),
        ]
        if row[1] != "ok":
            bad["request"] += 1
        if row[3] != "ok":
            bad["reply"] += 1
        if row[3].startswith("SHORT") or row[1].startswith("SHORT"):
            silent_short += 1
        print("%-7d %12s %12s %12s %12s" % (n, *row))
    m = metrics(sport)
    keys = ["zl4_udp_packets_up", "zl4_udp_packets_down", "zl4_udp_dropped", "zl4_io_errors", "zl4_bundle_desync", "zl4_bufs_held", "zl4_buf_exhausted"]
    print("counters: " + " ".join("%s=%s" % (k[4:], m.get(k)) for k in keys))
    extra = {k: v for k, v in m.items() if k.startswith("zl4_udp_") and k not in keys}
    if extra:
        print("udp counters: " + " ".join("%s=%s" % (k[4:], v) for k, v in sorted(extra.items())))
    print("summary: not-intact requests=%d replies=%d of %d sizes; delivered-short=%d" % (bad["request"], bad["reply"], len(sizes), silent_short))
    p.send_signal(signal.SIGTERM)
    try:
        rc = p.wait(timeout=15)
    except subprocess.TimeoutExpired:
        p.kill()
        rc = "KILLED"
    print("zl4 exit=%s" % rc)
    return 0


if __name__ == "__main__":
    sys.exit(main())
