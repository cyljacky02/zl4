#!/usr/bin/env python3
"""TCP receive bundles and UDP through the same workers at once.

The shadow ring head (bufring.zig) is advanced by every buffer-carrying
completion, and a TCP bundle is attributed from it. This drives bulk TCP with
`recv_bundle on` while UDP replies of every kind arrive on the same ring:
whole, empty, exactly the buffer's size, and longer than the buffer. Then it
reads zl4_bundle_desync and checks every TCP byte, and times the stop with
UDP sessions still live.

  mixed_probe.py <zl4> [workers]
"""
import hashlib, os, random, re, signal, socket, subprocess, sys, tempfile, threading, time

ZL4 = sys.argv[1]
WORKERS = int(sys.argv[2]) if len(sys.argv) > 2 else 2
BS = 4096
TCP_BYTES = 12 << 20
TCP_CONNS = 4
UDP_ROUNDS = 150
SIZES = [0, 1, 100, 1400, BS, BS + 1, 9000]


def port(kind):
    s = socket.socket(socket.AF_INET, kind); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def tcp_echo(srv):
    while True:
        c, _ = srv.accept()
        def serve(c=c):
            try:
                while True:
                    d = c.recv(65536)
                    if not d: break
                    c.sendall(d)
            except OSError: pass
            finally: c.close()
        threading.Thread(target=serve, daemon=True).start()


def udp_backend(s):
    while True:
        d, a = s.recvfrom(65536)
        m = re.fullmatch(rb"R (\d+) (\d+)", d)
        if m: s.sendto(random.Random(int(m.group(2))).randbytes(int(m.group(1))), a)


def metrics(p):
    s = socket.create_connection(("127.0.0.1", p), timeout=3); s.sendall(b"GET /metrics HTTP/1.0\r\n\r\n"); b = b""
    while True:
        d = s.recv(65536)
        if not d: break
        b += d
    out = {}
    for line in b.decode().splitlines():
        m = re.match(r"^(zl4_\w+) (-?\d+)$", line)
        if m: out[m.group(1)[4:]] = int(m.group(2))
    return out


def main():
    tsrv = socket.socket(); tsrv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); tsrv.bind(("127.0.0.1", 0)); tsrv.listen(64)
    threading.Thread(target=tcp_echo, args=(tsrv,), daemon=True).start()
    ube = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); ube.bind(("127.0.0.1", 0))
    threading.Thread(target=udp_backend, args=(ube,), daemon=True).start()
    tp, up, sp = port(socket.SOCK_STREAM), port(socket.SOCK_DGRAM), port(socket.SOCK_STREAM)
    d = tempfile.mkdtemp(prefix="zl4mixed-")
    open(d + "/c", "w").write(
        "workers %d\naffinity off\nbuffers 1024\nbuffer_size %d\nrecv_bundle on\ndrain_timeout 6s\nstats 127.0.0.1:%d\n"
        "listen tcp 127.0.0.1:%d {\n  server 127.0.0.1:%d\n}\nlisten udp 127.0.0.1:%d {\n  server 127.0.0.1:%d\n}\n"
        % (WORKERS, BS, sp, tp, tsrv.getsockname()[1], up, ube.getsockname()[1]))
    p = subprocess.Popen([ZL4, "-c", d + "/c"], stdout=open(d + "/log", "w"), stderr=subprocess.STDOUT)
    time.sleep(0.8)
    assert p.poll() is None, open(d + "/log").read()

    tcp_ok = []
    def tcp_client(i):
        data = random.Random(i).randbytes(TCP_BYTES)
        c = socket.create_connection(("127.0.0.1", tp)); c.settimeout(30)
        got = hashlib.sha256(); n = 0
        def rd():
            nonlocal n
            while n < TCP_BYTES:
                b = c.recv(1 << 16)
                if not b: break
                got.update(b); n += len(b)
        r = threading.Thread(target=rd); r.start()
        c.sendall(data); r.join(); c.close()
        tcp_ok.append(n == TCP_BYTES and got.digest() == hashlib.sha256(data).digest())

    udp = {"whole": 0, "empty_ok": 0, "dropped_oversize": 0, "PREFIX_DELIVERED": 0, "lost_fitting": 0, "wrong": 0}
    def udp_client():
        # Several sockets, so sessions spread over the workers' reuseport group.
        socks = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(8)]
        for s in socks: s.settimeout(0.4)
        seed = 0
        for r in range(UDP_ROUNDS):
            for n in SIZES:
                seed += 1; s = socks[seed % len(socks)]
                want = random.Random(seed).randbytes(n)
                s.sendto(b"R %d %d" % (n, seed), ("127.0.0.1", up))
                try:
                    got = s.recv(70000)
                except socket.timeout:
                    got = None
                if got is None:
                    udp["dropped_oversize" if n > BS else "lost_fitting"] += 1
                elif got == want:
                    udp["empty_ok" if n == 0 else "whole"] += 1
                elif n > BS and want.startswith(got):
                    udp["PREFIX_DELIVERED"] += 1
                else:
                    udp["wrong"] += 1
        return socks

    ts = [threading.Thread(target=tcp_client, args=(i,)) for i in range(TCP_CONNS)]
    keep = []
    ut = threading.Thread(target=lambda: keep.extend(udp_client()))
    t0 = time.time()
    for t in ts: t.start()
    ut.start()
    for t in ts: t.join()
    ut.join()
    took = time.time() - t0
    time.sleep(0.5)
    m = metrics(sp)
    name = os.path.basename(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(ZL4)))))
    print("# %s kernel=%s workers=%d buffer_size=%d recv_bundle=on, %d TCP conns x %d MiB echoed while %d UDP replies arrived (%.1fs)"
          % (name, os.uname().release, WORKERS, BS, TCP_CONNS, TCP_BYTES >> 20, UDP_ROUNDS * len(SIZES), took))
    print("TCP: %d of %d streams byte-exact" % (sum(tcp_ok), TCP_CONNS))
    print("UDP replies: " + " ".join("%s=%d" % kv for kv in udp.items()))
    keys = ["recv_bundles", "recv_bundle_bufs", "bundle_desync", "udp_oversized", "udp_dropped", "udp_packets_down", "io_errors", "stale_gen", "stale_free", "bufs_held", "buf_exhausted", "udp_sessions_active"]
    print("counters: " + " ".join("%s=%s" % (k, m.get(k)) for k in keys))
    t1 = time.time(); p.send_signal(signal.SIGTERM)
    try: rc = p.wait(timeout=20)
    except subprocess.TimeoutExpired: p.kill(); rc = "KILLED"
    print("stop with %s live UDP sessions on %d workers: exit=%s after %.2fs (drain_timeout 6s)" % (m.get("udp_sessions_active"), WORKERS, rc, time.time() - t1))


main()
