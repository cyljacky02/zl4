#!/usr/bin/env python3
"""`health on` on a UDP listener, case by case, on loopback (Issue 156, ADR-0029).

Each case starts its own zl4 with two backends and `balance round_robin` on
one worker, and prints what was done, what was seen, and whether that is the
behaviour ADR-0029 specifies. Exit status 1 if any case is not.

  udp_health_matrix.py <zl4> [case ...]

The two forms of evidence a UDP listener may name:
  probe   `health_send 70696e67`: each server is sent "ping" and is up when a
          datagram comes back
  check   `check=` on every server: a TCP connect to that address

Cases (all of them when none is named):
  refuses         `health on` that names neither is refused at startup
  probe_healthy   the issue: backend 2 answers UDP and accepts no TCP
  probe_closed    backend 2's port closes, then it comes back
  probe_silent    backend 2 stops answering with its port still open
  probe_moves     an established flow whose backend goes silent
  fail_open       both backends go silent: nothing is moved, traffic still flows
  check_slow      check form; backend 2's UDP port closes, its TCP stays; slow flows
  check_fast      the same with flows as fast as they go
  send_error      refusals that arrive on send completions
  prohibited      backend 2's firewall rejects with icmp-host-prohibited (root, iptables)
  prohibited6     the same over IPv6 with icmp6-adm-prohibited (root, ip6tables)

Loopback only: Linux does not rate-limit ICMP on loopback. udp_flows_veth.py
runs the established-flow case over a link where it does.

udp_health_base_matrix.py is the earlier form of this probe, for a build
before the fix: it shows what `health on` used to do.
"""
import os, re, signal, socket, subprocess, sys, tempfile, threading, time, urllib.request

ZL4 = sys.argv[1]
D = tempfile.mkdtemp(prefix="zl4health-")
TIMING = "  health_interval 200ms\n  health_timeout 100ms\n  health_rise 2\n  health_fall 2\n"
PROBE = "  health on\n  health_send 70696e67\n" + TIMING      # "ping"
CHECK = "  health on\n" + TIMING                              # with check= on every server
FAM, HOST = socket.AF_INET, "127.0.0.1"


def hp(port):
    return "%s:%d" % (HOST if FAM == socket.AF_INET else "[" + HOST + "]", port)


def free_port(kind=socket.SOCK_DGRAM):
    s = socket.socket(FAM, kind); s.bind((HOST, 0)); p = s.getsockname()[1]; s.close(); return p


class Backend:
    """A UDP server on loopback that answers every datagram. `tcp=True` also listens on the same TCP port."""

    def __init__(self, tcp=False, port=None):
        self.u = socket.socket(FAM, socket.SOCK_DGRAM)
        self.u.bind((HOST, port or 0))
        self.port = self.u.getsockname()[1]
        self.got = 0          # datagrams received, health probes included
        self.flows = 0        # those that were not a health probe
        self.answer = True
        self.t = None
        if tcp:
            self.tcp_open()
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        u = self.u
        while True:
            try:
                d, a = u.recvfrom(2048)
            except OSError:
                return
            if a is None:      # woken by close_udp's shutdown(), not a datagram
                return
            self.got += 1
            if d != b"ping": self.flows += 1
            if self.answer:
                try: u.sendto(b"r%d" % self.port, a)
                except OSError: return

    def tcp_open(self):
        self.t = socket.socket(FAM); self.t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.t.bind((HOST, self.port)); self.t.listen(64)

    def tcp_close(self):
        if self.t: self.t.close(); self.t = None

    def go_silent(self):       # port stays open, nothing answers: no ICMP comes back
        self.answer = False

    def close_udp(self):       # port closed: the kernel answers with ICMP port unreachable
        # shutdown() wakes the reader thread; close() alone leaves the port bound until recvfrom returns.
        try: self.u.shutdown(socket.SHUT_RDWR)
        except OSError: pass
        self.u.close()


class Zl4:
    def __init__(self, name, listener_body, backends, check=False, must_start=True):
        self.lp = free_port()
        t = socket.socket(); t.bind(("127.0.0.1", 0)); self.sp = t.getsockname()[1]; t.close()
        servers = "".join("  server %s%s\n" % (hp(b.port), " check=" + hp(b.port) if check else "") for b in backends)
        conf = D + "/conf-" + name
        open(conf, "w").write(
            "workers 1\naffinity off\nbuffers 64\nbuffer_size 4096\nstats 127.0.0.1:%d\n"
            "listen udp %s {\n  balance round_robin\n%s%s}\n" % (self.sp, hp(self.lp), listener_body, servers))
        self.log = D + "/log-" + name
        self.p = subprocess.Popen([ZL4, "-c", conf], stdout=open(self.log, "w"), stderr=subprocess.STDOUT)
        time.sleep(0.5)
        self.status = self.p.poll()
        if self.status is not None and must_start:
            raise RuntimeError("zl4 did not start: " + open(self.log).read().strip()[:300])

    def lines(self, word):
        return [l for l in open(self.log).read().splitlines() if word in l]

    def transitions(self):
        return len(self.lines("is DOWN")), len(self.lines("is UP"))

    def stat(self, name):
        try:
            txt = urllib.request.urlopen("http://127.0.0.1:%d/metrics" % self.sp, timeout=2).read().decode()
        except Exception as e:
            return "?"
        m = re.search(r"^zl4_%s (\d+)$" % name, txt, re.M)
        return int(m.group(1)) if m else "?"

    def stop(self):
        self.p.send_signal(signal.SIGTERM)
        try: self.p.wait(timeout=15)
        except subprocess.TimeoutExpired: self.p.kill()


def flows(z, n, burst=1, wait=0.3):
    """n new client sockets, `burst` datagrams each back to back. Returns how many flows got a reply."""
    answered = 0
    for _ in range(n):
        c = socket.socket(FAM, socket.SOCK_DGRAM); c.settimeout(wait)
        for _ in range(burst): c.sendto(b"q", (HOST, z.lp))
        try: c.recv(64); answered += 1
        except socket.timeout: pass
        c.close()
    return answered


class Flow:
    """One client socket that keeps sending: an established flow."""

    def __init__(self, z):
        self.c = socket.socket(FAM, socket.SOCK_DGRAM); self.c.settimeout(0.05)
        self.c.bind((HOST, 0)); self.z = z

    def run(self, seconds, every=0.05):
        """Returns (sent, answered, ports that answered)."""
        sent = answered = 0; who = set(); end = time.time() + seconds
        while time.time() < end:
            self.c.sendto(b"q", (HOST, self.z.lp)); sent += 1
            t = time.time()
            try:
                d = self.c.recv(64); answered += 1; who.add(int(d[1:]))
            except socket.timeout: pass
            rest = every - (time.time() - t)
            if rest > 0: time.sleep(rest)
        return sent, answered, who


def wait_for(cond, seconds):
    end = time.time() + seconds
    while time.time() < end:
        if cond(): return True
        time.sleep(0.05)
    return cond()


def row(case, did, saw, ok, reading=""):
    print("%-13s | %s\n%-13s |   saw: %s\n%-13s |   => %s%s" % (case, did, "", saw, "", "OK" if ok else "NOT OK", (": " + reading) if reading else "")); sys.stdout.flush()
    return ok


# ---------------------------------------------------------------------------

def refuses():
    b1, b2 = Backend(tcp=True), Backend()
    z = Zl4("refuses", "  health on\n", [b1, b2], must_start=False)
    msg = " ".join(z.lines("health on cannot check"))
    if z.status is None: z.stop()
    return row("refuses", "health on, no health_send, no check=: the configuration that took healthy UDP backends out",
               "exit status %s; %s" % (z.status, msg[:150] or "no message"), z.status == 2 and bool(msg))


def probe_healthy():
    b1, b2 = Backend(tcp=True), Backend()
    z = Zl4("probe_healthy", PROBE, [b1, b2]); time.sleep(1.5)
    a = flows(z, 40); down, up = z.transitions(); z.stop()
    return row("probe_healthy", "probe form; both answer UDP, only backend 1 accepts TCP; 40 new flows",
               "backend 1: %d, backend 2 (UDP only): %d, answered %d/40, DOWN lines %d" % (b1.flows, b2.flows, a, down),
               b1.flows == 20 and b2.flows == 20 and down == 0)


def probe_closed():
    b1, b2 = Backend(), Backend()
    z = Zl4("probe_closed", PROBE, [b1, b2]); time.sleep(1.0)
    b2.close_udp(); gone = wait_for(lambda: z.transitions()[0] >= 1, 3.0)
    a = flows(z, 40); why = (z.lines("is DOWN") or [""])[0].split("is DOWN")[-1]
    b3 = Backend(port=b2.port); back = wait_for(lambda: z.transitions()[1] >= 1, 3.0)
    a2 = flows(z, 40); z.stop()
    return row("probe_closed", "probe form; backend 2's port closes; 40 new flows; it comes back on the same port; 40 more",
               "DOWN logged: %s (%s). while down: answered %d/40. UP logged: %s. after: answered %d/40, the returned backend took %d"
               % (gone, why.strip(": "), a, back, a2, b3.flows),
               gone and a == 40 and back and a2 == 40 and b3.flows == 20)


def probe_silent():
    b1, b2 = Backend(), Backend()
    z = Zl4("probe_silent", PROBE, [b1, b2]); time.sleep(1.0)
    b2.go_silent(); gone = wait_for(lambda: z.transitions()[0] >= 1, 3.0)
    a = flows(z, 40); z.stop()
    return row("probe_silent", "probe form; backend 2 stops answering, its port stays open (no ICMP); 40 new flows",
               "DOWN logged: %s. answered %d/40" % (gone, a), gone and a == 40)


def probe_moves():
    b1, b2 = Backend(), Backend(); by = {b1.port: b1, b2.port: b2}
    z = Zl4("probe_moves", PROBE, [b1, b2]); time.sleep(1.0)
    f = Flow(z); sent, ans, who = f.run(0.5)
    victim = by[who.pop()]; other = b2 if victim is b1 else b1
    victim.go_silent(); marked = wait_for(lambda: z.transitions()[0] >= 1, 3.0)
    v0 = victim.flows; sent, ans, who = f.run(3.0); v1 = victim.flows
    moved = z.stat("udp_sessions_moved"); z.stop()
    return row("probe_moves", "probe form; one client socket sending every 50 ms; its backend goes silent",
               "DOWN logged: %s. the flow, 3 s after: sent %d, answered %d by the live backend, %d still delivered to the dead one; zl4_udp_sessions_moved %s"
               % (marked, sent, ans, v1 - v0, moved),
               marked and ans >= sent - 2 and who == {other.port} and moved == 1)


def fail_open():
    b1, b2 = Backend(), Backend()
    z = Zl4("fail_open", PROBE, [b1, b2]); time.sleep(1.0)
    f = Flow(z); f.run(0.5)
    b1.go_silent(); b2.go_silent(); both = wait_for(lambda: z.transitions()[0] >= 2, 3.0)
    g = b1.flows + b2.flows; sent, _a, _w = f.run(1.0); flows(z, 20, wait=0.02)
    moved = z.stat("udp_sessions_moved"); delivered = b1.flows + b2.flows - g; z.stop()
    return row("fail_open", "probe form; both backends go silent; an established flow keeps sending and 20 new flows arrive",
               "both logged DOWN: %s. client datagrams sent %d, delivered to a backend %d; zl4_udp_sessions_moved %s" % (both, sent + 20, delivered, moved),
               both and delivered == sent + 20 and moved == 0, "with nothing up the selector fails open and no flow is moved")


def _check(name, pause, label):
    b1, b2 = Backend(tcp=True), Backend(tcp=True)
    z = Zl4(name, CHECK, [b1, b2], check=True); time.sleep(1.0)
    b2.close_udp()
    sent = a = 0; t0 = time.time()
    while time.time() - t0 < 5.0:
        a += flows(z, 1, wait=0.1); sent += 1
        if pause: time.sleep(pause)
    down, up = z.transitions()
    by_relay = len(z.lines("relayed datagrams were refused")); by_check = len([l for l in z.lines("is UP") if "TCP checks" in l]); z.stop()
    return row(name, "check form; backend 2's UDP port closes, its TCP port stays; " + label,
               "new flows sent %d, unanswered %d; DOWN lines %d, naming refused datagrams: %d; UP lines %d, naming the TCP check: %d"
               % (sent, sent - a, down, by_relay, up, by_check),
               down >= 1 and by_relay == down and by_check == up,
               "as specified: refused datagrams take the server out, the passing TCP check puts it back, and each line says which. The flows lost are not fewer for it at these timings; only health_send sees a UDP port fail by itself")


def check_slow():
    return _check("check_slow", 0.25, "a new flow every 250 ms or so for 5 s")


def check_fast():
    return _check("check_fast", 0, "new flows as fast as they go for 5 s")


def send_error():
    body = "  health on\n  health_interval 60s\n  health_timeout 100ms\n  health_rise 2\n  health_fall 3\n"
    b1, b2 = Backend(tcp=True), Backend(tcp=True)
    z = Zl4("send_error", body, [b1, b2], check=True); time.sleep(1.0)
    b2.close_udp()
    for _ in range(3): flows(z, 2, burst=8, wait=0.05)      # round robin: three of the six flows are backend 2's
    time.sleep(0.2); down, up = z.transitions(); refused = z.stat("udp_refused"); errs = z.stat("io_errors"); z.stop()
    return row("send_error", "check form, fall 3, no check inside the run; backend 2's port closed; six new flows, 8 datagrams back to back each",
               "DOWN lines %d; zl4_udp_refused %s; zl4_io_errors %s" % (down, refused, errs),
               down == 1 and errs == 0, "every refusal counts, whichever completion carried it")


def _prohibited(name, tool, how, fam, host):
    global FAM, HOST
    if os.geteuid() != 0 or subprocess.run(["sh", "-c", "command -v " + tool], capture_output=True).returncode != 0:
        return row(name, "needs root and " + tool, "skipped", True, "SKIPPED")
    FAM, HOST = fam, host
    try:
        body = "  health on\n  health_interval 60s\n  health_timeout 100ms\n  health_fall 3\n"
        b1, b2 = Backend(tcp=True), Backend(tcp=True)
        z = Zl4(name, body, [b1, b2], check=True); time.sleep(1.0)
        rule = ["INPUT", "-p", "udp", "--dport", str(b2.port), "-j", "REJECT", "--reject-with", how]
        subprocess.run([tool, "-I"] + rule, check=True)
        try:
            a = flows(z, 40, wait=0.1); time.sleep(0.3)
            down, up = z.transitions(); refused = z.stat("udp_refused"); errs = z.stat("io_errors")
        finally:
            subprocess.run([tool, "-D"] + rule)
        z.stop()
    finally:
        FAM, HOST = socket.AF_INET, "127.0.0.1"
    return row(name, "check form, fall 3; backend 2's firewall rejects UDP with %s; 40 new flows" % how,
               "answered %d/40, DOWN lines %d, zl4_udp_refused %s, zl4_io_errors %s" % (a, down, refused, errs),
               down == 1 and refused == 3 and errs == 0 and a == 37, "three flows refused, then the backend is out")


def prohibited():
    return _prohibited("prohibited", "iptables", "icmp-host-prohibited", socket.AF_INET, "127.0.0.1")


def prohibited6():
    return _prohibited("prohibited6", "ip6tables", "icmp6-adm-prohibited", socket.AF_INET6, "::1")


CASES = [refuses, probe_healthy, probe_closed, probe_silent, probe_moves, fail_open, check_slow, check_fast, send_error, prohibited, prohibited6]

if __name__ == "__main__":
    want = sys.argv[2:]
    ver = subprocess.run([ZL4, "-V"], capture_output=True, text=True).stdout.strip().split(" -D")[0]
    print("# kernel=%s %s" % (os.uname().release, ver))
    bad = 0
    for c in CASES:
        if want and c.__name__ not in want: continue
        try:
            if not c(): bad += 1
        except Exception as e:
            bad += 1; row(c.__name__, "probe error", repr(e), False)
    print("# %d case(s) not OK" % bad)
    sys.exit(1 if bad else 0)
