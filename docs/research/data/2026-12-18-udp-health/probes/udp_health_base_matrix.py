#!/usr/bin/env python3
"""What `health on` does for a UDP listener, case by case, on loopback.

Each case starts its own zl4 with two backends and `balance round_robin` on
one worker, and prints one row: what was done, what was seen, and the reading.

  udp_health_matrix.py <zl4> [case ...]

Cases (all of them when none is named):
  mixed          the issue: backend 2 answers UDP and accepts no TCP
  all_udp_only   neither backend accepts TCP; then backend 2's port closes
  health_off     no `health`; backend 2's port is closed from the start
  twin_flap      both accept TCP; backend 2's UDP port closes, its TCP stays; flows as fast as they go
  twin_slow      the same at 4 new flows a second, fewer than `fall` per check interval
  sticky_silent  an established flow whose backend goes silent and is marked DOWN
  sticky_refused an established flow whose backend's port closes
  send_error     who gets the ICMP error when datagrams are sent back to back
  prohibited     backend 2's firewall rejects with icmp-host-prohibited (root, iptables)

Loopback only: Linux does not rate-limit ICMP on loopback, so an error comes
back for every datagram. Over a network the sender allows a burst of six and
then about one a second per destination (icmp_ratelimit).
"""
import os, re, signal, socket, subprocess, sys, tempfile, threading, time, urllib.request

ZL4 = sys.argv[1]
D = tempfile.mkdtemp(prefix="zl4health-")
HEALTH = "  health on\n  health_interval 200ms\n  health_timeout 100ms\n  health_rise 2\n  health_fall 2\n"


def free_port(kind=socket.SOCK_DGRAM):
    s = socket.socket(socket.AF_INET, kind); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


class Backend:
    """A UDP echo-ish server on 127.0.0.1. `tcp=True` also listens on the same TCP port."""

    def __init__(self, tcp=False, port=None):
        self.u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.u.bind(("127.0.0.1", port or 0))
        self.port = self.u.getsockname()[1]
        self.got = 0          # datagrams received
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
            if self.answer:
                try: u.sendto(b"r%d" % self.port, a)
                except OSError: return

    def tcp_open(self):
        self.t = socket.socket(); self.t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.t.bind(("127.0.0.1", self.port)); self.t.listen(64)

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
    def __init__(self, name, listener_body, backends, extra=""):
        self.lp = free_port(); self.sp = free_port(socket.SOCK_STREAM)
        servers = "".join("  server 127.0.0.1:%d%s\n" % (b.port, getattr(b, "attrs", "")) for b in backends)
        conf = D + "/conf-" + name
        open(conf, "w").write(
            "workers 1\naffinity off\nbuffers 64\nbuffer_size 4096\nstats 127.0.0.1:%d\n%s"
            "listen udp 127.0.0.1:%d {\n  balance round_robin\n%s%s}\n" % (self.sp, extra, self.lp, listener_body, servers))
        self.log = D + "/log-" + name
        self.p = subprocess.Popen([ZL4, "-c", conf], stdout=open(self.log, "w"), stderr=subprocess.STDOUT)
        time.sleep(0.5)
        if self.p.poll() is not None:
            raise SystemExit("zl4 did not start (%s):\n%s" % (name, open(self.log).read()))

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

    def debug_tally(self):
        """Only an instrumented build logs these (dbg_patch.py): which completion carried which errno."""
        t = {}
        for l in self.lines("[DEBUG-156]"):
            m = re.search(r"(send|recv) completion errno (\w+)", l)
            if m: t[m.group(1) + ":" + m.group(2)] = t.get(m.group(1) + ":" + m.group(2), 0) + 1
        return t or "(not an instrumented build)"

    def stop(self):
        self.p.send_signal(signal.SIGTERM)
        try: self.p.wait(timeout=15)
        except subprocess.TimeoutExpired: self.p.kill()


def flows(z, n, burst=1, wait=0.3):
    """n new client sockets, `burst` datagrams each back to back. Returns how many flows got a reply."""
    answered = 0
    for _ in range(n):
        c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.settimeout(wait)
        for _ in range(burst): c.sendto(b"q", ("127.0.0.1", z.lp))
        try: c.recv(64); answered += 1
        except socket.timeout: pass
        c.close()
    return answered


class Flow:
    """One client socket that keeps sending: an established flow."""

    def __init__(self, z):
        self.c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); self.c.settimeout(0.05)
        self.c.bind(("127.0.0.1", 0)); self.z = z

    def run(self, seconds, every=0.05):
        """Returns (sent, answered, ports that answered)."""
        sent = answered = 0; who = set(); end = time.time() + seconds
        while time.time() < end:
            self.c.sendto(b"q", ("127.0.0.1", self.z.lp)); sent += 1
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


def row(case, did, saw, reading):
    print("%-14s | %s\n%-14s |   saw: %s\n%-14s |   => %s" % (case, did, "", saw, "", reading)); sys.stdout.flush()


# ---------------------------------------------------------------------------

def mixed():
    b1, b2 = Backend(tcp=True), Backend()
    z = Zl4("mixed", HEALTH, [b1, b2]); time.sleep(1.5)
    a = flows(z, 40); down, up = z.transitions(); z.stop()
    ok = b1.got == 20 and b2.got == 20
    row("mixed", "health on; both answer UDP, only backend 1 accepts TCP; 40 new flows",
        "backend 1: %d, backend 2 (UDP only): %d, answered %d/40, DOWN lines %d" % (b1.got, b2.got, a, down),
        "OK: the healthy UDP-only backend stays in rotation" if ok else "BUG (#156): a healthy UDP backend is out of rotation")
    return ok


def all_udp_only():
    b1, b2 = Backend(), Backend()
    z = Zl4("allonly", HEALTH, [b1, b2]); time.sleep(1.5)
    a = flows(z, 40); down, up = z.transitions()
    first = (b1.got, b2.got, a, down)
    b2.close_udp(); time.sleep(1.5)        # backend 2 is now really dead, and says so with ICMP
    g1 = b1.got; a2 = flows(z, 40); down2, up2 = z.transitions(); z.stop()
    ok = first[3] == 0 and a2 >= 36
    row("all_udp_only", "health on; neither accepts TCP; 40 new flows; then backend 2's port closes; 40 more",
        "healthy: backend 1: %d, backend 2: %d, answered %d/40, DOWN lines %d. after backend 2 died: answered %d/40 (backend 1 took %d), DOWN lines %d"
        % (first + (a2, b1.got - g1, down2)),
        "OK: nothing healthy is marked DOWN, and the dead backend leaves the rotation" if ok else
        "BUG: every healthy backend is logged DOWN, the selector fails open, and a backend that then dies keeps its share of new flows")
    return ok


def health_off():
    b1, b2 = Backend(), Backend(); b2.close_udp()
    z = Zl4("off", "", [b1, b2]); time.sleep(0.5)
    a = flows(z, 40); down, up = z.transitions(); z.stop()
    row("health_off", "no health; backend 2's port is closed (ICMP for every datagram); 40 new flows",
        "answered %d/40, backend 1 took %d, DOWN lines %d" % (a, b1.got, down),
        "as documented when health is off: no ejection" if a <= 24 else "passive health ejects with health off")
    return True


def _twin(name, pause, label, health=HEALTH, what="interval 200 ms"):
    b1, b2 = Backend(tcp=True), Backend(tcp=True)
    z = Zl4(name, health, [b1, b2]); time.sleep(1.0)
    b2.close_udp()                          # the UDP service dies; something still accepts TCP on the port
    sent = a = 0; t0 = time.time()
    while time.time() - t0 < 5.0:
        a += flows(z, 1, wait=0.1); sent += 1
        if pause: time.sleep(pause)
    down, up = z.transitions(); z.stop()
    row(name, "health on (" + what + ", fall 2); both accept TCP; backend 2's UDP port closes, its TCP stays; " + label,
        "new flows sent %d, unanswered %d, DOWN lines %d, UP lines %d" % (sent, sent - a, down, up),
        "OK: ejected and it stays out" if down == 1 and up == 0 else
        ("BUG: each passing TCP check clears the failure run, so the dead UDP backend is never ejected" if down == 0 else
         "BUG: passive ejects, the TCP check readmits: %d DOWN / %d UP in 5 s" % (down, up)))
    return down == 1 and up == 0


def twin_flap():
    return _twin("twin_flap", 0, "new flows as fast as they go for 5 s")


def twin_slow():
    return _twin("twin_slow", 0.25, "a new flow every 250 ms or so for 5 s")


def twin_slow_ctl():
    # The control for twin_slow: the same flows with no active check inside the run. If the passing
    # checks are what clears the failure run, this one ejects on the second refusal and stays out.
    return _twin("twin_slow_ctl", 0.25, "a new flow every 250 ms or so for 5 s",
                 health="  health on\n  health_interval 60s\n  health_timeout 100ms\n  health_rise 2\n  health_fall 2\n", what="interval 60 s")


def _sticky(name, kill, label):
    b1, b2 = Backend(tcp=True), Backend(tcp=True); by = {b1.port: b1, b2.port: b2}
    z = Zl4(name, HEALTH, [b1, b2]); time.sleep(1.0)
    f = Flow(z); sent, ans, who = f.run(0.5)
    if len(who) != 1:
        z.stop(); row(name, label, "flow not established: %r" % (who,), "INCONCLUSIVE"); return False
    victim = by[who.pop()]; other = b2 if victim is b1 else b1
    kill(victim)
    marked = wait_for(lambda: z.transitions()[0] >= 1, 3.0)
    v0 = victim.got; sent, ans, who = f.run(3.0); v1 = victim.got
    new = flows(z, 10); down, up = z.transitions(); errs = z.stat("io_errors"); z.stop()
    ok = ans >= sent * 0.8
    row(name, label,
        "backend marked DOWN: %s. the established flow, 3 s after: sent %d, answered %d (by the live backend: %s), datagrams still delivered to the dead one: %d. 10 new flows answered: %d. io_errors %s"
        % ("yes" if marked else "NO", sent, ans, "yes" if other.port in who else "no", v1 - v0, new, errs),
        "OK: the flow moved to the live backend" if ok else
        "BUG: new flows avoid the dead backend, the established flow stays on it for as long as the client keeps sending")
    return ok


def sticky_silent():
    def kill(b): b.go_silent(); b.tcp_close()
    return _sticky("sticky_silent", kill,
                   "health on; one client socket sending every 50 ms; its backend stops answering and stops accepting TCP (port still open: no ICMP)")


def sticky_refused():
    def kill(b): b.close_udp(); b.tcp_close()
    return _sticky("sticky_refused", kill,
                   "health on; one client socket sending every 50 ms; its backend's UDP and TCP ports close (ICMP comes back)")


def send_error():
    # A long interval: one active check at start, then only the data path reports.
    body = "  health on\n  health_interval 60s\n  health_timeout 100ms\n  health_rise 2\n  health_fall 3\n"
    b1, b2 = Backend(tcp=True), Backend(tcp=True)
    z = Zl4("senderr", body, [b1, b2]); time.sleep(1.0)
    b2.close_udp()
    need = None
    for i in range(1, 41):
        flows(z, 2, burst=8, wait=0.05)     # round robin: one of the two lands on backend 2
        if z.transitions()[0] >= 1: need = i; break
    errs = z.stat("io_errors"); opened = z.stat("udp_sessions_opened"); tally = z.debug_tally(); z.stop()
    row("send_error", "health on, fall 3, no active check after the first; backend 2's port closed; pairs of new flows, 8 datagrams back to back each",
        "backend 2 marked DOWN after %s pairs; io_errors %s; sessions opened %s; completions by errno: %s" % (need, errs, opened, tally),
        "which completion carried the error is in the tally; io_errors alone does not say")
    return True


def prohibited():
    if os.geteuid() != 0 or subprocess.run(["sh", "-c", "command -v iptables"], capture_output=True).returncode != 0:
        row("prohibited", "needs root and iptables", "skipped", "SKIPPED"); return True
    b1, b2 = Backend(tcp=True), Backend(tcp=True)
    z = Zl4("prohibited", "  health on\n  health_interval 60s\n  health_timeout 100ms\n  health_fall 3\n", [b1, b2]); time.sleep(1.0)
    rule = ["INPUT", "-p", "udp", "--dport", str(b2.port), "-j", "REJECT", "--reject-with", "icmp-host-prohibited"]
    subprocess.run(["iptables", "-I"] + rule, check=True)
    try:
        a = flows(z, 40, wait=0.1); time.sleep(0.3)
        down, up = z.transitions(); errs = z.stat("io_errors"); tally = z.debug_tally()
    finally:
        subprocess.run(["iptables", "-D"] + rule)
    z.stop()
    row("prohibited", "health on, fall 3; backend 2's host firewall rejects UDP with icmp-host-prohibited (firewalld's default reject); 40 new flows",
        "answered %d/40, DOWN lines %d, io_errors %s; completions by errno: %s" % (a, down, errs, tally),
        "OK: a firewall's reject is a failure like a closed port" if down >= 1 else
        "GAP: 20 flows rejected by the backend's firewall, no ejection; the errno is in the tally")
    return down >= 1


CASES = [mixed, all_udp_only, health_off, twin_flap, twin_slow, twin_slow_ctl, sticky_silent, sticky_refused, send_error, prohibited]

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
            bad += 1; row(c.__name__, "probe error", repr(e), "ERROR")
    print("# %d case(s) not OK" % bad)
    sys.exit(1 if bad else 0)
