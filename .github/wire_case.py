#!/usr/bin/env python3
"""One Process / Wire case against the candidate binary, as one attempt record (#192).

    wire_case.py <candidate> <suite> <case> <attempt> <revision> <record>

Runs inside the network namespace .github/wire-lane.sh made for it, as an
unprivileged user, with INIT_NETNS naming the namespace it left. Starts the
candidate with a configuration of its own, drives clients and backends on
loopback, observes at the peers what arrived, from whom and to whom, and
writes the record release-gate.py reads. The proxy's identity is taken from
the running process: the sha256 of /proc/<pid>/exe, its `-V` through the same
file, and its uid, capabilities and namespace.

Ports: listeners 31001-31002, backends 32001-32012, clients 33001-33002 and
stats 31900, all outside the namespace's automatic port range.

Cases (suite/case):
  udp/exact-recipient      16 datagrams up to the longest the proxy announces it
                           relays whole, each answered whole by the backend the
                           listener names and by nobody else, from the address
                           the client sent to
  tcp/bytes-and-eof        256 KiB each way, then EOF each way, in order
  udp/established-under-port-exhaustion
                           an established flow keeps answering while the
                           namespace's automatic port range is exhausted
Planted controls, which must report the fault they plant:
  control/planted-wrong-recipient   the listener names the decoy backend
  control/planted-altered-payload   a relay before the backend alters one byte
  control/planted-missing-pressure  the port range is never exhausted
  control/planted-absent-workload   the client sends nothing
"""
import errno
import hashlib
import os
import re
import select
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

# Every case there is. release-gate.py requires the manifest to name exactly
# these, and reads them from here: keep this a literal.
CASES = (
    "udp/exact-recipient",
    "tcp/bytes-and-eof",
    "udp/established-under-port-exhaustion",
    "control/planted-wrong-recipient",
    "control/planted-altered-payload",
    "control/planted-missing-pressure",
    "control/planted-absent-workload",
)

LO = "127.0.0.1"
UDP_LISTEN, TCP_LISTEN, STATS = 31001, 31002, 31900
UDP_A, UDP_B, UDP_TAMPER, TCP_A, TCP_B = 32001, 32002, 32003, 32011, 32012
CLIENT_UDP, CLIENT_TCP = 33001, 33002


def payload(i, size):
    """Datagram i: an 8-byte nonce, then bytes derived from it, so any receiver can check it whole."""
    nonce = b"%08d" % i
    body = hashlib.shake_256(nonce).digest(max(size - 8, 0)) if size > 8 else b""
    return nonce + body


def intact(data):
    if len(data) < 8 or not data[:8].isdigit():
        return None
    i = int(data[:8])
    return i if data == payload(i, len(data)) else None


class UdpPeer:
    """A UDP backend that echoes and records (nonce or None, length, source) for each datagram."""

    def __init__(self, port, forward=None):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((LO, port))
        self.got, self.forward, self.stop = [], forward, False
        self.back = None
        if forward:  # a relay that alters byte 8 on the way to `forward`
            self.up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.up.connect((LO, forward))
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        socks = [self.sock] + ([self.up] if self.forward else [])
        while not self.stop:
            r, _, _ = select.select(socks, [], [], 0.1)
            for s in r:
                data, src = s.recvfrom(70000)
                if self.forward:
                    if s is self.sock:
                        self.back = src
                        altered = bytearray(data)
                        if len(altered) > 8:
                            altered[8] ^= 0xFF
                        self.up.send(bytes(altered))
                    elif self.back:
                        self.sock.sendto(data, self.back)
                    continue
                self.got.append((intact(data), len(data), src))
                self.sock.sendto(data, src)


class TcpPeer:
    """A TCP backend: reads to EOF, then echoes what it read and closes."""

    def __init__(self, port):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((LO, port))
        self.sock.listen(8)
        self.conns = []
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            data = bytearray()
            while True:
                b = c.recv(65536)
                if not b:
                    break
                data += b
            self.conns.append((len(data), hashlib.sha256(data).hexdigest()))
            c.sendall(data)
            c.shutdown(socket.SHUT_WR)
            c.close()


def proc_status(pid):
    out = {}
    with open(f"/proc/{pid}/status") as f:
        for line in f:
            k, _, v = line.partition(":")
            out[k] = v.strip()
    return out


def main(argv):
    candidate, suite, case, attempt, revision, record = argv[1:7]
    name = f"{suite}/{case}"
    if name not in CASES:
        sys.exit(f"wire_case.py: no case {name}")
    # A watchdog or failed writer leaves a partial, unsealable record on
    # the shared attempt volume rather than only in the guest's /tmp.
    progress = open(record, "x", buffering=1)
    print(f"incomplete {name} attempt {attempt} revision {revision}", file=progress)
    work = tempfile.mkdtemp(prefix="wire-")
    observed = []

    def observe(*words):
        observed.append("observe " + " ".join(str(w) for w in words))
        print(observed[-1], file=progress)

    header = {
        "suite": suite, "case": case, "attempt": attempt, "revision": revision,
        "arch": os.uname().machine, "kernel": os.uname().release,
        "boot-id": open("/proc/sys/kernel/random/boot_id").read().strip(),
    }
    io_uring_disabled = open("/proc/sys/kernel/io_uring_disabled").read().strip()
    port_range = open("/proc/sys/net/ipv4/ip_local_port_range").read().split()
    observe("port-range", *port_range)

    udp_target = UDP_A
    if case == "planted-wrong-recipient":
        udp_target = UDP_B
    if case == "planted-altered-payload":
        udp_target = UDP_TAMPER
    a, b = UdpPeer(UDP_A), UdpPeer(UDP_B)
    if case == "planted-altered-payload":
        UdpPeer(UDP_TAMPER, forward=UDP_A)
    ta, tb = TcpPeer(TCP_A), TcpPeer(TCP_B)
    conf = os.path.join(work, "zl4.conf")
    with open(conf, "w") as f:
        f.write(f"workers 1\naffinity off\nbuffers 64\nbuffer_size 16k\ndrain_timeout 1s\n"
                f"stats {LO}:{STATS}\nlog info\n"
                f"listen udp {LO}:{UDP_LISTEN} {{\n  balance round_robin\n  server {LO}:{udp_target}\n}}\n"
                f"listen tcp {LO}:{TCP_LISTEN} {{\n  server {LO}:{TCP_A}\n}}\n")
    log_path = os.path.join(work, "zl4.log")
    log = open(log_path, "w")
    proxy = subprocess.Popen([candidate, "-c", conf], stdout=log, stderr=subprocess.STDOUT)
    outcome = None
    binary_sha, version, policy = hashlib.sha256(open(candidate, "rb").read()).hexdigest(), "unknown", "unknown"
    sent = 0
    pressure = "none"
    try:
        deadline = time.monotonic() + 10
        ready = False
        while time.monotonic() < deadline and proxy.poll() is None:
            text = open(log_path).read()
            if " workers running" in text:
                ready = True
                break
            time.sleep(0.05)
        exe = f"/proc/{proxy.pid}/exe"
        if proxy.poll() is None:
            binary_sha = hashlib.sha256(open(exe, "rb").read()).hexdigest()
            version = subprocess.run([exe, "-V"], capture_output=True, text=True, timeout=10, check=True).stdout.strip()
            st = proc_status(proxy.pid)
            policy = (f"uid={st['Uid'].split()[1]} cap_eff={st['CapEff']} no_new_privs={st['NoNewPrivs']} "
                      f"io_uring_disabled={io_uring_disabled} netns={os.readlink(f'/proc/{proxy.pid}/ns/net')} "
                      f"init_netns={os.environ.get('INIT_NETNS', 'unknown')}")
        if not ready:
            observe("proxy-not-ready", "exit", proxy.poll())
            outcome = "FAIL proxy-exit"

        if outcome is None and suite in ("udp", "control") and case != "planted-missing-pressure" \
                and case != "established-under-port-exhaustion":
            count = 0 if case == "planted-absent-workload" else 16
            c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            c.bind((LO, CLIENT_UDP))
            c.settimeout(2)
            replies = []
            # Up to, and including, the longest datagram the proxy announced it relays whole.
            m = re.search(r"relayed whole up to (\d+) bytes from clients and (\d+) from servers",
                          open(log_path).read())
            limit = min(int(m.group(1)), int(m.group(2))) if m else 1472
            observe("udp-whole-limit", limit if m else "not-announced")
            sizes = [8, 9, 64, 512, 1200, 1472, 4000, 8192, limit]
            sizes = [s for s in sizes if s <= limit]
            for i in range(count):
                d = payload(i, sizes[i % len(sizes)])
                c.sendto(d, (LO, UDP_LISTEN))
                sent += 1
                try:
                    data, src = c.recvfrom(70000)
                    replies.append((intact(data), len(data), src))
                except socket.timeout:
                    pass
            time.sleep(0.2)
            outcome = judge_udp(observe, count, a.got, b.got, replies)

        if outcome is None and case in ("established-under-port-exhaustion", "planted-missing-pressure"):
            pressure = "port-range-exhausted"
            c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            c.bind((LO, CLIENT_UDP))
            c.settimeout(2)
            replies = []
            d = payload(0, 512)
            c.sendto(d, (LO, UDP_LISTEN))
            sent += 1
            try:
                data, src = c.recvfrom(70000)
                replies.append((intact(data), len(data), src))
            except socket.timeout:
                pass
            held = []
            if case == "established-under-port-exhaustion":
                for _ in range(70000):
                    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    try:
                        s.bind(("0.0.0.0", 0))
                    except OSError:
                        s.close()
                        break
                    held.append(s)
            # The precondition, observed independently: a new socket cannot get a source port.
            probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                probe.connect((LO, UDP_A))
                probe_result = f"bound:{probe.getsockname()[1]}"
            except OSError as e:
                probe_result = errno.errorcode.get(e.errno, str(e.errno))
            probe.close()
            exhausted = probe_result == "EAGAIN" and len(held) == 31
            pressure += f" held={len(held)} probe={probe_result} observed={'yes' if exhausted else 'no'}"
            for i in range(1, 9):
                d = payload(i, 512)
                c.sendto(d, (LO, UDP_LISTEN))
                sent += 1
                try:
                    data, src = c.recvfrom(70000)
                    replies.append((intact(data), len(data), src))
                except socket.timeout:
                    pass
            time.sleep(0.2)
            for s in held:
                s.close()
            outcome = judge_udp(observe, sent, a.got, b.got, replies)
            if not exhausted:
                outcome = "FAIL missing-pressure"

        if outcome is None and suite == "tcp":
            blob = b"".join(hashlib.shake_256(b"%d" % i).digest(4096) for i in range(64))
            c = socket.socket()
            c.bind((LO, CLIENT_TCP))
            c.settimeout(5)
            c.connect((LO, TCP_LISTEN))
            c.sendall(blob)
            sent = len(blob)
            c.shutdown(socket.SHUT_WR)
            back = bytearray()
            eof = False
            while True:
                chunk = c.recv(65536)
                if not chunk:
                    eof = True
                    break
                back += chunk
            c.close()
            time.sleep(0.2)
            want = hashlib.sha256(blob).hexdigest()
            observe("tcp-sent", len(blob), want)
            observe("tcp-a", *[f"{n}:{h}" for n, h in ta.conns])
            observe("tcp-b", *[f"{n}:{h}" for n, h in tb.conns])
            observe("tcp-client-received", len(back), hashlib.sha256(back).hexdigest(), "eof" if eof else "no-eof")
            if sent == 0:
                outcome = "FAIL absent-workload"
            elif tb.conns:
                outcome = "FAIL wrong-recipient"
            elif len(ta.conns) != 1 or not eof:
                outcome = "FAIL missing-reply"
            elif ta.conns[0][1] != want or hashlib.sha256(back).hexdigest() != want:
                outcome = "FAIL altered-payload"
            else:
                outcome = "PASS"

        try:
            m = urllib.request.urlopen(f"http://{LO}:{STATS}/metrics", timeout=2).read().decode()
            for line in m.splitlines():
                if line.startswith("zl4_") and not line.endswith(" 0"):
                    observe("metric", line)
        except OSError as e:
            observe("metrics-unavailable", e)
    except Exception as e:  # the harness failed, not the proxy: never a pass
        observe("harness-exception", repr(e)[:200])
        outcome = "FAIL harness-error"
    finally:
        if proxy.poll() is None:
            proxy.send_signal(signal.SIGTERM)
            try:
                proxy.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proxy.kill()
                proxy.wait()
        observe("proxy-exit", proxy.returncode)
        log.close()
        lines = open(log_path, errors="replace").read().splitlines()
        for line in lines[:30] + (["..."] if len(lines) > 40 else []) + lines[max(30, len(lines) - 10):]:
            observe("proxy-log", line[:200])
    if proxy.returncode != 0 and outcome == "PASS":
        outcome = "FAIL proxy-exit"
    lines = ["zl4-wire-attempt 1"]
    lines += [f"{k} {header[k]}" for k in ("suite", "case", "attempt", "revision")]
    lines += [f"binary-sha256 {binary_sha}", f"version {version}"]
    lines += [f"{k} {header[k]}" for k in ("arch", "kernel", "boot-id")]
    lines += [f"policy {policy}", f"workload sent={sent}", f"pressure {pressure}"]
    lines += observed + [f"outcome {outcome}", "end"]
    progress.close()
    with open(record + ".tmp", "x") as f:
        f.write("\n".join(lines) + "\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(record + ".tmp", record)
    print(f"{name} attempt {attempt}: {outcome}")
    return 0


def judge_udp(observe, count, at_a, at_b, replies):
    observe("udp-sent", count)
    observe("udp-a", *[f"{n}:{l}:{s[1]}" for n, l, s in at_a])
    observe("udp-b", *[f"{n}:{l}:{s[1]}" for n, l, s in at_b])
    observe("udp-replies", *[f"{n}:{l}:{s[0]}:{s[1]}" for n, l, s in replies])
    if count == 0:
        return "FAIL absent-workload"
    if at_b or any(src != (LO, UDP_LISTEN) for _, _, src in replies):
        return "FAIL wrong-recipient"
    if any(n is None for n, _, _ in at_a) or any(n is None for n, _, _ in replies):
        return "FAIL altered-payload"
    a_nonces = [n for n, _, _ in at_a]
    r_nonces = [n for n, _, _ in replies]
    if len(set(a_nonces)) != len(a_nonces) or len(set(r_nonces)) != len(r_nonces):
        return "FAIL duplicate"
    if len(a_nonces) != count or len(r_nonces) != count:
        return "FAIL missing-reply"
    return "PASS"


if __name__ == "__main__":
    sys.exit(main(sys.argv))
