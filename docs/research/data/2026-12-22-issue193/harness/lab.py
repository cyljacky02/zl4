"""Laboratory library of #193's comparison: topology, contenders, sampling, records. Runs as root in the guest.

Topology (one guest, three network namespaces, veth pairs, MTU 1500):

  lc (clients) 10.77.1.10-17 --c0/p0-- 10.77.1.1 lp (proxy) 10.77.2.1 --p1/s0-- 10.77.2.2 ls (backends)
  lc 10.77.4.2 --c2/p2-- 10.77.4.1 lp      the slow path: p2's egress (replies) goes through a TBF
  lc 10.77.3.2 --c1/s1-- 10.77.3.1 ls      the direct path: the no-proxy control

A veth pair processes a packet's receive side on the CPU that sent it. So the
proxy's CPUs pay for the receive side of what the proxy sends (two traversals
per relayed message) and the load CPUs pay for what the proxy receives. That is
symmetric between contenders, but an overload does not also burn the proxy's
CPU in receive softirq, as it would with a NIC interrupting the worker's CPU.
`steer=True` adds receive packet steering, which does charge each side its own
receive work; in this guest it also costs an inter-vCPU interrupt per packet
(about 30% of a zl4 profile), so it is a sensitivity arm, not the main one.
"""
import contextlib, glob, hashlib, json, os, re, shutil, signal, socket, struct, subprocess, sys, threading, time

ROOT = "/opt/zl4-193"
BIN, OUT = f"{ROOT}/bin", f"{ROOT}/out"
CG = "/sys/fs/cgroup/lab"
USER = "labproxy"
P_IP, S_IP, D_IP, SLOW_GW, SLOW_C = "10.77.1.1", "10.77.2.2", "10.77.3.1", "10.77.4.1", "10.77.4.2"
CLIENTS = [f"10.77.1.{i}" for i in range(10, 18)]
MEM_LIMIT = 1 << 30
# Sessions a contender may hold. Every configuration carries a cap that fits MEM_LIMIT, by its own mechanism.
SESSION_CAP = 12000
BUFFERS = 8192  # zl4's default: 8,192 relay buffers of 32 KiB a worker
HZ = os.sysconf("SC_CLK_TCK")


def sh(cmd, check=True, **kw):
    r = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, **kw)
    if check and r.returncode:
        raise RuntimeError(f"{cmd}: rc={r.returncode} {r.stderr.strip()}")
    return r.stdout


def rd(p, d=None):
    try:
        with open(p) as f:
            return f.read()
    except OSError:
        return d


def wr(p, v):
    with open(p, "w") as f:
        f.write(str(v))


def mask(cpus):
    return f"{sum(1 << c for c in cpus):x}"


class Layout:
    """Which CPU does what. Proxy workers own CPUs 0..W-1 and nothing else runs there."""

    def __init__(self, workers):
        self.w = workers
        self.proxy = list(range(workers))
        if workers == 1:
            self.tx, self.rx, self.sink = 2, 1, 3
        else:
            self.tx, self.rx, self.sink = 2, 3, 3
        self.house = 3  # sampling and orchestration

    def d(self):
        return {"workers": self.w, "proxy": self.proxy, "gen_tx": self.tx, "gen_rx": self.rx, "sink": self.sink}


# ---- topology ------------------------------------------------------------------

def net_down():
    for n in ("lc", "lp", "ls"):
        subprocess.run(["ip", "netns", "del", n], capture_output=True)


def net_up(lay, steer=False, slow_kbit=2000, slow_limit=1 << 20):
    # The slow path queues 1 MiB: more than any default socket buffer (212,992 bytes charged), so that the proxy's own send
    # buffer is what fills, as behind a slow NIC queue. With a shallow queue the path drops first and the proxy sees nothing.
    net_down()
    # Guest-wide TCP limits are shared by the proxy and both load sides; out of the way for all.
    sh("sysctl -qw net.ipv4.tcp_mem='131072 196608 262144' net.ipv4.tcp_max_orphans=262144")
    c = []
    for n in ("lc", "lp", "ls"):
        c += [f"ip netns add {n}", f"ip -n {n} link set lo up"]
    for a, na, b, nb in (("c0", "lc", "p0", "lp"), ("p1", "lp", "s0", "ls"), ("c1", "lc", "s1", "ls"), ("c2", "lc", "p2", "lp")):
        c.append(f"ip link add {a} netns {na} numrxqueues 1 numtxqueues 1 type veth peer name {b} netns {nb} numrxqueues 1 numtxqueues 1")
    ad = [("lc", "c0", i) for i in CLIENTS] + [("lp", "p0", P_IP), ("lp", "p1", "10.77.2.1"), ("ls", "s0", S_IP),
          ("lc", "c1", "10.77.3.2"), ("ls", "s1", D_IP), ("lc", "c2", SLOW_C), ("lp", "p2", SLOW_GW)]
    c += [f"ip -n {n} addr add {i}/24 dev {d}" for n, d, i in ad]
    c += [f"ip -n {n} link set {d} up" for n, d in (("lc", "c0"), ("lp", "p0"), ("lp", "p1"), ("ls", "s0"), ("lc", "c1"), ("ls", "s1"), ("lc", "c2"), ("lp", "p2"))]
    c += [f"ip -n lc rule add from {SLOW_C} lookup 104", f"ip -n lc route add {P_IP} dev c2 via {SLOW_GW} table 104",
          f"ip -n lc route add {SLOW_GW} dev c2 table 104"]
    c += [f"tc -n lp qdisc add dev p2 root tbf rate {slow_kbit}kbit burst 4000 limit {slow_limit}"]
    sh(" && ".join(c))
    for n in ("lc", "lp", "ls"):
        for k, v in {"net.ipv4.conf.all.rp_filter": 0, "net.ipv4.conf.default.rp_filter": 0, "net.ipv4.tcp_tw_reuse": 1,
                     "net.ipv4.ip_local_port_range": "1024 65000", "net.core.somaxconn": 65535,
                     "net.ipv4.tcp_max_syn_backlog": 65535, "net.ipv4.icmp_ratelimit": 0}.items():
            sh(["ip", "netns", "exec", n, "sysctl", "-qw", f"{k}={v}"])
        for f in sh(f"ip netns exec {n} sh -c 'ls /proc/sys/net/ipv4/conf/*/rp_filter'").split():
            sh(["ip", "netns", "exec", n, "sh", "-c", f"echo 0 > {f}"])
    side = {"c0": [lay.rx], "c1": [lay.rx], "c2": [lay.rx], "s0": [lay.sink], "s1": [lay.sink], "p0": lay.proxy, "p1": lay.proxy, "p2": lay.proxy}
    for d, cpus in side.items() if steer else ():
        n = {"c": "lc", "s": "ls", "p": "lp"}[d[0]]
        sh(["ip", "netns", "exec", n, "sh", "-c", f"echo {mask(cpus)} > /sys/class/net/{d}/queues/rx-0/rps_cpus"])
    # neighbours resolved before any measured packet
    for n, i in (("lc", P_IP), ("lc", D_IP), ("lp", S_IP), ("lp", CLIENTS[0]), ("lp", SLOW_C)):
        sh(["ip", "netns", "exec", n, "ping", "-c1", "-W1", i], check=False)


def cgroups(lay):
    os.makedirs(CG, exist_ok=True)
    wr("/sys/fs/cgroup/cgroup.subtree_control", "+cpuset +memory +cpu +pids")
    wr(f"{CG}/cgroup.subtree_control", "+cpuset +memory +cpu +pids")
    with contextlib.suppress(OSError):
        os.rmdir(f"{CG}/proxy")  # fresh counters for every cell
    for g in ("proxy", "load"):
        os.makedirs(f"{CG}/{g}", exist_ok=True)
    wr(f"{CG}/proxy/cpuset.cpus", ",".join(map(str, lay.proxy)))
    wr(f"{CG}/proxy/memory.max", MEM_LIMIT)
    wr(f"{CG}/proxy/memory.swap.max", 0)
    wr(f"{CG}/load/cpuset.cpus", "0-3")
    # Everything else in the guest stays off the proxy's CPUs.
    others = ",".join(str(c) for c in range(os.cpu_count()) if c not in lay.proxy)
    for s in ("system.slice", "user.slice", "init.scope"):
        subprocess.run(["systemctl", "set-property", "--runtime", s, f"AllowedCPUs={others}"], capture_output=True)


# ---- contenders ------------------------------------------------------------------

class Contender:
    """One proxy under test. `services` is a list of (proto, listen port, backend 'ip:port')."""
    name = binary = None

    def __init__(self, d, lay, services, **opt):
        self.d, self.lay, self.w, self.sv, self.opt = d, lay, lay.w, services, opt
        os.makedirs(d, exist_ok=True)
        shutil.chown(d, USER, USER)
        os.chmod(d, 0o755)
        self.procs = []  # Popen objects, oldest first

    def write(self, g):
        pass

    def cfg(self, name, text):
        p = f"{self.d}/{name}"
        wr(p, text)
        os.chmod(p, 0o644)
        return p

    def argv(self, g):
        raise NotImplementedError

    def launch(self, argv, tag):
        """In the proxy cgroup and namespace, unprivileged, no-new-privs, no capabilities."""
        out = open(f"{self.d}/{tag}.log", "ab")
        full = ["ip", "netns", "exec", "lp", "setpriv", f"--reuid={USER}", f"--regid={USER}", "--clear-groups", "--no-new-privs",
                "--bounding-set=-all", "--inh-caps=-all", *argv]

        def pre():
            os.setsid()
            wr(f"{CG}/proxy/cgroup.procs", os.getpid())
            os.sched_setaffinity(0, self.lay.proxy)
            import resource
            resource.setrlimit(resource.RLIMIT_NOFILE, (200000, 200000))
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        p = subprocess.Popen(full, stdout=out, stderr=out, stdin=subprocess.DEVNULL, preexec_fn=pre, cwd=self.d,
                             env={"PATH": "/usr/bin:/bin", "HOME": self.d, "TMPDIR": self.d})
        p.tag = tag
        self.procs.append(p)
        return p

    def start(self, timeout=20):
        p = self.launch(self.argv(0), "g0")
        self.wait_ready(p, 0, timeout)
        return p

    def wait_ready(self, p, g, timeout=20):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if self.is_ready(g):
                return time.monotonic_ns()
            if p.poll() is not None:
                raise RuntimeError(f"{self.name} exited {p.returncode} before ready: {self.tail(p.tag)}")
            time.sleep(0.005)
        raise RuntimeError(f"{self.name} not ready after {timeout}s: {self.tail(p.tag)}")

    def tail(self, tag, n=600):
        return (rd(f"{self.d}/{tag}.log", "") or "")[-n:]

    def log(self, tag):
        return rd(f"{self.d}/{tag}.log", "") or ""

    def listening(self):
        want = {(p, lp) for p, lp, _ in self.sv}
        got = set()
        for f, proto in (("tcp", "tcp"), ("udp", "udp"), ("tcp6", "tcp"), ("udp6", "udp")):
            for l in sh(["ip", "netns", "exec", "lp", "cat", f"/proc/net/{f}"], check=False).splitlines()[1:]:
                w = l.split()
                if (proto == "tcp" and w[3] == "0A") or (proto == "udp" and w[3] == "07"):
                    got.add((proto, int(w[1].rsplit(":", 1)[1], 16)))
        return want <= got

    def is_ready(self, g):
        return self.listening()

    def pids(self):
        return [int(x) for x in (rd(f"{CG}/proxy/cgroup.procs", "") or "").split()]

    def stop(self, timeout=30):
        for p in self.procs:
            if p.poll() is None:
                with contextlib.suppress(ProcessLookupError):
                    os.kill(p.pid, signal.SIGKILL)
        for pid in self.pids():
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGCONT)
                os.kill(pid, signal.SIGKILL)
        end = time.monotonic() + timeout
        while self.pids() and time.monotonic() < end:
            time.sleep(0.02)
        for p in self.procs:
            with contextlib.suppress(Exception):
                p.wait(1)

    def identity(self):
        ids = json.loads(rd(f"{BIN}/identities.json"))
        cfgs = {os.path.basename(f): hashlib.sha256(open(f, "rb").read()).hexdigest() for f in sorted(glob.glob(f"{self.d}/*.c*")) if os.path.isfile(f)}
        b = f"{BIN}/{self.binary}"
        sha = hashlib.sha256(open(b, "rb").read()).hexdigest()
        if sha != ids[self.binary]["sha256"]:
            raise RuntimeError(f"{b} is not the binary identities.json names")
        return {"contender": self.name, "binary_sha256": sha, "version": ids[self.binary].get("version", [""])[0], "config_sha256": cfgs, "options": self.opt}


class Zl4(Contender):
    """The candidate with #185's profile: every busy UDP listener in one enforced cell whose cap leaves the others an eighth of
    the arena, and the smallest send buffer, so that its replies queue where the cap counts them."""
    name = binary = "zl4"
    cells = True
    QUIET = (8001, 8101)  # the quiet services' ports (steady.TCPQ, UDPQ)

    def write(self, g):
        o = self.opt
        buffers = o.get("buffers", BUFFERS)
        reuse = f"/dev/shm/zl4-193-{o.get('part', 'one')}"  # of its own, and empty: another run's would close its ports to this one
        shutil.rmtree(reuse, ignore_errors=True)
        os.mkdir(reuse, 0o700)
        shutil.chown(reuse, USER, USER)
        t = [f"workers {self.w}", "affinity on", f"max_conns {o.get('max_conns', SESSION_CAP)}", f"buffers {buffers}", f"stats 127.0.0.1:{o.get('stats', 9600)}",
             "drain_timeout 10s", f"udp_reuse_dir {reuse}"]
        busy = [lp for p, lp, _ in self.sv if p == "udp" and lp not in self.QUIET] if self.cells else []
        if busy:
            t += ["cell busy {", "    guarantee enforced", "    overload shed", f"    max_buffers {buffers * 7 // 8}", "}"]
        for p, lp, b in self.sv:
            t += [f"listen {p} {P_IP}:{lp} {{", *(["    cell busy", "    sndbuf 1"] if lp in busy else []),
                  *(["    backlog 65535", "    idle_timeout 10m"] if p == "tcp" else ["    idle_timeout 60s"]), f"    server {b}", "}"]
        return self.cfg(f"zl4-{o.get('part', g)}.conf", "\n".join(t) + "\n")

    def argv(self, g):
        return [f"{BIN}/zl4", "-c", self.write(g)]

    def is_ready(self, g):
        return "serving: " in self.log(f"g{g}")


class Zl4NoCell(Zl4):
    """The same binary as it is without any cell: one shared pool, default send buffers."""
    name = "zl4-nocell"
    cells = False


class Zl4Two(Zl4NoCell):
    """Two processes, the quiet services in one and the rest in the other, on the same CPU, with half of the relay buffers and
    sessions each, in one cgroup."""
    name = "zl4-2p"

    def start(self, timeout=20):
        every = self.sv
        for i, part in enumerate(q for q in ([s for s in every if s[1] in self.QUIET], [s for s in every if s[1] not in self.QUIET]) if q):
            self.sv, self.opt = part, dict(buffers=BUFFERS // 2, max_conns=SESSION_CAP // 2, stats=9600 + i, part=f"part{i}")
            p = self.launch(self.argv(0), f"part{i}")
            if not wait_until(lambda: "serving: " in self.log(f"part{i}") or p.poll() is not None, timeout) or p.poll() is not None:
                raise RuntimeError(f"zl4-2p part {i}: " + self.tail(f"part{i}"))
        self.sv = every
        return self.procs[0]


class Nginx(Contender):
    """NGINX stream, tuned: every setting that differs from its default is here and has its reason in ../README.md."""
    name = binary = "nginx"
    multi_accept = "off"

    def write(self, g):
        s = ["daemon off;", "master_process on;", f"worker_processes {self.w};", "worker_cpu_affinity auto;", "worker_rlimit_nofile 200000;",
             "worker_shutdown_timeout 10s;", f"pid {self.d}/nginx.pid;", f"error_log {self.d}/error.log notice;",
             f"events {{ worker_connections {2 * SESSION_CAP // self.w + 64}; use epoll; multi_accept {self.multi_accept}; }}", "stream {"]
        for p, lp, b in self.sv:
            s.append(f"server {{ listen {P_IP}:{lp} {'udp reuseport' if p == 'udp' else 'reuseport backlog=65535'}; proxy_pass {b}; proxy_connect_timeout 2s; "
                     + ("proxy_timeout 60s;" if p == "udp" else "proxy_timeout 10m; proxy_buffer_size 32k; tcp_nodelay on;") + " }")
        return self.cfg("nginx.conf", "\n".join(s + ["}"]) + "\n")

    def argv(self, g):
        return [f"{BIN}/nginx", "-p", self.d, "-c", self.write(g), "-e", f"{self.d}/error.log"]

    def is_ready(self, g):
        titles = [(rd(f"/proc/{p}/cmdline", "") or "").replace("\0", " ").strip() for p in self.pids()]
        return self.listening() and titles.count("nginx: worker process") >= self.w


class NginxAlt(Nginx):
    """Not a contender: the other value of `multi_accept`, for the calibration that chose it."""
    name = "nginx-alt"
    multi_accept = "on"


CONTENDERS = {c.name: c for c in (Zl4, Zl4NoCell, Zl4Two, Nginx, NginxAlt)}


# ---- load --------------------------------------------------------------------------

class Load:
    """Starts sinks and generators of one cell and collects their reports."""

    def __init__(self, d, run, lay):
        self.d, self.run, self.lay = d, run, lay
        self.sinks, self.gens = {}, {}

    def _env(self, ns, argv, log, cpus=None):
        def pre():
            wr(f"{CG}/load/cgroup.procs", os.getpid())
            if cpus:
                os.sched_setaffinity(0, cpus)
        return subprocess.Popen(["ip", "netns", "exec", ns, *map(str, argv)], stdout=subprocess.PIPE, stderr=open(log, "ab"), text=True, preexec_fn=pre)

    def sink(self, name, ports, plant=(), cpu=None, fifo=0, ontime_us=50000, reply_every=1, ip="0.0.0.0"):
        a = [f"{BIN}/lab-sink", "--out", f"{self.d}/{name}.sink.json", "--run", self.run, "--cpu", self.lay.sink if cpu is None else cpu,
             "--fifo", fifo, "--ontime-us", ontime_us, "--reply-every", reply_every]
        for p, port in ports:
            a += [f"--{p}", f"{ip}:{port}"]
        for x in plant:
            a += ["--plant", x]
        p = self._env("ls", a, f"{self.d}/{name}.sink.log")
        if p.stdout.readline().strip() != "ready":
            raise RuntimeError(f"sink {name}: " + (rd(f"{self.d}/{name}.sink.log") or ""))
        self.sinks[name] = p

    def gen(self, name, mode, to, phases, svc, bind=None, **o):
        a = [f"{BIN}/lab-gen", mode, "--to", to, "--bind", ",".join(bind or CLIENTS), "--out", f"{self.d}/{name}.gen.json", "--run", self.run, "--svc", svc,
             "--phases", ",".join(f"{r}@{s}" for r, s in phases)]
        o.setdefault("cpu_tx", self.lay.tx)
        o.setdefault("cpu_rx", self.lay.rx)
        if o.pop("events", False):
            a += ["--events", f"{self.d}/{name}.events"]
        for k, v in o.items():
            a += ["--" + k.replace("_", "-"), v]
        self.gens[name] = self._env("lc", a, f"{self.d}/{name}.gen.log")

    def wait(self, timeout):
        end = time.monotonic() + timeout
        for n, p in self.gens.items():
            try:
                rc = p.wait(max(0.1, end - time.monotonic()))
            except subprocess.TimeoutExpired:
                p.kill()
                raise RuntimeError(f"generator {n} did not finish")
            if rc:
                raise RuntimeError(f"generator {n} rc={rc}: " + (rd(f"{self.d}/{n}.gen.log") or "")[-300:])

    def finish(self):
        for p in self.gens.values():
            if p.poll() is None:
                p.kill()
        for p in self.sinks.values():
            p.terminate()
        for n, p in self.sinks.items():
            try:
                p.wait(20)
            except subprocess.TimeoutExpired:
                p.kill()
        r = {}
        for n in self.gens:
            t = rd(f"{self.d}/{n}.gen.json")
            r[n] = json.loads(t) if t else None
        s = {}
        for n in self.sinks:
            t = rd(f"{self.d}/{n}.sink.json")
            if t:
                s.update({f"{n}/{k}": v for k, v in json.loads(t)["ports"].items()})
                s[f"{n}/cpu_ns"], s[f"{n}/wall_ns"] = json.loads(t)["cpu_ns"], json.loads(t)["wall_ns"]
        return r, s


# ---- sampling ------------------------------------------------------------------------

def cpu_lines():
    r = {}
    for l in rd("/proc/stat").splitlines():
        m = re.match(r"cpu(\d+) (.*)", l)
        if m:
            v = list(map(int, m[2].split()))
            r[int(m[1])] = {"user": v[0] + v[1], "sys": v[2], "idle": v[3] + v[4], "irq": v[5], "softirq": v[6], "steal": v[7]}
    return r


def kv(p):
    return {k: int(v) for k, v in (l.split() for l in (rd(p, "") or "").splitlines() if len(l.split()) == 2)}


def snmp(ns):
    r, ls = {}, sh(["ip", "netns", "exec", ns, "cat", "/proc/net/snmp", "/proc/net/netstat"]).splitlines()
    for a, b in zip(ls[::2], ls[1::2]):
        p = a.split(":")[0]
        r.update({f"{p}.{k}": int(v) for k, v in zip(a.split()[1:], b.split()[1:])})
    keep = ("Udp.InDatagrams", "Udp.NoPorts", "Udp.InErrors", "Udp.OutDatagrams", "Udp.RcvbufErrors", "Udp.SndbufErrors", "Tcp.RetransSegs", "Tcp.OutRsts",
            "Tcp.AttemptFails", "Tcp.EstabResets", "TcpExt.ListenOverflows", "TcpExt.ListenDrops", "TcpExt.TCPTimeouts", "TcpExt.TCPAbortOnData", "TcpExt.TCPBacklogDrop")
    return {k: r.get(k, 0) for k in keep}


def softnet():
    return [[int(x, 16) for x in l.split()[:3]] for l in rd("/proc/net/softnet_stat").splitlines()]


def qdisc_slow():
    j = json.loads(sh("tc -n lp -s -j qdisc show dev p2") or "[]")
    return {k: j[0].get(k, 0) for k in ("packets", "bytes", "drops", "backlog")} if j else {}


def counters():
    return {"t": time.monotonic_ns(), "cpu": cpu_lines(), "cg": kv(f"{CG}/proxy/cpu.stat"), "mem_events": kv(f"{CG}/proxy/memory.events"), "snmp": {n: snmp(n) for n in ("lc", "lp", "ls")},
            "softnet": softnet(), "slow_q": qdisc_slow()}


def delta(a, b):
    if isinstance(a, dict):
        return {k: delta(a[k], b[k]) for k in a if k in b}
    if isinstance(a, list):
        return [delta(x, y) for x, y in zip(a, b)]
    return b - a


class Sampler(threading.Thread):
    """Every 200 ms: what the cgroup is charged, TCP and received UDP queues included (`sock`), and what the proxy's UDP sockets
    hold unsent, which the kernel charges to no cgroup and which is therefore read from the sockets' own table."""
    COLS = ["t_ns", "memory", "anon", "sock", "kernel", "udp_send_queues"]

    def __init__(self, pids, ms=200):
        super().__init__(daemon=True)
        self.ms, self.rows, self.go, self.pid = ms, [], True, pids[0]

    def run(self):
        while self.go:
            m = kv(f"{CG}/proxy/memory.stat")
            self.rows.append([time.monotonic_ns(), int(rd(f"{CG}/proxy/memory.current", "0")), *(m.get(k, 0) for k in ("anon", "sock", "kernel")),
                              sum(int(l[4].split(":")[0], 16) for l in udp_table(self.pid))])
            time.sleep(self.ms / 1000)

    def stop(self):
        self.go = False
        self.join()
        return {"cols": self.COLS, "rows": self.rows}


def udp_table(pid):
    """The UDP sockets of a process's network namespace, as /proc/net/udp's columns."""
    return [l.split() for f in ("udp", "udp6") for l in (rd(f"/proc/{pid}/net/{f}", "") or "").splitlines()[1:]]


def udp_drops(pid):
    """Datagrams the kernel dropped at the proxy's sockets, never read: per listener's port, and per backend's port for the
    sockets towards it."""
    r = {}
    for l in udp_table(pid):
        near, far = (int(x.rsplit(":", 1)[1], 16) for x in l[1:3])
        k = f"to{far}" if far else f"at{near}"
        r[k] = r.get(k, 0) + int(l[-1])
    return r


def memory_use(series, t0=0, t1=1 << 63):
    """Total memory in [t0, t1): the cgroup's plus the unsent UDP queues; median, peak, and what the peak was made of."""
    rows = [dict(zip(series["cols"], r)) for r in series["rows"] if t0 <= r[0] < t1]
    if not rows:
        return None
    total = lambda r: r["memory"] + r["udp_send_queues"]
    top = max(rows, key=total)
    return {"median": sorted(map(total, rows))[len(rows) // 2], "peak": total(top), "samples": len(rows), "at_peak": {k: top[k] for k in series["cols"][1:]}}


def cpu_use(d, lay, secs):
    """CPU seconds over a counters() delta: all work on the proxy's CPUs, and the cgroup's own view."""
    p = {k: sum(d["cpu"][c][k] for c in lay.proxy) / HZ for k in ("user", "sys", "softirq", "irq", "steal", "idle")}
    busy = p["user"] + p["sys"] + p["softirq"] + p["irq"]
    return {"proxy_cpus": p, "busy_s": busy, "util": busy / (secs * len(lay.proxy)) if secs else 0,
            "cgroup_usec": {k: d["cg"].get(k, 0) for k in ("usage_usec", "user_usec", "system_usec")},
            "others": {c: {k: d["cpu"][c][k] / HZ for k in ("user", "sys", "softirq", "steal", "idle")} for c in d["cpu"] if c not in lay.proxy}}


# ---- records ----------------------------------------------------------------------------

def environment():
    return {"kernel": os.uname().release, "boot": rd("/proc/sys/kernel/random/boot_id").strip(), "cpus": os.cpu_count(),
            "mem_kb": int(re.search(r"MemTotal:\s+(\d+)", rd("/proc/meminfo"))[1]), "loadavg": rd("/proc/loadavg").split()[:3],
            "cmdline": rd("/proc/cmdline").strip(), "utc": time.strftime("%FT%TZ", time.gmtime()),
            "harness_sha256": {os.path.basename(f): hashlib.sha256(open(f, "rb").read()).hexdigest() for f in sorted(glob.glob(os.path.dirname(os.path.abspath(__file__)) + "/*")) if os.path.isfile(f)},
            "host_note": os.environ.get("LAB_HOST_NOTE", "")}


class Record:
    """One attempt. Written whether it succeeds or not; nothing is ever overwritten."""

    def __init__(self, session, case, params):
        self.session = session
        n = 0
        while os.path.exists(f"{OUT}/{session}/{case}.{n}"):
            n += 1
        self.id, self.d = f"{case}.{n}", f"{OUT}/{session}/{case}.{n}"
        os.makedirs(self.d)
        self.row = {"id": self.id, "session": session, "case": case, "attempt": n, "params": params, "status": "started", "t0": time.time()}

    def done(self, status, **kw):
        self.row.update(status=status, seconds=round(time.time() - self.row.pop("t0"), 2), **kw)
        wr(f"{self.d}/row.json", json.dumps(self.row, indent=1, default=str))
        with open(f"{OUT}/{self.session}/rows.jsonl", "a") as f:
            f.write(json.dumps(self.row, default=str) + "\n")
        return self.row


def run_number(session, case):
    return int.from_bytes(hashlib.sha256(f"{session}/{case}/{time.time_ns()}".encode()).digest()[:4], "little") or 1


def wait_until(fn, timeout):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if fn():
            return True
        time.sleep(0.005)
    return False


def quiet_guest():
    """Takes the guest for this session. Lima's agent otherwise burns half a CPU watching our sockets; ssh does not need it."""
    subprocess.run(["systemctl", "stop", "lima-guestagent"], capture_output=True)


def strangers():
    """Processes outside the laboratory that use CPU now: [(cpu fraction, command)]."""
    def snap():
        r = {}
        for p in glob.glob("/proc/[0-9]*"):
            s = rd(p + "/stat")
            if s and "/lab/" not in (rd(p + "/cgroup") or ""):
                f = s.rsplit(")", 1)[1].split()
                r[p] = (int(f[11]) + int(f[12]), s.split("(", 1)[1].rsplit(")", 1)[0])
        return r
    a = snap()
    time.sleep(2)
    b = snap()
    return sorted(((round((b[p][0] - a.get(p, (0,))[0]) / HZ / 2, 2), b[p][1]) for p in b if b[p][0] - a.get(p, (0,))[0] > 0.05 * HZ * 2), reverse=True)


def ensure_user():
    if subprocess.run(["id", USER], capture_output=True).returncode:
        sh(["useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", USER])
