"""W1, W2 and W3 of #193's comparison (../README.md). Each function runs one cell and returns its record."""
import json, os, re, time
from lab import *

PLAN = json.loads(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../plan.json")).read())
ONTIME = PLAN["ontime_us"]


def make(name, d, lay, services):
    """`-aa` is the same contender, binary and configuration under a second name (the A/A pair)."""
    return CONTENDERS[name.removesuffix("-aa")](d, lay, services)


def proto_of(kind):
    return "udp" if PLAN["kinds"][kind]["mode"] == "udp" else "tcp"


class EdgeCounters(threading.Thread):
    """Reads the CPU counters at given instants (absolute monotonic ns)."""

    def __init__(self, edges):
        super().__init__(daemon=True)
        self.edges, self.got = edges, []

    def run(self):
        for e in self.edges:
            dt = (e - time.monotonic_ns()) / 1e9
            if dt > 0:
                time.sleep(dt)
            self.got.append({"t": time.monotonic_ns(), "cpu": cpu_lines(), "cg": kv(f"{CG}/proxy/cpu.stat")})


def witness(gens, sinks, d=None, secs=None):
    """(invalid, failures). Invalid: reasons why this cell cannot speak about the proxy; empty means the load side kept up.
    Failures: a message of this very run at the wrong recipient, or damaged. They are the contender's, and no reason to repeat."""
    w, bad, failures = PLAN["witness"], [], []
    for n, g in gens.items():
        if g is None:
            failures.append(f"{n}: no report")
            continue
        # A TCP message waits for its connection, so its send lag is the proxy's doing and says nothing about the generator.
        # An overload has only to be kept up. On a veth pair its sender also pays for what each datagram costs at the proxy's
        # socket, so that it falls behind says little; it may not take more than a fifth longer. W1 judges lag per load step.
        limit = w["gen_lag_p99_us"] if n.startswith("quiet") else w["overload_lag_share"] * max(g["phases"])[1] * 1e6
        if g["gen"]["lag_us"]["p99"] > limit and g["mode"] == "udp" and n != "g":
            bad.append(f"{n}: generator late, p99 {g['gen']['lag_us']['p99']} us")
        if g["gen"]["rx_sock_drops"] > w["gen_rx_drops"]:
            bad.append(f"{n}: generator dropped {g['gen']['rx_sock_drops']} replies")
        for k, to in (("stale", bad), ("foreign", failures), ("corrupt", failures)):
            if g[k]:
                to.append(f"{n}: {g[k]} {k} messages")
    for n, s in sinks.items():
        # Damage on the way up is known to the backend alone: its client only misses the answer.
        if isinstance(s, dict) and s.get("corrupt"):
            failures.append(f"{n}: {s['corrupt']} corrupt messages at the backend")
        if isinstance(s, dict) and "/udp" in n and s["sock_drops"] > w["sink_drops"]:
            bad.append(f"{n}: receiver dropped {s['sock_drops']}")
    if d and secs:
        st = sum(d["cpu"][c]["steal"] for c in d["cpu"]) / HZ / (secs * len(d["cpu"]))
        if st > w["steal_frac"]:
            bad.append(f"steal {st:.3f}")
    return bad, failures


def directions(g, s):
    """Up and down accounts of one service from both ends; never pooled across services."""
    off = sum(c["offered"] for c in g["classes"])
    ok = sum(c["ontime"] + c["late"] for c in g["classes"])
    unsent = sum(c["missing_by"].get("unsent", 0) + c["missing_by"].get("send_error", 0) for c in g["classes"])
    r = {"offered": off, "unsent": unsent, "delivered": ok, "ontime": sum(c["ontime"] for c in g["classes"]), "late": sum(c["late"] for c in g["classes"]),
         "missing": off - ok, "dup": g["dup"], "corrupt": g["corrupt"], "foreign": g["foreign"], "stale": g["stale"], "reordered": g["reordered"]}
    if s:
        r["up"] = {"offered": off - unsent, "arrived": s["unique"], "missing": off - unsent - s["unique"], "late": s["late"], "dup": s["dup"], "corrupt": s["corrupt"], "us": s["up_us"]}
        r["down"] = {"offered": s["replies"], "arrived": ok, "missing": s["replies"] - ok - g["dup"], "dup": g["dup"], "corrupt": g["corrupt"]}
    r["by_size"] = [{k: c[k] for k in ("size", "rsize", "offered", "ontime", "late", "missing", "missing_by", "rtt_us", "up_us", "down_us")} for c in g["classes"]]
    return r


def fresh(rec, lay, **net):
    ensure_user()
    cgroups(lay)
    net_up(lay, **net)
    return run_number(rec.session, rec.id)


def guarded(rec, fn):
    """Runs a cell; every outcome, exceptions included, becomes a row."""
    c = []
    try:
        r = fn(c)
        return rec.done(r.pop("status", "ok"), env=environment(), **r)
    except Exception as e:
        return rec.done("failed", error=repr(e), env=environment())
    finally:
        for x in c:
            x.stop()
        with contextlib.suppress(OSError):
            wr(f"{CG}/load/cgroup.kill", 1)  # a cell that failed half-way leaves no load behind


def rejected(g, s, drops, listeners):
    """What became of the messages nobody got an answer to, by one rule for every contender and seen from outside it.

    UDP, per listener and direction: sent, dropped by the kernel at a socket of the proxy's (never read), and not forwarded:
    the rest, which the proxy read and did not pass on, or could not. TCP: what the client was told, and what it was not."""
    r = {}
    for port in sorted({p for p in listeners.values()}):
        gens = [g[n] for n, p in listeners.items() if p == port and g.get(n)]
        if not gens:
            continue
        cls = [c for x in gens for c in x["classes"]]
        if gens[0]["mode"] == "udp":
            sink = next(v for k, v in s.items() if k.endswith(f"/udp{port + 1000}"))
            sent = sum(c["offered"] - c["missing_by"].get("unsent", 0) - c["missing_by"].get("send_error", 0) for c in cls)
            back = sum(c["ontime"] + c["late"] for c in cls)
            ku, kd = drops.get(f"at{port}", 0), drops.get(f"to{port + 1000}", 0)
            r[str(port)] = {"up": {"sent": sent, "arrived": sink["unique"], "kernel": ku, "not_forwarded": sent - sink["unique"] - ku},
                            "down": {"sent": sink["replies"], "arrived": back, "kernel": kd, "not_forwarded": sink["replies"] - back - kd}}
        else:
            by = {}
            for c in cls:
                for k, v in c["missing_by"].items():
                    by[k] = by.get(k, 0) + v
            r[str(port)] = {"told": {k: by.get(k, 0) for k in ("refused", "reset", "eof")}, "untold": {k: v for k, v in by.items() if k not in ("refused", "reset", "eof")}}
    return r


class Cell:
    """The proxy, the load and what is read around it."""

    def __init__(self, rec, lay, name, services, alive):
        self.run, self.lay, self.c = fresh(rec, lay), lay, None
        if name != "direct":
            self.c = make(name, rec.d + "/proxy", lay, services)
            alive.append(self.c)
            self.c.start()
        self.L = Load(rec.d, self.run, lay)

    def open(self):
        self.a = counters()
        if self.c:
            self.born = set(self.c.pids())
            self.pid = self.c.pids()[0]
            self.d0 = udp_drops(self.pid)
            self.sm = Sampler([self.pid])
            self.sm.start()

    def close(self, listeners):
        """(generators, sinks, counter changes, what goes into every row)"""
        d = delta(self.a, counters())
        series, drops, died = None, {}, []
        if self.c:
            # Killed for its memory, NGINX's worker is started again by its master: that is a result, and stays in mem_events.
            gone = len(self.born - set(self.c.pids()))
            if gone and not (d["mem_events"].get("oom_kill") and all(p.poll() is None for p in self.c.procs)):
                died = [f"the contender died: {gone} of its {len(self.born)} processes are gone"]
            series = self.sm.stop()
            drops = {k: v - self.d0.get(k, 0) for k, v in udp_drops(self.pid).items()}
            own = [l for i in range(2) for l in sh(["ip", "netns", "exec", "lp", "curl", "-s", "-m", "2", f"http://127.0.0.1:{9600 + i}/metrics"], check=False).splitlines()
                   if re.match(r"zl4_(udp_(failed|rejected|dropped|flows_refused)|conns_rejected)", l) and not l.endswith(" 0")]
        g, s = self.L.finish()
        invalid, failures = witness(g, s, d, d["t"] / 1e9)
        row = {"identity": self.c.identity() if self.c else {"contender": "direct"}, "gen": {n: v["gen"] for n, v in g.items() if v},
               "conn": {n: {k: x for k, x in v["conn"].items() if k != "log"} for n, v in g.items() if v and "conn" in v},
               "mem_events": d["mem_events"], "invalid": invalid, "failures": died + failures, "kernel_counters": {"snmp": d["snmp"], "softnet": d["softnet"], "slow_q": d["slow_q"]}}
        if self.c:
            row |= {"rejected": rejected(g, s, drops, listeners), "own_counters": own, "memory_series": series, "memory": memory_use(series)}
        return g, s, d, row


# ---- W1 ---------------------------------------------------------------------------------

def w1(session, name, kind, grid=None, step=None, plant=(), dead=False, frozen=False, case=None):
    p = PLAN["W1"]
    grid, step = grid or p["grid"][kind], step or p["step_s"]
    lay = Layout(1)
    rec = Record(session, case or f"W1-{kind}-{name}", {"contender": name, "kind": kind, "grid": grid, "step_s": step, "plant": list(plant), "dead": dead, "frozen": frozen, "layout": lay.d()})

    def cell(alive):
        proto, direct = proto_of(kind), name == "direct"
        port = 8102 if proto == "udp" else 8001
        x = Cell(rec, lay, name, [(proto, port, f"{S_IP}:{port + 1000}")], alive)
        x.L.sink("s", [(proto, port + 1000)], plant=plant, ontime_us=ONTIME)
        phases, edges, at = [(p["gap_rate"], p["warm_s"])], [], p["warm_s"]
        for r in grid:
            edges += [at, at + step]
            phases += [(r, step), (p["gap_rate"], p["gap_s"])]
            at += step + p["gap_s"]
        base = time.monotonic_ns() + 600_000_000
        k = PLAN["kinds"][kind]
        ec = EdgeCounters([base + int(e * 1e9) for e in edges])
        ec.start()
        x.open()
        if dead:
            x.sm.stop()
            x.c.stop()
        x.L.gen("g", k["mode"], f"{D_IP}:{port + 1000}" if direct else f"{P_IP}:{port}", phases, 1, bind=["10.77.3.2"] if direct else None, start_at=base,
                ontime_us=ONTIME, **k["opts"])
        if frozen:  # control: the proxy reads nothing for a second, so its socket overflows
            time.sleep(max(0, (base - time.monotonic_ns()) / 1e9) + edges[0] + 0.3)
            for sig in (signal.SIGSTOP, signal.SIGCONT):
                for pid in x.c.pids():
                    os.kill(pid, sig)
                time.sleep(1.0)
        x.L.wait(at + 60)
        ec.join()
        g, s, d, row = x.close({"g": port})
        g0, steps = g["g"], []
        for i, r in enumerate(grid):
            iv = g0["iv"]
            lo, hi = round(edges[2 * i] * 1000 / g0["iv_ms"]), round(edges[2 * i + 1] * 1000 / g0["iv_ms"])
            z = slice(lo, hi)
            of, on, late = (sum(iv[q][z]) for q in ("offered", "ontime", "late"))
            dd = delta(ec.got[2 * i], ec.got[2 * i + 1])
            cu = cpu_use(dd, lay, dd["t"] / 1e9)
            steps.append({"rate": r, "offered": of, "ontime": on, "late": late, "missing": of - on - late, "ontime_ratio": on / of if of else None,
                          "goodput_per_s": on / step, "done_bytes_per_s": sum(iv["done_bytes"][z]) / step,
                          "sent_5ms_late": sum(iv["sent_5ms_late"][z]) / of if of else None,
                          "p50_us": sorted(iv["p50"][z])[(hi - lo) // 2], "p99_iv_median_us": sorted(iv["p99"][z])[(hi - lo) // 2], "p99_iv_max_us": max(iv["p99"][z]),
                          "max_us": max(iv["max"][z]), "util": cu["util"], "busy_s": cu["busy_s"], "cpu": cu["proxy_cpus"], "cgroup": cu["cgroup_usec"],
                          "busy_us_per_ontime": cu["busy_s"] * 1e6 / on if on else None,
                          "memory": memory_use(row["memory_series"], base + int(edges[2 * i] * 1e9), base + int(edges[2 * i + 1] * 1e9)) if x.c else None})
        return {**row, "steps": steps, "account": directions(g0, s[f"s/{proto}{port + 1000}"]), "sink_cpu": s["s/cpu_ns"] / s["s/wall_ns"],
                "invalid_steps": [q["rate"] for q in steps if proto == "udp" and q["sent_5ms_late"] > PLAN["witness"]["step_late_frac"]]}
    return guarded(rec, cell)


# ---- W2 and W3 ----------------------------------------------------------------------------

TCPQ, UDPQ, O1, O2, STCP, OC = 8001, 8101, 8102, 8103, 8002, 8003
SVC = {TCPQ: 1, UDPQ: 2, O1: 3, O2: 4, STCP: 5, OC: 6}
SLOW_SVC = 7  # slow clients share a listener with others: a service of their own, so a reply across the two groups is `foreign`
SERVICES = [(p, lp, f"{S_IP}:{lp + 1000}") for p, lp in (("tcp", TCPQ), ("udp", UDPQ), ("udp", O1), ("udp", O2), ("tcp", STCP), ("tcp", OC))]
LISTENERS = {"quiet-tcp": TCPQ, "quiet-udp": UDPQ, "over1": O1, "over2": O2, "slow-udp": O1, "slow-tcp": STCP, "churn": OC}


def quiet(L, lay, secs, base, rate, **o):
    # On the transmit CPU at real-time priority: the receive CPUs also run the disturbance's softirq, which no priority preempts.
    q = PLAN["W2"]
    for proto, port in (("tcp", TCPQ), ("udp", UDPQ)):
        L.gen(f"quiet-{proto}", proto, f"{P_IP}:{port}", [(rate, secs)], SVC[port], start_at=base, sizes=q["quiet_sizes"], flows=q["quiet_flows"],
              fifo=20, cpu_tx=lay.tx, cpu_rx=lay.tx, ontime_us=ONTIME, **o)


def sinks(x, plant):
    x.L.sink("quiet", [("tcp", TCPQ + 1000), ("udp", UDPQ + 1000)], fifo=30, plant=plant, ontime_us=ONTIME)
    x.L.sink("other", [("udp", O1 + 1000), ("udp", O2 + 1000), ("tcp", STCP + 1000), ("tcp", OC + 1000)], ontime_us=ONTIME)


def accounts(g, s):
    """Per service; the two directions apart only where a listener has one kind of client."""
    shared = "over1" in g and "slow-udp" in g
    return {n: directions(v, None if shared and LISTENERS[n] == O1 else s[f"{'quiet' if n.startswith('quiet') else 'other'}/{'udp' if v['mode'] == 'udp' else 'tcp'}{LISTENERS[n] + 1000}"])
            for n, v in g.items()}


def w2(session, name, cond, secs=None, plant=(), case=None):
    q = PLAN["W2"]
    secs = secs or q["secs"]
    lay = Layout(1)
    rec = Record(session, case or f"W2-{cond}-{name}", {"contender": name, "condition": cond, "secs": secs, "plant": list(plant), "layout": lay.d()})

    def cell(alive):
        x = Cell(rec, lay, name, SERVICES, alive)
        L = x.L
        sinks(x, plant)
        base = time.monotonic_ns() + 800_000_000
        quiet(L, lay, secs + 1, base, q["quiet_rate"])
        t1 = base + 500_000_000  # the disturbance runs inside the quiet window
        for i, r in enumerate(q["overload"].get(cond, ())):
            port = (O1, O2)[i]
            L.gen(f"over{i + 1}", "udp", f"{P_IP}:{port}", [(r, secs)], SVC[port], start_at=t1, flows=q["overload_flows"], sizes=q["overload_size"],
                  bind=CLIENTS[4 * i:4 * i + 4], cpu_tx=(2, 1)[i], cpu_rx=3, ontime_us=ONTIME)
        if cond == "oc":
            L.gen("churn", "churn", f"{P_IP}:{OC}", [(q["churn_overload"], secs)], SVC[OC], start_at=t1, sizes="64", ontime_us=ONTIME)
        if cond in ("st", "all"):
            o = q["slow_tcp"]
            L.gen("slow-tcp", "tcp", f"{P_IP}:{STCP}", [(o["rate"], secs)], SVC[STCP], start_at=t1, flows=o["flows"], sizes="64", rsizes=o["rsizes"], read_rate=o["read_rate"],
                  rcvbuf=o["rcvbuf"], cpu_tx=1, ontime_us=ONTIME)
        if cond in ("sx", "all"):
            o = q["slow_udp"]
            L.gen("slow-udp", "udp", f"{P_IP}:{O1}", [(o["rate"], secs)], SLOW_SVC, start_at=t1, flows=o["flows"], sizes=o["sizes"], rsizes=o["rsizes"], bind=[SLOW_C], cpu_tx=1, cpu_rx=1,
                  ontime_us=ONTIME)
        while time.monotonic_ns() < t1 + 200_000_000:
            time.sleep(0.01)
        x.open()
        a = {"t": time.monotonic_ns(), "cpu": cpu_lines(), "cg": kv(f"{CG}/proxy/cpu.stat")}
        time.sleep(secs - 0.6)
        b = {"t": time.monotonic_ns(), "cpu": cpu_lines(), "cg": kv(f"{CG}/proxy/cpu.stat")}
        L.wait(secs + 60)
        g, s, d, row = x.close(LISTENERS)
        if d["slow_q"].get("drops"):
            row["invalid"].append(f"the slow path itself dropped {d['slow_q']['drops']}")
        use = delta(a, b)
        return {**row, "services": accounts(g, s), "cpu": cpu_use(use, lay, use["t"] / 1e9), "memory": memory_use(row["memory_series"], a["t"], b["t"])}
    return guarded(rec, cell)


def recovery(g, over_end_s, pre_s, hold_s, eps):
    """Seconds after the overload ends until the on-time ratio is back to its value before it, and stays for hold_s."""
    iv, ms = g["iv"], g["iv_ms"]
    r = [on / of if of else None for on, of in zip(iv["ontime"], iv["offered"])]
    n = lambda s: round(s * 1000 / ms)
    pre = [x for x in r[n(0.5):n(pre_s)] if x is not None]
    want = sum(pre) / len(pre) - eps
    hold, first = n(hold_s), n(over_end_s)
    last = max(i for i, x in enumerate(r) if x is not None) + 1
    for i in range(first, last - hold + 1):
        w = [x for x in r[i:i + hold] if x is not None]
        if w and sum(w) / len(w) >= want and r[i] is not None and r[i] >= want:
            return {"pre_ratio": want + eps, "recovery_s": (i - first) * ms / 1000}
    return {"pre_ratio": want + eps, "recovery_s": None}


def w3(session, name, cond, plant=(), case=None):
    q = PLAN["W3"]
    lay = Layout(1)
    rec = Record(session, case or f"W3-{cond}-{name}", {"contender": name, "condition": cond, "plant": list(plant), "layout": lay.d()})

    def cell(alive):
        x = Cell(rec, lay, name, SERVICES, alive)
        L = x.L
        sinks(x, plant)
        total = q["pre_s"] + q["over_s"] + q["post_s"]
        base = time.monotonic_ns() + 800_000_000
        x.open()
        quiet(L, lay, total, base, q["quiet_rate"], iv_ms=q["iv_ms"])
        lo, hi = q["udp_rates"] if cond == "udp" else q["churn_rates"]
        ph = [(lo, q["pre_s"]), (hi, q["over_s"]), (lo, q["post_s"])]
        if cond == "udp":
            L.gen("over1", "udp", f"{P_IP}:{O1}", ph, SVC[O1], start_at=base, flows=64, sizes="64", iv_ms=q["iv_ms"], cpu_rx=3, ontime_us=ONTIME)
        else:
            L.gen("churn", "churn", f"{P_IP}:{OC}", ph, SVC[OC], start_at=base, sizes="64", iv_ms=q["iv_ms"], ontime_us=ONTIME)
        L.wait(total + 60)
        g, s, d, row = x.close(LISTENERS)
        edge = [base + int(t * 1e9) for t in (0, q["pre_s"], q["pre_s"] + q["over_s"], total)]
        during = {}
        for n, v in g.items():
            z = slice(round(q["pre_s"] * 1000 / q["iv_ms"]), round((q["pre_s"] + q["over_s"]) * 1000 / q["iv_ms"]))
            of = sum(v["iv"]["offered"][z])
            during[n] = {**{k: sum(v["iv"][k][z]) for k in ("offered", "ontime", "late", "missing")}, "ontime_ratio": sum(v["iv"]["ontime"][z]) / of if of else None}
        return {**row, "services": accounts(g, s), "during_overload": during,
                "recovery": {n: recovery(v, q["pre_s"] + q["over_s"], q["pre_s"], q["hold_s"], q["epsilon"]) for n, v in g.items()},
                "cpu": cpu_use(d, lay, d["t"] / 1e9), "memory_by_phase": {k: memory_use(row["memory_series"], a, b) for k, a, b in zip(("before", "during", "after"), edge, edge[1:])}}
    return guarded(rec, cell)
