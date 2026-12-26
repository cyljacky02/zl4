#!/usr/bin/env python3
"""Reads a session of the comparison again, from its raw rows alone.

    analyse.py ROWS.jsonl[.gz] SESSION.json [--commit C] [--sha256 S]

First whether it is valid (`problems`: controls, identities, five valid repetitions of every cell, each run once, in the seed's
order and whole), then the tables, then where the quiet services did better or worse with zl4. Exit 0 only if it is valid. The rules are the
contract's."""
import collections, gzip, hashlib, json, math, random, re, statistics as st, sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import controls  # noqa: E402

PLAN_FILE = HERE.parent / "plan.json"
PLAN = json.loads(PLAN_FILE.read_text())
MIN_PAIRS, MIN_RATIO = 4, 1.05
KERNEL = "7.3.11"


def read(path):
    data = Path(path).read_bytes()
    return [json.loads(l) for l in (gzip.decompress(data) if str(path).endswith(".gz") else data).splitlines()]


# What alone excludes a cell (../README.md, Validity). Each says that the load side, not the proxy, was at fault.
EXCUSES = [re.compile(x) for x in (r"\S+: generator late, p99 \S+ us", r"\S+: generator dropped \d+ replies", r"\S+: receiver dropped \d+",
                                   r"\S+: \d+ stale messages", r"steal \S+", r"the slow path itself dropped \d+")]


def services(r):
    return {"g": r["account"]} if "account" in r else r.get("services") or {}


def failures(r):
    """What failed in an attempt and is no lab noise: it ended without a result, a contender died, a message of this run reached
    the wrong recipient or was damaged. Such an attempt keeps its place and is never replaced."""
    bad = [] if r["status"] == "ok" else [f"{r['status']}: {r.get('error')}"]
    bad += r.get("failures") or []
    bad += [f"{n}: {a[k]} {k} messages" for n, a in services(r).items() for k in ("foreign", "corrupt") if a.get(k)]
    bad += [f"{n}: {a['up']['corrupt']} corrupt messages at the backend" for n, a in services(r).items() if (a.get("up") or {}).get("corrupt")]
    bad += [x for x in r.get("invalid") or [] if not any(e.fullmatch(x) for e in EXCUSES)]
    return list(dict.fromkeys(bad))


def excluded(r):
    return bool(r.get("invalid")) and not failures(r)


def usable(r):
    return not r.get("invalid") and not failures(r)


def contenders(w, g):
    return PLAN[w]["contenders"] if w != "W1" else PLAN[w]["contenders"]["udp" if PLAN["kinds"][g]["mode"] == "udp" else "tcp"]


def groups(w):
    return list(PLAN[w]["grid"] if w == "W1" else PLAN[w]["conditions"])


def plan_cells():
    return [f"{w}-{g}-{c}" for w in ("W1", "W2", "W3") for g in groups(w) for c in contenders(w, g)]


def order():
    """Every (workload, group, contender) of the plan as often as it is repeated, in the order fixed by the seed: in each
    repetition the groups are shuffled, and in a group the contenders run back to back in a fresh order."""
    rng, out = random.Random(PLAN["seed"]), []
    for w in ("W1", "W2", "W3"):
        for _ in range(PLAN["reps"]):
            gs = groups(w)
            rng.shuffle(gs)
            for g in gs:
                cs = list(contenders(w, g))
                rng.shuffle(cs)
                out += [(w, g, c) for c in cs]
    return out


def repetitions(rows):
    """{case: [row or None] * reps}: the first attempts are the repetitions, a later valid one fills an excluded one's place."""
    by, n = collections.defaultdict(list), PLAN["reps"]
    for r in rows:
        by[r["case"]].append(r)
    out = {}
    for case in plan_cells():
        spare = [r for r in by[case][n:] if usable(r)]
        got = [r if usable(r) else spare.pop(0) if excluded(r) and spare else None for r in by[case][:n]]
        out[case] = got + [None] * (n - len(got))
    return out


def misplaced(rows):
    """Where the attempts are not the plan's: each cell once per repetition in the seed's order, then the excluded ones again, in
    that order, and those still excluded once more."""
    ids = collections.Counter(r["id"] for r in rows)
    bad = [f"{i}: {n} rows of one attempt" for i, n in ids.items() if n > 1]
    seen = collections.Counter()
    for r in rows:
        if r["id"] != f"{r['case']}.{seen[r['case']]}":
            bad.append(f"{r['id']} is attempt {seen[r['case']]} of {r['case']}")
        seen[r["case"]] += 1
    got, todo = iter([r for r in rows if not r["case"].startswith("C-")]), ["-".join(x) for x in order()]
    for _ in range(PLAN["attempts"]):
        again = []
        for case in todo:
            r = next(got, None)
            if r is None or r["case"] != case:
                return bad + [f"{r['id'] if r else 'nothing'} where the plan has {case}"]
            if excluded(r):
                again.append(case)
        todo = again
    return bad + [f"{r['id']}: an attempt beyond the plan" for r in got]


def offered(w, g):
    """{service: messages offered in the whole cell}, from the plan."""
    p = PLAN[w]
    if w == "W1":
        return {"g": round(p["gap_rate"] * p["warm_s"]) + sum(round(x * p["step_s"]) + round(p["gap_rate"] * p["gap_s"]) for x in p["grid"][g])}
    if w == "W3":
        lo, hi = p["udp_rates" if g == "udp" else "churn_rates"]
        quiet, busy = p["quiet_rate"] * (p["pre_s"] + p["over_s"] + p["post_s"]), lo * (p["pre_s"] + p["post_s"]) + hi * p["over_s"]
        return {"quiet-tcp": quiet, "quiet-udp": quiet, "over1" if g == "udp" else "churn": busy}
    out = {n: p["quiet_rate"] * (p["secs"] + 1) for n in ("quiet-tcp", "quiet-udp")} | {f"over{i + 1}": x * p["secs"] for i, x in enumerate(p["overload"].get(g, ()))}
    for n, rate, where in (("churn", p["churn_overload"], ("oc",)), ("slow-tcp", p["slow_tcp"]["rate"], ("st", "all")), ("slow-udp", p["slow_udp"]["rate"], ("sx", "all"))):
        if g in where:
            out[n] = rate * p["secs"]
    return out


def sizes(w, g, service):
    p, q = PLAN[w], PLAN["W2"]
    text = PLAN["kinds"][g]["opts"]["sizes"] if w == "W1" else q["quiet_sizes"] if service.startswith("quiet") else \
        {"slow-udp": q["slow_udp"]["sizes"], "over1": q["overload_size"], "over2": q["overload_size"]}.get(service, "64")
    return [int(x) for x in text.split(",")]


def lacking(r):
    """What a repetition does not have of what its cell in the plan is, and of what the contract has reported of it."""
    (w, g, c), a = r["case"].split("-", 2), r["params"]
    p, direct = PLAN[w], c == "direct"
    want = {"contender": c, "plant": []} | ({"kind": g, "grid": p["grid"][g], "step_s": p["step_s"], "dead": False, "frozen": False} if w == "W1" else {"condition": g})
    want |= {"secs": p["secs"]} if w == "W2" else {}
    bad = [f"{k} is {a.get(k)}, not {x}" for k, x in want.items() if a.get(k) != x]
    bad += [f"parameter {k} is none of the plan's" for k in a if k not in want and k != "layout"]
    if (a.get("layout") or {}).get("workers") != 1 or a["layout"].get("proxy") != [0]:
        bad.append("not one worker on a CPU of its own")
    number = lambda x: isinstance(x, (int, float)) and not isinstance(x, bool)

    def need(what, value, *keys):
        """`value` has each of these figures."""
        lost = [k for k in keys if not (isinstance(value, dict) and number(value.get(k)))]
        bad.extend([f"no {what}: {', '.join(lost)}"] if lost else [])
    got, load = services(r), offered(w, g)
    bad += [f"services {sorted(got)}, not {sorted(load)}"] if set(got) != set(load) else []
    for n in set(got) & set(load):
        s = got[n]
        need(n, s, "offered", "ontime", "late", "missing", "dup", "corrupt", "foreign", "stale")
        if s.get("offered") != load[n]:
            bad.append(f"{n}: {s.get('offered')} messages offered, not {load[n]:.0f}")
        if [b.get("size") for b in s.get("by_size", ())] != sizes(w, g, n):
            bad.append(f"{n}: not reported by size")
        for b in s.get("by_size", ()):
            need(f"{n} by size", b, "offered", "ontime", "late", "missing")
            if number(b.get("offered")) and b["offered"] != b.get("ontime", 0) + b.get("late", 0) + b.get("missing", 0):
                bad.append(f"{n}: on time, late and missing are not what was offered")
            if not {"p50_all", "p99_all", "p999_all"} <= set(b.get("rtt_us") or {}):
                bad.append(f"{n}: no latency with missing messages at infinity")
        if not (w == "W2" and g == "all" and n in ("over1", "slow-udp")):  # one listener, two kinds of clients: see the contract
            for way in ("up", "down"):
                need(f"{n} {way}", s.get(way), "offered", "arrived", "missing", "dup")
    if w == "W1":
        steps = r.get("steps") or []
        bad += [f"load steps {[x.get('rate') for x in steps]}, not the plan's"] if [x.get("rate") for x in steps] != p["grid"][g] else []
        for x in steps:
            need(f"figures at {x.get('rate')}/s", x, "ontime_ratio", "ontime", "late", "missing", "p50_us", "p99_iv_median_us", "busy_s", "util")
            if not direct:
                need(f"memory at {x.get('rate')}/s", x.get("memory"), "median", "peak")
    else:
        need("CPU", r.get("cpu"), "busy_s", "util")
    if w == "W3":
        for n in load:
            need(f"{n} during the overload", (r.get("during_overload") or {}).get(n), "offered", "ontime", "late", "missing")
            bad += [f"no recovery of {n}"] if "recovery_s" not in ((r.get("recovery") or {}).get(n) or {}) else []
        for k in ("before", "during", "after"):
            need(f"memory {k} the overload", (r.get("memory_by_phase") or {}).get(k), "median", "peak")
    if not direct:
        need("memory", r.get("memory"), "median", "peak")
        need("memory at its peak", (r.get("memory") or {}).get("at_peak"), "memory", "udp_send_queues")
        listeners = {"8102" if PLAN["kinds"][g]["mode"] == "udp" else "8001"} if w == "W1" else {PORTS[n] for n in load}
        lost = r.get("rejected") or {}
        bad += [f"rejected work of listeners {sorted(lost)}, not {sorted(listeners)}"] if set(lost) != listeners else []
        for port in sorted(set(lost) & listeners):
            if port in UDP_PORTS:
                for way in ("up", "down"):
                    need(f"rejected work of {port} {way}", lost[port].get(way), "sent", "arrived", "kernel", "not_forwarded")
            else:
                need(f"rejected work of {port}", lost[port].get("told"), "refused", "reset", "eof")
    return bad


PORTS = {"quiet-tcp": "8001", "quiet-udp": "8101", "over1": "8102", "over2": "8103", "slow-udp": "8102", "slow-tcp": "8002", "churn": "8003"}
UDP_PORTS = ("8101", "8102", "8103")


def problems(rows, session, commit=None, sha256=None):
    """Why this session is not the comparison the contract asks for; empty if it is."""
    bad = [f"control {c} was not detected" for c, ok in controls.judge(rows).items() if not ok]
    if commit and session.get("commit") != commit:
        bad.append(f"the session names commit {session.get('commit')}, not {commit}")
    if not session.get("window"):
        bad.append("the session names no window: it is not a counted run")
    if session.get("plan_sha256") != hashlib.sha256(PLAN_FILE.read_bytes()).hexdigest():
        bad.append("the session ran another plan.json than this one")
    mine = {f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in HERE.iterdir() if f.is_file()}
    want = {n: session.get("identities", {}).get(n, {}).get("sha256") for n in ("zl4", "zl4-main", "zl4-cell", "nginx")}
    if sha256 and want["zl4"] != sha256:
        bad.append(f"the session's zl4 is {want['zl4']}, not {sha256}")
    if commit and not any(f"({commit})" in v for v in session.get("identities", {}).get("zl4", {}).get("version", [])):
        bad.append("the session's zl4 does not print the commit")
    env, seen = session.get("env", {}), collections.Counter()
    if not str(env.get("kernel")).startswith((KERNEL + "-", KERNEL + "+")):
        bad.append(f"kernel {env.get('kernel')}, not {KERNEL}")
    for r in rows:
        i, e = r.get("identity") or {}, r.get("env") or {}
        name = r["params"]["contender"]
        if r["status"] == "ok" and name != "direct" and i.get("binary_sha256") != want["zl4" if name == "zl4-aa" else name]:
            seen["rows of another binary"] += 1
        if (e.get("kernel"), e.get("boot")) != (env.get("kernel"), env.get("boot")):
            seen["rows of another kernel or boot"] += 1
        if e.get("harness_sha256") != mine:
            seen["rows of another harness"] += 1
        if r["case"][:2] in ("W1", "W2", "W3") and r["case"] not in CELLS:
            seen["rows of no cell of the plan"] += 1
    bad += [f"{n} {what}" for what, n in seen.items()]
    bad += misplaced(rows)
    for r in rows:
        if r["case"] in CELLS:
            bad += [f"{r['id']}: {x}; a failure is not replaced" for x in failures(r)]
            try:
                bad += [f"{r['id']}: {x}" for x in (() if failures(r) else lacking(r))]
            except (KeyError, TypeError, ValueError, AttributeError) as e:
                bad.append(f"{r['id']}: not a whole row: {type(e).__name__}: {e}")
    for case, got in repetitions(rows).items():
        if None in got:
            bad.append(f"{case}: {sum(r is not None for r in got)} valid repetitions, want {PLAN['reps']}")
    for r in rows:
        if (r.get("mem_events") or {}).get("oom_kill") and r["params"]["contender"] != "nginx":
            bad.append(f"{r['id']}: zl4 was killed for its memory")
    return bad


CELLS = set(plan_cells())


# ---- tables -------------------------------------------------------------------------------

def med(v):
    v = [x for x in v if x is not None]
    return st.median(v) if v else None


def fmt(x):
    return "-" if x is None else f"{x:.4f}" if isinstance(x, float) and x <= 1 else f"{x:,.0f}" if x >= 100 else f"{x:.1f}"


def paired(a, b, floor):
    """The paired rule: (verdict, median ratio)."""
    d = [math.log(x / y) for x, y in zip(a, b) if x and y]
    if len(d) < MIN_PAIRS:
        return "too few pairs", None
    m = st.median(d)
    same = all(x > 0 for x in d) or all(x < 0 for x in d)
    return ("DIFFERENT" if same and abs(m) > max(floor, math.log(MIN_RATIO)) else "no difference shown"), math.exp(m)


def compare(out, label, value, others):
    """One line per metric: medians, the A/A spread, and which contenders differ from zl4 by the rule."""
    v = {c: value(c) for c in ("zl4", "zl4-aa", *others)}
    aa = [abs(math.log(x / y)) for x, y in zip(v["zl4-aa"], v["zl4"]) if x and y]
    floor = max(aa, default=math.inf)
    line = f"{label}: zl4 {fmt(med(v['zl4']))}; A/A within {100 * (math.exp(floor) - 1):.0f} %" if aa else f"{label}: zl4 {fmt(med(v['zl4']))}; no A/A pair"
    for c in others:
        said, m = paired(v[c], v["zl4"], floor)
        out.append(dict(metric=label, contender=c, verdict=said, ratio_to_zl4=m))
        line += f"; {c} {fmt(med(v[c]))}" + (f" (x{m:.2f} DIFFERENT)" if said == "DIFFERENT" else "")
    print("- " + line)


def w1(R, out):
    for kind, k in PLAN["kinds"].items():
        cs, grid = PLAN["W1"]["contenders"]["udp" if k["mode"] == "udp" else "tcp"], PLAN["W1"]["grid"][kind]
        rows = {c: R[f"W1-{kind}-{c}"] for c in cs}

        def step(c, i, key):
            return [r["steps"][i][key] if r and r["steps"][i]["rate"] not in r["invalid_steps"] else None for r in rows[c]]
        usable_steps = [all(x is not None and x >= 0.999 for x in step("direct", i, "ontime_ratio")) for i in range(len(grid))]

        def sustained(r):
            best = 0
            for s, ok in zip(r["steps"], usable_steps):
                if not ok or (s["ontime_ratio"] or 0) < 0.999:
                    break
                best = s["rate"]
            return best
        top = max([g for g, ok in zip(grid, usable_steps) if ok], default=0)
        print(f"\n### W1 {kind}: the rig carries {top:,}/s\n")
        held = {c: [sustained(r) if r else None for r in rows[c]] for c in cs}
        print("sustained, median (each): " + "; ".join(f"{c} {'>= ' if top and med(v) == top else ''}{fmt(med(v))} ({', '.join(map(fmt, v))})" for c, v in held.items() if c != "direct") + "\n")
        others = [c for c in cs if c not in ("direct", "zl4", "zl4-aa")]
        for i, g in enumerate(grid):
            hold = [c for c in others if usable_steps[i] and all(x is not None and x >= g for x in held[c])]
            if not usable_steps[i] or any(x is None or x < g for x in held["zl4"] + held["zl4-aa"]) or not hold:
                continue
            for key, label in (("busy_us_per_ontime", "CPU us per message"), ("p50_us", "p50 us"), ("p99_iv_median_us", "p99 us")):
                compare(out, f"W1 {kind} {g:,}/s {label}", lambda c, i=i, key=key: step(c, i, key), hold)
        compare(out, f"W1 {kind} total memory, peak, MiB", lambda c: [r["memory"]["peak"] / 2**20 if r else None for r in rows[c]], others)


def accounts(R):
    """Offered, on time, late, missing, duplicate and rejected work and latency of every cell, by service and size: sums over its
    valid repetitions, and the median of their percentiles."""
    print("\n### Every message\n\nSums over five repetitions; p50, p99 and p99.9 in ms, missing messages at infinity, are medians of five. The rest is per service"
          " and not by size, up/down: `lost`, missing in that direction, and `dup`; and per listener `kernel`, dropped at the proxy's sockets and never read, `not fwd`,"
          " read and not passed on, and `told`, TCP connections refused or cut.\n")
    print("| cell | service | size | offered | on time | late | missing | p50 | p99 | p99.9 | lost | dup | kernel | not fwd | told |\n|" + "---|" * 15)
    for case in plan_cells():
        good = [r for r in R[case] if r]
        for n in services(good[0]) if good else ():
            a = [services(r)[n] for r in good]
            j = [r["rejected"].get(PORTS.get(n) or next(iter(r["rejected"]))) for r in good if "rejected" in r]
            udp = bool(j) and "up" in j[0]
            ways = lambda v, k: "/".join(str(sum(x[d][k] for x in v)) for d in ("up", "down"))
            rest = [ways(a, "missing") if "up" in a[0] else "", sum(x["dup"] for x in a), *(ways(j, k) if udp else "" for k in ("kernel", "not_forwarded")),
                    sum(sum(x["told"].values()) for x in j) if j and not udp else ""]
            for i, b in enumerate(a[0]["by_size"]):
                v = [x["by_size"][i] for x in a]
                p = [st.median(math.inf if x["rtt_us"][k] is None else x["rtt_us"][k] / 1000 for x in v) for k in ("p50_all", "p99_all", "p999_all")]
                print(f"| {case} | {n} | {b['size']} | " + " | ".join(str(sum(x[k] for x in v)) for k in ("offered", "ontime", "late", "missing")) + " | "
                      + " | ".join(f"{x:.1f}" for x in p) + " | " + " | ".join(str(x) if i == 0 else "" for x in rest) + " |")


def cost(R):
    """What every cell cost its contender: medians over its valid repetitions."""
    print("\n### What it cost\n\nCPU time of the proxy's CPU in the measured window, and per message on time in the cell (W2's window leaves out 0.6 s of"
          " the load); total memory in MiB, and how much of its peak the UDP sockets had queued to send.\n")
    print("| cell | CPU s | CPU us per message | memory, median | peak | queued |\n|" + "---|" * 6)
    for case in plan_cells():
        good = [r for r in R[case] if r and "memory" in r]
        if good:
            busy = [sum(x["busy_s"] for x in r["steps"]) if "steps" in r else r["cpu"]["busy_s"] for r in good]
            on = [sum(x["ontime"] for x in r["steps"]) if "steps" in r else sum(s["ontime"] for s in services(r).values()) for r in good]
            m = [r["memory"] for r in good]
            print(f"| {case} | {med(busy):.2f} | {med([b * 1e6 / o if o else None for b, o in zip(busy, on)]) or 0:.1f} | "
                  + " | ".join(f"{med(x) / 2**20:.1f}" for x in ([y["median"] for y in m], [y["peak"] for y in m], [y["at_peak"]["udp_send_queues"] for y in m])) + " |")


def share(r, service, during=False):
    a = r["during_overload"][service] if during else r["services"][service]
    return a["ontime"] / a["offered"]


def w23(R, out):
    print("\n### W2 quiet services\n\nOn-time share, and p99 in ms with missing messages at infinity: medians of five repetitions. In brackets the share of the worst one, where it is under 0.99.\n")
    cs = PLAN["W2"]["contenders"]
    print("| condition | service | " + " | ".join(cs) + " |\n|---|---|" + "---|" * len(cs))
    for cond in PLAN["W2"]["conditions"]:
        for s in ("quiet-tcp", "quiet-udp"):
            for i, size in enumerate((64, 1400)):
                cell = []
                for c in cs:
                    v = [r["services"][s]["by_size"][i] for r in R[f"W2-{cond}-{c}"] if r]
                    p = [x["rtt_us"]["p99_all"] for x in v]
                    on = [x["ontime"] / x["offered"] for x in v]
                    cell.append("-" if not v else f"{med(on):.4f}{f' [{min(on):.4f}]' if min(on) < 0.99 else ''}, " + ("inf" if sum(x is None for x in p) * 2 > len(p) else f"{med([math.inf if x is None else x for x in p]) / 1000:.1f}"))
                print(f"| {cond} | {s} {size} B | " + " | ".join(cell) + " |")
    print("\nThe other services, on time of offered:\n")
    for cond in PLAN["W2"]["conditions"][1:]:
        for s in ("over1", "over2", "churn", "slow-tcp", "slow-udp"):
            v = {c: [share(r, s) for r in R[f"W2-{cond}-{c}"] if r and s in r["services"]] for c in cs}
            if any(v.values()):
                print(f"- {cond} {s}: " + "; ".join(f"{c} {fmt(med(x))}" for c, x in v.items()))
    print()
    others = [c for c in cs if c not in ("zl4", "zl4-aa")]
    for cond in PLAN["W2"]["conditions"]:
        rows = lambda c: R[f"W2-{cond}-{c}"]
        compare(out, f"W2 {cond} busy CPU, share", lambda c: [r["cpu"]["util"] if r else None for r in rows(c)], others)
        compare(out, f"W2 {cond} total memory, peak, MiB", lambda c: [r["memory"]["peak"] / 2**20 if r else None for r in rows(c)], others)
    print("\n### W3 recovery\n\nSeconds from the end of the overload until as good as before it (None: not within 8 s), each repetition; on-time share during the overload, median; peak total memory before, during, after, MiB.\n")
    for cond in PLAN["W3"]["conditions"]:
        for c in PLAN["W3"]["contenders"]:
            good = [r for r in R[f"W3-{cond}-{c}"] if r]
            for s in good[0]["recovery"] if good else ():
                print(f"- {cond} {c} {s}: {[r['recovery'][s]['recovery_s'] for r in good]}; {fmt(med([share(r, s, True) for r in good]))}")
            if good:
                print(f"- {cond} {c} memory: " + ", ".join(fmt(med([(r["memory_by_phase"][k] or {}).get("peak", 0) / 2**20 for r in good])) for k in ("before", "during", "after")))


def against(R, other):
    """Where the quiet services were on time more often with zl4 than with `other`, and where less often, by the contract's rule: in every
    valid pair, by more than any A/A pair differed and by more than 5 %."""
    better, worse = [], []
    for cond in PLAN["W2"]["conditions"][1:]:
        for s in ("quiet-tcp", "quiet-udp"):
            def diffs(a, b):
                return [share(x, s) - share(y, s) for x, y in zip(R[f"W2-{cond}-{a}"], R[f"W2-{cond}-{b}"]) if x and y]
            d, noise = diffs("zl4", other), max(map(abs, diffs("zl4-aa", "zl4")), default=math.inf)
            pairs = [(share(x, s), share(y, s)) for x, y in zip(R[f"W2-{cond}-zl4"], R[f"W2-{cond}-{other}"]) if x and y]
            if len(d) >= MIN_PAIRS and min(d) > noise and all(x > MIN_RATIO * y for x, y in pairs):
                better.append(f"{cond}/{s}")
            if len(d) >= MIN_PAIRS and max(d) < -noise and all(y > MIN_RATIO * x for x, y in pairs):
                worse.append(f"{cond}/{s}")
    return better, worse


def statement(rows):
    R = repetitions(rows)
    for other in ("zl4-main", "zl4-cell", "nginx"):
        better, worse = against(R, other)
        yield f"Against {other}: quiet services on time more often in {', '.join(better) or 'no condition'}, less often in {', '.join(worse) or 'none'}."


def main():
    args = dict(zip(sys.argv[3::2], sys.argv[4::2]))
    rows, session = read(sys.argv[1]), json.loads(Path(sys.argv[2]).read_text())
    bad = problems(rows, session, args.get("--commit"), args.get("--sha256"))
    print(f"{len(rows)} rows. " + ("Valid." if not bad else f"NOT VALID, {len(bad)} reasons:"))
    for b in bad:
        print(f"- {b}")
    R, out = repetitions(rows), []
    print("\n## The quiet services\n")
    for line in statement(rows):
        print(f"- {line}")
    print("\n## Tables")
    w1(R, out)
    w23(R, out)
    accounts(R)
    cost(R)
    print(f"\nPaired comparisons made: {len(out)}; different by the rule: {sum(x['verdict'] == 'DIFFERENT' for x in out)}.")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
