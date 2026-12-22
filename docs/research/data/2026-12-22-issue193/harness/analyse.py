#!/usr/bin/env python3
"""Reads a session of the comparison again, from its raw rows alone.

    analyse.py ROWS.jsonl[.gz] SESSION.json [--commit C] [--sha256 S]

First whether it is valid (`problems`: controls, identities, five valid repetitions of every cell), then the tables, then in
which words cells earn their place. Exit 0 only if it is valid. The rules are the contract's."""
import collections, gzip, hashlib, json, math, statistics as st, sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import controls  # noqa: E402

PLAN_FILE = HERE.parent / "plan.json"
PLAN = json.loads(PLAN_FILE.read_text())
MIN_PAIRS, MIN_LN = 4, math.log(1.05)
KERNEL = "6.18.68"


def read(path):
    data = Path(path).read_bytes()
    return [json.loads(l) for l in (gzip.decompress(data) if str(path).endswith(".gz") else data).splitlines()]


def usable(r):
    return r["status"] == "ok" and not r.get("invalid")


def plan_cells():
    for g, k in PLAN["kinds"].items():
        for c in PLAN["W1"]["contenders"]["udp" if k["mode"] == "udp" else "tcp"]:
            yield f"W1-{g}-{c}"
    for w in ("W2", "W3"):
        for g in PLAN[w]["conditions"]:
            for c in PLAN[w]["contenders"]:
                yield f"{w}-{g}-{c}"


def repetitions(rows):
    """{case: [row or None] * reps}: the first attempts are the repetitions, a later valid one fills an excluded one's place."""
    by, n = collections.defaultdict(list), PLAN["reps"]
    for r in rows:
        by[r["case"]].append(r)
    out = {}
    for case in plan_cells():
        spare = [r for r in by[case][n:] if usable(r)]
        got = [r if usable(r) else spare.pop(0) if spare else None for r in by[case][:n]]
        out[case] = got + [None] * (n - len(got))
    return out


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
    want = {n: session.get("identities", {}).get(n, {}).get("sha256") for n in ("zl4", "nginx")}
    if sha256 and want["zl4"] != sha256:
        bad.append(f"the session's zl4 is {want['zl4']}, not {sha256}")
    if commit and not any(f"({commit})" in v for v in session.get("identities", {}).get("zl4", {}).get("version", [])):
        bad.append("the session's zl4 does not print the commit")
    env, seen = session.get("env", {}), collections.Counter()
    if not str(env.get("kernel")).startswith(KERNEL + "-"):
        bad.append(f"kernel {env.get('kernel')}, not {KERNEL}")
    for r in rows:
        i, e = r.get("identity") or {}, r.get("env") or {}
        name = r["params"]["contender"]
        if r["status"] == "ok" and name != "direct" and i.get("binary_sha256") != want["nginx" if name == "nginx" else "zl4"]:
            seen["rows of another binary"] += 1
        if (e.get("kernel"), e.get("boot")) != (env.get("kernel"), env.get("boot")):
            seen["rows of another kernel or boot"] += 1
        if e.get("harness_sha256") != mine:
            seen["rows of another harness"] += 1
        if r["case"][:2] in ("W1", "W2", "W3") and r["case"] not in CELLS:
            seen["rows of no cell of the plan"] += 1
    bad += [f"{n} {what}" for what, n in seen.items()]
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
    return ("DIFFERENT" if same and abs(m) > max(floor, MIN_LN) else "no difference shown"), math.exp(m)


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


def whole(r):
    return {"g": r["account"]} if "account" in r else r["services"]


def accounts(R):
    """Offered, on time, late, missing, duplicate and rejected work of every cell: sums over its valid repetitions, by service."""
    print("\n### Every message\n\nSums over five repetitions. `kernel`: dropped at the proxy's sockets, never read. `not fwd`: read and not passed on, both directions."
          " `told`: TCP connections refused or cut. The last two are per listener.\n")
    print("| cell | service | offered | on time | late | missing | dup | kernel | not fwd | told |\n|---|---|---|---|---|---|---|---|---|---|")
    ports = {"g": None, "quiet-tcp": "8001", "quiet-udp": "8101", "over1": "8102", "over2": "8103", "slow-udp": "8102", "slow-tcp": "8002", "churn": "8003"}
    for case in plan_cells():
        good = [r for r in R[case] if r]
        for n in whole(good[0]) if good else ():
            a = [whole(r)[n] for r in good]
            j = [r["rejected"].get(ports[n] or next(iter(r["rejected"]))) for r in good if "rejected" in r]
            udp = bool(j) and "up" in j[0]
            lost = [sum(x[d][k] for x in j for d in ("up", "down")) if udp else "" for k in ("kernel", "not_forwarded")]
            told = sum(sum(x["told"].values()) for x in j) if j and not udp else ""
            print(f"| {case} | {n} | " + " | ".join(str(sum(x[k] for x in a)) for k in ("offered", "ontime", "late", "missing", "dup")) + f" | {lost[0]} | {lost[1]} | {told} |")


def share(r, service, during=False):
    a = r["during_overload"][service] if during else r["services"][service]
    return a["ontime"] / a["offered"]


def w23(R, out):
    print("\n### W2 quiet services\n\nOn-time share, and p99 in ms with missing messages at infinity: medians of five repetitions.\n")
    cs = PLAN["W2"]["contenders"]
    print("| condition | service | " + " | ".join(cs) + " |\n|---|---|" + "---|" * len(cs))
    for cond in PLAN["W2"]["conditions"]:
        for s in ("quiet-tcp", "quiet-udp"):
            for i, size in enumerate((64, 1400)):
                cell = []
                for c in cs:
                    v = [r["services"][s]["by_size"][i] for r in R[f"W2-{cond}-{c}"] if r]
                    p = [x["rtt_us"]["p99_all"] for x in v]
                    cell.append("-" if not v else f"{med([x['ontime'] / x['offered'] for x in v]):.4f}, " + ("inf" if sum(x is None for x in p) * 2 > len(p) else f"{med([math.inf if x is None else x for x in p]) / 1000:.1f}"))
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


def earned(R, other):
    """Do cells earn their place against `other`? (sentence, conditions better, conditions worse), by the contract's rule."""
    better, worse = [], []
    for cond in PLAN["W2"]["conditions"][1:]:
        for s in ("quiet-tcp", "quiet-udp"):
            def diffs(a, b):
                return [share(x, s) - share(y, s) for x, y in zip(R[f"W2-{cond}-{a}"], R[f"W2-{cond}-{b}"]) if x and y]
            d, noise = diffs("zl4", other), max(map(abs, diffs("zl4-aa", "zl4")), default=math.inf)
            if len(d) >= MIN_PAIRS and min(d) > noise:
                better.append(f"{cond}/{s}")
            if len(d) >= MIN_PAIRS and max(d) < -noise:
                worse.append(f"{cond}/{s}")
    return ("earn their place" if better and not worse else "are not shown to earn their place"), better, worse


def statement(rows):
    R = repetitions(rows)
    for other in ("zl4-nocell", "zl4-2p", "nginx"):
        said, better, worse = earned(R, other)
        yield f"Against {other}, cells {said}: quiet services on time more often in {', '.join(better) or 'no condition'}, less often in {', '.join(worse) or 'none'}."


def main():
    args = dict(zip(sys.argv[3::2], sys.argv[4::2]))
    rows, session = read(sys.argv[1]), json.loads(Path(sys.argv[2]).read_text())
    bad = problems(rows, session, args.get("--commit"), args.get("--sha256"))
    print(f"{len(rows)} rows. " + ("Valid." if not bad else f"NOT VALID, {len(bad)} reasons:"))
    for b in bad:
        print(f"- {b}")
    R, out = repetitions(rows), []
    print("\n## Do cells earn their place\n")
    for line in statement(rows):
        print(f"- {line}")
    print("\n## Tables")
    w1(R, out)
    w23(R, out)
    accounts(R)
    print(f"\nPaired comparisons made: {len(out)}; different by the rule: {sum(x['verdict'] == 'DIFFERENT' for x in out)}.")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
