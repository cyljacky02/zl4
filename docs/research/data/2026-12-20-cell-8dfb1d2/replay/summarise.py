#!/usr/bin/env python3
"""Recount the 8dfb1d2 recheck rows from their contents (not exit codes).
Also lists every binary sha256 any row names. Usage: summarise.py <run dir>"""
import json, re, sys, pathlib, collections
R = pathlib.Path(sys.argv[1])
WANT = "52a344b88f0fc7505f688aaebfb99d5a665b908dde79f1b6c33e176e25f3323c"
shas = collections.Counter()

def rows(p):
    out = []
    for line in p.read_text().splitlines():
        line = line.strip()
        if line:
            out.append(json.loads(line))
    return out

def walk_sha(o):
    if isinstance(o, dict):
        for k, v in o.items():
            if isinstance(v, str) and re.fullmatch(r"[0-9a-f]{64}", v) and ("sha" in k or "binary" in k):
                shas[(k, v)] += 1
            else:
                walk_sha(v)
    elif isinstance(o, list):
        for v in o:
            walk_sha(v)

def checks_ok(r):
    c = r.get("checks")
    if isinstance(c, dict):
        vals = [v.get("ok") if isinstance(v, dict) else v for v in c.values()]
        return sum(1 for v in vals if v is True), len(vals)
    return None

res = {}
# 174
rs = rows(R / "p174/rows.jsonl"); [walk_sha(r) for r in rs]
v = collections.Counter(r.get("verdict") for r in rs)
res["#174 plan_wire"] = (v["pass"], len(rs) - v["pass"], dict(v))
# 168
for f in ("p168-small.jsonl", "p168-actual.jsonl"):
    rs = rows(R / f); [walk_sha(r) for r in rs]
    per = [checks_ok(r) for r in rs]
    good = sum(1 for p in per if p and p[0] == p[1])
    res[f"#168 {f}"] = (good, len(rs) - good, [f"{p[0]}/{p[1]}" if p else "nochecks" for p in per])
# 188
rs = rows(R / "p188-accounting.jsonl"); [walk_sha(r) for r in rs]
# udp_accounting.py: a row passes iff it carries no "error" (every require/expect
# raises into ROW['error']) and the proxy exited 0.
st = [(r.get("case"), "error" not in r and r.get("exit") == 0, (r.get("error") or "")[:80],
       r.get("proc_drops")) for r in rs]
good = sum(1 for s in st if s[1] is True)
res["#188 udp_accounting"] = (good, len(rs) - good, st)
rs = rows(R / "p188-refusals.jsonl"); [walk_sha(r) for r in rs]
per = [checks_ok(r) for r in rs]
good = sum(1 for p in per if p and p[0] == p[1])
res["#188 udp_local_refusals"] = (good, len(rs) - good, [f"{p[0]}/{p[1]}" if p else "nochecks" for p in per])
# 189
for f in ("p189-r3.jsonl", "p189-r10.jsonl"):
    rs = rows(R / f); [walk_sha(r) for r in rs]
    cases = [r for r in rs if "case" in r]
    byc = collections.defaultdict(lambda: [0, 0])
    for r in cases:
        byc[f"{r['case']}:{r.get('end')}"][0 if r.get("ok") is True else 1] += 1
    summ = [r for r in rs if "summary" in r]
    ctl = [r for r in rs if "scanner_controls_ok" in r]
    good = sum(1 for r in cases if r.get("ok") is True)
    res[f"#189 {f}"] = (good, len(cases) - good, {"by_case_end": dict(byc), "summary": summ, "scanner_controls": ctl})
# 192
lane = R / "p192/6.18.68"
logs = sorted(lane.glob("*.log"))
res["#192 wire-lane attempts"] = (len(logs), 0, [l.name for l in logs])
res["#192 gate"] = (R / "p192-gate.txt").read_text().strip()
res["#192 gate neg-rev (expect refusal)"] = (R / "p192-gate-neg-rev.txt").read_text().strip().splitlines()[-1:]
for k, val in res.items():
    print(k, "=>", json.dumps(val, default=str))
print("binary sha256 named in rows:", {f"{k}:{v[:12]}": n for (k, v), n in shas.items()})
others = [v for (k, v) in shas if v != WANT and k in ("binary_sha256", "bin_sha256", "sha256")]
print("rows naming another binary sha (binary keys only):", others)
