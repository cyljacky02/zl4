#!/usr/bin/env python3
"""Driver of #193's comparison (guest, root). Every cell appends one row to <OUT>/<session>/rows.jsonl, whatever happens to it.

  run.py smoke [--only W1,W2,W3] [--contenders a,b] [--cells udp64,o2] [--reps N]    short cells; never counted
  run.py controls                                           clean runs and planted defects
  run.py counted --window TEXT --commit SHA                 the plan in its order: controls, five valid repetitions of every cell
  run.py list                                               its cells
"""
import argparse, random, re, sys, time
sys.dont_write_bytecode = True
import controls
from lab import *
from steady import PLAN, proto_of, w1, w2, w3


def brief(r):
    x = r.get("error") or " ".join(f"{s['rate'] / 1000:g}k:{s['ontime_ratio']:.3f}" for s in r.get("steps", ()) if s["ontime_ratio"] is not None)
    x += " ".join(f"{n}:{v['ontime']}/{v['offered']}" for n, v in r.get("services", {}).items())
    x += " ".join(f" {n}={v['recovery_s']}" for n, v in r.get("recovery", {}).items())
    m = r.get("memory")
    print(f"{r['status']:7} {r['seconds']:5.1f}s {r['id']:24} {x[:240]}" + (f" mem {m['peak'] >> 20} MiB" if m else "") + (" INVALID " + "; ".join(r["invalid"]) if r.get("invalid") else ""), flush=True)
    return r


def cells():
    """The plan as (case, repetition, call): in each repetition the groups are shuffled, and in a group the contenders run back
    to back in a fresh order."""
    rng, out = random.Random(PLAN["seed"]), []
    for w, f in (("W1", w1), ("W2", w2), ("W3", w3)):
        p = PLAN[w]
        for rep in range(PLAN["reps"]):
            groups = list(p["grid"] if w == "W1" else p["conditions"])
            rng.shuffle(groups)
            for g in groups:
                cs = list(p["contenders"][proto_of(g)] if w == "W1" else p["contenders"])
                rng.shuffle(cs)
                out += [(f"{w}-{g}-{c}", rep, lambda s, f=f, c=c, g=g: f(s, c, g)) for c in cs]
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("what", choices=["smoke", "controls", "counted", "list"])
    ap.add_argument("--only", default="W1,W2,W3")
    ap.add_argument("--contenders", default="zl4,zl4-nocell,zl4-2p,nginx")
    ap.add_argument("--cells", default="")
    ap.add_argument("--reps", type=int, default=1)
    ap.add_argument("--full", action="store_true", help="smoke: the plan's own grid and lengths")
    ap.add_argument("--window", default="")
    ap.add_argument("--commit", default="")
    a = ap.parse_args()
    if a.what == "list":
        for case in sorted({c for c, _, _ in cells()}):
            print(case, PLAN["reps"])
        return 0
    if a.what == "counted" and not (a.window and re.fullmatch(r"[0-9a-f]{40}", a.commit)):
        sys.exit("a counted run needs --window (who granted it, when) and --commit (the frozen commit, all 40 characters)")
    session = f"{a.what}-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}"
    t0 = time.time()
    os.makedirs(f"{OUT}/{session}")
    quiet_guest()
    print("session", session, flush=True)
    try:
        if a.what == "smoke":
            pick = [x for x in a.cells.split(",") if x]
            for rep in range(a.reps):
                for w, f in (("W1", w1), ("W2", w2), ("W3", w3)):
                    p = PLAN[w]
                    for g in (p["grid"] if w == "W1" else p["conditions"]) if w in a.only.split(",") else ():
                        for c in a.contenders.split(",") if not pick or g in pick else ():
                            if w == "W1" and c == "zl4-2p" or w != "W1" and c == "direct":
                                continue
                            short = {} if a.full else dict(grid=p["grid"][g][:2], step=1.0) if w == "W1" else dict(secs=2.0) if w == "W2" else {}
                            brief(f(session, c, g, **short))
            return 0
        if strangers():
            sys.exit(f"the guest is not quiet: {strangers()}")
        if a.what == "counted":
            wr(f"{OUT}/{session}/SESSION.json", json.dumps({"window": a.window, "commit": a.commit, "plan_sha256": hashlib.sha256(open(os.path.dirname(os.path.abspath(__file__)) + "/../plan.json", "rb").read()).hexdigest(),
                                                            "identities": json.loads(rd(f"{BIN}/identities.json")), "env": environment()}, indent=1))
        if not controls.run(session):
            sys.exit("controls failed: nothing was measured")
        if a.what == "controls":
            return 0
        todo = cells()
        for attempt in range(PLAN["attempts"]):  # an excluded cell runs again after the plan; every attempt stays in the record
            again = []
            for case, rep, f in todo:
                r = brief(f(session))
                if r["status"] != "ok" or r.get("invalid"):
                    again.append((case, rep, f))
            todo = again
        print(f"{len(todo)} cells still without a valid repetition", flush=True)
        return 1 if todo else 0
    finally:
        net_down()
        print(f"session {session} {time.time() - t0:.0f}s", flush=True)


if __name__ == "__main__":
    sys.exit(main())
