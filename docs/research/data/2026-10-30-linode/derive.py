#!/usr/bin/env python3
"""Issue 77 NIC payoff sitting, 2026-10-30: re-derive the record from its archived files.

Reads only the files beside this script and prints every value the README
quotes:
- E1: the preconditions and the smoke;
- the startup proofs in proxy-tmp.tgz;
- each measured row's E2/E3 checks;
- the per-round ratios of contract section 5;
- the E4-E6 gates and the F1-F6 forecasts;
- the section 8 branch.

It never reads the AGG medians. Contract:
docs/research/2026-10-29-zero-copy-nic-payoff-contract.md.

    python derive.py          print the derivation
    python derive.py --check  compare it with derive.out byte for byte; exit 1 on any difference

Standard library only (written against Python 3.12).
"""
import difflib
import hashlib
import re
import statistics
import sys
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
INPUTS = ("build.log", "preconditions.log", "smoke.out", "smoke-full.log", "sit.out",
          "tw-bulk.log", "tw-bulk-full.log", "proxy-tmp.tgz")
GENS = 16
HEALTH = ("zc_enomem", "zc_unreported", "stale_gen", "stale_free", "bundle_desync", "cq_overflow", "sq_full")
REQUIRED = ("zerocopy_sends", "zc_no_slot", "zc_size_zc_count", "zc_size_no_slot_count", "backpressure",
            "zc_share", "zc_slot_used_mask", "zc_size_zc_sum", "buf_exhausted") + HEALTH
# Contract section 3: compiled slots, zero-copy threshold (None = off) and the mask bits the layout allows.
MODES = {
    "zl4":       (4, None,  0x00),
    "zl4last":   (4, None,  0x00),
    "zl4zc":     (4, 65536, 0x0F),
    "zl4zcs8":   (8, 65536, 0xFF),
    "zl4zc32s8": (8, 32768, 0xFF),
}
ZC = ("zl4zc", "zl4zcs8", "zl4zc32s8")
SMOKE_ORDER = ["zl4zc", "zl4zcs8", "zl4zc32s8"]
ROUND_ORDERS = {  # contract section 4 step 3
    1: ["zl4", "zl4zc", "zl4zcs8", "zl4zc32s8", "zl4last"],
    2: ["zl4", "zl4zcs8", "zl4zc32s8", "zl4zc", "zl4last"],
    3: ["zl4", "zl4zc32s8", "zl4zc", "zl4zcs8", "zl4last"],
}
SKEW = 5  # seconds tolerated between the load host's `started` clock and the proxy's log names
W = 8  # contract section 2: eight workers masked to proxy cores 0-7; the rig's CPU ceiling is W cores

out = []


def say(line=""):
    out.append(line)


def read(name):
    return (HERE / name).read_bytes().decode("utf-8").replace("\r\n", "\n")


def ok(flag):
    return "ok" if flag else "FAILED"


def med(xs):
    return statistics.median(xs)


def fl(xs, places=4):
    return ", ".join(f"{x:.{places}f}" if isinstance(x, float) else str(x) for x in xs)


# --- parsing -------------------------------------------------------------------

def parse_blocks(text):
    """Contender blocks in file order, each tagged with its round (0 outside any round)."""
    blocks, rnd, orders, cur = [], 0, {}, None
    for line in text.split("\n"):
        m = re.match(r"^--- round (\d+)/\d+\s+order: (.*?) ---$", line)
        if m:
            rnd, cur = int(m.group(1)), None
            orders[rnd] = m.group(2).split()
            continue
        m = re.match(r"^  contender (\S+) \(bulk\)$", line)
        if m:
            cur = {"round": rnd, "mode": m.group(1), "gens": [], "boot": {}, "ops": None,
                   "res": {}, "started": None, "bangs": [], "cpu": None, "host": None, "retrans": None}
            blocks.append(cur)
            continue
        if cur is None:
            continue
        if "!!" in line and "compare per_core, not throughput" not in line:
            cur["bangs"].append(line.strip())
        m = re.match(r"^\s+started\s+(\d+) ", line)
        if m:
            cur["started"] = int(m.group(1))
            continue
        m = re.match(r"^\s+boot (before|after) load=(\S+) proxy=(\S+)$", line)
        if m:
            cur["boot"][m.group(1)] = (m.group(2), m.group(3))
            continue
        m = re.match(r"^\s+gen bulk .* MB/s relayed .*errors=(\d+)$", line)
        if m:
            cur["gens"].append(int(m.group(1)))
            continue
        m = re.match(r"^\s+ops\s+(.*)$", line)
        if m:
            cur["ops"] = dict(kv.split("=", 1) for kv in m.group(1).split() if "=" in kv)
            continue
        m = re.match(r"^\s+proxy\s+(\d+)/(\d+) jiffies \(\d+% of its cores\) over ([\d.]+)s$", line)
        if m:
            cur["cpu"] = (int(m.group(1)), int(m.group(2)), float(m.group(3)))
            continue
        m = re.match(r"^\s+hostcpu\s+worker_cores=(\d+) other_cores=(\d+) jiffies over ([\d.]+)s$", line)
        if m:
            cur["host"] = (int(m.group(1)), int(m.group(2)), float(m.group(3)))
            continue
        m = re.match(r"^\s+tcp_proxy TcpRetransSegs=(\d+) ", line)
        if m:
            cur["retrans"] = int(m.group(1))
            continue
        m = re.match(r"^(RESULT|RESULTEFF|RESULTCPU|RESULTBP|RESULTMASK) (\S+) (.+)$", line)
        if m and m.group(2) == cur["mode"]:
            cur["res"][m.group(1)] = m.group(3).strip()
    return blocks, orders


def row_failures(b, boot, opening_bp=None, smoke=False):
    """E2/E3 failures of one row; the smoke uses contract section 4 step 2's list."""
    slots, threshold, layout = MODES[b["mode"]]
    ops, res, bad = b["ops"], b["res"], []
    for key in ("RESULT", "RESULTEFF", "RESULTCPU", "RESULTMASK") + (("RESULTBP",) if b["mode"] in ZC else ()):
        if key not in res:
            bad.append(f"no {key}")
    if not ops:
        return bad + ["no ops scrape"]
    missing = [k for k in REQUIRED if k not in ops]
    if missing:
        return bad + ["ops lacks " + ",".join(missing)]
    if ops["zc_size_zc_count"] != ops["zerocopy_sends"]:
        bad.append("zero-copy histogram identity")
    if ops["zc_size_no_slot_count"] != ops["zc_no_slot"]:
        bad.append("no-slot histogram identity")
    for k in (("zc_enomem",) if smoke else HEALTH):
        if ops[k] != "0":
            bad.append(f"{k}={ops[k]}")
    if threshold is None and ops["zc_no_slot"] != "0":
        bad.append("plain row reported zc_no_slot")
    if threshold is not None and int(ops["zerocopy_sends"]) <= 0:
        bad.append("zero-copy never engaged")
    mask = ops["zc_slot_used_mask"]
    if not re.fullmatch(r"0x[0-9a-f]{2}", mask):
        bad.append(f"malformed mask {mask}")
    elif int(mask, 16) & ~layout & 0xFF:
        bad.append(f"mask {mask} outside the {slots}-slot layout")
    elif res.get("RESULTMASK", mask) != mask:
        bad.append(f"RESULTMASK {res['RESULTMASK']} differs from ops {mask}")
    if len(b["gens"]) != GENS:
        bad.append(f"{len(b['gens'])}/{GENS} generators")
    if any(b["gens"]):
        bad.append("generator errors")
    for when in ("before", "after"):
        if b["boot"].get(when) != boot:
            bad.append(f"boot {when} {b['boot'].get(when)}")
    if opening_bp is not None and b["mode"] in ZC and "RESULTBP" in res:
        ratio = int(res["RESULTBP"]) / opening_bp
        if not 0.9 <= ratio <= 1.1:
            bad.append(f"backpressure {ratio:.3f}x opening zl4")
    if b["bangs"]:
        bad.append("rig: " + " | ".join(b["bangs"]))
    return bad


def slot_loss(b):
    zs, ns = int(b["ops"]["zerocopy_sends"]), int(b["ops"]["zc_no_slot"])
    return ns / (zs + ns)


def startup_proof(text, mode):
    slots, threshold, _ = MODES[mode]
    seen_slots = set(re.findall(r"zero-copy transmit: (\d+) notification slots per direction", text))
    seen_thr = set(re.findall(r"zero-copy transmit: coalesced sends of (\d+)\+", text))
    mask_build = "zero-copy transmit: slot-use mask exported as zl4_zc_slot_used_mask" in text
    good = (seen_slots == {str(slots)} and seen_thr == (set() if threshold is None else {str(threshold)})
            and mask_build)
    detail = (f"slots={','.join(sorted(seen_slots)) or '-'} threshold={','.join(sorted(seen_thr)) or 'none'} "
              f"mask-build={'yes' if mask_build else 'no'}")
    return good, detail


# --- inputs ----------------------------------------------------------------------

say("Issue 77 NIC payoff sitting 2026-10-30: derivation from the archived files")
say("contract: docs/research/2026-10-29-zero-copy-nic-payoff-contract.md (sections 4-8)")
say("")
say("== inputs (sha256)")
for name in INPUTS:
    say(f"{hashlib.sha256((HERE / name).read_bytes()).hexdigest()}  {name}")

build, pre = read("build.log"), read("preconditions.log")

# --- E1: preconditions -----------------------------------------------------------

say("")
say("== E1: preconditions (section 4 step 1)")
e1 = []


def check(label, flag, detail=""):
    e1.append(flag)
    say(f"{label}: {ok(flag)}{(' (' + detail + ')') if detail else ''}")


src_b = re.search(r"^source ([0-9a-f]{40})$", build, re.M)
src_p = re.search(r"^source ([0-9a-f]{40})$", pre, re.M)
check("source revision recorded in build.log and preconditions.log",
      bool(src_b and src_p and src_b.group(1) == src_p.group(1)), src_p.group(1) if src_p else "missing")
opt4 = re.search(r"^zl4-s4: zig build (.*)$", build, re.M)
opt8 = re.search(r"^zl4-s8: zig build (.*)$", build, re.M)
check("both proxy builds carry -Dzc-slot-used-mask=true; only the eight-slot one adds -Dexperimental-zc-slots=8",
      bool(opt4 and opt8 and "-Dzc-slot-used-mask=true" in opt4.group(1).split()
           and opt8.group(1).split() == opt4.group(1).split() + ["-Dexperimental-zc-slots=8"]))
local = dict((n, h) for h, n in re.findall(r"^([0-9a-f]{64}) \*(zl4-s4|zl4-s8|bench)$", pre, re.M))
local_build = dict((n, h) for h, n in re.findall(r"^([0-9a-f]{64}) \*(zl4-s4|zl4-s8|bench)$", build, re.M))
remote = dict((n, h) for h, n in re.findall(r"^([0-9a-f]{64})  /root/zl4-bench/(zl4-s4|zl4-s8|bench)$", pre, re.M))
for art in ("zl4-s4", "zl4-s8", "bench"):
    check(f"hash {art}: build.log == preconditions local == deployed",
          art in local and local.get(art) == local_build.get(art) == remote.get(art), local.get(art, "missing"))
check("four- and eight-slot artifacts differ", local.get("zl4-s4") != local.get("zl4-s8"))
check("no default zl4 binary on the proxy", "\nno default zl4 binary\n" in pre)
hosts = {}
for role in ("proxy", "load"):
    m = re.search(rf"^--- {role}\n(\S+)\n(\d+)\n(\S+)\nNUMA node\(s\):\s+(\d+)\n(?:NUMA node\d+ CPU\(s\):.*\n)+"
                  rf"nic_numa_node=(\S+)", pre, re.M)
    hosts[role] = m.groups() if m else None
    if m:
        say(f"{role}: kernel {m.group(1)}, {m.group(2)} cores, boot {m.group(3)}, "
            f"NUMA nodes {m.group(4)}, nic_numa_node {m.group(5)} (recorded)")
check("both hosts recorded", all(hosts.values()))
check("same kernel on both hosts", bool(all(hosts.values()) and hosts["proxy"][0] == hosts["load"][0]))
exp = re.search(r"^expected boot ids: load=(\S+) proxy=(\S+)$", pre, re.M)
BOOT = (exp.group(1), exp.group(2)) if exp else None
check("expected boot ids equal the per-host reads",
      bool(BOOT and all(hosts.values()) and BOOT == (hosts["load"][2], hosts["proxy"][2])),
      f"load={BOOT[0]} proxy={BOOT[1]}" if BOOT else "missing")
check("scatter-gather: on", bool(re.search(r"^\s+scatter-gather: on$", pre, re.M)))
check("uid 0 with cap_ipc_lock=1", bool(re.search(r"uid=0\s+cap_ipc_lock=1", pre)))
ioa = re.search(r"cmdline: (.*?)\s+config: (\S+)", pre)
say(f"init_on_alloc: cmdline '{ioa.group(1)}', config {ioa.group(2)} (recorded)" if ioa else "init_on_alloc: missing")
e1.append(bool(ioa))
check("vpc-reachable", "\nvpc-reachable\n" in pre)
check("load-to-proxy-ssh", "\nload-to-proxy-ssh\n" in pre)

# --- E1: smoke -------------------------------------------------------------------

say("")
say("== E1: smoke (section 4 step 2)")
smoke_out = read("smoke.out")
check("smoke.out ends SMOKE-DONE with status 0", "\nSMOKE-DONE\n" in smoke_out and "status=0" in smoke_out)
smoke_blocks, _ = parse_blocks(read("smoke-full.log"))
check("smoke order", [b["mode"] for b in smoke_blocks] == SMOKE_ORDER, " ".join(b["mode"] for b in smoke_blocks))
for b in smoke_blocks:
    bad = row_failures(b, BOOT, smoke=True)
    e1.append(not bad)
    say(f"smoke {b['mode']}: mask {b['ops']['zc_slot_used_mask'] if b['ops'] else '-'}, "
        f"{len(b['gens'])} generators, {'clean' if not bad else 'FAILED: ' + '; '.join(bad)}")

# --- startup proofs --------------------------------------------------------------

measured_blocks, orders = parse_blocks(read("tw-bulk-full.log"))
say("")
say("== startup proofs (proxy-tmp.tgz, in run order: 3 smoke starts, then 15 measured starts)")
with tarfile.open(HERE / "proxy-tmp.tgz", "r:gz") as tar:
    archived = sorted((int(re.search(r"(\d+)", n).group(1)), n) for n in tar.getnames()
                      if re.fullmatch(r"log-archive/tw-\d+\.log", n))
    logs = [(t, n, tar.extractfile(n).read().decode("utf-8", "replace")) for t, n in archived]
    logs.append((None, "nic-tw.log", tar.extractfile("nic-tw.log").read().decode("utf-8", "replace")))
runs = smoke_blocks + measured_blocks
proofs_ok = len(logs) == len(runs)
say(f"{len(logs)} startup logs for {len(runs)} runs: {ok(proofs_ok)}")
proof = {}
for i, (b, (stamp, name, text)) in enumerate(zip(runs, logs)):
    nxt = runs[i + 1]["started"] if i + 1 < len(runs) else None
    in_window = (stamp is None and nxt is None) or (
        stamp is not None and b["started"] is not None and b["started"] - SKEW <= stamp
        and (nxt is None or stamp <= nxt + SKEW))
    good, detail = startup_proof(text, b["mode"])
    proof[id(b)] = good and in_window
    proofs_ok &= good and in_window
    where = f"round {b['round']}" if b["round"] else "smoke"
    say(f"{i + 1:2d} {where:7s} {b['mode']:9s} {name:28s} {detail} window={ok(in_window)} proof={ok(good)}")
e1.extend(proof[id(b)] for b in smoke_blocks)
E1 = all(e1)
say(f"E1: {'held' if E1 else 'FAILED'}")

# --- measured rows (E2/E3) -------------------------------------------------------

say("")
say("== measured rows (tw-bulk-full.log; E2/E3 per row)")
sit_out = read("sit.out")
say(f"sit.out ends SIT-ALL-DONE with status 0: {ok(chr(10) + 'SIT-ALL-DONE' + chr(10) in sit_out and 'status=0' in sit_out)}")
say(f"round orders match contract section 4 step 3: {ok(orders == ROUND_ORDERS)}")
pairmatch, rnd = {}, 0
for line in read("tw-bulk.log").split("\n"):
    m = re.match(r"^--- round (\d+)/", line)
    if m:
        rnd = int(m.group(1))
        pairmatch[rnd] = set()
    m = re.match(r"^\s+matched pair (\S+)$", line)
    if m:
        pairmatch[rnd].add(m.group(1))
seq = {}
for b in measured_blocks:
    seq.setdefault(b["round"], []).append(b["mode"])
round_ok = {r: seq.get(r) == ROUND_ORDERS[r] for r in ROUND_ORDERS}
extra = sorted(set(seq) - set(ROUND_ORDERS))
blocks_ok = all(round_ok.values()) and not extra
say(f"measured blocks {len(measured_blocks)}; each round's block sequence equals contract section 4 step 3, "
    f"nothing rerun or appended (the input hashes pin an in-place replacement): {ok(blocks_ok)}")
rows = {}
for b in measured_blocks:
    rows.setdefault(b["round"], {})[b["mode"]] = b
say("round mode      RESULT  EFF CPU      BP  zerocopy no_slot  slot_loss share mask gens buf_exh mean_zc_KiB checks")
table, row_bad = [], {}
for r in sorted(ROUND_ORDERS):
    rd = rows.get(r, {})
    opening_bp = int(rd["zl4"]["res"]["RESULTBP"]) if "zl4" in rd and "RESULTBP" in rd["zl4"]["res"] else None
    for mode in ROUND_ORDERS[r]:
        b = rd.get(mode)
        bad = ["row absent"] if b is None else row_failures(b, BOOT, opening_bp)
        if b is not None and not proof.get(id(b), False):
            bad.append("startup proof")
        row_bad[(r, mode)] = bad
        if b is None:
            say(f"{r:5d} {mode:9s} absent")
            continue
        o, res = b["ops"] or {}, b["res"]
        zs, ns = o.get("zerocopy_sends", "-"), o.get("zc_no_slot", "-")
        loss = f"{slot_loss(b):.3f}" if mode in ZC and o else "    -"
        mean_kib = (f"{int(o['zc_size_zc_sum']) / int(o['zc_size_zc_count']) / 1024:.0f}"
                    if mode in ZC and o and int(o.get("zc_size_zc_count", "0")) else "-")
        say(f"{r:5d} {mode:9s} {res.get('RESULT', '-'):>6s} {res.get('RESULTEFF', '-'):>4s} "
            f"{res.get('RESULTCPU', '-'):>3s} {res.get('RESULTBP', '-'):>7s} {zs:>9s} {ns:>7s} {loss:>10s} "
            f"{o.get('zc_share', '-'):>5s} {o.get('zc_slot_used_mask', '-'):4s} {len(b['gens']):4d} "
            f"{o.get('buf_exhausted', '-'):>7s} {mean_kib:>11s} {'clean' if not bad else 'FAILED: ' + '; '.join(bad)}")
    def val(mode, key):
        return float(rd[mode]["res"][key])
    d = val("zl4last", "RESULT") / val("zl4", "RESULT")
    bracket = (round_ok[r] and not extra and not row_bad[(r, "zl4")] and not row_bad[(r, "zl4last")]
               and 0.90 <= d <= 1.10)
    entry = {"r": r, "d": d,
             "dc": val("zl4last", "RESULTEFF") / val("zl4", "RESULTEFF"),
             "eff_zc": int(val("zl4zc", "RESULTEFF")),
             "clean_p": bracket and not row_bad[(r, "zl4zc")] and not row_bad[(r, "zl4zcs8")],
             "clean_s": bracket and not row_bad[(r, "zl4zc")] and not row_bad[(r, "zl4zc32s8")],
             "e": val("zl4zcs8", "RESULTEFF") / val("zl4zc", "RESULTEFF"),
             "t": val("zl4zcs8", "RESULT") / val("zl4zc", "RESULT"),
             "e2": val("zl4zc32s8", "RESULTEFF") / val("zl4zc", "RESULTEFF"),
             "t2": val("zl4zc32s8", "RESULT") / val("zl4zc", "RESULT"),
             "bp": [int(rd[m]["res"]["RESULTBP"]) / opening_bp for m in ZC]}
    for m in ZC:
        entry["loss_" + m] = slot_loss(rd[m])
        entry["share_" + m] = float(rd[m]["ops"]["zc_share"])
        entry["mask_" + m] = rd[m]["ops"]["zc_slot_used_mask"]
    entry["rig_p"] = "zl4zc:zl4zcs8" in pairmatch.get(r, set())
    entry["rig_s"] = "zl4zc:zl4zc32s8" in pairmatch.get(r, set())
    table.append(entry)

E2E3 = blocks_ok and all(not v for v in row_bad.values())
bps = [x for e in table for x in e["bp"]]
say(f"rows clean: {sum(not v for v in row_bad.values())}/{len(row_bad)}, block sequence {ok(blocks_ok)}; "
    f"generators {sum(len(b['gens']) for b in measured_blocks)} with {sum(sum(b['gens']) for b in measured_blocks)} errors; "
    f"boot observations {sum(len(b['boot']) for b in measured_blocks)}; "
    f"backpressure {min(bps):.3f}-{max(bps):.3f}x opening zl4")
thr = [int(b["res"]["RESULT"]) for b in measured_blocks if "RESULT" in b["res"]]
cpu = [b["cpu"][0] / b["cpu"][1] for b in measured_blocks if b["cpu"]]
host = [b["host"][0] / (W * b["host"][2] * 100) for b in measured_blocks if b["host"]]
retr = [b["retrans"] for b in measured_blocks if b["retrans"] is not None]
if thr and cpu and host and retr:
    say(f"descriptive ({len(thr)}/{len(cpu)}/{len(host)}/{len(retr)} rows): throughput {min(thr)}-{max(thr)} MB/s; "
        f"zl4 process {min(cpu):.1%}-{max(cpu):.1%} of its {W} worker cores; those cores busy incl. softirq "
        f"{min(host):.1%}-{max(host):.1%}; proxy TCP retransmitted segments {min(retr)}-{max(retr)} per row")

# --- per-round values ------------------------------------------------------------

P = [e for e in table if e["clean_p"]]
S = [e for e in table if e["clean_s"]]
say("")
say("== per-round values (contract section 5; three decimals as in the README)")
say("round   e_r   t_r  e'_r  t'_r   d_r | loss zc  s8 c32s8 | share zc  s8 c32s8 | masks zc s8 c32s8 | clean P S | rig PAIRMATCH P S")
for e in table:
    say(f"{e['r']:5d} {e['e']:.3f} {e['t']:.3f} {e['e2']:.3f} {e['t2']:.3f} {e['d']:.3f} | "
        f"{e['loss_zl4zc']:.3f} {e['loss_zl4zcs8']:.3f} {e['loss_zl4zc32s8']:.3f} | "
        f"{e['share_zl4zc']:.3f} {e['share_zl4zcs8']:.3f} {e['share_zl4zc32s8']:.3f} | "
        f"{e['mask_zl4zc']} {e['mask_zl4zcs8']} {e['mask_zl4zc32s8']} | "
        f"{'y' if e['clean_p'] else 'n'} {'y' if e['clean_s'] else 'n'} | "
        f"{'y' if e['rig_p'] else 'n'} {'y' if e['rig_s'] else 'n'}")


def m_(rows_, key):
    return med([e[key] for e in rows_])


if P and S:
    say(f"median {m_(P, 'e'):.3f} {m_(P, 't'):.3f} {m_(S, 'e2'):.3f} {m_(S, 't2'):.3f} {med([e['d'] for e in table]):.3f} | "
        f"{m_(P, 'loss_zl4zc'):.3f} {m_(P, 'loss_zl4zcs8'):.3f} {m_(S, 'loss_zl4zc32s8'):.3f} | "
        f"{m_(P, 'share_zl4zc'):.3f} {m_(P, 'share_zl4zcs8'):.3f} {m_(S, 'share_zl4zc32s8'):.3f}")
say(f"rig PAIRMATCH agrees with the derived clean rounds: "
    f"{ok(all(e['rig_p'] == e['clean_p'] and e['rig_s'] == e['clean_s'] for e in table))}")
effs = [e["eff_zc"] for e in table]
say(f"per-core drift, descriptive and not a contract gate (E3 bounds d_r on throughput): "
    f"bracket zl4last/zl4 RESULTEFF {fl([e['dc'] for e in table], 3)}; "
    f"zl4zc RESULTEFF {min(effs)}-{max(effs)} ({max(effs) / min(effs):.3f}x across rounds)")

# --- gates -----------------------------------------------------------------------

say("")
say("== gates (contract section 6; medians over each comparison's clean rounds)")
dl_p = [e["loss_zl4zc"] - e["loss_zl4zcs8"] for e in P]
dl_s = [e["loss_zl4zc"] - e["loss_zl4zc32s8"] for e in S]
G = {}
G["E1"] = E1
G["E2/E3"] = E2E3
G["E4a"] = len(P) >= 3 and m_(P, "loss_zl4zc") >= 0.25
G["E4b"] = (len(P) >= 3 and all(v > 0 for v in dl_p) and med(dl_p) >= 0.10
            and all(int(e["mask_zl4zcs8"], 16) & 0xF0 for e in P))
G["E4c"] = (len(S) >= 3 and all(v > 0 for v in dl_s) and med(dl_s) >= 0.10
            and all(int(e["mask_zl4zc32s8"], 16) & 0xF0 for e in S))
G["E5"] = len(P) >= 3 and m_(P, "e") >= 1.05 and all(e["e"] > 1.0 for e in P) and m_(P, "t") >= 0.98
G["E6"] = len(S) >= 3 and m_(S, "e2") >= 1.05 and all(e["e2"] > 1.0 for e in S) and m_(S, "t2") >= 0.98
say(f"clean rounds: primary {[e['r'] for e in P]}, secondary {[e['r'] for e in S]}")
say(f"E1 {'held' if G['E1'] else 'FAILED'}")
say(f"E2/E3 {'held in every measured row' if G['E2/E3'] else 'FAILED: not every measured row is clean'}")
if P and S:
    say(f"E4a {'held' if G['E4a'] else 'FAILED'}: median slot_loss(zl4zc) {m_(P, 'loss_zl4zc'):.4f} (floor 0.25)")
    say(f"E4b {'held' if G['E4b'] else 'FAILED'}: per-round loss differences {fl(dl_p)}, "
        f"median {med(dl_p):.4f} (bar 0.10); zl4zcs8 masks {fl([e['mask_zl4zcs8'] for e in P])} (need a bit in 4-7)")
    say(f"E4c {'held' if G['E4c'] else 'FAILED'}: per-round loss differences {fl(dl_s)}, "
        f"median {med(dl_s):.4f} (bar 0.10); zl4zc32s8 masks {fl([e['mask_zl4zc32s8'] for e in S])} (need a bit in 4-7)")
    say(f"E5 {'held' if G['E5'] else 'FAILED'}: e_r {fl([e['e'] for e in P])}, median {m_(P, 'e'):.4f} "
        f"(gate 1.05, every round > 1.00); median t_r {m_(P, 't'):.4f} (gate 0.98)")
    say(f"E6 {'held' if G['E6'] else 'FAILED'}: e'_r {fl([e['e2'] for e in S])}, median {m_(S, 'e2'):.4f} "
        f"(gate 1.05, every round > 1.00); median t'_r {m_(S, 't2'):.4f} (gate 0.98)")

# --- forecasts -------------------------------------------------------------------

say("")
say("== forecasts (contract section 7; they decide nothing)")
if P and S:
    sh_p = [e["share_zl4zcs8"] - e["share_zl4zc"] for e in P]
    say(f"F1 {'held' if m_(P, 'loss_zl4zcs8') <= 0.10 else 'failed'}: median slot_loss(zl4zcs8) "
        f"{m_(P, 'loss_zl4zcs8'):.4f} (at or below 0.10)")
    say(f"F2 {'held' if 0.20 <= med(sh_p) <= 0.35 else 'failed'}: paired share gains {fl(sh_p, 3)}, "
        f"median {med(sh_p):.3f} (0.20-0.35)")
    say(f"F3 {'held' if 1.02 <= m_(P, 'e') <= 1.11 else 'failed'}: median e_r {m_(P, 'e'):.4f} "
        f"(about 1.06, plausibly 1.02-1.11)")
    f4_failed = m_(S, "e2") < 1.05 and m_(S, "e2") < 1.016
    say(f"F4 {'failed' if f4_failed else 'not refuted'}: median e'_r {m_(S, 'e2'):.4f} against 'about 1.10' "
        f"(no tolerance stated, so this rule was set after the sitting: failed when below both the 1.05 gate "
        f"and the lowest 2026-09-05 descriptive ratio the forecast cites, 1.016)")
    f5 = abs(m_(S, "share_zl4zc32s8") - 0.795) <= 0.05 and m_(S, "loss_zl4zc32s8") <= 0.10
    say(f"F5 {'held' if f5 else 'failed'}: zl4zc32s8 median share {m_(S, 'share_zl4zc32s8'):.3f} "
        f"(within 0.05 of 0.795), median slot_loss {m_(S, 'loss_zl4zc32s8'):.4f} (at or below 0.10)")
    f6 = 0.98 <= m_(P, "t") <= 1.02 and 0.98 <= m_(S, "t2") <= 1.02
    say(f"F6 {'held' if f6 else 'failed'}: median t_r {m_(P, 't'):.4f}, median t'_r {m_(S, 't2'):.4f} (0.98-1.02)")

# --- branch ----------------------------------------------------------------------

say("")
say("== ordered outcome (contract section 8)")
if not G["E1"]:
    branch = "1: E1 failed -> unestablished, no verdict"
elif len(P) < 3:
    branch = "2: fewer than three clean primary rounds -> unestablished, no verdict"
elif not G["E4a"]:
    branch = "3: E4a failed -> unestablished, no verdict"
elif G["E4b"] and G["E5"]:
    branch = "4: payoff pass"
elif G["E4b"] and G["E4c"] and not G["E5"] and not G["E6"]:
    branch = "5: payoff failed"
elif G["E4b"] and G["E4c"] and not G["E5"] and G["E6"]:
    branch = "6: joint-only payoff"
else:
    branch = "7: a candidate the branch depends on did not engage -> unestablished, no verdict"
say(f"branch {branch}")
if branch.startswith("5"):
    say(f"eight bound too (median slot_loss(zl4zcs8) >= 0.25): "
        f"{'yes' if m_(P, 'loss_zl4zcs8') >= 0.25 else 'no'} ({m_(P, 'loss_zl4zcs8'):.4f}; "
        f"residual median slot_loss {m_(P, 'loss_zl4zcs8'):.4f} at 64 KiB and {m_(S, 'loss_zl4zc32s8'):.4f} at 32 KiB)")

# --- output ----------------------------------------------------------------------

text = "\n".join(out) + "\n"
if sys.argv[1:] == ["--check"]:
    expected = read("derive.out")
    if expected == text:
        print("derive.out: identical")
        sys.exit(0)
    sys.stdout.writelines(difflib.unified_diff(expected.splitlines(True), text.splitlines(True),
                                               "derive.out", "derived now"))
    sys.exit(1)
elif sys.argv[1:]:
    sys.exit(__doc__)
sys.stdout.flush()
sys.stdout.buffer.write(text.encode("utf-8"))
