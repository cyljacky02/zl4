# #184 matched-cost comparison: gate report (no counted lane)

[Contract](../../2026-12-21-issue184-matched-cost-contract.md), frozen at
`ab9672d` before any candidate measurement. **No counted row was run and no
arm is selected.** The 2026-12-20 record and verdict are unchanged.

## Outcome

The frozen v1 validity rule "guest noise = guest non-idle CPU minus the
scope, softirq and irq, at most 1.5 s per 60 s window" cannot be met on
z149-next under this lab's own load, even with no proxy at all. A counted lane
under v1 would mark every row invalid. Changing that bound, its instrument or
eligibility is a gate change that needs owner approval; it was **not** made.

## Receipts (z149-next, kernel 6.18.68-061868-generic, boot ee87f85e-cbb3-4693-b763-9cfcd5366afc)

| File | What | Result |
| --- | --- | --- |
| `cal1.jsonl` | no-candidate calibration v1 | rc 1: its clock check left interpreter start-up out of the process clock (instrument defect), retained |
| `cal2.jsonl` | calibration, fixed check | rc 0: cgroup minus process clock +0.83 to +1.23 ms; increment 1 us; UDP send queue not charged to memcg (t 2,085,120 B, sock +0); receive queue charged (r 691,200 B, sock +692,224 B); qdisc 0/64/1472/1473/4096 B = 1/1/1/2/3 packets, 42/106/1514/1549/4206 B; prober RTT max 0.28/0.65 ms |
| `lane-ab9672d_calibration.jsonl` | the lane's own calibration (driver `ab9672d`) | rc 0, no violations |
| `lane-ab9672d_identity.txt` | builds of `0b4d138` (product, detach, mutant) | product `2d727284…5e8426`, detach `7631dea2…0ccd`, mutant `93d728f7…904f`; `src/udp.zig` `cd947702…0c33` |
| `smoke.jsonl` | **one smoke row**, `D`, product, label `smoke-D` (never counted) | **invalid under v1**: noise 2.767 s > 1.5. Otherwise: protected 1200+1200 probes, max 1.14/1.23 ms; integrity clean; absent 3,091 = 440 oversized + 2,651 budget; recovery 12/12; quiescent; cycle gate bytes 133,593–161,866; proxy CPU 0.398 s (75.3 us/offered); memory 30,082,176 B |
| `noise-diag.jsonl` | non-candidate diagnostic (driver `338aee5`): idle, then the row's busy schedule sent straight to the same client sockets through the same TBF veth, same sampler and prober, **no proxy**, twice | v1 noise idle 0.112 s; load 2.643 s and 2.325 s |

Where the residual goes in the diagnostic (60 s each, CPU seconds):

| Phase | guest non-idle | scope | softirq | v1 noise | other top-level cgroups | of which `lima-guestagent.service` | kernel threads (schedstat) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| idle | 0.17 | 0.008 | 0.05 | 0.112 | 0.139 | 0.057 | 0.013 |
| load | 12.48 | 8.327 | 1.51 | 2.643 | 3.220 | 3.187 | 0.086 |
| load2 | 9.94 | 6.285 | 1.33 | 2.325 | 2.805 | 2.706 | 0.084 |

The residual is neither the harness scope nor kernel threads: it is the
guest's Lima agent, a system service outside the lab, whose CPU rose with the
lab's load in both loaded phases (association only; the mechanism was not
isolated). The proxy row would add its own traffic on top.

## Attempts retained, diagnostic only

- `30e86f1` (amendment 1: noise instrument = other top-level cgroups) was
  committed after the smoke row and **reverted** in `f8b7ac8` before any
  counted row. Its diff is kept privately for the lead. No row used it.
- Guest scratch: `~/z167-lab/184m-1797815132-83942` (inputs, three builds,
  `lane-in-30e86f1` unpacked but never run).

## Verifier

The frozen `udp_matched_cost_summary.py` accepted unwitnessed, contradictory
and incomplete lanes (the lead's four offline fixtures returned rc 0 and
recommended `D`). `udp_matched_cost_verify.py` (`0b34ca8`) is a separately
versioned, fail-closed successor with the same thresholds: expected
kernel and boot id, one driver version, one binary per build, every
scheduled row, every gate and validity rule recomputed from raw fields,
contradictions and missing fields fatal, controls only from raw counters. All
four lead fixtures return rc 2 (`invalid-identity`); its own red fixtures
pass 8/8. Neither tool's verdict is acceptance alone.

## Options for the owner

1. Approve a superseding noise rule before any counted row: for example,
   count other top-level cgroups but **exclude a named guest agent**, or charge
   the agent to the conservative CPU bound rather than to validity. Either
   needs a new contract version and fresh rows.
2. Stop the Lima guest agent during the lane. That is a guest-global change,
   outside this task's authority.
3. Keep v1 as frozen: the lane cannot produce valid rows on z149-next, and
   #184 stays without a matched-cost winner.

Recommendation: option 1, charging the agent's CPU to every arm's
conservative bound and keeping the 1.5 s bound for other cgroups. This
keeps the cost uncertainty visible without inventing a quieter guest. Owner
approval comes first.
