# #184: receive capacity versus retained UDP payloads (record)

[Contract](../../2026-12-20-issue184-retention-contract.md), committed at
`2375944` before measurement. Product base `3b53574`, original record
`c6950e2`. The audit below changes the accounting and interpretation, **not**
the contract, receipts, product, or defaults. The archived `laneN.out` files
contain the summaries made at the time, not the corrected verdicts.

## What the receipts establish

**No single arm clears the frozen CPU rule in all three sessions.** This
corrects the earlier claim that `D`, `Dd` and `X` qualify on both guests.
Each session separately has a configuration-only qualifier. No copy strategy
ships. The contract described one guest; the intersection is a check on the
cross-guest claim, not a new per-session selection rule.

All 24 `B`/`T0` rows missed a protected UDP deadline (maxima 390–855 ms
and 1075–1447 ms respectively, rounded); one `T0` TCP probe also took
274 ms. All 60 enforced-cell rows protected the probes. This distinguishes
these configurations from the controls in this lab, not a general deadline
guarantee. Before CPU:

| Arm | lane1 next | lane2 next | lane3 floor | Reason for any failures |
| --- | ---: | ---: | ---: | --- |
| `B` baseline | 0/4 | 0/4 | 0/4 | protected, over memory cap, stream useful floor |
| `T0` socket only | 0/4 | 0/4 | 0/4 | protected, stream useful floor |
| `D` direct, max_buffers 112 | 4/4 | 4/4 | 4/4 | |
| `Dd` direct + max_bytes 96000 | 4/4 | 4/4 | 4/4 | |
| `T` tuned + max_buffers 48 | 2/4 | 2/4 | 4/4 | last-second stream useful IP bytes 49,602–72,836 on next, below 76,800; 80,228–81,892 on floor |
| `Td` tuned + max_bytes 32000 | 2/4 | 2/4 | 2/4 | burst useful IP bytes 65,605–67,273 |
| `X` bounded detachment, test patch | 4/4 | 4/4 | 4/4 | |

`Xm` is a separate integrity control, **not another X trial**. Lane1 predates
it. In lanes 2 and 3 all eight mutant trials failed integrity (corruption,
wrong deliveries and duplicates; 300–421 unexplained absences including
recovery) and were invalid for pressure: no budget shed. They are not valid
performance samples. The audit requires the specific pressure exception and
the actual integrity evidence, not an arbitrary failure or skipped row.

## Rule 8: every row, not a median

Within **each session**, first freeze the arms passing all four rows through
rule 7 and memory. For each scenario take the minimum CPU per offered busy
datagram over **all their rows**, not just the same trial number. Compare
each row with twice that minimum; equality passes. An arm must pass every
row. The denominators are 360 or 600, including oversize, not delivered
packets. All rows in a scenario have the same denominator so the audit can
compare unrounded totals. It never pools guests, clocks or sessions.

| Session | Contract: `/proc/PID/stat` every row | stat median only | `schedstat` every row | `schedstat` median only |
| --- | --- | --- | --- | --- |
| lane1 | D, Dd, X | D, Dd, X | not recorded | not recorded |
| lane2 | Dd | D, Dd, X | D, Dd, X | D, Dd, X |
| lane3 | T | D, Dd, T | Dd, T | D, Dd, T, X |

Only the first result column uses both the predeclared clock (`cpu_s`,
`utime+stime`) and the every-row rule. Its resolution is only 10 ms:

- Lane1 burst minimum 20 ms; both X rows equal 40 ms. No excess.
- Lane2 burst minimum 10 ms; D-1 and both X trials cost 30 ms each.
- Lane3 minima 10 ms in both scenarios. X burst-1 costs 30 ms; D, Dd and
  X stream-2 cost 40, 30 and 50 ms respectively.

This is a **resolution-sensitive gate**, not proof of a stable CPU ranking.
From `ed6e3e2`, `per_offered_us` uses summed thread `schedstat` runtime
(`run_ms`), while `cpu_s` remains available. Even with that finer clock,
lane3 X burst-1 (99.26 vs 2 × 47.11 µs/offered), D stream-2 and X stream-2
(83.39 and 100.70 vs 2 × 37.65) exceed the ceiling. Median columns compare
each arm's two-trial median to twice the lowest such median. These and the
clock substitution are sensitivities only. The former summary used medians
and could even mix clocks when given several files. A more favourable
interpretation cannot retroactively qualify an arm.

## Busy work and absence

Each arm per lane offers 2 × (360 + 600) = **1,920** datagrams, including
160 oversized; 7 arms × 3 lanes = 84 rows, **40,320** offers. Neither the
8 mutant rows nor recovery, warmups or protected probes enter these totals.
Each twelve-size cycle offers 17,998 IP bytes (payload + 28 each), hence
2,879,680 per arm per lane. Missing IP bytes are the offered amount minus
useful and late bytes, **not measured network traffic**. Counts include
oversized absences. The stream last-second tally is a subset, never added
to the full stream. Rule 7 tests that subset and each burst separately.

| Lane | Offered | Useful / late / missing | Useful / late / missing IP bytes |
| --- | ---: | --- | --- |
| lane1 | 13,440 | 5,896 / 3,201 / 4,343 | 6,950,743 / 3,786,236 / 9,420,781 |
| lane2 | 13,440 | 5,953 / 3,172 / 4,315 | 6,953,316 / 3,752,116 / 9,452,328 |
| lane3 | 13,440 | 6,001 / 3,157 / 4,282 | 7,025,274 / 3,740,811 / 9,391,675 |
| Total | 40,320 | 17,850 / 9,530 / 12,940 | 20,929,333 / 11,279,163 / 28,264,784 |

| Arm, 5,760 offers each | Useful / late / missing | Useful IP bytes by lane (1 / 2 / 3) | Useful IP bytes total |
| --- | --- | --- | ---: |
| B | 2,617 / 2,663 / 480 | 1,141,834 / 1,143,371 / 1,153,779 | 3,438,984 |
| T0 | 2,468 / 2,812 / 480 | 1,045,660 / 1,067,728 / 1,046,755 | 3,160,143 |
| D | 2,574 / 639 / 2,547 | 968,143 / 977,646 / 973,598 | 2,919,387 |
| Dd | 2,706 / 445 / 2,609 | 874,934 / 868,141 / 877,992 | 2,621,067 |
| T | 2,656 / 604 / 2,500 | 1,029,498 / 1,043,340 / 1,087,282 | 3,160,120 |
| Td | 2,632 / 100 / 3,028 | 871,083 / 875,997 / 885,803 | 2,632,883 |
| X | 2,197 / 2,267 / 1,296 | 1,019,591 / 977,093 / 1,000,065 | 2,996,749 |

**X delivered 77,362 more useful IP bytes than D (+2.65%)** in aggregate,
not in every lane (lane2: −553). Its two last-second stream samples summed
to more useful bytes than D's in each lane (388,788 / 366,620 / 373,596 vs
329,408 / 335,319 / 321,859). Yet it delivered 377 fewer useful datagrams
and 1,628 more late ones overall. Dd delivered more useful datagrams but
fewer useful bytes than D. Byte counts and packet counts answer different
questions. The useful totals include fast loopback clients; they are not
slow-link throughput, wire overhead including fragments, or evidence of a
repeatable advantage. Totals do not override individual deadline or CPU failures.

All 84 ordinary rows reconcile: 12,940 missing = 3,360 oversized + 9,580
budget sheds. `zl4_cell_shed` agrees with the budget rejection count; it is
not an additional loss. Other rejections, failed sends, qdisc and socket
drops, and both receive-error deltas were zero. Downstream completions
include busy deliveries, 1,008 recovery replies and 8,169 quiet UDP replies:
27,380 + 1,008 + 8,169 = 36,557. No recorded integrity error; all ordinary
recovery tallies were 12/12. The receipts are aggregates, not packet traces:
they cannot independently prove receipt of a specific 4096-byte offer, the
identity of an empty payload, or the timing of each probe. The driver pairs
empty replies with the oldest outstanding empty send for that client.

## Memory: limits, not a process bound

The declared allowance is 524,288 B + 5% per worker for **payload storage**.
The arena and X store are configured sizes; `tb` is the sum of the two busy
listeners' effective kernel send limits from `ss -m`, not the request and
not a measured allocation. `peak_kernel_t` is sampled occupancy and can
exceed `tb` (e.g. D reached 21,888 B against 9,216 B). The audit checks
these separately. Proxy UDP receive limits `rb` were 212,992 B throughout;
they were not charged. `wmem_max` was 4,194,304 on next and 212,992 on floor.

| Arm | Arena B | Store B | Busy `tb` B | Charged B | Observed proxy `VmHWM` KiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| B | 262144 | 0 | 425984 | 688128 (over) | 28624–30668 |
| T0 | 262144 | 0 | 262144 | 524288 | 28624–30660 |
| D | 524288 | 0 | 9216 | 533504 | 28624–30664 |
| Dd | 524288 | 0 | 9216 | 533504 | 28624–30668 |
| T | 262144 | 0 | 262144 | 524288 | 28620–30668 |
| Td | 262144 | 0 | 98304 | 360448 | 28620–30660 |
| X | 262144 | 262144 | 9216 | 533504 | 28756–30924 |

This is neither equal actual RAM use nor a bound on all process or kernel
memory. `VmHWM` is whole-process RSS high-water observed before shutdown,
not incremental store cost. Not separately measured or charged: X's
`detach_used[512]` and `detach_len[512]` metadata (512 bools and 512 u16s),
padding, store fragmentation, allocator and other process overhead, other
sockets, skb and qdisc memory. Copy and first-fit search costs are not
isolated from proxy CPU. Peak samples cannot bound every instant.

## Other deviations and replay

- **Rule 4:** `Udp SndbufErrors` includes EAGAIN retries, not just loss
  (smoke D: 2,364 against 360 offers). Since `3d0dd58` these are recorded
  but not used to explain missing packets. The 84 ordinary rows recorded
  141,802 such events. This is a documented departure, not a literal pass
  under a reading that counts every retry as a lost datagram.
- The protected UDP and TCP probes run sequentially in one loop. A slow
  reply can delay the next probe; a nominal 50 ms cadence is not evidence
  of uninterrupted sampling. The driver checks non-root execution and uses
  `setpriv`; the JSON does not independently attest the proxy UID. The
  end gauges are post-recovery; only `after_drain_held` stores the separate
  held count immediately after drain. No per-socket drain trace survives.
- Stopping with an open idle TCP relay failed `WorkerUnsettled` in early
  smoke rows (`smoke/rows2.jsonl`, `rows3.jsonl`). That is #191's shutdown
  matrix, not fixed here. Since `14ddf33` the driver closes the probe TCP
  connection both ways before SIGTERM. Every lane proxy exited 0.

Offline, from the repo root:

```sh
python3 -IB test/wire/udp_retention_summary_selftest.py -v
python3 -IB test/wire/udp_retention_summary.py docs/research/data/2026-12-20-issue184/*/lane*/rows.jsonl
```

The second command intentionally returns **1** (no common qualifier).
Each lane alone returns 0. Exit 2 means invalid/incomplete evidence or
failed controls. Each input must be a whole session with its sibling
`identity.txt`. The checker verifies the rotated two-trial matrix, compares
row identity and build digests with the session manifest, and only exempts
the original lane1 manifest from `Xm` and `schedstat`. Repeating one file
is not replication. The self-test runs the real CLI against temporary
copies, including planted missing arms, duplicate trials, false control
outcomes, identity swaps and counter contradictions. On a disposable lane2
copy, both CLIs returned 0 before mutation. For a duplicated D row, removed
B/T0/Xm controls, wrong T0 binary digest, skipped B and one invented socket
drop, `c6950e2` returned 0 in all five cases; this audit returned 2 in all
five. A separate tally of the archived console tables agreed on the ordinary
counts and useful IP bytes. All 92 wrapper `rc=` records matched their
row identities and driver verdicts. These are offline cross-checks, not new
wire observations.

| Dir | Guest / boot | Source | Product SHA-256 |
| --- | --- | --- | --- |
| `z149-next/smoke` | ee87f85e… | beb0ca8 → e9761a5 (driver only) | `85582dad…3086` |
| `z149-next/lane1-14ddf33` | ee87f85e-cbb3-4693-b763-9cfcd5366afc | 14ddf33 | `eecb2cfd…9389` |
| `z149-next/lane2-ed6e3e2` | ee87f85e-cbb3-4693-b763-9cfcd5366afc | ed6e3e2 | `3c2ad4ef…921b` |
| `z156-floor/lane3-62f2ca5` | 7d8c4f7b-e26b-4c53-a16b-7c985cfe129b | 62f2ca5 | `273eec88…e81e` |

Full product, detach, mutant (where run), archive and driver hashes are in
`identity.txt`. Product `src/udp.zig` hashes `cd947702…0c33` in each lane;
binary versions also reflect different target kernels and libc versions.
One exclusive `flock -x -w 1200 /tmp/zl4-167-timing.lock` per session,
2200 s watchdog, no nested locks, Zig 0.17.0 `-j1 --release`, fresh netns
pair per row. See `test/wire/udp_retention{.py,.sh,_lane.sh}` and recorded
session scripts for the original guest procedure.

Guest scratch (as originally recorded): z149-next `~/z167-lab/184-1797782080-38489`,
z156-floor `~/z167-lab/184-1797783119-40655`.

Two arm64 VMs, loopback plus one veth with TBF, one worker. Not release
qualification, a fairness or latency guarantee, or a default recommendation.
`X` remains a diagnostic patch only (`test/wire/udp_retention_detach.patch`).
No NIC, Issue 77, zero-copy, ADR, CI, remote writes or spend.
