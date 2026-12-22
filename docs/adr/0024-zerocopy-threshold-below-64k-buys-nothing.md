# `zerocopy_min` below 64 KiB buys nothing per core; four slots cause the 32 KiB share loss, but the README keeps 64k

ADR-0023 measured one threshold, 64 KiB, and found half the relayed bytes
still copying through sends below it; the obvious next move was a lower
threshold to reach the other half. Issue #65 committed the program,
predictions P1–P8 and the decision rule before the instance existed (the
numbering below is #65's); `docs/research/data/2026-09-04b-linode/` holds
the logs; the tally is a comment on #65.

**Instrumented 2026-09-04 (issue #72), without a new NIC row:**
`zl4_zc_no_slot` now counts an otherwise eligible send that copies because
all four slots have notifications owed, excluding sub-threshold and ENOMEM
backoff sends. `zl4_zc_send_size_bytes` is the matching cumulative
histogram of payload bytes prepared on the SQE, split between `zerocopy` and
`no_slot`. The loopback rig pins the eligibility and slot path; the NIC
reading below tests this ADR's causal account under the workload that produced
it.

**First NIC reading 2026-09-04 (issue #65): mixed.** The phenomenon
reproduced (N1): median `zc_share` was 0.430 at 16 KiB, 0.402 at 32 KiB and
0.495 at 64 KiB, and both lower thresholds were below 64 KiB in every
matched round. Slot pressure was real but N2 did not fully hold: median
`slot_loss = zc_no_slot / (zerocopy_sends + zc_no_slot)` was 0.583, 0.448
and 0.413 respectively. Every lower-threshold row cleared N2's 0.25 floor,
and 16 KiB was 0.170 above 64 KiB, but 32 KiB was only 0.035 above it rather
than the predicted 0.10. The near-zero falsification outcome did not fire.
N3 held in every 32 KiB row: the mean no-slot payload was 364-375 KiB,
1.30-1.34 times the 278-283 KiB zero-copy mean, and 67.1-70.2% of no-slot
observations exceeded 256 KiB. N4 and N5 held; all 15 rows were clean.

The cap therefore binds and the 32 KiB sends denied a slot are large, but
the threshold contrast the committed causal rule required is not there.
The rule has no branch for N1 and N3 holding while N2 is mixed. No causal
verdict or mechanism decision is taken from this sitting. Issue #65 remains
open and its plan must be amended before another action; the sitting makes
no change to the existing 64 KiB recommendation. Raw rows and the arithmetic
are in `docs/research/data/2026-09-04c-linode/`.

**Causal intervention 2026-09-05 (issue #65): four slots materially
contribute to the 32 KiB share loss.** The amended, precommitted program held
threshold at 32 KiB and changed only the compiled per-direction notification
slot count from four to eight. Median `slot_loss` fell from 0.452 to 0.046
(`delta_loss = 0.405`) and median `zc_share` rose from 0.402 to 0.795
(`delta_share = 0.395`); both changes had the required sign in all three
matched rounds. The phenomenon also reproduced against 64 KiB/four slots,
whose median share was 0.494. I1-I5 all held, so branch 4 of the ordered rule
applies. Raw rows, artifact hashes, startup proofs, arithmetic, and the full
tally are in `docs/research/data/2026-09-05-linode/`.

*(Annotated 2026-10-30, issue #89.) The pair's slot-only premise rests on
procedure for its four-slot side. `zl4zc32` (and the `zl4zc` reference) ran
the rig's default binary path, which the preconditions do not hash. The
retained deploy driver (`rig.sh:72` in that directory) symlinked that path to
the hashed `zl4-s4`, so by procedure both sides were the hashed artifacts from
one source. The record holds that procedure, not a per-run observation of the
path. The startup logs prove each row's slot count and threshold, not its
build. Since PR #90 every row names its artifact explicitly.*

This establishes the mechanism, not a product setting. Eight slots remains
an experimental build option and four remains the default. Shipping eight
slots, coalescing to reduce slot turnover, and retaining four slots with the
64 KiB recommendation require a separate decision covering memory,
unprivileged memlock, slow-reader isolation, teardown, and latency. In
particular, the intervention's 152-to-184-byte `Conn` increase is +2 MiB at
the default 65,536-connection capacity and +32 MiB at one million.

*(Annotated 2026-10-30, Issue 77.) ADR-0026 takes that decision: four slots
are retained. On the same NIC rig, eight relieved the slot pressure at 64 and
32 KiB, but missed the precommitted +5% per-core payoff at both thresholds.
It measured none of the costs listed above. The payoff-first review's
resolution, item 2, made a failed payoff sufficient on its own, given three
clean matched rounds with both candidates armed.*

**Decision: the README's recommendation stays at 64k, by the rule as
committed** (the lowest threshold with share ≥ 0.85, per-core ≥ +5% over
64 KiB and the cost counters clean; no contender's median cleared any of
the three — round 3's `zl4zc16` row alone is +13.0%, and the rule is on
medians). A threshold below 64 KiB is now a *measured non-improvement*,
not an open question, and the coalescing rule #65 named as its second item
is not built, which is a stated deviation from P8's letter: P8's premise
(the sub-threshold bytes sit in partial buffers no threshold reaches) is
not what the rows show.

## The measurement

Same rig as ADR-0023 (Linode sg-sin-2, `g6-dedicated-16` proxy +
`g6-dedicated-32` load host, 6.12.88+deb13, virtio-net over VPC, W=8, 12
backends + 16 generators pinned; check 1 held), bulk at 4 connections per
generator, 1 GiB per connection each way, three rounds of `zl4 <rotation of
zl4zc16 zl4zc32 zl4zc> zl4last`, each contender leading once, 15 rows all
clean. `zl4zc16` / `zl4zc32` / `zl4zc` are the generated zl4 config plus
`zerocopy_min 16384` / `32768` / `65536`.

| per core (MB/s per core of proxy CPU) | n | median | min–max | vs zl4 | vs zl4zc (64k) |
|---|---|---|---|---|---|
| zl4 | 3 | 601 | 539–609 | — | |
| zl4zc (64 KiB) | 3 | 689 | 678–705 | **+14.6%** | — (ADR-0023: 680, 676–692) |
| zl4zc32 | 3 | 689 | 666–706 | +14.6% | **+0.0%** (rounds −5.5 / +2.5 / +1.6) |
| zl4zc16 | 3 | 672 | 666–766 | +11.8% | **−2.5%** (−4.7 / −3.3 / +13.0) |
| zl4last (drift bracket) | 3 | 598 | 567–605 | −0.5% | |

| per run | zerocopy_sends | zc_bytes / relayed | mean zero-copy send | zc_partial / sends | zc_copied / sends |
|---|---|---|---|---|---|
| zl4zc (64 KiB) | 149–151k | 0.489–0.498 | 449–458 KB | 13.8–16.1% | 1.6–2.0% |
| zl4zc32 | 201–216k | **0.401–0.414** | 263–275 KB | 6.5–11.8% | 4.3–4.7% |
| zl4zc16 | 356–388k | **0.426–0.429** | 151–166 KB | 4.1–5.4% | 17.4–17.8% |

## What the numbers say

- **Lowering the threshold lowered the zero-copy share (P1 failed, both
  rows).** P1 put `zl4zc32` at 0.85–0.95 and `zl4zc16` at ≥ 0.95, on a
  static picture of the send-size distribution: every send above the new
  threshold that the old one copied would go zero-copy. The rows read 0.40
  and 0.43 against 0.49 at 64 KiB — 13.2 / 11.1 / 11.4 GB per run *moved
  from zero-copy to copy* at 32 KiB. A static distribution cannot do
  that; the distribution moves with the threshold, or something caps the
  zero-copy path. The smoke pass had pointed at P1's failure already,
  unremarked at the time: its two 64 MB bulk invocations read 0.554 at
  16 KiB and 0.446 at 32 KiB, both far under P1's 0.95 and 0.85 floors
  before a row ran (it ran no 64 KiB bulk, so the smoke could not show
  the fall against 64 KiB; the note committing it called those shares a
  first look at P1 and not scored, which is why they were not). The cap
  is now in `src/send_pipeline.zig`'s `submit` (called from TCP's `kick`):
  a direction has `ZC_SLOTS = 4` zero-copy
  sends in flight at most, a slot is free only when its notification has
  arrived, and a chain that finds all four owed is sent copying whatever
  its size. On a link-bound relay the notification of a send arrives after
  the NIC has transmitted it, behind a full socket send queue; smaller
  eligible sends take the slots more often and hold them for the same
  queue latency, and the large chains that arrive meanwhile — the 450 KB
  sends that carried the 64 KiB row's share — copy. At the time of this
  measurement that was a reading of the code against the rows, not a
  measurement: nothing counted the no-free-slot case. Issue #72 then
  instrumented it. The first NIC reading found 41.2-41.7% slot loss even at
  64 KiB, 44.6-45.1% at 32 KiB and 58.3-58.4% at 16 KiB: real pressure,
  but only the 16 KiB median cleared the predicted 0.10 separation from
  64 KiB.
- **The per-core figure did not move (P2 failed).** P2 asked `zl4zc32` to
  beat `zl4zc` per core in every round it shared, with a *median* gain of
  +5 to +10%; the rows gave −5.5 / +2.5 / +1.6 and a median gap of
  +0.0%, the outcome P2 named as falsifying the mechanism ("the second half of the share is the same copy removed"):
  there was no second half. 16 KiB landed within ±4% of 32 KiB as
  predicted (−2.5%), for the wrong reason — its share was lower too.
  **Two of P2's three outcomes fired at once, and they disagree.** Outcome
  three (`zl4zc32 ≤ zl4zc`, 689 ≤ 689) says the mechanism is falsified and
  the program stops at one value; outcome two (`zl4zc16 < zl4zc`, 672
  below both 689 and ADR-0023's 680) says the small-send tax is real and
  32k is the floor. P2 did not anticipate both, and the rows cannot
  separate them: 32k matched 64k rather than beating it, so a floor at 32k
  would have nothing above it to buy. The decision rule, which is what the
  program committed to act on, gives 64k under either reading.
  `zl4zc16`'s round-3 row (766, the only zero-copy row above 710) carried
  `buf_exhausted=7`, the only non-zero in the sitting; it is in the
  median's spread, not read alone.
- **The send count barely rose (P3 failed).** 1.33 / 1.45 / 1.35× at
  32 KiB and 2.40 / 2.39 / 2.60× at 16 KiB against a predicted 6–20×; the
  mean zero-copy send fell to 263–275 and 151–166 KB against a predicted
  40–100 KB. The sends the lower thresholds admitted were few, and the
  zero-copy volume they added was less than the volume the slot cap took
  away.
- **Partials fell (P4 held)**: 6.5–11.8% and 4.1–5.4% of zero-copy sends
  against 13.8–16.1% at 64 KiB.
- **P5 FAILED on its `zc_copied` clause; every other cost clause clean.**
  No zero-copy row below 880 MB/s; `backpressure` 0.93–1.01× the same
  round's zl4; `bufs_held`, `zc_held`, `zc_enomem`, `stale_*`,
  `bundle_desync`, `cq_overflow`, `sq_full` zero in every row.
  `zc_copied` read 4.3–4.7% of sends at 32 KiB and 17.4–17.8% at 16 KiB
  against the predicted 0.5–2%: read with ADR-0023's kernel probe, these
  are linked notifications (a send whose pages went wholly into the
  previous send's unsent tail skb), which a smaller send does more often;
  this rental ran no probe, so that is the reading, not a count of
  copies.
- **On 64 B rr the 32 KiB knob is inert (P6 held)**: no zero-copy send in
  any of its three rows, +1.6% per core against zl4 (rounds +0.7 / −2.8 /
  +5.5). **Brackets (P7)**: bulk round 1 outside ±10% (+10.9%, the cold
  first run of the sitting), rounds 2–3 and every rr round inside.
- **P8 as written says build the coalescing rule** (P1 failed on
  `zl4zc32`), and it is not built. That is a **deviation from the
  committed plan**, stated on #65 after the run rather than before it,
  because it turns on a result no one had yet: P8's inference — a failed
  P1 means the bytes are in partial buffers under 32 KiB — is contradicted
  by the non-monotone share, since a rule that coalesces more before
  sending would make larger chains that meet the same four-slot cap.
  Building it then would have meant building against a mechanism nothing
  counted. Issue #72 instrumented that mechanism; its first NIC reading gave
  a mixed N2 combination for which the committed rule defines no branch.
  No causal or mechanism verdict is taken until #65's plan is amended.

## Scope deliberately not taken

Shipping a larger `ZC_SLOTS` (the eight-slot experimental intervention now
has causal evidence, but no product decision); a 16-slot build; coalescing;
`recv_bundle` combinations at the lower thresholds; registered buffers;
zcrx and a physical NIC (#38); churn.

**Revalidated on writing (2026-09-04; intervention addendum checked
2026-09-05):** the slot mechanism then lived in TCP's `kick`. Its current
home is `SendPipeline.submit` (`src/send_pipeline.zig:285-303`, the
`zc_pending` scan over `ZC_SLOTS`; `:328-340`, `slot` staying `COPYING`
(`0xFFFF`) and the send going `prep_sendmsg` / `prep_send` when no bit is
clear). `ZC_SLOTS` is the allowlisted build option at
`src/send_pipeline.zig:72`, four by default and eight experimental only
(ADR-0026). Issue #72's eligibility predicate and its `zerocopy` / `no_slot`
accounting now live at `src/send_pipeline.zig:285` and `:360-364`, with the
payload length prepared on the send SQE; the ENOMEM backoff remains outside
the predicate. Every figure in the original tables and bullets is
quoted from `2026-09-04b-linode/tw-bulk.log`'s `AGG RESULTEFF` lines and
`tw-bulk-full.log`'s per-round `RESULT`, `RESULTEFF` and `ops` lines, and
`tw-rr256.log`; the ratios (mean send, partial and copied shares, per-round
gaps) are arithmetic on those lines. The first-counter-reading figures are
arithmetic on `2026-09-04c-linode/tw-bulk-full.log`'s `ops` lines using the
formulas committed on #65; that directory's README carries every derived
row. The intervention figures are arithmetic on the corresponding unrounded
scalars and emitted three-decimal shares in
`2026-09-05-linode/tw-bulk-full.log`; its README records each matched row and
the ordered I1-I5 tally.
