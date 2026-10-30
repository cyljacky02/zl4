# Issue #77: NIC payoff contract (eight versus four notification slots)

Date: 2026-10-29. Reviewed with corrections: 2026-10-30.
Status: **accepted for merge, not authorization** to implement, dispatch CI,
rent infrastructure, change production settings, promote eight slots, or
change the state of issue 77.
It becomes operative only when merged together with the
[payoff-first amendment](2026-10-29-issue77-nic-payoff-first.md). The paid
sitting additionally needs the off-rental rig patch in section 3, reviewed and
exercised, and then an explicit `go`.

Four notification slots, `zerocopy_min off`, `recv_bundle off` and the
README's 64 KiB guidance remain the production defaults. Precedence for
conflicts: measured evidence / repo ADR > reviewed #77 product decision >
Decision Baseline > future architecture hypothesis.

*(Outcome, 2026-10-30.)* The one authorized sitting ran on 2026-10-30 and
took §8 branch 5, **payoff failed**: E1-E4c held, and E5 and E6 failed
([record](data/2026-10-30-linode/README.md)).
[ADR-0026](../adr/0026-retain-four-zero-copy-notification-slots.md) records
the resulting decision to retain four slots. The precommitted gates and rule
below stand as written.

## 1. Question

> On the NIC bulk relay that motivated issue #77, do eight per-direction
> notification slots deliver at least 5% more relayed MB/s per core of proxy
> CPU than four, without losing throughput?

This is the payoff question of the
[validation contract](2026-09-05-zero-copy-validation-contract.md)'s §8
("Targeted NIC bulk"), with its gate unchanged. It is not the safety question:
memory, lifecycle, latency, non-bulk shapes and unprivileged memlock stay with
that contract's local rows. Issue #65 established that eight slots restore
zero-copy engagement at 32 KiB (ADR-0024); this contract asks whether that
engagement buys anything.

The sitting runs where eight has its best case: uid 0 with `CAP_IPC_LOCK`, so
no memlock accounting refusal returns a send to the copying path, on the same
rig and workload where the four-slot cap was shown to bind. A failure here is
a failure of eight's strongest case on this workload; a pass is scoped to
these conditions.

Two eight-slot configurations are judged against the shipped 64 KiB/four
configuration, so that "no payoff" means eight pays at neither the README's
threshold nor the threshold eight makes reachable:

- **primary**: 64 KiB/eight against 64 KiB/four, the slot effect at the
  current guidance (the validation contract's §1 primary comparison);
- **secondary**: 32 KiB/eight against 64 KiB/four, the product value of the
  eight-slot 32 KiB option. This is a joint threshold-and-slot change and is
  attributed to neither variable (§1). It exists so that a primary failure
  cannot retire eight while its better-engaged configuration is unmeasured.

## 2. Rig

The rig, workload and procedure of the 2026-09-05 sitting
(`docs/research/data/2026-09-05-linode/`), changed only as stated here.

- **Hosts and image.** Linode sg-sin-2: `g6-dedicated-16` proxy and
  `g6-dedicated-32` load host, Debian 13, virtio-net over VPC. Both hosts run
  the same Debian 13 stock 6.12-line kernel release, recorded (2026-09-05:
  `6.12.88+deb13-amd64`). Kernel source identity is not a gate here: this
  contract measures efficiency with the accounting path bypassed, not the
  accounting semantics that validation contract §6 qualifies.
- **Proxy placement.** W=8 workers masked to cores 0-7 with `affinity on`
  (`nic-proxy.sh start`); the remaining proxy cores are outside every
  contender's mask.
- **NIC queue placement.** Driver defaults restored before every run
  (`nic-proxy.sh swreset`, `nic-probe.sh driverdefault`;
  `bench/threeway.sh:286-289`). The rig's `info` block records channel count,
  indirection table, offloads, IRQ placement, irqbalance, RPS/RFS and IRQ
  deferral.
- **NUMA.** The preconditions record, for both hosts, the NUMA node count and
  the NIC's `numa_node`. A multi-node host is recorded, not corrected: the
  paired design compares contenders on the same placement.
- **Load placement.** 12 backends on load-host cores 0-11 and 16 generators on
  cores 12-27 (`layout_init`), four connections per generator (64 relayed
  connections), 1 GiB per connection in each direction (`BULK_MB=1024`). The
  duration is the full transfer, not `SECS`.
- **Collector.** The rig's own proxy CPU and counter sampling
  (`nic-proxy.sh snap`, `report`, `ops`) over each run's measured window. No
  probe, trace or additional collector is added.
- One boot per host for the whole sitting; both hosts' boot IDs are captured
  immediately before and after every run and compared with the preconditions.
  An invocation-level banner alone cannot establish this.

## 3. Artifacts, contenders and the off-rental patch

One source revision and toolchain (Zig 0.16.0) produce two proxy artifacts
that differ only in `-Dexperimental-zc-slots` (4 and 8), plus the `bench`
generator. *(Clarified 2026-10-30 for part 4.)* Both proxy artifacts are
built with `-Dzc-slot-used-mask=true`; the payoff rig refuses to start a zl4
row whose startup log lacks that build's line. Local and deployed SHA-256
hashes must match, as the preconditions record; the two proxy hashes must
differ, which `bench/threeway.sh` already enforces for slot rows.

| Contender | Artifact | Configuration | Role |
|---|---|---|---|
| `zl4`, `zl4last` | four-slot | generated config, zero-copy off | drift bracket and copy-path control |
| `zl4zc` | four-slot | `zerocopy_min 65536` | baseline: the shipped guidance |
| `zl4zcs8` | eight-slot | `zerocopy_min 65536` | primary candidate |
| `zl4zc32s8` | eight-slot | `zerocopy_min 32768` | secondary candidate |

Every zero-copy row's archived startup log must prove its compiled slot count
and threshold (`zero-copy transmit: <n> notification slots per direction`,
`zero-copy transmit: coalesced sends of <threshold>+`); the rig checks these
lines for every existing mode.

**Off-rental patch, as a separate PR.** The rig cannot run this program as it
stands. The patch has four required parts (part 4 added in review on
2026-10-30):

1. **Add `zl4zcs8`** to `bench/threeway.sh` the way `zl4zc32s8` is built: the
   eight-slot artifact with the 64 KiB config, its two startup proofs, the
   zero-copy-engaged check, and membership in the slot-intervention trigger
   that requires `SOURCE_REV` and both artifact hashes. Slice 1 wires the mode
   but refuses any order containing it before host setup or measurements,
   without an override; Issue #91 must complete part 4 and its review/checks
   before that guard is removed.
2. **Every row runs a hashed artifact.** At contract review (`3cadb40`), only
   `zl4`, `zl4last` and `zl4zc32s8` passed `ZL4_BIN`. `zl4zc` fell back to
   `nic-proxy.sh`'s default `$B/zl4` (`bench/threeway.sh:288` at that revision,
   `bench/nic-proxy.sh:49`), which no
   precondition hashes. On 2026-09-05 the record therefore does not identify
   the binary behind the `zl4zc` and `zl4zc32` rows. The four-slot zero-copy
   modes must start `$ZL4_S4` explicitly. `ZL4_S4` defaults to that same path,
   so sittings without slot rows are unchanged.
3. **Generalize the matched-pair gate.** At contract review (`3cadb40`),
   `bench/threeway-rounds.sh` hard-wired its slot pairing to
   `zl4zc32`/`zl4zc32s8` (`:63-64`, `:127-139`, `:158-169` at that revision).
   Run unchanged, it would discard every `zl4zc32s8` row of this
   program and withhold the aggregate. The caller declares the program's
   pairs, for example as a `PAIRS` list. Without one, issue #65's pair keeps
   its current behaviour. This program declares (`zl4zc`, `zl4zcs8`) and
   (`zl4zc`, `zl4zc32s8`). Each pair is gated independently: a failed row
   withholds only the pairs it belongs to, so a failed `zl4zc32s8` row never
   removes the shared `zl4zc` row from the primary pair. Each pair needs three
   matched rounds.
4. **Add bounded arming and boot observations.** The proxy exports the
   `zc_slot_used_mask` defined in section 5 through the existing `ops` scrape.
   This is evidence-only, comptime-gated instrumentation, enabled identically
   in both artifacts, with no connection-layout or normal-build change. The
   shell rig captures both hosts' boot IDs immediately before and after each
   run, including smoke and bracket rows, and checks them against the
   preconditions. It retains missing observations and mismatches as invalid
   rows, not zeros or passes. Neither observation needs a probe, event trace,
   additional collector, or any parked Step 2B lane.

The drift-bracket and backpressure checks already in that gate (E3) are kept
unchanged. Before any `go`, the patch needs its own review, producer fixtures
for both layouts, and rig fixtures covering missing/malformed masks, no
higher-slot use, and a boot change within the final round.

**Implementation staging (reviewed 2026-10-30).** PR #90 is accepted for
merge as **off-rental slice 1, parts 1-3 only**, following the explicit request
to land that shell-rig change on `main`. Part 4 remains mandatory and is
tracked by [Issue #91](https://github.com/cyljacky02/zl4/issues/91). This is
permission to land a partial implementation, not a waiver of any gate:
`zl4zcs8` is fail-closed before any host operation, with no runtime override.
Neither the contract's smoke nor its measured rows may run until part 4,
its separate review and required checks are complete and a new metered `go`
is given. Mock shell fixtures are not producer evidence or a sitting pass.

*(Annotated 2026-10-30: part 4 is implemented for Issue #91 and replaces the
slice-1 guard with the observations themselves. `bench/EVIDENCE.md`, "NIC
Payoff Slot-Use and Boot Observations", records the build option, the rig
checks and both fixture sets. Its producer fixtures count only from an
exact-HEAD Linux `test.yml` run, whose new required step executes them in the
sitting's own build. Until that run, the PR's review, its merge and a new
metered `go`, no smoke or measured row may run.)*

## 4. Schedule

1. **Preconditions**, recorded as in the 2026-09-05 `preconditions.log`, plus
   NUMA (section 2): source revision and complete build options; local and
   deployed hashes; kernel, core count and boot ID per host;
   `scatter-gather: on`; uid 0 with
   `cap_ipc_lock=1` on the proxy; `init_on_alloc`; VPC reachability.
2. **Smoke**, not measured: one invocation at 64 MiB per connection with
   `ORDER="zl4zc zl4zcs8 zl4zc32s8"`. Every contender proves its threshold and
   slot count, produces a complete `ops` scrape with a valid slot-use mask,
   satisfies both histogram identities, keeps `zc_enomem=0`, completes every
   generator and passes the per-run boot checks against the preconditions'
   boot IDs (step 3). Higher-slot use in this short smoke is reported, not
   substituted for the measured rows' E4 evidence.
3. **Measured rows**:
   `WORKLOAD=bulk CONTENDERS="zl4zc zl4zcs8 zl4zc32s8" PAIRS="zl4zc:zl4zcs8 zl4zc:zl4zc32s8" BRACKET=zl4 ROUNDS=3 REPEATS=1 CONNS=4 BULK_MB=1024 SECS=15 SS_SAMPLES=0 BACKENDS=12 LOADGENS=16 bash threeway-rounds.sh 8`,
   with `PROXY`, `SOURCE_REV`, `ZL4_S4` and `ZL4_S8` exported as in the
   2026-09-05 `sit.sh`. The patched rig refuses this set without the `PAIRS`
   declaration. *(Clarified 2026-10-30 for part 4.)* The smoke and the measured
   rows also export `BOOT_LOAD` and `BOOT_PROXY`. Those are the boot IDs
   recorded in step 1's preconditions, never re-read at launch: re-reading
   would rebaseline after a reboot. That is three fresh invocations inside the
   `zl4` bracket, each candidate leading the rotated set once:
   - round 1: `zl4 zl4zc zl4zcs8 zl4zc32s8 zl4last`
   - round 2: `zl4 zl4zcs8 zl4zc32s8 zl4zc zl4last`
   - round 3: `zl4 zl4zc32s8 zl4zc zl4zcs8 zl4last`

   That makes 15 measured runs. `zl4zc` runs before `zl4zcs8` in rounds 1 and
   3; that 2:1 pairwise order is recorded. Exactly these rows run: no round is
   replaced or appended.
4. **Archive before teardown.** Land the raw record under
   `docs/research/data/<date>-linode/`, then verify the protected-instance
   keep-list and an empty VPC list, as on 2026-09-05.

## 5. Definitions

All ratios come from each round's own `RESULT` (MB/s) and `RESULTEFF` (MB/s
per core of proxy CPU, `bench/threeway.sh:541-542`) lines. They never come
from the cross-round `AGG` medians, which are not paired. They are computed
from the full log, which keeps every row, over the rounds that are clean for
the comparison concerned (section 6); E2 and E3 are judged from the same log.
The filtered log is a convenience view.

- `e_r = RESULTEFF(zl4zcs8) / RESULTEFF(zl4zc)` and
  `t_r = RESULT(zl4zcs8) / RESULT(zl4zc)`: primary.
- `e'_r = RESULTEFF(zl4zc32s8) / RESULTEFF(zl4zc)` and
  `t'_r = RESULT(zl4zc32s8) / RESULT(zl4zc)`: secondary.
- `d_r = RESULT(zl4last) / RESULT(zl4)`: drift, on bulk MB/s, the
  predecessor's own bracket metric.
- `slot_loss = zc_no_slot / (zerocopy_sends + zc_no_slot)` and
  `zc_share = zc_bytes / (bytes_up + bytes_down)`, as defined for issue #65.
- `zc_slot_used_mask` is a row-local bitset, reset at fresh proxy startup.
  A worker sets bit `n` only on a positive-byte data completion of a
  `SEND_ZC` or `SENDMSG_ZC` submission in slot `n` with `F_MORE` (a
  notification is owed). Selection/preparation, copying fallback, errors and
  notification completions do not set bits. The scrape combines all worker
  and direction masks by bitwise OR, not sum. No bit outside the compiled
  layout may be set; zero-copy-off rows require zero. A candidate used an
  added slot when `(zc_slot_used_mask & 0xf0) != 0`. This establishes use,
  not copy avoidance, simultaneous occupancy, notification release or
  lifecycle safety.

Medians are taken over the three rounds (ADR-0010: the median of paired
ratios decides).

## 6. Checks and gates

- **E1, preconditions.** Every item in section 4 step 1 holds and the smoke
  passes. This is sitting-level.
- **E2, accounting integrity** (issue #65's I4). In every measured row both
  histogram counts equal their scalar counters, plain rows report zero
  `zc_no_slot`, every zero-copy row engaged (`zerocopy_sends > 0`), the
  archived startup log proves the row's slot count and threshold, and every
  required metric, including a valid `zc_slot_used_mask`, is present.
- **E3, rig health** (issue #65's I5). Generator errors are zero and every
  generator completes; `zc_enomem`, `zc_unreported`, `stale_gen`,
  `stale_free`, `bundle_desync`, `cq_overflow` and `sq_full` are zero;
  contender backpressure stays within 0.9-1.1x the same round's opening `zl4`;
  `d_r` is within [0.90, 1.10]; and both hosts' before/after boot IDs for
  every run match the preconditions. A missing, malformed or failed-read ID
  invalidates the affected row; a changed ID invalidates the spanning row and
  every later row, even within the final round. Do not rebaseline after a
  reboot. A banner printed only at invocation start is not sufficient.
- **E4, arming**, in three parts:
  - **E4a, four binds.** The pressure eight addresses is present: median
    `slot_loss(zl4zc)` is at least 0.25, the floor issue #65 used for a binding
    cap. The 2026-09-04 reading at 64 KiB/four was 0.413
    (`docs/research/data/2026-09-04c-linode/`).
  - **E4b, the primary candidate engaged.** `slot_loss(zl4zcs8)` is below
    `slot_loss(zl4zc)` in every clean round, and the median difference is at
    least 0.10, issue #65's I2 bar. In addition, every clean `zl4zcs8` row
    must have `(zc_slot_used_mask & 0xf0) != 0`, directly proving that an
    added slot carried a successful zero-copy submission.
  - **E4c, the secondary candidate engaged.** The same loss and direct
    higher-slot-use conditions for `zl4zc32s8` against `zl4zc`. The loss
    comparison counts sends eligible at different thresholds, so it is only
    a predeclared pressure-relief screen, not a like-for-like mechanism
    proof (32 KiB/four is not run). The historical ordering (0.413, 0.448
    and 0.583 at 64, 32 and 16 KiB on 2026-09-04) is not an invariant and
    cannot establish engagement in a new sitting. Only the observed mask
    establishes higher-slot use; every clean secondary row needs it.
- **E5, primary payoff** (validation contract §8, unchanged): median `e_r` is
  at least 1.05, `e_r` exceeds 1.00 in every round, and median `t_r` is at
  least 0.98.
- **E6, secondary payoff**: the same three conditions on `e'_r` and `t'_r`.

A round is clean for a comparison when both bracket rows and both of that
comparison's rows meet E2 and E3, matching issue #65's matched-round rule.
E4b and E5 are evaluated over the primary comparison's clean rounds and E4c and
E6 over the secondary's. Each needs three such rounds: with fewer, it does not
hold. E4a is evaluated over the primary comparison's clean rounds. A missing
or malformed mask is invalid evidence (E2); a valid mask with no higher-slot
bit leaves the candidate unarmed (`unestablished`), regardless of its loss or
payoff ratios. Neither case supports the retain-four branch.

## 7. Forecasts

Recorded before the sitting. They decide nothing.

- **F1, eight relieves most of the pressure at 64 KiB.** Median
  `slot_loss(zl4zcs8)` is at or below 0.10.
- **F2, share responds.** Median `zc_share(zl4zcs8) - zc_share(zl4zc)` lies
  between 0.20 and 0.35; 64 KiB/four was 0.494 on 2026-09-05.
- **F3, primary payoff.** Median `e_r` is about 1.06, plausibly 1.02-1.11.
  This scales 32 KiB's 2026-09-05 result (+8.6% per core for +0.39 share) to
  F2's share gain. The gate lies inside this range, so the outcome is
  genuinely open.
- **F4, secondary payoff.** Median `e'_r` is about 1.10; the 2026-09-05
  descriptive paired ratios were 1.126, 1.016 and 1.114.
- **F5, the rig reproduces 2026-09-05's mechanism.** `zl4zc32s8` has a median
  share within 0.05 of 0.795 and a median slot loss at or below 0.10. Per-core
  values are never compared across sittings.
- **F6, throughput stays link-bound.** Median `t_r` and `t'_r` lie within
  [0.98, 1.02].

## 8. Ordered outcome rule

Apply the branches in order. Every combination has exactly one branch, and
the validation contract's §8 algebra names its status.

1. **E1 fails.** Stop before the measured rows: `unestablished`, no verdict.
2. **Fewer than three clean rounds for the primary comparison.** Rows that
   failed E2 or E3 are `invalid` and are retained with their reasons. The
   comparison is `unestablished` (validation contract §7), so there is no
   verdict. Another sitting needs a reviewed amendment and a new `go`. A
   secondary comparison with fewer than three clean rounds leaves E4c
   unmet, which branches 5-7 handle.
3. **E4a fails.** `unestablished`: the four-slot pressure that eight
   addresses did not reproduce. No verdict.
4. **E4b and E5 hold.** **Payoff pass.** The validation contract resumes at
   §9 step 2 with 64 KiB/eight as the candidate. Nothing ships and the README
   is unchanged.
5. **E4b and E4c hold, and E5 and E6 both fail.** **Payoff failed:** eight,
   engaged, pays at neither threshold. This supports retaining four. Write the
   separately reviewed product decision; the validation contract's local rows
   are not needed for it.
6. **E4b and E4c hold, E5 fails and E6 holds.** **Joint-only payoff:** eight
   pays only together with a 32 KiB threshold. No verdict on slots alone; a
   reviewed amendment decides whether eight slots with 32 KiB guidance becomes
   the validation contract's candidate, under that contract's §1 rule for a
   32 KiB claim.
7. **Any other combination.** A candidate that the branch depends on did not
   engage, so the verdict that candidate would decide was not armed:
   `unestablished`, no verdict. The report states each candidate's
   engagement and gate result.

Branches 4-7 report F1-F6 and state any failed forecast; a forecast never
changes the branch. Branch 5's report also states whether eight bound too
(median `slot_loss(zl4zcs8)` at least 0.25); a 16-slot question needs its own
issue.

## 9. What this does not establish

- Safety, memory, lifecycle, latency, non-bulk shapes or unprivileged memlock
  behaviour. All of these stay with the validation contract.
- Other kernels, NIC classes or instance types, `recv_bundle on`, 16 slots, or
  coalescing.
- A pass is not a decision to ship eight, and a failure is not evidence that
  eight is unsafe.

## 10. Retention

As on 2026-09-05: the precondition, smoke and sitting drivers and their
outputs, the filtered and full logs, generated configs and archived proxy
logs, teardown evidence, and local and deployed hashes. The data README
carries the per-round table of `e_r`, `t_r`, `e'_r`, `t'_r`, `d_r`, and each
contender's `slot_loss`, `zc_share` and `zc_slot_used_mask`, then the E and F
tally and the branch taken. Each row retains both hosts' before/after boot
IDs and their comparison with the preconditions. Every attempted row is
retained, including dropped rows and their reasons.

## 11. Authorization and cost

The order is: this contract and the payoff-first amendment reviewed and
merged; the off-rental patch (section 3) reviewed and exercised; an explicit
`go` that names the meter ceiling; one sitting. The 2026-09-05 sitting ran the
same 15-run shape in 49 minutes from instance creation to deletion, about
$1.06 at $1.296/hour. This one is expected to cost about the same.
