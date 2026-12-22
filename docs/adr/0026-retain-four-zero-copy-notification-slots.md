# Retain four zero-copy notification slots: eight relieved the NIC slot pressure but missed the per-core payoff at both thresholds

ADR-0024 established that four per-direction notification slots materially
contribute to the 32 KiB zero-copy share loss. It left the question of
shipping eight to a separate product decision, which Issue 77 asked for.

The payoff-first amendment
(`docs/research/2026-10-29-issue77-nic-payoff-first.md`) measured eight's
product value before pricing its safety. It did so under a precommitted
contract: `docs/research/2026-10-29-zero-copy-nic-payoff-contract.md`. That
contract's one sitting, on 2026-10-30, took its §8 branch 5: both eight-slot
candidates engaged, and neither paid.

**Decision: four slots stay zl4's production layout. Eight is not promoted,
and the remaining validation work for Issue 77 stops.**

## The measurement

**The rig.** The same rig as ADR-0023 and ADR-0024:
- Linode sg-sin-2, a `g6-dedicated-16` proxy and a `g6-dedicated-32` load host;
- virtio-net over VPC;
- W=8 workers on proxy cores 0-7, with 12 backends and 16 generators pinned.

The kernel was newer: both hosts ran Debian 13 `6.12.113+deb13-amd64`, where
ADR-0024's sittings ran `6.12.88`. The proxy ran as uid 0 with
`CAP_IPC_LOCK`. This is eight's best case: no memlock refusal can return a
send to the copying path.

**The workload.** A bulk relay of 64 connections, each moving 1 GiB in each
direction. Three rounds of `zl4 <rotation of zl4zc zl4zcs8 zl4zc32s8> zl4last`
ran, each candidate leading once. All 15 rows were clean.

**The artifacts.** Both proxy artifacts came from `main` at `c3881ff` and
differed only in `-Dexperimental-zc-slots`. The record is
`docs/research/data/2026-10-30-linode/`.

| | 64 KiB / four (`zl4zc`) | 64 KiB / eight (`zl4zcs8`) | 32 KiB / eight (`zl4zc32s8`) |
|---|---:|---:|---:|
| median slot loss | 0.347 | 0.006 | 0.045 |
| median zero-copy share | 0.535 | 0.786 | 0.800 |
| slot-use mask, every row | `0x0f` | `0xff` | `0xff` |
| per-core ratio against `zl4zc`, rounds 1 / 2 / 3 | | 0.992 / 1.064 / 1.016 | 1.013 / 1.052 / 0.977 |
| median per-core ratio (gate: at least 1.05, and above 1.00 in every round) | | **1.016** | **1.013** |
| median throughput ratio (gate: at least 0.98) | | 0.994 | 0.992 |

## What the numbers say

- **Four binds at 64 KiB (E4a held).** About a third of eligible sends found
  every slot owed a notification, and so went out copying. Median slot loss
  was 0.347.
- **Eight relieves most of the pressure and uses the added slots (E4b and
  E4c held).**
  - Residual median slot loss was 0.006 at 64 KiB and 0.045 at 32 KiB.
  - The median paired share gain at 64 KiB was 0.259.
  - Every eight-slot row's mask was `0xff`.
- **The relief buys no per-core payoff at the gate (E5 and E6 failed).**
  - Median per-core ratios were 1.016 and 1.013, against the 1.05 gate.
  - Each comparison had a round at or below 1.00.
  - Median throughput moved by less than 1%.

  By the contract's ordered rule this is branch 5, payoff failed.

Engagement and payoff are separate questions. Eight answered the first:
ADR-0024's mechanism, and this sitting's E4. It failed the second.

## Decision

1. **Four notification slots per direction remain the production layout.**
   Eight is not a supported production configuration, as a default or as an
   option.
2. **`-Dexperimental-zc-slots=8` stays as an experimental build option,
   default 4, unsupported for production.** It reproduces both NIC records,
   and it keeps the slot lifecycle testable. Eight's lifecycle and safety
   were never product-validated: the validation contract's local rows did not
   run. The four- and eight-slot correctness checks stay:
   - the `test.yml` steps "Required Linux worker fixtures in both layouts" and
     "Required slot-use mask fixtures in both layouts";
   - `build.zig`'s `test-zc-slots-{4,8}-*` test artifacts.
3. **Defaults are unchanged:** `zerocopy_min` off, `recv_bundle` off, and the
   README's 64 KiB guidance (ADR-0023, ADR-0024).
4. **The validation contract's remaining work stops for Issue 77.** That is
   the rest of §9 step 2 (Step 2B) and steps 3-4 (Task 4 and the review of its
   results). Those local rows priced eight's costs; with no payoff they decide
   nothing.

   The payoff-first review's resolution, item 2, accepted this condition as
   sufficient: three clean matched rounds, both candidates armed, and both
   payoff gates failed. This sitting met it.
   - Parked PRs #82-#87 are superseded. They are to be closed unmerged, with
     their branches kept.
   - One defect among them also exists on `main` on its own: the attempt
     store's unenforced raw freeze, addressed by commit `da1ff14` on #86's
     branch. It is tracked separately in #96.
5. **Nothing new starts here.**
   - **No 16-slot build.** The contract gives any 16-slot question its own
     issue. This record also gives no pressure reason for one: eight did not
     bind by the 0.25 floor.
   - **No coalescing.** The 2026-09-10 review's D4 does not admit it; it would
     need its own research issue.
6. **Issue 77 can be closed.** Validation contract §9 step 5 keeps Issue 77
   open until a later, separately reviewed decision says otherwise. The
   payoff-first review's resolution, item 5, restated that it remains open.
   This ADR is that later decision. Once it is accepted, Issue 77 can be
   closed by hand, as completed with four retained.

## Scope

- **Where it holds.** NIC bulk relay on this rig, kernel and NIC class, at
  uid 0 with `CAP_IPC_LOCK`.
- **What it does not cover.** Other kernels, NIC classes or instance types;
  `recv_bundle on`; non-bulk or latency-bound shapes; 16 slots; coalescing
  (contract §9).
- **What kind of result it is.** A failed precommitted product gate: the
  predeclared payoff was not shown. It is not a statistical demonstration
  that eight can never gain 5% per core.
  - **Spread.** The per-round ratios ran from 0.992 to 1.064 and from 0.977
    to 1.052. Each comparison had one round above 1.05 and one at or below
    1.00.
  - **Per-core drift.** In round 1 the per-core figure drifted more than
    the gate: the same-binary bracket moved 1.123. Rounds 2 and 3 stayed
    within 5%. The `zl4zc` baseline ranged 1.099x across rounds. The
    contract bounds drift on throughput only.
- **Load.** Throughput was flat at 879-892 MB/s across contenders. That is
  consistent with a link or rate cap, though capacity was not measured. The
  zl4 process used 10-14% of its eight worker cores (25.5-31.3% busy counting
  softirq). So this is per-core efficiency at a fixed, unsaturated load; a
  CPU-bound workload was not measured.
- **What the mask shows.** `0xff` is an OR over every worker and direction.
  It shows that each of slots 4-7 carried at least one successful zero-copy
  submission. It does not show eight sends in flight at once, copy avoidance
  or notification release.
- **Residual pressure.** Eight relieved most of the slot pressure but not all
  of it: 0.6% residual loss at 64 KiB and 4.5% at 32 KiB.
- **Not a safety verdict.** Eight's safety, memory, lifecycle, latency and
  unprivileged-memlock behaviour were never measured. A failed payoff is not
  evidence that eight is unsafe.
- **Reopening.** It needs a new issue with its own precommitted contract and
  explicit authorization, for a condition this sitting did not cover, such as
  another NIC class or a CPU-bound workload. This record is not reusable as a
  pass.

## Considered options

- **Ship eight, as the default or as a supported option.** Rejected: no
  payoff at the precommitted gate. It would also cost 32 more bytes per
  connection (152 to 184): +2 MiB at the default 65,536 connections and
  +32 MiB at one million. Its pinned-buffer exposure was never priced.
- **Ship eight with 32 KiB guidance.** Rejected: E6 failed too.
- **Run Step 2B and Task 4 anyway.** Rejected: with no payoff, eight's safety
  price decides nothing for Issue 77.
- **Remove the experimental option.** Rejected: both NIC records reproduce
  with it.

**Revalidated on writing (2026-10-30):** every figure is quoted from
`docs/research/data/2026-10-30-linode/derive.out`. `python derive.py --check`
in that directory reproduces it from the archived logs, whose input hashes it
pins, and refuses a rerun or appended row. The README there records each row,
the descriptive drift and CPU figures, and the E/F tally.

The current source agrees with the mechanism above.
`src/send_pipeline.zig:356-359` is the
copying fallback: an eligible chain with every slot owed goes out copying and
is counted in `zc_no_slot`. `ZC_SLOTS` (`src/send_pipeline.zig:72`) comes from
`build.zig`'s `experimental-zc-slots` option, which defaults to 4 (lines
6-10). The mask bit is set at `src/send_pipeline.zig:530`, and only for a positive
data completion that still owes a notification. `src/metrics.zig:212` defines
the per-worker `SlotUseMask`, which `/metrics` ORs across workers. *(Line
reference corrected 2026-12-22: `:51` had drifted onto a doc comment of the UDP
refusal reasons. Only this reference was re-anchored.)*

The branch follows contract §8 as merged at `3cadb40`. §8 is unchanged on
`main`; #92 clarified only §3 and §4.
