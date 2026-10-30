# 2026-10-30 Linode rental: Issue 77 NIC payoff, eight versus four notification slots

This is the one paid sitting of the precommitted
[NIC payoff contract](../../2026-10-29-zero-copy-nic-payoff-contract.md). The
user's 2026-10-30 `go` authorized it after PRs #92 and #93 were merged. That
`go` set the meter ceiling at 3 h or USD 5.

The exact `main` source was `c3881fffb5f08ee12eca715fba16e018d9e7cb70`. The
sitting ran only the contract's smoke and its 15 measured runs. No row was
rerun, replaced or appended.

Environment:
- **Hosts.** Linode sg-sin-2: a `g6-dedicated-16` proxy and a
  `g6-dedicated-32` load host, Debian 13, virtio-net over VPC.
- **Kernel.** Both hosts ran `6.12.113+deb13-amd64`. This is newer than the
  2026-09-05 sitting's `6.12.88+deb13-amd64`. The contract needs the same
  release on both hosts, not a particular one (§2).
- **NUMA.** Each host had one NUMA node. The NIC's PCI function reported
  `numa_node=-1`.
- **Proxy.** It reported `scatter-gather: on`, `init_on_alloc` unset with
  `CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y`, and uid 0 with `cap_ipc_lock=1`.
- **Load.** W=8 workers; 12 backends and 16 generators pinned; four
  connections per generator; 1 GiB per connection.

Both proxy artifacts were built with `-Dzc-slot-used-mask=true`, and only the
eight-slot one added `-Dexperimental-zc-slots=8` (`build.log`). The local and
deployed SHA-256 hashes matched. No default `zl4` binary existed on the proxy.

- four slots: `70a7034218d5f54cade5e952bc4a7a6340c3c5e614010d1fb5c516cd1ec860ab`
- eight slots: `cef952975b9122de25a0e0b475372295b2adb8b894003c0e35929f0e88fe3a77`
- generator: `41e4689d44aa5ef11b03dc9d1b46c6852e2c8759069fdd309187e942b424b777`

**One boot per host.** The preconditions recorded the boot IDs: load
`6a9a2d35-…`, proxy `8af5583f-…`. The rig read both hosts before and after
every smoke and measured run, and every read matched.

**Timing and cost.** The meter ran from `rig.sh create` at 03:18:55Z to the
last instance deletion at 04:06:46Z, about 48 minutes. The create time is
`rig.sh create`'s console output; the first API event is the VPC creation at
03:19:05Z (`teardown.log`). The measured rows ran from 03:23:56Z to
04:05:26Z.

Pro rata at $1.296/hour, that is about $1.03. Linode rounds usage up to the
nearest hour, so the billed charge is about $1.30: one hour for each of the
two instances. Both figures are inside the 3 h / USD 5 ceiling.

**Teardown.** It restored the three-instance protected keep-list and an empty
VPC list. No public address or credential is retained.

## Files

| File | Contents |
|---|---|
| `build.log` | Source revision, Zig version, the complete build options of both proxy artifacts and the generator, and the local hashes. |
| `preconditions.log` | Contract §4 step 1. Contents: build options; local and deployed hashes; `no default zl4 binary`; per host, the kernel, cores, boot ID, NUMA nodes and the NIC's `numa_node`; the expected boot IDs handed to the drivers; scatter-gather; allocation initialization; memlock and capability; the VPC and load-to-proxy SSH checks. |
| `smoke.out`, `smoke-full.log` | One bulk invocation at 64 MiB per connection, `ORDER="zl4zc zl4zcs8 zl4zc32s8"`. |
| `tw-bulk.log`, `tw-bulk-full.log` | Three rounds of `zl4 <rotation of zl4zc zl4zcs8 zl4zc32s8> zl4last`, each candidate leading once. The filtered file holds both `PAIRMATCH`es per round and the aggregates. The full file preserves every row: 240 generator lines, 15 counter scrapes with slot-use masks, 30 boot observations, TCP deltas and CPU samples. All 15 rows are clean. |
| `proxy-tmp.tgz` | Eight generated configs, 17 archived proxy logs and the final live proxy log: three smoke starts plus all 15 measured starts, in run order. Every log proves its row's compiled slot count, threshold (none for `zl4`/`zl4last`) and mask build. `ss-archive/` is empty because `SS_SAMPLES=0`. |
| `smoke.sh`, `sit.sh`, `sit.out` | The exact load-host drivers, byte-identical to the stamped copies, and the sitting timestamps. |
| `rig.sh` | The operator's rental driver; see the next section. |
| `derive.py`, `derive.out` | Added after review on 2026-10-30. `derive.py` (standard-library Python 3) re-derives every value in this README from the files above. `derive.out` is its fixed output: the input hashes, E1 with the smoke, the 18 startup proofs checked in run order and time window, the 15-row sequence (nothing rerun or appended; the input hashes pin an in-place replacement), each row's E2/E3 checks, the per-round ratios with the descriptive drift and CPU figures, the gates, the forecasts and the branch. `python derive.py --check` reproduces it byte for byte. |
| `teardown.log` | Lifecycle evidence. It records the protected-ID set hash before creation and after teardown, the fetch receipts (the proxy archive last, at 04:06:20Z) before deletion began at 04:06:45Z, and the creation and deletion events. Protected IDs are omitted. |

## The rental driver

`rig.sh` is adapted from the 2026-09-05 driver in
[`../2026-09-05-linode/rig.sh`](../2026-09-05-linode/rig.sh). The changes:
- **`build`.** It requires a clean `main` equal to `origin/main`, records the
  complete build options and stamps `SOURCE_REV` into the drivers.
- **No `zl4` symlink.** Every row names its artifact, so a default-path start
  would fail.
- **`verify`.** It adds NUMA and the NIC's `numa_node`, and writes the
  expected boot IDs that `smoke.sh` and `sit.sh` export as `BOOT_LOAD` and
  `BOOT_PROXY`.
- **`fetch`.** It also copies `build.log`.

**One change before the meter started.** It was made after `build` and
`preflight` and before `create`. A virtio device carries no `numa_node`
attribute; its parent PCI function does. So `verify` now walks up from
`/sys/class/net/eth1/device` to the first `numa_node`. This only changes what
is recorded.

The SHA-256 of the driver as used is
`9e73bdbe98f062f604eb692a3bdc2d6e739865cd9fd5942a75b59ae5ad7cd497`. The copy
here differs from it in one line: the protected instance IDs, omitted as in
`teardown.log`. The copy's own SHA-256 is
`2404c50ea1b6c0a04c16eb94a5a9e060f3b6b3cad825e7e90b6c103f7858af43`.

## Smoke (E1, not measured)

Every contender proved its slot count, threshold and mask build at startup.
- **Masks.** Each produced a complete `ops` scrape with a valid mask:
  `zl4zc 0x0f`, `zl4zcs8 0xff`, `zl4zc32s8 0xff`.
- **Health.** Both histogram identities held, `zc_enomem=0`, and all 48
  generators completed with zero errors.
- **Boot.** Every before/after boot observation matched the preconditions.

The smoke ended `SMOKE-DONE` with no `FINDING` line. Higher-slot use in the
smoke is reported here, not counted as E4 evidence.

## Per-round values

Inputs come from each round's own `RESULT` (MB/s) and `RESULTEFF` (MB/s per
core of proxy CPU) lines in `tw-bulk-full.log`, never from the `AGG`
medians. `derive.out` holds the same values, re-derived from the archived
files.

| Round | Order | `zl4` | `zl4zc` | `zl4zcs8` | `zl4zc32s8` | `zl4last` |
|---|---|---:|---:|---:|---:|---:|
| 1 | zl4 zl4zc zl4zcs8 zl4zc32s8 zl4last | 880 / 802 | 887 / 1065 | 879 / 1056 | 880 / 1079 | 892 / 901 |
| 2 | zl4 zl4zcs8 zl4zc32s8 zl4zc zl4last | 888 / 839 | 884 / 969 | 886 / 1031 | 881 / 1019 | 889 / 823 |
| 3 | zl4 zl4zc32s8 zl4zc zl4zcs8 zl4last | 882 / 819 | 892 / 1035 | 887 / 1052 | 883 / 1011 | 884 / 818 |

Each cell is `RESULT / RESULTEFF`. The ratios are contract §5's:

| Round | `e_r` | `t_r` | `e'_r` | `t'_r` | `d_r` |
|---|---:|---:|---:|---:|---:|
| 1 | 0.992 | 0.991 | 1.013 | 0.992 | 1.014 |
| 2 | 1.064 | 1.002 | 1.052 | 0.997 | 1.001 |
| 3 | 1.016 | 0.994 | 0.977 | 0.990 | 1.002 |
| **median** | **1.016** | **0.994** | **1.013** | **0.992** | **1.002** |

`slot_loss = zc_no_slot / (zerocopy_sends + zc_no_slot)` is calculated from
the unrounded scalar counters. `zc_share` keeps the three decimals that the
harness emits.

| Round | loss `zl4zc` | loss `zl4zcs8` | loss `zl4zc32s8` | share `zl4zc` | share `zl4zcs8` | share `zl4zc32s8` | mask `zl4zc` / `zl4zcs8` / `zl4zc32s8` |
|---|---:|---:|---:|---:|---:|---:|---|
| 1 | 0.357 | 0.007 | 0.059 | 0.518 | 0.777 | 0.787 | `0x0f` / `0xff` / `0xff` |
| 2 | 0.319 | 0.006 | 0.039 | 0.555 | 0.786 | 0.815 | `0x0f` / `0xff` / `0xff` |
| 3 | 0.347 | 0.006 | 0.045 | 0.535 | 0.795 | 0.800 | `0x0f` / `0xff` / `0xff` |
| **median** | **0.347** | **0.006** | **0.045** | **0.535** | **0.786** | **0.800** | |

The `zl4` and `zl4last` rows reported `0x00`, `zc_no_slot=0` and share
0.000 in every round.

Descriptive figures, which decide nothing:
- **Throughput.** It stayed between 879 and 892 MB/s in every row. The proxy
  logged 6.46-7.44 million retransmitted TCP segments per row.
- **Proxy CPU.** This is the rig's `RESULTCPU`, which counts the zl4 process
  against its eight worker cores (W=8, cores 0-7), not all 16 host cores.
  - zl4 used 10-11% of those cores in zero-copy rows and 12-14% in plain
    rows.
  - Counting softirq, those cores were 25.5-31.3% busy (`hostcpu`).
  - `RESULTEFF` divides by the process's CPU only.
- **Mean zero-copy payloads.** They were 461-463 KiB for `zl4zc`, 446-447 KiB
  for `zl4zcs8` and 331-351 KiB for `zl4zc32s8`.
- **`buf_exhausted`.** It was nonzero in three rows (5, 14 and 4). It is not
  one of the contract's E3 counters.

## Checks and gates (§6)

- **E1 held.** Every precondition in §4 step 1 held, and the smoke passed.
- **E2 held in all 15 rows.**
  - Both histogram identities held.
  - Plain rows reported zero `zc_no_slot`, and every zero-copy row engaged.
  - Every archived startup log proved its row's slot count and threshold.
  - Every required metric, including a valid in-layout mask, was present.
- **E3 held in all 15 rows.**
  - All 240 generators completed with zero errors.
  - `zc_enomem`, `zc_unreported`, `stale_gen`, `stale_free`,
    `bundle_desync`, `cq_overflow` and `sq_full` were zero.
  - Contender backpressure was 0.966-1.019x each round's opening `zl4`.
  - `d_r` was 1.014, 1.001 and 1.002.
  - All 30 before/after boot observations of both hosts matched the
    preconditions.

  Both comparisons therefore have three clean rounds. The rig's own gate
  agrees: it emitted no `FINDING` or dropped row and both `PAIRMATCH`es in
  every round.
- **E4a held.** Median `slot_loss(zl4zc)` was 0.347 (0.357, 0.319, 0.347),
  above the 0.25 floor.
- **E4b held.** `slot_loss(zl4zcs8)` was below `slot_loss(zl4zc)` in every
  round. The median difference was 0.341 (0.349, 0.314, 0.341), against the
  0.10 bar. Every `zl4zcs8` row had `0xff`: each added slot (4-7) carried at
  least one successful zero-copy submission.
- **E4c held.** `slot_loss(zl4zc32s8)` was below `slot_loss(zl4zc)` in every
  round. The median difference was 0.298 (0.298, 0.280, 0.302). Every
  `zl4zc32s8` row had `0xff`.
- **E5 failed.** Median `e_r` was 1.016, below 1.05. Round 1's `e_r` was
  0.992, not above 1.00. Median `t_r` was 0.994, which met the 0.98
  throughput condition.
- **E6 failed.** Median `e'_r` was 1.013, below 1.05. Round 3's `e'_r` was
  0.977, not above 1.00. Median `t'_r` was 0.992, which met the 0.98
  throughput condition.

## Forecasts (§7)

Forecasts never change the branch.

- **F1 held.** Median `slot_loss(zl4zcs8)` was 0.006, at or below 0.10.
- **F2 held.** The median paired share gain of `zl4zcs8` over `zl4zc` was
  0.259 (0.259, 0.231, 0.260), inside 0.20-0.35.
- **F3 failed.** Median `e_r` was 1.016, below the forecast's plausible range
  of 1.02-1.11; the forecast was about 1.06.
- **F4 failed.** Median `e'_r` was 1.013 against a forecast of about 1.10.
  No tolerance was stated, so this call is a judgement made after the
  sitting. 1.013 is below both the 1.05 gate and the lowest 2026-09-05
  ratio the forecast cites, 1.016.
- **F5 held.** `zl4zc32s8` had a median share of 0.800, within 0.05 of
  0.795, and a median slot loss of 0.045, at or below 0.10.
- **F6 held.** Median `t_r` was 0.994 and median `t'_r` was 0.992, both within
  [0.98, 1.02].

## Ordered outcome (§8)

The branches are applied in order:
- E1 held.
- Both comparisons have three clean rounds.
- E4a held.
- E5 failed, so branch 4 does not apply.
- E4b and E4c hold and E5 and E6 both fail, so **branch 5 applies: the
  payoff failed.**

Eight slots engaged at both thresholds, and pay at neither on this workload.
Their best case here was uid 0 with `CAP_IPC_LOCK`. The engagement shows in
the near-total loss relief and the direct higher-slot masks. This supports
retaining four. The resolution of the payoff-first review requires exactly
this before a retain-four decision: three clean matched rounds, both
candidates armed and both payoff gates failed.

**What the masks show.** A `0xff` mask shows that each of slots 4-7 carried
at least one successful zero-copy submission during the row (contract §5).
It does not show eight sends in flight at once, copy avoidance or
notification release. The scrape ORs the masks of every worker and both
directions. So `0xff` means each slot index was used by some worker in some
direction, not by every worker.

Branch 5 also asks whether eight bound too. It did not bind by the
contract's 0.25 floor. The pressure did not vanish, though: residual median
slot loss was 0.006 (0.6%) at 64 KiB and 0.045 (4.5%) at 32 KiB. A 16-slot
question would need its own issue, and this record gives no pressure reason
for one.

**How far the result reaches.** Branch 5 is a failed precommitted product
gate. It is not a statistical demonstration that eight slots can never gain
5% per core.
- **Spread.** The per-round ratios ranged from 0.992 to 1.064 (primary) and
  from 0.977 to 1.052 (secondary). In each comparison one round was above
  1.05 and one at or below 1.00. The medians, 1.016 and 1.013, sit below
  the gate, but the spread is wide relative to it.
- **Per-core drift.** In round 1 the per-core figure itself drifted more
  than the gate.
  - The same-binary bracket, `zl4last` against `zl4` on `RESULTEFF`, moved
    1.123 in round 1, then 0.981 and 0.999, both within 5%.
  - The `zl4zc` baseline ranged from 969 to 1065 MB/s per core across
    rounds, 1.099x.

  The contract's E3 bounds drift on throughput (`d_r`), which this load
  barely moves, so per-core drift was not gated. Branch 5 therefore means
  that the predeclared payoff was not shown. It does not show that no
  payoff exists.
- **Load.** Throughput was flat at 879-892 MB/s across all contenders, with
  6.46-7.44 million retransmitted proxy TCP segments per row. That is consistent
  with a link or provider rate cap, but link capacity was not measured. The
  zl4 process used 10-14% of its eight worker cores. The comparison is
  therefore per-core efficiency at a fixed, unsaturated load; a CPU-bound
  workload was not measured.

Under [validation contract](../../2026-09-05-zero-copy-validation-contract.md)
§9 step N, the next step is the separately reviewed product decision. The
rest of step 2 and steps 3-4 do not run for Issue 77. The parked Step 2B PRs
(#82-#87) are unchanged by this record.

This record does not establish safety, memory, lifecycle, latency, non-bulk
shapes or unprivileged memlock behaviour. It covers no other kernel, NIC
class or instance type, and not `recv_bundle on`, 16 slots or coalescing
(contract §9). The failure is not evidence that eight slots are unsafe. Per-core values are
not compared with the 2026-09-05 sitting's.

Nothing changes here: four slots, `zerocopy_min off`, `recv_bundle off` and
the README's 64 KiB guidance remain the defaults. Issue 77 remains open.
