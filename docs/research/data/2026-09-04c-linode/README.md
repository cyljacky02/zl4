# 2026-09-04c Linode rental: first NIC reading of the zero-copy slot counter

One paid sitting for issue #65's program committed before the instance existed:
<https://github.com/cyljacky02/zl4/issues/65#issuecomment-5545952108>.
The exact `main` build was `5295ad8575ad3a88aa0b3c161d6ce72da39458de`.
The sitting ran only the specified three-contender bulk smoke and three-round
bulk rotation; it did not run rr, `zcprobe`, another threshold, a larger
`ZC_SLOTS`, or coalescing.

Environment: Linode sg-sin-2, `g6-dedicated-16` proxy and
`g6-dedicated-32` load host, Debian 13, both hosts
6.12.88+deb13-amd64, virtio-net over VPC, W=8 workers, 12 backends and 16
generators pinned, four connections per generator. The proxy reported
`scatter-gather: on`, `init_on_alloc` unset with
`CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y`, and uid 0 with `CAP_IPC_LOCK`; the
binary hashes fetched after deployment matched the locally built artifacts.
One boot was used throughout. The rental lasted about 49 minutes, approximately
$1.05 at the rate of the preceding sitting. No instance IDs, public addresses,
or credentials are retained here; teardown restored the three-instance
keep-list and an empty VPC list.

## Files

| File | Contents |
|---|---|
| `smoke.log`, `smoke-full.log` | One 64 MiB-per-connection bulk invocation through `zl4zc16 zl4zc32 zl4zc`. All three thresholds were proved by their startup log, every `ops` scrape was complete, both histogram counts equalled their scalar counter, `zc_enomem=0`, and all generators completed without error. |
| `tw-bulk.log`, `tw-bulk-full.log` | Three rounds of `zl4 <rotation of zl4zc16 zl4zc32 zl4zc> zl4last`, each contender leading once, 1 GiB per connection. The filtered file has aggregates; the full file preserves every generator line, counter scrape, TCP delta, and CPU sample. All 15 rows are clean. |
| `proxy-tmp.tgz` | The eight generated contender configs, 17 archived proxy logs and the final live proxy log: three smoke starts plus all 15 measured starts. It also contains the fetched `ss-archive/`, empty because this bulk-only contract set `SS_SAMPLES=0`. |
| `smoke.sh`, `sit.sh`, `sit.out` | The two load-host drivers as run and the sitting timestamps. |

## Derived rows

The formulas are the ones committed on #65. Means divide histogram `_sum` by
`_count` and are prepared SQE payload, not completed relay bytes. `>256 KiB`
is `(no_slot_count - no_slot_le256k) / no_slot_count`.

| Round | Threshold | `zc_share` | Zero-copy sends | No-slot sends | Slot loss | Mean zero-copy | Mean no-slot | No-slot >256 KiB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 16 KiB | 0.430 | 381,693 | 533,732 | 0.583 | 158.9 KiB | 127.9 KiB | 0.207 |
| 2 | 16 KiB | 0.430 | 375,189 | 524,651 | 0.583 | 162.2 KiB | 130.7 KiB | 0.213 |
| 3 | 16 KiB | 0.427 | 375,201 | 527,205 | 0.584 | 161.8 KiB | 130.9 KiB | 0.214 |
| 1 | 32 KiB | 0.401 | 203,153 | 163,865 | 0.446 | 280.5 KiB | 375.4 KiB | 0.702 |
| 2 | 32 KiB | 0.403 | 203,262 | 166,856 | 0.451 | 283.3 KiB | 369.3 KiB | 0.686 |
| 3 | 32 KiB | 0.402 | 206,062 | 167,305 | 0.448 | 278.2 KiB | 364.2 KiB | 0.671 |
| 1 | 64 KiB | 0.494 | 150,277 | 105,632 | 0.413 | 477.6 KiB | 435.7 KiB | 0.848 |
| 2 | 64 KiB | 0.495 | 151,043 | 108,160 | 0.417 | 479.0 KiB | 436.0 KiB | 0.847 |
| 3 | 64 KiB | 0.503 | 151,569 | 106,105 | 0.412 | 477.9 KiB | 434.4 KiB | 0.844 |

Median slot loss was 0.583 at 16 KiB, 0.448 at 32 KiB, and 0.413 at
64 KiB. Median `zc_share` was 0.430, 0.402, and 0.495 respectively.
Per-core medians were 904, 915, and 958 MB/s per proxy core.
`zc_copied / zerocopy_sends` was 18.2-19.0%, 4.7-4.8%, and 1.6-2.0%.
Both were recorded but did not decide this mechanism rerun.

## Predictions and decision

- **N1 held.** Both lower thresholds had a lower median share than 64 KiB,
  and both were lower in all three matched rounds.
- **N2 was mixed.** Every 16 KiB and 32 KiB row had slot loss at least
  0.25. The 16 KiB median was 0.170 higher than the 64 KiB median, clearing
  the required 0.10; the 32 KiB median was only 0.035 higher, so that clause
  failed. The near-zero falsification outcome did not fire: the cap bound at
  all three thresholds.
- **N3 held in every 32 KiB row.** Mean no-slot payload was 364-375 KiB,
  at least 1.30 times the 278-283 KiB zero-copy mean, and 67.1-70.2% of
  no-slot observations exceeded 256 KiB.
- **N4 held.** Every histogram count equalled its scalar counter, plain
  `zl4` reported zero no-slot sends, and every required metric was present.
- **N5 held.** Generator errors and every named health counter were zero;
  each contender's backpressure was 0.977-0.997 times its round's opening
  `zl4`, closing/opening backpressure was 0.987-1.003, and every closing
  bracket was within 1% of opening throughput.

N1 and N3 support the slot-pressure reading: the phenomenon reproduced, the
cap bound, and the 32 KiB sends that lost a slot were larger than those that
got one. N2's required threshold contrast did not fully hold, however. The
committed decision rule has no branch for N1 and N3 holding while N2 is mixed.
No causal verdict or mechanism decision is taken from this sitting. Issue #65
remains open and its plan must be amended before another action; this sitting
makes no change to the existing 64 KiB recommendation.
