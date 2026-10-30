# 2026-09-05 Linode rental: four versus eight zero-copy notification slots

One paid sitting for issue #65's amended mechanism program, committed before
this rental:
<https://github.com/cyljacky02/zl4/issues/65#issuecomment-5547175225>.
The exact `main` source was
`593000f8401e5f3b81c713359f3f59eaece91644`. The sitting ran only the
specified three-contender bulk smoke and three-round bulk rotation. It did not
run 16 KiB, rr, `zcprobe`, coalescing, another threshold, or a 16-slot build.

Environment: Linode sg-sin-2, `g6-dedicated-16` proxy and
`g6-dedicated-32` load host, Debian 13, both hosts
6.12.88+deb13-amd64, virtio-net over VPC, W=8 workers, 12 backends and 16
generators pinned, four connections per generator, 1 GiB per connection. The
proxy reported `scatter-gather: on`, `init_on_alloc` unset with
`CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y`, and uid 0 with `CAP_IPC_LOCK`. The local
and deployed SHA-256 hashes matched:

- four slots: `e3205c0dfaa3919dd91aac50710bbdf7c8d96a4887e7cd5d964c796ff9116810`
- eight slots: `cd1d42f425fc5e92a52426136f3304b5443b8b44bf8a0f896e338b10ba59a3c6`
- generator: `e6d8de2c03e25416262dca7e5b14162e85c6baab7142e1095444512e256c6611`

One boot was used throughout. The rental ran from instance creation at
03:52:26Z to deletion at 04:41:24Z, about 49 minutes and approximately $1.06
at $1.296/hour. Teardown restored the three-instance protected keep-list and
an empty VPC list. The deleted ephemeral resource IDs are retained only in
`teardown.log` as audit evidence; no public address or credential is retained.

## Files

| File | Contents |
|---|---|
| `preconditions.log` | Exact source, local/deployed artifact hashes, kernels, core counts, boot IDs, scatter-gather, allocation initialization, memlock/capability, and VPC checks. |
| `smoke.out`, `smoke-full.log` | One 64 MiB-per-connection bulk invocation through 64 KiB/four slots, 32 KiB/four slots, and 32 KiB/eight slots. Every contender proved its threshold and compiled slot count, produced a complete `ops` scrape, satisfied both histogram identities, kept `zc_enomem=0`, and completed all generators. |
| `tw-bulk.log`, `tw-bulk-full.log` | Three rounds of `zl4 <rotation of zl4zc zl4zc32 zl4zc32s8> zl4last`, each contender leading once, 1 GiB per connection. The filtered file has aggregates; the full file preserves all 240 generator lines, 15 counter scrapes, TCP deltas, and CPU samples. All 15 rows are clean. |
| `proxy-tmp.tgz` | Eight generated configs, 17 archived proxy logs and the final live proxy log: three smoke starts plus all 15 measured starts. The logs prove the four/eight-slot and 32/64 KiB startup lines. The fetched `ss-archive/` is empty because this bulk-only contract set `SS_SAMPLES=0`. |
| `smoke.sh`, `sit.sh`, `sit.out` | The exact load-host drivers and sitting timestamps. |
| `rig.sh` | The operator's rental driver: preflight, create, deploy, verify, launch, fetch and teardown. Retained 2026-10-30 (issue #89) from the staging directory where `smoke.sh` and `sit.sh`, byte-identical to the copies above, also lived. File time 2026-09-05T03:51Z, before instance creation. SHA-256 as found `9b0031c337eee244a2bbafa3f0d461f1d7f1d466392a3e2d6502b59651d52da5`; one line differs here, the protected instance IDs, omitted as in `teardown.log`. |
| `teardown.log` | Lifecycle evidence: the exact protected instance-ID set hashed before creation and after teardown, archive receipt at 04:40:29Z before deletion began at 04:41:22Z, both ephemeral instances and VPC deleted, and no VPC retained. Protected IDs are omitted. |

## Binary identity of the four-slot zero-copy rows

*Annotated 2026-10-30, issue #89.* `bench/threeway.sh` at `593000f` started
`zl4zc` and `zl4zc32` without an explicit binary, so they ran `nic-proxy.sh`'s
default `/root/zl4-bench/zl4`. `preconditions.log` hashes only `zl4-s4`,
`zl4-s8` and `bench`. The retained driver's deploy step (`rig.sh:72`) runs
`ln -sf zl4-s4 zl4`, so by procedure that path named the hashed four-slot
artifact. The record holds the procedure, not a per-run observation of the
path. The archived startup logs prove each row's slot count and threshold,
not its build. The rows, gates and conclusions below are unchanged. Since
PR #90 every row names its artifact explicitly.

## Derived rows

The committed definitions are:

- `slot_loss = zc_no_slot / (zerocopy_sends + zc_no_slot)`
- `delta_loss = slot_loss(zc32-s4) - slot_loss(zc32-s8)`
- `delta_share = zc_share(zc32-s8) - zc_share(zc32-s4)`

`zc_share` is preserved to the three decimals emitted by the harness. The
slot-loss values below are calculated from the unrounded scalar counters.

| Round | 64 KiB / 4 share | 32 KiB / 4 share | 32 KiB / 8 share | 32 KiB / 4 loss | 32 KiB / 8 loss | `delta_loss` | `delta_share` |
|---|---:|---:|---:|---:|---:|---:|---:|
| 1 | 0.494 | 0.403 | 0.795 | 0.453 | 0.048 | 0.405 | 0.392 |
| 2 | 0.498 | 0.398 | 0.793 | 0.445 | 0.046 | 0.399 | 0.395 |
| 3 | 0.490 | 0.402 | 0.806 | 0.452 | 0.041 | 0.411 | 0.404 |
| **median** | **0.494** | **0.402** | **0.795** | **0.452** | **0.046** | **0.405** | **0.395** |

The descriptive, non-decision figures point the same way. Median per-core
efficiency was 947 MB/s for 64 KiB/four slots, 963 MB/s for 32 KiB/four
slots, and 1,046 MB/s for 32 KiB/eight slots. Eight slots was +8.6% per core
against four at 32 KiB, while measured throughput was within 0.5%. Mean
zero-copy payloads were 475-479 KiB, 269-285 KiB, and 328-330 KiB
respectively. Mean no-slot payloads were 434-436 KiB, 342-374 KiB, and 59-63
KiB. The connection object is 152 bytes with four slots and 184 bytes with
eight: +2 MiB at the default 65,536-connection capacity and +32 MiB at one
million connections.

## Predictions and ordered outcome

- **I1 held.** The 32 KiB/four-slot share median was 0.402 against 0.494 at
  64 KiB/four slots, and it was lower in all three matched rounds.
- **I2 held.** Median `delta_loss` was 0.405, above the required 0.10, and
  eight-slot loss was lower in every round. The intervention reduced median
  slot loss from 0.452 to 0.046.
- **I3 held.** Median `delta_share` was 0.395, above the required 0.05, and
  eight-slot share was higher in every round. The intervention raised median
  share from 0.402 to 0.795.
- **I4 held.** Every measured row had complete required metrics and matching
  histogram/scalar counts; plain `zl4` had zero no-slot observations; every
  archived contender startup proved its threshold and compiled slot count.
- **I5 held.** All 240 generators completed with zero errors. `zc_enomem`,
  `zc_unreported`, `stale_*`, `bundle_desync`, `cq_overflow`, and `sq_full`
  stayed zero. Contender backpressure was 0.965-1.019x each round's opening
  `zl4`; closing/opening throughput was 0.994, 1.002, and 0.999.

Branch 4 of the precommitted ordered rule applies: I1, I2, and I3 hold, with
I4 and I5 clean. **The four-slot cap materially contributes to the 32 KiB
zero-copy share loss.** This is a causal mechanism result only. It does not
make eight slots a supported production recommendation, change the four-slot
default, authorize coalescing, or change the README's 64 KiB recommendation.
A separate product decision must compare eight slots, coalescing to reduce
slot turnover, and retaining four slots with the 64 KiB recommendation,
including memory, unprivileged memlock, slow-reader isolation, teardown, and
latency.
