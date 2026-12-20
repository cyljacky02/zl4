# #184: receive capacity versus retained UDP payloads (record)

Contract: [`../../2026-12-20-issue184-retention-contract.md`](../../2026-12-20-issue184-retention-contract.md),
committed at `2375944` before any measurement. Base: integration `3b53574`
(unchanged at the end of this work). **No product source changed**:
`src/udp.zig` in every product build hashes `cd947702…0c33`, the same as
`3b53574`. Process / Wire lane: `test/wire/udp_retention{.py,.sh,_lane.sh,_summary.py}`.

## Result

The simplest arm that qualifies is **`D`: #182 direct retention**. An
enforced cell with `overload shed` and `max_buffers` set so that the busy
cell leaves headroom in the arena (lab: 112 of 128). It needs no new code.
`Dd` (the same plus `max_bytes` sized to the deadline) also qualifies.
Bounded detachment (`X`, a test-only patch) also qualifies, but under the
contract's selection rule a configuration-only arm wins, so **no copy
strategy ships**. The baseline and "tune the socket alone" both fail the
protected deadline.

| Arm | z149-next 6.18.68, lane1 + lane2 (8 rows) | z156-floor 6.12.115, lane3 (4 rows) | Why |
| --- | --- | --- | --- |
| `B` baseline (counterexample) | 0/8 | 0/4 | quiet UDP probe 390–464 ms (burst), 824–855 ms (stream); stream useful bytes below the floor |
| `T0` larger sndbuf only (negative control) | 0/8 | 0/4 | quiet UDP 1074–1447 ms; once one TCP probe took 274 ms |
| `D` direct, `max_buffers 112` | **8/8** | **4/4** | protected ≤ 3.5 ms; 0 unexplained |
| `Dd` `D` + `max_bytes 96000` | **8/8** | **4/4** | 0 late in burst, fewer late in stream; less useful work in burst |
| `T` sndbuf 131072 eff. + `max_buffers 48` | 4/8 | 4/4 | next: last-second stream useful bytes 49–73 K < 76.8 K (deep kernel queue makes datagrams late); floor 80–82 K, just above the floor |
| `Td` deadline-sized tuned | 4/8 | 2/4 | burst useful bytes 65–67 K < 76.8 K (too small, predeclared) |
| `X` detach 256 KiB store + 48 | 8/8 | 4/4 | qualifies, but most late (122–132 burst, 247–252 stream) and the highest CPU among passing arms |
| `Xm` mutant: reuse a submitted copy | caught 4/4 (lane2) | caught 4/4 | corrupt payloads, unexplained absence of 300–421, the byte gauge underflows |

Busy outcomes, per row, as useful (by 1 s) / late / budget-shed. Every row
reconciles: offered = useful + late + absent, and absent = proxy-counted
sheds (`zl4_udp_rejected{direction="down"}`). Unexplained is 0 in every
non-mutant row.

| Arm | burst (360 offered, 30 oversized) | stream (600 offered, 50 oversized) |
| --- | --- | --- |
| `B` | 151–158 / 172–179 / 0 | 279–290 / 260–271 / 0 |
| `D` | 139–146 / 0–7 / 184 | 253–300 / 99–106 / 151–191 |
| `Dd` | 109 / 0 / 221 | 336–350 / 66–79 / 122–145 |
| `T` | 141–142 / 0 / 188–189 | 289–321 / 86–111 / 142–158 |
| `X` | 125–133 / 122–132 / 72–75 | 223–257 / 247–252 / 46–75 |

All rows: integrity clean (no corrupt, prefix, wrong VIP, wrong recipient
or duplicate; 4096 B arrived whole; every 4097 B absent and counted
oversized), qdisc drops 0, held, pending and kernel `t` back to 0, and
recovery 12/12 without a restart. The only exceptions are the `Xm` mutant
rows, which fail integrity by design.

Interpretation, bounded by this lab: larger queues, in the kernel (`T`,
`T0`) or in a copy store (`X`), turn shed datagrams into late ones. They do
not add useful work at the declared link rate. Protection comes from the
cap that leaves receive headroom, not from where the bytes wait. Sizing
retention to the deadline (`Dd`) trades burst throughput for fewer late
datagrams. That is an operator choice, not a product default.

## Deviations from the contract (recorded, not hidden)

1. **`Udp SndbufErrors` is not a loss count.** The kernel counts each
   EAGAIN on a full send queue. io_uring retries it on POLLOUT (smoke `D`:
   2364 against 360 offered, qdisc drops 0). The count is recorded per row
   but excluded from "explained absence" (`3d0dd58`). After that change
   every row reconciled exactly.
2. **Stopping with an open idle TCP relay** failed `WorkerUnsettled` in
   early smoke rows (`smoke/rows2.jsonl`, `rows3.jsonl`: `D`/`T`/`Td`/`X`
   burst and `B` stream). The log reports "operations still in flight
   3130 ms past drain_timeout (connections 1 … cancels … 2, ticks 1)". That
   is #191's shutdown matrix, not retention. Since `14ddf33` the driver
   closes the probe connection both ways before SIGTERM and still requires
   exit 0. Every lane row exited 0. **Not fixed here.**
3. **CPU resolution.** Rule 8 used `utime+stime` at first, in 10 ms ticks,
   which is too coarse for a row. Since `ed6e3e2` it uses the sum of all
   threads' `schedstat` run time. `X` costs ~1.1–1.4x the lowest passing
   arm's median and never exceeds 2x. The numbers are noisy and include
   harness scheduling.
4. Mutant rows are also `INVALID` (their store never fills, so no budget
   shed). The summary scores them only on the integrity failure they must
   show.

## Memory (matched cost)

The cap is 512 KiB +5%: userspace arena + store + the busy listeners'
kernel `tb` (from `ss -m`). Measured totals: `D`/`Dd`/`X` 533504,
`T`/`T0` 524288, `Td` 360448. `B` uses 688128 and is over the cap, which
favours the baseline. Kernel receive queues stayed at `rb` 212992
everywhere. On z149-next `wmem_max` is 4194304, on z156-floor 212992;
neither limited a request here.

## Replay

Each session holds one `flock -x -w 1200 /tmp/zl4-167-timing.lock` with a
2200 s watchdog. Rows use `ZL4_TIMING_LOCK=none`, with no nesting. Zig 0.17.0
`-j1 --release`. Each row runs in a fresh netns pair, with the proxy as uid
501 through `setpriv --no-new-privs`.

```sh
git archive --format tar.gz -o zl4-184-REV.tar.gz REV src build.zig build.zig.zon test bench zl4.conf.example
# guest, in a new persistent scratch dir:
WANT_KERNEL=$(…recorded…) WANT_BOOT=$(…recorded…) \
  flock -x -w 1200 /tmp/zl4-167-timing.lock timeout 2200 bash lane.sh "$S" REV laneN "$ZIG" 2
python3 test/wire/udp_retention_summary.py docs/research/data/2026-12-20-issue184/*/lane*/rows.jsonl
```

| Dir | Guest / boot | Source | Product SHA-256 |
| --- | --- | --- | --- |
| `z149-next/smoke` | ee87f85e… | beb0ca8 → e9761a5 (driver only) | `85582dad…3086` |
| `z149-next/lane1-14ddf33` | ee87f85e-cbb3-4693-b763-9cfcd5366afc | 14ddf33 | `eecb2cfd…9389` |
| `z149-next/lane2-ed6e3e2` | ee87f85e-cbb3-4693-b763-9cfcd5366afc | ed6e3e2 | `3c2ad4ef…921b` |
| `z156-floor/lane3-62f2ca5` | 7d8c4f7b-e26b-4c53-a16b-7c985cfe129b | 62f2ca5 | `273eec88…e81e` |

Full digests (product, detach and mutant builds, tarball and driver) are
in each `identity.txt`. The binary digests differ between commits only by
`-Dcommit`; the product `src/udp.zig` is identical.

Guest scratch (kept): z149-next `~/z167-lab/184-1797782080-38489`,
z156-floor `~/z167-lab/184-1797783119-40655`.

## Not claimed

Two arm64 VMs, loopback plus one veth with TBF, one worker. This is not
release qualification, a latency or fairness guarantee, or a recommended
default. Sizes, rates and deadlines are lab geometry. `X` is a diagnostic
patch only (`test/wire/udp_retention_detach.patch`). No NIC, Issue 77,
zero-copy, ADR, CI, remote writes or spend.
