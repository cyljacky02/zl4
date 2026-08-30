# Raw logs — the textbook configuration, and the software steering on top of it (third rental, 2026-08-30)

The measurement run behind
`docs/research/2026-08-30-textbook-nic-tuning-on-virtio-net.md` §"What the
third rental measured". The question it was bought for: the second rental
(`../2026-08-30-steering/`) found the harness's NIC tuning (`affinity`) 28.9%
worse per core than the untouched box, and the tree said "tuning is worse than
doing nothing". But `affinity` is not what the tuning guides prescribe — it
leaves sixteen queues and maps them two per worker core — so the textbook
itself had never been measured. Nor had RPS, RFS, software interrupt
coalescing, or anything under load.

Same shape of hardware as the two earlier rentals: two Linode instances on a
VPC in `sg-sin-2`, a 16-vCPU `g6-dedicated-16` proxy running zl4 at eight
workers pinned to cores 0-7 and a 32-vCPU `g6-dedicated-32` load host. Debian
13, kernel 6.12.88, virtio-net, `Combined: 16`, host CPU reported as AMD EPYC
7713 under KVM. `boot-state.log` records the proxy's NIC before anything
touched it: 1:1 XPS map, RPS/RFS/IRQ-deferral all zero, no coalescing
(`rx-usecs 0`, `rx-frames 1`), `RSS(60)=0`, `HASH_REPORT(57)=0`,
`VQ_NOTF_COAL(52)=0`, `NOTF_COAL(53)=0`.

| file | what it is |
|---|---|
| `boot-state.log` | the proxy NIC, sysctls, module parameters and CPU before any run: the state `stock` restores to |
| `q8-restore.log` | the precondition check: `q8`'s map after `ethtool -L combined 8` + 1:1 pinning; `driverdefault` restoring 16 queues with the driver's own map; the RPS/RFS/defer writes and `swreset` round-tripping |
| `smoke.log` | one 8-second pass of the six cases, `REPEATS=1`. Single samples — see the trap below; not a source of numbers |
| `main-rounds.log` | `bench/nic-rounds.sh` with `CASES="stock affinity q8 rps rfs defer"`: six fresh invocations, order rotated, two repeats per case, 15 s each, 8 generators x 48 connections x 64 B. The aggregate tables at the end are the numbers quoted everywhere |
| `main-full.log` | everything the main run printed: per-repeat detail, `packets` lines, `rx_cpu`, per-worker jiffies, environment dump |
| `sweep.log` | `bench/nic-load.sh`: `stock affinity q8 rps` at 16 generators x {24, 96, 192} connections, four fresh invocations per point, 12 s. The summary table at the end |
| `sweep-conns-N-rounds.log`, `sweep-conns-N-full.log` | the per-load `nic-rounds.sh` output and full detail behind it |

## The cases

`stock`, `affinity`, `baseline`, `steer`, `ports` are as in `../2026-08-30-steering/`
(`baseline`, `steer` and `ports` were not re-run). New, all in `bench/nic.sh`:

- **`q8`** — the textbook: `ethtool -L combined 8`, then queue *k*'s interrupt
  pair to cpu *k* and `xps_cpus` tx-*k* → cpu *k*. One queue per core that
  services it. Verified in `q8-restore.log` before the run: `Combined: 8`,
  `tx-0=0001 … tx-7=0080`. Note the driver's *own* map after `-L 8` on sixteen
  CPUs is two CPUs per queue (`tx-0=0003`); the 1:1 layout only exists because
  `tune` rewrites it.
- **`rps`** — `stock` plus `rps_cpus=00ff` (the eight worker cores) on every
  receive queue.
- **`rfs`** — `stock` plus `net.core.rps_sock_flow_entries=32768` and
  `rps_flow_cnt=2048` on each of sixteen queues; no RPS mask.
- **`defer`** — `stock` plus `napi_defer_hard_irqs=2`, `gro_flush_timeout=50000`
  (50 µs).

Every case starts from `swreset` (all software steering off) and then its own
setup, so nothing leaks from the previous case in the rotation; `stock` and the
three software cases go through `driverdefault`, which now restores the *boot*
queue count (`min(max, nproc)` = 16) rather than the current one and asserts
the map — the change that made a queue-cutting case safe to rotate with
`stock`.

## The main run

Six fresh invocations, rotated, two repeats each, requests per core-second of
proxy CPU (the metric that compares across cases with different efficiency —
see `bench/nic.sh`):

| case | median | min | max | spread | vs `stock` |
|---|---|---|---|---|---|
| `rfs` | 45,378 | 43,030 | 46,464 | 7.4% | +4.9% |
| `q8` — the textbook | **44,847** | 44,211 | 46,550 | 5.0% | **+3.7%** |
| `stock` | **43,254** | 42,609 | 46,855 | 9.1% | — |
| `defer` | 38,018 | 37,558 | 38,668 | 2.9% | −12.1% |
| `rps` | 37,862 | 36,310 | 41,647 | 12.8% | −12.5% |
| `affinity` | 30,801 | 29,808 | 31,410 | 5.1% | **−28.8%** |

- **`stock`, `q8` and `rfs` are indistinguishable.** All three gaps are inside
  `stock`'s own 9.1% spread. The textbook configuration, done as written,
  measures the same as leaving the NIC alone.
- **`stock → affinity` reproduces the second rental** (−28.9% then, −28.8%
  now) on a different day and a different host.
- **`q8 → affinity` is −31.3%** — the one clean isolation of the queue count:
  same locality, one queue per core against two. That is the whole of the
  second rental's gap.
- `rps` and `defer` each cost about an eighth.

Throughput and latency were flat across all six cases at this load point —
medians 182–190k req/s, worst-p99 medians 9.8–10.3 ms (`main-rounds.log`) —
so every difference above is CPU per request, not requests. The proxy sat at
51–61% of its cores in every case except `affinity` (76%).

**On "median".** When these logs were produced, `nic.sh`'s `median_of` and
`nic-rounds.sh`'s aggregation took the *lower* middle value for an even
count (fixed in the harness after this run). So each `RESULT` line above is
the lower of its two repeats, and each six-sample "median" is the third-lowest
of six. Recomputed as medians proper — the mean of the two middle values —
the per-core table reads `stock` 44,049, `q8` 44,874 (+1.9%), `rfs` 45,635
(+3.6%), `rps` 38,054 (−13.6%), `defer` 38,058 (−13.6%), `affinity` 30,936
(−29.8%), and `q8 → affinity` −31.1%: nothing moves by more than 1.8 points
and nothing changes sign. The tables in this file are what the logs say; the
per-repeat values are in `main-full.log`. The second rental's logs
(`../2026-08-30-steering/`) carry the same lower-middle "median"; its gaps
are affected the same way.

## The mechanism, in packets per interrupt

New in this run: `nic-proxy.sh snap` reads the interface's packet counters
and the sum of its `-input.*` interrupts at both ends of the window, and
`nic.sh` prints them as a `packets` line per repeat. Medians over the twelve
repeats of each case:

| case | rx packets/s | active queues | packets per rx interrupt | rx interrupts per 1000 packets | NET_RX entries per 1000 packets |
|---|---|---|---|---|---|
| `stock` | 391k | 8 | 6.8 | 148 | 172 |
| `q8` | 398k | 8 | 6.4 | 147 | 175 |
| `rfs` | 388k | 8 | 6.1 | 151 | 170 |
| `rps` | 362k | 8 | 6.2 | 160 | 417 |
| `defer` | 388k | 8 | 17.2 | 58 | 248 |
| `affinity` | 392k | 16 | 2.4 | 411 | 458 |

**Receive packets per request: 1.97 in every repeat of every case.** Nothing
here changed what crossed the wire; the columns differ only in how many polls
it took.

- `affinity` spreads the same ~390k packets/s over sixteen queues instead of
  eight, and takes 2.8x the interrupts for them: 2.4 packets per interrupt
  against 6.8. At ~49k packets/s per queue the interrupt-driven poll turnaround
  is ~140 µs (6.8 ÷ 49k); at ~24.5k per queue it is ~98 µs (2.4 ÷ 24.5k). A
  poll that finds fewer packets is over sooner, so the next one starts sooner
  and finds fewer still — which is why halving the per-queue rate costs more
  than 2x. (The research note fits this as *turnaround ≈ 76 µs + 9 µs per
  packet* and checks it on `q8`; that fit is inference, these counts are not.)
- `rps` leaves the device's interrupt count where `stock` has it — RPS "does
  not increase the hardware device interrupt rate" — and adds 1.4M NET_RX
  entries: one per remote backlog run, IPI'd from the interrupting core.
- `rfs` is `stock` on every column — consistent with recording the core that
  was already interrupting and taking a detour too cheap to see, and equally
  with never engaging: `/proc/net/softnet_stat`, which would tell the two
  apart, was not read.
- `defer` cut hardware interrupts by 2.6x and *raised* NET_RX entries by 1.4x:
  entries exceeded interrupts by 1.12M, against ~140k at `stock`, and that
  excess is timer-driven polls in the main (entries are not polls — note §4.8
  — but nothing else adds a million of them). Each found ~4 packets, because
  a 50 µs timer re-polls sooner than the ~140 µs the interrupt path was
  already taking. The "17 packets per interrupt" is not batching — most polls
  had no interrupt at all — and the per-core cost is the timer.

## Under load

`bench/nic-load.sh`: `stock`, `affinity`, `q8` and `rps` at sixteen generators
x {24, 96, 192} connections — 384, 1,536 and 3,072 client connections — four
fresh invocations per point, rotated, 12 s each. Medians (`sweep.log`), with
packets per receive interrupt from the per-repeat `packets` lines:

| conns | case | req/s | per core | worst p99 | proxy cpu | pkts / rx irq |
|---|---|---|---|---|---|---|
| 384 | `stock` | 196,058 | 46,007 | 10.7 ms | 53% | 6.8 |
| 384 | `q8` | 190,242 | 45,938 | 10.4 ms | 53% | 6.7 |
| 384 | `affinity` | 202,070 | 31,234 | 11.0 ms | 81% | 2.4 |
| 384 | `rps` | 167,390 | 39,470 | 13.5 ms | 52% | 6.0 |
| 1,536 | `stock` | 216,260 | **72,215** | 18.8 ms | **37%** | **34.0** |
| 1,536 | `q8` | 210,527 | **73,039** | 19.5 ms | **35%** | **38.3** |
| 1,536 | `affinity` | **261,489** | 37,951 | 18.7 ms | 83% | 4.6 |
| 1,536 | `rps` | 213,935 | 59,114 | 18.8 ms | 47% | 24.1 |
| 3,072 | `stock` | 226,565 | 46,949 | 27.4 ms | 64% | 7.3 |
| 3,072 | `q8` | 224,426 | 50,449 | **44.4 ms** | 55% | 21.1 |
| 3,072 | `affinity` | 260,635 | 36,339 | 26.9 ms | 90% | 5.2 |
| 3,072 | `rps` | 238,528 | 37,988 | 29.3 ms | 78% | 6.9 |

The 384 row is the main run's load point with a different generator layout
(16 x 24 instead of 8 x 48) and reproduces it. Every point has four samples;
min–max per point is in the `sweep-conns-N-rounds.log` tables. Generators sat
at 36–61% and backends at 47–69% of their cores throughout. The under-85%
guard — `proxy at NN% of its cores: compare per_core, not throughput` — fired
on every repeat of every case at every load, as it should at these points;
it is the line that says the req/s column is a latency measurement. No repeat
was dropped; one uneven-worker warning fired, at 3,072.

**Two limits appear, both per queue, neither in the guest's CPU.**

1. **At 1,536 connections every eight-queue configuration plateaus.** `stock`,
   `q8` and `rps` deliver 211–216k req/s with the proxy at 35–47% of its cores
   — *less* busy than at 384 — while the sixteen-queue `affinity` goes on to
   261k at 83%. At the plateau each of the eight queues is handed ~53k
   packets/s each way in batches of 34–38 per interrupt, ~1.6k interrupts/s
   per queue, and the guest spends the rest of the time waiting: per-core
   efficiency is at its best (72–73k) precisely because the device is doing
   the batching. Whatever serves a queue on the other side of the device
   delivers about that much and no more; the reference backend runs one
   `vhost` thread per queue pair (research note §2.2, first note), which is
   the parsimonious reading, but the guest cannot see the host and this is
   inference. The consequence is not: **the number of queues the workers
   transmit on is a throughput ceiling on this host** — roughly 27k req/s of
   this workload per queue — and past it, more queues buy throughput at about
   twice the guest CPU per request (`affinity` 38k per core against 72k).
2. **At 3,072 connections the mirror degrades.** The proxy then carries 6,144
   flows through its tap — a client and an upstream flow per connection —
   which is past the Linux `tun` driver's `MAX_TAP_FLOWS` of 4,096 (first
   research note §2.4): flows beyond it are never recorded, and the device
   falls back to a hash over all sixteen queues for them. The symptom is in
   `rx_cpu`: at `stock`, cores 8–15 — which the proxy never transmits from —
   each take ~85k `NET_RX` entries against ~17k on the worker cores, about a
   packet per entry, and `other_cores` jumps from ~12 to 216–311 jiffies.
   `stock`'s batching collapses (34 → 7.3 packets per interrupt) and its
   efficiency with it (72k → 47k); its throughput *rises* a little (227k),
   consistent with the spilled flows engaging eight more host-side queues.
   `q8`, with only eight queues to spill onto, keeps its efficiency (50k) and
   its `other_cores` (12) but takes the worst latency of the run (p99 44 ms).
   `affinity` is immune — all sixteen queues already sit on worker cores — and
   posts its evenest worker spread (1.7%). `rps` spills like `stock` and then
   re-steers the spill by hash. The first rental's "knee" (223k at 2,048
   connections against 187k at 4,096, `../2026-08-30-nic/`) sits exactly where
   this predicts. Host mechanism inferred; symptoms measured.

**What the sweep does to the main run's verdict.** Per core, `stock` and `q8`
lead at every load, by 1.5x at 384 connections and 1.9x at 1,536. But
throughput at a fixed concurrency is a latency measurement, and here the
latency floor is the device's per-queue delivery, not the guest: a proxy that
needs more than ~200k req/s of this workload on this host needs more than
eight queues in play, and pays for them in batching. "Leave the NIC alone" is
the efficient configuration up to the queue ceiling and up to ~2,000 client
connections; it is not the fastest one past either.

## Reading these without being misled

- **`smoke.log` is not data.** Its one 8-second sample per case put `rps` and
  `rfs` at a p99 of 6 ms against `stock`'s 14 ms, and `stock` at 39,857 per
  core. Six rotated invocations put all six cases at 9.8–10.3 ms and `stock`
  at 43,254. `stock` ran second in the smoke, straight after `q8`; the first
  case of the main run — `stock` — then posted the best sample of the whole
  run (47,793 per core, 5.9 ms). Position matters, single samples mislead in
  both directions, and the rotation is what removes it. The file is kept
  because it is what a single run looks like.
- **`effective_affinity_list` lags `smp_affinity_list`.** `q8-restore.log`
  shows `want=1 eff=14` for `virtio2-input.1` after pinning, and the same
  after `driverdefault`. On x86 an MSI-X affinity change is applied at the
  vector's next interrupt, and eth1 had carried no traffic yet. The run's
  `rx_cpu` lines — 100% of receive softirq on the worker cores in every case
  but `rps`/`rfs`, which move some by design — are the check that the pins
  took once packets flowed. Read `eff` only under load.
- **Shares, never counts**, as before: every configuration changes the CPU
  budget, and only per-core and per-packet figures compare across cases.
- **`defer`'s interrupt column is not a batching column.** See above.
- **`rps`'s `rx_cpu` is even (1.18x max/min over the worker cores against
  1.5x for `stock`) because it is hashed there**, not because it improved
  anything: the evenness is the softirq entries of the backlog runs, spread by
  flow hash, and it comes with the −12.5%.
- **`stock`'s spread (9.1%) is wider than the second rental's (5.8%)**, and
  its median lower (43,254 against 47,084). Different host, different day; the
  gaps to `affinity` agree to 0.1 points. Compare within a run.
