# Raw logs — the software knobs, second pass (fourth rental, 2026-08-31)

The measurement run behind
`docs/research/2026-08-31-software-knobs-on-virtio-net.md`. The four questions
it was bought for are the third rental's leftovers: does software interrupt
deferral win once its timeout clears the ~140 µs interrupt turnaround; what
does `IORING_REGISTER_NAPI` busy polling (built 2026-08-30, never run) cost
and buy, at three poll windows and under load; does RFS behave differently
with an RPS mask beside its flow tables (`rpsrfs`, built for this rental);
and is RPS over all sixteen CPUs worse than RPS over the worker cores.

Same shape of hardware as the three earlier rentals: two Linode instances on
a VPC in `sg-sin-2`, a 16-vCPU `g6-dedicated-16` proxy running zl4 at eight
workers pinned to cores 0-7 and a 32-vCPU `g6-dedicated-32` load host. Debian
13, kernel 6.12.88+deb13-amd64, virtio-net, `Combined: 16`, AMD EPYC 7713
under KVM. `boot-state.log` records the proxy before any run: driver 1:1 XPS
map, RPS/RFS/IRQ-deferral all zero, `CONFIG_NET_RX_BUSY_POLL=y`,
`CONFIG_RPS=y`. Harness and zl4 at `00d8ce4`. 55 minutes, about $1.19.

| file | what it is |
|---|---|
| `boot-state.log` | the proxy NIC, sysctls, module parameters, CPU and kernel config before any run: the state `stock` restores to |
| `smoke.log` | one 8-second pass of `stock rpsrfs rfs rps napi defer napidefer stock`, `REPEATS=1`: the proof that every case applies its knobs (each confirmation line and zl4's registration line are in it) and that the closing `stock` matches the opening one. Single samples — not a source of numbers |
| `all.log` | start/end stamps of the five chained rotations |
| `main1-rounds.log`, `main1-full.log` | `CASES="stock defer napi napidefer"`, `DEFER_USECS=200`, `NAPI_USECS=50`: four fresh invocations, order rotated, two repeats per case, 15 s, 8 generators x 48 connections x 64 B. The aggregate tables at the end of the rounds log are the quoted numbers |
| `main2-rounds.log`, `main2-full.log` | `CASES="stock rps rfs rpsrfs"`, same discipline |
| `main3-rounds.log`, `main3-full.log` | `RPS_MASK=ffff CASES="stock rps"`, same discipline |
| `napi100-rounds.log`, `napi100-full.log` | `CASES="stock napi napidefer"`, `NAPI_USECS=100`, `DEFER_USECS=200`: three fresh invocations, two repeats |
| `napi200-rounds.log`, `napi200-full.log` | the same at `NAPI_USECS=200` |
| `sweep.log`, `sweep-load/` | `bench/nic-load.sh`: `stock napi napidefer` at 16 generators x {24, 96, 192} connections, three fresh invocations per point, 12 s, `NAPI_USECS=50`, `DEFER_USECS=200` |

## The cases

All in `bench/nic.sh` as of `00d8ce4`. `stock`, `rps`, `rfs`, `defer`,
`napi`, `napidefer` are as in `../2026-08-30-textbook/`, except that `defer`
(and `napidefer`'s NIC half) ran at 200 µs here rather than 50. New:

- **`rpsrfs`** — `rfs` plus the `rps` mask: `rps_cpus=00ff` on every receive
  queue AND `rps_sock_flow_entries=32768` / `rps_flow_cnt=2048`. Both
  confirmation lines are in every run's log.

## The headline rows

Per-core efficiency (req/s per core of proxy CPU), medians over the fresh
invocations, at 8 generators x 48 connections:

| rotation | case | median | min | max | the gap that matters |
|---|---|---|---|---|---|
| main1 | `stock` | 47,883 | 45,338 | 48,912 | — |
| main1 | `defer` (200 µs) | **51,292** | 51,072 | 51,564 | `stock -> defer` **+7.1%**, ranges disjoint |
| main1 | `napi` (50 µs) | 36,929 | 36,378 | 38,278 | `stock -> napi` −22.9% |
| main1 | `napidefer` | 34,498 | 33,684 | 34,677 | `defer -> napidefer` −32.7% |
| main2 | `stock` | 46,012 | 45,014 | 46,918 | — |
| main2 | `rps` | 34,928 | 33,896 | 35,052 | `stock -> rps` −24.1% |
| main2 | `rfs` | 47,721 | 47,000 | 48,822 | `stock -> rfs` +3.7% (the ranges part by 82 req/s; the third rental read it = stock) |
| main2 | `rpsrfs` | 46,713 | 45,406 | 48,498 | `rfs -> rpsrfs` **−2.1%** (inside spread); `rps -> rpsrfs` **+33.7%** |
| main3 | `stock` | 46,437 | 46,160 | 47,344 | — |
| main3 | `rps` (mask `ffff`) | 31,870 | 31,311 | 32,536 | `stock -> rps` **−31.4%** |

The busy-poll window sweep (`napi100`/`napi200`, three invocations each) and
the load sweep are read in the research note; the two rows worth naming here:
at `NAPI_USECS=100` the poll's worst p99 is **2,944 µs against stock's 3,930**
(−25.1%, spreads 14.9% and 2.4%), with `napidefer`'s 2,860 beside it equally
clean — the 100 µs rotation holds the rental's only clean latency wins —
and in the load sweep at 192 connections per generator `napidefer` posts the
best throughput of the run, **285,308 req/s against stock's 269,817** (+5.7%),
by spending 94% of its cores against stock's 77%.

## Reading them

- **`defer` at 200 µs is the first software knob measured to beat `stock`
  per core.** +7.1% with disjoint ranges, on 78-79 packets per interrupt
  against stock's 7 (main1-full, round 1). At 50 µs the same knob measured
  −12.1% (third rental): below the turnaround it only adds timers, above it
  it replaces interrupts. The price at fixed concurrency is throughput
  (−8.6%): `rr` holds connections open, so batching's latency becomes fewer
  requests. Its p99 gap here (+29.8%) sits inside 34-48% spreads — read the
  load sweep, not this point, for latency.
- **The busy poll costs 23-29% per core at every window tried** and buys p99
  only when the window nears the ~140 µs turnaround: nothing at 50 µs, −25.1%
  at 100 µs, and at 200 µs stock's own p99 came down (2,922) leaving −3.1%.
  Plain `napi` barely reduces interrupts (0.70-1.05M per window against
  stock's 0.90-1.32M) — what moves is NET_RX (0.59-0.78M against 1.03-1.51M),
  because the poll consumes packets in task context.
- **`napidefer` keeps the batching and it does not help.** 100-180 packets
  per interrupt — the interrupts are gone — but per-core lands at `napi`'s
  level or a shade below (−32.7% against `defer`, −6.6% under `napi`): the
  spin replaces the interrupt cost it saved. Where it earns its CPU is saturation: past the tap-flow knee
  (192 x 16 = 3,072 connections) it converts the spin into +5.7% throughput
  at p99 parity.
- **`rpsrfs` = `rfs` = `stock`, and it proves RFS engages.** The mask beside
  the flow tables moves nothing (−2.1%, inside spread — as predicted: under
  held-open connections only handshake packets are unknown to the socket
  table). The engagement proof the third rental lacked: `rps -> rpsrfs` is
  +33.7% (the flow tables override the map), and NET_RX invocations stay at
  stock's ~1.0-1.2M where `rps` inflates them to 2.7-2.8M.
- **RPS over every CPU is worse than RPS over the worker cores** (−31.4%
  against −24.1% the same day), *despite* recruiting eight idle cores: 39% of
  NET_RX runs on cores 8-15 (`on_worker_cores=61%`, `other_cores` ~700
  jiffies against stock's ~15) and NET_RX invocations near-triple stock's
  (3.4-3.7M against 1.22-1.24M).
  Moving protocol processing away from the consuming worker's core costs
  more than the recruited CPU is worth.

## Traps

- The `rps` cost is spread-sensitive across days: −12.5% (third rental),
  −24.1% (main2), −31.4% at `ffff` (main3). Gaps between rentals are not
  comparable; gaps within a rotation are.
- Worst-p99-of-16-generators is a noisy statistic at this load (spreads up to
  56% across four invocations). Only the 100 µs rotation's latency gaps clear
  their spreads; no other p99 gap in the main rotations does.
- The rounds logs' filtered view lags in 4 KB blocks behind the FULL logs
  (grep buffers inside the tee pipeline); the FULL logs are the live record.
