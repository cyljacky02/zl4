# The software knobs, second pass: deferral above the turnaround, io_uring busy poll, RFS as a pair (2026-08-31)

The third rental (`2026-08-30-textbook-nic-tuning-on-virtio-net.md`) ended
with four questions it had raised and not answered: `defer` had only been run
at 50 µs, below the ~140 µs interrupt turnaround its own mechanism says is
the threshold; `IORING_REGISTER_NAPI` busy polling was built the same day and
never run; RFS had been measured without the RPS mask the guides' pages sit
next to, and equal-to-stock is also what "never engaged" looks like; and RPS
had only been tried over the worker cores. A fourth rental (55 minutes,
~$1.19, same two-instance shape, kernel 6.12.88, harness at `00d8ce4`)
answered all four. Raw logs and the full tables:
`data/2026-08-31-software-knobs/`.

The four answers, headline first:

1. **Deferral above the turnaround wins.** `napi_defer_hard_irqs=2` +
   `gro_flush_timeout=200000` is the first software knob measured to beat
   `stock` on per-core efficiency: **+7.1%**, disjoint ranges over four
   rotated invocations, on 78 packets per interrupt against stock's 7. At
   50 µs the same knob had measured −12.1%. What it costs at a fixed
   connection count is throughput (−8.6%) — batching is latency, and `rr`'s
   throughput is concurrency over latency.
2. **The busy poll is CPU for latency at exactly one width, and the latency
   is real but narrow.** −22.9% to −28.7% per core at 50/100/200 µs. The
   rental's only clean p99 wins are both in the 100 µs rotation: `napi`
   2,944 µs against stock's 3,930 (−25.1%) and `napidefer` 2,860 beside it,
   each outside the spreads. At 50 µs it buys nothing —
   the poll expires before the next event — and at 200 µs stock's own p99
   in that rotation came down to 2,922, leaving −3.1%.
3. **`napidefer` keeps the batching, and the batching was not the point.**
   With prefer + the defer knobs the interrupts are essentially gone (39k-70k
   per window against stock's 0.9-1.3M; 100-180 packets per interrupt), but
   per-core lands at plain `napi`'s level or a shade below: the spin replaces
   the interrupt cost it saved. It earns its CPU in one place — saturation past the
   tap-flow knee, where it posts the best throughput of the load sweep
   (285,308 req/s, +5.7% over stock, p99 parity, 94% CPU).
4. **RFS engages, and the mask beside it is inert; a wider mask is worse.**
   `rpsrfs` = `rfs` = `stock` (`rfs -> rpsrfs` −2.1%, inside spread), and the
   engagement is now proven two ways: `rps -> rpsrfs` +33.7% — the socket
   flow table overrides the map for every known flow — and NET_RX invocations
   stay at stock's count where `rps` more than doubles them. RPS over all sixteen CPUs is
   −31.4% against −24.1% for the worker-core mask the same day, despite
   pushing 39% of receive softirq onto eight otherwise idle cores.

## 1. `defer` at 200 µs — the batching lever, above threshold

The third rental's mechanism said per-core cost on this device is set by
packets per poll, and that its 50 µs deferral lost because 50 µs is less than
the ~140 µs the interrupt path already batches over: the timer only added
wakeups. The prediction was that a timeout above the turnaround should win.
It does:

| case (main1, n=4) | per-core | spread | pkts/irq (round 1) |
|---|---|---|---|
| `stock` | 47,883 | 45,338–48,912 | 7.0–7.7 |
| `defer` 2/200 µs | **51,292** | 51,072–51,564 | 78–79 |

The two ranges do not touch, and `defer`'s 1.0% spread is the tightest of its
rotation. The costs: −8.6% throughput at this fixed concurrency, and a p99 gap
(+29.8% median) that sits inside 34–48% p99 spreads and so is not readable at
this load point. Per request the packet count is 1.97 everywhere — the gain
is polls per packet, not fewer packets, the same decomposition as the queue
count result.

This does not make `defer` general advice: it is a per-device sysctl pair, the
win is an eighth of a core's throughput, and the latency price at saturation
is unmeasured here (the load sweep ran the busy-poll cases). What it settles
is the mechanism: batching is the lever on this device, and the direction of
the 50 µs result was the timeout, not the idea.

## 2 & 3. The busy poll (`napi_busy_poll`, with and without prefer)

zl4's knob registers each worker's ring for NAPI busy polling
(`io_register_napi`, microseconds, v6.12): a worker whose ring has nothing to
complete polls the NIC queues its sockets were last seen on before sleeping
on the interrupt. Three windows, each with `stock` and both variants in the
same rotation:

| window | `napi` per-core vs stock | `napi` worst p99 vs stock | proxy CPU |
|---|---|---|---|
| 50 µs (main1, n=4) | −22.9% | +19.6% (spreads 34–56%: unreadable) | 61% → 77% |
| 100 µs (n=3) | −25.8% | **2,944 vs 3,930 = −25.1%** (spreads 14.9%, 2.4%) | 62% → 86% |
| 200 µs (n=3) | −28.7% | 2,831 vs 2,922 = −3.1% | 66% → 95% |

Mechanism, from the counters: plain `napi` barely reduces interrupts
(0.70–1.05M per 15 s window against stock's 0.90–1.32M) — the poll is usually
empty-handed at 50 µs and even at 200 µs most deliveries still interrupt.
What falls is NET_RX invocations (1.03–1.51M → 0.59–0.78M), because a packet
the poll does find is processed in task context. So the knob's cost is spin
(+16, +24 and +29 points of CPU at 50, 100 and 200 µs) and its benefit is skipping the
interrupt-to-wakeup path for the fraction of packets the poll catches —
which only becomes a visible p99 win when the window is wide enough to
usually cover the gap to the next packet (~140 µs at this rate), and
saturates away once stock's own turnaround tightens.

`napidefer` (prefer + the 200 µs defer pair) is the IRQ-mitigation mode
napi.rst describes, and it does what it says: 39k–70k interrupts per window,
100–180 packets per interrupt. The hoped-for outcome — keep `defer`'s
batching win while polling away its latency — does not happen: per-core is
−32.7% against `defer`, at plain `napi`'s level or a shade below it (−6.6%
under `napi` in the same rotation, ranges apart). The spin costs
what the interrupts had cost, and then some. Its one win is the load sweep's
top row: at 16×192 connections (6,144 flows, past `MAX_TAP_FLOWS`) it turns
the spin into +5.7% throughput over stock at equal p99, by running its cores
at 94%. A box that is already saturated and latency-bound can buy a few
percent with it; nothing below that point can.

The knob stays off by default. ADR-0011's bar is a measured win for the
default configuration, and the measurement is now in: at every unsaturated
point it costs a quarter of per-core efficiency, and the p99 it buys exists
at one window width on this device.

## 4. `rpsrfs` and the wider mask

`rpsrfs` (built for this rental, PR #18) is `rfs` plus `rps_cpus` on the
worker cores. The case exists because `stock -> rfs` = 0 cannot distinguish
"RFS agrees with where packets already are" from "RFS never engaged" — the
third rental left that open, having read no softnet_stat. With the map set,
an unengaged RFS would leave `rpsrfs` at `rps`'s −24%; an engaged one
overrides the map per known flow and lands at `rfs`:

| case (main2, n=4) | per-core | NET_RX per window (round 1) |
|---|---|---|
| `stock` | 46,012 | 1.13–1.31M |
| `rps` | 34,928 | 2.74–2.80M |
| `rfs` | 47,721 | 1.22–1.23M |
| `rpsrfs` | 46,713 | 0.98–1.20M |

`rpsrfs` sits with `rfs` and `stock` on both columns: **RFS engages** (the
+33.7% `rps -> rpsrfs` gap is the flow table overriding the map), and the
mask beside the tables moves nothing (−2.1% vs `rfs`, inside spread) —
by construction, since under held-open connections only handshake packets
are unknown to the socket table (`accept()` and the first `sendmsg` record a
flow before any `recvmsg`). The third rental's "RFS = stock" can now be
quoted without the engagement hedge.

`RPS_MASK=ffff` (main3): −31.4% per core against −24.1% for the `ff` mask in
the same rental. The interesting part is *why* it is worse while recruiting
idle cores: 39% of NET_RX lands on cores 8–15 (~700 jiffies of otherwise
unused CPU per window), yet both throughput and per-core drop further, and
NET_RX invocations rise to 3.4–3.7M against `ff`'s 2.7–2.8M — more target
CPUs means fewer packets per backlog run and an IPI-and-cache-miss for
fifteen-sixteenths of packets instead of seven-eighths. Steering protocol
processing away from the consuming worker's core costs more than free CPU
elsewhere buys. The guides' "set rps_cpus to all CPUs" is, on this device,
the worst configuration measured in this family.

## What is settled, what remains

Settled: all four questions above; every number in
`data/2026-08-31-software-knobs/README.md`. The spread caveat stands —
`rps`'s cost moved from −12.5% to −24.1% between rentals, so cross-rental
gaps are not comparable; every gap quoted here is within one rotation.

Still open, unchanged: a physical NIC with real RSS and hardware moderation
(every result in this family is one virtio-net device); the busy-poll
windows under load (the sweep ran 50 µs only); `defer`'s latency price at
saturation; and `napidefer` against its clean comparator `defer`, which
exists only at the 50 µs window — the 100 and 200 µs rotations ran without
`defer`.
