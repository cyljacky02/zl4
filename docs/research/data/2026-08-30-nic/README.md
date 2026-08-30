# Raw logs — real-NIC run, 2026-08-30

The measurement run behind ADR-0016's final section and ADR-0002's third open
question. Kept because two documents quote numbers from it, and because
re-reading it afterwards produced a finding the run itself did not report.

Two Linode instances on a VPC in `sg-sin-2`: a 16-vCPU `g6-dedicated-16` proxy
running zl4 at eight workers masked to cores 0-7, and a 32-vCPU
`g6-dedicated-32` load host running twelve echo backends and sixteen
generators. Debian 13, kernel 6.12, virtio-net, `Combined: 16`. Produced by
`bench/nic-rounds.sh`; four fresh invocations, case order rotated, two repeats
per case.

| file | what it is |
|---|---|
| `rounds.log` | the summary the harness prints — `RESULT`/`RESULTEFF` rows per case per round, plus the methodology notes |
| `nic-rounds-full.log` | everything: per-repeat detail, `rx_cpu` softirq counts, per-worker jiffies, and the pre-run environment dump (`ethtool -l/-x/-k`, `/proc/interrupts`, RPS, irqbalance) |

## What cites this

- `docs/adr/0016-defer-reuseport-cbpf-steering.md` — the four-case table
  (28,054 / 37,204 / 39,240 / 37,384 requests per core-second) and the
  single-queue steering verification.
- `docs/adr/0002-shared-nothing-workers.md` — the NIC scaling table.
- `docs/research/2026-08-30-virtio-net-receive-steering-without-rss.md` — the
  32 `rx_cpu` samples, the worker-spread comparison, and the environment dump's
  `ethtool -x` output.

## Reading them without being misled

Three things in here look like results and are not:

- **`RESULT` vs `RESULTEFF`.** `grep '^RESULT'` matches both. `RESULT` is
  throughput; `RESULTEFF` is requests per core-second, which is the metric the
  ADR uses. Anchor the pattern.
- **The `!!` lines are warnings, not rejections.** "proxy not saturated" and
  "uneven worker load" are properties of a tuned configuration, not defects.
  Runs were dropped only for errors and failed snapshots.
- **`rx_cpu` reading zero above core 7** is the harness's own IRQ pinning — all
  sixteen queues were pinned onto the eight worker cores, two per core — not
  evidence that queues 8-15 are idle. The `--- irqs ---` dump shows all sixteen
  carrying traffic.

Throughput at a fixed connection count is not comparable across these
configurations at all; `rounds.log` explains why at the end.

## Known defect in the runs themselves

XPS was indexed by glob order, so `tx-*` sorted `tx-0 tx-1 tx-10 … tx-2` and
eight of sixteen transmit queues pointed at the wrong CPU **in these measured
runs**. Found by review after the hardware was released and fixed in the
harness, so it cannot be re-measured without another rental. It makes
`baseline -> affinity` (+32.6%) a lower bound; it does not affect
`affinity -> steer`, where both sides carried the identical mapping.

*(Falsified 2026-08-30, second rental: with the defect fixed the same gap
measured +20.2%, so +32.6% was an upper bound, and `baseline` itself runs with
XPS off, a state no machine is in — against `stock` the same pinning is
−28.9%. Third rental, same day: that pinning is two queues per core, and the
textbook's one queue per core measures the same as `stock`. See
`../2026-08-30-steering/` and `../2026-08-30-textbook/`.)*
