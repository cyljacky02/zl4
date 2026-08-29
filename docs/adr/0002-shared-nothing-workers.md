# Shared-nothing workers in a `SO_REUSEPORT` group

One worker per core, each with its own ring, buffer pool, connection table, timing wheels and listening socket, rather than shared listeners with locks. The kernel hashes incoming connections across the reuseport group, so there is no shared accept queue and no thundering herd; for UDP it hashes the 4-tuple, which pins each flow to one worker for its lifetime — that is what makes a lock-free, worker-private session table correct rather than merely convenient.

Only a handful of backend counters (`upstream.ServerState`, 64-byte aligned) are shared between workers.

**Status: verified 2026-08-29.** The premise held. Throughput scales 1.92x at two workers and 3.67x at four, with the proxy CPU-saturated in every case. Details below.

**Revalidated 2026-08-28.** The design is confirmed in code: `Worker` owns its `ring`, `br`, `conns`, `sessions`, `sendctx`, both wheels, the UDP bucket table and its own `Listener` array (`src/worker.zig:128-160`), each listener binding with `reuseport = true` (`src/worker.zig:218`, `src/sys.zig:596-607`).

**First multi-worker data, 2026-08-29 — and it does not settle the question.** The workflow ran for the first time on `ubuntu-24.04`, kernel 6.17, Zig 0.16.0:

| | workers=1 | workers=2 |
|---|---|---|
| rr 50 × 64 B | 58,005 req/s · p50 862µs · p99 1325µs | 58,591 req/s · p50 860µs · p99 1473µs |
| churn | 11,867 conn/s | 11,268 conn/s |
| bulk (median of 3) | 2267 MB/s | 2008 MB/s |
| utime / stime | 17 / 833 jiffies | 20 / 876 jiffies |

Doubling the workers bought nothing: rr +1.0% (inside noise), churn −5%, bulk −11%.

**Do not read that as a refutation.** The runner has two vCPUs *in total*, and the load generator and the echo backend contend for them alongside the proxy. At `workers 2` there is no spare core to scale into, so the measurement cannot distinguish "shared-nothing does not scale" from "there was nowhere to scale". It is equally consistent with the second worker simply stealing CPU from the load generator.

What it does establish: two workers in one `SO_REUSEPORT` group run correctly — 90,265 connections accepted and closed, zero rejected, zero connect failures, zero timeouts, `cq_overflow` and `sq_full` both zero.

**Verified, 2026-08-29, on a 16-vCPU dedicated host** (Linode `g6-dedicated-16`, Debian 13, kernel 6.12, Singapore). Every role was given its own dedicated core, because `bench` is single-threaded and one generator process can only ever apply one core of load — the flaw that made the CI numbers above meaningless:

```
cores 0-3    zl4 workers (affinity on)
cores 4-7    four echo backends
cores 8-11   four load generators, throughput summed
cores 12-15  OS headroom
```

Offered load held constant at 4 × 50 connections × 64 B for 15 s; only the worker count moved.

| workers | total | vs 1 worker | per core | worst p99 | proxy utime/stime |
|---|---|---|---|---|---|
| 1 | 62,247 req/s | 1.00x | 62,247 | 4145µs | 6 / 1502 |
| 2 | 119,375 req/s | **1.92x** | 59,688 | 2495µs | 22 / 2988 |
| 4 | 228,180 req/s | **3.67x** | 57,045 | 1228µs | 68 / 5912 |

**The proxy was saturated in every case**, which is what makes the comparison a measurement of proxy capacity rather than of offered load. At 100 jiffies per second per core over 15 s, one core allows 1500 jiffies: the cases consumed 1508 / 3010 / 5980 against ceilings of 1500 / 3000 / 6000 — 99.7% to 100.5% of the cores they were given.

Scaling efficiency is 96% at two workers and 92% at four. Tail latency improves in proportion (4145 → 1228µs) because the same offered load is spread across more workers.

**The 4-worker figure is the proxy's ceiling, not the generator's.** Re-running four workers against *eight* generators produced 186,496 req/s — *lower* — while proxy CPU stayed at 5924 jiffies, statistically identical to the 5912 of the four-generator run. The proxy did the same work and delivered fewer requests, because 400 connections queue worse than 200 on a saturated proxy. Had the earlier run been generator-bound, doubling the generators would have raised the total.

Clean throughout: `io_errors` 0, `cq_overflow` 0, `sq_full` 0, `backpressure` 0, and `peer_resets` ≈ 200, matching the connections the generators abandon at exit.

**What is still open.** The 8% efficiency lost between one and four workers is unattributed — the shared backend counters are the obvious suspect but cannot account for it on a 200-connection persistent-connection workload, so the loopback stack's own shared state is the likelier cause. Scaling beyond four workers is unmeasured, as is behaviour over a real NIC rather than loopback, where per-queue interrupt locality (ADR-0016) starts to matter.
