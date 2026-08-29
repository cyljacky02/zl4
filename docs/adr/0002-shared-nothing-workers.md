# Shared-nothing workers in a `SO_REUSEPORT` group

One worker per core, each with its own ring, buffer pool, connection table, timing wheels and listening socket, rather than shared listeners with locks. The kernel hashes incoming connections across the reuseport group, so there is no shared accept queue and no thundering herd; for UDP it hashes the 4-tuple, which pins each flow to one worker for its lifetime — that is what makes a lock-free, worker-private session table correct rather than merely convenient.

Only a handful of backend counters (`upstream.ServerState`, 64-byte aligned) are shared between workers.

**Status: the central design premise, and still unverified.** The development machine had one core. As of 2026-08-29 it has been *run* on two workers (see below) and behaves correctly, but it has never been run anywhere that scaling could actually show up.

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

The premise still needs a host with more cores than the proxy will use, and ideally the load generator on a separate machine. This remains the highest-value open measurement by a wide margin.
