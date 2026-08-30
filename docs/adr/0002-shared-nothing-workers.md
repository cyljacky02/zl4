# Shared-nothing workers in a `SO_REUSEPORT` group

One worker per core, each with its own ring, buffer pool, connection table, timing wheels and listening socket, rather than shared listeners with locks. The kernel hashes incoming connections across the reuseport group, so there is no shared accept queue and no thundering herd; for UDP it hashes the 4-tuple, which pins each flow to one worker for its lifetime — that is what makes a lock-free, worker-private session table correct rather than merely convenient.

Only a handful of backend counters (`upstream.ServerState`, 64-byte aligned) are shared between workers.

**Status: verified 2026-08-29.** The premise held. Throughput scales 1.92x at two workers and 3.67x at four on a 16-vCPU host, and 5.58x at eight on a 32-vCPU one, with the proxy CPU-saturated in every case. Per-core efficiency falls as workers are added — on the 16-vCPU host, 8% by four workers; on the 32-vCPU host, 19% by four and 30% by eight — so the figure is a property of the host as much as of the worker count. State shared between zl4's workers was tested directly as the cause and did not show up. Details below.

**Revalidated 2026-08-28.** The design is confirmed in code: `Worker` owns its `ring`, `br`, `conns`, `sessions`, `sendctx`, both wheels, the UDP bucket table and its own `Listener` array (`src/worker.zig:128-160`), each listener binding with `reuseport = true` (in `Worker.prepare` as of 2026-08-30, `src/sys.zig:596-607`).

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

**Scaling to eight workers, and the source of the loss, 2026-08-29** (Linode `g6-dedicated-32`, 32 vCPU, Debian 13, kernel 6.12.88, Singapore; `bench/scale.sh`, which now derives its core layout from `nproc` — workers 0-7, backends 8-15, generators 16-23, eight spare).

Holding connections per worker constant at 50, so that per-worker queue depth does not vary across cases — case W gets W generators, which is `PER_WORKER=1 bench/scale.sh`, not the script's default of a fixed generator count. **The per-worker table is in the [README](../../README.md#multi-core-scaling)**, which is where this repo keeps headline benchmark figures; in short, it reaches 5.58x at eight workers with per-core efficiency falling 100% → 87% → 81% → 70%.

The proxy was at 99-100% of its cores throughout, worker threads within 0.1% of each other, backends at most 59% and generators at most 79% — so this measures proxy capacity, and the reuseport hash was not distributing unevenly. Repeating with offered load held constant instead (8 generators in every case) gives 5.77x and 72%: the shape does not depend on that choice.

**So it keeps scaling, but the loss grows: on this host, 19% at four workers becomes 30% at eight.** Compare that four-worker figure against the 8% recorded above and the difference is the machine, not the worker count — the same case, at identical offered load, is 92% efficient on the 16-vCPU host and 81% here. Part of what the original entry attributed to worker count is a property of the host, and the two numbers should not be quoted side by side as a trend.

**The loss tracks the listening port, not zl4's shared state.** `bench/shared.sh` runs one offered load four ways at one worker count, moving only what the proxy threads share; `bench/rounds.sh` repeats that across fresh invocations in rotating order. Six invocations at four workers, four generators of 50 connections each (`ROUNDS=6 bench/rounds.sh 4`, before `scatter` existed, so three cases and three rotations — two complete cycles):

| | median | min | max | spread |
|---|---|---|---|---|
| joint — one process, 4 workers | 190,952 | 172,032 | 193,909 | 11.3% |
| reuseport — 4 processes, one port | 186,564 | 184,113 | 196,531 | 6.3% |
| ports — 4 processes, 4 ports | 207,701 | 205,486 | 212,160 | 3.1% |

Splitting one process into four moves the median −2.3% here and +3.5% in the same experiment at eight workers: sign inconsistent, and both smaller than the run-to-run spread of either case. **The shared `upstream.ServerState` atomics did not show up.** Splitting the *port* did: +11.3% at four workers, +6.4% at eight, and at four the `ports` runs do not overlap the `reuseport` runs at all.

Be precise about what that licenses. This experiment resolves differences comfortably larger than its own spread — 6% to 11% depending on the case — and nothing smaller. The port effect clears that bar; the process effect does not come close to it. So the atomics are **not supported as the cause, rather than excluded as a contributor**: an effect of a few percent would hide here. What can be said is that the loss tracks the listening port and not anything zl4 shares between workers, and that the ADR's original arithmetic — two atomic operations per connection, ~200 of them in 15 seconds, against an 8% shortfall — remains unchallenged by measurement rather than merely unexamined.

A fourth case (`scatter` — separate ports, but every generator spread across all of them) was meant to separate "the reuseport group costs something" from "a fixed generator-to-worker pairing was what `ports` really measured". It does not cleanly do so, because it also changes the generator's process structure; its deficit is real and not generator CPU (identical at 80% against 79-82%), but what it should be attributed to is undecided. That distinction is the open question now, and it matters to ADR-0016: CBPF steering acts *within* a reuseport group, so it can recover a locality cost and cannot recover the group itself.

**Two methodological corrections, both of which changed a verdict.** Repeats inside one invocation share a process, a set of pre-faulted arenas and one NUMA placement, and understate the error bar: five repeats in one invocation put the cost of zl4's shared state at 8.2%, which six fresh invocations then put at −2.3%. And `taskset -c i` pins a whole process, so the split cases had each proxy's main, stats and health threads on its worker's core while the joint case's floated across every idle core on the box — enough, at eight workers, to reverse the result. Both are fixed in the harness; neither was visible in the numbers themselves.

**What is still open.** Whether the ~10% belongs to the reuseport group or to flow locality. Behaviour over a real NIC rather than loopback, where per-queue interrupt locality (ADR-0016) starts to matter, remains unmeasured — and only a NIC can test the mechanism ADR-0016 actually proposes, since loopback has no interrupt to be affine to.
