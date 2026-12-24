# Shared-nothing workers in a `SO_REUSEPORT` group

One worker per core, each with its own ring, buffer pool, connection table, timing wheels and listening socket, rather than shared listeners with locks. The kernel hashes incoming connections across the reuseport group, so there is no shared accept queue and no thundering herd; for UDP it hashes the 4-tuple, which pins each flow to one worker for its lifetime — that is what makes a lock-free, worker-private session table correct rather than merely convenient.

Only a handful of backend counters (`upstream.ServerState`, 64-byte aligned) are shared between workers. *(Qualified 2026-12-21: that was the decision's scope, not a complete list of shared state. Per flow, a worker writes `active` and `conns` when it assigns a TCP connection or UDP session and `active` when the flow ends; passive health writes `fails` and `consec_fail` on a failed upstream connect and clears `consec_fail` on a successful one, and a run of failures reaching `passive_fail` writes `up` from that worker, with the per-listener writes the #179 exception lists. The exceptions below and the #178 note add the rest.)*

*(Exception recorded 2026-12-21, #179.)* Live routing-policy updates add plan-wide state that more than one thread writes: the two reader counts of `upstream.Policy` (`readers`), incremented and decremented by `Policy.acquire`/`release`. A worker takes such a loan around copying a published generation's weights, only when the generation or a listener's health version has moved. `Group.view` takes at most one per look, around copying one listener's weights, and makes at most four looks per call (`view_tries`), each loan released before the next look; a look whose loan a publication raced (`Policy.tryAcquire`) is not retried within it. Views are taken per health-checked listener on every `/metrics` scrape, and by the health, worker or main thread that looks at fail-open after a health transition or a publication, at most `fail_open_turns` views per round and two rounds per call; the main thread also looks again at a change left dirty each time it wakes (`Group.recheckFailOpen`). The same threads write four per-listener atomics of `upstream.Group`: `health_changing` (bracketing a health transition, so a view can tell it overlapped one), `fail_open_busy` and `fail_open_dirty` (one thread looks at a time; another marks the inputs dirty instead of waiting) and `fail_open` (what the log last said). No loan is held over rendering or I/O. A connection writes none of these except through passive health: the failed connect that ejects a backend (`Group.reportFailure` reaching `passive_fail`) makes its worker bracket `health_changing`, bump the listener's `version` and look at fail-open, policy loans included. The policy slots themselves are written only by the main thread. Flow ownership is unchanged: connections and UDP sessions stay worker-private, and a flow holds its server, never a generation. The cost of these writes has not been measured; it is expected to be negligible because they happen per publication, health transition or scrape, not per connection, and that expectation is untested.

*(Exception recorded 2026-12-21, #178.)* Two more process-wide structures, off the data path. `metrics.WorkerCounts` (`src/metrics.zig:511-525`): the started and serving worker counts, stored by the main thread from the activation decision (`src/main.zig:492`) and decremented by a worker as it withdraws its listeners (`src/worker.zig:1393`), read by `/metrics`. The stderr store (`src/stderr.zig`): any thread that logs a line while stderr is a pipe or socket claims room for it with a strong compare-and-swap on the store's tail, at most 1024 attempts, and marks it written; the tail's word also holds the count of lines dropped since the last claim, which that same swap takes into the claiming line's record, ahead of the line. A thread that then finds the drain flag free writes marked lines out, up to the tail it saw when it began plus at most one record of its own for a count no line took (claimed only where the tail still is), and one that finds it taken returns. Only the flag's holder reads the store. No thread waits for another: a thread stopped while it holds a claim or the flag holds back later lines until it runs, and lines past the 256 KiB store are dropped and counted. That holds only where stderr was made non-blocking: a regular file, a terminal, a pipe zl4 could not reopen through `/proc/self/fd/2` or stderr whose kind could not be read is written blocking, as before, and there a writing thread can wait for stderr (`src/stderr.zig`, `detach`; README, "Which writes can wait"). Neither is written per connection unless that connection logs a line; the cost of these writes has not been measured.

**Status: verified 2026-08-29 on loopback, re-verified 2026-08-30 over a real NIC.** The premise held in both, and holds less well over a NIC: 4.39x at eight workers against loopback's 5.58x, with per-core efficiency down 45% rather than 30%. The final section has that sweep. Throughput scales 1.92x at two workers and 3.67x at four on a 16-vCPU host, and 5.58x at eight on a 32-vCPU one, with the proxy CPU-saturated in every case. Per-core efficiency falls as workers are added — on the 16-vCPU host, 8% by four workers; on the 32-vCPU host, 19% by four and 30% by eight — so the figure is a property of the host as much as of the worker count. State shared between zl4's workers was tested directly as the cause and did not show up. Details below.

**Revalidated 2026-08-28.** The design is confirmed in code: `Worker` owns its `ring`, `br`, `conns`, `sessions`, `sends` (the pipeline's per-worker state), both wheels, the UDP bucket table and its own `Listener` array (`src/worker.zig:249-293`), each listener binding with `reuseport = true` (in `Worker.prepare` as of 2026-08-30, via `sys.makeListener`, `src/sys.zig:944-1000`). *(Line references corrected 2026-09-02: exact when written or when last corrected, pushed down by the recv-bundle work for issue #43 — the shadow-head field and span walker in bufring.zig, the `noteConsumed` calls in udp.zig, the stale-span and bundle paths in tcp.zig, the `features` field and knob check in worker.zig, the `recv_bundle` knob in config.zig. Mechanisms re-verified at the new lines.)* *(Line reference corrected 2026-09-04: #67's fd-targeted info logger moved `sys.makeListener` three lines, to 704-733; the earlier 673-680 had also drifted before this change.)* *(Line reference corrected 2026-11-01: `src/worker.zig:153-190` had drifted to run from the last field of `SendCtx` to the blank line above the `Listener` array; `Worker`, from its declaration to `listener_fds`, is at `160-198`. Re-verified at the new lines.)* *(Line reference corrected 2026-12-21: it had drifted to 836-887 before #178's non-blocking stderr added lines above it; now 851-902. Re-verified at the new lines.)* *(Line reference corrected 2026-12-21: `src/worker.zig:187-216` had drifted to begin in a doc comment above `Worker` and end inside an initializer; `Worker`, from its declaration to `listener_fds`, is at `233-277`. Re-verified at the new lines.)*

**Noted 2026-12-21 (#178).** More process-wide flags, diagnostic only: `upstream_said` in `src/sys.zig:1057-1068`. For each of the nine kernel options an upstream socket may be asked, there is an `adjusted` and a `refused` flag, eighteen in all. The options are `sndbuf`, `rcvbuf`, `notsent_lowat`, `nodelay`, `keepalive` with its three timers, and the source port range every TCP one asks. `nodelay`, `keepalive` and the range are asked as fixed values, so their `adjusted` flags are never set. The flags hold no routing, backend or flow state. `upstreamTune` (`:1080-1112`) and `searchEveryPort` each set one through `firstTime` (`:1070-1074`) so that an upstream deviation is named once per run, by whichever thread opening an upstream socket meets it first; the workers open those sockets per TCP connection and per UDP session. `firstTime` loads before it swaps, so once a flag is set, later flows that meet the same deviation only read it. Before the first set, threads that meet the deviation at the same time can each swap, and one of them wins. The cost of the reads and of that first write has not been measured.

**Noted 2026-12-22 (#191).** One more process-wide word, untouched while the run serves: `asked_ns` in `src/stop_deadline.zig`, the time the stop was first asked for. Whichever thread sees the request first, a worker included, stores it with a compare-and-swap, and every thread that sees the request sets the process's two stop timers to the same absolute time from it. Main's handler, which runs only when a stop is cut, reads the workers' counters for its receipt, as `/metrics` does. A second word beside it, `taken_signo`, is written by the thread that takes a stop signal and read once by main, at the activation decision.

**Noted 2026-12-22 (#187).** One table that outlives the process: the last use of each UDP source port (`src/reuse.zig`), one word for each IPv4 port and one for each IPv6 port in shared memory. A worker stores to a port's word when a flow of its own opens on that port, when the port has rested, and, for what still rests, when the run ends in order; it reads the word once when the kernel gives it the port; no datagram touches it. No two workers, nor two runs side by side, write one word at a time, because the kernel gives a port to one socket of a family at a time and that socket is held until the word is final. Which worker gets a port is settled by the kernel alone, so nothing here is a lock or an allocator shared by the workers. A refused flow also reads the other workers' `udp_ports_resting` gauges, to say why it was refused.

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

**What is still open.** Whether the ~10% belongs to the reuseport group or to flow locality. *(Behaviour over a real NIC was measured on 2026-08-30 — see the final section. It did not settle the group-versus-locality question, and says why.)*


---

**Measured over a real NIC, 2026-08-30 — the premise holds, and it costs more than loopback said.** Two Linode instances in one datacentre on a VPC private network: zl4 alone on a 16-vCPU `g6-dedicated-16`, twelve echo backends and up to sixteen load generators each on their own core of a 32-vCPU `g6-dedicated-32`. Debian 13, kernel 6.12, virtio-net. `bench/nic-scale.sh`, two generators per worker so per-worker offered load is constant, three repeats per point, medians.

The NIC configuration is deliberately left untuned across this sweep, because the tuned one is not constant in the worker count: pinning queue *k* to cpu *k%W* puts all sixteen queues on the single worker's core at W=1, which makes that case carry the whole NIC's softirq as well as the proxy's work and turns the curve superlinear (11.4x at eight workers). That is the one-worker case being crippled, not zl4 scaling.

| workers | req/s | vs 1 | per worker | efficiency |
|---|---|---|---|---|
| 1 | 45,775 | 1.00x | 45,775 | 100% |
| 2 | 69,447 | 1.52x | 34,724 | 76% |
| 4 | 124,709 | 2.72x | 31,177 | 68% |
| 8 | 200,876 | 4.39x | 25,110 | 55% |

**Shared-nothing still scales over a NIC, and the loss is roughly half again as large.** 4.39x at eight workers against 5.58x on loopback; per-core efficiency down 45% by eight workers against 30%. The design premise is not in question — throughput still rises monotonically and nothing about the worker-private structure broke — but the loopback figures were the optimistic end, which is the answer this question was asked to get.

Read the ratios, not the absolute req/s: different host, a different generator count, and a wire in the path. And note the proxy was at 63-75% of its cores at the low worker counts, so these are throughput at one load point rather than capacity ceilings; the per-core-CPU figures in ADR-0016 are the saturation-independent ones.

**The group-versus-locality question is still open, and a NIC did not close it as hoped.** The plan was that interrupt locality would be switchable on a NIC in a way loopback had no analogue for, separating "the reuseport group costs something" from "a fixed flow-to-worker pairing was what `ports` really measured". Over a NIC, `ports` (no group) and `affinity` (group, interrupts pinned) come out level — +0.5%, deep inside both spreads — so removing the group bought nothing, and loopback's 11.3% did not reproduce.

That is not the clean answer it looks like. On a NIC, `ports` also *loses* interrupt locality: a flow reaches process *i* by destination port while its packets interrupt whichever CPU the RSS hash chose *(2026-08-30: there is no RSS on this device — it steers each flow to the queue the guest transmitted it on, so in `ports` a flow's packets land on the core of whichever process last sent on it, which is the owning process; the confound described here is smaller than an RSS hash would make it, and unmeasured)*, so about (W−1)/W of flows are handled on a core other than the one that took their interrupt. The case removes the group and the locality together, and two effects in opposite directions can cancel to nothing. It is confounded in exactly the way `scatter` is on loopback, and is recorded with the caveat rather than quoted. Separating them cleanly would need the NIC to steer by destination port; virtio-net offers no ntuple filters, so not on this hardware.

**What did move the number is where the interrupts land.** Pinning both halves of each queue pair to the worker cores is worth +32.6% requests per core — larger than anything in this ADR's loopback work, and it needs no code. ADR-0016 has the detail. *(Superseded 2026-08-30, second rental: that +32.6% is against a benchmark `baseline` running with XPS switched off, which no real machine is. Against a stock NIC the same pinning is -28.9% requests per core, because on virtio-net the driver's own boot-time map already lands each worker's receive interrupts on that worker's core. Third rental, same day: that pinning maps sixteen queues two per core; the textbook's eight queues 1:1 measures the same as stock, so the -28.9% is the queue split, not tuning as such — ADR-0016's final section. The sentence below about this sweep's numbers being the untuned floor is therefore wrong in the other direction: they were measured on a box closer to stock than to `baseline`.)* It also means the efficiency column above is the *untuned* floor. The comparison is not with this sweep's own numbers, which are throughput per worker at one load point: in the separate four-case run of the same day — different load, and CPU-normalised rather than per worker — the untuned eight-worker configuration managed 28,054 requests per core-second and the tuned one 37,204.

**One property of the hardware bounds all of it.** *(Superseded 2026-08-30, second rental: this device has no RSS, and the three-fold imbalance was the benchmark's own glob-order XPS defect — with a correct map the spread is 1.04x. Nothing in the hardware bounds it; see ADR-0016's ceiling caveat and its final sections.)* This NIC's RSS spreads receive interrupts across the eight worker cores by roughly a factor of three (cpu3 43k against cpu0 164k in one run). Since softirq runs on the worker cores once pinned, a worker sharing its core with more interrupts gets less of its own work done — visible as 25-28% worker spread in every tuned case against 0.8% untuned. That is the NIC's hash, not zl4's structure, and on this hardware it sets a ceiling on how even any worker-per-core scheme can be.

**Addendum 2026-09-02 — the distribution hypothesis, measured (A3).** One
candidate explanation for the loopback 11.3% was uneven connection
distribution: the group hashes connections over workers, a multinomial draw,
while `ports` gets an exact split. Both halves are now measured directly
(issue #39, `docs/research/data/2026-09-02-linode/`, per-worker
`zl4_worker_conns_active` sampled mid-run over a NIC at W=8). The premise is
real: the joint group's per-worker counts match the multinomial prediction
(σ≈9 on a mean of 96 at 48 conns/generator; `ports` exactly even, every
round). The cost is not: joint↔ports per-core efficiency gaps were
+2.1%/+1.6% — inside 7–12% spreads — at both 48 and 192 conns/generator. The
unevenness this hypothesis blames is present and free on that rig. That
weakens it as the explanation for the loopback 11.3% without eliminating
it — the loopback measurement was W=4 on a shared-core host, where the same
draw could be priced differently — so the group-versus-locality question
above stays open, with this candidate diminished rather than removed.
