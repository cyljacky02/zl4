# `SO_ATTACH_REUSEPORT_CBPF` steering: built, measured on a NIC, off by default

A classic BPF program returning `raw_smp_processor_id()` makes the kernel hand each connection to the worker already running on the CPU that took the interrupt.

**Status: implemented behind `reuseport_steer cpu`, default off, measured 2026-08-30 on a real NIC.** The deferral this ADR is named for is over: the program is written, it demonstrably steers, and it has been measured against the configuration it has to beat. It stays off by default because what it bought — **+5.5% requests per core** over a NIC-tuned box — does not clear that configuration's own run-to-run spread of 12.6%. *(Re-measured 2026-08-30 on a second rental, five fresh invocations: **-1.8%**, still well inside a 5-6% spread. The decision is unchanged and better supported than it was.)* Under this repo's own standard that is *not refuted*, not *demonstrated*, and ADR-0011's bar asks for a demonstrated win before a mechanism becomes the default.

**The headline is that the free thing won by far the most.** Pinning the NIC's queue interrupts to the worker cores — no code at all, `ethtool` and `/proc/irq` — is worth **+32.6% requests per core**, six times the steering figure and comfortably clear of every spread measured. This ADR predicted that ("the largest free win on real hardware") and it was right. Anyone reaching for the BPF program before doing the IRQ pinning has the order backwards.

> **Superseded 2026-08-30 (second rental). This paragraph is wrong, and it is wrong in the direction that matters: the tuning it recommends is worse than doing nothing.** The +32.6% was measured against a `baseline` that runs with XPS switched off — a state produced by the harness's own `untune` and present on no operator's machine. Measured against `stock`, the NIC exactly as the driver leaves it at boot, the same tuning is **-28.9%** requests per core. The free win was already there by default. See [What the second rental measured](#what-the-second-rental-measured-2026-08-30) at the end. *(Narrowed on the third rental, same day: "the same tuning" is the harness's — sixteen queues mapped two per worker core — not the textbook's. The textbook configuration, eight queues pinned 1:1, measures the same as `stock`; the −28.9% is the cost of the queue split, isolated at −31.3%. "Worse than doing nothing" was the wrong sentence: on this device doing nothing already is the textbook configuration. See [What the third rental measured](#what-the-third-rental-measured-2026-08-30).)*

**Precondition for revisiting.** Ordered listener creation, plus a multi-core box to measure on (the same one ADR-0002 is waiting for). **Both are now met.** *(Superseded 2026-08-30: the deferral no longer stands — the program is built and measured. See the final section.)*

**Revalidated 2026-08-28.** Confirmed on both the absence and the blocker. No `SO_ATTACH_REUSEPORT_CBPF` anywhere in the tree. The nondeterminism is real: each worker calls `sys.makeListener` from its own `Worker.init` on its own thread (`src/worker.zig:211-223`), so group join order is whatever the scheduler produces, and nothing records which group slot a worker took. The refactor described is still the right shape — note it would need to move listener creation out of `Worker.init`, which ADR-0003 deliberately put on the worker thread for NUMA first-touch; descriptors are cheap to hand down, so the two constraints do not actually conflict, but the ordering change touches startup either way. *(Superseded 2026-08-30: both halves of that "confirmed" have since changed. The program is in the tree — `sys.attachReuseportCbpf` (`src/sys.zig:708`), attached behind `reuseport_steer` — and listener creation moved out of `Worker.init` to `Worker.prepare` on the main thread, so group join order is now worker order rather than whatever the scheduler produced. The `src/worker.zig:216-228` reference describes the tree as of 2026-08-28 and did not survive that move. See "Ordered listener creation built" below, and ADR-0003's own 2026-08-30 amendment.)* *(Line reference corrected 2026-09-04: #67's fd-targeted info logger moved `sys.attachReuseportCbpf` three lines, to 607; 576 had already drifted before this change.)* *(Line reference corrected 2026-12-21: it had drifted to 693 before #178's non-blocking stderr added lines above it; now 708. Re-verified at the new lines.)*

Also worth pairing with this when the multi-core box appears: `IORING_REGISTER_NAPI` busy-poll (worth 10-30us on a real NIC, nothing on loopback) and NIC/IRQ locality tuning — RSS queues equal to worker count, IRQ affinity, XPS. Those need no code and are the largest free win on real hardware. *(2026-08-30: "largest free win" confirmed at +32.6% per core — **and withdrawn on 2026-08-30's second rental, where the same tuning measured -28.9% against a stock NIC; see the final section**. "RSS queues equal to worker count" was wrong — cutting the queue count hurt; the win is entirely in IRQ placement. `IORING_REGISTER_NAPI` was not built and remains untested. See the final section.)* *(Built later on 2026-08-30, behind `napi_busy_poll`, and still unmeasured — see the note on "remains untested" below.)* *(Measured 2026-08-31, fourth rental: it costs a quarter of per-core efficiency at every poll window tried and buys p99 only near the interrupt turnaround; still off. See the same note.)* *(Third rental: "cutting the queue count hurt" was two queues at two workers. At eight workers, queues equal to the worker count with 1:1 pinning measures the same as `stock` — neither a win nor a loss, because `stock` already transmits and receives on exactly eight queues.)*

**Still deferred, but the case for it strengthened, 2026-08-29.** Half the precondition is now met: the multi-core box happened, and ADR-0002's scaling loss was measured and attributed. It is *not* state shared between zl4's workers — splitting the process into one worker each changes throughput by −2.3% at four workers and +3.5% at eight, inside the noise. What does move the number is the listening port: four processes on four ports beat four processes in one reuseport group by 11.3%, with no overlap between the two sets of runs.

That is the closest thing to direct evidence this decision has had, and it is suggestive rather than sufficient, for two reasons. The `ports` case removes the reuseport group *and* gives each load generator its own dedicated worker, and an attempt to separate those two (`scatter` in `bench/shared.sh`) was confounded by its own generator process structure. CBPF steering acts within a group and cannot remove one, so it can only recover the locality half — and which half the 11.3% belongs to is exactly what is not yet known.

The second reason is more fundamental: loopback has no interrupt, so `raw_smp_processor_id()` steering is not the mechanism being exercised here at all. A loopback result can motivate the refactor; only a real NIC can validate it. Ordered listener creation remains unbuilt, and remains the other half of the precondition.

**Ordered listener creation built, 2026-08-30.** The blocker this ADR named is gone. `Worker.prepare` now binds the listening sockets on the main thread, from the loop that spawns the workers, and hands each descriptor to the worker's `init`; a `SO_REUSEPORT` group therefore receives worker 0's socket first, then worker 1's, so slot *i* belongs to worker *i*. That holds for every group when several `listen` blocks are configured, since the per-worker loop is the outer one.

**Ordering the group is necessary for steering to be correct, not sufficient**, and the difference is worth stating because it is easy to write the stronger claim by accident. Steering reaches the worker *already running on* the CPU only if worker *i* is on CPU *i*, and that needs two things this change does not provide: `affinity on`, which the operator can switch off, and no more workers than CPUs, since `Workers` in `src/workers.zig` assigns `cpu = i % ncpu` and a higher worker count wraps. Attaching a BPF program without checking both would silently steer to the wrong worker.

Only descriptors moved. ADR-0003 is untouched: it constrains the ring and the memory the ring will touch to the worker's own thread for NUMA first-touch, and a listening socket is neither. The prior revalidation guessed the two constraints would not conflict; building it confirmed that.

**The BPF program itself is still deliberately not attached** *(superseded 2026-08-30: it is now attached, behind an off-by-default knob)*, and the reason has narrowed to one thing. Loopback has no interrupt to be affine to, so `raw_smp_processor_id()` steering cannot be exercised, let alone measured, on any benchmark this repo can currently run. ADR-0011's bar — measure before adopting — is unmet not for want of a box but for want of a NIC. What this change buys is that the real-NIC session can now measure the steering itself rather than only a baseline.

The evidence for wanting it also firmed up. ADR-0002's shared-state discriminator found the scaling loss does not track anything zl4's workers share (−2.3% at four workers, +3.5% at eight, both inside the spread) but does track the listening port: four processes on four ports beat four in one reuseport group by 11.3%. Whether that belongs to the group mechanism or to flow locality is unresolved, and it is the whole question here — steering acts *within* a group, so it can recover a locality cost and can do nothing about the group itself.

Verified functionally, not by throughput: CI starts cleanly at one and two workers (`1/1` and `2/2 workers running`, rr/churn/bulk with zero errors). Every error path this touches is unreachable from CI, and was reviewed rather than executed.

On throughput, `main` and the branch were run in the same window rather than compared against the figures recorded above, because those are two months of runner drift away: rr came out within 0.2% and churn within 1.3%. Bulk differed by up to 11% (2018 against 1791 MB/s at two workers), and that is inside the metric's own drift here — the one-worker bulk figure in the table above is 2267 MB/s, while `main` measured 2012 MB/s in this window, a 11.2% move with no data-path change between them. So bulk on a two-vCPU shared runner does not resolve anything below roughly ±10%, which is larger than any effect this change could plausibly have: it moves where a socket is bound at startup and does not touch the data path.

---

**Measured on a real NIC, 2026-08-30.** Two Linode instances in one datacentre on a VPC private network: a 16-vCPU `g6-dedicated-16` running nothing but zl4 at eight workers masked to cores 0-7, and a 32-vCPU `g6-dedicated-32` running twelve echo backends and sixteen load generators, each on its own core. Debian 13, kernel 6.12, virtio-net with sixteen combined queues. `bench/nic.sh` and `bench/nic-rounds.sh`; four fresh invocations, case order rotated, two repeats per case, 16 x 128 connections x 64 B for 12 s.

Four cases, at one worker count, with only the path from wire to worker moving. Medians of **requests per core-second of proxy CPU**, each case's own min-max spread beside it:

| case | per core | spread | gap |
|---|---|---|---|
| `baseline` — group, NIC untuned | 28,054 | 8.2% | — |
| `affinity` — group, queue IRQs pinned to worker cores | 37,204 | 12.6% | **+32.6%** vs baseline |
| `steer` — as `affinity`, plus this ADR's BPF program | 39,240 | 5.0% | **+5.5%** vs affinity |
| `ports` — no group, eight processes on eight ports | 37,384 | 6.4% | −4.7% vs steer |

**Why per core and not throughput.** `bench rr` holds a fixed number of connections open, so throughput is concurrency over latency: a configuration that does the same work on less CPU shows up as spare capacity rather than as more requests. The tuned cases sit at 82-84% of their cores while beating the untuned case at 96%, because tuning made the proxy cheaper per request rather than faster, and raising the load does not rescue the comparison — past the knee every case degrades together (223k req/s at 128 connections per generator against 187k at 256, p99 18 ms to 58 ms). The throughput column is far noisier for the same reason: spreads of 22-37% against 5-13% here, and it is recorded in the run log rather than above.

**The steering figure is not refuted, and it is not demonstrated either.** +5.5% against a 12.6% spread on the case it has to beat. The distinction matters and this repo has made the mistake in the other direction before: an effect smaller than the run-to-run spread is unresolved. Four fresh invocations is what the rental afforded; settling +5.5% needs more samples than that, and it is the honest reason the default is off rather than a claim that the mechanism is worthless.

**It does steer, and that was verified rather than assumed.** Confirming attachment from the startup log (`reuseport steering: cpu -> worker, 8 slots across 1 tcp listener(s)`) says the `setsockopt` succeeded, not that the kernel is routing by it — and the failure mode this ADR has always worried about is silent. So the NIC was cut to a single receive queue pinned to CPU 0 and the same load applied twice. Without the program, all eight workers took work, 55-99 jiffies each. With it, **one worker took 406 jiffies and the other seven took zero** — a 100% spread. The kernel is indexing the group by the interrupt's CPU exactly as designed.

**What the run says about ADR-0002's open question — less than hoped.** On loopback, processes on separate ports beat one reuseport group by 11.3%, and which half of that was the group and which was flow locality is the question. Over a NIC, `ports` and `affinity` come out level (+0.5%, deep inside both spreads): removing the group bought nothing. But that is not a clean answer, because on a NIC `ports` also *loses* interrupt locality — a flow reaches process *i* by destination port while its packets interrupt whichever CPU the device steered them to *(2026-08-30: written as "the RSS hash"; there is no RSS on this device — see the ceiling caveat below)* — so the case removes the group and the locality together, and two effects moving in opposite directions can cancel. `steer -> ports` is confounded in exactly the way `scatter` was on loopback, and is recorded with the caveat rather than quoted. `affinity -> steer` is the one comparison here where a single thing moves.

**What made the tuning worth 32.6% is not what this ADR guessed.** The suggestion was RSS queues equal to the worker count. Cutting the queue count is the one part that turned out to *hurt*: on this NIC `ethtool -L combined 2` at two workers cost 45% of throughput and doubled p99, because fewer queues means each NAPI poll drains more packets — 28x fewer receive softirqs, much better CPU efficiency, and more latency. The whole win is in *where the interrupts land*, not how many queues there are, and it needs both halves of each queue pair pinned: pinning only `-input` left transmit completion firing elsewhere and 18% of receive softirq still landing off the worker cores in a run that called itself tuned. `ethtool -X` is not supported by this virtio-net at all, so the indirection table cannot be reshaped regardless. *(Third rental, 2026-08-30: the queue count does matter, in the other direction — it is the number of queues **per core** that sets how much each poll batches. Two queues at two workers batched so hard it cost latency; sixteen queues on eight cores batched so little it cost 31% of per-core efficiency; eight queues on eight cores, the textbook's count, measures the same as `stock`. See the final section.)*

**The tuning that was measured had a defect in it, and the +32.6% is a lower bound because of it.** *(Falsified 2026-08-30, second rental: with the glob-order defect fixed the same comparison measured **+20.2%**, not more than 32.6%. It was an upper bound, and the reasoning below — that a mispaired transmit side must understate correct tuning — assumed the pairing helps. On this NIC the pairing is what costs, because it is what spreads sixteen queues over eight cores.)* XPS was written by counting over the `tx-*` glob, which sorts lexically — `tx-0 tx-1 tx-10 tx-11 ... tx-15 tx-2 tx-3` — so eight of the sixteen transmit queues were pointed at a CPU other than the one their own completion interrupt was pinned to, breaking the queue-pair invariant the receive side had just established. Found by review after the hardware was released, and fixed in the harness; it cannot be re-measured without another rental. Two consequences, and they differ. The `baseline -> affinity` figure understates correct tuning, since half the transmit side was mispaired in the tuned case only. The `affinity -> steer` comparison — the one this ADR turns on — is unaffected: both sides carried the identical XPS mapping, and steering changes which worker receives a connection, not which queue transmits its reply.

XPS was set in every tuned case and is not isolated by any comparison here, so what it is worth on its own remains untested, as does `IORING_REGISTER_NAPI`. *(2026-08-31: the NAPI half of that sentence is settled — measured on the fourth rental, and it stays off; see the note below. XPS on its own remains untested.)*

**A caveat on the ceiling.** This NIC's RSS spreads receive interrupts across the eight worker cores by roughly a factor of three (cpu3 43k against cpu0 164k in one run). Steering inherits that imbalance by construction — it sends each connection to the interrupt's CPU — where the 4-tuple hash it replaces would have evened it out. That is visible as 25-28% worker spread in every tuned case against 0.8% untuned, and it caps what steering can be worth on this hardware. A NIC with a flatter hash might well show more; this one cannot say. *(Corrected 2026-08-30: "this NIC's RSS" is a misattribution — this virtio-net does not negotiate `VIRTIO_NET_F_RSS` at all, so there is no receive-side hash to be uneven. Without that feature the virtio spec defines no hash for receive-queue selection; the only mode is automatic receive steering, which mirrors the queue the guest transmitted the flow on (virtio-v1.3 §5.1.6.5.6). The imbalance is real and the ceiling it imposes on steering stands; its cause does not. Nor is it simply our own workers' send distribution — worker CPU spreads as low as 0.6% coexist with 1.78-3.97x receive imbalance in the same runs. See `docs/research/2026-08-30-virtio-net-receive-steering-without-rss.md`, which is sourced and records what would settle it.)* *(Settled 2026-08-30, second rental: **the imbalance was ours**. With the driver's own 1:1 XPS map the receive spread across the queues the guest transmits on is 1.04x, not 3x. The 1.78-3.97x was the glob-order XPS defect above — receive mirrors the transmit queue, so pointing half the transmit queues at the wrong CPU delivers their receive traffic to the wrong core by construction. There is no hardware ceiling on steering here. What caps it is that with a correct map the interrupts are already even and already on the right cores, which leaves steering with nothing to fix.)*

**`IORING_REGISTER_NAPI` remains untested.** It was listed above as worth pairing with this work and it was not built. The rental went on getting the steering answer to a defensible confidence instead, and a second unmeasured mechanism would have shared the same spread problem. *(Built 2026-08-30, after the third rental: `napi_busy_poll <us>` registers each worker's ring, `napi_prefer_busy_poll on` sets the kernel's prefer flag, both off by default and refused at startup on a kernel without the op; `bench/nic.sh` gained `napi` — `stock` plus the poll — and `napidefer` — `defer` plus the poll with prefer on, the IRQ-mitigation mode `Documentation/networking/napi.rst` describes. Neither has been run. The prediction to test, from the third rental's own mechanism: on a device whose per-core efficiency is set by packets per poll, a busy poll that finds packets one at a time should cost per-core efficiency and buy latency; `napidefer`, which keeps the interrupt masked and re-arms it from `gro_flush_timeout`, is the variant that could keep the batching. ADR-0011's bar is unmet until it is measured, and it stays off.)* *(Measured 2026-08-31, fourth rental: the cost half of the prediction held and the benefit half nearly did not — −23% to −29% per core at 50/100/200 µs; p99 bought only at 100 µs (−25.1%, the rental's one clean latency win), nothing at 50 µs, −3% at 200. `napidefer` removes the interrupts as designed — 100–180 packets per interrupt — and still lands at plain `napi`'s per-core or a shade below: the spin replaces the cost it saved. Its one win is +5.7% throughput at p99 parity past the tap-flow knee, at 94% CPU. The bar is now measured and unmet for the default; both knobs stay off. See `docs/research/2026-08-31-software-knobs-on-virtio-net.md`.)*

---

## What the second rental measured (2026-08-30)

A second rental, 41 minutes, ran the discriminating experiments this ADR's
caveats had been waiting on. Raw logs: `docs/research/data/2026-08-30-steering/`.
Two of this ADR's conclusions survive and one does not.

**The decision stands, and is better supported.** `affinity -> steer`
re-measured over five fresh invocations at **-1.8%** requests per core, against
spreads of 5-6%. Previously +5.5% against 12.6%. Both readings say the same
thing under this repo's standard — an effect smaller than the spread is
unresolved — and the sign moving does not change the verdict. `reuseport_steer
cpu` stays off by default.

**The `+32.6%` headline is withdrawn.** It was measured against `baseline`,
which runs `nic-proxy.sh untune`, which clears XPS and never restores it: its
`ethtool -L combined $MAXQ` runs on an interface already at `$MAXQ`, and an
unchanged channel count does not re-run `virtnet_set_affinity`. A stock machine
boots with the driver's 1:1 map already installed, so `baseline` is a state
nobody's server is in and the gap measured tuning partly against damage the
harness did to itself.

Against `stock` — the NIC exactly as the driver leaves it — the same tuning is a
**loss**:

| case | req/core-second | spread |
|---|---|---|
| `stock` — the box as it boots, no commands run | **47,084** | 5.8% |
| `ports` | 33,785 | 6.3% |
| `affinity` — this ADR's recommended tuning | 33,476 | 5.0% |
| `steer` | 32,877 | 6.3% |
| `baseline` — XPS off, the old comparator | 27,851 | 11.2% |

`stock -> affinity` is **-28.9%**, and **-25.5%** recomputed against whole
worker-core jiffies so softirq is inside the denominator. The ranges do not
overlap across ten samples each. Both cases keep 100% of receive softirq on the
worker cores and spend a median 10 jiffies on cores the proxy cannot use, so
this is not the CPU-budget confound this ADR warns about — that one belongs to
`baseline`, at 48.2% on the worker cores.

**Why the tuning loses.** Receive mirrors the guest's transmit queue (measured:
collapse every worker onto cpu0 and 82.8% of receive follows to queue 0). At
`stock`, the proxy's own core mask already confines transmit to eight queues,
receive mirrors onto those eight, and the driver's 1:1 IRQ hints land them on
the worker cores — the locality this ADR recommends buying is already there.
`tune` then maps all sixteen queues onto those eight cores, halving the traffic
per queue and so halving the NAPI batching: `net_rx` invocations per repeat run
837,423 at `stock` against 2,528,450 at `affinity`, three times more for
comparable throughput.

That is the same mechanism this ADR already documented in the other direction —
"fewer queues means each NAPI poll drains more packets" — applied to the case it
did not think to check.

**What this does not overturn.** Interrupt *placement* still matters; the
finding is that the driver already gets it right for a proxy whose workers sit
on cores `0..W-1`, not that placement is irrelevant. A machine whose workers do
not start at cpu0, or which has fewer queues than workers, is not covered by any
measurement here. And `baseline -> affinity` remains a real +20.2% — pinning
genuinely does rescue a box whose XPS has been switched off. Nothing measured
here says what to do on a NIC that does negotiate RSS.

---

## What the third rental measured (2026-08-30)

The second rental's headline — "the tuning is worse than doing nothing" — was
broader than what it measured, and the user asked the right question before
merging it: the textbook says RSS, RPS, RFS, XPS; why would the untouched box
beat that, and is it because this is a KVM guest on virtio-net? A sourced
answer is in
`docs/research/2026-08-30-textbook-nic-tuning-on-virtio-net.md`; the third
rental measured the parts of it that could be measured. Raw logs:
`docs/research/data/2026-08-30-textbook/`. Same load point as the second
rental, six fresh invocations per case, rotated, two repeats each.

**`affinity` was never the textbook.** It keeps all sixteen queues and maps
them two per worker core. The textbook prescribes one queue per core that
services it, so a sixth case, `q8`, does exactly that — `ethtool -L combined
8`, queue *k*'s interrupt pair on cpu *k*, XPS to match, verified before the
run — and it measures the same as leaving the NIC alone:

| case | req/core-second | spread | vs `stock` |
|---|---|---|---|
| `q8` — the textbook, done as written | 44,847 | 5.0% | +3.7% |
| `stock` | 43,254 | 9.1% | — |
| `affinity` — two queues per core | 30,801 | 5.1% | **−28.8%** |

`stock -> affinity` reproduces the second rental to a tenth of a point;
`q8 -> affinity` isolates the queue split at **−31.3%** with locality held
equal. So the corrected claim is: **on this device the driver's defaults plus
the proxy's core mask already produce the textbook configuration** — eight
cores transmit on eight queues, receive mirrors onto them, the driver's hints
land them on those cores — **and mapping two queues onto each core instead
costs a third of the per-core efficiency, because each queue then batches
2.4 packets per interrupt instead of 6.8.** Receive packets per request were
1.97 in every case, so nothing but the poll count moved.

**RPS, RFS and software interrupt coalescing, measured for the first time,
each on top of `stock`.** RPS over the worker cores: −12.5% (36–42k against
`stock`'s 43–47k over six invocations, ranges not overlapping), the device's
interrupt rate unchanged and 2.4x the softirq entries, one per IPI'd backlog
run. RFS (32768 / 2048 per queue): indistinguishable from `stock` on every
column, which is what recording the core that is already interrupting
predicts — a sourced prediction, not a measured mechanism, since whether RFS
engaged at all was not checked (`/proc/net/softnet_stat` not read). *(Checked 2026-08-31, fourth rental: engaged — with an RPS mask beside the flow tables the socket table overrides the map, `rps -> rpsrfs` is +33.7% per core with NET_RX at `stock`'s count, so RFS acts and has nothing to move. See `docs/research/2026-08-31-software-knobs-on-virtio-net.md`.)* Deferred IRQs
(`napi_defer_hard_irqs=2`, `gro_flush_timeout=50µs`): −12.1% (37.6–38.7k,
the tightest range of the run, not overlapping `stock`'s); hardware
interrupts fell 2.6x but the 50 µs timer re-polled sooner than the ~140 µs
interrupt turnaround, so it polled more often, not less. Accelerated RFS
cannot be configured on this driver at all (no `ndo_rx_flow_steer`), so it was
not measured.

**Is it because it is virtio? For the sign, yes — three ways this device
differs from a physical RSS NIC, all sourced in the research note:** there is
no receive-side hash, so the receive queue is the transmit queue and locality
comes free from the guest's own core mask; there is no interrupt moderation
(no `NOTF_COAL`, no `VQ_NOTF_COAL`), so batching is self-clocked by poll
turnaround and collapses when a fixed stream is split across more queues; and
aRFS does not exist for it. On an RSS NIC with hardware moderation, `stock`
would not have had the locality and a 2:1 mapping would have cost far less —
the same experiment there plausibly has the opposite sign, and that is
inference, not a measurement. For RPS and RFS the answer is no: their costs
are the same on any NIC, and the kernel's own documentation has said since
2.6.35 that RPS is redundant when each servicing core already owns a receive
queue.

**Under load, the queue count matters after all — twice, and for reasons the
textbook does not name.** A sweep of `stock`, `affinity`, `q8` and `rps` at
384, 1,536 and 3,072 client connections found two per-queue limits, neither in
the guest's CPU. At 1,536 connections every eight-queue configuration plateaus
at 211–216k req/s with the proxy at 35–47% of its cores, receiving 34–38
packets per interrupt — the device delivers each queue ~53k packets/s each way
and no more — while the sixteen-queue `affinity` goes on to 261k at 83%. Per
core, `stock` and `q8` are still 1.9x ahead there (72k against 38k); on
throughput past the ceiling, the extra queues win, at twice the guest CPU per
request. And at 3,072 connections the proxy carries 6,144 flows through its
tap, past the Linux `tun` driver's 4,096-flow table: the unrecorded third
falls back to a hash over all sixteen queues, `stock` starts taking receive
interrupts on cores 8–15 and drops from 72k to 47k per core, `q8` keeps its
efficiency but posts a 44 ms p99, and `affinity` — all sixteen queues already
on worker cores — is immune. The first rental's unexplained "knee" at 4,096
connections is this. Host mechanisms are inference from guest-side symptoms;
the symptoms and the ceiling are measured.

**The decision this ADR records is unchanged.** `reuseport_steer cpu` stays
off by default; `affinity -> steer` was not re-run and stands at −1.8%
against a 5–6% spread. What changes is the advice around it: the README no
longer says tuning is harmful, it says the textbook configuration is what the
box boots with, what to check, and where — past eight queues' worth of
throughput or ~2,000 client connections on this host — the extra queues start
to pay.
