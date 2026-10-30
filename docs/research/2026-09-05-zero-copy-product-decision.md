# Issue #77: zero-copy product evidence and proposed acceptance gates

Status: **proposal for review, not a product decision or execution contract**.
[Issue #77](https://github.com/cyljacky02/zl4/issues/77) remains open. Four
notification slots stays the production default, `zerocopy_min` stays off by
default, and the README continues to recommend starting at 64 KiB. No new
infrastructure, probe implementation, 16-slot variant, or coalescing policy is
authorized by this note.

*(Annotated 2026-10-30.)* The product decision this note prepared is
[ADR-0026](../adr/0026-retain-four-zero-copy-notification-slots.md): retain
four slots. The NIC payoff sitting found that eight engaged but failed the
value gate, the case step 5 below names.

## Existing evidence

The [NIC intervention record](data/2026-09-05-linode/README.md) establishes
that four slots materially contributes to the 32 KiB share loss. At that
threshold, median slot loss fell from 0.452 to 0.046, and median paired share
gain was 0.395. The descriptive efficiency gain was 8.6% against 32 KiB/four
slots, with throughput within 0.5%. That root/CAP_IPC_LOCK bulk run did not
price unprivileged operation or non-bulk latency. It did not measure 64
KiB/eight slots.

The [CI artifact inventory and comparison](data/2026-09-05-zc-product-evidence/README.md)
preserves the latest matching rig, run 33930350663, plus the preceding failed
run's console output. The latest run used Linux 6.17.0-1022-azure, Zig 0.16.0,
one worker, a 16 MiB arena, 256 KiB `recv_high`, and a 64 KiB threshold for
phases A-F. Phase G uses a separate 16 KiB listener. Four ran before eight;
phase A starts were 86 seconds apart. This is one block-ordered observation,
not an interleaved performance experiment.

| Observation in latest rig | Four slots | Eight slots |
|---|---:|---:|
| A: slow-reader verified bytes / corrupt bytes | 34,440,704 / 0 | 42,248,192 / 0 |
| A: slow-reader errors / proxy timeouts | 6 / 6 | 5 / 5 |
| A: independent victim req/s; errors | 26,021; 0 | 26,988; 0 |
| A: victim whole-run p99 / p99.9, us | 1,092 / 3,304 | 1,302 / 5,845 |
| A: sampled peak arena buffers / 512 | 393 | 501 |
| A: final buffer-exhaustion counter | 0 | 62 |
| B: live connections / buffers eight seconds after RST | 0 / 0 | 0 / 0 |
| C: live connections / buffers after idle reap, peers silent | 4 / 170 | 1 / 20 |
| C: live connections / buffers five seconds after peer death | 0 / 0 | 0 / 0 |
| D: alive eight seconds after SIGTERM, three-second drain timeout | yes | yes |
| D: exits after peer death | yes | yes |
| F: 2,048 KiB hard memlock; ENOMEM refusals | 3,402 | 3,163 |
| F: generator errors / final io_errors | 0 / 0 | 0 / 0 |
| F: MB/s, one sub-second loopback sample | 1,891 | 1,753 |

All 14 final proxy logs have zero live connections, held buffers, held-chain
bytes, stale counters, io_errors, bundle_desync, cq_overflow, and sq_full.
This is eventual cleanup after the rig's interventions, not timely cleanup
while peers remain silent. Refused-notification accounting identities are
zero in phases E/F; phase F's no-slot counter and histogram remain zero.

The whole-run victim tails are 19.2% / 76.9% higher for eight in this observation; phase
F's rate is 7.3% lower. These are reasons to measure, not causal regression
verdicts: there is no matched repetition or plain-path victim baseline, the
slow-reader stalls equal the idle timeout, and neither CPU cost nor opcode
mix is measured. Loopback cannot establish a NIC zero-copy performance gain.
The preceding run failed only when its then-stricter phase G demanded an
eight-slot fallback that did not occur. Its A-F findings remain evidence;
a later green status does not retroactively validate its performance.

The [predecessor's eight-slot phase A](data/2026-09-05-zc-product-evidence/README.md#predecessor-and-limitations)
also recorded 12 steady exchanges from 12 independent victim connections
completing in one cluster at `t:+6100ms`, despite `errors=0` and a steady
p99.9 of `3223us`. All 12 recorded latencies saturated at approximately
4.295 s because the generator clamps them to `maxInt(u32)` nanoseconds:
these are lower bounds, not exact durations. The printed `span:0ms` is
limited to millisecond resolution. This is adverse isolation evidence the
initial summary omitted, but neither a causal eight-slot regression verdict
nor identification of the stalled component. It shows why zero errors and
p99.9 alone cannot exclude severe stalls affecting a small fraction of
exchanges; their acceptance treatment remains unresolved below.

## Memory and observation limits

[Conn's layout test](../../src/tcp.zig) asserts 152 versus 184 bytes. The
[worker](../../src/worker.zig) allocates a TCP pool at startup, including when
zero-copy is off; [Pool.init](../../src/pool.zig) initializes every slot.
For W workers, the allocated count is W * max(16, ceil(max_conns / W)). The
increment is 32 bytes per allocated slot before mapping-page rounding:
exactly 2 MiB at 65,536 slots, 32,000,000 bytes (30.52 MiB) at 1,000,000 slots,
or 32 MiB at 1,048,576 slots. The issue/ADR's '+32 MiB at one million' is an
approximation, not exact decimal-million arithmetic.

Do not equate `recv_high`, `zc_held`, occupied arena buffers, and kernel
memlock charges. In [tcp.zig](../../src/tcp.zig), `consume` leaves whole
zero-copy chains in `Dir.queued` until notification. Partial prefixes use
`zc_pin`/buffer pin counts, subtract their sent bytes from `queued`, and are
not included in the returned whole-chain byte count added to `zc_held`.
A small pinned prefix can retain an entire buffer. Receives already in flight
can also complete after `pauseRecv` requests cancellation. Thus this is a
backpressure threshold per direction, not a proved exact physical-memory
ceiling of `recv_high` bytes per connection.

The rig's 'outside recv_high accounting' caption and config's '8x what
recv_high sees' comment describe the old defect, not a current measurement.
Its aggregate one-second gauges cannot prove a per-direction ceiling or count
simultaneous notification slots. Phase A sampled only the first 15 seconds;
four's generator ran 26.60 seconds. Startup proves the eight-slot artifact,
not that slots 4-7 were occupied during every safety scenario. Treat that
coverage as unproven until directly observed.

Kernel facts and source-version qualifications are collected separately in
[the kernel contracts note](2026-09-05-zero-copy-kernel-contracts.md). It
qualifies two older ADR explanations: CAP_IPC_LOCK bypasses this accounting
refusal, not every possible ENOMEM; loopback's deferred-copy path means
waiting on silent peers is not itself proof of already-delivered payload
remaining pinned in their receive queues. The CI observations stand, but the
specific source of the outstanding references was not traced. No ADR is
amended or lifecycle fix authorized by this evidence note.

## Agreed product inputs for bounded validation

The following product inputs were approved during review. They define the
scope of a future validation contract; they do not authorize implementation,
CI dispatch, paid infrastructure, promotion, or shipping.

- Use a production-sized arena of `8192 x 32 KiB = 256 MiB` per worker, with
  `recv_bundle` off for the initial promotion evidence.
- Validate 10 concurrent slow-reader connections and 16 independent victim
  connections per worker. This is the supported validation capacity, not a
  claim about arbitrary `max_conns`.
- Apply retained-buffer headroom to the shared arena: combined occupied
  buffers across both directions must stay at or below 75% (`6144` of
  `8192`). Report each direction separately and count cross-direction buffer
  ownership only once in the combined total.
- Keep the 16 MiB arena exhaustion fixture as a separate adversarial test.
  It may exceed the 75% headroom, but it must still satisfy byte-integrity,
  victim-latency, recovery, and cleanup requirements; it is not a supported
  capacity result.
- For the local 64-byte mixed-traffic validation profile, every first and
  steady independent-victim exchange must complete within 100 ms, with zero
  violations. Outstanding requests at the deadline and clipped latency
  records count as violations. This objective does not automatically apply
  to larger messages or WAN deployments.
- If graceful drain remains blocked by silent peers, issue a supervisor hard
  stop at 15 seconds after `SIGTERM`. Require the old process to have exited
  and the replacement to pass a byte-verified exchange by 30 seconds after
  `SIGTERM`. Record exit, bind/readiness, and verification times separately;
  pending zero-copy references are not assumed to be freed by the stop.

The retention limit is a measured acceptance rule, not a statically proved
bound. The evidence must still account for partial-prefix pins, whole-chain
ownership, receives completing after `pauseRecv`, and kernel charged pages
separately.

## Proposed gates

The following numerical margins are **new engineering proposals**, not
precommitted thresholds from #65 and not conclusions fitted to the above
single CI pair. Review them before collecting decision measurements. A
missing metric or unarmed scenario is 'not established', never zero or pass.

### 1. Safety and memory

- Require zero corrupt bytes, stale completions, unexpected io_errors,
  bundle_desync, cq_overflow, and sq_full in every valid safety row.
- Separate a FIN/recovery scenario from intentional timeout/RST scenarios.
  For recovery, use a 6 s stall with a 60 s idle timeout and a 60 s harness
  deadline; all ten 8 MiB streams must verify fully, without errors. Retain
  the original short-timeout phase separately; do not classify its deliberate
  timeout victims as unexplained zero-copy connection loss.
- Require zero independent-victim errors and apply the latency gates below.
  Record exhaustion counts and durations rather than requiring zero
  exhaustion in a deliberately exhausted arena.
- Before any promotion, derive a per-direction retained-buffer bound including
  partial-prefix pins and completions arriving after pause. Measure unique
  retained buffers and charged pages separately, and demonstrate that bound
  at the agreed concurrent-slow-reader capacity. Do not invent an overshoot
  allowance from the current aggregate samples. This numerical memory budget
  remains an explicit blocker, not a waived gate.
- The proposed connection-state budget permits only the existing +32 bytes
  per allocated slot for eight. Any added coalescing state, queue, timer,
  allocation, or larger buffer arena needs its own budget and justification.

### 2. Unprivileged fallback

Reuse phase F, adding only missing coverage: recorded UID/capabilities and
soft/hard limits, separate SEND_ZC/SENDMSG_ZC engagement, kernels with the
6.12 and 6.17 accounting behavior, and recovery after competing pins release.
Try hard limits of 2 MiB and 8 MiB, plus an adequately provisioned case
calculated from measured charges rather than assuming 8 MiB is sufficient.
A kernel/opcode case with no refusal is not evidence of ENOMEM recovery.

Require byte-complete error-free streams, a positive refusal count in the
intentionally constrained case, correct failed-notification accounting, and
resumed successful zero-copy submissions after pressure releases. At the
same limit/workload, proposed median paired CPU per byte and elapsed-time
ratios must each be <=1.05 against four. Record refusals per transferred GiB;
a smaller refusal count alone does not prove lower CPU cost. The adequately
provisioned case must have zero refusals. Guidance must not require root as
the only way to use the feature.

### 3. Teardown and rollback

Reuse phases B-D, plus missing higher-slot/failed-notification overlap and
both relay directions. Directly prove pending slots above index 3, partial
pins, and matching send cancellation were exercised. Require zero live
connections, held buffers and held-chain bytes within 5 s after peer death,
and process exit within 5 s after peer death during drain, in every valid
row. These are proposed test tolerances, not kernel timing guarantees.

Both current layouts fail a 'must exit by drain_timeout with silent peers'
contract. The approved operational choice is to accept peer-dependent
graceful drain with a tested supervisor procedure: issue a hard stop at 15 s
after `SIGTERM`, then require old-process exit and a byte-verified exchange
through the replacement by 30 s. Record interrupted connections and actual
milestones. This is an observable recovery contract, not a kernel timing
guarantee, and it does not permit freeing referenced pages early. If that
procedure cannot meet the deadline, promotion is blocked or a separate
lifecycle design is required. Merely retaining four does not remove this
limitation.

Rollback has two distinct operations: disable zero-copy in config to stop
future zero-copy submissions under the existing restart workflow, and return
to the four-slot artifact to remove extra connection-state cost. Neither
operation promises to free already pending pins immediately. Test config
compatibility, startup slot/threshold proofs, the actual service restart,
port readiness, and post-restart byte integrity. Preserve zero-copy-off and
64 KiB guidance unless separately decided.

### 4. Performance and measurement validity

Use [ADR-0010](../adr/0010-benchmark-methodology.md): interleave contenders
within repetitions, rotate who leads, and decide on medians of paired ratios,
not ratios between separately collected medians. Proposed minimum: three
clean matched rounds for a three-contender comparison, each contender leading
once; extend to at least one full rotation for larger comparisons. Retain
every attempted row. Precommit row duration, load, concurrency, CPU placement,
and warmup.
Opening/closing plain-path throughput drift must be <=10%; missing metrics,
generator failures, or health-counter failures invalidate a performance row
but remain reported safety findings. Fewer than three clean rounds is
inconclusive; do not keep retrying until a desired result appears.

Primary comparison is 64 KiB/eight versus 64 KiB/four, with zero-copy-off as
the control. A 32 KiB option is a separate threshold claim, compared against
both 32 KiB/four for mechanism and 64 KiB/four for product value. Do not
attribute a joint threshold/slot change entirely to slots. Coalescing, if
specified, uses four slots at the same threshold for its isolated comparison.

- On the targeted NIC bulk workload require median paired MB/s per proxy CPU
  core >=1.05 of the baseline and improvement in all three rounds, with
  median paired throughput >=0.98. Share/slot loss explain engagement but
  are not the product payoff.
- For each non-bulk shape require median paired throughput >=0.98 and CPU
  per completed operation <=1.05 of baseline. Require median paired first
  exchange p99, steady p99, and steady p99.9 <=1.05, with no valid round >1.10
  on those latency ratios. Apply the same limits to independent victims in
  mixed traffic. Also report whole-run percentiles and slow-sample clusters.
- Resolve how severe slow-sample clusters affect acceptance before approving
  the experiment contract. The predecessor's saturated victim latencies show
  that the percentile gates alone cannot establish isolation. Review the
  acceptable duration, frequency, and affected-connection count, including
  how saturated records constrain a verdict. A clipped duration is a lower
  bound, not evidence of compliance with an upper limit. No cluster budget
  or automatic pass/fail rule is selected here; reporting clusters is not
  a substitute for that product input.
- Start with 64 B control, 16/32/64/128 KiB exchanges, paced bursts,
  low/high concurrency, mixed bulk plus RR, slow readers, and churn. Specify
  actual message schedule and sample counts before execution; ensure the
  selected tail percentile has enough observations. Do not average quantiles
  across generators; preserve the existing worst-generator/cohort convention.
- At zero-copy-off, compare both compiled layouts for memory/cache effects
  with the same non-bulk regression gates. Check supported recv_bundle
  combinations explicitly or constrain the recommendation's scope.

### 5. Coalescing admission

`kick` already gathers queued chunks (MAX_IOV=16, MAX_SEND=1 MiB scan target).
An additional policy needs a maximum holding delay, flush conditions for
small exchanges/EOF/backpressure, a retained-memory bound, and a predicted
reduction in slot turnover at the same threshold. Waiting for bytes that
only arrive after a response must never deadlock request/response traffic.
Compare a precise policy, not the word 'coalescing'; no implementation is
selected here. If it cannot fit the latency/memory gates, record why it is
not admitted instead of silently substituting eight or widening the cap.

## Ordered next steps and outcome

*(Annotated 2026-10-29: the
[payoff-first amendment](2026-10-29-issue77-nic-payoff-first.md) moves the NIC
payoff ahead of steps 2-3, so step 4's "Only after those gates pass" no longer
describes the order. Step 5's outcome rules are unchanged.)*

1. Turn the agreed product inputs into a separately reviewed experiment
   contract, including the remaining measurement mechanics and severe-cluster
   acceptance details. These are product inputs, not tasks for a rental.
2. Prepare a separately reviewed off-rental evidence patch limited to the
   identified gaps: higher-slot occupancy/lifetime traces, per-direction
   retained-buffer accounting, FIN recovery decoupled from idle reap,
   capability/limit/opcode provenance, matched ordering and strict verdicts.
   Reuse the existing rig's byte verifier, phases, and generators.
3. Run safety/memlock/rollback validation on available Linux infrastructure.
   Loopback may validate correctness, never NIC savings. No new job or probe
   was launched for this note.
4. Only after those gates pass, finalize a bounded NIC experiment contract
   and obtain separate explicit authorization for any paid infrastructure.
5. Any safety failure blocks promotion. Unarmed, missing, or mixed evidence
   leaves #77 open with four as the interim default. A valid candidate that
   misses the agreed value/regression gates does not earn promotion; retaining
   four is then a legitimate product choice with its known costs. If multiple
   candidates pass, compare retained memory, operational burden, and measured
   benefit explicitly before writing a separately reviewed decision. Passing
   these proposed gates alone does not authorize shipping or closing #77.
