# Reject the 6.12 two-stage wait: a 19x syscall cut that buys zero CPU

Kernel 6.12's `IORING_FEAT_MIN_TIMEOUT` lets `io_uring_enter(EXT_ARG)` hold a
wait open for a window `t` collecting completions toward a batch, then — if the
window expires empty — keep waiting for the first completion until an outer
bound `T`, with no context switch on the transition. Folded into zl4's loop
(`min_wait <us>`), the window becomes a batching stage in front of every wait
and the maintenance tick becomes the outer bound, replacing the permanently
armed `IORING_OP_TIMEOUT` (`armTick`, `src/worker.zig:1002-1013`) — one SQE, CQE and
dispatch per `tick_ms` per worker gone, an empty wait's ETIME standing in for
the tick at idle. *(Line reference corrected 2026-09-02: `:497` was exact
when written, pushed down by the recv-bundle work for issue #43; `armTick`
itself is unchanged.)* *(Line reference corrected 2026-09-03: `src/worker.zig:519` was exact when written or when last corrected and had drifted 20 lines by the time `Worker.reserve` (#54) moved code above it; re-verified at `src/worker.zig:557`.)* *(Line reference corrected 2026-11-01: `src/worker.zig:557` had drifted onto `self.sessions.deinit()` in `Worker.deinit`, pushed down mostly by the Issue 77 evidence instrumentation (2026-09-07/08); `armTick` is at `:702`, unchanged.)* *(Line reference corrected 2026-12-21: the primary anchor `src/worker.zig:836-845` had drifted to begin on a closing brace; `armTick` is at `976-987`, unchanged. Re-verified at the new lines.)*

**Decision: rejected.** The mechanism works exactly as designed — that was
never the question after the kernel profile. It fails because the syscalls it
removes were already free, so its latency window buys nothing and costs the
closed loop real throughput. The criterion, committed on issue #36 before the
first run: adopt only if some window gives cqes/enters ≥1.5x AND a p99 penalty
≤10% AND CPU per request down ≥5%. Both windows pass the first two (15.7x; no
p99 penalty at all) and fail the third by its whole margin (−0.4% / +0.3%) —
and that third gate is ADR-0011's bar, which is the one that matters.

## The measurement

Issue #36 carries the predictions, committed before the first run, and the full
tally. Implementation and rig are archived on branch `bench/min-wait`
(`b2e4453`): the knob, a two-stage `enter` wrapper (std's hardcodes the
sigmask-size argument that `EXT_ARG` repurposes), a unit test pinning the
kernel's three wait behaviors, and `bench/minwait.sh` running off/200µs/50µs
in one CI job so every comparison is same-population. Three runs on kernel
6.17, one worker, 50 conns × 64 B rr, medians. Two deviations from the plan as
committed on the issue, stated: the issue's setup said `workers = nproc`, and
the rig ran **one worker** (the zc-rig precedent — it concentrates every
completion on one ring, which is the cleanest batching signal and the
strictest test of the latency cost; the per-worker mechanism is
worker-count-independent); and the issue said the measurement workflow would
merge with this ADR, but `minwait.yml` references a knob `main` does not
carry, so it stays on the branch with everything else.

| | off | `min_wait 200us` | `min_wait 50us` |
|---|---|---|---|
| cqes/enters | 6.3 | **99.7** | **98.6** |
| enters per 10 s | ~272k | ~14.3k | ~16.1k |
| jiffies per 1k requests | 1.971 | 1.964 (−0.4%) | 1.977 (+0.3%) |
| rr req/s | 43,020 | 35,754 (−16.9%) | 39,597 (−8.0%) |
| rr p50 | 1151 µs | 1390 µs | 1212 µs |
| rr p99 | 1899 µs | 1734 µs | 1820 µs |
| bulk MB/s (median of 3×3) | 1928 | 1386 (−28.1%) | 1469 (−23.8%) |

At idle the accounting is exact: the tick's 4 SQE+CQE rounds per second per
worker become 4 `zl4_wait_timeouts`, enters unchanged — the housekeeping
(idle reap, listener revive, drain deadline) survives losing the tick op, and
that was verified per-variant, not assumed.

## What the numbers say

- **The batching is spectacular and worthless.** Both windows converge on ~99
  CQEs per enter — the closed loop convoys all 50 connections into each wake —
  and cutting enters 19x moved CPU per request by less than half a percent.
  This is ADR-0011's "it is not syscall overhead" with a direct A/B behind it:
  remove 95% of the wait syscalls and nothing changes, because ~95% of the
  budget is the TCP packet path the window cannot touch.
- **Two predictions failed, and they failed in opposite directions.** p99 was
  predicted to degrade with p50; it *tightened* instead (batching smooths the
  tail while shifting the whole distribution right), so the Track C question —
  the kernel-feature table this experiment came from, quoted on issue #36 —
  of "does it hurt p99" gets a clean no. Bulk was predicted to drop 0–15% and
  dropped 24–28% — at ~60k CQEs/s the window stalls the send pipeline on
  every wake, and that price alone would sink the default even if rr broke
  even.
- **The tick replacement is real and worth nothing.** Four wakeups per second
  per worker cost the same either way; only the bookkeeping moved columns.

## What would reopen this

A workload where the *wakeup count itself* is the cost — thousands of mostly
idle workers, or a power budget — none of which is this proxy. On zl4's own
terms the only reopening evidence would be a profile showing enter overhead
grown to real single digits, and the 2026-08-31 kernel profile shows the
opposite. `IORING_RECVSEND_BUNDLE` (Track C, 6.10) remains the structural
change that could actually move the packet-path budget; it is unrelated to
this wait shape and unaffected by this rejection. *(Measured 2026-09-02:
it does — a 13x CQE cut and double-digit CPU-per-byte savings on bulk,
where this ADR's 19x enter cut bought nothing. ADR-0020 has the numbers;
the contrast between the two results is the cleanest evidence yet for
which per-op costs are real.)*

**`sqpoll` removed, 2026-11-01 (#99, ADR-0027).** `sqpoll` was the other knob whose purpose was to take `io_uring_enter` off the hot path. A kernel thread per ring polls the submission queue, which burns a core per worker. It was never measured, and it never took effect. The kernel refuses `IORING_SETUP_SQPOLL` together with `DEFER_TASKRUN` with EINVAL, so `sqpoll on` always went to the basic-ring retry: it ran without SQPOLL and also lost `SINGLE_ISSUER`, `DEFER_TASKRUN` and `SUBMIT_ALL`. This ADR's measurement says the mechanism buys nothing even when it works: removing 95% of the wait syscalls moved CPU per request by −0.4%. The knob, its `sqpoll_idle` companion and `share_wq` (parsed, never applied) are gone, and a configuration that names them fails as an unknown directive. Bringing SQPOLL back would need a ring mode without `DEFER_TASKRUN`, and a measurement plan.
