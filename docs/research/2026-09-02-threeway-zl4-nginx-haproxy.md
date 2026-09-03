# The three-way: zl4 vs nginx vs haproxy, and the rest of the Linode batch (2026-09-02)

One rental (sg-sin-2, 16-core proxy + 32-core load host, Debian 13,
virtio-net over VPC, W=8), four programs: the final three-way comparison
(issue #40), A3's connection-distribution question, the 2026-08-31 knobs
leftovers, and the 6.12→7.1.8 kernel A/B (all issue #39). Predictions were
committed on both issues before any run; the tally below states the failures
beside the confirmations. Raw logs, configs and the drop ledger:
`docs/research/data/2026-09-02-linode/` — a stated deviation from #40's
letter (`data/<date>-threeway/`): one rental ran all four programs, so the
data landed in one directory named for the rental, and the harness lives in
`bench/` at cc72440 rather than being copied beside the logs.

Contenders: zl4 @ cc72440, nginx 1.26.3 (`stream`, dynamic module), haproxy
3.0.11 (`mode tcp`, `splice-auto` on — the parity rule is documented
best practice per contender, not least common denominator). Same cores, same
pinning, same NIC state per run, same backends and generators, one contender
at a time, contender order rotated across fresh invocations. Medians with
min-max; every gap is within one rotation.

## The headline table: work per core-second of proxy CPU

The primary figure (ADR-0016: at fixed concurrency, throughput ranks
latency at one load point; per-core ranks how much work a core does).

| workload | zl4 | nginx | haproxy |
|---|---|---|---|
| rr, 48 conns/gen (req/s/core) | **38,546** (37,397–38,979) | 25,422 (23,992–25,843, −34.0%) | 24,348 (23,103–24,550, −36.8%) |
| rr, 256 conns/gen — past the knee | **34,322** (32,265–37,776) | 20,737 (20,017–21,052, −39.6%) | 15,819 (15,328–16,098, −53.9%) |
| churn, 16/gen (conn/s/core) | **4,541** (4,443–4,835) | 3,919 (3,754–3,929, −13.7%) | 3,523 (3,319–3,557, −22.4%) |
| bulk, link-bound (MB/s/core) | 608 (584–610) | 509 (500–567, −16.3%) | **659 (655–673, +8.4%)** |

Throughput and latency sit beside it in the data directory's aggregated
logs; two rows matter enough to quote here:

- **bulk throughput is identical by construction** — all three relay
  ~883 MB/s ±2% because the virtio link is the ceiling (proxy CPU 16–22%
  in the aggregated runs). The per-core column is the entire comparison
  there.
- **past-the-knee tail: zl4 loses, badly.** At 256 conns/gen, worst-p99
  medians: zl4 161 ms (91–315, 71% spread) against nginx 64 ms and haproxy
  61 ms. See the tally. *(Did not reproduce on the 2026-09-03 rerun, same
  rig shape, different boot: zl4 35.6 ms (23.8–38.2) against nginx 42.0
  and haproxy 49.9, at 79–88% CPU. The p99 excursions that did occur were
  retransmit bursts on the path; the ~200 ms mode survives only at p99.9.
  Issue #45's step-2 comment has the per-run table; this row is one boot's
  number, not the rig's.)* *(And the p99.9 mode is predicted, not shown,
  to be connection setup rather than a tail: at c256 × 15 s each
  generator's 256 first exchanges — which carry the proxy's accept and
  upstream connect — are 0.11–0.24% of its samples, the region p99.9 is
  read from. On the CI rig, where the split was run, that cohort cut
  zl4's c1024 gap to haproxy from 2–3× to 1.14–1.19×; the share alone
  does not decide it — haproxy's cohort sits inside its steady tail
  there. A split rental would settle these columns; #45's H5 tally,
  ADR-0010's 2026-09-03 note. The c48 rows, at 0.02–0.03%, cannot be
  reading the cohort.)* *(And, from #52's burst rig later the same day,
  the cohort itself was mostly the kernel growing zl4's fd table — a
  `synchronize_rcu()` per doubling in a multi-threaded process, ADR-0022;
  at W=8 one table serves all eight workers, so the "same row" p99.9
  across all sixteen generators is predicted to be its eight doublings.
  The binary from 7c91656 pre-sizes it; the split rental will run that.)*

## The predictions tally (issue #40)

- **P1 CONFIRMED** — zl4 leads rr per-core by 34–40%.
- **P2 CONFIRMED** — churn: zl4 still leads and the margin narrows
  (14–22%), as the accept/close path is more kernel-bound.
- **P3 CONFIRMED — and it is zl4's loss.** haproxy's splice relays the same
  link-bound byte stream at +8.4% per-core over zl4; nginx, which copies in
  userspace as zl4 does, trails zl4 by 16%. The 16-chunk `sendmsg`
  coalescing does not close the distance to kernel-side splice on bulk.
- **P4 FAILED.** The prediction said zl4's bounded backlog and backpressure
  keep its past-knee tail at or below the others'. The opposite holds: zl4
  converts its efficiency lead into throughput while its p99 runs ~2.5x
  worse than either contender past the knee. The batching that wins
  req/core-s bills its latency exactly where the queues are longest —
  consistent with the knobs finding below, and the clearest lead this
  session produced for future work. *(Corrected 2026-09-02, issue #45:
  "bills its latency where the queues are longest" was the wrong
  mechanism. These same runs' own CPU lines show nginx and haproxy
  saturated at 95–96% while zl4 sat at 53–76% with the best p50 of the
  three and a ~200 ms-quantized deep tail *(the deep-tail clause is
  predicted to be the first-exchange cohort by the 2026-09-03 H5 reading
  below; no split has run on this rig)* — zl4 stalls
  with idle headroom at p99; it does not pay tail for throughput. The #45 loopback rig
  then measured the internal-machinery hypotheses at zero for the 64 B
  rr shape — buf_exhausted 0, cq_overflow 0, arena 2% occupied at c1024
  (`docs/research/data/2026-09-02-tail/`, CI run 33629660585) — leaving
  loss+RTO on the NIC path as the leading hypothesis for the next
  rental.)*

An honest one-line verdict: **zl4 is the most CPU-efficient of the three at
request/connection work by a wide margin, loses bulk efficiency to
haproxy's splice, and has the worst past-knee tail of the three.** *(The
2026-09-03 rerun kept the first two clauses — at c256 nginx and haproxy sit
−46% and −56% per core against zl4, at churn −25% and −30%, and haproxy
holds +23.8% on bulk per core — and reversed the third at
p99 on that boot; zl4's p99.9 stayed the ~200 ms mode while nginx's sat at
78 ms. "Worst past-knee tail" is boot-dependent at p99 and holds at p99.9.)*
*(Corrected 2026-09-03: the p99.9 columns at c256 are read at a 0.11–0.24% share,
inside each generator's 256 first exchanges (connection setup), and
on the CI rig, where the split was run, zl4's p99.9 gap was that cohort:
steady p99.9 39–51 ms per rep (medians 40.8 and 42.6) against haproxy's
32–38 (median 35.7), 1.14–1.19× on medians. So "holds at p99.9" is
predicted to be a statement about zl4's accept-plus-connect under a
4096-connection burst, unmeasured on this rig until a split rental; that
setup cost is real on loopback and is issue #52. #45's H5 tally.)*

## The rest of the batch (issue #39, tally in its comments)

- **A3 (P1 CONFIRMED / P2 premise failed).** Mid-run per-worker
  `conns_active`: the joint reuseport group's distribution is exactly the
  multinomial draw (c48: 80–111 per worker over the four rounds against
  σ≈9.2 predicted on a mean of 96; `ports` exactly 96 everywhere) — and it
  costs nothing here: joint↔ports per-core gaps are +2.1%/+1.6%, inside
  7–12% spreads, at both connection counts. There is no gap for the law of
  large numbers to shrink. On this rig the unevenness the hypothesis blames
  is present and free, which weakens it as the explanation for ADR-0002's
  loopback 11.3% without eliminating it — loopback at W=4 with roles
  sharing cores could price the same unevenness differently (ADR-0002
  addendum).
- **Knobs leftovers (P3 per-core half FAILED, P4 uninformative, P5's
  finding clause fired).** `napidefer` does not read as `defer` on
  per-core: it sits at napi's cost (−13.3% at 100 µs, −23.5% at 200 µs
  against defer) while buying p99 only at 100. The napi window barely
  matters at either load (already-compressed). And the deferral/poll family
  *improves* the past-knee tail rather than worsening it: defer p99 52 ms vs
  stock 75 ms at c256, napi@200 50 ms vs stock 112 ms at +7% throughput —
  the naive "deferral delays the flush when queues are longest" mechanism
  is inverted on this device, rhyming with the 8/31 load sweep.
- **Kernel A/B (P6 inconclusive by design limit, P7 held).** Same box, same
  userland, same binary: 6.12's own boot-to-boot per-core range
  (33.7k–44.9k) contains the 7.1.8 value (36.5k), so any kernel effect is
  below this rig's boot-to-boot variance — and no structural move in either
  direction exists. The three-way rr gaps reproduce on 7.1.8 (−30%/−35%),
  so zl4's lead is not kernel-version-specific. `SO_INCOMING_NAPI_ID`
  returns non-zero on this virtio-net on both kernels (napi_id 8215 on
  6.12, 8193 on 7.1.8 — probe script and outputs in the data directory):
  NAPI static tracking (6.13) is implementable against this device family,
  and every Track C feature is present by version on 7.1.8.

## What this points at next

1. **The past-knee tail** is now zl4's clearest measured weakness — and the
   deferral/poll results say the fix is not "flush sooner" reflexively: the
   kernel-side batching knobs bought tail latency past the knee. Where
   zl4's own 161 ms comes from (backlog depth? per-worker imbalance under
   saturation? send-side coalescing holding buffers?) is unprofiled.
   *(Profiling began 2026-09-02, issue #45: the tail accrues at 53–76%
   CPU, not at saturation; on the loopback rig the buffer machinery and
   backlog depth measured clean for this 64 B rr shape — buf_exhausted
   and cq_overflow zero, arena 2% occupied, data in
   `docs/research/data/2026-09-02-tail/` — and network-path loss+RTO now
   leads. The rig is `bench/tail.sh`; the NIC-path test needs the next
   rental.)* *(Rental done 2026-09-03: the p99 excursions are retransmit
   bursts, bidirectional on the path, triggered only in zl4 rows (the
   highest offered packet rate); the p99.9 ~200 ms mode is present in
   retransmit-free rows and is the open item. #45's step-2 comment.)*
   *(Closed 2026-09-03 as a tail question on the CI rig: the p99.9 mode
   there is the first-exchange cohort, and splitting it out cut the
   zl4-vs-haproxy c1024 p99.9 gap from 2–3× to 1.14–1.19×. The NIC rig's
   170–230 ms, at a 0.11–0.24% share, is predicted to be the same cohort
   and awaits a split rental. What remains is zl4's ~80 µs-per-connection,
   batch-serialised setup under a burst, issue #52. #45's H5 tally.)*
   *(And that remainder fell apart the same day: two thirds of the
   ~80 µs per connection was fd-table growth, six RCU grace periods in a
   1024-connection burst, gone with `presize_fds` (ADR-0022); what is
   left is a cohort median 1.0–1.3× haproxy's at 0.8× its CPU on that
   runner class (1.8× at c1024, 1.55× at c4096 and 0.8× at c512 on a
   faster one, later the same day:
   `docs/research/data/2026-09-03-burst/findings-run4.log`), and a
   batch that completes together because the completion ring is FIFO.
   #52's run-3 tally.)*
2. **Bulk vs splice**: the gap is 8% on a link-bound workload —
   `IORING_RECVSEND_BUNDLE` (Track C's largest structural candidate) is the
   io_uring-native answer to exactly this copy cost, measurable on any
   modern kernel. *(Corrected and measured 2026-09-02, ADR-0020: "answer
   to the copy cost" was loose — bundles remove per-buffer receive
   machinery, not the copies. Measured on CI same-job: 13x fewer CQEs and
   8–15% less CPU per byte on bulk, rr/churn unmoved; merged behind
   `recv_bundle`, off by default until a rental re-runs this comparison
   with it on.)*
3. The physical-NIC program stays deferred (#38); nothing here required it,
   and every number above carries the standing virtio caveat.
