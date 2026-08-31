# Zero-copy pins count against `recv_high`; ENOMEM means back off, not close

Two defects from the zero-copy defect cluster (issues #20 and #26), found by
code reading and confirmed by the byte-verifying rig (`bench/zc.sh`,
ADR-0006's counters, the `zl4_zc_*` gauges). Fixed together because the
first is masked by the second: the ENOMEM kills free a pressured
connection's pins within a second, so the accounting gap never gets to
finish exhausting the arena.

**Decision 1 (#20).** A buffer parked on a zero-copy slot chain stays in
`Dir.queued` until its notification arrives; the notification path settles
`queued` with the released bytes and becomes an un-pause site. Previously
the bytes left `queued` at the byte-count completion — pinned relay memory
invisible to `recv_high`, up to 4 slots x 16 chunks x `buffer_size` = 2 MiB
per direction outside the bound, a 5x understatement of the documented
sizing rule. The rig photographed it: 1.48 MB pinned dead-static for five
seconds holding 278 of 512 arena buffers while `zl4_backpressure` read 17
(run 33397480566).

**Decision 2 (#26).** A zero-copy send completing with `-ENOMEM` — the
kernel's optmem accounting refusing more pinned pages, a transient,
load-dependent condition — sets a per-direction backoff flag and re-kicks;
`kick` then issues copying sends until a notification clears the flag.
Previously every non-peer errno closed the connection: four healthy
connections killed in the first second of the rig's phase A, counted as
`io_errors` (the counter the README says to investigate), errno visible
only at `log debug`. Counted by `zl4_zc_enomem`. A *plain* send's ENOMEM
still closes: it has no zero-copy accounting to blame.

## Predictions, committed before the measurement

The A/B is two consecutive commits on one branch — this harness/prediction
commit (before) and the fix commit (after) — each run by the `zc-rig`
workflow on the same runner class, phases A–E.

1. Phase A slow readers survive: client-side `errors` drop from 9–10 to ~0,
   `verified` rises to ~80 MiB (all ten streams complete), zl4 `io_errors`
   0, `zc_enomem` > 0.
2. With #26 no longer culling the pressured connections, the pins grow
   further than before — and the per-connection bound now sees them:
   `zl4_backpressure` rises, and each direction's pinned bytes are bounded
   near `recv_high` once the pause engages. `buf_exhausted` stays 0 for the
   decoupled victims and their error count stays 0.
3. Phase E (bulk x3 through the ZC listener, well-behaved readers): some
   throughput price from pausing receives earlier, predicted within 15% of
   the before number. A larger regression would surprise and would argue
   for a higher un-pause threshold rather than reverting the accounting.
4. Phases B–D (#21) and the #24 window are out of these fixes' scope and
   should be unchanged: hold and drain still confirm, `zc_partial` still
   arms.

What would make us abandon Decision 1: relays that stop completing in
phase A's fin mode (a pause that nothing un-pauses), or a phase E price far
past the prediction. Decision 2 has no abandonment case short of the
fallback itself failing — killing connections on transient pressure is not
defensible once seen.

## Results

*(To be appended from the before/after `zc-rig` runs.)*
