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
per direction outside the bound: a 5x understatement of the documented
sizing rule at the shipped defaults, 8x at the rig's tighter `recv_high`.
The rig photographed it: 1.48 MB pinned dead-static for five seconds
holding 278 of 512 arena buffers while `zl4_backpressure` read 17
(run 33397480566).

**Decision 2 (#26).** A zero-copy send completing with `-ENOMEM` — the
kernel's optmem accounting refusing more pinned pages, a transient,
load-dependent condition — sets a per-direction backoff flag and re-kicks;
`kick` then issues copying sends until a notification clears the flag.
Previously every non-peer errno closed the connection: four healthy
connections killed in the first second of the rig's phase A, counted as
`io_errors` (the counter the README says to investigate), errno visible
only at `log debug`. Counted by `zl4_zc_enomem`. A *plain* send's ENOMEM
still closes: it has no zero-copy accounting to blame. *(Annotated
2026-09-03, issue #59: the limit is not optmem. Read from v6.12,
`io_notif_account_mem` charges `(len >> PAGE_SHIFT) + 2` pages per
in-flight single-buffer `SEND_ZC` against `RLIMIT_MEMLOCK` through
`__io_account_mem`, and only when `ctx->user` is set, which
`io_uring_create` does only for a process without `CAP_IPC_LOCK`. At
v6.12 its one caller is the single-buffer `SEND_ZC` import and
`SENDMSG_ZC` charges nothing; at v6.17, this rig's kernel,
`io_send_zc_prep` charges both opcodes at prep — which is the 65 backoffs
below (61 on the 2026-09-03 re-run, 33751404727): the rig's coalesced
`SENDMSG_ZC` sends against the unprivileged runner user's memlock limit. A
root zl4 — the rental rig's — cannot see this errno on either kernel. The
decision stands as written: transient pressure, back off, never close.)*
*(Annotated 2026-09-04, issue #61: "until a notification clears the flag"
was, as built, one copying send. The refused send posts a notification of
its own — the kernel allocates it before the accounting that fails and
flushes it behind the error, `F_MORE` on the failure CQE — and that
notification cleared the flag; and `kick` cleared it whenever no whole
buffer was parked on the direction, which a refused send never parks.
Since the fix the flag is lifted by the notification of a send that pinned
pages, or by `kick` when no notification is owed on any slot; the refused
send's notification frees its slot and nothing else, and does not count in
`zc_copied`. `zc_enomem` still counts refusals, one per attempt: on a
direction with nothing else in flight the retry after the refused send's
notification is blind, by this decision's own escape clause — and on a
kernel that flushes no notification for a refused send (no `F_MORE` on the
failure CQE; neither 6.12 nor 6.17 is one) that direction retries at the
next kick with no copying send between, which is what `kick` always did
with nothing owed. The rig's phase F and the A/B are on #61.)*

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

## Results (before = run 33400639053 at `776fb58`, after = 33400743187 at `ec93638`)

**Prediction 3 was wrong in the good direction: +22.8% bulk throughput.**
Phase E before: 2033 MB/s median with `errors=1` on every pass — the ENOMEM
kill was claiming one of four *well-behaved* bulk connections. After:
2496 MB/s, `errors=0`, `zc_enomem=65` backoffs handled invisibly. Read the
number precisely: `runBulk` computes its rate from *intended* bytes, so the
before figure is inflated by its dead stream — the true before was lower
still, and the isolated accounting price prediction 3 named is strictly
unmeasurable in this A/B. What the A/B does measure is the end-to-end
difference with #26's tax in versus out, and that is at least +22.8%.
*(Annotated 2026-09-03, issue #59: neither number is a zero-copy number.
On loopback every zero-copy send is copied back at delivery —
`__netif_receive_skb_core` → `skb_orphan_frags_rx` → `skb_copy_ubufs`,
the deferred copy msg_zerocopy.rst documents — and the first reading of
`zl4_zc_copied` on this rig, zcrig.yml run 33751404727, was 24,775 of
24,775 sends. Phase E prices the pins, the notifications and a kernel
copy against the plain path's copy, on both sides of this A/B alike; the
comparison stands, and what it says about `zerocopy_min` on a NIC is
nothing.)* *(Annotated 2026-09-04, ADR-0023: on the NIC the same counter
reads 0.5–1.8% of sends and none of it is a copy — a bpftrace probe on the
rental's 6.12.88 counted zero calls to `skb_copy_ubufs` and no notification
completed with `success == false` while zl4 counted 91 of 10,210 sends
copied; the 91 are linked notifications, and `zc_copied`'s doc in
`src/metrics.zig` has the reading. The loopback reading above is
unchanged; a NIC value is read against that baseline.)*

**Two of the original review predictions came out wrong, and both are
stated here rather than folded.** The driving instruction predicted
`zl4_backpressure` would *rise* and `zl4_buf_exhausted` would *fall*.
Backpressure came out flat — 46 before, 45 after — because the fix
lengthens each pause rather than adding pauses; the counter counts entries,
not duration, and the pin-bounding evidence is the `zc_held` ceiling, not
the pause count. `buf_exhausted` did the opposite of falling (73 →
541,267), for two stacked reasons: the un-culled connections now genuinely
exhaust the arena, and the re-arm loop under exhaustion counts retries, not
waits (#28).

**Prediction 2 half held, and the half that failed found a new defect.**
The decoupled victims more than doubled (25.1k → 53.4k req/s, p50 629 →
274 µs, p99 1305 → 714 µs, zero errors both sides) *through* the very
exhaustion the fix unmasked: with the pressured connections no longer
culled, `bufs_held` sat at 504–511 of 512 for five seconds — the arena
genuinely gone — and per-connection isolation held anyway, which is the
outcome `recv_high` exists to buy. But `buf_exhausted` hit 541,267 in
fifteen seconds: the park/re-arm loop re-arms every parked receive each
iteration and takes a fresh `ENOBUFS` completion per conn per loop while
the arena stays dry. A backstop that spins ~100k no-op completions a
second (over the ~5 s the arena stayed dry) is its own small defect (#28).

**Prediction 1 failed for a reason outside this ADR's two fixes.** The
ENOMEM kills are gone (`io_errors` send-path lines: zero; the only warn is
the drain deadline), but every slow reader still died — now by
`idle_timeout` reap, because the pipeline-hostage freeze (`zc_held_up` =
827,506 bytes dead-static for six seconds while the blocked backend
withholds the notifications) starves their streams past the idle bound.
Surviving ENOMEM was necessary, not sufficient; the hostage cluster (#21's
territory) is what actually kills them.

**The abandonment criterion for Decision 1 does not bind.** Fin-mode
streams that escaped the freeze completed, and phase E's well-behaved
relays completed 23% faster than before; the streams that stopped
completing were frozen by withheld notifications on both sides of the A/B
— a pre-existing condition, not a pause the new accounting fails to
un-pause.

**One #21 sharpening, and one honest cost.** Phase D released the drain
the moment the peers died (~0 s), but phase C — where `beginClose` ran at
the reap *before* the peers died — stayed stuck at `conns_live=4` even
after killing them, only one of four in-flight sends completing with
`CONNRESET`, and the drain then re-ran its forced close every second
forever. Whether teardown began before or after peer death decides whether
the connection can ever free; recorded on #21. The cost: this fix keeps
pins alive longer (that is what honest accounting does), so #21's stuck
states are *more* reachable than before — the defect is older than this
change, but its window is wider until #21 is fixed.

Phases B (clean, 3.07 s) and the #24 window (128 corrupted bytes
reappeared, `zc_partial=178`) behaved as predicted: out of scope,
unchanged. Both decisions stand.
