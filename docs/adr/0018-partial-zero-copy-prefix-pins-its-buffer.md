# Zero-copy buffer corruption: pin the partial prefix, and a slot is busy until its notification

Issue #24, the last correctness defect in the zero-copy cluster: the rig's
byte verifier caught corrupted bytes delivered as valid TCP data in
**seven of fourteen** runs of the pre-fix code (128 bytes to 236 KiB per
run; `zl4_zc_partial` arming 91–1,015 times per run), always in phase A's
slow-reader regime, always first going bad 330–390 KiB into a stream.

**Two mechanisms, found in sequence.**

1. *The one #24 predicted:* a zero-copy send that consumes only part of a
   buffer leaves its sent prefix kernel-referenced until the notification
   while the buffer stays in the backlog; a later release before that
   notification lets the kernel refill pages still on the wire. Fixed by a
   pin count in the ring (`BufRing.pins`; a release while pinned defers to
   the last `unpin`, tested), pinned in `consume`'s partial branch and
   unpinned by the slot's notification (`Dir.zc_pin`).
2. *The one review found, and the measurement says was dominant:* `kick`
   picked a "free" slot by `zc[i] == NILB` — the chain — but a send that
   parks no whole buffer (the single-buffer partial, the common case)
   leaves the chain empty while its notification is still owed. Re-picking
   that slot aliases it: notification 1 releases send 2's in-flight chain,
   the same use-after-recycle by another path. This predates the pin work
   — it was reachable the whole time zero-copy has existed here. Fixed by
   `Dir.zc_pending`: a bit per slot, set at any zero-copy byte-count
   completion that owes a notification (success, partial, or error),
   cleared only by the notification; `kick` picks on that bit, never on the
   chain.

The measurement that separated them: five runs with the pin alone still
corrupted in two (14,848 and 20,920 bytes) — statistically
indistinguishable from the 50% base rate, and the abandonment criterion
this ADR set for itself. The review's trace then found mechanism 2. The
pin stays because its window is real (and cheap to hold shut); the pending
bit is the fix the numbers demanded. The verifier now also *names* the
corruption it finds: the byte pattern is invertible, so `slowread` reports
whose stream's bytes landed at the bad offset — any residual event
identifies its own source.

Nothing here adds an allocation site or per-connection memory beyond
`Dir`'s two new fields; the ring's side records grow by two bytes per
buffer at init. Chain ownership and the teardown invariant are untouched:
a pin or pending bit exists only while a notification is owed, and
`refs == 0` implies every notification arrived (both asserted at
`maybeFree`).

## Predictions, committed before the five-run measurement of the combined fix

1. Corruption goes to zero: every `slowread` in five runs reports
   `corrupt=0`. Base rate across all nineteen runs without the pending bit
   is nine corrupt of nineteen, so five clean runs is ~4% likely by luck.
2. `zl4_zc_partial` keeps arming (> 0): the hazards still occur, defused.
3. Nothing resolvable in throughput within these runs' phase E band
   (1617–1951 MB/s this runner era).
4. `bufs_held` returns to zero at idle in every phase, and the stale
   counters stay zero.

What would make us abandon this: a post-fix run with `corrupt > 0` — and
the corrupt-id line it prints now says where to look next.

## Results (runs 33463555610, 33463561900, 33463568397, 33463574753, 33463581401)

All four predictions met, five runs for five. `corrupt=0` in every
phase A and phase B verification — against a nine-of-nineteen base rate,
~4% likely by luck. `zl4_zc_partial` armed 246–1,122 times per run: the
hazards keep happening and keep being defused, which is the counter doing
its job. Phase E sat at 1602–1749 MB/s, straddling
the floor of the runner era's 1617–1951 band (a 0.9% undershoot at the
low end, which two samples cannot resolve — prediction 3 asked for
nothing resolvable, and nothing is). *(Annotated 2026-09-03: no loopback
phase E is zero-copy delivery — every send there is copied back at
delivery, ADR-0017's note of the same date; the band is a regression band,
not a zero-copy price.)* `bufs_held` returned to zero after every hold phase — no
deferred release leaked — and the stale counters stayed zero throughout.
The corrupt-id classifier never had anything to name. Both mechanisms are
closed; the verifier that found them stays in the rig as their permanent
regression test.
