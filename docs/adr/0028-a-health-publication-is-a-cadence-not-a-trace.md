# A health publication is a cadence, not a trace of every operation

Run 7 is the first acquisition whose actors carried real traffic, and every
health producer in it exhausted its journal inside the row. `v1.health` and
`v2.health` published 78,907 and 85,818 frames a second, filled a 256 MiB
preallocation with a sticky overflow flag set, and stopped publishing about
six seconds into a ten-second row. The proxy's live wire filled its own
128 MiB at +3.085 s, and its record ring — a separate limit — was exhausted at
+1.112 s after 575,408 dropped records. None of this is a tuning failure. Both
wires emit a frame per socket operation or per loop phase, so the weight of
the evidence is a property of the offered load, and no capacity survives a
load that is free to double.

ADR-0027 assumed the other thing. It judges a component by the interval
between two consecutive publications by its producer, against a bound the plan
declares before the run — which is a statement about a producer that publishes
*on a schedule*. Handed a per-operation trace instead, the criterion reads a
median interval of 1.6–6.0 µs against a 250 ms deadline: loose by five orders
of magnitude, and still breached once each by `bv1`, `bv2` and `slow`. A bound
that admits a 40,000× slowdown is not evidence of health.

## The decision

**A per-operation trace and a health publication are different objects, and
the wire that answers §5 is the second one.**

- **The collector hands each cadenced producer a publication cadence**, the
  way it already hands it the run epoch and for the same reason: a producer
  that chose its own would be choosing how much evidence it owed. It is
  declared per component kind in the acquisition plan (`health_periods`),
  passed on the command line (`--health-period-ns`), carried in the component
  roster, and **echoed in every frame**, where the decoder requires it to
  equal the declared value.
- **A producer that states no cadence may not have one declared for it**, and
  that absence is checked rather than assumed. Two kinds are in that position
  for different reasons: the collector's sampler keeps its own period, and the
  proxy's live wire is not cadenced yet. Declaring a period for either would
  put a number in the plan that no decoder can check against a wire, which is
  the favourable reading this criterion exists to prevent, so `decode_proxy`
  refuses a binding that carries one.
- **A frame is published when at least one period has elapsed since the last
  one.** Everything else is elided, and the producer counts the elisions in
  `suppressed`, so a reader can tell a cadence sample from a complete trace
  rather than having to assume.
- **The cadence may never elide what a later snapshot cannot recover**: the
  two lifetime boundaries, an observed error, a failed operation, and the
  measurement-gate transitions. Cumulative counters ride every frame, so a
  suppressed interval's errors still surface in the next published one; an
  error *phase* would not, which is why that list is explicit and checked.
- **Every frame states the producer's own wait state** (`waiting`) instead of
  leaving a reader to reconstruct it by pairing `wait_enter` with `wait_leave`.
  Under a cadence either half of a pair can be elided, and a decoder that
  paired them would have to choose between refusing every bounded wire and
  inventing a state it never observed. The only thing left to check is that a
  frame announcing a transition agrees with itself.
- **The cadence is at least as tight as the bound**, checked at the plan gate
  and again in the binding. This is the rule ADR-0027 already applies to the
  collector's sampler, now applied to every producer the collector configures.
- **The actor wire is schema version 2 and version 1 is refused**, not
  tolerated. Version 1 is the unbounded wire; accepting both would let a
  producer that cannot cover a row present itself as one that can.

## Why the echo is not the circularity ADR-0027 rejected

ADR-0027 rejected letting the plan declare a bound *equal* to the sampler's
period and then checking the sampler against it: the check verified a number
it had just supplied. The cadence is a different shape. The plan declares a
period and a bound with the period no looser, the producer is *given* the
period, and what the bound is then measured on is the observed interval
between two publications — which a stalled producer misses whatever cadence it
was given. The echo establishes only that the wire is a sample of the declared
density rather than of some other one; it does not establish punctuality, and
nothing about it can make a late producer read on time.

The collector remains the one exception, for the original reason: its sampler
keeps its own period, declared in `capture.record` rather than in the plan,
because a sampler handed the number it is judged by establishes nothing. The
plan gate refuses a plan that declares a cadence for it.

## The capacity model

Bounded storage here is arithmetic, not a bigger file.

A producer publishes from launch to exit. The harness bounds that span by the
settle it waits out plus the row's own `harness_deadline_s`, so at a declared
period `P` the cadence costs `ceil(span / P) + 1` frames. A frame is at most
2064 bytes — `append` serialises into a 2048-byte scratch buffer and flags
rather than growing it, plus the 16-byte length/commit pair at the 8-byte
frame alignment — so the cost is computable before the run, and the plan gate
refuses a period whose cadence frames would take more than **half** the
journal's 256 MiB.

The other half is the budget for the frames the cadence may never elide. Their
count is a property of the run and cannot be precommitted, so the model does
not pretend to bound it; what it does is keep the cadence from consuming the
budget, and leave overflow past it fail-closed.

On the row the harness declares today — a 60 s harness deadline plus a 5 s
settle — that floor is a period of about 1 ms, which is 250× tighter than the
generator bound it has to sit under. A 10 µs cadence is refused, and so is the
per-operation wire it replaces.

## Overflow was carried and constrained nothing

Reviewing this change found the hole that made the capacity exhaustion silent.
`producer_flags` — the wire's own sticky bits, 1 for overflow or an encoding
failure and 2 for a clock fault — was copied into every health row and read by
nothing. Run 7's `v1` and `v2` both set bit 1, and both would have read
`healthy` over the prefix they did publish.

A positive claim rests on exactly the two things those bits deny: that the
producer kept publishing, and that the timestamps its punctuality is measured
on are its own. A flagged producer is now `unknown`, with
`producer-publication-fault` as the reason — not `unhealthy`, because what is
faulty is the evidence and not the component. An observed error still outranks
it: a wire that recorded a fault and then overflowed reports the fault.

## What this does not establish

- **No row, no verdict, and no measurement of the new wire.** No acquisition
  has run under a cadence. That the bounded producer elides what it should and
  keeps what it must is demonstrated in the suite, on Linux, over a
  constructed burst; that a real generator under real traffic covers a real
  row at 1 ms is not. It is one of the questions the next host run exists to
  answer.
- **The cadence does not fix the deadline.** ADR-0027's amendment disqualified
  the collector's 100 ms and this change does not replace it, nor the actor's
  250 ms. Both bounds still need independent justification and precommitment
  before the row that judges them; §9's rule is that a bound is not relaxed
  until the row passes. What changes is that the interval being measured is
  now the interval the criterion was written for.
- **Publication is still not progress.** A producer spinning on retries
  publishes on cadence and reads healthy, exactly as ADR-0027 recorded. The
  cadence narrows nothing there and widens nothing either.
- **A short wait is now invisible, deliberately.** A wait that completes
  inside one period publishes no frame of its own. It cannot breach a deadline
  that is at least the period, so nothing the criterion judges is lost; what
  is lost is the trace, which is the object this ADR separates out.
- **The A6 event trace is untouched and is still unbounded.** The proxy's
  record ring is sized in the plan (`evidence_events`, 65,536) and run 7
  attempted 640,944 records in about three seconds. Whole-row A6 history at
  that offered load is unobtainable by construction, and this change does not
  address it: it bounds the health publication, not the trace. Either the row
  must commission a load whose trace fits a precommitted ring, or the ring's
  relationship to the declared row needs its own decision.
- **The proxy's health frames are not yet cadenced.** This change covers the
  actor wire. The proxy publishes health per loop phase into the same live
  journal as the trace, which is why that journal filled at +3.085 s, and
  applying the same model there is a separate change against the object under
  test's evidence-only instrumentation. Until it lands, the proxy is in the
  collector's position: the plan declares no cadence for it and `decode_proxy`
  refuses one, so nothing reads as a bound on that wire that is not one. Its
  journal remains unbounded, and its whole-row coverage gap remains blocking.

## Source check (2026-09-15)

Every reference is exact at this file's own HEAD.

The producer: `bench/actor_health.zig:50` (`Leading` carries it) with
`:71-77` (`parseLeading`, the cadence as a collector-supplied leading pair,
refusing zero), `:146-151` (`notable`, the frames the cadence may never elide,
with the retry case called out because retries were 17% of run 7's frames),
`:152-170` (`emit`: the wait state updated whether or not this frame is
published at `:158-160`, the cadence decision at `:161-166`, and the version-2
payload at `:169`), `:89` (the journal's cadence state) and `:2-14` (the wire
documentation). The framing version is unchanged and is pinned at `:43-46`
and by its own test. `bench/bench.zig:2133` (the leading array's width),
`:2147-2149` (the peek allowlist) and `:2160` (the cadence reaching `open`).

The decoder: `bench/collect/actor_health.py:222-271` (`ProducerBinding`: the
cadence, why the echo is not circular, and the producers that declare none),
`:498-499` (an actor wire is inadmissible without one), `:511-514` (the
version-2 payload requirement and why version 1 is refused), `:524-526` (the
echo and the wait state's type), `:535` (the elision counter may not regress)
and `:553-562` (a frame announcing a wait transition must agree with itself,
and why pairing is gone). `:432-455` carries the punctuality choice and the
sticky-flag denial, and `:506-508` / `:527-529` check the capacity model's two
constants against the wire itself.

The declaration: `bench/collect/joins.py:20-29` (`CADENCED_KINDS` and its
complement, stated once beside the producer table) and
`bench/collect/actor_health.py:35-57` (the journal capacity, the frame
ceiling, the cadence share and `cadence_budget`),
`bench/collect/runner.py:196-208` (the plan gate: every cadenced kind, no
looser than its deadline), `:270-284` (the capacity model over the harness
deadline plus settle), `:545-570` (`actor_argv`, the cadence beside the
epoch), `:1142-1149` (the component roster carrying it) and `:1177-1183` (the
collector's, carrying `None`). `bench/collect/joins.py:94-107` (the same gate
at the join plan, beside the row window), and
`bench/collect/actor_health.py:585-587` (the proxy wire refusing a cadence it
cannot echo).

The tests: `bench/collect/test_runner_contract.py` (the plan gate, the
capacity arithmetic derived rather than asserted, and the argv position),
`bench/collect/test_joins.py` (the join-plan gate and the collector's
exception), `bench/collect/test_actor_health.py` (the version-2 schema, the
echo, the elided-entry wire, the elision counter, and the flag denial), and
`bench/health_producer_test.zig` plus `bench/actor_health.zig`'s own tests for
the producer — the last two are Linux-gated and run in CI, not on Windows,
where `zig build test-bench` runs zero tests and reports success.

Evidence: `acq-evidence-run67.tgz`, path `acq-run-7/acq/acquisition/`. The
frame counts, rates and journal extents quoted above are reproduced in
`bench/EVIDENCE.md`, "What run 7 measured, and what it refutes" and "The proxy
wire's cause, established offline"; they are not reproducible from this
repository without the archive.

Contract: `docs/research/2026-09-05-zero-copy-validation-contract.md` §5 (the
four component kinds and their health state covering the request) and §9 (a
bound is not relaxed until the row passes), with ADR-0026 (the coverage domain
is the declared row) and ADR-0027 (health is per component, and the bound is
precommitted).
