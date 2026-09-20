# A health publication is a cadence, not a trace of every operation

Run 7 is the first acquisition whose actors carried real traffic. Two actor
health producers exhausted their journals inside the row. `v1.health` and
`v2.health` published 78,907 and 85,818 frames a second, filled a 256 MiB
preallocation with a sticky overflow flag set, and stopped publishing about
six seconds into a ten-second row. The proxy's live wire filled its own
preallocation at +3.085 s. Its record ring — a separate limit — was exhausted
at +1.112 s; by the last committed frame, 575,408 records had been dropped. None of this is a tuning failure. Both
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
  that absence is checked rather than assumed. Only the collector is in that
  position: its sampler keeps its own period. The proxy now receives and
  echoes a cadence too, and `decode_proxy` requires that echo to equal the
  declared value rather than accepting an unconstrained plan field.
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
  inventing a state it never observed. A frame announcing a transition must
  agree with itself. The actor wire names its wait; the proxy wire states a
  Boolean ring-wait state, neither of which is scheduler state.
- **The cadence is at least as tight as the bound**, checked at the plan gate
  and again in the binding. This is the rule ADR-0027 already applies to the
  collector's sampler, now applied to every producer the collector configures.
- **Actor and proxy health payloads are version 2; version 1 is refused**,
  not tolerated. Version 1 is the unbounded health wire. The proxy's enclosing
  live header schema and both wires' framing versions remain 1: changing
  health payload semantics does not change length/commit/JSON framing.
- **The proxy changes only evidence-only instrumentation.** Existing Stats
  publication sites update observed clock and wait state on every call.
  Cadence suppresses only recoverable snapshots. Clock faults, changed
  unexpected-error counters, explicit errors, error phases and lifetime
  boundaries bypass suppression. Event recording and the data path are
  unchanged; no lifecycle event is elided by a health cadence.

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

The following time-budget gap is historical, before collector-bootstrap
integration; see `bench/EVIDENCE.md`, "Contained collector bootstrap", for the
current complete declared attempt envelope. It does not guarantee kernel
scheduling/termination latency after expiry or noncadenced trace capacity;
the current producer-quiescence and durable final-prefix witnessing
implementation candidate is recorded under "Acquisition-owned stream lifecycle
candidate" there. Neither implementation establishes whole-gate clearance.

A producer publishes from launch to exit. The plan gate then estimated
that span as settle plus the row's own `harness_deadline_s`, so at a declared
period `P` it budgets `ceil(span / P) + 1` frames. Adversarial review found
that actors also publish during startup, readiness and warmup, while the
harness deadline starts at the later row boundary; publication also continues
during offline joins. Those phases were not bounded by that estimate. The
arithmetic therefore did **not** establish a launch-to-exit capacity bound.
An accepted plan could declare arbitrarily many warmup exchanges under the same
budget. A complete publication envelope was missing before bootstrap integration.

For any actually bounded span, a health frame is at most
2064 bytes — `append` serialises into a 2048-byte scratch buffer and flags
rather than growing it, plus the 16-byte length/commit pair at the 8-byte
frame alignment — so the cost is computable before the run, and the plan gate
refuses a period whose cadence frames would take more than **half** the
actor journal's 256 MiB. Proxy health uses the same 2048-byte payload ceiling,
but its legacy shared live journal is `min(256 MiB, 64 + 16384 + capacity * 2048)`
bytes. The proxy gate must use that allocation, not the actor allocation;
the frozen header is checked against it as well. Event and snapshot frames
retain their separate 16384-byte scratch ceiling.

The other half leaves space for frames the cadence may never elide and, on
the shared proxy wire, lifecycle/provenance frames as well. Their count is a
property of the run and is not bounded by this model. Under an actually bounded
publication span the reservation keeps cadence from consuming that space;
it does not prove the remaining evidence fits. Overflow stays fail-closed.

Under that historical estimate of a 60 s harness deadline plus 5 s settle, the actor floor was
about 1 ms. The proxy's 65,536-record allocation requires at least about 2 ms
for the same half-journal cadence reservation. These are storage calculations,
not replacement responsiveness deadlines or proof of a bounded startup phase.
The remaining shared journal space is not a proof that A6 history fits.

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

- **At this decision: no row, no verdict, and no measurement of the new wire.**
  No acquisition had run under a cadence. That the bounded producer elides what it should and
  keeps what it must is demonstrated in the suite, on Linux, over a
  constructed burst; that a real generator under real traffic covers a real
  row at 1 ms is not. It is one of the questions the next host run exists to
  answer.
- **The cadence does not fix the deadline.** ADR-0027's amendment disqualified
  the collector's 100 ms and this change does not replace it, nor the actor's
  250 ms. Both bounds still need independent justification and precommitment
  before the row that judges them. The offline-convergence mandate keeps both
  bounds refuted and unestablished; it authorizes no replacement number.
  Contract §9 states execution order, not a rule that a row must pass before
  its bound can change. What changes is that the interval being measured is
  now the interval the criterion was written for.
- **Publication is still not progress.** A producer spinning on retries
  publishes on cadence and reads healthy, exactly as ADR-0027 recorded. The
  cadence narrows nothing there and widens nothing either.
- **A short wait is now invisible, deliberately.** A wait that completes
  inside one period publishes no frame of its own. It cannot breach a deadline
  that is at least the period, so nothing the criterion judges is lost; what
  is lost is the trace, which is the object this ADR separates out.
- **The A6 event trace was untouched by this cadence decision.** The proxy's
  record ring is sized in the plan (`evidence_events`, 65,536) and run 7
  attempted 640,944 records in about three seconds. Whole-row A6 history at
  that offered load is unobtainable by construction, and this change does not
  address it: it bounds the health publication, not the trace. Either the row
  must commission a load whose trace fits a precommitted ring, or the ring's
  relationship to the declared row needs its own decision. This is the
  historical retained-ring limit; the current bounded stream/archive
  implementation candidate is recorded in `bench/EVIDENCE.md`, not established
  as whole-gate evidence by this ADR.
- **Cadenced proxy health is implemented, not host-established.** The proxy
  now echoes cadence and self-describing wait state. Synthetic producer and
  decoder fixtures are correctness checks, not a real acquisition. Its health
  and operation trace remain separate frame populations in one physical
  journal; a full or lossy A6 journal still blocks that shared evidence path.
  Cadencing health alone therefore cannot establish whole-row A6 or qualify
  the next acquisition.
- **Scenario work and evidence lifetime are distinct.** A FIN backend or
  generator may complete its required socket work inside the row without
  being permitted to disappear from its declared component roster. The
  collector commissions a post-work evidence hold through capture; the hold
  publishes actual wait observations and does not delay socket FIN, EOF or
  existing workload output. Shortening the row or lengthening a mandated pause
  is not an alternative. Before collector-bootstrap integration, this hold
  did not enforce the full launch-to-exit budget described above; current
  bootstrap coverage and remaining limits are recorded in `bench/EVIDENCE.md`,
  "Contained collector bootstrap".

## Source check (2026-09-15)

Every reference is exact at this file's own HEAD.

The actor producer: `bench/actor_health.zig:50` carries the leading options;
`:80-86` parses cadence, `:103` stores its state, `:170-175` defines notable
frames and `:176-194` updates wait state, suppresses recoverable observations
and writes payload version 2. Framing stays 1 at `:43-46`. The main parser's
leading array is `bench/bench.zig:2176`, its allowlist `:2190-2194`, and journal
configuration `:2226`. `:2234` runs the post-work hold before finish.
`bench/actor_health.zig:212-261` validates the hold reader and publishes actual
bounded poll observations until collector-owned EOF.

The proxy producer: `src/main.zig:80-84` accepts the evidence-only cadence;
`parseHealthPeriod` at `:271-279` validates it and `:347` passes it into Shared.
`src/worker.zig:136` is evidence-only storage and `:341` configures Trace.
`src/evidence_linux.zig:398-439` is the health publication path, including observed
clock faults, suppression, notable frames and the version-2 echo. `:454-460`
routes the same bounded health payload to legacy or opt-in stream transport.
`src/evidence_live.zig:60-61` states the health payload and frame ceilings;
`:103-139` uses the actual bounded scratch buffer. Other event/snapshot
publication retains its 16384-byte ceiling. Legacy wire framing remains version 1;
the opt-in bounded source uses the separate framing in `src/evidence_stream.zig`.

The decoders: `bench/collect/actor_health.py:232-293` binds the component,
responsiveness deadline and publication cadence. `:424-466` admits intervals
and applies the producer-flag denial. `:508-549` checks actor cadence, payload
version, counters and capacity; `:563-572` checks self-describing waits.
`:587-655` admits legacy proxy health, including its declared cadence, actual
shared allocation, echo, wait state and suppression monotonicity.
`:658-742` (`decode_proxy_archive`) is the current candidate's bounded archive
path, preserving retraction before row coverage and the same A5/A6 receipt
(ADR-0027). The shared proxy
field set and payload ceiling live in `bench/collect/live_journal.py` as
`HEALTH_FIELDS` and `HEALTH_PAYLOAD_BYTES`; `validate` checks them for A6 replay
as well, and `_freeze` refuses an oversized health payload before replay.

The declaration: `bench/collect/joins.py:18-25` defines the producer and cadence
mapping; `:96-103` validates the latter. `bench/collect/actor_health.py:35-67`
contains the capacity constants/arithmetic, including `proxy_journal_bytes`.
`bench/collect/runner.py:220-226` checks periods; `:294-306` budgets the actor
and proxy allocations separately. `actor_argv` at `:580-612` passes actor
controls. Arming carries cadence at `:1607` and collector absence at `:1665`.
The live header's actual capacity must also agree with the observed startup
configuration and the plan's cohort before arming; the runner's
`proxy_startup` performs that check.

Tests: `bench/collect/test_proxy_cadence.py` checks the decoder against the
actual Zig producer's field set, framing scratch ceiling and CLI/Shared/Trace
plumbing, plus actual runner launch and startup-capacity checks. It rejects
schema/echo/wait/overflow seams independently. `test_wire_guards.py` pins the
six formerly untested frozen/live fail-closed guards. `test_health_hold.py`
drives control-pipe ownership and the actual post-capture release order.
Actor and proxy producer fixtures are Linux-only correctness tests, including
`bench/health_hold_test.zig`, `bench/health_producer_test.zig` and the Trace
cadence tests. Windows cross-compilation does not execute them; exact-HEAD CI
results belong in the PR record, not in a claim of measured row health.

Evidence: `acq-evidence-run67.tgz`, path `acq-run-7/acq/acquisition/`. The
frame counts, rates and journal extents quoted above are reproduced in
`bench/EVIDENCE.md`, "What run 7 measured, and what it refutes" and "The proxy
wire's cause, established offline"; they are not reproducible from this
repository without the archive.

Contract: `docs/research/2026-09-05-zero-copy-validation-contract.md` §5 (the
four component kinds and their health state covering the request) and §9
(review and execution order), with ADR-0026 (the coverage domain
is the declared row) and ADR-0027 (health is per component, and the bound is
precommitted).
