# Component health is per component; CPU attribution stays per thread

A5 owes two different kinds of evidence about two different populations, and
the join had collapsed them onto one. Contract §2 requires "the actual running
CPU of **every actor thread** traced for the whole row"; §5 requires "the
proxy, generator, backend, and collector thread CPU and **health state**
covering the request". The first is a statement about OS threads. The second is
a statement about the four kinds of participant §5 names. The plan's thread
roster was being used as both, so every thread of every actor was silently
required to publish its own independent health stream.

Nothing could satisfy that. The plan enrols one assignment per thread of every
actor plus the proxy and the collector, while the decoder produced health for
one journal per non-proxy actor and none for the proxy or the collector. Every
other assignment received no health rows and contributed a full-row
`health-coverage-missing` gap, which `emit_joins` forwards and `acquire` puts
in `blockers`. `blockers` could not be empty on health grounds whatever a
producer wrote. ADR-0026 recorded this under "What this does not establish";
this is the change that closes it.

## The decision

**The thread roster and the component roster are separate declarations, and
each owes its own evidence.**

- **CPU attribution is per actor thread.** Every entry of the thread roster
  owes running-CPU evidence across the complete declared row. A gap, a
  contradictory overlap or a migration outside the assignment makes the row
  invalid. Unchanged in substance; only the field naming moved, so that a
  thread-scoped gap can no longer be read as an actor-scoped one.
- **Health is per component.** A component is the proxy, one generator, one
  backend, or the collector: a component id, its kind, the actor threads it
  owns, and **exactly one** producer authorised to state its health. Coverage
  is owed per component over the declared row and, independently, over each
  request.
- **A thread roster never becomes a health requirement.** A component with two
  threads owes one health stream, not two.
- **The mapping is declared, not inferred.** The component roster is fixed at
  arming and written to `join-plan.json` before the row begins. A health row
  naming a component the roster does not declare is a hard error, not an
  ignored row; a component the roster declares and no producer covers is
  uncovered, which is a blocking gap and `unestablished`.
- **Each kind may name only its own producer**, and that is checked at the plan
  gate rather than left to the decoders. The actor wire states its own role and
  `decode_proxy` refuses anything but the proxy, but the collector's sampler
  states no component at all: without the binding, a plan could name the
  collector's punctual samples as a generator's health and the generator would
  read `healthy` on evidence about a different task entirely. That is the
  favourable-reading failure this whole change exists to prevent, so the one
  place it could still enter is closed where the plan is validated.
- Missing component-health evidence stays `unestablished`; migration or
  incomplete per-thread CPU attribution stays `invalid`. The four-way
  distinction between `healthy`, `unhealthy`, `unestablished` and `invalid` is
  preserved.

The `Component` enum already existed and was being bypassed, because the join
passed `{actor_id: actor_id}` as the request's component map and "component"
collapsed to "thread key". It is now what the roster is keyed by.

## A positive health claim needs a precommitted bound, and the plan declares it

Before this change nothing could say `healthy`. `validate_requests` could
return it and `health_intervals` already accepted and type-checked a `healthy`
statement, but no producer could make one: neither the actor wire nor the proxy
wire declares an operation deadline or observes continuous responsiveness, so
every clean interval decoded as `unknown` and every request came out
`unestablished` on health regardless of coverage.

**The responsiveness deadline is declared in the plan, per component kind,
before the run.** An interval between two consecutive publications by a
component's producer is `healthy` when the producer published again within that
declared bound and no unexpected error was observed across it; `unhealthy` when
an error was observed; and `unknown` otherwise. The positive half of that is an
observation — the producer demonstrably returned to its publication point on
time — and not an inference from silence. **Absence of observed errors is not
health**, which is why a late or missing publication reads `unknown` and never
`healthy`.

The alternative was to let each producer declare its own bound on its own wire.
It was rejected for all three, the collector included:

- The proxy is the object under test. The placement rule in the Step 2B review
  says it is not modified to make itself observable beyond evidence-only,
  comptime-gated instrumentation. Adding a self-declared responsiveness
  promise to its wire would be the object under test grading itself, and it
  would need a wire schema change on both producers for a value the harness
  has to precommit anyway.
- A value on the wire is written by the run it judges. A value in the plan is
  written before it. For an acceptance criterion the second is strictly
  better, and it is the same discipline the run epoch already follows: the
  collector supplies it and the producer is checked against it, rather than
  the producer self-generating it. That argument applies to the collector's
  own claim as much as to the other two, which is why it does not get to set
  the bound it is judged by either.
- **The collector is judged the same way, against its own sampling period.** A
  sampling period and a responsiveness deadline are different numbers, and an
  earlier draft of this change conflated them: it required the plan's deadline
  to *equal* the period and then fed the plan's value to the sampler, so the
  check verified a number it had just supplied. The sampler keeps its own
  period; the plan declares the bound; the decoder requires the period to be
  **at least as tight as** the bound, which is a real statement about the
  sampler that ran, since one scheduled less often than the bound could never
  meet it. The bound itself is then measured directly, on the interval between
  two completions, exactly as on the other two wires.

This is validation policy — a harness acceptance criterion for judging whether
a component was itself stalled during a cluster — and not a product default, a
proxy SLA, or a claim about `zl4` in production. §5 wants it for exactly one
purpose: to tell a proxy isolation failure apart from a harness-wide stall.

## The collector's declared cadence was not being met, and why

Wiring the collector in as a component exposed that it fails its own deadline
almost everywhere. On the retained run-5 acquisition (`join-plan.json` row
`[2543609987690, 2553609987690)`, `collector-health-source.jsonl`, 554
samples), 375 of the 472 samples ending inside the row are late, by a median of
5.5 s and a maximum of 13.6 s — while the *observed* interval between samples
is a median 10.0 ms against a declared 50 ms period. The collector was
sampling five times faster than its schedule and was still late, which is only
possible if the schedule itself was stale.

It was. `capture.record` advanced `scheduled` by exactly one period per sample,
so a single interruption made every subsequent sample late until the schedule
caught up at 40 ms of arrears per 10 ms of wall clock. The interruption is
structural: `record` calls `on_started()` synchronously, after arming the
schedule and before entering its polling loop, and the runner's callback
creates the proxy, observes creators, runs the byte-verified warmup and sleeps
the contract's 5 s settle — 13.6 s on run-5 — during which no sample is taken
at all. The row then begins 1 s later, inside the catch-up.

`scheduled` is now re-anchored to `max(scheduled + period_ns, end of the
sample just taken)`. A stall is then reported once, by the one sample whose
slot it actually blew, instead of being smeared over the hundreds that follow
it, and a sampler that is simply too slow still misses every slot, because
re-anchoring moves the next one and never the current one. The 13.6 s hole is
*not* papered over: it remains one late sample and one `unknown` interval,
ending before the row begins.

Meeting a slot is not the same as meeting the bound, and an earlier draft of
this ADR claimed the re-anchor made it so. It does not. A sample that finishes
early leaves its successor a slot ending two periods after the first one
completed, so slot-compliance alone admits a gap of nearly twice the declared
bound — on run-5's own punctual stretch, completion-to-completion gaps reach
72.5 ms against a 50 ms period, because each sample takes 10 to 34 ms. The
interval between two completions is therefore measured directly against the
declared bound, in addition to each sample meeting its slot. That is also why
a collector bound cannot be its period: the honest figure is a period plus the
worst sample, and the plan declares 100 ms against a 50 ms period on the
strength of that 72.5 ms maximum.

*(Amended 2026-09-15: 100 ms is disqualified, and the derivation above was
already wrong when it was written. The 72.5 ms was read off a "punctual
stretch" of run 5 selected after the fact: that same row's in-row
completion-to-completion distribution has a maximum of 482.0 ms and breaches
100 ms in 5 of 471 intervals, and its in-row punctual maximum is 57.0 ms, so
72.5 ms is neither figure: the only 72.53 ms interval in that file ends 1.826 s
*after* the row closes, so the bound governing the row was read off an interval
outside it. Run 7 — the first row in which all six non-proxy actors published a
substantial journal, though `bs` and `slow` still exit inside it — reaches
1614.8 ms with a nearest-rank p99 of 246.4 ms,
breaching 100 ms in 7 of 152 in-row intervals; the sampler is starved by the
work it measures. The bound is **not** widened here: §9's rule is that a bound
is not relaxed until the row passes, and run 7 is classified `invalid`. What
the measurement establishes is that neither run supports the number, not what
the number should become. See `bench/EVIDENCE.md`, "What run 7 measured, and
what it refutes", and `acq-evidence-run67.tgz`.)*

## The proxy's health comes from the A6 archive, not a second read of the wire

`decode_proxy` existed with no production caller. It is now called, on
`live-journal.bin` — the exact frozen bytes `live_journal.read` already
archived for A6 — rather than on a second independent freeze of
`worker-N.live`. The live wire is still being appended to while the joins run,
so two freezes would be two different prefixes, and A5 and A6 would be
describing different evidence. One freeze, two consumers, and the source
references in the health rows name the archive that A6 also cites.

It also settles which thread the wire belongs to. `runner.py` had been
selecting a producer's assignment with `startswith(actor_id + ":")` — the
actor's *first* TID, not necessarily the one that wrote the journal. On run-5
the proxy's live wire header reads `pid 10002, tid 10003`: the second thread.
The assignment is now selected by the identity the journal declares, and is
required to be a thread the roster assigns to *that* component, so a wire
cannot name a thread of some other component and be believed. ADR-0026 left
this "for its own change"; this is it.

## What this does not establish

- **No row, no verdict.** This makes a complete A5 row possible. It produces no
  validation row, no A7 product decision and no measurement, and does not claim
  `a5.component_health` — there is still no typed verifier for that key, and
  offering a file under it would be `evidence.no_typed_verifier`. Issue #77 is
  unchanged.
- **No component has been observed healthy on a real run.** Every acquisition
  so far aborted before the joins. That a representative fixture reaches
  complete component health is demonstrated in the suite, over a plan whose
  every bound the acquisition gate would admit; that a real host does is not,
  and the collector evidence above says the unmodified sampler would not have.
- **The actor deadline has no measurement behind it.** No acquisition has
  retained an actor `.health` journal, so the interval between an actor's
  publications has never been measured. The plan must state the value and the
  harness refuses to run without it; nothing in this repo infers one. The proxy
  value has one data point — run-5's wire, maximum gap 263.6 ms, p99 250.1 ms,
  against a 250 ms ring wait timeout — and one data point on one host is not a
  bound. **The collector's 100 ms is worse than that**: it was chosen after
  reading the very run it is quoted against. It is a bound for future rows,
  picked from the only data that exists, and it should be re-derived from the
  first row it actually judges rather than treated as precommitted knowledge.
- **Publication is not progress.** A producer spinning on retries publishes on
  time and reads healthy. The deadline detects a stalled or descheduled
  component, which is what §5 asks it for; it does not detect a busy one making
  no progress. Progress counters ride every interval and are not part of the
  test.
- **A parked generator is honestly unknown, not healthy.** An rr generator sits
  in `gate_wait` until the runner releases it at the row's first instant, so
  the interval straddling `begin_ns` exceeds any sane deadline and is `unknown`.
  It covers the row — so it raises no gap — and no admissible request overlaps
  it, because no request can start before the generator is released.
- **The collector's threads are rostered as they stand at arming.** The runner
  enrolled only its own main thread, which left a thread owing §2's whole-row
  CPU evidence outside the roster that demands it; it now enrols every thread
  it has when the row is armed, as it does for every other actor. A thread
  created *after* arming — the recovery supervisor is the only one — is still
  outside the roster, and is caught as `unplanned-actor-thread` because the
  collector's process is traced. That is a report, not coverage.
- **The collector's lifetime is not externally bracketed.** Every other
  producer's identity must be bracketed across the whole row by observations
  the sampler wrote (ADR-0026 rule 1). The collector cannot be held to that,
  because the sampler that would supply the bracket is the thing being judged
  and the circularity would establish nothing. Its health is therefore the one
  claim in the row that no external evidence can contradict; what constrains
  it is its precommitted period, its own error and drop counters, and the perf
  transport verdict, all of which it must satisfy for any interval to read
  `healthy`.
- **A per-request verdict does not block the attempt.** `blockers` is the join
  gaps plus the runner's own; a request whose own `status` is `invalid` or
  whose health is `unestablished` lands in `request-joins.jsonl` and stops
  `software_acquisition_complete` only when it also produced a row-wide gap.
  That is deliberate — the runner publishes observations and never a verdict,
  and `a5.component_health` has no typed verifier to consume them — but it
  means a completed software acquisition is not a statement that any request
  was validly measured.
- **A request reaching outside the declared row is still only a note.** It is
  retained, counted and not joined, because the row is what every component's
  coverage was bound over and a generator's last exchange straddles the row
  end on every run by construction. What *is* now fatal is a request the
  producer marked `clipped` or `outstanding`: §5 says either invalidates the
  row, the wire states both, and until this change nothing read them — an
  outstanding request joined exactly as a completed one did. That is §5 sample
  admission rather than component health; it was found reviewing this change
  and closed here because leaving a known favourable reading open while
  writing an ADR about favourable readings would be absurd.
- **The re-anchor moves only toward punctual.** Correcting a stale schedule
  can turn a late sample into an on-time one and can never do the reverse, so
  it is a change in the favourable direction, made deliberately and on
  measured evidence that the old schedule was reporting one stall hundreds of
  times. What stops it from being a relaxation is that it moves the *next*
  deadline and never the current one: every sample that overran the deadline
  it was actually given still reads late, which is what the test suite
  pins.

## Source check (2026-09-15)

Every reference is exact at this file's own HEAD. ADR-0026's own source check
cited code this change moved; those citations were corrected in this change's
commit, as `docs/adr/README.md` requires.

The split: `bench/collect/validation.py:34-46` (`Request` carries both
rosters), `:52` (`CpuObservation.thread_id`), `:64`
(`HealthInterval.component_id`), `:92-116` (`_cover`, keyed on component id
and kind), `:145-155` (CPU completeness per declared thread) and `:26-30` (the
`Component` enum, which the join now keys on rather than bypassing).
`bench/collect/intervals.py:569` (`join_request(request, threads, components,
...)`), `:588-600` (the shared `cover` helper), `:608-613` (CPU per thread),
`:614-620` (health per component), `:540-566` (`relevant_gap` over both
populations).

The declaration: `bench/collect/joins.py:18-19` (`HEALTH_PRODUCERS`, the one
producer each kind may name) and `:20-29` (`CADENCED_KINDS`, which producers
are handed a cadence and why the other two are not), with `:86-93` (the check,
including the deadline ceilings the acquisition plan's own gate cannot state,
having no row window there) and `:94-107` (the publication cadence), `:32-118`
(`validate_plan`: both rosters, one health producer/source/deadline/cadence
per component, every thread claimed by exactly one component and agreeing that
it is, `:116-118`), `:208-220` (a health row must name a declared component
and one of *its* threads) and `:232-238` (a request may narrow neither
roster).
`bench/collect/rr_source.py:84-85` (the producer emits both complete rosters).
`bench/collect/runner.py:65` (`COMPONENT_KINDS`, read off the producer table
so the two cannot drift) with `:69-72` (`HEALTH_SOURCES`, beside it for the
same reason), `:184-195` (every kind must precommit a deadline under one
second and shorter than the row), `:196-208` (every cadenced kind must
precommit a publication cadence at least as tight as its deadline),
`:270-284` (the capacity model: those cadence frames must fit a declared share
of the journal over the whole harness deadline),
`bench/collect/actor_health.py:35-57` (the constants and the arithmetic that
model is over, checked against the wire at `:506-508` and `:527-529`),
`bench/collect/runner.py:1135-1149` (the thread and component rosters built at
arming), `:1177-1183` (the collector's, every thread it has) and `:1193-1195`
(both written to `join-plan.json` before the row opens).

The positive claim: `bench/collect/actor_health.py:222-271`
(`ProducerBinding` -- the declared component, its precommitted bound, the
publication cadence it hands the producer, and, at `:273-283`, the `row` it
scopes every statement with), `:432-455` (punctuality judged on the raw
interval, a sticky producer flag denying a positive claim outright, and the
healthy/unknown/unhealthy choice),
`bench/collect/intervals.py:496-536` (`health_intervals`: a healthy statement
must name its component, carry the raw publication pair its admitted extent
lies inside, and have that raw end at or before the deadline it cites).
`bench/collect/collector_health.py:64-130` (`intervals`: the sampler's period
must be at least as tight as the declared bound), `:108` (a sampling error is
an observed error) and `:112` (the bound measured on the interval between two
completions rather than on the scheduled slot), with `:47-61`
(`next_schedule`), `bench/collect/capture.py:522` (the sampler's own period,
its configuration and not the plan's bound) and `:542-549` (the re-anchor).
`on_started()` is called at `:573`, after the schedule is armed and before the
polling loop at `:575`, which is why no sample is taken across it.

The producer-to-component mapping:
`bench/collect/actor_health.py:459-479` (`producer_task`, the task the wire
declares), `bench/collect/runner.py:770-799` (`component_binding`: it must be
a declared thread of *this* component, and a producer with no wire binds the
thread group leader), `:802-829` (dispatch over the declared producer; an
unknown one raises at `:829`), `:823` (the proxy read as a frozen file from
`live-journal.bin`, the archive the A6 read at `:858` wrote), `:870-873` (the
row must declare every kind §5 names) and `:881-919` (an absent declared
source is a note or, when A6 rejected the wire, a retraction -- both left to
the coverage gap).
`bench/collect/actor_health.py:520` (the actor wire's own role must be the
component's kind) and `:578-579` (only the proxy component may be stated by
the live wire).

Evidence: run-5's `join-plan.json`, `worker-0.live` header and
`collector-health-source.jsonl`, in the acquisition archive held outside any
worktree (`acq-evidence.tgz`, path `acq-run-5/acq/acquisition/`). The counts
and distributions above -- 554 samples, 472 in the row, 375 late, the 5.5 s
median and 13.6 s maximum lateness, the 10.0 ms observed spacing, and the
proxy wire's 263.6 ms maximum gap -- are computed over those whole files and
are **not reproducible from this repository**; recomputing them needs the
archive. `bench/collect/test_component_row.py` carries a slice of the same two
files and no more: twelve proxy health frames and thirteen collector samples,
deliberately taken from the stretch where the sampler had caught up, which is
the opposite population to the cadence finding. The 72.5 ms
completion-to-completion maximum and the proxy's 250 ms spacing are
arithmetically present in that slice; nothing else quoted here is.

Contract: `docs/research/2026-09-05-zero-copy-validation-contract.md` §2
("the actual running CPU of every actor thread traced for the whole row") and
§5 ("the proxy, generator, backend, and collector thread CPU and health state
covering the request"; "healthy and within their declared CPU assignments for
the cluster"; "a harness-wide stall ... makes the row invalid rather than a
proxy failure"; "every individual slow sample must be strictly below 1
second", which is where the deadline ceiling comes from), with
`docs/research/2026-09-10-issue77-validation-contract-review.md` §A row A5 and
its placement rule.
