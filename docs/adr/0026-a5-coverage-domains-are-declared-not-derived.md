# A5's coverage domains are the declared row, not the producer's lifetime

A5 owes two different kinds of external evidence over two different spans, and
the decoder had collapsed them into one span that the contract never asked for.
Contract §2 requires "the actual running CPU of every actor thread traced for
**the whole row**"; §5 requires the "proxy, generator, backend, and collector
thread CPU and health state **covering the request**". The review's §A row A5
carries both clauses in one line. Neither clause mentions the producer's
process lifetime.

`bench/collect/actor_health.py` nonetheless required an externally bracketed
lifetime over the **producer journal's own span** — every frame from the
actor's first `start` record to its last — because `decode_actor` bound each
frame and each consecutive-observation interval before `clip` narrowed
anything to the row. The real acquisition aborted on exactly that. The
retained artifact is `acq-run-5/acq/acquisition/acquisition-result.json` in
the evidence archive held outside any worktree, whose `error` reads
`ValueError: producer lifetime not externally bracketed` and whose A7 attempt
carries the same string as an abort reason. The cause is structural, not a
tuning problem. `capture.record` takes its first procfs
sample before `perf` spawns and then samples every 50 ms; an actor writes its
first health frame within microseconds of `execve`. So the journal's first
frame precedes the first task-observation of that thread, `Lifetimes.resolve`
finds no left bracket, and the whole acquisition dies over a span the contract
does not require evidence for.

## The decision

**The required coverage domain is the declared canonical row window.** It is
`joins["begin_ns"]`/`joins["end_ns"]`, fixed at arming time from the plan,
and it is passed into `decode_actor` and `decode_proxy` as an explicit
`CoverageDomain` rather than being applied afterwards by a `clip` call. Inside
it, external lifetime attribution is owed and missing coverage is fail-closed.
Outside it, the journal is still decoded, integrity-checked and retained, and
can still *retract*, but the absence of an external bracket is not a defect.

Concretely, four rules:

1. **Whole-row lifetime.** The producer thread's identity must be externally
   bracketed across the complete declared row — one `classify(tid, row_begin,
   row_end)` that must return `bracketed` with the assigned identity. This is
   §2's "for the whole row" stated directly. It is asked off the *assignment*
   rather than off anything the wire declared, and before the empty-journal
   early return, so a producer that emitted no frames cannot discharge the
   row obligation by having nothing to check. It runs after retraction: both
   are fatal, but only a denial is a statement about this producer, and
   whichever runs first is the one the abort reports.
2. **Per-admitted-interval binding.** Each consecutive-observation pair is
   intersected with the row *before* binding; the surviving extent must itself
   be bracketed. Pairs with no extent inside the row are not admitted.
3. **Retraction is not domain-scoped.** Every frame is decoded and every
   structural check — schema, sequence, epoch, identity constancy, counter
   monotonicity, lifetime boundaries — runs over the whole journal, as before.
   In addition the span of the frames the decoder timestamps -- first to
   last actor frame, or first to last proxy *health* frame -- is scanned for
   external contradiction: a `sched_process_fork`/`exit`/`exec` barrier for that thread
   inside its own journal, or a task-observation of that thread that states a
   whole identity and names a different `start_ticks`, `boot_id`, procfs view
   or thread group. Any hit raises, wherever it sits. Out-of-row evidence
   cannot admit a claim; it can still destroy one.
4. **Absence is never a pass** — and it was already not one. `join_request`
   emits a blocking `health-coverage-missing` gap for every uncovered
   sub-span of the row, per assignment; `emit_joins` forwards it and
   `acquire` puts it in `blockers`. `validate_requests` separately fails each
   request closed unless health covers it end to end. Narrowing the binding
   domain does not touch either gate, so the runner adds no second blocker on
   the same fact: it records which producer fell short and by how much, as
   the notes `actor-health-absent-in-row` and
   `actor-health-partial-row-coverage`, which is what neither existing gate
   can say. *(Amended 2026-09-15 by ADR-0027: the gap is emitted per declared
   **component**, not per assignment, and the notes are
   `component-health-absent-in-row` and `component-health-partial-row-coverage`.
   Both gates and the "absence is never a pass" rule are otherwise unchanged;
   the per-assignment form is what made `blockers` impossible to empty.)*

## Why the domain is declared rather than derived

The obvious reading of "every request or cluster interval that contributes to
the row verdict" is to compute the domain from the requests actually produced.
That was rejected. A run that produces no requests would then have an **empty**
domain, no coverage would be owed, nothing would fail, and the row's missing
health evidence would read as "nothing contradicted us". That is the precise
favourable-reading failure mode `bench/EVIDENCE.md` records the perf decode
hitting repeatedly, and it is the one this change is most at risk of
introducing, because clipping earlier is exactly how you manufacture it.

The declared row window avoids it and is not a weaker domain: the runner admits
a request as a measurement sample only when it lies wholly inside that window
(`collect_requests`), so the row contains every admissible request by
construction. Per-request coverage stays separately and independently enforced
downstream by `validate_requests`, which requires `covered == end - start` and
otherwise returns `unestablished`. Widening the domain to the row therefore
tightens nothing away: it owes at least as much as the request union, and it
owes it even when the producer emitted nothing.

## What made this necessary: uncovered and contradicted were the same answer

`Lifetimes.resolve` returned `(None, [])` for four distinct situations — no
bracketing observation pair, a fork/exec/exit barrier inside the bracket, a
conflicting observation, and two candidate identities — so a caller could not
tell "we have no evidence here" from "the evidence says no". Relaxing the
domain without splitting them would have discarded contradictions along with
absences. `Lifetimes.classify` now returns `bracketed` / `uncovered` /
`contradicted` / `ambiguous`, with the findings behind a denial, and
`Lifetimes.contradictions` answers the second question alone, without needing
a bracket. `resolve` is retained as a wrapper with behaviour identical to the
original, pinned by a randomized differential test in the suite that compares
it against a transcription of the pre-change implementation, so `creator.py`
and `cpu_intervals` are unchanged. That test asserts a floor on how often each
reachable outcome is reached, because its first generator bracketed under 1%
of trials and so compared two functions both answering "uncovered" -- passing
while pinning nothing.

An assignment identity that is not exactly the five canonical fields is
rejected before a frame is read, as the plan defect it is. Left later it
surfaced as a `KeyError` from the lifetime scan, or as "wrong producer
assignment" from the per-frame check — a wire fault — or, when the journal
also carried a barrier, as evidence-shaped prose about a denial.
`joins.validate_plan` now demands the same exact key set rather than merely
that the five are present, so a plan defect fails at arming instead of after
a whole capture has run.

The two questions part company on one input, and the split is deliberate. A
task-observation that does **not state a whole identity** is a denial
*inside a bracket* and is not one *over a bare span*. A bracket asserts that
nothing changed between its ends, and an unreadable instant inside it cannot
rule a change out — so `_breaks_bracket`, which `classify` uses, keeps the
original treatment. A span asserts nothing, so there is nothing for the
unreadable instant to undermine; `_names_another_task`, which
`contradictions` uses, requires a read that both succeeded **and** carries
every field the comparison needs. Those are not the same test:
`capture.observe` sets `identity_consistent` from the stat double-read alone
and leaves `boot_id`/`procfs_ns` unset when the procfs view read raised, so a
row can be consistent and still say nothing about which task it saw. Reading
only the consistency flag let exactly that row retract, which is what this
split exists to prevent — one failed `/proc/1/ns/pid` read anywhere in a
capture killing a row it has nothing to say about. `Lifetimes.__init__`
already refuses to build an identity from such a row; it cannot name another
task either.

Without the split the scan would convert absence into a denial, which is the
same error as converting absence into a pass, pointed the other way.

## What this does not establish

- **No row, no verdict.** This unblocks a decoder that was rejecting evidence
  the contract never required. It produces no validation row, no A7 product
  decision and no measurement. Issue #77 is unchanged.
- **Unblocking the decode does not unblock the row, and the gate downstream
  was tripped unconditionally.** `join_request` keyed health rows on an
  assignment's exact identity and iterated *every* assignment in the plan.
  The plan enrols one assignment per thread of every actor, the proxy
  included, plus the collector, while `join_capture` decoded health only for
  non-proxy
  actors and only for the assignment matching `startswith(actor_id + ":")` —
  the actor's first TID. Every other assignment therefore received no health
  rows at all and contributed a full-row `health-coverage-missing` gap, so
  `blockers` could not be empty on health grounds whatever a producer wrote.
  That was a real remaining A5 gap, not a consequence of this change, and
  this change neither widened nor closed it. **ADR-0027 closes it**: health is
  owed per declared component rather than per actor thread, and the proxy and
  the collector became components with producers of their own.
  *(Amended 2026-09-15 by ADR-0027.)*
- **Health is still never healthy** — at this ADR. Actor intervals remained
  `unknown` unless a counter said otherwise; no deadline or
  continuous-responsiveness statement existed on either wire, so per-request
  status stayed `unestablished` for component health regardless of coverage.
  Widening admission did not create a positive health claim.
  **ADR-0027 supplies the missing half**: the plan precommits a
  responsiveness deadline per component kind, and an interval is healthy when
  the producer published again inside it. *(Amended 2026-09-15 by ADR-0027.)*
- **Whole-row CPU attribution is a separate obligation.** `cpu_intervals`
  already runs over the declared row and is untouched here. This ADR governs
  the lifetime binding on the health producers, not scheduler coverage.
- **The barrier scan is conservative at its edges.** The full-span
  contradiction scan uses inclusive bounds, so a barrier landing exactly on
  the first or last frame's timestamp retracts. That direction is deliberate:
  it can cost a run, it cannot manufacture one.
- **Unmeasured against a completed run.** Every real acquisition so far
  aborted at this decoder. That the relaxed domain lets the pipeline reach
  measurement is predicted from the 50 ms sampling cadence, not observed.
- **Multi-threaded producers are still selected by first thread.**
  `runner.py` picked an actor's assignment with `startswith(actor_id + ":")`,
  which is the actor's first TID and not necessarily the one that wrote the
  journal. It failed loudly rather than silently, and was left for its own
  change; this one moves an evidence boundary and is kept to that.
  **ADR-0027 is that change**: the assignment is now selected by the identity
  the journal declares and required to be a declared thread of the component
  being decoded. On run-5 the proxy's wire header reads `tid 10003` — the
  second thread — so this was live, not theoretical.
  *(Amended 2026-09-15 by ADR-0027.)*
- **The proxy's own health does not go through this path.** `join_capture`
  skipped `role == "proxy"`, and `decode_proxy` had no production caller; the
  proxy's evidence arrived as the A6 live journal instead. §5 names the proxy
  alongside the generators and backends, so the coverage rules above covered
  the actors this path decodes and not the object under test itself. That
  predated this change and was not narrowed or widened by it.
  **ADR-0027 gives the proxy a component and a producer**: `decode_proxy` now
  ran at that decision over the legacy `live-journal.bin` — the frozen
  bytes the A6 read already archived — so A5 and A6 described the same wire.
  The current acquisition candidate uses the same final archive receipt for
  A5 and A6 instead (ADR-0027; `bench/EVIDENCE.md`); this preserves the
  same-source rule, not whole-gate establishment.
  *(Amended 2026-09-15 by ADR-0027.)*
- **Cost is per admitted extent, and lower only above two frames.** Each
  `classify` or `contradictions` call walks the observations and events, so
  binding is O(scans x rows). The pre-change decoder ran one scan per frame
  and one per pair; this runs one for retraction, one for the row, and one
  per pair surviving the domain. Counted against `58fb8da` on an
  instrumented `Lifetimes`: 1 to 2 scans for a one-frame journal, 3 to 3 for
  two frames, 5 to 4 for three, and 0 to 1 for a journal with no frames at
  all or a proxy wire carrying only a header — the cases where this change
  added an unconditional row obligation where there had been nothing to
  check. Fewer above two frames, then, not fewer on every input. No
  measurement has been taken on a journal of real size.
- **Nothing outside the scanned span is scanned.** Retraction runs from the
  first timestamped frame to the last, and a proxy wire carrying no health
  frame has no span at all. A barrier or conflicting observation outside it
  is not reported by that scan — there is no admitted claim out there for it
  to destroy, and this is not a full-capture audit of the thread. What
  defeats the *bracket* is reported by `classify`, which hands back the
  denials it found with their instants and sources, so a denial inside the
  widened observation window is named rather than summarised. What is lost
  outside both is only that it is not looked for.
- **A denial is never inferred.** Every candidate identity denied is
  `contradicted`; more than one surviving is `ambiguous`, a separate status
  rather than a shade of the first, because only `contradicted` has evidence
  behind it. Distinguishing them by whether the denial list happened to be
  empty was wrong as soon as an unrelated third identity contributed one.
  Inferring a denial would be the favourable-reading error pointed the other
  way: manufacturing evidence against rather than for. For the same reason each
  denial carries the identity whose bracket it defeated, and a denial
  recorded against a *different* identity claiming the same TID is reported
  as the separate fact it is rather than blamed on the one asked about.
  Findings ride every exit from `classify`, the successful one included: a
  caller can be handed a `bracketed` answer naming an identity other than the
  one it asked about, and the findings against the identity it *did* ask
  about are then the only record that a denial happened at all. The headline
  status reported is that identity's own, too: with nothing recorded against
  it, a TID-level denial belongs to another identity and says only that this
  one was never watched, so it reads `uncovered` rather than `contradicted`;
  and a finding recorded against it is its denial however the TID as a whole
  came out, so it is read before the TID status rather than after. `ambiguous`
  is the one answer that stays the TID's and says so, because nothing in the
  result distinguishes an identity that bracketed cleanly among several from
  one that never bracketed at all.
  The ambiguous branch is unreachable for any observation the sampler can write —
  the argument, and the `before <= after` assumption it rests on that nothing
  validates, are recorded at the branch — and is kept because falling through
  would silently admit a candidate.

## Source check (2026-09-15, re-checked after ADR-0027)

Every reference below is exact at this file's own HEAD: each commit of this
change that moved cited code re-read and corrected them, as
`docs/adr/README.md` requires. References naming pre-change code say which
commit they are relative to rather than pointing at a line this change moved.
The component-health change recorded in ADR-0027 moved several of them again;
those were re-read and corrected in that change's own commit and are the
numbers below.

`bench/collect/capture.py:522` (`collector_period_ns=50_000_000`, the
sampler's own declared period, which the runner no longer overrides)
and `:527` (`CollectorHealth(collector_period_ns)`); `:556-557` (the
`boundary-before` journal entry and the `sample()` that precedes the `perf`
spawn), `:579` (the in-loop `sample()`), `:597` (the `sample()` in
`finally`); `:291-302` (`ProcSampler`, "Poll observations, not continuous
coverage") and `:304` (`sample`).

`bench/collect/runner.py:1672-1675` (the row window is `monotonic_ns() +
lead_s`, width `measure_s`) and `:983` (requests are admitted only when
`begin_ns <= r["begin_ns"] < r["end_ns"] <= end_ns`).

`bench/collect/intervals.py:155` (`classify`), `:222` (`resolve`, now the
wrapper), `:229` (`contradictions`). The pre-change `resolve` this replaced —
bracketing pair, barrier scan over the widened window, conflicting-observation
scan, single-candidate rule — is `bench/collect/intervals.py:71-96` **at
`58fb8da`**, not at this commit.

`bench/collect/validation.py:92-116` (`_cover`: `covered == end - start` and
all-known status, else `unestablished`). `bench/collect/intervals.py:867` and
`:871` (the `health-coverage-missing` gap, emitted for a sub-span gap and for
a shortfall at the row's end, by the `cover` helper at `:856-872`) with
`:887-893` (the call that asks it per **component** rather than per
assignment, which is ADR-0027's change), `bench/collect/joins.py:233` (its
forwarding) and `bench/collect/runner.py:1902`
(`blockers = joined["gaps"] + runner_gaps`).

`docs/research/2026-09-05-zero-copy-validation-contract.md` §2 (exclusive
assigned test CPUs; "traced for the whole row") and §5 ("CPU and health state
covering the request");
`docs/research/2026-09-10-issue77-validation-contract-review.md` §A row A5 and
its placement rule.
