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
anything to the row. The real acquisition aborted on exactly that:
`ValueError: producer lifetime not externally bracketed`. The cause is
structural, not a tuning problem. `capture.record` takes its first procfs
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
   §2's "for the whole row" stated directly, and it is checked whether or not
   the journal emitted anything inside the row.
2. **Per-admitted-interval binding.** Each consecutive-observation pair is
   intersected with the row *before* binding; the surviving extent must itself
   be bracketed. Pairs with no extent inside the row are not admitted.
3. **Retraction is not domain-scoped.** Every frame is decoded and every
   structural check — schema, sequence, epoch, identity constancy, counter
   monotonicity, lifetime boundaries — runs over the whole journal, as before.
   In addition the journal's **full span** is scanned for external
   contradiction: a `sched_process_fork`/`exit`/`exec` barrier for that thread
   inside its own journal, or a task-observation of that thread that was read
   consistently and names a different `start_ticks`, `boot_id`, procfs view or
   thread group. Any hit raises, wherever it sits. Out-of-row evidence cannot
   admit a claim; it can still destroy one.
4. **Absence is never a pass.** An actor contributing zero admitted intervals
   across the row is a blocking runner gap, not silence; partial coverage is a
   retained note, and `validation.validate_requests` continues to fail each
   request closed unless health covers it end to end.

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
`contradicted`, and `Lifetimes.contradictions` answers the second question
alone, without needing a bracket. `resolve` is retained as a wrapper with
behaviour identical to the original so `creator.py` and `cpu_intervals` are
unchanged.

The two questions part company on one input, and the split is deliberate. A
task-observation the collector could **not read consistently** is a denial
*inside a bracket* and is not one *over a bare span*. A bracket asserts that
nothing changed between its ends, and an unreadable instant inside it cannot
rule a change out — so `_disagreeing`, which `classify` uses, keeps the
original treatment. A span asserts nothing, so there is nothing for the
unreadable instant to undermine; `_conflicting`, which `contradictions` uses,
requires a consistent read that names a different task. Without that split the
full-span scan would let a single failed procfs read anywhere in a capture
retract a row it says nothing about — absence converted into a denial, which
is the same error as converting absence into a pass, pointed the other way.

## What this does not establish

- **No row, no verdict.** This unblocks a decoder that was rejecting evidence
  the contract never required. It produces no validation row, no A7 product
  decision and no measurement. Issue #77 is unchanged.
- **Health is still never healthy.** Actor intervals remain `unknown` unless a
  counter says otherwise; no deadline or continuous-responsiveness statement
  exists on either wire, so per-request status stays `unestablished` for
  component health regardless of coverage. Widening admission does not create
  a positive health claim.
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
  `runner.py` picks an actor's assignment with `startswith(actor_id + ":")`,
  which is the actor's first TID and not necessarily the one that wrote the
  journal. It fails loudly rather than silently today, and is left for its own
  change; this one moves an evidence boundary and is kept to that.

## Source check (2026-09-15)

Read at the commit that added this ADR. `bench/collect/capture.py:502-515`
(`record` samples once before the `perf` spawn, then on a 50 ms
`CollectorHealth` period, then once in `finally`); `:274-303` (`ProcSampler`
polls, "not continuous coverage"). `bench/collect/runner.py:928-930` (the row
window is `arming + lead_s`, width `measure_s`) and `:641-642` (requests are
admitted only when `begin_ns <= r.begin_ns < r.end_ns <= end_ns`).
`bench/collect/intervals.py:71-98` (`resolve` before this change: bracketing
pair, barrier scan over the widened window, conflicting-observation scan,
single-candidate rule). `bench/collect/validation.py:77-100` (`_cover`
requires `covered == end - start` and all-known status, else
`unestablished`). `docs/research/2026-09-05-zero-copy-validation-contract.md`
§2 (exclusive assigned test CPUs; "traced for the whole row") and §5 ("CPU and
health state covering the request");
`docs/research/2026-09-10-issue77-validation-contract-review.md` §A row A5 and
its placement rule.
