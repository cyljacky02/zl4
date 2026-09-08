# Physical arena occupancy is a census sampled at batch intake, not a count of ownership events

The contract's retained-buffer headroom gate needs an **upper** bound on how
many arena buffers userspace physically occupies. The ownership tracker cannot
supply one, and the reason is structural rather than a missing feature.

**Why event counting cannot bound occupancy.** `OwnershipTracker` observes
ownership *mutations*, so a buffer that a copied-but-undispatched completion
already holds is invisible to it: the worker dispatches each CQE fully before
the next, so two already-completed closing receives arrive as
acquire/release followed by acquire/release and report a peak of one instead
of two. Worse, `BufRing.push` (`src/bufring.zig:149-152`) moves a buffer to
`pending` and decrements `held`, and only `flush` (`:269-272`) publishes it to
the kernel — so a buffer whose ownership event says `ring` **remains
physically occupied until the next flush**. An event-counting design
undercounts by the entire unpublished set, and no amount of extra event kinds
fixes it, because the quantity is a property of the ring's publication state
and not of any event.

**The decision.** `Worker.dispatchBatch` (`src/worker.zig:748-759`) samples one
`intake_copied` census per `copy_cqes` batch, *before* any completion in the
batch is dispatched, because that instant is the batch's physical maximum:
dispatch only trades intake for ownership, never adds to it. The census reads
`held` and `unpublished` straight from the ring's own production bookkeeping
rather than recounting events, which is what captures the set ownership cannot
see. `OccupancyTracker` (`src/evidence.zig:487-668`) composes the ownership
tracker rather than replacing it — the two answer different questions and both
are still needed — frames each batch by its completion count, and retires each
named buffer at its own completion record, so the intake-to-ownership handoff
counts a buffer once per batch (`close`, `src/evidence.zig:636-667`, sums
`held + unpublished + carrying` and samples before the batch's own buffers pop).

**The combined bound reads no replayed state, and that is load-bearing.**
`carrying` counts the batch's named buffers deduped *within the batch only*.
It is deliberately not deduped against the live owned set, even though a
buffer both owned and named is one physical buffer counted twice. The reason
is the error channel: a disagreement between the ring's `held` and the
replayed owned union increments `reconcile_errors`, which clears
`split_established` but **not** `established`. Were `carrying` to consult that
union, a spurious replay hold would silently *lower* the figure the headroom
gate reads, with no flag raised — an undercount passes a gate it should have
failed, while the overcount this rule accepts only fails one it should have
passed. So all three terms of the combined bound are either ring-authoritative
or framed by records whose violations clear `established`, and the bound errs
high by construction.

**Uncopied completions are added to the bound, not made a condition of it.**
*(Amended by the commit that added `Occupancy.bound`.)* A census also reads
`cq_ready`, the completions the kernel has posted that this worker has not yet
copied. With `recv_bundle off` each names at most one provided buffer, and
those buffers are physically occupied at the census instant while appearing
in none of `held`, `unpublished` or the batch's own completions. As first
written, this ADR reported `cq_ready` as `slack` and made `established`
require it to be zero at the peak census. That had the same defect this ADR
already records for `unattributed`, and more reachably: the peak was selected
by measured occupancy alone, so a smaller census with completions still
uncopied could be the instant whose true occupancy was highest, and
`established` would read the peak's slack of zero and hold. `bench/EVIDENCE.md`
notes `cq_ready` is zero at each drain loop's final batch, which implies it is
routinely non-zero at the batches before it — so a non-peak census with slack
is the expected case, not the corner. No Linux run has measured how often.

Three resolutions were put side by side. *Declare only* leaves a known hole
inside the one flag the branch relies on. *Require `cq_ready == 0` at every
census* is symmetric with the `unattributed` fix but, if non-zero `cq_ready` is
routine, makes `established` false in nearly every real run — a metric that
establishes nothing, and no Linux data exists to size that risk. *Absorb it
into the bound* is what was taken: `buffers + cq_ready` is a valid upper bound
at every census, so `close` selects the peak on that sum, reports it as
`Occupancy.bound`, and `established` no longer mentions slack. This follows the
rule stated above — err high rather than let the figure depend on a condition
— and it costs something that must be said plainly: **`bound` is no longer a
measured occupancy but a bound that includes uncopied arrivals.** `buffers` and
`slack` are therefore both kept on the peak, so a reader can see how much of
the figure was measured and how much was arrival. When every census has zero
slack, `bound == buffers` and the peak selection is unchanged.

What this does *not* rescue is the split. `cq_ready` is unattributable to a
direction by construction, so a census with slack has occupancy no row can
claim — the same species as the unpublished set. `split_established` is
therefore also cleared by `slack_censuses`, a run-wide count kept separate
from `unattributed_censuses` so a retracted split names its cause. If slack is
as routine as `bench/EVIDENCE.md` implies, per-direction rows will rarely be
gateable on real traffic; that is the honest position, since no consumer-side
rule can attribute what the census cannot observe. Reporting each row plus
slack as a per-direction bound was considered and not taken: it would make
the rows mean one thing when the flag is set and another when it is not,
where the `unattributed` precedent retracts instead.

**Directional budgets use independent maxima; peak composition stays diagnostic.**
*(Amended for decision 2.)* `OccupancySummary.direction_peak` contains two
`DirectionPeak` values, each with `buffers` and its own `monotonic_ns`.
`close` selects each independently with a strict `>` comparison from the same
owned-plus-carried row used for `physical_peak.direction`. Ties retain the
first instant; a direction that never exceeds zero retains a null timestamp.
These are the directional budget inputs. They may describe different instants:
**do not sum them; `physical_peak.bound` is the combined figure.**

Keeping only peak-instant rows (A) cannot serve the budget: a row at the
combined-bound peak is at most that direction's sampled maximum and can
undersize its budget. Replacing the rows with independent maxima (B) is valid
accounting; non-coincident maxima are not a defect. We retain both (C) only
because peak composition preserves a visible same-instant diagnostic:
rows minus cross-direction overlap plus unattributed equals `buffers` in the
both-directions fixture. That test pins a regression contract; it did not find
the earlier carrying defect, which reviewers found by error-channel reasoning.
No in-repo consumer reads the composition beyond tests and wholesale analyzer
JSON output. Retaining it is neither a compatibility requirement nor better
budgeting, and can be reversed if the diagnostic proves unused.

Both directional quantities require `split_established`: they depend on the
replayed owned set, whose `reconcile_errors` can retract that flag. Peak
composition is not a directional budget input even when the flag holds.
Every census must have zero slack (and satisfy the other split conditions)
before either directional quantity is established. Whether real Linux runs
can meet that condition is unmeasured; maxima do not attribute slack.
**Decision 3: retain conservative owned/carried overlap.** Carried rows are
deduped within the batch, not against existing ownership; both directional
maxima and peak composition intentionally inherit that overlap. A buffer
already owned in a direction and named again by the batch contributes twice
to that row. This can oversize a directional budget, not undersize it.
Directional deduplication would be valid in principle under
`split_established`, whose reconciliation error channel can retract replay-
dependent figures; the combined bound's prohibition on replay-based dedup
is not a reason to call directional dedup unsafe. We decline that tightening
because retaining the conservative row needs no new bookkeeping and preserves
the existing same-instant diagnostic convention. The forged overlap fixture
pins this behavior; production reachability remains unproved. This closes the
accounting choice, not the Linux evidence gap. No code or gate changes.

A consequence worth stating plainly: **a copied batch must not be dispatched
any other way.** A bare `dispatch` call emits no census, so a fixture that
dispatches single completions produces an unframed stream, which is counted as
a framing error rather than silently trusted.

**Two alternatives, both designed in full before this was picked.** Emitting a
per-CQE intake record roughly doubles receive-path record volume against a
bounded capacity and *still* misses the unpublished set. Promoting the batch to
its own module puts a leak-if-`close`-is-missed invariant into the ring loop in
exchange for a name. The census is the shallowest interface that answers the
gate's actual question.

**Framing violations degrade one row, they do not poison a run.** A completion
outside a batch, a batch whose completion count disagrees with its census, or a
census without figures increments `framing_errors` and clears `established`,
while leaving the ownership summary intact. `established` is deliberately
separate from the analyzer's `valid`: stream integrity and gate eligibility are
different questions.

## The artifact schema, and why version 1 did not bump

The records serialize as JSONL under `schema="zl4-evidence", version=1`
(`src/evidence.zig:186`). This commit's predecessor added a `Kind` variant and
two structs to that schema without bumping the version, which is worth
recording because it looks like an oversight and is not.

There is exactly one consumer, `bench/evidence.zig:83`, and it *hard-rejects*
anything but version 1 (`version != 1` → `error.UnsupportedSchema`). Producer
and consumer are both in this repo and change in the same commit; the change
was additive-optional (a new `kind`, and `intake: ?Census = null`). Bumping
would have broken the consumer's own gate for no reader's benefit.

**The rule this sets, and its expiry:** while there is one in-repo,
version-pinned consumer, additive-optional schema changes do not bump the
version. The first out-of-repo or version-tolerant consumer voids that rule and
needs its own decision — at which point additive changes become observable to
a reader who cannot be updated in lockstep, and the version has to carry the
signal instead.

`OccupancySummary` is not in that artifact — it is computed offline — but it
**is** serialized in the analyzer's stdout JSON via `Analysis.occupancy`
(`bench/evidence.zig:14`), into a fixed 8 KiB buffer that fails to exit code
2 on overflow (`:46-48`, shared formatter at `:52-56`), with no version field
of its own. So the rule above does not govern it and nothing signals additive
changes to it. Decision 2 adds two small structs rather than scalars; a
maximum-width populated numeric fixture now round-trips through the same
formatter and its actual 8 KiB capacity (`bench/evidence.zig:139-182`). This
checks the current shape, not arbitrary future additions or the process exit
path.

## What this does not establish

Recorded here because an accounting ADR that lists only what it proves is a
hazard:

- **Per-direction physical rows on real traffic.** *(Amended by the commit that
  added the derived split.)* The rows now exist: `held` and `unpublished`
  remain worker-wide scalars, so the split is derived consumer-side from the
  live owned set snapshotted at the census instant plus the batch's carried
  buffers, with cross-direction ownership counted once in the union and in
  both rows. Two things are still unestablished. The unpublished set cannot be
  attributed to a direction at all, so any run with a non-zero `unattributed`
  reports a combined bound it cannot split — hence `split_established`
  separate from `established`. That flag is a claim about the *run*, so it is
  cleared by `unattributed_censuses`, a count over every census, not by the
  peak census's own `unattributed`: the peak is selected by the combined
  figure, so a smaller census can be the one whose rows were incomplete, and
  reading only the peak would report a split the run cannot deliver. The count
  is reported so a retracted split has a visible cause. And the reconciliation
  of `held` against the live owned union has been exercised only against
  forged records; whether that identity holds on real Linux traffic is
  unproved, which is why a disagreement clears `split_established` but not
  `established`.
- **Bundled receives.** One completion consumes a span, so the per-CQE bound
  collapses. Scope stays `recv_bundle off`.
- **Payload bytes.** Still latest-snapshot sums, never physical arena bytes.
  Only the buffer *count* became an upper bound.
- **Process identity and memlock provenance.** Uninstrumented; see
  `bench/EVIDENCE.md`. Rows depending on refusal-path provenance stay
  unestablished.
- **Slack is bounded, not attributed.** *(Amended by the commit that added
  `Occupancy.bound`; this bullet originally read "never added".)* `cq_ready`
  is added into `bound` at every census and reported as `slack` at the peak.
  It is never attributed to a direction, so any run with a non-zero
  `slack_censuses` has a combined bound it cannot split. `established` is
  unaffected by slack; `split_established` is cleared by it.

Cost when evidence is disabled is none: the census body and the completion's
`buffer_id` sit inside `if (evidence_enabled)`, so no argument expression is
evaluated, and no field is added to `Conn` — the 152/184 layout assertion holds
by construction.

This ADR records a measurement contract. It is not a product decision: four
slots, `zerocopy_min off`, `recv_bundle off` and the README's 64 KiB guidance
are unchanged by it, and issue #77 remains open. Measuring occupancy does not
promote anything.

## Source check (2026-07-05)

Every line reference above was read at the commit that added this ADR and
re-read for the amendments adding `Occupancy.bound` and `direction_peak`:
`src/bufring.zig:149-152` (`push` increments `pending`, decrements `held`) and
`:269-272` (`flush` advances and zeroes `pending`); `src/worker.zig:748-759`
(census sampled before the `for (cqes) |cqe| self.dispatch(cqe)` loop);
`src/evidence.zig:186` (schema and version literal), `:487-668`
(`OccupancyTracker`), `:636-667` (`close`, selecting on `bound` at `:653`
and directional maxima independently at `:647-652` from the shared rows at
`:643-646`);
`bench/evidence.zig:83` (the sole consumer's version gate). `OwnershipTracker`
declares `union_holds` and `direction_buffers[2]` at `src/evidence.zig:264-265`
and reports both from `summary` at `:337-342`, which is the machinery the
derived per-direction split is built on. The census reconciles `held` against
that union at the census instant (`src/evidence.zig:558-559`) and records
disagreements as `reconcile_errors`; the identity itself remains proved only
against forged records.
