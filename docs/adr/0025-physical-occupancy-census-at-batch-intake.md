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
see. `OccupancyTracker` (`src/evidence.zig:456-614`) composes the ownership
tracker rather than replacing it — the two answer different questions and both
are still needed — frames each batch by its completion count, and retires each
named buffer at its own completion record, so the intake-to-ownership handoff
counts a buffer once per batch (`close`, `src/evidence.zig:592-613`, sums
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
(`src/evidence.zig:185`). This commit's predecessor added a `Kind` variant and
two structs to that schema without bumping the version, which is worth
recording because it looks like an oversight and is not.

There is exactly one consumer, `bench/evidence.zig:78`, and it *hard-rejects*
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
- `cq_ready` is reported as `slack`, never added and never attributed to a
  direction. A non-zero value at the peak instant means the figure is an upper
  bound whose split is unobservable.

Cost when evidence is disabled is none: the census body and the completion's
`buffer_id` sit inside `if (evidence_enabled)`, so no argument expression is
evaluated, and no field is added to `Conn` — the 152/184 layout assertion holds
by construction.

This ADR records a measurement contract. It is not a product decision: four
slots, `zerocopy_min off`, `recv_bundle off` and the README's 64 KiB guidance
are unchanged by it, and issue #77 remains open. Measuring occupancy does not
promote anything.

## Source check (2026-07-05)

Every line reference above was read at the commit that added this ADR:
`src/bufring.zig:149-152` (`push` increments `pending`, decrements `held`) and
`:269-272` (`flush` advances and zeroes `pending`); `src/worker.zig:748-759`
(census sampled before the `for (cqes) |cqe| self.dispatch(cqe)` loop);
`src/evidence.zig:185` (schema and version literal), `:456-614`
(`OccupancyTracker`), `:592-613` (`close`); `bench/evidence.zig:78` (the sole
consumer's version gate). `OwnershipTracker` declares `union_holds` and
`direction_buffers[2]` at `src/evidence.zig:263-264` and reports both from
`summary` at `:336-341`, which is the machinery the derived per-direction
split is built on. The census now reconciles `held` against that union at the
census instant (`src/evidence.zig:523-524`) and records disagreements as
`reconcile_errors`; the identity itself remains proved only against forged
records.
