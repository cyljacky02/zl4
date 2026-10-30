# Issue #77: payoff-first execution order (contract amendment)

Date: 2026-10-29. Subject: §7, §8 and §9 of the
[validation contract](2026-09-05-zero-copy-validation-contract.md), as
reviewed on 2026-09-10
([review record](2026-09-10-issue77-validation-contract-review.md)).
Status: **reviewed 2026-10-30; accepted with the corrections below;
operative only when merged.**

*(Outcome, 2026-10-30.)* The sitting took the **FAILED** branch of the
diagram below, on three clean matched rounds: both candidates engaged, and
both payoff gates failed ([record](data/2026-10-30-linode/README.md)). That
is the sufficiency condition of review resolution item 2.
[ADR-0026](../adr/0026-retain-four-zero-copy-notification-slots.md) is the
separately reviewed retain-four decision.

The ADR numbers 0026-0028 that this note cites for parked PR #87 were never
merged. ADR-0026 on `main` is this decision.

This note authorizes nothing: no paid sitting, CI dispatch, rig change,
default or guidance change, and no change to issue 77's state. Four
notification slots, `zerocopy_min off`, `recv_bundle off` for the validation
scope, and the README's 64 KiB guidance remain the production defaults.

## The amendment

The contract asks its two questions in sequence: is eight safe (its local
rows), and then does eight pay (a NIC sitting written afterwards). This
amendment reverses the order. The NIC payoff is measured first, under the
precommitted [NIC payoff contract](2026-10-29-zero-copy-nic-payoff-contract.md).
The local rows, and the Step 2B tooling they need, run only if it passes.

```text
                    NIC payoff sitting (one, precommitted)
                                    │
      ┌──────────────────┬──────────┴─────────┬──────────────────────┐
  INVALID /           FAILED              JOINT-ONLY               PASS
  UNESTABLISHED   (both engaged;      (both engaged; E5       (primary engaged;
  (includes a      E5 and E6 fail)     fails, E6 holds)        E5 holds)
  candidate that
  did not engage)
      │                  │                    │                      │
  no verdict;      supports "retain     no verdict on slots;   §9 step 2 resumes
  another sitting  four": separately    a reviewed amendment   (Step 2B), then
  needs a          reviewed product     names the next         steps 3-4; shipping
  reviewed         decision; local      candidate              eight also needs
  amendment        rows not run                                their pass and a
  and a new `go`                                               reviewed decision
```

The contract text changes in four places, each marked
*(Amended 2026-10-29, payoff-first)*:

- the header's execution status;
- §7: NIC efficiency is measured first instead of deferred;
- §8: the targeted NIC bulk gate, with unchanged numbers, is operative in the
  NIC payoff contract;
- §9: a new step N runs before the rest of step 2, and step 4 no longer
  writes a NIC contract.

## What does not change

- **The question.** It is still four against eight physical slots in the
  current implementation. Decision 1 (the Decision Baseline does not reframe
  issue 77) and D4 (coalescing is not admitted) stand.
- **Every gate.** Shipping eight still needs the local contract's pass, the
  payoff, and a separately reviewed product decision. The amendment removes
  nothing from that path; it only stops paying for it before the payoff is
  known.
- **The verdict algebra and the precedence rule.** An invalid or unestablished
  payoff is no verdict in either direction, and missing evidence is never
  converted into "retain four".

## Why

**The cheaper question was scheduled last.** Shipping eight needs a yes on
safety and a yes on payoff; retaining four needs a no on either. The review's
D3 already makes payoff the deciding question for shipping. A failed payoff
retires the safety question for issue 77, so measuring it first can only
save work.

**The local path's remaining cost, as of 2026-10-29.** All of the following
is recorded on the Step 2B branches, not inferred:

- PRs #82-#87 are drafts with no recorded review. The integration PR, #87,
  adds 62,132 lines across 166 files, including three new ADRs (0026-0028).
- No validation row exists. #87's `bench/EVIDENCE.md` records that the
  acquisition runner has never completed on Linux. Run 5 aborted. Run 7 ran
  on kernel 6.8, outside the contract's kernel cells, is classified `invalid`,
  and refuted the A5 actor and collector health bounds.
- Three evidence keys cannot reach `present` as implemented:
  - A2's verifier admits nothing while §3's probe is unqualified, and the
    kernel tool correlates only its own self-test child, so for the proxy it
    reports `subject_scope_gap`.
  - B6's verifier admits nothing: the host-reference signing key is
    deliberately not retained with the row, which leaves no offline trust
    path.
  - B7 admits only kernels in a reviewed anchor registry that stays empty
    until a Task 4 kernel is reviewed.

  Because §2's headroom gate requires charged pages (A2), no
  supported-capacity row can currently pass it.
- The same branch names contract decisions still open: the rollback deadline
  and whether a rollback row admits a hard stop (§4), replacements for the
  refuted A5 bounds, and how requests that straddle the measurement window are
  attributed.
- The acquisition needs four exclusive CPUs with perf and tracefs access. The
  GitHub-hosted runner has two.
- On #87's branch, the last Linux correctness run that executed is
  34958849408 at `e188f3d`. The 29 commits after it (+35,814/-1,077) have not
  run on Linux, because the branch's two later dispatches (34975528490 and
  35483070621) were not started after an account billing failure.

**The payoff path's cost.** The rig, workload and procedure already exist (the
2026-09-05 sitting for issue #65). That sitting's 15-run shape took 49 minutes
from instance creation to deletion, about $1.06 at $1.296/hour. The
off-rental work is a four-part rig patch (NIC payoff contract, section 3):
one new contender mode, hashed artifacts for every row, a generalized
matched-pair gate, and bounded direct slot-use / per-run boot observations.
The fourth part was added in the 2026-10-30 review; it was not implemented
by draft PR #90 at `9b0ae36`. Its outstanding work is tracked by
[Issue #91](https://github.com/cyljacky02/zl4/issues/91); the NIC contract's
§3 records the subsequent partial-implementation merge boundary.

**What is known, and what is not.** The 2026-09-05 sitting recorded, as
descriptive and non-decision figures, eight slots at 32 KiB running 8.6% more
per core than four at 32 KiB (paired rounds 1.108, 1.043 and 1.086), with
median throughput within 0.5% (paired rounds 0.991, 0.998 and 0.995). It did
not run 64 KiB/eight, the contract's primary comparison. Its record also does
not identify the binary behind its four-slot zero-copy rows: `zl4zc` and
`zl4zc32` ran `nic-proxy.sh`'s default `$B/zl4`, while only `zl4-s4` and
`zl4-s8` were hashed. Their startup logs prove the compiled slot count, not
the source revision. The NIC payoff contract closes this gap for its own rows.
A payoff is plausible, so this amendment may well lead back to the local rows,
this time with a measured reason to pay for them.

## What this supersedes

The order only, not any gate or outcome. Where the documents below say the NIC
contract comes after the local rows, payoff-first replaces that:

- validation contract §7 ("NIC efficiency is deferred") and §9 step 4
  ("Only then write a final bounded NIC contract"), amended inline;
- the [product-decision note](2026-09-05-zero-copy-product-decision.md)'s
  next step 4 ("Only after those gates pass, finalize a bounded NIC experiment
  contract");
- the [2026-09-10 review](2026-09-10-issue77-validation-contract-review.md)'s
  D3 phrase "deferred to §9 step 4", and the order in its execution-decisions
  diagram (Step 2B, then Task 4).

D3's outcome branches stand as written. Both notes carry a pointer to this
amendment.

## Decisions requested from the reviewer

1. **Order.** Accept payoff-first, or reject it and keep §9 as reviewed on
   2026-09-10.
2. **Sufficiency.** Accept that a valid failed payoff (E5 and E6 both fail)
   supports "retain four" without the local rows. Issue 77's six
   required-evidence items price eight's costs; with no payoff they decide
   nothing, and they remain owed in full on the ship-eight path. This agrees
   with step 5 of the
   [product-decision note](2026-09-05-zero-copy-product-decision.md): a
   candidate that misses the agreed value gates does not earn promotion, and
   retaining four is then a legitimate product choice.
3. **Payoff design.** Accept the NIC payoff contract's choices:
   - uid 0 with `CAP_IPC_LOCK`, so the sitting is eight's best case;
   - the secondary 32 KiB/eight contender, so that "retain four" requires eight
     to fail at both thresholds, and so that three contenders give a complete
     three-round rotation;
   - arming in three parts (E4): four binds at 64 KiB, and each eight-slot
     candidate demonstrably engaged. A candidate that did not engage yields no
     verdict, never "retain four";
   - the four-part rig patch, including hashed artifacts for every row, a
     generalized matched-pair gate, direct higher-slot-use evidence and
     per-run boot observations.
4. **Parking.** PRs #82-#87 stay draft, unmerged and unchanged, and no branch
   is deleted. They resume only on a payoff pass, with their own review and an
   exact-HEAD Linux correctness run.
5. **Authorization stays separate.** After merge, the next steps are the
   off-rental rig patch, in its own PR, and then an explicit `go` for one
   sitting, as with issue #65.

## Review resolution (2026-10-30)

1. **Order accepted.** Measure the bounded NIC payoff before the remaining
   Step 2B work and local rows; keep every ship-eight safety gate.
2. **Sufficiency accepted conditionally.** Only three clean matched rounds
   with both candidates armed and both payoff gates failed support a
   separately reviewed retain-four decision. Missing or unarmed evidence is
   no verdict, not a cheaper route to that decision.
3. **Design accepted as corrected, not as originally drafted.** Keep uid 0
   with `CAP_IPC_LOCK`, both candidates, all numerical gates and the 15-run
   rotation. The original E4c inferred higher-slot use from a cross-threshold
   loss comparison and one historical threshold ordering; that is not proof
   of use in this sitting. Both eight-slot candidates now need the direct
   slot-use mask in every clean row. Also require both hosts' boot IDs before
   and after every run: the rig's invocation-start banner cannot detect a
   reboot later in that invocation. These are the fourth required rig-patch
   part, not already-delivered tooling or measured evidence.
4. **Parking accepted.** PRs #82-#87 and their branches remain draft,
   unmerged and unchanged. This review modifies none of them.
5. **Separate authorization retained.** PR #90 needs the fourth part,
   independent review and the required correctness/rig checks before a new
   explicit `go` naming the meter ceiling. This merge authorizes no rig
   implementation, CI dispatch, validation run or rental. Issue 77 remains
   open, with four slots, zero-copy off and the 64 KiB guidance unchanged.

*(Implementation staging, 2026-10-30.)* The later explicit request to land
PR #90 on `main` accepts its parts 1-3 as off-rental slice 1, not the complete
rig patch. The fourth part moves to Issue #91 with separate review/checks;
all execution prerequisites and the requirement for a new metered `go` stand.
