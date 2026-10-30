# AGENTS.md

## Agent skills

### Issue tracker

Issues live in GitHub Issues for `cyljacky02/zl4`, driven via the `gh` CLI. See `docs/agents/issue-tracker.md`.

### Triage labels

The five canonical triage roles, using their default label strings. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: one `CONTEXT.md` plus `docs/adr/` at the repo root. See `docs/agents/domain.md`.

## Issue 77: zero-copy notification slots

Before proposing, planning or running any zero-copy slot, memlock, slow-reader, NIC payoff or validation work, read in this order:

1. `docs/research/2026-09-05-zero-copy-validation-contract.md` — the operative plan; its §9 is the execution order, §8 the verdict algebra.
2. `docs/research/2026-10-29-issue77-nic-payoff-first.md` — why §9 now runs the NIC payoff first and parks Step 2B (PRs #82–#87); the sitting itself is precommitted in `docs/research/2026-10-29-zero-copy-nic-payoff-contract.md`.
3. `docs/research/2026-09-10-issue77-validation-contract-review.md` — the §9 step 1 review, the Step 2A/2B split, and the standing decisions (Issue 77 is not reframed by the Decision Baseline; coalescing is not admitted).
4. `docs/adr/0025-physical-occupancy-census-at-batch-intake.md` and `bench/EVIDENCE.md` — what is instrumented versus established.

Precedence when sources conflict: **measured evidence / repo ADR > reviewed Issue 77 product decision > Decision Baseline > future architecture hypothesis.** Missing evidence is never converted into a favourable decision.
