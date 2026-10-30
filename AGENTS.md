# AGENTS.md

## Agent skills

### Issue tracker

Issues live in GitHub Issues for `cyljacky02/zl4`, driven via the `gh` CLI. See `docs/agents/issue-tracker.md`.

### Triage labels

The five canonical triage roles, using their default label strings. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: one `CONTEXT.md` plus `docs/adr/` at the repo root. See `docs/agents/domain.md`.

## Issue 77: zero-copy notification slots

Issue 77 is decided: four slots stay, and eight is an experimental build option only. Before proposing, planning or running any zero-copy slot, memlock, slow-reader, NIC or validation work, read in this order:

1. `docs/adr/0026-retain-four-zero-copy-notification-slots.md`: the decision, its scope, and what reopening it requires.
2. `docs/research/data/2026-10-30-linode/README.md`: the NIC payoff record behind it. `python derive.py --check` in that directory reproduces every figure.
3. `docs/research/2026-10-29-zero-copy-nic-payoff-contract.md`: the precommitted gates and the ordered outcome rule that the record applies.
4. History, for context:
   - `docs/research/2026-09-05-zero-copy-validation-contract.md`: its Step 2B and Task 4 ended with ADR-0026, and PRs #82–#87 are superseded.
   - `docs/research/2026-10-29-issue77-nic-payoff-first.md` and `docs/research/2026-09-10-issue77-validation-contract-review.md`.
   - `docs/adr/0025-physical-occupancy-census-at-batch-intake.md` with `bench/EVIDENCE.md`: what is instrumented versus established.

New slot work starts from a new issue, with its own precommitted contract and explicit authorization.

Precedence when sources conflict: **measured evidence / repo ADR > reviewed Issue 77 product decision > Decision Baseline > future architecture hypothesis.** Missing evidence is never converted into a favourable decision.
