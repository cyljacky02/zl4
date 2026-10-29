# Issue #77: validation contract review (§9 step 1) and resolution

Review date: 2026-09-10. Subject:
[`2026-09-05-zero-copy-validation-contract.md`](2026-09-05-zero-copy-validation-contract.md)
("the contract"), reviewed against issue #77, ADR-0010, the zero-copy lifetime
and accounting ADRs (0006, 0017, 0018, 0023, 0024, 0025), the
[kernel contracts note](2026-09-05-zero-copy-kernel-contracts.md), the
[product-decision note](2026-09-05-zero-copy-product-decision.md),
`bench/EVIDENCE.md`, and the `kick`/startup paths in `src/tcp.zig` and
`src/main.zig`, all at PR #78's final commit `7d6a853`.

Status: **review complete; contract execution BLOCKED pending the amendments
in §B and the Step 2B work in §A.** This note is the canonical record of the
review and of the decisions taken on it. The contract carries a status
pointer to this note; PR #78 carries a summary comment pointing here. Neither
copies the content.

This note authorizes nothing. Four notification slots, `zerocopy_min off`,
`recv_bundle off` for the validation scope, and the README's 64 KiB guidance
remain the production defaults; issue #77 remains open.

*(Annotated 2026-10-29: the
[payoff-first amendment](2026-10-29-issue77-nic-payoff-first.md) reorders §9
so the NIC payoff runs before the rest of Step 2B and Task 4. D3's "deferred
to §9 step 4" and the order in the execution-decisions diagram below no longer
describe the plan; D3's outcome branches are unchanged.)*

## Verdict

The contract is consistent with #77, ADR-0010, the lifetime/accounting ADRs
and the kernel note (§C). PR #78 implemented the right instrumentation in the
right direction and is accepted as **§9 Step 2A: instrumentation slice 1**.
It is not the whole of §9 step 2: `bench/EVIDENCE.md` describes itself as
"the first instrumentation slice, not the complete validation contract", and
its Remaining Work list names items the contract makes mandatory (§A). Eight
ambiguities or overclaims in the contract text need amendment before any row
can be judged (§B). §9 step 3 (Task 4) cannot start until both are done.

The ordering debt noted at review time — step 2 was executed before step 1 —
is discharged by this review: what #78 built is inside §3's scope and
correct; what it did not build is enumerated below rather than discovered
during a paid sitting.

## Decision 1: #77 is not reframed by the Decision Baseline

Raised at review: the Decision Baseline's D-008 (adaptive zero-copy policy),
§7.1 (notification slots as finite credit) and Q2 could be read as making
#77's three static options a superseded decision shape.

**Ruling: no.** #77 continues to answer its original bounded question — four
physical notification slots versus eight, in the current implementation. A
future adaptive TX controller answers a different question: given an
evidence-approved physical capacity, how aggressively should runtime consume
it. The dependency runs one way:

```text
#77: physical capacity / cost envelope  →  4 or 8 evidence-approved
                                        →  future adaptive TX: credits,
                                           size, pressure, backlog policy
```

If #77 ends "retain four", the future controller starts with four credits.
If it ends "eight is safe and worth shipping", the controller has physical
eight and may open N of them at runtime. The two outcomes do not conflict,
and a baseline document does not retroactively rewrite an evidence question
in progress. Precedence, as established: **measured evidence / repo ADR >
reviewed #77 product decision > Decision Baseline > future architecture
hypothesis.**

## A. Step 2B: contract-mandatory work not delivered by PR #78

Each item is required by the contract and listed as unimplemented in
`bench/EVIDENCE.md` "Remaining Work" at `7d6a853`. All are **mandatory**; the
proposal to downgrade any of them to "unobserved, reported" was considered
and **rejected**, because each bears directly on memory safety, lifecycle
correctness, victim isolation, memlock behaviour or rollback correctness —
the questions #77 asks — and is not optional telemetry.

| # | Contract requirement | Where it lives in Step 2B |
|---|---|---|
| A1 | §6: deterministic `SEND_ZC` / `SENDMSG_ZC` opcode fixtures ("the evidence patch must provide" them; `kick` chooses by chain shape, `src/tcp.zig:874,918`) | harness / evidence-build fixture |
| A2 | §3: version-matched kernel charged-page account/release probe with archived source, attach points, config, self-test; row `unestablished` without it | external kernel tooling (BPF/trace adapter under `bench/`) |
| A3 | §4 FIN row: client `shutdown(SHUT_WR)` and required EOF; backend echo, observe EOF, half-close | harness (strict FIN/EOF fixtures) |
| A4 | §3: connection reference count on every slot-transition event | evidence-only proxy instrumentation, comptime-gated |
| A5 | §2/§5: actual running CPU per proxy, generator, backend and collector thread for the whole row; migration invalidates; component health covering each request | **external collector** (scheduler trace, `/proc`, affinity, health snapshots, offline join by timestamp). Not in the proxy datapath |
| A6 | §4 silent-peer rows: pending-notification history through the +15 s hard stop | **external live collector**; the exit-only recorder cannot witness its own death |
| A7 | §2/§4 manifest and milestone capture; §8 verdict classification (`failed` / `invalid` / `unestablished`) | harness / analyzer infrastructure |
| A8 | §2 "byte-verifying generators", §8 "zero corrupt bytes": `rr` counts bytes without checking payload | harness: `rr` gains deterministic payload / request-ID / expected-echo verification (see B5) |

Placement rule (decision): **the proxy is the object under test and is not
modified to make itself observable beyond evidence-only, comptime-gated
instrumentation.** CPU attribution, charged pages and hard-stop history are
observed from outside and joined offline. No `sched_getcpu()` or equivalent
in the request datapath.

## B. Contract defects requiring amendment

All eight were confirmed as real ambiguities or overclaims, not style. Rulings
follow each; the contract text is authoritative where wording differs.

**B1. Drift-bracket threshold unspecified.** §7 says "a drift failure
invalidates the set" with no number. **Ruling:** adopt the predecessor's
±10% rule, and carry its full algebra into the contract rather than a bare
percentage. The predecessor algebra (ADR-0023, ADR-0024, `bench/threeway-
rounds.sh` `BRACKET=`, `2026-09-04b-linode/README.md`): the baseline
contender runs first in every round and again last under `<it>last`, around
the rotated candidate set; drift for the round is `last / first` on the
workload's raw rate; a round outside ±10% is flagged. The predecessor then
*read that round's gaps against the bracket* while leaving medians alone;
the contract already chose the stricter consequence — a drift failure
invalidates — and keeps it. Granularity is the round (ADR-0010's per-round
pairing). The metric is the `RESULT`-equivalent rate in the unit
`bench/threeway.sh:405-407` assigns per mode: bulk MB/s, request/response
and paced/mixed-victim rows req/s, churn conn/s. **Provenance is kept
separate in the contract text:** the predecessor established bracket
placement and the ±10% precedent for bulk MB/s only; the per-round `invalid`
consequence and the req/s and conn/s mappings are this contract's extension
(a policy choice accepted at #79 review), not predecessor evidence.

**B2. Mixed-row duration conflict.** §4 runs victims for 15 s; §7 puts every
local regression row at 5 s warmup + 30 s and lists the mixed row.
**Ruling: §4 wins.** Ordinary local regression rows are 5 s + 30 s; the
mixed FIN + victims row follows §4's 15 s victim measurement window. §7 gains
an explicit exception. The mixed row is not stretched to fit the generic
table.

**B3. "Isolated CPUs" undefined.** **Ruling:** do not define it as
`isolcpus=`/`nohz_full=`; that binds the contract to boot configuration and
kernel isolation flags are not a jitter guarantee anyway. Define **exclusive
assigned test CPUs**: four distinct logical CPUs; exclusive placement of
test actors; effective affinity recorded; actual running CPU traced (A5);
migration outside assignment invalidates the row; no competing test workload;
IRQ and housekeeping placement recorded. `isolcpus`/`nohz_full` are optional
and recorded if present. This gives Linode dedicated, other dedicated VMs and
bare metal one contract.

**B4. `idle_timeout` semantics.** Missing from §2's captured-config list
although the FIN row depends on it; the exhaustion row does not state its
own. **Ruling:** add `idle_timeout` to captured config and precommit 60 s for
the FIN row, the exhaustion row and the mixed safety row. Only a row whose
purpose is an intentional timeout uses a short timeout, and that value is
written in the manifest. Verdict consequences are stated in the contract so
the rule cannot be read as excluding bad samples: wrong or unprovenanced
timeout → `invalid`; correct 60 s timeout but a non-intentional-timeout row
still lost a slow reader to the reap → `failed`; in neither case is the row
re-read as a clean arena, backpressure or isolation result.

**B5. Victim byte integrity.** §2 claims byte-verifying generators; the
victims are `rr`, which does not check payload. **Ruling: the contract is not
lowered; `rr` is changed** (A8). A 100 µs exchange with corrupted payload is
not a success. §8's "zero corrupt bytes" applies to victims too.

**B6. `CAP_IPC_LOCK` in the initial user namespace cannot be self-proved.**
A refused `NS_GET_PARENT` is a resolved observation, not membership (ADR-
0025). **Ruling:** the contract requires **external host attestation** of the
**creator thread** — the thread that executed `io_uring_setup`, where the
kernel evaluates `CAP_IPC_LOCK` (`2026-09-08-process-memlock-provenance.md`)
— not of the process in general. Chain: creator-thread setup snapshot and TID
→ that thread's user-namespace handle read externally and correlated to the
snapshot → an independently authenticated host `init_user_ns` reference,
with the collector recording why its own procfs view is the host's
(`/proc/1/ns/user` alone is only the PID 1 of whatever procfs is being read).
Any break in the chain, including a runner that is itself a container or
nested user namespace, makes the dependent cells `unestablished`. A positive
attestation remains conditional capability evidence: no
`ns_capable_noaudit()` result or security-hook outcome is observed, and no
bypass Boolean is derived. No inference.

**B7. Kernel identity.** §6 names upstream v6.12 and v6.17; the kernel note
audited upstream tags only. The 6.12 cell would run on Debian 6.12.x and the
6.17 cell on an Azure 6.17.0 vendor kernel; `uname` is not source semantics,
and the accounting site is the load-bearing claim (v6.12 `SENDMSG_ZC` not
charging). **Ruling:** every kernel cell records kernel release, source
commit/tag, config, the identity of the relevant `io_uring/net.c` accounting
code, and the probe attach site. Task 4 prefers exact upstream or
source-identifiable kernels. A vendor kernel is admissible only with its
source package and a backport/source audit showing the accounting site
matches the contract's assumption; otherwise that cell is `unestablished`.

**B8 (from §D, promoted to an amendment).** §8's 5-second teardown gate and
the loopback pin-release path need normative qualification in the contract
body, not only here — see D1/D2. Wording must distinguish "5-second cleanup
is a validation acceptance tolerance, not a kernel lifetime guarantee", and
"loopback notification/pin-release timing is not proof of NIC-backed
timing". A local pass may state that lifecycle met the test tolerance in
this loopback profile; it may not state that kernel or NIC production
release always occurs within 5 s.

## C. Consistency checks that pass

- **#77 required evidence.** All six items map to contract sections:
  connection-state memory → `off8/off4` layout comparison (§7) plus the
  static 152/184-byte figure; unprivileged `RLIMIT_MEMLOCK` → §6;
  slow-reader isolation and pinned bytes under `recv_high` → §2/§4/§5;
  teardown/cancellation with the larger in-flight set → §3 ("prove slots
  above index 3 were used", "no slot reused while its notification was
  owed"); non-bulk latency/throughput → §7; rollback → §4. #77's guardrails
  are preserved in §1, §8 and §9 step 5.
- **ADR-0010.** Per-round interleaving, lead rotation, median of paired
  ratios, ≥100 first-exchange samples before a cohort p99 is a gate, the
  `rr-slow` 200 ms / 100 ms-adjacency cluster rule: all match the ADR's
  revalidations. The contract is stricter than ADR-0010 on `rr` and churn
  (three rounds rather than single); acceptable.
- **ADR-0006 / ADR-0018.** Slot free only when its notification has arrived
  (`zc_pending`), notifications deliberately uncancelled, cancellation by
  exact `user_data`, `-EALREADY`/`-ENOENT` as expected results: consistent.
- **Kernel note.** `F_MORE` on an error CQE owes a notification and §3's
  "separate terminal outcome" covers pre-allocation failure; charge is
  `(len >> PAGE_SHIFT) + 2` pages per charged send with v6.12 retries able to
  accumulate, which §6's calibration ("retry pattern") absorbs; the bypass is
  `CAP_IPC_LOCK` in `init_user_ns` at ring creation, not root, and §6 records
  capability; the v6.12 `SENDMSG_ZC` cell is correctly excluded from the
  refusal gate.
- **ADR-0023 / ADR-0024.** The NIC efficiency gate is non-operative here and
  no NIC inference is drawn from loopback; 32 KiB is kept as a separate
  claim, matching ADR-0024's "measured non-improvement" on NIC.
- **Startup proof exists.** `src/main.zig:222` prints the compiled slot
  count, `:232` the threshold, as §1 requires.
- **§6 limit arithmetic is reachable.** `MAX_SEND` is 1 MiB (`src/tcp.zig:36`),
  charging 258 pages per send at 4 KiB pages; a 2 MiB hard limit is exhausted
  by two such sends, so positive refusals in the constrained cells are
  expected rather than hoped for.

## D. Scope limits the decision must carry

- **D1. Teardown tolerance.** The §8 5-second cleanup gate is a test
  tolerance. The kernel note (lifetime, item 4) finds no teardown-time
  guarantee; `io_ring_exit_work` warns and waits rather than releasing.
  Amended into §8 (B8).
- **D2. Loopback release path.** On loopback every zero-copy send is copied
  at local delivery (`skb_orphan_frags_rx` → `skb_copy_ubufs`; call site is
  version-specific), so pins release at a different point than behind a NIC
  send queue. A loopback lifecycle pass does not transfer to NIC timing.
  Amended into §8 (B8).
- **D3. Passing this contract cannot yield "ship eight".** #77's payoff is
  NIC efficiency, deferred to §9 step 4. The outcome tree follows §8's
  verdict algebra, which has three statuses, not two:

  ```text
                          Local contract rows
                                 │
            ┌────────────────────┼────────────────────┐
     INVALID / UNESTABLISHED   valid FAILED              PASS
     (harness, probe, CPU      (armed, complete,         (every gate met)
      attribution, provenance   product/safety gate          │
      defective or unarmed)     violated)                    ▼
            │                    │                  8 locally safe
            ▼                    ▼                        │
     NO product verdict.    may support               NIC contract / run
     Fix or arm the cause;  "retain four"                   │
     rerun the predeclared  after review           ┌──────┴──────┐
     row, retaining the                        no payoff       payoff
     original attempt                              │             │
     and its status.                          retain four     ship 8
  ```

  A broken collector, an unarmed kernel probe or missing CPU attribution is
  `invalid` or `unestablished` and yields no verdict in either direction; it
  is never converted into "retain four", just as missing evidence is never
  converted into a favourable decision.

  #65 established that eight slots engage zero-copy better; this contract
  asks whether eight introduces unacceptable cost or safety regression; the
  NIC contract asks whether the extra engagement is a product payoff. Three
  different questions.
- **D4. Coalescing is not admitted** into #77's current experiment. Without a
  written maximum holding delay, flush conditions for small exchanges / EOF /
  backpressure, a retained-memory bound and a slot-turnover prediction it
  cannot be compared (§1). If #77 does not end in eight, the answer is
  "retain four" — not "start coalescing". Coalescing and adaptive TX get a
  separate research issue and, later, a Decision Baseline entry.
- **D5. Tail-gate noise.** The §8 per-round 1.10 ceiling on p99.9 with
  n≈10,000 reads the top ~10 samples per round. On a shared or noisy host
  this produces `failed` on noise; it is a cost to budget for in Task 4's
  rig, not a defect in the rule.

## Execution decisions

**PR #78 is frozen at `7d6a853`.** It is coherent as instrumentation slice 1,
has three recorded human review rounds (`5145523785`, `5159075182`,
`5159342714`), and the invariant "reviewed HEAD = CI-covered merge SHA" is
worth more than saving a PR. No review note, contract pointer, amendment or
Step 2B work is added to `issue77/evidence`. A final `test.yml` dispatch at
exactly `7d6a853` precedes merge; merge uses a **merge commit, not squash**,
because the branch's commit messages are decision provenance.

**Step 2B is a new review boundary**, after a contract amendment PR:

```text
7d6a853 ── final test.yml ── verify counts ── merge PR #78
    │
    ▼
Contract Amendment PR   (this note, contract status pointer, B1–B8,
                          precedence rule, AGENTS.md and
                          docs/agents/issue-tracker.md discoverability;
                          contract semantics only, no tooling)
    │
    ▼
merge amended contract  →  an executable specification: no unspecified
                          drift threshold, no conflicting row durations,
                          no ambiguous CPU isolation, no missing
                          idle_timeout semantics, no ambiguous
                          byte-integrity claim, no impossible
                          init_user_ns self-proof, no ambiguous vendor-
                          kernel identity, no loopback/NIC lifetime
                          overclaim
    │
    ▼
Step 2B tooling / instrumentation PR (A1–A8)  ──  human review
    │
    ▼
Task 4 preflight  ──  Task 4 (§9 step 3)
```

Measurement semantics are frozen before any collector is written, so that
"15 s or 30 s", "what is isolated", "what is drift", "do victims verify
payload" and "what counts as a kernel match" are not decided mid-implementation.

## Execution state after this review

```text
#77                      OPEN
PR #78                   MERGED (merge commit 6f5676e, not squashed);
                         final correctness CI 34401022746 at 7d6a853:
                         23 pass x4, 19 pass x2, 294/336 (42 skipped) per
                         mode, +1 test vs 1ce1546 (creator-provenance
                         regression), skips unchanged
§9 step 1                CONTRACT REVIEW COMPLETE (this note)
§9 step 2A               PR #78 instrumentation slice 1 — COMPLETE
§9 step 2B               NOT STARTED — blocked on contract amendment
§9 step 3 / Task 4       NOT AUTHORIZED, NOT READY
Decision Baseline        FROZEN; does not reframe #77
```

Incident recorded for archaeology: merge `6f5676e` auto-closed Issue 77
because commit `bd28f1c`'s message contained a GitHub closing-keyword phrase
inside a negation ("not authorization to … close #77"). The issue was
reopened at once with a comment naming the cause. This was a GitHub automation
side effect, not a product decision, a review failure or a merge-correctness
failure; PR #78 is unaffected. The rule that follows is in
`docs/agents/issue-tracker.md`.
