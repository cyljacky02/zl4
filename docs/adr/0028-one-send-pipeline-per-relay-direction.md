# One send pipeline per relay direction: it owns the zero-copy slot lifecycle and records its evidence

A relay direction's send side is one module, `SendPipeline` in
`src/send_pipeline.zig`. It holds:
- the backlog chain;
- the slots (`zc`, `zc_pin`, `zc_pending`, `zc_failed`);
- the ENOMEM backoff and the in-flight send's flags and aux word;
- its scatter/gather context and `queued`.

`tcp.zig` drives it with the relay's events and acts on what each returns:
- bytes arrived (`arrived`);
- what to send next (`status`, then `submit`, which prepares the SQE);
- either completion of a send (`completed`);
- the cancel target at teardown (`inFlight`);
- the free (`freed`).

The worker's two send pieces, the `SendCtx` pool and the usage-report flag,
are now `send_pipeline.PerWorker` (`Worker.sends`).

**Why (#127).** The state was a dozen `Dir` fields, and five functions in
`tcp.zig` named them, with 35 function-to-field edges between them:
`kick`, `onSend`, `consume`, `beginClose` and `maybeFree`. Each invariant
was held across several of them, and every zero-copy fix touched two to four
of them at once: `a52269f` (#20, #26), `521f215` (#21), `af185f3` (#24) and
`33aa625` (#61). The case is locality, not CPU, so ADR-0011 does not apply.

**Decision 1: the pipeline works against `BufRing` directly, not through a
narrower view.** The side records, and the pin and deferral rules that keep
a partly-sent buffer out of the kernel's reach (ADR-0018), are what the
pipeline drives. A test double would be a second copy of those rules.
`BufRing.layOut` is instead the part of `init` that follows registration
and mapping. Over memory a test owns, and never registered, it gives a ring
that no kernel reads and that runs `BufRing`'s own code. The pipeline's
tests therefore need no io_uring. Built without the event recorder, whose
clock is Linux's, they run on any host.

**Decision 2: the pipeline records the send side's evidence.** Each record
is built where the state it reports changes, so the next zero-copy change
moves the bookkeeping and its evidence together.
- **Identity.** `Env` carries the connection's identity and the worker's
  recorder. `SendPipeline.record` stamps every record about a direction
  with what each one carries: the connection's identity and reference
  count, and the pipeline's slot state. The receive side's records go
  through it too.
- **References.** `Env.refs` is `*const u16`: the pipeline reads the actual
  count and never increments or decrements it. The worker takes one reference
  for a successfully queued submission and dispatch keeps it through the
  handler, drops it exactly once on the final CQE, then checks free. `MORE`
  and an owed notification retain it (ADR-0006).
- **Accepted compatibility change.** Records inside a final handler include
  that handler's still-held reference, including receive/after-pause records
  and `notification_released`; `connection_free` follows dispatch's drop.
  Kinds and fields remain unchanged, not all reference values or their timing.
  The obsolete cancel of a connect no longer in flight and its records
  disappear. The in-repo analyzer does not interpret `refs`; fixture
  expectations follow this timing. Historical artifacts keep their original
  values. This is neither byte-identical output to original #136 nor a broad
  external compatibility claim.
- **The checks.**
  - Pipeline tests pin identity and reference snapshots with an externally
    owned submission lifecycle.
  - Worker fixtures exercise the integrated submission/dispatch seam;
    ring-free pipeline tests alone cannot establish refusal/recovery there.
  - Forged in-flight states remain explicit fixture setup, not claims that
    those completions establish production reachability.
- **The slot-use mask.** Its hook moved with `zc_bytes` into the pipeline.

**Decision 3: reserve before preparation; submission references stay in the
worker.** `Worker.submitForPrepared` first reserves the SQE and takes the
actual reference through its existing `fillNaming`, then invokes a synchronous,
non-failing prepare callback. That callback must not reserve another SQE,
enter the ring or publish the SQ: a reservation is not yet a prepared operation.
`SendPipeline.submit` prepares the SQE, commits send state/counters/evidence
and returns its aux word; the worker stamps the final `user_data` last,
after preparation can no longer overwrite it. A failed reservation never
invokes the callback, so it commits no send-preparation state, counter or
evidence and borrows no scatter/gather context. The backlog remains
recoverable; the separate pre-reservation backoff lift below still applies.

This explicitly supersedes original #136's pipeline-owned-reference proposal.
The user accepted the joint #127/#129 integration decisions before this
adaptation, under the precommitted contract on
[#127](https://github.com/cyljacky02/zl4/issues/127#issuecomment-6598187684) and
[#129](https://github.com/cyljacky02/zl4/issues/129#issuecomment-6598188020).
It is a new authorized decision, not a claim that original #136 already had
this ownership model or authorization.

**Layout.** `sctx` is 16 bits, and the context pool is capped at 4096 to
match. A nested struct otherwise pads `Dir`, and `tcp.Conn` would grow from
152/184 bytes to 160/192 (224/320 to 232/328 with evidence). The
compile-time size test requires all four sizes.

**What this does not change.**
- Four notification slots stay the production layout, and
  `-Dexperimental-zc-slots=8` stays experimental (ADR-0026).
- ADR-0017 and ADR-0018 hold as written.
- Counters retain their meaning; no new measurement or capacity claim follows.
- `kick` calls `resumeIfUncharged` **before** reserving an SQE. With no
  notification owed, it lifts ENOMEM backoff even when that reservation is
  refused, preserving ADR-0017's escape clause. A refusal now defers work for
  retry rather than closing, so the ordering is observable and intentional.
  A successful notification that actually held pages remains the other
  backoff-lifting path; a refused send's notification does not lift it.

This work starts from Issues #127/#129 and their accepted, precommitted
bounded refactor/correctness contract. It does not reopen Issue 77, establish
any of its stopped validation rows, or authorize new workloads, infrastructure,
CI dispatch, defaults or slot-capacity changes.

**Tests.** The pipeline's tests are event sequences at its interface. They
cover behaviours that had no in-tree test before: the ENOMEM backoff and
both ways it lifts, the EINVAL downgrade, the 16-buffer and 1 MiB coalescing
limits with the fallback when no context is free, and slot choice by
`zc_pending`. They also pin the invariants above: busy until notification,
`zc_failed` within `zc_pending`, `queued` until notification, the partial
pin, and the cancel's aux word. Their integrated execution and mutation
results require separate verification; no pass is inferred here from their
presence. The evidence test skips in builds without the recorder, as
`.github/expected-skips.tsv` lists.

**Historical original-#136 verification (2026-11-02), not integrated proof.**
The following receipts belong only to that original branch/source; its Linux
lanes covered `09ce59b`, before integration with #137. They do not cover the
adapted candidate. Integrated verification, exact final test inventory and
source identity must be reported separately under the joint contract; no
integrated pass or final count is asserted here.
- **Host tests.** The pipeline's tests pass on a Windows host in both
  layouts, with and without the slot-use mask.
- **Evidence builds.** In a throwaway copy whose clock read was stubbed for
  that host, they pass with evidence on too. There, a replay of each modified
  worker fixture through the pipeline gave the same records at the same
  indices.
- **Builds.** Every Linux test artifact compiles in debug and fast.
- **Linux lanes, at `09ce59b`.** GitHub CI was refused by account billing,
  so test.yml's two VM lanes ran on Linode instead.
  - **Setup.** One `g6-standard-4` per lane, each booted into Ubuntu's
    mainline build of its kernel, the build test.yml boots under virtme-ng:
    6.12.115 and 6.18.60. Each lane ran test.yml's steps in debug and fast,
    with their commands, as an unprivileged user.
  - **Result.** Every step passed. Each mode ran 927 tests. 6.12.115
    skipped 98: 92 build-disabled and 6 its kernel line allows. 6.18.60
    skipped 92, all build-disabled. The worker fixtures (27 per layout), the
    four slot-use mask fixtures in both layouts, and the benchmark and
    attempt-store fixtures all passed.
  - **Not run.** The runner lane, whose kernel is whatever GitHub's
    ubuntu-24.04 runner boots.
