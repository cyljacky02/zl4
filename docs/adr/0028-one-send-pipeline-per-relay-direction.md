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
are now `send_pipeline.Shared` (`Worker.sends`).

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
tests therefore need no io_uring, and they run on any host.

**Decision 2: the pipeline records the send side's evidence.** Each record
is built where the state it reports changes, so the next zero-copy change
moves the bookkeeping and its evidence together. `Env` carries the
connection's identity and the worker's recorder. One completion changes
`refs` between its records: `send_completed` reads the count before the
final completion drops its reference, and `notification_released` reads it
after. So the pipeline takes and drops each send's reference itself, one
from submission to final completion, and ADR-0006's rule holds as written.
- **What stays the same.** Every record keeps its kind, fields, values and
  order.
- **The check.** The evidence fixtures in `src/worker.zig` keep their names
  and assertions.
  - Most now reach their starting state through the pipeline's events
    instead of writing its fields.
  - Two submit their later sends instead of forging them, so they gain one
    `send_selected` record per send and are re-indexed for it.
  - Fixtures that forge a completion of a send never submitted, on a slot a
    submission cannot reach, forge its in-flight state through one helper,
    `forgeInFlight`. The Issue 77 slot-use mask fixtures are among them.
- **The receive side.** Its records stay in `tcp.zig` and read the slot
  state from `SendPipeline.snapshot`.
- **The slot-use mask.** Its hook moved with `zc_bytes`.

**Layout.** `sctx` is 16 bits, and the context pool is capped at 4096 to
match. A nested struct otherwise pads `Dir`, and `tcp.Conn` would grow from
152/184 bytes to 160/192 (224/320 to 232/328 with evidence). The
compile-time size test still holds all four sizes.

**What this does not change.**
- Four notification slots stay the production layout, and
  `-Dexperimental-zc-slots=8` stays experimental (ADR-0026).
- ADR-0017 and ADR-0018 hold as written.
- No behaviour, counter or record changes, and nothing is measured.

This is not slot work in AGENTS.md's sense. It moves the slot lifecycle's
code; it does not change what that code does.

**Tests.** The pipeline's tests are event sequences at its interface. They
cover behaviours that had no in-tree test before: the ENOMEM backoff and
both ways it lifts, the EINVAL downgrade, the 16-buffer and 1 MiB coalescing
limits with the fallback when no context is free, and slot choice by
`zc_pending`. They also pin the invariants above: busy until notification,
`zc_failed` within `zc_pending`, `queued` until notification, the partial
pin, and the cancel's aux word. Reintroducing any of the defects they guard
against fails at least one of them.
