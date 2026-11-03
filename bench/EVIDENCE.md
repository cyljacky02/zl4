# Off-Rental Evidence Instrumentation

This is the first instrumentation slice for issue #77, not the complete
[validation contract](../docs/research/2026-09-05-zero-copy-validation-contract.md).
It does not authorize validation runs, CI dispatch, infrastructure rental,
shipping, slot promotion, or closing the issue.

## Current Coverage

The opt-in build records worker readiness/stop, raw completion queue entries,
TCP send selections with their actual opcode, byte-count completions,
notification completion and release events, pause requests, receive-cancellation
submissions, receive completions after pause, TCP connection-free events,
cancellation requests, cancellation SQE preparation (or failure to obtain an
SQE), and correlated cancellation completions. After-pause receive events
retain the pause sequence, buffer identity and queued ownership for positive
arrivals, including closing connections, before any immediate release.
Bundled arrivals emit an observation per buffer with that buffer's length;
`result` retains the total CQE result. These are correlation observations, not
additional ownership mutations. Error/EOF arrivals retain the signed result
and null payload identity.
Their monotonic timestamps provide the pause-to-completion delay.
A pause association now lasts for the paused receive operation rather than for
the `paused` flag: a send or notification that drains the backlog below the
`recv_high` hysteresis re-arms flow control while the old multishot receive is
still armed, and that receive's later arrivals keep the pause correlation until
its final CQE. The final CQE clears the association before a new receive is
armed, so an arrival on a genuinely new receive is never attributed to an
earlier pause; re-pausing a still-armed receive re-associates it with the newer
pause. A pause the recorder never retained still marks its arrivals, with a
null correlation. The association field is evidence-only and does not change
production connection size. The
benchmark reports every cluster formed from retained slow samples; sample
storage overflow remains explicit through its dropped count. The opt-in `rr`
request trace accepts generator/backend IDs and records observed completed,
failed, and deadline-outstanding requests with first/steady cohort, exact
observed timestamps, u64 latency, generator CPU endpoints, and explicit trace
overflow. Every component's health, including the generator's, remains
`unobserved`; endpoint CPU snapshots cannot establish full-interval health or
CPU assignment. Connection setup has aggregate attempted/ready/failed/outstanding
counts, not per-connection setup outcomes. TCP buffer ownership, pin, unpin, deferred-release, and chain-release events identify
buffer IDs and record partial-prefix bytes, ownership category, pin count,
slot, and the live partial-pin bitmap. The platform-independent
`OwnershipTracker` reconciles these records into per-direction and
cross-direction unique-buffer counts, last-observed payload-byte snapshots,
category composition, and peaks. Count maxima and payload-byte maxima are
independent; a higher buffer count is retained even when payload bytes fall.
Malformed identities, foreign-generation releases, conflicting overlapping
claims, and connection-free events with retained buffers invalidate its summary. `cancel_submitted` means
the SQE was prepared in the submission queue, not proof that the kernel has
executed it. A matching completion is separate evidence.
A `connection_free` event is emitted immediately before its pooled connection
slot is recycled and retains the slot index and generation for reconciliation.

Normal builds default to `-Devidence-events=0`: no recorder storage, clock
reads, file output, or changed cancellation tags. The four-slot default,
`zerocopy_min off`, `recv_bundle off`, and sizing guidance are unchanged.

An evidence build requires both a nonzero compile-time event capacity and an
explicit existing output directory. For example, to build an artifact only:

```sh
zig build -Dtarget=x86_64-linux -Drelease=true -Devidence-events=1000000
```

When execution is separately authorized, the additional runtime argument is
`--evidence-dir <fresh-existing-directory>`. Files are named
`worker-<id>.jsonl`, created exclusively with mode `0600`; an existing file
makes worker startup fail instead of overwriting a previous attempt. Evidence
mode requires all configured workers to start. The capacity is per worker,
not per connection. Storage is pre-faulted after the worker applies its CPU
affinity, using the existing mmap allocator, and is separate from the receive
arena.

## Recorder Interface

`src/evidence.zig` is platform-independent. `Recorder.init(worker, storage)`
borrows caller-owned bounded storage; `Recorder{}` is disabled. One worker
owns the recorder. `record(monotonic_ns, event)` does not allocate, block, or
perform I/O. The Linux adapter supplies `CLOCK_MONOTONIC` nanoseconds; failed
clock reads remain `null` and increment an explicit counter. Equal timestamps
are permitted. Backward timestamps are retained and counted, not repaired.

Sequences start at 1 and increase per recording attempt. A full recorder
never overwrites retained events: subsequent attempts increment `dropped`.
The returned sequence is present only for retained records. The storage must
not be changed or recycled while its recorder is in use.

Cancellation submission sequences are opaque correlation tokens. Evidence
builds put that sequence into the cancel SQE's `UD.idx` under the appended
`evidence_cancel` operation tag; existing operation tag values do not change.
The exact target `user_data` is retained in the submission event. Completion
records link to that submission sequence, even if the same target is cancelled
more than once or completions arrive out of order. The token is not a
connection reference and never requires dereferencing a possibly freed
connection. A missing or wrong-kind token is counted as uncorrelated evidence.
`-ENOENT` and `-EALREADY` remain raw results, not automatic product failures.
No new cancellation sites are added: reference-driven zero-copy notifications
remain deliberately uncancelled under ADR-0006.

## Ownership Semantics

A buffer's category describes its post-event retention: `zc_held` if a whole
zero-copy chain owns it, otherwise `partial_prefix` while any partial pin
remains, otherwise `queued` for unsent data or `ring` after release. A buffer
can have queued bytes or whole-chain ownership and partial pins at the same
time. The category is not an additive buffer count; pin/unpin events retain
slot identity separately so consumers can reconcile those overlapping claims.
A deferred release never reports `ring` until the last pin is removed.

`partial_prefix_bytes` on pin, unpin, and notification-completion events is
that slot's original partial-send length, not the buffer's advancing offset.
On other buffer ownership events it is the sum of still-pinned prefix lengths
for that buffer. Unknown or inapplicable lengths remain `null`. Per-slot
lengths exist only in evidence builds and do not enlarge normal connections.
On x86_64, four/eight-slot connections remain 152/184 bytes normally and are
224/320 bytes with evidence enabled; the layout test checks these at compile
time so cross-compilation also verifies the production size invariant.
An unpin's pin count, bitmap, and ownership reflect the post-unpin state, while
its prefix length identifies the pin just removed. A notification's completion
snapshot precedes its buffer releases; per-buffer chain releases precede the
aggregate `chain_released`, then unpin and `notification_released` follow.
A snapshot's `refs` counts the submissions still naming its connection.
**Accepted 2026-11-03 (#127/#129):** the submission owner increments only
when the operation is successfully queued. Dispatch validates generation/free
state, calls the handler while its submission still holds the object, then
uses `dropIfFinal` and checks free. `MORE` and owed notifications retain the
reference. Records inside a final handler therefore include its own still-held
submission, including receive/after-pause records and notification release;
`connection_free` follows dispatch's final drop. Kinds and fields stay
unchanged, but these reference values and their ordering relative to release
are an explicit evidence compatibility change, not byte-identical output.
The obsolete cancel of a connect that is no longer in flight, and its
request/submission/completion records, disappear. The in-repo analyzer keeps
accepting the same schema and does not interpret `refs`; producer fixture
expectations follow the new timing. Historical artifacts keep their original
values and are not reinterpreted as newly collected evidence. No broad external compatibility is
claimed. Authority is the accepted joint contract precommitted on
[#127](https://github.com/cyljacky02/zl4/issues/127#issuecomment-6598187684) and
[#129](https://github.com/cyljacky02/zl4/issues/129#issuecomment-6598188020),
not the initial branch's prior-authorization claim. These are implementation
semantics, not a new validation row or a claim that integrated fixtures passed.

`SendPipeline` owns the send-side state and evidence hooks, operating directly
on `BufRing`; its `Env.refs` is read-only. `Worker.submitForPrepared` reserves
an SQE and takes the reference via `fillNaming` before invoking the synchronous,
non-failing prepare callback. The callback must not reserve, enter or publish
the SQ. Pipeline preparation returns the aux word, then the worker stamps the
final `user_data` last. A refused reservation never calls preparation, so it
commits no send-preparation state/counter/evidence and borrows no send context.
`kick` calls `resumeIfUncharged` before reservation to retain ADR-0017's
no-notification escape clause even when work is deferred for retry. This is
the accepted integration decision (ADR-0028), not original #136's proposed
pipeline-owned reference lifecycle.

The tracker's `bytes` fields are sums of the latest payload snapshots, not
physical retained arena bytes or exact continuously updated queued-byte gauges.
A partially sent buffer retains its whole arena allocation even when its
payload snapshot is smaller. Physical arena-size provenance and per-slot pin
lifecycle reconciliation remain missing. Cross-direction claims must agree on
connection, generation, and payload length before they can share a union entry.
Ownership peaks omit receive CQEs awaiting dispatch, even with `recv_bundle
off`. The worker fully dispatches each copied CQE before the next; two
already-completed closing receives therefore appear as acquire/release followed
by acquire/release and report a peak of one instead of two. The ownership
tracker observes ownership mutations, not pending CQE intake, so its peaks are
a lower bound on physical occupancy.

`OccupancyTracker` supplies the upper bound the headroom gate needs, composed
over the ownership tracker rather than replacing it. `dispatchBatch` samples a
`intake_copied` census once per `copy_cqes` batch, before any completion in it
is dispatched, because that instant is the batch's occupancy maximum: dispatch
only trades intake for ownership. The census reads `held` and `unpublished`
from the ring's own production bookkeeping, so combined occupancy is measured,
not reconstructed — and `unpublished` is the set ownership events cannot see at
all, since a buffer released to `ring` stays physically occupied until the next
flush publishes it. Buffers named by the batch are counted from the
`buffer_id` each `tcp_recv` completion now carries, and each retires at its own
completion record, so the intake-to-ownership handoff counts a buffer once per
batch. That count is deduped within the batch and deliberately *not* against
the replayed owned set, so a buffer both already owned and named by the batch
is counted twice. Every term of the combined figure is therefore either read
from the ring or framed by records whose violations clear `established`, and
the bound errs high rather than depending on an identity that cannot retract
it.

What this establishes and what it does not:

- **Combined physical occupancy is established as a bound** with `recv_bundle
  off` and framing intact. The gate figure is `physical_peak.bound`, the
  run-wide maximum of `buffers + cq_ready` over every census; slack is not a
  condition of `established`.
- `cq_ready` bounds buffers the kernel has posted but this worker has not
  copied, at one each. Those buffers are physically occupied at the census
  instant and in none of the measured terms, so it is **added into `bound`**
  and reported separately as `slack`, so a reader can see how much of the
  figure was measured and how much was uncopied arrival. It is zero at each
  drain loop's final batch, which implies it is often non-zero before it; no
  Linux run has measured how often. Because the peak is selected by `bound`,
  the peak's `buffers` is the measured share of that instant, not the
  run-wide measured maximum. An earlier
  version of this document said slack was "never added" and made `established`
  require zero slack at the peak; that gated on the peak census alone while the
  peak was selected by measured occupancy, so a smaller census with slack could
  be the true maximum and go unflagged. ADR-0025 records the change and the two
  alternatives declined.
- **Slack is not attributable to a direction**, so it retracts the split the
  way an unpublished remainder does: `slack_censuses`, counted over every
  census, clears `split_established` and is reported so the cause is visible.
  If slack is as routine as the drain loop implies, per-direction rows will
  rarely be gateable on real traffic; the combined bound is what this rescues.
- **Per-direction physical rows are derived, not read from the ring.** `held`
  and `unpublished` are worker-wide scalars, so the split comes from the live
  owned set (`direction_buffers`, snapshotted at the census instant because
  dispatch mutates it) plus the buffers the batch carries, attributed by each
  completion's own direction. A buffer claimed in both directions appears in
  both rows and once in `buffers`, so the rows may sum to more than the union;
  that excess is cross-direction ownership counted once, as the contract
  requires, not a miscount. `physical_peak.direction` and `.unattributed`
  describe only the instant selected by `bound`: they are a same-instant
  reconciliation diagnostic, **not directional budget inputs**. A direction
  can have occupied more at a different census with a smaller combined bound.
- **Directional budgets use `direction_peak[2]`.** Each entry independently
  tracks its maximum `buffers` and its own `monotonic_ns` over the censuses,
  using the same owned-plus-carried row. Strict `>` retains the first instant
  on ties; an always-zero direction has a null timestamp. The two maxima may
  occur at different instants: **do not sum them; `physical_peak.bound` is the
  combined figure.** Both the diagnostic composition and these maxima require
  `split_established`, since their replayed-owned-set input has an error
  channel (`reconcile_errors`) that retracts that flag. Zero slack at every
  census remains necessary, not sufficient; whether real Linux runs meet it
  is unmeasured. **Decision 3 retains conservative overlap intentionally:**
  carried rows are deduped within a batch, not against existing ownership;
  maxima and diagnostic composition inherit the overlap. An already-owned
  buffer named again by the batch can oversize the directional budget, not
  undersize it. Directional deduplication could validly tighten that estimate
  under `split_established`, but was declined to retain the existing diagnostic
  convention without additional bookkeeping. The overlap fixture is forged;
  production reachability remains unproved. ADR-0025 records the settled
  accounting choice, not a claim of new Linux evidence.
- **`unattributed` bounds what no direction can claim.** The unpublished set
  loses its direction the moment a release lands, so it widens the combined
  bound while leaving the split incomplete. `split_established` is therefore
  separate from `established`: a run can hold a sound combined upper bound and
  still be unable to gate per-direction rows. The headroom gate needs
  `split_established`. That flag is a claim about the run, so it is cleared by
  `unattributed_censuses` — a count over every census — and not by the peak
  census's own `unattributed`. The peak is chosen by the combined figure, so a
  smaller census can be the one whose rows were incomplete; reading only the
  peak would leave the split claimed over a run that cannot deliver it. The
  count is reported, so a retracted split always has a visible cause even when
  the peak census itself is clean.
- **The census is cross-checked, and the check is not yet proved on Linux.**
  A census's `held` and the live owned union are independent paths to the same
  quantity -- the ring's own bookkeeping and the replayed ownership events --
  so a disagreement increments `reconcile_errors` and clears
  `split_established`. It deliberately does *not* clear `established`: the
  combined bound predates this check and reads the ring's authoritative
  figure, so an untested identity must not retract a row that already held.
  The identity has only been exercised against forged records; a non-zero
  `reconcile_errors` on a real Linux run is a finding about which path is
  wrong, not a reason to relax the check.
- Framing violations (a completion outside a batch, a completion count
  disagreeing with its census) increment `framing_errors` and clear
  `established`; they never invalidate the ownership summary, so one
  unclassifiable completion degrades a row instead of poisoning the run.
- `established` is separate from the analyzer's `valid`: stream integrity and
  gate eligibility are different questions.
- Payload byte figures are unchanged — still snapshots, never physical arena
  bytes. Only the buffer *count* became an upper bound.
- A bare `dispatch` call emits no census, so a fixture that dispatches single
  completions produces an unframed stream and is counted as a framing error
  rather than silently trusted.
The per-buffer bundle observations likewise do not establish complete
bundled-receive ownership peaks, particularly for immediate closing-path
releases; initial promotion scope remains restricted to `recv_bundle off`.

## Request Evidence

`bench/request_evidence.zig` contains portable request lifecycle accounting and
checked serialization. `rr --request-evidence` supports the contract's 64-byte
shape with a 100 ms budget and its 16/32/64/128 KiB shapes with a 2-second budget;
other evidence shapes are rejected. Normal RR accepts its existing shapes.
The steady timer starts immediately after prior completion accounting, before
the next writable wait, whether evidence is enabled or disabled. The first
exchange starts at observed handshake readiness, not the kernel handshake time.

Version-2 request output separates `run-cutoff`, `request-deadline`, exact
`observed`/`latency`, and the clipped `measurement` projection. No new evidence
request starts at or after the run cutoff. Observed completions and failures
remain exact even when late; failed outcomes carry an error kind/code and
`observed` timestamp (`complete` is reserved for successful completion).
A completed 64-byte request at exactly 100 ms meets its latency boundary.
The 64-byte objective is completion within the budget, so any 64-byte request
that did not complete — failed or outstanding — is flagged a violation
regardless of when observation stopped, including a failure well inside the
budget. `deadline-incomplete` separately records that the run stopped watching
rather than that a request timed out. Larger-shape results at
or beyond 2 seconds retain their exact observation and also mark the measurement
clipped. These flags are not an attributed row verdict.

Evidence-mode RR stops admitting at the run cutoff but continues observing
already-admitted requests until completion, failure, or each request's own
deadline. Each epoll batch handles ready outcomes before a sweep expires
unresolved requests and closes their sockets. Expiration also applies before
the admission cutoff: a connection that exceeds its request deadline is closed,
not silently kept in the load schedule. No reconnect or replacement request is
added by this slice. Connecting sockets still unresolved at cutoff count as
setup-outstanding, separately from first exchanges.

Evidence waits are bounded by the earliest pending deadline or admission
cutoff, capped at 200 ms and rounded down to whole milliseconds (nonblocking
polling during the final sub-millisecond). Interrupted waits still run the
expiry sweep; partial I/O and interrupted read/write retries yield at deadline.
Rearm failures produce a failed request instead of a silent stall. These checks
add overhead only to the evidence-mode request loop. Normal RR retains its
existing time-bounded stopping behavior and 200 ms wait.

An expired request records the **actual** observation time and latency lower
bound, not a fabricated observation exactly at deadline. A scheduler delay can
make that observation late, and CPU endpoints do not attribute the delay.
Ready late completions/errors retain their exact outcome; a socket already
closed by expiration has no subsequently observed outcome. A portable caller
that stops early produces `deadline-incomplete` and cannot claim complete drain.
The terminal `deadline-drain:complete` means no admitted request was left active
or stopped early. It is neither loss-free evidence by itself nor runtime proof.

`rr-window` reports the fixed admission duration, cutoff, actual stop time,
within-window completions, drain completions, and drain duration. In evidence
mode, req/s uses only completions observed strictly before cutoff divided by
the fixed admission duration. Latency distributions and slow clusters retain
all observed completions of admitted requests, including drain completions;
their cohort is explicitly `all-admitted`. Zero-duration or zero-connection
evidence runs are rejected.

Ordinary RR, and `--request-evidence` without `--verify-payload`, still count
received bytes without checking payload contents; version-2 output never implies
verification. Per-connection setup identity, detailed setup failures, and
CPU/health interval attribution remain missing. The Linux deadline loop
has only cross-compiled here; no runtime deadline claim is established.

### Payload verification (version 3)

`rr --request-evidence --verify-payload --payload-run-id <32 hex>` (with both
IDs) arms response byte verification; every option error is rejected before a
socket opens, and the size must be a nonzero multiple of 64 within the evidence
shapes. Any Issue 77 RR or victim row must arm it; an unarmed row cannot claim
byte integrity. Off/zc contenders use the same verifier.

`bench/request_payload.zig` defines scheme `rr-identity-v1`: 64-byte blocks of
`ZL4RRV01`, the 128-bit run id, generator, connection slot, slot generation,
per-connection request sequence (from 1, incremented on admission, overflow is
an error), total length, and the block's absolute offset, all little-endian.
The `payload-run-id` is a wire seed for this generator invocation only; it is
not the manifest's canonical run/attempt identity. Each connection owns one
expected buffer of `size`, filled once per admitted request after the timer
starts and reused unchanged by every retry; verification is a linear compare at
the running response offset across fragments with no per-retry allocation,
regeneration or hashing.

A request completes only after exactly one complete request payload (`sent ==
size`) is written, exactly `size` bytes are received, every byte matches, and one bounded nonblocking probe after the
completing read finds nothing queued; the completion timestamp follows
verification. Armed reads are not clipped to the remaining response, so a
completing read can reveal bytes beyond it. The first mismatch is retained
(offset, expected, actual, verified prefix), the connection is closed, and the
request is a failure, never a completion. Peer EOF before the full response is
`peer_eof` with integrity `truncated`; bytes beyond the response are `excess`
with the count; other errors and expiry stay `incomplete`. Stale bytes that
arrive after the next request is admitted fail its identity compare. No
end-of-run FIN/EOF is required or awaited and the final connection close is
unchanged, so this slice does not claim final TCP stream completeness; strict
FIN/EOF observation remains separate work.

Armed output is `rr-request-evidence version:3`, additive on version 2: the
header adds `verification-armed:1 payload-scheme:rr-identity-v1 payload-run-id
completion-rule stream-completeness:not-claimed`; each row adds `generation
sequence sent received verified integrity excess-bytes` and either
`mismatch:none` or `mismatch-offset/expected/actual`; the summary adds
`verified integrity-failures mismatch truncated excess`. Unarmed output stays
version 2, byte for byte. An armed run exports its evidence and then exits
nonzero when any integrity failure was observed. The `rr` summary line is
unchanged.

What is tested: portable payload tests (block layout, run-id parsing, all five
shapes, fragmentation, first/middle/last-byte corruption, stale/foreign/
misframed echoes, truncation, excess, determinism), portable evidence tests
(version 2 unchanged and free of verification vocabulary, armed completion
requires the whole response verified, retained mismatch/truncated/excess rows,
summary totals), portable option/admission tests, and Linux `socketpair`
fixtures for the armed read path (fragmented correct echo, corruption offset,
excess in the completing read and via the probe, truncating EOF, clean close
after completion, stale prior echo). These prove the verifier and the read
path against a local Unix stream, not any proxy, kernel, or Issue 77 row: no
validation workload has run with verification armed.

CPU value `-1` means unavailable. A terminal `rr-request-summary` follows all
request records and reports accounting, overflow and setup totals. Missing
footers, failed writes/flushes, nonzero exit, or dropped samples invalidate the
export; retain the complete stdout, stderr and exit code. Writes retry EINTR
and short writes, and fail on zero progress or errors. Clock syscall failures
or invalid timestamp values also fail explicitly. A footer and `loss-free:1`
certify serialization/accounting only, not readiness for contract validation.
`deadline-incomplete:0` is independent of recorder overflow: a dropped request
record still invalidates the export even when terminal accounting is complete.

## Artifact Rules

`serialize(writer)` emits version-1 JSONL: a header, event records, then a
terminal summary. Each record has a worker, sequence, optional monotonic
nanoseconds, and an event. Inapplicable or unobserved fields are `null`, never
inferred zeros. Consumers must parse nanoseconds, sequences, and `user_data`
as exact integers, not floating-point numbers. Raw completion flags and
signed results are preserved, including notification usage bits in `result`.

Serialization runs after the worker loop stops, followed by a checked fsync.
Write/flush/fsync errors and recorder health failures are logged and cause a
nonzero process exit on the normal shutdown path. Retain stderr and the
process exit status alongside every artifact. Missing workers, missing
terminal summaries, failed output, dropped events, clock failures/regressions,
and uncorrelated cancels cannot be accepted as complete evidence.

`loss_free` covers recorder health only. It is **not** a lifecycle verdict,
proof that every submitted operation completed, or a row pass. Consumers still
need to reconcile outstanding and duplicate operations. The worker does not
wait for cancel CQEs beyond its existing drain condition. A terminal summary
can therefore coexist with an outstanding cancel; that is not a proven clean
cancellation lifecycle.

This adapter does not stream or persist events during a row. A hard kill can
leave an empty artifact, and must be treated as incomplete evidence. The
silent-peer recovery rows will require an additional live capture mechanism;
this exit-only adapter cannot establish their pending-notification history.

## Validation Attempt Store (A7 foundation)

`bench/validation_manifest.zig` (portable) and `bench/validation_store.zig`
(Linux durability) are the Issue 77 Step 2B A7 foundation. They record and
classify one attempt at a time. They contain no runner/supervisor, medians,
ratios, effective-attempt selection or comparison verdicts, and no A1–A6
producer/verifier. Every result has
`product_decision: "not-derived-by-a7"`; a reader rejects anything else.
Nothing here has run a validation row.

Identity and scenario. A row is
`SHA-256("zl4.issue77.row-spec.v1\0" || canonical_json(row_spec))`; canonical
JSON uses declared field order, no whitespace, exact integers and explicit
`null`s. The tagged workload union precommits the parameters that prevent
measurement reuse: RR closed-loop, think-time, reconnect, sample and deadline
semantics; paced exchanges/burst, inter-burst interval, burst count and sample
requirements; FIN slow-reader request/initial-read/pause/shutdown/EOF/backend
half-close; mixed-row reader/victim start and listener isolation; churn
request/echo/FIN/EOF/close; RST/timeout/exhaustion/silent-peer/rollback and
bulk parameters. Fresh process/arena/backend, warmup, settle, duration,
harness deadline and typed rotation are also authoritative. The spec further
binds purpose/set/role, contender and threshold semantics, effective runtime
configuration, CPU placement, memlock, kernel cell, typed round order/lead
allocation, and evidence/tool requirements. `row_id` is
`r<6-digit ordinal>-<16 digest hex>`; the human slug is diagnostic only. An
attempt is `run_id/row_id/attempt_no`; there is no attempt nonce. Readers
recompute each digest.

Cohort. One run binds source/dirty state, Zig version and Zig binary hash,
target, optimize mode, canonical base build options, evidence-event capacity,
and accepted output-binary hashes. An observed binary must match that
fingerprint. `experimental_zc_slots` is the sole contender build delta: it is
required and matched only for the proxy binary. Bench/backend/collector
binaries carry no slot-layout requirement. Runtime zero-copy enablement and
`zerocopy_min` remain row/effective-config fields and are never build deltas.

Evidence. A requirement is `(fixed dotted EvidenceKey, subject_actor_id,
producer_actor_id)`, so collector-produced evidence about another actor is
unambiguous. RR parameters predeclare distinct generator actor keys in the
canonical row specification, with cardinality matching the generator count.
Every RR generator (including mixed-row victims) requires exactly one A8
requirement with that actor as both subject and producer; assigned payload
identities must correspond to those generators. A clean generator cannot
satisfy a missing peer. Each artifact lists zero or more evidence keys,
which allows one worker trace to serve A1 and A4 later; duplicate artifacts
for one requirement are `evidence.ambiguous_artifacts`, never first-match.
Only `a8.payload_verification` has a production verifier: it checks the armed
version-3 scheme, assigned payload identity, required request fields and
internally reconciled rows/footer. `present` means armed, structurally
trustworthy evidence, not a successful workload. Valid transport/setup,
deadline/outstanding/clipped and recorder-loss observations retain explicit
reasons rather than becoming parser corruption; mismatch/truncation/excess
retain `gate.corrupt_bytes`. Request identity fields are checked, but the A7
parser does not claim per-connection sequence continuity.
A3 is reserved as `a3.fin_eof`; A1–A6, B6 and B7 cannot become `present` in
production. Offering one without a typed A7 verifier is the invalid analyzer
code `evidence.no_typed_verifier`; environment-side unavailability retains
its specific unestablished code. Mock verifiers are test-only.

Lifecycle and supersession. Milestones are append-only and carry realtime,
MONOTONIC and BOOTTIME at accepted anchors; MONOTONIC on one boot is the only
join/gate domain, while the others are provenance. `collected` freezes and
hashes the raw set. `aborted` carries a structured causal reason and detail:
a probe/source/attestation-unavailable cause is unestablished, while an
affinity/operator/harness cause is invalid. `note.attempt_aborted` records the
lifecycle fact without changing status. A repair attempt may follow only a
trusted invalid/unestablished result (including a causally classified abort),
and its structured supersession restates the prior outcome, cites causes that
result actually recorded, and states the correction. An unclassified or
valid failed/pass attempt cannot be superseded in the run.

Raw-freeze enforcement (#96). Raw output uses `withRawWriter`: its callback
receives a borrowed opaque `RawWriter`, not a raw FD. One internal owner
retains the writable FD and exclusive lease; callback return/error closes
writable access before the lease, and explicit close is idempotent across
callback-local aliases. The handle must not escape the callback, be used
concurrently, or cross fork. Until it is closed, the callback must not call a
store operation that takes the same attempt's lease: that call would wait on
the callback's own lease. Forgotten close blocks collection until callback
exit or process death; there is no public operation that releases just the
lease. This is ordinary Zig borrowed-lifetime safety, not protection from
unsafe pointer casts or arbitrary same-UID tampering.

Each attempt creates `.raw-freeze.lock` before publishing its manifest. Linux
`flock` locks its open file description across processes. The regular,
single-link inode records its own and its attempt directory's device/inode
identity; missing locks are never recreated, symlinks/nonregular files and
identity replacements are rejected, and identity is rechecked after acquiring
the lock. Raw opens reject symlinks/nonregular files/hardlinks and use
`O_NONBLOCK` to avoid FIFO hangs. The attempt directory remains store-owned;
advisory locking does not defend against actors bypassing this API.

All milestone mutations take the exclusive attempt lease. Collection waits
for writers, fsyncs/hashes the quiescent raw set, checks the exact declared
references, and retains the lease through milestone publication and directory
fsync. `collectRaw` takes the shared attempt lease for its whole provisional
hash, then rechecks the terminal milestone and result after acquisition; it
returns `RawFrozen` for a post-collected attempt and
`PublicationIndeterminate` for a durable pending marker. Thus it cannot race
an exclusive collected milestone, and every error path releases the lease.
Late writers recheck terminal state after obtaining their exclusive lease and
return `RawFrozen`. Milestone history remains logically append-only but is
published as a complete fsynced temporary plus atomic rename, avoiding a
partially appended terminal record. No A7 schema or verifier admission
changes.

This is commit `da1ff14` from PR #86, which ADR-0026 superseded, ported to
`main` for #96. The store there was byte-identical to #86's base, where
#86's run 34762614174 had passed `da1ff14` in Debug and ReleaseFast. Its
regression fixtures are a portable opaque-API check and Linux-only syscall
fixtures: independent attempts, two-process writers, both writer/freezer race
orders, writer/collector SIGKILL, callback alias/error cleanup,
post-publication lock retention, lock/raw type/link integrity, actual
milestone rename failure, and collection fault injection. The collection fault
matrix deterministically covers the pending marker, raw read/hash, raw-file
fsync, raw-directory fsync, milestone write, milestone fsync, and
attempt-directory fsync windows; every injected failure is checked for absence
of a collected success, and readers reject the indeterminate post-rename
windows.

The port changes three things:
- It creates the pending marker only after an append's checks. `da1ff14`
  created it first, so a rejected `collected` append that died or failed its
  directory fsync could leave a marker that poisons an attempt already
  collected or classified.
- New fixtures cover two appenders of one sequence number and a rejected
  `collected` append. In the appender fixture, the kernel refuses the second
  appender's lease until the first has published, and the second append is
  then refused with `MilestoneSequence`. The rejected-append fixture injects
  a fault at the marker's sync and checks that the attempt and its result
  stay readable.
- Three waiting checks used a zero-timeout poll, which also passes when the
  child has merely not run yet. They now wait for a rendezvous after the
  kernel refuses the lease: the second writer, and the collector against a
  writer and against a collecting milestone. `collectRaw` gains a test-only
  hook for this.

Red and mutation evidence. These are `test.yml` runs on a scratch branch that
was reduced to the store suites and deleted afterwards, in Debug and
ReleaseFast, on Zig 0.16.0 and kernel 7.0.0-1017-azure:
- `main` at `1f60e5e`, with two fixtures written against its own API, failed
  both (run 41017587029). A descriptor from `openRawForAppend` appended five
  bytes after `collected` (`expected 1336, found 1341`). Eight same-sequence
  appenders released together recorded a duplicate sequence number in 31 of
  32 rounds in Debug and 27 of 32 in ReleaseFast. A torn milestone line was
  not reproduced: `main` has no seam that interrupts its append.
- In run 41020343889, those `main` fixtures failed again, and the store at
  `ae8ad99` passed all 21 fixtures.
  - A copy whose lease skips its `flock` call failed the 8 lease-dependent
    fixtures and passed the other 13. Among the failures, the new appender
    fixture reports `expected error.MilestoneSequence, found void`.
  - A copy that creates the marker first, as `da1ff14` did, failed only the
    rejected-append fixture (`expected error.LifecycleTerminal, found
    error.InjectedFault`).
  - Before the rendezvous change, the writer-versus-`collectRaw` fixture had
    passed the `flock` mutant (run 41018084140).

On the Windows development host, `zig test bench/validation_store.zig` passes
the portable opaque-API check and skips the 20 Linux fixtures. That host has
no Linux runtime, and cross-compilation is not Linux evidence. `test.yml`
requires exactly 21 attempt-store fixtures to pass without a skip; exact-HEAD
runs belong in the pull request record. Nothing calls the store outside its
own tests, so none of this is a validation row, Task 4 or product evidence.

Durability and trust. Typed store APIs serialize their values; they never
accept an object plus unrelated caller bytes. Write-once artifacts use a
unique per-publication temporary, file fsync, `RENAME_NOREPLACE` and directory
fsync. Another writer's `*.tmp` is reported, ignored and never removed. Before
publishing a result, the store checks its attempt identity and manifest,
arming, milestone and raw hashes/associations against disk. Trusted reads
repeat those checks and resolve the complete contiguous
`result.json -> result.1.json -> ...` chain using the same link validator as
publication. The base has no predecessor and needs no correction rationale.
Each numbered result names its immediate predecessor, carries a non-empty
structured `correction_reason` (defect and correction), and strictly increases
the canonical A7 analyzer's version. Analyzer source commits may differ: an
analyzer correction normally changes its source. Missing, gapped, malformed,
foreign or input-divergent chains are untrusted and never fall back to an
older favourable result; `priorState` uses the latest trusted link. The proxy
`process.json.run_id` is parsed and reconciled with the observed proxy
invocation identity in `arming.json` as provenance, not as positive A1–A6
evidence. Strict known-version JSON parsing rejects unknown fields.

Reasons remain a finite version-1 registry of fixed
`zl4.issue77.<category>.<name>` codes and structured details, with
`invalid > unestablished > failed > pass`; notes do not decide status.
Comparison-level conditions are outside this module. The B4 override remains:
a wrong `idle_timeout` is invalid, while a reaped slow reader under the correct
non-timeout-row setting is failed.

Tested. Portable tests (`zig build test-evidence`, Debug and ReleaseFast)
cover typed row-schedule identity perturbations, dotted key round-trips,
exact RR generator-key/A8 cardinality (including mixed victims), per-subject
ambiguity, multi-key artifacts, A3/reserved-key non-presence, causal aborts and
supersession, full build-fingerprint drift,
non-proxy slot handling, A8 and proxy-process identity reconciliation, clocks,
registry precedence and strict artifact round-trips. Producer-generated v3
fixtures retain explicit invalid reasons for non-integrity read failure,
setup failure/outstanding, request deadline/early stop, clipped/late observations
and recorder drops; corrupt-byte fixtures retain their failure gate. Malformed
controls contradict status, accounting, required fields or terminal framing.
A8 does not establish request identity uniqueness or continuity, replay payload
bytes, or validate full timing/CPU/health attribution. Linux fixtures
(`zig build test-bench`, skipped off Linux) cover typed publication, live-temp
non-interference, raw freeze, result input binding and re-hashing, post-result
raw/manifest mutation, latest-result authority, chain gaps/malformed links,
and causally classified repair attempts. Re-derivation fixtures accept a newer
analyzer from a different source commit and reject equal/decreasing versions,
missing/empty rationales, wrong predecessors, foreign analyzers and bad hashes
through both publication and directly introduced disk links.
They still require a separately
authorized recorded Linux correctness run before merge. These fixtures are
not validation rows, Task 4 or product evidence.

## NIC Payoff Slot-Use and Boot Observations

This is the Issue 77 NIC payoff contract's section 3 part 4 (issue #91). It is
evidence for one bounded sitting, not lifecycle evidence.

**The proxy.** `-Dzc-slot-used-mask` (bool, default off) compiles in a
per-worker `SlotUseMask` (`src/metrics.zig`). Bit `n` is set only at the
data completion of a SEND_ZC/SENDMSG_ZC submission in slot `n` that moved
bytes (`res > 0`) and still owes its notification (F_MORE). The hook sits
beside `zc_bytes` in `src/send_pipeline.zig`. Selection, copying sends,
errors, zero-byte completions and notifications never set a bit.

`/metrics` renders `zl4_zc_slot_used_mask` as the bitwise OR of every worker,
never a sum. The `ops` scrape prints it as `zc_slot_used_mask=0xNN`, or as
`missing`/`malformed`, never as a zero. A mask build also says so at startup:
`zero-copy transmit: slot-use mask exported as zl4_zc_slot_used_mask`.

The option is independent of `-Devidence-events`. The sitting's artifacts
therefore carry the mask without the event recorder's cost. Historically,
when this instrumentation was introduced, off made the field `void` and the
Linux ReleaseFast normal builds were byte-identical to that revision of
`main` in both layouts (four-slot `5cf2027b...`, eight-slot `39e2a1f7...`),
with `Stats` remaining 512 bytes either way (a compile-time check). Those
original hashes are not an integrated-candidate equivalence claim.

The mask proves that an added slot carried a send. It says nothing about copy
avoidance, simultaneous occupancy, notification release or lifecycle safety.

**The rig.** An invocation whose `ORDER` includes `zl4zcs8` is a payoff
sitting.

- **Boot IDs.** It requires `BOOT_LOAD` and `BOOT_PROXY` before any host
  operation. These are the boot IDs recorded in the preconditions, never
  re-read at launch.
  - Both hosts are read immediately before every run, smoke and bracket rows
    included.
  - They are read again after every run that passed that check, however the
    run ended, so a reboot that broke a run mid-way is recorded on that row.
  - A failed or malformed read drops that run. A changed ID drops the
    spanning run and, since the expectation never moves, every later one.
    There is no rebaseline.
- **Mask build.** A payoff zl4 row must also show the mask build's startup
  line. A binary built without the mask fails at start, not after the run.
- **Masks.** Every zl4 row's mask is checked against its layout: zero for
  zero-copy-off rows, bits 0-3 for four-slot rows, bits 0-7 for eight-slot
  rows. Missing, malformed or out-of-layout masks drop the row (E2).
- **No added-slot use.** A valid eight-slot mask without one is kept, and the
  row says it leaves the candidate unarmed (E4). The note is printed only for
  a row that survives every check.
- **Output.** `RESULTMASK <mode> <mask>...` lists one mask per surviving run,
  never merged.

**Fixtures.** Producer fixtures (`slot-use mask ...` in `src/worker.zig` and
`src/metrics.zig`) run in the sitting's own build (recorder off, mask on), in
both layouts, and `test.yml` requires them to execute without a skip. The
`worker.zig` pair also runs, without skipping, in every other Linux build:
there it checks the bytes its dispatches count, and that no mask field
exists.
`bench/test/payoff-rig.sh` drives the real `threeway-rounds.sh`, `threeway.sh`
and `nic-proxy.sh ops` against a mocked proxy host. It runs 50 checks:
- the pure checks;
- a clean sitting;
- no added-slot use, kept with its E4 note, and the note withheld once that row is dropped;
- missing, malformed and out-of-layout masks;
- binaries built without the mask;
- a reboot inside the final round, both clean and breaking the sitting's
  last run mid-way;
- a load-host reboot;
- a failed boot read;
- a missing preconditions ID;
- issue #65's program unchanged.

Mutants were each killed: dropping the after-run read (5 failures), reading
a missing mask as `0x00` (3), after-reads on successful runs only (2),
and no mask-build startup proof (2).

Neither part has run on a NIC, and no sitting is authorized by them.

## Remaining Work

*(Outcome, 2026-10-30.)* This work ended for Issue 77.
[ADR-0026](../docs/adr/0026-retain-four-zero-copy-notification-slots.md)
retains four slots and supersedes Step 2B (PRs #82-#87). The section below
records where the instrumentation stopped. New validation work starts from a
new issue with its own precommitted contract. The store defect that also
existed on `main` is corrected under #96: raw output stayed writable after
`collected`, and milestone appends were unlocked (see Validation Attempt
Store).

The current producer populates connection, generation, direction, and real
zero-copy slot identity on TCP completion records, plus connection-free
lifecycle identity. TCP ownership events now identify each buffer, its current
ownership category, payload bytes, partial-prefix bytes, pin count, slot, and
live pin bitmap. Whole-chain movement and release are represented by per-buffer
records plus an aggregate chain-release event; deferred releases remain
visible until the final unpin. Cancellation records still retain their target
identity in raw `user_data` and their correlation token. Pause requests and
receive completions arriving after a pause now include the live zero-copy
pending, failed, and partial-pin snapshots. Positive after-pause arrivals also
retain buffer identity, queued ownership, and the pause-event sequence;
signed terminal/error arrivals retain null payload identity. Receive-cancellation
submissions retain the exact target `user_data` and operation identity. The
platform-independent ownership tracker derives unique retained-buffer peaks
from parsed records. The standalone `bench/evidence.zig` analyzer parses one
worker JSONL artifact and validates its header, terminal summary, worker
identity, sequence continuity from 1, non-null/nondecreasing timestamps,
ready/stop boundaries, all recorder health counters, capacity and record/attempt
counts. It rejects malformed ownership and still-retained buffers at stop.
It reports direction and union totals, count-peak category composition, and
independent payload-byte peaks. Its successful status is `structurally_checked`,
with `lifecycle=unverified`, not `reconciled` or a row pass. It does not yet
reconcile every submission, notification, partial pin, cancellation, or pause
correlation; an empty buffer set alone cannot prove those lifecycles complete. The refcount
and zero-copy state fields beyond the
selection/notification snapshots, TCP state snapshots, deterministic opcode
forcing, pause/receive attribution beyond
these transition snapshots, complete
mode-wide generator/deadline records, strict FIN/EOF fixtures,
manifest/milestone capture, and verdict classification remain unimplemented.
The `rr` request
trace covers generator-side request attribution only; proxy/backend/collector
health and request traces for other generator modes still require an external
collector or additional mode-specific instrumentation.
Kernel charged-page probing remains a separate adapter under `bench/` and
must report `unestablished` when a version-matched probe cannot be armed.
Process identity and memlock provenance are **instrumented but not
established**. Three states stay distinct here: recorded, Linux-validated, and
proved at the kernel's charge instant.

Instrumented now: an exclusive main-process provenance sidecar carrying a run
ID, kernel release, main-thread identity and status, numeric UID/GID,
effective and bounding capability masks, user-namespace handle/stat/type and
parent-query observations, and memlock before / attempted raise / setter
result / after; creator-thread snapshots at each ring setup attempt and at
worker exit; the raw setup errno and result kept separate from mapping
outcomes; an ENOMEM handling-time limit read embedded on the event; and an
analyzer `--provenance` option that hard-errors on a run-ID mismatch and
reports legacy or missing provenance as unestablished. Completeness is
reported per subject — `main_observation_complete` for the sidecar's
main-process reads, `creator_observation_complete` for the recorded
creator-thread snapshots — because a complete sidecar cannot vouch for the
thread that created the ring.

Still not established: source-matched Task 4 Linux validation; charge-time
limit and security-hook state; any observed `ns_capable_noaudit()` result; a
universal "`CAP_IPC_LOCK` bypass" Boolean, which is deliberately not
published; authenticated initial-user-namespace membership for arbitrary
deployed environments, for which a refused parent query is a resolved
observation and not proof; version-matched charged-page account and release
probing; production validation of the directional split and the
reconciliation identity; and full hard-stop live notification history, since a
hard kill can leave exit-only artifacts incomplete. The validation contract
requires the per-row records above (sections 2 and 6), and issue #77 lists
unprivileged `RLIMIT_MEMLOCK` behaviour among its required decision evidence,
so every row whose meaning depends on refusal-path or memlock provenance stays
unestablished until those runs happen. Recording an observation does not
establish a row.
Neither current artifacts nor passing recorder tests can substitute for these
measurements.

## Verification

```sh
zig build test-evidence
zig build test-compile -Dtarget=x86_64-linux
zig build test -Dtarget=x86_64-linux
zig test bench/bench.zig -target x86_64-linux --test-no-exec -OReleaseFast
zig test -OReleaseFast --dep evidence -Mroot=bench/evidence.zig -Mevidence=src/evidence.zig
zig build-exe -OReleaseFast --dep evidence -Mroot=bench/evidence.zig -Mevidence=src/evidence.zig -femit-bin=.zig-cache/evidence-tool.exe
```

`zig build test` now also depends on `test-evidence` and on a `test-bench`
step that runs `bench/bench.zig`'s tests, so a Linux job executes the proxy
layouts, the portable suites, and the benchmark fixtures together. Both
suites follow the requested optimize mode.

The first command runs portable recorder, request-evidence, request-payload, and
analyzer tests on the host. The second
cross-compiles the full test suite for both four/eight-slot layouts with
recording disabled and enabled. The third requires a Linux execution
environment; the real cancellation test additionally needs io_uring support
and reports a skip when ring creation is unavailable. The adapter test uses a
fresh temporary directory to exercise exclusive creation and actual JSONL
export. The fourth cross-compiles the benchmark tests explicitly for Linux without
executing them. The fifth runs parser tests on the host. The sixth builds the
offline ownership analyzer; run it as
`.zig-cache/evidence-tool.exe <worker.jsonl>` after exporting an artifact.
For per-request generator evidence, use `bench rr ... --generator-id N
--backend-id N --request-evidence` and retain the complete stdout. Cross-
compilation alone is not evidence that either Linux test ran.

Actions correctness runs (`test.yml`, dispatch-only, Ubuntu 24.04, kernel
6.17.0-1022-azure, Zig 0.16.0) execute Debug and ReleaseFast, then re-run the
required worker fixtures for both compiled layouts with evidence enabled and
the benchmark fixtures, failing on any skip so unavailable io_uring coverage
cannot read as green. The latest dispatched correctness run, 34218353122,
covers `1ce1546` and succeeded in both modes: the required worker-fixture
steps reported
`All 23 tests passed.` four times (both compiled layouts × both optimize
modes) and the required benchmark-fixture steps `All 19 tests passed.` twice,
with no skips in required coverage. The aggregate `zig build test` summary
still reports skips (293/335 tests passed, 42 skipped, per mode): the
evidence-disabled builds deliberately skip evidence fixtures, and the
unprivileged runner cannot arm every capability-dependent case. The evidence-
disabled skip count rises whenever evidence-only tests are added, which is
expected and is not a defect to "fix". Read the required steps, not the
aggregate, for executed Linux coverage, and compare per-suite pass/skip counts
against the previous run rather than step colour. Correctness CI is not Task 4
and is not a product verdict; no validation workload has run.

That run does not cover branch HEAD. Commits after `1ce1546` have not been
dispatched, so their evidence is the local gate record only; do not read this
run as coverage of HEAD. It also predates the required attempt-store step
that #96 added. That step's evidence is under Validation Attempt Store and
in the #96 pull request.

The earlier run 34099500185 covers the older commit referenced in the
red/green record below.

Implementation verification on Windows with Zig 0.16.0: all 25 portable
recorder/tracker tests, 14 portable request-evidence tests, and 10 analyzer
tests pass, executed in both Debug and ReleaseFast via `zig build
test-evidence` and `zig build test-evidence -Drelease=true`. Portable suites
run on the host; they are not Linux coverage.
Native analyzer CLI fixtures returned 0 for a structurally complete artifact,
1 for contradictory health, and 2 for a missing footer. These files are
synthetic test data, not validation evidence. All four Linux test configurations
cross-compile in Debug and ReleaseFast, and normal/evidence proxy executables
build for Linux. The RR executable and benchmark test module also explicitly
cross-build for Linux. No local Linux runtime is available,
so the real cancellation, TCP-transition, and Linux file-export tests were not
executed locally; the Actions runs above executed them on Linux. Zig 0.17 has not been verified in this environment.

Payload-verification slice, Windows, Zig 0.16.0: `zig build test-evidence`
passes (including 9 request-payload tests and 18 request-evidence tests);
`zig test bench/bench.zig` on the host reports 35 passed, 6 skipped (the five
new Linux socketpair fixtures and the pre-existing Linux rearm fixture);
`zig test bench/bench.zig -target x86_64-linux --test-no-exec` and
`zig build -Dtarget=x86_64-linux` succeed. The Linux socketpair fixtures are
not executed locally (no Linux runtime on the development host); the armed
read path counts as executed only when a recorded Linux correctness run
(`test.yml`) covering the exact merge candidate reports the benchmark fixture
step without skips. Such a run is required before this slice merges, and its
run id and counts belong in the pull request record, not here.

The ownership review corrected the notification fixture's undersized recorder
and wrong slot expectation, and made the send-completion fixture select the
last slot of the compiled layout. Added `Worker.dispatch` fixtures cover two
partial pins followed by a copying drain, and a partial pin followed by a
whole-chain hold with notifications arriving in either order. A stale receive
fixture also checks generation-mismatched buffer cleanup for success and error
CQEs, with no unsigned payload length inferred from an error. The pause
fixture checks pending, failed, and partial-pin snapshots on both the pause
request and after-pause receive completions, including positive buffer
ownership and a signed terminal error, and correlates the receive-cancel
submission to its exact target. These fixtures cross-compile
but have not run on Linux; their runtime red/green cycle remains unverified.
A further dispatch fixture checks per-buffer paused arrivals before immediate
release on closing connections with both a single buffer and a two-buffer
bundle. It also cross-compiles but has not run.
A new dispatch fixture orders pause, send-driven unpause, a late positive
arrival on the still-armed receive, its terminal cancellation, and an arrival
after a genuinely new receive is armed. It requires the pause correlation to
survive the intervening unpause and to stop at the new receive.

Both states are now observed on Linux 6.17.0-1022-azure, Zig 0.16.0, as an
unprivileged runner user, in Debug and ReleaseFast:

- red, with only the `after_pause` correction reverted and everything else
  identical: `test.yml` run 34099885912, failing in both compiled layouts with
  evidence enabled (`expected 2, found 0` — no after-pause arrival retained
  across the send-driven unpause). That scratch branch was deleted after the
  run; its evidence is the run log.
- green, with the correction in place: `test.yml` run 34099500185, the fixture
  reported `OK` in both layouts and both optimize modes, with the required
  worker and benchmark steps rejecting skips.

These runs establish this fixture's red/green cycle and the correctness suites
executing on Linux. They are not validation rows, not a product verdict, and
not evidence for any gate in the validation contract. Portable recorder tests do not
exercise these TCP transitions. The Linux-only RR rearm-error fixture also
cross-compiles without execution. New portable tests exercise admission versus
drain decisions, independent request deadlines, wait boundaries, late exact
outcomes, and rejection of a complete-drain claim after early termination;
they do not execute epoll or TCP I/O.
