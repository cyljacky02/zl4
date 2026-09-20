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
overflow. A5 collector joins now provide per-request CPU assignment and
source-backed component health. Any sampled migration or outside-assignment
observation propagates `invalid` to the request. Health is accepted only from
an explicit `HealthProducer`/adapter; complete interval coverage with valid
counters is required for `healthy`, an unhealthy interval is `unhealthy`, and
missing or gapped coverage is `unestablished`. Liveness and scheduler data are
never used to invent health. The Python fixtures cover complete healthy joins,
coverage gaps, unhealthy components, and migration/outside-assignment
propagation. This proves the portable join semantics only; no Linux collector
run or production row is established. Connection setup has aggregate attempted/ready/failed/outstanding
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
`--evidence-dir <fresh-existing-directory>`. By default, files are named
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
The returned sequence is present only for retained records. Caller-owned
storage must not be mutated externally while the recorder is in use. The
opt-in streaming adapter may transfer a staged prefix with `consumePublished`
only after committing its copy to protected transport. This frees staging, not
transport: transport bytes remain protected until durable archive ACK. Recorded
counts remain cumulative and sequences absolute; retained JSONL serialization
refuses a consumed prefix. Sequence-domain exhaustion is sticky and never wraps.

Cancellation correlation is owned by a separate bounded outstanding ledger
(`src/evidence_cancel.zig`), not by retained trace offsets. `Trace` owns its
backing memory for the whole worker publication lifetime. Each entry copies
the exact target `user_data`, optional target identity and full u64 submission
sequence. A u56 token packs a 24-bit entry index and 32-bit incarnation into
the cancel SQE's `UD.idx`, `gen` and `aux`; the existing `evidence_cancel` tag
is unchanged and direction/reserved bits remain zero. The submission record
retains that exact SQE word as `user_data`, before it can reach the kernel.
Thus death after a raw CQE but before the correlated completion event does
not destroy the submission link with the in-memory ledger. A completion consumes
only its matching occupied incarnation and records the original submission
sequence. Duplicate, stale, malformed or foreign-index tokens cannot consume
a newer entry; no connection or retained submission record is dereferenced.
Tokens are scoped to one worker stream and never reused there: incarnation
exhaustion fails closed, even if other free entries remain.

The ledger initially has the same entry capacity as the compile-time recorder;
its allocation is checked as `capacity * @sizeOf(Entry)`, with alignment after
the separate Record slice in the prefaulted mapping. This is a bounded
allocation, **not proof of a sufficient outstanding-cancel capacity for future
streaming**. Full/exhausted tracking retains the prepared cancellation SQE
with its ignored completion tag, increments `uncorrelated_cancels`, and
publishes sticky recorder failure immediately. It never suppresses the actual
cancellation to protect instrumentation. Missing completion correlation also
increments that counter while retaining the raw result. `-ENOENT` and
`-EALREADY` are not automatic product failures. No new cancellation sites are
added; notifications remain deliberately uncancelled under ADR-0006.

Portable tests establish ledger reuse, copied correlation, out-of-order
completion, exhaustion and independence from poisoned historical record values.
Worker fixtures cover full-width tags, actual CQE routing, stale-token reuse
and sticky exhaustion. Those Linux fixtures have only cross-compiled at this
revision; executable exact-HEAD Linux correctness remains pending. The
default recorder still retains all history and its live journal still mirrors JSON:
this ownership change does not enable storage recycling, establish bounded
whole-history transport, or enforce publication deadlines.

### Portable codec and opt-in stream integration

`src/evidence_codec.zig` and `bench/collect/evidence_codec.py` implement one
lossless binary Record payload. It retains all Event fields, including exact
cancellation SQE/target words and full submission sequences. Explicit presence
bits distinguish null from zero and unknown limit observations from absent
ones. A one-byte payload version and fixed enum/field mappings are checked;
unknown bits, discriminants, truncation and trailing bytes are rejected. The
codec preserves representable values rather than declaring their lifecycle
meaning valid. In particular, a representable zero errno or slot 255 does not
become admissible lifecycle evidence by surviving decoding.

The payload is at least 18 bytes, 26 with a timestamp and no optional Event
fields, and at most 119 bytes with every optional value at its widest. These
are derived field-width bounds, not a measured compression ratio, and exclude
framing, provenance snapshots, health, archive indexes and outstanding-owner
storage. The encoder uses caller-owned output without allocation or I/O.

Sixty-six shared literal goldens compare the actual Zig encoder with both
Zig and Python decoders, covering every Kind, opcode, ownership value and
optional-field bit independently, plus distinct field values and numeric
extremes. The portable `test-evidence` build runs the producer checks from the
checkout root and declares the golden file as a build input so a fixed-seed
cached test cannot ignore changed goldens; Python discovery runs the paired
reader checks. Swapped opcode,
ownership, Kind and field-bit mappings are rejected by those fixtures. These
are portable correctness checks, not Linux or offered-load evidence.

**The default evidence path still publishes JSON and retains its full Record
array.** The explicit stream option below now uses this codec in the actual
Trace producer. Its implementation does not establish whole-history survival,
final-prefix durability, independent attempt-lifetime enforcement, or a capacity
admission decision. The canonical acquisition now selects the stream path through the owned
lifecycle integration below. The offline gate remains NOT CLEAN.

### Bounded transport/archive implementation (acquisition integration candidate)

`src/evidence_transport.zig` supplies a caller-owned bounded byte ring with
absolute frame sequences and logical byte positions. A cumulative ACK must end
at an exact retained frame boundary before bytes can be reused. Overflow or a
bad ACK permanently faults that ring. Its standalone interface assumes one
serialized owner; it does not supply shared-memory ordering, authenticate an
archive, or establish durability. Frames carry an explicit little-endian header,
a SHA-256 payload checksum and checked zero padding. Record payloads use the
paired codec above. The 64-byte frame overhead is additional to that codec's
payload bound.

`bench/collect/evidence_archive.py` archive version 3 retains bounded batches
in exactly three files: immutable `archive.json`, append-only `data.bin`, and
hash-chained 4096-byte checkpoint slots in `checkpoints.bin`. A new ACK follows
data and checkpoint fsyncs, then directory fsync. Before each cumulative ACK,
constant-size metadata checks bind the three named files to their recorded
identities, link counts, extents and modification/change timestamps. Observable
loss or modification poisons the owner; ordinary ACK issuance does not reread
historical bytes. The rejected version-2 implementation checked only its directory
and manifest and could ACK after loss of an earlier segment. A temporary fix
rescanned history before each ACK; it was replaced rather than adopted as an
incremental solution.

Restart requires the producer's last received ACK, validates the full retained
chain with bounded memory, and re-syncs before another ACK. A partial tail is
refused rather than repaired. Exclusive ownership transfer is required. Readers
check stable file snapshots, not concurrently appended files, and clear their
structural receipt after a read failure. References retain archive and stream
identity, logical batch ordinal, within-batch offset and absolute frame sequence;
no historical reference list is retained. Actual storage durability rests on
filesystem fsync semantics, not resistance to undetectable media corruption or
malicious writers forging metadata/racing the owner. Archive disk use grows with
history. Bounded memory and portable fixtures do not establish sufficient
arrival/drain service or disk capacity.

`bench/collect/bounded_replay.py` retains current connection/slot/buffer owners,
per-pool-slot generation highwaters, bounded cancellation owners and their token
highwaters. It does not keep every retired connection generation. Cancellation
request, submission, raw CQE and correlated completion remain distinct archived
observations; a cancellation targeting a freed/reused connection cannot revive
that connection. A prefix ending after the raw CQE retains its submission link.
Missing, stale, skipped or wrapped identities poison the replay. Whole-chain
ownership retains its notification slot independently of partial-pin ownership:
an older pin's unpin event cannot change the slot owning a later whole chain.
Reference accounting retains a bounded multiset of exact TCP `user_data` words,
not merely a numeric count. Two closes may share one word; other active words
are single owners. A foreign or unmatched release cannot discharge that count.
Source checks establish initial TCP generation zero and cancellation incarnation
one, with exact increments; they are not arbitrary fixture seeds. A snapshot is bounded
current state, not a complete-history or successful-lifecycle Boolean. Physical
occupancy, producer health and finality still require their separate evidence.

`bench/evidence_transport_driver.zig` and `zig build test-transport` provide a
native producer/consumer correctness seam. The driver is a fixture, not the
proxy's `Trace`/Worker path. Python-only discovery explicitly skips the driver
checks unless its executable is supplied; the build step supplies and runs the
actual executable. Windows archive tests inject the filesystem durability seam
and establish ordering/failure handling only. The real directory-fsync adapter
refuses Windows rather than equating portable execution with Linux durability.

The new stream path is now available as an explicit evidence-build option,
`--evidence-stream-bytes N`, and `Worker.init` selects it when that option is
nonzero. `Trace.initStreaming` publishes metadata, transports each staged
Record through the tested codec, and consumes staging only after the bounded
transport accepts it. Health uses the same bounded stream and summary publication
is stream-native; legacy `worker-N.jsonl` remains the default when the option is
absent. `bench/collect/stream_archive.py` supplies the paired bounded source
consumer and archive pump. It durably retains source-header observations in a
sibling journal before ACK, retains valid unhealthy measurements separately from
structural failures, and drains committed frames after ACK-channel closure while
permanently disabling reclamation. Neither channel EOF nor producer seal proves
writer quiescence. The canonical acquisition now prestarts a separate archive process before
producer exec and commissions this stream option. The lifecycle integration
and its remaining qualifications are recorded below.

`zig build test-live-stream` builds a Linux fixture using the actual Trace and
Worker cancellation-word encoder, paired with the Python archive pump. It covers
transport wrap, normal summary drain after socket EOF, and SIGKILL between a raw
cancel CQE record and its correlated event. The fixture generates Records; it
does not execute io_uring operations or a validation workload. Its pacing is
test-only, never a wait added to proxy recording. Both fixture cases explicitly
skip off Linux; they have not executed on this Windows host. The same build step
also supplies actual evidence-enabled and ordinary proxy executables to public
CLI tests. These check capacity/duplicate/disabled-build rejection and observe
Worker-selected source artifacts at a nondefault capacity and in legacy mode.
Transport selection precedes ring setup: these assertions do not credit an
unavailable ring as successful proxy startup or workload execution. They replace
the private stream-option parser test and also remain unexecuted on Windows.

The default live journal and retained recorder still have the limits documented
above. Canonical acquisition uses the independent native envelope and the
stream lifecycle candidate below, rather than recycling the legacy journal.
This is not an A6 completion claim: whole-gate review, typed admission and
executable Linux correctness remain outstanding. The offline gate is NOT CLEAN.

### Contained collector bootstrap (independent attempt envelope)

`bench/attempt_containment.zig` accepts an explicitly supplied fresh, empty,
delegated cgroup-v2 domain. It checks the kernel filesystem and domain, arms
independent primary/guardian deadlines outside it, then uses gated
`clone3(CLONE_INTO_CGROUP | CLONE_PIDFD)` launch. No provisioning or process-group
fallback is provided. Expiry and peer-death paths request subtree killing
without replay, filesystem publication or verdict persistence. Its bounded
pipe observation separates primary kill attempts, successful writes, failed
writes, target wait status and sampled subtree emptiness. None establishes
notification/reference release or a durable final-prefix witness.

The canonical runner now requires `--containment-helper` and `--attempt-cgroup`.
Its outer invocation reads inputs only and launches the collector itself through
this helper, before the collector creates any acquisition or store output.
Plan version 7 precommits `attempt_budget_ns` and replacement applicability; the native origin is fixed before
collector launch, and both authority timers remain active through startup,
warmup, descendants, store classification and final collector output. Direct
`acquire` calls without the inherited envelope are refused before publication.
The child consumes a bounded, EOF-terminated read-only bootstrap pipe on FD 198,
checks the unchanged budget, parent and live authority pidfds, and corroborates
its own cgroup membership. A supplied host user-namespace handle is type-checked
and explicitly passed as FD 199; no other management FDs survive collector exec.
The collector immediately clears reference inheritability, owns it through its
bootstrap envelope, and closes it on completion or failed admission. The proxy's
later fork/exec cannot inherit that collector-side reference. The native
second-exec fixture is unexecuted locally. This is a trusted-launch protocol,
not authentication against malicious same-UID code.
`attempt-envelope.json` retains those bootstrap observations, never finality.
Cadence reservation uses the complete declared budget, not row-plus-settle time;
it does not guarantee kernel scheduling/termination latency after expiry or
sufficient archive service. Startup checks and cooperative waits cannot renew
the native deadline. Rollback execution is refused pending a reviewed amendment;
structural config compatibility remains inspectable without accepting +15/+30.

Neither whole-attempt emptiness after collector exit nor the collector's own
summary supplies a witness to a living archiver. `run_contained` now reads the
bounded observation nonblocking and polls exit against a caller-side cutoff:
pre-launch time plus the declared budget plus a named one-second observation
grace. That grace extends no native producer deadline. Missing observation
requests primary termination and raises, without a blocking wait or an inferred
kill/quiescence result. The stopped-primary regression fixture is Linux-only
and unexecuted locally. The real-collector exceptional-publication and native
FD handoff fixtures are also unexecuted locally; portable CLI refusal tests
establish no native containment behavior. Exclusive domain ownership and
trusted targets that cannot escape or attack the authorities are prerequisites.
Simultaneous authority loss, host failure and hard real-time termination are
not covered. Native fixtures require an explicitly authorized existing domain;
absence is reported as not executed. Cross-compilation does not establish
`clone3`, pidfd, cgroup fork/kill race or quiescence behavior on any host.

### Acquisition-owned stream lifecycle candidate

The canonical runner now creates a producer-only child domain inside its
already-contained attempt, starts `AcquisitionEvidence` as a separate process
outside that child domain, and waits for its initialization before producer
exec. Fork children enter the held producer domain before executing producer
code; launch failure remains inside the native umbrella. The archive process
avoids violating the creator observer's single-threaded launcher requirement.
A parked proxy PID is registered before ptrace permits exec. Startup binding
consumes the archiver's bounded durable setup prefix, not recyclable source
bytes or a legacy `.live` file. The proxy and recovery replacement receive
`--evidence-stream-bytes`; the default standalone evidence CLI is unchanged.

The rest of this section describes the candidate **as implemented and
unexecuted on Linux**; every sentence below is a property of the code, not an
observed run. The section-level qualification is repeated here rather than only
at the end, because these paragraphs read as operating facts when quoted alone.
Contract §4's +15/+30 recovery language is also bounded by review §D1: the
5-second cleanup gate is a validation acceptance tolerance, never a kernel
lifetime guarantee, and §D2 keeps loopback pin-release timing separate from
NIC-backed timing.

Producer admission closes irreversibly before shutdown. Archival continues
through shutdown and observed producer-domain emptiness. The living archiver
independently corroborates the scope identity/empty observation, drains the
final committed end, and rejects changed headers, nonzero flags, interrupted
intent, semantic failure, or a mismatched durable ACK. Its exclusive fsynced
`.final.json` binds the stream, source header/identity, scope receipt/hash and
archive checkpoint/hash. Summary, seal, EOF and signal delivery never supply
this proof. The witness explicitly says kernel-reference release is not
derived. Archive exit must be observed before joins/raw import; scope removal
is terminal, identity-checked, and cannot recreate launch admission. Removal
is not proof that the kernel's dying-descendant count has already reached zero.

The runner applies that ordering on exceptions before causal abort publication,
and does not retry a failed finalization into success. Proxy health and A6
select the same receipt. Health reads bounded archive passes, preserves the
ADR-0026 retraction-before-coverage rule, and retains stable archive references
rather than copying operation history into a second legacy journal. The
archive's disk history still grows; no arrival/drain-service capacity has been
qualified on a host.

Recovery supervision is started and rostered before arming. A prestarted
single-threaded broker owns replacement fork/exec/reaping and a preopened old
pidfd. Its bounded nonblocking loop services the declared hard-stop action
independently of parent archive/journal I/O; replacement registration precedes
exec permission and shares the original attempt deadline. Recovery snapshots
replace bounded current state while retaining the fixed arming interruption
identities. Process exit never empties pending notification/cancellation state.

**A new timing qualification remains unresolved.** An observed late hard-stop
request, or first exit observation after +15 without an on-time request, cannot
be rescued by service recovery before +30. The timing gate now retains those
facts as unestablished and withholds favourable recovery observation. No
poll-period, first-serviced-loop or guessed scheduling allowance is accepted.
Any such allowance needs a separately reviewed acceptance-timing amendment;
ordinary Linux scheduling is not an unconditional real-time guarantee.
Rollback execution remains rejected under its separate existing policy boundary.

The FIN producer now supplies an exact, bounded all-readers-paused packet after
actual verified initial reads. The runner starts slow readers separately,
retains the packet, and rechecks the common pause immediately before releasing
victims. It neither extends the six-second pause nor conflates it with the
post-work health hold. RR now receives a deterministic first-cohort target
from the canonical row, with full-generation first-only rotations before steady
traffic. Failed slots are not retried to satisfy that target. Portable schedule
checks and Linux-only CLI fixtures exist; no acquisition sample count is
established on this host.

An append-only incarnation ledger now records the replacement declaration
before arming, the externally observed parked identity before exec, the retained
startup proof/report reference, and the final stream reference. Original arming
is never rewritten. Its bounded reader checks ordering, hashes and identity
bindings, but is not canonical A7 admission. Typed A7 A1 and A4-A6
verification against the complete hash-bound attempt context now exists;
A2's exists as well and refuses by design, because §3's probe is unqualified. A3's admission path now exists; **no FIN row has been run through
it**, so A3 remains unestablished in practice, exactly as §8 treats an unarmed
scenario.

**A3 (§4 FIN/EOF) is admitted only behind a retained actor-to-observed-binary
binding.** Each arming actor record now carries the executable the collector
hashed from that actor's own live process image (`/proc/<pid>/exe`), naming the
`binaries` entry the hash must equal. The classifier checks every actor's
binding against the observed cohort images; a missing, ambiguous, foreign-path
or contradicted binding withholds the validated attempt context, so no verifier
runs. The collector's own process claims no cohort image. An actor whose running
image disagrees with its declared binary is already refused at launch, so no
arming record exists for it. This binding is **attempt-wide provenance, not an
A3-scoped addition**: §2 requires complete per-actor provenance and rules that a
missing provenance field makes the affected row unestablished rather than clean,
so every classified attempt now carries it. Rows other than FIN gain the
requirement for the same reason; the runner emits it for every actor it
launches.

A3 verifier version 2 replays both producers' own exports through the public FIN
seams: the client header/per-connection/summary lines and the backend
header/per-connection/summary lines, streamed under a fixed line bound and never
materialized. Every declared parameter is taken from the row specification, not
from the artifact. A stream is admitted as clean only with the whole request
sent, the half-close, a pause at least as long as the declared pause, the
resumed read, every byte verified, EOF and a clean close, in that order and
inside the run's own deadline window; the backend side requires the echoed
request, observed EOF and its own half-close. The client export carries its
recorded pause boundary (`pause-consumed`, wire version 2), so the stall point
is read from the producer's own record instead of being assumed from that
producer's read-limiting logic; wire version 1 could not show even this. Both
remain self-reports: `pause-consumed` and `verified` are counters the producing
process kept about itself, never re-derived from an independently observed byte
stream. They are not guarded equally. `verified` is cross-checked against the
other counters in the same record: a stream may not claim to have consumed more
bytes than it verified, nor more than it observed, and a clean stream requires
`sent`, `received`, `consumed` and `verified` all to equal the declared byte
count. `pause-consumed` has no peer counter to contradict it: it
is checked for presence-consistency with the pause timestamp and for equality
with the row specification's declared initial read, and that is the whole of
it. Neither side of A3 is an external observation of the wire. Run-window
overlap is checked in the shared monotonic domain.

**The two sides are joined per stream, through an identity the wire carried.**
FIN wire version 3 adds it: the client writes `ZL4FINV1`, its own 16-byte run
identifier and its connection index into the first 28 bytes of every request
(`fin.Flow`, `fin.flow_prefix_bytes`), declares that run identifier on its
header (`flow-run`), and the backend exports the identity it actually read off
each connection (`flow-run`/`flow-id` on every `fin-backend` row). The verifier
joins on that identity and on nothing else: never the backend's own `id`, which
remains accept order and pairs nothing, and never record order or timing. Per
joined flow it requires that this backend did not receive more than this client
sent, that this client did not observe more than this backend sent, and that
where both sides recorded them, neither peer's EOF precedes the other's
half-close. A backend connection that never delivered a whole prefix carries
`flow-run:none flow-id:none`, joins no client stream and is counted as a failed
stream rather than quietly matched to one; a record naming another run's flow
space, an undeclared stream, or a flow another record already claimed is
`malformed`. `Options.validate` refuses a request too short to carry the prefix,
so a row cannot run without the identity. The client verifies the echoed prefix
byte for byte like the rest of the payload, so an echo of a different
connection's stream is a mismatch at the first differing offset.

**Scope limits, stated as such:** the flow identity is payload the client wrote
and the backend read back. It establishes that the two records describe one
judged flow; it does not establish that no intermediary relayed those bytes, and
it authenticates nothing -- a relay forwarding the payload would carry it too.
The per-flow cross-checks are bounds two independent self-accountings must not
contradict, not an observation of one side by the other. A half-close one side
never recorded is that flow's contract failure, not a contradiction: either peer
can reach EOF through a close on a failure path. The bounded join covers
`validation_fin.flow_table` (1024) declared streams; a row declaring more is
reported `unverifiable` with `flow_bound_gap` rather than judged over a
silently truncated roster. Wire versions 1 and 2 carried no flow space at all
and a client header without `flow-run` is `malformed`, so the aggregate
ordering check version 2 used is not reachable as a fallback.

Complete negative observations stay `present` and carry counts: stream contract
failures raise `gate.fin_streams_not_byte_perfect` (failed), producer-level
aborts raise `evidence.generator_failure` (invalid). Evidence that contradicts its own
producer -- summary against rows, verified against consumed, a clean row with no
terminal observation, a timestamp before the run began, rows out of order,
trailing content -- is `malformed`. The version-1 descriptor-only scaffold
admitted nothing and is not conflated with version 2: a result claiming
`present` under version 1 is rejected. A2 and B6 have registered verifiers
that admit nothing (below), so neither can become `present` in production. B7
has a registered verifier guarded by `admits_present = false` while its
reviewed-kernel registry is empty (below). Persisted result validation and
replay both refuse production presence.

### A6: the history that survives the stop, replayed out of the archive

`a6.hardstop_history` has a typed verifier, `bench/validation_live.zig`. A row
whose specification declares a hard stop (`silent_peer` or `rollback`) and
requires the key publishes one collector descriptor, `live-history.json`, over
four files the attempt already retains: the `zl4-final-prefix` witness
`stream-archives/<proxy>.final.json`, and the version-3 archive's
`archive.json`, `checkpoints.bin` and `data.bin`. Those four stay keyless raw
evidence; only the descriptor claims the key. **Nothing is projected.** The
collector's own derived `connections`, `complete` and `summary_observed` fields
in `live-journal.jsonl` are not what A6 reads: they are a consumer's summary of
the same bytes, and admitting them would be reading a self-reported aggregate
instead of verifying one.

The verifier replays the archive itself. It re-derives the checkpoint chain
(numbering, first sequence, logical extent, each slot's hash as the next slot's
`previous`, and each slot as the canonical encoding of its own content), hashes
every segment and compares it to that segment's own `segment_hash`, decodes
each frame through `src/evidence_transport.zig` and requires frame sequence and
logical-offset continuity, stopping at exactly the
checkpoint the witness names and checking that checkpoint's sequence, extent and
hash against the witness. The archive's first frame must be the producer's own
stream header, field for field the header the witness retained. Operation
records are decoded through the producer's own `src/evidence_codec.zig`. Neither
`data.bin` nor `checkpoints.bin` is materialized: both stream, with one frame
window (16,448 bytes), one obligation table (6,144 bytes) and one connection
table (16,384 bytes) of borrowed storage. Those three figures are asserted in
`bench/validation_live_test.zig`, not estimated.

Over the replayed records it reconstructs the notification lifetime the trace
declares: a zero-copy `send_selected` opens an obligation on its slot, `F_MORE`
on the byte completion establishes that a notification is owed, and only
`notification_released` -- with the slot's bit clear in `zc_pending`,
`zc_failed` and `zc_pin` -- closes it. **This is where §3's "no slot may be
reused while its notification is owed" is actually checked**; A1 and A4 do not
check it and their key names do not imply they do. A connection freed or a
generation reused while an obligation is open is the producer contradicting its
own lifetime rule and is `malformed`. Cancellation completions carrying no
target `user_data` are counted and raise `evidence.malformed`.

**What it establishes and what it does not.** It establishes that a
hash-chained, externally owned archive of this attempt's proxy reconstructs to a
self-consistent lifecycle history, at an extent an external owner fixed after it
observed the producer scope empty. It does **not** establish any kernel
reference release: `kernel_reference_release` is always `not-derived` and is
read only as the literal it must be, and process exit, scope emptiness, archive
existence and a missing summary frame are none of them a release. An obligation
still open where the history ends is admitted as exactly that and raises no
gate -- ADR-0006 records that a connection with parked zero-copy chains
legitimately waits for the kernel, so a `failed`-class teardown reason there
would convert an expected condition into a non-supersedable product failure. It
does not establish §4's hard-stop *timing* milestones: the signal times and the
replacement milestones are the recovery supervisor's own observations against a
clock, are not in this artifact, and `gate.hardstop_15s` and
`gate.replacement_30s` are therefore not this verifier's to raise. It is not an
independent observation of the proxy: every replayed field is the proxy's own
record, and what the archive adds is survival, not corroboration.

The history must also be whole, and that is **two separate questions kept
apart**. Whether the producer lost anything before publication is the
producer's own sticky flags: `src/evidence_linux.zig::publishStaging` sets flag
2 the moment its recorder's summary stops being loss-free -- a dropped record, a
clock regression or fault, an uncorrelated cancel -- and then stops publishing.
The witness must carry those flags as zero, which the Zig grammar re-derives
from the retained bytes; a set flag is reported as `producer_loss_gap`, because
an exhausted ring is an expected capacity outcome and not a corrupt record.
That is the condition the measured run-7 figures below predict at the
contract's offered load. Whether the *archive* holds the whole publication is a
separate reconciliation: the replay requires dense record numbering from one,
so the records it read must reach the producer's own last published record
sequence, which the witness carries. That figure is the collector's own online
reading of the highest `sequence` the producer wrote into a record of this same
archive, not a second counter the producer transmitted separately -- a
hard-stopped worker publishes no terminal summary frame, so no such counter
exists. The reconciliation therefore catches a retained prefix short of the
publication; it cannot catch a producer whose own numbering was uniformly
wrong, and the module comment says so. Fewer is a retained prefix short of the
publication (`history_incomplete_gap`); more is the archive and the witness
contradicting each other (`malformed`). The two bounded tables report their own
limits as `obligation_bound_gap` and `connection_bound_gap` rather than judging
a truncated history, and an archive with no operation record at all says so
(`no_history_gap`) instead of passing vacuously.

The producer-scope receipt's hash is re-derived in Zig from the receipt's own
fields, reproducing `bench/collect/acquisition_evidence.py::_json` -- sorted
keys, no separators, **no** trailing newline, which is where that helper differs
from the same-named one in `evidence_archive.py` that the checkpoint slots use.
The reproduction is checked against bytes that encoder actually produced, pinned
in the test with their hash, so a divergence fails rather than agreeing with
itself. A receipt carrying text outside printable ASCII, where the two encoders
would disagree on escaping, is reported as `scope_text_gap` rather than hashed
optimistically.

**Neither half has executed on Linux.** No FIN row, no recovery row and no
archive of a real hard stop exists; the replay is covered by fixtures built from
the producers' own encoders.

### A5: whole-row coverage re-derived from the records, not read off a verdict

`a5.cpu_attribution` and `a5.component_health` have typed verifiers, both in
`bench/validation_a5.zig` and registered separately, so neither inherits the
other's admission. A row requiring either key publishes one collector
descriptor, `a5-coverage.json`, over three files the attempt already retains:
the row the collector declared before the measurement began
(`join-plan.json`), and the two interval journals it joined over that window
(`cpu-intervals.jsonl`, `health-intervals.jsonl`). Those three stay keyless raw
evidence; only the descriptor claims a key, and it claims exactly the keys and
subjects the row's `required_evidence` names. **Nothing is projected.**
`bench/collect/intervals.py::join_request` already computes whole-row coverage
and `emit_joins` discards the row-wide result after forwarding its health gaps;
persisting that `row_coverage` and admitting it would be reading a
self-reported aggregate. `request-joins.jsonl` is deliberately not named by the
descriptor for the same reason.

The verifiers re-derive the coverage. Both journals stream a line at a time
under an 8,192-byte line window and a 32,768-byte parse scratch; neither is
materialized. The row window and both rosters are taken from the plan, never
from the journals being judged. CPU coverage is tiled per declared **actor
thread** of the subject, in one forward pass, because `cpu_intervals` sorts its
whole output by `begin_ns` before writing it -- a journal that is not
non-decreasing is `malformed` rather than judged under an assumption it does
not meet. Health coverage is merged per declared **component** of the subject
into a bounded extent table instead, because `health_intervals` preserves its
input order and does not sort, so no ordering may be assumed there. Attribution
is by the full five-field task identity, not by the thread label, and a record
whose own label disagrees with the plan's label for the identity it resolved to
is `malformed`.

The rosters are bound to the arming record: every declared thread of the
subject must be a thread that actor actually had when the attempt was armed,
and every thread it had must be declared exactly once. A roster that silently
narrows -- dropping a thread and with it the obligation that thread owed -- is
`mismatched`, not credited with covering what remains. Every declared identity
must carry the host's own `boot_id` and one procfs view. ADR-0026 and ADR-0027
still govern the two rosters: two obligations, neither derived from the other
and neither from the evidence.

**The declared CPU assignment is bound there too**, and independent Spec
review is why. §2 requires the effective affinity to be recorded before the
row and a thread that ran outside its assignment to invalidate it, so the set
a violation is judged against may not be read off the same artifact whose
per-record CPU is being judged. `runner.py` pins each actor to its declared
CPU and then records the affinity it read back off the live process
(`attempt_store.affinity_text`); each declared thread's `cpus` must now be
exactly that recorded set, by set equality in both directions. A plan that
widened an assignment to cover a CPU the actor was never permitted to run on
would otherwise excuse the very record this key exists to catch, and one that
narrowed it would judge the row against an isolation the host never enforced.
An actor whose effective affinity was never recorded is refused rather than
excused.

**The two keys take different verdicts on absence, and that is ADR-0027's
ruling, not a choice made here.** Incomplete per-thread CPU attribution and a
migration are `invalid`: both are complete negatives, so the key is admitted
`present` with counts, which `assessWith` maps to
`evidence.cpu_attribution_missing` and `evidence.cpu_migration`. A CPU outside
the thread's assignment is re-derived from the record's own CPU against the
plan, and the producer's `outside_assignment` flag beside it must then agree; a
flag that disagrees is the journal contradicting the row it was joined over and
is `malformed`. Missing component-health evidence stays `unestablished`: an
uncovered span leaves that component refused with `health_uncovered_gap`
rather than admitted with a negative count. An observed error is a complete
negative and is counted (`evidence.health_counter_failure`).

**What `present` on `a5.component_health` does and does not say.** It says the
declared components' statements cover the whole declared row, name only
declared components and threads they own, carry the identity the plan assigned,
lie inside the publication pair they were derived from, and report no observed
error. A positive claim must also name the bound the plan precommitted --
`deadline_ns` must equal its own `raw_begin_ns` plus the component's declared
deadline -- and its raw pair must meet it; a statement that chose its own
number is `malformed`. It does **not** say any component was *healthy*. An
interval whose producer did not publish again inside its deadline is honestly
`unknown`, and ADR-0027 records that a parked rr generator's interval
straddling the row's first instant is `unknown` by construction and raises no
gap. Counting `unknown` as a defect would convert a documented expected
condition into an evidence failure; counting it as health would be the
favourable reading pointed the other way. So it is neither, and §5's
per-request cluster-health verdict is not this key's to raise. Nor are the
per-request obligations: `validate_requests` enforces those separately, and the
row window is the wider domain by construction (ADR-0026), so a positive
reading here owes at least as much and still says nothing about any individual
request. Nor does a complete tiling say no scheduler record was lost before the
journal was written; that is `gaps.jsonl`, a different artifact with no typed
verifier.

The three bounded tables report their own limits rather than judging a
truncated obligation, and each reports the bound it actually reached: a
subject declaring more than 512 threads is `thread_bound_gap`, a subject
declaring more than 8 components is `component_bound_gap`, and a single
component publishing more than 1,024 merged extents is `extent_bound_gap`.
The second and third shared one string until independent Standards review
caught it -- a surplus of declared components was reported as an extent
overflow that had not happened, which is the "a gap string must be true" rule
exactly. The two passes now carry separate error sets, so the shape of that
defect cannot recur silently: a variant raised from the wrong pass no longer
has a dead branch to compile into. A subject the component roster gives no
component is
`no_component_gap` -- the roster, not the verifier, decides which actors are
components, and a silent pass would be an admission over an obligation nobody
stated. Borrowed storage is asserted in `bench/validation_a5_test.zig`, not
estimated.

**Neither key has executed on Linux.** No acquisition has yet produced a
complete joined row on a host; the coverage passes are covered by fixtures
built in the collector's own record shapes, including the per-producer
diagnostic fields the two health decoders each carry.

### A2: the accounting chain is replayed, and then refused for its qualification

`a2.charged_pages` has a typed verifier, `bench/validation_a2.zig`, and it is
registered with **`admits_present = false`**. That flag is a statement about
the evidence, not about the verifier. §3 makes every charged-page total
conditional on a version-matched kernel trace or BPF probe over the
notification account and final unaccount paths, validated with a known-length
synthetic send; `bench/kernel/README.md` states that no live-qualified
source/site profile is supplied and that these tools never publish contract
`pass`, and `attempt.finalize` writes `live_qualified: false` and
`acceptance: "not-established"` on every terminal it can produce. So the
verifier can never reach `present`, and recording that in the registry is what
stops a forged result from citing its name and version to authorize one --
the same hole an earlier review found and closed for the A3 scaffold.

**It is not a scaffold.** A row requiring the key and retaining a
`bench/kernel` accounting attempt publishes one collector descriptor,
`a2-accounting.json`, over three files of that attempt: `terminal.json`, the
hash-bound terminal marker; `attempt-material.json`, the record it binds; and
`child-ledger-result.json`, the correlated child/kernel reconciliation. Those
three stay keyless raw evidence, as the FIN exports do under A3, the archive
files under A6 and the interval journals under A5, and only the descriptor
claims the key. The verifier then checks the producer's own hash chain end to
end -- `terminal.material_sha256` against the material reference's collected
digest, and `material.artifacts["child-ledger-result.json"]` against the
ledger reference's -- restates `attempt.read_terminal` and `attempt.classify`
over the two documents, and restates `reconcile_child`'s correlation classes
over the third. A terminal that disagrees with its own material's causes, a
status that is not the classification its causes produce, a completion its
causes contradict, an artifact map naming the material or the terminal that
`finalize` excludes, a reconciliation carrying `reconcile_operations`'s
`unbound-algebra-only` class, or a release-context flag that contradicts the
contexts retained beside it, is `malformed` on its own evidence. Every one of
those rules is covered by a mutation that reaches it and by a positive control
on the same fixture.

**Whose notifications, before what is said about them.** The kernel tool's
ledger is correlated to one child process -- its `--selftest-child`, which is
the known-length synthetic send §3 asks for -- and `reconcile_child` binds
every synchronous event to that child's verified PID/TID lifetime. A row whose
A2 subject is the proxy is asking about the proxy's notifications, so the
correlated identity must be a process the arming record attributes to the
judged subject, on this host's boot, running the image the collector observed
off that actor's own live process (`resolveExecutable`). Evidence scoped to
any other process is `subject_scope_gap`, never quietly credited to the
subject. **For the kernel tool as it exists today that is the standing case**:
its self-test child is not the judged proxy.

**One binding is an obligation this consumer states**, and it is named as one
rather than left implicit. The kernel tool has no rule about what
`--attempt-id` must contain, and nothing else in its archive ties an
accounting attempt to a validation row. The verifier requires that value, in
both the material and the reconciliation's correlation, to be this attempt's
rendered `<run_id>/<row_id>/<attempt_no>`: an accounting attempt run for a row
must be given that row's identity, or its ledger is not that row's. It is a
declaration, not an observation, and it authenticates nothing; it is checked
because an unchecked declaration is worse.

The refusals are ordered and each is precise: provenance, then the observed
binary binding (`binary_binding_gap`), then the chain and classification, then
`attempt_incomplete_gap` for an attempt that recorded a typed cause, then
`subject_scope_gap`, then `qualification_gap`. The last is the honest terminal
outcome for a complete, self-consistent, subject-scoped attempt, and it is
reached only after everything above it passed. A source larger than the window
it is read through is `source_bound_gap` and is never judged over a truncated
prefix; the three windows are 4 KiB, 256 KiB and 1 MiB against a real archive
measuring 298, 9,017 and 260,162 bytes over 73 retained archive files,
produced by the producer's own
pipeline over the fixed seven-recipe program in `attempt.RECIPES`, and
asserted in `bench/validation_a2_test.zig` rather than estimated. The fixture's
own material map is built at that measured 73-entry scale, so the artifact-map
grammar is walked at the size a real attempt retains and the figure is
exercised rather than taken on trust.

**The refusal stays fail-closed if the producer's posture ever changes.** A
terminal claiming `live_qualified: true`, or an acceptance other than
`not-established`, is `malformed` here rather than admitted: this verifier has
no rules for judging a live-qualified accounting attempt, so the honest answer
to one is that it cannot read it. Reaching `present` on this key needs three
things that do not exist, in this order: a version-matched account/release
probe archived to §3's standard; `ledger.reconcile`'s event grammar restated
here so the totals are re-derived rather than read; and a decision about which
of those totals are complete negatives carried as counts. No branch here
prepares for any of them, deliberately -- a half-written admission path is the
defect class this project's own review record names.

**What a refusal does not do is read a total.** `charged_pages`,
`released_pages` and `refusal_count` are not read, not re-derived and not
reported, in either direction. `ledger.reconcile`'s event grammar is
deliberately not restated, with the reasons and the enumerated differences
recorded under the drift-risk entry below; re-deriving those totals is the
first work owed on this key when a live-qualified probe exists.

**The collector half is routing, and it refuses to invent a probe.** Nothing
in `runner.py` writes a `kernel-attempt/` archive: `bench/kernel` is a
separately invoked tool with its own arming, and §3's probe has no consume path
into an acquisition. A row that requires A2 and has no retained attempt
therefore publishes no descriptor and the key stays `absent` with
`arming.probe_unavailable`, which is the unestablished-class code
`absentReason` already carries for exactly this condition. This is the one
place the A2 collector half differs from its A5 sibling, deliberately: A5's
sources are this collector's own joins, so their absence is a collector defect
and raises, while an unavailable external probe is a documented environment
condition and raising would convert it into an aborted attempt -- a different,
and untrue, verdict about the row. A **partially** retained archive does raise,
because that is a collector that half-copied an attempt.

**Nothing here has executed on Linux, and no charged page has been observed by
anything.** No acquisition has retained a kernel accounting attempt; the chain,
classification and correlation passes are covered by fixtures built in the
producer's own document shapes, taken from a real archive rather than invented,
including the per-phase diagnostic fields the verifier must read past. §3's
probe remains unarmed, so charged pages remain missing and no row carrying this
key is promotion evidence.

ADR-0025 does not bear on this key and is not cited as supporting it: its
subject is the physical-occupancy census at batch intake, which is §2's arena
headroom obligation and a different measurement from the kernel's notification
page charge. §3 says so directly -- charged-page data may not be replaced by
`recv_high`, `zc_held`, a unique buffer count or `VmLck` -- so the census and
this key establish different things and neither substitutes for the other. The
non-applicability is recorded here because independent review asked for it to
be stated rather than inferred from silence.

### B6: the creator thread's chain is replayed, and then refused for its authentication

`b6.creator_attestation` has a typed verifier, `bench/validation_b6.zig`, and
it is registered with **`admits_present = false`**. As with A2, that flag is a
statement about the evidence rather than about the verifier, but the reason is
different and it is structural. §6's amended chain has three legs -- the
creator-thread setup snapshot with its TID, that thread's user-namespace
handle read live by the external collector and correlated to the snapshot, and
an **independently authenticated** reference for the host's initial user
namespace. The third leg's authentication comes only from an
operator-provisioned signer/verifier adapter, and
`bench/collect/host_reference.py` is explicit that the key is never copied
into the artifact and that anyone holding it can attest. Retaining it with the
row would let any holder of the row forge the attestation, so it is
deliberately not retained -- and an analyzer re-reading the frozen inventory
therefore has **no trust path to the signature at all**. The collector's own
statement that it authenticated the reference is a verdict the producer
derived, and reading it would be reading a self-reported aggregate. Leg 3 is
unestablished offline for every artifact this verifier can be handed, so
`present` is unreachable, and recording that in the registry is what stops a
forged result from citing its name and version to authorize one.

**It is not a scaffold.** A row requiring the key publishes one collector
descriptor, `b6-attestation.json`, carrying one chain per subject over four
files that subject's own attestation session retained: the creator capture
(`creator-observation.json`, or `replacement-startup.json` for a replacement
incarnation, whose `creator_observation` member is the same document), the
signed `host-reference.json`, the retained `reference-context.json` and the
unsigned `host-topology.json`. Those four stay keyless raw evidence, as the
FIN exports do under A3, the archive files under A6, the interval journals
under A5 and the accounting attempt's three files under A2; only the
descriptor claims the key. The verifier then restates
`creator_observer.matched_observation`'s transcript grammar over the capture,
`host_reference._payload`'s and `reference_matches`'s rules over the signed
reference and the independently retained context, and
`reference_session.authenticate_response`'s namespace equality between the
signed reference and the handle the collector actually held; and it checks the
producer's own hash chain, `provenance.topology_sha256` against the topology
reference's collected digest. A capture whose bracket, ordering, owner or
namespace-read record contradicts the producer's own grammar, a reference
whose validity window is empty or longer than the 120 seconds the producer
bounds it to, a context whose binding is not the signed one, or a topology
that does not decompose to the device pair the reference names, is `malformed`
on its own evidence. Every rule was mutation-run: the verifier was mutated one
rule at a time and each mutation required to fail at least one test. Two rules
survive that and are recorded in the source as second barriers with no natural
input -- the empty-validity test, which no observation can reach past the
ordering rule after it and which also guards the window subtraction from
underflow, and the descriptor-names-itself test, which the source-role rule
already covers.

**The binding that is the standing gap, in its exact form.** The reference's
`binding.subject` is a five-field task incarnation, and it must be the creator
thread this capture observed -- boot, procfs view, TGID, TID and start ticks.
A reference acquired for one incarnation therefore cannot attest another, and
**the original proxy's reference cannot attest a replacement**: that is
`attestation_binding_gap`, refused rather than credited, and it is covered by
a mutation on each of the three identity fields that can differ. The collector
half now closes the other side of that gap: a replacement incarnation runs its
**own** attestation session, inside its own gated startup window -- the only
interval in which that incarnation's creator thread is both alive and stopped,
which is what leg 2 requires -- writing into `replacement-reference/` so the
two sessions' fixed file names cannot collide. The descriptor pairs each
subject with its own four files, and the verifier refuses any descriptor in
which two subjects share one, so a copied reference cannot be routed at all.

**Whose creator thread this is.** A2's rule generalises and B6 sharpens it:
evidence scoped to a process that is not the judged subject establishes
nothing for that subject, **and for B6 the subject is the thread**. The
capture's owned process must be the subject actor's armed PID, the creator TID
must be one the arming record attributes to that actor, the boot must be this
host's, and the actor's observed executable must resolve
(`resolveExecutable`); otherwise `subject_scope_gap` or `binary_binding_gap`.
**An actor the arming record does not attribute at all is
`subject_unarmed_gap`**, and today that is the standing case for a replacement
incarnation: §2 does not rewrite arming after the swap, and the concrete
replacement binding is appended to the incarnation ledger instead. Reading
that ledger here is **the first work owed on this key**, and it is deliberately
not done inside this tranche: it would add a seventh copy of the
restated-producer-grammar drift class to reach the same terminal refusal,
which is cost without verdict value -- the same reasoning, and the same
standing rule, as A2's untouched event algebra. The refusal is reached only
after the replacement's whole chain has been validated, so the replacement
session's evidence is exercised rather than skipped.

The refusals are ordered and each is precise: provenance and descriptor shape,
then the transcript and document grammar, then the producer's hash chain, then
this attempt's identity, then `attestation_binding_gap`, then
`handle_correlation_gap` when the collector's two live reads of the same
thread's handle disagree, then `subject_unarmed_gap` / `binary_binding_gap` /
`subject_scope_gap`, then `namespace_unmatched_gap` when the creator's handle
is not the namespace the reference names, and finally `authentication_gap`,
which is the honest terminal outcome for a complete, correlated,
subject-scoped chain and is reached only after everything above it passed.
`namespace_unmatched_gap` is **not** reported as an established negative:
without an authenticated reference, neither a match nor a mismatch establishes
anything about initial-namespace membership, and the two are distinguished
only because a chain that does not correlate is a different condition from one
that does.

**ADR-0025 is directly load-bearing here**, unlike for A2. It rules that there
is no accounting-bypass Boolean, that a refused namespace-parent query is a
*resolved* observation and **not** membership, and that the thread which
created the ring is the load-bearing subject at the setup seam. This verifier
reads no parent chain, derives no bypass Boolean, observes no
`ns_capable_noaudit()` result or security-hook outcome, and reports nothing
about membership in either direction -- which is also what §6 says a *positive*
chain would be: conditional capability evidence.

**What a refusal does not do is believe a narrative.** The reference's three
`observation` texts and six `provenance` fields are §6's required retained
record of why the collector's procfs view is the host's. They are required to
be present and bounded; they are not parsed, scored or believed. PID 1 as seen
from the collector's procfs identifies that view and nothing else, which is
why the reference namespace is an operator-supplied handle rather than
anything this chain discovers. The binding's `challenge` is checked for the
producer's format and for equality across the documents that carry it;
`host_reference.py` states that challenge uniqueness across captures is the
caller's responsibility, and no retained field can settle freshness, so it is
checked because an unchecked declaration is worse and not because it
authenticates anything.

**Windows and bounds.** Five bounded windows -- 16 KiB descriptor, 1 MiB
capture, 256 KiB reference, 64 KiB context, 256 KiB topology -- each reporting
`source_bound_gap` rather than judging a truncated prefix. The capture window
is sized against captures produced by the producer's own `StartupObservation`
orchestration driven through its public `StartupOS` seam: 15,667 bytes for the
one-worker proxy the contract's fixed profile declares, and 592,923 bytes at
64 workers. **Both figures are reproduced and asserted by that orchestration**
in `bench/collect/test_startup_progression.py::CreatorCaptureSize`, which
drives `StartupObservation` through the seam and serializes the capture the
way `capture.durable_json` writes it, so neither is a number a future reader
must take on trust. Those procfs texts are the seam's rather than a live
host's, so the window is also sized against the producer's own structural bounds -- at
most 1025 parked threads, 65,536 transcript rows, 60,000 bytes per row, 8,192
bytes per retained procfs text and 64 declared setups. The 64-worker figure is
exercised against the window by a fixture built past it rather than only
stated. **The topology window is the consumer's bound and not the
producer's**: `observe_host_reference` bounds neither `status` nor
`mountinfo`, so a host with a large mount table can exceed it and is then
reported rather than judged.

**The collector half refuses to invent a trust root.** A row that requires B6
and ran without an operator attestation adapter retained no session at all, so
no descriptor is published and the key stays `absent` with
`provenance.creator_attestation_unavailable`, the unestablished-class code
`absentReason` already carries for exactly this condition. That is the same
choice A2's collector half makes about §3's external probe and for the same
reason: raising would convert a documented environment condition into an
aborted attempt. A **partially** retained session raises, in either of its two
forms -- a subject whose four files are incomplete, or one required subject
attested while another was not. A row that requires the key for an actor that
creates no ring raises too: that is evidence which cannot exist, not evidence
that is missing.

**Nothing here has executed on Linux, and no creator thread has been attested
by anything.** No acquisition has run with an operator attestation adapter, and
no replacement-specific reference has been acquired on a host; the chain,
grammar and correlation passes are covered by fixtures built in the producers'
own document shapes. §6's chain remains unestablished in practice under §8, and
no cell whose meaning depends on the accounting bypass is promoted by this key.

### B7: the running kernel's source identity is bound, and admitted only through a reviewed anchor

`b7.kernel_source_identity` has a typed verifier, `bench/validation_b7.zig`,
registered **`admits_present = false`** while no reviewed production kernel
anchor exists. This protects persisted-result validation as well as replay;
the latter still runs and retains its precise refusal. Section 6's B7 amendment
and the review's B7 ruling say what a
kernel cell must record -- kernel release, the source commit or tag the
running kernel was built from, its config, the identity of the `io_uring/net.c`
accounting code actually running (the notification account site and its
opcode coverage), and every probe attach site -- and they say how a cell is
judged: an exact upstream or source-identifiable kernel is admissible
directly, a vendor kernel only with its source package and a backport/source
audit showing the accounting site matches the contract's assumption for that
tag, and otherwise the cell is `unestablished`. **`uname` is not source
semantics.** Conditional admission is exercised through explicit fixture
anchors only; enabling production positives requires reviewed qualification.

**Where the evidence comes from.** The producer is `bench/kernel`, the same
accounting attempt A2 replays. Its `resolve.py` binds a *reviewed profile* --
GNU build ID, `source_mode` (`upstream` or `vendor`), exact `source_identity`,
hash-bound `config`, `source_binding`, `accounting_audit` and (vendor only)
`vendor_audit` files, hash-bound source files, and one reviewed
`function:relative-line` site per accounting role with a `human-reviewed-kernel`
review record -- to a boot image and its DWARF; its `collect.py` refuses to
attach unless the running kernel's build ID read off `/sys/kernel/notes` is the
profile's, installs exactly the reviewed definitions under owned event names,
and archives each with the tracefs format the kernel created for it; and
`attempt.finalize` digests every archive file into `attempt-material.json`. A
row requiring the key publishes one collector descriptor,
`b7-kernel-identity.json`, naming eleven of those archive files as frozen
(`attempt-material.json`, `profile.json`, `runtime-notes`, `boot-id`, `config`,
`source_binding`, `accounting_audit`, `vendor_audit` when retained,
`input-resolved.json`, `ownership.json`, `runtime-mapping.json`) plus actual per-event tracefs format references and the
collector's own read of `/proc/sys/kernel/osrelease`, `kernel-osrelease`. All
of them stay keyless raw evidence; only the descriptor claims the key.

**Where the trust comes from.** `bench/kernel/README.md` states the tool's own
model: *"The caller supplies the SHA256 of a profile approved outside this
tool: a self-authored hash is not independent review."* The analyzer is that
caller when it reads the frozen inventory, and its outside is its own reviewed
source: `validation_b7.zig::reviewed_kernels` is the registry of profile
digests a review has anchored, each with the upstream tag whose audited
accounting semantics that kernel carries. A profile is anchored by the digest
the inventory computed over its exact bytes at `collected`, never by a digest
any artifact states about itself, and the profile's own `review.kind` is
checked for grammar only. **The registry is empty.** No kernel has been built,
reviewed and profiled for Task 4, so every real artifact is refused with
`profile_unreviewed_gap` after everything else has passed, and
`bench/validation_b7_test.zig` asserts both that the production registry is
empty and that the production `verify` refuses a complete, self-consistent
fixture for exactly that reason -- the same fixture the test admits through a
fixture anchor, so the only difference between refusal and admission is the
anchor. Adding an entry is that kernel's qualification decision and is
reviewed as one; a registry entry naming a tag `audited_tags` does not hold is
refused as an analyzer limit with `anchor_tag_gap`. This names the registry's
unsupported tag, not an unaudited row cell (`unaudited_tag_gap`); those are
separate conditions even when both report the same invalid-class code.
Registration remains false: `assessWith`
only replaces a returned positive, never an existing refusal gap. The earlier
claim that false registration would erase `profile_unreviewed_gap` was wrong.
A regression rejects a forged B7 positive through both `verifyResult` and
strict persisted-result parsing; full classification asserts the specific
unestablished refusal survives.

**What is bound, in order.** Descriptor shape and provenance (this attempt,
the collector's, distinct keyless sources, the material monotonic and every
copied file `none`, no empty audit file) -> the material's own digest map over
every offered file at the collected digest, and no self-entry -> the profile's
grammar (`profile_inputs`, `check_review` and `reviewed_roles` restated: mode,
identity, both opcodes once, all five coverage-review texts, the review
record, the seven required roles, hash-bound source files, explicit
locations, one reviewed digest per site) -> the profile's `config`,
`source_binding`, `accounting_audit` and `vendor_audit` digests equal to the
collected digests, with a vendor audit when available; its absence is specifically unestablished
rather than a contradictory archive -> the resolver's candidate over this profile's digest, this build ID
and the reviewed disassembly digest -> every probe attach site (below) -> the
row's cell from the run's `kernel_cells`, its tag in `audited_tags`, and its
`expected_sendmsg_zc_charged` agreeing with the note -> the archived `boot-id`
equal to the arming host's boot (`boot_scope_gap`) -> the GNU build ID parsed
out of the archived note stream equal to the profile's (`build_identity_gap`)
-> the anchor (`profile_unreviewed_gap`) -> the anchor's tag equal to the
row's cell (`cell_mismatch_gap`) -> the accounting site (`accounting_site_gap`)
-> `present`, with `vendor_kernel_audited` counted for a vendor kernel so
`note.vendor_kernel_audited` is reported beside the admission. Evidence facts
are settled before the anchor is consulted, so an unanchored profile for the
wrong image reports the image.

**The accounting site is checked against the note, not read off the audit.**
`audited_tags` holds the companion kernel note's audited facts per tag -- at
v6.12 the non-fixed `SEND_ZC` charge is in `io_send_zc_import` and `SENDMSG_ZC`
does not reach the helper; at v6.17 both charge once in `io_send_zc_prep`; both
release in `io_notif_tw_complete`; the helper is `io_notif_account_mem` in
`io_uring/notif.h`. A profile's `account_entry`, `account_outcome` and
`commit` sites must sit in the tag's caller or the helper, in the file that
defines each; its `unaccount_loop` and `retirement_loop` sites in
`io_notif_tw_complete` in `io_uring/notif.c`; and a cell at which `SENDMSG_ZC`
does not charge must have a reviewed `no_charge` site in `io_uring/net.c`,
because for that cell the opcode coverage *is* the no-charge path. The
verifier never reads an audit's "matches" statement; the audit files are
required to be present, non-empty and hash-bound, and are not parsed, scored
or believed. The run's `KernelCell.expected_sendmsg_zc_charged` is the
contract's declared assumption and is checked against the same table
(`cell_assumption_gap`, row-specification class); a fixture test asserts the
fixture cells agree with it.

**Every probe attach site.** `ownership.json` lists the owned events
`collect.capture` installed; `runtime-mapping.json` maps each, under its
tracefs `group:event` spelling, to the reviewed site it instantiates and the
definition the resolver generated; `input-resolved.json` carries those
definitions per reviewed site. The verifier requires the resolver's sites to
be exactly the profile's, every generated definition to be installed exactly
once, the installed line to differ from the reviewed line only in its event
name, the owned name to be `<group>/<group>_<site>_<index>` for that
definition's index in the resolver's list. Reviewed definition-list hashes
are recomputed using `resolve.encoded`'s encoding; both mapping definition
hashes are recomputed over their exact strings. Every expected `<event>.format`
is resolved from an explicit descriptor reference in the frozen inventory,
streamed, and checked against both collected metadata and the material digest.
A digest-map entry alone is not retained evidence. Hit counts, samples and the
ledger are A2's chain, not this one's.

**What is not established, stated.** The audit's truth: that tag T with config
C yields build ID B, and that a vendor backport's site matches upstream, are
the reviewer's findings and the registry entry is where that trust is spent;
nothing here reads kernel source. Charged pages: A2 refuses on its own gap and
B7 does not soften it -- B7 is what would let a version-matched probe be
called version-matched, not that probe. The release string: recorded because
section 6 says a cell records it, required to be one bounded line, compared
with nothing. A live attach beyond the format the kernel created.

**The seventh instance of the restated-producer-grammar drift class**, with
its differences enumerated as the standing rule requires. Against
`collect.note_build_id`: the ELF note walk is restated in full (12-byte
header, 4-byte-aligned name and descriptor, exactly one `GNU` note of type 3),
rendered lowercase. Against `resolve.profile_inputs` / `check_review` /
`reviewed_roles`: the structural half is restated -- version, mode, identity,
opcode set, coverage-review texts, hash-bound file shapes, source-file
relativity, site names, known roles, bound source files, explicit locations,
operand grammar, review kind and reviewer, one definition digest per site, all
seven required roles -- and the following are deliberately **not**: the
`readelf`/`objdump` invocations and source-directory reads. Definition lists
are retained, so their `definition_sha256` is now recomputed using the
producer's encoding; mapping hashes and original-event bijection are checked
as well. The resolver's `disassembly_sha256` remains bound to
`review.instruction_sha256`, not independently re-derived from disassembly.
`reviewed_operands`' per-role operand sets remain the ledger's schema and
A2's concern. `material.profile_sha256` names the distinct normalization v2
profile, not the source identity v1 profile; B7 does not judge it. Against `collect.capture`: owned-group and event naming, the
installed-definition construction, the bijection between installed events and
reviewed sites, and the per-event format retention are restated; the
tracefs absence checks before each append, the `installed_lines ==
[definition]` re-read and the cleanup are live-archive steps with no frozen
counterpart. Against `attempt.finalize`: the bare-name digest map and its
exclusion of the material itself are restated, as A2 already restates them.
Same standing rule: consolidate only on a concrete correctness defect.

**Earlier candidate mutation run (not acceptance).** The initial candidate
recorded 124 mutations: 118 killed, three optional-capture compile errors,
and three claimed second-barrier survivors. Independent review subsequently
found omitted hash, format-retention and publication-authority checks despite
that run. Those counts describe the initial candidate, not repaired coverage.
Current repair regressions reproduce coherent definition tampering under an
unchanged profile anchor, forged mapping hashes, the distinct normalization
profile digest, and absent vendor audit classification. Removing actual format
resolution/hash checks makes the retained-bytes regression fail. Producer-valid
controls and independent review remain required before accepting this repair.

**Bounds are consumer-selected**, not producer-enforced limits on review text,
sites or definitions. Constant window assertions do not measure real archives;
no B7 archive-size qualification follows from A2's measured 73-file fixture.
Attach names beyond the fixed 256-byte name window report
`attach_name_bound_gap` (`evidence.analyzer_limit`), not malformed evidence;
full classification pins the exact gap and invalid class. Review also found
five grammar fixtures masked by the newly added definition hash check. They
now rebuild their test-only profile hashes before testing probe prefix,
installed probe kind, missing operands, tabs, and empty operands. Each of
those five checks was individually disabled and its regression failed before
the original check was restored.

**The collector half refuses to invent a kernel attempt.** A row that requires
B7 and has no retained `kernel-attempt/` archive gets no descriptor and the key
stays `absent` with `provenance.kernel_source_identity_unavailable`, exactly as
A2's and B6's collector halves treat their external trust roots. A
**partially** retained identity chain raises, because an attempt that archived
its profile but no owned events never reached the attach it would identify, or
was half-copied. The `vendor_audit` file is offered when the tool retained one
and stated `null` otherwise; the collector does not read the profile to
decide. A missing vendor audit returns an unestablished gap; a retained audit
whose digest contradicts the profile remains malformed. The kernel
release is written once with `open("xb")`: a second descriptor build over the
same output is a defect, not a refresh. Nothing in the descriptor copies a
release string, tag, build ID or source mode.

`retain_kernel_attempt` now calls the producer-owned `kernel_snapshot` export.
One nonblocking publication lease covers terminal validation, fixed-chunk
copying, hashing the retained bytes, root/lock/file identity checks, membership
checks and final directory sync. The terminal grammar and classification are
shared with `attempt.read_terminal`, not duplicated in the collector. Missing,
pending or in-flight authority is refused, including the publisher's final
sync window after pending removal. Negative terminal outcomes remain valid
archives, not successful measurements. Partial destinations remain occupied
and are never retried or cleaned. Import occurs inside the declared A7 attempt's
guarded lifecycle, before affinity or workload launch; a failure reaches causal
abort and classification. These are advisory-lock and observable-identity
checks, not protection from a hostile metadata-forging writer. Windows fixtures
establish neither native containment nor Linux directory durability.

**Nothing here has executed on Linux, and no kernel has been profiled,
reviewed or anchored.** No `bench/kernel` attempt has run against a Task 4
host, so no `profile.json`, `runtime-notes` or `ownership.json` exists
anywhere but in fixtures built in the producer's own document shapes. B7
stays `unestablished` in practice under section 8 for every cell until a
reviewed commit anchors a kernel. The shared control
`bench/kernel/fixtures/b7-v617.json` is generated by real resolution,
normalization and capture code over synthetic OS inputs, then terminalized
as an explicitly unestablished capture-only fixture. No child is launched;
the normalization-digest record field is supplied in the same shape as
`run_selftest_attempt` writes. Python validates the reviewed definition lists,
normalization binding, terminal chain and every material digest, and regenerates
path-independent content. Zig consumes these exact archived bytes and all 14
format files through `verifyWith` with an explicitly pinned **test-only**
anchor, then full production classification refuses the same bytes with
`profile_unreviewed_gap`. This proves portable producer/consumer compatibility,
not the truth of the synthetic source audit or host qualification.

The harness half now exists: a FIN row that requires `a3.fin_eof` publishes a
collector descriptor over both producers' exports, carrying them exactly as the
attempt froze them, and both exports are registered as their own producer's
monotonic evidence carrying no key. Only the descriptor claims the key.
**Neither half has executed on Linux**: the descriptor path is covered by the
portable acquisition fixture with empty producer exports, and the replay is
covered by the producers' own serializers, not by a live FIN row. The A7 CLI now
uses borrowed, reopenable file sources, streaming SHA-256/length checks and
bounded A8 line parsing instead of eagerly materializing every raw artifact
under a 1 GiB cap. Its Linux large-file and identity fixtures have only
cross-compiled here. Fresh independent Standards/Spec reviews completed in the
continuation: Spec reported no bounded-reader findings; Standards found a boot-ID
probe returning a slice into expired stack storage. The probe now returns an
allocator-owned identity, with a reproduced failing public-source regression
and passing Debug/ReleaseFast checks. The ownership fix received an independent read-only recheck with no remaining
ownership defect. Raw-name validation is now shared with the store, and its
arena-owned input allocator is explicitly named `artifactInputsLeaky`. Whole-gate
review remains owed; the earlier interrupted review was not a clean result.

Replacement applicability is authorized by the continuation ruling: the armed
plan declares the logical component, role and applicability rules; concrete
identities are appended after launch, never by rewriting arming. Plan version 7
requires `replacement.component` to bind the original proxy component, proxy
role, assigned CPU and `external-unique-ownership-v1` policy; the ledger retains
that declaration before concrete registration. This declaration is not evidence
of applicability. Exact identity, lifetime and unique logical ownership must be
externally established for each contributing interval. Overlapping candidates
without unique ownership are ambiguous, and interruption remains explicitly
unknown. Neither health nor CPU evidence crosses incarnations, and continuous
row-coverage gates remain fail-closed across gaps. Replacement cannot renew the
immutable attempt envelope.

The acquisition candidate now joins each actual incarnation against its own
identity, run ID and final receipt. External procfs brackets and externally
observed ownership floors/exit upper bounds resolve applicability; missing old
brackets never establish relinquishment. The original armed rosters are retained
unchanged, and derived per-thread domains/unknown or ambiguous logical-component
intervals are persisted separately. Neither an empty health source nor missing
startup binding reduces the row obligation. Scheduler reconstruction checks
contradictions across the original transition pair before attributing a clipped
extent; independent review reproduced cross-incarnation running/sleeping
attribution without that check, and public regressions now reject both.
Unobserved replacement prefixes remain incomplete history, even when a final
witness exists; review found and corrected a bypass that called unread archives
complete. The scoped Spec recheck found both repairs resolved.

Canonical replacement launch now uses the owned ptrace/setup/all-worker-gate
protocol through bounded broker progression and chunked capture transfer. The
parent binds the durable startup export, verifies the actual executable/config,
retains the parked main/worker inventory and appends the observed ledger entry
before releasing the replacement gate. Actual release publication is separate.
These operations do not renew the attempt envelope. Creator source routing now
re-reads bounded startup prefixes through each final archive receipt and scopes
snapshot IDs by actual stream; a replacement cannot reuse the original creator's
authenticated host-reference binding. **Replacement-specific authenticated
reference acquisition now exists**: a replacement incarnation runs its own
attestation session inside its own gated startup window, into
`replacement-reference/`, and the B6 section above records what that chain
establishes and what it does not. It has never run on a host. Native
startup/terminal CPU edges remain unestablished.

This continuation is not overall offline-gate clearance. The review that was
owed here -- startup, creator routing and their integration, after the creator
agent hit a service usage limit and the witness-validator agent stopped on
service unavailability, neither of which is a passing review -- has since been
run as five independent whole-candidate reviews over the integrated candidate:
Standards and Spec across the Zig half and the Python half, a documented-claims
audit, and a second Spec pass over the files the first left uncleared. Their
substantive findings were repaired and the suites rerun. The repairs were:
an ADR-0027 naming violation (a negative error screen passed as `healthy`);
an A3 docstring and EVIDENCE.md wording that let a producer self-report read as
an observation of the wire; an untested fail-closed barrier (`admits_present`);
a timing-fragile archive-recovery test that failed under host load; a
`check_still_paused` name that promised a re-observation it never makes; and a
`binding_established` default under which a replacement candidate omitting its
binding provenance read as clean rather than unestablished, against §2.
The ledger is not typed A7 admission and does not narrow whole-row obligations.
One reviewer finding is recorded and deliberately not repaired: the five-field
task identity is validated independently in six modules, which is a drift risk
rather than a present admission defect, and consolidating it across modules
outside this candidate was judged worse risk than the drift at this point in the
cycle. These reviews are software/design findings only; none of them, and no
repair above, establishes Linux execution or host qualification.

These are implementation candidates and portable correctness observations, not
whole-gate clearance or a validation row. **Exact-HEAD Linux correctness remains
NOT EXECUTED.** No host was provisioned, no correctness job was dispatched, no
production default changed and no Issue 77 state change was made.

Latest continuation checks: Python discovery ran 776 tests with 59 explicit
skips; all executed tests passed, and the discovery was rerun repeatedly under
load to confirm the archive-recovery flake is gone. Portable manifest tests
passed 68/68 in both Debug and ReleaseFast. The new skip is the native observed-startup FD fixture. The benchmark module ran 59 passed/15 skipped in
both Debug and ReleaseFast. `test-evidence` passed in both modes, and Linux
`test-compile`, benchmark-test and validation-CLI cross-builds passed. These
results do not complete the outstanding independent whole-candidate review or
establish Linux execution. A pre-existing Windows ReleaseFast request-admission crash was
reproduced at the checkpoint revision: it called Linux `getcpu` on Windows.
The adapter now returns the documented unavailable value `-1` off Linux; the
original isolated reproduction and complete benchmark suite then passed.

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
not silently kept in the load schedule. Without an explicit first-cohort option,
the original one-lifetime socket schedule is unchanged. The armed-only
`--first-exchanges N` option precommits `ceil(N / slots)` full generations:
each nonfinal generation completes one verified first exchange, then reconnects;
the final generation supplies steady traffic. Payload backing is reused but
request sequence and generation remain distinct, with checked generational epoll
tags preventing an old event from touching a recycled socket. First-sample
storage covers the checked planned count. No failed slot is retried and no
rotation starts after the admission cutoff. The `rr-first-schedule` line retains
the target and rounded plan; it is not proof that the required samples arrived.
Connecting sockets still unresolved at cutoff count as setup-outstanding,
separately from first exchanges.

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

The A6 collector now provides a separate live, collector-owned publication
stream at `bench/collect`. It is append-only JSONL: each lifecycle or
externally supplied notification snapshot is written, flushed and fsynced
before the publisher advances. The injected `SnapshotProducer` interface is
intentional: this code does not inspect inaccessible io_uring internals or
claim to produce kernel notification truth. A platform adapter must supply
snapshots externally. The CLI accepts `--output`, `--pid`, and
`--snapshot-file`, where each input line is one producer snapshot.

The stream records `armed`, `target_alive`, zero or more snapshots,
`hard_stop` with the final snapshot, `target_exit`, and `capture_complete`.
The verifier rejects truncated lines, schema/version errors, sequence gaps,
clock regressions, lifecycle violations and contradictory pending/owed/released
counts. It returns `unestablished` unless the stream is armed and complete
through hard stop; an incomplete prefix remains useful as surviving
observation, but cannot establish A6. The Linux fixture kills a child after
fsynced publication and verifies that the prefix survives `SIGKILL`. This is
publication/durability evidence only, not proof of io_uring notification state.
The collector is not armed unless its explicit options and producer input are
provided.

## Validation Attempt Store (A7 foundation)

`bench/validation_manifest.zig` (portable) and `bench/validation_store.zig`
(Linux durability) are the Issue 77 Step 2B A7 foundation. They record and
classify one attempt at a time. They contain no runner/supervisor, medians,
ratios, effective-attempt selection or comparison verdicts. Every result has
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
`a3.fin_eof` has a typed verifier (version 2) that requires the validated
attempt context and the retained executable binding.

`a1.opcode_identity` and `a4.transition_refcount` have typed verifiers
(version 1, `bench/validation_trace.zig`), both requiring the validated attempt
context and the retained actor-to-observed-binary binding for the proxy, whose
observed image must also carry the row contender's compiled slot layout. Both
replay one artifact — the proxy's own retained `worker-<n>.jsonl` history, the
export `src/evidence.zig::Recorder.serialize` writes — a line at a time under a
fixed line bound, parsing each line into the producer's own `evidence.Record`
type. Neither inherits the other's admission. The trace header's `run_id` must
equal the proxy's observed `proxy_process_run_id`, so an export from another
process is `mismatched` rather than parsed as this attempt's.

A1 reads the submitted opcode from each `send_selected` record and compares it
against the row specification's declared `memlock.opcode`; a zero-copy
submission is exactly one that took a notification slot, and a record claiming
one without the other, or a slot index above the compiled layout, is
`malformed`. Two complete negatives stay `present` and carry separate counts,
both under `harness.required_config_wrong`: field `opcode-identity` when the
row measured a different opcode cell than it declares, and field
`config.zerocopy` when zero-copy was submitted on a row whose effective
configuration disabled it. Both are `invalid` for the reason §4's B4 amendment
gives: a precommitted value that was not in effect makes the row invalid. A
trace with no send selection, and a zero-copy row whose trace holds no
zero-copy submission, each return `unverifiable` with their own stated gap —
the second case never armed the declared opcode cell and does not borrow the
first's wording.

A4 re-derives the per-connection reference tally from the producer's own
post-mutation counts, refuses a free at a nonzero count, refuses any event for
a generation already freed, and refuses a release or free that states no count.
A trace holding no reference transition at all returns `unverifiable` with its
own gap rather than passing vacuously. A4 does **not** judge teardown: a
connection generation the trace never carries to `connection_free` is admitted
evidence, not a gate violation. §8's teardown gate is stated against peer death
and a five-second window, neither of which this artifact contains, and ADR-0006
records that a connection with parked zero-copy chains legitimately waits for
the kernel to release its pages; calling the end-of-history live set a
violation would convert an expected condition into a non-supersedable product
failure. Teardown is judged from the collector's own teardown evidence (§4, A6).

Both verifiers check §3's rule that a cancellation completion names its exact
target: a `cancel_completed` record carrying no `target_user_data` or no
cause sequence is counted by the replay itself, and that count is reconciled
against the producer's own `uncorrelated_cancels` tally — equal when nothing
was dropped, a lower bound otherwise. A retained summary claiming fewer than
the retained history shows is `malformed`; a genuine uncorrelated cancel stays
`present` and carries `evidence.malformed` with field `uncorrelated-cancels`.

Neither verifier observes the kernel: both replay the proxy's own record of
what it submitted and what it believed its own reference count to be, so a
uniformly wrong producer is not caught, only a self-contradicting one. Neither
establishes §3's rule that a notification owed by a completed zero-copy
submission is observed and released before its slot or buffer is reused — the
replay reads the reference tally and the opcode and never pairs a notification
with the slot or buffer it owed — and neither establishes §3's separate
obligation to prove that slots above index 3 were used in an eight-slot row.
Page charging and buffer-ownership headroom (§2, §3, A2) are separate
obligations with their own evidence.

The structural stream rules in `bench/validation_trace.zig` (header placement,
per-worker sequence continuity, MONOTONIC non-regression, snapshot placement
and pairing, terminal summary reconciliation) restate the rules
`bench/evidence.zig`'s offline analyzer applies to the same export. That
analyzer reads the whole file into memory and is an operator diagnostic; a
verifier may not materialize an artifact, so the rules are reimplemented under
a bound rather than shared. This is a retained drift risk, recorded here
alongside the five-field task-identity duplication; consolidate only if review
identifies a concrete correctness defect. **A third instance of the same class**
was added with A6: `bench/validation_live.zig`'s `apply` restates part of the
notification-obligation grammar that `bench/collect/bounded_replay.py`'s
`LifecycleReplay` applies to the same records on the collector side, and
restates less of it -- that owner also tracks buffer ownership, cancel
incarnations and pool generations, and its terminal set is stricter. The
collector's replay is a consumer's state, computed before the archive was
frozen and not published in it, so a verifier that read its conclusions would
be reading a self-reported aggregate rather than verifying one. Same standing
rule: consolidate only on a concrete correctness defect. **A fourth instance**
was added with A5: `bench/validation_a5.zig`'s two coverage passes restate the
`cover` helper in `bench/collect/intervals.py::join_request`, and its
`checkPlan` restates part of `joins.validate_plan`'s roster gate and part of
`emit_joins`'s per-row health gate. Those are again the collector's own
consumers, computed before the journals were frozen and not published in them.
**It restates less of each, and the differences are these.** Against `cover`:
the Zig side tiles only the declared row, never a per-request window, and so
has no counterpart to `_intersections`, to the incarnation `coverage` domains
or to the applicable-extent clipping that `cover` applies for a replaced
proxy; it counts uncovered spans instead of emitting scoped `gap` rows; and it
derives nothing equivalent to `CpuObservation`/`HealthInterval`, because it
judges coverage rather than feeding a request verdict. Against
`validate_plan`: the Zig side does not check the kind-to-producer table
(`HEALTH_PRODUCERS`), the cadenced-kind split, the exact canonical identity
key set, or the health `source` string, all of which are arming-time gates
with no bearing on whether the frozen records tile the row; it does check the
duplicate, ownership, deadline-ceiling and cadence-tightness rules, because
each of those is load-bearing for a coverage or punctuality judgment made
here. Against `emit_joins`'s per-row gate: the Zig side applies the same
declared-component, owned-thread, assigned-identity and in-window rules to a
health statement, and does not apply the request-roster-narrowing rules, which
are about request input this verifier never reads. Same standing rule:
consolidate only on a concrete correctness defect. **A fifth instance** was
added with A2: `bench/validation_a2.zig` restates `attempt.read_terminal` and
`attempt.classify` (`bench/kernel/attempt.py:768` and `:740`), and part of
`ledger.reconcile_child`'s correlation classes. Those are the producer's own
consumers, run before the archive was frozen and not published in it.
**It restates less of each, and the differences are these.** Against
`read_terminal`: the Zig side resolves the material and the ledger digests
through the frozen inventory rather than reopening the archive directory and
rehashing, so it has no counterpart to the publication lock, the
`terminal.pending` poison or the whole-directory artifact rehash -- those are
live-archive states, and an attempt whose terminal was never published has no
terminal artifact to collect. It does check the material binding, the ledger
binding, the artifact-map key and digest grammar, the classification
agreement, the completion rule and the two published constants, because each
of those is a statement the collected documents can contradict. Against
`classify`: the restatement is complete, including the closed cause-kind set
and the invalid-over-unestablished-over-gate precedence. Against
`reconcile_child`: the Zig side reads only the published result's correlation
classes -- the expected nonce, the reconciliation status and named binding
class, the kernel context identity, the child incarnation and lifetime rules,
and the synchronous/asynchronous release split -- and does **not** restate the
per-event joins, the raw-sample accounting, the operation provenance stripping
or `reconcile_operations`'s recipe algebra. **`ledger.reconcile`'s event
grammar is not restated at all**, and that is a deliberate scope decision
rather than an omission: re-deriving `charged_pages`, `released_pages` and
`refusal_count` from the retained events is the only way those totals could
ever be admitted, and §3 makes the whole class conditional on a
version-matched account/release probe that `bench/kernel` states it does not
have. Adding a sixth copy of this drift class to compute totals that cannot be
admitted would be cost without verdict value. **It is the first work owed on
this key when a live-qualified probe exists**, and until then no aggregate the
producer derived is read at all -- not even to report it. **A sixth instance**
was added with B6: `bench/validation_b6.zig` restates
`creator_observer.matched_observation`'s transcript grammar,
`host_reference._payload`'s and `reference_matches`'s structural and context
rules, and `reference_session.authenticate_response`'s namespace equality.
Those are the producer's own consumers, run before the inventory was frozen
and not published in it. **It restates less of each, and the differences are
these.** Against `matched_observation`: the Zig side checks the capture's
completion flags, the dense non-decreasing transcript, the terminal
`detach-complete`, the per-attempt four-row bracket with its kinds, owners and
ordering, the single intervening syscall-exit stop, the namespace read's exact
key set and its bracketing inside the stop, the read-to-attempt identity
equality, the owned-process rule and the per-thread attempt numbering; it does
**not** re-derive the attempt's syscall result against a caller-supplied
native `perf` pair, because that join is `creator.py`'s against a separate
capture and §6's leg 1 is the snapshot and its TID rather than the ring the
setup returned. Against `_payload` and `validate_binding`: the restatement is
complete for every field the chain rests on -- the bounded narratives, the
challenge format, the five-field identities, the collector/subject boot and
procfs agreement, the bounded validity window and the observation inside it --
and `reference_matches`'s time rule is restated against the independently
retained collection context. Against `authenticate_response`: the Zig side
restates the `native_device` decomposition and the inode equality between the
signed reference and the handle the collector held, and does **not** restate
the response's own read bound or the adapter invocation, which are collection
steps with no frozen counterpart. **`host_reference.verify`'s signature check
is not restated at all**, and that is the key's whole verdict rather than an
omission: the operator-provisioned key is deliberately never retained, so the
analyzer cannot perform that check for any artifact and refuses instead. Same
standing rule: consolidate only on a concrete correctness defect. One analyzer rule is deliberately not
restated: the analyzer also drives `evidence.OccupancyTracker` over every
record and requires no invalid ownership event and an empty final buffer set.
That census is §2's arena headroom obligation, it allocates, and it is neither
A1's nor A4's subject, so neither verifier establishes it. The verifier's bounded connection table covers indices below 4096; a
trace using a higher index is `unverifiable` with a stated gap and is never
truncated to the covered prefix.

`bench/collect/runner.py::artifact_metadata` claims `a1.opcode_identity` and
`a4.transition_refcount` on the proxy's top-level `worker-<n>.jsonl` only. The
`.live` and `.stream` siblings are different wires with no typed verifier and
stay keyless provenance. A row whose proxy ran more than one worker offers two
traces for one requirement and is `evidence.ambiguous_artifacts`, never
first-match.

A2, B6 and B7
cannot become `present` in production -- all three verifiers are registered
with `admits_present = false`; B7 also has no reviewed kernel anchor.
**A seventh instance**
of the restated-producer-grammar class was added with B7:
`bench/validation_b7.zig` restates `collect.note_build_id`'s ELF note walk, the
structural half of `resolve.profile_inputs` / `check_review` /
`reviewed_roles`, `collect.capture`'s owned-event naming and
installed-definition construction, and `attempt.finalize`'s digest map; its
differences are enumerated in the B7 section above.
Offering a key for which no verifier is registered at
all is the invalid analyzer code `evidence.no_typed_verifier`, and that is now
the only thing it means; environment-side unavailability retains its specific
unestablished code. Mock verifiers are test-only.

**A registered verifier's refusal reports its own class, and the gap carries
it.** `VerifyOutcome.admission_gap` is an `AdmissionGap` -- a text and a
`GapClass` -- because only the verifier that refused knows whether its gap
accuses the evidence, this analyzer, or the row specification it was handed.
The class has no default, so a new gap cannot be written without choosing one,
and `refusalCode` switches over `GapClass` with no `else`, so a new class
without a decided code is a compile error. A comptime check requires each
class to report a code of the status class it asserts. Four classes:
`unestablished` reports `evidence.admission_refused` (§8 unestablished);
`analyzer_limit` reports `evidence.analyzer_limit`; `retained_incomplete`
reports `evidence.retained_incomplete`; `row_spec_incoherent` reports the
existing `harness.required_config_wrong`, because that code already reports
the same defect from the other direction -- a row that *ran* without the
opcode configuration it declared -- and one condition keeps one code. The
last three are invalid, so only `unestablished` can move a row's
classification at all, and it moves it between two non-pass classes that §8
treats identically for promotion, medians and same-run supersession.
**Nothing is admitted that was not admitted before, and a refusal that states
no gap falls back to the invalid analyzer-defect code rather than to the
softest one available.**

Two tests hold that together, and both were mutation-checked. All 48 gaps (46
declared across the seven verifier modules, plus the two this module owns and every
verifier shares) are enumerated with the source that settles each class, and
that table is **checked reflectively against the verifiers' own declarations**,
so a gap added without a class fails rather than passing silently -- a
hand-maintained table nothing compares against the source would not. Separately,
each of the four classes is driven through `assessWith` by a mock verifier and
its **exact** reason code asserted, because the comptime check only proves a
class reports *a* code of the right status class: two invalid classes could be
swapped and stay comptime-legal. `retained_incomplete` and
`row_spec_incoherent` have no production fixture that reaches `assessWith` at
all, so that test is their only exercise.

**Recorded defect, systemic and pre-existing -- now repaired.** `assessWith`
used to map every `.unverifiable` outcome to `evidence.no_typed_verifier`,
whose registry text reads "artifact offered for a key without a typed
verifier" -- untrue whenever the key *does* have a registered typed verifier
that is refusing to admit, which was A3's `flow_bound_gap`, A1/A4's `table_gap`
and every `binary_binding_gap`. The gap string carried in `detail.actual` was
true; the code around it named something the verifier did not measure.
Independent Spec review of the A3 per-flow join raised it; A6, A5, A2 and B6
each added more gap strings that landed there, and three of those cases were
not merely imprecise but contradicted the contract outright: ADR-0027 states
that missing component-health evidence is `unestablished`, §3 that charged
pages which cannot be armed are missing, and §6 that a break in the attestation
chain makes the dependent cells `unestablished` -- and the mapping classed all
three `invalid`. The repair changes the mapping for every verifier at once,
which is why it was deliberately kept out of every single key's tranche and
recorded here instead.

What landed is the gap-class mechanism described above. Three things about it
are worth not re-deriving:

- **It is a reporting repair, not an admission repair.** §8 makes `invalid` and
  `unestablished` interchangeable everywhere a decision is taken -- neither is
  a pass, may enter a median or supports promotion, and `checkDeclaration`
  admits both for same-run supersession and refuses `failed`/`pass` for both.
  The repair moves refusals between two non-pass classes. It was reviewed
  specifically for a path where `unestablished` is treated more favourably than
  `invalid`, in the Zig analyzer and the Python store, and none was found.
- **`REASON_REGISTRY_VERSION` is 2**, in `validation_manifest.zig` and
  `bench/collect/attempt_store.py` together. The bump is not only for the three
  added codes: it narrows the truth condition of an existing one, so a version
  1 result's `evidence.no_typed_verifier` does not distinguish the two
  conditions and a version 2 result's does. **Results already published under
  version 1 are not retroactively corrected**; the version is how a reader
  tells which meaning applies.
- **The three new codes are deliberately not in `attempt_store.ABORT_CODES`.**
  All three are verdicts the offline analyzer reaches by running a verifier
  over the frozen raw set, after the harness has finished. A harness aborting a
  live attempt cannot have observed one.

Two cross-language assertions -- `validation_cli.zig`'s store round trip and
`test_attempt_store.py`'s `RealStoreCliTests` -- both offer a hand-written
artifact for `a4.transition_refcount`, a key that **is** registered, so both
were asserting the code the repair removes. Both run only on Linux and neither
was executed when the repair was made: the CLI's store is Linux-only at
runtime and crashes natively. **They still assert an exact code, because the
refusal is decided by portable analyzer logic and was pinned natively rather
than guessed.** `validation_trace_test.zig` drives the identical file through
`classifyAttempt` over a complete arming record and shows it is `malformed` --
the verifier reaches the bytes and they are not a worker trace. That branch
cannot produce the `"state":"unverifiable"` those two round trips observe, so
their refusal is the one remaining case where a registered verifier never
reaches the bytes at all: the missing validated attempt context, an
`analyzer_limit` that keeps the row `invalid`. `validation_manifest.zig`'s
completeness test pins that path directly, and in the same fixture shows the
discrimination the repair buys -- `evidence.analyzer_limit` for A1/A3 against
`evidence.no_typed_verifier` for a key with no verifier registered at all.
When that test was written B7 was that key; since the B7 tranche registered
one, the genuine no-verifier path is reached in the same test through an
empty test registry, and B7 from the completeness pass reports the shared
context gap exactly as A3 does.

The deduction is recorded because it is a deduction. If a Linux run ever
contradicts it, those two tests fail loudly, which is the point of asserting
the code rather than accepting whichever one arrives.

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

Raw-freeze correction (local candidate; Linux execution pending). Raw output
uses `withRawWriter`: its callback receives a borrowed opaque `RawWriter`,
not a raw FD. One internal owner retains the writable FD and exclusive lease;
callback return/error closes writable access before the lease, and explicit
close is idempotent across callback-local aliases. The handle must not escape
the callback, be used concurrently, or cross fork. Forgotten close blocks
collection until callback exit or process death; there is no public operation
that releases just the lease. This is ordinary Zig borrowed-lifetime safety,
not protection from unsafe pointer casts or arbitrary same-UID tampering.

`withNewRawWriter` is the exclusive-create (`O_EXCL`) variant of
`withRawWriter` with identical lease, terminal-state and file-type checks;
`raw-import` uses it so a name already present is refused under the lease
rather than appended. A copy that fails midway leaves the name occupied, so the
runner aborts the attempt causally instead of retrying into it.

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

The local regression additions include a portable opaque-API check and
Linux-only syscall fixtures: independent attempts, two-process writers, both
writer/freezer race orders with pipe rendezvous after kernel lock refusal,
writer/collector SIGKILL, callback alias/error cleanup, post-publication lock
retention, lock/raw type/link integrity, actual milestone rename failure, and
collection fault injection.
They cross-compile but have **not executed on this Windows host** (no installed
WSL distribution, Docker, or qemu-x86_64). Local cross-compilation is not Linux
runtime evidence; exact-HEAD correctness runs and review verdicts belong in the
draft PR record. The collection fault matrix deterministically covers the pending
marker, raw read/hash, raw-file fsync, raw-directory fsync, milestone write,
milestone fsync, and attempt-directory fsync windows; every injected failure
is checked for absence of a collected success, and readers reject the
indeterminate post-rename windows. No live charged-page or Task 4 evidence is
established.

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
ambiguity, multi-key artifacts, reserved-key non-presence, causal aborts and
supersession, full build-fingerprint drift, per-actor executable bindings
(absent, wrong hash, foreign process path, unknown or duplicated binary role,
wrong kind, a collector claiming a cohort image, and a resolving binding that
names the wrong image for the role), the complete A3 pair (clean admission,
corrupt stream, short pause, missing EOF, a backend that never half-closed, a
declared stream never accepted, a producer-level abort with clean streams,
a stall away from the declared initial read, thirteen producer
self-contradictions and two exports that were never the same exchange),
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

## External task-stat observation prerequisite (partial Lane 4)

`bench/external_observation.zig` reads an explicit PID/TID roster from the
collector's `/proc` view using Linux syscalls. Two reads check task start-time
identity consistency, MONOTONIC timestamps bracket the reads, and field 39 is
retained as the **last-executed processor**, not continuous running-CPU evidence.
Malformed or unavailable reads retain an error and null identity/processor;
zero is not substituted for an unknown observation. The caller owns the
returned snapshot array. There is no CLI or persisted collector artifact yet.

The portable parser fixture covers complex comm fields, field offsets and TID
mismatch. The Linux self-task fixture performs real reads and tests an unavailable
TID. It skips explicitly off Linux and must execute without skips on Linux.
`test-compile` additionally compiles the target-specific module; host-only
compilation does not establish that its Linux path compiles.

This is not A5/B6/A6 completion. It reads no namespace handles, capabilities,
effective affinity, boot identity or actual ring-creator provenance. It does not
observe scheduler intervals, component health, or live notification history.
An independently authenticated host reference producer/verifier now exists in
`bench/collect/host_reference.py`; surviving proxy publication is the
`worker-<n>.live` journal (`src/evidence_live.zig`), consumed by the runner.
This implementation is exercised only with injected reference fixtures, so full
integration remains blocked on trusted host provisioning and source-matched
Linux validation.
Earlier Lane 4 commit wording mentioning namespace errors was inaccurate: only
task-stat read/parse failures are observed here.

## External perf capture foundation (PR85 increment; incomplete A5/B6/A6)

`bench/collect/capture.py` is a Python 3 standard-library executable external
collector. It owns a bounded `perf record --all-cpus --clockid mono` child, not
a proxy launcher or supervisor. An explicit existing PID roster is required
for `capture`; the collector adds itself. It never signals an actor, stops
recording because an actor died, or clears pending state on death. Only the
separately named correctness `selftest_actor.py` child is launched by `selftest`.
No proxy source, userspace publisher, A7 verifier, or workflow is changed.
The separate `host_reference.py` module creates a signed reference artifact
from explicitly supplied host data; it does not discover or infer host
membership.

The fresh mode-0700 collector directory archives commands, perf version,
`perf.data`, complete record/script/raw-dump stdout and stderr, runtime event
format text and IDs, and before/after all-online/possible CPU lists, boot ID,
collector status, kernel command line and interrupt observations. Required
tracepoints are scheduler switch/wakeup/wakeup-new/fork/exec/exit and raw
syscall entry/exit filtered to native `io_uring_setup` (425 on x86_64/aarch64;
other ABIs are refused). io_uring submit/completion events are selected only
when runtime format fields include context/request/user_data and opcode or
result/flags respectively; unsupported optional formats remain explicit.
System-wide capture is **not restricted to assigned CPUs or initial TIDs**:
raw fork/exit/exec records, TID reuse, and newborn/short-lived thread events
remain in the archive. The conservative offline join described below resolves
only procfs-bracketed lifetimes; uncovered intervals remain gaps.
Compat-ABI targets are not established by the native syscall filter.

The correctness fixture preserves libc `return` and `errno` per thread;
raw trace returns remain in the retained events. Self-test comparisons normalize
libc `-1` with a positive errno and kernel returns in `[-4095, -1]` into
`failure + errno`, otherwise `success + return`. Stale errno on success is
not a failure. Missing/malformed failure errno or mismatched observations reject
the comparison; no default EFAULT is fabricated. `selftest.json` retains both
raw observations and the semantic comparison. This repairs the earlier
libc/raw-kernel return-domain mismatch, not creator attestation or A7 admission.

Every roughly 50 ms, all current threads of each roster PID are enumerated.
Task stat, status (UID/GID/capabilities/affinity), limits and effective affinity
observations are bracketed by MONOTONIC/realtime/BOOTTIME clocks. Start ticks
are checked before/after; user/PID/mount/network/cgroup namespace handles are
opened and retained until collection ends, with fstat device/inode recorded.
Identity races and inaccessible/dead tasks retain errors, never zero values.
These are **sampled** observations: a short-lived creator may disappear before
its namespace can be opened, and credential/namespace changes between polls
remain unknown. No `/proc/1` membership inference, hash-as-authentication,
capability-bypass Boolean, or security-hook result is supplied. The signed
reference artifact is accepted only through its injected trusted verifier and
is joined to the externally observed creator thread. B6 remains unestablished
without trusted host key provisioning, complete creator correlation, and actual
source-matched Linux validation.

Each proc/boundary journal record is flushed and fsynced while actors run;
records already persisted survive actor death. The collector continues through
the declared duration and owns final perf draining/fsync. SIGINT and error
cleanup stop only perf; a drain timeout forces perf termination and makes
capture incomplete. Perf buffering is not synchronous per-event persistence:
collector/host death or disk failure can still lose an unflushed suffix, and
missing terminal files must not be accepted. Existing output directories are
refused. Raw output can be large on busy hosts; duration is limited to
0.5–120 seconds (selftest adds one second for fixture exit capture), not a
disk-size or kernel-I/O latency guarantee.

Both `perf script --ns` and `perf script -D` must decode successfully. Unknown
nonempty event lines, empty captures, loss records (`PERF_RECORD_LOST` and
`LOST_SAMPLES`), loss/corruption warnings, nonzero exits, and forced kills
prevent positive transport evidence. Full diagnostic files are retained.
`events.jsonl` preserves exact integer monotonic nanoseconds, CPU, PID/TID,
event name and raw event fields; `setup-attempts.jsonl` is the unpaired raw
setup entry/exit subset, including failed/retried attempts. It is **not** an
identity-resolved creator attestation. No parsed line is a slot release.
`loss_free_observed` describes the decoded transport checks only, not complete
row coverage or a proof that unavailable records existed in the first place.

Preflight keeps environment/tool/permission/tracepoint errors separate from
missing audited kernel source/account-release probe, exact-binary userspace
live-state descriptor, and independently authenticated host namespace reference.
With available tooling it performs a 0.5-second real owned perf permission
probe and archives it. `preflight` (also spelled `--preflight`) still exits 2
because complete prerequisites are missing. `capture` exit 0 means transport
checks completed only; `validation_ready` is always false. There is no usable
exact-binary descriptor in this increment and no unused publisher is added.
**Initial actor scheduling state remains missing, so whole-interval A5
coverage remains incomplete even after a clean capture; component progress is
now produced by the `--health-journal` actor producer and decoded by the
runner, not by this CLI path.**
Scheduling plus liveness is not component health. io_uring kernel completion
history is kernel-only: it is neither version-matched charged-page accounting,
userspace slot/pin release, nor full A6 hard-stop pending-notification history.
Full A6 remains prerequisite-blocked, never inferred from process exit.

Portable correctness (no privileges and no live perf):

```sh
python3 -B -m unittest discover -s bench/collect -p 'test_*.py' -v
zig build test-collect
```

`zig build test` also runs this portable suite (host `python` on Windows,
`python3` elsewhere). On Windows/Python 3.12.10/Zig 0.16.0, the injected suite
and `zig build test-collect` each executed 35 tests, zero skips (dated: the
suite has since grown; the current count is in the integration section). These fixtures
exercise parser failures, loss, timeout/interrupt/spawn cleanup, retained
namespace handles, PID reuse, actor death, exclusive output, and positive and
negative synthetic selftest inputs. Passing them does **not** prove live
Linux capture, permissions, event-format compatibility, or a validation row.

Separately authorized privileged **correctness-only** live commands on Linux
(use a fresh output path for every attempt; do not overwrite failures):

```sh
sudo python3 bench/collect/capture.py --preflight --output /absolute/new-preflight
sudo python3 bench/collect/capture.py selftest --duration 3 --output /absolute/new-selftest
# Existing actors only; this command does not launch or supervise targets:
sudo python3 bench/collect/capture.py capture --duration 10 --actor 123 --actor 456 --output /absolute/new-capture
```

The real selftest creates only the narrowly named fixture, exercises exec,
newborn thread creation, wakeups, scheduling on two effective-affinity CPUs,
and deliberately invalid raw `io_uring_setup` entry/exit in each fixture thread.
A positive result requires actual captured fixture events, both CPUs for each
thread, fork/exec/wakeup/exit, exactly one setup entry/exit per thread, and no
observed transport loss or parse failure. A delay after spawning perf is **not**
an arming handshake; missing events reject the test. It requires two usable
CPUs. Missing perf rights or tracepoints is a nonzero failure, never a skip/pass.
No positive live selftest has been run locally (Windows host); one has now
been run on a hosted Linux runner — see the findings below. A positive
selftest establishes this narrow capture fixture only, not A5 health,
B6 authentication, kernel notification accounting, full A6, Task 4, or any
product/default decision. Production acceptance additionally needs a reviewed
arming/coverage protocol, complete scheduling-state coverage, continuous
health/progress, source-matched probes, exact-binary live-state semantics,
authenticated creator attestation and A7 integration. The partial joins below
do not complete these prerequisites.

#### What `perf script` prints is not what the tracepoint declares

The first real capture on Linux (GitHub Actions `ubuntu-24.04`,
6.17.0-1022-azure, perf 6.17 — runs `34860018882` and `34861002137`) showed
that the decode read almost nothing, for reasons no injected fixture could
reach, because every fixture supplied text already written in the declared
names. Four separate findings, all corrected here:

1. **Renamed renderings.** libtraceevent ships `plugin_sched_switch.so`, which
   perf loads by default and which replaces the payload of `sched_switch`
   (`prev:1 [120] R ==> next:2 [120]`) and `sched_wakeup`/`sched_wakeup_new`
   (`woken:2 [120] CPU:001`); separately, `sched_process_fork`'s own print
   format names the parent `pid=`, not the declared `parent_pid=`. The kernel
   format files still declare `prev_pid`, `next_pid`, `target_cpu` and
   `parent_pid`, so `environment()`'s format check passed while every
   `name=value` read returned nothing: `cpu_intervals` produced a
   `malformed-switch` gap for **every** switch and no CPU interval at all, and
   the live selftest reported no migration, no wakeup and no newborn fork.
   `capture.canonical_fields` now derives the declared names from these
   renderings and `capture.trace_fields` / `intervals.field` read the derived
   text; the verbatim rendering is always retained beside it, and a rendering
   matching none of the known forms yields no payload at all, so the record
   stays unreadable rather than guessed at. `--raw-trace` was measured as an
   alternative and produced no output at all on this perf, so it is not used.
   The derived text carries **no free-form field**, and the rendering is
   recognised **structurally**. A comm or filename is bytes the observed
   process chooses and readers take the first `name=` match, so a task named
   `next_pid=9` would otherwise be read as a switch's target — an actively
   wrong attribution, not a fail-closed one. Carrying no comm is not enough on
   its own: deciding whether a record already carries the declared names by
   looking for `prev_pid=` in its text let the same comm suppress the
   derivation and then be read from the verbatim rendering instead, so nothing
   is decided by substring. Nor is it enough to leave a rendering that already
   carries the declared names to be read as it stands: `prev_comm=` precedes
   `prev_pid=`, so without the plugin loaded — the ordinary case on most hosts
   — `prev_comm=prev_pid=7 x prev_pid=100 …` read as pid 7 where the truth is
   100. **Both renderings of each event are therefore derived**, and for the
   six events a join reads the payload is the derived text **or nothing**:
   `trace_fields` and `intervals.payload` never fall back to the rendering for
   them, so a rendering this collector cannot derive is not parsed out of bytes
   the observed process chose. Yielding nothing is fail-closed only where a
   missing field costs something, and only the switch chain's per-CPU report
   qualifies. Five consumers read a missing field as "nothing happened": the
   lifetime barrier scan, the newborn scan, the off-CPU transition map that
   drives migration, the fork-descendant propagation that raises
   `unplanned-actor-thread`, and the wakeup scan. So `cpu_intervals`
   reports **every** underivable record of these events as
   `underivable-rendering`, and that reason gates the row. That report is
   deliberately gated on **neither the window nor a CPU**, because none of
   those five is: the barrier scan spans the whole procfs bracket, which
   extends past both ends of the window; the newborn scan and the
   fork-descendant propagation have no lower bound; the wakeup scan follows
   switch pairs that straddle the start;
   and the transition map is built from switches on every CPU, so it drives
   migration and `row-cpu-violation` from records the per-CPU
   `malformed-switch` cannot speak for — that gap carries a CPU, so
   `relevant_gap` drops it whenever the CPU is outside the row's assignment,
   which is exactly where a suppressed migration would hide. Version-specific
   fields are optional for
   the same reason: `group_dead=` exists only in recent exit formats and
   `success=` only in older wakeup ones — in both the declared and the plugin
   rendering — and requiring either would have made the record underivable,
   and so the barrier silently absent, on every other kernel. A priority is
   printed with `%d` and a SCHED_DEADLINE task's is -1, so every priority is
   read as signed; a pid never is. The declared `target_cpu` is likewise read
   as signed because its format string is `%d` — nothing here reads the value,
   so refusing a record over an unverified sign would be a false `invalid` for
   no gain; the plugin's own `CPU:%03llu` stays unsigned.
   Only the declared
   numeric fields and the scheduler state come through, the state comes last, a
   state containing `=` is refused, and each pattern is anchored at both ends
   with a greedy free-form group so that once the text it must cover is fixed
   the numbers captured are that text's own trailing ones. Where a pattern has
   two free-form groups that is sound only because a comm is bounded by
   `TASK_COMM_LEN`: the shortest injection that could shift the fork split is
   18 bytes and does not fit. A filename is not bounded, which is why the exec
   pattern keeps its only free-form group first.

   `sched_switch` is the one rendering whose extent is **not** fixed, because a
   comm may contain the separator. Choosing the first or the last `" ==> "`
   both let a comm shaped like a whole task half forge the other half: with a
   next comm of `a:1 [2] R ==> b` (15 bytes, within `TASK_COMM_LEN`), the
   rendering `victim:100 [120] R ==> a:1 [2] R ==> b:4242 [120]` read as
   `prev_pid=1` where the truth is 100, in a state the forging task chose.
   Every occurrence is therefore tried and **exactly one reading must
   survive**; a rendering that admits two is genuinely ambiguous and is
   refused, so it is reported — `underivable-rendering` on any CPU, and
   `malformed-switch` as well on a CPU the row covers — instead of being
   believed either way. A comm that merely contains the separator without that
   shape still reads correctly, because only one of its splits parses.

   One vector is **not** closed and is not introduced here: `perf script`
   output is line-oriented, and a filename is neither length-bounded nor
   newline-free, so an `execve` of a path containing a newline and a
   well-formed record prefix injects a second line that parses cleanly. The
   decode reads lines; nothing cross-checks the line count against
   `perf script -D`'s sample count. It needs control of a path on the
   measurement host, which §2 already requires to carry no competing workload,
   and closing it properly needs a measured record-count reconciliation rather
   than an invented one.
2. **Unresolved identities.** perf prints `:-1  <pid>/-1` for a sample whose
   thread it could not resolve. `EVENT` rejected the negative TID, so each
   such record became a parse error — which both forced
   `decode_complete: false` and silently removed a real switch from its CPU's
   chain. `parse_event` now records an unresolved PID/TID as `null` with
   `unresolved_identity`, keeps the intact CPU/timestamp/payload, and
   `decode.json` counts them in `unresolved_identity_records`, which the
   runner carries into the attempt's own state. Retaining such a record is not
   the same as attributing it: `creator.py` refuses to pair or attribute a
   setup record with no TID and reports `unresolved-setup-record-identity`
   over the declared window, because what is unknown is which thread created a
   ring during the row rather than what happened at one instant, and that
   reason gates the row like any other lost attribution;
   and `cpu_intervals` reports `unresolved-record-identity` for a record
   inside a planned actor's process whose thread cannot be named — the one
   place the missing identity actually costs coverage, because whether that
   thread was declared is exactly what cannot be decided. That reason is in
   `cpu_gap_reasons`, so a request overlapping such a record is `invalid`,
   as it was when the record was a parse error, and so is one whose process
   could not be resolved either — a record that cannot be placed inside or
   outside a planned actor must not read as belonging to nothing.

   Exactly one case is **deliberately narrowed**, and this is the record of it: a
   record whose thread is unresolved but whose process resolved to no planned
   actor no longer invalidates the row. Its payload is what the joins read and
   its emitter identity is not an input to any attribution, so nothing about
   the row's actors is unknown because of it; the old `invalid` was a side
   effect of the decoder choking, not a considered rule. The residual risk is
   that the process id comes from a record perf only partially resolved, so a
   wrong one could hide a record that was in fact inside a planned actor. The
   count is therefore surfaced in `decode.json` and carried into the attempt
   state rather than discarded. On the two live captures here it was 2 and 3
   records, all from unrelated host processes.
3. **Self-inflicted stderr diagnostics.** `perf record` acknowledges this
   collector's own `--control` arming with `Events enabled` / `Events
   disabled`, and `perf script` reports once per event class that `trace` does
   not apply to it. Both were counted as unknown loss diagnostics, so
   `loss_free_observed` was unreachable on any real capture. The allowlist is
   now per stream, anchored, and no wider than each stream's evidence: the
   control acknowledgement only on `record.stderr`, the field notice only on
   `script.stderr`, and nothing at all on `dump.stderr`, which is produced by
   a `-D` run with no `-F` and so cannot legitimately carry that notice.
   Unknown text on any stream is still a blocker, and nothing that could
   describe lost or corrupt data is allowlisted.
4. **An exit status perf does not produce.** `record()` required
   `perf_exit.returncode == 0`, but `perf record` restores the default handler
   and re-raises the terminating signal once it has finished writing, so the
   collector's own SIGINT stop is reaped as "killed by SIGINT". A capture that
   wrote every sample (`18159 samples`, `[ perf record: Captured and wrote
   ... ]`, decode loss-free) was therefore reported `complete: false`, which no
   host could ever satisfy. `perf_finished` now accepts exactly that status,
   and only alongside two further facts: that the signal is the one
   `stop_owned` recorded delivering, and perf's own completion line — more
   evidence than an exit code alone, not less. A forced kill, an escalation to
   SIGKILL, an unreaped child, any other signal or a nonzero exit remains
   incomplete. What it cannot do is **attribute the status to the signal**.
   `sent_signal` records that the collector called `send_signal`, not that
   perf died of it: a SIGINT delivered by something else at the same moment is
   indistinguishable, and `send_signal` on a child that has exited but not yet
   been reaped signals the zombie and succeeds, so a perf already killed from
   outside in that window is recorded the same way. `interrupted` covers
   neither — it reports only that the collector's own wait was interrupted.
   What an accepted status does establish is that the collector asked perf to
   stop, did not force it, and that perf itself reported writing its output.

The regression fixtures for all four are the real captured records and
statuses, cited by run id in the tests. Replaying the first capture's
`script.stdout` through the corrected decode resolves every criterion the live
selftest checks, and the second live run confirmed it on the host: the same
fixture now decodes with 0 parse errors, `decode_complete` and
`loss_free_observed` true, no loss diagnostics, and the three unresolved
records retained and counted (run `34863065008`). Finding 4 was what that run
then left.

**The live perf selftest has now passed on that host** (run `34863867922`:
`correctness_selftest_passed: true`, no reasons), which is the first positive
live capture-correctness result this collector has produced. It establishes
that narrow fixture only — actual captured fixture events, both CPUs for each
thread, fork/exec/wakeup/exit, exactly one `io_uring_setup` entry/exit per
thread, no observed transport loss or parse failure. It is not A5 health, B6
authentication, kernel notification accounting, full A6, a validation row,
Task 4, or any product or default decision, and the list of production
prerequisites above is unchanged by it.

#### No acquisition has run end to end

`bench/collect/runner.py` has still never completed on Linux. The blocker is
the host, not the software: the acquisition requires the contract's four
exclusive CPUs `{0,1,2,3}` (`harness.insufficient_exclusive_cpus`), and the
GitHub-hosted `ubuntu-24.04` runner this repository uses has **two** vCPUs
(`nproc` 2, affinity list `0,1`). Everything else the runner needs was
measured as present on that host: `perf` under `sudo` with all eight required
tracepoints recording system-wide and both `perf script --ns` and `-D`
decoding, `io_uring_disabled` 0, tracefs mounted, `yama/ptrace_scope` 1 (which
permits ptrace of owned descendants), and a writable store root. The minimum
host requirement is therefore a Linux machine with at least four exclusive
CPUs and those same capabilities; none is available under current
authorization.

The A7 store root is supplied by the operator and is never created by the
tooling: `validation_cli.openRoot` opens it `must_exist`, so `create-run`
against an absent root fails `NotFound` before any attempt is declared, and
the acquisition ends with no A7 attempt at all rather than an unpublishable
one. That is the intended shape — a store the operator did not provide is not
a store this tooling may invent — and an acquisition plan's `validation.root`
must name a directory that already exists.

### Conservative offline joins (PR85 follow-up; not full acceptance)

`bench/collect/intervals.py`, `creator.py`, and `joins.py` now consume the actual
`events.jsonl` and bracketed `observations.jsonl` decode outputs. Every decode
writes durable, exclusive `cpu-intervals.jsonl`, `health-intervals.jsonl`,
`creator-joins.jsonl`, and `gaps.jsonl` into the collector directory. Source
file/line references and raw setup results remain retained. Missing declarations
produce a gap, never an inferred measurement interval or CPU assignment.

Capture optionally accepts `--join-plan <JSON>` before recording. Its fields
are exact integer `begin_ns`, `end_ns` (MONOTONIC, half-open), and `assignments`,
a list of `{actor_id, identity, cpus}`. An identity is
`{boot_id, procfs_ns: {device, inode}, tgid, tid, start_ticks}`;
`procfs_ns` is the collector procfs view's PID namespace handle identity,
not an authenticated host reference. The plan is archived before perf starts.
Each actor thread needs its own explicit lifetime/assignment. Newborns are
not automatically admitted to their parent's assignment.

Switch payload `prev_pid`/`next_pid` values are TIDs, not the emitting PID.
Switch-in/out forms running intervals; exit never fabricates a switch-out.
Same-CPU input order is retained even at equal timestamps. Cross-CPU overlap
or equal-time ordering is ambiguous; migrations and running outside assignments
are reported. All event CPUs and boundary-online CPUs are included. Identity
resolution requires consistent proc observations bracketing the interval;
fork/exec/exit barriers, reuse, races, absent view identity, missing initial or
final state, loss, and changed/missing hotplug boundaries retain explicit gaps.
Fork nanoseconds are never converted to an exact proc start tick. This is a
conservative partial join: non-running scheduling states and newborn/dead
lifetimes without both proc brackets remain uncovered, and polling alone cannot
exclude an unobserved hotplug cycle. It is not continuous A5 coverage.

`health_intervals` accepts explicitly timestamped, source-backed interval
statements naming an actor lifetime, state, progress begin/end, deadline and
counters. `join_request` returns segments and missing subintervals across the
**full** request, not just its endpoints. The actual decode/`emit_joins` path
adapts these lifetime-resolved segments into `validation.py` and persists
per-request `health` and `health_established`, plus per-actor `health_state`
and `health_established`, in `request-joins.jsonl`. Establishment requires
complete known-state coverage and structurally valid nonnegative integer
counters; counter meanings belong to the source adapter, not this join.
Overlapping unhealthy/unknown statements cannot be hidden by a wider healthy
statement. CPU violations retain source rows in `cpu_violations`; migration
(including between allowed CPUs), outside-assignment observations, and CPU
coverage defects set request `status` to `invalid`. This is an A5 attribution
status, not an A7 row verdict or evidence for missing component producers.
Unknown/unhealthy states remain raw;
liveness and synthetic heartbeat have no healthy conversion. Optional capture
`--health-statements <JSONL>` and `--creator-snapshot <worker JSONL>` inputs are
archived as `health-source.jsonl` and `creator-source.jsonl` before joining.
These input interfaces do not produce or authenticate their own source data.
Actual proxy/generator/backend health sources are now produced by the
`--health-journal` actor producer and decoded by the runner (see "Current
Step 2B integration status"); this CLI path itself still accepts only
file-based statements, and there is no claim a forged statement or collector
heartbeat validates anything.

Creator pairing uses native setup entry/exit, resolved lifetime and per-lifetime
sequence. Existing worker snapshot ID/event links, creator TID, raw syscall
bounds and normalized fd/errno must select exactly one pair. Both raw domains
are retained; missing failure errno, duplicate entries/snapshots, orphan events,
reuse and ambiguous matches do not become successful joins. Proxy namespace
`dev` (major in high 32 bits, minor low) is compared with decoded Linux `st_dev`,
not integer-equaled across encodings. A positive conditional namespace match
requires an external retained handle observed alive in that same lifetime and
setup interval, plus a **separate independently authenticated reference**.
Only an injected trusted adapter can authenticate; the CLI supplies none.
Declarations, hashes and `/proc/1` do not authenticate anything. No capability
bypass Boolean or kernel security-hook result is derived.

The real proxy live publication (`src/evidence_live.zig`, `worker-<n>.live`)
is consumed by the runner through the strict live reader; this CLI path has
no live input of its own. No A6 dummy publisher was added. There
is no A7 admission, Task 4 readiness, host qualification or live Linux result.
Portable Python discovery and existing `zig build test-collect` each executed
89 tests with zero skips on this Windows host (dated; see the integration
section for the current count). These include injected join,
reuse/loss/ambiguity and source-gap fixtures only. The existing host-preflight
build wiring was not changed here: the parent must ensure its separately
one-run-authorized diagnostic cannot repeat on future correctness dispatches.

### A5 coverage domains: the declared row, not the producer's lifetime

ADR-0026 is the decision; this records what is instrumented. The health
decoders take an explicit `CoverageDomain`, which the runner constructs from
`joins["begin_ns"]`/`joins["end_ns"]` — the row window the plan fixes at
arming. `decode_actor` and `decode_proxy` intersect each consecutive-
observation pair with that domain **before** binding it to an external
lifetime and admit only what survives; the post-hoc `clip` the runner used to
apply is deleted outright rather than left as an unused helper, since
narrowing after binding cannot relax what the binding already demanded and
keeping it invites the boundary back to the wrong place. Contract §2 owes
external attribution "for the whole row" and
§5 owes health "covering the request"; neither owes anything over the
producer's own process lifetime, which is what the decoder had been demanding.

This unblocks a real abort, and the abort is a retained artifact rather than
a recollection: `acq-run-5/acq/acquisition/acquisition-result.json` in the
acquisition evidence archive (kept outside any worktree) has
`error: "ValueError: producer lifetime not externally bracketed"`, and that
run's A7 attempt carries the same string among its abort reasons. It was
raised over the journal's own span: `capture.record` samples procfs once
before the `perf` spawn and then every 50 ms, while an actor writes its first
health frame within microseconds of `execve`, so the first frame always
precedes the first observation of that thread. That the relaxed domain
carries the pipeline past health attribution is **predicted from the sampling
cadence, not observed** — no run has reached measurement.

Four rules hold the boundary, and each exists to stop clipping earlier from
reading favourably:

- The producer thread's identity must be externally bracketed across the
  **complete declared row**. It is asked off the assignment, before anything
  the wire said and before the empty-journal early return, so a producer that
  emitted no frames cannot discharge the obligation by having nothing to
  check.
- Each admitted extent is separately bound after intersection. Pairs with no
  extent inside the domain are not admitted at all.
- The span of the frames the decoder timestamps — first to last actor frame,
  or first to last proxy *health* frame — is scanned for contradiction, and a
  hit raises wherever it sits, carrying each finding's instant and source
  file/line into the abort reason. Out-of-row evidence cannot admit a claim;
  it can still destroy one. Nothing outside that span is scanned, and a proxy
  wire with no health frame has no span at all: what defeats the *bracket* is
  reported separately, because `classify` hands back the denials it found
  with their instants and sources, so a denial inside the widened observation
  window is named rather than summarised. This is not a full-capture audit of
  the thread.
- A denial is never inferred. Every candidate identity denied is
  `contradicted`; more than one surviving is `ambiguous`, a separate status
  and not a shade of the first, because only `contradicted` has evidence
  behind it. Telling them apart by whether the denial list happened to be
  empty was wrong as soon as an unrelated third identity contributed one.
  Inferring a denial would be the favourable-reading error pointed the other
  way. The ambiguous branch is unreachable for any observation the sampler
  can write — the argument, and the `before <= after` assumption it rests on
  that nothing validates, are recorded at it — and is kept because falling
  through would silently admit a candidate.
- Absence and shortfall were **already** fail-closed and remain so through
  the same two gates: `join_request` emits a blocking `health-coverage-
  missing` gap for every uncovered sub-span of the row per assignment, which
  `emit_joins` forwards and `acquire` puts in `blockers`, and
  `validate_requests` fails each request closed unless health covers it end
  to end. Narrowing the binding domain touches neither. The runner therefore
  adds no second blocker on the same fact; it records which producer fell
  short and by how much, as the notes `actor-health-absent-in-row` and
  `actor-health-partial-row-coverage`. The domain is declared by the plan and
  never derived from what a producer emitted, so an empty journal cannot
  shrink what is owed. *(Amended 2026-09-15: the gap is now emitted per
  declared **component** and the notes are `component-health-absent-in-row`
  and `component-health-partial-row-coverage`; see the section below. The
  gates and the rule are otherwise unchanged.)*

`Lifetimes.resolve` returned one null answer to four different questions — no
bracketing pair, a fork/exec/exit barrier, a conflicting observation, and two
candidate identities — so the domain could not be relaxed without discarding
denials along with absences. `Lifetimes.classify` now returns
`bracketed`/`uncovered`/`contradicted`/`ambiguous`, with the findings behind a
denial, and `Lifetimes.contradictions` answers for spans never bracketed.
`resolve` is a wrapper whose behaviour is unchanged, so the CPU and creator
joins read exactly what they read before; a randomized differential test in
the suite compares it against a transcription of the pre-change
implementation, so a future drift fails rather than passing silently. The
test asserts a floor on how often each reachable outcome is reached: its
first generator bracketed under 1% of trials, comparing two functions that
both answered "uncovered", and two real behaviour changes passed it.
One input separates the two: an observation that does **not** state a whole
identity is a denial inside a bracket, where it defeats the bracket's own
assertion that nothing changed, and is only absent evidence over a bare span,
where there is no assertion to defeat. "States a whole identity" is stricter
than the `identity_consistent` flag, and the difference is load-bearing:
`capture.observe` sets that flag from the stat double-read alone and leaves
`boot_id`/`procfs_ns` unset when the procfs view read raised, so a consistent
row can still say nothing about which task it saw. Reading only the flag let
one failed `/proc/1/ns/pid` read anywhere in a capture retract an unrelated
row — the very outcome the split exists to prevent. `Lifetimes.__init__`
already refuses to build an identity out of such a row.

Each denial also carries the identity whose bracket it defeated. A TID can be
claimed by more than one identity, and a denial against one of them is not
evidence against another, so a denial recorded against a different identity
is reported as that separate fact instead of being blamed on the producer
asked about. Findings ride every exit from `classify`, the successful one
included: a caller can be handed a `bracketed` answer naming an identity
other than the one it asked about, and the findings against the identity it
did ask about are then the only record that a denial happened at all. The
headline status reported is that identity's own: with nothing recorded
against it, a TID-level denial belongs to another identity and says only that
this one was never watched, so it reads `uncovered`, not `contradicted`;
and a finding recorded against it is its denial however the TID as a whole
came out, so it is read before the TID status rather than after. `ambiguous`
is the one answer that stays the TID's and says so, because nothing in the
result distinguishes an identity that bracketed cleanly among several from
one that never bracketed at all. An
assignment identity that is not exactly the five canonical fields is rejected
before a frame is read, as the plan defect it is: left later it surfaced as a
`KeyError` from the lifetime scan, as "wrong producer assignment" from the
per-frame check — a wire fault — or, when the journal also carried a barrier,
as evidence-shaped prose about a denial.

Retraction is asked **before** the whole-row bracket. Both are fatal, but
only one is a statement about this producer, and whichever runs first is the
one the abort reports; asking the bracket first reported a barrier sitting
inside an unwatched row as `uncovered` and lost the instant and source that
named it. The raised message carries every finding's instant and source
file/line, because the runner does not catch it and that message is the whole
retained record of the denial reaching the A7 attempt.

What this does not establish: no validation row, no A7 product decision and no
measurement. The four limitations this paragraph used to record next — that
nothing could be `healthy`, that `blockers` could never be empty on health
grounds, that a producer was selected by its actor's first TID, and that the
proxy was not decoded through this path at all — are closed by the component
split recorded below and in ADR-0027. Whole-row CPU attribution remains a
separate obligation that `cpu_intervals` already carries over the same window
and is untouched by either change. *(Amended 2026-09-15.)*

### A5 component health: per component, against a precommitted bound

ADR-0027 is the decision; this records what is instrumented. Two rosters are
declared at arming and written to `join-plan.json` before the row opens: the
**thread roster**, which owes running-CPU evidence for every actor thread
across the whole row, and the **component roster**, which owes health for the
proxy, each generator, each backend and the collector. Each component names
the threads it owns and the single producer authorised to state its health —
`actor-journal`, `proxy-live-journal` or `collector-sampler` — with the source
file and the deadline. A health row naming a component or thread the plan did
not declare raises; a component no producer covers is uncovered, which is the
pre-existing blocking `health-coverage-missing` gap. A component with two
threads owes one health stream, which is what the old join could not express
and why `blockers` could never be empty.

A positive claim is now possible, and it is an observation rather than the
absence of one: an interval between two consecutive publications is `healthy`
when the producer published again inside a bound the **plan precommitted**,
and no unexpected error was observed across it. Punctuality is judged on the
producer's own timestamps, never on the part of the interval that survived
clipping at the row edge, and a late or missing publication is `unknown`, not
a fault — an idle producer and a wedged one are indistinguishable from a wire.
The deadline is per component kind and the plan must state all four; the
runner supplies no default, because no measurement of an actor's publication
interval exists. `health_intervals` enforces the shape of the claim: a
`healthy` statement must name a declared component kind and must end at or
before the deadline it cites.

Three producers, one of them new twice over:

- **Actors** publish their own journal. Its declared role must equal the
  component's kind, so a backend's journal cannot be admitted as a
  generator's health.
- **The proxy** is decoded by `decode_proxy`, which until now had no
  production caller. It reads `live-journal.bin` — the exact frozen bytes the
  A6 read already archived — rather than a second independent freeze of
  `worker-N.live`, which is still being appended to while the joins run; one
  freeze, two consumers, and the health rows cite the archive A6 cites. The
  object under test is unmodified: the bound it is judged against is the
  plan's, not a promise added to its wire.
- **The collector** replays `collector-health-source.jsonl`. Its sampling
  period is its own configuration and its deadline is the plan's; the decoder
  requires the period to be at least as tight as the bound, which is a real
  check on the sampler that ran rather than a restatement of a value the plan
  handed it. The bound is then measured on the interval between two sample
  completions, because meeting a scheduled slot is not the same as meeting the
  bound: a sample that finishes early leaves its successor a slot ending two
  periods after the first one completed. On run-5's punctual stretch those
  completion-to-completion gaps reach 72.5 ms against a 50 ms period, which is
  why a collector bound cannot be its period. A sampling error makes the
  interval `unhealthy`, as an observed error does on the actor wire; a dropped
  sample or a lost perf transport is missing evidence and reads `unknown`. The
  collector is also the one component whose lifetime is not externally
  bracketed, because the sampler that would supply the bracket is the thing
  being judged.

The producer's assignment is selected by the identity the wire declares and
required to be a declared thread of *that* component. On run-5 the proxy's
live wire header reads `pid 10002, tid 10003` — the actor's **second** thread
— so the previous `startswith(actor_id + ":")` selection was binding the
journal to a task that never wrote it.

**Measured, not predicted: the collector missed its own deadline almost
everywhere.** On run-5's declared row `[2543609987690, 2553609987690)`, 375 of
the 472 `collector-health-source.jsonl` samples ending inside it are late, by
a median 5.5 s and a maximum 13.6 s, while the observed interval between
samples is a median 10.0 ms against a declared 50 ms period. The cause is
`capture.record` advancing its schedule by exactly one period per sample:
`record` calls `on_started()` synchronously after arming the schedule and
before entering its polling loop, and that callback runs the proxy creation,
the byte-verified warmup and the 5 s settle — 13.6 s on that run — so no
sample is taken across it and the schedule then stays stale, reporting one
interruption as hundreds of late samples. The schedule is now re-anchored to
the end of the sample just taken. A sampler genuinely slower than its period
still misses every slot; the 13.6 s hole itself still reads as one late sample
and one `unknown` interval, and that interval ends before the row begins. The
re-anchor does not by itself make the cadence claim true, and an earlier draft
of this section said it did: slot-compliance admits a completion-to-completion
gap of nearly two periods, so that gap is measured against the declared bound
separately.

Established in the suite, not on a host: `bench/collect/test_component_row.py`
drives one canonical row — eight components and nine threads, proxy and
collector included — through the runner's own producer dispatch, component
binding and source names and then the real join and validation path, and
reaches
`healthy` with an **empty** gap set, and holds the adversarial cases closed
(missing coverage, an observed error, a late publication, an identity
mismatch, an uncovered thread, a migration, contradictory external evidence, a
dropped sample, lost transport). Its proxy health frames, collector samples
and task identities are verbatim run-5 observations; its actor journals are
constructed, because no acquisition has ever retained an actor `.health` file.
**No component has been observed healthy on a real run**, the actor deadline
has no measurement behind it, and the proxy's has exactly one host's worth:
run-5's wire, maximum inter-publication gap 263.6 ms and p99 250.1 ms against
a 250 ms ring wait timeout. One host is not a bound.

One §5 gate was found open while reviewing this change and is closed with it,
though it is sample admission rather than component health. The `rr` producer
states `clipped` and `outstanding` on every request row, and nothing read
them: an outstanding request — one whose latency was never observed at all —
joined exactly as a completed one did, and could carry a `healthy` component
verdict. §5 says "any clipped or outstanding sample invalidates the row and
blocks a pass", so either now raises a blocking
`rr-request-clipped-or-outstanding` gap naming the generator and the request
ids. A request merely reaching *outside* the declared row stays a retained,
counted note: the row is what every component's coverage was bound over, and a
generator's last exchange straddles the row end on every run by construction.

#### What run 7 measured, and what it refutes

Run 7 (host `zl4-issue77-acq`, kernel 6.8.0-134-generic, perf 6.8.12, AMD EPYC
7713; archive `acq-evidence-run67.tgz`, `acq-run-7/acq/acquisition/`) is the
first acquisition in which all six non-proxy actors published a substantial
health journal inside a real 10 s row — run 6's generator journals are 2632
bytes (`v1`, `v2`) and 2672 (`slow`). It is classified `invalid` and derives no product decision; what follows
is measurement, not a verdict.

Intervals are taken with **both endpoints inside the row** `[883127990615,
893127990615)`, p99 is nearest-rank, and coverage is the span from a
component's first to last in-row publication. The convention is load-bearing
and is stated because it changes the answer: counting intervals that merely
*end* in the row instead admits each component's entry gap, and `bv1` and
`bv2` then read 7498.3 ms and 7490.5 ms with two breaches each, and the
collector 8/153.

| component | source | in-row coverage | median | p99 | max | over bound |
|---|---|---|---|---|---|---|
| `bs` backend | `bs.health` | +0.001…+0.722 s (7.2%) | 0.0060 ms | 1.881 ms | 67.8 ms | 0/2430 |
| `bv1` backend | `bv1.health` | +0.417…+10.000 s (95.8%) | 0.0042 ms | 0.287 ms | 334.6 ms | 1/306506 |
| `bv2` backend | `bv2.health` | +1.028…+10.000 s (89.7%) | 0.0040 ms | 0.260 ms | 334.7 ms | 1/368212 |
| `slow` generator | `slow.health` | +0.086…+6.677 s (65.9%) | 0.0016 ms | 1.226 ms | 491.7 ms | 1/37468 |
| `v1` generator | `v1.health` | +0.416…+6.780 s (63.6%) | 0.0029 ms | 0.149 ms | 126.7 ms | 0/502139 |
| `v2` generator | `v2.health` | +0.860…+6.711 s (58.5%) | 0.0029 ms | 0.143 ms | 166.6 ms | 0/502122 |
| collector | `collector-health-source.jsonl` | 152 intervals | 49.7 ms | 246.4 ms | 1614.8 ms | 7/152 |

**No component covers the row.** The coverage column is the first thing to read
and the reason no over-bound count in this table is a whole-row result: `bs`'s
`0/2430` is 0.72 s of a 10 s row, not a clean row. Only `bv1` and `bv2` reach
the row end at all.

Four things follow, and none of them justifies a replacement bound. The
offline-convergence mandate keeps the actor and collector bounds refuted and
unestablished. Contract §9 states execution order, not the previously
attributed rule that a row must pass before its bound can change.

- **The actor bound is loose by five orders of magnitude and still violated.**
  The median actor interval is 1.6–6.0 µs against a 250 ms deadline, because
  the actor journal emits a frame per socket operation rather than the periodic
  publication ADR-0027 assumes. A bound that admits a 40,000× slowdown is not
  evidence of health. Yet the same wire exceeds 250 ms once apiece on `bv1`,
  `bv2` and `slow` on the convention *most favourable to the wire*; the looser
  one doubles the `bv1` and `bv2` breaches. The publication model, not the
  number, is what needs deciding.
- **The collector's 100 ms was already contradicted by run 5, and the ADR did
  not say so.** ADR-0027 derived 100 ms from "run-5's own punctual stretch",
  where completion-to-completion gaps "reach 72.5 ms". Run 5's *in-row*
  distribution, from the same retained `collector-health-source.jsonl`, has a
  maximum of 482.0 ms and breaches 100 ms in 5 of 471 intervals. The 72.5 ms
  figure is neither that row's maximum nor its in-row punctual maximum
  (57.0 ms, taking punctual as a sample that began no later than its deadline);
  the file's only 72.53 ms interval is number 548 of 553 and **ends 1.826 s
  after the row closes**, so the bound governing the row was read off an
  interval outside it. Run 7 confirms and
  worsens it under real traffic — 1614.8 ms maximum, 246.4 ms p99, 7 of 152
  intervals over bound, the sampler starved by the work it measures — but the
  bound was refutable from evidence already in hand.
- **Two journals hit their capacity inside the row.** `v1.health` ends at
  268435280 and `v2.health` at 268435440 of a 268435456-byte journal, both with
  header flag 1 set, i.e. `append` refused further frames. At 78,907 and 85,818
  publications per second — in-row publications over the in-row coverage span
  above — a 256 MiB journal is exhausted in about six seconds,
  so the rr generators' wires are truncated mid-row by construction. The flag
  makes the loss visible, which is correct; it also means whole-row actor
  health is unobtainable at this publication rate.
- **The row lost samples, not just chunks.** `record.stderr` carries both
  `Processed 1638991 events and lost 2 chunks!` and `Processed 1850243 samples
  and lost 11.50%!`, and `decode.json` records `loss_free_observed: false` with
  six `PERF_RECORD_LOST_SAMPLES` records, the largest 86,230. The chunk figure
  alone reads as a rounding error; the sample figure is the one a whole-row
  claim has to survive, and it does not.

Two further facts each independently block an empty A5 blocker set:

- **The proxy obtained no health.** `live-journal.jsonl` holds one row,
  `{"kind": "live-journal-incomplete", "reason": "health identity/sequence"}`,
  so three component kinds of four have an admissible producer and the proxy
  does not, even though `worker-0.live` is 134,234,176 bytes under a
  `ZL4LIVE1` header. The proxy wrote a wire; nothing could admit it.
  Run 6's proxy decoded to `{"kind": "live-journal-history", "complete":
  true}` with 461,028 bytes of connection history and a 2,527,136-byte
  `live-journal.bin` archive; run 7 produced no `live-journal.bin` at all.
- **The declared domain outlives the scenario.** The plan declares a 10 s
  coverage domain but commissions `slowread … 6000 fin` and a FIN backend that
  complete inside it: `bs` exits at +0.737 s and `slow` at +6.704 s, and the
  latter is the `lifetime-barrier` that denies the producer bracket and aborts
  the attempt at `post-capture`. Either the scenario must span the domain the
  plan declares, or a component that finishes its declared work must be
  modelled as ending its coverage rather than contradicting it — an
  ADR-0026/0027 question, not a harness constant.

##### The proxy wire's cause, established offline

Both runs' `worker-0.live` are 134,234,176 bytes because that is the
preallocation (`header + 16 KiB + capacity * 2048` at `src/evidence_live.zig`,
`capacity` 65,536 in both headers); the size says nothing about content and the
cause is read off the frames, not the file length. Re-decoding both retained
wires establishes it, and **it is not a code regression**: the two runs ran the
same producer and differ only in offered load.

| | run 6 | run 7 |
|---|---|---|
| committed end | 2,563,088 B | 134,233,880 B of 134,234,176 |
| sticky flags | 0 | 3 (capacity/encoding **and** recorder) |
| committed frames | 4,944 | 268,080 |
| `event` / `health` frames | 2,606 / 2,336 | 65,536 / 202,542 |
| health frames inside the row | 120 | 201,646 |
| last committed frame | — | +3.085 s of a 10 s row |

Run 7's recorder exhausted its 65,536-record ring **+1.112 s into the row**: at
health frame 19,888 (`monotonic_ns` 884,240,142,790) the wire's
`record_sequence` reads 65,554 against 65,536 event frames recorded, and by the
last committed frame it reads 640,944 — **575,408 records dropped**. The
journal file itself then filled, 296 bytes short of its preallocation, and the
producer stopped publishing at +3.085 s. Run 6 never approached either limit:
its proxy published 120 health frames inside its row against run 7's 201,646,
a rate difference of three orders of magnitude at identical code.

The reader compounded it. `record_sequence` is written from
`recorder.attempted` (`src/evidence_linux.zig:400`) and counts *attempts*,
while `validate` counted the `event` frames actually committed and required
the two equal — a loss-free assertion stated in the voice of an identity
check, so the row reported `health identity/sequence` and named the wrong
object: the wire's identity and health sequence were both intact. A dropped
record is now reported as one, and the refusal carries the producer's sticky
flags and committed extent, so the row is self-diagnosing. It stays fatal: a
hole in the event stream makes every causality check `lifecycle` runs over it
unsound.

Two things follow that no further host time can change. **Whole-row A6 history
is unobtainable at this offered load by construction** — 640,944 records
attempted in roughly three seconds extrapolates past two million for a 10 s
row, and the ring is sized in the plan at 65,536 (`evidence_events`, declared
in `acquisition-plan.json` and observed in `effective-config.json`). And the
proxy's health publication has the same unbounded shape as the actor journals
above: it is emitted per loop phase, not on a cadence.

##### What the cadence changes, and what it does not

Actor and proxy health now publish on collector-supplied cadences rather than
per operation/loop phase (ADR-0028). Their health payloads are version 2;
framing stays version 1, and the proxy's enclosing live header stays schema 1.
Each frame echoes its period, suppression count and its own wait state. First
publication, lifetime boundaries and observed errors are not elided. The proxy
also retains clock faults and changes in unexpected-error counters even inside
the cadence. No operation-trace event is removed by this change.

Both health producers serialize into a 2048-byte scratch buffer, with at most
2064 bytes per framed publication. The proxy still shares its journal with A6,
so the plan budgets cadence against its actual allocation rather than against
the actor journal's 256 MiB. It checks the observed startup event capacity
against the cohort, and the decoder checks the live header allocation against
that capacity's allocation formula. The former estimated 65-second span fitted
an actor cadence of 1 ms and a proxy cadence of 2 ms within each allocation's
half-journal reservation, but omitted startup/readiness/warmup and publication
during offline joins. Adversarial review reproduced arbitrarily many warmups
under that estimate. The version-7 plan instead budgets the complete native
attempt envelope described above. This bounds granted time, not Linux kill
latency, non-cadenced frame volume or archive service; it is not a favourable
whole-history capacity decision.

Sticky producer flags still retract positive health, and live-history loss
still blocks the attempt. The six formerly unpinned guards now have dedicated
negative fixtures: health-clock regression, truthful unclean summaries, unknown
live flags, exact frozen extent, reserved bytes and frame-size ceiling. A
separate source-reading check compares the proxy producer's actual emitted
fields, bounded scratch and CLI/Shared/Trace wiring against its decoder.
Linux correctness CI additionally builds the actual benchmark and evidence
proxy and requires their wire interoperability tests to execute, not skip.

The slow reader's pause is **not** its evidence lifetime. The earlier gate
requiring pause longer than row rejected the contract's six-second pause with
a fifteen-second victim window. It is replaced by explicit collector-owned
post-work holds for non-proxy actors. The FIN backend and FIN client perform
their socket work, flush their existing output and clean up their sockets
before entering a health-publishing wait. The collector releases those holds
when capture returns, before waiting for RR exit or performing offline joins.
Standalone benchmark commands without a hold retain their previous lifetime.
No FIN, EOF or pause is delayed to manufacture process coverage. The plan also
refuses FIN arguments the real parser rejects and a declared FIN lifecycle
commissioned as RST/hold. This does not validate arbitrary backend argv or
establish the contract's separate reader-paused/victim-start barrier.

These are software changes, **not acquisition measurements**. Synthetic Trace
stress spans a declared ten seconds with dense controlled calls and checks
actual bounded publication/framing without adding lifecycle events. It tests
health transport, not measured offered load, whole-row attribution or A6.
Real actor/collector responsiveness bounds remain refuted and unestablished;
no replacements are selected offline. The harness retains the raw-interval
calibration path and its declarations remain exploratory, not qualified bounds.

**Historical pre-integration A6 blocker.** The default standalone
65,536-record recorder still retains all events and mirrors JSON. Canonical
acquisition now selects the owned stream lifecycle candidate documented above;
the following describes the prerequisite checkpoint before that integration. The opt-in
stream producer and paired archive pump described above now implement lossless
compact transport and incremental raw retention, but are not wired into owned
acquisition or external final-prefix witnessing. They do not establish a
reviewed complete architecture or measured arrival/drain-service capacity.
Cancellation lookup is now independent of retained records, using a bounded
outstanding ledger and generational u56 tokens (Recorder Interface above).
That prerequisite alone does not make the default retained recorder recyclable.
The stream path transfers staging into ACK-protected transport and has stable
archive references, but complete startup/row/hard-stop integration, service
qualification and final-prefix witnessing remain owed. Increasing the ring or
retaining only final masks is not a resolution. The proxy health cadence does
not remove this deterministic evidence-capacity failure.

The perf transport now records only the events a join consumes. The two
io_uring tracepoints were 775,000 of run 7's 1,637,399 decoded events -- 47%
of the load -- and no join reads either; they are still probed, so the host's
capability stays in `environment.json`, but they are not recorded. The
per-CPU ring goes from 1024 pages to 4096, four times the depth on roughly
half the volume. **Whether that is enough is unmeasured**: the losses were
bursty, the arithmetic above is about averages, and only a host run
establishes whether the transport is loss-free. Whole-row CPU attribution
remains unobtained: `capture.json` still reads
`initial_scheduling_state: missing` and `whole_interval_coverage: incomplete`,
unchanged from run 5.

## Current Step 2B integration status

The A5 producer, typed actor-health decoder, scheduler roster checks, A6 live
journal reader/replay, B6 creator gate, and owned acquisition runner are now
implemented. Their portable tests and Linux cross-compilation gates pass. These
changes establish software seams and fail-closed artifact handling; they do not
establish a validation row or a product verdict. The acquisition runner retains
raw artifacts and reports software completion only after producer decoding,
joins, recovery (where the operation has one) and canonical A7 classification
complete; the flag says the software pipeline ran end to end, never that the
row passed.

### Canonical A7 publication through the store CLI

`bench/validation_cli.zig` (`zig build validation-cli` → `zl4-validation`) is
the only path from the runner into the A7 store. Each subcommand parses its
input strictly into the canonical typed value (`Run`, `Manifest`, `Arming`,
`Milestone`, `[]RowSpec`) and hands it to `validation_store.zig`; unknown
fields, missing fields, foreign identities and non-causal abort codes are
refused before anything is written. `declare-rows` computes every row digest
and identity, `collect-raw` reports the provisional raw hashes, `raw-import`
copies one source file through the leased raw writer (a name already present
is refused, never appended), and `classify` reads the frozen raw set back from
disk, runs `classifyAttempt` with the production verifiers only and publishes
the result chain link. There is no option that marks evidence present, picks a
classification or skips a check. Its Linux fixtures (in `test-bench`) drive
the whole lifecycle from fixture JSON, prove that a forged manifest field or a
foreign run is refused, that a hand-written artifact claiming presence is
refused by the registered verifier it is offered to and never becomes present,
and that an aborted attempt classifies by its causal code with no raw set. That
fixture's key is `a4.transition_refcount`, which has a typed verifier, so what
it asserts is that the refusal is reported as that verifier's own stated gap
rather than as `evidence.no_typed_verifier`.

`bench/collect/attempt_store.py` assembles the typed values with exactly the
canonical field names and drives the fingerprinted CLI; `bench/collect/runner.py`
is one attempt per acquisition. The plan (`zl4-acquisition-plan` version 7)
carries the run cohort and typed row specifications verbatim, and declares each
binary's build fingerprint; the runner replaces each declared hash with the hash
of the running image, records the proxy's observed run identity from its own
`process.json`, derives the effective configuration from the proxy's
`effective-config.json` (which now also records the compiled `slots` and
`evidence_events`, additive within schema version 1; ADR-0025's single
in-repo consumer rule was written for `zl4-evidence` and is applied to this
second evidence-only schema by the same reasoning, with `startup_config.py`
and the runner as its only consumers), publishes `declared`/`armed`/`started`/`stopped`, freezes
every retained runner output as raw and lets the classifier decide. Only a
generator's own armed version-3 RR export (sliced verbatim from its stdout into
`<actor>.rr-evidence`) claims A8, the collector's FIN descriptor claims A3, the
collector's `live-history.json` descriptor claims A6 and the proxy's retained
`worker-<n>.jsonl` claims A1 and A4; every other artifact is retained without a
key because offering one under a reserved key would be an analyzer defect. The plan is bound to the row before anything starts: the measurement
window equals the row's `duration_s`, trace brackets and, for recovery rows,
the swap plus its recovery window fit `harness_deadline_s`, and each RR
generator's own `rr <port> <conns> <size> <secs>` arguments must give the
row's duration and payload size on the plan port with connections summing to
the row's; a generator run of another length is a different measurement and
is refused, not published. A missing worker trace, A2 probe, A5 collector, A6
collector or B6 proof therefore classifies as the store's
own `harness.*_not_armed`, `arming.probe_unavailable` or
`provenance.*_unavailable` reasons, and a harness failure before `collected`
aborts the attempt with a causal code (`harness.preflight_failed`,
`harness.collector_not_armed`, `harness.affinity_failed`,
`harness.insufficient_exclusive_cpus`, `harness.required_config_wrong`,
`harness.wide_stall`, `provenance.missing_field`), which the store classifies.
A recovery row must require `a6.hardstop_history` for the proxy (§4), and the
row's A6 descriptor is published from the proxy's own finalized stream witness;
a required A6 whose stream was never finalized, or whose archive is not
completely retained, is `harness.collector_not_armed` rather than a descriptor
over an archive with no witness. The runner's separate recovery report remains
an observation, not a verdict. Files the replacement proxy wrote (its evidence directory, its captured
streams) name `<proxy>-replacement` as producer; arming predates the swap, so
the store records that producer as unknown to the roster
(`provenance.actor_identity_mismatch`, invalid). The current typed reader still reports that reason; it must instead consume the
authorized predeclared logical-slot policy plus append-only concrete ledger,
without rewriting original arming. This is outstanding A7 implementation, not
a pending replacement-applicability authorization. Files the recovery
supervisor wrote are the collector's.

Two runner defects this integration corrected: the runner looked for
`<actor>.live` where the proxy writes `worker-<n>.live`, and it never adapted
the RR exports into request joins (the join plan lacked the `role`/`wire_id`
fields the adapter requires), so `request-source-implementation_missing` was
unconditional. Requests that begin or complete outside the declared measurement window
are excluded from the A5 request join and counted under `notes` in
`runner-gaps.json` (not `gaps`: every closed-loop connection produces a
straddling request, so blocking on them would be wrong); the complete export
is retained raw and is what A8 judges, including its deadline violations. The
typed A5 verifiers judge the declared row and not individual requests, so how a
straddling request is attributed is still undecided; nothing here decides it. RR generators may run until the row's precommitted
`harness_deadline_s` from measurement start; one still running then is a
recorded gap.

`test.yml` runs the store and CLI Linux fixtures as required steps that fail
on any skip, then builds the CLI and runs the Python suite with
`ZL4_VALIDATION_CLI` set, so the cross-language round trip (Python-built typed
values through the Zig store, classifying `pass` for a clean fixture and
`invalid` for a reserved-key artifact) is configured to execute on Linux and
both a skip and its absence fail the job; exact-HEAD run identities belong in
the PR record, not here. Locally on Windows the CLI cross-compiles and its
Linux fixtures skip. The runner's post-capture step (`join_capture`) runs the
perf decode before any join; a portable wiring fixture pins that order and
that the decode result, not the capture record, reaches the joins. On this
Windows host the portable suite is 329 tests with 14 Linux-only skips.

### Validation-runner rollback operations

`rollback-off` and `rollback-four` are accepted plan operations that share the
owned recovery supervisor with `silent-peer`: SIGTERM at the declared swap time
while the live journal shows a pending notification or partial pin, hard stop
at the deadline, an owned replacement whose listener is observed, then a typed
startup proof and two byte-verified exchanges. The proof (`startup_config.py`)
hashes the running image through procfs, hashes the config source, reads the
replacement's own `process.json` and `effective-config.json`, requires a run
identity that is present, agrees between the two artifacts and differs from the
replaced process (a run identity is generated by the process and can only be
observed, never predeclared), and compares the flattened effective view
(`slots`, `zerocopy_min`, `idle_timeout_s`, …) against the declared
expectation. It runs after the listener is observed, because the startup
artifacts exist by then, and before any exchange is credited; a failed proof
cleans up the replacement and the recovery is `invalid`.

The rollback rules are validation-runner acceptance for the row, not
production policy: `rollback-off` keeps the executable and compiled layout and
disables future zero-copy through a changed configuration
(`zerocopy_min 0`); `rollback-four` keeps the configuration and returns an
eight-slot process to the cohort's accepted four-slot artifact with the same
threshold. A rollback changes exactly one thing: the declared expected
configuration must cover every effective field and equal the replaced
process's view except the one the operation changes. Both are checked against
the plan before anything starts and again against the observed effective view
before the swap. The swap uses the silent-peer +15/+30 bound as a harness
deadline for rollback; the contract states none and `RollbackParams` carries
none, so that bound is **not row-precommitted**, and the same inheritance
means the old proxy receives the silent-peer **+15 s hard stop** if it has not
drained, where §4 names only "the existing config-and-restart path". A
contract amendment (§4) must decide both the rollback deadline and whether a
hard stop is admissible in a rollback row before one can be judged. Pending references are retained as `unknown`; nothing infers
release from process death, and neither operation claims immediate release of
already pending pins. `recover_from_live` now requires the typed proof; the
injected `supervise_recovery` seam keeps `test-seam-only` for lifecycle
fixtures. The Python fixtures cover the compatibility matrix (wrong binary,
layout, configuration, threshold, missing four-slot artifact), a real owned
restart with the typed proof against a synthetic replacement that writes
startup artifacts, a replacement reporting the wrong layout (cleaned up, no
exchange credited), and the labelled rollback path. No proxy has been
rolled back on Linux by this work; the A6 fixture script accepts the typed
proof but has not executed here.

Kernel charge tooling lives under `bench/kernel/`. Its source matching,
notification ledger and qualification checks must be used together; counting
anonymous account/release events is not charge evidence. No probe has been
armed by this integration work.

## Remaining Work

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
mode-wide generator/deadline records,
and complete per-row lifecycle reconciliation remain unimplemented;
manifest/milestone capture and per-attempt verdict classification now run
through the A7 store (above). A8 and A3 have registered typed production
verifiers, as do A1, A4, A5 (both keys) and A6; A2 and B6 have ones that admit
nothing -- A2 while §3's account/release probe is unqualified, B6 because §6's
authenticated host reference is signed by an operator key that is deliberately
never retained with the row, so no analyzer can authenticate it offline. B7
has one that admits only a kernel profile anchored in the analyzer's reviewed
registry, and that registry is empty until a Task 4 kernel is reviewed. Every
key now has a verifier. Registration is not capability. The strict FIN/EOF admission and its
collector descriptor exist but have never run against a live FIN row, so A3 is
`unestablished` in practice under §8, and A3 admits each side from that
producer's own export rather than from an independent observation of the wire.
The two sides are joined per stream through the flow identity the payload
carried (wire version 3), which is an identity, not an authentication (scope
limits above).
The `rr` request trace covers generator-side request attribution; A5's
portable collector join now defines the external proxy/backend/generator/
collector CPU and health semantics. Runtime collection for other generator
modes and a Linux validation run remain unestablished.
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
reconciliation identity; and a source-backed notification snapshot producer for full hard-stop live
notification history. The A6 publication and conservative verifier are now
implemented and tested, but no io_uring or kernel snapshot adapter has been
run, so A6 remains unestablished in practice. The validation contract requires the
per-row records above (sections 2 and 6), and issue #77 lists
unprivileged `RLIMIT_MEMLOCK` behaviour among its required decision evidence,
so every row whose meaning depends on refusal-path or memlock provenance stays
unestablished until those runs happen. Recording an observation does not
establish a row. (The "A6 publication and conservative verifier" above are the
producer and the runner-side live-journal reader/replay. A typed A7 verifier for
`a6.hardstop_history` now exists -- `bench/validation_live.zig`, described
above -- but it has never been offered an archive produced by a real hard stop,
so no attempt has held the key `present`.)
Neither current artifacts nor passing recorder tests can substitute for these
measurements.

## Verification

```sh
zig test bench/collect/capture.zig
zig build-exe -target x86_64-linux -OReleaseFast --dep capture -Mroot=bench/collect/main.zig -Mcapture=bench/collect/capture.zig --name collect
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
run as coverage of HEAD.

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
