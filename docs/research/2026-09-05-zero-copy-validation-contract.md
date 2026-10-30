# Issue #77: bounded zero-copy validation contract

Reviewed: 2026-09-10 (§9 step 1). Execution status *(Amended 2026-10-29,
payoff-first)*: **the NIC payoff is measured first, under the
[NIC payoff contract](2026-10-29-zero-copy-nic-payoff-contract.md); the Step 2B
tooling and the local rows below are parked until it passes** (§9 step N).
Amendment record:
[`2026-10-29-issue77-nic-payoff-first.md`](2026-10-29-issue77-nic-payoff-first.md).
Review record and decisions:
[`2026-09-10-issue77-validation-contract-review.md`](2026-09-10-issue77-validation-contract-review.md).
The amendments that review required (B1–B8) are applied inline below and
marked *(Amended 2026-09-10, Bn)*; the payoff-first amendment is marked
*(Amended 2026-10-29, payoff-first)*. Precedence for conflicts: measured evidence /
repo ADR > reviewed #77 product decision > Decision Baseline > future
architecture hypothesis.

Status: **policy choices are accepted for this contract, but this is not
authorization to dispatch, rent infrastructure, change production settings,
promote eight slots, or change the state of issue 77**.

*(Outcome, 2026-10-30.)* Step N ran once and took the NIC payoff contract's
branch 5, **payoff failed**
([record](data/2026-10-30-linode/README.md)).
[ADR-0026](../adr/0026-retain-four-zero-copy-notification-slots.md) retains
four slots. As step N specifies, the rest of step 2 and steps 3-4 do not run
for issue #77. The gates below stand as written; none of them was evaluated.

This contract turns the agreed product inputs from issue #77 into a bounded
validation plan. It is deliberately narrower than a claim about arbitrary
`max_conns`, WAN traffic, or all supported kernels. Four notification slots,
`zerocopy_min off`, and the README's 64 KiB starting guidance remain the
production defaults while this contract is reviewed and, if approved, run.

## 1. Decision scope

The candidate comparison is:

- four slots with zero-copy enabled at the selected threshold;
- eight slots with zero-copy enabled at the same threshold; and
- zero-copy off as the copy-path control.

The primary slot comparison is 64 KiB/four versus 64 KiB/eight. The control is
run at the same threshold with zero-copy off. A 32 KiB threshold is a separate
claim: compare 32 KiB/four against 32 KiB/eight, and compare 32 KiB/four with
64 KiB/four. Do not attribute a joint threshold and slot change to either
variable.

`recv_bundle` is off for all initial promotion evidence, so any recommendation
from this contract is limited to `recv_bundle off`; it says nothing about the
`on` combination. The compiled layout and threshold are printed in every
startup record and checked against the intended row. A zero-copy-off row is run
with both compiled layouts for non-bulk shapes, so the extra connection-state
size is not confused with the zero-copy setting.

Coalescing is not a candidate in this contract. A future coalescing row needs a
written maximum holding delay, flush conditions for small exchanges, EOF and
backpressure, a retained-memory bound, and a slot-turnover prediction before
it can be compared.

## 2. Fixed validation profile

### Capacity and process shape

The bounded supported validation profile is one worker with:

- `buffers 8192` and `buffer_size 32k`, exactly 256 MiB per worker;
- 10 concurrent slow-reader connections and 16 independent victim
  connections;
- `recv_bundle off`;
- byte-verifying generators and a deterministic payload pattern for **every**
  generator, victims included *(Amended 2026-09-10, B5: the `rr` generator
  counts bytes without checking content at review time; it must verify a
  deterministic payload / request identity / expected echo before it can
  produce a victim row — the contract is not lowered to match the tool)*;
- one slow-reader generator and at least two independent victim generators,
  with the 16 victim connections divided between them;
- the four-slot and eight-slot binaries built from the same source and
  toolchain, differing only in the allowlisted slot option.

This validates the stated per-worker capacity. It does not establish a bound
for arbitrary `max_conns` or a multi-worker distribution. A separate smoke
check may use multiple workers, but it cannot substitute for the one-worker
capacity rows.

*(Amended 2026-09-10, B3.)* "Isolated CPUs" means **exclusive assigned test
CPUs**: four distinct logical CPUs; every test actor placed exclusively on its
assigned CPU; effective affinity recorded; the actual running CPU of every
actor thread traced for the whole row; no competing test workload on the host;
IRQ and housekeeping placement recorded. Kernel isolation flags (`isolcpus=`,
`nohz_full=`) are optional — record them if present; they are not required
and are not treated as a jitter guarantee. This definition applies equally to
a dedicated VM and to bare metal.

On a host with at least four exclusive assigned test CPUs, pin the proxy worker
to CPU 0, the
slow-reader and victim generators to CPU 2, the echo backends to CPU 1, and the
metrics/trace collector to CPU 3. Record `nproc`, CPU model, online CPU list,
all process and thread IDs and their effective affinity before each row.
Effective
affinity is not proof of where a thread ran: the collector must also sample
each proxy, generator, backend, and collector thread's actual CPU (or use an
equivalent scheduler trace) for the whole row, report any migration, and
invalidate the row if a thread ran outside its assignment. Fewer than four
usable isolated CPUs, failed affinity, or an unpinned equivalent invalidates
the row; do not silently run one.

Use a fresh proxy process and fresh arena for every row. Keep the backend
processes alive only within the declared row, and use separate backend
listeners for slow readers and victims so a backend's blocked write cannot
be mistaken for proxy isolation. Warm the process with one byte-verified
exchange before starting measurement, then allow 5 seconds for the listener,
ring, arena, and counters to settle. The warmup exchange is not included in
any latency or throughput sample. The current generators are not sufficient
where they silently clip, drop, or omit a required event; the off-rental
instrumentation patch must close those gaps before execution.

Capture, before and after every row:

- source revision, build options, Zig version, kernel release and image;
- complete effective config, including `workers`, `buffers`, `buffer_size`,
  `recv_high`, `zerocopy_min`, `recv_bundle`, `drain_timeout`, `idle_timeout`,
  `sq_entries`, and socket buffer settings *(Amended 2026-09-10, B4:
  `idle_timeout` added; its precommitted values are in section 4)*;
- UID, GID, user namespace identity, capabilities, `RLIMIT_MEMLOCK` soft and
  hard limits, and relevant `/proc` limit and status records;
- *(Amended 2026-09-10, B7.)* kernel identity beyond `uname`: kernel release,
  the source commit or tag the running kernel was built from, its config, the
  identity of the `io_uring/net.c` accounting code actually running (the
  notification account site and its opcode coverage), and every probe attach
  site. Section 6 states how a kernel whose source identity cannot be
  established is judged;
- proxy and generator CPU affinity, process start/exit times, readiness times,
  and signal timestamps;
- every metric scrape, event trace, generator output, and raw kernel probe
  output needed to reproduce the verdict.

A missing provenance field makes the affected row unestablished, not clean.

### Arena headroom rule

For the supported capacity rows, the union of buffers currently owned by
queued data, whole zero-copy chains, partial-prefix pins, and any receive
completion not yet retired must never exceed 6,144 of 8,192 buffers. Report
client-to-upstream and upstream-to-client ownership separately. Count a buffer
owned by both directions once in the combined total. Report the maximum union,
the maximum of each direction, the timestamp, and the ownership categories
that produced it.

This is a measured acceptance rule, not a static proof that `recv_high` bounds
physical memory. The report must keep these quantities separate:

- logical `queued` and `recv_high` bytes per direction;
- `zc_held` whole-chain bytes per direction;
- sent-prefix bytes and buffer IDs held by partial pins;
- unique retained arena buffers per direction and in the cross-direction
  union; and
- kernel charged notification pages.

A row that lacks any one of these measurements cannot pass the headroom gate.

The 16 MiB arena exhaustion fixture is separate and intentionally outside the
supported headroom result. It may exceed 75%, but it must still meet byte
integrity, victim latency, recovery, and cleanup requirements. Its exhaustion
count and duration are reported, not treated as failures merely because the
fixture is exhausted.

## 3. Required instrumentation

The instrumented build must expose event-level data for both directions and
all compiled slots. A periodic aggregate gauge alone is insufficient.

### Slot and buffer lifetime trace

For every slot transition, record a monotonically increasing per-worker event
sequence and monotonic nanoseconds, worker, direction, connection identity and
generation, slot index, event kind, payload bytes, whole-chain bytes,
partial-prefix bytes, buffer IDs, `zc_pending`, `zc_failed`, `zc_pin`, and
connection reference count. The trace has a bounded buffer only if it reports
overflow and makes the affected row invalid. Event kinds must distinguish:

- eligible send selected and its opcode (`SEND_ZC` or `SENDMSG_ZC`);
- byte-count completion, including success, partial, error, and `F_MORE`;
- notification completion and notification release;
- cancellation requested and cancellation completion, including the exact
  target `user_data`, cancel result, and the event sequence that links the
  completion to that target;
- `pauseRecv` requested, receive cancellation submitted, and receive
  completion arriving after that pause; and
- buffer ownership, pin, unpin, chain release, and connection free.

Cancellation is operation-specific. Receive and other submitted SQEs may be
cancelled, but a zero-copy notification is reference-driven and is not
independently cancellable under ADR-0006. `-EALREADY` and `-ENOENT` are
recorded as possible expected cancellation results according to the targeted
operation; they are not by themselves lifecycle failures. A cancellation
completion must still be correlated to the exact target `user_data`, and any
notification owed by a completed zero-copy submission must still be observed
and released before its slot or buffer is reused.

The trace must make it possible to prove that slots above index 3 were used in
the eight-slot row, that no slot was reused while its notification was owed,
and that each notification allocated by the kernel has one matching
completion. A path that fails before notification allocation is recorded as a
separate terminal outcome; it does not owe a notification. Record slot
occupancy and lifetime maxima from events, not from a one-second sample.

For each direction maintain a live ownership set keyed by buffer ID. On every
ownership event, derive unique retained buffers and retain the ownership
category. A partial prefix keeps its whole buffer in the set even when its
prefix byte count is small. A receive completion after `pauseRecv` is counted
against the peak if it owns a buffer after the pause request. Report the count,
bytes, and delay from pause request to each such completion.

### Kernel charged pages

Measure notification accounting independently from userspace arena
occupancy. The accepted method is a version-matched kernel trace or BPF probe
covering the notification account and final unaccount paths, validated with a
known-length synthetic send. The probe must record opcode, submitted length,
page charge, account refusal, notification identity, and release time. Archive
its source, attach points, kernel config, symbol/tracepoint availability, and a
startup self-test.

On v6.12 report the distinct `SEND_ZC` and `SENDMSG_ZC` accounting behavior;
on v6.17 report both paths as implemented there. Fixed-buffer or otherwise
unmeasured paths are labelled separately. Do not replace charged-page data
with `recv_high`, `zc_held`, unique buffer count, `VmLck`, or a formula inferred
only from refusals. Reconcile the charged-page event total and release total
with the final live notification set and record any discrepancy. If the
version-matched account/release probe cannot be armed, charged pages are
missing and the row is not promotion evidence.

## 4. Safety and lifecycle rows

Run three complete safety rounds per layout, retaining every row and its
complete output. Each round uses a fresh proxy process for every scenario. Use
these scenario orders, recorded in the manifest: round 1 `FIN, RST, timeout,
exhaustion`; round 2 `RST, timeout, exhaustion, FIN`; round 3 `timeout,
exhaustion, FIN, RST`. Three rounds are a declared partial rotation and do not
claim that every scenario led equally often. Safety rows do not become valid by
averaging repeated attempts. Fewer than three clean rounds leaves the safety comparison unestablished.

### FIN recovery row

Start 10 slow-reader streams, each an 8 MiB deterministic byte pattern. Each
client reads exactly 128 KiB of its echo, pauses reads for 6 seconds, then
resumes. After writing the full request, it must issue `shutdown(SHUT_WR)` and
require the echoed 8 MiB followed by EOF. The backend must echo the request,
observe EOF, and half-close its write side so the proxy's FIN path is actually
exercised. Set `idle_timeout` to 60 seconds and the harness deadline to 60
seconds. *(Amended 2026-09-10, B4.)* `idle_timeout` is precommitted at 60
seconds for the FIN row, the arena exhaustion row and the mixed safety row.
Only a row whose declared purpose is an intentional timeout uses a shorter
value, and that value is written in the manifest. Verdict consequences, under
section 8's algebra:

- the precommitted value was not in effect, or `idle_timeout` provenance is
  missing from the captured config → the row is `invalid`;
- the value was 60 s and evidence is complete, but a slow reader in a row
  that is not an intentional-timeout row was reaped by `idle_timeout`, so a
  required stream or lifecycle outcome was not met → the row is `failed`;
- in neither case is the row re-read as a clean arena, backpressure or
  isolation result. The reap is a recorded outcome that decides the row's
  status; it is not a sample to exclude.

Start the 16 independent victim connections after all slow readers
have entered their pause, and run the closed-loop 64-byte request/response
workload for 15 seconds. *(Amended 2026-09-10, B2.)* This 15-second victim
measurement window is the mixed row's duration; section 7's 5-second warmup
plus 30-second measurement does not apply to it.

All 10 streams must verify all bytes in order, observe the expected EOF and
clean close, and report zero corruption, generator errors, unexpected proxy
I/O errors, stale completions, CQ overflow, SQ full, `bundle_desync`, or
unexplained peer failure. Trace and report client EOF, proxy-forwarded FIN,
backend EOF, proxy-sent FIN, clean close, timeout, and reset separately. The
16 victims must have zero
errors and meet the local 64-byte latency rule in section 5. Record FIN and
peer-reset counters separately.

### Intentional timeout and RST rows

Run the existing short-timeout silent-peer and abortive-RST scenarios as
separate rows. Their intentional timeout or peer-reset outcomes are expected
fixture behavior and must not be relabelled as FIN recovery. They still must
satisfy byte-integrity, no-stale-completion, and cleanup requirements after the
peer is killed. Report `timeouts`, `peer_resets`, `io_errors`, and the exact
peer-death time independently.

### Arena exhaustion row

Use the existing 16 MiB arena fixture with the same 10 slow readers and 16
victims. Record first exhaustion time, total exhaustion count, duration above
95% occupancy, and every victim outcome. The row fails on corruption, stale
completion, unexpected I/O error, victim-latency violation, failed recovery, or
unclean teardown, but not on the deliberate exhaustion counter itself.

### Silent-peer recovery and rollback

For silent peers, send `SIGTERM` at the declared hold point and record the
signal time. If graceful drain is still blocked, the supervisor issues a hard
stop at +15 seconds. Require all of the following by +30 seconds:

1. the old process has exited;
2. the replacement has bound the service port;
3. the replacement has passed its actual readiness check, not merely started;
4. a byte-verified exchange has completed through the replacement; and
5. interrupted connections and their last observed state are recorded.

Record old-process exit, replacement bind, readiness, and verified-exchange
times as separate milestones. Do not report pending zero-copy references as
synchronously freed by the hard stop. Failure to meet this recovery contract
blocks promotion or requires a separately reviewed lifecycle design.

Test both rollback operations while at least one zero-copy notification or
partial pin is pending: disable future zero-copy submissions through
the existing config-and-restart path, and return to the four-slot artifact.
Verify config compatibility, startup slot/threshold proofs, actual process
restart, port readiness, and a byte-verified post-restart exchange. Neither
operation is allowed to claim immediate release of already pending pins.

## 5. Victim latency and severe-cluster verdicts

The local 64-byte mixed-traffic objective is absolute: every first exchange
and every steady independent-victim exchange must complete within 100 ms, with
zero violations. A request outstanding at its 100 ms deadline is a violation.
A latency record clipped at the deadline is a violation and is not converted to
an acceptable percentile. This objective applies only to the local 64-byte
profile, not automatically to larger messages or WAN traffic.

For every request, record generator ID, backend ID, connection ID,
first-versus-steady cohort, start and completion monotonic timestamps, and
unclipped latency. Record the proxy, generator, backend, and collector thread
CPU and health state covering the request. The generator must retain every
sample or report an explicit overflow count; a fixed-size buffer that silently
drops samples is not valid evidence. Sort slow samples by completion time.
A `slow` sample is at least 200 ms. Samples belong to one cluster when each
adjacent completion time is no more than 100 ms apart; this is a transitive
cluster, not a fixed-width window. Report cluster span, sample count, distinct
connection count, generator IDs, backend IDs, and latency range. The raw
record must preserve values above `u32` and must mark any measurement-deadline
clipped value as clipped rather than presenting its saturated value as an
exact latency.

For local shapes larger than 64 bytes, the following rule is the accepted
policy for this contract. It is validation policy, not an already-approved
product default or general product claim:

- any clipped or outstanding sample invalidates the row and blocks a pass;
- a cluster containing samples from at least two independent victim
  connections is a failed isolation row, regardless of p99 or p99.9;
- every individual slow sample must be strictly below 1 second; an observed
  sample at or above 1 second fails the row;
- isolated samples in the range `[200 ms, 1 second)` are allowed only up to
  `floor(steady_completed / 10000)`, counting each completed request rather
  than each cluster or connection; the first-exchange cohort has an allowance
  of zero; counts reset for each round but combine all declared victim
  generators in that round; and
- all slow samples and clusters remain in the report even when the percentile
  and ratio gates pass.

This makes the predecessor's saturated approximately 4.295-second records
failures rather than allowing a clipped lower bound to disappear outside
p99.9. A clipped value is a lower bound, never evidence of compliance with an
upper bound. A multi-connection cluster is a failed isolation row only when
its request records show that the proxy, generators, backends, and collector
were healthy and within their declared CPU assignments for the cluster. A
harness-wide stall, missing attribution, or scheduling migration makes the
row invalid rather than a proxy failure.

For ordinary larger-shape rows, the measurement deadline is a predeclared
fixed value per shape. The current manifest uses a 2-second deadline for each
of 16, 32, 64, and 128 KiB; it is distinct from the one-second severe-sample
threshold and from the 60-second FIN harness deadline. A request completing
before the measurement deadline is retained with its exact late latency. A
request still outstanding at the measurement deadline is clipped/outstanding
and invalidates the row; a completed request at or above one second still
fails the larger-shape severe-sample rule.

For each non-bulk shape, also require the three-round median paired ratios and
per-round ceiling in section 7. The cluster rule is an additional isolation
gate, not a substitute for percentile coverage. Rows with fewer than the
predeclared samples, dropped samples, or missing first/steady cohort records
are invalid.

## 6. Unprivileged memlock and opcode matrix

Run the pressure matrix under a recorded unprivileged identity, not only as
root. For every row record numeric UID/GID, user namespace, effective and
bounding capabilities, `CAP_IPC_LOCK` status in the initial user namespace,
`RLIMIT_MEMLOCK` soft and hard values, and the exact kernel release.

*(Amended 2026-09-10, B6.)* Initial-user-namespace membership is established
by **external host attestation**, never by the target process about itself:
a refused `NS_GET_PARENT` is a resolved observation and not membership
(ADR-0025). The subject is the **creator thread** — the thread that executed
`io_uring_setup`, which is where the kernel evaluates the `CAP_IPC_LOCK`
check (companion research note, and
`2026-09-08-process-memlock-provenance.md`) — not the process in general.
The attestation chain is:

1. the creator-thread setup snapshot in the worker artifact, with its TID;
2. that thread's user-namespace handle (`/proc/<pid>/task/<tid>/ns/user`
   device and inode), read by the external collector while the thread is
   alive and correlated to the snapshot;
3. an **independently authenticated** reference for the host's initial user
   namespace. `/proc/1/ns/user` as seen from the collector's own procfs is
   only the PID 1 of that procfs view; the collector must record why its
   view is the host's (host topology, the collector's own namespace, absence
   of any container or user-namespace wrapper around collector and target),
   and that provenance is retained with the row.

A match across all three establishes that the creator thread shares the
host's initial user namespace. A break anywhere in the chain — the creator
binding cannot be correlated, or the host reference cannot be authenticated
(the runner is itself a container or nested user namespace) — makes every
cell whose meaning depends on the accounting bypass `unestablished`. Even a
positive attestation is **conditional capability evidence**: it does not
observe the kernel's `ns_capable_noaudit()` result or any security-hook
outcome at ring creation, and no bypass Boolean is derived from it.

Run each of `SEND_ZC` and `SENDMSG_ZC` as a separately labelled case on Linux
6.12 and 6.17. *(Amended 2026-09-10, B7.)* "6.12" and "6.17" name the
upstream tags whose accounting code the companion research note audited; a
release string is not source semantics. Task 4 prefers kernels that are exact
upstream builds or otherwise source-identifiable. A vendor kernel (Debian,
Azure, or other) is admissible for a cell only with its source package and a
backport/source audit showing that the notification accounting site and its
opcode coverage match the contract's assumption for that tag; without that
audit the cell is `unestablished`. The case must prove which opcode was submitted; a config label
alone is not enough. The evidence patch must provide deterministic opcode
fixtures because the current `kick` path chooses based on chain shape. Include
hard memlock limits of 2 MiB and 8 MiB, plus one adequately provisioned limit
calculated before the pressure rows from an independent charge calibration.
The calibration must use the exact kernel, opcode, identity, capability set,
submitted-length schedule, maximum declared concurrent notifications, retry
pattern, and shared-UID baseline as the pressure rows. Freeze the measured
peak notification pages and baseline locked pages in the manifest, with each
page count rounded up independently. The provisioned limit is the declared
test parameter
`ceil_pages(1.25 * (peak notification pages + baseline locked pages)) * page_size`;
the 1.25 factor is a conservative test margin, not evidence that the kernel
needs exactly 25% headroom. Do not reselect the limit from the pressure
result. Record other shared-UID locked-memory users or prove that none are
present during calibration and pressure.

The v6.12 `SENDMSG_ZC` cell is expected not to use the notification accounting
helper. It remains a required provenance/byte-integrity cell, but it cannot
satisfy the positive-ENOMEM-refusal or fallback-recovery gate. A deliberately
constrained charged cell with no refusal is unarmed and unestablished, not a
pass; the separately calibrated, adequately provisioned charged cell is
expected to have zero refusals and is judged by that gate.

Under each intentionally constrained, charged case require:

- a positive refusal count;
- byte-complete, error-free streams;
- correct failed-notification accounting, including the owed completion when
  the kernel supplies one; and
- successful zero-copy submissions after competing pins and their
  notifications release.

The adequately provisioned charged case must have zero refusals. Compare
matched four-slot and eight-slot rows at the same identity, limit, opcode,
workload, and kernel. Median paired CPU per transferred byte and elapsed-time
ratios must each be at most 1.05 against four. Report refusals per transferred
GiB; a lower refusal count by itself is not evidence of lower cost. Missing
opcode, capability, limit, charge, refusal, or post-pressure recovery evidence
invalidates the applicable case; the expected no-charge v6.12 `SENDMSG_ZC`
cell is explicitly excluded from the refusal gate.

## 7. Performance measurements

Use the paired-ratio and ordering rules from ADR-0010. Precommit the row list,
message schedule, concurrency, duration, warmup, CPU placement, and sample
counts before starting. Unless a row manifest explicitly declares another
baseline, define every ratio as candidate divided by baseline: throughput must
be at least 0.98, while CPU per operation and latency must be at most 1.05.
The required default comparisons are `zc8/zc4` for the slot decision,
`zc4/off4` and `zc8/off8` for the zero-copy effect at a fixed layout,
`off8/off4` for the compiled connection-state cost with zero-copy disabled,
and `zc32-4/zc64-4` for the threshold comparison. The manifest must contain the
following rows for every non-bulk shape (16, 32, 64, and 128 KiB):

| Purpose | Contenders and fixed settings | Required ratios |
|---|---|---|
| slot comparison | `zc4`, `zc8`, `off4`, `off8` at the shape's declared threshold | `zc8/zc4`, `zc4/off4`, `zc8/off8` |
| copy-only layout comparison | `off4`, `off8`, zero-copy disabled in both | `off8/off4` |
| threshold comparison | `zc32-4`, `zc64-4` | `zc32-4/zc64-4` |

The off rows are threshold-insensitive; changing the threshold label on an off
row does not create a new measurement. Use three rounds for every three-contender comparison, with each contender
leading once. The required three-contender slot schedule uses `zc4`, `zc8`,
and `off4`, with orders `[zc4, zc8, off4]`, `[zc8, off4, zc4]`, and
`[off4, zc4, zc8]`. Use the same orders for the 32 KiB slot comparison, but do
not change the threshold label on its off control. Run the required `off8` row
as a separate three-round two-contender comparison against `zc8`, alternating
which contender leads and recording the resulting 2:1 lead allocation.
Also run a direct, separate copy-only layout comparison for every non-bulk
shape and declared concurrency: rounds `[off4, off8]`, `[off8, off4]`, and
`[off4, off8]`. Record the 2:1 lead allocation and compute `off8/off4` within
each matched round under the same section 8 throughput, CPU, and first/steady
latency gates. Do not infer this cost from the separate zero-copy comparisons
or reuse their off rows as matched copy-only measurements. The threshold
comparison is likewise a separate three-round two-contender comparison; its
off control is not part of that comparison. A larger contender
set runs enough rounds for a complete lead rotation. Run an `off4` opening and
closing drift bracket around each candidate set; bracket rows are excluded
from candidate ratios but a drift failure invalidates the set.

*(Amended 2026-09-10, B1.)* Bracket placement follows the predecessor
(ADR-0023, ADR-0024, `bench/threeway-rounds.sh` `BRACKET=`): in every round
the baseline contender runs first and again last, under `<baseline>last`,
around the rotated candidate set. Round drift is `last / first` on the
workload's raw rate — the `RESULT`-equivalent line, in the unit
`bench/threeway.sh` already assigns per mode (`:426-428`):

| Workload | Drift metric |
|---|---|
| bulk | MB/s |
| request/response (64 B, 16–128 KiB) | req/s |
| paced bursts; mixed-row victims | req/s |
| churn | conn/s |

computed per round, consistent with ADR-0010's per-round pairing. The limit
is **±10%**: a round whose bracket falls outside `[0.90, 1.10]` is `invalid`
for every candidate ratio it contains. Bracket rows never enter a candidate
median.

Provenance, kept separate: the predecessor established bracket *placement*
and the ±10% precedent for **bulk MB/s only**; it read an out-of-bracket
round's gaps against the bracket while leaving medians alone. The per-round
`invalid` consequence, and the req/s and conn/s mappings for
request/response, paced, mixed-victim and churn rows, are **this contract's
extension**, not predecessor evidence. Run exactly the
declared rows; do not replace invalid rounds or continue until a preferred
result appears.

A clean round requires every contender to have its required metrics, planned
sample count, zero generator errors, zero health-counter failures, and a live
proxy with a successful end-to-end exchange. Fewer than three clean matched
rounds leaves the comparison unestablished. Retain every attempted row, including invalid and
failed rows, with its reason.

For local loopback regression rows, use a 5-second warmup followed by a
30-second measurement. *(Amended 2026-09-10, B2.)* Exception: the mixed bulk
plus RR row follows section 4's FIN schedule and its 15-second victim
measurement window; it is listed below for its sample requirements only. The load schedule is fixed. Any first-exchange p99
used as an acceptance gate requires at least 100 first-exchange samples in
that row; otherwise the row is invalid for that gate (the required individual
64-byte deadline checks still apply). First samples may be collected by the
predeclared connection rotations, which must be recorded in the manifest:

| Shape | Concurrency and schedule | Required samples |
|---|---|---:|
| 64 B request/response | 16 closed-loop connections, no think time; reconnect as needed | at least 100 first exchanges plus at least 10,000 steady exchanges |
| 16, 32, 64, 128 KiB | 4 and 16 closed-loop connections, one exchange immediately after the prior one; reconnect as needed | at least 100 first exchanges and at least 10,000 steady exchanges per concurrency |
| paced bursts | 16 connections, 10 exchanges per burst, 1 ms between bursts, 1,000 bursts; rotate connections as needed | at least 100 first exchanges plus at least 10,000 exchanges |
| mixed bulk plus RR | 10 slow readers plus 16 independent 64 B victims, with the FIN schedule in section 4; rotate victims as needed | at least 100 first exchanges plus 10,000 steady victim exchanges |
| churn | 16 active slots continuously connect, send one 4-byte request, require the echo, issue FIN, require EOF, and close for 30 seconds | at least 10,000 completed connections or the row is invalid |

The 10 slow readers in the mixed row use the FIN recovery schedule in section
4. The 64 B row's first cohort is not warmed away. For every other row report
first and steady cohorts separately. Do not average quantiles across
processes; retain per-generator distributions and apply the existing
worst-generator/cohort convention.

*(Amended 2026-10-29, payoff-first.)* NIC efficiency is measured first, not
deferred: the separate, precommitted
[NIC payoff contract](2026-10-29-zero-copy-nic-payoff-contract.md) runs under
its own explicit authorization for one paid sitting, and the local safety,
memory, fallback, teardown, rollback, and non-bulk rows run only if its
payoff gate passes (§9 step N).
That contract must define the two-host image/kernel class,
proxy-worker, backend, generator, collector, NUMA, and NIC queue placement;
four connections per generator; 16 pinned generators; 1 GiB in each direction
per connection; full-transfer duration; named contenders; drift bracket; and
three-round lead rotation. Loopback bulk may report correctness and lifecycle
data but cannot satisfy or pre-approve the NIC efficiency gate.

## 8. Acceptance gates

### Verdict algebra

Every attempted row has exactly one status. `failed` means the row's required
provenance and measurements are complete, the scenario was armed, and a
product or safety gate was violated. `invalid` means the harness or evidence
is defective, such as dropped/clipped samples, missing attribution, CPU
migration, a failed drift bracket, or an incomplete required metric.
`unestablished` means the required scenario was not armed or could not be
observed, such as an unavailable kernel account/release probe or a constrained
case with no positive refusal. Neither `invalid` nor `unestablished` is a
pass, may enter a median, or supports promotion. Correct the cause and rerun
the predeclared row, retaining the original attempt and status. A valid row
with a product gate violation is not repaired by rerunning until it passes;
any rerun is a new declared attempt.

A harness-wide stall or missing attribution is `invalid`; an attributed proxy
stall with complete evidence is `failed`. A no-charge v6.12 `SENDMSG_ZC` cell
is `unestablished` for the refusal gate by design, while remaining required
provenance evidence for its separate byte-integrity and opcode claims.

### Safety and memory

Every valid safety row requires zero corrupt bytes, stale completions,
unexpected `io_errors`, `bundle_desync`, CQ overflow, and SQ full. The FIN row
requires all ten streams to complete byte-perfectly. The supported-capacity
rows require the shared unique-buffer union at or below 6,144, with both
directions and partial-prefix/after-pause ownership accounted for. The
exhaustion fixture is judged by its separate requirements in section 4.

### Unprivileged fallback

The constrained cases must refuse zero-copy positively and recover through
copying without errors. The provisioned case must have zero refusals. Matched
four/eight median CPU-per-byte and elapsed-time ratios must be at most 1.05.
The required identity, capability, limit, opcode, kernel, charge, and recovery
records must all be present.

### Teardown and rollback

After peer death, every valid row requires zero live connections, held buffers,
and held-chain bytes within 5 seconds, and process exit within 5 seconds in
rows where drain is expected to complete after peer death. Silent-peer rows
use the separate +15 second hard-stop and +30 second replacement contract.
Rollback must be observed through the real restart and readiness path, with a
byte-verified exchange afterward.

*(Amended 2026-09-10, B8.)* Two limits on what a pass here means, both
normative for how a PASS is reported:

- **The 5-second cleanup is a validation acceptance tolerance, not a kernel
  lifetime guarantee.** The kernel contracts note finds no teardown-time
  bound: `io_ring_exit_work` warns and waits rather than releasing live
  references. A pass states that lifecycle met the test tolerance in this
  validation profile; it may not be reported as "kernel or NIC production
  release always occurs within 5 s".
- **Loopback notification and pin-release timing is not proof of NIC-backed
  timing.** On loopback every zero-copy send is copied at local delivery
  (`skb_orphan_frags_rx` → `skb_copy_ubufs`, at a version-specific call
  site), so pins release at a different point than behind a NIC send queue.
  A loopback lifecycle pass is scoped to the loopback profile and does not
  transfer to the later NIC contract.

### Local non-bulk performance

For each non-bulk shape, the median paired throughput ratio must be at least
0.98 and CPU per completed operation at most 1.05 against its declared
baseline. Median paired first-exchange p99, steady p99, and steady p99.9 must
each be at most 1.05, with no valid round above 1.10 on any latency ratio.
Apply the same limits to independent victims in mixed traffic, then apply the absolute
64-byte rule or the larger-shape cluster rule as applicable.

### Targeted NIC bulk (operative in the NIC payoff contract)

*(Amended 2026-10-29, payoff-first.)* No row of this contract evaluates a NIC
efficiency gate. The gate is operative, with its numbers unchanged, in the
separately reviewed
[NIC payoff contract](2026-10-29-zero-copy-nic-payoff-contract.md), which runs
before this contract's rows: median paired MB/s per proxy CPU core for eight
slots at least 1.05 of four slots, with a positive efficiency gain in all three
rotated rounds, and median paired throughput at least 0.98. That contract
applies the same numbers to a secondary 32 KiB/eight configuration against
64 KiB/four, so that a primary failure cannot retire eight while its 32 KiB
configuration is unmeasured; that comparison is a joint threshold-and-slot
change and is attributed to neither variable (§1). Share and slot-loss metrics
explain engagement but are not the product payoff and cannot replace the
efficiency measurement. The payoff outcome decides whether this contract's
rows run at all (§9 step N).

A missing metric, unarmed scenario, clipped sample, severe-cluster violation,
generator failure, health-counter failure, or failed readiness/recovery
milestone leaves the affected row invalid or failed as specified above. It is
never converted to zero, omitted from the median, or used as evidence for
promotion. Passing these gates would still require a separately reviewed
product decision and does not itself authorize shipping or closing #77.

## 9. Review and execution order

*(Amended 2026-10-29, payoff-first.)* Steps keep their numbers, so references
such as "§9 step 3" (Task 4) keep their meaning, but they no longer run in
numeric order. Step 1 is complete. Step 2's first slice (PR #78) and two
Step 2B lanes (A8 in PR #80, the A7 foundation in PR #81) are merged. What
remains runs as **step N, then the rest of step 2, then steps 3 and 4**, with
step 5 standing throughout. Step N decides whether anything after it runs.

**Step N.** Review and precommit the
[NIC payoff contract](2026-10-29-zero-copy-nic-payoff-contract.md), complete
its off-rental rig patch, obtain explicit authorization for one paid sitting,
run it, and review the result under §8's verdict algebra. The contract's
ordered outcome rule decides the branch:

- **Payoff failed.** This supports retaining four. Write the separately
  reviewed product decision; the rest of step 2 and steps 3–4 do not run for
  issue #77.
- **Payoff pass.** The rest of step 2 resumes with 64 KiB/eight as the
  candidate. Shipping eight still needs steps 3–4 to pass and a separately
  reviewed product decision.
- **Joint-only payoff.** Eight pays only with a 32 KiB threshold. There is no
  verdict on slots alone; a reviewed amendment decides the next candidate.
- **Invalid or unestablished.** No verdict in either direction. Another
  sitting needs a reviewed amendment and a new authorization.

*(Outcome, 2026-10-30.)* Step N's sitting took branch 5, payoff failed.
ADR-0026 is the separately reviewed product decision, and the Step 2B lanes
below are superseded.

Until step N passes, the remaining Step 2B lanes (PRs #82–#87) stay draft,
unmerged and unchanged.

1. Review this contract against issue #77, ADR-0010, the zero-copy lifetime and
   accounting ADRs, and the kernel-version qualifications in the companion
   research note.
2. Implement only the missing off-rental instrumentation and evidence patch,
   with its own review. Do not alter defaults or dispatch performance rows in
   that patch.
3. Run the safety, memory, unprivileged, teardown, rollback, and local
   non-bulk rows on available Linux infrastructure. Record whether every
   scenario was actually armed.
4. Review those results. *(Amended 2026-10-29, payoff-first.)* Step N has
   already measured the NIC payoff. A further NIC sitting is needed only if the
   configuration under test changes, under its own reviewed contract and
   explicit authorization.
5. Keep issue #77 open, four slots as the interim default, zero-copy off by
   default, and the 64 KiB guidance unchanged unless a later separately
   reviewed decision says otherwise.
