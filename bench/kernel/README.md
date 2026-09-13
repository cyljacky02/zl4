# Narrow source resolver and capture adapter

These standard-library Python tools implement candidate resolution and bounded raw
capture, offline charged-page ledger reconciliation, and optional child correlation;
not semantic qualification, live probe acceptance, pressure testing, A7 integration,
or Task 4. `qualification.zig`
remains declaration-only. No matched profile or offsets are shipped. Synthetic
fixtures are never default-trusted. The caller supplies the SHA256 of a profile
approved outside this tool: a self-authored hash is not independent review.

```
python3 bench/kernel/resolve.py --help
python3 bench/kernel/collect.py --help
python3 -m unittest discover -s bench/kernel -p 'test_*.py'
```

Every input/output path is absolute. Each output directory must be new.
Resolution is preflight-only, including when `--preflight` is omitted:

```
python3 bench/kernel/resolve.py --preflight --image /absolute/vmlinux \
  --debug /absolute/vmlinux.debug --source /absolute/kernel-source \
  --profile /absolute/reviewed.json --profile-sha256 REVIEWED_SHA256 \
  --output /absolute/new-resolution
python3 bench/kernel/collect.py --preflight --resolved /absolute/new-resolution \
  --profile-sha256 REVIEWED_SHA256 --runtime-image /absolute/vmlinux \
  --output /absolute/new-preflight
```

Removing collector `--preflight` installs probes and captures for `--seconds`
(default 1, maximum 300). This is a capture interface for a separately authorized
correctness test, **not permission to run**. Capture-only diagnostics never create
an attempt context or `terminal.json`. Optional attempt mode uses `--selftest-child`
and an externally pinned `--child-sha256`, plus all three of
`--normalization-profile`, `--normalization-sha256`, and `--attempt-id`.
`--preflight` cannot be combined with attempt execution. No output can claim live
acceptance; `acceptance=not-established` remains true even after child correlation.

## Reviewed profile v1 (no trusted example)

Required top-level JSON fields:

- `version: 1`, `build_id` (lowercase GNU build ID), `source_mode` (`upstream` or
  `vendor`), `source_identity` (exact upstream commit/tag or source package).
- `source_binding`, `accounting_audit`, `config`: each `{path, sha256}` naming an
  absolute file. `vendor_audit` with that same shape is mandatory for vendor
  kernels. The audit must establish source-to-image/config binding and actual
  opcode coverage; hashing an arbitrary statement is not authentication.
- `sources`: nonempty list of `{file, sha256}`; file is source-root-relative.
  Include all source files used by sites, including headers with inline helpers.
- `opcode_coverage`: exactly `SEND_ZC`, `SENDMSG_ZC`.
- `coverage_review`: nonempty written explanations under
  `parent_notification_binding`, `sendmsg_imported_length_not_sqe_len`,
  `account_refusal_and_committed_accumulation`, `every_linked_unaccount`,
  `every_linked_retirement`. These are review text, not measured Booleans.
- `sites`: object keyed by unique source-site name. Each entry has `role`,
  `source_file`, `location` (`function:relative-line`), `rationale`, and
  `operands` mapping event field names to perf DWARF source expressions. Multiple
  named sites may share a role: use separate sites for distinct opcode paths,
  refusal/success branches, inline callers, and relevant control-flow edges.
  A role name alone does not prove control-flow coverage.
- `review`: `kind: "human-reviewed-kernel"`, nonempty `reviewer`, `reference`,
  `instruction_sha256`, and `definition_sha256` mapping **every site name** to
  its reviewed generated-definition digest. `kind: "synthetic"` cannot arm.

Required roles and minimum fields (extra named operands are retained):

| Role | Fields |
|---|---|
| binding | parent, opcode, user_data, notif |
| imported_length | parent, notif, imported_length |
| account_entry | notif, requested_pages, accumulated_pages |
| account_outcome | notif, result, accumulated_pages |
| commit | notif, accumulated_pages |
| unaccount_loop | notif, next, accumulated_pages |
| retirement_loop | notif, next |

SENDMSG imported byte length must be observed after import, never `SQE.len`
(the latter is not its payload length). Outcome sites must distinguish refusal
from successful committed **accumulated** charge. Release and retirement sites
must execute for **every node** of linked notification chains, not only the
head. The review must explain parent/opcode/user_data-to-notification binding,
retries and lifetime reuse, and expected no-charge opcode paths on the exact
source version. These cannot be proved by a generic declaration validator.

The resolver invokes `perf probe --vmlinux DEBUG --source SOURCE --definition
NAME=FUNCTION@FILE:LINE FIELD=EXPRESSION ...` for each named site. All returned
inline definitions are retained in order; duplicate or malformed definitions,
missing fields, and optimized-out/unavailable diagnostics fail closed. No
instruction offsets are guessed. Perf definition output must use tracefs
`p:`/`r:` syntax; other tool-version formats block rather than being guessed.

A first resolution with unmatched review hashes intentionally exits 3 but saves
all candidates. Review the **complete** `objdump -drw` disassembly and each
candidate's control-flow location and register/stack fetch expressions against
the supplied source. `instruction_sha256` is the SHA256 of exact disassembly
stdout (including its image pathname); definition digests are SHA256 of each
site's definition string list serialized by `resolve.encoded` (sorted JSON keys,
indent 2, trailing newline). Update the external reviewed profile only after
that review, record its new trust-anchor hash, and resolve into a fresh directory.
The collector rehashes source/audits/images and recomputes disassembly before ARM.
Generated candidates by themselves never carry semantic qualification.

## Collection and failure contract

Runtime binding checks both the supplied boot ELF hash/build ID and the running
kernel GNU build ID read directly from `/sys/kernel/notes`. It archives the boot
ID, tracefs state, formats, tool versions, every command/exit/stdout/stderr,
`perf.data`, `perf script -D` output, and kprobe hit/miss counters. Preflight tests
actual system-wide `perf stat` access; it does not infer access from root or
capability masks. Source matching still depends on authenticated external review;
these tools cannot authenticate a malicious privileged host.

Events use an unpredictable UUID in **both** group and event names, absence
checks before each single-command append, and no force/overwrite option. Only
attempted owned events are removed individually in reverse order; partial setup
and cleanup failures are retained. Never truncate tracefs controls or remove a
wildcard group. Tracefs itself provides no compare-and-create transaction against
a hostile concurrent privileged writer; such a host is outside this tool's trust
boundary. A detected preexisting name is left untouched.

Perf recording is system-wide `-a`, `--clockid mono`, without release-PID filters.
This retains workqueue/remote-task releases. Raw formats and raw loss records are
kept; recorder stderr is archived as `perf.stderr` and checked before
completion, so any reported lost/dropped record there (or in raw/export output),
missing raw data, missing kprobe counter, or nonzero owned miss count prevents
capture success. No samples or incomplete
normalization is retained as an unestablished capture-only diagnostic, not parser
corruption. Capture completion still says nothing about completeness of site
semantics or live known-length self-test acceptance.

Exit classes: 2 `environment-capability-blocker` (missing tools, access or
attach capability); 3 `unqualified-sites/evidence-prerequisite-blocker` (missing
or mismatched source/image/review, unresolved operands); 4 `observation-failure`
(capture/loss/output/cleanup). Zero means only the named tool phase completed.
`status.json` is a phase diagnostic, not attempt completion authority. Linux also
syncs directory entries. Attempt mode generates a cryptographic nonce and typed
in-memory envelope immediately after parsing, before output creation or preflight.
One command-owned terminalization follows all resource cleanup. `attempt.json`
and single-write `attempt-material.json` always say `attempt_complete=false`.
The terminal marker's material hash binds every archived evidence/input hash.
Readers must use `attempt.read_terminal()`: missing, changed, pending or locked
publication means incomplete. Publisher and reader coordinate through the stable
`terminal.lock` OS lock (never remove that file); readers acquire it nonblocking,
so even a reader invoked during the publisher's last fsync returns incomplete
rather than waiting. Linux uses `flock`; Windows tests use an exclusive byte lock.

Before terminal rename, publication writes/fsyncs `terminal.pending` and syncs the
directory. After rename it syncs the directory again, then removes pending and
syncs once more, still holding the lock. A reported publication error restores
and syncs pending before releasing the lock; readers in fresh processes also
refuse that poison. Terminal bytes may remain for diagnosis, not rollback.
If storage refuses poison recovery too, durable failure recording cannot be
promised. Windows directory sync remains a no-op: portable tests do not prove
Linux or power-loss durability.

Crash semantics are deliberately narrower than rollback: pending surviving a
crash means incomplete; a crash after pending removal can expose completion
because the terminal was already durably published before that removal. The OS
releases the dead publisher's lock. No guarantee that every crash or failed fsync
rolls publication back is claimed. Process-exit and injected-failure fixtures
exercise these boundaries, not arbitrary filesystem/power-loss recovery.
Intermediates alone never confer completion.
Asynchronous release/retirement lineage is retained
by notification/allocation epoch and bounded MONOTONIC capture time; the terminal
marker does not collapse that lineage into child-local execution. A filesystem refusing writes cannot promise a
durable terminal record: stderr and exit 4 report that condition. Fresh output
creation failure also exits 4 without overwriting another attempt.

Typed causes map implementation/observation/cleanup defects to `invalid`; missing
child images, missing child qualification, and unavailable child launch are
explicit unestablished causes alongside unavailable environment/qualification;
complete armed gate violations map to `failed`, with invalid precedence. Completed local correlation itself remains
`unestablished` for live qualification: these tools never publish contract `pass`.

## Helper and attempt lifecycle (local uncommitted follow-up)

`processes.py` now backs resolver/collector helper execution. Helpers have a
finite deadline, a 64 MiB combined retained-output cap, temporary-file-backed
output, and bounded TERM/KILL/reap waits. On POSIX, nonblocking pipes drain both
streams; cleanup signals the private process group even after its leader exits.
Timeouts/output overflow retain captured prefixes and an explicit command error,
classified as observation failure, never clean capture. Windows uses temporary
files and child-only cleanup: it does not establish descendant-tree cleanup, and
file writes can exceed the output cap between polls (returned bytes stay capped).

`attempt.supervise()` owns bounded perf/child sessions and pipes. It requests perf
recording disabled, sends `enable\\n`, requires exact `ack\\n\\0` before child launch,
then waits for the child ready record and verifies live proc PID/TID start times,
executable device/inode/hash, and namespaces before granting `start\\n`. Every
planned probe is passed as `-e`, including optional child mode. The fixed post-child
tail precedes SIGINT perf flush/shutdown; cleanup errors cannot become warnings.

The child confirms nonce and PID/TID in every raw envelope. Parent-owned channel
identity and observed process incarnation/binary/lifetime enclose each parsed SQE
and result; raw provenance is retained. `ledger.reconcile_child()` requires explicit
expected nonce and correlation context. `reconcile_operations()` is only unbound
algebra and cannot return `child_reconciled`. The v2 profile grammar and nanosecond
parser are implemented but no live-qualified source/site profile is supplied.

Correlation is not source authentication. Kernel samples do not contain the nonce
or proc starttime. Creator-context events must match the verified PID/TID inside
the corresponding operation lifetime. Unaccount/retirement may run elsewhere or
later: actual context is retained and joined by bound notification/allocation epoch
within the captured tail. These are distinct synchronous and asynchronous
correlation classes: no asynchronous event creates a notification identity, and
retirement requires prior outstanding state from this child's bound operation.
After-tail, foreign-epoch, duplicate, and unresolved lifecycle records cannot
complete reconciliation. Neither class establishes live qualification.

The default attempt budget is 30 seconds including its one-second tail;
capture-only retains a one-second default. Attempt budgets at or below the tail
are rejected before starting the collector.

Local Windows tests: 103 discovered, 95 passed, 8 skipped. Full command orchestration
uses synthetic transport but real normalization, child parsing, ledger and terminal
publication. Fault tests retain the original nonce through setup, enable, launch,
capture, ledger and publication failures. Additional regressions exercise the actual
Popen exception seam, fresh-process poison reads, nonblocking readers during final
fsync, all five directory-sync boundaries, and publisher process death.
Four Linux-only harmless pipe/process
supervision fixtures and existing POSIX fixtures have not run on this host.
See `../EVIDENCE.md` for current implementation limits and verification commands.

## Send correctness child build wiring

`zig build test-evidence` runs the child's portable `accounting` and `protocol` tests.
`test-compile` explicitly compiles its target tests and Linux executable.
`zig build kernel-send-selftest -Dtarget=x86_64-linux` installs
`zig-out/bin/kernel-send-selftest`; on a Linux host this step also runs
`--selftest`. Aggregate `test` runs the executable on Linux, not its stdout-
emitting runtime fixture through zig test's `--listen` protocol. On Windows it
never executes the Linux child. Missing live capabilities fail, never skip.
The child emits JSONL on stdout for the existing outer log collector; no charged
pages or full live probe self-test are claimed by that send correctness run.
