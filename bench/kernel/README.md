# Narrow source resolver and capture adapter

These standard-library Python tools implement candidate resolution and bounded raw
capture, not semantic qualification, charged-page reconciliation, a live probe
self-test, pressure testing, A7 integration, or Task 4. `qualification.zig`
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
correctness test, **not permission to run**. There is no child orchestration yet.
The separately implemented `selftest.zig` send child is not launched by Python.
No output can claim `live_selftest=passed`; all status records say `not-run` and
`acceptance=not-established`, including the successful raw-capture terminal state.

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
kept; any reported lost/dropped record, missing raw data, missing kprobe counter,
nonzero owned miss count, or no samples prevents capture success. Capture success
still says nothing about completeness of site semantics, matched notifications,
or known-length self-test acceptance. Full reconciliation remains next work.

Exit classes: 2 `environment-capability-blocker` (missing tools, access or
attach capability); 3 `unqualified-sites/evidence-prerequisite-blocker` (missing
or mismatched source/image/review, unresolved operands); 4 `observation-failure`
(capture/loss/output/cleanup). Zero means only the named tool phase completed.
Every started attempt gets an fsynced, atomically replaced `status.json`; Linux
also fsyncs its directory. SIGKILL/power loss can leave `started`/`armed`, never
success. A filesystem that refuses writes cannot be promised a durable terminal
record: stderr and exit 4 report that condition. Fresh output creation failure
also exits 4 without overwriting another attempt.

## Send correctness child build wiring

`zig build test-evidence` runs only the child's portable `accounting` tests.
`test-compile` explicitly compiles its target tests and Linux executable.
`zig build kernel-send-selftest -Dtarget=x86_64-linux` installs
`zig-out/bin/kernel-send-selftest`; on a Linux host this step also runs
`--selftest`. Aggregate `test` runs the executable on Linux, not its stdout-
emitting runtime fixture through zig test's `--listen` protocol. On Windows it
never executes the Linux child. Missing live capabilities fail, never skip.
The child emits JSONL on stdout for the existing outer log collector; no charged
pages or full live probe self-test are claimed by that send correctness run.
