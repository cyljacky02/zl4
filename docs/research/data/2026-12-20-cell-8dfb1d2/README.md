# #167 first-five-slice lab checkpoint at `8dfb1d2`

An independent lab rerun of the five merged #167 slices (#168, #174, #188,
#189, #192) at integration commit `8dfb1d2`, on one guest, from one build.
It ran on 2026-12-20 between 17:52 and 18:00 +08. **This is a lab checkpoint.
It is not release qualification:** there is no x86_64 release-lane dry run,
no z156-floor run, and no Zig unit suites.

## Identity

| Item | Value | File |
|---|---|---|
| Guest, kernel | z149-next, `6.18.68-061868-generic` aarch64 | `identity/build.log` |
| Boot id | `ee87f85e-cbb3-4693-b763-9cfcd5366afc`, checked again before each phase | `console/*.console` |
| Source | `git archive --prefix=src/ 8dfb1d2`, sha256 `ffdc639d0657cdb4…c467`, `get-tar-commit-id` = `8dfb1d20ee5b20cb7aab4a92bc64242b7d6afd81` | `identity/build.log` |
| Build | Zig 0.17.0, `-j1 --release -Dtarget=aarch64-linux -Dcpu=baseline -Dcommit=8dfb1d20ee5b`, rc 0, 8 s, lowest MemAvailable 2,199 MiB | `identity/build.log`, `identity/mem.log` |
| Binary | sha256 `52a344b88f0fc7505f688aaebfb99d5a665b908dde79f1b6c33e176e25f3323c`, a static aarch64 ELF; `-V` prints `zl4 1.0.0-beta.1 (8dfb1d20ee5b) -Dtarget=aarch64-linux.5.10...7.2-musl` | `identity/binary.*` |
| Phase exit codes | p174 p168 p188 p189 p192 p168a p189b: all 0 | `identity/phases.rc` |

Every row that names a binary names `52a344b8…` (121 rows). No row names any
other binary (`summary.txt`, last two lines).

## Results

These are recounted from the row contents by `replay/summarise.py`, not taken
from exit codes. Its output is in `summary.txt`.

| Slice | Driver | Rows | Result |
|---|---|---|---|
| #174 | `test/wire/plan_wire.sh`, all cases | `rows/p174-rows.jsonl` | 28/28 pass |
| #168 | `udp_source_exhaustion.sh small`, both orders | `rows/p168-small.jsonl` | 2/2, 17/17 checks each |
| #168 | `udp_source_exhaustion.sh actual` (28,232 ports), both orders | `rows/p168-actual.jsonl` | 2/2, 17/17 checks each |
| #188 | `udp_accounting.sh`, 8 cases | `rows/p188-accounting.jsonl` | 8/8; `kernel` and `unknown` saw 297 `/proc` drops in each direction |
| #188 | `udp_local_refusals.sh` | `rows/p188-refusals.jsonl` | 1/1, 19/19 checks |
| #189 | `control_retirement.sh --rounds 3` | `rows/p189-r3.jsonl` | 18/18, 0 violations, 0 precondition failures |
| #189 | `control_retirement.sh --rounds 10` | `rows/p189-r10.jsonl` | 60/60, 0 violations, scanner controls OK |
| #192 | `.github/wire-lane.sh`, lab manifest `lab-6.18.68.tsv` | `p192/` | 7 attempts, sealed by `SHA256SUMS` |
| #192 | `.github/release-gate.py`, this candidate and revision | `p192-gate.txt` | exit 0: "1 lanes, 7 cases, 7 attempts" |
| #192 | the same gate, parent revision `c58cb7a` | `p192-gate-neg-rev.txt` | exit 1, as expected |

No regressions against the per-slice records.

## What kind of evidence each row is

- **True receipts.** These are the unmodified candidate binary serving or
  refusing real sockets in a fresh netns that had only `lo`, and the outcome
  was observed: the #174 `serve`, `refuse` and `timing` cases, #168 both
  widths, #188 `cohort`, `local_connect`, `delayed` and the local refusals,
  #189 `idle`, `traffic`, `window`, `refuse` and `delay`, and the #192
  `tcp.bytes-and-eof`, `udp.exact-recipient` and
  `udp.established-under-port-exhaustion` attempts.
- **Expected negative controls.** Each of these is constructed to fail, and it
  passes only when the failure is reported:
  - the four #192 `control.planted-*` attempts, each of which named its own
    fault;
  - #189 `withhold`, which must fail-stop (10/10 and 3/3). Exit 0 there would
    be a false green;
  - the #192 gate run with the wrong revision, which refused every attempt
    for the wrong revision and binary identity;
  - the #188 injected faults `fail_up`, `fail_down`, `unreachable`, `kernel`
    and `unknown`.
- **Synthetic or reduced.** The #168 `small` width narrows the netns port
  range to 40000-40031, and that range exists only inside the namespace. The
  #174 `plan_only` case plans without serving. `optional_kernel` runs on 6.18
  only. The gate's synthetic fixtures (`.github/release-gate-test.sh`) were
  not run.

## Not done

- The x86_64 release-lane dry run (`.github/release-evidence.tsv`) and the
  z156-floor (6.12) rerun.
- The Zig unit suites, and the #188 false-completion mutant (it needs a
  second build).

## Redaction and replay

Absolute guest paths in the rows, consoles and scripts are replaced with
`$RUN` (the run directory, `~/z167-lab/8df-recheck-1797760376` on the guest)
and `$ZIG` (the Zig 0.17.0 binary). Nothing else was changed.
`identity/pre-redaction.sha256` holds the hashes of the files before
redaction. The `p192/` lane and its `SHA256SUMS` contain no paths and are
byte-identical to the originals. The source tarball, the checkout, the binary
and the build cache are not committed.

To replay on the guest, run `bash replay/build.sh $RUN` (`$RUN` must contain
the `git archive` tarball), and then
`bash replay/all.sh $RUN p174 p168 p168a p188 p189 p189b p192`. `run.sh`
refuses to run if the binary hash, the kernel or the boot id differs.

Host-side checks on this directory (offline, no guest access):

- `cd p192 && shasum -a 256 -c SHA256SUMS`: 7/7 OK.
- `.github/release-gate.py` at `8dfb1d2`, run on a copy of `p192/` against the
  host copy of the binary: exit 0 with the same line as `p192-gate.txt`. With
  revision `c58cb7a` it exits 1.
- `replay/summarise.py` on the redacted rows, arranged in the guest's layout,
  reproduces `summary.txt` byte for byte.
- `git archive --prefix=src/ 8dfb1d2 | sha256sum` gives `ffdc639d…c467`.

Related records: [#168](../2026-12-20-issue168/README.md),
[#174](../2026-12-20-plan-174/README.md),
[#188](../2026-12-20-issue188/README.md),
[#189](../2026-12-20-issue189/README.md),
[#192](../2026-12-20-release-gate/README.md), and the
[lab manifest](../2026-12-20-release-gate/live/cross-6.18.68/lab-6.18.68.tsv).
