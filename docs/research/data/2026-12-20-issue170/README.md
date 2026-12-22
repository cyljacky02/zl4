# #170: every due backend gets a bounded health-check turn (Process / Wire record)

Driver: [`test/wire/health_turns.py`](../../../../test/wire/health_turns.py),
launcher `test/wire/run-health-turns.sh`. Each row is a fresh network
namespace with only `lo` and a 32-port automatic range (40000-40031) set
inside it. Root only makes the namespace. The driver and zl4 run as uid 501
with no capabilities and `no_new_privs`, under `timeout --kill-after=5 90s`.
Every build and every row ran inside one hold of the guest's exclusive lock
(`flock -x -w 1200 /tmp/zl4-167-timing.lock`); the launchers inside got
`ZL4_TIMING_LOCK=none` or a private dummy lock, so the lock was never taken
twice. Zig 0.17.0, `zig build --release -Dcommit=<rev> -j1`, built on the guest
that ran it. Backends are real loopback sockets. A responsive backend's own
accepts witness each probe: the time it was accepted, and how long the prober
held it before closing it. zl4's `/metrics` and log are compared against those
accepts. Nothing was rented, no NIC or Issue 77 work was done, no guest-global
setting was changed, and nothing was written to a remote.

| Guest | Kernel | Boot id |
|---|---|---|
| `z149-next` | 6.18.68-061868-generic (recommended line) | `ee87f85e-cbb3-4693-b763-9cfcd5366afc` |
| `z156-floor` | 6.12.115+deb13.1-cloud-arm64 (kernel floor) | `7d8c4f7b-e26b-4c53-a16b-7c985cfe129b` |

Every run directory has `identity.txt` (time, `uname -a`, boot id, Zig,
tarball and binary digests, and the baseline binary digest when one ran).
`binaries.sha256` per guest lists every binary built there. Recount every
row with `python3 -B summarize.py --failed`. Its exit code checks that every
GREEN directory below passes and every RED directory fails.

## Replay

Run these on a guest from `~/z167-lab/170-inputs`, given `tree-<rev>.tgz`
(`git archive`). `guest-run.sh` builds the tree and runs the suites: `turns`,
`evidence` (#169), `unit` or `all`. With `BASELINE=<binary>` it first runs
the same driver against that binary. `session-merged.sh`, `session-evrep.sh`
and `session-mut2.sh` are the sessions behind the merged rows. Each was run
as `flock -x -w 1200 /tmp/zl4-167-timing.lock bash <session> <zig> <rev>`.

## Scenarios (`scenario:servers:listeners`)

- `many:fwd:BQ`, `many:rev:QB`: a busy listener with 400 backends. 320 are
  silent: a full accept queue drops the SYN, which the namespace's
  `TcpExt ListenDrops` counter confirms. 80 respond, where `i % 10` is 3 or 6,
  so the 257th backend responds in both orders. A quiet listener has one
  responsive backend, `health_interval 200ms`. The busy listener uses
  interval 1000 ms and timeout 700 ms. `rev` reverses the busy listener's
  servers, and `QB` declares the quiet listener first. The observation window
  is 4.5 s. The declared bound is ceil(401 / (256 - 2 + 1)) x 700 + 50 = 1450 ms.
- `scarce:fwd:BQ`, `scarce:rev:BQ`: three silent and three responsive
  backends (`SSSRRR` or reversed), interval 250 ms, timeout 200 ms. The
  running zl4's `RLIMIT_NOFILE` is lowered with `prlimit` so that exactly one
  descriptor is free. The precondition is that the sampled descriptor table
  is never above persistent + 1. The window is 4 s. Each `last_result_age_ms`
  is then compared with the time of the matching peer's last accept.
- `stop:fwd:BQ`, `stop:fwd:QB`, `stop:rev:B`: a busy listener with 20 silent
  backends and one responsive backend, timeout 3 s, interval 5 s, with or
  without a quiet listener. SIGTERM arrives 1 s in, while the silent checks
  are waiting. In `B` no other check is due to wake the checker.

## Results

GREEN is the candidate; RED is the same driver against the baseline binary.

| Build | Guest | many fwd/rev | scarce fwd/rev | stop BQ/QB/B | #169 rows (evidence ABC/CBA, descriptors, sendres) | unit |
|---|---|---|---|---|---|---|
| `ec2db20` integration (RED, driver `8c0bf80`, first attempt) | floor | FAIL | FAIL | FAIL (2 rows) | n/a | n/a |
| `ec2db20` (RED, driver `29b3332`/`393dc21`) | both | FAIL | FAIL | FAIL | n/a | n/a |
| `29b3332` fix | floor | PASS | PASS / FAIL (driver: age witness, below) | PASS (2 rows) | PASS | exit 0 |
| `fd85797` (driver only) | floor | PASS | PASS | PASS (2 rows) | n/a | n/a |
| `fd85797` | recommended | PASS | PASS | PASS (2 rows) | evidence FAIL (driver, below), others PASS | exit 0 |
| `393dc21` | both | PASS | PASS | PASS | floor PASS; recommended evidence FAIL (driver, below) | exit 0 |
| `ac4757f` latest integration (RED) | both | FAIL | FAIL | FAIL | PASS x3 repeats | n/a |
| **`93e633b`** = fix merged with `ac4757f` | both | **PASS** | **PASS** | **PASS** | **PASS**, and evidence ABC/CBA PASS x3 more | **exit 0** |

Baseline (`ac4757f`) vs merged candidate (`93e633b`), both guests:

| Witness | Baseline | Candidate |
|---|---|---|
| 257th backend, first probe after start | never (all 29 responsive backends past position 256 got 0 probes) | 0-1 ms |
| Longest gap without a probe, any responsive busy backend | 4.5 s (whole window) | 1408-1429 ms (bound 2600) |
| Quiet listener, probes in 4.5 s / longest gap | 9 / 825-830 ms | 23 / 209-210 ms |
| Peer-observed hold of a settled probe | 711-714 ms (until the batch's last timeout) | 2-5 ms |
| `zl4_health_turn_wait_max_ms` busy / quiet | absent | 700-711 / 8-12 ms |
| scarce fwd: probes of the responsive backends | 0 / 0 / 0 | 5 / 5 / 5 |
| scarce rev: probes of the responsive backends | 15 / 0 / 0 | 7 / 7 / 7 |
| scarce: late turns, longest turn wait | absent | 6-7 per backend, 402-610 ms (> 250) |
| stop: exit after SIGTERM | 2053-2070 ms | 10-31 ms |
| stop BQ: probe accepted after `shutting down` | yes, at +2002/+2010 ms | none |

The responsive backends' fail count stays 0 under scarcity, none is logged
DOWN, and the metric age matches the peer's last accept to within 60 ms. The
silent backends' results are real timeouts. No backend has a pass it was
never probed for.

Directories: `z156-floor/170-merged-93e633b-1797772203-321820`,
`z149-next/170-merged-93e633b-1797772203-173017` (`out-turns` GREEN,
`out-red-turns` RED against `ac4757f`, `out-evidence` #169 rows,
`unit-tests.txt`), and the repeats in `*/170-evrep-1797772351-322945` and
`*/170-evrep-1797772352-174109`.

## Negative controls

- Every baseline row fails: `ec2db20` and `ac4757f` on both kernels.
- Mutants of `src/health.zig`, applied to `93e633b` and earlier to the
  identical `src/health.zig` of `fd85797`/`393dc21`, on the floor (diffs in
  `mutants/`). Each one fails the row built to catch it:
  - `noreserve` (no per-listener slot): `many` fwd and rev fail, because
    the quiet listener's longest gap is 800-808 ms and its turn wait
    608-708 ms.
  - `declorder` (declaration order instead of oldest first): `scarce:fwd`
    fails with 0/0/0 probes. `scarce:rev` passes, because there the
    responsive backends come first anyway.
  - `nointerrupt` (no 50 ms cap on the wait): `stop:rev:B` fails (2003 ms).
    `BQ` and `QB` pass, because the quiet listener's due times wake the
    checker. This is why the `B` row exists.
- The changed #169 driver still fails pre-#169 `dba2290`, on all four rows
  (`z156-floor/170-base-dba2290-*/out-evidence-newdriver`). The failures
  include the original counterexample, "no false DOWN for C".

## The #169 driver changes, and why

On z149-next, `fd85797` and `393dc21` failed `evidence:ABC`/`CBA` (5 of 6
repeats), while `ec2db20` passed (6 of 6). In every failed row, C's peer had
accepted real probes during the window that should have been unissuable, from
a port the harness did not hold. `170-diag1` records the state of the
unheld tuple from `ss` at the end of the hold: `[40024, 'TIME-WAIT']`. The
harness took that port 722 ms into the window. The precondition had been
checked only once, after a quiet period of 1.2 s. Loopback `tcp_tw_reuse`
can keep a TIME_WAIT tuple from being reused for longer than that. The probe
that went out was real, and so was zl4's pass. The checker's new timing
exposed the gap. Two driver changes:

1. Keep holding through the window. The quiet period is 2.5 s, and any tuple
   that becomes free during the window is taken (`regrabbed_ms` and the `ss`
   states are in the row details). `393dc21`.
2. Count "named once per episode", "went stale" and "fresh again" within the
   window's episode (everything since C's last real result), not over the
   whole log. A real pass while the ports are still being taken ends an
   earlier episode. The baseline also showed this once: `ec2db20` failed
   exactly these three checks in `z156-floor/170-evrep-1797771836-321415/base-r1/evidence-CBA`.
   `8b571eb`.

After both changes, `ac4757f` and `93e633b` pass evidence ABC/CBA 3 of 3 on
each guest, and `dba2290` still fails.

## Preserved failed attempts

- `z156-floor/170-red-ec2db20-1797770520-311469`: the build failed because
  `zig build` rejects `--global-cache-dir` (`ZIG_GLOBAL_CACHE_DIR` is used
  since).
- `z156-floor/170-red-ec2db20-1797770539-311529`: the first RED, with driver
  faults. The scarce limit was measured while the baseline's batch still
  held its descriptors (`max_seen 16`). The stop rows counted probes at
  close, not at accept. The behaviour checks failed as designed.
- `z156-floor/170-green1-*/out-turns/scarce-rev-BQ`: the age witness compared
  against completed probes only, and the scrape overlapped the probes that
  start once the limit is restored (`fd85797` fixed this).
- `z149-next/170-green-fd85797-*/out-evidence`, `170-evrep-1797771486-*`,
  `170-final-393dc21-*/out-evidence`, `170-evrep-1797771842-*` and
  `170-diag1`: the #169 precondition gap described above.
- `z156-floor/170-mut-noreserve-1797771239-*`: the mutant did not compile
  (unused parameter). `170-mut-*-93e633b-1797772486-*`: the guest has no
  `patch`, so no tree was made. The mutant trees were then built on the host.

- `29b3332` to `93e633b` (and their tarballs) also carry
  `test/wire/__pycache__/*.pyc`, which `python3 -m py_compile` wrote on the
  host. Nothing reads them, because the drivers run with `python3 -IuB`.
  `dba072c` removes them.

## Not shown

- Two arm64 VMs, single runs per row except the evidence repeats. No x86_64.
- The bound is checked at one geometry (401 targets, 2 listeners, 700 ms),
  not swept.
- A late answer is excluded by construction: the socket closes at its
  deadline, and a target has at most one check in flight. Its witnesses are
  #169's exact rise count and the absence of passes at silent backends. No
  row sends a SYN-ACK after the deadline.
  *(Corrected 2026-12-22: true of the rows recorded here, not of #170's
  later rows. `late` completes the handshake, SYN-ACK included, only after
  the deadline while the proxy is paused; `paused` and `greeting` complete
  it in time but are looked at after the deadline, `greeting` with a
  banner sent after it. Their records are
  [`../2026-12-20-issue170-clock/`](../2026-12-20-issue170-clock/README.md)
  and [`../2026-12-20-issue170-honesty/`](../2026-12-20-issue170-honesty/README.md).
  The statement above about a late answer, and the record, are otherwise
  left as they were.)*
- No real data-path overload competes for the checker's descriptors. Only
  the RLIMIT emulates that.
- The #162 native UDP candidate is not ported. It stays a separate patch on
  `91636a3`
  ([`../2026-12-20-issue169/native-udp-162/`](../2026-12-20-issue169/native-udp-162/README.md)),
  and its recipe still yields tree `2a91888930412ec7ae9988c80392f4c80291bdef`
  with patch sha256 `92cfcf11...`. Its batch checker has the same 256-batch
  starvation.
