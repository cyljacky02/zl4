# Merge receipts: #174 (pidfd runner) and #181 (cell declarations) on ec2db20

Merge order on `ec2db20`:

1. `--no-ff 3b6a2e0` (#174) gives `2c8ee0a`.
2. `--no-ff cc3e055` (#181) gives `4ffc3f6`.
3. A fix commit gives `2535dc4`.

Both merges were textually clean. `.gitattributes` was the only file both sides touched. `src/` at `2535dc4` is byte-identical to `cc3e055`, which already contained integration `234b38d` (#175 descriptor raise, #169 health registry). Every file under `docs/research/data/` that either side added is byte-identical to that side's blob. No sealed raw file was edited.

## Defect the merge exposed (semantic, not textual)

#181's `cell_wire.Proxy.launch` handles the `nofile` path, which the cases `cells_capacity`, `cells_with_health`, `receipts_nofile`, `receipts_blind` and `receipts_aux` use. This launch was a copy of the pre-#174 runner. It took strace's first child to be the proxy. At the merged harness `4ffc3f6`:

- Every `stop()` raises `AttributeError` (`no attribute 'inner'` or `'run'`), so all 5 cases are `error` rows (`cell-red/`). No signal is sent on that path.
- `.pid` is not reliably the proxy, according to `pick.jsonl` and the independent `/proc` observer in `scripts/cell_pick.py`:
  - Unpinned: 20/20 picks were observed while the process was still `/usr/bin/setpriv`, before exec.
  - Driver pinned to CPU 3: 6/20 picks were a strace probe child (strace+1, already gone, `FileNotFoundError`).
  - Consequence: before this fix, `receipts_nofile` and `receipts_aux` read `/proc/<pid>/limits` and `/proc/<pid>/fd` of such a pid.

Fix in `2535dc4`:

- `plan_wire.Proxy.launch` gains `trace=`, `strace_args=` and `preexec_fn=`.
- `cell_wire` uses it, so the proxy is identified by exe+argv and parent, and held by a pidfd.
- `cell_wire` rows now carry `runner_audit()`, as plan_wire and endpoint_claim rows do.

## Lane

Script: `scripts/lane.sh`. Host: z149-next, `6.18.68-061868-generic` aarch64, boot `ee87f85e-cbb3-4693-b763-9cfcd5366afc`, strace 6.19.

- Each invocation held one exclusive `flock -x -w 1200 /tmp/zl4-167-timing.lock`. Runners got `ZL4_TIMING_LOCK=none`, so locks never nested.
- Wire and unit ran as two consecutive invocations, so the lock was not held for the length of the unit suite.
- Build: Zig 0.17.0 `build -j1 --release -Dcommit=2535dc4`, giving zl4 sha256 `654677eb…`. `fmt --check` exit 0.
- Every proxy ran unprivileged: uid 501, no capabilities, no-new-privs, a fresh netns and a `timeout` watchdog.
- `reuse` ran in a userns created by uid 501.
- The host `ip_local_port_range` stayed `32768 60999`. No guest-global change.
- Driver sha256s in each `identity*.txt` equal the `2535dc4` blobs:
  - cell_wire.py `587a1661…`
  - plan_wire.py `e547ebaf…`
  - endpoint_claim.py `ee28dd16…`
  - runner_check.py `38c85618…`
- The pre-fix harness `4ffc3f6` has cell_wire.py `ea12319a…`.

| Suite | Result | Runner audit (launches / identified / unidentified at stop / unstopped / leftovers) |
|---|---|---|
| #181 `cell_wire.sh`, all cases | 24/24 pass | 24 / 16 / 0 / 0 / 0. The 8 unidentified launches were refusals that exited before identification and needed no signal. |
| #174 `plan_wire.sh`, all cases | 28/28 pass | 28 / 17 / 0 / 0 / 0 |
| #175 `endpoint_claim.sh`, all cases | 16/16 pass | 62 / 61 / 0 / 0 / 0 |
| #174 `runner_check` on merged plan_wire.py | pick 20, pick `--cpu 3` 20, reuse 20, orphan 20 (driver SIGKILLed): all pass. 0 wrong picks, 0 decoys harmed. | n/a |
| cell_wire rlimit launch, `cell_pick.py`, `2535dc4` | unpinned 40 and CPU 3 40: 0 wrong, all exit 0, every pick strace+2 = zl4, soft limit 128 | 80 / 80 / 0 / 0 / 0, all `TERM` |
| cell_wire rlimit launch, `cell_pick.py`, `4ffc3f6` (RED) | unpinned 20/20 wrong (setpriv, pre-exec); CPU 3 6/20 wrong (probe), 20/20 stop raised | runner not used |
| #181 nofile cases, `4ffc3f6` harness (RED) | 5/5 `error` (`AttributeError`) | n/a |
| #175 `nofile_live.py` (from `2026-12-20-issue175-merge`) | `32 max 48` serves 48/48, rc 0, soft raised to 524288. `32 32 48` refuses with MFILE claim line, rc 1. Both pass. | n/a |
| `-t` over `zl4.conf.example` and `bench/conf/*.conf` | zl4 configs exit 0. The two nginx configs exit 2 (not zl4 syntax). | n/a |
| Full unit suite, in netns, unprivileged | `35/35 steps succeeded; 1333/1425 tests passed (92 skipped)` | n/a |

The counts are the same as #181's integrated z149-next record `../2026-12-20-cell-181/z149-next/full-4bde01c`: wire 24, plan 28, claim 16, and the same unit summary.

Files:
- `z149-next/wire-2535dc4/`: rows, identities, summaries and stderr for every suite above.
- `z149-next/unit-2535dc4/unit.log`.
- `z149-next/lane-out/`: the lane consoles, verbatim.

## Gaps

- **Single guest.** Only z149-next was run. z156-floor (6.12.115) was not rerun for the merged tree.
- **reuse decoys cover plan_wire only.** `runner_check reuse` (ns_last_pid decoys) exercises `plan_wire.Proxy` directly. The cell_wire `nofile` path now runs the same `identify`/`stop` code, but no decoy check was run through `cell_wire.Proxy`. `cell_pick.py` checks the pick and the stop only.
- **One run per suite.** No repetition. `#191`, a slow SIGTERM, is not addressed here.
