# #189: a stopping worker retires its control operations

Process / Wire record for [#189](https://github.com/cyljacky02/zl4/issues/189) (child of #167; addresses #142 and the control-progress part of #155). Driver: [`test/wire/control_retirement.py`](../../../../test/wire/control_retirement.py), run through [`test/wire/control_retirement.sh`](../../../../test/wire/control_retirement.sh) (named `tests/wire/retire.py` and `ns.sh` when these rows were taken; the hashes below are of those files). `python3 summarise.py` recounts every row here; it is a consistency check of the record, not a rerun.

## What is observed, and by whom

The real release binary runs unprivileged (UID 501, no supplementary groups, `no_new_privs`) in a fresh loopback-only network namespace, one process per row. One worker, `sq_entries 128`, `tick 20ms`, `drain_timeout 300ms`, one TCP listener and 1 or 130 UDP listeners, no stats or health thread. A seccomp **user-notification** supervisor in the driver intercepts `io_uring_enter` only. It passes every call until the case switches it just before `SIGTERM`. This is an external process control: no binary is patched.

Witnesses that do not come from zl4's accounting:

- exit status and `SIGTERM`-to-reap time, under a 5 s per-row watchdog (`pidfd`);
- `/proc/net/udp` scanned the moment the process is reaped: a listener socket still there outlived the process that released it;
- a plain replacement `bind` (no `SO_REUSEPORT`) on every UDP listener port, and a plain TCP `listen` on the TCP port, right after reap;
- for `traffic`, an exact echo `189-ping` → backend → `189-pong:189-ping` from the listener's address before the stop;
- the supervisor's count of enters it refused or delayed after the switch, and zl4's `submission queue exhausted` lines **after** its `draining` line (pressure precondition; a row without them is a precondition failure, not evidence).

Scanner controls run per invocation: a socket the driver holds must be seen and must refuse the replacement bind; after closing it, neither. All invocations passed them.

| Case | Supervisor after the switch | Expected end |
|---|---|---|
| `idle` | none | clean: exit 0, no socket left, replacement binds succeed, no fail-stop logged |
| `traffic` | none, one live UDP session at `SIGTERM` | clean |
| `window` | 130 UDP listeners; every enter refused for 100 ms, then passed. The drain's cancels overflow the 128-entry queue, the last are refused | clean |
| `refuse` | 130 UDP listeners; every submit-only enter (`min_complete == 0`) refused for good, enters that wait pass | clean, or the fail-stop: nonzero and named in the log; never exit 0 with sockets left |
| `delay` | every enter held 30 ms | clean |
| `withhold` | every enter refused: no completion can arrive | fail-stop: nonzero within the bound, named in the log. Exit 0 is a false green |

## Results

Builds: `zig build --release -Dcommit=<sha> -j2` in each guest, Zig 0.17.0. `dba2290` is the integration baseline; `fcef443` the fix. Later commits on the branch change tests, docs and this record only; the final rerun is listed below.

| Kernel, boot | Binary | idle | traffic | window | refuse | delay | withhold |
|---|---|---|---|---|---|---|---|
| 6.12.115+deb13.1 (`z156-floor`, boot `7d8c4f7b`) | `dba2290` `ef22ea5c…` (base2-r10) | 8/10 left 1 socket | 10/10 clean | 7/10 left 130 | 7/10 left 130 | 10/10 left 1 | 10/10 exit 0 (9 with a socket left) |
| same | `fcef443` `f0e034b8…` (fix2-r10) | 10/10 clean | 10/10 clean | 10/10 clean | 10/10 clean | 10/10 clean | 10/10 exit 1, `ring unusable` / `WorkerRingUnusable`, 0.33–0.35 s |
| 6.18.68-061868 (`z149-next`, boot `ee87f85e`) | `dba2290` `a3c79362…` | 10/10 left 1 | 10/10 clean | 10/10 left 130 | 10/10 left 130 | 10/10 left 1 | 10/10 exit 0 with a socket left |
| same | `fcef443` `686a0ded…` | 10/10 clean | 10/10 clean | 10/10 clean | 10/10 clean | 10/10 clean | 10/10 exit 1, fail-stop named, 0.35–0.39 s |

**Integrated rerun** (after merging the integration tip `3b9f78d`, which carries #168). Branch build `34b68f8` (its `src/` equals the final branch head's; later commits touch `test/` and docs only) against the integration tip itself, driver `d3a40c68` (`control_retirement.py`), 10 rounds each:

| Kernel | `3b9f78d` integration tip | `34b68f8` this branch, integrated |
|---|---|---|
| 6.12.115 | 50/60 violations: idle, delay, window, refuse, withhold all 10/10; traffic clean (`a201171b…`) | 0/60: five cases clean 10/10, withhold fail-stop 10/10 (`74b17924…`) |
| 6.18.68 | 50/60 violations, same pattern (`8ed901f4…`) | 0/60, same (`e53232d1…`) |

#168's own acceptance (`test/wire/udp_source_exhaustion.sh`, `small` width, both orders) passes on the integrated floor build: `final-168-small.jsonl`. Its `actual` width was not rerun here. Suites at `34b68f8`: floor Debug and ReleaseFast 1201/1299 (98 skipped), 6.18.68 Debug and ReleaseFast 1207/1299 (92 skipped), all 35 steps.

`traffic` passes on the baseline too: with a session to close, the loop runs extra laps that reap the listener's cancellation. It is the negative control for the witnesses on the same binary.

Earlier files: `base-r3`/`fix-r3` (driver `d7fcb61f`) and `base-r10`/`fix-r10` (driver `9c4caf85`) predate the `window` case and the stricter precondition. In `fix-r10`, 2/10 `refuse` rows ended in the `ring unusable` fail-stop: with persistent submit-only refusal and the tick's re-arm refused, the worker cannot wait and every submit fails, so it fails stop after 64 refused enters. That is why `refuse` accepts the fail-stop and `window`, a transient refusal, does not. Driver hashes: `9c4caf85` for those two files, `d3a40c68` for `final-*`/`integ-*`, `1376140f` for every other.

### Mutants (which tests notice what)

Worker Dispatch tests (`src/worker.zig`, the three `#189` tests plus the refused-wake test), floor, evidence off, each mutant applied alone to the fix:

| Mutant | Dispatch tests |
|---|---|
| refused listener cancel never retried | 1 failing |
| `settle` ignores listener arms | 1 failing (survived the first version of the test; the tick-is-progress-source assertions were added to kill it) |
| tick re-armed while retiring | 1 failing |
| no abandonment bound | 1 failing |
| cancel completions not counted | 2 failing |
| wake read not cancelled at drain | 3 failing |

Process / Wire on two mutant release builds (`wire-mut-*.jsonl`, 5 rounds of idle, window, refuse, withhold):

- **refused listener cancel never retried**: every `window` row exits 1 after **2.31–2.32 s** with `retaining worker memory` / `WorkerUnsettled` and 3–5 sockets left. The listener receive whose cancel was dropped stays armed after `shutdown` and `close`; the worker waits for it, then takes the abandonment path at `drain_timeout` + 2 s. This is the bounded failure under a withheld final completion, on a real process.
- **`settle` ignores listener arms**: caught in 1/5 `window` rows only; `idle` is clean 5/5 because retiring the tick costs enough laps to reap the listener. The Process / Wire seam is a weak detector of this mutant; the dispatch test is the guard.

### Suites

`zig build test -j2`, all 35 steps: floor Debug and ReleaseFast 1201/1299 passed (98 skipped), 6.18.68 ReleaseFast 1207/1299 (92 skipped), at `fcef443`'s tree. The 1299 include the three new tests in each of six layouts.

## Not shown here

- The `RunEnd.unsettled` path on the **shipping** binary is shown by the dispatch test and by the mutant above, not by an unmodified binary: no external control found withholds one completion while enters succeed.
- A worker blocked inside a held `io_uring_enter` (a supervisor that never answers) cannot reach its own bound; bounding the stop independently of a wedged worker is #191.
- The `drain_timeout` + 2 s grace (`retire_grace_ms`) is worker-local: it applies only to a worker that observes the stop and returns from its system calls. It is not a process-wide stop bound (#191). The 2 s value is a candidate for owner review; this record does not set it as policy or amend an ADR.
- Integration recheck after merging this branch (`99b1b9d`, `src/` identical to `34b68f8`), floor only, 3 rounds: `merged-99b1b9d-r3.jsonl`.
- Health and metrics threads, active-stream TCP drains and a real zl4 successor are not exercised (#190, #191). TCP listeners have no socket-table witness after `shutdown`.
- One arm64 guest per kernel; not release qualification (#192).
