# #176 staged workers: receipts

#176 (Cell G1.09) asks that a candidate forward nothing before its worker
group and required runtime preconditions are validated. On integration
`254decb`, each worker started relaying the moment its own `init` succeeded.
That was before the readiness barrier and before the steering checks that
can still reject the run. A rejected run then drained what it had accepted.

The fix is `Workers.stage` and `Workers.activate` (`src/workers.zig`). A
staged worker holds its ring and its sockets and arms nothing. Only
`activate`, the last step of a start, lets the workers serve. A start refused
before that point abandons the staged workers. Each one releases its ring on
its own thread, which is the ring's single issuer, and closes its sockets.
The kernel then resets any connection that waited on those sockets.

The partial-start policy is unchanged. Outside evidence builds a run may
serve with fewer workers than configured, provided one serves. An evidence
build and `reuseport_steer cpu` refuse a partial start. What changed is the
report: the serving line counts serving workers against the configured
number (`1/2 workers running`, not `1/1`), and `partial start: 1 of 2
configured workers serve (1 started)` is logged as a warning.

## Acceptance: Process / Wire, `test/wire/staged_start.sh`

The driver sends tagged TCP and UDP traffic throughout startup. strace holds
the main thread's second `clone` for 1.5 s. That clone spawns worker 1, so
worker 0 has initialized, and its sockets have queued handshakes and
datagrams, before the run is decided. All faults come from outside the
binary:

- `steer_unpinned`: a seccomp filter answers EINVAL to `sched_setaffinity`.
- `steer_attach_refused`: a seccomp filter answers EPERM to
  `setsockopt(SOL_SOCKET, SO_ATTACH_REUSEPORT_CBPF)`. The steering program is
  a required socket option.
- `steer_worker_init_failed`: halfway through the hold, `prlimit` lowers the
  proxy's soft `RLIMIT_NOFILE` to the lowest free descriptor number. Worker 1
  then fails `init`, and `reuseport_steer cpu` refuses the partial group.
- `partial_spawn`: strace makes worker 1's `clone` fail with EAGAIN.
- `incumbent`: three `steer_unpinned` candidates run in a row beside a real
  incumbent zl4 on another port. A valid successor then starts on the
  candidates' port.

Every row records the binary's sha256, `zl4 -V`, the booted kernel, the
boot_id, the driver's sha256 and the netns. Each case ran in a fresh network
namespace, as uid 501 with no capabilities and `no-new-privs`, under a
`timeout` watchdog. Each case and each build held `flock -x -w 1200
/tmp/zl4-167-timing.lock` alone, with no nested locks. Builds used Zig
0.17.0 with `-j1`. `lane.sh` is the runner.

### Final driver (`8ffeefa6…`), both kernels

| Guest, kernel, boot | Tree | zl4 sha256 | staged_start |
|---|---|---|---|
| z156-floor `6.12.115+deb13.1-cloud-arm64`, `7d8c4f7b` | `254decb` | `e80f9a93…` | 0/6 (`z156-floor/base/staged-4`) |
| same | `272c2dc` | `103cd5c0…` | 6/6 (`z156-floor/f272c2dc/staged-0`) |
| z149-next `6.18.68-061868-generic`, `ee87f85e` | `254decb` | `b62db9e1…` | 0/6 (`z149-next/base/staged-0`) |
| same | `272c2dc` | `f7833f2d…` | 6/6 (`z149-next/f272c2dc/staged-0`) |

Per case on z156-floor. z149-next gives the same picture; the numbers are in
its rows.

| Case | `254decb` (RED) | `272c2dc` (GREEN) |
|---|---|---|
| steer_attach_refused | exit 1, but A got 142 TCP and B 142 UDP tags; 142 clients answered; logged `2/2 workers running` | exit 1; A 0, B 0; 0 answered of 139 completed handshakes; no `workers running`; 6/6 bound sockets closed before `exit_group`, 4 of them by worker threads |
| steer_unpinned | exit 1, A 143 and B 143 | exit 1; A 0, B 0; 0 of 138 answered |
| steer_worker_init_failed | exit 1, A 28 and B 39 (soft limit set to 51) | exit 1; A 0, B 0 (soft limit 13); refusal names `every worker` |
| valid | 117 receipts before the serving line, the earliest 1.479 s before it | 0 early; 93/93 queued TCP and 93 queued UDP relayed after it; 16/16 exact; SIGTERM exit 0 in 0.016 s |
| partial_spawn | `1/1 workers running`, no partial warning | `1/2 workers running` plus the `partial start` warning; 16/16 exact; exit 0 |
| incumbent | each candidate exit 1, yet A/B received 143/286/430 cumulative tags | candidates 0/0/0; incumbent answered 1114/1114 exactly; no stale listener on the port; successor `2/2`, 16/16, exit 0 |

The ports were free after every rejected run, in both trees. With the
listeners claimed (#175), a candidate cannot join the incumbent's groups, so
the incumbent was unaffected in both trees. The difference is what the
candidate itself relays.

### Earlier driver revisions (kept, not counted)

- `z156-floor/base/staged-0`: the first driver. It used `taskset -c 1-3` for
  `steer_unpinned`, and the pin succeeded anyway: a thread may widen its own
  mask past taskset's. Its `listeners_closed` parser also missed strace's
  `<unfinished ...>` close lines.
- `staged-1`, `staged-2`: the seccomp version of `steer_unpinned`, and then
  the parser fix.
- `staged-3`: the first `steer_worker_init_failed` RED.
- `z156-floor/g673439e/staged-0`: `valid` failed `every_endpoint_exact`, 12/16.
  Each tagged datagram opens its own session, and at `max_conns 256` a worker's
  128 sessions filled, so the last 4 exact UDP exchanges were refused. Commit
  `f4f428f` sizes the table (`max_conns 4096`). This was not a product defect.
- `z156-floor/m232277a`, `trial177`: see below.

## Regression and controls on `272c2dc`

| Check | z156-floor | z149-next |
|---|---|---|
| Unit suite (Zig 0.17.0, `--release`) | 1291/1389 passed, 98 skipped (`254decb` on the same guest: 1279/1377, 98 skipped) | 1297/1389 passed, 92 skipped (`254decb`'s `src/` on this guest, #175's receipt for `0d4a600`: 1285/1377, 92 skipped) |
| `endpoint_claim.sh` (#175) | 16/16 | not run |
| `plan_wire.sh` (#174) | 28/28 | 28/28 (`7bec920`) |
| `control_retirement.sh --rounds 1` (#189) | 0 violations, 0 precondition failures | not run |

The 12 new unit tests are 2 tests in 6 build variants:

- `a staged worker relays nothing until activated, then relays the
  connection that waited`
- `a staged worker abandoned before activation releases unserved and resets
  what waited`

The steering-rejection lifecycle test also now requires that the worker never
looped. These are Worker Dispatch support only; acceptance rests on the
Process / Wire rows.

## SIGTERM controls: the rare `disjoint_tcp` stop "hang"

The #175 merge record saw one `disjoint_tcp` run whose SIGTERM did not end the
proxy within 8 s. Here that reproduced once on `254decb` (`base/plan-4-…`,
1 of 8 runs).

To find out why, `diag.sh` runs `plan_wire_diag.py`. That is `plan_wire.py`
plus one stderr line that records the pid the driver signals. It ran
`disjoint_tcp` 124 times on `254decb` and 124 times on `673439e`, the staged
build: 124/124 and 123/124 passed.

In the one failure (`g673439e/diag-1797766343/84/stderr.log`), the driver
signalled pid 237572. That pid's `/proc` entry no longer existed, and strace's
real child was 237574. `plan_wire.py` takes strace's first child as the
proxy, and strace first forks short-lived ptrace probes of its own. So the
SIGTERM can reach nobody, and the proxy is SIGKILLed after 8 s.

This is a driver defect, not a product hang. It does not depend on this
change. #174's `b85b06c` (branch `cyljacky02/issue-174-runner-pid`) fixes the
driver with a verified pidfd. This branch leaves that fix to #174
(`7bec920` reverts an overlapping fix of its own).

In every `staged_start` serving case on both kernels, the stop took
0.009–0.032 s and exited 0. `staged_start.py` identifies the proxy by its
`/proc/<pid>/exe`.

## Coordination with #177 and #178

`trial177/` is a local trial merge, `9b9ca4c` on the local-only branch
`local/176-trial-177`, of this branch with `cyljacky02/issue-177` (`758ce07`).
`src/main.zig` conflicts in one hunk. The resolution is:

1. `aux.acquire()`
2. `Workers.stage(...) catch { aux.abandon(); ... }`
3. `aux.activate()`
4. `owned_workers.activate()`

With that resolution, on z156-floor:

- `staged_start`: 6/6.
- #177's `aux_startup`: 7/7.

Merging them into one activation decision is #178's work.

## Not covered

- The kernel completes TCP handshakes and queues datagrams on a staged
  socket. Staging stops a refused start from relaying; it does not stop the
  start from being reachable. A client of a refused candidate sees a reset
  connection, not a refusal. A stronger ingress promise needs an external
  gate (#178).
- A SIGTERM that arrives during staging is read only after activation. The
  run then activates and drains at once.
- Neither the configured/started/serving counts nor the partial-start state
  is exported on `/metrics` yet. They appear only in the log.
- Only aarch64 was tested. x86_64 and release qualification were not run.
