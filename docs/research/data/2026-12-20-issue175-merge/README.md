# #175 merge into integration: the descriptor-limit edge

Merging `de809b5` (#175) into integration `6b446b5` gave `c28b730`. In that merge, `src/main.zig` took the endpoint claims before `sys.raiseFileLimit`. A claim is one descriptor per transport and port, up to 257 of them. A start whose soft `RLIMIT_NOFILE` was below its claim count was therefore refused, even though the hard limit allowed the raise that comes on the next line. Commit `0d4a600` moves the raise to after `kernel.check` and before the claims. The claims are still taken before any public bind.

All runs were on z149-next, `6.18.68-061868-generic` aarch64, boot `ee87f85e-cbb3-4693-b763-9cfcd5366afc`. Each run used a fresh guest-local scratch directory under `/home/bread.guest/z167-lab/` and Zig 0.17.0 with `-j1`. One exclusive `flock -x -w 1200 /tmp/zl4-167-timing.lock` covered each lane, with no nested locks. Every proxy and test ran as uid 501 with no capabilities and `no-new-privs`, in a fresh network namespace under a `timeout` watchdog.

| Run | Tree | zl4 sha256 | Result |
|---|---|---|---|
| RED `175merge-red-1797763362-78031` | `c28b730` plus the new test, with a helper that keeps the merged order (claim, then raise) | `a168f3a1…8adb` | `nofile-red.jsonl`: soft 32 / hard 524288, 48 UDP ports gives rc 1, `could not claim udp port 21029: socket answered MFILE`, `fatal: ClaimUnavailable`. `unit-red.txt`: the new test fails in 6/6 test binaries, 1279/1377 passed. |
| GREEN `175merge-green-1797763604-78935` | `0d4a600` (`src/` byte-identical) | `613bec68…2079` | `nofile-green.jsonl`: the same start serves 48/48 ports with the right reply source, reports `nofile=524288` and exits 0 on SIGTERM. The control, soft 32 / hard 32, is still refused with the MFILE claim line and rc 1. `unit-green.txt`: 1285/1377 passed, 92 skipped, 0 failed, which is #175's 1279 plus the 6 new tests. `control_retirement.sh --rounds 1` (#189): 0 violations, 0 precondition failures. |
| Rerun `175merge-rerun-1797763923-80927` | GREEN and RED builds | as above | `claim-green-rows.jsonl`: `endpoint_claim.sh` 16/16 pass on GREEN. `disjoint_tcp` passed 8/8 on GREEN and 8/8 on RED. |
| Plan `175merge-plan-1797764002-85267` | GREEN build | as above | `plan_wire.sh` 28/28 pass. |

Not clean, and recorded as such:

- In the GREEN lane, `plan_wire.sh` scored 27/28. `disjoint_tcp` served 16/16 to each backend, but its SIGTERM did not end the proxy within the driver's 8 s, so the driver used SIGKILL (`clean_exit` false). This did not reproduce in 8 + 8 reruns or in a later full 28/28 run. It matches the open bounded-shutdown issue #191 and not the claim path, but one run cannot prove that. Addendum (2026-12-20, #174 runner): the same signature is also produced by a harness defect. The driver could signal one of strace's probe children instead of zl4, and that has now been demonstrated on z149-next with this driver (`../2026-12-20-issue174-runner/`). The row does not record the pid that was signalled, so it cannot be attributed to either cause.
- In the GREEN lane the `endpoint_claim` step recorded 3 error rows. This was a lane bug: the nofile loop's `set --` overwrote the case list. `lane.sh` here is the fixed version. The 16/16 receipt comes from the rerun.
- This is one arm64 VM on one kernel. z156-floor (6.12.115) and x86_64 were not run for this edge.

`nofile_live.py <zl4> <dir> <soft> <hard|max> <ports>` is the live check. It runs an echo backend, starts zl4 under the given `RLIMIT_NOFILE` with `workers 1` and N UDP listeners, sends one tag to each port, then sends SIGTERM.
