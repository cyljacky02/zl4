# Wire runner: signal the launched proxy, not strace's probe children (#174, under #167)

`test/wire/plan_wire.py` runs zl4 as `setpriv --pdeathsig KILL strace -f ... setpriv --pdeathsig KILL zl4 -c <cfg>`. At the end of a case it sends SIGTERM to zl4 itself, because a signal to strace only detaches it. `endpoint_claim.py` (#175) imports this `Proxy`, and its gated launch had its own copy of the same lookup. Before this change, both took the pid to signal from the first entry of `/proc/<strace>/task/<strace>/children`.

strace forks short-lived children of its own (ptrace feature probes) before it forks the program. `aux_startup.py` (#177, `21c6e25`, lines 235ff) found this on z156-floor and fixed its own copy. If the first look at the children list lands while a probe child is alive, the runner records the probe's pid. The probe then exits, so the SIGTERM at the stop goes nowhere (`ProcessLookupError` was swallowed). The driver then waits 8 s and sends SIGKILL, and the row records `launch_rc: ["killed", -9]`. That is a false `clean_exit` failure. If the probe's pid has been reused by then, the SIGTERM goes to whatever process now holds it.

## Change (test harness only; `src/` and `build.zig` are byte-identical to `ec2db20`)

- `c031676` adds `test/wire/runner_check.{py,sh}`, the check. It judges a runner file through `Proxy(...).launch()`, `.pid` and `.stop()` only, so the `ec2db20` copy of `plan_wire.py` can act as the negative control. The observers are independent of the runner:
  - the kernel's owner of the proxy's LISTEN socket (`/proc/net/tcp` inode, then `/proc/<pid>/fd`);
  - a tagged echo through the proxy;
  - strace's exit status and how long the stop took;
  - `/proc` after the stop: no process may carry the run's config path, and none may hold the port;
  - in `reuse`, decoy processes placed by the kernel on strace's probe pids;
  - in `orphan`, a SIGKILLed driver.
- `b85b06c` changes the runner (`plan_wire.Proxy`, used by `endpoint_claim.py` too):
  - **Identification.** The proxy is the child of strace whose `/proc/<pid>/exe` and argv are exactly what was launched. The config path is unique per run, and the argv of a probe child is strace's own.
  - **Pid reuse.** A `pidfd_open` handle is taken, and the match is checked again while the pidfd shows the process still running. A pid is not released before its process exits, so that check read the same process. Every signal (TERM, KILL) goes through the pidfd.
  - **Leftovers.** `stop()` is idempotent. It records what it signalled and waits up to 2 s for every process carrying the run's config path to be gone. It kills any that remain by pidfd and records them.
  - **Audit.** `runner_audit()` adds a `runner` summary to every row. A running proxy that could not be identified, a launch never stopped, or a leftover process makes the row an `error`: a harness failure, not a product verdict.
  - **Gated launch.** endpoint_claim's gated launch now uses `Proxy.launch(inner=...)`. The gate process execs zl4, so its pid is the proxy's.

## Runs

The guests are trusted and isolated, as in `/tmp/explore-zl4-167/live.md`. Each lane held one exclusive `flock -x -w 1200 /tmp/zl4-167-timing.lock`. Locks were not nested: the runners got `ZL4_TIMING_LOCK=none`. Each lane used fresh scratch under `~/z167-lab/` and Zig 0.17.0 `-j1 --release`. The tree is `72ce168`, which is `ec2db20` plus the check, so its `src/` matches `ec2db20`.
- `pick`, `orphan`, `plan_wire.sh` and `endpoint_claim.sh` run each case in a fresh netns. The driver and the proxies run as uid 501 with no capabilities and no-new-privs, under a `timeout` watchdog.
- `reuse` must set `ns_last_pid`, so it runs as root of its own user namespace. That namespace is created by uid 501, without sudo, with a private pid and net namespace (`unshare -U -r -n -p -f --mount-proc`).

| Guest | Kernel, boot | strace | zl4 sha256 |
|---|---|---|---|
| z156-floor (primary) | 6.12.115+deb13.1-cloud-arm64, `7d8c4f7b` | 6.13 | `b6d5f569…` |
| z149-next | 6.18.68-061868-generic, `ee87f85e` | 6.19 | `09aebca3…` |

Runner files are named by sha256 prefix: `b6169ea4` is `ec2db20`'s `plan_wire.py`, `63356b4e` is the first candidate, and `a59c7c22` is the committed `b85b06c`. `python3 -B derive.py --check` recounts every figure below from the rows and exits 0. It also asserts the following:
- every wrong pick is strace's pid + 1 and ends `["killed", -9]` after at least 8 s;
- every right pick ends with status 0.

**runner_check (rounds, wrong picks, decoys killed):**

| Guest | Runner | pick, unpinned | pick, driver on CPU 3 | reuse | orphan (driver SIGKILLed) |
|---|---|---|---|---|---|
| z156-floor | old `b6169ea4` | 80, 0 | **40, 26** (each a false 8 s SIGKILL) | CPU 3: **22, 4 wrong, 4 decoys SIGTERMed** | 5, nothing left |
| z156-floor | new | 83, 0 | 40, 0 | CPU 3: 22, 0, 0 | 5, nothing left |
| z149-next | old `b6169ea4` | **80, 1** (false 8 s SIGKILL) | **20, 1** | unpinned: 40, 0, 0 | 5, nothing left |
| z149-next | new | 80, 0 | 20, 0 | unpinned: 40, 0, 0 | 5, nothing left |

In every new-runner round, the stop left no process carrying the config path and no socket on the port.

**Consumers (`plan_wire.sh`, `endpoint_claim.sh`):**
- **New runner, all cases.** `plan_wire.sh` scored 28/28 and `endpoint_claim.sh` 16/16, twice on each guest (`*-new-all`, `*-final-new-all`). The audit found 0 unidentified running proxies, 0 unstopped launches and 0 leftovers. Proxies that refused at once exited before identification and needed no signal.
- **Pinned to CPU 3 on z156-floor, old runner.** `endpoint_claim.sh` failed `withdrawal` (`early_names_owner`, `incumbent_clean_exit`: the incumbent ended `killed -9`) and `limit_after_start` (`clean_exit`), then `limit_after_start` again. With the new runner the same subset passed 4/4 twice.
- **Pinned `plan_wire.sh` serve cases.** Old and new both scored 6/6, and pinned `disjoint_tcp` ×10 passed for each (`rep-*`). The race did not land in that flow. `steer_ok` fails under `taskset` for both runners, because `reuseport_steer cpu` refuses when the proxy sees one CPU. That is a pinning artifact, not a runner effect.
- **Unpinned on z149-next, old runner.** `endpoint_claim.sh` scored 15/16. `other_port` failed `contender_clean_exit` (`killed -9`), and `plan_wire.sh` scored 28/28. Those rows do not record the pid that was signalled, so this failure cannot be attributed. It has the same signature as the defect.

Also kept:
- `z156-floor/probes.txt` and `z149-next/probe2-rate.out` hold the probes of the old rule with `/bin/sleep`. With the 2 ms poll, unpinned, the first child was not the program in 2/100 launches on z156-floor and 27/200 on z149-next. With a busy poll it was 100/100 and 200/200. With the driver pinned on z156-floor it was 45/60.
- The strace-under-strace listing shows the probe forks. The rows agree: on z156-floor the proxy is strace + 3 in all 290 rounds (two probe children), and on z149-next it is strace + 2 in all 280 rounds (one).
- `scripts/` holds the lane and probe scripts. Two changes were made after their first use, and neither alters anything a run measures: `lane174.sh` gained the z149-next kernel case after the z156-floor runs, and `repeat.sh` gained `PIN` after the `rep-*` run.
- The 3 `error` rows (`smoke-*`) came from the first `runner_check.py`. It bound a fresh echo backend each round, which hit EADDRINUSE. They are kept as a failed attempt.

## What this does and does not say about #175-merge's 27/28 (`2026-12-20-issue175-merge/`)

That GREEN-lane row (z149-next, driver `b6169ea4`) is `disjoint_tcp`: 16/16 served to each backend, `launch_rc: ["killed", -9]`, `clean_exit` false. It is exactly the signature of a wrong pick, and the old runner produced that signature unpinned on the same guest and kernel here (1/80 runner_check rounds; 27/200 first-child probes). It is equally the signature of a proxy that did not finish SIGTERM within 8 s (#191). The row does not record the pid that was signalled, and its strace and log went with the driver's temporary directory. **The run cannot be attributed to either cause.** That README's wording ("matches #191 ... one run cannot prove that") should be read with this second, now demonstrated, candidate beside it.

## Limits

- One VM per kernel, both arm64. Not x86_64, not release qualification.
- The rate of wrong picks depends on scheduling: 0/80 to 26/40 depending on pinning and guest. A pass of an old-runner consumer run says little. That is why the check is judged by its independent observers, not by consumer pass rates.
- `reuse` runs the proxy as root of an unprivileged user namespace, unlike the other rows, because only that lets the driver choose the next pid.
- The pidfd guard needs Linux ≥ 5.3 and Python ≥ 3.9. Both guests qualify.
- `aux_startup.py` (#177) is not on this integration branch. Its exe-only lookup avoids the probe children, but it signals by bare pid. It is not changed here.
- Other wire drivers (`health_evidence`, `control_retirement`, `udp_*`) do not use this runner, and they have no `/children` lookup.
