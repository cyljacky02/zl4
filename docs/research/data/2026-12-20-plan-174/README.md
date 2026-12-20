# #174 one run plan: Process / Wire receipts

The driver is `test/wire/plan_wire.py` with its runner `test/wire/plan_wire.sh`. Before the move it was at `bench/test/`, and the identity files name that path. Each case runs in its own fresh network namespace (`sudo unshare -n`). The driver and the proxy then run as the calling user, with no capabilities and `no-new-privs`, under a 60 s watchdog. The proxy runs under `strace -f -e trace=bind`, so the OS records every bind it makes. Peers record every tagged request: TCP and UDP backends on loopback, and a client that checks each echo. Every failed attempt is kept here, and a row without a verdict counts as an error, never a pass.

## Contract the rows are judged by

- **refuse** (13 cases; 14 from c58cb7a, which adds `scope_v6_tcp`: `[::1%1]` beside `[::1%2]` on one TCP port). `-t` and launch both exit with the same nonzero status and print the same `[error]` lines, and those lines name every conflicting endpoint. strace shows no `AF_INET`/`AF_INET6` `bind()`. Over a 1 s window no tagged client gets an answer and no backend records anything. The cases cover: duplicate TCP and UDP, wildcard with bound address in TCP, UDP and v6, mapped IPv4, dual-stack `[::]` in TCP and UDP, `stats` against a TCP listener, and three static steering contradictions. `udp_proxy_protocol` is a preserved refusal that already passed on the baseline.
- **serve** (7 controls). Disjoint IPv4 addresses, `[::1]` beside `127.0.0.1`, mapped `127.0.0.2` beside `127.0.0.1`, TCP beside UDP on one port, another port, `stats` on another port, and valid `reuseport_steer cpu`. Each tagged exchange (16 per VIP) must reach exactly its intended backend with an exact echo, and SIGTERM must end the proxy with exit 0.
- **plan_only**. Another socket holds the VIP. `-t` exits 0 and says nothing was bound. Launch fails at the bind with `ADDRINUSE`, and the holder still accepts.
- **optional_kernel**. `napi_tracking static` (Linux 6.13) is set. `-t` never checks the kernel. On 6.12 the launch refuses with `FeatureUnavailable` before any bind. On 6.18 it serves.
- **Constructor controls**. These are timing rows, so they take the lock exclusively.
  - `rr_weights`: weights 3:1 under `round_robin` give exactly 9 and 3 of 12 at the backends.
  - `deadline`: a backend that drops SYNs (its accept queue is full; the precondition is checked) plus `connect_timeout 300ms` give a worst exchange of 0.25–1.2 s. `deadline_default` gives at least 1.9 s.
  - `health_rise`: with `health_rise 4` and the default of 2, B's recorder counts exactly that many probes, plus at most one, before its first relayed request.

## Runs

| Dir | Guest, kernel, boot | Binary (sha256 prefix) | Result |
|---|---|---|---|
| `z149-next/attempt0-orphaned-proxy` | z149-next 6.18.68, `ee87f85e` | baseline dba2290 `a3c79362` | First driver. Its SIGTERM went to strace, which detached and left the proxy running; the proxy was then killed by hand. Kept as a failed attempt. The driver now signals the proxy itself, and both strace and the proxy carry `--pdeathsig KILL`. |
| `z149-next/wire-baseline` | same | baseline `a3c79362` | Earlier driver. 12 refusal fails, plus an `rr_weights` driver error that has since been fixed. |
| `z149-next/wire-baseline-2` | same | baseline `a3c79362` | 13 fail: all 12 static contradictions and `plan_only`. All 14 controls pass. |
| `z149-next/wire-c7574c8` | same | 7574c85 `f4c72c51` | 26 pass. `plan_only` failed on a driver wording bug: the driver matched "nothing was bound" case-sensitively, though `check_tail` in the row shows the line. Fixed in 28bb65c. Not rerun on 6.18, because the guest was later reserved for reclaim. |
| `z156-floor/wire-base` | z156-floor 6.12.115, `7d8c4f7b` | baseline `ef22ea5c` | 13 fail, the same set as on 6.18. 14 pass, including `optional_kernel`, which refuses before any bind. |
| `z156-floor/wire-cand` | same | 28bb65c `3f1c0ee5` | 27/27 pass. |
| `z156-floor/wire-m001486e` | same | 001486e `ecfb4b70`, merged with the integration branch at 4261937 | 27/27 pass. |
| `z156-floor/scope-red-13c692a` | same | 13c692a (the #174 merge into integration) plus the new `scope_v6_tcp` case, `77584607` | RED: `scope_v6_tcp` fails, `disjoint_v6` passes. |
| `z156-floor/wire-c58cb7a` | same | c58cb7a `596fff81` | 28/28 pass, including `scope_v6_tcp`. |

Baseline counterexamples in the rows:
- `dup_tcp` splits 48/36 between two blocks' backends on 6.18.
- `mapped_tcp` delivers 0 of 84 requests to the `[::ffff:127.0.0.1]` block, because the IPv4 socket wins. That block is silently dead.
- The steering cases bind 2 to 8 sockets and exit 1 after `workers running`, while `-t` said OK.

Scope edge (found while merging #174 into integration). Linux honours `sin6_scope_id` on `bind` only for link-local unicast (`fe80::/10`) and `ff01::`/`ff02::` multicast; on every other address it ignores the scope. The plan at 13c692a treated any two different nonzero scopes as disjoint, so `listen tcp [::1%1]:P` beside `listen tcp [::1%2]:P` passed `-t` and launched. strace shows four binds to `::1` with `sin6_scope_id` 1 and 2, all succeeding in one `SO_REUSEPORT` group, and 81 tagged connections split 32/49 between the two blocks' backends (`scope-red-13c692a/rows.jsonl`). c58cb7a drops the scope from every address the kernel does not scope. The pair is then refused by both `-t` and launch with status 2 and no bind, and the error says the kernel ignores the scope.

Kernel ground truth, independent of zl4: `scope_probe.py`, run by `merge174-run.sh` in a fresh netns with `lo` and two dummy links `d0` and `d1`, non-root. Results are in `scope-red-13c692a/scope_probe.json` (RED binary) and `scope-c58cb7a.json` (fixed binary). On 6.12.115, without `SO_REUSEPORT` the second bind of `::1`, `2001:db8::1` or `fec0::1` on another scope fails with `EADDRINUSE`. With it, both join one group, and connections split 29/35 on `::1` and 25/39 on `2001:db8::1`. `fe80::1%d0` beside `fe80::1%d1`, and `ff02::1:3` or `ff01::1:3` on `d0` beside `d1`, bind independently. Connections to `fe80::1%d0` all reach the `d0` socket (64/0). With c58cb7a, zl4 still serves `fe80::1` on `d0` and `d1`, and `ff02::1:3` on both, as two listeners each (`ss` shows four sockets for two workers). The `fe80` and multicast pairs are not in the wire driver, because it requires a namespace with only `lo`.

Unit totals: `unit-*.txt` (`zig build test --release`). On 6.18: 1311 tests, 92 skipped. On 6.12: 98 skipped, both before and after the merge (1341 after it). `unit-red-13c692a.txt` has the new plan cases failing on 13c692a (6 failed, one per test binary, on `[::1%1]` beside `[::1%2]`). `unit-c58cb7a.txt` has 1243/1341 passing with 98 skipped. The new cases sit inside existing test blocks, so the totals do not change. `lane-m001486e/account.log` is a failed attempt to run `.github/account-lane.sh` locally. It needs virtme-ng (`vng`), which this guest does not have, so the named-skip policy was **not** checked here.

Compatibility check, `z156-floor/conf-check.txt`: with the baseline and with 001486e, `zl4 -t` gives the same exit status for `zl4.conf.example` and every `bench/conf` file. Every zl4 config passes; the nginx and haproxy files are refused by both, because they are not zl4 configs.

## Limits

- These rows come from one arm64 VM per kernel and one run per case. They are not release qualification.
- The steering control pins workers to CPUs 0 and 1 of a 4-vCPU guest. It does not test steering against interrupt placement.
- In one baseline run, `deadline` did not finish its SIGTERM within 8 s. The driver records the exit status for that case but does not judge it (see #191).
- Refusing a wildcard listener beside a bound one on the same port changes behaviour. Before, the kernel's choice made such a config work; #167 asks for this refusal. A config that relied on it must now use separate ports or disjoint addresses.
- The plan covers only this process's own endpoints. Exclusion against other processes is #175.
