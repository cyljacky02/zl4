# #190: withdraw listeners without damaging successors

Process / Wire record for [#190](https://github.com/cyljacky02/zl4/issues/190) (child of #167). Driver: [`test/wire/listener_withdrawal.py`](../../../../test/wire/listener_withdrawal.py), run through [`test/wire/listener_withdrawal.sh`](../../../../test/wire/listener_withdrawal.sh). [`lane.sh`](lane.sh) produced every directory here: it builds, runs the wire suites and the unit suite, all under one exclusive `/tmp/zl4-167-timing.lock` per guest, with Zig 0.17.0, `-j1` and a fresh persistent scratch directory. `python3 -B summarise.py --check` recounts every row from its observations, checks that each row names the binary and boot in its run's `identity.txt`, and checks each run's outcome against the expected one. It exits 0. It is a consistency check of this record, not a rerun.

## What changed

Before this change every zl4 listener was owned: zl4 bound it, and both the drain and the fatal ring stop called `shutdown(SHUT_RDWR)` on it. That is right for a socket zl4 owns (ADR-0008). For a socket another process also holds, it is damage. A socket's shutdown acts on the socket, not on one reference, so the other holder's copy stops accepting too (`inherit_control`, `own_stray`). zl4 also had no way to be handed a socket. A holder's listening socket on the port made the start fail with `EndpointStillBound` (#175).

The candidate gives zl4 borrowed listeners and keeps owned ones as they were:

- **Borrowing** (`src/inherit.zig`). A supervisor passes listening TCP sockets with the `sd_listen_fds(3)` protocol: `LISTEN_FDS`, `LISTEN_PID` and descriptors from 3. Each socket must match one `listen tcp` block by address. zl4 binds nothing there and changes none of the socket's options. Each worker takes its own `F_DUPFD_CLOEXEC` reference, and main closes the descriptor it was given once the workers have started.
- **Refusal leaves the socket alone.** zl4 refuses the start with status 2 when an inherited socket is UDP, is not listening, matches no block, or would need an option zl4 sets, or when `reuseport_steer cpu` is configured. The inherited sockets are left listening.
- **Withdrawal.** For a borrowed listener, the drain cancels the worker's own accept and closes its own reference. It never calls `shutdown(2)`. A connection that the accept took before its cancel landed is out of the holder's backlog, so the old run relays it instead of resetting it. Owned listeners keep ADR-0008 unchanged.
- **Fatal stop.** On an unusable ring, a borrowed listener is not shut down. zl4 says so, and states that the ring's armed accept is released only when the process exits.
- **Claims (#175) unchanged.** A borrowing run still claims its port, so a successor is refused while the old run lives. Only the plain-bind check skips the borrowed endpoint, because the run binds nothing there.
- **Withdrawal receipt.** A draining worker logs `worker N: listeners withdrawn` once every listener descriptor is closed and every accept or receive armed on it has posted its final completion. That is a point independent of the process's exit and of its pool counts.

## Observers (none of them zl4's accounting)

Tagged TCP clients check every reply byte for byte. Each zl4 run has its own backend, so a reply says which run relayed it. Queued clients connect and send while no run accepts. The kernel is read through `/proc/net/tcp{,6}` (LISTEN inodes on the port), `/proc/<pid>/fd` (which process still references the holder's socket), `SO_ACCEPTCONN` on the holder's own descriptor, `pidfd_getfd` for a stray reference, a plain replacement bind and listen, `ECONNREFUSED`, and exit status through a pidfd. The #189 seccomp user-notification supervisor sits on `io_uring_enter` and counts the enters it refuses (pressure precondition). `RLIMIT_AS` (1 GiB, under a 2 GiB buffer arena) makes the workers' own start fail. Every case runs in a fresh loopback-only namespace with a 90 s watchdog. The driver and every zl4 run as uid 501 with no capabilities and `no_new_privs`.

## Cases

| Case | Contract |
|---|---|
| `inherit_control` | No zl4. The prior `inherit.py` control (c24d70a): a child closes an inherited listener, or shuts it down. close keeps the parent's echo; shutdown leaves `SO_ACCEPTCONN` 0 and `ECONNREFUSED`. |
| `own_stray` | zl4 owns its listener. The driver takes a reference with `pidfd_getfd`. After the stop that reference sees `SO_ACCEPTCONN` 0 and connects are refused: the owner still withdraws the socket, whoever holds it. |
| `own_withdraw` | zl4 owns TCP and UDP on 21000 with 2 workers, and an active TCP connection holds it in the drain. As soon as both receipts are logged, and while zl4 still runs: a connect is refused; no TCP or UDP socket is left on the port; a plain same-port TCP replacement listens and echoes on its first attempt; a plain UDP bind succeeds; a zl4 replacement is refused by the claim and names the owner (the documented interruption); a zl4 on 21001 serves. Then the active connection completes exactly, zl4 exits 0, and a successor serves 21000. |
| `borrow_idle`, `borrow_active` | The holder passes 21000 to an old run with 2 workers, which serves 8 exact exchanges with nothing bound on the port by zl4 (the LISTEN inodes are the holder's alone). Stop. Eight clients sent right after the stop race the withdrawal and must each be answered exactly once, by either run. Four clients sent after the receipt must be answered by the successor from the holder's backlog. The holder must still accept in the middle, after the old run exits and after the successor exits, and must then echo by itself. `active`: when the receipt is logged, the old run is alive with no descriptor on the socket, and the active connection completes exactly. |
| `borrow_refused` | 130 owned UDP listeners come first and the borrowed TCP listener last, with a 128-entry queue. For 150 ms from the stop, every enter is refused, so the listener's cancel is refused and retried on the tick. Same contract. The pressure precondition is refused enters plus `submission queue exhausted` after `draining`. |
| `borrow_fatal` | Every enter is refused from the stop on. Contract: the fail-stop (nonzero exit, `ring unusable`), the borrowed listener named as not shut down, the holder still listening, and every client answered (the late ones by the successor). |
| `borrow_claimed` | A successor started while the borrowing incumbent serves is refused by the claim and names the incumbent's pid. All of the incumbent's tagged traffic during the attempt is exact. |
| `borrow_late_failure` | A successor whose workers fail to start exits 1. The holder still listens, and a queued client is then served by a valid successor. |
| `borrow_mismatch`, `borrow_udp` | The inherited socket matches no block, or is UDP: status 2, named, nothing bound on another port, and the holder's socket untouched (the UDP holder still receives a datagram). |

## Identity

| Directory | Guest, kernel, boot | Source | Binary sha256 |
|---|---|---|---|
| `z149-next/red-254decb` | z149-next `6.18.68-061868-generic` aarch64, `ee87f85e` | `254decb` (the branch base) | `b62db9e1…` |
| `z149-next/red-ec2db20`, `red2-ec2db20` | same | integration tip `ec2db20` plus the driver | `e8515857…` (same binary both times) |
| `z149-next/green-ae1214b` | same | `ae1214b`, the fix on `254decb` | `228797bc…` |
| `z149-next/mut-*` | same | `ae1214b` with one mutation each | `ad4ead68…` relay, `1b587d6e…` shutdown, `5419d16e…` norelease |
| `z149-next/merged-090ffac` | same | `090ffac`: the fix merged with `ec2db20` | `97d6024d…` |
| `z149-next/final-3a25e3a` | same | `3a25e3a`: `src/` identical to `090ffac`; the driver adds the late cohort | `cad25a39…` |
| `z156-floor/red-ec2db20`, `red2-ec2db20` | z156-floor `6.12.115+deb13.1-cloud-arm64`, `7d8c4f7b` | as above | `bb37351d…` |
| `z156-floor/merged-090ffac` | same | as above | `a23d485e…` |
| `z156-floor/final-3a25e3a` | same | as above | `4f0795fc…` |

The builds are native `--release` builds with `-Dcommit=` naming the source. Driver sha256 by run: `a18f7d33` for `red-254decb`, `ab8e69d6` for `green`, `mut-*`, `red-ec2db20` and `merged`, and `c2fbdc6d` for `red2` and `final`. Each driver adds checks; none removes one.

## Results

| Case | Baseline (`254decb`, `ec2db20`), both kernels | Candidate (`ae1214b`, `090ffac`, `3a25e3a`), both kernels |
|---|---|---|
| `inherit_control` | pass (control) | pass |
| `own_stray` | pass: the stray reference is disabled | pass, unchanged |
| `own_withdraw` | fail on `withdrawal_receipt` only; every kernel-side check passes | pass. Both receipts are logged 0.5–0.8 ms after `SIGTERM`, and the replacement listens and echoes at its first attempt. The old run is held in its drain by the active connection. It exits 0 25–27 ms after `SIGTERM`, after every check above and that connection's completion |
| `borrow_idle`, `borrow_active`, `borrow_refused`, `borrow_fatal` | fail: the old run refuses the holder's socket (`EndpointStillBound`) | pass |
| `borrow_claimed`, `borrow_late_failure` | error: the precondition fails, because the incumbent or candidate cannot start as a borrower | pass |
| `borrow_mismatch` | fail: zl4 ignores the inherited socket, serves 21001 and keeps descriptor 3 open for its whole life | pass: status 2, named |
| `borrow_udp` | fail: refused, but as `EndpointStillBound` | pass: status 2, named UDP |

Who answered the borrowed-case clients in `final-3a25e3a` (8 racing clients as old run/successor; 4 late clients):

| Case | 6.18.68 | 6.12.115 |
|---|---|---|
| `borrow_idle` | 0/8, late 4/4 successor; old exit 0.5 ms after the stop | 6/2, late 4/4; old exit 4.0 s, 0 |
| `borrow_active` | 0/8, late 4/4; old alive at the receipt with no reference | 0/8, late 4/4 |
| `borrow_refused` | 8/0 (the old run's accept took them before its retried cancel, and relayed them), late 4/4; exit 0 at 3.0 s | 8/0, late 4/4 |
| `borrow_fatal` | 0/8, late 4/4; exit 1 at 0.40 s, the borrowed listener named | 0/8, late 4/4; exit 1 at 0.38 s |

Racing clients are answered exactly once in every run, by whichever run accepted them. On 6.12.115, `borrow_idle`'s old run took 6 of the racing clients before its drain began and held them until `drain_timeout` (4 s). The driver reads their replies only after the successor starts, so their connections stay open. Every reply was exact.

## Mutants (on `ae1214b`, z149-next)

| Mutant | Process / Wire | Worker Dispatch |
|---|---|---|
| A connection accepted during the drain is closed, as for owned listeners | `borrow_refused` fails `queued_all_served`: clients reset | `a connection a borrowed listener accepts during the drain is relayed…` fails |
| Borrowed listeners are shut down at the drain | `borrow_idle` and `borrow_active` fail `holder_still_listening`, `queued_all_served`, `successor_serves` and `holder_listening_at_end` | `a drain closes a borrowed listener's reference…` fails |
| main keeps its inherited descriptor | `borrow_active` fails `released_before_exit` | none (Process / Wire only) |

## Regressions on the merged candidate (`merged-090ffac`)

| Suite | 6.18.68 | 6.12.115 |
|---|---|---|
| `endpoint_claim.sh` (#175), all cases | 16/16 | 16/16 |
| `plan_wire.sh` (#174), all cases | 28/28 | 28/28 |
| `control_retirement.sh --rounds 3` (#189) | 18 rows, 0 violations, 0 precondition failures | same |
| `udp_source_exhaustion.sh small` (#168), both orders | exit 0 | exit 0 |
| `udp_local_refusals.sh`, `udp_accounting.sh` cohort, local_connect, delayed (#188) | exit 0 each | exit 0 each |
| `run-health-evidence.sh` (#169), 4 scenarios | exit 0 | exit 0 |
| `zig build test -j1 --release` in a private netns | 1339/1431, 92 skipped | 1333/1431, 98 skipped |

The skip counts match the #175 record for each kernel. The new tests are 4 `inherit.zig` cases, 1 `claim.zig` case and 4 `worker.zig` cases (#190), in each test binary.

## Limits

- One arm64 VM per kernel and one run per case. This is not release qualification (#192), and nothing ran on x86_64.
- `LISTEN_FDS` borrowing is a new, opt-in interface. With no `LISTEN_FDS`, behaviour is unchanged. It is TCP only: inherited UDP is refused, and no hitless UDP takeover is promised. It is not a live takeover: the claim keeps the successor out until the old run has exited, and clients wait in the holder's backlog in between, bounded by its backlog. These choices, the status 2 on a mismatch and relaying connections accepted during the drain on borrowed listeners are the implementer's and await owner review. ADR-0008 is not amended. The README documents the borrowed case.
- Fatal path: the unusable ring keeps its armed accept until process exit. In these runs none of the late clients was taken by it (DEFER_TASKRUN never ran the accept, and exit cancelled it). That is observed, not guaranteed, on other kernels or ring setups.
- `own_withdraw`'s `at_draining` field is diagnostic only. It tries a replacement as soon as `draining` is printed, which races the withdrawal by construction. Its `tcp_listen_inodes` is read after that attempt, so it counts the replacement itself.
- `old_refs` (descriptors on the holder's socket right after the old run first serves) can include main's descriptor, which main closes just after the readiness barrier. The check is `old_refs_at_receipt == []`.
- `borrow_late_failure` makes the workers fail with `RLIMIT_AS`. Other late failures (steering, partial start) belong to #176.
- Not exercised here: health and metrics threads during the withdrawal, and a process-wide stop bound (#191).
