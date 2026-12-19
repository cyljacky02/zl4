# Replaying the UDP contract review (2026-12-19)

This is a measurement archive, not a change to a shipping binary. [Findings and recommendations](../../2026-12-19-udp-contracts.md) and [kernel sources](../../2026-12-19-sendmsg-kernel-contract.md). The probes launch real release processes unless explicitly marked synthetic. The `*.patch` files are **diagnostic inputs**, not production fixes. In particular, do not ship `listener-only.patch`: it can wait for a cancel that never got submitted.

## Read the record first

```sh
# From this directory
shasum -a 256 -c SHA256SUMS
python3 -B derive.py
```

`derive.py` checks this sitting, including its failures. Passing it means the data are internally consistent, **not** that the software passed. `pressure.py`, by contrast, returns nonzero on loss. A timed-out, skipped, interrupted, wrong-kernel or unpressured row is not a passing row. Do not turn the outer loop's exit status into the verdict of its children.

| Input | Identity |
|---|---|
| `77d1c36` | main `77d1c36fa171df031169a385d0b85199323d1426` |
| `293dd2f` | PR 164 `293dd2f29fcb8364c652a1db7362f39c34c4c8d8` |
| `91636a3` | PR 162 `91636a389c9dae92f398624e6c4c4028c24d46e2` |
| `da6b855` | PR 141 `da6b855901e8a8f3df73a39f82f31958fe43f272` |
| `trial` | `293dd2f` plus `wildcard-mode.patch` only; **not** the listener barrier |
| `progress` | stock `293dd2f` plus `single-wake.patch`, one waiter per tick (diagnostic LIFO, not a fairness solution) |
| `barrier/baseline` / `barrier/candidate` | stock `293dd2f` / `293dd2f` plus `listener-only.patch` only; **not** `77d1c36` vs `293dd2f` |
| `joint` | diagnostic three-way source integration of `293dd2f` and `91636a3` with `joint-resolution.patch` over Git's conflict output, then `wildcard-mode.patch`. Not a GitHub head. `src/udp.zig` SHA-256 `2421cbbc4d5462f985f83defca1a5c2c5349c50c809403755585b969bed51a77`. |
| `floor` / `next` | arm64 Linux `6.12.115+deb13.1-cloud-arm64` / `6.18.68-061868-generic`, Zig 0.17.0, Python 3.13.5 / 3.14.4. **Not** x86_64 or Linux 6.18.60. |

`tracker.tsv` contains number, kind, state, labels, merge object if any, title. It is a point-in-time index, not a dump of private comments. Query: `gh issue list --state all --limit 1000 --json number,title,state,labels,body,comments` and `gh pr list --state all --limit 1000 --json number,title,state,labels,mergeCommit,body`, plus open-PR refs, reviews and checks. GitHub IDs 1–166 occur exactly once. The full histories of the PRs are not duplicated here.

## Rebuild

Use a fresh directory and a clone with all four objects (fetch the PR heads by number if necessary). At its root run `bash docs/research/data/2026-12-19-udp-contracts/prepare.sh /tmp/zl4-contracts-NEW`. This only assembles throwaway source trees; the script checks the conflict resolution against the exact UDP blob. Git 2.56.1, ordinary merge conflict markers, short labels as written. In a disposable Linux VM, from that new directory as an ordinary user:

```bash
set -euo pipefail
for x in 77d1c36 293dd2f 91636a3 trial progress joint barrier/candidate fault lifo fifo; do
  id=$x
  case $x in fault) id=293dd2f-fault;; progress) id=293dd2f-single-wake;; joint) id=joint-trial;; barrier/candidate) id=293dd2f-listener-only;; esac
  (cd "$x"; zig build --release -Dcommit="$id"; sha256sum zig-out/bin/zl4)
done
ns() { sudo -n timeout 30s unshare -n python3 -IuB "$@"; }
lo() { sudo -n timeout 90s unshare -n bash -ec '
  ip link set lo up
  exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs python3 -IuB "$@"
' _ "$@"; }
```

Require `io_uring`, iproute2 including `tc` with TBF, veth support, `util-linux`, sudo and unprivileged access to the compiled executable. **Never run on a shared production network.** `ns` runs the network setup and client driver as root in a new network namespace; it starts the proxy with the original UID/GID and no supplementary groups. `lo` drops privileges before running the probes. Use outer watchdogs; don't disable Python assertions.

## Receipts and negative controls

- **`logs/{floor,next}-uring.log`**: `cc -O2 -Wall -Wextra uring.c -o uring -luring`, then `sudo -n timeout 38s unshare -n python3 -IuB uring.py` in the disposable VM. Add `liburing-dev` and a C compiler. This standalone comparison reuses the prior review's program; no zl4 code. The driver launches that local test executable as root in its isolated namespace; review the source first. Exit 0 means the experiment ran: compare `CQE_ok`, `EAGAIN`, `other` and `verified`, not exit alone.
- **`logs/gate-{floor,next}.log`**: `ns pressure.py ./293dd2f/zig-out/bin/zl4 small` is the shortest red on the floor. Repeat separately for `defaults` and `vip` and for `trial`; run `small` and `defaults` on `77d1c36`. The latter collapses the six VIPs, so it is not a matched VIP control. The new tests used unconnected clients, compared every byte, recipient, address and port, rejected duplicates and foreign frames, and sampled retained buffers. The `rc=` lines are individual child statuses. A sampled minimum of 256/4096 held is a **test setup check**, not a kernel threshold. `small` and `vip`: 6 × 54 replies, 1,200 bytes, 1,024 kbit/s, `sndbuf 1`, 128 SQ, 512 buffers. `defaults`: 128 × 60, 10 Mbit/s, no socket, buffer or SQ override. The cases do not require delivery order. `vip` uses one client socket to six different IPv4 destinations. This is separate from the original review's connected-client burst.
- **`logs/cross-kernel.log`**: take the very same `293dd2f` and `trial` Linux arm64 binaries built on the floor and place each under `<floor-head|floor-trial>/zig-out/bin/zl4` on the 6.18.68 VM. Run the `small` and `defaults` pressure tests there. Compare SHA-256 with the floor, not just `-V`. `logs/binaries-*.txt` records the two guests' native build hashes. No binaries are published.
- **`prior/`**: selected evidence from the preceding review, not this sitting. The `*.log` files are unchanged; `*-policy.txt` retains the `test policy`, `table=` and `unchanged flow` lines, `*-burst*.txt` the result, geometry and accounting lines, and `mutations.txt` the runner headers and final summaries rather than local stack traces. The `lab.py` and `burst.py` files are that review's original diagnostic scripts.
- **`logs/replayed-burst-floor.log` and `logs/dose-floor.log`**: previous review's connected-client diagnostic, distinct from the new gate. From `prior/`, in a disposable VM with **trusted locally built executables only** (this earlier script runs the proxy as root in the private namespace): `ns burst.py ../293dd2f/zig-out/bin/zl4 128 60 1200 10`. Order at 60: trial, PR, main; only the kernel, geometry, count, metrics, qdisc and exit lines are retained. Then PR alone with 40, 50, 46, 52, 54 and 48 instead of 60, one sitting, retaining kernel, geometry, result, metrics, qdisc lines. Script exit 0 checks error reconciliation, **not** delivery. Do not use as a release gate.
- **`logs/geo-*.log`**: `ns headroom.py ./293dd2f/zig-out/bin/zl4 57 --live --paced`, then `ns headroom.py ./$x/zig-out/bin/zl4 8185 --defaults --live` without and with `--paced` for `293dd2f`, `77d1c36`, `trial`, `progress`. `--defaults` keeps the default arena, SQ, tick, pool size and socket buffers, but still uses one worker, three listeners, stats, `idle_timeout 0`, a near-full arena and an intentionally extreme 1 kbit/s veth. It uses 144 slow-path clients rather than one. `--paced` spaces the twelve unrelated sends 3 ms apart, before the observation window. No SIGSTOP. The earlier `steady`/`progress` runs predate the addition of these options.
- **`logs/steady-*.log`**: `ns headroom.py ./293dd2f/zig-out/bin/zl4 57 --require-progress` fails if the second port still has a backlog when checked. The observation runs omitted that final assertion. Run held counts 57, 56 and 60 against `293dd2f`, `77d1c36`, `trial`. The default coalesces a burst by stopping and immediately resuming the proxy. `--live` does neither; floor `293dd2f` held counts in order: 57, 56, 60, 61, 58, 57, 56, 60. A third listener must progress, `bufs_held` must be stable at both observations, and the second must deliver all twelve after removing the first path's TBF. Removing a qdisc can discard its queued traffic: **only the unrelated port is the delivery oracle**. `steady-next.log` extracts the observation and recovery lines from the combined Linux 6.18 run.
- **`logs/progress-*.log`**: run `ns headroom.py ./progress/zig-out/bin/zl4 57 --require-progress`, then 56, 60 and 61. The window includes an extra control exchange and 25 ms settle. The first successful variant is not a fairness proof or a production latency bound.
- **`logs/interop-*.log`**: `lo interop.py ./77d1c36/zig-out/bin/zl4` in a fresh directory with a copy of the script and a path to the executable. Ordinary TCP copying, concurrent reads, only the backend FIN timing changes. No socket stall is induced. Temporary VM directory names in those logs are run-specific.
- **`logs/new-handoff-*.log`**: `bash handoff-run.sh joint` runs both unmodified heads (`91636a3`, `77d1c36`) and the temporary integration. A's TCP check is closed while both UDP endpoints remain able to reply. No receive on either backend within 350 ms is paired with `udp_packets_up`, `udp_dropped`, `conns_rejected` and the next request, not just a timeout. One spare, none, one (fewer clients), none, one. `lo handoff.py ./91636a3/zig-out/bin/zl4 --require-handoff` makes a miss red. `lo handoff.py ./joint/zig-out/bin/zl4 --paired-burst --require-handoff` batches 8 moves from 8 clients × 2 VIPs; only this burst uses a controlled SIGSTOP/SIGCONT. Verify all unaffected siblings still reply from their VIP. The observed spare-slot relation is not a general capacity law. `logs/joint-build.log` includes the focused floor test: `zig test --dep build_options -Mroot=src/main.zig -Mbuild_options=testopts.zig --test-filter udp.test --test-filter health.test --test-filter pktinfo.test` inside `joint`, in a non-root loopback namespace. `testopts.zig` used the `OPTIONS` literal from `293dd2f`'s Issue 149 `probes/mutations.py` (version `dev`, evidence disabled, ordinary defaults). `tar` warnings concern ignored macOS extended attributes, not test results.
- **`logs/sweep-*.log`**, **`logs/check-tcp-*.log`**: `lo sweep.py ./91636a3/zig-out/bin/zl4` uses UDP health requests; `lo sweep_tcp.py ./$x/zig-out/bin/zl4` uses `check=` with occupied local listen queues, on `77d1c36`, `293dd2f`, `91636a3`. Send TERM at first probe or first `SYN_SENT`, respectively. Time is monotonic to observed exit; `drain_logged` only says the worker had logged its drain when sampled. No relayed sessions or stats thread. `drain_timeout` is a connection-drain setting, not a documented process deadline.
- **`logs/reader.log`**, synthetic: `(cd ci-da6b855; bash ../reader.sh)`, repeat with `ci-77d1c36` (`mainci` in log). Observe a good test, an unknown result, then the same unknown with only its reader failing. Two further controls return a zero process status while printing `FAIL` and `LEAK` independently. The counts before each case set are successful fixtures from `bash .github/account-lane-test.sh`; `ACCOUNT_LANE_TEST_CANARY=1 bash .github/account-lane-test.sh` must fail on the canary alone. The second implementation `reader-eacces.sh` (same invocation, non-root, `logs/reader-eacces.log`) injects a permissions failure after the count so the real `awk` reads a now-unreadable file. No real CI corruption is asserted.

### Listener release: two different successors

**Negative control**: `lo refusal.py` compares `barrier/candidate` with the same build plus `refuse-cancel.patch` (`fault`). It returns false in the listener cancellation path on every request; the current worker made exactly one attempt per run. `logs/refusal-*.log` record the deliberate fault and watchdog. An `exit None` means alive at the observation, not a diagnosed infinite wait. The script kills and reaps only its child. This does not simulate a real SQ filling or establish the frequency of a refusal.

In `barrier/`, use the **unmodified** scripts extracted from `293dd2f` by `prepare.sh`. Each invocation uses its own namespace:

```bash
cd barrier
old() { sudo -n timeout 150s unshare -n bash -ec '
  ip link set lo up; ip addr add 10.9.0.100/32 dev lo
  export SANDBOX_NETNS=$(readlink /proc/self/ns/net)
  exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs python3 -IuB "$1"
' _ "$1"; }
old balanced.py
old restart.py
mkdir next; cp balanced.jsonl next/; python3 analyse_balanced.py
```

`logs/barrier-*.jsonl` and `.txt` use the **plain-socket** successor, 24 balanced blocks with 8 pairs and 2 plain controls per block. The historical analysis script expects a directory literally named `next` even for the floor. Its intervals resample blocks, not packets. `first_ms` starts at the parent's return from `wait`, not at TERM. In `logs/restart-*.jsonl` the old proxy has processed a request and the new one is a real four-worker proxy. The latter's acceptance point is backend receipt, after successor startup. Compare like with like, not the two probes' absolute rates. Upper scan times and a zero count in a finite trial are not lifetime proofs.

## Follow-up experiments (`follow-up/`)

Added after the initial archive to isolate four narrower questions on the same two arm64 guests (`6.12.115+deb13.1-cloud-arm64` and `6.18.68-061868-generic`). All diagnostic patches remain throwaway inputs, not production fixes.

`prepare.sh` stages the drivers under `follow-up/` and creates separate `lifo` and `fifo` trees. From the prepared directory, after the build loop above, run the following once per guest. Capture output separately from the archived logs. `--reverse` changes the worker order only in combination with `--local`.

```bash
bin=./91636a3/zig-out/bin/zl4
lo follow-up/second.py "$bin"
lo follow-up/local.py "$bin" --local
lo follow-up/local.py "$bin" --local --reverse
for mode in stay move; do
  ns follow-up/overlap.py "$bin" bound "$mode"
  ns follow-up/overlap.py ./joint/zig-out/bin/zl4 wild "$mode"
done
for x in 293dd2f lifo fifo fifo lifo; do
  for first in short long; do
    ns follow-up/fair.py "./$x/zig-out/bin/zl4" "$first"
  done
done
```

### Later boot: 6.12.122 is not the .115 floor

Check `uname -r` before every run. The same Lima instance restarted on `6.12.122+deb13-cloud-arm64`. `follow-up/identity-122.log` records that boot, the Zig version, source and executable digests. `follow-up/crossover-122.log` starts with the **new #162 build** digest; the six JSON lines instead use the **original .115 #164 and trial executables** as in `logs/cross-kernel.log`. Stage those under `floor-head/zig-out/bin/zl4` and `floor-trial/zig-out/bin/zl4` (original binaries not distributed). The #162 executable was built from `91636a3` as above on .122; its digest differs from the earlier builds. Use the same `ns` wrapper and stop on error:

```bash
for mode in small defaults vip; do
  for x in floor-head floor-trial; do
    ns pressure.py "./$x/zig-out/bin/zl4" "$mode"
  done
done
for test in 1:256:fresh 1:256:quiet 1:0 1:256 2:256 3:256 2:256 1:256 1:0 1:256:quiet 1:256:fresh; do
  IFS=: read -ra args <<< "$test"
  ns follow-up/repeated.py ./91636a3/zig-out/bin/zl4 "${args[@]}"
done
```

`follow-up/retirement-122.jsonl` contains the complete matrix after correcting optional-argument parsing (an earlier invocation stopped at `fresh` before starting that case). Each row uses a new namespace, 15 live sessions, one worker, `max_conns = 15 + spare`, two UDP backends and a single client triggering successive moves. Before each DOWN, queue 48 distinct 1,200-byte replies on the current binding; the proxy's client-facing veth alone is shaped. Suppress one backend's health replies, observe DOWN, send a uniquely tagged request and observe both backends. After a successful move, allow recovery to UP before suppressing the other backend. Rate `0` leaves the path unshaped and waits for all replies before each failure. Rate `256` is kbit/s. `quiet` omits the second batch; `fresh` uses a previously unused client socket for the post-miss probes. `held` and `active` precede each request. A miss requires no backend request within 240 ms, no packet queued upstream and a matching rejection/drop. The next attempt follows that window; `drained_retry` waits for all exact replies and zero held buffers. It does **not** measure earliest recovery. The script checks receipts, counts and pressure-path drops but intentionally reports rather than rejects admission failure. `derive.py` checks the archived outcomes, not a future build.

### Original two-guest follow-up receipts

- **`build-{floor,next}.log`**: release builds (`zig build --release -Dcommit="$x"`) for `91636a3`, `293dd2f`, `lifo` (`293dd2f` + `single-wake.patch`), and `fifo` (`293dd2f` + `single-wake.patch` + `follow-up/fifo.patch`), plus SHA-256 digests of `zig-out/bin/zl4`, `src/worker.zig`, and `src/rearm.zig`. `91636a3` and `293dd2f` match `logs/binaries-{floor,next}.txt` identically. `lifo` differs from `progress` only in `-Dcommit` string.
- **`second.py`, `second-{floor,next}.log`**: `lo follow-up/second.py ./91636a3/zig-out/bin/zl4`. Unmodified PR 162 with native UDP `health_send` only (no TCP `check=`, no SIGSTOP, default `idle_timeout`), one worker, two sequential genuine backend silences (`0` then `1`) with recovery between them, at `(live, spare)` = `(16, 1)`, `(16, 0)`, `(128, 0)`, `(128, 1)`. Across both kernels: 8/8 full-pool first post-DOWN datagrams lost (`udp_sessions_moved=1`, `udp_dropped=1`, `conns_rejected=1`, `udp_sessions_opened=0`, `udp_packets_up=0`, `udp_sessions_active=-1`), 0/8 lost with one spare; every retry reached the live peer.
- **`local.py`, `local-{floor,next}.log`, `reverse-{floor,next}.log`**: `lo follow-up/local.py ./91636a3/zig-out/bin/zl4 --local` (and with `--reverse`). Two workers, `max_conns 32` (`perWorkerCap` = 16 per worker), native UDP `health_send`, six runs per kernel per order (24 pairs total). Reads `/proc/<pid>/fdinfo` pending `RECV` (`op=27`) counts on each worker's `io_uring` fd to stop as soon as one worker reaches 16 while the process still has 1–11 spare slots (median 5). Tests the nonfull worker then the full worker (`local`), and the reverse order (`reverse`), on the same PID after one `DOWN`. Across both orders and both kernels: 24/24 full-worker misses and 24/24 nonfull-worker deliveries; `udp_sessions_moved=1` every time.
- **`overlap.py`, `overlap-{floor,next}.log`**: `ns follow-up/overlap.py <binary> bound|wild move|stay` using unmodified `91636a3` for `bound` (`10.59.0.40:27910`) and `joint` for `wild` (`0.0.0.0:27910`). One worker, one logical client/VIP, `sndbuf 1`, `buffers 256`, `256 kbit/s` TBF on the client veth (`0` qdisc drops). Sends two batches of 48 × 1,200-byte replies separated by a second request, after `DOWN` (`move`) or a comparable delay (`stay`). Only `move` changes backend and upstream socket. On both kernels and both `bound` and `wild`, `stay` sampled 64 held buffers (74 accepted, 22 shed), while `move` sampled 86 with `udp_sessions_active=1` (96 accepted, 0 shed). `MAX_INFLIGHT` (64) bounds each session generation, not the logical flow. In **both** modes 39 first-batch replies arrived after the first second-batch reply. The batch labels in `receipt_order` identify different generations only in `move`; reordering alone does not identify a migration.
- **`fair.py`, `fifo.patch`, `fair-{floor,next}.log`**: `ns follow-up/fair.py ./<build>/zig-out/bin/zl4 short|long` on `293dd2f`, `lifo`, and `fifo`. One worker, 64 buffers, 100 ms tick, `idle_timeout 0`, slow path holding 61/64 buffers (3 free), no SIGSTOP, competing listeners with 6 (`short`) vs 150 (`long`) datagrams plus a live control listener. Each build runs both park orders (`short` first vs `long` first; `lifo` and `fifo` repeat each order twice per kernel). `293dd2f` forwarded only 3/6 short and 3/150 long before relief (0/4 short complete). `lifo` left `short` at 3/6 at ~562–571 ms whenever `short` parked first (0/4 complete, `long` drained 18) and completed 4/4 when `long` parked first (`short_complete_ms` 83.97–96.26). `fifo` completed 8/8 in both orders (`short_complete_ms` 81.92–96.91 when first, 191.03–209.62 when second). `fifo.patch` uses a linear tail walk and is strictly diagnostic; production needs an O(1) FIFO queue with O(1) unlink on retire.
