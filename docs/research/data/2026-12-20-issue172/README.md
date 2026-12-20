# #172 acceptance record: transactional UDP binding replacement

**Follow-up:** [Combined #183/#186 runs and refreshed held adapter](combined/README.md)
cover the FIFO and wildcard merge hazards below, both kernel lanes, native UDP
health and a real failed connect. The original record follows unchanged.

Branch `cyljacky02/issue-172-acceptance` (local), cut from integration 4261937. It merges #172's
policy-neutral product change 9c171d1 and later integration up to ec2db20. Neither #162 (held) nor
the local adapter is merged. This directory holds the Process / Wire evidence, the Worker Dispatch
evidence and the recipe that rebuilds both wire subjects.

`python3 summarize.py --check` recounts every raw row under `runs/` and every unit log under `unit/`
against `summary.txt`.

## Why the acceptance runs on an adapter

The product build has no movement policy: `forward` never calls `udp.replaceSession`, so a wire test
cannot observe a move there. The `rec-product-nopolicy-*` rows below confirm this. #172 states the
move transaction, and #162 (held) states when a move is allowed. Process / Wire acceptance therefore
runs on two subjects:

| subject | what it is | source |
|---|---|---|
| baseline `4ca9552` | held #162 candidate: evicts, then tries to admit | `adapter/baseline-4ca9552-on-3b9f78d.diff` on 3b9f78d |
| adapter `f091af3` | #162 with `forward` calling #172's `replaceSession`, on 9c171d1 | `adapter/adapter-f091af3-on-9c171d1.diff` on 9c171d1 |

Neither commit is on a remote. `adapter/reproduce.sh OUTDIR` rebuilds both source trees from commits
on this branch. It then checks every file against the blob ids recorded from the original commits
(`adapter/*.tree.txt`, 22 files each). The commit messages of f091af3 and e60bbcd describe the
conflict resolution. Docs and research logs of #162 are left out because the binary does not use
them.

Binaries were built on z156-floor with `zig build --release -Dtarget=aarch64-linux -Dcommit=<id> -j1`
(`builds/*`):

- baseline: `4fe5c18df3e997674edc6f92f25bb62786fd70446bfc1dbe4833fef7599cf183`
- adapter: `c2de4c685f36d36f5798a05ae452519ebe7f078d57acf9f43e92144af2354047`

## Lab

- **Guest:** z156-floor, `Linux lima-z156-floor 6.12.115+deb13.1-cloud-arm64 aarch64`, boot_id
  `7d8c4f7b-e26b-4c53-a16b-7c985cfe129b` in every row. z149-next was not used.
- **Locking and build settings:** every build and test ran as uid 501 under a single exclusive
  `flock -x -w 1200 /tmp/zl4-167-timing.lock`, with no nested locks and Zig `-j1` (`lab/lab.sh`;
  session scripts and logs are in `lab/sessions/`).
- **Isolation:** each wire case ran in a fresh `unshare --net` namespace containing only `lo`, under
  `timeout --kill-after`. The proxy and the driver ran under `setpriv` as non-root with no
  supplementary groups and no_new_privs. The only sysctl written is the namespace-local
  `ip_local_port_range=40000 40127`. Each run checks that the guest range is unchanged afterwards
  (`32768 60999`). No external traffic was sent.

## The driver (`test/wire/udp_move_transactional.{py,sh}`)

The setup uses one process with two worker rings. One worker's session table is full (16), and
spare capacity remains in the process. Backends A and B use TCP checks. On the same client there is
also a sibling VIP 127.0.0.2 → C and a filler VIP 127.0.0.3 → D. A's checks are stopped while its
UDP port stays open and observed. The `full` and `nonfull` phases run in both orders.

| phase | what must happen |
|---|---|
| full | Move refused (`sessions`). Nothing reaches any peer, and the ring's RECVs and the proxy's sockets (inodes and ports) are unchanged. |
| nonfull | B gets the datagram exactly once, and the next datagram uses the same new port. The old socket is retired, and exactly one new socket appears whose port is the one B saw. A late datagram from A to the retired port reaches no client. |
| descriptors | The proxy's soft `RLIMIT_NOFILE` is set to its lowest free fd. The move is refused (`descriptors`) and the binding stays. After the limit is restored, the same key moves. |
| source | Every free port of the namespace range is held. The move is refused (`source`), the binding stays and no socket leaks. After one port is released, the retry moves through exactly that port. |
| slot | A second refusal on the full worker. The filler session on that worker is ended (D's port closed, ICMP refused) and the same key moves. |
| back | A comes back UP. The binding kept by the first refusal reaches A from its original source port. Both workers' B bindings and the sibling VIP never changed. |
| run-wide | A receives nothing while DOWN. No datagram reaches a backend twice, and no refused datagram is relayed later. B receives 8 datagrams (4 moves plus their next datagrams). `attempted = moved + deferred` = 8 = 4 + 4, with `failed` 0. Exit is clean. |

The driver checks each kind of evidence on its own:

- `peer`: receipts and replies.
- `os`: RECVs per ring from fdinfo, and the proxy's sockets from `/proc/pid/fd` × `/proc/net/udp`,
  including unbound sockets that appear in no table.
- `legacy`: counters present in every build.
- `ledger`: the #172/#188 series. A series the build lacks is listed under `absent` and is never
  treated as zero.

## Results (driver 6b410ee2…, commit e675bc1; raw rows in `runs/rec-*`)

| rows | subject | result |
|---|---|---|
| rec-adapter-1..3 × both orders | f091af3 | **6/6 pass**, 0 absent series |
| rec-base-1..2 × both orders | 4ca9552 | **4/4 fail**, 4–5 `peer`, 13–14 `os`, 18 `legacy` (23 series absent) |
| rec-mut-* × both orders | f091af3 + one mutation | see the negative controls below |
| rec-product-nopolicy-1..2 | product tree (merge with 6b446b5)¹ | fail by design: flows stay pinned to DOWN A, nothing moves |

¹ This binary's version string reads `adapter-on-6b446b5`, but the adapter diff did not apply to
that tree (`git apply` fails on `src/config.zig` and `src/main.zig`, and failed atomically). The
binary is the unpatched product. It serves as the no-policy control.

What the baseline failures show (rec-base-1, full-first), independently of the #172 series:

- **Full worker.** The binding was evicted: ring RECVs went 16 → 15, `udp_sessions_active` −1, and
  `udp_sessions_moved` +1 was counted for a move that never happened. No peer received the datagram.
- **Descriptor and source refusals.** The same eviction occurred, and the retry opened a new
  session rather than moving one.
- **Back.** The kept binding was lost. A saw port 40082 where the original was 40072.
- **Slot phase.** By the time of the slot phase the earlier eviction had freed a slot, so the
  datagram that should have been refused was relayed. Totals were moved 5 against 4, and B received
  9 against 8.

On the adapter (rec-adapter-1, full-first) the original binding (40074) reached A again. In all 6
adapter rows, the source retry's new binding used exactly the released port (40000, 40002 or
40001).

Earlier rows were kept as checkpoints:

- `try1-*` used the first rework of the driver before it was committed.
- `final-*` and `mutwire-*` used driver 1de0a289… (commit f6aad5d). That driver missed the unbound
  leaked socket.
- `probe2-*` was the uncommitted fix.
- `red.jsonl` (798d2ec, z149-next) predates this record. Its nonfull "accounting" failure came from
  the old driver comparing a dict that included series the baseline lacks, which was a harness
  defect. Its eviction and lost-binding failures are real.

### Negative controls (mutations of `udp.replaceSession`/`admitSession`, `lab/mutate.py`)

| mutation | Process / Wire (rec-mut-*) | Worker Dispatch (mini build, `unit/mutunit-*`) |
|---|---|---|
| evict-first (#162's order) | fail (`peer`, `os`, `legacy`, `ledger`) | fail, 5 tests |
| leak-socket (no errdefer close) | fail (`os`: socket in no table)² | fail, 1 test |
| count-twice | fail (`ledger`) | fail, 4 tests |
| flow-ledger (move enters `udp_flows_refused`) | fail (`ledger`) | fail, 3 tests |
| no-sq-check | **pass**: not reachable at the wire | fail: submission-room test |
| no-buffer-check | **pass**: not reachable at the wire | fail: return-receive buffer test |
| no-up-check | **pass**: needs a health change mid-acquisition | fail: no-backend test |
| free-old-early (old slot freed at commit) | not run | fail, 3 tests including the new unsettled-send test |

² The leak was detected only after the driver fix in e675bc1. Driver 1de0a289 passed it
(`runs/mutwire-leak-socket`) because `/proc/net/udp` lists only bound sockets.

## Worker Dispatch (supporting)

These runs used `zig build test -j1` on z156-floor:

| tree | rows | result |
|---|---|---|
| product b1d08b9 (final) | `unit/unit-b1d08b9-1`, `-2` | 35/35 steps, 1327/1425 passed, 98 skipped |
| adapter f091af3 | `unit/unit-adapter` | 35/35 steps, 1315/1413 passed, 98 skipped; includes #162's "a deferred move drops its datagram … next one moves without a replay" |
| ee263f0 | `unit/unit-ee263f0-1` | one intermittent failure in 1 of 6 layouts |

The ee263f0 failure was #172's no-backend test with `expected 1, found 0`, the pattern produced
when the backend poll in `Relay.open` times out. A #175 claim test failed in the same run with
`EndpointStillBound` (ADDRINUSE on a shared guest). Runs -2 and -3 passed. b1d08b9 adds the second
turn of the loop that `settle()` already takes. That fix addresses the probable cause and has not
been proven to remove it.

#172's own Relay tests:

- commit and reuse;
- refusal for each of: session slot, descriptor, submission room, return-receive buffer, no
  backend up;
- since ee263f0: a move while the old binding's send has no outcome yet. That send settles once, on
  the old generation; at most one copy reaches the old backend and none reaches the new one.

## Coverage against #172

| criterion | Process / Wire (adapter) | Worker Dispatch | missing |
|---|---|---|---|
| Eviction counted as movement, full vs nonfull worker, both orders, global capacity available | baseline RED, adapter GREEN | — | — |
| Refusal keeps the prior mapping and its resources; never forwards to a DOWN peer; provisional claims undone once | sessions, descriptors, source; A sees 0 while DOWN; no leaked socket | each refusal reason, fd and slot checks | `memory` and `socket` (other errno) refusals are covered by no test |
| Success: the live backend sees the triggering datagram once, later traffic uses the committed binding, the sibling VIP stays on its route | 4 commits per row, sibling on the same client unchanged | commit test | wildcard listener with one client reaching two VIPs (#186) |
| Reconcile attempted, committed, deferred and failed with both observers | run-wide totals against A and B receipts | counters per test | `failed` (no backend, connect) at the wire: needs a policy race |
| Socket, descriptor and submission refusal; no replay of an ambiguous send | source and descriptor refusals with recovery; refused tokens never relayed | submission room, buffers; unsettled-send test (new) | submission and buffer refusals are not reachable at the wire |

Further gaps:

- **Kernel and architecture.** Only one kernel lane (6.12.115 floor) and one architecture (arm64) were
  used. The recommended kernel was not run because the owner excluded z149-next at the time.
- **#167 G0/G3 items not run** (they fall outside #172's acceptance list): simultaneous moves on one
  key or worker, a second real failure, and correlated overload.
- **Adapter versus latest integration.** The adapter is on 9c171d1 (integration 4261937). It does
  not apply to integration from 6b446b5 onwards (#174/#175 conflict in `config.zig` and `main.zig`),
  so the combined #162 + #172 behaviour on the latest integration is not wire-tested. Refreshing it
  is part of the #162 adapter work.
- **Health log noise.** The held candidate's TCP checker logs `[error] socket: MFILE` while the
  descriptor phase lowers the limit, and skips that check. B stays up; the driver uses `health_fall
  3` as margin.

## For the merger (not done here: these branches are not integrated)

- **#183 (86740c4, `Worker.canArmNewReceive()`).** `admitSession` refuses a move's return receive with
  `w.br.available() == 0` (src/udp.zig). Under #183's FIFO, a receive can park while credit is
  positive. When #183 merges:
  - replace that check with `!w.canArmNewReceive()`, which does not mutate;
  - keep `buf_exhausted` and `udp_moves_refused{buffers}` accounting as it is;
  - add a dispatch regression with a parked waiter and positive credit.
- **#186 (0a1b15c, `session.from`).** When #186 merges:
  - `admitSession(..., old)` must copy the old session's `from` (the original VIP) into the
    replacement;
  - the lookup and hash key must include it (#186's `lookup(w, lid, key, &from)`);
  - the wire driver should add a wildcard listener on which one client reaches two VIPs, and require
    the replacement to reply from the VIP the client used.
