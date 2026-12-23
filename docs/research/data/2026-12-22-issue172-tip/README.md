# #172 on the current tip: the movement test adapter, rebased

The product has no movement caller: `forward` never calls `udp.replaceSession`,
and the #162 hold and the 2026-12-21 UDP decision stay. A wire test of the move
transaction therefore needs a test adapter. The [last one](../2026-12-20-issue172/combined/README.md)
was cut for cc64c05 and no longer applies. This record carries it to the product
source of 1f48e6f, as a patch that is never applied to `src/` in the tree.

**Nothing here is evidence that the product moves a flow.** Every movement row
comes from a binary whose `-V` says `TEST-ADAPTER-172-movement`; the patch puts
that in `build.zig`, so it cannot be built without it, and `udp_move_refusals.py`
refuses any binary that lacks it.

| file | what |
|---|---|
| `movement-test-adapter.diff` | the adapter: 8 files, 81 lines added, 19 removed |
| `mutate.py` | negative controls: one mutation of the adapter tree's `src/udp.zig` each |
| `lane.sh` | builds and runs everything below from a `git archive`, on a lab guest |

*(2026-12-22, #173: the three files above were carried to the source with
`src/recovery.zig`. The adapter now also lets its plan accept `min_moves`, `mutate.py`
has #173's mutants (`r-`), and `lane.sh` a phase for `recovery_capacity.sh`. The
results below are of the files as they were at 1a63c1a. #187 carried the patch and its
mutants to the source with `src/reuse.zig`.)*

## What the adapter leaves alone

`replaceSession`, `admitSession`, `overBudget`, `refuse`, `closeSession` and
`onSendDone` are the product's, byte for byte: in `src/udp.zig` the patch touches
only `forward` (the caller) and one counter line of `onUpstreamRecv`. The run
exercises the shipped transaction, its #182 budget check and flow credit included.

## Hunk by hunk against the old patch

| file | old `combined.diff` | now | why |
|---|---|---|---|
| `build.zig` | nothing; the label was only `-Dcommit` | adds the `-V` label | a binary must say what it is whatever commit it is given |
| `config.zig` | `health_send` of up to 1232 bytes with an allocator threaded through the parser; `check_set`; `validateHealth`; tests | `health_send` of up to 16 bytes in a fixed field; UDP listeners only | the driver sends 2 bytes. What a UDP listener's check must name is #162's product question, not movement |
| `health.zig` | rewrote `probeGroup` and `record` | rewritten: a datagram target in `Sweep.start`, its answer in `look` and `answer` | `probeGroup` is gone (#170 turns, #171 funded slots). A probe now carries the event that settles it, because the deadline's second poll would find a datagram socket writable at once and call silence a pass. An answer first seen after the deadline is an unknown, as for an undatable handshake |
| `health.zig` | `record` forgets relay failures only when the check tested the relay's port; log reasons; `describe`; tests | dropped | passive-health policy and wording, not movement |
| `metrics.zig` | `udp_refused`; transport and target of a result | the same two, padding recounted from 86 words | the driver compares `udp_refused` and requires the transport label |
| `plan.zig` | the whole health block and a check kind | one flag, `udp_check` | only the label needs it |
| `tcp.zig` | a reason argument for `reportFailure` | dropped | log text |
| `upstream.zig` | `serves` over a `listed` array; reasons on `setUp` and `reportFailure` | `serves` from the selector's own `fail_open` and the backend's health | selection has a policy now (#179): `listed` would also have moved flows off a backend the policy excludes but health has UP, which #180 says keep their server |
| `udp.zig` | `forward` calls `replaceSession(w, old)` | calls `replaceSession(w, old, len)`, and rejects as `budget` or `move` | #182 made the trigger part of admission; on `error.Budget` its contract is one rejection, as `budget`. The call comes before the backlog and budget checks, which then see the new binding |
| `udp.zig` | `isRefusal`, `onRefused`, `replied`: an ICMP error on a send also ends the session | dropped; only the receive's ECONNREFUSED counts `udp_refused` | the product has since settled how it accounts a send that is told of an earlier refusal (#180), and that stays |

## Wire cases

`udp_move_transactional.sh --wildcard` (unchanged driver) on the adapter: both
orders and the failed connect. `--wildcard --pinned` on the product: established
flows stay on the DOWN backend, no move is attempted.

`udp_move_refusals.sh` is new. It adds what that driver could not force, and the
enforced cell's flow credit:

| case | what refuses the move |
|---|---|
| `socket` | `socket(2)` answers EPERM, by an external seccomp supervisor |
| `memory` | the same with ENOBUFS |
| `descriptors` | the proxy's real `RLIMIT_NOFILE` |
| `submission` | 125 unsubmitted sends in a 128-entry ring while every enter that only submits answers EAGAIN |
| `pending` | as `socket`, while the kernel still holds the old binding's sends back; then the move commits, also before they settle |

The earlier record called a submission refusal unreachable on the wire. It is
reachable: the supervisor holds one enter while the kernel queues a whole turn's
datagrams, so one turn fills the ring before it meets the trigger.

Each case refuses two flows' moves, lets one retry commit, returns the other to
A on its original source port, fills the cell to `max_flows` (the same flow is
the worker's last session slot) and asks for one more. A credit or slot returned
never, or twice, changes that last answer. Every datagram is unique, and must be
received once across the three backends, or never if it was refused. In `pending`
the proof that sends were outstanding is the kernel's (`SEND` entries armed in
the ring's fdinfo) and backend A's (datagrams it receives after B has the
trigger), not zl4's.

A retired source port is held by the driver from its retirement on, and nothing
is sent to one: no source tuple is reused here.

## Results at 2d7eeeb (its `src/` is 1f48e6f's)

Two arm64 guests, 6.12.115 and 6.18.68; Zig 0.17.0, `-j1 --release`; each row in a
fresh namespace, judged by `wire_verdict.py`.

| rows, per kernel | binary | result |
|---|---|---|
| wildcard full-first, nonfull-first | adapter | 2/2 pass on each; per row 8 attempts = 4 moved + 4 deferred |
| failed connect | adapter | 1/1 pass on each; 1 attempt, 1 failed |
| pinned control, both orders | product | 2/2 pass on each; 0 attempts |
| five refusal cases, three rounds | adapter | 15/15 pass on each; per row 3 attempts = 1 moved + 2 deferred |
| `socket` case | product | refused as unlabelled on each, as it must be |

In every `pending` row the kernel held 9 of the old binding's sends when the move
committed, and A received all 9 afterwards, once each, from the old source port.
B received none of them.

Binaries (SHA-256): product `5e9ea030…` (6.12) and `088bb958…` (6.18); adapter
`fc5a6342…` and `658a6df4…`. `movement-test-adapter.diff` is `03e46c88…`.
`zig build test` on the adapter tree (6.18, supporting only): 1849 of 1941 passed,
92 skipped, none failed.

### Negative controls

Thirteen mutants, one round of the five cases each. Each of the 22 checks fails under at least one.

| mutation | first of the checks that fail |
|---|---|
| `leak-claim` | `refused.claim_returned`, `stop.no_credit_left` |
| `release-twice` | `refused.claim_returned`, `fill.one_more_refused_by_cell` |
| `leak-slot` | `fill.every_last_flow_admitted`, `stop.clean` |
| `no-claim` | `refused.claim_was_taken` |
| `credit-early` | `moved.credit_follows_binding`, `held.credit_returned` |
| `count-twice` | `refused.counted_once`, `run.moves_reconcile` |
| `evict-first` | `refused.sockets_kept`, `refused.receives_kept`, `kept.same_binding_when_A_returns` |
| `forward-down` | `refused.reaches_no_peer` |
| `no-sq-check` | in `submission` only: `refused.counted_once`, `refused.sockets_kept` |
| `send-twice` | `moved.trigger_once_at_B`, `moved.one_socket_for_another` |
| `old-not-retired` | `moved.old_port_released` |
| `move-always` | `sibling.same_binding`, `moved.next_uses_it` |
| `replay` | in `pending` only: `held.settle_on_old_binding`, `run.each_datagram_once_or_refused` |

`leak-slot` passes `submission`, which is refused before a slot is taken.
`move-always` cannot set `pending` up (its flows leave A), so that row is an
error, not a detection.

## Limits

Two arm64 guests; one move at a time; no buffer-shortage refusal and no health
change during an acquisition on the wire (Worker Dispatch covers both). A budget
refusal of a move is #182's case (`cell_budget.py --move-adapter`), not repeated here.
EPERM and ENOBUFS from `socket(2)` are injected at the system call.

The adapter's UDP check takes any datagram on its socket for an answer. The socket is
connected, so only the backend can send one, but with one source port free the next
check of the same backend can get the port of the last, and an answer that comes after
its own check's deadline then passes the next. A number in each check, echoed by the
backend, would tell them apart; it would change the adapter and the backends of five
drivers, and is not there. So no row on the adapter shows that a late UDP answer is
refused. The product has no UDP check: its checks are TCP connects, for which
`health_turns` shows that (#170).
