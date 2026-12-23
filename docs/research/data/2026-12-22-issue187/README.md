# #187: retiring bindings are accounted for, and a source port rests before it is used again

Two things, one after the other in a binding's life. While it retires (replaced
by a move, or closed with operations in flight) its slot, flow credit and sends
are still its flow's and its cell's: counted apart from active and allocatable,
and bounded by `flow_max_retiring` and `max_retiring`. When its last operation
has completed, all of that goes back, but not its source port: that rests until
no datagram has been seen on it for `udp_reuse_after` (`src/reuse.zig`,
README "UDP", and the 2026-12-22 entry in `docs/agents/decisions.md`).

The earlier record of this ticket passed its accounting and failed its
isolation: a late datagram for a retired binding reached another client once
its port was reused. Nothing of that record is evidence here. The rows below
are new, on the source with #173 merged.

| file | what |
|---|---|
| `mutate.py` | fourteen negative controls, one mutation of the source each |
| `lane.sh` | builds and runs everything below from a `git archive`, on a lab guest |
| `cost.py`, `cost.sh` | worker CPU, kernel memory and descriptors per new flow |

The movement rows need [#172's labelled test adapter](../2026-12-22-issue172-tip/README.md).
They show the transaction, not that the product moves a flow: it does not.

## Criteria, rows, negative controls

Rows are `test/wire/udp_port_reuse.py` (P) and `test/wire/udp_retiring.py` (R;
`repeat` and `simul` on the adapter, `pinned` on the product), each judged by
`wire_verdict.py`. P and R's `pinned` are suites of `.github/process_wire.py`.

| Criterion | Rows | Turned red by |
|---|---|---|
| Consecutive failures with relief, correlated overload, simultaneous moves, pending old replies; no-move and unshaped controls | R `repeat:*`, `simul:*`; `pinned:control`; every `rate=0` | `early-release`, `no-flow-limit` |
| One and two spare slots, both worker orders, early retry, fresh client, quiet second binding, later retry; limits hold when active falls | R `repeat:{control,capped}:spare={1,2}:variant={fresh,quiet,standard}`, `simul:*:order={0,1}-first` | `no-flow-limit` (commits the move that must wait, and refuses the fresh client), `early-release` |
| Active, retiring and allocatable apart | R, every row: against receipts at the client that prove a generation still owes replies | `early-release` |
| Each claim released at its terminal event | R (slot, credit); P `stop`, `cell` and R's final account (the port, at the end of its rest) | `early-release`, `rest-is-session`, `no-cell-limit` |
| A failed replacement is never published | R: a deferred move leaves no new connected socket and one refusal | #172's and #173's records |
| A late reply is never attributed to a different client: within `udp_reuse_after` | P `late`, `distance`, `restart`, `killed`, `beside`, `heard-stop`, `heard-cut`, `heard-kill`, `untrusted`; R's late datagram to generation 0, now unconditional | `no-rest`, `deaf`, `no-lookup`, `trust-lost`, `no-wait`, `blind-end`, `rest-unmarked`, `lock-kept` |
| Both peers, an unaffected VIP; reordering is not migration; no reliance on generation numbers | R: backend, source port and socket table identify a binding, never reply order; the sibling VIP keeps its port | as above |
| A flow that has rested costs nothing more | P `silent` | `from-close` |
| Recovery (#173) takes no port others share while the old one rests | `recovery_capacity.py`, every `move` row | `refill-early` (its `simul` row passes under that mutant: no control for it) |

The planted late datagrams are one each, to a port whose flow is over, at a
moment when the build under test holds that port. A mutant that gives the port
away early has failed by then, and the driver stops there: none is sent.

## Results

Two arm64 guests, 6.12.115 and 6.18.68, Zig 0.17.0, `-j1 --release`. `src/` and
`build.zig` have not changed since 2b28235e; later commits changed drivers and
documents, and a row whose driver changed was run again.

| Rows | Binary | 6.12.115 | 6.18.68 |
|---|---|---|---|
| `udp_port_reuse` | product | 8 of 8 | 8 of 8 |
| `udp_retiring`, `pinned` | product | 2 of 2 | 2 of 2 |
| `udp_retiring`, `repeat` and `simul` | adapter | 13 of 13 | 13 of 13 |
| `udp_move_refusals`, `udp_move_transactional` | adapter | 5 of 5, 3 of 3 | 5 of 5, 3 of 3 |
| `recovery_capacity` | adapter | 38 of 38 | 38 of 38 |
| `udp_early_datagram`, `udp_blocked`, `udp_local_refusals` | product | 7, 5, 1: all | the same |
| `udp_source_exhaustion`, `udp_admission_pressure` | product | 4 of 4, 13 of 13 | the same |
| `lifecycle_receipts`, `stop_deadline`, `cell_budget` | product | 18, 40, 26: all | the same |
| `policy_update`, `control_retirement` | product | not run | 18, 39: all |
| the eleven mutants, 14 rows | mutants | not run on this source | 13 fail by the rule they break, 1 passes (above) |

Unit tests: x86_64, 6.12.115, 6.18.60 and the runner's kernel, Debug and
ReleaseFast.

### What it costs

Worker CPU per new flow at 2,000 a second, one worker, medians of five
interleaved rounds. **The ranges overlap, so read these as "some microseconds",
not as a figure.** `base` is 647c3da, before #173 and #187.

| | 6.12.115 | 6.18.68 |
|---|---|---|
| base, sockets closed at once | 34.1 us (21.2 to 43.9) | 47.7 us (34.8 to 56.1) |
| ports rest, 9,800 held | 42.4 us (23.3 to 54.2) | 59.4 us (43.1 to 66.9) |
| base, flows that idle out | 34.2 us (18.1 to 37.3) | 55.1 us (43.2 to 55.9) |
| the same, nothing left to rest | 33.7 us (28.1 to 38.9) | 54.7 us (38.3 to 58.4) |

- Memory: 2.4 to 2.6 kB of kernel slab and one descriptor per resting port, about
  what an idle session's socket takes. A stop with 9,800 of them took as long as
  one with none (0.22 s).
- Capacity: new flows a second are at most ports / max(`udp_reuse_after`,
  `idle_timeout`), which the plan prints. 28,232 ports and 60 s: 470.

### Few free ports, all neighbours

Before ports rested, new flows on a small block of free ports could take a
worker's whole time in searches that all succeed
(`udp_admission_pressure`, `churn_block_actual`). Now a port serves once per
rest, so at most free ports / `udp_reuse_after` searches a second succeed. No
other limit on searches was added.

**That was not enough, 2026-12-23 (#171).** On a slow machine those searches
still stopped an established flow: with a quarter of a core it kept 0.04 to 0.62
of its rate. Since then a flow tries the port next to the last one found before
the kernel searches (`src/port_search.zig`, README "UDP"). The table below is
from before that, on a quiet host.

| Free ports, `udp_reuse_after 1s` | New flows a second offered | The established flow keeps, 6.12.115 | 6.18.68 |
|---|---|---|---|
| 300, the suite's case, 4 rounds | 400, 1,600, 6,400 | 53 to 85% | 67 to 87% |
| 2,000, one round, uncounted | 1,000 / 2,600 | 100 / 91% | 99 / 83% |
| 5,000, the same | 2,500 / 6,500 | 87 / 73% | 102 / 64% |
| 10,000, the same | 5,000 / 13,000 | 91 / 69% | 90 / 63% |

The larger blocks are not cases of a suite: the driver's block, rates and step
were changed for them.

### Rows that failed on the way

- One `recovery_capacity` row on each guest (37 of 38) at 925ec618: on 6.12.115
  the driver's look came after the phase, which #173's last driver fixed; on
  6.18.68 `short-AB-actual` ran into its 90 s watchdog without a row, **cause not
  found**. Both passed in the one later run of all 38.
- `lifecycle_receipts` `partial_init_stalled`, 6.12.115, once: the first of six
  connections was reset. One worker of two fails to start there, by design, and
  a connection its listener had taken goes with it; that is the likely cause,
  not a shown one. Then 8 of 8 on this source and 8 of 8 on 647c3da.
- `policy_update` `held_borrow`, 6.18.68, once: a precondition of the driver,
  which found a worker running where it wants both idle. Then 8 of 8 and 8 of 8.
- `stop_deadline` `main_cannot_poll` and `clamped_refused` were faults of
  the drivers, fixed on the candidate and merged here.
- Runs that ended without rows because the guest's `/tmp` was full or its paths
  were in use are no results and are not counted above.
- An early fast unit lane on 6.18.60 failed one test with `Sys`; **cause not
  found**, not seen in the runs since.

## Not covered

- A reply that comes later than `udp_reuse_after`, a port that another program
  uses, and address translation behind zl4.
- No movement policy exists in the product; the movement rows are the adapter's.
- Loopback, arm64, one or two workers. No NIC, no long soak.
