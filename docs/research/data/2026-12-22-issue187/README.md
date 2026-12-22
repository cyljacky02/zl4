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
| Recovery (#173) takes no port others share while the old one rests | `recovery_capacity.py`, every move | `refill-early` |

The planted late datagrams are one each, to a port whose flow is over, at a
moment when the build under test holds that port. A mutant that gives the port
away early has failed by then, and the driver stops there: none is sent.

## Results
