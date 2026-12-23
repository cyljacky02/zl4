# #173: capacity a UDP binding replacement holds for itself

A replacement for a UDP binding needs a session slot, a descriptor, a source
port and ring entries, and new flows, checks and other programs take the same
things. `src/recovery.zig` lets a cell hold them in advance (`protect recovery`,
`min_moves N`).

**The product refuses `min_moves`.** It moves no flow (`recovery pinned`, #162
held), so what is held would serve nothing. **Nothing here is evidence that the
product moves a flow.** The mechanism is judged on #172's labelled movement test
adapter, whose `-V` says `TEST-ADAPTER-172-movement` and whose plan accepts
`min_moves`. Its patch, lane and mutants stay in
[the #172 record](../2026-12-22-issue172-tip/README.md), carried to this source.

## Rows

[`test/wire/recovery_capacity.py`](../../../../test/wire/recovery_capacity.py), one
fresh namespace each, judged by `wire_verdict.py`. ORDER is AB or BA (A answers, B
goes silent), RANGE is 40000-40031 or the guest's own 32768-60999. What the peers
receive, the clients' replies and the kernel's socket table decide; zl4's counters
must then agree.

| Criterion | Rows, per kernel | Their negative control |
|---|---|---|
| Both orders, both ranges, one to three free ports, during a check and between checks | `move-*`, 24 | `unfunded-*`, 4: the same move without `min_moves`, one port free, during B's check |
| Funded: the request once to A in either phase, checks and other flows go on | `move-*` | `r-unfunded`, `r-no-refill`, `move-always` |
| Underfunded: refused and counted, no phantom, no false move; a later request recovers | `short-*`, 4 | `r-borrow`, `r-no-retry`, `evict-first`, `forward-down` |
| Simultaneous replacements, another program holding every free port, claims outstanding and retired | `simul-*`, 4 | `r-unfunded`, `r-borrow`, `r-no-refill` |
| A held port takes nothing in before its replacement commits | `ingress-*`, 2 | `r-no-guard` |
| The socket of a refused replacement is never used again | `rollback-*`, 2 | `r-same-socket` |
| One socket per address family, IPv6 included | `families-*`, 2 | `r-ipv4-only` |
| A held reservation keeps no drain waiting | every row's stop | `r-drain-waits` |
| The product refuses `min_moves` with its reason, binds nothing, and moves nothing without it | `product`, 1 | the source before #173 |

*(2026-12-23: `move-*` also hold zl4 to what it says of each backend's checks, taken
by itself. The adapter's UDP checks are never funded, so with one port free the two
contend for it, and in some rows below A had no check at all while B had three or four a
second. The driver added the two up and passed whatever zl4 said. Now, for each backend,
within the freshness bound (720 ms here) either a check reached it or a turn is counted
as an unknown for want of a source port, and a result older than the bound is reported
stale. `silent-*` is the planted fault: the driver forgets A's checks and what zl4 said of
them, and the row must fail. The results below are of the driver before that.)*

A free port is one that no lasting socket of the namespace holds. A UDP check of the
adapter takes one while it is in flight; that is the contention in `move` and
`unfunded`. The other rows check over TCP, as the product does.

Not covered: a reservation for a server given as an IPv4-mapped IPv6 address. Its
socket is held as an IPv6 one, and its port is looked up and marked as IPv6's; once
connected its datagrams are IPv4, whose entry for that port was not asked. Only a
build that moves flows holds reservations at all.

## Results

Two arm64 guests, 6.12.115 and 6.18.68, Zig 0.17.0, `-j1 --release`. Binaries of
3770304; `src/` and `build.zig` have not changed since. Later commits changed the
driver only, and a row affected by a change was run again.

| Rows | Binary | 6.12.115 | 6.18.68 |
|---|---|---|---|
| `move` | adapter | 24 of 24 | 24 of 24 |
| `short`, `simul`, `ingress`, `rollback`, `families` | adapter | 14 of 14 | 14 of 14 |
| `product` | product | 1 of 1 | 1 of 1 |
| `unfunded`, which must fail | adapter | 4 of 4 refused as `source`, nothing at A | 4 of 4, the same |
| `unfunded`, small and actual | adapter on 647c3da, without #173 | 2 of 2 refused as `source` | 2 of 2, the same |
| `product` | 647c3da, without #173 | fails: an unknown directive | fails, the same |
| the eleven mutants above, 14 rows | mutants of the adapter | every row fails, by the rule it breaks | not run |

Binaries (SHA-256): product `d37f0cf0...` (6.12) and `abeb9414...` (6.18); adapter
`2cfaa7c3...` and `0c87436c...`.

In the 48 `move` rows A had the request within 1.9 ms of its being sent, during B's check
or after its end. In `simul`, two of four requests in one batch committed on exactly the
two held ports, the other two were refused as `recovery`, and each moved on its next
request with no port free anywhere. A stop took at most 0.2 s of a 3 s drain.

With `r-no-guard` the socket had 3,584 bytes queued when the move came. None reached a
client: the look before the first request (#171) found it and ended the new binding,
so the move was lost.

Earlier attempts, all setup faults of the driver and none a finding: with the full
range `select()` met descriptors above 1023 and `/proc/net/udp` skipped sockets while
others closed, so 16 of 20 such rows ended as errors on each guest; `families` waited
for a log line in another spelling, then restored an IPv6 check over IPv4. In the first
whole run one `move-AB-actual-*-gap` row on each guest was thrown out, not judged: the
driver's own look came back after the phase had ended. Those rows did not record when A
had the request. The driver now proves the phase by the peers' receipts, and all the
`move` and `unfunded` rows were run again.

Supporting only: `zig build test` on x86_64 (6.12.115, 6.18.60 and the runner's kernel;
Debug and ReleaseFast), and the `recovery`, `plan`, `udp`, `metrics` and `worker` tests on
both arm64 guests. They cover the enforced cell's flow credit, the kept ring entries, the
port-search rest and the plan's limits, which no row here does. #172's own rows on the
same binaries: move 3 of 3, pinned 2 of 2, refusals 15 of 15 on each kernel.

## Limits

- One worker, loopback, one round per row, arm64. No product movement policy exists.
- **With one free port, two unfunded UDP checks contend for it whether or not anything
  moves**: in 5 of 16 such rows A got no check in a second, before the move and after it.
  There the rows show that the move left as many ports as before and that checks go on in sum, not
  that each peer kept its turns. With two or three free ports each peer got at least three
  a second. Funding checks is `min_checks` (#171), which the adapter's UDP checks do not use.
- Not covered by a reservation: relay buffers for the return receive, kernel socket
  memory, and a ring that takes nothing beyond the kept entries.
- When a source port may be used again after a binding retires is #187's question.
  Here the kernel chooses, and nothing is sent to a retired port. With #187 a
  reservation takes a port again only once the old binding's has rested, and needs
  four ring entries, not five; [its record](../2026-12-22-issue187/README.md) has the
  rows above again on that source.
