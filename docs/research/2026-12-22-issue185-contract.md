# #185 contract: quiet services beside sustained overload

*(2026-12-25: the drivers in `test/wire/` that this contract names are no longer in the tree. The [evidence archive](2026-12-25-issue167-evidence-archive.md) says in which commit they are. The text below is unchanged.)*

Committed before any counted row. It fixes what zl4 promises for the opt-in
profile of the README ("Isolating a quiet service from a busy one"), how that
is measured, and what makes a row invalid. The numbers are the closing
decisions of 2026-12-22 for #167, taken from the bounds #184 froze. They are
not tuned after a counted row: a change is a new version of this file, and
rows keep the version they ran under.

**Version 2, 2026-12-23, still before any counted row.** The final review of
#167 found faults that a row let through. No bound is changed or loosened. New:
empty replies are matched to what their own flow was offered, no longer to the
whole listener's; a loss counted that did not happen fails as one not counted
does; after the relief every busy flow has an exchange, and the kernel is asked
for the receives it holds; the rows with a planted fault.

**Widened on 2026-12-24, after counted rows of `4ab9e8b9` had been seen.** Found
while its `NO-GO` was examined, and not by a row of this contract: a relay whose
peer aborted, or that the drain deadline or `half_close off` ended with bytes
held, was closed normally, so the other peer read a part and an end of stream;
and a tick could end a relay or a flow as idle ahead of bytes that had arrived
in time. The exception for TCP bytes named `idle_timeout` alone, and said
nothing of these. The promise now covers them, and nothing in it is narrowed.
No bound, row or repetition here is changed; `test/wire/relay_end.py` shows it
(#193, group 7). Two reviews the same day added `half_close off` over bytes that
had arrived but were not held, and the limit in the table: a peer whose own
bytes zl4 has not read is reset by the kernel, its whole stream or not.

**A check corrected on 2026-12-24, before any counted row of the next candidate,
after counted rows of earlier ones and a red row of a rehearsal had been
seen.** `shed_only_for_the_cell` took `budget` as the only reason. The promise
below says "each counted under its reason", and zl4 refuses a flow a 65th
datagram under way as `backlog`. In `retired` 16 new flows a second carry the
whole offer, and one reaches that now and then: in 13 of 120 rows of `4ab9e8b9`
and 11 of 120 of its successor, in turn on a busy host, every time replies of
the busy listeners, with the quiet services whole. Such replies are now left
out in `retired`, as those of a flow that ends are, and nowhere else. In return
the check asks that no UDP flow but the quiet one is outside the cell, which
no check did. No bound is changed.

## What is promised

Isolation **between listeners in different cells**, where the busy ones are
UDP listeners in an enforced cell whose budgets leave the others their
buffers. For each valid repetition, UDP and TCP judged apart:

| | Bound |
| --- | --- |
| Quiet service, during the overload | every message answered, whole and once; at least **99.9 %** within **50 ms**; none shed |
| After the overload ends | every message sent from **1 s** after it on answered within 50 ms |
| Backlog | within **10 s** nothing held, pending or parked: no relay buffer, no UDP send, no byte unread or unsent on a zl4 UDP socket, and no receive parked: the kernel has one for every UDP listener, UDP flow and direction of a TCP relay. From 3 s after the relief every busy flow there is has one exchange of its own, answered within 1 s |
| Shedding | only in the overloaded cell, whole datagrams, each counted under its reason |
| TCP bytes | never lost, altered or cut short, on any relay. A relay is cut short only when a peer aborts or its connection fails, when `idle_timeout` ends it because its peer took none of the bytes zl4 held for it, at the drain deadline, or by `half_close off`. It is then reset, so that no peer reads an end of stream after a part, unless it was sent its own whole stream before (the kernel still resets it if zl4 has not read all that it sent), and counted (`zl4_peer_resets`, `zl4_io_errors`, `zl4_timeouts`, or `zl4_local_wait_closed` when something else waited too; the last two ends have no counter of their own) |
| A deadline | judged after everything that had arrived by then, however long zl4 itself was held up; under load without a pause, 50 ms after it, by what has been read and what a TCP socket still has |

**Refused, in words and not measured here:** isolation between clients of one
UDP listener, which share one socket; isolation from a busy TCP listener,
which cannot be in an enforced cell; isolation of a worker's CPU time.

## Rows

`test/wire/cell_budget.py sustain` (`cell_sustain.py`), through
`cell_budget.sh` and `wire_verdict.py`, listed as the laboratory suite
`cell_sustain` of `.github/process_wire.py`. One worker, so every service
shares it. One row is a geometry and a load:

| Geometry | Arena |
| --- | --- |
| `constrained` | 128 x 4 KiB; beside stuck TCP relays 512 x 4 KiB |
| `default` | the defaults, 8,192 x 32 KiB |

Everything else is the same in both. The busy cell has `max_buffers 112`,
#184's `D`, and its listeners `sndbuf 1`. The busy flows' clients are behind
one path shaped to 1,024 kbit/s, of which 112 datagrams are about a second.
Each busy listener has 128 flows. `udp_reuse_after` is its least, 1 s, not the
default: the socket of an ended flow is held until its port has rested (#187),
with a datagram that came too late unread in it, and the backlog bound is about
what is still to be served.

| Load | What is added to the quiet services |
| --- | --- |
| `quiet` | nothing: the quiet control |
| `one` | one busy UDP listener |
| `two` | two |
| `retired` | two, whose flows are silent after one second and end (`idle_timeout 250ms`) with replies still pending; 16 new ones a second and listener follow |
| `tcp` | two, and the reverse pressure: a TCP listener with 4 relays (`constrained`: 2, `recv_high 8k`) whose clients and servers both write all they have, 16 MiB each, and read nothing until the relief. zl4 does not isolate from TCP: the arena is sized for what those relays can hold, 72 buffers a direction in the small one |
| `two-off` | the negative control: the offers of `two` without the profile, no cell and the default send buffer |

- **Credit.** With the profile the arena must never be exhausted (positive
  credit in every sample). Without it, it must be (zero credit), and the rules
  for recovery, backlog and TCP bytes hold there all the same: no waiter may
  be stranded.
- **Offers.** Open loop: by the clock, whatever was answered. From t0, 2 s of
  quiet offers alone, then steps of 4 s at one, four and 32 times what the
  path carries, then the relief: the offers stop and the shaping is lifted.
  The quiet offers go on for 4 s more. From 2 s after the relief every open
  busy flow is answered again for 1 s, in turn. From 3 s after it each of those
  flows sends one tagged request, spread over 0.8 s, which the backend returns:
  an exchange for every flow, whether or not it had a reply in that second.
  `two` and `two-off` are offered the same schedule of datagrams.
- **Plateau.** The last step must be past it: it carries at most 1.10 times
  the bytes of the step before, though it is offered eight times as many.
- **Quiet services.** One UDP message and one message on an established TCP
  relay every 10 ms each (1,200 of each under load), of 8 to 1,472 and 16 or
  1,000 bytes. A late answer is one after 50 ms, counted from the send. The
  TCP stream must be exact both ways and end with both ends of stream.
- **Busy datagrams** of 0, 64, 300, 512, 1,200, 1,472 and 2,048 bytes, each
  but the empty ones carrying its listener, flow and number. An empty one is
  matched to the empty ones its own flow had been offered by then, and one too
  many fails the row: it was another flow's, or a longer reply cut to nothing.
  (Not seen: a cut on a flow that has also lost an empty one, under a name. With
  the profile zl4 sheds for want of buffers, and an empty datagram holds none.)
  Useful means whole within 1 s; useful, late and missing are reported, not
  judged.
- **Peers** are processes of their own: the quiet client, the quiet backend,
  the busy backends, the busy clients (behind the shaped path, in a network
  namespace of their own) and the two ends of the stuck relays. Each reports
  only what it sent and received.

## Order and repetitions

Five repetitions of the twelve rows, per kernel. Repetition `r` starts `2 r`
places further in the list. One run per kernel on the frozen candidate, arm64,
6.12.115 and 6.18.68, each under the guest's timing lock with nothing else
running. A capability shown on arm64 is not claimed as a deadline on x86_64.

*Added on 2026-12-23, after counted rows had been seen* (two complete runs on
each kernel, of two earlier candidates; all passed). "One run" means one that is
not void for the host's load. [#193's contract](2026-12-22-issue193-contract.md)
has the rule, under "The host's load", with what had been seen and why it does
not favour a result. It voids a whole run, never a row or an attempt, and
changes nothing in this file: what makes a row invalid, the five attempts and
every bound stay.

## What makes a row invalid

An invalid attempt says nothing about time. It is kept, and the row is run
again after the list, **five attempts in all** at most; if the fifth is invalid
too, the value is missing, and is reported as missing. A row is **never**
invalid for a quiet message that came late. The verdict wants every attempt
present, in order, and says beside it how many each row took.

An invalid attempt is still read for what neither the driver's lateness nor any
other reason below can cause: a message damaged, cut short, at the wrong
recipient or there twice; TCP bytes lost or altered, or a relay cut; a zl4 that
ended; a counter that must stay 0. **Any of these is a failure of the row, and
no further attempt replaces it.** So is a measured attempt that does not say.
One in which a peer or the driver failed (5) has no account of its messages: it
is read for a zl4 that ended and for a connection or a first answer that broke.

*Changed on 2026-12-23, before any counted row.* Until then a row had one more
attempt, and nothing was read in an invalid one. Of 299 first attempts kept
until then 25 were invalid by rule 1, which at 124 rows a run leaves one of
them without a value in more than half of all runs, whatever zl4 does. The
limits below are as they were.

1. The quiet client fell behind its own clock: any send more than 20 ms late,
   or more than 1 % over 10 ms.
2. The busy offers were not made: more than 0.5 s behind schedule, or more
   than 2 % skipped for want of a flow.
3. The shaped path's own queue dropped a datagram.
4. The pressure was not there: the last step still carried more (above); with
   the profile, the cell was never at its cap or shed nothing; without it, the
   arena was never exhausted; no flow retired with replies pending
   (`retired`); the TCP relays were not stuck (`tcp`).
5. A peer process or the driver failed, or the kernel, boot or binary digest
   is not the run's.

## Verdict

- A row with the profile **passes** if every bound above holds, every busy
  datagram offered is received whole or lost under a name (a zl4 rejection or
  failed send by reason, or a kernel counter), no more of them than are missing,
  and the counters that must stay 0 do. The counters are the whole worker's, so
  the quiet service's own replies that zl4 shed, which only `two-off` may have,
  are taken off by what its two peers say. One loss has no counter: a reply that
  reaches a flow's socket in the very lap that ends the flow. `retired` allows
  one for each flow that ended.
- A `two-off` row must be valid and **fail the quiet bound**, and only that.
  If it holds the quiet bound, the load proves nothing and the criterion is
  not met.
- The rows with a **planted fault**, run once each after the list, must fail by
  the rule named: `constrained-one-cut`, in which the driver takes one busy
  reply for an empty one, by `busy_whole_and_once`; `constrained-one-strand`,
  in which the backend never has one flow's exchange, as if zl4 had stopped
  reading for that flow, by `every_busy_flow_exchanges`. If one does not, the
  rows that passed prove less than they say, and the criterion is not met.
- The criterion is met on a kernel when all five repetitions of all twelve
  rows are as required. One failure is a failure: it is a defect to explain
  and repair, and the run is repeated whole on the repaired build.

## Reported beside the verdict

For each row, without a limit: the attempts it took; the quiet services' on-time share, median and
oldest wait (an unanswered message counts until the row's end); useful, late
and missing busy datagrams by listener and step; sheds by scope and kind; the
kernel's drops; the time to quiescence; the worker's CPU time in all and per
busy datagram offered; the most threads it had, since the kernel makes one for
each reply that waits on a wildcard listener; and the total memory: `VmHWM` and the sampled peak of
every zl4 socket's queues, **UDP send queues included**, which no memory
cgroup charges. Sampled every 100 ms, so not a true maximum. With and without
the profile these are read at matched offers.

## Not claimed

One arm64 guest per kernel, loopback and one veth pair. No physical NIC, no
offers that saturate a worker's CPU, and no fairness between busy clients.
Rows of the `credit` suite (#183) carry zero and sub-threshold credit in more
detail, and its `outlast` and `stuck` rows the idle clock during a shortage.
