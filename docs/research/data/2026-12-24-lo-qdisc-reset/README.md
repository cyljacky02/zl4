# A qdisc on loopback and resets right after the handshake (2026-12-24)

## What was seen

In the counted acceptance of `4ab9e8b9`, `stop_deadline release_lag_8000`
failed once on arm64 6.18.68: of 8,000 relays the test opens before the stop it
is about, the 800th was closed without its echo. The set it was in was later
void for the host's load, but that is no excuse: the row ran at 04:15:47 to
04:15:55 under a load of 4.3, ten minutes before the load that voided the set.
The candidate was judged `NO-GO`.

## What it is

230 repetitions on four guests gave it once more, now with the state at that
moment: the client had a reset, while zl4 counted all 4,400 relays as active
and the kernel still held zl4's side of the connection as established.

The runner puts a `prio` qdisc on the namespace's loopback device, for its
cases with a slow UDP client. `race.py` connects, sends at once and reads the
echo, with **no proxy at all**:

| Kernel (arm64) | Loopback | Connections | Not echoed |
| --- | --- | --- | --- |
| 6.18.68 | without a qdisc | 4,315,389 | 0 |
| 6.18.68 | `prio` | 2,683,903 | 684 resets |
| 6.18.68 | `prio`, 0.5 ms between connect and send | 103,211 | 0 |
| 6.18.68 | `prio` and steering, as in `lo_steer.sh` | 2,682,517 | 0 |
| 6.12.115 | `prio` | 3,286,774 | 0 |

And through zl4, `4ab9e8b9`:

| Kernel (arm64) | Loopback | Connections | Reset | Closed without echo | `zl4_peer_resets` |
| --- | --- | --- | --- | --- | --- |
| 6.18.68 | without a qdisc | 1,285,767 | 0 | 0 | 0 |
| 6.18.68 | `prio`, 1 client | 216,842 | 5 | 4 | 9 |
| 6.18.68 | `prio`, 3 clients | 450,620 | 88 | 6 | 94 |
| 6.18.68 | `prio` and steering | 828,020 | 0 | 0 | 0 |
| 6.12.115 | `prio` | 839,057 | 0 | 0 | 0 |

A connection closed without its echo is what the counted row saw. zl4's own
connection to the backend is reset in the same way, and zl4 then closes the
client's.

A device with a qdisc lets one CPU send what another has queued. So the ACK
that ends the handshake and the data behind it can be received on two CPUs at
once. With receive packet steering the packets of one socket stay on one CPU,
and it does not happen.

## What was changed

`test/wire/lo_steer.sh` turns steering on in a case's own namespace, wherever a
runner puts a qdisc on `lo` (six runners). No check, bound, retry or case is
changed. `release_lag` now says what it got and what zl4 had counted.

## What is not known

- Which change in the kernel does it. 6.18.68 has it and 6.12.115 did not show
  it; no other version was tried with this probe.
- That the counted row was this and nothing else: it kept no counters. What
  speaks for it is the same symptom, in the same namespace setup, on the same
  kernel, and that 1.3 million connections through zl4 without the qdisc have
  none. zl4 also closes a client without a log line when no backend could be
  connected; nothing kept from that row excludes it.
- What a fault of zl4's that needs a socket's packets on two CPUs would look
  like: with steering, the cases on a shaped `lo` no longer meet that.
- `partial_init_stalled`, reset once on 6.12.115 in an earlier run, is not
  explained by this: it has no qdisc, and that kernel did not show it.

## Outside the tests

It is no fault of zl4 and zl4 cannot prevent it. It takes a device where two
packets of one connection are received on different CPUs within microseconds of
the handshake: here loopback with a qdisc. Any program on such a host can meet
it.

`run.sh` runs one row; the numbers above are sums of runs of 15 to 40 s with 1,
3 or 12 clients.
