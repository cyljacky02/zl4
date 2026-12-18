# A wildcard UDP listener answers from the address its client sent to: the kernel is asked per datagram, the answer is half the session's key, and every reply names it

A `listen udp` block on `0.0.0.0` or `[::]` asks the kernel where each
datagram was sent (`IP_PKTINFO`, `IPV6_RECVPKTINFO`). A session's key is the
client's address and that answer, and each reply names the answer as its
source with one control message on `IORING_OP_SENDMSG`. A listener bound to
one address is unchanged: no option, no reserved bytes, `IORING_OP_SEND`.

The code is `src/pktinfo.zig`, with `udp.forward`, `udp.reply` and
`Worker.replyMsg`. The record, with every probe and its output, is
[`2026-12-18-issue149-wildcard-udp-source.md`](../research/2026-12-18-issue149-wildcard-udp-source.md).

**Why (#149).** Replies leave on the listening socket. Bound to the wildcard
it has no address, so the kernel gave every reply the source its route back
to the client selects. The issue measured one case, a secondary IPv4
address. Run against every kind of address a host can be reached on, on
6.12.115, 6.18.68 and 7.0, the same build was wrong in all of these, and a
client with a connected socket got nothing in any of them:

| The client sent to | The reply came from |
|---|---|
| a second IPv4 address on the interface | the first |
| an address on another interface | the address on the route's interface |
| an address in a prefix routed to the host (`ip route add local`) | the route's address |
| the **first** of two IPv6 addresses on one interface | the second |
| the host's link-local address, from a client with a global one | a global address |

The IPv6 row is the one that matters most. Which of a host's addresses the
kernel prefers is its own choice, and a host with two has one that does not
work. One client reaching two addresses also shared one session, so nothing
could have said which address a reply belonged to.

**Decision 1: on the listening socket, per datagram.** Two ways of avoiding
the question were set aside.
- *One socket per address*, found at start. It misses an address that
  arrives later, which is what a failover is, and a routed prefix has no
  addresses to find.
- *A connected socket per session*, bound to the address reached. It joins
  the listeners' `SO_REUSEPORT` group, takes that client's next datagrams
  itself, costs a second descriptor per session, and still has to learn the
  address first.

**Decision 2: what a reply names.** Each rule is a way the obvious
implementation loses replies that arrive today. Each was run with plain
sockets, apart from zl4 (`pktinfo_facts.py`), with the same result on the
three kernels.

| Rule | The obvious form | What it did |
|---|---|---|
| The address, with interface index zero: the route picks where the reply leaves. | Send back the `in_pktinfo` received, index and all. | The IPv4 reply was lost when the route back left by another interface. The send reports success. |
| An IPv6 link-local address keeps its interface, which is also in the key. | Index zero everywhere. | `EINVAL` when the client's own address is global. |
| A broadcast or multicast destination is not named. Such a session's replies leave as before, from the route's address. | Name the header's destination (`ipi_addr`, `ipi6_addr`). | `EINVAL` or `ENETUNREACH` for both broadcasts and both families' multicast, all of which (where delivered to the listener; `[::]` receives no IPv4 multicast, matching plain sockets) are answered today. |
| IPv4 takes the kernel's verdict: named only when the address that received the datagram (`ipi_spec_dst`) is the header's destination. | Tell a group address by its bits. | A subnet's broadcast address looks like any other. |
| `[::]` asks for `IP_PKTINFO` too. | `IPV6_RECVPKTINFO` alone. | An IPv4 datagram then reports only its header's destination, as `::ffff:10.9.0.255`, and the previous row cannot be applied. |
| `[::]` sets `IP_FREEBIND`. | Leave it. | `IPV6_PKTINFO` refuses an address no interface carries with `EINVAL`: every address of a routed IPv6 prefix. IPv4 accepts those as they are. |

A datagram for which the kernel reports no destination is dropped and
counted in `zl4_udp_dropped`, and the worker says so once for the listener.
Relayed, its reply would leave from a guessed address, which is the defect.
A socket option the kernel refuses fails the listener and its worker's start
(closing that worker's whole listener row and stopping further worker starts).
Because the kernel's answer does not depend on the worker, in practice that
fails worker 0 and so the whole start. A refusal reaching a later worker alone
leaves a partial start with already running workers serving (and no listener
without the answer), matching *Shared-nothing workers*, ADR-0027's amendment
of 2026-11-02, and #151: there is no configuration in which a wildcard
listener runs without the answer (ADR-0027 §5). The control data is read only
as far as the kernel reported for this datagram: a relay buffer is reused,
and beyond that point it still holds what was written about an earlier one.

`[::ffff:0.0.0.0]` is a wildcard too, and `Addr.isUnspecified` now says so.
That also gives a TCP listener bound there the PROXY destination the review
of 2026-12-18 found missing.

**Decision 3: the key.** Listener, client address, reply source. A session
whose replies are not named has an all-zero source, so a listener bound to
one address keys as before. The flow table's hash takes the source in too:
left out, one client address sending to every address of a routed prefix
would put all its sessions in one bucket. `balance hash` still hashes the
client's address alone.

Both sessions of one client are on one worker. On a wildcard group the
kernel's `SO_REUSEPORT` hash is computed with the wildcard, not the
datagram's destination: 64 client ports each sent to two addresses and none
landed on two sockets (run on 6.8 by a council panelist; read in
`__udp4_lib_lookup` of 6.12 and 6.18).

**Decision 4: where a reply's pieces live.** What the kernel reads after
the submission must stay put until the completion. What it copies at the
submission need not. `sendmsg_lifetime.c` parks a `SENDMSG` behind a full
send buffer and overwrites one piece while it waits:

| Overwritten while the send waited | The datagram that left |
|---|---|
| nothing | from the named source |
| the control message | **from the overwritten source** |
| the destination address | unchanged |
| the iovec | unchanged |
| the `msghdr` | unchanged |
| the payload | the overwritten bytes |

So:
- **The control message is the session's** (`Session.from`, 36 bytes, kept
  as the bytes `sendmsg` takes). `io_uring_prep_sendmsg(3)` says a request's
  data "need not remain valid until completion". That is not true of
  `msg_control`: the kernel keeps the caller's pointer and copies from it
  again at every attempt (`cac9e4418f4c`, in 6.4 and later). A control
  message kept beside the submission would pass every test on loopback,
  which never fills a send buffer, and send from whatever it then held once
  a real link backed up.
- **The header and the iovec are beside the submission entry**
  (`Worker.replyMsg`): one 72-byte pair per entry, found by the entry's
  index. The ring hands an entry out again only after the kernel has
  consumed it, so the pair is free exactly when its entry is. No pool, no
  allocation, and no new way for a reply to be refused.
- `msg_controllen` is the message's exact length, 28 or 36 bytes, not its
  padded size. `____sys_sendmsg` keeps 36 bytes of control on its stack,
  sized for one `in6_pktinfo`, and allocates for anything longer.

**Decision 5: the room for a request.** What the kernel writes about a
datagram shares the buffer with its payload. The receive reserves exactly
that, and each listener's limit is its own, said at start:

| Listener | Reserved | Longest request at `buffer_size 32k` |
|---|---|---|
| bound to one address | 44 | 32,724 |
| `0.0.0.0` | 72 | 32,696 |
| `[::]` | 112 | 32,656 |

`buffer_size 65k` still has room for any UDP datagram on all three. The
alternative was to keep `buffer_size` as the limit and make the buffers
themselves larger where a wildcard UDP listener exists. That is a second
buffer geometry through the ring that carries the Issue 77 instrumentation,
for 28 to 68 bytes at the edge of a limit that was never round.

The reserved bytes are in front of the payload, and 72 and 112 are both
more than the 52 a PROXY v2 header for IPv6 takes. Issue 150 can write its
header there, and the session now knows the address the header has to name.

**Decision 6: no knob.** Both options are decades older than the kernel
floor and `SENDMSG` is already a core opcode (`kernel.zig`). A switch would
have one use, to keep 28 to 68 bytes, and its off position would be a
configuration known to fail on every host with two addresses.

**Cost.** Measured as replies per second of zl4 CPU, one saturated worker,
1,200-byte replies, loopback (`rate.sh`: 60 pairs of one-second bursts,
median of the pairs' ratios; a sanity check, not a benchmark, ADR-0010):

| Kernel | The same build twice | Bound listener, fix against `77d1c36` | `0.0.0.0`, fix against `77d1c36` | `[::]` with IPv4 clients, fix against `77d1c36` | Fix: `0.0.0.0` against bound |
|---|---|---|---|---|---|
| 6.12.115, first sitting | 0.0% (−1.0 to +1.4) | 0.0% (−3.2 to +3.2) | −0.7% (−3.5 to +1.6) | −1.2% (−3.4 to +2.4) | −0.7% (−1.5 to +0.7) |
| 6.12.115, second sitting | +0.1% (−2.2 to +3.0) | −0.7% (−2.5 to +1.5) | −0.9% (−3.1 to +0.6) | −3.4% (−4.1 to −1.9) | −3.4% (−8.3 to +2.4) |
| 6.18.68, first sitting | +0.7% (0.0 to +1.8) | +0.8% (−2.2 to +3.4) | −2.2% (−4.5 to +1.2) | −1.4% (−3.8 to +0.5) | −0.9% (−1.7 to −0.2) |
| 6.18.68, second sitting | −0.4% (−2.7 to +1.9) | −0.3% (−2.7 to +2.2) | −1.0% (−3.3 to +0.8) | −2.1% (−4.4 to +0.6) | −0.8% (−3.1 to +1.2) |
| 7.0.0-38, first sitting | +0.8% (−0.7 to +2.2) | +0.7% (−1.2 to +2.9) | −0.6% (−3.1 to +1.4) | −3.1% (−5.7 to −1.0) | −0.8% (−3.6 to +1.3) |
| 7.0.0-38, second sitting | −0.5% (−1.6 to +0.4) | +2.5% (+0.5 to +7.9) | −3.1% (−4.7 to −1.5) | −2.5% (−6.3 to +1.6) | −2.3% (−3.8 to +0.4) |

In brackets, the quartiles of the 60 pairs. The first column is the
method's own noise: the machine was shared.

- A listener bound to one address: nothing this can measure. Its six
  comparisons range from −0.7% to +2.5% replies per second of CPU (noise
  column: −0.5% to +0.8%).
- A wildcard listener: all eighteen comparisons (12 fix against `77d1c36`,
  6 fix `0.0.0.0` against bound) relayed 0.6% to 3.4% fewer replies per
  second of CPU (0.6% to 3.6% more CPU per reply), with 14 of 18
  interquartile ranges spanning zero.
- Memory: a session record grows from 112 to 144 bytes, for every UDP
  listener's sessions. A worker with a wildcard UDP listener keeps 72 bytes
  per submission entry, 288 KiB logical at the default, inside `buckets_mem`
  (mapped via `sys.mapAnon`, which aligns lengths up to 2 MiB).

**What changes for an operator.**
- A wildcard `listen udp` works on a host with several addresses. The
  workaround, one block per address, is no longer needed and still works.
- A client that reaches two of the host's addresses holds two sessions, two
  upstream sockets, and is seen twice by the backend.
- A wildcard listener's longest request is 28 or 68 bytes shorter.
- Once an address is removed from the host, a reply still owed to it is not
  sent from another one. Over IPv4 the send fails and is counted in
  `zl4_io_errors`. Over IPv6 the reply leaves from the address the host no
  longer has, as an open TCP connection's segments would (and replies refresh
  `s.last_ms` in `udp.reply`, so a backend that keeps answering keeps that
  session alive until `idle_timeout`).

**What this does not do.**
- **VRF.** A socket that takes datagrams from several VRFs
  (`udp_l3mdev_accept`) would need the interface index it is not given. As
  before.
- **TPROXY to another port.** `transparent` gives the right address
  (read, not run); the reply's port is the listener's, and no control
  message carries one.
- **Order under pressure.** Replies that wait for room in the send buffer
  reach the client out of order, before and after this change alike: 40
  sent, arriving as 0 1 2 39 38 3 4 37 … The sends have no `MSG_DONTWAIT`
  (#155).
- **Counting a failed send.** It is `zl4_io_errors`, not `zl4_udp_dropped`
  (#153).
- **Groups and workers.** Where a broadcast or multicast datagram reaches a
  wildcard listener, the kernel hands it to every socket of the group, so it
  is relayed once per worker: eight delivered group requests opened 32
  sessions on four workers. `[::]` does not receive IPv4 multicast, matching
  plain sockets. As before.
- **Kernels below the floor.** On 6.1.y below 6.1.36, every 6.2.y and 6.3.y
  below 6.3.13, a `SENDMSG` that waits fails `EFAULT`, so a wildcard
  listener's waiting reply is lost. zl4 starts there with a warning that the
  kernel is unsupported; the README's known issues name this one.

**Tests.** Twenty-five are new. `udp.zig`'s run on real sockets and a real
ring, and on loopback, where every 127.x.y.z is the host's and the route
back selects 127.0.0.1: a client connected to 127.0.0.2 receives a reply
only if it was sent from there. Two in `workers.zig` go through a worker
built by `prepare` and `init`, on a ring of eight entries. `pktinfo.zig`'s
run on control data laid out as the kernel lays it, one of them spelling the
kernel's structs out byte by byte.

Fifteen mutations, each removing one behaviour, each turn at least one test
red (`mutations.py`). Eight of the fifteen were found by two adversarial
reviews after the first version of the tests passed with them.

Full suite, Debug and ReleaseFast, arm64, with the repository's lane
accounting (exit 0 in all six runs); the `77d1c36` column is from the
2026-12-18 validation record:

| Kernel | `77d1c36`, passed | This branch, passed | Skipped on this branch |
|---|---|---|---|
| 6.12.115 | 1183 of 1281 | 1333 of 1431 | 98: 92 build-disabled, 6 allowed on this line |
| 6.18.68 | 1189 of 1281 | 1339 of 1431 | 92: 92 build-disabled, 0 allowed on this line |
| 7.0.0-38 | 1189 of 1281 | 1339 of 1431 | 92: 92 build-disabled, 0 allowed on this line |

On x86_64, `test.yml` passed on all six lanes for `e0e3ecc` (run
50314971684): 6.12.115 and 6.18.60 in guests and the runner's 7.0, Debug and
ReleaseFast, 1,431 tests each with exactly the expected skips.

What loopback cannot show is in the network-namespace probes: IPv6 with two
addresses, a route back on another interface, a routed prefix, link-local,
a send buffer that fills, a NAT rule, TPROXY. They ran on the three
kernels, before and after.
