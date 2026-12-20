# Issue 149: a wildcard UDP listener answered from the route's address. How far the defect reaches, what a fix must not break, and what was measured

A `listen udp` on `0.0.0.0` or `[::]` now answers from the address each
client sent to. The change is on branch
`cyljacky02/udp-a-listener-bound-to-the-wildcard-answers-fro`, and the
decision is
[ADR-0029](../adr/0029-wildcard-udp-listener-answers-from-the-address-reached.md).
This note is the record behind it.

- **The defect is wider than Issue 149 says.** It was measured for a
  secondary IPv4 address. It also hits an address on a second interface, a
  prefix routed to the host, a DNAT rule to any address but the first, and,
  in IPv6, the *first* of two addresses on one interface.
- **The direction the issue names is right, and its obvious implementation
  is wrong in seven ways.** Six lose replies that arrive today or leave an
  address unanswered. The seventh fails only once a real link backs up.
- **The fix was run on 6.12.115, 6.18.68 and 7.0.0-38,** against the
  unpatched build, with the same result on each.
- **Cost:** a wildcard listener relays 0.6 to 3.4% fewer replies per second
  of CPU (0.6 to 3.6% more CPU per reply) on a loopback rate check across 12
  fix-against-baseline and 6 fix-wildcard-against-bound comparisons (14 of 18
  interquartile ranges span zero), and a listener bound to one address shows
  nothing measurable. A wildcard listener's longest request is 28 or 68 bytes
  shorter. A session record is 32 bytes larger.

Every probe, its output and the commands are in
[`data/2026-12-18-issue149-wildcard-udp-source/`](data/2026-12-18-issue149-wildcard-udp-source/).

Evidence tags:
- **Run**: done here, on the kernels named.
- **Read**: from kernel or zl4 source only.
- **Panel**: found by one of two independent reviewers and, where it says
  so, also run here.

## 1. How far the defect reaches

`wildcard_e2e.py` runs a real zl4 on a host with two addresses on one link,
one on another, and a routed prefix. A client behind a router sends to each.
"Connected" is a client that connected its socket, as `dig`, a QUIC client
and most resolvers do: the kernel hands it only datagrams from the address
it sent to.

Unpatched build, `77d1c36`, identical on the three kernels (Run):

| Listener | The client sent to | The reply came from | Connected client |
|---|---|---|---|
| `0.0.0.0` | first address `10.9.0.1` | 10.9.0.1 | received |
| `0.0.0.0` | second address `10.9.0.100` | 10.9.0.1 | timeout |
| `0.0.0.0` | address on the other link `10.8.0.1` | 10.9.0.1 | timeout |
| `0.0.0.0` | routed prefix `10.99.0.7` | 10.9.0.1 | timeout |
| `[::]` | **first** address `fd00:9::1` | fd00:9::100 | timeout |
| `[::]` | second address `fd00:9::100` | fd00:9::100 | received |
| `[::]` | address on the other link `fd00:8::1` | fd00:9::100 | timeout |
| `[::]` | routed prefix `fd00:99::7` | fd00:9::100 | timeout |
| `[::]` | link-local, from a client with a global address | fd00:9::100 | timeout |
| `[::]` | any of the four IPv4 addresses | as on `0.0.0.0` | as on `0.0.0.0` |
| `0.0.0.0` | `10.66.0.2`, DNAT to `10.9.0.100` | 10.9.0.1 | timeout |
| `0.0.0.0`, `transparent on` | `10.55.0.9`, TPROXY, same port | 10.9.0.1 | timeout |
| `10.9.0.100` | `10.9.0.100` | 10.9.0.100 | received |

- Of 64 connected clients per destination, none was answered on any address
  but the first IPv4 one.
- One client socket that sent to two addresses had one session: the
  backend saw one client, and both replies came from one address.
- In IPv6 the working address is whichever the kernel's source selection
  prefers. Here it was the one added last.

## 2. What the kernel tells a wildcard socket, and what each way of answering does

`pktinfo_facts.py` uses plain sockets and no zl4, so these facts stand apart
from the proxy. Identical on the three kernels (Run).

**What it is told** (IPv4 socket, `IP_PKTINFO`):

| Sent to | `ipi_spec_dst` | `ipi_addr` |
|---|---|---|
| any unicast address above | that address | that address |
| limited broadcast `255.255.255.255` | 10.9.0.1 | 255.255.255.255 |
| subnet broadcast `10.9.0.255` | 10.9.0.1 | 10.9.0.255 |
| multicast `239.1.2.3`, and `224.0.0.1`, which nothing has to join | 10.9.0.1 | the group |

An IPv6 socket that takes IPv4 reports `::ffff:10.9.0.255` for the subnet
broadcast and nothing that tells it from a unicast address. With
`IP_PKTINFO` set as well, an IPv4 datagram brings both messages,
`IPV6_PKTINFO` first: 68 bytes. A control area of 36 or 40 bytes returns the
first alone, with `MSG_CTRUNC`. One message fits an area of exactly its
length: 28 bytes for IPv4, 36 for IPv6.

**The source the client saw**, for each way of answering:

| Sent to | No control message (before) | Kernel's address, index 0 | Header's destination, index 0 | Kernel's address, arrival index |
|---|---|---|---|---|
| `10.9.0.100` | 10.9.0.1 | 10.9.0.100 | 10.9.0.100 | 10.9.0.100 |
| `10.8.0.1`, route back on the other link | 10.9.0.1 | 10.8.0.1 | 10.8.0.1 | **lost** |
| `10.99.0.7` | 10.9.0.1 | 10.99.0.7 | 10.99.0.7 | 10.99.0.7 |
| `255.255.255.255` | 10.9.0.1 | 10.9.0.1 | **`EINVAL`** | 10.9.0.1 |
| `10.9.0.255` | 10.9.0.1 | 10.9.0.1 | **`ENETUNREACH`** | 10.9.0.1 |
| `239.1.2.3`, `224.0.0.1` | 10.9.0.1 | 10.9.0.1 | **`EINVAL`** | 10.9.0.1 |

| Sent to (IPv6) | No control message (before) | `IPV6_PKTINFO`, index 0 | `IPV6_PKTINFO`, arrival index | Index 0, socket with `IP_FREEBIND` |
|---|---|---|---|---|
| `fd00:9::1` | fd00:9::100 | fd00:9::1 | fd00:9::1 | fd00:9::1 |
| `fd00:8::1`, route back on the other link | fd00:9::100 | fd00:8::1 | fd00:8::1 | fd00:8::1 |
| `fd00:99::7`, routed prefix | fd00:9::100 | **`EINVAL`** | **`EINVAL`** | fd00:99::7 |
| link-local, client has a global address | fd00:9::100 | **`EINVAL`** | the link-local address | **`EINVAL`** |
| `ff02::1234`, `ff02::1` | a link-local address | **`EINVAL`** | **`EINVAL`** | **lost**: sent from the group address |

What follows from each bold cell is in ADR-0029, Decision 2. Two of them
would not show on a simpler rig:
- The lost reply on the asymmetric route needs a router between client and
  host. With both on one link the client answers the host's ARP and the
  reply arrives (Panel: seen on the reviewer's first rig).
- The IPv6 routed prefix is refused only by IPv6. IPv4 names such an
  address without any option.

**An address removed from the host, then named** (Run):

| Socket | Result |
|---|---|
| IPv4 | `ENETUNREACH` |
| IPv6 | `EINVAL` |
| IPv6 with `IP_FREEBIND` | sent, from the address the host no longer has |

## 3. What io_uring reads after the submission

`sendmsg_lifetime.c` fills a UDP socket's send buffer behind a slow link, so
a `SENDMSG` cannot be sent when it is submitted and waits. While it waits,
the program overwrites one piece of what the submission pointed at.
Identical on the three kernels (Run), and on 6.8 with another program
(Panel):

| Overwritten while the send waited | The datagram that left |
|---|---|
| nothing | from the named source |
| the control message | **from the overwritten source** |
| the destination address | unchanged |
| the iovec | unchanged |
| the `msghdr` | unchanged |
| the payload | the overwritten bytes |

`io_uring_prep_sendmsg(3)` says of such data that it "need not remain valid
until completion". For the control message that is wrong (Read: `io_sendmsg`
restores `msg_control_user` before every issue, and `____sys_sendmsg` copies
from it). Loopback never fills a send buffer, so no test on loopback can
show it.

## 4. The fix, on a real zl4

Same probe, same machines, the fix against the table of section 1 (Run, the
three kernels, one worker and four):

- Every unicast row: the reply came from the address the client sent to,
  and the connected client received it. That includes the DNAT rule and the
  TPROXY rule, neither of which the issue asked about.
- Broadcast and multicast rows that reached the listener: answered from
  10.9.0.1 or the link-local address, as before. IPv4 multicast (`224.0.0.1`,
  `239.1.2.3`) to `[::]` was not delivered before or after (18 of 90 group
  rows `nothing` across the nine `e2e-*.md` logs), matching plain sockets.
- One client socket to two addresses: two sessions, two upstream ports, each
  reply from its own address.
- 5 rounds of 64 new connected clients to each of five destinations: 320 of
  320 answered in every row (9,600 of 9,600 across the six post-fix logs;
  9,553 sessions opened because sequential rounds can reuse an ephemeral port
  and continue an earlier session, with zero same-round port sharing),
  `zl4_udp_dropped` 0, `zl4_io_errors` 0.
- 40 replies of 1,200 bytes through a 64 kbit/s link with the smallest send
  buffer, so that most sends wait in the ring: all 40 arrived at a client
  connected to `10.9.0.100`. With two clients at once, one at each address,
  each received its own 40.
- `reply_pressure.py` makes the submission queue wrap under those waiting
  sends: 128 entries, three clients at three addresses, 60 replies each. In
  three runs on each kernel every client received its 60, each from its own
  address, intact, carrying its own session's tag, none twice. zl4 used 213
  submission entries for the run, so 85 of the 128 were handed out a second
  time, and their headers rewritten, while most of the sends their first use
  carried still waited in the kernel.
- The address removed while a reply was owed: over IPv4 nothing was sent
  and `zl4_io_errors` rose by one. Over IPv6 the reply left from the removed
  address. The unpatched build sent both from another address.

The issue's own probe, unchanged, on each kernel (Run):

| | Sent to `10.9.0.100`, reply from | Connected client |
|---|---|---|
| `77d1c36` | 10.9.0.1 | timeout |
| fix | 10.9.0.100 | received |

## 5. Tests

Twenty-five tests are new: fourteen in `src/udp.zig` on real sockets and a
real ring, nine in `src/pktinfo.zig` on control data as the kernel lays it
out, and two in `src/workers.zig` through a worker built and run as `main`
builds and runs one. The unprivileged loopback case is red before the fix:
the route back to a loopback client selects 127.0.0.1, so a client connected
to 127.0.0.2 gets a wildcard listener's reply only if it is sent from
127.0.0.2.

`mutations.py` runs each test against the code with one behaviour removed.
It shows the diff of each change and the tests it turned red
(`logs/mutations.log`, 6.12.115). All fifteen are noticed:

| Removed | Found by |
|---|---|
| Replies name their source | author |
| The key compares where the datagram was sent | author |
| Group destinations are left unnamed | author |
| A datagram with no reported destination is dropped | author |
| A bound listener answers with a plain send | author |
| `[::ffff:0.0.0.0]` is a wildcard | author |
| The control message is handed over at its exact length | author |
| The IPv6 interface index is written in the kernel's byte order | first adversarial pass |
| Control data is read only as far as the kernel reported for this datagram | second adversarial pass |
| A session leaves the bucket it was put in | second |
| A worker maps the headers that named replies need | second |
| A bound listener's socket is asked for nothing | second |
| `[::]` sets `IP_FREEBIND` | second |
| Link-local is `fe80::/10` | second |
| The flow table's hash takes the address | second |

The last eight passed every test when they were found. Two of them matter
beyond tidiness:
- **Control data past what the kernel reported.** A relay buffer is reused,
  and the IPv4 datagram before leaves 68 bytes in it. An IPv6 datagram then
  writes 40. Read to the end of the reserved space, the buffer still names
  the earlier datagram's IPv4 address, and the IPv6 client's replies would
  leave from it. The code had the bound; nothing tested it.
- **The worker's own setup.** `udp.zig`'s fixture assembles a worker by hand
  and sized the reply headers itself. With `Worker.init` sizing them to
  nothing, every test passed, and a release build would have written through
  an empty slice. The new test in `workers.zig` goes through `prepare` and
  `init` on a ring of eight entries.

The first version of the two-address test also passed with the key
comparison removed: its two sessions hashed to different buckets, so the
comparison was never reached. It now runs on a one-bucket table.

Full suite, Debug and ReleaseFast, arm64, with the repository's own lane
accounting (`.github/account-lane.sh`, exit 0 in all six runs). The
`77d1c36` column is from the 2026-12-18 validation record and was not rerun:

| Kernel | `77d1c36`, passed | This branch, passed | Skipped on this branch |
|---|---|---|---|
| 6.12.115 | 1183 of 1281 | 1333 of 1431 | 98: 92 build-disabled, 6 allowed on this line |
| 6.18.68 | 1189 of 1281 | 1339 of 1431 | 92: 92 build-disabled, 0 allowed on this line |
| 7.0.0-38 | 1189 of 1281 | 1339 of 1431 | 92: 92 build-disabled, 0 allowed on this line |

**x86_64.** `test.yml`, dispatched on `e0e3ecc`, passed on all six lanes
([run 50314971684](https://github.com/cyljacky02/zl4/actions/runs/50314971684)):
Debug and ReleaseFast on 6.12.115 and 6.18.60 in KVM guests and on the
runner's own 7.0.0-1020-azure. Each lane ran 1,431 tests with exactly the
expected skips, 98 on the 6.12 line and 92 on the others, so none of the new
tests was skipped there.

## 6. Cost

`rate.sh` keeps one worker saturated with request/reply round trips of
1,200-byte replies. Both proxies run throughout and the load moves between
them every second. The figure is the median, over 60 pairs of bursts, of the
second variant's replies per second of zl4 CPU against the first's.

The machine was shared with other work, which moved the absolute rate by
tens of percent from minute to minute. A first attempt with five-second
rounds a quarter of a minute apart had spreads of 15 to 54% and said
nothing. Each sitting therefore also compares a build with itself.

| Kernel | The same build twice | Bound listener, fix against `77d1c36` | `0.0.0.0`, fix against `77d1c36` | `[::]` with IPv4 clients, fix against `77d1c36` | Fix: `0.0.0.0` against bound |
|---|---|---|---|---|---|
| 6.12.115, first sitting | 0.0% (−1.0 to +1.4) | 0.0% (−3.2 to +3.2) | −0.7% (−3.5 to +1.6) | −1.2% (−3.4 to +2.4) | −0.7% (−1.5 to +0.7) |
| 6.12.115, second sitting | +0.1% (−2.2 to +3.0) | −0.7% (−2.5 to +1.5) | −0.9% (−3.1 to +0.6) | −3.4% (−4.1 to −1.9) | −3.4% (−8.3 to +2.4) |
| 6.18.68, first sitting | +0.7% (0.0 to +1.8) | +0.8% (−2.2 to +3.4) | −2.2% (−4.5 to +1.2) | −1.4% (−3.8 to +0.5) | −0.9% (−1.7 to −0.2) |
| 6.18.68, second sitting | −0.4% (−2.7 to +1.9) | −0.3% (−2.7 to +2.2) | −1.0% (−3.3 to +0.8) | −2.1% (−4.4 to +0.6) | −0.8% (−3.1 to +1.2) |
| 7.0.0-38, first sitting | +0.8% (−0.7 to +2.2) | +0.7% (−1.2 to +2.9) | −0.6% (−3.1 to +1.4) | −3.1% (−5.7 to −1.0) | −0.8% (−3.6 to +1.3) |
| 7.0.0-38, second sitting | −0.5% (−1.6 to +0.4) | +2.5% (+0.5 to +7.9) | −3.1% (−4.7 to −1.5) | −2.5% (−6.3 to +1.6) | −2.3% (−3.8 to +0.4) |

In brackets, the quartiles of the 60 pairs. Each kernel had two sittings.
The first sitting's `fix` was built before the last tests and the one-time
warning were added; its send and receive path is the same. One sitting
before these, on 6.12.115, read −2.5%, −2.6% and −2.8% in the last three
columns; its pair lines were not kept.

- **A listener bound to one address costs nothing this can measure.** Its
  six comparisons range from −0.7% to +2.5% replies per second of CPU, and a
  build against itself from −0.5% to +0.8%. That is also how far any one
  figure here can be trusted.
- **A wildcard listener's reply costs CPU: all eighteen comparisons (12 fix
  against `77d1c36`, 6 fix `0.0.0.0` against bound) relayed 0.6% to 3.4%
  fewer replies per second of CPU (0.6% to 3.6% more CPU per reply), with 14
  of 18 interquartile ranges spanning zero.** That is the control data on the
  way in and `SENDMSG` with one control message on the way out.
- Before any run the prediction was written down: 3 to 8% on a wildcard
  listener, nothing on a bound one, and more than 10% meaning a cost not
  understood. It came out at the bottom of that range or below it.

Memory: a session record grows from 112 to 144 bytes, for every UDP
listener. A worker with a wildcard UDP listener keeps 72 bytes per
submission entry, 288 KiB at the default, inside the flow table's mapping.

This is loopback in one virtual machine: a sanity check, not a benchmark
(ADR-0010). The repository has no UDP benchmark.

## 7. Two independent reviews before the design was fixed

Two reviewers from different model families were given the issue and eight
questions, and not the author's view
(`data/2026-12-18-issue149-wildcard-udp-source/reviews/council/`). One could
run sockets on Linux 6.8; the other read source only.

- **All three agreed** on the mechanism, on index zero, on the control
  message's lifetime, and on its exact length.
- **Corrected the author**: the kernel's `SO_REUSEPORT` hash on a wildcard
  group does not include the destination address. One client's two sessions
  are on one worker (Panel: 64 client ports, none split; not rerun here
  beyond the four-worker e2e passing).
- **Adopted from them**: a group destination keeps exactly the old path
  (rather than naming the kernel's address for it); `[::ffff:0.0.0.0]` is a
  wildcard.
- **Not adopted**: a pool of reply contexts freed at the completion (the
  header and iovec are copied at submission, section 3); enlarging the
  buffers so no limit moves (ADR-0029, Decision 5).
- **Found by neither**: IPv6 refuses a routed prefix's address without
  `IP_FREEBIND`.

## 8. Found nearby and not changed

| Finding | Evidence | Where it belongs |
|---|---|---|
| Replies that wait for send-buffer room reach the client out of order: 40 sent, arriving as 0 1 2 39 38 3 4 37 … Before and after the fix alike. | Run, three kernels, both builds | #155 (sends without `MSG_DONTWAIT`) |
| A broadcast or multicast datagram is handed to every worker's socket, so it is relayed once per worker: 8 such requests opened 32 sessions on four workers. | Run | not filed |
| A failed reply counts in `zl4_io_errors`, not `zl4_udp_dropped`. A removed address makes that visible. | Run | #153 |
| The flow table's hash has no secret. An attacker who can choose source addresses and ports can choose the bucket. | Read: `Addr.hash` is FNV-1a with fixed constants | not filed |
| `transparent` is set softly: without the capability the listener starts and is not transparent. | Read: `sys.makeListener` | not filed |
| A new client socket that gets the port of an earlier, closed one continues that client's session and backend until `idle_timeout`. | Run: 314 to 320 sessions for 320 clients | inherent to UDP; said here |
| On 6.1.y below 6.1.36, every 6.2.y and 6.3.y below 6.3.13, a `SENDMSG` that waits is retried with an overwritten control pointer and fails `EFAULT`. A wildcard listener's waiting reply is lost there. | Read (second adversarial pass; the missing line checked here in seven stable trees; `cac9e4418f4c`) | README, known issues. Below the floor |

## 9. Two adversarial passes after the code was written

Each was given the claims without the reasoning, and told not to read the
author's notes (`reviews/explorer-1/`, `reviews/explorer-2/`).

**The first** was stopped by its provider's content filter after 90 tool
calls and wrote no report. Its files were kept and read as data. With its
own harness, its own topology and `buffer_size 4097`, on Linux 6.8:
- Every unicast case was answered from the address sent to by the fix and
  by none of the unpatched build's wildcard listeners. The limits were
  exactly 4097 − 72, − 112 and − 44. The same link-local address on two
  links was answered on the right one.
- It took the listener's socket out of the running proxy (`pidfd_getfd`) and
  cleared `IP_PKTINFO`, then set `SO_TIMESTAMPNS` so that another control
  message came first. Both times 400 of 400 datagrams were dropped and
  counted, none was relayed, and service returned with the option. The
  proxy said nothing while it happened, so it now warns once.
- **A hole**: with the IPv6 interface index written in the wrong byte order,
  every unit test passed. No loopback has a link-local address. A test that
  spells the kernel's bytes out by hand now covers it.
- Its asymmetric IPv6 case failed on the first attempt and passed with
  permanent neighbour entries. `neighbour_flush.py` empties every neighbour
  table before each request: all six cases were answered at the first
  request on the three kernels. Not reproduced; its links were seconds old.

**The second** reported (`reviews/explorer-2/report.md`). It read the code
against kernel source from 6.1 to 6.18 and ran 30 mutations and a fuzzer on
6.8:
- **Holds**: the header beside the submission entry is never read after it
  is rewritten (200 named replies through an 8-entry ring, in order);
  `Session.from` outlives every send that points at it; 3,000,000 fuzzed
  control areas, no out-of-bounds read, and every address named was in the
  input.
- **Twelve of the 30 mutations survived.** Eight were real gaps, behind the
  last seven rows of section 5. One was dead code, a check for an all-zero
  destination, now removed. Two change nothing observable. One, setting the
  options after the bind, has no deterministic test: the comment at the call
  says why the order matters.
- **The kernel defect below the floor**, last row of section 8.
- **"A bound listener is unchanged" was too strong.** Its opcode, its
  reserved bytes and its limits are unchanged. Its session record is 32
  bytes larger. Section 6 measures what that costs.
- The README's memory line left out the reply headers. Added.

**Post-implementation independent verification**
(`data/2026-12-18-issue149-wildcard-udp-source/reviews/independent-verification/`).
A separate reviewer rebuilt `77d1c36` and `f942a8b` from `git archive` on
Linux arm64 (`6.12.115` and `6.18.68`) and ran an independent harness:

- **Unicast & bounds**: 720/768 wrong sources on `77d1c36` → 0/768 on
  `f942a8b` per kernel (4 workers, reverse-order replies, 1 → 4 upstream
  ports); exact limits at `buffer_size 4097` (4053 / 4025 / 3985 B); mapped
  TCP `[::ffff:0.0.0.0]` PROXY v1/v2 fixed (`0.0.0.0` → `10.9.0.100`).
- **Startup fault injection**: `strace` `ENOPROTOOPT` on `IP_PKTINFO`,
  `IPV6_RECVPKTINFO`, and `IP_FREEBIND` exited 1 on worker 0 (8/8) and ran a
  partial start with no degraded listener on worker 1 (8/8), prompting the
  contract clarification in README and ADR-0029 (partial-start policy and log
  denominator stay with #151).
- **Independent CPU check (`6.18.68`, 20 pairs)** and recomputation of the
  18×60 pairs above: IPv4 wildcard +0.87%, dual-stack −3.50% replies/CPU-s
  (both IQRs spanning zero); reciprocal CPU/reply range 0.6–3.6%.
- **Probe safety & oracle fixes**: caught fixed-name namespace clobbering in
  `netlab.py` and `SKIP`-as-`FAIL` classification in `mutations.py` (all 15
  existing runs in `logs/mutations.log` had 0 skips); both probes were fixed
  afterwards.
- **Pre-existing post-exit UDP listener capture (not a #149 regression)**:
  after a graceful `SIGTERM` exit, old UDP listener inodes can briefly stay
  visible in `/proc/net/udp` and absorb datagrams sent to a fresh same-port
  `SO_REUSEPORT` successor on both `77d1c36` and `f942a8b` (balanced 6.18.68
  handover: 144/192 baseline vs 139/192 branch affected, diff −2.43 pp, 95%
  block bootstrap CI `[−11.37, +6.68]` pp; plain→plain 0/48; 125 ms second
  batch 0/2304 misses). Tracked separately on #142.

## 10. A mistake in the probes, and what it looked like

For an hour the e2e probe showed the fix losing one reply in about three
thousand, only on addresses the unpatched build could not answer at all.
The proxy had sent every reply. The probe's helper set `SO_REUSEADDR` on
every socket, and on UDP that lets the kernel give two sockets the same
ephemeral port. Two such clients are one client to the proxy, and the
client's kernel handed both replies to one of them.

- With the option: 7 lost replies in 45 rows of 640 requests.
- Without it: none in 30 rows, 19,200 requests, and no two clients on one
  port.

The probe now sets no such option and counts clients that share a port.

## 11. What was not tested

- **A real NIC, and load.** Everything ran on veth links in one virtual
  machine. The repository has no UDP benchmark.
- **The probes on x86_64.** The suite ran there (section 5). The
  network-namespace probes and the rate check ran on arm64 only.
- **VRF**, and **TPROXY to a different port**. The second cannot work with
  this or any control message: none carries a port.
- **A listener with `transparent on` and no capability**, which starts
  without being transparent.
- **The probes on 6.18.60**, the recommended kernel's stated minimum. The
  suite ran there in CI; the probes ran on 6.18.68.
- **Kernels below the floor.** One reviewer's socket runs were on 6.8 and
  agreed; zl4 itself was not run there.
