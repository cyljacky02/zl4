# Council decision: Issue 149

Three reports, written apart: `lead.md` (before any run), `gpt.md`
(gpt-6.2-sol, no Linux runs: it read "never use Lima" as covering Docker on
Colima), `opus.md` (claude-opus-5-5, runs in Docker on Linux 6.8). The
experiments that settled the differences ran on 6.12.115 and 7.0.0-38 and
are in `docs/research/data/2026-12-18-issue149-wildcard-udp-source/`.

## Decided, with the evidence

| # | Decision | Deciding evidence | Dissent |
|---|---|---|---|
| 1 | Learn each datagram's destination on the wildcard listener and name it on the reply, on the same socket. | All three agree. `wildcard_e2e.py`: every unicast case answered from the address reached. | None. |
| 2 | IPv4: name the address only when the kernel's `ipi_spec_dst` equals the header's destination; otherwise leave the session unnamed, so a group destination is answered from the route's address exactly as before. | `pktinfo_facts.py` Part 2: naming the header's destination fails `EINVAL`/`ENETUNREACH` for both broadcasts and multicast. | Opus would name `ipi_spec_dst` for groups too. Not taken: it can differ from the route's choice under policy routing, and nothing asks for that change. |
| 3 | Interface index zero, except for an IPv6 link-local address. | Part 2: the arrival interface loses the IPv4 reply on an asymmetric route; index 0 fails `EINVAL` for a link-local source. | None. |
| 4 | `[::]` also asks for `IP_PKTINFO`. | Part 1: an IPv6 socket reports `::ffff:10.9.0.255` for a subnet broadcast and nothing that tells it from a unicast address. | None (nginx does not, and has the defect). |
| 5 | `[::]` also sets `IP_FREEBIND`. | Part 2: `IPV6_PKTINFO` naming an address of a routed prefix fails `EINVAL` without it, and works with it. Neither panelist raised this. | Not put to the panel. Consequence accepted: an IPv6 reply to an address removed since still leaves from it. |
| 6 | Key: listener, client address, reply source. | Unit test with one bucket; e2e Part 2 (two upstream ports). | None. |
| 7 | The control message lives in the session; the header and iovec live beside the submission entry. | `sendmsg_lifetime.py` on 6.12.115 and 7.0: only the control message and the payload are read after submission. Opus ran the same on 6.8. | Opus prefers a pool of reply contexts freed at the completion. Not taken: it adds an exhaustion path and buys nothing the evidence asks for. |
| 8 | `msg_controllen` is the message's exact length, 28 or 36. | Read: `____sys_sendmsg` keeps 36 bytes on its stack. All three found it. | None. |
| 9 | The receive reserves exactly what the kernel writes (28, or 40 + 28), and each listener's limit is its own, said at start. | Part 1 "Control space": no `MSG_CTRUNC` at 28, 36 and 68 bytes. | GPT would keep `buffer_size` as a logical size and enlarge the physical buffers. Not taken: a second buffer geometry through the Issue 77 instrumented ring, to save 28 to 68 bytes at the limit. |
| 10 | Always on, no knob; a refused socket option refuses the start. | ADR-0027. All three agree. | None. |
| 11 | `[::ffff:0.0.0.0]` counts as a wildcard. | Opus's point. Unit test red without it. | None. |

## Corrected by the panel

- The lead claimed the kernel's reuseport hash includes the local address.
  It does not on a wildcard group: Opus ran 64 client ports against two
  addresses and none split, and GPT read the same in `__udp4_lib_lookup`.
  Both sessions of one client are on one worker. Nothing in the design
  depended on the claim.

## Not changed, and said

- Replies that wait for send-buffer room arrive out of order. Opus ran it
  on 6.8 for `SEND`; e2e Part 4 shows the same order before and after the
  fix. Issue 155 owns sends without `MSG_DONTWAIT`.
- A failed send counts in `zl4_io_errors`, not `zl4_udp_dropped`: Issue 153.
- A broadcast or multicast datagram is handed to every worker's socket, so
  it is relayed once per worker (GPT read it; e2e with four workers shows
  18 extra sessions for 6 group requests).
- `transparent` is set softly, and UDP through TPROXY to another port
  cannot be answered from the right port by this or any pktinfo design.
- VRF: an unbound socket spanning VRFs would need the interface index.

## Escalated

Nothing blocks the work. Two things are the owner's by standing decision:
opening the pull request, and filing the follow-up issues.
