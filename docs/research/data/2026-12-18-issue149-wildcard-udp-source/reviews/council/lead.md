# Lead's answer, written before reading any panelist

Written 2026-12-18, before any experiment of this session had run. Every
kernel claim below is **recalled** from kernel source, not yet run. The
probes that test them are listed at the end.

1. **Mechanism.** Learn the destination per datagram (`IP_PKTINFO`,
   `IPV6_RECVPKTINFO`) on wildcard listeners and name it as the source of
   each reply with one control message on `IORING_OP_SENDMSG`.
   - Rejected: one socket per local address, enumerated at start. It misses
     addresses added later (a VIP failing over) and cannot cover AnyIP
     (`ip route add local <prefix> dev lo`), where no address exists to
     enumerate.
   - Rejected: a connected socket per session bound to the address reached.
     It joins the `SO_REUSEPORT` group, takes that client's later datagrams
     itself, races the listener between `bind` and `connect`, and costs a
     second descriptor per session.
2. **Semantics.**
   - Source named on send: the address only. `ifindex` 0, so the route
     decides the interface. Echoing the received `ifindex` pins the reply
     to the arrival interface and breaks asymmetric routing.
   - Exception: an IPv6 link-local address needs its interface.
   - A destination that cannot be a source (multicast, broadcast) must not
     be named: those replies should leave as they do today.
   - IPv4: `ipi_spec_dst` is the kernel's own answer to "which local address
     answers this". Unknown: what an IPv6 socket that also takes IPv4
     reports, and whether it can learn `ipi_spec_dst`.
   - `msg_controllen` exactly `CMSG_LEN`, not `CMSG_SPACE`: `____sys_sendmsg`
     keeps 36 bytes of control on its stack, sized for one `in6_pktinfo`.
3. **Key.** Client address plus the local address. The kernel's reuseport
   hash already includes the local address, so worker affinity holds.
   `balance hash` stays on the client address.
4. **Submission.** `SENDMSG` on wildcard listeners only; `SEND` with an
   address stays elsewhere. The header, the name and the iovec are copied
   at preparation and need to live until the submission is consumed. The
   control message is read again at every issue, so it must stay put until
   the completion: it belongs in the session. The header and iovec can live
   beside the submission entry.
5. **Buffer.** The room shrinks by the control space on wildcard listeners
   only, and each listener says its own limits at start. The reserved space
   in front of the payload is what Issue 150 needs for a PROXY v2 header.
6. **Surface.** Always on for wildcard listeners, no knob: both socket
   options predate the floor by decades, and ADR-0027 wants no configuration
   that behaves differently by kernel.
7. **Nearby.** IPv6 hosts usually have several addresses, so the IPv6
   wildcard is probably hit far more often than the VIP case the issue
   measured. Not tested yet.
8. **Proof.** Loopback tests in the suite (127.0.0.2, `::ffff:127.0.0.2`);
   a network-namespace rig for native IPv6, broadcast, asymmetric routes,
   AnyIP and several workers; a paired rate check for the send path.

## Probes that would refute this

- What `IP_PKTINFO` reports for unicast, broadcast and multicast, on an
  IPv4 socket and on an IPv6 socket that takes IPv4.
- Whether a reply with the arrival `ifindex` is lost on an asymmetric route.
- Whether io_uring reads the control message again after the submission.
- What the `SENDMSG` path costs per reply against `SEND`.
