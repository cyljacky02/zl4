# Issue 149: panelist report (opus)

Tags used throughout:
- **Ran**: I ran it. Unless stated otherwise, it ran in Docker (`zl4-lab` image), which is an arm64 **Linux 6.8** VM kernel. That is below zl4's floor.
- **Read**: I read it in a primary source. Kernel files are mainline tags v6.12 and v6.18 fetched from torvalds/linux. They are not the 6.12.115 and 6.18.60 stable builds.
- **Infer**: I reasoned it and did not check it.

Code citations are to `HEAD` = `77d1c36`. The working tree's `src/` was modified by someone else while I worked (`src/pktinfo.zig` appeared, untracked). I did not read those changes.

Scratch files are in this directory:
- `opus-socket-probe.py` and its log `opus-socket-probe.log`;
- `opus-uring-probe.c` and `opus-uring-probe.sh`, with `opus-uring-probe.log`;
- `opus-allnodes-probe.py`, `opus-loopback-pressure.py`, and the `*.log` of each.

## Summary of positions

1. **Mechanism.** Learn the reply source per datagram (`IP_PKTINFO`, plus `IPV6_RECVPKTINFO` on `[::]`). Answer with `IORING_OP_SENDMSG` and an `IP_PKTINFO`/`IPV6_PKTINFO` control message on wildcard listeners only. Every "avoid it" alternative is worse.
2. **Semantics.** The source to send from is not always the address the client sent to:
   - IPv4: send from `ipi_spec_dst`, never `ipi_addr`. Do this on `[::]` too, which means asking for `IP_PKTINFO` there as well.
   - IPv6: send from `ipi6_addr`, except for multicast, where you send from `::`.
   - `ifindex` is always 0, except for an IPv6 link-local local address.
3. **Session key.** Make it `(listener, client, reply source)`. Worker placement does not change: a wildcard reuseport group hashes without the local address (Ran and Read).
4. **Submission path.** The control bytes are re-read from userspace on every poll retry, so they must live until the CQE. The `msghdr`, `iovec` and name are consumed at submission. Keep all four in a per-send reply context that is freed at the CQE.
5. **Receive buffer.** Reserve 32 bytes of control on `0.0.0.0` and 72 on `[::]`. Say the resulting limit per listener at start. Drop and count on `MSG_CTRUNC`. Size the reservation so Issue 150's in-place PROXY header fits. Index reply contexts by pool, not by buffer id, so Issue 102 stays possible.
6. **Surface.** Always on for wildcard UDP listeners, `[::ffff:0.0.0.0]` included, with no knob. Listeners bound to one address keep `IORING_OP_SEND`.
7. **Nearby problems.**
   - Replies are reordered under send-buffer pressure today (Ran).
   - `transparent` is soft-set, and is wrong for UDP TPROXY.
   - `[::ffff:0.0.0.0]` is not treated as a wildcard.
   - Send errors are counted as `io_errors`.
   - The session size budget.
   - Broadcast and multicast datagrams arrive on a wildcard socket unasked.
8. **Proof.**
   - Unprivileged: a red-then-green loopback test (127.0.0.1 → 127.0.0.2, as a non-root user), which reproduces the bug today.
   - Privileged rig: the vip/broadcast/asymmetric/DNAT/send-pressure matrix on 6.12.115 and 6.18.60.
   - Independent client oracle: `dig` and pcap.
   - A UDP benchmark that does not exist yet.

---

## 1. Mechanism

### Recommendation

On listeners whose bound address is the wildcard:
1. Set `IP_PKTINFO` (on `0.0.0.0`), or `IPV6_RECVPKTINFO` **and** `IP_PKTINFO` (on `[::]`), with a hard `setOpt`, not `setOptSoft`.
2. Reserve control space in the multishot `recvmsg` template.
3. Parse the control messages on each datagram into a *reply source*.
4. Key the session on it.
5. Send replies with `IORING_OP_SENDMSG`, carrying one `IP_PKTINFO` (IPv4 listener) or `IPV6_PKTINFO` (`[::]` listener, v4-mapped for IPv4 clients) control message.

Listeners bound to one address keep today's `IORING_OP_SEND` with an address.

### Evidence that it works, across families (Ran, `opus-socket-probe.log`)

**VIP topology.** Primary .1 and secondary .100, plus `fd00:9::1` and `fd00:9::100`; the client is in its own netns.
- Today's `sendto` reply to a connected client is lost for:
  - `10.9.0.100` on `0.0.0.0`;
  - `10.9.0.100` on `[::]`;
  - **`fd00:9::1`** on `[::]`.
- The pktinfo reply arrives from the right address in every case.
- IPv6 hits the *primary* address too. The kernel's source selection chose `fd00:9::100` for the client, so "secondary addresses only" undersells the bug. The issue and finding B only measured IPv4.

**Loopback, unprivileged** (uid 65534, `opus-loopback-unpriv.log`). Client 127.0.0.1 connects to 127.0.0.2:
- the `sendto` reply comes from 127.0.0.1 and the connected client gets nothing;
- the pktinfo reply comes from 127.0.0.2.

This holds on `0.0.0.0` and on `[::]`.

**DNAT** (`iptables DNAT .200 → .100`). Today the connected client gets nothing. With pktinfo the client sees the reply from `.200`: conntrack now matches the reply and reverses the NAT.

**IPVS/Katran direct-return, anycast DNS** (VIP on `lo`). This is the same unicast case. It is broken today and fixed by this, and it is probably the most common production motivation (Infer).

### Alternatives considered

| Alternative | Cost | Where it fails |
|---|---|---|
| **A. pktinfo + `SENDMSG`** (recommended) | +32/72 B reserved per datagram; a context per reply; a cmsg parse each way | TPROXY source *port* (see 7). VRF needs ifindex (see 2). |
| B. Expand the wildcard into one listener per address at start, plus netlink `RTM_NEWADDR` to follow changes | addresses × workers sockets; runtime listener creation in a shared-nothing design whose reuseport slot order is bound at start (`worker.zig` `prepare`, ADR-0016) | A keepalived VIP arrives *after* start, which is exactly the issue's case. Until netlink catches up, the datagram goes to the wildcard and the bug is back. IPv6 temporary addresses churn. TPROXY is impossible. |
| C. Per-session connected client socket (QUIC-server style): `bind(local,port)` + `connect(client)` | one fd and one multishot receive per session; a second receive path; a race between bind and connect that steals datagrams | **At the 6.12 floor, connected UDP sockets share one hash2 slot, so lookup is linear in sessions.** The 4-tuple hash `udp4_lib_lookup4` exists in v6.18 `net/ipv4/udp.c` and not in v6.12 (Read). It needs the pktinfo anyway to know `local`. |
| D. Refuse a wildcard `listen udp`, or keep documenting it (status quo) | none | It breaks `zl4.conf.example` (`listen udp 0.0.0.0:5300`). The outcome is not achieved. |
| E. Operator fix (`ip route ... src`, policy routing) | operator burden | One preferred source per destination prefix: it cannot answer the same clients from two VIPs. |
| F. `BPF_PROG_TYPE_SK_LOOKUP` steering to per-VIP sockets | CAP_BPF; per-VIP sockets anyway | It is B with extra steps. |
| G. A socket option that makes Linux mirror the destination automatically | n/a | No such option exists (Infer: none in `ip_sockglue.c`'s option list). |

### Independent implementations agree on A, and each has one of the pitfalls in section 2 (Read)

- **nginx** (`src/core/ngx_connection.c`, master):
  - It sets `IP_PKTINFO` only on wildcard `AF_INET` datagram listeners, and `IPV6_RECVPKTINFO` only on wildcard `AF_INET6` ones. So it never sets `IP_PKTINFO` on `[::]`.
  - `ngx_get_srcaddr_cmsg` (`src/os/unix/ngx_udp_sendmsg_chain.c`) learns `pkt->ipi_addr`, the **header destination**.
  - Its UDP "connection" lookup and hash include the local address on wildcard listeners (`src/event/ngx_event_udp.c` ~l.423 and ~l.467).
- **Unbound** (`util/netevent.c` ~l.672–710):
  - It copies the received `in_pktinfo` whole, so it sends from `ipi_spec_dst`.
  - It zeroes `ipi_ifindex` and `ipi6_ifindex`, with the comment "unset the ifindex to not bypass the routing tables".
- **miekg/dns** (`udp.go` `correctSource`) uses the header destination as `Src`, with no ifindex.

Confidence: high that A is the right family. Cheap settling experiment: already run.

---

## 2. Exact semantics

### What to ask for

- **`0.0.0.0`:** `IP_PKTINFO`.
- **`[::]`:**
  - Ask for `IPV6_RECVPKTINFO` (all datagrams).
  - Also ask for `IP_PKTINFO`. Only IPv4 datagrams get it, and only it carries `ipi_spec_dst`.
  - Ran: an IPv4 datagram then gets **two** control messages, `IPV6_PKTINFO` (36/40) first and `IP_PKTINFO` (28/32) second, 72 bytes in all.
  - An IPv6 datagram gets only `IPV6_PKTINFO`.
  - Setting `IP_PKTINFO` on an `AF_INET6` socket works (Ran). The kernel path is `ipv4_pktinfo_prepare`, whose `prepare = PKTINFO || ipv6_sk_rxinfo(sk)`; for v4-mapped addresses `ip6_datagram_recv_common_ctl` fills the mapped address (Read, v6.12 and v6.18 identical).

### What to learn: the reply source

The reply source is what the kernel says to answer from. It is not the header destination.

**IPv4, on either listener: `ipi_spec_dst`.**
- `fib_compute_spec_dst` returns `ip_hdr->daddr` for local unicast (`RTCF_LOCAL` without broadcast or multicast). For broadcast and multicast it returns the preferred source of the route back to the sender (Read, `net/ipv4/fib_frontend.c`).
- It can be 0 when the skb has no `rtable` (`ipv4_pktinfo_prepare`, Read). Then send from 0, which means the kernel picks, exactly as today.

**IPv6: `ipi6_addr`, unless it is multicast.** For multicast, send from `::`, which also means the kernel picks.

**Scope:**
- If the reply source is IPv6 link-local, keep `ipi6_ifindex` as part of the address.
- Otherwise ifindex is 0 everywhere.

### What to keep, compare and send

- **Keep, per session:** the reply source as an `Addr`, with `scope` = ifindex only for IPv6 link-local.
- **Compare:**
  - lid;
  - client `sockaddr`, as today: family, IP, port, and the v6 scope of a link-local client;
  - reply source, including scope.
- **Send:**
  - On `0.0.0.0`: `IP_PKTINFO{ifindex 0, spec_dst = reply source}` (`cmsg_len` must be exactly `CMSG_LEN(12)`; `ip_cmsg_send` rejects others, Read).
  - On `[::]`: `IPV6_PKTINFO{addr = reply source, mapped for IPv4 clients; ifindex = scope}`.
  - v4-mapped `IPV6_PKTINFO` on the IPv4 path is accepted by `ip_cmsg_send(..., allow_ipv6)` (Read; Ran in `vip [::] pktinfo` and in `bcast [::]+both spec_dst`).

### Every kind of destination a wildcard socket can receive for

| Destination of the datagram | Reply source (send) | Ran? |
|---|---|---|
| v4 local unicast: primary, secondary, other interface, on `lo`, 127/8 | `spec_dst` = daddr | Ran |
| v4 subnet broadcast (10.9.0.255) | `spec_dst` = 10.9.0.1 | Ran: `header_dst` gives `ENETUNREACH` |
| v4 limited broadcast 255.255.255.255 | `spec_dst` | Ran: `header_dst` gives `EINVAL` |
| v4 multicast, any group the host joined. **This includes 224.0.0.1, which the kernel joins itself; no socket need join anything** (`IP_MULTICAST_ALL` defaults to on) | `spec_dst` | Ran (`opus-allnodes-probe.log`): `header_dst` gives `EINVAL` |
| v6 unicast global, ULA, temporary | `ipi6_addr` | Ran |
| v6 link-local, global client → host's `fe80::` | `ipi6_addr` + ifindex | Ran: ifindex 0 gives `EINVAL` (`ip6_datagram_send_ctl`: `else if (addr_type & IPV6_ADDR_LINKLOCAL) return -EINVAL`, Read) |
| v6 multicast, **including ff02::1, received with no join** | `::` (kernel picks) | Ran: `header_dst` gives `EINVAL` |
| v6 anycast | `ipi6_addr` (allowed by `ipv6_chk_acast_addr_src`) | Read |
| v4 via `[::]` dual-stack: every v4 row above | `::ffff:` + `spec_dst` | Ran (`[::]+both`) |
| DNAT/REDIRECT-ed | post-NAT daddr; conntrack reverses it | Ran |
| TPROXY (`transparent`), non-local daddr | daddr; sending it needs `IP_TRANSPARENT` (`FLOWI_FLAG_ANYSRC`) | Ran: transparent socket can send from 10.77.0.1. **The source port stays wrong** (Infer). |
| Address removed between request and reply | send fails: IPv4 `ENETUNREACH`, IPv6 `EINVAL`. Today's `sendto` "succeeds" | Ran |

### Where a naive implementation breaks something that works today, or passes the rig and fails in production

1. **Echoing `ipi_ifindex`.**
   - Ran (`asym`): the request comes in on link A and the route back to the client is via link B. With ifindex echoed, the send returns **success** and the reply is silently lost. The kernel "assume[s] that the destination is on link" (`ip_route_output_key_hash_rcu`, Read) and ARPs on A.
   - With ifindex 0 it arrives from the VIP via B.
   - My first run of this probe *passed* with ifindex echoed, because the client's ARP leaked its address (`arp_announce=0`). A single-host rig will not catch this.
2. **Using `ipi_addr` / `ipi6_addr` (the header destination) as the source.** This breaks every broadcast and multicast reply (Ran: `EINVAL`/`ENETUNREACH`), and those work today. nginx and miekg/dns do this. 224.0.0.1 and ff02::1 reach a wildcard socket with nothing joined, so any LAN peer can trigger it.
3. **Only `IPV6_RECVPKTINFO` on `[::]`, as nginx does.** IPv4 broadcast through `[::]` then has no `spec_dst`, and the mapped header destination fails (Ran).
4. **ifindex 0 for an IPv6 link-local source** gives `EINVAL` (Ran).
5. **Parsing at fixed offsets.** On `[::]`, IPv4 datagrams carry two control messages and IPv6 datagrams carry one (Ran). Walk them.
6. **Control storage reused before the CQE.**
   - This passes every loopback test, because loopback never fills a send buffer (Ran, `opus-loopback-pressure.log`: 2000 non-blocking sends at the minimum `SO_SNDBUF`, 0 `EAGAIN`).
   - In production, with a full send buffer, retried replies take whatever source the storage then holds (Ran; see 4).
7. **Not adding the local address to the session key.** Two VIPs, one client: the replies to the second VIP come from the first. A connected client of the second gets nothing (Infer, follows from the key).
8. **Testing only an IPv4 secondary address** misses that IPv6 can be wrong on the primary (Ran).
9. **Source policy routing** (`ip rule from <VIP> table X`). Replies now follow table X instead of main. That is usually what the operator wants, but it is a different egress than today (Infer).
10. **VRF with `udp_l3mdev_accept=1`.** It needs the ifindex (`ipv4_pktinfo_prepare`'s `l3slave` branch, Read). Zeroing it leaves VRF exactly as broken as today. Out of scope: zl4 has no `SO_BINDTODEVICE` (Infer).
11. **`setOptSoft(IP_PKTINFO)`.** A failure would silently restore the bug. It must be `setOpt`, which refuses to start (ADR-0027 §5).

Confidence: high on mechanics, where all rows except the TPROXY port were Ran or Read. Medium on the product choice to keep relaying broadcast and multicast datagrams (see 7).

Cheap settling experiment: run `opus-socket-probe.py` and `opus-allnodes-probe.py` as root inside the 6.12.115 and 6.18.60 `vng` lanes.

---

## 3. Session identity

**Key = (lid, client sockaddr, reply source).**

- **Worker affinity is unchanged.**
  - Ran: 4 wildcard sockets in one group. Of 64 client ports each sending to .1 and to .100, **0** landed on different members, IPv4 and IPv6 alike.
  - Read: v6.12 and v6.18 `__udp4_lib_lookup` call `udp4_lib_lookup2(..., htonl(INADDR_ANY), ...)` for the wildcard pass, so `inet_lookup_reuseport`'s `udp_ehashfn` gets the *wildcard*, not the datagram's destination.
  - So today a client reaching two VIPs **always** shares one session, deterministically, on one worker. After the change it has two sessions on the same worker.
  - My prior expectation, a split by destination, was wrong. The run caught it.
- **Upstream socket.** One per session, as today. Two VIPs give two connected upstream sockets and two backend-visible flows. That is required, because the backend's replies must be demultiplexed to the right reply source (Infer).
- **`balance hash`.** Keep `key.hashIp()` on the *client* IP (`udp.zig:294`). Both sessions of one client go to the same backend, which is what affinity is for (Infer).
- **Bucket.** `bucketOf` (`udp.zig:110`) must mix the reply source into the hash.
- **Memory.**
  - The session grows by the reply source (24 B as an `Addr`). By hand-count it is about 105 B today, and the assertion is `<= 128` (`udp.zig:540`). It would land at about 129–136 (Infer; I did not compile it).
  - To stay within 128, drop `key` and compare and hash the kernel-form `sa` the session already holds: 24 + 28 B of duplicated client address today.
  - At 1M sessions, +24 B is about 24 MB in total.
- **Limits.**
  - A client using k addresses holds k sessions against `max_conns`.
  - The attack surface does not grow in kind: source ports already multiply sessions far more cheaply than local addresses can.
- **Broadcast and multicast datagrams** key on the *reply source* (the interface address or `::`), not on 255.255.255.255. So a client's broadcast and its unicast to `.1` share a session. That is harmless: the reply source is the same.

Confidence: high. Settled by the reuseport run; repeat it with zl4 itself at `workers 4` on the rig.

---

## 4. The `io_uring` submission path

### What it becomes

- **Wildcard listeners:** `IORING_OP_SENDMSG` on the listening socket, with `msg_name = &s.sa`, one `iovec` (zero for an empty reply), and one control message.
- **Bound listeners:** keep `prep_send` with the address (`udp.zig:379–383`). Test both.

### What the kernel reads, and when (Read: v6.12 and v6.18 `io_uring/net.c`, `net/socket.c`)

**At prep, which runs inside the `io_uring_enter` that submits the entry.** `io_submit_sqes → io_init_req → io_sendmsg_prep`:
- The `user_msghdr` fields (`io_msg_copy_hdr`).
- The `msg_name` bytes: `move_addr_to_kernel` in `__copy_msghdr` with `save_addr = NULL`. In 6.18 this is `io_sendmsg_setup → io_msg_copy_hdr(..., NULL)`.
- The `iovec` array: `__import_iovec` / `io_net_import_vec`.

So the `msghdr`, `iovec` and name must live **until submission**. This includes `Worker.reserve`'s internal `ring.submit()`.

**At every issue (the inline attempt, and every poll-driven retry after `EAGAIN`):**
- `io_sendmsg` resets `kmsg->msg.msg_control_user = sr->msg_control`.
- `____sys_sendmsg` then does `copy_from_user(ctl_buf, msg_control_user, ctl_len)`.
- The payload bytes are read through the iterator.

So the **control bytes and the payload must live, unchanged, until the CQE**.

**Ran on 6.8, which has the same behaviour:**
- 24 `SENDMSG`s were held behind a `tbf` qdisc and a small `SO_SNDBUF`.
- After the submitting enter returned, I scribbled over every `msghdr`, `iovec` and the destination, and changed the one shared control message's source from .100 to .1.
- All 24 arrived at the right client, intact.
- 5 (completed inline) came from .100; **19 (poll-retried) came from .1**.

**This contradicts the documentation an implementer would read.** liburing `man/io_uring_prep_sendmsg.3` NOTES says the struct data "need not remain valid until completion. Once a request has been submitted, the in-kernel state is stable". `IORING_FEAT_SUBMIT_STABLE` says the same. That holds for the `msghdr` and not for `msg_control`.

**The send-buffer limit.** UDP send-buffer exhaustion on the *shared* listener socket is realistic: every session of the worker sends there, and a qdisc or NIC backlog holds the write memory. Loopback cannot produce it (Ran).

### Where state lives

| State | Lifetime required | Home |
|---|---|---|
| Reply source (and the bytes of the control message) | until the last CQE | Session field (`local`). The control message itself is built into the per-send context: 36 B. Session memory is stable while any send holds a reference (ADR-0006; `maybeFree` needs `refs == 0`). |
| `msghdr` + `iovec` + control message (112 B) | submission (kernel); keep to the CQE (conservative, as `SendCtx` does for TCP, `send_pipeline.zig:83–91`) | A new per-worker `ReplyCtx` pool, made only if the worker has a wildcard UDP listener. Index it in `UD.aux` (u16) in place of the bid; the context records the bid. Exhaustion means drop and count. |
| `msg_name` | submission | `s.sa` (exists) |
| Payload | CQE | Provided buffer (exists: `br.take` … `release` in `onSendDone`) |
| Receive template | forever | `Listener.msg` with `controllen` = the reservation (`worker.zig:439–447`). With buffer select, multishot uses only `controllen`, not the pointer: Ran with `msg_control = NULL`. |

**Why a pool and not a side table indexed by bid:**
- Empty replies have no bid (`NILB`, `udp.zig:378`).
- Issue 102's incremental consumption puts several datagrams in one bid.
- A pool covers both, at 112 B × about `buffers` per worker (8192 → about 0.9 MiB).

**Why not one scratch area per batch:** that is pitfall 6 in section 2.

### Cost per datagram (Infer, not measured)

**Receive.** One or two `put_cmsg` (28–36 B `copy_to_user`). `fib_compute_spec_dst` returns early for unicast; it does a FIB lookup for broadcast and multicast.

**Send, compared with `SEND`:**
- copying a 56-byte `msghdr` and importing one iovec;
- `copy_from_user` of the control message;
- parsing it;
- one source-address hash lookup: `__ip_dev_find` for IPv4, `ipv6_chk_addr` for IPv6.

The route lookup per send already happens today: the socket is unconnected (Read, `udp_sendmsg`).

**Control length.** `____sys_sendmsg` has a 36-byte on-stack control buffer (`sizeof(cmsghdr)+20`, "20 is size of ipv6_pktinfo", v6.12 and v6.18). Larger control data costs a `sock_kmalloc` per send. So pass `controllen` = `CMSG_LEN`: 28 for IPv4 and **36** for IPv6, not 40. Ran: a 36-byte control area is legal.

This is not a userspace micro-optimisation under ADR-0011. It costs nothing and avoids a kernel allocation per datagram.

### Measuring it honestly (ADR-0010)

1. There is **no UDP mode in `bench/bench.zig`** (grep). Add a `udp-rr` mode: N connected client sockets, fixed payloads of 64 B and 1200 B, p50/p99, and a UDP echo server mode.
2. Compare on **one build**: `listen udp 0.0.0.0` (the `SENDMSG` path) against `listen udp <addr>` (the `SEND` path). This isolates the mechanism. Separately compare old and new builds on the wildcard listener.
3. Interleave the variants per rep with rotation (ADR-0010's `ORDER=rep` rule), and read the **median of paired ratios** over at least 3 reps.
4. Record CPU per datagram from `/proc/<pid>/stat` utime and stime, the ADR-0011 instrument, as well as req/s.
5. Use 1 worker and N workers, on 6.12 and 6.18, on the NIC rig. Loopback is a sanity check only.
6. Precommit a threshold before running, for example "≤ 3% CPU per datagram at 64 B".

Confidence: high on the lifetimes (Read in both trees, Ran on 6.8); low on the size of the cost.

Cheap settling experiment: `opus-uring-probe.sh lifetime` on the 6.12.115 and 6.18.60 lanes.

---

## 5. The receive buffer

### Reservation and room

**Reserved control:**
- `0.0.0.0`: `CMSG_SPACE(12)` = 32.
- `[::]`: 40 + 32 = **72**, so that IPv4 datagrams carry both control messages.
- Ran: with 40 reserved on `[::]`, IPv4 datagrams come back `MSG_CTRUNC`, holding `IPV6_PKTINFO` only.

**Payload offset** = 16 + 28 + reservation: 76 and 116 (Ran: `payload@76` and `@116`). The reservation is per listener, so `forward`'s constant `payload_off` (`udp.zig:221`) becomes a listener field.

**Longest request** at the default `buffer_size 32k`:

| Listener | Longest request |
|---|---|
| Bound to one address (unchanged) | 32,724 |
| `0.0.0.0` | 32,692 |
| `[::]` | 32,652 |

`buffer_size 65k` (66,560) still leaves 66,444, so the README's "room for any UDP datagram" stays true (Infer, arithmetic).

**The whole-or-drop rule survives unchanged.** The kernel's `MSG_TRUNC` verdict is computed after its own reservation (Ran: the flags show only `MSG_CTRUNC` changing with the reservation).

### How to say it

- `requestRoom(buffer_size)` becomes `requestRoom(buffer_size, listener)`.
- `main.zig:178–184` replaces the wildcard warning with the per-listener limit and "replies leave from the address each client sent to".
- The README UDP table gets a row per listener kind.

### Failing closed

If `MSG_CTRUNC` is set, or no pktinfo control message is found, drop the datagram, count it in `udp_dropped`, and add a test that this stays 0. Do not relay it with a kernel-chosen source: that is today's bug, hidden.

### Issue 150 (a PROXY v2 header in every datagram)

- Build the header **from each datagram's own control message**, in place over the receive header, once the control message is parsed. Use `ipi_addr`/`ipi6_addr`, the header destination, which is what PROXY should name; the session keeps only the reply source.
- On wildcard listeners the front room (76 or 116) already exceeds a v2 IPv6 header (52). On bound IPv6 listeners the review's "8 more bytes" trick is still needed.
- So compute the reservation in one function, of (wildcard?, family, `proxy_protocol`):
  `max(pktinfo need, PROXY need − 44)`.
- IPv4 clients on `[::]` need an `AF_INET` header with unmapped addresses (28 B).

### Issue 102 (incremental buffer consumption)

**Reply contexts.** They must not be indexed by bid: several datagrams will share a bid. This is the reason for the pool in section 4.

**Arena use.** Under incremental consumption the reservation is charged per datagram. A 50-byte DNS query on `[::]` then consumes 16 + 28 + 72 + 50 = 166 B of arena against 94 B today, about 1.8× (Infer, arithmetic). If 102 is adopted, reconsider whether `IP_PKTINFO` on `[::]` (32 B) pays for itself. Its only job is broadcast correctness for IPv4 via `[::]`. This is an owner trade-off to make *then*, not now.

Confidence: medium-high.

---

## 6. Surface

### Recommendation

- **Always on for every wildcard UDP listener; no knob.**
- **Wildcard means** `0.0.0.0`, `[::]` **and `[::ffff:0.0.0.0]`**.
  - `Addr.isUnspecified` (`sys.zig:298`) checks 16 zero bytes for `AF_INET6`, so it misses the v4-mapped wildcard (Read).
  - The review already noted this for TCP's PROXY destination.
- **Listeners bound to one address** keep the `SEND` path, no reservation and no pktinfo. Their reply source is already right. The issue's own run on 6.12.115 shows bound-to-`.100` answering from `.100`; I did not rerun it.

### ADR-0027 fit

- `IP_PKTINFO` and `IPV6_RECVPKTINFO` are core features present at the floor. Only the floor and recommended kernels were read for this; IPv4 pktinfo has existed since 2.2 (Infer).
- `IORING_OP_SENDMSG` predates the floor.
- Nothing is selected by kernel version.
- With `setOpt`, a failure refuses to start. No silent fallback.

### Why no knob

A knob's only use is to keep the 32–72 bytes. At the default `buffer_size` that is 0.1–0.2% of room. "Off" would be a configuration known to fail on every multi-address host, and the outcome rule says not to ship that.

### `transparent` listeners

- **Bound** transparent listeners, used to bind a VIP that is not up yet: keep `SEND`. The bound address is the right source.
- **Wildcard + `transparent` + TPROXY** gets the right *address* for free, because `IP_TRANSPARENT` allows a non-local source (Ran). The *port* stays the listener's.
- Document UDP TPROXY as unsupported. Do not claim it.

Confidence: high.

---

## 7. What else is wrong nearby

**Replies are reordered under send-buffer pressure. Today, and with any fix** (Ran: `opus-uring-probe.log`, mode `SEND with address`).
- 24 replies to one client arrived as 00–04, 23, 22, 21, 05, 06, 07, 20…
- Poll-retried sends are not completed in FIFO order.
- A UDP application tolerates reordering, but a relay that adds it is worth knowing about.
- The review separately noted that UDP sends lack `MSG_DONTWAIT`, so a send stuck behind a full buffer can hold a drain.
- Ran: with `MSG_DONTWAIT`, the blocked sends complete at once with `EAGAIN` and nothing is retried. That would also shrink the control-message lifetime to submission.
- This is a separate decision with a loss trade-off (bursts absorbed today would be dropped). Leave it explicitly to its own issue, and do not rely on it for 149.

**`transparent` is set with `setOptSoft`** (`sys.zig:723`, Read). Without `CAP_NET_ADMIN` it silently does nothing: a silent fallback of the kind ADR-0027 §5 forbids, although privilege-driven rather than kernel-driven. It affects TCP too. Leave it to its own issue.

**`[::ffff:0.0.0.0]`** (see 6). Cover it in this change, because the pktinfo gate depends on it.

**Send failures land in `io_errors`** (`udp.zig:458`). The fix adds `ENETUNREACH` (IPv4) and `EINVAL` (IPv6) when the reply source was removed mid-session (Ran), for example on a VIP failover away. Count these as shed datagrams in `udp_dropped`, and let the idle timeout close the session. The review's `EMSGSIZE` point is the same defect: cover both.

**Session size.** `key` and `sa` hold the same client address twice (`udp.zig` `Session`). The cheapest way to stay within the 128 budget is to drop one (see 3).

**Broadcast and multicast are relayed unasked.**
- A wildcard listener gets datagrams to 224.0.0.1 and ff02::1 with nothing joined (Ran), and opens sessions toward the backend for them.
- This works today and the fix keeps it working via `spec_dst` or `::`.
- Whether an L4 proxy *should* relay them (amplification exposure on a LAN) is a product question for the owner. Leave it, but name it in the README.

**IPv6 non-local source asymmetry** (Ran):
- `net.ipv6.ip_nonlocal_bind=1` lets IPv6 send from a removed or non-local address.
- IPv4 needs `IP_TRANSPARENT` regardless.
- So a removed IPv6 VIP may keep answering from an address the host no longer owns. This is only informative; there is nothing to fix.

**A closed socket with a multishot receive in flight stays bound.** My first `io_uring` probe was misled by exactly this. It is a testing hazard for the new fixtures: a fixture that reuses a port after closing a listener with an in-flight multishot receive sees its datagrams land on the old socket. ADR-0006 already covers lifetime in the product.

**README kernel table**, `README.md:405` ("UDP replies sent with their address on `IORING_OP_SEND`"), needs a `SENDMSG` row.

---

## 8. Proof

### Unprivileged: the repository suite, all three lanes, as non-root

All of these are possible because 127.0.0.0/8 needs no privilege (Ran as uid 65534).

1. **Red first.** A `Relay` variant bound to `0.0.0.0:0`, with the client `connect`ed to `127.0.0.2:port`.
   - Today the reply comes from 127.0.0.1 and the connected client gets nothing (Ran with Python).
   - Assert receipt and source 127.0.0.2.
2. The same test on `[::]`, with an IPv4 client (`::ffff:127.0.0.2`).
3. One client port to `127.0.0.2` and to `127.0.0.3`. Assert:
   - two sessions;
   - each reply from its own address;
   - `udp_sessions_opened == 2`.
4. `[::]` with client `::1`. This is non-discriminating, but it exercises the IPv6 control-message encode and decode end to end.
5. Room on each listener kind: whole at `requestRoom(bs, l)`, and `+1` dropped as oversized (mirror `requestsAreWholeOrDropped`). Bound listeners must stay at `bs − 44`.
6. An empty reply on a wildcard listener arrives as an empty datagram from the right source.
7. A crafted receive layout (the helper at `worker.zig:2865`) with `MSG_CTRUNC`, or with no pktinfo: dropped and counted, never relayed.
8. Opcode assertions: wildcard gives `SENDMSG` with `controllen` 28 or 36 and ifindex 0; bound gives `SEND`.
9. Many replies queued for one session in one batch on a wildcard listener (mirror the 65-reply test). All arrive, from the right source, intact.

**What this suite cannot prove:** the poll-retry path. Loopback never fills a send buffer (Ran). So it cannot catch a short-lived control message.

### Privileged rig: root, netns, on the 6.12.115 and 6.18.60 guests

Record it under `docs/research/data/…`. Extend `vip_probe.sh` to zl4 itself at `workers 1` and `workers 4`:

| | Scenario | Expected result |
|---|---|---|
| R1 | IPv4 secondary; IPv6 primary **and** secondary; IPv4 via `[::]` | Connected clients get replies |
| R2 | Subnet and limited broadcast; 224.0.0.1; ff02::1 | Replies as today |
| R3 | Asymmetric routing, with `arp_announce=2` on the client side | Reply arrives. This catches an echoed ifindex. |
| R4 | Global client → host link-local | Reply arrives |
| R5 | Reply source removed mid-session | Counted in `udp_dropped`, no crash, the session idles out |
| R6 | DNAT to a VIP | Client sees the pre-NAT address |
| R7 | `tbf` on egress plus a small listener `sndbuf`, many sessions on two VIPs | Every reply from its own session's source, payload intact, compared against a pcap. This is the zl4-level version of `opus-uring-probe`. |
| R8 | The benchmark in section 4 | Against the precommitted threshold |

### Independent oracles

These do not share zl4's code or counters:
- `tcpdump` on the client side, for source addresses;
- `dig @VIP` against a real resolver backend (Unbound, dnsdist). Inferred: dig reports a reply from an unexpected source rather than accepting it;
- a Python connected client.

---

## The three things most likely to be wrong in this report

1. **Kernel version transfer.** Every socket-level and `io_uring` run was on 6.8.
   - I diffed the relevant functions between v6.12 and v6.18 (`ip_cmsg_send`, `ipv4_pktinfo_prepare`, `fib_compute_spec_dst`, IPv6 `IPV6_PKTINFO` send control, `io_sendmsg`, the `____sys_sendmsg` control buffer, and the wildcard reuseport lookup). Only cosmetic differences.
   - But these are mainline tags, not 6.12.115 or 6.18.60, and nothing ran there.
2. **Cost.** I claim it is small (one hash lookup and about 100 bytes of copies per datagram each way) without a single measurement. zl4 has no UDP benchmark to check it with.
3. **Product choices I made by default.**
   - Keep relaying broadcast and multicast, which costs 32 B more on `[::]` and the dual control-message parse.
   - Keep the session within 128 B by dropping `key`.

   The session size is hand-counted, not compiled. The owner may prefer to drop non-unicast datagrams, which would simplify section 2 and shrink section 5.

## The single experiment I would run first

Run `opus-socket-probe.py`, `opus-allnodes-probe.py` and `opus-uring-probe.sh` as **root inside the existing 6.12.115 and 6.18.60 `vng` lanes**. They need `python3`, `ip`, `tc` and `iptables`, and `gcc` or a static build. They have no zl4 dependency.

It confirms, at the floor and on the recommended kernel, the four facts the design rests on:
- `spec_dst` against the header destination;
- the effect of the ifindex;
- the wildcard reuseport hash;
- control messages re-read on retry.

That is before a line of product code is written.
