# Zero-copy kernel contracts for issue #77

Research date: 2026-09-05. Scope: upstream Linux tags v6.12 and v6.17,
including their kernel documentation; no intervening-history or broad search.
Issue #77 is a product decision about four/eight notification slots and possible
coalescing, not implementation authorization. This note makes no slot decision.

Existing claims reviewed: [ADR-0017](../adr/0017-zero-copy-accounting-and-enomem-backoff.md)
and [ADR-0006](../adr/0006-refcounted-lifetime-cancel-by-user-data.md).
These are claim inputs, not primary evidence for kernel behavior.

## Verified facts: accounting

1. Both tags' `io_notif_account_mem(notif, len)` compute
   `nr_pages = (len >> PAGE_SHIFT) + 2`. Only when `ctx->user` is non-null
   does the helper charge and accumulate `nd->account_pages`.
   `__io_account_mem` compares the new `user->locked_vm` total with
   `rlimit(RLIMIT_MEMLOCK) >> PAGE_SHIFT`, returning `-ENOMEM` if exceeded.
   This is a shared user accounting counter, not a per-connection allowance;
   the limit is read in the charging execution context. [N12][N17][R12][R17]

2. v6.12 ordinary, non-fixed `SEND_ZC` charges in `io_send_zc_import`,
   using `sr->len`. Its `SENDMSG_ZC` path does not call this accounting
   helper. Fixed-buffer `SEND_ZC` skips the per-send helper, and fixed-buffer
   `SENDMSG_ZC` is rejected in prep at this tag. "SENDMSG_ZC charges nothing"
   means no charge through this notification helper, not no memory use.
   Also, v6.12 invokes import when `!zc->done_io`; zero-progress retries can
   invoke it again and successful charges accumulate on the notification.
   Do not model every v6.12 logical send as exactly one charge. [S12]

3. v6.17 moves non-fixed accounting into `io_send_zc_prep`, after setting up
   either opcode, using `iomsg->msg.msg_iter.count`. Thus both `SEND_ZC`
   (including its vectorized form) and `SENDMSG_ZC` charge the imported total
   length, once in prep, not once per iovec. Fixed-buffer operations skip
   this helper; registered-buffer accounting is a separate path in `rsrc.c`.
   These are not optmem charges. [S17][R12][R17]

4. Both tags release `nd->account_pages` in `io_notif_tw_complete`, after
   the notification's reference count reaches zero and before completing
   its CQE. Send-result completion alone is not this unaccounting point.
   Linked notifications are completed through the head's task work. [T12][T17]

5. In `io_uring_create`, both tags set `ctx->user` only when
   `ns_capable_noaudit(&init_user_ns, CAP_IPC_LOCK)` is false. This is an
   initial-user-namespace capability check at ring creation, not a root-UID
   check and not a per-send capability check. A ring created with this
   capability bypasses the `ctx->user`-guarded notification memlock charge;
   container-root or a capability only in a child user namespace is not
   sufficient. The bypass does not remove allocations, page references,
   notification obligations, socket constraints, or other failure causes.
   In particular, notification allocation itself can return `-ENOMEM`.
   ADR-0017's "root ... cannot see this errno" is too broad unless limited
   to this particular accounting refusal under those credentials. [C12][C17][S12][S17]

6. The socket `MSG_ZEROCOPY` documentation describes optmem/memlock failures
   as `ENOBUFS` and uses the socket error queue. That must not be substituted
   for the io_uring CQE accounting contract. In both tags' TCP send path,
   supplied `msg_ubuf` takes a different branch from `msg_zerocopy_realloc`;
   io_uring supplies its notification's `uarg` as `msg_ubuf`. [D12][D17][P12][P17][S12][S17]

## Verified facts: lifetime, cancellation, and loopback

1. The UAPI defines `IORING_CQE_F_MORE` as more CQEs for the parent SQE,
   and `IORING_CQE_F_NOTIF` as distinguishing notifications from sends.
   Both tags give the notification the send's `user_data`, `F_NOTIF`, and
   no `F_MORE`; the send-result path sets `F_MORE`. Notification flushing
   drops a reference, not necessarily the last reference: skb references
   and linked notifications can defer completion. Task work posts the
   notification only after reference release. Thus an `F_MORE` send CQE
   is not permission to overwrite/recycle that request's payload. [U12][U17][S12][S17][N12][N17][T12][T17]

2. Error results can also carry `F_MORE`: notification allocation precedes
   the memlock check, cleanup flushes it, and `io_sendrecv_fail` sets
   `F_MORE` when the ZC request has `REQ_F_NEED_CLEANUP`. A memlock refusal
   can therefore owe a notification despite transferring no bytes.
   Conversely, early failure before notification allocation need not owe
   one. Follow CQE flags, not errno or a presumed two-CQE count. [S12][S17]

3. `io_cancel_req_match` compares the exact `user_data` when that is the
   selected criterion. `io_try_cancel` searches worker, poll, waitid, futex,
   and timeout machinery; it is not an operation that revokes network skb
   references. Worker cancellation can report `-EALREADY` or `-ENOENT`.
   The internal notification is reference-driven, not an independently
   cancellable network send in those lists. Cancelling an outstanding send
   does not substitute for its owed notification or retract accepted data.
   ADR-0006's exact-identity/final-completion lifetime rule is supported;
   a cancellation CQE is not a payload-release CQE. [A12][A17][T12][T17][S12][S17]

4. There is no teardown-time guarantee in the inspected contracts.
   `io_ring_exit_work` retries cancellation and waits for references;
   its five-minute threshold emits a warning and increases the retry wait,
   rather than forcibly releasing live references. A close, shutdown,
   cancel, or application drain deadline is not evidence that an owed
   notification's buffers may be reused. [E12][E17][T12][T17]

5. Both tags' documentation says zero-copy is a hint, not a no-copy
   guarantee; notification marks release of shared pages, not transmission
   or peer consumption. For TCP/UDP local delivery it prescribes deferred
   copies specifically because unread receive queues can persist
   indefinitely. This includes packet-socket/tun loopback cases. [D12][D17]

6. The code supports that distinction: `skb_orphan_frags_rx` invokes
   `skb_copy_ubufs` even with `SKBFL_DONT_ORPHAN` (used by io_uring).
   Successful copying releases user fragments and clears the skb's ZC
   association. At v6.12 the normal path calls this from
   `__netif_receive_skb_core`; at v6.17 local IPv4/IPv6 delivery calls it
   from `ip_local_deliver_finish` / `ip6_input_finish`. Thus ADR-0017's
   deferred-copy claim holds, but its call-site chain is version-specific.
   ADR-0006's "on loopback hostage to the receiving peer draining its queue"
   is not a general kernel contract for already locally delivered payload.
   Backpressure before delivery, remaining sender references, and delayed
   task work are different mechanisms; deferred copies prove no deadline.
   [B12][B17][K12][K17][V12][I17][J17][T12][T17]

## Implications and unknowns for the product decision

- `recv_high` is application payload-byte accounting, not kernel charged
  pages, actual distinct pinned pages, or occupied arena capacity. Kernel
  charges use submitted/imported lengths and per-call page overhead;
  partial sends, retries, page alignment, and repeated references need not
  match useful payload retained. A partly used arena buffer can retain its
  full allocation until all owners release it. Kernel source cannot prove
  the application's accounting or occupancy bounds.
- For ordinary v6.17 sends on an accounted ring, the notification component
  is `sum(floor(L_i / PAGE_SIZE) + 2)` pages over outstanding successful
  charges, in addition to other usage of the user counter. For example,
  four 16 KiB requests at 4 KiB pages charge 24 pages; eight charge 48.
  Those numbers are neither unique pinned-page counts nor arena occupancy.
- Coalescing those four lengths into one 64 KiB request would charge 18
  pages at v6.17 and consume one request notification rather than four.
  This arithmetic is conditional, not a performance result: retaining more
  buffers behind one final notification can change release granularity.
  Kernel notification linking can already couple completion of separate
  requests; application coalescing and kernel linking are different things.
- Eight slots allow more pending obligations than four, but do not establish
  doubled throughput, a fixed memory multiplier, or faster drain. Neither
  tag establishes the appropriate slot count or whether coalescing wins.
- Plain-send fallback avoids this particular per-notification accounting
  attempt, not every possible `ENOMEM`; a refused request's own notification
  is not evidence that another request released charged/retained payload.
- Validation is static upstream source inspection only: no kernel builds,
  runtime tracing, stable/vendor backport audit, capability experiments,
  CI artifact review, or acceptance-criteria work. Existing ADR observations
  are not revalidated here. No bounded teardown latency is inferred.

## Primary links

Each link is pinned to one of the two requested upstream tags; named symbols
above identify the relevant code beyond the starting line.

[N12]: https://github.com/torvalds/linux/blob/v6.12/io_uring/notif.h#L43
[N17]: https://github.com/torvalds/linux/blob/v6.17/io_uring/notif.h#L43
[R12]: https://github.com/torvalds/linux/blob/v6.12/io_uring/rsrc.c#L44
[R17]: https://github.com/torvalds/linux/blob/v6.17/io_uring/rsrc.c#L38
[S12]: https://github.com/torvalds/linux/blob/v6.12/io_uring/net.c#L1205
[S17]: https://github.com/torvalds/linux/blob/v6.17/io_uring/net.c#L1316
[T12]: https://github.com/torvalds/linux/blob/v6.12/io_uring/notif.c#L14
[T17]: https://github.com/torvalds/linux/blob/v6.17/io_uring/notif.c#L14
[C12]: https://github.com/torvalds/linux/blob/v6.12/io_uring/io_uring.c#L3588
[C17]: https://github.com/torvalds/linux/blob/v6.17/io_uring/io_uring.c#L3778
[D12]: https://github.com/torvalds/linux/blob/v6.12/Documentation/networking/msg_zerocopy.rst#L208
[D17]: https://github.com/torvalds/linux/blob/v6.17/Documentation/networking/msg_zerocopy.rst#L208
[P12]: https://github.com/torvalds/linux/blob/v6.12/net/ipv4/tcp.c#L1065
[P17]: https://github.com/torvalds/linux/blob/v6.17/net/ipv4/tcp.c#L1082
[U12]: https://github.com/torvalds/linux/blob/v6.12/include/uapi/linux/io_uring.h#L435
[U17]: https://github.com/torvalds/linux/blob/v6.17/include/uapi/linux/io_uring.h#L473
[A12]: https://github.com/torvalds/linux/blob/v6.12/io_uring/cancel.c#L37
[A17]: https://github.com/torvalds/linux/blob/v6.17/io_uring/cancel.c#L37
[E12]: https://github.com/torvalds/linux/blob/v6.12/io_uring/io_uring.c#L2888
[E17]: https://github.com/torvalds/linux/blob/v6.17/io_uring/io_uring.c#L2932
[B12]: https://github.com/torvalds/linux/blob/v6.12/include/linux/skbuff.h#L3282
[B17]: https://github.com/torvalds/linux/blob/v6.17/include/linux/skbuff.h#L3355
[K12]: https://github.com/torvalds/linux/blob/v6.12/net/core/skbuff.c#L1965
[K17]: https://github.com/torvalds/linux/blob/v6.17/net/core/skbuff.c#L1930
[V12]: https://github.com/torvalds/linux/blob/v6.12/net/core/dev.c#L5634
[I17]: https://github.com/torvalds/linux/blob/v6.17/net/ipv4/ip_input.c#L227
[J17]: https://github.com/torvalds/linux/blob/v6.17/net/ipv6/ip6_input.c#L479
