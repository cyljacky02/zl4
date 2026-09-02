# IORING_RECVSEND_BUNDLE semantics, from primary sources (2026-09-02)

Everything below was checked against the kernel source, kernel commit
messages, liburing man pages, or liburing's `examples/proxy.c`. Each claim is
tagged: **[src]** = verified by reading the kernel source at the named
tag/branch; **[commit]** = stated in a kernel commit message (Jens Axboe
unless noted); **[man]** = stated in a liburing man page only; **[inferred]**
= my deduction from the above, not stated anywhere. Anything I could not
verify is listed at the end.

Source snapshots read (all fetched 2026-09-02):

- `io_uring/net.c`, `io_uring/kbuf.c`, `io_uring/kbuf.h`,
  `include/uapi/linux/io_uring.h` at torvalds/linux tags `v6.10`, `v6.12`,
  `v6.14`, `v6.15`, `v6.16`, `v6.17`, and `master`
  (`https://raw.githubusercontent.com/torvalds/linux/<tag>/io_uring/net.c` etc.)
- stable branches `linux-6.12.y` (at 6.12.107) and `linux-6.17.y` (at
  6.17.13, final) via
  `https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/plain/io_uring/net.c?h=linux-6.12.y`
- liburing `master`: `man/io_uring_prep_recv.3`, `man/io_uring_prep_send.3`,
  `man/io_uring_buf_ring_add.3`, `examples/proxy.c`,
  `src/include/liburing.h`
  (`https://raw.githubusercontent.com/axboe/liburing/master/...`).
  `io_uring_prep_recv_multishot.3` and `io_uring_prep_send_bundle.3` are
  `.so` redirects into the recv/send pages respectively — there is no
  standalone bundle man page. **[src]**

Headline surprises, before the details:

1. **A send bundle is not "one CQE per SQE".** Since its introduction in
   6.10, `io_send_finish()` posts an intermediate CQE with
   `IORING_CQE_F_MORE` and loops (`goto retry_bundle`) whenever a full send
   drained the picked batch but the buffer ring still has buffers. The
   `io_uring_prep_send.3` man page's "A single CQE is posted for the send"
   is wrong as an invariant; `examples/proxy.c` itself handles `F_MORE` on
   send CQEs. **[src: v6.10 net.c `io_send_finish` lines 483–515; master
   lines 491–527; proxy.c line 1686]**
2. **`k = ceil(res / bsize)` is right for the bytes but wrong as the
   kernel's algorithm.** The kernel counts consumed buffers by walking the
   actual iovec lengths it mapped (`io_bundle_nbufs()`), which equal the
   per-buffer `len` fields published in the ring — *except* the mapped tail
   can be truncated by `sqe->len` / `msg_inq` / `MAX_RW_COUNT` caps, and on
   ≤6.16-mainline and all of 6.17.y the kernel **writes that truncated
   length back into the shared ring entry**. Userspace iterating "first bid,
   then ring order, `min(buf->len, remaining)` per buffer" is correct on
   every version; pure `ceil(res/bsize)` arithmetic is only safe if no
   entry was ever truncated in place. **[src: v6.10 kbuf.c
   `io_ring_buffers_peek` line 252–253 `buf->len = arg->max_len`; 6.17.y
   kbuf.c same; removed by commit `70f4886bcbb9` and `98b6fa62c84f`]**
3. **Stable 6.12.y is not "6.12 semantics".** Jens backports io_uring nearly
   wholesale to 6.12 LTS. 6.12.107's `net.c`/`kbuf.c` contain the 6.15
   recv-bundle rework (internal retry/append), the 6.15 incremental+bundle
   enablement, the 6.16 fix chain, and the 2026 fixes — its bundle code is
   essentially master's, not v6.12's. The 7c71a0af81ba chain landed in
   6.12.y in early July 2025 (stable committer date 2025-07-06) — released
   as **6.12.36** (kernel.org ChangeLog-6.12.36 carries "io_uring/net: only
   retry recv bundle for a full transfer" and "improve recv bundles";
   checked 2026-09-03). A frozen 6.12.x below .36 behaves like vanilla
   6.12; the fleet's 6.12.88 measured a 25–27-buffer mean span on virtio
   (`docs/research/data/2026-09-03-linode/`). **[src: diff of
   `v6.12` vs `linux-6.12.y` net.c/kbuf.c; stable commits `399214d70304`,
   `0c07f2bf49f2` on linux-6.12.y]**
4. **6.17.y is EOL and missed every 2026 bundle fix** (poll-gate for send
   bundles, BUF_MORE-at-EOF, BUF_MORE propagation/inheritance, the
   `io_bundle_nbufs` slab-OOB read, the end-buffer truncation removal).
   Current 6.12.107 has all of them. The LTS fleet kernel is currently the
   *better*-patched of the two. **[src: marker greps on `linux-6.17.y` @
   6.17.13 vs `linux-6.12.y` @ 6.12.107; kernel.org releases.json no longer
   lists 6.17]**

## 1. Recv bundle: buffer order, CQE contents, counting consumed buffers

**Order: strictly FIFO in ring-publish order, starting at the group's
current head.** `io_ring_buffers_peek()` (kbuf.c) starts at `bl->head`,
reads entries with `io_ring_head_to_buf(br, head, mask)` and walks
`++head` toward `tail`, building an iovec array in exactly that order.
There is no per-buffer selection and no skipping. **[src: master kbuf.c
`io_ring_buffers_peek` lines 254–343; v6.10 kbuf.c lines 204–273]**

**CQE contents: first consumed buffer's bid in the flags, cumulative bytes
in res.** The peek stores the *head* entry's bid:
`req->buf_index = READ_ONCE(buf->bid)` (master kbuf.c line 304), and
completion builds
`IORING_CQE_F_BUFFER | (req->buf_index << IORING_CQE_BUFFER_SHIFT)`
(`__io_put_kbufs`, master kbuf.c line 426). `cqe->res` is the total bytes
transferred by the operation, including bytes accumulated across internal
retries (`ret += sr->done_io`, master net.c io_recv line 1253–1254). The
CQE does not carry a buffer count or a ring position. **[src]** The man
page states the same contract and explicitly advises keeping a cached head
index per ring. **[man: io_uring_prep_recv.3 IORING_RECVSEND_BUNDLE
section]**

**How many buffers one completion consumed.** Kernel side:
`io_recv_finish()` calls
`io_put_kbufs(req, this_ret, bl, io_bundle_nbufs(kmsg, this_ret))` where
`this_ret` is this iteration's byte count. `io_bundle_nbufs()` (master
net.c lines 451–480) returns 0 for `ret <= 0`, 1 for a single-ubuf
mapping, otherwise: if the iter was fully consumed, the number of iovecs
consumed (pointer math); if partially consumed, it walks the iovec array
accumulating `min(iov_len, remaining)` until the byte count is covered.
`io_kbuf_commit()` then advances `bl->head += nr` (non-incremental rings).
So the commit count is "as many ring entries, in order, as needed to cover
the transferred bytes, where each entry contributes up to its mapped
length". **[src: master net.c io_bundle_nbufs, io_recv_finish; kbuf.c
io_kbuf_commit lines 63–77]**

Consequences for userspace, uniform buffer size B:

- All consumed buffers except possibly the last are filled to their mapped
  length (recvmsg fills iovecs in order), so `k = ceil(res / B)` holds
  **provided every mapped length was actually B**. **[inferred from the
  above + recvmsg semantics]**
- The caveat is real: the last *peeked* entry's length can be truncated to
  `arg->max_len` (from `sqe->len`, from `msg_inq`, from a multishot cap, or
  from `MAX_RW_COUNT`), and kernels ≤6.16-mainline and 6.17.y write the
  truncated length back into the shared ring entry (`buf->len = len`),
  which both changes what a later `ceil(res/B)` should use and permanently
  shrinks that entry if the transfer then fails. Commit `26ec15e4b0c1`
  (6.16) made the peek stop before a to-be-truncated non-first entry
  instead; `178b8ff66ff8` (6.16, Cc stable) flags the remaining first-entry
  truncation (`partial_map`) so the net layer won't retry across a gap;
  `70f4886bcbb9` (2026-06, Cc stable, "io_uring/kbuf: don't truncate end
  buffer for bundles") removed the ring write-back entirely, noting
  "applications iterating bundle receives must always use the minimum size
  of the buffer length and the remaining number of bytes in the bundle".
  **[src + commit]**
- Peek is also capped at `PEEK_MAX_IMPORT` (256) iovecs and `UIO_MAXIOV`
  per invocation. **[src: master kbuf.c lines 252, 266, 281]**

`io_provided_buffers_select()` (legacy, non-ring provided buffers) only
ever hands out one buffer — bundles effectively require a *ring* provided
buffer group; with a legacy group a "bundle" degrades to single-buffer
selections. It does not error. **[src: master kbuf.c
io_provided_buffers_select lines 157–170, io_buffers_peek line 402–404
"don't support multiple buffer selections for legacy"]**

## 2. Bundle + IORING_RECV_MULTISHOT

**Allowed and intended.** `RECVMSG_FLAGS` permits both bits; the only
opcode restriction is that bundle is rejected on `IORING_OP_RECVMSG`
(`-EINVAL`), so bundle is `IORING_OP_RECV` only. Multishot independently
requires `IOSQE_BUFFER_SELECT` and rejects `MSG_WAITALL`. **[src: master
net.c io_recvmsg_prep lines 778–834; v6.10 same lines 753–799]** The
introducing commit: "This can be used with multishot receive as well, or
without it." **[commit 2f9c9515bdfd]**

**First-completion special case.** The bundle peek only maps more than one
buffer when it has a length bound: `arg.max_len` is set from `msg_inq`
(how much the socket says is queued), and `msg_inq` is unknown (0/-1)
until a recv has run. Without `max_len`, `KBUF_MODE_EXPAND` does not
allocate a bigger iovec array and `nr_iovs` stays 1 — so **the first recv
after arming maps exactly one buffer**; follow-ups use the previous
iteration's `msg_inq` and can map many. **[src: v6.10 net.c
io_recv_buf_select lines 1055–1087 + v6.10 kbuf.c peek lines 233–247]**
The man page states this from the user side: "the initial receive may
contain less buffers than what is available, with the followup receive(s)
containing more buffers". **[man: io_uring_prep_recv.3]** Version drift:

- 6.10–6.14 (mainline): first shot = 1 buffer, always; `sqe->len` does NOT
  lift this (max_len is only set when `msg_inq > 0`). **[src: v6.10/v6.12
  net.c]**
- 6.15 (`7c71a0af81ba`): non-multishot bundles now *retry internally* and
  append into one CQE instead of completing after the single first buffer
  (see below), so the single-buffer first peek stops being visible as a
  1-buffer completion. **[commit + src v6.15 io_recv_finish]**
- 6.17+ and current 6.12.y: `sqe->len`, if non-zero, is used directly as
  the first-shot `max_len`, so a sized bundle recv can map multiple
  buffers on the very first issue. **[src: v6.17 net.c lines 1129–1132;
  linux-6.12.y net.c lines 1128–1131]**

**Internal retry/append (6.15+, backported to 6.12.y 2025-07).**
`io_recv_finish()` in the bundle branch: after putting this iteration's
buffers, if the buffer list isn't empty, the last transfer filled the
whole mapped iovec, and `msg_inq` says more is queued (`> 0` in 6.15,
`> 1` since `2c7f02321996`), it saves the CQE flags, accumulates
`done_io`, sets a retry flag, and loops *without posting a CQE* — the
eventual single CQE carries the summed `res` and the *first* iteration's
bid. `3a08988123c8` (Cc stable) restricted the retry to full transfers
(a short recv means a partially filled buffer; appending after it would
create a gap in the data), and `51a4598ad5d9` (Cc stable) made the buffer
put use the per-iteration count (over-consumption with incremental rings
otherwise). **[src: v6.15/v6.16 net.c io_recv_finish; commits]** The
motivating example from the commit: 32k available in 1k buffers used to
produce 32 CQEs without multishot (1 CQE per re-armed recv) or 1k+31k CQEs
with multishot; after it, one 32k CQE either way. **[commit 7c71a0af81ba]**

**Does the multishot stay armed across bundle completions?** Yes. Each
bundle completion in a multishot recv is posted via
`io_req_post_cqe(req, val, cflags | IORING_CQE_F_MORE)` and the request
re-arms (`io_mshot_prep_retry`), exactly like non-bundle multishot. It
stops (final CQE without `F_MORE`) when: the transfer returns ≤ 0
(`mshot_finished`); the buffer ring was emptied by this completion
(`REQ_F_BL_EMPTY` → `goto finish` — note this *terminates the multishot*,
it does not park it waiting for buffers; re-arming finds an empty ring and
fails with `-ENOBUFS`); the CQ is full (`io_req_post_cqe` failure); or the
mshot retry caps kick in (`MULTISHOT_MAX_RETRY` = 32 loops per trigger
forces a requeue, not a stop; the 6.17 `sqe->{optlen,mshot_len}` caps —
`6a8afb9fff64` — can force `IORING_RECV_MSHOT_DONE`). **[src: master
net.c io_recv_finish lines 877–933; v6.10 lines 815–869]**

## 3. EOF, errors, and short recv under bundle

- **`res == 0` (EOF) and negative `res` (error): no buffer is consumed and
  `IORING_CQE_F_BUFFER` is NOT set** — on the normal (ring-locked,
  pollable-socket) path. Mechanism: in `io_recv`, when `ret <= 0` and no
  bytes were previously accumulated, `io_kbuf_recycle()` clears
  `REQ_F_BUFFER_RING`/`REQ_F_BUFFERS_COMMIT` (the peek had not committed
  the head yet), and `io_put_kbufs()` then returns 0 flags because neither
  buffer flag is set. `io_bundle_nbufs(ret <= 0)` is 0 in any case.
  **[src: master net.c io_recv lines 1252–1258, kbuf.h io_put_kbufs lines
  134–140 + io_kbuf_recycle lines 114–124; net.c io_bundle_nbufs line
  457]** `proxy.c` relies on exactly this: "Not having a buffer attached
  should only happen if we get a zero sized receive". **[src: proxy.c
  lines 1286–1304]**
- **Exception, verified in source:** if the request was issued from io-wq
  (`IO_URING_F_UNLOCKED`) the buffer is committed at selection time
  (`io_should_commit`), and after a bundle peek `io_buffers_select` sets
  `REQ_F_BL_NO_RECYCLE` — in those paths buffers are consumed even when
  the subsequent transfer returns 0/negative, and the CQE carries
  `IORING_CQE_F_BUFFER`. Same once a bundle has partially transferred and
  retried (`io_net_kbuf_recyle` commits the consumed portion and sets
  `REQ_F_BL_NO_RECYCLE`); the final CQE then reports the accumulated
  `done_io` as a positive `res` rather than the error. The error, if any,
  is swallowed in that case (`ret = sr->done_io`). **[src: master kbuf.c
  io_should_commit lines 172–191, io_buffers_select line 366; net.c
  io_net_kbuf_recyle lines 482–489, io_recv lines 1253–1256]**
- **Short recv (data < one buffer): exactly one buffer is consumed**, in
  full (non-incremental ring), `res` = the byte count,
  `IORING_CQE_F_BUFFER` set with that buffer's bid. The other peeked
  buffers are not consumed — the commit advances head only by
  `io_bundle_nbufs()`'s count, and the unused ring entries remain
  available. **[src: master net.c io_bundle_nbufs short-transfer loop
  lines 470–479; kbuf.c io_kbuf_commit `bl->head += nr`]**
- **Incremental rings (`IOU_PBUF_RING_INC`, 6.12+):** a short/partial use
  consumes only bytes, not the buffer; the CQE then carries
  `IORING_CQE_F_BUF_MORE` and the same bid will appear again. Fix history
  matters here: at EOF (`len == 0`) the kernel wrongly consumed the buffer
  until `3ecd3e03144b` (2026-03, Cc stable); `BUF_MORE` was never set on
  the early-commit (io-wq / non-pollable) path until `418eab7a6f3c`
  (2026-03, Cc stable); and bundle-recv retries dropped/staled `BUF_MORE`
  until `ed46f39c47eb` (2026-06, Cc stable — the CQE_F_MASK now includes
  `IORING_CQE_F_BUF_MORE`). All three are in 6.12.107; none are in
  6.17.13. **[src + commit]**

## 4. Send bundle

- **Opcode and buffer requirements.** `IORING_RECVSEND_BUNDLE` on the send
  side is `IORING_OP_SEND` only; `IORING_OP_SENDMSG` returns `-EINVAL`.
  6.10–6.12 explicitly require `IOSQE_BUFFER_SELECT` for bundle
  (`-EINVAL` otherwise). In current master the explicit check is gone from
  prep, but a bundle send without buffer-select just behaves as a plain
  send of `sqe->addr` (the bundle machinery only engages via
  `io_do_buffer_select`) — do not rely on that. A ring-provided group is
  required in practice for multi-buffer pick (legacy groups hand out one
  buffer, as in §1). **[src: v6.10 net.c io_sendmsg_prep lines 418–426;
  v6.12 lines 428–436; master lines 415–423]**
- **`sqe->len`:** in 6.10 any non-zero `len` with `IOSQE_BUFFER_SELECT`
  is `-EINVAL` (commit `79996b45f7b2`, in v6.10). That was reverted in
  6.11 (`641a6816795b`): since then `len` is optional and acts as a cap on
  the total bytes mapped from the group
  (`arg.max_len = min_not_zero(sr->len, INT_MAX)`), with `len == 0`
  meaning "everything available". The revert's message recommends 0 for
  non-incremental rings if more than one send is kept in flight. **[src:
  v6.10 net.c line 427–428; v6.12 line 600; commit 641a6816795b]** The man
  page still says len must be 0 — outdated for ≥6.11. **[man:
  io_uring_prep_send.3]**
- **Strict FIFO from the group head, no per-send selection.** Same
  `io_ring_buffers_peek` walk as recv: contiguous entries from `bl->head`
  in publish order. **[src: master net.c io_send_select_buffer →
  io_buffers_select → kbuf.c io_ring_buffers_peek]** Buffers are
  **committed at selection time** for sends (`io_buffers_select` sets
  `REQ_F_BUFFERS_COMMIT | REQ_F_BL_NO_RECYCLE` and commits) — a failed
  send does *not* return them ("we already committed them, they cannot be
  put back in the queue"). **[src: master kbuf.c io_buffers_select lines
  356–369 and comment]**
- **MSG_WAITALL is forced on.** Prep does `sr->msg_flags |= MSG_WAITALL`
  for every bundle send, all versions. Practical meaning: `min_ret` is the
  full mapped length, and a partial send on a stream/seqpacket socket
  (`io_net_retry`: requires MSG_WAITALL and SOCK_STREAM/SEQPACKET)
  **retries internally** — `done_io` accumulates, the advanced iterator is
  reused (possibly via poll-arm on `-EAGAIN`), and no CQE is posted for
  the partial. On sockets where `io_net_retry` is false (e.g. datagram),
  a short send completes the bundle with the short total. **[src: master
  net.c io_sendmsg_prep line 421, io_send lines 670–697, io_net_retry
  lines 154–159]**
- **CQE(s): first bid + total bytes — but possibly several CQEs.**
  Completion flags come from `io_put_kbufs` exactly as for recv (first
  consumed bid, `io_bundle_nbufs` count committed). `res` = cumulative
  bytes for that CQE's batch. If the batch fully sent, the ring still has
  buffers (`!REQ_F_BL_EMPTY`), and (since `806ae939c41e`, 2026, Cc
  stable) the op never had to go through poll, `io_send_finish` posts the
  CQE with `IORING_CQE_F_MORE` and loops back to pick a *new* batch — the
  man page's "keeps sending from that buffer group until it runs out of
  buffers" — so one bundle-send SQE can produce a sequence of `F_MORE`
  CQEs terminated by one without it. A short send (`sel->val <= 0` is the
  only other terminator besides BL_EMPTY/poll) ends the sequence.
  **[src: master net.c io_send_finish lines 491–527; v6.10 lines
  483–515; man: io_uring_prep_send.3; proxy.c line 1686 handles F_MORE on
  send]** Note `io_req_post_cqe` from a non-multishot request was a
  kernel bug until `6889ae1b4df1` (2025-03, Cc stable) tagged bundle sends
  `REQ_F_MULTISHOT`.
- **Feature detection:** the man page names `IORING_FEAT_SEND_BUF_SELECT`;
  no such constant exists in either the kernel uapi or liburing's copy.
  The real flag is `IORING_FEAT_RECVSEND_BUNDLE` (bit 14, 6.10). **[src:
  v6.10 uapi line 542; liburing src/include/liburing/io_uring.h line 630;
  man page error]**
- liburing's `io_uring_prep_send_bundle()` is just
  `io_uring_prep_send(sqe, sockfd, NULL, len, flags)` +
  `sqe->ioprio |= IORING_RECVSEND_BUNDLE`; the caller must still set
  `IOSQE_BUFFER_SELECT` and `buf_group`. **[src: liburing.h lines
  1111–1117]**

## 5. Bundle + zero-copy send: not supported

`io_send_zc_prep` (shared by `IORING_OP_SEND_ZC` and
`IORING_OP_SENDMSG_ZC`) validates `sqe->ioprio` against
`IO_ZC_FLAGS_VALID` = POLL_FIRST | FIXED_BUF | ZC_REPORT_USAGE
(+ SEND_VECTORIZED on master). `IORING_RECVSEND_BUNDLE` is not in the
mask → `-EINVAL`. True in v6.10, v6.12, and master. **[src: v6.10 net.c
lines 1196–1225; v6.12 lines 1218–1247; master lines 1343–1379]**

## 6. Versions: introduction, incremental consumption, fix history

**Introduced in 6.10, both directions.** `a05d1f625c7a` ("support bundles
for send", authored 2024-03-05) and `2f9c9515bdfd` ("support bundles for
recv"), merged via `9961a7859446` (tag `for-6.10/io_uring-20240511`),
released in v6.10 (2024-07). `IORING_FEAT_RECVSEND_BUNDLE` added by the
recv commit. Two recv-bundle correctness fixes made v6.10 final itself
(`6e92c646f5a4` — without it a bundle essentially never picked >1 buffer;
`93d8032f4143`). **[commit + src: v6.10 uapi]**

**Incremental consumption is 6.12.** `ae98dbf43d75` ("io_uring/kbuf: add
support for incremental buffer consumption", 2024-08-09, merged via
`3a4d319a8fb5` tag `for-6.12/io_uring-20240913`): `IOU_PBUF_RING_INC`
registration flag, `IORING_CQE_F_BUF_MORE` (bit 4). The commit message is
the best spec of the userspace contract (same bid repeats with BUF_MORE;
next recv continues at the previous offset; a completion without BUF_MORE
retires the bid). **Caveat:** in vanilla 6.12, an INC ring's bundle peek
is limited to 1 segment per operation ("Limit incremental buffers to 1
segment", v6.12 kbuf.c lines 218–233); bundles over INC rings only became
real in 6.15 (`cf9536e550dd`). Current 6.12.y carries that too. **[commit
+ src]**

**Fix / behavior-change timeline (mainline release → what changed):**

| release | commit | what |
|---|---|---|
| 6.10 (in-release) | `6e92c646f5a4` | don't clear `msg_inq` before buffer select — bundles pick >1 buffer at all |
| 6.11 | `8fe8ac24adcd` (Cc stable) | non-bundle provided-buffer send must not pick multiple buffers |
| 6.11 | `70ed519ed59d`, `11893e144ed7` (Cc stable) | expanded bundle send/recv iovec marked for cleanup (leak) |
| 6.11 | `641a6816795b` | revert of "len must be 0" for provided-buffer sends; `sqe->len` becomes a cap |
| 6.12 | `ae98dbf43d75` | incremental consumption (`IOU_PBUF_RING_INC`, `IORING_CQE_F_BUF_MORE`); bundles limited to 1 segment on INC rings |
| 6.15 | `7c71a0af81ba` | recv-bundle internal retry/append; single big CQE; non-mshot bundles become efficient (Fixes: 2f9c9515bdfd, no Cc stable, but backported to 6.12.y 2025-07) |
| 6.15 | `cf9536e550dd` | bundles enabled for incrementally consumed rings |
| 6.15 | `6889ae1b4df1` (Pavel Begunkov, Cc stable) | send bundle's multi-CQE posting made legal (`REQ_F_MULTISHOT`); WARN + potential misbehavior before |
| 6.15 | `3a08988123c8` (Cc stable) | only retry a recv bundle after a *full* transfer (short recv + retry created gaps in received data); put only current-transfer buffers |
| 6.16 | `2c7f02321996` (Cc stable) | treat `msg_inq == 1` as "don't retry" (FIN shows up as inq 1) |
| 6.16 | `51a4598ad5d9` (Cc stable) | buffer put uses current transfer count — INC rings over-consumed on retried bundles |
| 6.16 | `26ec15e4b0c1` / `178b8ff66ff8` (Cc stable) | stop peek before truncating a non-first end buffer; flag `partial_map`, gate retry on it |
| 6.17 | `6a8afb9fff64` | multishot per-invocation byte cap (`sqe->mshot_len`/`optlen`), interacts with bundle retry caps |
| 6.17 | `98b6fa62c84f`, `c64eff368ac6` | kbuf hardening: READ_ONCE on user-mapped ring lengths, signedness in INC commit |
| 7.0 (2026) | `806ae939c41e` (Cc stable) | don't start new send-bundle batches after the op needed poll to make progress |
| 7.0 (2026) | `3ecd3e03144b`, `418eab7a6f3c` (Cc stable) | INC rings: BUF_MORE at EOF, BUF_MORE through early-commit path |
| 7.0/7.1 (2026) | `b948f9d5d305` (Junxi Qian, Cc stable) | reject `sqe->len > INT_MAX` — slab OOB read in `io_bundle_nbufs()` (present since 6.10) |
| 7.1 (2026) | `ed46f39c47eb` (Clément Léger, Cc stable) | inherit `IORING_CQE_F_BUF_MORE` across bundle recv retries — userspace could advance its ring head past an entry the kernel still uses |
| 7.1 (2026) | `70f4886bcbb9` (Cc stable) | don't write truncated lengths back into the shared ring for bundles |
| 7.2 (2026) | `cd053d788c3f`, `f1596ba3e6b3` | dangling/leaked iovec on bundle grow paths |

Release placement was determined by marker-grepping the tagged sources,
not by `git describe`; the 2026 rows rely on the merge-tag names visible
in commit search (`for-7.0/io_uring-20260206`, `io_uring-7.1-*`) and are
marked accordingly under "not verified" below. **[src + commit]**

**Is 6.12 (Debian 13 fleet) safe? Is 6.17 (CI) safe?**

- **6.12.y, current (6.12.107): yes, with the strongest caveat being how
  much it moved.** Verified present by source inspection of the branch:
  the full recv-bundle retry chain (`7c71a0af81ba` + `3a08988123c8` +
  `2c7f02321996` + `51a4598ad5d9`), `6889ae1b4df1`, `178b8ff66ff8`,
  INC+bundle support, `806ae939c41e` (backport committed 2026-03-04),
  `b948f9d5d305` (2026-04-11), `3ecd3e03144b`/`418eab7a6f3c`,
  `ed46f39c47eb` (2026-06-19), `70f4886bcbb9`, and even the 6.18
  `io_br_sel` refactor. A 6.12.y **below 6.12.36** (the 7c71 chain's
  stable release, 2025-07; backport commit date 2025-07-06) instead has
  vanilla-6.12 bundle behavior: first-recv-single-buffer per completion,
  no internal retry, INC rings capped at 1 segment, plus the bugs fixed
  later. Behavior therefore differs meaningfully across 6.12.x sublevels —
  pin and check `uname -r` per machine (the 2026-09-03 rental's 6.12.88
  passed both the sublevel check and the behavioural one: span > 1).
- **6.17 (CI runner): usable but frozen buggy.** v6.17 mainline contains
  everything through the 6.17 rows above. But 6.17.y ended at 6.17.13 and
  kernel.org no longer lists it; verified absent from 6.17.13 by marker
  grep: `806ae939c41e` (send bundle keeps starting new batches after
  poll), `b948f9d5d305` (user-triggerable slab OOB read via
  `sqe->len > INT_MAX` on a bundle — avoid huge len values),
  `3ecd3e03144b`/`418eab7a6f3c`/`ed46f39c47eb` (INC-ring BUF_MORE bugs —
  if using `IOU_PBUF_RING_INC` + bundles on 6.17, userspace can be told a
  buffer is retired while the kernel still writes to it), and
  `70f4886bcbb9` (ring entries still shrunk in place on truncated peeks).
  Non-INC bundles with `sqe->len = 0` avoid the worst of these.

## 7. How examples/proxy.c tracks which bids a bundle consumed

Mechanism (recv side, `__handle_recv` → `recv_bids`, proxy.c lines
1189–1222 and 1280–1372): **[src]**

1. First bid from the CQE: `bid = cqe->flags >> IORING_CQE_BUFFER_SHIFT`
   (line 1309).
2. It then loops while `in_bytes` (= `cqe->res`) remains, and for each
   step **reads the length back out of its own ring entry**:
   `buf = &in_cbr->br->bufs[*bid]; this_bytes = min(buf->len, in_bytes)`
   — note it indexes the ring array *by bid*, not by ring position, then
   advances `*bid = (*bid + 1) & (nr_bufs - 1)`.
3. So it is both: (a) it **assumes strictly sequential bids** — valid only
   because the program added bid *i* at ring offset *i* at setup
   (`io_uring_buf_ring_add(cbr->br, ptr, buf_size, i, br_mask, i)`, line
   391) and always replenishes in bid order, keeping ring order == bid
   order forever; and (b) it **reads the ring entries** for per-buffer
   lengths rather than assuming uniform size (which also absorbs kernels
   that truncated an entry in place, and the recvmsg-multishot variant
   where entries carry adjusted lengths).
4. There is no shadow structure for the mapping itself; the only extra
   state is `cd->rcv_next_bid` / `cd->snd_next_bid`, used to *assert* that
   the next completion's first bid equals where the previous one ended
   ("recv bid %d, wanted %d", lines 1315–1318, 1659–1664) — i.e. it treats
   FIFO-contiguity as an invariant and aborts the connection if violated.
5. Send side is symmetric: `handle_send_ring` walks `out_cbr->br->bufs[bid]`
   from the CQE's first bid for `cqe->res` bytes, returning each buffer to
   the *inbound* ring, and updates `snd_next_bid` (lines 1549–1588).
6. Incremental mode (`recv_inc` / `handle_send_inc`): one bid per CQE; a
   CQE with `IORING_CQE_F_BUF_MORE` consumes nothing (`return 0`); only a
   CQE without BUF_MORE retires the bid and advances the expected pointer
   by one (lines 1158–1181, 1518–1543).

The `io_uring_buf_ring_add.3` man page confirms the kernel itself assumes
nothing about bid↔address mappings ("the application is free to add a
different buffer into the same buffer ID location") — sequential-bid
tracking is proxy.c's own convention, not an API property. **[man]**

## Could not verify

- **Exact stable point releases** carrying each backport. I verified
  presence/absence in the branch tips (6.12.107, 6.17.13) by reading the
  source, and stable-branch committer dates for five backports
  (7c71/3a089 chain 2025-07-06; 806ae 2026-03-04; b948f 2026-04-11; ed46f
  2026-06-19), but did not map those to `v6.12.N` tags. Similarly for
  6.10.y/6.11.y backports of the 6.11 fixes.
- **Which 6.12.x Debian 13 actually ships** at any given moment — that is
  fleet state, not kernel source.
- **Release placement of the 2026 commits** (7.0 vs 7.1 vs 7.2) is
  read off merge-tag names in commit-search results
  (`for-7.0/io_uring-20260206`, `io_uring-7.1-20260605`,
  `io_uring-7.2-20260710`), not off tag containment; the split in the
  table could be off by one release either way. Their presence/absence in
  6.12.107 / 6.17.13 is what matters and *is* source-verified.
- `26ec15e4b0c1`'s own commit message was not fetched; it is cited via the
  `Fixes:` line of `178b8ff66ff8` and its code marker (the truncation
  `break`) which appears in v6.16 and not v6.15.
- The precise behavior of a master-kernel bundle send *without*
  `IOSQE_BUFFER_SELECT` (prep no longer rejects it) — I read the code path
  as degrading to a plain send, but did not test it, and older kernels
  reject it outright; treat buffer-select as required.
- Whether `io_uring_prep_recv_multishot.3`'s odd sentence ("The
  IOSQE_BUFFER_SELECT flag to be set and no MSG_WAITALL flag to be set")
  reflects enforcement — it does match the kernel checks (mshot requires
  buffer select, rejects MSG_WAITALL), so listed here only because the man
  page sentence is garbled, not wrong.
