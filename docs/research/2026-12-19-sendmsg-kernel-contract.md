# PR #164: when a wildcard UDP reply can finish with `-EAGAIN`

**2026-12-19 · zl4 `293dd2f`.** Omitting `SOCK_NONBLOCK` when creating the
wildcard UDP listener restores the kernel's intended send retry on affected
kernels. It does not make the ring submitter wait for a datagram. It also does
not give replies a deadline.

## Source facts

`src/sys.zig:makeListener` sets `SOCK_NONBLOCK`. In `src/udp.zig:reply`,
`NamedReply.prepare` uses `SENDMSG` with `MSG_NOSIGNAL` and pktinfo; unnamed
replies use `SEND`. `udp_packets_down` counts queueing. `onSendDone` counts a
final `-EAGAIN` as an I/O error and releases the buffer without retrying.

On Linux 6.12.115, [`io_uring/io_uring.c:io_queue_sqe` and `io_queue_async`](https://github.com/gregkh/linux/blob/v6.12.115/io_uring/io_uring.c#L1978-L2011)
try nonblocking I/O, then poll on `-EAGAIN`. If poll arming aborts,
[`io_wq_submit_work`](https://github.com/gregkh/linux/blob/v6.12.115/io_uring/io_uring.c#L1848-L1943)
can try a blocking send in a kernel worker. [`io_uring/net.c:io_send`](https://github.com/gregkh/linux/blob/v6.12.115/io_uring/net.c#L568-L696)
calls `sock_sendmsg` directly. `io_sendmsg` calls `__sys_sendmsg_sock`, whose
[shared helper `____sys_sendmsg`](https://github.com/gregkh/linux/blob/v6.12.115/net/socket.c#L2572-L2700)
adds `MSG_DONTWAIT` back on an `O_NONBLOCK` file. A still-full socket can now
produce a **final** `-EAGAIN`. Putting `MSG_DONTWAIT` in the SQE is not a fix:
[`io_sendmsg_prep`](https://github.com/gregkh/linux/blob/v6.12.115/io_uring/net.c#L415-L441)
sets `REQ_F_NOWAIT`, bypassing the normal poll retry.

[Upstream `bdc350ddbcbe`](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=bdc350ddbcbe4788158019d4d8e8e9345cb16235)
moved the flag conversion to the syscall wrappers `___sys_sendmsg` and
`___sys_recvmsg` in `net/socket.c` between [7.4-rc2](https://github.com/torvalds/linux/blob/v7.4-rc2/net/socket.c)
and [7.4-rc3](https://github.com/torvalds/linux/blob/v7.4-rc3/net/socket.c).
Stable tags and release logs give these boundaries:

| Last old tag checked | First with the change | Stable commit |
| --- | --- | --- |
| [6.12.119](https://github.com/gregkh/linux/blob/v6.12.119/net/socket.c#L2614) | [6.12.120](https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.12.120) | [215d046d0adf](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/commit/?id=215d046d0adfd1c823c6ed7534b153d6b95fc343) |
| [6.18.65](https://github.com/gregkh/linux/blob/v6.18.65/net/socket.c#L2616) | [6.18.66](https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.18.66) | [53000e55ae88](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/commit/?id=53000e55ae88f9c5e02c40fc09ee3a4587e7e7f5) |
| [7.3.6](https://github.com/gregkh/linux/blob/v7.3.6/net/socket.c) | [7.3.7](https://cdn.kernel.org/pub/linux/kernel/v7.x/ChangeLog-7.3.7) | [a735475d51d5](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/commit/?id=a735475d51d5617599d68a5c4ea92c9e019743e0) |

The CI pin [6.18.60](https://github.com/gregkh/linux/blob/v6.18.60/net/socket.c)
and even [7.2.15](https://github.com/gregkh/linux/blob/v7.2.15/net/socket.c) still
have the old code. These are source checks, not runtime tests or a `uname`
rule for vendor kernels (ADR-0027).

## What the [wildcard-mode trial](data/2026-12-19-udp-contracts/wildcard-mode.patch) changes

`src/pktinfo.zig:Reach.of` selects `.any4` or `.any6` only for wildcard UDP.
The trial omits `SOCK_NONBLOCK` there, not on TCP, address-bound UDP or
upstream sockets. A future direct `recvmsg(2)` on that file could block.
`src/worker.zig:armUdpRecv` instead submits multishot `RECVMSG` with buffer
selection. [`io_recvmsg_multishot`](https://github.com/gregkh/linux/blob/v6.12.115/io_uring/net.c#L978-L1106)
still checks `O_NONBLOCK` separately, but `io_recvmsg` already adds
`MSG_DONTWAIT` on submission and [poll retries (`io_poll_issue`)](https://github.com/gregkh/linux/blob/v6.12.115/io_uring/io_uring.c#L1815-L1820).
[`sock_alloc_file`](https://github.com/gregkh/linux/blob/v6.12.115/net/socket.c#L462-L480)
sets `FMODE_NOWAIT` independently. Thus the multishot branch of
`io_wq_submit_work` re-arms poll or fails, rather than executing a blocking
receive ([also 6.18.68](https://github.com/gregkh/linux/blob/v6.18.68/io_uring/io_uring.c#L2081-L2094)).

**Waiting and stopping.** [`net/core/sock.c`](https://github.com/gregkh/linux/blob/v6.12.115/net/core/sock.c)
initializes `sk_sndtimeo` to `MAX_SCHEDULE_TIMEOUT` in `sock_init_data_uid`.
zl4 sets no send timeout on this listener. `sock_alloc_send_pskb` can sleep
interruptibly in `sock_wait_for_wmem`, as it can for plain `SEND` or on a
fixed kernel. `Worker.armTick` is an independent timeout. `udp.onTimeout` closes the
session, but `teardown` cancels the upstream receive, not client sends.
`maybeFree` still needs their final completions. `Worker.beginDrain` targets
the listener receive and calls `shutdown(SHUT_RDWR)`. Even when unconnected
UDP returns `ENOTCONN`, [`net/ipv4/af_inet.c:inet_shutdown`](https://github.com/gregkh/linux/blob/v6.12.115/net/ipv4/af_inet.c)
sets shutdown bits and wakes waiters. A waiting send can fail with `EPIPE`.
This is neither a delivery guarantee nor a hard exit bound.

**Counterexample to adding per-send timeouts unchanged.** On both
[6.12.115](https://github.com/gregkh/linux/blob/v6.12.115/io_uring/timeout.c) and
[6.18.68](https://github.com/gregkh/linux/blob/v6.18.68/io_uring/timeout.c),
`io_req_task_link_timeout` tries to cancel by the preceding SQE's `user_data`.
In `src/udp.zig:onUpstreamRecv` and `reply`, concurrent empty replies on the
same session get identical tags (`UD.aux = NILB`). Such a cancel cannot
distinguish them. [`io_uring/cancel.c:io_try_cancel`](https://github.com/gregkh/linux/blob/v6.12.115/io_uring/cancel.c)
can also race running work. A cancel completion cannot replace the send CQE.

## Prior review observations and limits

The prior review's independent C source and this review's reruns are in the [replay archive](data/2026-12-19-udp-contracts/README.md). The `floor-strict` and `floor-drain-bare` filenames below refer to the prior review, not files in this branch.

In `floor-uring.log` the independent liburing sender on 6.12.115 saw 67 of
324 sends finish with `-EAGAIN` for nonblocking `SENDMSG`, with or without
pktinfo. `SEND` and the trial's socket mode with pktinfo delivered all 324.
All four cases delivered 324 on 6.18.68 (`next-uring.log`). `floor-strict.log`
records 257 exact replies for the PR and 324 for the trial. With early SIGTERM,
both delivered only 3 of 324 and exited successfully (`floor-drain-bare.log`).

[`io_uring/poll.c:io_req_alloc_apoll`](https://github.com/gregkh/linux/blob/v6.12.115/io_uring/poll.c#L707-L784)
counts down from 128 **per request**. Exhausting it is a plausible route to
io-wq, not a traced event or a packet threshold. Sustained stalls could tie
up workers, buffers and closing sessions. These runs do not measure that risk.
