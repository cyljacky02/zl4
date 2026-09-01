# Reject `splice` for the relay path

Do not use `IORING_OP_SPLICE`. It has no fast-poll path in current mainline, so an idle connection parks an io-wq thread, and it costs four extra descriptors plus pinned pipe memory per connection.

**Later confirmation.** Bulk throughput reached parity with nginx without it (1399 vs 1304 MB/s), so the copies were never the limit. Rejecting it was correct for reasons that turned out to be stronger than the original argument.

**Nuanced 2026-08-31 by the first kernel profile** (`docs/research/data/2026-08-31-kernel-profile/`): "the copies were never the limit" is a throughput statement and it holds, but as a CPU statement under bulk it is wrong — `_copy_to_iter` + `_copy_from_iter` + page clearing is ≈37% of zl4's CPU at ~1.9 GB/s, the largest single component of that load. Under the small-message rr load, copies are fractions of a percent. The rejection stands on its other legs (no fast-poll path, four descriptors and pinned pipe memory per connection), and the measured copy cost is an argument for the levers that already exist or are on the table instead: `zerocopy_min` for transmit — a committed prediction for issue #20's harness is that enabling it at bulk sizes removes most of the copy-in — and, if ever reachable on real hardware, zcrx for receive (research handoff C8), which is the reason to keep the "where does a buffer come from" seam clean.

**Revalidated 2026-08-28.** Confirmed. No `IORING_OP_SPLICE` anywhere in the tree. The single `splice_fd_in` occurrence (`src/udp.zig:342`) is the io_uring field overload carrying the sockaddr length for send-with-address, not a splice operation.

**Upstream re-verified 2026-08-31.** The "no fast-poll path" half of the premise — the part that could have been fixed upstream without announcement — has not been: `IORING_OP_SPLICE` (and `IORING_OP_TEE`) carry no `.pollin`/`.pollout` in `io_uring/opdef.c` at v7.0, v7.2 and current master, so they can never arm async poll and a blocking splice still punts to an io-wq thread; no merged or in-flight series changes it. The descriptor and pinned-pipe-memory costs are unconditional either way.
