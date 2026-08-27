# Reject `splice` for the relay path

Do not use `IORING_OP_SPLICE`. It has no fast-poll path in current mainline, so an idle connection parks an io-wq thread, and it costs four extra descriptors plus pinned pipe memory per connection.

**Later confirmation.** Bulk throughput reached parity with nginx without it (1399 vs 1304 MB/s), so the copies were never the limit. Rejecting it was correct for reasons that turned out to be stronger than the original argument.

**Revalidated 2026-08-28.** Confirmed. No `IORING_OP_SPLICE` anywhere in the tree. The single `splice_fd_in` occurrence (`src/udp.zig:340`) is the io_uring field overload carrying the sockaddr length for send-with-address, not a splice operation.
