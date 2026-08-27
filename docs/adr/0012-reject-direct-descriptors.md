# Reject io_uring direct descriptors (fixed files)

Registering sockets as io_uring direct descriptors would save one `fget`/`fput` pair per operation. We do not use them, because `getpeername` is unavailable on a direct descriptor, and that breaks PROXY protocol and source-hash balancing. The feature loss is not worth the saving.

**Revalidated 2026-08-28.** Confirmed on both halves. No `IOSQE_FIXED_FILE` or file-registration call exists anywhere in the tree; every submission names an ordinary descriptor. And the dependency is real, not hypothetical: `Listener.needs_peer` is set when `proxy_protocol != .none` or `balance == .hash` (`src/worker.zig`), and `tcp.onAccept` then calls `sys.peerAddr(fd)` on the accepted socket — exactly the call that direct descriptors would remove. The client address it produces feeds `proxyproto.encode` and `c.peer.hashIp()`.

The saving being declined is also small in context: per ADR-0011, userspace work is ~13% of CPU, so an `fget`/`fput` pair per operation is well inside the noise this design has no reason to chase.
