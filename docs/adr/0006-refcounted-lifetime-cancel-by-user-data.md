# Reference-counted connection lifetime; cancellation targets `user_data`, never a descriptor

A connection returns to the pool only when every submission that named it has produced its final completion. Cancellation targets `user_data`, because cancelling by descriptor makes correctness depend on the order in which cancels and closes are issued.

**The bug that proved it.** Under concurrency, ~5% of connections received zero bytes, with `EPIPE` on sockets that had just been created. Logging every descriptor's lifecycle produced:

```
conn 165.1 dir 1 FIN  -> fd 13     shutdown(13, SHUT_WR) submitted
conn 165.1 closing                 fd 13 closed
conn 154.1 accepted fd 13          kernel recycles fd 13
conn 154.1 dir 1 send error PIPE dst=13
```

An `IORING_OP_SHUTDOWN` executed after its descriptor had been closed and reissued, applying a half-close to an unrelated connection. `shutdown(2)` never blocks, so it became a direct syscall. Result: 1600 connections, zero failures, zero `EPIPE`.

**Rule adopted.** Never close a descriptor synchronously while an io_uring operation may still name it, and never issue an operation whose only handle on its target is a number that can be recycled first.

**Revalidated 2026-08-28.** Confirmed, and it is the load-bearing invariant of both the TCP and UDP state machines. `Conn.refs` is incremented at every submission and decremented on each final completion (`hasMore(cqe)` distinguishes the two); `maybeFree` refuses to recycle until `refs == 0`, and only then releases held buffers, on the stated grounds that no submission can still name the object. `beginClose` cancels by `user_data` for both receives, both sends and any pending connect, deliberately leaving zero-copy notifications — which must still arrive — untouched. The half-close is the synchronous `linux.shutdown(dst, SHUT_WR)` at `src/tcp.zig:571`, carrying the recycled-descriptor reasoning inline.

Two supporting mechanisms make it work: `UD` packs index, generation, op, direction and an aux slot into one 8-byte `user_data` word (`src/worker.zig:43-61`, with a round-trip test), and `tcp.dispatch` drops any completion whose generation no longer matches, returning any buffer it carried so the pool cannot bleed. *(Range tightened 2026-08-30: 44-60 clipped the doc comment's first line and the closing brace. Not drift — `UD` has not moved.)*
