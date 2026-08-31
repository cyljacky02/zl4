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

**Revalidated 2026-08-28.** Confirmed, and it is the load-bearing invariant of both the TCP and UDP state machines. `Conn.refs` is incremented at every submission and decremented on each final completion (`hasMore(cqe)` distinguishes the two); `maybeFree` refuses to recycle until `refs == 0`, and only then releases held buffers, on the stated grounds that no submission can still name the object. `beginClose` cancels by `user_data` for both receives, both sends and any pending connect, deliberately leaving zero-copy notifications — which must still arrive — untouched. The half-close is the synchronous `linux.shutdown(dst, SHUT_WR)` at `src/tcp.zig:674`, carrying the recycled-descriptor reasoning inline.

Two supporting mechanisms make it work: `UD` packs index, generation, op, direction and an aux slot into one 8-byte `user_data` word (`src/worker.zig:43-61`, with a round-trip test), and `tcp.dispatch` drops any completion whose generation no longer matches, returning any buffer it carried so the pool cannot bleed. *(Range tightened 2026-08-30: 44-60 clipped the doc comment's first line and the closing brace. Not drift — `UD` has not moved.)*

**Corrected 2026-08-31 (#21).** "Cancels by `user_data` for both sends" was only ever true of copying sends: a zero-copy send's `user_data` carries its slot in the aux word, and `beginClose`'s cancel guessed `0xFFFF` — no cancel ever matched one, so a connection reaped while a zero-copy send sat against a slow or dead peer stayed in `.closing` for as long as the peer withheld that send's completion. Measured by the rig: past `drain_timeout`, past peer death in one run, and once past a CI job's two-hour patience. Each direction now records its in-flight send's aux word (`Dir.send_aux`) and teardown echoes it, so the cancel matches. What stays deliberately uncancelled is unchanged: notifications must arrive, so a connection with parked zero-copy chains still waits for the kernel to release the pages — bounded in practice by socket teardown purging the retransmit queue, but on loopback hostage to the receiving peer draining its queue.

**Made observable 2026-08-31.** The drop path in both dispatchers had recovered silently — no counter, no log, no test — which meant the one signal that the refcount invariant had broken made no sound. Two counters now split it, and the split tests the free state *first* because `pool.free` bumps the generation in the same call — tested generation-first, every completion that outlives a free would mismatch and the second counter could never fire: `zl4_stale_free` (the object is back on the freelist — an operation outlived its free) and `zl4_stale_gen` (generation mismatch on a live object — a completion from an earlier life of a slot that has been reused, which the pool's LIFO freelist makes the likely case). Both share one home (`worker.noteStale`), carry a `log debug` line, and must stay zero. The dispatch path itself is still untested: driving it needs a seam that can feed a dispatcher a forged CQE without a live ring, which does not exist yet. The counters' exposition is tested. One case stays invisible by construction: a `u16` generation that wraps back to an alias while the slot is live is accepted as a valid completion — no runtime check can see it. The exposure is 65,536 reuses of one slot within a single operation's lifetime, which the refcount makes implausible rather than impossible.
