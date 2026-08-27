# Drive io_uring directly rather than through `std.Io`

Zig 0.16 ships `std.Io.Evented` with an io_uring backend and fibers. We bypass it and call `std.os.linux.IoUring` directly, because the evented backend is upstream-labelled experimental with an acknowledged unexplained regression, and a proxy needs multishot accept and receive, provided buffer rings, zero-copy send and precise submission batching — things a general-purpose abstraction can only add cost to.

**Consequence.** `src/sys.zig` is a deliberately thin, allocation-free syscall layer touching only `std.os.linux` (a direct mirror of the kernel ABI) and a handful of stable `std.posix` helpers, so the proxy keeps compiling across Zig releases. Nothing on the data path may reach for `std.Io` or `std.net`.

**Outcome.** Batching settled at 63 completions per `io_uring_enter`, and 4 completions + 2 submissions per relayed request — the floor for a proxy that copies.

**Revalidated 2026-08-28.** Confirmed. `src/sys.zig:1-10` states the constraint, and the only `std.Io`/`std.net` mention in the tree is that comment. All ring use is `linux.IoUring` (`src/worker.zig:131`, `src/worker.zig:262`, `src/bufring.zig:43-129`). The batching figures are runtime measurements and not statically checkable, but the `stats.enters` / `stats.cqes` counters that produced them are still in place.
