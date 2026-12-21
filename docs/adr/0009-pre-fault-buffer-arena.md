# Pre-fault the buffer arena at startup

`sys.mapAnon` `@memset`s every mapping at startup. The memset looks like waste; it is not, and removing it costs an order of magnitude of tail latency.

**Found by benchmarking against nginx and HAProxy, not by unit testing.** zl4's p99.9 was 5-10x worse than either competitor while its median was better:

| workload | zl4 p99.9 | nginx | HAProxy |
|---|---|---|---|
| 200 conns, 64 B | 50.6 ms | 5.8 ms | 5.9 ms |
| 50 conns, 4 KiB | 15.5 ms | 1.6 ms | 2.0 ms |

The tail was insensitive to `tick` (250ms vs 25ms) and to `sq_entries` (4096 vs 256), but scaled with arena size — 8192 buffers pushed p99 itself to 49.7 ms. That pointed at first-touch page faults: the arena was mapped lazily *and* hinted `MADV_HUGEPAGE`, so the first pass through the ring took a 2 MiB huge-page fault per buffer on live traffic, and a fault requiring compaction costs tens of milliseconds. The arithmetic confirms it: 2048 buffers out of ~577k requests is 0.35%, exactly p99.9 territory; at 8192 buffers it is 1.6%, which is why p99 moved instead.

**Result.** p99.9 at 200 connections: 50.6 ms → **5.0 ms**, now better than nginx. Throughput improved slightly too.

**Revalidated 2026-08-28.** Confirmed, exactly as recorded. `sys.mapAnon` (`src/sys.zig:142-163`) aligns the length up to 2 MiB, hints `MADV_HUGEPAGE`, then `@memset(mem, 0)`, with the page-fault explanation in the comment. Every worker-owned allocation goes through it — buffer arena and metadata, both pools, both wheels, the UDP bucket table, the listener array — and it is called from the worker thread, so first touch is NUMA-local too; the same call site therefore also serves ADR-0003. *(Range tightened 2026-08-30: 123-146 ran two lines into `unmap`. Not drift — `mapAnon` has not moved.)* *(Line reference corrected 2026-09-04: #67's fd-targeted info logger added three lines above it; `mapAnon` is now 126-147.)* *(Line reference corrected 2026-12-21: it had drifted to 127-148 before #178's non-blocking stderr added lines above it; now 142-163, declaration to closing brace. Re-verified at the new lines.)*

Consequence to keep in view: startup now commits the full arena, so `buffers × buffer_size` per worker is resident from the first second rather than growing into use. At the shipped defaults that is 256 MiB per worker.
