# Multishot receive over a provided buffer ring

Buffers are never attached to a connection up front. One multishot submission serves unbounded arrivals, and the kernel selects a buffer from the ring only when data actually exists — so no memory is committed to an idle socket.

**Data.** 8000 idle connections cost **+4 kB** total. nginx costs ~5.4 kB per connection, HAProxy ~3.2 kB.

**Honest reading, which is the part worth keeping.** zl4's cost is almost entirely *fixed*, so at 8000 connections it uses more total memory than either competitor (91.6 MB vs 54.9 and 42.4). The win is that the number does not move with load and is chosen by the operator. Crossover against HAProxy's linear growth is ~23k connections, which the environment's 20000-descriptor limit prevented measuring.

**Revalidated 2026-08-28.** Confirmed. `src/bufring.zig` implements exactly this, with a per-buffer side record (`next`/`off`/`len`) so a direction's unsent backlog is an intrusive chain of buffer ids with no extra allocation. Arms are at `src/tcp.zig:313-317` (TCP receive) and `src/worker.zig:359-363` (UDP receive), both `IORING_RECV_MULTISHOT | IOSQE_BUFFER_SELECT`.

The arithmetic is self-consistent with the benchmark configuration: `bench/conf/zl4.conf` sets `buffers 2048`, `buffer_size 32k`, a 64 MiB fixed arena that matches the 91.6 MB fixed total; 8000 × 5.4 kB ≈ 41.8 MB and 8000 × 3.2 kB ≈ 25.6 MB match the measured competitor deltas; the ~23k crossover follows from those two lines.

One caveat the original entry did not state: the shipped default is `buffers 8192` (`src/config.zig:95`), a 256 MiB arena per worker — four times the benchmarked figure, and pre-faulted at startup per ADR-0009. Read 91.6 MB as "at the benchmark's settings", not as a property of the binary.
