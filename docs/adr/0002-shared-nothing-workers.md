# Shared-nothing workers in a `SO_REUSEPORT` group

One worker per core, each with its own ring, buffer pool, connection table, timing wheels and listening socket, rather than shared listeners with locks. The kernel hashes incoming connections across the reuseport group, so there is no shared accept queue and no thundering herd; for UDP it hashes the 4-tuple, which pins each flow to one worker for its lifetime — that is what makes a lock-free, worker-private session table correct rather than merely convenient.

Only a handful of backend counters (`upstream.ServerState`, 64-byte aligned) are shared between workers.

**Status: the central design premise, and still unverified.** The development machine had one core. This has never been run on more than one worker.

**Revalidated 2026-08-28.** The design is confirmed in code: `Worker` owns its `ring`, `br`, `conns`, `sessions`, `sendctx`, both wheels, the UDP bucket table and its own `Listener` array (`src/worker.zig:128-160`), each listener binding with `reuseport = true` (`src/worker.zig:218`, `src/sys.zig:596-607`). The premise itself is still unmeasured. `.github/workflows/bench.yml` now exists to run the harness at `workers 1` and `workers $(nproc)` on a multi-core runner, but no results are committed. This remains the highest-value open measurement by a wide margin.
