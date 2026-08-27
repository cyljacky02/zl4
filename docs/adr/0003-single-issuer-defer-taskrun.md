# `SINGLE_ISSUER | DEFER_TASKRUN`, and every worker allocation on the worker's own thread

Enable both flags, falling back to a basic ring if the kernel refuses (they need Linux >= 6.0). They move completion processing out of IPI/softirq context into the worker's own `io_uring_enter`: less scheduler noise and measurably better tail latency.

**Consequence discovered at runtime, and the reason the startup code looks the way it does.** These flags bind a ring to the task that created it. Creating rings on the parent thread produced an endless `InvalidThread` (`-EEXIST`) storm on the first run. Ring creation — and every allocation the worker touches, so that NUMA first-touch puts pages on the right node — therefore happens inside the worker thread, behind a startup barrier so a failure is reported once at startup rather than as traffic errors later.

**Revalidated 2026-08-28.** Confirmed. Flags and fallback: `worker.zig:248-269`. The thread-affinity rationale is documented at `worker.zig:172-175`, and `Worker.init` — ring, buffer ring, pools, wheels, bucket table, listeners — runs from `workerMain` on the worker's own thread; only `prepare()`, which creates the wakeup eventfd alone, runs on the parent. The barrier is the `ready` tri-state polled at `main.zig:254` and set at `main.zig:309` (failed) / `main.zig:312` (live); startup aborts with `NoWorkers` if none come up.
