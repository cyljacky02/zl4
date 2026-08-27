# zl4 — decision log

Every significant decision, the data that drove it, and what happened. Entries
that record a *rejected* idea are as important as the ones that record a
change: several obvious-sounding optimisations were measured and turned out to
be worthless or actively harmful, and that is only knowable because it was
measured.

Measurement environment unless stated otherwise: 1 vCPU, 4 GB RAM,
Linux 6.18, loopback, load generator and echo backend sharing the core with
the proxy. Absolute numbers are therefore low; comparisons under identical
conditions are the meaningful part.

---

## D1 — Drive io_uring directly rather than through `std.Io`

**Context.** Zig 0.16 ships `std.Io.Evented` with an io_uring backend and
fibers.

**Decision.** Bypass it; call `std.os.linux.IoUring` directly.

**Why.** The evented backend is labelled experimental by upstream, with an
acknowledged unexplained performance regression still under investigation. A
proxy needs multishot accept and receive, provided buffer rings, zero-copy
send and precise submission batching — a general-purpose abstraction can only
add cost over hand-managed submission for this workload.

**Outcome.** Held up. Final batching is 63 completions per `io_uring_enter`
and 4 completions + 2 submissions per relayed request, which is the floor for
a proxy that copies.

---

## D2 — Shared-nothing workers in a `SO_REUSEPORT` group

**Decision.** One worker per core, each with its own ring, buffer pool,
connection table and listening socket, rather than shared listeners with locks.

**Why.** The kernel hashes incoming connections across the reuseport group, so
there is no shared accept queue and no thundering herd. For UDP it hashes the
4-tuple, which pins each flow to one worker for its lifetime — that is what
makes a lock-free, worker-private session table correct rather than merely
convenient.

**Status.** **Unverified.** The test machine has one core. This is the
central design premise and it has never been run on more than one worker.

---

## D3 — `SINGLE_ISSUER | DEFER_TASKRUN`

**Decision.** Enable both; fall back to a basic ring if the kernel refuses.

**Why.** Moves completion processing out of IPI/softirq context into the
worker's own `io_uring_enter`.

**Consequence discovered at runtime.** These flags bind a ring to the task
that created it. Creating rings on the parent thread produced an endless
`InvalidThread` (`-EEXIST`) storm on first run. Ring creation — and every
allocation the worker touches, for NUMA first-touch locality — moved into the
worker thread, with a startup barrier so a failure is reported once rather
than as traffic errors later.

---

## D4 — Multishot receive over a provided buffer ring

**Decision.** One submission serves unbounded arrivals; the kernel selects a
buffer only when data actually exists.

**Why.** No memory is committed to an idle socket.

**Data.** 8000 idle connections cost **4 kB** total. nginx costs ~5.4 kB per
connection, HAProxy ~3.2 kB.

**Honest reading.** zl4's cost is almost entirely fixed, so at 8000
connections it uses *more* total memory than either (91.6 MB vs 54.9 and
42.4). The win is that the number does not move with load and is chosen by the
operator. Crossover against HAProxy's linear growth is ~23k connections, which
the environment's 20000 descriptor limit prevented measuring.

---

## D5 — Reject `splice` for the relay path

**Decision.** Do not use `IORING_OP_SPLICE`.

**Why.** It has no fast-poll path in current mainline, so an idle connection
parks an io-wq thread; it costs four extra descriptors and pinned pipe memory
per connection.

**Later confirmation.** Bulk throughput reached parity with nginx without it
(1399 vs 1304 MB/s), so the copies were never the limit. Rejecting it was
correct for reasons that turned out to be stronger than the original argument.

---

## D6 — Reference-counted lifetime, cancellation by `user_data`

**Decision.** A connection returns to the pool only when every submission that
named it has produced its final completion. Cancellation targets `user_data`,
never a descriptor.

**Why.** Cancelling by descriptor makes correctness depend on the order in
which cancels and closes are issued.

**The bug that proved it.** Under concurrency ~5% of connections received zero
bytes, with `EPIPE` on sockets that had just been created. Logging every
descriptor's lifecycle produced:

```
conn 165.1 dir 1 FIN  -> fd 13     shutdown(13, SHUT_WR) submitted
conn 165.1 closing                 fd 13 closed
conn 154.1 accepted fd 13          kernel recycles fd 13
conn 154.1 dir 1 send error PIPE dst=13
```

An `IORING_OP_SHUTDOWN` executed after its descriptor had been closed and
reissued, applying a half-close to an unrelated connection. `shutdown(2)`
never blocks, so it became a direct syscall.

**Result.** 1600 connections, zero failures, zero `EPIPE`.

**Rule adopted.** Never close a descriptor synchronously while an io_uring
operation may still name it, and never issue an operation whose only handle on
its target is a number that can be recycled first.

---

## D7 — Doubly-linked timing wheel

**Decision.** Wheel entries carry `next`/`prev`/`slot` rather than a single
link.

**Why.** A pooled index must never be recycled while a stale wheel link still
points at it. Single-linked entries cannot be removed early, so a connection
that dies before its timeout would corrupt the slot chain when its slot was
reused.

---

## D8 — Graceful drain

**Two bugs, same root cause as D6.**

1. `beginDrain` originally closed every live connection immediately. That is a
   hard stop, not a drain. Now: listeners close, established connections run to
   completion, anything left after `drain_timeout` is cut.
2. Closing the listening descriptor did not stop the port accepting, because
   the armed multishot accept holds its own reference to the socket. An async
   close was also lost outright when a worker finished draining before
   io_uring issued it. Fixed with a synchronous
   `shutdown(listen_fd, SHUT_RDWR)`.

**Verified.** New connections refused 5/5 immediately; in-flight connection
completed with all bytes; process exits cleanly.

---

## D9 — Pre-fault the buffer arena

**Found by benchmarking against nginx and HAProxy**, not by unit testing.

zl4's p99.9 was 5–10× worse than either competitor while its median was
better:

| workload | zl4 p99.9 | nginx | HAProxy |
|---|---|---|---|
| 200 conns, 64 B | 50.6 ms | 5.8 ms | 5.9 ms |
| 50 conns, 4 KiB | 15.5 ms | 1.6 ms | 2.0 ms |

The tail was insensitive to `tick` (250ms vs 25ms: no change) and
`sq_entries` (4096 vs 256: no change), but scaled with buffer arena size —
8192 buffers pushed p99 itself to 49.7 ms. That pointed at first-touch page
faults: the arena was mapped lazily *and* hinted `MADV_HUGEPAGE`, so the first
pass through the ring took a 2 MiB huge-page fault per buffer on live traffic,
and a fault requiring compaction costs tens of milliseconds.

Arithmetic confirms it: 2048 buffers out of ~577k requests is 0.35% — exactly
p99.9 territory. At 8192 buffers it is 1.6%, which is why p99 moved instead.

**Fix.** `@memset` the arena at startup in `sys.mapAnon`.

**Result.** p99.9 at 200 connections: 50.6 ms → **5.0 ms**, now better than
nginx. Throughput improved slightly too.

---

## D10 — Benchmark methodology

**Decision.** Write the load generator in Zig; three repetitions and long runs
for bulk.

**Why this entry exists.** The first bulk comparison reported nginx 37% ahead
of zl4. Re-running the *identical* zl4 config minutes later gave 1323 MB/s
where it had given 615. The runs were ~0.3 s — pure noise. With 128 MiB
transfers and three repetitions:

| | run 1 | run 2 | run 3 | median |
|---|---|---|---|---|
| zl4 | 1363 | 1413 | 1399 | **1399** |
| nginx | 1434 | 1091 | 1304 | 1304 |
| HAProxy | 849 | 941 | 819 | 849 |

zl4 and nginx are within noise of each other; the original conclusion was
wrong. **Any single bulk number on a contended box is untrustworthy.**

---

## D11 — Where the time actually goes

**Measured.** Under 50-connection request/response load, zl4's CPU splits
**87% system / 13% user** (46 vs 316 jiffies over 8 s).

**And more precisely:**

```
83,184 req/s x 8s   ->  2,661,888 packets expected
NET_RX softirqs     ->  2,662,391 measured
zl4 voluntary context switches over 8s -> 41
```

That is **exactly four packet stack traversals per proxied request** —
client→proxy, proxy→backend, backend→proxy, proxy→client — matching to three
significant figures. The cost is the TCP/IP stack running once per packet. It
is not syscall overhead and not copies. zl4 never sleeps; it is saturated.

**Implication.** Halving all of zl4's userspace work would buy about 6%.
Speculative micro-optimisation of the Zig code is not where headroom exists.

---

## D12 — Optimisations measured and rejected

| Idea | Result |
|---|---|
| Smaller buffers for cache locality | **No effect.** 2k/4k/8k/32k/64k all 85.9–87.5k req/s. The kernel touches only the bytes it fills, so arena stride is irrelevant. |
| Finer timer granularity | `tick` 250ms → 25ms: no change |
| Smaller submission ring | `sq_entries` 4096 → 256: no change |
| Larger buffer pool | Harmful before D9, neutral after |
| Direct descriptors (fixed files) | Would save one `fget`/`fput` pair per operation, but `getpeername` is unavailable on direct descriptors, breaking PROXY protocol and source-hash balancing. Not worth the feature loss. |

---

## D13 — BPF sockmap splicing: proven, measured, rejected

**Hypothesis.** Handing both sockets to a `BPF_MAP_TYPE_SOCKMAP` and letting
an `SK_SKB` verdict program redirect socket-to-socket would remove the
userspace round trip and attack the 87% kernel time directly.

**Feasibility proven first.** A standalone probe (`bench/sockmap_probe.zig`,
raw `bpf()` syscalls, hand-assembled verdict program, no libbpf or clang)
established the mechanism works here on the first attempt: bytes written on C
emerged from D with no userspace relay anywhere, attach type
`BPF_SK_SKB_VERDICT` (38).

**Then measured** (`bench/sockmap_bench.zig`, identical sockets, identical
data, one-way, the only variable being who moves the bytes):

| chunk | userspace relay | sockmap splice | ratio |
|---|---|---|---|
| 1 KiB | 935 MB/s | 194 MB/s | **4.8× slower** |
| 4 KiB | 1195 MB/s | 615 MB/s | 1.9× slower |
| 16 KiB | 1422 MB/s | 534 MB/s | 2.7× slower |
| 64 KiB | 1119–1458 MB/s | 504–523 MB/s | ~2.5× slower |

**Rejected.** Sockmap is slower at every message size tested, by a wide
margin. The reasoning that motivated it was right about what it removes and
wrong about the net: it replaces one cheap, batched 64 KiB read/write pair
with a per-skb BPF invocation plus `sk_psock` queueing, and the redirect-to-
egress path defers through a workqueue.

**Caveats on the negative result.** Single core, so the workqueue hop cannot
overlap and sockmap is penalised maximally; loopback, so there are no
driver-level savings; one-way and single-connection, so no concurrency
benefit. A multi-core box could narrow the gap. But a 2–5× deficit is not a
gap that closes into a win, and the technique would additionally cost the
buffer-ring backpressure, the `recv_high` watermark, per-byte accounting and
clean half-close handling.

**Kept.** Both probe programs, so the result is reproducible and the
conclusion can be revisited on real hardware.

---

## D14 — XDP and the termination question

**Not attempted, by reasoning rather than measurement.**

XDP runs in the driver, before the network stack, on raw frames. It cannot
accelerate a proxy that terminates TCP, because termination *is* the stack.
XDP-based L4 load balancing (Katran, Cilium, IPVS-style DSR) reaches millions
of packets per second per core precisely by **not** terminating — which
removes the proxy's two traversals from D11 entirely.

That is a different product. Connect retry, PROXY protocol, buffering and
backpressure, half-close, per-connection health-driven drain — every one of
those exists in zl4 because it terminates. If the requirement is >1M pps per
core, the answer is XDP forwarding and zl4 is the wrong starting point.

XDP remains additive as a front-end for flood filtering and SYN-cookie
offload: no benefit at baseline, decisive under attack.

---

## D15 — `SO_ATTACH_REUSEPORT_CBPF` steering: documented, not implemented

A classic BPF program returning `raw_smp_processor_id()` makes the kernel hand
each connection to the worker already running on the CPU that took the
interrupt.

**Deliberately not implemented.** It is only correct if socket *i* in the
reuseport group belongs to the worker pinned to CPU *i*, and workers currently
create their listeners in parallel, so join order is nondeterministic. Doing it
properly means creating listener descriptors on the main thread in worker
order and handing them down — a real refactor for a benefit that cannot be
measured on one core.

---

## Current results

Against nginx 1.24.0 (`stream`) and HAProxy 2.8.16, one worker each, identical
backend and load generator:

| Workload | zl4 | nginx | HAProxy |
|---|---|---|---|
| rr 50 conns, 64 B | **86.0k req/s**, p50 561us, p99 925us | 73.1k, 687us, 1070us | 68.5k, 706us, 1184us |
| rr 200 conns, 64 B | **77.0k req/s**, p50 2545us, p99 3855us | 62.4k, 3146us, 4279us | 59.5k, 3342us, 5240us |
| rr 50 conns, 4 KiB | **73.3k req/s**, p50 664us, p99 1065us | 63.4k, 787us, 1224us | 60.9k, 817us, 1292us |
| bulk 4x128 MiB (median of 3) | **1399 MB/s** | 1304 MB/s | 849 MB/s |
| churn | **16.7k conn/s** | 14.7k | 13.2k |
| 8000 idle conns | +4 kB | +41.8 MB | +25.9 MB |

UDP: nginx and zl4 relay correctly; HAProxy 2.8 has no generic UDP proxying.

**This is a narrow comparison.** nginx and HAProxy are doing a sliver of what
they are built for — no TLS, no HTTP awareness, no ACLs, no rate limiting, no
hitless reload, none of a decade of operational tooling. The numbers say a
purpose-built io_uring L4 relay is competitive on the L4 path, not that it
replaces either.

---

## Open

| Item | Why it matters |
|---|---|
| **Multi-core scaling** | D2 is the design's central premise and is entirely unverified. Highest-value next measurement by a wide margin. |
| IPv6 end to end | Parsing, formatting and PROXY v6 encoding are unit-tested; the socket path is unproven (test environment has no IPv6 stack). |
| NIC/IRQ locality tuning | RSS queues = worker count, IRQ affinity, XPS. Largest free win on real hardware, needs no code. |
| `IORING_REGISTER_NAPI` busy-poll | 10–30us on a real NIC, nothing on loopback. |
| No epoll fallback | Some container runtimes block io_uring via seccomp; zl4 will not start. Real deployment risk. |
| Zig 0.17 | Build system is ~90% faster. The LLVM non-ABI-integer fix (~5% on the compiler itself) hits zl4's packed-struct decoding, but 5% of the 13% userspace share is <1% end to end. Upgrade for ergonomics, not speed. |
