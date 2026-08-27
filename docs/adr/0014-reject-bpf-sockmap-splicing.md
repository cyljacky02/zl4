# Reject BPF sockmap splicing

**Hypothesis.** Handing both sockets to a `BPF_MAP_TYPE_SOCKMAP` and letting an `SK_SKB` verdict program redirect socket-to-socket would remove the userspace round trip and attack the 87% kernel time of ADR-0011 directly.

**Feasibility proven first.** A standalone probe (raw `bpf()` syscalls, a hand-assembled verdict program, no libbpf and no clang) established that the mechanism works here on the first attempt: bytes written on C emerged from D with no userspace relay anywhere, attach type `BPF_SK_SKB_VERDICT` (38).

**Then measured** — identical sockets, identical data, one-way, the only variable being who moves the bytes:

| chunk | userspace relay | sockmap splice | ratio |
|---|---|---|---|
| 1 KiB | 935 MB/s | 194 MB/s | **4.8x slower** |
| 4 KiB | 1195 MB/s | 615 MB/s | 1.9x slower |
| 16 KiB | 1422 MB/s | 534 MB/s | 2.7x slower |
| 64 KiB | 1119-1458 MB/s | 504-523 MB/s | ~2.5x slower |

**Rejected.** Sockmap is slower at every message size tested, by a wide margin. The reasoning that motivated it was right about what it removes and wrong about the net: it replaces one cheap, batched 64 KiB read/write pair with a per-skb BPF invocation plus `sk_psock` queueing, and the redirect-to-egress path defers through a workqueue.

**Caveats on the negative result.** Single core, so the workqueue hop cannot overlap and sockmap is penalised maximally; loopback, so there are no driver-level savings; one-way and single-connection, so no concurrency benefit. A multi-core box could narrow the gap. But a 2-5x deficit is not a gap that closes into a win, and the technique would additionally cost the buffer-ring backpressure, the `recv_high` watermark, per-byte accounting and clean half-close handling.

**Kept.** Both programs, so the result is reproducible and the conclusion can be revisited on real hardware.

**Revalidated 2026-08-28.** Confirmed, and the artefacts are intact: `bench/sockmap_probe.zig` (raw `bpf()`, hand-assembled `sk_redirect_map` program, prints `RESULT:` either way) and `bench/sockmap_bench.zig` (the A/B harness, one-way, with its own note that bidirectional splicing would need per-connection pairing). Neither is referenced by `build.zig`, so they are standalone as intended. Nothing sockmap-related leaked into the proxy itself.

Path note: at revalidation these sat at the repository root rather than the `bench/sockmap_*.zig` this entry cites, along with every other source file — the whole tree was flat, so `build.zig` could not find `src/main.zig` and the workflow was not under `.github/workflows/`. The layout has since been reconciled with what `build.zig`, the README and the workflow already assumed, and these two programs now live at the paths named above.
