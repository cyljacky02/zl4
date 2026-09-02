# Tuning knobs measured and found inert

These were each measured under identical conditions and changed nothing. Recorded so they are not re-measured, and so nobody "fixes" a default assuming it matters.

| Idea | Result |
|---|---|
| Smaller buffers for cache locality | **No effect.** 2k/4k/8k/32k/64k all 85.9-87.5k req/s. The kernel touches only the bytes it fills, so arena stride is irrelevant. |
| Finer timer granularity | `tick` 250ms → 25ms: no change |
| Smaller submission ring | `sq_entries` 4096 → 256: no change |
| Larger buffer pool | Harmful before ADR-0009, neutral after |

**Consequence.** These knobs remain configurable because operators have reasons other than throughput to move them (memory footprint, timeout precision), not because tuning them buys speed.

**Annotated 2026-08-31 (research handoff A4).** The buffer-size row was measured at the 50-connection benchmark load, and that is the only load point it speaks for. Under a fixed arena, `buffer_size` also determines buffer *count* — how much simultaneous arrival the worker absorbs before `ENOBUFS` parks receives — and that trade-off is invisible at 50 connections. At the connection counts the design targets the conclusion is probably still correct, but it has not been measured there; anyone re-tuning `buffer_size` for a large deployment should watch `zl4_buf_exhausted` — read as the README metrics table says, since pinned zero-copy buffers inflate it identically — rather than cite this row.

**Revalidated 2026-08-28.** All four knobs still exist and are still configurable with the benchmarked defaults intact: `buffer_size 32k` and `buffers 8192` (`src/config.zig:109-110`), `sq_entries 4096` (`src/config.zig:111`), `tick_ms 250` (`src/config.zig:117`). Their clamps are worth knowing when reproducing the sweep — `buffer_size` is clamped to [1 KiB, 1 MiB], `buffers` is rounded up to a power of two and capped at 32768, `sq_entries` is rounded up to a power of two with a floor of 128, and `tick` has a 10 ms floor (`validate`, `src/config.zig:504-511`). The "larger buffer pool is neutral after ADR-0009" row is consistent with the pre-faulting fix, though it was measured at the 2048-buffer benchmark setting rather than the 8192 default. *(Line references corrected 2026-08-30: all four were exact when written and were pushed down by the `reuseport_steer` knob added on 2026-08-30 — 95-97 and 103 landed on its doc comment, 450-457 on the health-check directives in `parseListenerBlock`. Defaults and clamps re-verified unchanged.)* *(Line references corrected 2026-09-02: exact when written or when last corrected, pushed down by the recv-bundle work for issue #43 — the shadow-head field and span walker in bufring.zig, the `noteConsumed` calls in udp.zig, the stale-span and bundle paths in tcp.zig, the `features` field and knob check in worker.zig, the `recv_bundle` knob in config.zig. Mechanisms re-verified at the new lines.)*
