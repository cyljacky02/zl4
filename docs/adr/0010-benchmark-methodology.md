# Benchmark methodology: our own load generator, medians over repetitions

Write the load generator in Zig (`bench.zig`) rather than depend on an external tool, and report the median of three repetitions with long runs for bulk transfer.

**Why this entry exists.** The first bulk comparison reported nginx 37% ahead of zl4. Re-running the *identical* zl4 config minutes later gave 1323 MB/s where it had given 615. Those runs were ~0.3 s — pure noise. With 128 MiB transfers and three repetitions:

| | run 1 | run 2 | run 3 | median |
|---|---|---|---|---|
| zl4 | 1363 | 1413 | 1399 | **1399** |
| nginx | 1434 | 1091 | 1304 | 1304 |
| HAProxy | 849 | 941 | 819 | 849 |

zl4 and nginx are within noise of each other; the original conclusion was wrong. **Any single bulk number on a contended box is untrustworthy.**

**Revalidated 2026-08-28, with one gap.** The load generator exists and is Zig (`bench.zig`, modes `server`/`rr`/`bulk`/`churn`/`idle`, with a sorted histogram for p50/p99/p99.9). Long runs are honoured: `bench.yml` invokes `bulk 8400 4 134217728`, i.e. 4 connections × 128 MiB.

The repetition rule is *not* encoded anywhere. `bench.zig` reports one number per invocation, and `bench.yml` runs `bulk` exactly once per configuration — so CI produces precisely the kind of single, untrustworthy bulk number this decision was written to reject. The rule currently lives only as an operator convention. Either loop the bulk step three times and take the median in `bench.yml`, or add repetition to `bench.zig` itself; until then, do not read a CI bulk figure as a result.
