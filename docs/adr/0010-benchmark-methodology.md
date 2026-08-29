# Benchmark methodology: our own load generator, medians over repetitions

Write the load generator in Zig (`bench/bench.zig`) rather than depend on an external tool, and report the median of three repetitions with long runs for bulk transfer.

**Why this entry exists.** The first bulk comparison reported nginx 37% ahead of zl4. Re-running the *identical* zl4 config minutes later gave 1323 MB/s where it had given 615. Those runs were ~0.3 s — pure noise. With 128 MiB transfers and three repetitions:

| | run 1 | run 2 | run 3 | median |
|---|---|---|---|---|
| zl4 | 1363 | 1413 | 1399 | **1399** |
| nginx | 1434 | 1091 | 1304 | 1304 |
| HAProxy | 849 | 941 | 819 | 849 |

zl4 and nginx are within noise of each other; the original conclusion was wrong. **Any single bulk number on a contended box is untrustworthy.**

**Revalidated 2026-08-28, one gap found and closed.** The load generator exists and is Zig (`bench/bench.zig`, modes `server`/`rr`/`bulk`/`churn`/`idle`, with a sorted histogram for p50/p99/p99.9). Long runs were already honoured: `.github/workflows/bench.yml` invokes `bulk 8400 4 134217728`, i.e. 4 connections × 128 MiB.

The repetition half was *not* encoded anywhere. `bench/bench.zig` reports one number per invocation, and `.github/workflows/bench.yml` ran `bulk` exactly once per configuration — so CI produced precisely the kind of single, untrustworthy bulk number this decision was written to reject, while the README described the published figures as a median of three.

Fixed in `.github/workflows/bench.yml`: the bulk step now loops three times, and a median is extracted from the `MB/s` field and reported as its own `bulk median of 3:` line alongside the individual runs, which stay in the log so the spread is visible. The step fails loudly if no rate can be parsed rather than reporting an empty median. `bench/bench.zig` was left alone — repetition belongs to the harness, not to a tool whose job is one measurement.

**The fix earned its keep on its first run (2026-08-29).** The three bulk figures were 2285 / 1907 / 2267 at one worker, and 2349 / 1225 / 2008 at two — a spread of nearly 2x within a single configuration. Under the previous single-run step, that run could have reported either 1225 or 2349 as *the* result. This decision's thesis reproduced itself on hardware four years newer than the box that prompted it.

`rr` and `churn` remain single-run by intent: those are 8-10 second runs whose variance is nothing like bulk's, and the noise that motivated this decision was specific to sub-second bulk transfers.
