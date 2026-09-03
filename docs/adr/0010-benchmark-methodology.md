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

**Revalidated 2026-09-03, one more gap found and closed (issue #45, H5).** A whole-run `rr` histogram holds exactly one first exchange per connection, timed from the client's handshake completing, so it carries the proxy's accept and upstream connect. At N connections over R samples that cohort is N/R of the histogram; at 1024 conns × 10 s on the CI tail rig and at 256 conns × 15 s per generator on the three-way it is 0.11–0.26% — the region p99.9 is read from. Split out (CI run 33716128037), zl4's c1024 whole-run p99.9 of 76–90 ms became a steady p99.9 of 39–51 ms per rep (medians 40.8 and 42.6 for the two variants) against haproxy's steady 32–38 (median 35.7): 1.14–1.19× on medians where the whole-run figures were 2–3× apart. The share alone does not decide it — haproxy's cohort mostly sits inside its steady distribution, so its whole-run p99.9 on the same runner stays within 0–6% of its steady one in eleven of twelve reps and 13% in the twelfth (c512 r2). The three-way's c256 columns, at 0.11–0.24%, are therefore *predicted* to read zl4's cohort and await a split rental; its c48 columns (0.02–0.03%) cannot be reading one.

The rule that follows: **a whole-run percentile can be a steady-state number only where conns / samples is well below 1 − p; at or above it, it reads the first-exchange cohort whenever that cohort is slower than the steady tail, and only the split says which.** `bench rr` now prints an `rr-split` line beside the unchanged whole-run line — the first-exchange cohort (n, p50, p99, max) and the steady remainder (p50, p99, p99.9, max) — and `bench/tail.sh` records it as `FINDING split(...)`. The whole-run line is kept as-is so every earlier log stays comparable; the split's keys use colons so that no rig script's `sed 's/.*p99=\([0-9]*\)us.*/'` harvest folds it into a worst-of. Any p99.9 quoted from a run without the split must state the cohort share beside it.

*(Annotated 2026-09-03, later the same day: issue #52's burst rig found about two thirds of zl4's burst cohort — measured on a slower runner class than this run's — to be the kernel growing the process's fd table — a `synchronize_rcu()` per doubling in a multi-threaded process, ADR-0022 — not its accept-plus-connect. With the table pre-sized at startup (7c91656) the same rig, run 33722766087 (`docs/research/data/2026-09-03-tail-presized/`), put zl4's c1024 cohort p50 at 14–28 ms and its max at 26–30, below its steady p99.9 of 34.6–35.3: the whole-run p99.9 then equalled the steady one to the microsecond in five of six reps. The rule stands as written — at this share the whole-run figure reads the cohort only where the cohort is slower than the steady tail, and after the fix it no longer is on this rig; only the split said so either time. The 76–90 ms figures above are what the unpresized binary measured.)*
