# Existing CI evidence for product decision #77

Collected 2026-09-05, without running a new benchmark, CI job, or rental.
This is an artifact audit, not a new experiment or production decision.
See the [evidence plan](../../2026-09-05-zero-copy-product-decision.md).

## Provenance and scope

Primary run: [33930350663](https://github.com/cyljacky02/zl4/actions/runs/33930350663),
2026-09-04 23:39:59Z, source `21fffa4a3af3ee5299bfd7fc3bfebedcdf791476`,
Linux 6.17.0-1022-azure, Ubuntu 24.04 runner, Zig 0.16.0. GitHub marks the
build, unit tests, and rig steps successful. This is the latest completed
zc-rig run returned by the workflow query, not a selected best-performing run.

The source diff against `906d5bd475443c71a091a8a021db849c17273ff2` is empty
for `src/`, `build.zig`, `bench/zc.sh`, `bench/conf/zl4-zc.conf`,
`bench/bench.zig`, and `.github/workflows/zcrig.yml`. Thus the inspected
implementation and rig match current main in those paths despite the old
branch SHA. This is not a newly executed main validation.

Artifact [9958359133](https://github.com/cyljacky02/zl4/actions/runs/33930350663/artifacts/9958359133)
is `zc-rig-logs`, 24,332 compressed bytes. GitHub reports archive SHA-256
`bb2192970081791e4a7caa1d682035d4e4bc23efc80a667c278207a496bf0edd` and
expiry 2026-12-03. Its 38 extracted files are preserved unchanged under
`run-33930350663/`: 19 files each in `zc-rig-s4/` and `zc-rig-s8/`.
`SHA256SUMS` hashes the collected log files, with paths relative to repo root.

| Local file(s) | Evidence |
|---|---|
| `run-33930350663-build-test-rig.log` | Contiguous `gh run view --log` excerpt from build-step start through completion of both rigs, including kernel, unit-test output, timestamps and every FINDING. Checkout/auth and post-job logs excluded. |
| `run-33930350663/zc-rig-s{4,8}/zl4-{a,b,c,d,e,f,g}.log` | All 14 proxy startup proofs and final metric blocks. |
| `a-slow.log`, `a-rr.log`, `a-metrics.log` in each layout directory | Phase A byte verification, victim latency cohorts, and 15 one-second metric samples. |
| `b-slow.log`, `c-slow.log`, `d-slow.log` | RST and silent-peer generator records. Intermediate C/D resource counts are in the console excerpt, not the final proxy blocks. |
| `e-bulk.log`, `f-bulk.log` | Three default-limit bulk samples and one constrained-limit sample. |
| `g-small.log`, `g-slots.log` | Ineligible RR control and paced closed-window fixture. |
| `server.log`, `vserver.log` | Backend records; some are empty, retained as received. |
| `run-33929820321-rig.log` | Preceding failed run's full rig-step console plus emitted kernel line, retained so the green result is not read without its changed assertion. No predecessor artifact files were downloaded. |

The primary console excerpt is selected from timestamp
`2026-09-04T23:40:16.7065523Z` inclusive to
`2026-09-04T23:43:03.5304075Z` exclusive. The predecessor excerpt selects the
`Run the rig` step plus the `Build` line emitting the 6.17 kernel version.
No result-bearing lines inside those selections were removed.

## Four/eight comparison

Phases A-F use a 64 KiB threshold, 256 KiB `recv_high`, one worker,
512 x 32 KiB buffers, 6 s idle timeout and 3 s drain timeout. Phase A starts
at 23:40:22.2925124Z for four and 23:41:48.3261310Z for eight (86.034 s
apart). All four-slot phases precede all eight-slot phases. Except for E's
three transfers, each scenario is observed once per layout. There is no
plain-copy victim-only baseline or CPU sample.

| Phase/measurement | Four | Eight | Source |
|---|---:|---:|---|
| A verified bytes / corruption | 34,440,704 / 0 | 42,248,192 / 0 | a-slow |
| A errors / final proxy timeouts | 6 / 6 | 5 / 5 | a-slow, zl4-a |
| A elapsed seconds | 26.60 | 14.06 | a-slow |
| A partial completions | 534 | 643 | zl4-a |
| A ENOMEM refusals | 9 | 12 | zl4-a |
| A victim req/s; errors | 26,021; 0 | 26,988; 0 | a-rr |
| A victim whole-run p50 / p99 / p99.9, us | 601 / 1,092 / 3,304 | 599 / 1,302 / 5,845 | a-rr |
| A first cohort n / p99, us | 16 / 2,257 | 16 / 4,107 | a-rr |
| A steady cohort n / p99 / p99.9, us | 364,288 / 1,090 / 3,304 | 377,813 / 1,298 / 5,845 | a-rr |
| A sampled max held_up, bytes | 1,269,540 | 762,034 | a-metrics |
| A sampled max held_down, bytes | 161,898 | 369,558 | a-metrics |
| A max simultaneous sampled held_up + held_down, bytes | 1,413,306 | 1,131,592 | a-metrics |
| A sampled max bufs_held / 512 | 393 | 501 | a-metrics |
| A final buf_exhausted | 0 | 62 | console |
| B live / active / held buffers after RST + 8 s | 0 / 0 / 0 | 0 / 0 / 0 | console |
| C timeouts / live / held buffers with silent peers after reap | 4 / 4 / 170 | 4 / 1 / 20 | console |
| C live / held buffers 5 s after peer death | 0 / 0 | 0 / 0 | console |
| D alive after SIGTERM + 8 s | yes | yes | console |
| D released on first post-peer-death poll | yes | yes | console |
| E MB/s samples; median | 1,859 / 1,857 / 1,862; 1,859 | 1,804 / 1,857 / 1,874; 1,857 | e-bulk |
| E zero-copy submissions / copied / ENOMEM | 24,816 / 24,812 / 4 | 24,744 / 24,741 / 3 | console |
| F hard memlock, KiB (runner default 8,192) | 2,048 | 2,048 | console |
| F MB/s; generator errors | 1,891; 0 | 1,753; 0 | f-bulk |
| F zero-copy submissions / copied / ENOMEM | 8,162 / 4,760 / 3,402 | 8,169 / 5,006 / 3,163 | console |
| F zc_bytes | 607,188,271 | 637,481,257 | console |
| F no-slot counter / histogram count | 0 / 0 | 0 / 0 | console |
| G zero-copy submissions / no-slot | 36 / 2 | 71 / 0 | console |
| G paced 32 KiB bursts | 32 | 64 | g-slots |

For E and F in both layouts, `copied - (submissions - ENOMEM) = 0`.
For all 14 final proxy blocks, the following metrics are present and zero:
`conns_live`, `bufs_held`, `zc_held_up`, `zc_held_down`, `stale_gen`,
`stale_free`, `io_errors`, `bundle_desync`, `cq_overflow`, and `sq_full`.
All 14 startup logs identify the expected compiled slot count.

Maxima above are maxima of the 15 samples, not traced peaks. Four's A stream
outlasted the sample window. Max of (up + down) is computed per sample,
not by adding unrelated direction maxima. Eight's smaller aggregate held
payload but larger arena occupancy demonstrates why those quantities cannot
be substituted for each other; it does not alone diagnose their difference.

The phase D console renders the first release poll as '~0 s' by integer
rounding; that is not an exact latency measurement. Neither a final zero nor
that rounded value establishes an unconditional shutdown deadline.

## Predecessor and limitations

[Run 33929820321](https://github.com/cyljacky02/zl4/actions/runs/33929820321)
used `e2e6da6f0f7c66d051b2d3e518d01d3cb248cd87` and failed at eight-slot G:
`RIG-BROKEN: stalled eligible stream never counted slot exhaustion (zc_no_slot=0)`.
A-F completed for both layouts. Both had zero observed corruption and RST
cleanup; C retained 1 connection/19 buffers for four and 4/179 for eight,
then reached zero after peer death. Both D drains waited for peer death.
Thus even the direction of C's retained-connection difference changes across
these adjacent observations.

The predecessor also contains an adverse isolation observation omitted from
this note's initial summary. Its eight-slot phase A
[console record](run-33929820321-rig.log) reports 12 steady exchanges from 12
independent victim connections completing in one cluster at `t:+6100ms`,
with `span:0ms` at the logger's millisecond resolution and
`lat:4295.0-4295.0ms`. The victim run had `errors=0` and steady p99.9 of
`3223us` across 370,848 steady exchanges. In
[the generator](../../../../bench/bench.zig), `runRr` clamps each slow-sample
latency to `maxInt(u32)` nanoseconds before recording it. These saturated
values therefore mean at least approximately 4.295 s per exchange, not exact
durations; the printed zero span does not prove simultaneous completion.
This is observed severe victim latency despite zero errors and a millisecond
p99.9, not proof that eight slots caused it or identification of the stalled
component. Such a small fraction of exchanges can fall outside p99.9;
reporting clusters alone does not define their acceptance treatment. That
policy remains an explicit question for gate review, not a latency budget
selected by this audit.

The source diff to the primary run changes only phase G's assertions/output
and explanatory comments in the inspected paths: eight-slot non-exhaustion
became 'not reached', with eligible submissions required to be >= slot count.
No TCP state-machine fix explains the green status. Do not pool predecessor
and primary as a randomized repeated A/B.

This audit fully extracts one matching artifact and reads the immediate
predecessor's rig console. It does not claim a full history audit; earlier
fixture-development failures and single-layout jobs are outside its tally.
The workflow query covered the latest 12 runs to identify that boundary.

The runner-user invocation and intentional refusals support an unprivileged
pressure reading, but no explicit UID, capability, charged-page, opcode, or
per-direction pending-slot trace was archived. Phase F reports accounting and
bulk completion, not a byte-pattern verification of the full transfer. The
same log fields say nothing about unprivileged 6.12 behavior. These remain
gaps, not passes inferred from the successful job.
