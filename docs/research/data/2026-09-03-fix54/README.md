# 2026-09-03 burst rig on the #54 fix: the lost connection at c4096 does not recur

`findings.log` is every FINDING line of CI run 33726959568
(<https://github.com/cyljacky02/zl4/actions/runs/33726959568>), `bench/burst.sh`
at 0e80f61 on branch `fix/54-sqe-reserve` (`Worker.reserve(n)`; the fix PR
rebases the same commits onto main), dispatched with `variants="zl4-nopre
zl4-2048" conns=4096 staggers=0 reps=6`. The per-rep raw files are the run's
`burst-rig-logs` artifact, which GitHub expires. Predictions P1–P5 were posted
on #54 before the run; the tally is the comment after it.

What it checks: the reproduction recorded in #54 — a 4096-connection
simultaneous burst against an **unpresized** zl4 (`presize_fds off`, so the
fd table grows under RCU during the burst, ADR-0022) ended with `errors=1
incomplete=1` and a drain that never finished in three of six cold reps
across runs 33720510355 and 33721890884 (`../2026-09-03-burst/`,
`findings-run1b.log` and `findings-run3.log`). Six cold reps here, on the
fixed binary, plus six of the presized default at the same point.

Environment: 2 cores (unpinned layout; zl4 still pins itself to cpu 0),
kernel 6.17.0-1022-azure, nofile 65536, hold 1 s, no warm bursts. The
presized rows put the runner in the same class as run 3's (cohort p50
median 127 ms against 111).

| c4096, stagger 0, 6 cold reps | zl4-nopre (fixed) | zl4-2048 (fixed, presized) |
|---|---|---|
| reps with `errors` / `incomplete` / `discard` / `drain` | 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 |
| cohort p50 ms, median (range) | 349 (215–362) | 127 (105–151) |
| target CPU per connection µs (range) | 84–93 | 86–91 |
| `sqes` / `cqes` per rep | 24577–24578 / 28673–28674 | 24578 / 28674 |
| `sq_full` / `cq_overflow` | 0 / 0 | 0 / 0 |
| TCP deltas | all zero | all zero |

Read against the baseline: the failing reps carried `sqes` 24695 and
`cqes` 28792, 118–119 over the clean reps' 24577 / 28673; every rep here
sits at the clean count. The unpresized cohort p50 is the fd-table grace
periods (ADR-0022), not the fix: run 3's one clean unpresized rep was 302
ms on a comparable runner.

Not measured here: anything at c1024 or with stagger, the tail rig, or any
throughput point. The fix moves one call site (`tcp.startConnect`) onto a
two-entry reservation and leaves every other submission path as it was;
the SQE and CQE counts above being the clean reps' counts is the check
that nothing else changed.
