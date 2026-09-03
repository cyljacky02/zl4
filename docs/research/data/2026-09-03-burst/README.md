# 2026-09-03 burst rig: issue #52's connection-setup burst, isolated

`findings.log` is every FINDING line of CI run 33719340639
(<https://github.com/cyljacky02/zl4/actions/runs/33719340639>), the first
run of `bench/burst.sh` at 2ed3e73 on branch `bench/burst`, extracted
verbatim with its runner timestamps. The per-rep raw files are the run's
`burst-rig-logs` artifact, which GitHub expires; the FINDING lines carry
every number quoted in issue #52's tally comment, so this file is the
durable record. Predictions were posted on #52 before the run, and the
tally against them is the comment after the run.

What the rig measures, against the tail rig (`../2026-09-03-tail-split/`):
the same first-exchange cohort, but with **nothing behind it**. `bench
burst` opens N connections `stagger_us` apart, does one 64 B exchange per
connection, and holds them silent, so each target's on-CPU time over the
window (`/proc/<pid>/task/*/schedstat`, every thread) is its setup work
and nothing else. Three targets in one job: `direct` (generator → echo
backend, no proxy: the rig's floor), `zl4-2048` (`conf/zl4-tail.conf`,
W=1), `haproxy` (`conf/haproxy-tail.cfg`, nbthread 1). Points c128 / c512
/ c1024 / c4096 × stagger 0 / 100 / 1000 µs × 3 reps; stagger 0 is the
burst `rr` opens with, 1000 µs is the pipelined regime.

Environment facts that gate reproduction:

- The runner handed out **2 cores** (`FINDING layout` line): unpinned
  layout, but both proxies still pin themselves to cpu 0 (`affinity on`,
  `cpu-map`). Kernel 6.17.0-1022-azure, nofile 65536.
- No throughput point ties this runner to the tail-split run's class;
  the `direct` rows are the floor to read every proxy number against
  (c1024 stagger 0: cohort p50 6.5–7.3 ms, the generator's own connect
  loop 29 ms, backend 22 µs per connection).
- Rig health: no `discard`, no `RIG-BROKEN`, `errors=0 incomplete=0` in
  all 108 reps, every TCP delta zero in every rep, `cq_overflow` and
  `sq_full` zero in all 36 zl4 reps, `bufs_held` back to zero after each.

The headline rows, medians over 3 reps (per-rep ranges in the log and in
the #52 tally comment):

| c1024 | direct | zl4-2048 | haproxy |
|---|---|---|---|
| stagger 0: cohort p50 ms / min÷p50 / max−p50 ms | 6.7 / 0.01 / 5.0 | 76.4 / 0.75–0.95 / 3.4 | 14.5 / 0.65 / 13 |
| stagger 0: target CPU per connection µs | 22.5 | 58.9 | 73.7 |
| stagger 0: target CPU ÷ wall | — | 55% | 93% |
| stagger 1000: cohort p50 / p99 / max ms | 0.03 / 0.05–0.44 / 0.4–1.4 | 0.08 / 5.4–9.7 / 10.7–15.8 | 0.10 / 0.83–1.0 / 1.4–1.9 |
| stagger 1000: target CPU per connection µs | 32.8 | 77.3 | 101 |

Two things this run settles and one it opens. zl4's burst cost is
ordering, not CPU: 0.8× haproxy's CPU per setup in every regime, but every
first exchange completes with the batch (min÷p50 0.75–0.95 against
haproxy's 0.65 and direct's 0.01), and the proxy is on CPU for only 55% of
its window where haproxy is for 93%. haproxy's quantised 200–500 ms cohort
tail from the tail rig does not appear here (max ≤ 44 ms at c1024): it
needs steady traffic behind the burst. Opened: at 1000 µs stagger zl4's
first exchange is 80 µs at the median and 2–12 ms at p99 at every point,
where haproxy's p99 is ≤ 1.4 ms — the second run's subject.
