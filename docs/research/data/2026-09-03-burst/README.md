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

Every log in this directory, and `../2026-09-03-fix54/findings.log`, was
taken in **block order** — all of one target's reps at every point, then
the next target's — so the members of a cross-target pair sit minutes
apart (95–195 s in `findings.log`, 107–210 s in `findings-run3.log`,
between neighbouring targets of the same rep number and point). Their
comparisons were read as latencies and CPU per connection inside one
job; ADR-0010's block-gap caveat applies to any throughput read from
them. `bench/burst.sh` interleaves its targets per rep from its `ORDER`
option (e559c97 on branch `bench/burst-order`; default `rep`, the
rotation `bench/tail.sh` runs; `ORDER=variant` reproduces the order
here). *(Noted 2026-09-03, later the same day, when the option landed.)*

## The other runs in this directory

- `findings-run1b.log` — run 33720510355, the same 108-rep sweep at
  97c82d6 triggered by a push, on a **slower runner** (direct's backend at
  32 µs per connection against 22.5): every shape reproduces, ~1.4× slower
  in absolute terms. zl4 c1024 stagger 0 cohort p50 101 ms (95–113),
  min÷p50 0.94, CPU 94 µs per connection against haproxy's 110 (0.85×);
  the stagger-1000 tail p99 8.0 ms, max 12–17. New on this runner:
  haproxy at 100 µs stagger queues (cohort p50 11 ms, min÷p50 0.04) where
  on run 1's runner it did not (0.22 ms) — its 105 µs per connection
  exceeds the stagger there.
- `findings-run2.log` — run 33720530034 at 97c82d6: the discriminating
  variants for the stagger-1000 tail (`zl4-nopin`, `zl4-tick25`,
  `zl4-tick2500`, `zl4-noct`, `haproxy-nopin`) over c512, c1024 × stagger
  100, 1000 × 3 reps, each invocation measured **cold and then warm**
  (`-cold`/`-warm` tags). Result: every zl4 variant carries the tail on
  its cold burst (p99 4–11 ms at c1024 s1000) and none on its warm one
  (p99 1.06–1.17 ms, haproxy's level, cold or warm); pinning, tick rate
  and the linked connect timeout move nothing; CPU per connection is
  the same cold and warm. The tally and the fd-table hypothesis it led
  to are on #52.
- `findings-run3.log` — run 33721890884 at 7c91656 on branch `bench/burst`
  (the presize commit; 24e1031 once rebased onto main), the fd-table
  A/B: `zl4-2048` (presized), `zl4-nopre` and `haproxy` over c1024, c4096
  × stagger 0, 1000 × 3 reps, cold and warm, on run 2's slower class
  (haproxy's c1024 stagger-1000 CPU per connection 128–133 µs per rep,
  cold and warm, against run 2's 130–134 and run 1's 100–102). c1024
  cold medians: burst cohort p50 92 ms unpresized against 32 presized
  and haproxy's 25; stagger-1000
  cohort p99 / max 9.1 / 16.2 ms unpresized against 1.15 / 2.0 presized
  and haproxy's 1.20 / 2.0; stagger-0 CPU per connection 83 / 81 / 103
  µs. The `slowest:` clusters that put it on the fd table are quoted in
  ADR-0022; the two unpresized c4096 cold reps that lost a connection
  (`discard`) are issue #54, `../2026-09-03-fix54/`. The tally is the #52
  comment after the run. *(Listed 2026-09-03, later the same day: the
  log was committed in 8035a2a without an entry here.)*
- `findings-run4.log` — run 33745004785 at e559c97 on branch
  `bench/burst-order`, the pre-merge CI run of the rig's `ORDER` option
  in its default, **rep-major order** (`order=rep`, every other input
  default: `findings.log`'s sweep, 108 reps, no warm burst, on the
  presized binary with the #54 fix). Predictions P25 were posted on #52
  before the run; the tally is the comment after it. The rotation ran as
  written: at every one of the 12 points the timestamps show `direct
  zl4-2048 haproxy` in rep 1, `zl4-2048 haproxy direct` in rep 2,
  `haproxy direct zl4-2048` in rep 3, neighbouring targets 1–9 s apart
  (95–195 s in `findings.log`); the same target's reps are now a sweep
  apart, 124–150 s. The runner is run 1's faster class (direct's backend
  22.2–22.8 µs per connection against 21.6–23.4 there; haproxy's c1024
  stagger-0 CPU per connection 75.0–75.6 against 73.1–75.3), the first
  presized burst data on it. Rig health: no `discard`, no `drain`, no
  `RIG-BROKEN`, `errors=0 incomplete=0` in all 108 reps, every TCP delta
  zero, `cq_overflow` and `sq_full` zero in all 36 zl4 reps, `bufs_held`
  home after every rep (`check_bufs_home` fails the rig otherwise, and it
  did not). Stagger-0 cohort p50, medians over 3 reps,
  zl4-2048 / haproxy / direct: c128 5.2 / 2.3 / 0.8 ms, c512 6.3 / 8.1 /
  3.1, c1024 28.9 / 15.8 / 6.5, c4096 97.8 / 63.2 / 32.3 — against
  `findings.log`'s unpresized zl4 on the same class, 9.1 / 37.8 / 76.4 /
  262.9 (another job, compared by the direct floor). zl4's CPU per
  connection is 0.77–0.84× haproxy's on the median of the paired ratios
  at every stagger-0 point; at c1024 and c4096 the three paired ratios
  span 0.028 and 0.023, with the rep in which zl4 led the extreme by
  0.004 and 0.022 — no position effect resolvable. At stagger 1000 the
  presized zl4's c1024 cohort p99 is 0.81–1.17 ms and its max 1.72–3.19
  (unpresized on this class, `findings.log`: 5.4–9.8 / 10.7–15.8);
  haproxy's 0.44–1.13 / 0.86–2.28. Two of P25's clauses failed, both
  absolute shapes drawn from the slow class: zl4's c1024 stagger-0 rep 2
  has min÷p50 0.00 — its min is 44 µs, a connection whose handshake
  completed as the batch was completing (last connect 38.5 ms, first
  completion 38.9) and was served at once, direct's shape (min 51 µs);
  the batch itself is still tight, max − p50 5.9 ms — and the c4096
  stagger-0 cohort p50 ratio zl4-2048 ÷ haproxy is 1.55 on medians
  against 0.7–1.5 predicted from run 3's 1.03 on the slow class: on this
  class haproxy's c4096 burst is 63 ms against 108 there, zl4's presized
  98 against 111.

Two things run 1 settles and one it opens. zl4's burst cost is
ordering, not CPU: 0.8× haproxy's CPU per setup in every regime, but every
first exchange completes with the batch (min÷p50 0.75–0.95 against
haproxy's 0.65 and direct's 0.01), and the proxy is on CPU for only 55% of
its window where haproxy is for 93%. haproxy's quantised 200–500 ms cohort
tail from the tail rig does not appear here (max ≤ 44 ms at c1024): it
needs steady traffic behind the burst. Opened: at 1000 µs stagger zl4's
first exchange is 80 µs at the median and 2–12 ms at p99 at every point,
where haproxy's p99 is ≤ 1.4 ms — the second run's subject. *(Annotated
2026-09-03, later the same day: presized, the batch is looser —
`findings-run4.log`'s c1024 stagger-0 min÷p50 is 0.64 / 0.00 / 0.68 —
and the stagger-1000 tail was the fd table, gone from run 3 on: the
entries above.)*
