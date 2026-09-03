# 2026-09-03 tail rig, re-run with the fd table pre-sized (issue #52, ADR-0022)

`findings.log` is every FINDING line of CI run 33722766087
(<https://github.com/cyljacky02/zl4/actions/runs/33722766087>),
`bench/tail.sh` at 6cb1111 on branch `bench/burst`, extracted verbatim
with its runner timestamps. Same rig, same confs, same sweep as
`../2026-09-03-tail-split/` (32 128 512 1024 × 3 reps × 10 s, three
variants); the only change is the zl4 binary, which from 7c91656
pre-sizes the process's fd table at startup (`presize_fds`, default on).
Predictions P18–P21 were posted on #52 before the run; the tally is the
comment after it.

`findings-ab.log` is run 33723716783
(<https://github.com/cyljacky02/zl4/actions/runs/33723716783>), the same
rig at 5d1ba0f with `VARIANTS="zl4-2048 zl4-nopre haproxy"`: the presized
binary and the same binary with `presize_fds off` in one job, so the two
are same-population (P22 on #52). Per rep at c1024: zl4-nopre cohort p50
65.4 / 60.7 / 71.1 ms, whole-run p99.9 65.4 / 60.8 / 71.1 against steady
34.1 / 36.3 / 49.4 (1.92 / 1.67 / 1.44×); zl4-2048 cohort p50 19.8 / 27.0
/ 16.4, whole-run = steady 34.5 / 34.8 / 33.4 (1.00×). Throughput did
**not** come out within 3%: zl4-nopre 48.6–53.7k against zl4-2048's
46.2–48.2k at c1024 and 53.1–57.2k against 47.0–50.6k at c512, the
unpresized binary ahead — but the rig runs its variants one after the
other (all zl4-2048 reps, then all zl4-nopre, then haproxy), so a drift
on the runner over the ~3 minutes between matching reps is not separable
from an effect, and zl4-2048's own c1024 spread across the two runs in this
directory (46.2–52.1k) covers all but one zl4-nopre rep. A rep-major
order (variants interleaved per rep) is what settles it; not run. *(Run
2026-09-03, later the same day: `findings-ab3.log` below.)*

`findings-ab2.log` is run 33724721590
(<https://github.com/cyljacky02/zl4/actions/runs/33724721590>), the same
A/B without haproxy (`VARIANTS="zl4-2048 zl4-nopre"`, at 78525e8, the
verification run for the shared `tail-lib.sh`), and it landed on the
**split run's slower class** (zl4 c1024 at 41–42k req/s, as there). Per
rep at c1024: zl4-nopre cohort p50 94.4 / 91.8 / 102.5 ms, whole-run
p99.9 94.9 / 92.2 / 102.9 against steady 44.1 / 42.6 / 50.2 (2.15 / 2.16
/ 2.05×); zl4-2048 cohort p50 24.4 / 33.9 / 34.4, whole-run 40.1 / 43.8 /
63.1 against steady 40.1 / 42.8 / 63.1 (1.00 / 1.02 / 1.00×; r3's steady
63.1 is that rep's own). Throughput this time **is** within the predicted
3% on medians — c1024 41.9k against 41.2k, c512 44.2k against 44.0k
(per-rep pairs 0.3–6.3%), stime within 1–2% — so the first A/B's 6.7% and
11.6% gap on medians was the runner drifting between its variant blocks, as the confound
paragraph above allowed, and P22(a) holds on this run. On the split
run's own class the fd table was 63–76% of zl4's c1024 cohort p50
(92–102 → 24–34 ms).
*(Corrected 2026-09-03, later the same day: as written this said
"per-rep pairs 0.2–3.8%" and "the first A/B's 5–13% gap". Pairing rep r
of zl4-nopre with rep r of zl4-2048, the req/s gaps are 0.7 / 2.8 / 0.5%
at c1024 and 0.3 / 1.1 / 6.3% at c512 — the last is r3's 43,490 against
46,418, the run's fastest zl4-2048 rep — so five of the six pairs are
within 2.9% and one is 6.3% apart; the medians stand. The first A/B's gap
is 6.7% and 11.6% on medians at c1024 and c512 and 2.4–16.2% per pair, as
ADR-0022 has it; "5–13%" was neither statistic. In both logs the two
members of every pair are 167 s apart: all of zl4-2048's reps ran, then
all of zl4-nopre's.)*

`findings-ab3.log` is run 33737416171
(<https://github.com/cyljacky02/zl4/actions/runs/33737416171>), the same
A/B (`VARIANTS="zl4-2048 zl4-nopre"`) at 946ad6c on branch
`bench/tail-order`, in the **rep-major order** that commit makes the
rig's default (`ORDER=rep`: reps outermost, variants innermost; 946ad6c
swapped the two variants on even reps, and 9174a22 generalised that to
rotating the list one place per rep, the same sequence for two), so the
two members of every pair are 14 s apart instead of 167.
Same runner class as `findings-ab2.log` by its
c32 rate (42.6k against 41.3–41.7k). Predictions P23 were posted on #52
before the run; the tally is the comment after it. Per pair, zl4-nopre ÷
zl4-2048 in req/s: c32 1.001 / 1.002 / 1.032, c128 1.004 / 0.947 / 0.993,
c512 0.992 / 0.988 / 1.007, c1024 1.006 / 0.993 / 0.966 — the median
pair ratio within 1% of 1.00 at every point, in stime too (0.993–1.005),
and no first-of-pair effect (rep 2, zl4-nopre first, is 0.004 below
rep 1 at c512 and between the other two at c1024). P22(a)'s "within 3%"
therefore holds with the pairs
adjacent, and the first A/B's gap and ab2's 3.7% at c128 were the runner.
The cohort result reproduces: unpresized c1024 cohort p50 80.5–110.3 ms
against 23.6–35.8 presized, whole-run p99.9 2.07–2.44× steady against
1.00×; at c512 41.9–43.6 against 9.6–20.8 and 1.98–2.07× against
1.00–1.01× (the 2.07 is above the 2.0 predicted). What did not come out
as read before: the **presized** binary's c1024 steady p99.9 is the
higher one here, 61.5 / 64.8 / 39.5 ms against the unpresized 39.9 /
39.2 / 45.4 — two presized reps carry a ~60 ms steady event (steady max
71.5 / 78.1 ms, p99 36.3 / 41.0, p50 unchanged at 22.4–23.2 for both
binaries) of the shape ab2's r3 had (63.1, max 73.5). On this class that
is three of six presized c1024 reps and none of six unpresized; on the
faster class none. Too few reps to call and no mechanism for it: recorded
as an open observation, and the "grace periods lift the steady p99.9"
reading (the P22 tally on #52, ADR-0022) is retracted as a claim — across
the three A/Bs the unpresized minus presized c1024 steady p99.9 on
medians is +1.8, +1.2 and −21.6 ms. Rig health: no `discard`, no
`RIG-BROKEN`, `errors=0` in all 24 reps, every TCP delta zero, every
must-stay-zero counter zero, `bufs_held` home after every rep
(`check_bufs_home` fails the rig otherwise, and it did not). Not
measured here: haproxy, the 8192 variant, any point above c1024, or the
burst rig, which still runs in block order *(Annotated 2026-09-03, later
the same day: `bench/burst.sh` gained the same `ORDER` option at e559c97;
`../2026-09-03-burst/README.md` says which of its logs ran in which
order)*.

`findings-ab4.log` is run 33739903775
(<https://github.com/cyljacky02/zl4/actions/runs/33739903775>), the
pre-merge CI run of the branch's final rig code (`bench/tail.sh` as of
9174a22, which rotates the variant list one place per rep; the branch
head 9f2bffe is docs-only after it) with the first A/B's variant set,
`VARIANTS="zl4-2048 zl4-nopre haproxy"`, `ORDER=rep`. Predictions P24
were posted on #52 before the run; the tally is the comment after it.
The rotation ran as written: at every point the timestamps show
`zl4-2048 zl4-nopre haproxy` in rep 1, `zl4-nopre haproxy zl4-2048` in
rep 2, `haproxy zl4-2048 zl4-nopre` in rep 3; adjacent members are 14 s
apart after a zl4 rep and 11–12 s after a haproxy one, the zl4 pair with
haproxy between it 25–26 s. The runner is the slow class by zl4's c32
rate (41.2–42.0k) and
slower than ab2/ab3 at c1024 (zl4 37.0–38.6k against 41–46k; haproxy's
c32 40.3–41.5k against the split run's 45.2–45.9k), so every cohort is
larger than in the earlier A/Bs (presized c1024 cohort p50 39.9–50.4 ms
against 23.6–35.8 in ab3). Per pair, zl4-nopre ÷ zl4-2048 in req/s: c32
0.996 / 1.008 / 0.986, c128 0.918 / 0.992 / 1.001, c512 1.012 / 0.996 /
0.985, c1024 0.971 / 0.981 / 0.999 — the median pair ratio within 2% of
1.00 at every point (0.981–0.996) and within 1% in stime, no first-of-pair
effect (rep 2, where zl4-nopre led, is in the middle at c512 and c1024),
so P22(a) holds a second time in this order, with haproxy leading in
turn. The c128 r1 pair (0.918) is a zl4-nopre rep that also used 6% less
CPU (823 against 876 jiffies): starved of the core, not costlier. The
latency ranges predicted from the faster class mostly did not fit this
runner and are stated as failed on #52: haproxy's c1024 rep 2 had a
cohort p50 of 29.2 ms and a cohort p99 of 1,140 ms, and its whole-run
p99.9 (193 ms) read that cohort at 5.04× its steady 38.3 — ADR-0010's
rule on haproxy's side, its first such rep in the record; zl4-nopre's
c512 whole-run ÷ steady was 1.72 / 1.00 / 2.32 (rep 2's cohort p50 24.9
ms sat under the steady tail); zl4-2048's c1024 rep 2 read its own
cohort at 1.16× (cohort p50 50.4 ms over a steady p99.9 of 43.5). The
cohort result itself held (c1024 cohort p50 ratios 2.09 / 2.05 / 2.56,
zl4-nopre whole-run 1.78–2.35× steady at c1024). The ~60 ms steady event:
by steady p99.9 above 55 ms at c1024, presized 0 of 3, unpresized 0 of 3,
**haproxy 1 of 3** (rep 3: 64.0 ms, max 73.2, the shape the presized zl4
reps had), which makes it the runner's event. The count on the slow
class, this slower runner filed under it and the split run's six
unpresized reps (39–51 ms) counted on the same basis as its three
haproxy ones: presized 3 of 9, unpresized 0 of 15, haproxy 1 of 6. Rig
health: no `discard`, no `RIG-BROKEN`, `errors=0` in all 36 reps, every
TCP delta zero, every must-stay-zero counter zero, `bufs_held` home after
every rep (`check_bufs_home` fails the rig otherwise, and it did not).
Not measured here: the 8192 variant, any point above c1024, or the burst
rig.

Environment facts that gate reproduction:

- 2 cores, unpinned layout (proxies still pin themselves to cpu 0), kernel
  6.17.0-1022-azure.
- **A faster runner class than the split run's**, by the c32 point where
  neither proxy is near its knee: haproxy 59.4–59.9k req/s against
  45.2–45.9k there, zl4 58.0–58.4k against 44.6k. At c1024 haproxy did
  not follow (38.9–43.8k against 39.6–40.9k) while zl4 did (47.3–52.1k
  against 41.7–42.5k) — the reason `findings-ab.log` exists.
- Rig health: no `discard`, no `RIG-BROKEN`, `errors=0` in every rep (36
  in `findings.log`, `findings-ab.log` and `findings-ab4.log`, 24 in the
  two-variant A/Bs),
  every TCP delta zero, every zl4 counter that must stay zero at zero,
  `bufs_held` home after every rep.

What changed against the split run, c1024, per rep (ms):

| | cohort p50 | cohort max | steady p99.9 | whole-run p99.9 |
|---|---|---|---|---|
| zl4-2048, split run (fd table grown on demand) | 76–90 | 77–92 | 39–51 | 76–90 |
| zl4-2048, this run (pre-sized) | 14–28 | 26–30 | 34.6–35.3 | 34.6–35.3 |
| haproxy, this run | 15–17 | 379–398 | 34.2–38.5 | 34.7–38.8 |

zl4's whole-run p99.9 now equals its steady p99.9 to the microsecond in
five of six zl4 reps (1.05× in the sixth): the first-exchange cohort's
maximum sits below the steady p99.9, so at this share the whole-run
figure reads steady state. ADR-0010's rule is unchanged — the split still
says which — and its 2026-09-03 worked example is annotated.
