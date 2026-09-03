# 2026-09-03 tail rig, split run: issue #45's H5 test (first-exchange cohort)

`findings.log` is every FINDING line of CI run 33716128037
(<https://github.com/cyljacky02/zl4/actions/runs/33716128037>), the first
run of `bench/tail.sh` at e70c26c on branch `bench/tail-split`, extracted
verbatim with its runner timestamps. The per-rep raw files are the run's
`tail-rig-logs` artifact, which GitHub expires; the FINDING lines carry
every number quoted in issue #45's H5 tally comment, so this file is the
durable record.

What is new against `../2026-09-02-tail/`: the generator prints a second
`rr-split` line per rep, and the rig emits it as `FINDING split(...)`.
It reports the same samples as the `point` line split by cohort — each
connection's first exchange (n = conns; timed from the client's handshake
completing, so it carries the proxy's accept and upstream connect) versus
every later exchange (steady state). The `point` line is the whole run,
unchanged in meaning, so it stays comparable with the earlier runs.

Environment facts that gate reproduction:

- The runner handed out **2 cores** (`FINDING layout` line): unpinned,
  proxy + 2 backends + generator on 2 CPUs. Kernel 6.17.0-1022-azure.
- This runner is of the slow class seen on 2026-09-02's second run:
  c1024 totals 39.6–42.5k req/s, so each c1024 histogram holds ~400–425k
  samples and the 1024 first exchanges are 0.24–0.25% of them in the zl4
  reps (0.26% in haproxy r1); at c512 (41.7–46.0k req/s) the 512 first
  exchanges are 0.11–0.12%. Both points are therefore in the cohort's
  regime on this runner: zl4's whole-run p99.9 reads its cohort at both,
  because that cohort is slower than its steady tail, while haproxy's
  cohort mostly sits inside its steady tail and its whole-run p99.9 stays
  within 0–13% per rep of its steady one. On the faster 2026-09-02
  runner (82–89k, unsplit) only c1024 was in that regime. The share, not the connection count, decides which regime a
  point is in.
- **The zl4 binary here (e70c26c) grows its fd table on demand.** Issue
  #52's burst rig (`../2026-09-03-burst/`, ADR-0022) later showed that a
  1024-connection burst crosses six fd-table doublings, each a
  `synchronize_rcu()` in a multi-threaded process — 12–17 ms on the
  runner the A/B ran on (a slower class by its haproxy CPU per
  connection, 133 µs against run 1's 101), where they were about two thirds
  of the burst cohort p50 (92 → 32 ms); no A/B ran on this run's class
  *(Annotated 2026-09-03, later the same day: two did,
  `../2026-09-03-tail-presized/findings-ab2.log` and `findings-ab3.log`,
  the second in rep-major order, and put the fd
  table at about two thirds of the c1024 cohort p50 there: 92–102 → 24–34
  ms and 80–110 → 24–36 ms)*,
  and the same rig re-run presized on a third class put the c1024
  cohort p50 at 14–28 ms against the 76–90 here. The cohort numbers in this log
  are correct for that binary; from 7c91656 the table is pre-sized at
  startup, and `../2026-09-03-tail-presized/` is the same rig re-run with
  that binary (#52's P18–P21).
- Rig health: no `discard` line, no `RIG-BROKEN`, `errors=0` in all 36
  reps, every TCP delta zero in every rep, `buf_exhausted` /
  `backpressure` / `cq_overflow` / `sq_full` zero in all 24 zl4 reps,
  `bufs_held` back to zero after every rep.
