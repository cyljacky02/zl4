# 2026-09-02 tail rig, first run: the issue #45 step-1 loopback sweep

`findings.log` is every FINDING line of CI run 33629660585
(<https://github.com/cyljacky02/zl4/actions/runs/33629660585>), the first
run of `bench/tail.sh` at f7b9c98, extracted verbatim with its runner
timestamps. The per-rep raw files (generator lines, metric samples, tcp
snapshots) are the run's `tail-rig-logs` artifact, which GitHub expires;
the FINDING lines carry every number quoted in issue #45's tally comment
and in the 2026-09-02 three-way research note's #45 correction, so this
file is the durable record.

Environment facts that gate reproduction:

- The runner handed out **2 cores** (`FINDING layout` line), so the rig
  ran unpinned and the whole pipeline — proxy, 2 backends, generator —
  shared 2 CPUs. Every variant therefore plateaus at the same ~85k req/s:
  the pipeline is the cap, equally for all. Absolute latencies are
  environment-relative; the cross-variant comparisons at identical
  closed-loop load points are the result.
- Kernel 6.17.0-1022-azure (EOL 6.17.y — irrelevant here, `recv_bundle`
  is off in this rig).
- This run predates the review fixes to `bench/tail.sh` (require_stats
  brackets, sampler cleanup, the P4 generator-errors discard). None of
  the fixed hazards fired in this run — every rep produced all its
  lines, and every generator line reads `errors=0` (verified by eye in
  `findings.log`; later runs enforce it mechanically).
