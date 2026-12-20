# #183: bounded bulk re-arms on the floor guest

The earlier [m4 record](../README.md) remains attributed to `2b3ab0a` vs
`4261937`. `6855d24` integrates `bc53c10` with the same source resolution,
without the local discovery ledger. `308fc58` carries `ff8cda7`'s record;
neither new commit is a relabeling of the old test binaries.

**Counterexample.** m4 proved peer progress at *low* credit. It did not
prove bounded work when the entire arena came back. On that implementation,
[the new Worker Dispatch test](1d930f7-red.log) parked 40 receives in a
64-buffer fixture. When all 64 buffers returned, SQ entry 33 was another
receive, not the continuation. This is a deterministic submission failure,
not a claim that a backend missed a deadline on that build.

**Bound.** `f708ab9` spends at most `min(free, 32)` parked-receive attempts
per lap at or above 1/8 free, one below that, none when dry. 32 keeps a
batch to a quarter of the minimum configured 128-entry SQ. It is not a
reserved capacity or a performance optimum. A pause or refusal spends the
attempt too. The remainder stays in FIFO order with new arrivals behind it.
With more work and positive credit the worker keeps at most one counted
continuation in flight; if refused it avoids a blocking wait. This bounds
parked re-arm work, not all CQ dispatch, retirement scans, bytes per
multishot, or wall time under continued refusal. `Worker.canArmNewReceive()`
checks the same buffer and waiter rule without parking a prospective arm.
It does not promise SQ room. The separate #172 replacement path is not in
`c28b730`; before integrating moves, use this guard instead of assuming that
positive credit alone admits a new arm. A queue is not a dry-ring metric.

[The green test](d658727-green.log) observed 32 FIFO receives, then a
continuation. A new arm could not pass the eight remaining waiters. On the
continuation alone the next lap queued those eight then the new one, with
no extra continuation. [Integrated regression](672fc02-regression.log):
173 passed, 24 skipped, 0 failed (native default build options, not the
alternate instrumentation suites; static NAPI requires 6.13). This includes
#189: hold the continuation CQE until after both listeners retire; the
worker cannot finish retiring until that CQE is dispatched. The same test
counts one dry ENOBUFS and one ENOBUFS queued behind it at positive credit.
No ADR or configuration default changes here.

## Process / Wire

`z156-floor`, arm64 Debian 13, `6.12.115+deb13.1-cloud-arm64`, boot
`7d8c4f7b-e26b-4c53-a16b-7c985cfe129b`, Zig 0.17.0. Release logs below
include Zig and binary SHA-256, target, flags, source hashes and UID. The
[driver](../../../../../bench/wire/credit.py) from `ede431b` runs even `-V`
unprivileged. Same [22 cases](../matrix2.sh) as m4 plus two new rows.

| Build | Original 22 cases twice | 40-listener recovery (small / default) | Max quiet age with credit | Aggregate before relief |
|---|---:|---:|---:|---:|
| [13c692a](13c692a-release.log), integrated baseline | 17/44 | not run | 1110.233 ms | 3,790 |
| [d658727](d658727-release.log), fix + #174 | 44/44 | 1.626 / 13.593 ms | 7.100 ms | 76,999 |
| [672fc02](672fc02-release.log), plus integration through `c28b730` | 44/44 | 1.188 / 9.805 ms | 7.039 ms | 77,004 |

- [ABBA raw](matrix-m5.jsonl), [summary](matrix-m5.txt), [extra rows](bulk.jsonl).
  The baseline again stalled at 7/12 with seven free in both geometries
  under stopped bursts, and 1/12 with one free. Live bursts did not always
  park. The first job hit its outer 45-minute deadline after 37 recorded rows
  amid lock contention. [Resume](resume.sh) continued at row 38 under a
  single exclusive lock; no recorded attempt was dropped. [Row statuses](matrix-m5.log).
- [Integrated raw](rows-672fc02.jsonl), [summary](rows-672fc02.txt),
  [row statuses](rows-672fc02.log). Candidate-only rerun after endpoint
  claim and scope changes. In both 32-quiet-listener stream orders all
  192 quiet requests arrived before relief, 8,992 total per row, zero busy
  socket drops. Ages include the stop used to queue the short-first burst.
  The aggregate includes busy traffic and is not a matched-throughput score.
- New `zero --burst stop --waiters 40` test: one tagged request per listener
  plus a blocked control. Require every tested socket backlogged, at least
  41 exhaustion events, no delivery until relief and every exact backend
  receipt within 1 s of starting relief without another client send. Both
  geometries showed 41 exhaustions, three laps and zero SQEs during pressure.
  All 40 arrived in each run. The original sustained 4 s zero-credit control
  also took three laps and recovered all 12. Wire timings establish recovery,
  not the number of arms in any one worker lap. Only Worker Dispatch observes
  that bound directly. No other kernel, release certification or policy
  approval is implied; the [ADR-0006 review](../README.md#limits) still applies.

## Replay

Original scratch `/home/bread.guest/z167-lab/183-bulk.v0SoYxUW`. In a
**new** guest scratch root copy `batch.sh`, `task.sh`, `options.zig` from this
directory, the driver and `matrix2.sh` under their repository paths, and
`src/`, `bench/`, `build.zig`, `build.zig.zon` from each revision under its
short SHA. Create `ev/`. Check the boot and kernel again. In that root:

```bash
lock=/tmp/zl4-167-timing.lock
for mode in regression release; do
  flock -x -w 1200 "$lock" sudo -n timeout -k 10s 300s unshare -n bash -ec '
    ip link set lo up
    exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups \
      --no-new-privs bash task.sh "$@"' _ 672fc02 "$mode"
done
flock -x -w 1200 "$lock" timeout 900s bash batch.sh 672fc02
```

`task.sh` also takes `1d930f7 red` and `d658727 green`. For ABBA build both
releases the same way, then `bash docs/research/data/2026-12-20-credit-turns/matrix2.sh <scratch-name> m5 d658727 13c692a` **without an outer lock**:
`credit.sh` locks each row. Each row has a 90 s watchdog and a fresh network
namespace. `python3 -IB check.py` here recounts archived attempts against
m4 workloads, the actual build logs, driver hash, pressure, exit status and
peer receipts, independently of the formatted summaries.
