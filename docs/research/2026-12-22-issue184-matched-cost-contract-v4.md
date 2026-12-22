# #184 matched-cost contract v4: the final candidate, on two kernels (lab only)

Committed **before any v4 row**. It repeats the comparison of
[v3](2026-12-21-issue184-matched-cost-contract-v3.md) on the final #167
candidate, once per kernel. The [ab9672d contract](2026-12-21-issue184-matched-cost-contract.md),
[v2](2026-12-21-issue184-matched-cost-contract-v2.md) and v3 apply **word for
word**: workload, ten arms, resources, validity rules, gates, thresholds, the
four paired blocks, stop rules and the verdict rule. Nothing may be tuned after
a row is seen. The 2026-12-21 record and its verdict stay as they are.

## What is new: identities only

| | v3 | v4 |
| --- | --- | --- |
| Binaries | `0b4d138` | the full commit the lane is given, which its manifest records: product, detach and mutant, built `-j1 --release` in the guest from one `git archive` |
| Kernels | 6.18.68 | 6.12.115 and 6.18.68, arm64 |
| Lanes | one | one counted lane per kernel, on one boot |
| Manifest | a constant in the verifier | one file per kernel, given to the verifier |

- The driver, prober, observer, calibration, step and lane scripts are v3's
  files, unchanged; the verifier compares them with the v3 manifest. Rows
  therefore still say `driver_version: v3`.
- Each lane has its own verdict. Rows of two kernels are never pooled.
- `udp_matched_cost_build_v4.sh` makes the binaries and the manifest. The
  detach and mutant patches are the frozen files. They are applied with one
  line of context, because the source around them has moved, and the build
  stops unless the lines that changed are exactly the patch's.
- `udp_matched_cost_verify_v4.py` runs the v3 verifier's rule code. It
  requires that the manifest was committed exactly once, is unchanged, and was
  committed before the first counted row started. The manifest's commit must
  reach other branches by merge: a rebase or squash gives it a later date.

## Execution

`$LOCK` is the guest's exclusive timing lock. `$BINS`, `$RUN` and `$MANIFEST`
are local paths.

1. Under the lock: `udp_matched_cost_build_v4.sh ZIG SOURCE.tar.gz COMMIT $BINS`.
2. Under the lock, in a directory of its own: the calibration and one smoke
   row (`D`, `smoke4-D`) with the lane's own binaries, never counted. If the
   row is **invalid**, the lane does not start and that is reported. A failed
   gate in it neither stops the lane nor counts.
3. Commit the manifest as
   `docs/research/data/2026-12-22-issue184-matched-cost-v4/manifest-<kernel>.txt`.
4. The counted lane, in a new directory:

   ```
   flock -x -w 1200 "$LOCK" timeout --foreground 57m \
     bash test/wire/udp_matched_cost_lane_v3.sh "$BINS" "$RUN" "$MANIFEST"
   ```

   This replaces the 100-minute limit. After 57 minutes no further row
   starts; the one in progress ends within its own watchdog and keeps the
   lock until then, so one hold is at most 60 minutes. The same command
   resumes: a recorded row, whatever its outcome, is kept and skipped. A lane
   stopped by three consecutive invalid rows is **not** resumed.
5. `udp_matched_cost_verify_v4.py $RUN --manifest M --export lane-<kernel>.tar.gz`,
   and an independent reading of the raw rows, as in v2 and v3.

The export holds the rows, the series and the lane's log without local paths,
for committing. The verifier must give the same verdict from the export, in a
clean clone with history, as from the raw evidence.

## How `D` is read, fixed before any v4 row

"Qualifies" means that the lane's verdict is `decided` and lists the arm under
`config_qualifying`.

| Outcome | Consequence |
| --- | --- |
| `D` qualifies on both kernels | the opt-in profile `D` stands |
| `D` fails on either kernel, `Dd` qualifies on both | `Dd` is the profile |
| neither | #184 is not complete |

A lane that is not `decided` says nothing about `D`: no profile is read from
missing or invalid evidence. The v3 recommendation between several qualifying
arms is still computed and reported; it does not choose the profile. No
default changes in any case.

## Checked against the candidate by reading

- **Reject reason `early`** (new since `0b4d138`). The driver does not list
  it. It counts a datagram that was on a flow's upstream socket before the
  flow's first request was sent. The driver opens every busy flow, and sees
  its first request arrive, before the window, and no backend sends earlier.
  Were one counted all the same, it would be `unexplained` and fail
  `accounting`: never a pass.
- **`stop_timeout`** is `drain_timeout` + 5 s = 8 s here, the time the driver
  waits for an exit. A stop that needs all of it exits with a failure status
  or is killed, and both fail `exit`.
- **Disk stop rule**: unchanged, 1,000,000 KiB free on `/`.

## A difference between the guests

Added after the uncounted smoke rows on `647c3da9`; it changes no rule. The
6.12.115 guest has `rmem_max` and `wmem_max` 212,992, where the 6.18.68 guest
has 4,194,304, as `wmem_max` was on 2026-12-21. The kernel therefore caps the
4 MiB buffers that the driver asks for on its own clients and backends. No
arm's `sndbuf` reaches that limit. A datagram lost to a full client buffer is
counted as a receive error, as before; the smoke row had none. No setting is
changed, and the lanes are not compared with each other.

## Not claimed

As in v3, for two arm64 guests of one host. Not x86_64, not release
qualification, not a deadline guarantee.
