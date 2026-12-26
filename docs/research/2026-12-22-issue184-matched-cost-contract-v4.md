# #184 matched-cost contract v4: the final candidate, on two kernels (lab only)

*(2026-12-25: the drivers in `test/wire/` that this contract names are no longer in the tree. The [evidence archive](2026-12-25-issue167-evidence-archive.md) says in which commit they are. The text below is unchanged.)*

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
- `udp_matched_cost_verify_v4.py` runs the v3 verifier's rule code, with the
  one exception of 2026-12-23 below. It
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

## Changed on 2026-12-23, after rehearsal rows had been seen

**What was seen.** A full 40-row lane on 6.12.115 with `26f4cb33`, run as a
rehearsal and not counted. The verdict was `invalid-contradiction`, for one
reason: `Xm-b3: cell peak`. No row of `D` or `Dd` failed a gate of its own;
`D` had one invalid row, for probe slip. With the change below the same rows
are `decided`: `D` qualifies on three valid rows, and `Dd` does not, because
its row in block 2 cost 2.14 times the cheapest row (`cpu-2x`).

**Why.** In all four rows of the mutant `Xm`, and in no other arm, the cell's
byte counter had run below zero, and reads near 2^64. The mutant frees a
copy's units while its send is in flight; the next reply writes its own length
there, and the completion then gives back a length that was not charged. The
frozen verifier requires that the sampled peak is not above the recorded one.
Between two such readings that is chance: it held in three rows and failed in
one. The four `Xm` rows of 2026-12-21 had the same readings and passed by the
same chance.

**What changed**, in `udp_matched_cost_verify_v4.py` only:

- In `Xm`, a cell byte reading at or above 2^63 is reported as the mutant's
  own damage (`mutant_below_zero`), and the two peaks are then not compared.
  Every other check of the row stays, and so does its duty to fail
  `integrity` in every row.
- In any other arm the same reading is now a contradiction by itself. Before,
  it was one only if the two peaks happened to be in the wrong order.

**What did not change.** Nothing about `D`, `Dd` or any other candidate, no
threshold, no gate, no control, nothing the driver does, and not how `D` is
read. For every arm but `Xm` the change can only refuse more. The v1 to v3
files stay as they are, and the 2026-12-21 rows keep their verdict.

**Timing.** A counted lane on 6.12.115 (`e7aa1123`) had started before this
change was written. The rule was written from the rehearsal and the
2026-12-21 rows; of the counted lane only the log of exit codes was seen, and
that afterwards. The change applies to every v4 lane alike.

## Added on 2026-12-23, after counted rows had been seen: the host's load

**What was seen.** The counted lane of `e7aa1123` on 6.12.115: 24 of its 40
rows. The load of the host, which another project used, went from 1.7 to 16
within it. Its last three rows were invalid, the prober having fallen up to 178
ms behind its clock, and the lane stopped by its own rule.

**The rule** is [#193's](2026-12-22-issue193-contract.md), under "The host's
load": a lane is void if its log shows the host above the limit or has a gap,
whatever its rows say. For this contract it means:

- "One counted lane per kernel" is one lane that is not void.
- A void lane is **moved aside, not resumed**. The next one starts in a new
  directory with its first row, its own calibration included. None of its rows
  is taken over.
- **The manifest stays valid** for the next lane if the three binaries and the
  boot are the same, which the lane script checks against it before the first
  row. It is still committed once, and before the first row of any lane. With
  other binaries or on another boot there is no further lane on this manifest.
- The stop rules stay as they are. A lane that is not void and was stopped by
  three invalid rows in a row is not resumed and not repeated. One that ran out
  of its 57 minutes is resumed as before, under the same log, which goes on
  between the two holds.
- The uncounted smoke row is not repeated.

**What did not change.** No threshold, no gate, no control, nothing the driver
or the verifier does, and not how `D` is read.

## Not claimed

As in v3, for two arm64 guests of one host. Not x86_64, not release
qualification, not a deadline guarantee.
