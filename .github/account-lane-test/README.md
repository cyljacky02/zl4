# One test.yml lane, captured from real Zig 0.17 output

`account-lane-test.sh` reads this lane through `account-lane.sh`, the one
module in CI that reads Zig's test output (#126). A change to Zig's output,
or to how the module reads it, then fails the self-test locally instead of
on a lane.

## Source

test.yml run 41395176311, lane `test (6.12.115, debug)`, at `34c8ea0` on
2026-11-02: Zig 0.17.0 on kernel 6.12.115, in a virtme-ng guest. Each log is
from that run's artifact `correctness-6.12.115-debug`, byte for byte;
`.gitattributes` keeps it so.

| File | Written by |
|---|---|
| `all-suites.log` | All suites, `zig build test --summary all`, with the diagnostic headings Zig prints before its build summary |
| `direct-lane.log` | the direct run: each suite All suites built, run again after a `== <path>` line, with tests that print before their result |
| `worker-4.log`, `slot-mask-4.log`, `benchmark.log`, `attempt-store.log` | the Required steps' `zig test` runs, in the four-slot layout |

`expected-skips.tsv` is the expected set the lane was accounted against:
the 88 build-disabled rows of `.github/expected-skips.tsv` at `34c8ea0`, and
that commit's `SKIP_ALLOW_6_12` from test.yml as its one kernel-line row.

## What the self-test requires of it

- On its own kernel line, the lane passes with the verdict the run printed:
  `Run directly: 819 tests, 94 skips; 88 build-disabled, 6 allowed for this kernel line.`
- Read as a 6.18.60 lane, it fails on its six static NAPI skips alone.
- Replayed from stand-in suites, the direct run reproduces `direct-lane.log`,
  except for the lane adapter's first line and the cache's path.
- Each Required log passes with its step's expectations in test.yml.

## Recapturing

After a Zig upgrade, or a change to what a lane prints:
1. download a green run's artifact:
   `gh run download <run> -n correctness-<kernel>-<optimize>`;
2. replace the logs here, and `expected-skips.tsv` with the set that run was
   accounted against;
3. update the source above, and the verdict and expectations in
   `account-lane-test.sh`.
