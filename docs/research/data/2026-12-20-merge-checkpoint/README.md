# Integration checkpoint: #174/#181, #183/#186/#172, #190, #176 on ec2db20

Local staging branch `merge/zl4-checkpoint-174-183-190`, cut from local
integration `ec2db20`. Ordered `--no-ff` merges, one commit each:

| # | Merge commit | Second parent | Content | Conflicts |
|---|---|---|---|---|
| 1 | `fbea4cb` | `734c9f3` | #174 pidfd harness + #181 cells (verified on z149-next) | none; tree byte-identical to `734c9f3` |
| 2 | `09abbaf` | `c7513ba` | #183 credit turns + FIFO predicate, #186 wildcard identity, #172 transactional replacement | `.gitattributes` (union); **semantic**: see below |
| 3 | `119bc9d` | `e5454a3` | #190 inherited listeners | `.gitattributes`, `src/main.zig`, `src/worker.zig` |
| 4 | `94a6f99` | `3f985d2` | #176 staged worker startup | `.gitattributes`, `src/main.zig`, `src/plan.zig` |

No PR merged. #162, #164 and #177 history is absent (`293dd2f`, `91636a3`,
`a71671e`, `4ca9552`, `f091af3` are not ancestors). `udp.replaceSession` has
no product caller: no movement default. No ADR, policy or configuration
default changed.

## Resolutions

* **Merge 2, semantic.** Textually clean, but `Plan.reportCell` (#181) still
  called `udp.requestRoom(buffer_size)` after #186 made it
  `requestRoom(buffer_size, reach)`. The unit suite compiled and passed (lazy
  analysis); only the executable failed (`src/plan.zig:160`, first attempt
  `7309c4f`, discarded and never pushed). Fix: the cell line names the
  smallest request room among the cell's UDP listeners, so it agrees with the
  per-listener line (`zl4.conf.example`: both say 32696 for `0.0.0.0:5300`;
  bound listeners still say 4052 at `buffer_size 4096`).
* **Merge 3.** `Listener` keeps #186's `reach`, `said_unreported`,
  `initReceive` and #190's `borrowed` (field placed before the method).
  `settle` keeps #190's `noteWithdrawn`; `controlEnded` keeps the credit-turn
  comment. `run` releases the inherited descriptors if starting fails and
  after the workers took their references, and still reports what was
  acquired (#181).
* **Merge 4.** `Workers.start` → `Workers.stage` (#176), keeping the inherited
  release on a refused stage and after staging (each staged worker holds its
  own reference until activated or abandoned; `deinit` closes, never shuts
  down), `reportAcquired` (#181), and `activate`'s explicit partial count.
  The plan module comment keeps the #181 cells paragraph.

## Lab and method

Trusted lab of `/tmp/explore-zl4-167/live.md`. Both guests were checked
before each run: z156-floor `6.12.115+deb13.1-cloud-arm64`, boot
`7d8c4f7b-e26b-4c53-a16b-7c985cfe129b`; z149-next `6.18.68-061868-generic`,
boot `ee87f85e-cbb3-4693-b763-9cfcd5366afc`. Zig 0.17.0, `-j1`, fresh scratch
per run, each build and test under one guest-exclusive
`flock -x -w 1200 /tmp/zl4-167-timing.lock` per script with no nested lock
(runners get `ZL4_TIMING_LOCK=none`; `credit.sh` and the #172 runner take
the lock once per row or invocation with no outer lock). Every proxy runs
in a fresh `unshare -n` namespace as uid 501 without groups or capabilities
under a watchdog. Scripts: `scripts/`, plus the record lanes
`../2026-12-20-issue190/lane.sh` and `../2026-12-20-merge-174-181/scripts/lane.sh`.

## Results

`119bc9d` (merges 1–3), binary z156 `41aaf687…2927e`, z149 `b2765c56…fef12`:

| Check | z156-floor | z149-next |
|---|---|---|
| fmt, release build (`09abbaf` also builds) | ok | ok |
| Full unit suite (Debug, `zig build test -j1`) | 35/35 steps, 1483/1581 passed, 98 skipped | Release: 35/35, 1489/1581, 92 skipped |
| #190 `listener_withdrawal` | | 21/21 |
| `endpoint_claim` / `plan_wire` | | 16/16 / 28/28 (twice: #190 lane and #181 lane) |
| #181 `cell_wire`, runner_check, cell pick, #175 nofile | | 24/24; pick, pick cpu3, reuse, orphan pass; 0 wrong picks in 80 trials; nofile 2/2 |
| #189 control retirement (3 rounds), #168 small, #188 refusals and accounting, #169 health | | 0 violations / 0 precondition failures; all exit 0 |
| #186 gate (unchanged `udp_reply_identity`) | 715/715, 0 invalid, all phases; blocked and option denials exit 0 | |
| #183 focused, candidate only (22 m4 cases + 2 forty-listener zero rows) | 24/24 exit 0, 0 violations | |

`94a6f99` (all four merges), binary z156 `9185b307…9db055`, z149 `8096fcf0…5a57`:

| Check | z156-floor | z149-next |
|---|---|---|
| fmt, release build | ok | ok |
| #176 `staged_start` | 6/6 | 6/6 |
| #190 `listener_withdrawal` | 21/21 | 21/21 |
| `endpoint_claim` / `plan_wire` / #181 `cell_wire` | 16/16 / 28/28 / 24/24 | 16/16 / 28/28 / 24/24 |
| Full unit suite (Debug) | 35/35 steps, 1495/1593 passed, 98 skipped | 35/35 steps, 1501/1593 passed, 92 skipped |

#172 adapter, reproducible on the pinned tree without candidate history:
`combined.diff` (SHA256 `916f1fc9…764d063e`) applies to `cc64c05` and gives
`src/` tree `c171dc70…bf3c31cf`, as recorded; `adapter/reproduce.sh` matches
22/22 files for both `4ca9552` and `f091af3`; the driver equals `cc64c05`'s.
Wire runs (`issue172/`, `run172.sh` = the record's `combined/run.sh` with
output and guest directories moved), every row status 0, no errors, no
absent series:

| Run | z156-floor | z149-next |
|---|---|---|
| held adapter `wire` (`cc64c05` + `combined.diff`): full-first, nonfull-first, connect-failure | 3/3, `e107d164…0a825` | 3/3, `dc9b5d1a…a167de` |
| product `pin` on `94a6f99` (no movement) | 2/2 pinned, `e3d77f66…e42b4` | 2/2 pinned, `c942fa33…a5e741` |

Digests differ from the record because `-Dcommit=<label>` is part of the
binary; the record says so.

## Limits

* Two arm64 guests only; no x86_64, NIC, Issue 77, release qualification or
  policy decision. #183 rows are candidate-only (no ABBA baseline rerun).
* Skipped unit tests were not individually inspected. Per guest the skip
  count is unchanged from `119bc9d` to `94a6f99` (98 on z156-floor, 92 on
  z149-next); the passed count grew by the #176 tests.
* The `endpoint_claim` passes here (16/16 on every run) say nothing about
  the cause of the historical #175 timeout.
* z156-floor's disk reached 100% from accumulated lab scratch during this
  run; one lane and one #172 attempt failed to start with ENOSPC and were
  rerun after deleting only Zig caches inside this run's own scratch.
