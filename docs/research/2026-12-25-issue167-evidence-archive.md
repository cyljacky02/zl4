# The archive of #167's experimental evidence

The raw records behind #167 are no longer in the tree. On 2026-12-25 the owner
decided that they leave the pull request's final diff and that an archive that
can be traced stays ([decisions](../agents/decisions.md)). This is its index.
It names what was measured, with which build, where, and what came out, failed
and unmet results included. Nothing was measured again for it.

## Where it is

Commit `f2a351e7a666c0f6f355444ec8a041c42096b85b`, on `origin` as the branch
`cyljacky02/cell-167-candidate6`, and an ancestor of #167's branch: history was
not rewritten. The 35 directories below, 6,759 files, lie there under
`docs/research/data/` with the tree hashes given, and those are the hashes they
had when they were removed.

```sh
git fetch origin cyljacky02/cell-167-candidate6
A=f2a351e7a666c0f6f355444ec8a041c42096b85b
D=docs/research/data/2026-12-20-issue168
git rev-parse "$A:$D"                     # the tree hash of the table
git show "$A:$D/README.md"                # one file
mkdir -p /tmp/archive && git archive "$A" "$D" | tar -xf - -C /tmp/archive
```

A path `docs/research/data/2026-12-2...` in another document, in a commit or in
an issue is a path in that commit. So is a test driver that this tree no longer
has, `test/wire/cell_budget.py` for one, and a record's replay commands expect
the tree of the commit they name.

## The records

Taken from each directory's README; "not stated" where it does not say. The
kernels are 6.12.115 (Debian, the kernel floor) and 6.18.68 (mainline), each
one arm64 virtual machine. No wire row here ran on x86_64 or on a NIC, though #173's
record also names unit suites that did run on x86_64. None is a release
qualification.

| Directory | Tree | Files | Question | Commit measured | Kernels | Result |
| --- | --- | --- | --- | --- | --- | --- |
| `2026-12-20-cell-181` | `08c22b0d9745a51a161490deb6938b8168134b3a` | 167 | Does zl4 declare service cells and report the resources it asked for, estimated and acquired as the system sees them (#181)? | `749ecd8` (6.12), `4bde01c` (6.18) | 6.12.115 and 6.18.68, arm64 | Baseline `8dfb1d2` failed all 18 cases; then 18/18, and 24/24 with the follow-up cases. Three mutants failed the cases for them. Cells were declared there, not enforced. |
| `2026-12-20-cell-8dfb1d2` | `d191aab3484313552716b47b22c2fa60a19d1108` | 39 | Do the first five merged slices (#168, #174, #188, #189, #192) hold together on one build? | `8dfb1d2` | 6.18.68, arm64 | Every row as expected, planted negatives included. No 6.12, no x86_64, no unit suites. |
| `2026-12-20-credit-turns` | `1ca2010fd4d145953d3702e56eccf27e28094498` | 31 | Does returned buffer credit give a parked receive its turn (#183)? | `3fbc24d`, `2b3ab0a`; follow-up `672fc02` | 6.12.115, arm64 | Baseline failed every pressure row with free credit and a burst but one (a live burst that did not exhaust the arena); the fix met 44/44 twice. The follow-up bounds a lap at 32 re-arms, which the first fix did not. |
| `2026-12-20-issue168` | `700bee63a2be25679ccbdfe01ab27970ce9b87cb` | 12 | Is a UDP flow without a source port refused, with no phantom session (#168)? | `50be605` | 6.12.115 and 6.18.68, arm64 | Baseline `dba2290` failed 4/4 on each kernel; the fix passed 4/4 on each. The mutant that blames the backend was caught. |
| `2026-12-20-issue169` | `845363da73b8082ab879c29701f206e983bc665d` | 293 | Is a local failure kept from counting as the backend's in health checks (#169)? | `226486f`, `db506a0`, `d2ea54c` | 6.12.115 and 6.18.68, arm64 | Baseline logged an answering backend DOWN; the fix passed. Attempts that failed through the driver are kept. |
| `2026-12-20-issue170` | `84971b0d334242125629603b10ea39ba473736ad` | 736 | Does every due backend get a health check in bounded time (#170)? | `93e633b` | 6.12.115 and 6.18.68, arm64 | Baseline never probed 29 answering backends past position 256; the merged fix passed on both. Earlier #169 `evidence` rows failed through the driver. |
| `2026-12-20-issue170-clock` | `f9acdea71145496acaac9e9ea76b85387dd0d466` | 355 | Is a check judged by when the backend answered, not by when the checker looked (#170)? | `1e67ab1`, `0d1b726` | 6.12.115, arm64 | Baseline failed `late` 9/9 and `paused` 8/8; the naive fix failed `paused` 6/6; the fix passed all. A backend that sends first could still be judged late: see the next row. |
| `2026-12-20-issue170-honesty` | `bccb023871f871965c44ae6ec2daad61c88a5779` | 264 | Are an unreadable socket error and a late look at a greeting backend unknown, not a pass or a fail (#170)? | `2dcedd3` | 6.12.115 and 6.18.68, arm64 | The `greeting` row and three unit tests failed before; the fix passed 11/11 (6.18) and 7/7 (6.12). An unreadable error is shown by unit tests only. |
| `2026-12-20-issue171` | `39370f2b3e3cbdeeb0c0ac1c87441760d6cb4857` | 2480 | Do a cell's funded health checks go on when UDP data holds every descriptor and port (#171)? | `82aa1d7`; follow-up `05ae888` | 6.12.115 and 6.18.68, arm64 | Baseline failed every funded row and unfunded rows starved as they must; the fix passed. The follow-up fixed slots taking the plan's own ports and a spinning stats accept. |
| `2026-12-20-issue172` | `0d6465c5da07df2def9054ce626ea036ae71b667` | 175 | Is a UDP binding replaced as one transaction, or kept (#172)? | adapters `f091af3`, `cc64c05` | 6.12.115 and 6.18.68, arm64 | Movement test adapters only: the product moves no flow. The adapter passed 6/6 and the earlier candidate `4ca9552` failed 4/4. Three mutants passed at the wire; unit tests caught them. |
| `2026-12-20-issue174-runner` | `1180eab0969844f3d05e910d21e2b422a806575e` | 146 | Does the wire runner signal zl4 and not one of strace's children (#174)? | tree `72ce168`, runner `b85b06c` | 6.12.115 and 6.18.68, arm64 | The old runner picked wrong in 26 of 40 pinned rounds on 6.12 and in 1 of 80 on 6.18; the new one never. |
| `2026-12-20-issue175-merge` | `307cd9df5fbf6ca4380f6b3e552346ce227bd243` | 9 | Does a start whose soft descriptor limit is below its number of endpoint claims succeed (#175)? | `0d4a600` | 6.18.68, arm64 | Merge `c28b730` refused it; the fix serves 48/48 ports. One `plan_wire` row was killed after 8 s and is attributed to no cause. |
| `2026-12-20-issue175` | `968a09034990cdaa93929e3b5d99b3291b3a894d` | 55 | Is a second zl4 on the same endpoint refused before it binds (#175)? | `568c1d0` | 6.12.115 and 6.18.68, arm64 | On baseline `8dfb1d2` a second run took part of the traffic in several cases; the candidate refused it with none of the first run's clients disturbed. A process that takes no claim can still join, and that is recorded. |
| `2026-12-20-issue176` | `b0349d3c15c2cabaa22366bd3225a02b0911b212` | 106 | Does a start that is refused forward nothing (#176)? | `272c2dc` | 6.12.115 and 6.18.68, arm64 | Baseline `254decb` 0/6, candidate 6/6 on each kernel. A client of a refused start still sees a reset, not a refusal. |
| `2026-12-20-issue182` | `6f4a4771151d8968c2d2377a1c1330fc511f408b` | 628 | Do enforced cells bound what a busy service holds, so that a quiet one is served (#182)? | `de08aec`; follow-up `fdca29e` | 6.12.115 and 6.18.68, arm64 | Quiet service 12/12 with a budget and 0/12 without. In the follow-up 11 of 12 static requirements passed as written; `retire-on` failed by its driver's demand and passed in a recheck of the same binaries. |
| `2026-12-20-issue184` | `18714db06d4695991858691163662ea8bdf880b4` | 29 | Which way to keep unsent UDP replies protects quiet work at what cost (#184)? | `14ddf33`, `ed6e3e2`, `62f2ca5` | 6.12.115 and 6.18.68, arm64 | **Unmet:** no arm cleared the frozen CPU rule in all three sessions. An earlier claim that `D`, `Dd` and `X` qualify was corrected. All 24 rows without an enforced cell missed a protected deadline. |
| `2026-12-20-issue186-wire-gate` | `c2663648a8592c23dbe8280ff7388fcc8a2c9ca2` | 181 | Do whole datagrams reach the right peer from the address the client used (#186)? | `f77cd5f` | 6.12.115 and 6.18.68, arm64 | Integration `6b446b5` failed 148 of 691 checks and #164's head failed under pressure on 6.12; `f77cd5f` passed 715/715 on each. |
| `2026-12-20-issue188` | `e30e1ec8fba032542ab2b315adb152d530b4782f` | 19 | Is every UDP datagram accounted for by direction and reason (#188)? | `e41f081` | 6.12.115, arm64 | The earlier partial change failed all eight rows; the final rows passed on the kernel floor. The 6.18 guest stopped answering before the final build. |
| `2026-12-20-issue189` | `fc31f031258c0f3ae316bf3834d3db11a2cfe7f2` | 20 | Does a stopping worker retire its control operations before it exits (#189)? | `fcef443`, `34b68f8` | 6.12.115 and 6.18.68, arm64 | Integration `3b9f78d` 50 violations in 60 rows, the fix none in 60, on each kernel. |
| `2026-12-20-issue190-coverage` | `471ad102fd54d4774ebb1bc1a0f89a69035b3e70` | 20 | Is an inherited listener that differs from the plan refused (#190)? | `ad61f09` | 6.18.68, arm64 | The RED build `61d5304` served sockets it should have refused; the candidate passed 21/21. The claim suite was 15/16 with the old runner and 16/16 with the new one. |
| `2026-12-20-issue190` | `d0bb4eb8d8047230c37956622c090998503d5051` | 530 | Can a run withdraw a borrowed listener without damage to its holder or successor (#190)? | `ae1214b`, `090ffac`, `3a25e3a` | 6.12.115 and 6.18.68, arm64 | Baseline had no borrowed listeners and failed or could not run those cases; the candidate passed. Three mutants were caught. |
| `2026-12-20-merge-174-181` | `466c5aa3dae45464042f5b5e6c3eddd2867246bd` | 43 | Do #174's runner and #181 work once merged? | `2535dc4` | 6.18.68, arm64 | The plain merge `4ffc3f6` made 5 of 5 descriptor cases errors; fixed, then 24/24, 28/28 and 16/16. |
| `2026-12-20-merge-checkpoint` | `db3d66f83e2eb88238fa1a5f718c3bed9608b597` | 82 | Do #172, #174, #176, #181, #183, #186 and #190 hold together? | `119bc9d`, `94a6f99` | 6.12.115 and 6.18.68, arm64 | Every suite run passed. One merge compiled and passed its units but failed as a program, and was fixed first. #183 ran without its baseline. |
| `2026-12-20-plan-174` | `5e2b7a471fb93bd2b17ba2c4874b9a5eae4e6269` | 47 | Do `-t` and a start refuse the same contradictions before any bind (#174)? | `28bb65c`, `001486e`, `c58cb7a`; 6.18: `7574c85` | 6.12.115 and 6.18.68, arm64 | Baseline `dba2290` failed 13 of 27; the candidate passed 28/28 on 6.12. On 6.18 it had 26 passes and `plan_only` failed by the driver's wording, not run again there. |
| `2026-12-20-release-gate` | `0371101a3697c040548d38dea5e6910b398fa1e3` | 131 | Does the release gate accept only complete evidence of the very binary (#192)? | `ad7362a`; follow-up `8adbc6e`, `9cdda29` | 6.12.115 and 6.18.68, arm64 | The lab receipt was accepted; the defective proxy, other binaries, other revisions and a harness out of descriptors were refused. It never qualified a release. Its fixtures moved: see below. |
| `2026-12-21-issue184-matched-cost-v2` | `c6aa9a40ad75fdce21307419d1e271dc8ca112f0` | 1 | The frozen inputs of the second version of #184's cost comparison | `0b4d138` | 6.18.68, arm64 | No README, no result: a manifest only. By contract v3 its smoke row was invalid by its prober's timing. |
| `2026-12-21-issue184-matched-cost-v3` | `1b2260ed1382953249d8f4be1c83f2df4230c945` | 2 | The same comparison, third version: what do the arms cost at matched load? | `0b4d138` | 6.18.68, arm64 | Valid. `D`, `Dd` and `X` qualified and `B`, `T0`, `T` and `Td` failed. **No single recommendation**: `D` had more useful bytes, `Dd` more useful datagrams. |
| `2026-12-21-issue184-matched-cost` | `932712d627573dcfc38a9d9a60e6fba0a383f977` | 13 | The same comparison, first version | `0b4d138` | 6.18.68, arm64 | **No counted row.** Its noise rule could not be met on that guest even without a proxy; the one smoke row is invalid. |
| `2026-12-21-issue189-drain-wake` | `61c38e3d318afc2fa20a1294016d118e2140bb0a` | 33 | Does a drain wake for a deadline that has passed and for a refused cancel (#189)? | `b49a2ae` | 6.12.115 and 6.18.68, arm64 | `634b628` failed `window_long` 3/3 with `WorkerUnsettled`; the fix passed 5/5. The passed deadline is shown by unit tests only. |
| `2026-12-21-issue189-tick-grace` | `788b7ed0d58e01b7391e18826bca85b1bf302b7e` | 82 | Is a relay closed at `drain_timeout` when the tick is longer than the grace (#189)? | `3c10874`, `664a8b4` | 6.12.115 and 6.18.68, arm64 | Integration failed `held` 8/8; the fix passed it 8/8, and 5/5 merged. The first fix `e78d570` hung and was replaced. |
| `2026-12-22-issue172-tip` | `5bc98674ba34392967d7d62181150385b84d1270` | 4 | Does the move transaction still hold on the current source (#172)? | `2d7eeeb`, on a movement test adapter | 6.12.115 and 6.18.68, arm64 | Adapter 3/3 moves and 15/15 refusals, product 2/2 pinned, on each kernel. Every one of 22 checks fails under at least one of 13 mutants. |
| `2026-12-22-issue173` | `386a747e33aca2d90168e9563a583cddecc090d4` | 1 | Can a UDP move hold the capacity it needs in advance (#173)? | `3770304` | 6.12.115 and 6.18.68, arm64 | Adapter 38/38 and product 1/1 on each kernel; the product refuses the directive. Eleven mutants failed on 6.12. In 5 of 16 rows with one free port a backend got no check in a second. |
| `2026-12-22-issue187` | `f7149aeec673ba04b238088a7ef29c0446582e4f` | 5 | Does a source port rest before it serves another flow, and is a retiring binding accounted for (#187)? | `2b28235e` | 6.12.115 and 6.18.68, arm64 | Final rows passed on both. Two early `recovery_capacity` rows failed, one with no cause found, and an early unit lane on 6.18.60 failed one test with no cause found. The few-free-ports limit was not enough and was changed on 2026-12-23. |
| `2026-12-22-issue193` | `db56fc56d4b358be45b2d8d19849d0fbf45225de` | 17 | The tools of the comparison and of the candidate's arm64 sets (#193) | not stated | not stated | Tools only: "Nothing here is counted yet." They moved: see below. |
| `2026-12-24-lo-qdisc-reset` | `ee9d7be0223b3e86cdf955b6a7284591ab9c48fc` | 3 | Why did one relay of `release_lag_8000` close without its echo in the acceptance of `4ab9e8b9`? | `4ab9e8b9`, and no proxy at all | 6.12.115 and 6.18.68, arm64 | On 6.18.68 a qdisc on loopback alone gives resets (684 of 2.7 million connections) and with packet steering none; 6.12.115 showed none. That the counted row was this is likely, not shown. |

## The two judged candidates

By [#193's contract](2026-12-22-issue193-contract.md). Both verdicts stand:
neither row was excused, and no criterion was relaxed after its result.

| Candidate | Verdict | For |
| --- | --- | --- |
| `4ab9e8b90b06f47e8eeed85b09aff0c9dac01248` (`cyljacky02/cell-167-candidate5`) | **NO-GO** | one row, `stop_deadline` `release_lag_8000`, arm64 6.18.68; `2026-12-24-lo-qdisc-reset` above is what was found out about it |
| `f2a351e7a666c0f6f355444ec8a041c42096b85b` (`cyljacky02/cell-167-candidate6`) | **NO-GO** | only #184's row `D-b3` |

Their raw acceptance packs are not in the repository, because of their size: the
maintainers keep them outside it. The manifests that #184's contract v4 names,
`docs/research/data/2026-12-22-issue184-matched-cost-v4/`, are not in the archive
commit either: they were committed after each candidate, on the maintainers'
records branches, which were not on `origin` on 2026-12-25.

## Where the scripts are now

| What | Now | In the archive |
| --- | --- | --- |
| The comparison with NGINX: its laboratory, plan and analysis | [`bench/compare/`](../../bench/compare/README.md) | `2026-12-22-issue193/` |
| Building the candidate, its arm64 sets, the host's load | `build.sh`, `arm64.sh` and `hostload.sh` there | `2026-12-22-issue193/` |
| The verdict on a candidate | `.github/qualify.py` | the same path |
| The movement test adapter | `test/wire/movement-test-adapter.diff` | `2026-12-22-issue172-tip/` |
| The buffer-credit benchmark (#183) | `bench/wire/credit.py`, `credit.sh` | the same path |
| Fixtures of the release gate's tests: a real receipt, a defective proxy's, one without descriptors | `.github/release-gate-test/` | `2026-12-20-release-gate/` |
| Wire suites | `test/wire/`, run by `.github/process_wire.py` | the same paths |
| Suites and tools that only cells needed: `cell_*`, `recovery_capacity.*`, `udp_retention*`, `udp_matched_cost*` | nowhere | `test/wire/` |
| Lane scripts, mutants and one-off probes of a record | nowhere | in the record's directory |

`bench/compare/` is not the comparison as it was archived: the arm that differed
by a cell alone is gone (its README says what else).

## Documents that name these paths

[#193's contract](2026-12-22-issue193-contract.md) names
`docs/research/data/2026-12-24-lo-qdisc-reset/` and
`docs/research/data/2026-12-22-issue193/`. It is left as it was judged by. The
contracts of #184 and #185, which are history too, point here.
