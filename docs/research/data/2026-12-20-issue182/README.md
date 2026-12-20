# #182 hierarchical resource admission: Process / Wire record

**Follow-up:** [Admission before publication, explicit overload and payload limits](FOLLOWUP.md)
records the integrated `fdca29e` product, including the new RED controls.
The account below is historical. In particular, `refuse_new` does **not**
opt in to send shedding, and an implicit reserve competitor is now refused.

Issue #182 (G2.15 of #167). Branch `cyljacky02/issue-182-hierarchical-admission`,
cut from local integration `ac4757f` (#181 declarations, #188 accounting, #172
transactional replacement, #183 FIFO turns, #186 identity). The product change
is `a044328`; later commits change only tests and documentation. The tree
recorded below is `de08aec`. The branch then merged integration `0fac93e` as
`f7cbd2e`, and `2dcedd3` as `a8febb1`, and was retested after each merge (see
the two "After merging" sections).

## What changed

A cell with `guarantee enforced` now has budgets that bind (`src/budget.zig`,
applied in `src/udp.zig`, compiled by `src/plan.zig`). A UDP send, in either
direction, is admitted only if every level has room:

| Level | Budget | Scope |
|---|---|---|
| flow | `flow_max_pending` (1–64) | one binding |
| listener | `max_buffers`, `max_pending` | per worker |
| cell | `max_buffers`, `max_pending` | per worker |
| shared owner | the arena minus every other cell's unmet `min_buffers` | per worker, every UDP holder including best-effort and implicit cells |
| cell flows | `max_flows`, from before the socket exists until the slot is freed (retiring and replacement bindings included) | process |

What binds is shed whole before it is queued, counted once in
`zl4_udp_rejected{reason="budget"}` and in `zl4_cell_shed{cell,scope,kind}`. An
empty datagram is an operation (`pending`), not a buffer. Each send is charged
after its submission is queued and released by its own final completion, whether
its binding is open or retiring. A new flow over `max_flows` is refused under
`zl4_udp_flows_refused{reason="cell_flows"}`; a move is deferred
(`udp_moves_refused{reason="cell_flows"}`).

**Supported envelope.** The plan refuses everything else with exit status 2,
before any bind: a TCP listener in an enforced cell; `min_flows` in an enforced
cell; `min_buffers` in a run with any TCP listener; an enforced cell with
nothing to enforce; budget directives in a `best_effort` cell or on a listener
outside an enforced cell; zero caps, caps above `buffers`, `min_buffers >
max_buffers`, `flow_max_pending > 64`, and reserves that add up to more than the
arena. A configuration without an enforced cell allocates no budgets and takes
no new branch (`Budgets.active == false`).

**#181 controls versus the requests that are now enforced.** `guarantee enforced`
used to be refused as a whole. Now it is accepted only inside the envelope. The
#181 negative control `guarantee_enforced` (`guarantee enforced min_flows 8`)
remains an unsupported promise. It is still refused with `cell alpha`,
`guarantee enforced` and `not supported`, so `cell_wire` stays 24/24 on both
guests. `max_flows` and `min_flows` in `best_effort` cells are still requests
only, worded as before. When no cell is enforced, the `contention:` line is the
#181 line word for word.

No ADR, default, release profile or overload policy changed. `overload` is still
`refuse_new` only, and #184's copy strategy is not touched.

## Lab and method

The trusted lab of `/tmp/explore-zl4-167/live.md`. Identity was checked before
every lane by `cell_budget_lane.sh`:

| Guest | Kernel | boot_id | Python | Candidate `zl4-de08aec` | Baseline `zl4-ac4757f` |
|---|---|---|---|---|---|
| z156-floor | `6.12.115+deb13.1-cloud-arm64` aarch64 | `7d8c4f7b-e26b-4c53-a16b-7c985cfe129b` | 3.13.5 | `32c449b68f4d54ea9fabab97f110fa9c78e08e76ce2dc6824ecb08ae6b032a35` | `ec5954de61e3ae0eedb7798ecebb837f8a643ad142a5b5e4881c0b6d131030fb` |
| z149-next | `6.18.68-061868-generic` aarch64 | `ee87f85e-cbb3-4693-b763-9cfcd5366afc` | 3.14.4 | `5074ca836636e127347e669dc2f9a06e47b3ea30b8ccaaef5939485f5d861b9b` | `d789f1854a529dc95150b2b49d5d4d1adcd79a448f3d049b6e7f0f85b3393c6c` |

Source tarball `src-de08aec.tar.gz` sha256 `f4736c66…eb7c` (both guests);
driver `cell_budget.py` sha256 `2a938687…dcbcc`. Digests differ between guests
because each binary targets its own kernel (`-Dtarget` is native).

Zig 0.17.0. Each build is `zig build -j1 --release -Dcommit=<id>`, made in the
guest from a `git archive` tarball. One exclusive `flock -x -w 1200
/tmp/zl4-167-timing.lock` covers a whole session (`session*.log`): build, rows,
regression suites. Every inner runner gets `ZL4_TIMING_LOCK=none`, so locks never
nest. Scratch is `~/z167-lab/182-1797772200-22730` on both guests and is kept.

At 21:03 +08, before the first build, z149-next had 432 MiB free (98%) and
z156-floor had 4.1 GiB. Development therefore ran on z156-floor. By 21:51
z149-next had recovered to 7.7 GiB free and idle, and both final lanes ran.

Each row (`test/wire/cell_budget.py`, launched by `cell_budget.sh`) runs as
follows:

- It uses a fresh `unshare -n` namespace under `timeout 90s`, plus a second
  namespace that the driver creates for the slow peers over a veth.
- Only the proxy's side of the veth is shaped (`tbf 1kbit`). Namespace-local
  sysctls keep IPv6 off that veth, and static neighbours keep ARP off it, so the
  qdisc carries only relayed datagrams.
- The proxy runs as uid 501 through `setpriv --clear-groups --no-new-privs`. No
  guest-global setting is touched; the host range still reads `32768 60999`.
- Geometry is `buffers 64`, `buffer_size 4096` and `sq_entries 128` per worker.
  `tick` is 5 s (100 ms where idle expiry matters), so the tick is not a
  recovery path.

**Independent observations.** Each one is compared with the proxy's own series:

- The client sockets check every busy datagram for exact bytes, length 1,200 (no
  prefix), listener, flow, sequence and no duplicates. The quiet backend takes
  receipt times from the kernel (`SO_TIMESTAMPNS`) and checks the session's
  upstream tuple.
- The TCP echo is checked byte for byte.
- `tc -s qdisc` reports the backlog that the relief discards. It is a kernel
  count, and the reconciliation includes it.
- `zl4_bufs_held`, the pre-existing arena gauge, must equal the budget level.
  The new `zl4_cell_buffers_peak` and `zl4_listener_buffers_peak` must agree
  with it.
- The `-t` log and the launch log must agree, and both are recorded.

Every row must reconcile at quiescence: received by peers + shed + qdisc backlog
= offered. Afterwards held and pending must be 0 on the arena gauge, the cell
and the `zl4_udp_pending` ledger. `udp_dropped` must equal the shed count. The
budget series carry no client labels.

## Results (final lanes, `de08aec`)

`python3 summarize.py <rows.jsonl>` prints every number below from the raw rows.

| Row (role) | z156-floor | z149-next |
|---|---|---|
| `isolate1-on`: 1 busy listener, listener cap 32, cell 40 | held 32 (listener scope shed 45); quiet 12/12, oldest 0.103 ms; TCP 0.185 ms; 33 + 45 + 2 = 80 | same counts; quiet 0.405 ms, TCP 0.889 ms |
| `isolate2-on`: 2 busy listeners, each fits its 32, cell 40 binds | held 40 = listener peaks 32 + 8; shed listener 45, cell 70; quiet 12/12, 0.103 ms; TCP 0.159 ms; 41 + 115 + 4 = 160 | same counts; 0.328 / 0.667 ms |
| `reserve-implicit-on`: quiet reserve 16, busy listeners in the implicit cell | held 48, all shed at `reserve` (109); quiet 12/12 | same |
| `reserve-enforced-on`: busy listeners enforced at 40 each | held 48 = 40 + 8; shed listener 37, reserve 70; quiet 12/12 | same |
| `empty-flow-on`: empty replies, `flow_max_pending 8` | pending 8, buffers 0, shed flow/pending 30; quiet and TCP served | pending 8, shed 31 |
| `empty-cell-on`: 4 flows, cell `max_pending 20` | pending 20, shed cell/pending 92 | pending 20, shed flow 23 + cell 71 |
| `up-on`: client→server, backend behind the veth, listener cap 24 | held 24, shed 51; quiet 12/12; TCP 0.254 ms | same counts |
| `isolate2-w2-on`: 2 workers, 16 flows | held 80 = 2 × 40, cell peak per worker 40; quiet and TCP served; 81 + 231 + 8 = 320 | same |
| `flows-w2-on`: `max_flows 4`, 2 workers, 8 clients | 4 admitted and echoed, 4 refused `cell_flows`; 0 after idle expiry; the 4 refused clients then admitted without a restart; peak 4 | same |
| `retire-on`: `max_flows 1`, a binding expires with 8 replies pending | after expiry: flows 1, cell held 8 = arena held 8; a new client is refused (1); after the replies complete: flows 0, held 0, and the new client is admitted and echoed | same |
| Counterexamples, `--budget off` (best effort): isolate 1/2, reserve ×2, up, 2 workers | arena saturated (64 or 128); quiet 0/12 with oldest wait ~1.1 s (the whole window); TCP stalled; zero loss after relief | same, except one z149 baseline `isolate2-w2-off` row that was **invalid** (119 of 128 held: the hash put 3 flows on one worker) |
| Controls, `--budget off`: `empty` ×2, `flows`, `retire` | best effort keeps 38–114 empty sends pending (no operation cap), admits 8/8 flows, and admits the new client while a retiring binding exists | same |

**Continued pressure (`--stream 1000`, `stream2.jsonl`).** These rows use the
same binaries and driver `57d6ca3` (sha256 `bbf644ef…`). Each busy listener keeps
receiving about 1,000 datagrams/s for the whole 1.1 s window. A second quiet
burst of 12 is sent halfway through. On both guests, `isolate2`, `reserve`
implicit, `up` and the 2-worker `isolate2` all pass:

- The busy cell stays at exactly its budget (40, 48, 24, and 2 × 40).
- 2,419–2,547 datagrams are shed and counted, and the reconciliation is still
  exact.
- 24/24 quiet requests arrive, the oldest after 0.08–0.32 ms, and the TCP
  exchange takes 0.15–0.66 ms.

The best-effort `isolate2-off` row starves the quiet listener (0/24) and the TCP
exchange. It also relays only 392–433 of about 2,490 offered datagrams, and the
rest are lost with no counter in the scrape. The candidate's budgets turn that
silent loss into counted shedding. That is an observation about best effort,
not a #182 requirement.

**Baseline `ac4757f`, RED with the same final driver, on both guests.** All 10
requirement rows fail, because `zl4 -t` refuses the configuration (rc 2: `guarantee
enforced … not supported`). The best-effort counterexamples are identical to the
candidate's: quiet 0/12 and TCP stalled with the arena full. The first RED runs
(`*/red2-ac4757f`, z156-floor only, an earlier driver) say the same.

**Mutants: z156-floor, final driver, one targeted row each, all FAIL as they
should.**

| Mutant | Row | Failure |
|---|---|---|
| no cell-level buffer check (`444cb9f6`) | `isolate2` | two compliant listeners hold 32 + 32 = 64: quiet 0/12 and TCP stalled. This is the parent-budget counterexample the issue asks for |
| no reserve (`daaca5f0`) | `reserve` implicit | held 64, quiet 0/12, nothing shed |
| flow credit released at close, not at free (`e0b9a182`) | `retire` | the retiring binding is not charged (`zl4_cell_flows 0`), nothing refused |
| empty replies skip the budget (`5d4c02f1`) | `empty` cell | 112 empty sends pending against a cap of 20, nothing shed |

**Regression, both guests, final tree.** fmt clean. Full unit suite, Debug, 35/35
steps: 1555/1653 passed with 98 skipped on z156-floor, and 1561/1653 with 92
skipped on z149-next. Other suites:

- #181 `cell_wire` 24/24, `guarantee_enforced` included.
- #174 `plan_wire` and #176 `staged_start` exit 0.
- #188 `udp_local_refusals` (its reason tuple now includes `cell_flows`) and all
  8 `udp_accounting` cases exit 0.
- #168 `udp_source_exhaustion small`, #172 `udp_move_transactional --wildcard
  --pinned` and #183 `credit` (burst stop, fair 8 waiters, zero) exit 0.
- `zl4 -t` exits the same on candidate and baseline for `zl4.conf.example` and
  all 14 `bench/conf` files (15/15).

New supporting tests:

- Plan / Admission (`plan.zig`): the envelope is compiled into budgets, and 15
  refusals and 3 edge acceptances are checked.
- `budget.zig`: the admission rule alone.
- Worker Dispatch (`worker.zig`): the real ring with forged completions. A whole
  shed leaves its buffer back and queues nothing. Empty datagrams count against
  `max_pending`. A second client is refused under `cell_flows`. A retiring binding
  stays charged until each send's own completion and its close, after which the
  refused client is admitted.
- `metrics.zig`: the series are bounded and absent when no cell is enforced.

## After merging the latest integration (`f7cbd2e`)

While this work was in progress, local integration moved from `ac4757f` to
`0fac93e`. That brought #170: health clock correctness, and an intentionally RED
#170 honesty test commit. `f7cbd2e` merges it. The conflicts were the
`Registry.bodyBytes` sizing, which keeps both the #182 budget series and #170's
per-listener health series, and `.gitattributes`, where both sets of entries are
kept. `src/budget.zig` and `src/udp.zig` merged without a conflict. Binaries:
z156-floor `ccb3544e…eb108`, z149-next `b7d2aa75…c4c65`. Both guests have the
same kernels and boots as above. `session5.log` and `merged-f7cbd2e/` hold the
records.

- **#182 lane:** all 10 requirement rows pass on both guests. The best-effort
  counterexamples fail as before, and the controls pass.
- **Continued pressure** (`merged-f7cbd2e/stream.jsonl`): `isolate2`, `reserve`
  and `up` pass on both guests. The 2-worker stream row passes on z156-floor.
  On z149-next it failed the driver's old equality check: the cell held 72, not
  80. Each listener's peak was 32 and the cell's 40, so one worker held flows
  from only one listener and stopped at that listener's cap, which is correct
  hierarchical behaviour. The driver (`ff4f586`) now requires, with several
  workers, that the aggregate not exceed the budget and that the cell cap bind on
  some worker. Rerun under that rule (`merged-f7cbd2e/w2.jsonl`), 2 stream and 2
  static 2-worker rows pass on each guest. The failed row is kept.
- **Unit suite:**
  - The merged tree fails only #170's RED health tests, which the integration
    tip also fails. A control run of the suite on `0fac93e` alone is in
    `integ-0fac93e/failed.txt`.
  - The failing set is #170's three or four `health.test.*` "late look" tests.
    `a handshake completed in time is a pass however late this thread looks` is
    flaky in both trees: it failed on integration but not on the merge on
    z149-next, and the other way round on z156-floor.
  - Every #182, plan, worker, udp and metrics test passes. Summary lines: 1572 of
    1689 on z156-floor (98 skipped, 19 failed, all #170 health) and 1579 of 1689
    on z149-next (92 skipped, 18 failed).
- **Regression suites:** fmt clean. All exit 0: #181 `cell_wire` (24/24), #174,
  #176, #188 (refusals and all 8 accounting cases), #168 small, the #172 pinned
  mode and the three #183 credit rows.

## After merging integration `2dcedd3` (`a8febb1`, the branch tip)

Integration moved again during the retest, to `2dcedd3`: the #170 honesty fix,
in `health.zig`, `sys.zig`, `upstream.zig` and a health driver. `a8febb1` merges
it without a conflict. Binaries: z156-floor `fd8969bd…1696e`, z149-next
`42cdbd80…92921`. `session6.log` and `merged-a8febb1/` hold the records.

- **Unit suite, now fully green on both guests:** 35/35 steps; 1597/1695 passed
  with 98 skipped on z156-floor and 1603/1695 with 92 skipped on z149-next.
  The `2dcedd3` control alone is green too.
- **Regression suites:** fmt clean. All exit 0: #181 `cell_wire` (24/24), #174,
  #176, #188 (refusals and 8 accounting cases), #168, the #172 pinned mode and
  the three #183 credit rows.
- **#182 lane, z149-next:** all 10 requirement rows pass.
- **#182 lane, z156-floor:** 9/10 pass. `retire-on` held 6 buffers, not 8,
  because its 20 replies arrived in one intake batch, all judged before any send
  completed. Its own checks passed: the retiring binding was charged (flows 1,
  cell held = arena held), and the new client was refused, then admitted once
  the replies completed. The buffer level in that row is a property of timing,
  not of the budget, so the driver (`83804fd`) now records it instead of
  requiring 8. Rerun under that rule (`merged-a8febb1/retire.jsonl`): 3/3
  `retire-on` pass on each guest, including a row whose level was 5, and the
  best-effort control passes. The early-release mutant still fails under the new
  driver (`mut-early-flow-release/rows-d83804fd.jsonl`). The failed row is kept.
- **Continued pressure** (`merged-a8febb1/stream.jsonl`): `isolate2`, `reserve`,
  `up` and the 2-worker row pass on both guests: 24/24 quiet, TCP served, exact
  reconciliation.
- Counterexamples and controls are as before on both guests.

## Gaps and limits

- **TCP is outside the enforced envelope.** It is refused, not approximated. The
  TCP exchange here is protected only because the busy cells are capped. A TCP
  relay is still bounded only by `recv_high`, and deferring a TCP receive at a
  cell budget is future work.
- **Siblings in one cell share first-come.** In `isolate2` the first listener
  took its full 32 and the second got 8. Fair shares inside a cell's budget are
  not implemented.
- **Buffers and sends are budgeted per worker.** Only `max_flows` is
  process-wide. The kernel's hash still picks the worker.
- **The protection is a turn, not a kernel reservation.** A datagram that is
  then shed still took a buffer from the shared ring until the next flush. A
  burst can therefore momentarily empty the ring, and a protected receive then
  waits for the next turn (#183). In these rows the quiet listener waited at most
  0.41 ms, on loopback with fast backends. That is not a latency claim.
- **Some resources are not charged.** Kernel socket and qdisc memory are not
  charged (each relief discarded 2–11 queued datagrams, all counted). Neither are
  health probes or control operations, or TCP descriptors.
- **Defer is not available.** `overload queue` stays refused. A budget sheds;
  nothing waits.
- **#172 move cases did not run.** The #172 adapter applies only to `cc64c05`,
  as at the integration checkpoint. Replacement under `max_flows` is covered by
  the admission code and Worker Dispatch logic, not by a wire row.
- **Coverage is narrow.** There is one run per row per guest, on two arm64
  guests and two kernels, with 1.1 s windows. This is not release qualification,
  and there was no NIC work, no Issue 77 work, no CI and no spend.
- **Policy.** Shedding whole datagrams of established flows at an opted-in budget
  applies the relay's existing per-session backlog rule (`MAX_INFLIGHT`) at wider
  scopes, as #167 G2 asks. It is opt-in only. Treat it as a policy point for
  review under #167's gates before it lands; no ADR was written or overridden.

## Files

- `<guest>/final-de08aec/`: the candidate lane. Contents: `identity.txt`,
  `build.log`, `rows.jsonl`, `stream2.jsonl` (`stream.jsonl` is an earlier
  attempt whose pressure stopped once the protected work finished), `compat.txt`,
  and `regress/` (cell_wire,
  plan_wire, staged_start, refusals, accounting, source, pin and credit rows;
  `unit.log.gz`).
- `<guest>/final-red-ac4757f-dde08aec/`: the baseline with the same driver.
- `<guest>/session4.log`, `final-*.out`, `final-regress-de08aec.out`: the
  session transcripts.
- `z156-floor/mut-*/`: mutant builds and rows.
- Development runs, kept as attempts:
  - `red2-ac4757f`: the first RED.
  - `green3-a044328`: the first all-pass candidate.
  - `green-52a73bb` and `red-ac4757f-d52a73bb`: intermediate driver revisions.
  - `green-a15cd2f` and `red-ac4757f-da15cd2f`: the first z149-next lane.
  - The `green-52a73bb` regression includes a `udp_move_transactional` move run.
    It failed because a product binary has no move caller, so the lane now runs
    the pinned mode.

Replay, inside a guest, under the lock:

```bash
flock -x -w 1200 /tmp/zl4-167-timing.lock \
  bash test/wire/cell_budget_lane.sh ZIG src.tar.gz COMMIT RUN_DIR KERNEL BOOT_ID all
```
