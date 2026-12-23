# #193 contract: qualifying the integrated candidate of #167

Committed before any counted row. It fixes which binary is judged, where, by
which rows, against which bounds, and when the answer is no. The numbers are
the closing decisions of 2026-12-22 for #167. A change after the first counted
row is a new version of this file; rows keep the version they ran under.

`python3 .github/qualify.py` applies it: it reads the raw rows again, lists
every required piece of evidence as present, missing or failed, and prints
`GO` or `NO-GO`.

**Changed on 2026-12-23, before any counted row**, after #167's final review
showed what the tools would still have accepted. Nothing is looser:

- a row counts only with exactly the checks its case is listed with;
- the unit suites are accounted for again from the logs they kept;
- #184's verdict must be of the kernel it is given for, and its fallback `Dd`
  is no pass of `D`;
- the comparison's attempts must be the plan's, each once, in its order and
  whole; a contender that dies and a message at the wrong recipient or damaged
  are failures, which no further attempt replaces;
- the 5 % of the paired rule holds for the sentence on cells too.

One demand is narrower. This file had asked for every figure of the comparison
by service, size **and** direction. #193 asks for them, and nowhere for that
split: it was an addition of this file. The harness has only part of it, and
no claim here rests on the rest: the sentence on cells reads the on-time share
of whole services. So the comparison asks for what #193 asks, per service, and
for the split where the harness has it, and it names what is not had. In
return the verdict now fails when a figure that is still asked for is absent
from any repetition.

And one thing is said that was not: a case may set itself up more than once,
as below. Before, a setup that chance missed was a red row that said nothing
about the candidate.

## The candidate

One full 40-character commit, frozen by the lead. Every row must come from a
binary built from it:

| Build | Command (Zig 0.17.0) | `zl4 -V` after version and commit |
| --- | --- | --- |
| x86_64 product | `zig build --release -Dtarget=x86_64-linux -Dcpu=baseline -Dcommit=<commit>` | nothing |
| arm64 product | the same with `-Dtarget=aarch64-linux -Dcpu=baseline+lse` | the target and the CPU |
| arm64 movement adapter | the same with `movement-test-adapter.diff` applied | `TEST-ADAPTER-172-movement`, target and CPU |

- `+lse` is what a native build on these guests has, and what `held_borrow`
  reads: it holds a worker at one atomic instruction.
- Each is built once and used everywhere its architecture is needed. Its
  SHA-256 is taken from the file itself; a row that names another digest,
  version, kernel, boot or architecture than its lane's is no evidence.
- #184's lane builds its own three binaries of the same commit and names them
  in a manifest committed before its first row.
- The movement adapter is a test build, never a product.

## Where

| Environment | Kernel | What it is for |
| --- | --- | --- |
| x86_64, CI guest | 6.12.115 (Kernel floor) and 6.18.60 (Recommended kernel) | the release architecture of `.github/release-evidence.tsv`: every correctness suite, and the unit suites in Debug and ReleaseFast. **No deadline is claimed here.** |
| arm64, laboratory guest | 6.12.115 and 6.18.68 | the same suites, the adapter's, and **every claim about time** |
| arm64, comparison guest | 6.18.68 | the comparison below, nothing else |

All of them are required. None stands in for another.

## Bounds

| | Bound | Decided by |
| --- | --- | --- |
| Protected classes | established TCP relays and UDP flows, and new work, of a listener that is not in the overloaded cell; health checks of a cell that funds them; an incumbent beside a refused start | |
| On time | every protected message answered whole and once, at least **99.9 %** within **50 ms** of its send; UDP and TCP apart in `cell_sustain` | `cell_sustain`, #184's lane, `together` |
| Recovery | on time again, and new work admitted again, within **1 s** of the relief; nothing held, pending or parked after **10 s** | `cell_sustain`, `together` |
| Permitted shedding | whole datagrams, only in the overloaded enforced cell, each counted under a reason. New UDP flows may be refused, each counted under a reason. **TCP bytes never** | every accounting row |
| Stop | exit within `stop_timeout`; status 0 only if all work settled; a successor launched at the exit serves TCP and UDP within **1 s** | `stop_deadline`, `together` |
| Reuse of a UDP source port | never before `udp_reuse_after` of silence; a new flow is refused instead | `udp_port_reuse` |
| Memory | the relay arena as configured (`workers` x `buffers` x `buffer_size`), a cell never above its budget. Total memory is the process's cgroup **plus what its UDP sockets have queued to send**, which no cgroup charges. In the comparison every contender has 1 GiB and no swap, and zl4 may not be killed for it | `cell_budget`, `cell_sustain`, comparison |
| CPU | one worker on one CPU in the comparison, busy time reported per message on time. No bound: isolation of CPU time is not promised | comparison |

## The nine groups of #167, and what decides each

A group is shown when every row of its suites passes in every environment
that runs them. Suite names are those of `.github/process_wire.py`, whose
list of rows is part of this contract, and so is
`.github/process-wire-checks.json`: the checks that each row must carry, no
fewer and no others, by kernel, architecture or build where they differ.
`process_wire.py checks` makes it from the drivers' own passing rows. "Lab"
suites run on arm64 only.

| Group | Suites | In `together` |
| --- | --- | --- |
| 1 no phantom sessions | `udp_source_exhaustion` `udp_admission_pressure` `udp_local_refusals` | `admission.*` |
| 2 health and recovery under contention | `control_capacity` `control_ownership` `health_turns` `health_evidence`; one, two and three free ports in both phases of a probe: lab `adapter_recovery` (#173) | `health.*` |
| 3 movement and overload | the product keeps flows pinned and refuses `min_moves`: `udp_move_pinned` `recovery_refused`. **A real move is shown by the labelled adapter build only**: lab `adapter_moves` `adapter_refusals` `adapter_recovery` `negative_adapter_recovery` (#173) `adapter_retiring` (#187) | `movement.*`, on both builds |
| 4 failed startup is harmless | `plan_wire` `endpoint_claim` `staged_start` `aux_startup` `stats_endpoint` `listener_withdrawal` `udp_pktinfo_required` | `startup.*` |
| 5 cohort-aware updates | `policy_update` `policy_send_refusal` `config_range` `selector_state` | `updates.*` |
| 6 isolation | `cell_budget` `negative_cell_budget_off` `credit`; lab `cell_sustain` (#185); #184's matched-cost lane, once per arm64 kernel, in which profile `D` qualifies | `isolation.*` |
| 7 wire semantics | `udp_reply_identity` `udp_reply_identity_controls` `udp_port_stranger` `udp_early_datagram` `udp_port_reuse` (#187) | `wire.*` |
| 8 shutdown | `stop_deadline` `control_retirement` `udp_blocked` `udp_accounting` `lifecycle_receipts` | `shutdown.*` |
| 9 release evidence | `negative_*` `driver_selftests`, and `.github/qualify_test.py` on the verdict itself | `evidence.*` |

`cell_wire`, `runner_check` and `udp_retiring` run in the same lanes and must
pass too.

The unit suites count by what `.github/account-lane.sh`, the lanes' own
accounting, says of the logs each lane kept: every test by name and result,
the skips against `.github/expected-skips.tsv` of this commit, and the
Required fixtures against the names and the count that `test.yml` asks for.
No list that a lane made of its own results is read.

If `D` does not qualify in #184's lanes and `Dd` does on both kernels, then by
#184's contract v4 `Dd` is the profile. The verdict says so and is `NO-GO`:
this contract asks for `D`.

### Together

Suite `together` is one case of `test/wire/policy_update.py`, about 10 s. In
one process, in this order, with exact traffic on every protected service
throughout:

1. an enforced cell offered ten times what its path carries, until it sheds;
2. every free UDP source port taken by another program; new flows refused;
3. a second start of the same endpoints, refused;
4. an update, an update that must be rejected, and a rollback;
5. between them, the loss of a health check target, with new work elsewhere.
   The product's flows on it stay; the adapter's ask to move and are
   deferred, because no port is left;
6. the ports come back, then the target, then the overload ends. The
   adapter's flows move now;
7. a stop with replies of the cell pending, two relays half-closed in either
   order, and a reply owed that comes after the listeners are withdrawn;
8. a successor launched at the exit.

Every message is accounted for at the peers: right, or counted under a named
reason. `negative_together` plants one fault per group and requires the check
of that group to name it. The adapter build runs `together` as well.

Bounds in time are judged on arm64. On x86_64 the row reports the same figures
and claims none (`timed.claimed`).

## The comparison

Laboratory, contenders and rules: `docs/research/data/2026-12-22-issue193/`.
It asks one thing: do cells earn their place against simpler ways to get the
same service? Contenders, and no other:

| Name | What |
| --- | --- |
| `direct` | no proxy: the ceiling of the rig |
| `zl4` | the candidate with the profile of #185: the busy UDP listeners in one enforced cell with `max_buffers` 7/8 of the arena and `sndbuf 1` |
| `zl4-aa` | the same again: what a difference of nothing looks like |
| `zl4-nocell` | the same binary, no cell |
| `zl4-2p` | two processes of it, no cell: the quiet services in one, the rest in the other, together the same CPU, memory limit and relay buffers |
| `nginx` | NGINX stream, tuned as its README there states |

- Workloads W1 (capacity and latency of one service), W2 (quiet services
  beside busy or slow ones) and W3 (recovery). **Five valid repetitions** of
  each cell, in the order fixed by the seed: every attempt once, with the
  plan's parameters, the whole of its load, its cost and its accounts.
- An attempt is excluded, and its cell run again after the plan, only for what
  the laboratory's README lists: the load side was at fault. A contender that
  does not start or dies, a message of the same run at the wrong recipient or
  damaged, and an attempt that ends without a result are failures. They stay
  in their place, are not run again, and the comparison is not valid. NGINX
  starting its worker again after it was killed for its memory is a result.
- Slow UDP clients are on a listener of the busy cell. Slow clients on the
  quiet listener itself are not compared: that isolation is refused in words.
- Reported per service, never pooled over services: messages offered, on time
  (50 ms), late, missing and duplicate; p50, p99 and p99.9 of the round trip
  with missing messages at infinity; and rejected work: for UDP what the
  kernel dropped before the proxy read it and what the proxy did not forward,
  for TCP what was refused, reset or closed before the answer. Per contender:
  CPU time, and total memory as above, median and peak, with what the kernel
  had queued to send in it.
- By message size as well: offered, on time, late, missing and the three
  percentiles. By direction as well: arrived, missing and duplicate, and the
  two kinds of rejected UDP work.
- **Not had, and not asked for:** duplicate and rejected work by size; late
  messages and percentiles by direction (one-way times are kept, of the
  messages that arrived); in W1, p99.9 and missing messages at infinity for
  one load step rather than for the staircase. In W2 `all` the busy and the
  slow UDP clients are two services on one listener: their rejected work is
  that listener's, and neither has an account by direction.
- A repetition without any figure asked for here is not valid.
- A difference counts only by the paired rule of that laboratory: the same
  sign in every valid pair, at least four pairs, and larger than both the
  largest A/A difference and 5 %.
- **Not equivalent, and so not compared:** NGINX delivers the first
  `proxy_buffer_size` bytes of a longer datagram (zl4 refuses it whole), cuts
  UDP sessions at a reload, has no budget per listener and no count of what
  it shed; zl4 has no overlapping replacement. Two processes have no common
  policy, stop or metrics.

The comparison is required and must be valid. It does not pass or fail the
candidate: its result is stated beside the verdict, in these words. Cells
**earn their place** if, in some overloaded condition of W2, the on-time share
of a quiet service is higher with them than without in every valid pair, by
more than any A/A pair differed and by more than 5 % of the lower share, and
in none it is lower by that rule.
Otherwise they are **not shown to**. The same sentence is given against
`zl4-2p` and `nginx`.

## Go or no-go

`GO` only if all of this holds:

1. every environment above is present, with the frozen commit, one digest per
   build and the kernels named;
2. every suite and row required there is present once, carries the checks
   listed for it, and passes when judged again from the raw row;
3. every planted fault was caught, for its own reason;
4. the comparison is valid: its controls passed, every cell has five valid
   repetitions, and no attempt failed;
5. this file, and the lists it refers to, are those of the frozen commit.

Otherwise `NO-GO`, naming each reason. A missing environment, a skipped or
repeated row, an invalid control or one failed hard guarantee is enough. A
failed row is explained and repaired, and then the candidate is a new one:
nothing is retried until it passes. Every attempt is kept.

A setup is not an attempt. Some cases need what chance decides, as how the
kernel spreads flows over two workers, or meet something that is there only for
a moment: a health check's own socket, a worker in its tick, a relay that has
not quite ended. Such a setup is looked at or made again, a bounded number of
times, before anything is judged:

- `held_borrow`, `heard-cut`: a worker that waits in its ring;
- `simul:*`, `isolate2-w2-off`, `stranger`, `together`: a draw;
- `saturate-*` of `control_capacity`: flows until one is refused and the
  descriptor table stays full, not until it is full at one look, when one of
  the descriptors can be a check's; and there and in `shortfall-*` the ports
  zl4 holds, which a check that is ending can hide;
- `udp_local_refusals`, `accept_retry`, and the moves without a descriptor: the
  descriptors that stay, over 0.1 s;
- `cutoff`, `scarce` and `stop` of `health_turns`, `signals_wait_fault`,
  `mixed_flows` and the stops with health checks: what is under way when the
  case acts;
- `udp_source_exhaustion`: sockets that stay, not a check's;
- `udp_reply_identity` under pressure, `delayed` of `udp_accounting`, the
  pressure of `credit`, `mixed-bytes-on`, `cell_wire`'s receipts and
  `plan_wire`'s deadlines: that zl4 has taken in what was sent, or serves,
  where a fixed time stood for it.

`stranger` and `at_once` give their flows a longer idle time, so that a reply
held up on a busy guest is not one that zl4 lost. Where a setup is made again
the row says how often (`tries`, `asked`, `offered`). A setup that is never
reached is a red row, and what a case judges is judged once.

`GO` is a recommendation about #167's acceptance. It is not a release, a merge
or a deployment.

## Not claimed

- Any deadline on x86_64, or on hardware other than these guests.
- A physical NIC: every path here is loopback or a veth pair.
- That the product moves a flow. It does not.
- Release qualification: the archive that `release.yml` builds has a shorter
  commit in it, so its digest differs, and it runs its own few cases.
- Isolation between clients of one UDP listener, from a busy TCP listener, or
  of a worker's CPU time.
- That no late reply can ever reach another client: only not within
  `udp_reuse_after`.
