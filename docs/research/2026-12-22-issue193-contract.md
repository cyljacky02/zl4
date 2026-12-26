# #193 contract: qualifying the integrated candidate of #167

Committed before any counted row; one rule, on the host's load, was added after
some had been seen, and is marked so. It fixes which binary is judged, where, by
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

**Changed on 2026-12-23 again, after counted rows had been seen:** the section
"The host's load". It says which rows, and why the rule does not favour a
result. No bound and no check of any row is changed by it.

**Changed on 2026-12-24, after counted rows had been seen:** where a test, not
zl4, puts a qdisc on its namespace's loopback device, it now also keeps the
packets of one socket on one CPU (`test/wire/lo_steer.sh`). `4ab9e8b9` was
`NO-GO` for one row of `stop_deadline`, a relay closed without its echo. On
Linux 6.18.68 that setup resets connections with no proxy present, and through
zl4 it gives that symptom
(`docs/research/data/2026-12-24-lo-qdisc-reset/`, which also says what is not
known). The `NO-GO` stands: no row of `4ab9e8b9` counts for a later candidate.
No bound, check, retry or number of rows is changed.

**Changed on 2026-12-24 again, after counted rows of `4ab9e8b9` had been
seen:** group 7 has one more suite, `relay_end`, 34 rows: how a relay ends, as
its peers read it, and that a deadline is judged after what has arrived. It
shows what #185's contract promises since that day. `4ab9e8b9` fails 25 of the
rows; the other 9 are controls. `negative_driver_outputs` has one more row, the
planted outputs of that suite's driver, and names `lo_steer.sh` as no runner.
No bound is changed, and no check of any other row.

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

### The host's load

The arm64 guests share one Mac with other work. Every claim about time depends
on that Mac having CPU to spare, and nothing inside a guest shows whether it
had.

A **set** is what runs as one: `product`, `timed` or `adapter` on one kernel,
#184's lane on one kernel, or the comparison.

- **Log.** A process on the host, outside every guest, writes down the load
  average every 10 s for every set, from before its start until after its end
  (`hostload.sh`, in the comparison's directory).
- **Start.** A set starts only after the one-minute load has been under 4.0 for
  ten minutes. The log begins with those ten minutes.
- **Void.** A set in which the one-minute load was above 6.0 at more than six
  samples in a row, or whose log has a gap of over 60 s, is void. That is
  decided from the log alone, whatever the rows say, and for a set that passed
  as well as for one that failed.
- **Again.** A void set is kept with its log and listed in the verdict, and the
  whole set runs again in a new place. Nothing else is ever run again.
- **Counts.** A set that is not void counts, red or green. No row of it is
  dropped, and no limit of any row changes. Each place has exactly one such
  set, and it is the last one there.
- **Refused.** A set without a log, with a log that does not cover the times of
  its own rows, or that began on a host that was not quiet, is not void and is
  not run again. The verdict is `NO-GO`. This is asked of every attempt, and
  before the question whether it is void: a log cut short is refused even if
  what is left of it is loud. Otherwise cutting it would be a way to run a red
  set again.
- **Sealed.** When its set is complete, the log is sealed with its digest.
  Nothing is added to it after that, so no gap can come into it any more: only
  one that was there while the set ran makes it void. The verdict refuses a log
  that is not sealed, or not as it was sealed.

A set that is interrupted, because its script was stopped, leaves a log that
stops with it. When the next attempt begins, that log gets one more sample and
is sealed as interrupted. The gap then shows, and the set is void like any other.
This is for a set that did not come to its end, or did so unwatched. If its own
rows show that it was complete by the last sample before the gap, the verdict
refuses it. What ends before the set's first command in its guest, because a
copy failed or a lock was not free, is no set: it has no rows, and it is kept
beside the attempts as `not-started-TIME`. The attempts are 1, 2, 3 and so on.
The verdict refuses anything else that lies there.

**A void set hides nothing.** The verdict prints each of its red rows by name.
A busy host may slow zl4; it may not make it wrong. So a red check that is not
about time is a failure in a void set too, and no later set replaces it: a
message that is wrong, lost, repeated or delivered to someone else, an account
that does not add up, a zl4 that ended. `.github/process-wire-time.tsv` lists,
each by its own name, the checks that are a deadline or a rate, and those that
only say that a case did not get its own setup. Every check that is not in that
list counts as not about time, so a check that nobody thought of is a failure.
Where a check of time also asks for something else, that has a check of its own
beside it, which is not in the list.

A row whose driver gave up has no account of its messages. A timeout and the
reasons in that list are the host's; any other reason is a failure. Beside any
red check, one of time included, a row is still read for a zl4 that ended and
for a connection that broke. In a void lane of #184 this holds for the gates of
`D`, for a message of `D` that never came after the relief, and for any product
build that did not end by itself with status 0. In a void comparison it holds
for `zl4` in each of its forms, and for the account of each direction.

**The start limit was changed from 3.0 to 4.0 on 2026-12-23, 22:00,** before any
set was started under this rule, and for no row's sake: the run of `6394235e`
waited for the start of its first set, and was stopped without one. The Mac at
rest, with nothing of this project running, stood at 3.0 to 3.6 for 25 minutes
with more than eight of its ten cores idle. Counted sets of `26f4cb33` and
`e7aa1123` had begun at 1.5 to 3.8 and passed. The limit that makes a set void,
6.0, and everything else stay.

**Tightened later on 2026-12-23, after a review of this rule and while the
counted run of `6394235e` was going on.** The rule as first written, which that
candidate carries, could excuse some checks that ask for more than time, and a
finished set could be made void by one more sample. The paragraphs above on the
seal, on what is refused, and on what a void set shows are the repair. None of
it makes a set void that was not, or excuses a check that was not excused. The
checks added to the drivers ask for nothing that the check beside each did not
ask already, so no row can fail by them that would have passed. One reading was
corrected the other way: `aux_startup` took one call that the kernel had begun
twice, after a signal, for two (`signals_wait_fault`, seen red in `5e76efb7`).

**Added on 2026-12-23, after counted rows had been seen.** Until then this
contract had no rule for a busy host but `NO-GO`. Seen by then:

| Candidate | Counted rows | Load of the host | Result |
| --- | --- | --- | --- |
| `26f4cb33` | arm64 `product`, `adapter` and `timed`, both kernels | 2 to 4 | all passed |
| `e7aa1123` | the same | 11 at the start of `product` and `adapter`, 1.5 to 4 later | all passed |
| `e7aa1123` | #184's lane on 6.12.115 | 1.7 to 16 | stopped by three invalid rows in a row |
| `5e76efb7` | arm64 `product` and `adapter`, both kernels | 10 to 14 | `product` red on both, `adapter` passed |

In the last of these, with nothing offered, the flows of
`udp_admission_pressure` made 1,000 to 3,500 exchanges a second, and not the
usual 10,000; its control without any pressure was as slow. The load was
another project's.

Why this does not favour a result:

- The rule reads the log and never the rows. It voids a set that passed just as
  it voids one that failed. By this rule the green `product` sets of `e7aa1123`
  could not have started, and could not have counted.
- What a candidate gets again is a whole set, never a row, and only on account
  of the host. A fault shows in the next set as it did in the void one.
- If zl4 itself were what loads the host, every set would be void, none would
  count, and there is no `GO` without one.
- A fault that shows only on a busy host is still seen: above.
- The limits were chosen from the load of these runs alone, 3 to 4 with two
  guests at work and 1.5 to 3 with one, and before any set was judged by them.
- No row of the candidates above counts for a later one.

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
| 7 wire semantics | `udp_reply_identity` `udp_reply_identity_controls` `udp_port_stranger` `udp_early_datagram` `udp_port_reuse` (#187) `relay_end` (#185) | `wire.*` |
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
   build and the kernels named, and on arm64 with exactly one set at each place
   that is not void for the host's load;
2. every suite and row required there is present once, carries the checks
   listed for it, and passes when judged again from the raw row;
3. every planted fault was caught, for its own reason;
4. the comparison is valid: its controls passed, every cell has five valid
   repetitions, and no attempt failed;
5. no void set shows a failure that is not about time;
6. this file, and the lists it refers to, are those of the frozen commit.

Otherwise `NO-GO`, naming each reason. A missing environment, a skipped or
repeated row, an invalid control or one failed hard guarantee is enough. A
failed row is explained and repaired, and then the candidate is a new one:
nothing is retried until it passes. Only a set that is void for the host's load
runs again, by the rule above. Every attempt is kept.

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
