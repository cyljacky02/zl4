# #193 contract, version 2: qualifying #167 without cells

Committed before any counted row of its candidate. It fixes which binary is
judged, where, by which rows, against which bounds, and when the answer is no.
It follows the owner's decisions of 2026-12-25
([decisions](../agents/decisions.md)) and replaces
[version 1](2026-12-22-issue193-contract.md) for candidates from here on.
Rows keep the version they ran under: `4ab9e8b9` and `f2a351e7` are `NO-GO` by
version 1, that stands, and no row of theirs counts here.

`python3 .github/qualify.py` applies it: it reads the raw rows again, lists
every required piece of evidence as present, missing or failed, and prints
`GO` or `NO-GO`.

**What had been seen when this was written:** every counted row of the two
candidates above, and uncounted runs of the simplified build: the rewritten
suites, 10 to 30 times each, exploratory measurements of send buffers,
bursts, floods of new flows and congested egress, every correctness suite on
both arm64 kernels, two x86_64 CI runs, and the comparison below twice over.
The first of those CI runs was red: three faults of the checks and five
packets lost by the guest itself, none of zl4's. The burst row was changed
from 1 Gbit/s to 100 Mbit/s for it, which lets less of a burst drain while it
comes. Then, on 7.3.11, every correctness suite once before and once
after the limit on a TCP receive (ADR-0004), which that kernel made necessary,
that limit's own measurements, the comparison twice over with main and NGINX,
and an x86_64 CI run without a fault. In the comparison one cell was worse
than main, 64 KiB replies at 42 Gbit/s on one worker, for that limit. The
bounds below were chosen with all this in sight. That is why nothing of it
counts.

## What changed from version 1

| Version 1 | Here | Why |
| --- | --- | --- |
| Suites, rows and bounds of cells: `cell_wire`, `cell_budget`, `negative_cell_budget_off`, `cell_sustain`, #184's lane, profile `D`, "a cell never above its budget" | withdrawn | there are no cells |
| Capacity for recovery and real moves by the adapter build: `recovery_*`, `udp_move_*`, `adapter_*`, `movement.*` of `together`, the adapter build itself | withdrawn | the product has no code that moves a flow |
| Isolation by a declared cell | isolation without a setting: `udp_isolation` | UDP waits for no room, so nothing is held that others need |
| UDP source ports of a cell on each worker | of a listener, over all workers: `udp_port_limit` | the owner's decision |
| Shedding only in the overloaded enforced cell | a UDP datagram that cannot be sent at once is dropped whole, on any listener, and counted | the same |
| "Never deliver to a different recipient" | the guarantee below | the same |
| Checks hold slots as a cell asks | one socket held for each address family, for all checks together, without a setting: a backend that goes DOWN during a shortage is seen within the documented bound | simpler; checks of several listeners take turns on it |
| The comparison asks whether cells earn their place | it compares with main, the cell version and NGINX | decided |
| `credit`: an expired session's socket is closed within 3.5 s | within 10.5 s, in the pressed `strand-retire` row alone | the row now keeps the port at rest for 3 s, not 1, so that it can show what is not read from it, and a late reply starts that rest again, as it should |
| Admission of new work and of parked receives within 1 s of the relief, as `cell_sustain` had it | quiet services from the relief on, `udp_isolation`; each busy flow exchanges within 2 s of it; an overloaded listener in `together` within 5 s, as before; parked receives by `credit`, whose bounds are unchanged | `cell_sustain` is gone |
| A successor serves within 1 s, but the driver waited 6 | the driver asks for 1 s | it said more than it asked |
| `timed` and `adapter` sets | gone; two arm64 sets a kernel become one | their rows are gone |
| Two kernels, the floor 6.12 and the recommended 6.18 | one, 7.3.11, and on arm64 on Debian 13 | the owner's decision of 2026-12-26: one platform (ADR-0027). zl4 no longer starts on 6.12 |

**What the verdict trusts.** Each set is made by one script, in an empty
directory, with one binary whose digest it records; the rows are read again,
not their verdicts alone. Rows of another build that somebody put among them
by hand would not all be noticed. That is a premise of both versions, not a
claim.

Everything else of version 1 holds: exactly the checks each case is listed
with; judged again from the raw rows; no retry of a row; planted faults that
must be caught; every attempt kept. Its section **"The host's load" applies
word for word**, with `product` and the comparison as the sets, and so does its
paragraph on setups that chance decides, for the cases that are left. No bound
in time is wider than there.

## The candidate

One full 40-character commit, frozen by the lead. Every row must come from a
binary built from it with Zig 0.17.0: x86_64 with
`zig build --release -Dtarget=x86_64-linux -Dcpu=baseline -Dcommit=<commit>`,
arm64 with `-Dtarget=aarch64-linux -Dcpu=baseline+lse`. Each is built once and
used everywhere its architecture is needed; a row that names another digest,
version, kernel, boot or architecture than its lane's is no evidence.

## Where

| Environment | Kernel | What it is for |
| --- | --- | --- |
| x86_64, CI guest | 7.3.11 as kernel.org released it | every correctness suite, and the unit suites in Debug and ReleaseFast. **No deadline is claimed here.** |
| arm64, laboratory guest | Debian 13 with Debian's 7.3.11 | the same correctness suites, not the unit suites, and **every claim about time** |
| arm64, comparison guest | Debian 13 with Debian's 7.3.11 | the comparison below, nothing else |

All of them are required. None stands in for another.

## Bounds

| | Bound | Decided by |
| --- | --- | --- |
| What is protected | established TCP relays and UDP flows, and new work, of every listener that is not itself overloaded; established flows of a listener that is flooded with new ones; health checks; an incumbent beside a refused start | |
| On time | at least **99.9 %** of the protected exchanges within **50 ms**, UDP and TCP apart, over the rows of `udp_isolation` on arm64 together, at least 5,000 of each; and each single one within 250 ms | `udp_isolation`, `udp_port_limit`, `together` |
| Recovery | on time again within **1 s** of the relief; nothing held or pending after **10 s**; a UDP send holds no relay buffer **while** the path is still blocked | `udp_isolation`, `together` |
| UDP loss | whole datagrams, each one zl4 sees counted once under a reason. A burst of 128 datagrams of 1,200 B on each of two listeners behind 100 Mbit/s loses **none**. Under lasting overload at least **90 %** of what the link carries arrives. **TCP bytes: none lost, ever** | `udp_isolation`, every accounting row |
| UDP delivery | no misdelivery caused by zl4's own mapping, sockets, completions or lifecycles. A reply that comes while its source port rests reaches nobody. One that comes later than that is outside the guarantee | `udp_reply_identity`, `udp_port_reuse`, `udp_early_datagram`, `udp_isolation` |
| Source ports | a listener with `max_source_ports` never has more, counted outside zl4 over all workers: pending, open, retiring and resting, also those of an earlier run that it drew. What is refused is counted; the others keep taking new work | `udp_port_limit` |
| Reuse of a UDP source port | never before `udp_reuse_after` of silence; a new flow is refused instead | `udp_port_reuse` |
| Stop | exit within `stop_timeout`, read with 100 ms of tolerance; with 2,000 and 8,000 relays open the kernel closes them after the exit call, and there the status alone is asked (`release_lag_*`), as in version 1; status 0 only if all work settled; a successor launched at the exit serves TCP and UDP within **1 s** | `stop_deadline`, `together` |
| Memory | the relay arena as configured. In the comparison every contender has 1 GiB and no swap, and zl4 may not be killed for it | comparison |
| CPU | one worker on one CPU in the comparison, busy time reported. No bound | comparison |

## The groups of #167, and what decides each

A group is shown when every row of its suites passes in every environment.
Suite names are those of `.github/process_wire.py`, whose list of rows is part
of this contract, and so is `.github/process-wire-checks.json`: the checks each
row must carry, no fewer and no others.

| Group | Suites |
| --- | --- |
| 1 no phantom sessions | `udp_source_exhaustion` `udp_admission_pressure` `udp_local_refusals` |
| 2 health under contention | `control_capacity` `control_ownership` `health_turns` `health_evidence` |
| 3 admission and overload | `udp_port_limit` `udp_retiring` `partial_shortage` |
| 4 failed startup is harmless | `plan_wire` `endpoint_claim` `staged_start` `aux_startup` `stats_endpoint` `listener_withdrawal` `udp_pktinfo_required` |
| 5 cohort-aware updates | `policy_update` `policy_send_refusal` `config_range` `selector_state` |
| 6 isolation without cells | `udp_isolation` `credit` |
| 7 wire semantics | `udp_reply_identity` `udp_reply_identity_controls` `udp_port_stranger` `udp_early_datagram` `udp_port_reuse` `relay_end` |
| 8 shutdown | `stop_deadline` `control_retirement` `udp_blocked` `udp_accounting` `lifecycle_receipts` |
| 9 release evidence | `negative_*` `driver_selftests`, and `.github/qualify_test.py` on the verdict itself |

`together` runs all of it in one process and must pass, and so must
`runner_check`. The unit suites count as in version 1.

Added 2026-12-26, after the verdict on `ff8a4a1d`, which did not have it:
`partial_shortage`, for two gaps the audit of #167 found. One worker has no slot
left while others do, and a UDP backend goes and comes back while no source port
is to be had. Nothing else of this contract changes, and that verdict stands as
it was given.

## The comparison

Laboratory and rules: [`bench/compare/`](../../bench/compare/README.md).
Contenders, and no other: `direct` (no proxy, the ceiling of the rig), `zl4`,
`zl4-aa` (the same again), `zl4-main` (`dba2290b`), `zl4-cell` (`f2a351e7`
with the profile it was judged by) and `nginx`, tuned. Workloads W1 (capacity
and latency of one service: datagrams, TCP exchanges, 64 KiB each way, new
connections), W2 (quiet services beside busy or slow ones) and W3 (recovery).
**Five valid repetitions** of each cell, in the order fixed by the seed. What
is excluded, what fails, what each repetition must report and what is not
equivalent are as in version 1.

It is required and must be valid. It does not pass or fail the candidate. Its
result is given beside the verdict: where zl4 is better and where it is worse
than main, the cell version and NGINX, by the laboratory's paired rule (the
same sign in every valid pair, at least four pairs, larger than the largest
A/A difference and than 5 %). **Where it is worse than main is said first.**

Bursts and floods of new flows are measured with `bench/udp/` on the frozen
candidate, three runs an arm, and reported the same way. They are no part of
the verdict: what must hold of them is in the bounds above.

## Go or no-go

`GO` only if all of this holds:

1. every environment above is present, with the frozen commit, one digest per
   build and the kernels named, and on arm64 with exactly one set at each place
   that is not void for the host's load;
2. every suite and row required there is present once, carries the checks
   listed for it, and passes when judged again from the raw row;
3. the bound on 99.9 % within 50 ms holds on arm64;
4. every planted fault was caught, for its own reason;
5. the comparison is valid;
6. no void set shows a failure that is not about time;
7. this file, version 1 and the lists they refer to are those of the frozen
   commit.

Otherwise `NO-GO`, naming each reason. A failed row is explained and repaired,
and then the candidate is a new one: nothing is retried until it passes. `GO`
is a recommendation about #167's acceptance. It is not a merge, a release or a
deployment.

## Not claimed

- Any deadline on x86_64, or on hardware other than these guests; a physical
  NIC: every path here is loopback or a veth pair.
- Release qualification: the archive that `release.yml` builds has a shorter
  commit in it, so its digest differs, and it runs its own few cases.
- Isolation between clients of one UDP listener, which share its socket; of a
  worker's CPU time, connection and session slots; of a device's queue that
  several services share.
- That a burst above the send buffer survives. A host whose
  `net.core.wmem_max` is below 524,288 gives less than zl4 asks for.
- Any kernel but 7.3.11, and any distribution but Debian 13.
- `recv_bundle`, `zerocopy_min` and NAPI busy polling, all off by default: only
  what the suites above happen to run with them.
- That bulk TCP streams leave a quiet flow of the same worker unharmed: they
  share its CPU. ADR-0004 has what was measured.
- That a late reply is told from a new flow's once its port has rested.
- That the defaults of `idle_timeout` and `udp_reuse_after` fit every UDP
  workload.
