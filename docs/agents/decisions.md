# Standing decisions

Decisions the owner has made, newest first. Check here before asking again.
Each entry gives the date, the decision, its scope, and what would reopen it.

## 2026-12-25: bursts, unused movement code, check slots, repetitions (#167)

- **UDP bursts are a performance requirement.** An ordinary short burst is
  taken up by reasonable kernel buffering as far as possible; lasting overload
  is dropped fast and does not hold shared resources. NGINX losing more does
  not make a loss acceptable. Looked at first: `sndbuf`, socket memory, the
  queueing discipline and what a send really does, the listener's reply socket
  and the flows' upstream sockets apart, by goodput, loss, latency, jitter,
  CPU and memory. No retry queue, queue for each client or scheduler in
  userspace. A few exploratory runs choose the configuration before a formal
  comparison; no large cross product of settings.
- **#172's unused movement of UDP flows is removed** from the product once no
  other lifecycle or socket-replacement path needs it. Its research and
  decisions stay on record. #162 stays undecided.
- **#171's protection of health checks stays**, but is to need as little as it
  can: an internal reservation is preferred to a public listener directive,
  and the cells' complexity is not to be spread over listeners.
- **Repetitions fit the test.** Races, timing and shutdown are repeated many
  times, deterministic cases need not be. A frozen condition is not lowered
  after a failure. Tests of changed behaviour show that they tell the old from
  the new; plain invariants need not fail on an old version.
- **Before a new contract is frozen** the work above and the comparison of
  performance are done. The change is counted by production source, tests,
  scripts and documentation, and what has no use left is removed. No GO is
  announced early.

## 2026-12-25: what #167 is now: no cells, a listener's own port limit, UDP that never waits

The owner's answers to the five questions of 2026-12-25. They confirm the
"Read as" of the entry "#167 is delivered for its reliability work, and cells
go" (at the end of this file) and replace what is named below.

- **Cells go.** The whole cell framework, its `max_flows`, the hierarchical
  budgets and #173's unused Recovery reservations are removed, and the
  acceptance criteria that only they served with them. Kept: every reliability
  fix that stands without cells, the process and worker resource limits that
  are needed, resource lifecycles, TCP backpressure and half-close, the stop
  deadline, and whole UDP datagrams.
- **`max_source_ports` is a UDP listener's total over all workers**, not each
  worker's. Every state that uses or keeps a source port counts: pending,
  active, retiring, resting. At the limit a flow that needs one more port is
  refused and the flows there are stay as they are. No limit by default. The
  count changes at admission and at lifecycle transitions only, never for each
  packet. The simplest correct form first; its cost with several workers and at
  a high rate of new flows is measured before anything is optimized.
- **UDP requests do not wait for room either.** In both directions a datagram
  that cannot be sent at once may be dropped whole, and what zl4 can see of it
  is counted. No retry queue, queue for each client or scheduler in userspace.
  Ordinary traffic and reasonable bursts are measured too: throughput, loss,
  latency, jitter, CPU and memory. A high loss is not an improvement.
- **Timeouts stay.** The defaults of `udp_reuse_after` and `idle_timeout` do
  not change in #167. Neither 5 s nor 10 s is taken as right for every UDP
  workload. Timeout policy and several source addresses are evaluated apart.
- **The UDP guarantee** (replaces "Never deliver to a different recipient" of
  2026-12-21): ZL4 must prevent misdelivery caused by its own association
  mapping, socket ownership, completion handling, or lifecycle defects.
  Source-port quarantine mitigates late UDP reply misdelivery caused by tuple
  reuse. ZL4 does not guarantee detection of arbitrarily delayed UDP datagrams
  after tuple reuse.
- **Evidence.** Raw experimental data leaves the pull request's final product
  diff. An archive that can be traced stays, with the benchmark scripts, the
  candidates' SHAs, the environments and summaries of results.
- **Limits.** Wire tests whose premise was that UDP waits may change; no
  correctness guarantee that is still needed may go with them. Historical
  NO-GO verdicts stand, and no qualification criterion is relaxed after its
  result. No merge, release, tag, force-push, rewritten history or closed
  issue follows from this.
- **Reopen when** a measured case needs one budget over several listeners, or
  a workload is shown to need UDP that waits.

## 2026-12-22: the reuse distance is the lifetime contract for UDP source ports (#187)

- **Decision.** No (local address, port) serves a second UDP flow until no
  datagram has been seen on it in either direction for `udp_reuse_after`.
  Default: the longest UDP `idle_timeout`, at least 5 s, 60 s if none; 1 s to
  24 h; 0 is refused. A port that has not rested is never given out early: the
  flow is refused and counted.
- **Scope.** This is the approved lifetime and resource contract that the
  2026-12-21 entry on UDP asks for, for zl4's own ports, across its runs. It
  does not cover a reply later than the distance, other programs, or address
  translation behind zl4, and is not to be described as a guarantee beyond
  that. It approves no movement of flows. Taken under the owner's delegation
  for #167.
- **Reopen when** backends can identify the flow their datagram is for, or a
  deployment's replies are measured to come later than its distance.

## 2026-12-22: the product refuses `min_moves` (#173)

*Ended 2026-12-25: the reservations are removed, and `min_moves` with them.*

- **Decision.** Capacity held for UDP binding replacements ships in the source,
  but the product's plan refuses `min_moves` with its reason: this build moves no
  flow. Only #172's labelled movement test adapter accepts it, and that build is
  the one judged at Process / Wire.
- **Scope.** `min_moves` and what it holds. `protect recovery` stays a request
  that funds nothing, and `recovery move` stays refused.
- **Reopen when** a movement policy for a replaceable service is approved
  (2026-12-21 below), which would give the reservations a use.

## 2026-12-22: `stop_timeout` and `start_wait` defaults (#191)

- **Decision.** `stop_timeout` defaults to `drain_timeout` + 5 s, and
  `start_wait` to 1 s.
- **Scope.** The two defaults and what #191 builds on them: main cuts an
  unsettled stop 250 ms before `stop_timeout` with status 3, the kernel ends
  the process at it, and a start waits only for sockets whose claim is free.
  It settles the process deadline that the 2026-12-21 entry left open. The
  workers' 2 s grace after the drain (#189) is not part of it.
- **Reopen when** a deployment needs a stop longer or shorter than the setting
  can give, or a predecessor's sockets are measured to outlive 1 s.

## 2026-12-22: the UDP `SO_REUSEADDR` fix ships with #167

- **Decision.** The change that stops zl4's UDP listeners from setting
  `SO_REUSEADDR` ships with #167. There is no separate hotfix or advisory.
- **Scope.** That one change, for the versions already released too.
- **Reopen when** #167 is delayed or split so that the fix would wait for it,
  or zl4 goes into production use before it ships.

## 2026-12-22: no backward compatibility before the first production use

- **Decision.** zl4 is in development, not in production, and backward
  compatibility is not a constraint. Do not add compatibility shims.
- **Scope.** Configuration, metrics, log lines, exit statuses and command line,
  until the first production use. It licenses no redesign and relaxes no
  acceptance criterion.
- **Reopen when** zl4 is first used in production.

## 2026-12-22: two more local guests for #167 testing

- **Decision.** The two idle local virtual machines of earlier zl4 work, one
  on 6.12.115 and one on 6.18.68, may be used beside the two already in use.
- **Scope.** Verification and experiments for #167, in scratch directories of
  their own. Existing files and settings on them stay as they are, and they
  are not stopped or restarted.
- **Reopen when** #167's verification ends, or those machines are needed
  elsewhere.

## 2026-12-22: first-principles architecture investigation for #167

- **Decision.** Investigate #191, #185, #187, #173 and their effect on #193
  from first principles, against the source and operating history of Quilkin,
  NGINX, Envoy, Pingora, HAProxy, Linux networking and systemd socket
  activation. For this investigation every ADR is a hypothesis; only
  constraints justified by product requirements, physical limits, security
  guarantees or measurements are kept. Local experiments comparing candidate
  architectures, the present product and those proxies are authorized.
- **Limits.** Release-critical fixes keep moving independently. A speculative
  rewrite is not a prerequisite for #193 without evidence. Acceptance criteria
  are not relaxed, and failed experiments are reported. It selects no option
  for #191, #185 or #187 and does not authorize a merge to `main`, a release,
  a release workflow run or spending.
- **Reopen when** the investigation reports, or the owner narrows it.

## 2026-12-21: service contracts and comparison scope for #167

These are requirements for the candidate, not claims about what a build
already supports.

- **UDP (#162, #173, #187).** *(The first sentence is replaced by the
  2026-12-25 entry on what #167 is now.)* Never deliver to a different recipient. Refuse
  service when ownership cannot be established. Keep existing opaque flows
  pinned; a DOWN observation alone does not authorize movement. Only an
  explicit policy for a replaceable service may allow a move. Do not replay
  work of uncertain execution. Reopen the supported envelope only with a
  separately approved end-to-end lifetime and resource contract or a
  verifiable identity supplied by cooperating peers.
- **Startup and stop (#151, #166, #177–180, #191).** Configured health and
  stats, signal handling and required socket semantics must work before
  serving. Only named best-effort tuning may degrade, with a diagnostic.
  Require full membership for plans relying on fixed capacity; retain
  explicit partial-start reporting for other eligible plans. Keep the
  cooperative endpoint claim. Keep the serving group stable for supported
  policy updates. Bound unsuccessful stop independently of worker grace;
  the process deadline is not set here. Reopen for an explicit degraded
  mode, a stronger deployment fence or a different availability contract.
- **Evidence (#184–185, #193).** Authorize one new predeclared local
  comparison on existing lab resources: direct retention, socket tuning
  and bounded detachment, plus a separate matched comparison of one and
  two processes using the existing binary. Preserve the previous verdict.
  No new engine, supervisor framework or shipping default is selected.
  Reopen selection on matched peer and total-cost evidence. A release
  workflow run still needs separate authorization on a frozen candidate.

## 2026-12-18: `proxy_protocol` is refused on a UDP listener

- **Decision.** zl4 does not start when a `listen udp` block sets
  `proxy_protocol`. It says why and exits with status 2.
- **Why.** The specification's 2026-04-27 revision requires the header in
  front of the payload in every datagram. zl4 sent it once per session, as a
  datagram of its own, and dnsdist 2.0.2 then answered none of the queries
  relayed that way
  (`docs/research/2026-12-18-architecture-review-validation.md`).
- **Scope.** UDP listeners only. `proxy_protocol` on a TCP listener is
  unchanged.
- **Reopen when** zl4 sends the specified form, the header in every datagram:
  #150.

## 2026-12-18: the review's unfixed findings are filed as issues

- **Decision.** The findings of the 2026-12-18 review validation that
  `fix/whole-datagrams-and-honest-lifecycle` does not fix are filed as GitHub
  issues, and the branch is opened as a pull request as it stands. Merging it
  stays the owner's step.
- **Done.** Issues #149 to #156, and comments on #102, #131, #132 and #147.
- **Scope.** That review and that branch. It is not a general permission to
  file issues or open pull requests.
- **Reopen when** a later review produces findings: ask again.

## 2026-12-25: #167 is delivered for its reliability work, and cells go

- **Decision.** The owner accepted the recommendation of 2026-12-25: #167 is
  narrowed to its reliability work and accepted and merged for that; #184 is
  stopped; a UDP reply that finds the socket's send buffer full is dropped and
  counted, not kept waiting. The owner added that cells may be removed too if
  they have no tangible benefit.
- **Why.** Cells were built against one service starving another. That came
  from replies that wait for room and hold shared relay buffers meanwhile.
  Without the wait, and without a cell, the other services are as good as
  behind NGINX, and better than with a cell. It also needs congestion at this
  host's own egress: a slow link further on disturbs nobody.
- **What was found after the answer.** One benefit is real and nothing else
  gives it: a limit on one UDP service's flows and source ports. Without it a
  flood of new clients at one service leaves every other UDP service without
  source ports, in two processes and in NGINX without `limit_conn` alike. It
  needs a limit for each listener, not cells.
- **Read as.** The framework goes (blocks, guarantees, budgets of buffers,
  bytes and sends, declared objectives); `max_source_ports` stays, for each
  UDP listener. `max_flows` goes too: every flow holds one port, and alone it
  did not protect the others, because the ports of ended flows still rest. To
  be confirmed by the owner before the removal is merged.
- **Scope.** #167 and its tickets. No merge to main, release, tag or closing
  of an issue follows from this.
- **Reopen when** a measured case needs one budget over several listeners, or
  services on one congested device need shares of it.

## 2026-12-26: one platform, Debian 13 with the 7.3 kernel of trixie-backports

- **Decision.** zl4 targets one operating system and one kernel line first:
  Debian 13 (minimal) with Linux 7.3.y from trixie-backports, on physical
  servers and on KVM virtual servers alike. Compatibility with other kernels
  and distributions is no goal for now.
- **Why.** The owner wants the most performance and features. NixOS was
  recommended for pinning and faster updates; the owner does not weigh those,
  and nothing showed it to be faster or more capable. eBPF and XDP matter:
  mostly filtering in front of zl4, open to more where it has a tangible
  benefit. Ease of installation does not count: hosts are installed with
  bin456789/reinstall.
- **Accepted risk.** Kernel security fixes reach backports late, and the owner
  accepts that: hosts are behind a strict firewall and XDP filtering.
- **What was known.** One run each on an arm64 virtual machine showed no clear
  difference between 6.18.71 and 7.3.11 for zl4. The repeated comparison was
  stopped by this decision. No physical NIC, x86_64 speed or provider's
  native XDP was measured.
- **Scope.** The deployment and qualification target. It replaces the floor
  and the recommendation of ADR-0027, whose amendment is still to be written.
  Past verdicts and Issue 77's decisions stand.
- **Reopen when** 7.3 leaves backports, a fault of 7.3 hits zl4, or a
  measurement on the owner's hardware contradicts it.
- **Amended the same day: the version is 7.3.11.** Debian's own build of it
  from sid, those four kernel packages alone, on an otherwise unchanged Debian
  13; the 7.3.8 of backports stays installed to fall back on. Between them lie
  fixes that matter here for stability: a ring freed too early at its end
  (7.3.9), `XDP_PASS` on `ice` and AF_XDP on virtio (7.3.10), AF_XDP zero-copy
  (7.3.11). Not sid as a source: it will move to another major version. Once
  backports has 7.3.11 or later, that is used. No kernel of our own for now:
  only a profile-guided build could make it faster, and that is unmeasured
  for zl4.
