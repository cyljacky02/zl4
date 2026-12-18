# Validating the 2026-12-18 architecture review: its six candidates, what it missed, and what the fix branch changes

The review listed six candidates against `a3e0009`. Four are real defects or
gaps that reproduce on every kernel tried, one describes no live defect, and
one duplicates an open issue. Validating them turned up eight more defects the
review did not list.

Branch `fix/whole-datagrams-and-honest-lifecycle` fixes seven defects: three
of the review's and four of the new ones. It documents two more that it does
not fix. Nothing here is merged, and no issue was filed or changed.

Every probe, its output and the commands are in
[`data/2026-12-18-review-validation/`](data/2026-12-18-review-validation/).

Evidence tags used below:
- **Run**: reproduced here by running zl4 on Linux.
- **Read**: from the source only.
- **Verifier**: run by an independent verifier and not repeated here.
- **Not tested**: said so.

## The six candidates

| # | Candidate | Verdict | Evidence | On the branch |
|---|---|---|---|---|
| 06 | UDP replies shortened or lost | **Confirmed.** A reply longer than `buffer_size` arrives as its first `buffer_size` bytes and no counter moves. An empty reply never arrives. | Run, 3 kernels | Fixed |
| 03 | Stop signals unread if `signalfd` fails | **Confirmed.** zl4 reports its workers running and `SIGTERM` stays pending for good. | Run, 3 kernels, 3 errnos | Fixed |
| 04 | Fatal ring failure exits 0 | **Confirmed.** | Run, 3 kernels | Fixed |
| 05 | CI compares totals, not suites | **Confirmed, and wider than stated**: a replay where one suite ran no test at all is accepted if another ran twice as many. | Run (synthetic replay of the real script) | Not changed |
| 02 | Relay fixture ignores listener settings | **Confirmed, and already tracked**: #132 asks for the one constructor that removes it. | Read, plus the review's own fixture test | Not changed |
| 01 | Shadow ring head advanced in five places | **No live defect.** Every buffer-carrying completion advances the head today, and the review's own mutation shows `zl4_bundle_desync` catching a missed advance at once. | Read | Not changed |

### 06: UDP

`udp_probe.py` sends 15 sizes each way, directly and through zl4, with a new
client socket and a quiet window per probe. At `a3e0009` with the default
`buffer_size 32k`, on 6.12.115, 6.18.68 and 7.0:

| Reply sent | Reply received | Counters |
|---|---|---|
| 0 bytes | nothing | none moved |
| 32,768 | 32,768 | |
| 32,769 | 32,768 | none moved |
| 49,152 | 32,768 | none moved |
| 65,507 | 32,768 | none moved |

Requests above 32,724 bytes were already dropped and counted.

The cause is that the return receive is a plain `IORING_OP_RECV`. Its
completion is the number of bytes copied, so a longer datagram looks exactly
like one of the buffer's size. A zero result was read as nothing.

**The review proposed one rule for both directions, and that is right. Its
mechanism is open, and the choice matters.** `trunc_semantics.c` ran both
candidates on a worker-flagged ring on 6.12.115, 6.18.68 and 7.0, with the
same results on each:

| Receive | 200 bytes into a 64-byte buffer | Empty datagram |
|---|---|---|
| `RECV`, flags 0 (today) | `res=64` | `res=0`, no buffer, multishot ends |
| `RECV` + `MSG_TRUNC` | `res=200` | `res=0`, no buffer, multishot ends |
| `RECVMSG` multishot | `res=64`, header says `MSG_TRUNC` | `res=16`, a buffer, multishot ends |

The branch uses `RECV` + `MSG_TRUNC`:
- The opcode and the kernel path stay the same, so there is no new
  performance question on the reply path.
- A reply keeps the whole buffer. `RECVMSG` would take 16 bytes from every
  reply, so replies of `buffer_size` − 15 to `buffer_size` bytes that work
  today would stop working.

It has one cost, recorded in the code: a ring with incremental buffer
consumption (#102) commits by the reported length and would consume the
following buffers too. That receive must move to `RECVMSG` before #102 is
adopted.

**Sizing was the review's interim answer, and it only half works.** At
`a3e0009`, `buffer_size 65k` carries every non-empty datagram but still loses
the empty reply, in both families. With the fix it carries everything,
including 65,507 bytes over IPv4 and 65,527 over IPv6.

After the fix, same probe, same kernels:

| | `a3e0009` | Branch |
|---|---|---|
| Replies delivered shortened | 3 of 15 | 0 |
| Empty reply | lost | delivered |
| Oversized replies | delivered as a prefix | dropped whole, `zl4_udp_oversized` |
| `zl4_udp_oversized` after the probe | (no such counter) | 12 = 9 requests + 3 replies |

The branch gives the same result on 6.8, which is below the kernel floor but
starts.

### 03 and 04: stopping, and saying why

`lifecycle_probe.sh` refuses one syscall with `strace` fault injection, a
different mechanism from the seccomp filters the review used.

| Case | `a3e0009` | Branch |
|---|---|---|
| `signalfd4` answers `EMFILE`, `EPERM` or `ENOSYS` | "1/1 workers running"; 1.5 s after `SIGTERM` still alive, signal pending | refuses the start, names `signalfd4`, exit 1 |
| `io_uring_enter` fails from the 40th call on | "ring unusable, stopping", exit 0 | same log, then `fatal: WorkerRingUnusable`, exit 1 |

The realistic trigger for 03 is a hand-written seccomp allowlist that omits
`signalfd4`. How often that happens is unknown. When it does, no deploy can
stop the proxy gracefully.

Exit 0 after a ring failure matters under `Restart=on-failure`, which does not
restart a unit that exits 0.

### 05, 02 and 01: why the branch leaves them

- **05.** `ci_probe.sh` runs the real `account-lane.sh` on synthetic logs. It
  accepts 2 + 2 against a build of 1 + 3, and also 0 + 4 against 2 + 2. The
  root cause is in #131: seven test roots have no `.name`, so seven suites are
  all called `test`. Naming them in `build.zig` makes an exact comparison by
  name possible and needs no sorting of anonymous counts. **GitHub Actions
  jobs are not starting for this repository.** The latest runs end in seconds
  with "recent account payments have failed or your spending limit needs to be
  increased" (#147). `test.yml` is also dispatch-only, so it never runs on a
  push. No lane accounting executes today.
- **02.** `test_worker.zig` sets `p2c`, no passive ejection and a 2 s deadline
  whatever listener it is given. No existing relay test sets any of those
  three, so none is wrong today. #132 already asks for one constructor shared
  by `main` and the fixtures.
- **01.** The five call sites are real. So is the safety net: the review's
  mutation removed one advance and `zl4_bundle_desync` counted 2 at once.
  This is a readability refactor through the TCP receive path, which carries
  the Issue 77 evidence hooks. It buys no outcome by itself.

## What the review did not list

| | Finding | Evidence | On the branch |
|---|---|---|---|
| A | **A drain relays nothing for UDP and still waits the whole `drain_timeout`.** Replies leave on the listening socket, which the drain closes first. A reply owed at the stop is lost, yet counted in `zl4_udp_packets_down`. | Run: five stops with one live session took 4.05 to 4.10 s at `drain_timeout 4s`; a TCP connection got its reply and stopped in 0.30 s | Fixed: sessions close with the listener, and the same five stops took 1 to 4 ms. The owed reply is still lost; see ADR-0008's amendment |
| B | **A UDP listener on the wildcard answers from the wrong address** on a host with more than one. A connected client never gets the reply. `zl4.conf.example` uses `listen udp 0.0.0.0:5300`. | Run: network namespace, primary 10.9.0.1 plus secondary 10.9.0.100; reply to a `.100` request came from `.1` | Documented, said at start. Not fixed |
| C | **The PROXY header's destination is `0.0.0.0`** on a wildcard listener, TCP and UDP. | Run | Fixed for TCP. UDP needs B's fix |
| D | **PROXY over UDP sends the header as its own datagram**, once per session. The specification's 2026-04-27 revision requires header and payload in the same datagram, every datagram. A real receiver drops everything zl4 relays this way. | Run: dnsdist 2.0.2, requiring the header, answered 0 of 5 queries through zl4 and answered the same query sent with its header in one datagram. zl4's TCP form it accepted | Refused at start since the owner's decision of 2026-12-18. The specified form is not implemented |
| E | **Other starts that degrade without stopping.** A taken `stats` port logs one error and serves on. A health or stats thread that fails to spawn logs nothing. With one of two workers failing to spawn the log says "1/1 workers running". | Stats port: Run. Thread spawns: Verifier. Log line: Read | Not changed |
| F | **`SIGHUP` kills with no drain**, and a second `SIGTERM`, `SIGINT` or `SIGQUIT` during a drain does nothing. | Run | Not changed |
| G | **A Debug build panics on the second UDP request** when `buffer_size` is not a multiple of four: the receive header is read through an aligned cast. A release build relies on the same cast. | Run: `buffer_size 4097` and `4098` abort with "incorrect alignment"; 4096 and 4100 do not | Fixed |
| H | **The drain closed a listener before submitting sends queued on it.** A UDP reply already received was refused. Had another thread opened a descriptor in between, it would have been sent on that one. | Run for the refusal, through a test; the reuse is Read | Fixed: the queue is submitted first |

Smaller items, none changed:
- Datagrams the kernel drops at a full socket buffer appear in no zl4 counter
  (Verifier: 293 of 300 dropped, all counters still).
- `zl4_udp_packets_up` and `_down` count submissions, not sends that
  succeeded (Read; visible in A).
- A session's key ignores the destination address, so one client reaching two
  local addresses shares a session (Verifier; Read).
- Active health checks are TCP connects, also for a UDP listener's backends.
  With `health on`, a backend that answers UDP and accepts no TCP is marked
  DOWN: of 40 new flows over two such backends, all 40 went to the one that
  also had a TCP listener on its port, against 20 and 20 with health off
  (Run, `udp_health_probe.py`).
- `/metrics` stops answering when the drain begins (Read).
- An empty datagram ends a multishot receive in either direction, so each one
  costs a re-arm (Run, `trunc_semantics.c`).

## What the branch changes

On `origin/main`, in the order the changes were made.

1. **UDP, signals, exit status.**
   - `udp.zig`: `MSG_TRUNC` on the return receive; oversized datagrams dropped
     whole in both directions; empty replies relayed; `zl4_udp_oversized`;
     each UDP listener says its limits at start.
   - `main.zig`: `StopSignals` returns a working reader or fails with the
     signals unblocked, before any listener is bound.
   - `workers.zig`, `main.zig`: `Completion.ring_unusable`, and exit 1.
2. **Drain and PROXY.**
   - `worker.zig`: `beginDrain` closes UDP sessions after the listeners.
   - `tcp.zig`: a wildcard listener's PROXY header takes its destination from
     the accepted socket.
3. **What a code review of the first two found.**
   - `worker.zig`: `beginDrain` submits the ring before it closes the
     listeners (H).
   - `udp.zig`, `sys.zig`: the receive header and the client's address are
     read unaligned (G).
   - `main.zig`: `StopSignals.open` also proves the poll works and restores
     the signal mask it found. `wait` no longer spins on a poll error, and a
     failed read no longer keeps it waiting.
4. **After the later checks.** `main.zig` warned at start when a UDP listener
   set `proxy_protocol` (D), and this record gained those checks.
5. **Line references.** The edits above moved 28 of the 82 line references
   the ADRs make into the seven changed files. They are refreshed: 27 by
   mapping through the diff, each checked to name the same line of code as
   before, and one by hand (ADR-0005).
6. **The owner's decision on D.** `config.zig` refuses `proxy_protocol` on a
   `listen udp` block, and `udp.zig` no longer has the code that sent the
   standalone header. The warning of step 4 goes with it.

Twelve tests are new. Seven were also run against the code without the one
change they cover, and failed there: the oversized reply, the empty reply,
the drain, the PROXY destination, the queued reply, the unaligned address and
the refused UDP `proxy_protocol`.
For the signal reader and the exit status, the failing case is the unpatched
binary in `lifecycle_probe.sh`.

Full suite, Debug and ReleaseFast, on arm64:

| Kernel | `a3e0009` | Branch |
|---|---|---|
| 6.12.115 (Debian 13), the floor's pinned sublevel | 1111 of 1209 passed, 98 skipped | 1183 of 1281 passed, 98 skipped |
| 6.18.68 (kernel.org build), the recommended line | 1117 of 1209, 92 skipped | 1189 of 1281, 92 skipped |
| 7.0.0-38 (Ubuntu 26.04) | not run | 1189 of 1281, 92 skipped |

35 of 35 steps succeeded in every run and no suite was reported from cache.
The 72 added tests are 12 tests in each of the six `src/main.zig` suites. The
baseline was run in Debug only. The branch figures are for its final tree.

**GitHub Actions**, once jobs started again on 2026-12-18: `test.yml` passed
on all six lanes, x86_64, for the branch as it stood before step 6 below
(run 50282147043: runner, 6.12.115 and 6.18.60, each in debug and fast). The
pull request carries the run for the final tree.

## Six checks made after the fixes, each against something the fixes had not met

These were made on the branch before step 6 above. The twelfth test, and the
refusal it covers, came after them.

- **x86_64.** The six `src/main.zig` suites were cross-compiled for
  `x86_64-linux` and run in an emulated x86_64 guest on Debian's
  6.12.122 amd64 kernel, as an ordinary user. In Debug and in ReleaseFast
  the branch passed 946 tests, skipped 98 and failed none. `a3e0009` in Debug
  passed 880 and skipped the same 98, by name, in every binary. So none of
  the eleven new tests was skipped there.
- **TCP bundles and UDP on the same ring, two workers.** `mixed_probe.py`
  echoes 4 × 12 MiB over TCP with `recv_bundle on` while 1,050 UDP replies
  arrive: whole, empty, exactly the buffer's size, and longer. On the branch
  all four streams were byte-exact, `zl4_bundle_desync` stayed 0 across 222
  bundles, 300 oversized replies were dropped and none delivered as a prefix,
  and all 150 empty replies arrived. The stop then took 0.23 s with 8 live
  sessions on 2 workers. At `a3e0009` the same run delivered 300 prefixes,
  lost the 150 empty replies and took 6.12 s to stop at `drain_timeout 6s`.
- **Cost on the reply path.** `udp_rate.sh` keeps one worker saturated with
  request/reply round trips of 1,200-byte replies and alternates the two
  builds. Over six paired 5 s rounds the median was 387,679 replies per zl4
  CPU-second at `a3e0009` and 386,227 on the branch: 0.4% lower, inside each
  build's own spread of 2.1% and 1.5%. An earlier sitting of the same check,
  whose log was not kept, gave 0.5% lower. That rules out a gross cost and
  cannot tell a cost of half a percent from none. It is one VM on loopback,
  not a benchmark.
- **D against a real receiver.** See the table above:
  `proxy_receiver_probe.py`.
- **The repository's own CI steps.** With Actions down, `test.yml`'s steps
  were run by hand on each lane's kernel line: All suites, the accounting of
  skips by name in `account-lane.sh`, and the four Required steps. All passed
  in Debug and ReleaseFast on 6.12.115, 6.18.68 and 7.0. The accounting found
  1,275 tests and exactly the expected skips: 92 build-disabled on every
  lane, plus the 6 allowed on the 6.12 line. Only the lane adapter was
  replaced, by a local exec, because each machine already ran its lane's
  kernel. They ran on arm64; the lanes are x86_64.
- **04 under a real supervisor.** `supervisor_probe.sh` runs each build as a
  systemd unit with `Restart=on-failure` and makes its ring fail. Ten seconds
  later the `a3e0009` unit was dead with `Result=success` and no restart: the
  service stays down. The branch's unit had `Result=exit-code`, status 1, and
  four restarts.

## Where each open item is tracked

Filed on 2026-12-18, after the owner's decision
(`docs/agents/decisions.md`).

| Item | Issue |
|---|---|
| B: wildcard UDP listener answers from the wrong address; session key; PROXY destination for UDP | #149 |
| D: PROXY header in every datagram | #150 |
| E: starts that go ahead degraded | #151 |
| F: `SIGHUP`, a second stop signal, `/metrics` during a drain | #152 |
| Kernel drops and failed sends that the counters miss | #153 |
| A reply the backend sends after a drain begins | #154 |
| The three drain risks the code review raised | #155 |
| TCP health checks on UDP backends | #156 |
| 02: the relay fixture's settings | comment on #132 |
| 05: suites compared by totals | comment on #131 |
| `MSG_TRUNC` and incremental buffer consumption | comment on #102 |

## Decisions this leaves with the owner

1. **Exit status after a ring failure.** The branch uses 1, the status every
   other `fatal:` exit has. The review left the policy open.
2. **UDP at shutdown.** The branch makes it honest: sessions end when the
   listener closes. Delivering replies still owed needs a socket that stays
   bound to the port, and that socket stays in the `SO_REUSEPORT` group and
   keeps being handed new flows. That is a design of its own.
3. **B and D** each need a design.
   - B: `IP_PKTINFO` on wildcard listeners, with a `SENDMSG` reply that names
     the source address.
   - D: a PROXY header in front of every datagram. One way needs no copy and
     no second send. A listener with `proxy_protocol` reserves 8 more bytes
     ahead of the payload, 52 in all, by asking for 8 bytes of control data
     it never receives. That is exactly a v2 IPv6 header; a v2 IPv4 header is
     28. Once the client's address is parsed, the header is written over the
     receive header, flush against the payload, and the existing send covers
     both. v1 cannot describe UDP and would be refused on a UDP listener.
   - Decided 2026-12-18: until D is done, `proxy_protocol` on `listen udp`
     is refused at startup (`docs/agents/decisions.md`).
4. **E and F** are product choices: whether a taken `stats` port or a failed
   auxiliary thread refuses the start, and what `SIGHUP` and a second stop
   signal do.
5. **GitHub Actions billing** (#147). Until it runs, the table above is the
   only suite evidence for this branch.

## What was not tested

- **The x86_64 release artifact itself.** The suite ran on x86_64 under
  emulation and then in GitHub Actions. The probes in this record ran on
  arm64 only.
- **Load at scale.** The repository has no UDP benchmark, and the rate check
  above is one saturated worker on loopback.
- **A real NIC.** Everything ran on loopback or a veth pair.
- **More than one worker in the wildcard case**, and B on an IPv6 wildcard.
  C's fix was run on `[::]`: the header names `::1`, `::ffff:127.0.0.1` and
  `::ffff:127.0.0.2` where `a3e0009` said `::` for all three.
- **6.18.60 and the runner's `7.0.0-azure`.** The nearest available builds ran
  instead.

## How the validation was kept independent

- The proxy was rebuilt from `a3e0009`, and every probe here was written for
  this validation. None reuses the review's harness code.
- Fault injection used `strace`, where the review used seccomp. The VMs ran
  natively virtualised, where the review used emulated guests.
- One independent verifier, given only the claims and the artifacts, wrote its
  own harness on 7.0. It confirmed the reproduced candidates, refuted the
  first pass's claim that the UDP relay lost nothing else silently, and
  raised A, C and D. Those were then reproduced here on 6.12.115 before any
  change. A first verifier from a different model family was stopped by its
  provider's content filter after 37 tool calls. Its partial log first
  pointed at A. Both verifiers were language models; the second is from the
  same model family as the first pass.
- A, B, C and D rest on runs made here. Items tagged Verifier do not.
- A code review of the first two commits by a model from a different family
  found G and H, and three weaknesses in the new signal code. G was then
  reproduced here on the unpatched Debug build, and H through a test that
  fails without the fix.

## Raised by the code review and not acted on

None of these is introduced by the branch. Each is Read, not run.

- If the kernel cannot store an overflowed completion, a session's last
  completion is lost and its reference never drops. The drain then never
  ends: the deadline only asks to close sessions that are already closing.
- Closing every session walks the parked-receive list once per session. With
  thousands of receives parked for buffers that is quadratic. `forceClose`
  has the same shape.
- UDP sends do not set `MSG_DONTWAIT`. One held by a full send buffer keeps
  its session's reference, and so can hold a drain.
- If `getsockname` fails on the accepted socket, a wildcard listener's PROXY
  header still names the wildcard. `[::ffff:0.0.0.0]` is not recognised as a
  wildcard.
- A send that fails with `EMSGSIZE` counts in `zl4_io_errors`, not in
  `zl4_udp_dropped`. A 65,527-byte datagram from an IPv6 client to an IPv4
  backend is one such case, whatever `buffer_size` is.
