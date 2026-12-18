# Probes and logs for Issue 156: `health on` on a UDP listener

The decision these support is
[ADR-0029](../../../adr/0029-udp-health-names-its-evidence.md).

Everything here was run on two arm64 virtual machines. Loopback, or a veth
pair between two network namespaces where a case needs ICMP rate limiting.
Nothing was rented and no production traffic was involved.

| Log prefix | Kernel | Where it comes from |
|---|---|---|
| `floor-6.12.115` | `6.12.115+deb13.1-cloud-arm64` | Debian 13 cloud image: the kernel floor's pinned sublevel |
| `rec-6.18.68` | `6.18.68-061868-generic` | kernel.org 6.18.68, Ubuntu's mainline build, on Ubuntu 26.04: the recommended line |

`base` is a release build of `77d1c36`, the commit the branch starts from.
`fix` is a release build of `9bbc685`. Each was built on the machine that ran
it with Zig 0.17.0: `zig build --release -Dcommit=<name>`. The `check-form`
log was made with `a54acd9`, which differs from `9bbc685` in tests only.

The table is the floor's. The recommended kernel ran the `fix` rows that have
a `rec-6.18.68` log (the matrix, the veth flows, the DNS server and the lane
accounting) and agreed on every one: 11 of 11 cases OK, 100 of 100 flows
answered again in both veth cases by 5 s, the DNS server followed down and
up.

## What was seen

| Question | Before (`77d1c36`) | After (`9bbc685`) | Log |
|---|---|---|---|
| The issue: two healthy UDP backends, one of which also accepts TCP. 40 new flows. | 40 / 0, the UDP-only one logged DOWN | `health on` alone is refused at startup. With `health_send`: 20 / 20, nothing logged DOWN | `base-matrix` mixed, `fix-matrix` refuses and probe_healthy |
| Neither backend accepts TCP, then one's port closes. 40 new flows. | Both logged DOWN while healthy; 20 of 40 answered once one had died | 40 of 40 answered; it returns to rotation when its port reopens | all_udp_only, probe_closed |
| A backend stops answering with its port open. 40 new flows. | Not detectable without a TCP port | Logged DOWN, 40 of 40 answered | probe_silent |
| An established flow whose backend goes silent (loopback). | 57 sent, 0 answered, all 57 still delivered to the dead backend | 56 sent, 56 answered by the live backend | sticky_silent, probe_moves |
| 100 established flows, backend's port closes, over veth. Answered again after 1 / 2 / 5 / 10 / 20 s. | 6 / 7 / 10 / 15 / 25 | 100 / 100 / 100 / 100 / 100 | `base-flows-veth`, `fix-flows-veth` |
| The same with a backend that goes silent. | 0 / 0 / 0 / 0 / 0 | 0 / 0 or 100 / 100 / 100 / 100 over three runs (probes a second apart, `health_fall 2`) | the same |
| Both again with four workers, at 20 s. | (not run) | 99 of 99, and 98 of 98 | `fix-flows-veth-4workers` |
| Flows of 8 datagrams back to back to a closed port: which completion carries the error. | 10 sends and 3 receives carried ECONNREFUSED; only the receives counted | DOWN after 3 refusals, `zl4_io_errors` 0 | `base-errno`, `fix-matrix` send_error |
| A backend firewall rejecting with `icmp-host-prohibited`. 40 new flows. | 20 EHOSTUNREACH, 20 of 40 answered, no ejection | 3 refused, then out: 37 of 40 answered. IPv6 `icmp6-adm-prohibited`: the same | prohibited, prohibited6 |
| UDP port closed, TCP `check=` port still up, `health_interval 200ms`, a flow every 300 ms or so. | 8 of 17 unanswered, 0 DOWN lines | 7 of 17 unanswered, 3 DOWN and 3 UP lines that name their cause (7 or 8 of 17 over three runs). **Not an improvement in traffic at this interval**; at default timings see `check-form` below. | twin_slow, check_slow |
| A TCP listener: 40 connections; backend 2 stops listening; it listens again. | 20 / 20, then 40 / 0 with one DOWN line, then 20 / 20 with one UP line | The same | `tcp-health` |
| Both backends silent. | (not run) | Both logged DOWN, every client datagram still delivered, no flow moved | fail_open |

What a connected UDP socket learns from one datagram, and what ICMP rate
limiting does to it, is in `logs/floor-6.12.115-kernel-udp-errors.log`.

`health_send` against a real server (`logs/floor-6.12.115-fix-dns.log`,
dnsmasq 2.91): the datagram the README gives for DNS drew a 17-byte answer
with the same id straight from dnsmasq (rcode 5, refused: it had no
upstream, and an answer is all the check asks for). Through zl4, 20 of 20
queries were answered with both servers up and no DOWN line. Stopping one
logged it DOWN ("2 health_send datagrams unanswered in a row") with 20 of 20
still answered, and starting it again logged it UP.

The check form at default health timings (`logs/floor-6.12.115-check-form.log`),
flows unanswered in the 30 s after a server's UDP port closed. `np` is a
throwaway variant of `a54acd9` in which refused datagrams do not count
towards ejection under the check form, the rule one reviewer proposed:

| Case | `a54acd9` | `np` | `77d1c36` |
|---|---|---|---|
| TCP `check=` port stays up, a flow every 0.3 s | 15 of 94 | 42 of 84 | 17 of 93 |
| TCP port closes with it, a flow every 0.3 s | 3 of 98 | 11 of 95 | 3 of 98 |
| TCP port stays up, a flow every 2 s | 6 of 15 | 7 of 15 | 7 of 15 |

Counting refusals saves traffic when flows arrive faster than the server is
put back, and nothing when they do not. Against the build before the change
it makes no difference here: that build ejected at these paces too.

The repository's own lane accounting (`.github/account-lane.sh`) on
`9bbc685`, Debug and ReleaseFast, each compiled from scratch. The receipts
are the last lines of `logs/*-fix-summary.log`:

| Kernel (`LANE_KERNEL`) | `zig build test` | Run directly | `account-lane.sh` | This change's nine tests, six suites |
|---|---|---|---|---|
| 6.12.115 | exit 0, 35 of 35 steps, 1,237 of 1,335 passed, 98 skipped | 1,335 tests, 98 skips: 92 build-disabled, 6 allowed for the line | exit 0 | 54 rows, 54 OK |
| 6.18.68 | exit 0, 35 of 35 steps, 1,243 of 1,335 passed, 92 skipped | 1,335 tests, 92 skips: 92 build-disabled, 0 allowed for the line | exit 0 | 54 rows, 54 OK |

Both optimize modes gave the same figures on each kernel.

The two relay tests can fail (`probes/mutate.py`, kernel 6.8, Debug): with
the session move undone in a copy of `src/udp.zig`, the test of the move
fails and the other passes; with a refusal on a send made an I/O error again,
the reverse.

Two earlier receipts were wrong and are not kept. The first accounting
passed while rerunning test binaries from a cache that older builds had used
(`floor_lane.sh` says how), and the three tests in `src/health.zig` were not
collected at all until `a54acd9` listed the file in `src/main.zig`. Both
showed only when the tests were looked for by name.

## Not tested

- x86_64, and any kernel but these two. One early pass of the loopback
  cases on 6.8.0-117 (below the floor) agreed with the floor and is not kept
  here. On the recommended kernel the `base` build, the TCP comparison, the
  four-worker flows and the check-form comparison were not run.
- A physical NIC or a routed network. The veth pair stands in for one: its
  ICMP limiter is the kernel's default (`icmp_ratelimit` 1000 ms).
- GitHub Actions. `test.yml` was not dispatched.
- A refusal carried by a receive completion, and every refusal other than
  ECONNREFUSED, have no unit test of the completion path: `isRefusal` is
  tested as a function, and the matrix covers them on the real binary
  (prohibited, prohibited6).
- More than one worker, more than two backends, `balance` other than
  `round_robin`.
- Default timings, except in `check_default_timings.py`. The other cases
  use `health_interval 200ms` (1 s over veth).
- The ICMP limiter figures are one run of ten probes each.

## Probes

All need Python 3. Those marked root also need `iproute2`, and `iptables`
where they reject.

| Probe | What it asks | Needs |
|---|---|---|
| `probes/udp_health_base_matrix.py <zl4>` | What `health on` does on a build before the fix: eight cases. With `dbg_patch.py` applied to a copy of `src/udp.zig`, send_error and prohibited also print which completion carried which errno. It was named `udp_health_matrix.py` when the `base` logs were made. | root for prohibited |
| `probes/udp_health_matrix.py <zl4>` | The eleven cases ADR-0029 specifies, each judged OK or NOT OK. Exit status 1 if any is not. | root for prohibited and prohibited6 |
| `probes/udp_flows_veth.py <zl4> closed\|silent [--no-tcp] [--health-send]` | 200 established flows over a veth pair; how many of a dead backend's 100 are answered again, by time. | root |
| `probes/kernel_udp_errors.py` | No zl4: what one empty datagram learns for six kinds of address, with and without `IP_RECVERR`, and how many once-a-second probes still see a closed port beside 2,000 datagrams a second. | root |
| `probes/dns_probe.py <zl4>` | `health_send` with the README's DNS datagram against two dnsmasq servers, one of which is stopped and started again. | `dnsmasq` |
| `probes/dbg_patch.py <copy of udp.zig>` | Throwaway instrumentation, tagged `[DEBUG-156]`, for the errno tallies. Never applied to the tree. | |
| `probes/tcp_health_probe.py <zl4>` | A TCP listener's health check, to compare the two builds. | |
| `probes/check_default_timings.py <zl4> [pace] [both]` | The check form at default health timings: flows lost in 30 s after a server's UDP port closes, with its TCP port up or closed with it. `nopassive_patch.py` makes the throwaway variant it is compared with. | |
| `probes/checker_cap_probe.py` | A reviewer's probe. Its `cap_trial` puts 255 and then 256 check targets that never answer ahead of one that does, and counts the connections the last one gets: `logs/floor-6.12.115-fix-probe-cap.log`, 7 and then 0. That is the checker's 256-probe cutoff, older than this change and not part of it. It ran from the reviewer's working copy; the file is the same. | root |
| `probes/mutate.py <copy of udp.zig> move\|send` | Undoes one part of the change in a copy, to show that the relay test for it fails. | |
| `probes/floor_fix.sh`, `floor_lane.sh`, `floor_extra.sh`, `floor_check_form.sh` | The order the runs were made in, by `floor.sh` (`ZL4_VM`, `LOGPFX` and `LANE` choose the machine, the log names and the kernel line). Paths are the machine's own. | |
