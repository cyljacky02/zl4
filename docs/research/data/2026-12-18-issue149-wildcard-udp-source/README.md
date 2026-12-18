# Probes and logs for Issue 149

The note these belong to is
[`../../2026-12-18-issue149-wildcard-udp-source.md`](../../2026-12-18-issue149-wildcard-udp-source.md).
The decision is [ADR-0029](../../../adr/0029-wildcard-udp-listener-answers-from-the-address-reached.md).

Everything here ran on arm64 virtual machines on one laptop, on veth links
between network namespaces. Nothing was rented, and no real NIC was involved.

## Machines

| Directory under `logs/` | Kernel | Where it comes from |
|---|---|---|
| `6.12.115` | `6.12.115+deb13.1-cloud-arm64` | Debian 13 cloud image: the kernel floor's pinned sublevel |
| `6.18.68` | `6.18.68-061868-generic` | kernel.org 6.18.68, Ubuntu's mainline build, on Ubuntu 26.04: the recommended line |
| `7.0.0-38` | `7.0.0-38-generic` | Ubuntu 26.04's own kernel |

`base` in the logs is a release build of `77d1c36`, the commit the work
started from. `fix` is a release build of this branch. Both were built on the
machine that ran them, with Zig 0.17.0: `zig build --release -Dcommit=<name>`.

## Probes

All need root and Python 3.12 or newer, and `ip`. Run each from `probes/`
inside an isolated host or disposable VM (or a private mount/network
namespace). `netlab.py` scopes its namespaces to each invocation and removes
only the namespaces it created; the older unchanged archive probe
`vip_probe.sh` below still uses fixed namespace names (`zc`, `vzh`) and must
not be run on a shared host namespace registry.

| Probe | What it answers | Also needs |
|---|---|---|
| `netlab.py` | Builds and removes the network the others run in: a client, a router, and a host with two addresses on one link, one on another, and a routed prefix. Imported, or run by itself to look at the network. | |
| `pktinfo_facts.py` | With plain sockets and no zl4: what a wildcard socket is told about each kind of destination, and which source address the client sees for each way of answering. | |
| `sendmsg_lifetime.py <binary>` | Which of a `SENDMSG`'s pieces io_uring reads again when the send had to wait for room in the send buffer. Builds nothing: compile `sendmsg_lifetime.c` first. | `cc`, `liburing-dev`, `tc` |
| `wildcard_e2e.py <zl4> [--workers N] [--rounds N]` | A real zl4 with listeners on `0.0.0.0`, `[::]` and one address: where each reply comes from and whether a connected client gets it; sessions per address; many clients; replies that wait for send-buffer room; NAT and TPROXY rules; an address removed. | `tc`; `iptables` for Part 5 |
| `reply_pressure.py <zl4>` | Named replies when the send buffer is full and the submission queue wraps while they wait: 128 entries, three clients at three addresses, 60 replies each through a slow link. Each reply carries its session's tag. | `tc` |
| `neighbour_flush.py <zl4>` | Whether a named reply still gets out when the host has to find its next hop first: every neighbour table is emptied before each request. | |
| `rate.sh <label> <zl4> <listen> <label> <zl4> <listen> [bytes] [pairs] [seconds]` | Replies per second of zl4 CPU for two variants. Both run throughout and the load moves between them every second; the figure is the median of the pairs' ratios. A sanity check, not a benchmark. Uses `udp_rate.c` of the 2026-12-18 review validation. | `cc` |
| `mutations.py [checkout]` | Each test against the code with one behaviour removed: the diff that proves the change landed, and the tests it turned red. No root. | `zig` |

`../../2026-12-18-review-validation/probes/vip_probe.sh` is the probe the
issue itself cites. It was run unchanged, before and after.

## Logs

One directory per kernel, each holding the same files:

- `facts.md`: `pktinfo_facts.py`.
- `lifetime.md`: `sendmsg_lifetime.py`.
- `vip-base.txt`, `vip-fix.txt`: the issue's probe.
- `e2e-base-w1.md`, `e2e-fix-w1.md`, `e2e-fix-w4.md`: `wildcard_e2e.py` for
  the unpatched build, and for the fix with one worker and with four. Logs
  are preserved verbatim from the runs: in Part 3, sequential rounds can
  reuse an ephemeral port and continue an earlier session (9,553 sessions
  opened for 9,600 answered clients across the six post-fix logs, with zero
  same-round port sharing), and in Part 1 `[::]` receives no IPv4 multicast
  (18 of 90 group rows `nothing`, matching plain sockets).
- `reply-pressure.md`: `reply_pressure.py`, three runs.
- `neighbour-flush.md`: `neighbour_flush.py`.
- `suite.log`: the repository's full suite and its own lane accounting
  (`.github/account-lane.sh`), Debug and ReleaseFast. Only the lane adapter
  was replaced, by a local exec, because the machine already ran the lane's
  kernel.
- `rate-*.log`: `rate.sh`, five comparisons: `null` is one build against
  itself, `bound`, `any4` and `any6` are the fix against `77d1c36` on a
  listener at `127.0.0.1`, `0.0.0.0` and `[::]`, and `same-binary` is the fix
  on `0.0.0.0` against the fix on `127.0.0.1`. `rate-earlier/` is the sitting
  before, whose `fix` was built a few commits of this work earlier: the same
  send and receive path, without the last tests and the one-time warning.

`mutations.log` is `mutations.py` on 6.12.115: the fifteen mutations of the
note's "Tests" section.

## Reviews

- `reviews/council/`: the brief put to two independent reviewers before the
  design was fixed, their reports and probes, the author's own answer
  written first, and what was decided from them.
- `reviews/explorer-1/`: the files of an adversarial pass that its provider
  cut off before it reported. Raw: its harness and what it printed.
- `reviews/explorer-2/`: the second adversarial pass: its report, its 30
  mutations and their results, and the tests it proposed.
- `reviews/independent-verification/`: post-implementation independent review
  and empirical verification on Linux arm64 (`6.12.115` and `6.18.68`), with
  fresh compiles from `git archive`, fault injection, cost check, probe
  safety checks, and the two-round post-exit UDP handover investigation
  tracked under #142.

## How to read the e2e tables

- **Reply came from**: the source address an unconnected client saw.
- **Connected client**: whether a client that connected its socket received
  the reply. The kernel hands such a socket only datagrams from the address
  it connected to, so `TIMEOUT` means the reply came from somewhere else.
- A group destination (broadcast, multicast) has no connected-client column:
  no reply can come from a group address.

## Limits

- One laptop, virtual links. The rate figures say nothing about a NIC.
- The destinations were chosen to cover every kind a wildcard socket can be
  sent to. How often each occurs in a deployment is not measured here.
- VRF was not run. TPROXY was run for the same port only.
- The reviewers' own runs were on Linux 6.8 in a container, below zl4's
  floor.
