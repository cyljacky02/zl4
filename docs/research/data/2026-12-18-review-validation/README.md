# Probes and logs for the 2026-12-18 review validation

The note these belong to is
[`../../2026-12-18-architecture-review-validation.md`](../../2026-12-18-architecture-review-validation.md).

Everything here was run on arm64 virtual machines, on loopback or a veth pair.
Nothing was rented and no production traffic was involved.

## Machines

| Log prefix | Kernel | Where it comes from |
|---|---|---|
| `floor-6.12.115` | `6.12.115+deb13.1-cloud-arm64` | Debian 13 cloud image: the kernel floor's pinned sublevel |
| `rec-6.18.68` | `6.18.68-061868-generic` | kernel.org 6.18.68, Ubuntu's mainline build, on Ubuntu 26.04: the recommended line |
| `runnerlike-7.0.0-38` | `7.0.0-38-generic` | Ubuntu 26.04's own kernel: the nearest thing to the runner lane's `7.0.0-azure` |

One more run used `6.8.0-117-generic`, below the floor, for the UDP probe on
the branch only. Its result is in the note.

`zl4-base` in the logs is a release build of `a3e0009`. `fix` is a release
build of the branch. Both were built on the machine that ran them, with Zig
0.17.0: `zig build --release -Dcommit=<name>`.

## Probes

Run each from a directory that holds the two builds. All need Python 3; the
shell ones need bash 4 or newer.

| Probe | What it checks | Needs |
|---|---|---|
| `probes/udp_probe.py <zl4> [--buffer-size N] [--buffers N] [--family 6]` | 15 datagram sizes each way, directly and through zl4. A new client socket and a quiet window per probe. Prints what arrived and the counters. | |
| `probes/trunc_semantics.c` | What a multishot receive reports for a datagram longer than its provided buffer, and for an empty one: plain `RECV`, `RECV` with `MSG_TRUNC`, and `RECVMSG`. | `liburing-dev`; `cc -O2 trunc_semantics.c -luring` |
| `probes/lifecycle_probe.sh <zl4>` | A refused `signalfd4`, a ring that fails after a good start, `SIGHUP`, a taken `stats` port, a second signal during a drain. Fault injection is `strace -e inject=`. | `strace` |
| `probes/drain_proxy_probe.py <zl4>` | A UDP reply owed when the stop arrives, with a TCP control. The PROXY header's wire form for UDP, and its destination on a wildcard listener. | |
| `probes/drain_time.py <zl4> [seconds]` | How long five stops take with one live UDP session. | |
| `probes/vip_probe.sh <zl4> [listen-address]` | A client in its own network namespace reaches a host with a primary and a secondary address. Which address does the reply come from? | root |
| `probes/wildcard_probe.py <zl4>` | The same question on loopback, with 127.0.0.2. | |
| `probes/odd_buffer_size.py <zl4> <buffer_size>` | Four UDP requests at a `buffer_size` that need not be a multiple of four. Meant for a Debug build (`zig build -Drelease=false`). | |
| `probes/ci_probe.sh <checkout>` | Runs the real `.github/account-lane.sh` on synthetic build summaries and stand-in suites whose per-suite counts differ. | |

`lifecycle_probe.sh` and `vip_probe.sh` use fixed ports between 24301 and
24954.

## Logs

- `logs/floor-6.12.115.log`, `logs/rec-6.18.68.log`,
  `logs/runnerlike-7.0.0-38.log`: `udp_probe.py` for IPv4 in full and IPv6 in
  summary, `lifecycle_probe.sh` and `drain_proxy_probe.py`, for `zl4-base` and
  then for `fix`. In the UDP table, rows where all four columns read `ok` are
  left out. The first line counts the suites that machine's two full-suite
  runs of the branch (Debug and ReleaseFast) reported from cache: zero means
  every suite ran.
- `logs/trunc-semantics.log`: `trunc_semantics.c` on the three kernels.
- `logs/vip-6.12.115.log`: `vip_probe.sh` three times: `zl4-base` on the
  wildcard, `fix` on the wildcard, `fix` bound to the secondary address. The
  branch does not change this result.
- `logs/drain-time-65k-and-odd-sizes-6.12.115.log`: `drain_time.py` for both
  builds; `udp_probe.py` at `buffer_size 65k` in both families, for `zl4-base`
  and then for `fix`; `odd_buffer_size.py` against Debug builds of both.

## How to read the UDP table

Each row is one datagram size. The four columns are a request sent directly to
the backend, a request through zl4, a reply directly, and a reply through zl4.

- `ok`: one datagram arrived and matched byte for byte.
- `LOST`: nothing arrived.
- `SHORT n`: one datagram arrived holding only the first `n` bytes.

## Limits

- The lifecycle cases inject a fault into one syscall. They show what zl4 does
  when that call is refused. They do not show how often it is refused.
- The UDP sizes target the limits. Their pass rates say nothing about ordinary
  traffic.
- No run measured load or throughput.
