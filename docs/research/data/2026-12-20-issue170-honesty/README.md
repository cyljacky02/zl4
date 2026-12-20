# #170: honest answers from the health checker (Process / Wire record)

This continues [`../2026-12-20-issue170-clock/`](../2026-12-20-issue170-clock/README.md).
It covers the merge of #170 into integration and two honesty defects found
in review before the push:

1. `sys.sockError` returned 0 when `getsockopt(SO_ERROR)` itself failed, so
   an unreadable socket error counted as "no error". That is not an
   observation of the backend at all.
2. A late look used `TCP_INFO` `tcpi_last_ack_recv` as the handshake time.
   That field is the time of the last ACK received. If the backend sent
   anything after the handshake (a banner), it is the banner's time, so a
   timely backend that greets looked like a late one: a false fail and a
   false DOWN. The previous record listed this under its gaps.

`python3 -B check.py` recounts every row and asserts the table below. It
exits 0 only if every PASS and FAIL is the expected one, with the exact
failing checks and unit tests.

## Merge

`dec12dd` merges `1a9527f` (#170, nine commits on `ac4757f`) into integration
with `--no-ff`. The merge base is `ac4757f` itself. Nothing from `f1a6b4a`
(the scratch commit carrying `.held/`, `.local-run`) is an ancestor. The
1101 files the merge brings in were checked by name: none is under `.held`,
`.discovery`, `__pycache__` or a `*.pyc`, and none matches a path `f1a6b4a`
added.

## What changed in the product (`2dcedd3`)

| Defect | Fix |
|---|---|
| `sockError` returned 0 when the read failed. An eventfd, which is no socket, "passed" a check (RED unit row). | `sys.sockError` returns `?i32`: null if `getsockopt` fails or returns a short length. `answer` turns null into an unknown (`local_other`), logged as unresolved. |
| A late look took the last-ACK time as the handshake time, so a backend's banner after the deadline failed it (RED `greeting` wire row: `[fail, pass, unknown] = [1, 0, 0]`, DOWN). | A late look builds a window for the handshake: from the probe's issue to the earlier of `seen` and the last ACK (+22 ms). If the SYN-ACK is the only segment received (`tcpi_segs_in == 1`), the window is the last ACK ±22 ms. Pass if the window ends by the deadline. Fail only if an exact window starts after it. Otherwise unknown (`local_other`); the log says how late the look was and when the kernel's last ACK was. |
| A probe the last poll saw pending was failed if `now` had passed its deadline, though that poll may have run before the deadline (RED unit row: a handshake that beat the deadline failed). | `look` polls the probe again with timeout 0. Pending then, after the deadline, means pending at it: fail, dated by the deadline. Otherwise `answer` judges it as a late look. |
| A pass was dated by the kernel's point estimate, so rounding could date it after the real handshake (RED unit row in 3 of 6 variants: the old guard dropped the kernel time on 1 ms rounding and failed a timely handshake). | A pass is dated by the earliest its handshake can have been: the exact window's start, or the probe's issue. Its age errs long, never short. A fail is still dated by the deadline it missed. |
| README and `health.zig` stated the starting bound as if it held unconditionally. | They now say it holds only while checks can be issued, the checker runs, and issuing and settling take next to no time. One pass starts checks for at most one tick, so slow `socket`/`connect` calls or a paused or starved checker stretch it. |

No policy, default or metric name changed. Unknowns of issued checks reuse
`local_other`, which a failed `poll` already used.

## Assumptions, and how they were checked

- `tcp_ack` stamps `tp->rcv_tstamp` for the SYN-ACK and for every later
  segment that reaches it, so the last-ACK time is the handshake's while the
  SYN-ACK is the only segment received, and later otherwise. `tcpi_segs_in`
  counts every segment received, the SYN-ACK included (Linux >= 4.2, offset
  140 of `struct tcp_info`; asserted at comptime). A segment counted but never
  passed to `tcp_ack` (a duplicate SYN-ACK, say) only makes the window
  inexact, which is the conservative side.
- The kernel's time and `sys.nowMs` (`CLOCK_MONOTONIC_COARSE`) both advance
  per jiffy. The window allows 22 ms either way: two jiffies of 10 ms
  (`CONFIG_HZ` >= 100) and rounding. Measured with
  [`tcpinfo_probe.py`](tcpinfo_probe.py), 60 loopback connects with sleeps of
  0-148 ms each, in a fresh netns:
  - z149-next 6.18.68, HZ=1000, NO_HZ_FULL: kernel time within ±1 ms of the
    coarse bracket round the connect, `segs_in` 1 in 60/60.
  - z156-floor 6.12.115, HZ=250, NO_HZ_FULL: within ±4 ms, `segs_in` 1 in
    60/60.
  - With a banner 80 ms after the handshake, on both: `segs_in` 2 in 60/60,
    and the last ACK moved to the banner (79-96 ms later).
- Only `ESTABLISHED` and `CLOSE_WAIT` probe sockets are dated. A window that
  contradicts what is known without the kernel (it ends before the probe was
  issued, or starts after the look) is discarded: the look is then judged
  as if there were no kernel time.
- The unit rows run real loopback sockets on the guest's kernel. Only the
  probe's issue time and deadline are placed around the connect by the test.

## Lab

Guests z149-next (6.18.68-061868-generic, boot `ee87f85e`, disk reclaimed:
60% used) and z156-floor (6.12.115+deb13.1-cloud-arm64, boot `7d8c4f7b`).
Zig 0.17.0, `-j1`. Each session was one hold of `flock -x -w 1200
/tmp/zl4-167-timing.lock` (`-w 1500` on z156-floor, where another agent's
run held it first), under `timeout --kill-after=10`. The launchers inside got
`ZL4_TIMING_LOCK=none`, so the lock was never taken twice. Each row ran in a
fresh netns with only `lo` and a private 40000-40031 port range, as uid 501
with no capabilities and `no_new_privs`, under `timeout --kill-after=5 90s`.
Peers are synthetic loopback sockets only. No guest-global setting was
changed, no NIC or Issue 77 work was done, and there was no CI or spend.
Scratch is kept at `~/z167-lab/170h-*` and `~/z167-lab/170clock-h-merged-*`.

Runners: [`h-run.sh`](h-run.sh) (builds a tree, runs suites, `REPS` and
`BASELINE`) and [`diag-run.sh`](diag-run.sh). The merged run used
[`../2026-12-20-issue170-clock/clock-run.sh`](../2026-12-20-issue170-clock/clock-run.sh).
The RED and wip1 runs used an earlier `h-run.sh` that hashed `$0` relative to
the wrong directory, so their `identity.txt` lacks the runner's digest; the
script is otherwise the one here. Consoles are in `inputs/`, and binary
digests in `*/binaries.sha256`.

| Run (binary) | Rows | #169 rows | Unit |
|---|---|---|---|
| z149 `dec12dd` merge (`b00c2dd0`) | 10/10 PASS, including late, cutoff and paused | 4/4 PASS | exit 0 |
| z149 RED `0fac93e`: tests only, `look` extracted (`80f90255`), against `dec12dd` | `greeting` FAIL on both (3 checks: counts `[1, 0, 0]`, no `local_other`, no log line); paused and late PASS | n/a | exit 1. 3 new tests fail in 6/6 variants; the timely-late pass fails in 3/6 (rounding) |
| z149 wip1, working tree (`a189faaa`) | greeting, paused, late, cutoff PASS | n/a | exit 1: the window test bounded `latest` by the slack, ignoring the 1 ms rounding (a test defect, fixed in `2dcedd3`) |
| z149 GREEN `2dcedd3` (`b7a8fe9b`) | 11/11 PASS | 4/4 PASS | exit 0, 6 variants, 0 fails |
| z149 `2dcedd3` x3, `dec12dd` once | 2dcedd3 late, paused, cutoff, greeting: 12/12 PASS. dec12dd: greeting FAIL, the rest PASS | n/a | n/a |
| z156 `2dcedd3` (`37536d2d`) | late, paused, cutoff, greeting, many, scarce, stop: 7/7 PASS | 4/4 PASS | exit 0 |

The `paused` row's age runs from the handshake plus the window's slack: 23-26
ms over the time since the handshake in 5 runs (`age_ms` 793-850), within
the row's ±60 ms. The `greeting` row's log line on 2dcedd3 reads, for
example: `health check unresolved: looked 302 ms after its deadline, and the
kernel's last ACK, 1651 ms after the probe left, may be a later segment than
the handshake; counted unknown (local_other), backend state unchanged`.

## Gaps

- No wire row produces an unreadable `SO_ERROR` or a failed re-poll on a real
  probe socket: neither can be caused without emulation. Unit rows cover
  them, with an eventfd and with real loopback sockets.
- The re-look at the deadline has a unit row only. The race it closes (a
  poll before the deadline, the thread stalled past it) was not forced on the
  wire.
- A `CONFIG_HZ` below 100 would break the 22 ms slack. No x86-64 or arm64
  config offers one. Only HZ=1000 and HZ=250 were measured.
- The starting bound is now stated as conditional. No row forces a pass
  slower than one tick, so how far a slow host stretches it is not measured.
- A synchronous connect error such as `EPERM` from local policy still counts
  as a backend fail (unchanged; see the previous record).
- #162's native UDP adapter is deferred to #171.
