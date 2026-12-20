# #183: returned credit gives parked receives a turn (Process / Wire)

**Follow-up:** [bounded bulk turns](bounded/README.md) covers the unbounded
headroom wake left in these first builds, including the oversized-queue RED,
repeated matrix and 40-listener zero-credit recovery. This page retains the
original revisions and results.

Issue #183 (G2.16 of #167). One Debian 13 arm64 guest, `z156-floor`, kernel
`6.12.115+deb13.1-cloud-arm64`, boot `7d8c4f7b-e26b-4c53-a16b-7c985cfe129b`,
Python 3.13.5, Zig 0.17.0, native release builds made in the guest. Identity
and digests: [`identity.txt`](identity.txt). No NIC, Issue 77, CI or spend.

| Build | Commit | `zl4` sha256 |
|---|---|---|
| baseline | `dba2290` (local integration at the start) | `ef22ea5c…69fe1902` |
| candidate | `3fbc24d` (this branch; the product change is `765896d`) | `2efc9863…5ef98e4` |

## The test

[`bench/wire/credit.py`](../../../../bench/wire/credit.py), one fresh network
namespace per row (`credit.sh`: `sudo timeout 90s unshare -n`, guest-wide
exclusive `flock` on `/tmp/zl4-167-timing.lock`). The driver builds a private
veth pair, shapes only that veth, and starts the proxy as the calling user
without supplementary groups. One worker; `tick 5s`, so no tick falls inside
the 1.1 s window and a tick cannot be the recovery path.

Pressure: listener A answers a slow client over the veth at 1 kbit/s; its
backend sends 1,200 B replies until `zl4_bufs_held` reaches `count - free`
(64 × 4 KiB small arena, or the default 8,192 × 32 KiB with 144 A flows). A's
held buffers do not change during the window: the row is invalid (exit 2)
if `bufs_held` moved, if a quiet listener's socket dropped, or if the proxy
did not start.

Offered work goes to listeners on loopback. Their backends verify every
datagram (exact bytes, the session's upstream tuple, no duplicate) and take
the arrival time from the kernel (`SO_TIMESTAMPNS`), so harness scheduling
does not inflate an age. After the window the shaping is removed, nothing more
is sent to the quiet side, and every request must then arrive (recovery).

- `credit`: quiet B, 12 requests. `--burst stop` sends them while the proxy is
  SIGSTOPped, so they arrive as one batch; `live` does not stop it; `--paced`
  spaces them 3 ms (the no-park control). Requirement: 12/12 before relief.
- `fair`: W short listeners (6 each) and one long one. Without `--stream`,
  each listener's burst arrives after the previous one used the free
  credit; `--first` sets who goes first. With `--stream`, the long listener
  gets 16 back-to-back requests every 2 ms (or 1 every 1 ms) for the whole
  window, beginning before the short ones (`long`) or after they are queued
  (`short`). Requirement: every short queue complete before relief; a
  busy-socket overflow while buffers are free is a violation.
- `zero`: nothing free. Requirement: no progress, no more than 40 loop turns
  (no futile resubmission), and full recovery after relief.
- `nopress`: harness negative control.

`oldest eligible age` is, per request, kernel receipt minus send, or relief
minus send for one still waiting; the column is the maximum over short or
quiet listeners. `aggregate` counts every request received before relief.

## Result (`matrix-m3.jsonl`, `summary-m3.txt`)

ABBA order per case (candidate, baseline, baseline, candidate), 22 cases,
88 rows, no invalid rows. Candidate: 44/44 meet the requirement. Baseline:
every pressure row with free credit and a burst fails except one of two
`credit default live` rows (a live burst need not exhaust the arena), and
every control passes.

| Case | Baseline: quiet before relief, oldest age | Candidate |
|---|---|---|
| credit small, 7 free, burst (stop / live) | 7/12, ~1.1 s (both) | 12/12, ≤ 0.18 ms |
| credit small, 1 free, burst | 1/12, ~1.1 s | 12/12, 0.11 ms |
| credit default 8,192, 7 free, burst | 7/12, ~1.1 s | 12/12, ≤ 0.09 ms |
| credit default, live | 7/12 and 12/12 | 12/12, 12/12 |
| fair small, 3 free, 1 or 8 shorts, either order | 3/6 or 24/48, ~1.1 s | all, ≤ 0.37 ms |
| fair default, 3 free, 32 shorts, either order | 96/192, ~1.1 s | 192/192, ≤ 0.08 ms |
| fair stream 16 every 2 ms, 8 shorts, long first | 33/48 and 45/48; busy socket overflowed 8,608 and 8,574 | 48/48, 0.08 ms; long 8,848 forwarded, 0 overflow |
| fair stream, 8 shorts, shorts first | 3/48; 8,562 and 8,578 overflowed | 48/48, 6.8 ms (includes the stop that queued them) |
| fair stream, default, 32 shorts, either order | 160–163/192 or 3/192; ~8,600 overflowed | 192/192, ≤ 6.8 ms; ~8,990 forwarded |
| paced controls (credit, fair) | pass, no park | pass, no park |
| zero, small/default, 1.1 s and 4 s | 0 progress, 3 loop turns, recovers | identical |
| nopress | pass | pass |

Work per turn: one parked receive per worker lap, taking at most the free
buffers (below an eighth of the arena). In the one-free row the candidate
parked 13 times and turned 27 laps for 12 requests; in the busy stream about
one lap per request (6,726–9,102 laps for 8,848 requests in the small-arena stream rows, 1,916–2,740 parks).
At zero credit both builds turn 3 laps in 1.1 s and in 4 s: nothing is
submitted into a dry ring (#28).

## After merging the integration tip (`matrix-m4.jsonl`, `summary-m4.txt`)

The local integration moved to `4261937` (#188, #189, #192) during this work.
Merged as `2b3ab0a`; the conflict was in `worker.zig`, where #189 counts control
operations before a draining worker may release its backing, so the turn's
no-op became a counted control (`Op.turn`). Same guest and boot, same driver
(`b2ca3c2b…`), builds `-j1` under the exclusive lock, digests in
[`identity-m4.txt`](identity-m4.txt). Same 22 cases, ABBA, 88 rows, none
invalid.

- Merged candidate `2b3ab0a`: 44/44 meet the requirement.
- Integration tip `4261937`, the applicable baseline now: fails every pressure
  row with free credit and a burst or stream (7/12, 1/12, 3/6, 24/48, 96/192;
  streams 3/48 to 42/48 and 3/192 to 74/192 with about 8,600 busy requests
  overflowing their socket). Both `credit small live` rows and one of two
  `credit default live` rows passed on the tip: a live burst need not exhaust
  the arena. Controls (paced, zero, nopress) pass on both.

## Supporting seam: Worker Dispatch

`zig build test` (all 35 steps, rerun four times each on candidate and
baseline trees, rc 0, and once on the merge with `-j1`, rc 0; the `failed command` lines in the logs are steps that
print expected warnings). New or changed cases:

- `src/rearm.zig`: oldest-first turn at 1 free and none at 0; a newly due
  receive queues behind waiters while credit is short; retirement at head,
  middle and tail; an unused turn (paused or refused) does not let a later
  receive past the queue; a slot retired and reused at once rejoins at the
  tail.
- `src/udp.zig` (real ring): with seven buffers back and an idle return
  receive at the head of the queue, the parked listener behind it relays its
  datagram with no tick and no other completion than a 2 s timer that must
  not fire.
- `src/worker.zig`: a turn the ring refuses is retried by the tick once, and
  a retired neighbour is never submitted.

## Limits

- One kernel. The 6.18.68 guest (`z149-next`) was in memory reclaim and was
  not used; no row here speaks for another kernel.
- SIGSTOP is used to make a burst arrive as one batch, as in the 2026-12-19
  record; the `live` rows show the stall without it but not every time.
- Ages are sub-millisecond on loopback with fast backends; they show order
  and absence of a stall, not a production latency.
- Retirement, generation reuse, cancellation and ring refusal are covered at
  the Worker Dispatch seam only; no Process / Wire row retires a waiter.
- Policy: ADR-0006 says headroom wakes stay flush-driven; turns below the
  bulk wake are driven by each worker lap, including the lap a queued no-op
  completes. That extends ADR-0006 (one of the ADRs #167 says these
  contracts reopen) and needs the owner's review before it lands.

## Replay

In the guest, in a new scratch directory with `base/` and `c3fbc24d/`
checkouts each built with `zig build -j1 --release -Dcommit=<commit>`, and
`bench/wire` copied from the candidate:

```bash
bash matrix.sh <scratch-name> <label> c3fbc24d   # appends ev/matrix-<label>.jsonl
python3 summarize.py ev/matrix-<label>.jsonl
```

`base.jsonl` holds the first red rows against the baseline, from an earlier
driver revision (2-byte messages, harness receive times).
