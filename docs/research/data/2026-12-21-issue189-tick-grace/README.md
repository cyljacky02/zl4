# #189 regression: a drain deadline that waited for a tick longer than the grace

This is a follow-up to [#189](https://github.com/cyljacky02/zl4/issues/189). The process-wide stop bound (#191) is a separate issue and is not covered here.

## What #184 saw

[#184](../2026-12-20-issue184/README.md), deviation 2: `smoke/rows2.jsonl` and `rows3.jsonl` (`git show c6950e2:…`) were taken with `tick 5s` and `drain_timeout 3s`. SIGTERM arrived while an idle TCP relay was still open. The stop then failed with `WorkerUnsettled`: "operations still in flight 3130 ms past drain_timeout (connections 1 … cancels, deadlines and credit turns 2, … ticks 1)".

## Cause (confirmed)

On integration `3b53574`, which is unchanged in `src/` through `00d61a1`, a draining worker closed what was still alive only in `onTick`. Its ring wait ended only when a completion arrived. Two consequences:

- The forced close came at the first tick after `drain_timeout`.
- `settle()` checks the `drain_timeout` + 2 s give-up after dispatch.

When the tick period is longer than the 2 s grace, that tick can be the same lap that gives up. The relay's two receive cancels are written, then abandoned immediately. That matches the #184 log: one connection, two cancels, one tick.

This is not a driver artifact. The relay was real and both peers held it open. The product's contract (README "Graceful shutdown", step 3) is to close survivors at `drain_timeout`. Where the stop lands in the tick period decides the outcome:

| SIGTERM at (into the 5 s tick period) | drain deadline | next tick | baseline outcome |
|---|---|---|---|
| 3.5 s (`held`) | 6.5 s | 10 s ≥ give-up 8.5 s | exit 1 `WorkerUnsettled` at ~6.5 s after TERM |
| 0.5 s (`held_early`) | 3.5 s | 5 s < give-up 5.5 s | exit 0, but the relay is closed 1.5 s late (~4.5 s) |

## Fix (worker-local progress only)

`src/worker.zig`:

- `settle()` closes survivors on the lap that reaches `drain_deadline` (`forceClose`, unchanged).
- While draining, `waitForCompletions` passes a relative timeout with the enter (`IORING_ENTER_EXT_ARG`, Linux 5.11; the floor is 6.12). The timeout runs to the next of the drain deadline and the give-up bound.

No kernel operation is added, so terminal ownership of control operations is unchanged. These are also unchanged: the 2 s grace, `drain_timeout`, the TCP forced close, the UDP cutoff at drain start, and the tick as the retry cadence. The wait stays bounded: it ends at the give-up bound at the latest, and settle abandons there as before.

The first fix build (`e78d570`) **hung** after SIGTERM. std's `IoUring.sq_ring_needs_enter` asserts that the flags it receives start at zero. The build passed `GETEVENTS|EXT_ARG` in, which is unreachable in ReleaseFast. strace (`z149-next/debug/`) shows the worker never entered the ring again. A Python probe shows that the kernel's EXT_ARG timeout itself works (`ETIME` at 300.1 ms). The wait-bound unit test and the `held` wire case both caught the hang. `3c10874` passes zeroed flags.

## Tests

Worker Dispatch (`src/worker.zig`, real ring, forked fixture):

- "a held relay is closed on the lap that reaches the drain deadline, not at a later tick": tick 5 s, drain 3 s, deadline reached with no tick.
- "a draining worker's wait ends at its drain deadline, not at a longer tick": the real `waitForCompletions` → dispatch → `settle` loop, tick 5 s, drain 200 ms. On the baseline it reproduces the exact symptom: `operations still in flight 4801 ms past drain_timeout (connections 1, … 2, … ticks 1)`.

Process / Wire (`test/wire/control_retirement.py`, new cases `held`, `held_early`, `held_closed`): the real release binary runs as UID 501 with `no_new_privs`, in a fresh loopback-only netns. The driver proves the relay first with an exact echo. Witnesses that do not come from zl4:

- exit status and the time from TERM to reap;
- the time at which each peer's own socket sees EOF or reset (`peer_end_ms`);
- after exit, a **fresh listener on the TCP port accepts a real connection** and passes its payload (`tcp_replacement_accepts`);
- the UDP socket-table scan and the replacement binds from #189.

Driver artifacts found and corrected before any behaviour edit (receipts kept):

1. `red1`: a plain TCP replacement bind fails on the relay's own TIME_WAIT, because zl4 closes first. This poisoned later `idle` rows. The TCP checks now set `SO_REUSEADDR`, under which Linux still refuses while a socket listens, and record `tcp_states_at_exit`.
2. `red1` `held_closed` closed the client side only, which leaves a half-open relay. It now closes both ways, as #184's `14ddf33` did.

## Results

| Kernel / boot | Binary | held | held_early | held_closed | #189 cases (idle, traffic, window, refuse, delay, withhold) |
|---|---|---|---|---|---|
| 6.18.68 `ee87f85e` | `3b53574` `e525a64d` (red2, 3 rounds) | **0/3**: exit 1 `WorkerUnsettled` 6.50–6.51 s, peers EOF 6.50–6.51 s | 3/3 clean, 4.50 s | 3/3 | all ok 3/3 each |
| 6.18.68 | `00d61a1` `9245a9ec` (latest integration, 2) | **0/2**, 6.51 s | 2/2, 4.50–4.51 s | 2/2 | not rerun |
| 6.18.68 | `3c10874` `b1b7727f` (fix, 5 rounds) | **5/5** exit 0 3.00–3.01 s, peers EOF ≤ 3.012 s, replacement accepts | 5/5, 3.00–3.01 s | 5/5 | 30/30 ok (withhold: the fail-stop `WorkerRingUnusable`, as #189 expects) |
| 6.12.115 `7d8c4f7b` | `00d61a1` `d1ba9bc3` (3) | **0/3**, 6.49–6.51 s | 3/3, 4.49–4.51 s | 3/3 | not rerun |
| 6.12.115 | `3c10874` `f5f5cbf3` (3) | **3/3** 3.00–3.01 s | 3/3, 3.00–3.01 s | 3/3 | 18/18 ok |

**Integrated rerun** after merging integration `e3a0a18` (#171) as `664a8b4`. Against that integration, `src/` differs only by this fix and its tests (`merged-664a8b4/`):

| Kernel | Binary | held | held_early | held_closed | #189 cases | Suites |
|---|---|---|---|---|---|---|
| 6.18.68 | `664a8b4` `8901bf0e` (3 rounds) | 3/3, 3.001–3.003 s | 3/3, 3.001–3.009 s | 3/3 | 18/18 ok | Debug and ReleaseFast 35/35, 1639/1731 (92 skipped) |
| 6.12.115 | `664a8b4` `14d17d9a` (2 rounds) | 2/2, 2.997–3.009 s | 2/2, 3.003–3.012 s | 2/2 | 12/12 ok | not run (disk) |

The 2.997 s row ended 3 ms before `drain_timeout` by the driver's clock. The worker's clock is `CLOCK_MONOTONIC_COARSE` (`sys.nowMs`), which is one jiffy coarse. That clock choice predates this change.

Mutants, each applied alone to `3c10874`. Both halves of the fix are needed, and each is caught:

| Mutant | Dispatch tests | Wire `held` |
|---|---|---|
| A: no deadline close in `settle` (bounded wait kept) | both fail | 0/2: `WorkerUnsettled` at **5.00 s** (drain + grace exactly: the wait is bounded, but the deadline does nothing) |
| B: no bounded wait (`settle` close kept) | wait-bound test fails with the #184 symptom | 0/2: `WorkerUnsettled` at 6.50 s (the baseline) |

`mutA`/`mutB` without the `2` suffix are the same mutants on the hanging `e78d570`. Their wire rows hung on the assert defect and are kept as attempts only.

Suites at `3c10874`'s tree (complete archive, including `bench/`), z149-next, `zig build test -j1`, private netns, unprivileged: **Debug 35/35 steps, 1627/1719 passed (92 skipped); ReleaseFast 35/35, 1627/1719 (92 skipped)** (`suites.out`). `suite-suite-rf.log` is an earlier run from an archive without `bench/`. Its 6 failed steps are `bench/` FileNotFound compile errors only, and every main test step passed. On 6.12.115 only the two new tests ran (`unit-units.log`, 2/2). The guest's disk (1.6 GB free) did not allow the full suite there.

## Replay

Each session ran under a single `flock -x -w 1200 /tmp/zl4-167-timing.lock` with `timeout` (2200 s or 3000 s), with no nested locks. Zig 0.17.0, `-j1`. The scripts and drivers used are next to their receipts (`session.sh`, `suite2.sh`, `debug/`, `driver*/`).

```sh
git archive --format tar.gz -o zl4-189u-REV.tar.gz REV src build.zig build.zig.zon test
flock -x -w 1200 /tmp/zl4-167-timing.lock timeout -k 10 2200 bash session.sh "$S" "$(uname -r)" "$BOOT" "$ZIG" \
  build:fix:zl4-189u-REV.tar.gz:REV 'wire:fix:held,held_early,held_closed,idle,traffic,window,refuse,delay,withhold:5:green'
```

Guest scratch (kept): z149-next `~/z167-lab/189u-1797784048-375601`, z156-floor `~/z167-lab/189u-1797786840-446532`.

## Not shown, gaps

- A cancel that the ring **refuses** during the drain is still asked for again only at the next tick. With a tick longer than the grace, a forced close whose cancels are refused can still reach the give-up. That case is not exercised (#189's `window` uses `tick 20ms`) and is not fixed here. *(Fixed afterwards: [`2026-12-21-issue189-drain-wake`](../2026-12-21-issue189-drain-wake/README.md), with the `window_long` wire case.)*
- The give-up bound is still worker-local. A worker blocked inside a system call never reaches it (#191).
- The replacement is a plain listener, not a zl4 successor. Health/metrics threads and an active (non-idle) stream at the stop are not exercised.
- Two arm64 guests, one worker. This is not release qualification.
