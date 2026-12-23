# #189 follow-up: an expired drain deadline, a refused drain cancel, and the EXT_ARG probe

This follows [the tick-vs-grace record](../2026-12-21-issue189-tick-grace/README.md). That change (`3dfea15`) is merged into integration as `2237608`. Review of that merge found two correctness gaps and one missing startup check. All three are fixed here on top of `2237608`:

- RED tests: `634b628`.
- Fix: `b49a2ae`.

## What was wrong

1. **A deadline already passed when the worker waits.** `drainWakeAt()` returned the drain deadline only while it was still ahead. If the deadline had already passed but `settle()` had not yet acted on it, the wait ran to `abandon_at`. That is the full 2 s grace, so the forced close landed on the lap that gives up. Two ways to reach this state:
   - a zero or very short `drain_timeout`, with no wake read left to end the wait;
   - a lap that runs late across the deadline.

   An expired deadline is safe to wake on at once whenever something is still live to close, because `forceClose()` moves `drain_deadline` a second on, so the wake does not spin. With nothing live, `forceClose()` does nothing and does not move it, so an expired deadline must not end the wait. Otherwise it would spin.
2. **A refused cancel waited for the tick.** `retryRefused()` ran only in `onTick`. Under `tick 5s` with `drain_timeout 300ms`, a listener cancel refused during the drain was asked for again only after the give-up. The process exited `WorkerUnsettled`. The previous record named this gap and left it open.
3. **No startup probe for `IORING_FEAT_EXT_ARG`.** The bounded drain wait passes `IORING_ENTER_EXT_ARG` unconditionally, so it is a core kernel feature under ADR-0027.

## Fix (`src/worker.zig`, `src/kernel.zig`)

- `drainWakeAt()`:
  - While a refused submission is owed (`retry_due`), the wake is `min(now + 1 ms, abandon_at)`. That is the same 1 ms recovery cadence `waitForCompletions` already uses when it cannot wait.
  - Otherwise it returns the drain deadline, even one that has passed, while a connection or session is live, and the give-up bound otherwise.
- `settle()` asks again for refused submissions on every drain lap (`retryRefused`), before the deadline close. Outside a drain, the tick is still the only retry cadence.
- `kernel.check` (`Probe.require`) refuses a ring whose setup lacks `IORING_FEAT_EXT_ARG`. It returns `KernelTooOld` and names the bit and the floor, like the other core checks. There is no version gate and no fallback.

These are unchanged: the 2 s grace, `drain_timeout`, the tick period, and every default. No kernel operation is added. No ADR changes, because ADR-0027 already covers a core feature (5.11, below the 6.12 floor).

## Tests

All new tests ran RED on `634b628` and GREEN on `b49a2ae`. Worker Dispatch tests use a real ring and a forked fixture.

| Test | RED `634b628` (6.18.68) | GREEN `b49a2ae` (6.18.68, 6.12.115) |
|---|---|---|
| a drain deadline already passed when a draining worker waits takes the next lap at once (`drain_timeout 0`, tick 5 s, no wake read) | FAIL: wake at `abandon_at` | pass |
| a lap delayed across the drain deadline takes the next lap at once (drain 200 ms, 300 ms stall) | FAIL: `.abandoned`, "2010 ms past drain_timeout (connections 1 …)" | pass |
| a passed drain deadline with nothing left to close does not shorten the wait (spin guard) | pass (guard) | pass |
| a drain cancel the ring refused is asked for again on the next lap, not at a longer tick | FAIL | pass |
| kernel: a kernel whose rings lack IORING_FEAT_EXT_ARG is refused as below the floor | FAIL: `null` | pass, with the logged line naming the bit |

The filter set also ran the existing #189 drain tests, and all passed on both binaries (`unit-red.log`, `unit-fix.log`: RED 7/11, GREEN 11/11 on both kernels).

Process / Wire (`test/wire/control_retirement.py`) adds the case **`window_long`**. It is `window` (130 UDP listeners, a 128-entry queue, every enter refused for 100 ms after the switch) with `tick 5s` and `drain_timeout 300ms`. SIGTERM comes 0.5 s into the tick period, so the next tick falls after the give-up. Witnesses and isolation are the same as for #189:
- the real release binary runs as UID 501 with `no_new_privs`, in a fresh loopback-only netns, under a watchdog;
- the driver records the exit status, and scans the kernel socket table at reap;
- after exit, the driver checks that replacement binds succeed;
- the supervisor counts the enters it refused.

## Results

| Kernel / boot | Binary | `window_long` | held / held_early / held_closed | idle, traffic, window, refuse, delay | withhold | #190 (`listener_withdrawal.sh`, all cases) |
|---|---|---|---|---|---|---|
| 6.18.68 `ee87f85e` | `634b628` `3a80ed96` (RED, 2 rounds) | **0/2**: exit 1 `WorkerUnsettled` at 2.30–2.31 s | held 2/2, 3.00 s | not run | not run | not run |
| 6.18.68 | `b49a2ae` `dbf8abf3` (3 rounds) | **3/3** clean, 106–110 ms | 3/3 each, 3.00–3.01 s; peers EOF; replacement accepts | 3/3 each | 3/3 fail-stop `WorkerRingUnusable`, 403–427 ms (as #189 expects) | 21/21 pass |
| 6.12.115 `7d8c4f7b` | `634b628` `99d2d68a` (RED, 1) | **0/1**, `WorkerUnsettled` at 2.31 s | not run | not run | not run | not run |
| 6.12.115 | `b49a2ae` `2760d51e` (2 rounds) | **2/2** clean, 104–106 ms | 2/2 each, 3.00–3.01 s | idle, window, refuse 2/2 each (traffic and delay not run) | 2/2 fail-stop, 355–368 ms | 21/21 pass |

Suites at `b49a2ae`'s tree (`git archive` without `docs/`), z149-next, `zig build test -j1`, private netns, unprivileged:
- **Debug: 35/35 steps, 1669/1761 passed (92 skipped).**
- **ReleaseFast: 35/35, 1669/1761 (92 skipped).**

That is 1639/1731 at `664a8b4` plus five new tests in each of six zc/evidence variants. The six `failed command` lines in each log are stderr echoes from passing steps, and the same lines appear in the `664a8b4` logs. The full suite was not run on 6.12.115, which had 1.5 GB free.

## Replay

Each session ran under one `flock -x -w 1200 /tmp/zl4-167-timing.lock` with `timeout`, with no nested locks. The #190 wrapper ran with `ZL4_TIMING_LOCK=none` inside the held lock. Zig 0.17.0, `-j1`. `session.sh` is in each guest directory.

```sh
git archive --format tar.gz -o zl4-189f-REV.tar.gz REV -- . ':(exclude)docs'
flock -x -w 1200 /tmp/zl4-167-timing.lock timeout -k 10 3300 bash session.sh "$S" "$(uname -r)" "$BOOT" "$ZIG" \
  build:fix:zl4-189f-REV.tar.gz:REV 'wire:fix:held,held_early,held_closed,window_long,idle,traffic,window,refuse,delay,withhold:3:green' w190:fix suite:fix:zl4-189f-REV.tar.gz
```

Guest scratch (kept): z149-next `~/z167-lab/189f-1797788320-53441`, z156-floor `~/z167-lab/189f-1797789191-54629`.

## Limits

- While a refusal is owed, a draining worker laps at about 1 ms and logs `submission queue exhausted` on each refused retry. In `window_long` that came to 48–54 lines in the drain, against 60 in `window` with its 20 ms tick. This is bounded by the give-up and was not measured for CPU.
- The `IORING_FEAT_EXT_ARG` refusal is shown by masking the bit on the probe ring (`Child.without_features`), not on a kernel that lacks it. Both guests have the bit.
- The expired-deadline gap (1) is shown only by Dispatch tests on a real ring. On the wire, the wake read's cancel completions end the first drain wait anyway, so no wire case separates baseline from fix there.
- The give-up is still worker-local (#191). Two arm64 guests, one worker. This is not release qualification.
