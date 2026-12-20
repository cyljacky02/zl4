# #170: the health checker's clocks (Process / Wire record)

This continues [`../2026-12-20-issue170/`](../2026-12-20-issue170/README.md),
on top of `c9cdf2d` (merged as `1107549`). That commit added two regression
rows to `test/wire/health_turns.py`:

- `late`: the handshake completes only after the deadline, while the proxy is
  paused.
- `cutoff`: SIGTERM lands while the checker is in its last poll before a
  probe's deadline.

Both failed on the fair scheduler from `29939f7`. This record fixes them and
adds the converse of `late`:

- `paused`: the backend completes the handshake in time, but the proxy is
  paused past the deadline, so it looks late. That delay is this host's, not
  the backend's.

## What changed in `src/health.zig`

| Defect (baseline `1107549`) | Fix |
|---|---|
| A ready socket beat expiry. A handshake completed after the deadline counted as a pass (`late`). | A ready check is judged by when the kernel completed the handshake. That time is the probe socket's `TCP_INFO` `tcpi_last_ack_recv`, which `tcp_ack` stamps when the SYN-ACK arrives (`net/ipv4/tcp_input.c`, v6.12: `tcp_rcv_synsent_state_process` calls `tcp_ack`, which sets `tp->rcv_tstamp`). After the deadline it is a fail. If the kernel has no time, only a look made by the deadline counts. |
| Fixing only that ("expiry beats readiness", `128a86d`) fails a backend that answered in time when the checker is paused or starved (`paused`). | The same kernel time decides, so a late look is not a late answer. |
| A result was dated when the checker recorded it, so a late look reset the result's age. | `result_ms` is the handshake time, or the deadline the check missed. |
| A stop that arrived during `poll` still let `settle` publish results (`cutoff`: DOWN after `shutting down`). | The loop leaves right after `poll` if stop is set. `settle` checks stop before each record. |
| One `now` per pass served up to 256 starts, so each turn's deadline, wait and due time used a stale clock. The poll timeout was also measured from before starting. | Each start reads the clock as it begins. The poll timeout is measured after starting. |
| A pass's starting work was unbounded in time. | One pass starts checks for at most one tick (50 ms), then polls with timeout 0 and continues. |

There are no policy or default changes: `health_*` semantics, fall/rise and
fail-open are untouched. Errno classification is also unchanged (see the gaps).

## Lab

Guest `z156-floor`, kernel floor `6.12.115+deb13.1-cloud-arm64`, boot
`7d8c4f7b-e26b-4c53-a16b-7c985cfe129b`, Zig 0.17.0, `-j1`. Each session ran
as one hold of `flock -x -w 1200 /tmp/zl4-167-timing.lock`, under
`timeout --kill-after=10`. The launchers inside got `ZL4_TIMING_LOCK=none`, so
the lock was never taken twice. Each row runs in a fresh netns with only `lo`
and a private 40000-40031 port range. The driver and zl4 run as uid 501 with
no capabilities and `no_new_privs`, under `timeout --kill-after=5 90s`. Peers
are synthetic loopback sockets only. Nothing external was contacted, no
guest-global setting was changed, and nothing was written to a remote.
Scratch was `~/z167-lab/170clock-*`, and it is kept.

Runners: [`clock-run.sh`](clock-run.sh) builds a tree and runs suites, and
[`session-reps.sh`](session-reps.sh) repeats the clock rows across binaries.
`python3 -B check.py` recounts every row and asserts the table below. Its exit
status is 0 only if every PASS and FAIL is the expected one, with the exact
failing checks.

| Binary (sha256) | late | cutoff | paused | other turns rows | #169 rows | unit |
|---|---|---|---|---|---|---|
| `1107549` baseline (`6444f30b`) | FAIL 9/9 | FAIL 6/6 at 100 ms; 550 ms: FAIL 2, PASS 1 | FAIL 8/8 (age from the resume: 80-84 ms vs 798-824 ms since the handshake) | PASS 14/14 | n/a | n/a |
| `35d3efd` naive (`0e6d2275`) | PASS 6/6 | PASS 6/6 | FAIL 6/6 (`[fail, pass] = [1, 0]`) | n/a | n/a | n/a |
| `1e67ab1` fix (`a297a487`) | PASS | PASS (550 ms) | PASS (age 800, since handshake 797) | PASS 7/7 | evidence ABC/CBA, descriptors, sendres: PASS 8/8 (x2) | exit 0 |
| **`0d1b726`** fix + cutoff geometry (`bde4d31d`) | PASS 6/6 | PASS 6/6 | PASS 6/6 (age within 6 ms of the handshake) | PASS 7/7 | (same product as `1e67ab1`) | (same) |

Directories in `z156-floor/`:

- `170clock-red-*`: first RED.
- `170clock-naive-*`: naive versus baseline.
- `170clock-green-*`: `1e67ab1` with every suite, against the baseline.
- `170clock-green2-*`: `0d1b726` turns, against the baseline.
- `170clock-reps-*`: base, naive and candidate, 5 rounds.

Session consoles are in `170clock-inputs/`, and binary digests in
`170clock-inputs/binaries.sha256`.

## Harness changes, and why

- `cutoff` geometry (`0d1b726`): with a 550 ms timeout the baseline passed
  once in three runs. The checker's 50 ms sleeps each start where the last
  ended, so over eleven ticks a boundary can fall after the stop. The `while
  (!stop)` test then exits before the deadline poll. A 100 ms timeout leaves
  one tick and a final poll that ends at the deadline. The stop lands 75 ms
  after the dropped SYN, which is inside that poll (acknowledged at 75-78 ms
  in every 100 ms row). The baseline then failed 6 of 6.
- `paused` (`35d3efd`): new. It is RED on the baseline (age) and on the naive
  fix (false fail), and GREEN only with the kernel's handshake time.
- #169 `evidence` episode guard (`1e67ab1`): the episode-scoped log counts
  ("reason named once", "stale once") mean something only if no real C result
  landed inside the unissuable window. The row now fails if a "fresh again"
  for C appears after the window began. It passed 4 of 4 on the candidate.
  The review found no other problem in the #169 driver changes from
  `29939f7`: the 2.5 s quiet period and keep-holding still have peer-witness
  backing.

## Gaps

- One kernel (the floor) and one architecture. `z149-next` (6.18) was not
  used because its disk is 97% full. The `TCP_INFO` behaviour is checked
  against the v6.12 source and by the `paused`/`late` rows on 6.12 only.
- The per-pass time budget has no wire row that forces a pass longer than
  50 ms. The `many` rows (256 starts per pass) pass with it in place.
- The #169 episode guard was not shown to fire. No negative control
  reproduced a real C pass inside the window on this guest.
- A backend that sends data first, after a timely handshake, moves
  `tcpi_last_ack_recv` later. If the checker also looks after the deadline,
  the backend is judged late: this errs towards fail, as the naive rule does.
  Fixed after this record: such a look is now an unknown, never a fail. See
  [`../2026-12-20-issue170-honesty/`](../2026-12-20-issue170-honesty/README.md).
- A synchronous connect error such as `EPERM` or `EACCES` from local policy
  still counts as a backend fail (`connectRefusal`'s `else`). It was not
  changed without a wire row that can produce it unemulated.
- #162 native UDP candidate integration is deferred to #171.
