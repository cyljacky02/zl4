# #168: no UDP association without a usable upstream

These are the Process / Wire records for #168, which is a G0 slice of #167. The driver is `test/wire/udp_source_exhaustion.py` and the launcher is `test/wire/udp_source_exhaustion.sh`. The `v2` and `floor` rows ran the committed harness, with sha256 `d2572992…0c84` for the driver and `b6c71039…2088` for the launcher (`z149-next/harness-v2.sha256`).

Each case ran in a fresh network namespace that had only `lo`, under a `timeout` watchdog. The driver and zl4 ran as a non-root user with no supplementary groups and no new privileges. The only sysctl written was the namespace's own port range, and only for the `small` cases. Pressure rows held the guest's exclusive lock `/tmp/zl4-167-timing.lock`, and builds held it shared, with `-j2`. The guests are the #167 lab VMs. Their raw scratch copies are in `~/z167-lab/168-1797753817` on z149-next and `~/z167-lab/168-1797754236` on z156-floor.

| Guest | Kernel | boot_id | Binary | sha256 |
|---|---|---|---|---|
| z149-next | 6.18.68-061868-generic aarch64 | ee87f85e-cbb3-4693-b763-9cfcd5366afc | dba2290 (main = integration base) | a3c79362…a2be |
| z149-next | same | same | 50be605 (fix) | 436ee258…5738 |
| z149-next | same | same | mutant-penalty (50be605 plus `mutant-penalty.diff`) | bb09c270…e818 |
| z156-floor | 6.12.115+deb13.1-cloud-arm64 aarch64 (Kernel floor) | 7d8c4f7b-e26b-4c53-a16b-7c985cfe129b | dba2290 | ef22ea5c…1902 |
| z156-floor | same | same | 50be605 | 39534443…8b6a |

Every row records the binary path, sha256, `--version`, kernel, boot_id, network namespace, port range and config sha256.

## Rows

- **`z149-next/v2-base.jsonl` and `z156-floor/floor-base.jsonl`: the baseline counterexample on dba2290.** Neither guest passes any row (4 of 4 fail on each).
  - When the range is exhausted, the rejected request still advances `udp_sessions_opened`, `udp_sessions_active`, `udp_packets_up` and `bytes_up`, and zl4 gains one socket. Twenty-four repeated refusals add 12 sessions and 13 sockets.
  - At the guest's real range of 28,232 ports, a zl4 socket takes the freed port unconnected (`00000000:0000`) before any claimant sends. In retry-first order at range 32, the retried key's send takes it the same way. In both cases the first eligible claimant gets no echo.
  - `zl4_udp_source_unavailable` is absent from this build. The harness records it as `null`, never as zero.
- **`z149-next/v2-fix-50be605.jsonl` and `z156-floor/floor-fix-50be605.jsonl`: the fix.** All 17 checks pass in all four rows, on both kernels. The four rows are both widths, 32 and 28,232, crossed with both orders, retry-first and fresh-first.
- **`z149-next/v2-mutant-penalty.jsonl`: a negative control.** This build counts a local refusal as a connect failure and reports it to passive health. The penalty checks fail: `connect_failed` rises by 1 and then by 24, the release-phase delta is off by one `connect_failed`, and the log shows `backend … is DOWN`. All other checks pass. So the no-penalty checks are not vacuous.
- **`z149-next/red-small.jsonl` and `z149-next/red-actual.jsonl`: first RED runs with harness v1.** Harness v1 had no counter settling and treated a port taken by zl4 as a precondition failure. On `actual`, v1 therefore stopped at "released port is free". That was the phantom taking the port, and v2 records it as a product failure.

## Controls in every row

- **Pressure precondition.** An independent nonblocking `connect` gets `EAGAIN` immediately before the rejected request.
- **Positive controls.**
  - Width − 1 verified exchanges: exact payload, VIP, a distinct proxy source port, and both backends used.
  - A TCP relay exchange before and after the pressure.
  - Active TCP health checks accepted at both UDP backends' check ports, with `health_fall 1`, so any passive penalty would show as `DOWN`.
- **Independent witnesses.**
  - Backend receipts for 300 ms windows.
  - zl4's socket inodes from `/proc/PID/fd`.
  - The owner and peer of the freed port from `/proc/net/udp`.
  - Metrics deltas, read once two scrapes agree.
  - Final counters in the log.
  - Exit status.
  - No automatic UDP port held after exit.

## Not covered here

- There is no `moved` counter on this baseline. The rows record it as absent.
- Native UDP health and migration (#162 and #164) are not exercised.
- Source-address exhaustion (`EADDRNOTAVAIL`) is mapped but not exercised.
- A socket creation failure (`EMFILE` and similar) is still dropped without a reason counter.
- Round-robin credits are still advanced by a refused pick.
