# #188 (partial): local refusals of new UDP flows, by bounded reason

Process / Wire records for one slice of #188 (G3.21 under #167): every new UDP flow refused before it has a session is counted once under one bounded reason, `zl4_udp_flows_refused{reason}`, and its datagram once in `zl4_udp_dropped`. #168's `zl4_udp_source_unavailable` and the existing `zl4_conns_rejected` keep their meaning. Driver `test/wire/udp_local_refusals.py`, launcher `test/wire/udp_local_refusals.sh`; sha256 per harness version in `z149-next/harness-v*.sha256`.

Each run: fresh network namespace with only `lo`, `timeout` watchdog, driver and zl4 as uid 501 with no supplementary groups and no new privileges, no sysctl written. The only limit changed is the zl4 child's own `RLIMIT_NOFILE` (prlimit, same user). Functional rows held `/tmp/zl4-167-timing.lock` shared; the #168 regression rows held it exclusive. Raw scratch: `~/z167-lab/188-1797754863` on z149-next.

| Guest | Kernel | boot_id | Binary | sha256 |
|---|---|---|---|---|
| z149-next | 6.18.68-061868-generic aarch64 | ee87f85e-cbb3-4693-b763-9cfcd5366afc | 3b9f78d (integration base, #168 merged) | 6ba1bfea…6396 |
| z149-next | same | same | 90dd3ea (fix; aa91d27 changes only the harness) | 26a543c1…84ba |

## Rows

- `red-base.jsonl` (harness v1, base): first RED. Exposed two harness defects fixed in v2: a tuple/list comparison in the empty-datagram check, and a `no_backend` phase that cannot refuse because an all-DOWN group still forwards (fail-open selection); that phase was removed.
- `v2-base.jsonl`, `v2-fix.jsonl` (harness v2): fix passed everything except the per-datagram log check, which counted the active checks' own `socket: MFILE` lines (2) as flow lines. v3 raises the cohort to 24 refusals and bounds log lines below half of it.
- `v3-base.jsonl`: the baseline counterexample, 10/19. Under EMFILE the 24 refused datagrams are in `udp_dropped` with no reason, and 26 `socket: MFILE` lines are logged; a full session table shows only in `conns_rejected`; the series is absent (recorded `null`, never zero).
- `v3-fix.jsonl`: 19/19. Positive controls: exact exchanges on both backends, an empty datagram both ways, oversized dropped whole and not counted as a refusal. EMFILE (pressure precondition: the proxy has no free descriptor below its soft limit): the established flow keeps its tuple, no refused datagram reaches a backend, 24 under `descriptors` and 24 in `udp_dropped`, no `connect_failed`, `io_errors` or DOWN, 2 log lines (the probes'), and the refused key is admitted once the limit returns. Session table full: one under `sessions`, one in `conns_rejected`, one in `udp_dropped`. Cohort: 45 datagrams sent = submitted upstream + dropped; 25 refusals, disjoint from the oversized one.
- `regress168-small.jsonl`: #168's own harness (`udp_source_exhaustion.sh`, range 32, both orders) on the fix binary: 17/17 in both rows.

## Not covered (gaps for the rest of #188)

- Reasons `draining`, `no_backend`, `memory`, `socket` and `connect` are wired and rendered but not exercised on the wire; `source` is exercised only by #168's harness, which reads `udp_source_unavailable`.
- No kernel-drop observation (`SO_RXQ_OVFL`/`SO_MEMINFO`) and no deferred, queued-vs-completed, terminally-failed or cancelled send accounting: `udp_packets_up/down` still count submission (#153). The "submitted but not delivered, never labelled peer success" demonstration is not done here.
- No Kernel floor (z156-floor) row, no mutant negative control for this slice.
- Health probes that cannot get a socket are still logged and uncounted (health.zig).
- `Stats` grew from eight to nine cache lines (576 bytes).
