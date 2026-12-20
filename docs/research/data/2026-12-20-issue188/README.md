# #188: UDP work, socket observations and peer receipts

## Directional ledger (e41f081, integration dfde24a)

Process / Wire, real Linux binary on z156-floor (aarch64,
`6.12.115+deb13.1-cloud-arm64`, boot `7d8c4f7b-e26b-4c53-a16b-7c985cfe129b`).
Zig 0.17.0, `zig build -j2 --release -Dcommit=e41f081`, native target. Binary
`b5cb8cb41b6279901dfa49be7394f42442a28b614f7acee04f5f3ac5df77e226`.
`z156-floor/e41f081.log` names the suite and binary digests and includes the
**expected** false-completion mutant failure. Each row in
`z156-floor/run-e41f081/results.jsonl` records its binary, boot, netns, config,
peer observations, scrapes and final counters. One process per row, fresh
loopback namespace under timeout, unprivileged driver and proxy. The only
shaping is a namespace-local `tc` rule for one client's replies. Fault rows
use libseccomp on the child only. Builds held the shared lab lock and runs
held it exclusively. Reproduce in a fresh guest scratch copy of e41f081 with
`bash docs/research/data/2026-12-20-issue188/replay.sh e41f081` (use the
script from this evidence commit). Retained scratch: `~/z167-lab/188b-9Y4nG9vU`.

### Counterexamples and controls

* `z156-floor/89f3aad.jsonl`: the final driver rerun against the initial
  partial change (`223f5f6bdbfd34ae2120b643c3ab16fa9fb24d572e0d222964d67077f04481f6`).
  All eight rows fail. The legacy `packets_*` showed three queued with only
  two peer receipts on the failing leg. One generic I/O error, no direction
  or terminal status. Three ENOMEM connects counted as `connect_failed`.
  Thirteen held buffers under delay but no pending series. `*-c480873.jsonl`:
  before socket sampling the ledger balances despite 296 independently
  observed socket drops each way. Missing observations aren't zeroes.
* `cohort`: per direction five received = four queued + one oversized;
  four exact local completions and four independent exact receipts (including
  empty and exact-limit messages); no prefix, duplicate or stray reply. Stop
  cancelled a receive each way, **zero datagrams** cancelled. Final active
  sessions, pending/deferred counts and held buffers zero.
* `fail_up` / `fail_down`: 65,527 bytes from IPv6 fit intake but cannot be
  sent on IPv4. Three queued on that leg = two local completions + one
  `message_size` failure. Only the tagged controls before and after arrived.
  `mutant.jsonl`: adding a spurious local completion on negative sends fails
  this very check (three instead of two). `unreachable`: closing the backend
  port after an exact exchange produces a local send completion and a
  subsequent receive refusal, not a second datagram or evidence of delivery.
* `delayed`: two scrapes under pressure saw 13 pending, three locally
  complete, 16 queued. Then 13 pending returned, 13 more completed and
  all 16 distinct replies arrived exactly once. The relay sheds rather than
  defers before queueing. A parked receive is not a deferred datagram.
* `local_connect`: three child-only ENOMEM connect failures = three admission
  rejections, all `memory`, no backend penalty, no opens or sends.
  `refusals.jsonl`: the earlier Process / Wire harness passed all 19 checks.
* `kernel` / `unknown`: pause the proxy and offer 300 tagged messages to
  each socket after warm-up. `/proc/net/udp` independently measured 296
  drops each way. Four burst receipts per peer. Repeated SO_MEMINFO samples
  and retirement saw 296 each, not multiples. Denying getsockopt to the
  proxy yielded observation errors and absent drop series despite the same
  real pressure. These counts are lower bounds, not delivery estimates.

### Scope

18 filtered default-build Zig tests passed, including Worker Dispatch's
cancel completion before the target `-ECANCELED`, with an empty reply still
pending. This is a deterministic schedule, not a wire claim: the production
relay cancels receives, not individual sends. No policy changed to force a
send cancellation. The earlier z149-next development runs (scratch
`~/z167-lab/188b-FKHYU3dB`, boot below) included the pre-change external
failures for intake, send errors, receive cancellation, delay and local
connect attribution. The guest stopped responding to `limactl shell` before
the final build; the final records here are for the Kernel floor only, not
release qualification. No claims about health probe accounting, complete
kernel accounting, or nonzero pre-queue deferral. `Stats` now occupies 960
bytes per worker.

## Earlier slice: local refusals of new UDP flows, by bounded reason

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

### Gaps at 89f3aad (historical, before the directional ledger above)

- Reasons `draining`, `no_backend`, `memory`, `socket` and `connect` are wired and rendered but not exercised on the wire; `source` is exercised only by #168's harness, which reads `udp_source_unavailable`.
- No kernel-drop observation (`SO_RXQ_OVFL`/`SO_MEMINFO`) and no deferred, queued-vs-completed, terminally-failed or cancelled send accounting: `udp_packets_up/down` still count submission (#153). The "submitted but not delivered, never labelled peer success" demonstration is not done here.
- No Kernel floor (z156-floor) row, no mutant negative control for this slice.
- Health probes that cannot get a socket are still logged and uncounted (health.zig).
- `Stats` grew from eight to nine cache lines (576 bytes).
