# #181 service cells and resource receipts: Process / Wire receipts

## Follow-up: descriptor and listener identity, scrape capacity

[The z149-next record](z149-next/README.md) adds six Process / Wire cases after
integrating #175 and #169. It supersedes the descriptor-reserve explanation
below: auxiliary demand is estimated, not subtracted from acquired headroom.

## Original z156-floor lane

The driver is `test/wire/cell_wire.py`, and `test/wire/cell_wire.sh` runs it. The driver reuses the peers and process harness from `plan_wire.py`. Each case runs in its own fresh network namespace (`sudo unshare -n`) that has only `lo`. The driver and the proxy then run as the calling user, with no capabilities and `no-new-privs`, under a 60 s watchdog. The proxy runs under `strace -f -e trace=bind`. A row without a verdict counts as an error, never as a pass.

`run.sh` is the lane: build, then `-t` over every config, then wire, optionally the #174 and #175 wire suites (`REGRESS=yes`), then the unit tests. It runs under **one** exclusive `flock -x -w 1200 /tmp/zl4-167-timing.lock`, and the wire runner inside it gets `ZL4_TIMING_LOCK=none`, so locks never nest. It uses `zig build -j1 --release`. Every run directory is `~/z167-lab/181-<label>-<ts>-<pid>` on z156-floor, and all of them are kept. Before running, `run.sh` checks the kernel and boot id: `Linux lima-z156-floor 6.12.115+deb13.1-cloud-arm64` aarch64, boot `7d8c4f7b-e26b-4c53-a16b-7c985cfe129b`. `dev.sh` is the compile-and-format loop, run under the same lock. No guest-global setting changed: `receipts_ports` narrows `ip_local_port_range` inside its own namespace only, and the host still reads `32768 60999` (see `identity.txt`).

## Contract

- **serve**. Cases: `cells_serve`, with two independent UDP cells (`dns_a`, `dns_b`), a mixed TCP/UDP cell `app` on one port, and one TCP listener with no cell; and `default_cell`, an existing configuration with no `cell`. The case requires:
  - `-t` exits 0, and the `-t` log, the launch log and `zl4_listener_cell` on the stats endpoint all name the expected cell for every endpoint.
  - 16 tagged exchanges per endpoint, each with an exact echo, and each backend receiving exactly its tags.
  - SIGTERM exits 0.
  - A `contention:` line says "not enforced".
  - The `workers=` figure on the `resources acquired:` line equals the number of LISTEN sockets for each TCP port in `/proc/net/tcp`. That count is an independent observation.
  - The implicit cell is reported as `implicit`, `guarantee best_effort`, `overload refuse_new`, `recovery pinned`.
- **refuse** (11 cases). `-t` and launch exit with the same nonzero status and print the same `[error]` lines, and those lines carry the reason. strace shows no `AF_INET`/`AF_INET6` bind, and no client or backend sees traffic within the 1 s window. The cases:
  - `undefined_cell`, `two_cells`, `dup_cell`, `empty_cell`, `reserved_default`: contradictory ownership.
  - `min_over_max`, `minima_over_capacity` (200 + 200 > `max_conns 256`): unsatisfiable minima.
  - `guarantee_enforced`, `overload_unapproved` (`shed`), `recovery_move`: unsupported guarantee, overload policy or migration policy.
  - `deadline_impossible`: 387,600 B in 500 ms on a declared 1024k bit/s link, where only 65,536 B fit.
- **objectives**. `deadline_unknown` serves and reports `status=unverified link_rate=unknown`. `deadline_declared` serves and reports `status=declared link_rate=10485760`. Neither may say `verified`.
- **receipts**. All three compare the receipt with an independent observation:
  - `receipts_slots`: `workers 1`, `max_conns 40`. `-t` reports `max_conns=40`, `tcp_slots=40` and `acquired: none`. The start reports `workers=1/1 tcp_slots=40`. The peers see exactly 40 relays held at once; the 41st is reset, and `zl4_conns_rejected` ≥ 1.
  - `receipts_nofile`: `max_conns 4096` with `RLIMIT_NOFILE` 128:128, set in the child only. The receipt's `nofile` equals the soft limit in `/proc/<pid>/limits`. `tcp_relays_at_most` is below 4096, and a warning says "fewer than the 4096". The relays the peers actually hold at once are within `[at_most-2, at_most]`.
  - `receipts_ports`: the namespace range is 40000-40031. The receipt reports `source_ports=40000-40031 source_port_count=32 udp_sessions_at_most=32`. Of 48 distinct clients, which bind ports outside the range, exactly 32 get their exact echo, and the backend records exactly 32. This case has no `cell` directive, so the baseline can run the same configuration.

## Runs (z156-floor, 6.12.115, boot `7d8c4f7b`)

| Dir | Binary (sha256 prefix) | Result |
|---|---|---|
| `red-8dfb1d2` | baseline 8dfb1d2 `27df54d2` | First driver. All 18 not pass. `receipts_nofile` was a driver error: Python lowered its own hard limit and could not restore it. The driver now sets the limit in the child via `preexec_fn`. `receipts_ports` then used a `cell`, so it could not show the baseline. Kept as a failed attempt. |
| `red2-8dfb1d2` | baseline `27df54d2`, same binary | Final driver (`cell_wire.py` `e93fb4b1`). **All 18 fail** (RED). |
| `cand1` | working tree before b928227, `dd38072c`; b928227 added two fixes: no "no listener" error for a cell named only as a second cell, and the wording of `status=declared` | 18/18 pass; unit 1291/1389 passed, 98 skipped. |
| `final-6c80d0c` | 6c80d0c = b928227 merged with integration 6b446b5, `925b04ec` | **18/18 pass**; `zig fmt --check` clean; unit `35/35 steps, 1291/1389 passed (98 skipped)`, 0 failed. |
| `final-749ecd8` | 749ecd8 = 075d90b merged with integration c28b730 (#175 endpoint claims), `a3a6feac` | **18/18 pass**; `zig fmt --check` clean; unit `35/35 steps, 1321/1419 passed (98 skipped)`, 0 failed. Regressions on the same binary: #174 `plan_wire` 28/28 pass (`regress-plan`), #175 `endpoint_claim` 16/16 pass (`regress-claim`). `run.sh` with `REGRESS=yes`. |
| `mut-bounds` | 6c80d0c with `tcp_relays_at_most = tcp_slots`, `3bfdfd8a` | `receipts_nofile` **fails** (`bound_below_request`, `says_fewer_than_requested`, `peers_within_bound`). `receipts_slots` passes, as it should, because slots bind there. |
| `mut-cellname` | 6c80d0c, listener line always `cell=default`, `0d624186` | `cells_serve` **fails** (`check_reports_cells`, `launch_reports_cells`). The metrics series stayed correct, so the log check and the metrics check are separate observations. `default_cell` passes, as it should. |
| `mut-guarantee` | 6c80d0c accepting `guarantee enforced`, `5bc73d0b` | `guarantee_enforced` **fails**: it binds, serves and is not refused. |

### Baseline counterexamples (red2)

- `receipts_nofile`: the baseline accepts `max_conns 4096` (`-t` says OK, and the start proceeds) under `RLIMIT_NOFILE` 128. The peers then get 60 relays at once, and the 61st is reset. Nothing on the baseline names that bound.
- `receipts_ports`: 32 of 48 clients are served in a 32-port namespace, and no receipt names the range.
- `receipts_slots`: exactly 40 relays at `max_conns 40` with one worker. The behaviour is right, but there is no requested, estimated or acquired report.
- Every `cell` configuration is refused as `unknown directive 'cell'` (BadSyntax), which says nothing about the actual reason.

### Compatibility

`conf-*.txt`: `zl4 -t` exits the same way on baseline and candidate for `zl4.conf.example` and every `bench/conf` file. It is 0 for every zl4 config. The nginx/haproxy files are refused by both, because they are not zl4 configs. The candidate adds the cell, contention and resource lines, and every existing listener reports `cell=default`.

## Limits

- Cells are **declared and validated, not enforced**. This build has no per-cell reservation, admission or isolation; that is #182. The `contention:` line and the README say so. `guarantee enforced`, `overload shed|queue` and `recovery move` are refused, not implemented.
- `tcp_relays_at_most` and `udp_sessions_at_most` are upper bounds computed at one instant. Each assumes the other transport uses no descriptors, and they count health probes and the stats listener as a fixed reserve. Another program can take source ports at any time, so the ports bound is not reserved.
- One arm64 VM on one kernel (6.12.115), one run per case. The 6.18 guest was not used (lab override: z156-floor only). This is not release qualification.
- Mutants were run only on the cases they target.
