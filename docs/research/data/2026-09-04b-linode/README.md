# 2026-09-04b Linode rental: #65's threshold rows (zerocopy_min 16 KiB and 32 KiB) and #64's first rr-slow rows

One rental, one smoke pass and two programs (issue #65 holds the program,
predictions P1–P8 and the decision rule, committed before the first instance
existed, the smoke pass stated before it ran, and the tally; #64 holds the
four hypotheses for the rr c256 slow mode with what each predicted the
`rr-slow` lines would show, and the tally). The harness is `bench/*.sh` at
`main` = 69bd085 (PR #69's `zl4zc16`/`zl4zc32` contenders, rebase-merged
2026-09-04); the binaries are 69bd085's, built on the workstation (`zig build
--release -Dtarget=x86_64-linux` for zl4, `cd bench && zig build-exe bench.zig
-target x86_64-linux -OReleaseFast -fstrip` for the generator, Zig 0.16.0) and
copied — so the proxy carries #61's fix and the generator #64's `rr-slow`
lines. Environment: Linode sg-sin-2, `g6-dedicated-16` proxy (16 cores,
10.7.0.2) + `g6-dedicated-32` load host (32 cores, 10.7.0.3), Debian 13, both
hosts 6.12.88+deb13-amd64, virtio-net over VPC, W=8 workers, 12 backends + 16
generators each on its own core. nginx 1.26.3, haproxy 3.0.11-1+deb13u3. One
boot each, never rebooted: proxy boot id b35a043e-601a-4fae-8779-aeea2e346310,
load host 48808387-07bb-43f7-99d2-74e0a08f4a08 (both in every `*-full.log`
`boot` line). Meter ≈ 56 min ≈ $1.20 at the 2026-09-04 rental's rate: VPC
622136 created 12:43:18 UTC, instances 104293570 (proxy) and 104293573 (load
host) created 12:44:44 UTC and deleted 13:40:15–13:40:24 UTC per the session's
linode-cli output — the ids and the meter's endpoints are in no committed file;
the committed logs span 12:49:15 to 13:38:54 UTC. Every timestamp in these
logs is UTC on 2026-09-04; teardown verified back to the keep-list.

Every `*-full.log` is the FULL per-run output: every generator's own line
(the `rr-split`, `rr-slow` and `rr-slow-cluster` lines per generator on rr),
the `ops` scrape of zl4's counters, the `tcp_proxy`/`tcp_load` nstat deltas,
the mid-run `ss[i]` summaries (rr only), per-CPU softirq deltas. The `*.log`
beside each is the aggregated view (medians and min–max per contender, the
gap table). Nothing was recomputed after the fact — the tables on the issues
quote these files.

## Files

| file(s) | program | driver |
|---|---|---|
| `smoke.log` | the rig check stated on #65 before it ran, 12:49–12:51: every contender once at rr c48 for 4 s (`zl4 zl4zc zl4zc16 zl4zc32 nginx haproxy zl4last`; all three zero-copy names `zerocopy_sends=0`), then a 64 MB bulk on `zl4zc16` and `zl4zc32` (`zerocopy_sends` 26,338 and 24,794, `zc_share` 0.554 and 0.446 — not scored, 64 MB per connection is under the rows' steady state) | `smoke.sh` → `threeway.sh` |
| `tw-bulk.log`, `tw-bulk-full.log` | #65's rows, 12:52–13:33: bulk, 4 conns/generator, 1 GiB per connection (64 GiB each way per run, ~158 s at the link ceiling), `zl4 <rotation of zl4zc16 zl4zc32 zl4zc> zl4last`, 3 rounds, each contender leading once; 15 rows, all clean (`errors=0` in every row) | `sit.sh` → `threeway-rounds.sh` with `BRACKET=zl4` |
| `tw-rr256.log`, `tw-rr256-full.log` | #65 P6 and #64's first `rr-slow` rows, 13:33–13:38: rr at 256 conns/generator, `zl4 <rotation of zl4zc32 nginx haproxy> zl4last`, 3 rounds, 15 s, 3 `ss` samples per run; 15 rows, all clean | same |
| `proxy-tmp.tgz` | the proxy's `/tmp` at teardown (#63's fetch, both archives): the eight contender configs as generated (`threeway-zl4zc16.conf` is `zl4` plus `zerocopy_min 16384`, `threeway-zl4zc32.conf` plus `32768`, `threeway-zl4zc.conf` plus `65536`), the last run's live `nic-tw.log` and `nic-tw.ss1`–`ss3`, and `log-archive/` (38 files, one per contender start across the smoke pass and the sitting; the 30 non-empty ones are zl4's own log for that run and carry the `zero-copy transmit: coalesced sends of N+` line of every zero-copy row, and the 8 empty ones are the nginx and haproxy starts, where zl4 never ran) | `nic-proxy.sh` |
| `sit.out` | the sitting's driver timestamps | `sit.sh` |
| `smoke.sh`, `sit.sh` | the session's driver scripts as run on the load host (the rental tooling that created, pushed to and tore down the boxes is session scratchpad, not repo code) | — |

Not committed: the proxy's `/tmp/ss-archive/` (56 raw `ss -tin` samples of the rr rows, 191 MB, 23 MB compressed; the per-sample `ss[i]` summary lines in `tw-rr256-full.log` are the durable record — the fetch pulled it, the repo does not carry it), and nothing else: each of the 30 non-empty archived logs is that run's full stderr except that it ends `<message truncated>` where the `final counters:` block should be (#67, confirmed on this rig in a comment there). The sitting's last zl4 start is not in the archive at all — it is the live `nic-tw.log` beside it, truncated the same way — because `nic-proxy.sh` archives the *previous* log at each start.

## Environment facts that gate reproduction

- **#65's check 1 (= #59's), at the top of every full log's `info` block**:
  `scatter-gather: on`; `init_on_alloc` unset on the cmdline with
  `CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y`; memlock 8192 KiB soft and hard, uid 0,
  `cap_ipc_lock=1`, so no zero-copy send is charged (`zc_enomem=0` in every
  row). Same values as the 2026-09-04 rental.
- **The reference row reproduced.** `zl4zc` (64 KiB) read 705 / 689 / 678
  MB/s per core, median 689, against ADR-0023's 676–692 (median 680): within
  the bracket, so the threshold rows are read against both.
- **`zc_share` is not monotone in the threshold.** 0.489–0.498 at 64 KiB,
  0.401–0.414 at 32 KiB, 0.426–0.429 at 16 KiB, every row. `src/tcp.zig`'s
  `kick` sends a chain copying, whatever its size, when all four of the
  direction's zero-copy slots have a notification owed (`ZC_SLOTS = 4`); no
  counter records that case, so the share's ceiling is read from the code,
  not measured (ADR-0024).
- **`zl4_zc_copied` on a NIC rises with smaller sends**: 1.6–2.0% of
  zero-copy sends at 64 KiB, 4.3–4.7% at 32 KiB, 17.4–17.8% at 16 KiB. Read
  with ADR-0023's kernel probe (linked notifications, not copies); this
  rental ran no probe.
- **bulk is link-bound and lossy on this rig, for every contender alike**:
  874–902 MB/s at 15–20% proxy CPU. Per-core is the only comparison there.
- **The rr c256 230–243 ms steady-state mode of the 2026-09-04 rental did
  not reproduce**: the `rr-split` steady cohort's p99.9 is in 200–260 ms for
  0 of 16 generators in every zl4-family and haproxy row and 3 of 16 in one
  nginx row. The whole-run p99.9 figures (`RESULTP999`) read the
  first-exchange cohort: haproxy's 360–429 ms is one cluster at run start
  in 13–16 of 16 generators whose every sample is a first exchange. #64's
  tally reads the `rr-slow-cluster` lines under its four hypotheses.
- **The first run of the sitting** (round 1's `zl4`, bulk) is the cold
  row: 539 MB/s per core against 601 and 609 in rounds 2 and 3, with the
  bracket (`zl4last` 598) outside ±10% (+10.9%), as ADR-0023's round 1
  was; round 1's gaps are read against the bracket, the medians are not.
- **Two rig facts for the next rental**: `linode-cli vpcs list` did not
  show the VPC on the call right after `vpcs create` (the create step
  aborted before any instance and was re-run; the second `vpcs create`
  failed on the duplicate label, harmlessly), and Linode reused public IPs
  from an earlier rental, so ssh printed host-key-changed warnings on every
  call (key auth unaffected; `StrictHostKeyChecking=no`).
