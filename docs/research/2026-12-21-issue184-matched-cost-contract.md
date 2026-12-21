# #184 follow-up contract: matched-cost retention comparison (lab only)

Committed **before any candidate measurement** of this comparison. Authorized
by the 2026-12-21 standing decision (one new predeclared local comparison:
direct retention, socket tuning and bounded detachment, plus a separate
matched one-versus-two-process comparison on the existing binary). The
2026-12-20 contract, record and verdict stand unchanged; nothing here
reinterprets them. No product change, no shipping default, no supervisor
framework, no new engine, no Issue 77, NIC, CI, release or policy change.

## Fixed inputs

- Product: `0b4d138` (integration), built from one `git archive` tarball,
  Zig 0.17.0, `-j1 --release`. `X` and `Xm` are test-only builds of the same
  tarball with the existing, hashed `test/wire/udp_retention_detach.patch`
  and `test/wire/udp_retention_mutant.patch`. `src/` is not changed.
- Guest: z149-next only, kernel `6.18.68-061868-generic`, boot id
  `ee87f85e-cbb3-4693-b763-9cfcd5366afc`. A different kernel or boot id stops
  the lane (new run, never a replay).
- Driver: `test/wire/udp_matched_cost{.py,.sh,_lane.sh,_lib.py,_host.py,_probe.py,_calibrate.py,_summary.py}`;
  the rules are self-tested offline by `udp_matched_cost_selftest.py`. Every
  row records the SHA-256 of every driver file. A lane mixing driver versions
  is invalid as a whole.

## Accounting scope and calibration (done before this commit, no candidate)

Each calibration and row runs in its **own delegated ephemeral systemd
scope** (`sudo systemd-run --scope -p Delegate=yes`, removed on exit), in a
fresh network namespace, under a watchdog. Inside it the driver creates
leaves `driver` (load generator, backends, echoes), `probe` (independent
prober) and `proxy/<process>`. Nothing guest-global is written. If the scope
or controllers are unavailable, the row is **invalid with diagnostics**; no
other clock is substituted. Lack of permission is reported as accounting
unavailable, not as a deployment requirement of zl4.

No-candidate calibration on z149-next (synthetic processes only):

- `cal1` (retained): the clock check compared the cgroup with the loop's own
  CPU excluding interpreter start-up; 5 ms targets showed +5.5 to +6.0 ms.
  Instrument defect, fixed as a new version.
- `cal2`: `cpu.stat usage_usec` versus the process CPU clock: +0.96 to
  +1.23 ms on 0.5 s, +0.83 to +0.89 ms on 10 ms (fork/exec outside the
  child's own clock). Smallest observed increment 1 us. Idle guest over 20 s:
  0.06 s non-idle /proc/stat, 0.02 s softirq, scope 0.3 ms; /proc/stat
  resolution 10 ms.
- Memory: a 32 MiB touched allocation shows anon 38.8 MB and `memory.peak`
  39.1 MB (interpreter included).
- **UDP send queues are not charged to memcg**: 912 queued 1472-byte
  datagrams, `ss -m` t = 2,085,120 B, memcg `sock` +0. The TBF backlog
  (1,370,170 B) sits inside that socket's `t`. **UDP receive queues are
  charged**: r = 691,200 B, memcg `sock` +692,224 B.
- qdisc charge per datagram (packets / bytes): 0 B: 1/42; 64: 1/106;
  1472: 1/1514; 1473: 2/1549; 4096: 3/4206. The shaper charge is not
  payload + 28; both are recorded separately.
- Prober on a direct echo with the driver's offer loop running: 400 + 400
  probes all answered, RTT max 0.28 ms (UDP) and 0.65 ms (TCP), send slip
  max 5.3 ms.

Every lane starts with the same calibration (`cal-lane`); a failing
calibration stops the lane before any candidate row. Allowed calibration
error: |cgroup - process clock| <= 2 ms + 2% per step; memory within
0.95-1.2 x the allocation; no probe lost on the direct echo.

## Workload (one 60 s window per row)

Inherited from 2026-12-20 unless stated: one slow veth (TBF `rate 1024kbit
burst 1540 limit 16777216`, MTU 1500), two busy UDP listeners `A0`, `A1`,
each with 5 slow clients behind the veth and 1 fast loopback client;
loopback backends; reply sizes `1200, 0, 64, 1472, 1473, 1200, 512, 4096,
1200, 4097, 300, 2048` by slot; 4097 must be rejected whole and counted.

Window `W` = 60.0 s from `W0`; cycles start at `W0 + 2 s`:

| cycle | scenario | pattern | first listener (odd block / even block) | length |
| --- | --- | --- | --- | --- |
| 0 | burst (360 per listener at once) | rot | A0 / A1 | 6 s |
| 1 | stream (150/s per listener, 2 s) | rot | A0 / A1 | 7 s |
| 2 | burst | old | A0 / A1 | 6 s |
| 3 | stream | old | A0 / A1 | 7 s |
| 4-7 | as 0-3 | | A1 / A0 | |

- **Matched offers**: every slot keeps its 2026-12-20 size in both
  patterns. `old` is the 2026-12-20 client mapping (`f = k mod 6`, two sizes
  per client), kept as the pattern control. `rot` uses
  `f = (k + floor(k/12)) mod 6`, so each client gets every size position
  within 72 offers; per-client counts are unchanged. Each row offers 5,280
  busy datagrams (4 x 720 + 4 x 600), 440 of them oversized.
- The first listener alternates within each row and between odd and even
  blocks (A0-first/A1-first paired). Per-listener counts are reported as an
  observation, not a gate.
- Recovery at `W0 + 54 s`: one 300-byte reply per busy client (12). No
  adaptive drain: every arm has the same fixed observation time; a tail not
  drained by `W0 + 62 s` is a result.
- **Protected class, independent open-loop**: a separate prober process in
  its own leaf sends one quiet UDP probe at `W0 + 0.05 i` and one TCP probe
  at `W0 + 0.025 + 0.05 i`, i = 0..1199, regardless of earlier answers;
  separate receiver threads; missing = unanswered 2 s after the last send.
  UDP sizes cycle 0, 1, 1200, 1472; TCP alternates 1 and 1000 bytes on one
  connection opened before `W0`. Empty UDP probes carry no identity: paired
  with the earliest unanswered empty probe (conservative delay, counted as
  unidentified). TCP is matched by stream offset with exact bytes.
- **Per-path receipts**: the path label of every received busy datagram is
  the receiving client socket's own bound address (slow veth peer or
  loopback), and its payload must name that same client; the schedule's
  label is only used for datagrams that never arrived. Empty busy replies
  carry no identity: paired with the earliest unpaired empty send to that
  socket, marked unidentified, and only their count and conservative delay
  are claimed.

## Arms

All `buffer_size 4096`. Main arms: one worker, one process (the 2026-12-20
configurations, unchanged):

| Arm | buffers | busy sndbuf | cell `bulk` | store |
| --- | --- | --- | --- | --- |
| `B` counterexample | 64 | default | none | 0 |
| `T0` tuning only, negative control | 64 | 65536 | none | 0 |
| `D` | 128 | 1 | enforced, shed, max_buffers 112 | 0 |
| `Dd` | 128 | 1 | as D + max_bytes 96000 | 0 |
| `T` | 64 | 65536 | max_buffers 48 | 0 |
| `Td` | 64 | 24576 | max_buffers 48, max_bytes 32000 | 0 |
| `X` detach test build | 64 | 1 | max_buffers 48 | 256 KiB |
| `Xm` mutant, integrity negative | as X | | | |

**Topology block** (separate, never pooled with the main arms; labelled
*topology + placement*, not process cost in isolation). `buffers` rounds up
to a power of two, at least 64 per worker, and cell budgets are per worker
(`src/config.zig` validate; README cells), so both sides get two workers of
128 buffers (1 MiB arena in total) and a total busy hold cap of 112:

- `P1`: one process, `workers 2`, cell `bulk` max_buffers **56 per worker**,
  all four listeners (each worker binds both busy listeners: 4 busy sockets).
- `P2`: two existing one-worker processes: busy (`A0`, `A1`, cell `bulk`
  max_buffers **112**, 2 busy sockets) and protected (quiet UDP + TCP, no
  cell); separate stats endpoints.

The kernel's REUSEPORT hash places `P1` flows; skewed placements are kept,
never discarded. Busy socket counts and their `tb` are recorded from `ss -m`.

## Resources (predeclared, applied identically)

- `proxy` cgroup (all proxy processes of the arm): `memory.max` = 96 MiB,
  `cpu.max` = 100000 x total workers per 100000 us (1 CPU main arms, 2 CPUs
  topology). `memory.max`/OOM events are gate failures.
- **Memory charge** = `memory.peak` of `proxy` + peak sampled sum of `ss -m`
  `t` over the proxies' UDP sockets (not charged by memcg, per calibration).
  UDP receive queues are inside `memory.peak` (charged); TBF backlog is inside
  `t`: both recorded as overlap, never added. Ceiling: **96 MiB** total.
- **CPU**: proxy cgroup `usage_usec` over the window, and a conservative bound
  `proxy + max(0, guest non-idle - whole scope)` from /proc/stat. Ceilings
  per row: **6.0 s** proxy, **12.0 s** conservative.
- 2026-12-20 configured payload allowance (arena + store + busy `tb`
  <= 512 KiB + 5%) retained for main arms except `B`.

## Gates (per row; a row is valid, then passes or fails)

**Invalid** (kept, never a pass; a valid failing row is still determinate):
scope or controllers unavailable; qdisc drops > 0; probe send slip > 20 ms
or more than 1% of probes over 10 ms; stream send slip > 50 ms; guest noise
(unattributed minus softirq minus irq) > 1.5 s; proxy CPU < 100 us;
pressure precondition not reached (enforced cell: no budget shed; `B`/`T0`:
arena peak < buffers - 2; `T*`: busy `t` never above half its `tb`); proxy
did not start; harness assertion; watchdog/no output.

**Gate failures**: `protected` (any UDP or TCP probe later than 50 ms,
missing, or stray); `integrity` (corrupt, wrong source or recipient,
payload/socket path mismatch, duplicate, any 4097 B delivered, or oversize
uncounted); `accounting` (absent != proxy rejections + receive-error deltas;
retries in `SndbufErrors` recorded only); `bounded` (cell buffer peak above
the per-worker cap, byte peaks above Dd/Td caps); `quiescent` (held,
pending, cell bytes or proxy UDP `t` nonzero at `W0 + 62 s`); `recovery`
(any of 12 not useful); `useful` (any burst cycle's useful IP-equivalent
bytes, or any stream cycle's last-second cohort, below **76,800**,
aggregate as before; per-path, per-listener and per-size are reported, not
gated); `memory-cap`; `memory-ceiling`; `cpu-ceiling`; `exit` (any proxy
exit status not 0); `cpu-2x` below.

**Every-row 2x**: among arms whose valid rows all pass the other gates and
that have at least 3 valid rows, each row's proxy CPU per offered busy
datagram and its conservative CPU per offered must each be at most twice the
minimum over all such rows (equality passes). Main and topology groups are
computed separately.

## Schedule, stop rules, resume

- One exclusive `flock -x -w 1200 /tmp/zl4-167-timing.lock` around the whole
  lane, `timeout 100m`, per-step watchdogs (calibration 150 s, row 120 s).
- Lane: calibration, three builds, then **4 paired blocks** of all 10 arms.
  Block 1 order `B T0 D Dd T Td X Xm P1 P2`, block 2 reversed, block 3 that
  list rotated by five, block 4 its reverse.
- Stop: kernel/boot change; < 1 GB disk or < 600 MB available memory before
  a block; three consecutive invalid rows (instrument issue: kept, new
  driver version, new lane directory, never silent tuning).
- Resume: rerun the same lane command and directory; recorded builds and
  rows (any outcome) are kept and skipped. Smoke rows before the lane are
  retained in their own file and never counted.

## Verdict (computed by `udp_matched_cost_summary.py`, one lane only)

1. Controls: `B` fails `protected` in at least one valid row, and every `Xm`
   row (at least 3) fails `integrity`; otherwise the lane is
   `invalid-controls` and nothing is selected.
2. An arm with fewer than 3 valid rows (missing or invalid) and no valid
   failing row is `insufficient`; if any candidate (`D Dd T Td X`) is
   insufficient the lane is `incomplete` and **no arm is selected on missing
   evidence**.
3. Qualifying = all valid rows pass every gate including `cpu-2x`, at least
   3 valid rows. Configuration-only arms win over `X`. One configuration
   qualifier is recommended. With several, the one with the most useful IP
   bytes is recommended only if it also has the most useful datagrams and
   the 95% paired interval (t, blocks as the unit) of its byte lead over the
   runner-up excludes zero; otherwise all are reported with no single
   winner. `X` alone qualifying is reported as `copy_only` and still needs
   owner review. Nothing here changes a default.
4. Topology: `P1` and `P2` statuses, CPU and memory are reported; no
   architecture is selected.

## Not claimed

One arm64 guest, one kernel, loopback and one veth; blocks are paired
repeats on one machine, not independent environments. Not release
qualification, not a fairness or latency guarantee, not a production
deadline. Sizes, rates and limits are lab geometry.

## Amendment 1 (before any counted row): the noise instrument

Committed after one **smoke** row and before the counted lane. The smoke row
(`D`, product, block label `smoke-D`, retained, never counted) met every gate
but was invalid by the v1 noise rule: guest non-idle 16.2 s, scope 11.53 s,
softirq 1.9 s, so "unattributed minus softirq minus irq" was 2.77 s. That
quantity includes the lab's own kernel-thread work (outside any child
cgroup), which the idle-only calibration did not exercise; it does not
measure other guest work. Only the **instrument** changes, for every arm:

- Noise = CPU `usage_usec` of every other top-level cgroup (all userspace
  outside the root cgroup) minus this scope, over the window. Threshold
  unchanged: invalid above **1.5 s**. The v1 quantity is still recorded
  (`v1_noise_s`) with the root cgroup's usage, and the conservative CPU bound
  (proxy + guest non-idle - scope) is unchanged.
- No gate, threshold, arm, schedule or verdict rule changes. The counted lane
  uses a new run directory and this driver version only.
