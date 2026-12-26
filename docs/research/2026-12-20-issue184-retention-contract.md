# #184 contract: receive capacity versus retained UDP payloads

*(2026-12-25: the record of this contract and its drivers in `test/wire/` are no longer in the tree. The [evidence archive](2026-12-25-issue167-evidence-archive.md) says in which commit they are. The text below is unchanged.)*

Committed **before any #184 measurement**. Parent spec #167 (G2), building on
#182's enforced cell budgets. Base: integration `3b53574`. Scope: bounded UDP
retention only. No NIC, Issue 77, zero-copy, ADR or policy change.

## Question

When slow UDP replies retain data, which of these keeps protected work on its
deadline at matched total cost, with exact integrity and full accounting?

| Arm | What retains a pending busy reply | Code |
| --- | --- | --- |
| `B` baseline | RX buffer held until the send completes; product defaults, no cell | none (counterexample) |
| `T0` tuned socket only | kernel send queue (larger `sndbuf`), RX buffer once it is full; no cell | none (negative control) |
| `D` direct retention | RX buffer held, bounded by #182 `max_buffers`, sheds whole | none (#182 config) |
| `Dd` direct, deadline-sized | as `D` plus cell `max_bytes` sized to the deadline | none (#182 config) |
| `T` tuned socket + #182 cap | kernel send queue first, then capped held RX buffers | none (config) |
| `Td` tuned, deadline-sized | as `T` with a send queue sized to the deadline | none (config) |
| `X` bounded detachment | copy **before submission** into a bounded side store, return the RX buffer; direct hold when the store is full, still capped | test-only patch, never shipped from this record alone |

A submitted payload is never relocated in any arm. A whole datagram is shed
only where a configured budget binds, and every shed is counted by the proxy.

## Workload (identical for every arm)

- One worker, fresh network namespaces per row, watchdog, non-root proxy,
  under `flock -x -w 1200 /tmp/zl4-167-timing.lock` on z149-next.
- Slow return path: a private veth, egress TBF `rate 1024kbit burst 1540`,
  `limit` large enough that the qdisc itself never drops (qdisc drops > 0
  makes the row invalid). MTU 1500.
- Busy class: two UDP listeners (cell `bulk`), each with **5 slow clients**
  behind the veth and **1 fast client** on loopback (its replies complete at
  once and free storage out of order: allocation fragmentation). Backends on
  loopback.
- Reply sizes cycle over this fixed list (bytes): `1200, 0, 64, 1472, 1473,
  1200, 512, 4096, 1200, 4097, 300, 2048`. 1473 and above fragment at
  MTU 1500; 4096 = `buffer_size` = `replyRoom` (exact boundary, must arrive
  whole); 4097 is oversized and must be rejected whole and counted
  `udp_oversized`, never delivered as a prefix.
- Scenarios:
  - `burst`: each busy client receives 30 replies sent back-to-back by its
    backend at t0 (360 total, 30 of them 4097 B).
  - `stream`: sustained overload. Each busy listener's backend sends 150
    replies/s spread over its six clients for 2.0 s (600 total), above the
    link rate.
- Each row then waits for the slow path to drain (no qdisc deletion), and
  runs a **recovery** exchange: one fresh reply per busy client and the
  protected probes, without restarting the proxy.
- Protected class (quiet UDP listener and TCP listener, both in the
  implicit cell):
  - quiet UDP: a probe every 50 ms from 0.1 s before t0 until the end of
    the pressure window + 1 s, sizes cycling `0, 1, 1200, 1472`, echoed.
  - TCP: an echo connection established before pressure, a probe every 50 ms
    alternating 1 byte and 1000 bytes on the same connection.

## Deadlines and allowed shedding (declared now)

- Protected UDP and TCP: **50 ms** from client send to correct receipt at the
  client. Allowed shedding: **none**. A late or missing probe is a failure.
- Busy UDP: **1000 ms** from backend send to correct receipt at the client.
  Allowed: whole-datagram shedding counted by the proxy. Arrivals after
  1000 ms count as **late**, not useful. Not arriving by the end of the
  drain is **absent**.
- Declared link capacity within the busy deadline: 1024 kbit/s x 1 s =
  128000 bytes on the wire.

## Cost (matched)

- Total payload-holding memory per worker, cap **512 KiB (524288 B) +5%**:
  userspace arena (`buffers x buffer_size`) + any detachment store + the
  effective kernel send-queue limit (`SO_SNDBUF` as the kernel reports it,
  read independently from `ss -m` `tb`) of the busy listener sockets.
- Kernel receive queues: not varied; every socket keeps the kernel default.
  Their `rb` is recorded per row; identical across arms, so they cancel.
- CPU: proxy `utime+stime` from `/proc/PID/stat` per row; RSS high-water
  (`VmHWM`). No pinning; the lock excludes other timing runs.

Arm configurations (`buffer_size 4096` everywhere):

| Arm | `buffers` | busy `sndbuf` request | cell `bulk` | other store | budget total |
| --- | --- | --- | --- | --- | --- |
| `B` | 64 | default (212992) | none | none | 256 KiB + 2 x 208 KiB (over budget: favours the baseline) |
| `T0` | 64 | 65536 (kernel 131072) | none | none | 512 KiB |
| `D` | 128 | 1 (kernel minimum) | enforced, shed, `max_buffers 112` | none | 512 KiB + 2 x min |
| `Dd` | 128 | 1 | as `D` + `max_bytes 96000` | none | 512 KiB + 2 x min |
| `T` | 64 | 65536 (131072) | enforced, shed, `max_buffers 48` | none | 512 KiB |
| `Td` | 64 | 24576 (49152) | enforced, shed, `max_buffers 48`, `max_bytes 32000` | none | 352 KiB |
| `X` | 64 | 1 | enforced, shed, `max_buffers 48` | 256 KiB in 512 B units | 512 KiB + 2 x min |

`Dd`/`Td` sizes come from 0.75 x the deadline's link capacity (96000 B),
split between kernel and user queues for `Td`. They are predeclared, not
tuned after observation. Every arm with an enforced `bulk` leaves 16
buffers outside it.

## Qualification (ordered; a row that fails validity is invalid, never a pass)

1. **Validity**: kernel and boot id as recorded, driver and binary SHA-256,
   proxy non-root, qdisc drops 0, pressure precondition reached (busy
   retention at its configured limit or the arena exhausted in `B`/`T0`;
   kernel send queue observed above half its `tb` in `T*`).
2. **Protected**: every quiet UDP and TCP probe correct by 50 ms, before,
   during and after pressure and in recovery.
3. **Integrity**: zero corrupt, prefix, wrong source VIP, wrong recipient or
   duplicate busy datagrams; every 4097 B reply absent and counted oversized.
4. **Accounting**: offered = useful + late + absent, and absent equals the
   proxy's counted sheds (`zl4_cell_shed`, `udp_oversized`, other
   `zl4_udp_rejected`) plus kernel-counted drops (UDP `SndbufErrors`,
   `RcvbufErrors` deltas). Unexplained absent must be 0.
5. **Bounded**: held buffers and bytes never exceed the configured limits;
   held, pending and kernel `t` return to 0 after drain.
6. **Recovery**: every recovery exchange correct, no restart.
7. **Useful work**: busy useful-by-deadline IP bytes (payload + 28 per
   datagram) at least **60%** of the declared capacity (76800 B) in `burst`,
   and in the last second of `stream`.
8. **Cost**: within the memory cap; proxy CPU per offered busy datagram no
   more than 2x the lowest among qualifying arms in the same scenario.

An arm qualifies only if all its rows (two trials per scenario, rotated
order) pass 2-8. **Selection**: among qualifying arms, configuration-only
arms (`D`, `Dd`, `T`, `Td`) win over new code (`X`). Among configuration-only
arms, report all; recommend the one with the most useful-by-deadline, then
the fewest late. `X` ships only if no configuration-only arm qualifies and
`X` qualifies in every row; even then it needs owner review before landing
(#167: no copy strategy on a diagnostic alone). `B` is expected to fail 2
(the counterexample). `T0` is a negative control for "tuning alone".

A product change is made only for a defect the qualifying arm exposes at
the Process / Wire seam, with its own failing test first.

## Not claimed

Single arm64 guest, one kernel, loopback and veth. Not release
qualification, not a fairness or latency guarantee, not a production
deadline or default recommendation. Sizes, rates and limits here are lab
geometry, not product thresholds.
