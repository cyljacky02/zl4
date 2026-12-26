# Multishot receive over a provided buffer ring

Buffers are never attached to a connection up front. One multishot submission serves unbounded arrivals, and the kernel selects a buffer from the ring only when data actually exists — so no memory is committed to an idle socket.

**Data.** 8000 idle connections cost **+4 kB** total. nginx costs ~5.4 kB per connection, HAProxy ~3.2 kB.

**Honest reading, which is the part worth keeping.** zl4's cost is almost entirely *fixed*, so at 8000 connections it uses more total memory than either competitor (91.6 MB vs 54.9 and 42.4). The win is that the number does not move with load and is chosen by the operator. Crossover against HAProxy's linear growth was extrapolated at ~23k connections and could not be measured in that environment. It has since been measured — see below; the crossover is real, and where it falls depends on how both proxies are provisioned.

**Revalidated 2026-08-28.** Confirmed. `src/bufring.zig` implements exactly this, with a per-buffer side record (`next`/`off`/`len`) so a direction's unsent backlog is an intrusive chain of buffer ids with no extra allocation. The TCP operation is prepared at `src/tcp.zig:508-515` and the UDP listener receive at `src/worker.zig:1028-1030`, both `IORING_RECV_MULTISHOT | IOSQE_BUFFER_SELECT`. TCP's prepared operation reaches the ring through `Worker.submitFor`, which stamps identity and takes the reference; the UDP listener uses its worker-owned lifetime. *(Line reference corrected 2026-09-04: the preceding UDP anchor at `src/worker.zig:544-547` had drifted onto `armAccept`; it is re-anchored from `prep_recvmsg` through the buffer-select flag.)* *(Line reference corrected 2026-09-04: the TCP arm read `src/tcp.zig:371-379`, set on 2026-09-03 (#54's citation sweep) and never exact — it began two lines above the SQE, at the fd check, and ended at the multishot flag, short of the buffer-select flag this paragraph names. The arm had since drifted 6 lines under the #59 work above it and 12 more under #61's `zc_failed` and `zc_backoff` docs; re-anchored at `src/tcp.zig:402-413`, from the SQE to the buffer-select flag.)* *(Line reference corrected 2026-09-03: `src/worker.zig:507-510` was exact when written or when last corrected and had drifted 19 lines by the time `Worker.reserve` (#54) moved code above it; re-verified at `src/worker.zig:544-547`.)* *(Line reference corrected 2026-08-30: the UDP arm read `src/worker.zig:359-363`, exact when written and since pushed down onto `initRing`'s basic-ring fallback by the same insertions ADR-0003's note records; it is `Worker.armUdpRecv`. Re-verified: both arms still set `IORING_RECV_MULTISHOT` and `IOSQE_BUFFER_SELECT` against the worker's buffer group.)* *(Amended 2026-08-30: a third arm of the same shape, which this paragraph never listed, is the UDP session's upstream receive at `src/udp.zig:361-365`.)* *(Line references corrected 2026-09-02: exact when written or when last corrected, pushed down by the recv-bundle work for issue #43 — the shadow-head field and span walker in bufring.zig, the `noteConsumed` calls in udp.zig, the stale-span and bundle paths in tcp.zig, the `features` field and knob check in worker.zig, the `recv_bundle` knob in config.zig. Mechanisms re-verified at the new lines. The TCP arm now also sets `IORING_RECVSEND_BUNDLE` behind the `recv_bundle` knob, ADR-0020; all three arms still set `IORING_RECV_MULTISHOT` and `IOSQE_BUFFER_SELECT` against the worker's buffer group.)* *(Line references corrected 2026-11-01: `src/tcp.zig:409-420` had drifted onto `onAccept`'s setup of the new connection and `src/worker.zig:552-555` onto the cleanup in `Worker.deinit`; the TCP arm, in `armRecv`, is at `src/tcp.zig:582-593` and the UDP arm, `Worker.armUdpRecv`, at `src/worker.zig:689-692`, each from the SQE to the buffer-select flag. Re-verified at the new lines.)* *(Line references corrected 2026-12-21: `src/tcp.zig:424-434` had drifted to begin on the closing brace above `armRecv`, and `src/worker.zig:824-826` onto `submitForPrepared`'s refusal. The TCP arm is at `src/tcp.zig:442-449` and `Worker.armUdpRecv` at `src/worker.zig:964-966`, each from the operation's preparation to the buffer-select flag. Re-verified at the new lines.)*

**Re-anchored 2026-11-03 (#129).** The UDP session's upstream operation is now prepared at `src/udp.zig:605-622` and queued by `submitFor` at `:623`; the earlier amendment's `:328-332` is retained as history. *(Line references corrected 2026-12-21: `364-382` had drifted onto the `Refusal` set and `overBudget`, and `:330` onto the session backlog check; `armUpstreamRecv` prepares the receive at `580-597` and queues it at `:598`. Re-verified at the new lines.)* Its receive, like TCP's, keeps the single `Arm` from #135; `retired_armed` preserves cancellation information until the final CQE without making the arm due again (ADR-0006).

The arithmetic is self-consistent with the benchmark configuration: `bench/conf/zl4.conf` sets `buffers 2048`, `buffer_size 32k`, a 64 MiB fixed arena that matches the 91.6 MB fixed total; 8000 × 5.4 kB ≈ 41.8 MB and 8000 × 3.2 kB ≈ 25.6 MB match the measured competitor deltas; the ~23k crossover follows from those two lines.

One caveat the original entry did not state: the shipped default is `buffers 8192` (`src/config.zig:135`), a 256 MiB arena per worker — four times the benchmarked figure, and pre-faulted at startup per ADR-0009. Read 91.6 MB as "at the benchmark's settings", not as a property of the binary. *(Line reference corrected 2026-08-30: `:95` was exact when written; the `reuseport_steer` knob's doc comment was inserted above these fields on 2026-08-30 and pushed it down onto that comment. Re-verified: 8192 × 32 KiB is still the shipped default.)* *(Line reference corrected 2026-11-01: `src/config.zig:109` had drifted onto the `reuseport_steer` doc comment, as `:95` had before it; `buffers` is at `:116`. Re-verified at the new line.)* *(Line reference corrected 2026-12-21: `:116` had drifted onto the `Cell` struct's `burst` field, pushed down by the cell, policy and update fields of #171–#182; `buffers` is at `:217`. Re-verified at the new line. Corrected the same day: this note first said `:116` was the `link_rate` field, which is three lines below it (`:119`).)*

**Crossover measured, 2026-08-29** (32-vCPU Debian 13 host, kernel 6.12.88, HAProxy 3.0.11; `bench/memsweep.sh`). Both proxies sized for 60000 connections, idle connections held through each:

| connections | zl4 RSS | HAProxy RSS | lower |
|---|---|---|---|
| 2,000 | 97,996 kB | 46,436 kB | HAProxy |
| 8,000 | 98,000 kB | 65,084 kB | HAProxy |
| 12,000 | 98,004 kB | 73,936 kB | HAProxy |
| 16,000 | 97,996 kB | 91,888 kB | HAProxy |
| 20,000 | 98,000 kB | 102,852 kB | **zl4** |
| 24,000 | 98,000 kB | 117,204 kB | zl4 |
| 28,000 | 97,996 kB | 131,028 kB | zl4 |

That sweep puts the crossover between 16,000 and 20,000. A second run over just that interval — a separate invocation, so its absolute numbers differ slightly — narrowed it:

| connections | zl4 RSS | HAProxy RSS | lower |
|---|---|---|---|
| 16,000 | 98,000 kB | 91,936 kB | HAProxy |
| 18,000 | 98,000 kB | 94,540 kB | HAProxy |
| 20,000 | 97,996 kB | 104,812 kB | **zl4** |

**The crossover is between 18,000 and 20,000 connections.** Every point in both runs held its full requested count. The central claim holds: zl4's delta over its idle baseline is **0 kB at every point**, from 2,000 connections to 28,000 — its RSS varies only between 97,996 and 98,004 kB across the whole sweep, an 8 kB band that is measurement noise on a 98 MB figure. HAProxy costs 3.1-3.5 kB per connection throughout, matching the ~3.2 kB the original entry recorded.

The measured 18-20k is not the predicted ~23k because both floors moved when the configs were sized for 60000 rather than 9000: zl4's rose to 98.0 MB (from 91.6) and HAProxy's to ~36.5 MB (from ~17.4). The prediction follows from the new floors just as well — (98.0 − 36.5) MB ÷ 3.3 kB ≈ 18,600 connections. The crossover is a function of how both are provisioned, not a fixed property of either.

**The 20000-descriptor cap was not the only thing blocking this, and probably not the binding one.** `bench/conf/zl4.conf` and `bench/conf/haproxy.cfg` both cap connections at 9000, so neither proxy would have accepted 23k however many descriptors were spare. And on loopback each connection consumes two ephemeral ports — client-to-proxy and proxy-to-backend — from a single default range of 28,231, which stalls the sweep near 14k at any file-descriptor limit. `bench/memsweep.sh` uses `-mem` configs sized to 60000 and widens `ip_local_port_range`; the ADR-0004 benchmark configs are left at 9000 so they still describe the run recorded above.

**Amended 2026-12-26: a receive has an end.** Every TCP receive is armed for at
most the bytes of 16 full buffers (`tcp.recv_turn`, passed as `optlen`), and
asked for again in the next lap. Before Linux 7.2, a receive that had read 33 times and had
more to read ran again in the next enter. Since then it runs again in the same
one, up to 20 times in each of an enter's two passes, so one stream could take
some 1,350 buffers in a lap. Measured on
7.3.11 (arm64 guest, loopback, one worker, streams at full speed beside a quiet
relay, median of three):

| Streams | Quiet p99, unlimited / 16 | Most buffers held | Throughput |
| --- | --- | --- | --- |
| 1 | 2.8 / 0.2 ms | 1,289 / 18 | 52.9 / 60.0 Gbit/s |
| 4 | 5.2 / 0.6 ms | 4,244 / 66 | 50.4 / 51.0 Gbit/s |
| 16 | 9.2 / 2.6 ms | 7,991 / 218 of 8,192 | 47.5 / 40.6 Gbit/s |
| 64 | 17.2 / 10.2 ms | 7,465 / 816 | 41.9 / 37.7 Gbit/s |

What the limit does not cover:

- It counts bytes. Short reads take a buffer each, and more than 16 then fit
  into it. A read takes all there is, so that needs bytes to keep arriving
  between one read and the next.
- UDP. The kernel has no such limit for `RECVMSG`, which the listener uses; the
  flow's own `RECV` could have one and has not. A socket's receive buffer
  bounds both in practice: two senders at full speed held about 300 buffers at
  a listener and ran none out. The flow's own socket was not measured.

A higher `recv_high` does not win the throughput back: at 1 MiB sixteen streams
carried 4 % more, and the quiet p99 was two and a half times as long.
