# Do not micro-optimise userspace; the cost is the kernel's packet path

Under 50-connection request/response load, zl4's CPU splits **87% system / 13% user** (46 vs 316 jiffies over 8 s). More precisely:

```
83,184 req/s x 8s   ->  2,661,888 packets expected
NET_RX softirqs     ->  2,662,391 measured
zl4 voluntary context switches over 8s -> 41
```

That is exactly four packet-stack traversals per proxied request — client→proxy, proxy→backend, backend→proxy, proxy→client — matching to three significant figures. The cost is the TCP/IP stack running once per packet. It is not syscall overhead and it is not copies. zl4 never sleeps; it is saturated.

**Decision.** Halving *all* of zl4's userspace work would buy about 6%. Speculative micro-optimisation of the Zig code is not where headroom exists, and proposals to shave userspace cycles should be rejected unless they come with a measurement showing otherwise.

**Revalidated 2026-08-28.** The measurement is a runtime result and cannot be re-derived from source, but the reasoning is consistent with the architecture: a terminating L4 proxy necessarily traverses the stack four times per request (see ADR-0015), and the counters used to produce the split are still available. The decision's downstream consequences are visible in the tree — ADR-0013 records tuning knobs measured and found inert, and the two rejected accelerations (ADR-0005, ADR-0014) were both evaluated on whether they remove *kernel* work rather than userspace work. Note that `.github/workflows/bench.yml` reads `utime`/`stime` from `/proc/<pid>/stat` specifically to make the userspace share observable across Zig versions, which is the right instrument for revisiting this.

**Second measurement, 2026-08-29, on different hardware.** The workflow's first successful run (`ubuntu-24.04`, kernel 6.17, 2 vCPUs, one worker, 58,005 req/s) split **17 user / 833 system jiffies — 2.0% user**, against the 13% recorded above. The conclusion does not merely survive a change of machine; it gets stronger. Halving all userspace work would buy about 1% here.

That cross-version comparison is pending, not merely unrun: as of `0.17.0-dev.1884` the build does not compile against 0.17, because the optimize enum was renamed (`std.builtin.OptimizeMode` → `std.builtin.Optimize`, lowercase fields) and `release_mode` moved from `Build` to `Build.Graph`. Supporting both would need a version-conditional `build.zig`, which is not worth carrying until 0.17 settles, so that matrix entry is allowed to fail and only the 0.16.0 column produces data.

**First kernel-side profile, 2026-08-31** (`perf record -a -g` in CI under both benchmark loads; raw reports and caveats in `docs/research/data/2026-08-31-kernel-profile/`). Until now the system-time split was arithmetic over counters; this is the direct view, and it confirms the decision while sharpening what the kernel time *is* — which turns out to depend on the load:

- **Under rr** (50 conns × 64 B, the load of the split above, here 98.0% system): the send path is most of zl4's CPU — `io_send` → `tcp_sendmsg` ≈ 78%, `tcp_write_xmit`/`__tcp_transmit_skb` ≈ 56–62%, with the inline loopback receive (softirq → `tcp_v4_rcv`) ≈ 33% nested inside the send. This ADR's original "it is not syscall overhead and it is not copies" is directly confirmed for its load: copies are fractions of a percent at 64-byte payloads, and io_uring's own dispatch machinery plus `fget` is low single digits — which also independently confirms ADR-0012's costing of direct descriptors (`fget` ≈ 0.8% of zl4's CPU).
- **Under bulk** (4 × 128 MiB, ~1.9 GB/s): the same sentence would be false — `_copy_to_iter` + `_copy_from_iter` + page clearing ≈ **37%** of zl4's CPU. The copies this ADR waves off for rr are the largest single component of bulk. ADR-0005 carries that nuance; the rejection it supports stands for other reasons.

Consequence for the 7.1 BPF event loop (research handoff C7): the userspace round trip it removes is ~2% of zl4's CPU here, plus syscall entry/exit; the TCP work it cannot remove is ~95%. Its ceiling on this workload shape is small, and this profile is the measurement that says so.

**The syscall half isolated, 2026-09-01.** Until now "it is not syscall overhead" rested on arithmetic and the profile's low single digits; the min-wait experiment (issue #36, rejected in ADR-0019) gave it a direct A/B. Kernel 6.12's two-stage wait cut `io_uring_enter` calls **19x** under the same rr load — 272k to 14.3k per 10 s, completions per enter from 6.3 to 99.7 — and CPU per request moved −0.4%, inside the noise. Removing 95% of the wait syscalls changes nothing, because the budget is the packet path. The decision's bar did its job in the intended direction too: the experiment was run *because* it came with a measurement plan, and the measurement is what rejected it.
