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
