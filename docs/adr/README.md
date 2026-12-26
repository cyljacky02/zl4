# Architecture decision records

One decision per file, numbered in the order they were taken. Each records what
was decided, the data that drove it, and — where it applies — the bug or
measurement that proved it. Entries recording a *rejected* idea carry as much
weight as the ones recording a change: several obvious-sounding optimisations
were measured and turned out to be worthless or actively harmful, and that is
only knowable because it was measured.

Every ADR here was revalidated against the source on 2026-08-28 and ends with a
paragraph saying what was checked and what it found. The source line references
in those paragraphs were re-checked on 2026-08-30: eleven of the twenty-five
had drifted — every one exact when written, every one pushed down by code
inserted above it over the following two days — and each was corrected in
place with a dated note saying what it had drifted onto; two more were a line
or two off as written and were tightened. The notes are for drift found after
the fact: a change that moves cited code updates the citation in the same
commit, silently. They were re-checked again on 2026-11-01, after the Zig
0.17.0 and kernel-policy work (#98, #99). 28 of the 65 live references had
drifted, most of them pushed down by the Issue 77 evidence instrumentation of
2026-09-07/08 and the rest by #98 and #99. One more (ADR-0025's `summary`) had
never been exact. Each was corrected in place with a dated note. On
2026-12-21, after the cell work (#167), only ADRs 0001, 0002, 0003, 0004,
0006, 0008, 0012, 0019, 0021 and 0027 were re-checked. The other ADRs were
not. In those ten, 39 live references had drifted. Three of them were primary
anchors left behind by a correction note that named the new line. One note,
ADR-0004's, had misnamed the line it described. Each was corrected in place
with a dated note. ADR-0008's drain order and stop condition were restated at
current lines, with the earlier wording marked as history. ADR-0001's
"only `std.Io` mention in the tree" was narrowed to the ring and relay
code. On 2026-12-22, with #171, #177, #183 and #191 merged (#167), every live
line reference in every ADR was checked against the merged source. Two had
drifted before those changes, ADR-0005's and one of ADR-0026's, and were
corrected in place with a dated note; the rest moved with the code, as they
did again with #173 and #187. ADRs 0002 and
0016 carry a further section dated
2026-08-30, recording the first measurements taken over a real NIC rather than
loopback.

| # | Decision |
|---|---|
| [0001](0001-drive-io-uring-directly.md) | Drive io_uring directly rather than through `std.Io` |
| [0002](0002-shared-nothing-workers.md) | Shared-nothing workers in a `SO_REUSEPORT` group |
| [0003](0003-single-issuer-defer-taskrun.md) | `SINGLE_ISSUER \| DEFER_TASKRUN`, and every worker allocation on the worker's own thread |
| [0004](0004-multishot-recv-provided-buffers.md) | Multishot receive over a provided buffer ring |
| [0005](0005-reject-splice.md) | Reject `splice` for the relay path |
| [0006](0006-refcounted-lifetime-cancel-by-user-data.md) | Reference-counted connection lifetime; cancellation targets `user_data`, never a descriptor |
| [0007](0007-doubly-linked-timing-wheel.md) | Timing-wheel entries are doubly linked |
| [0008](0008-graceful-drain.md) | Graceful drain: shut listeners down synchronously, let established connections finish |
| [0009](0009-pre-fault-buffer-arena.md) | Pre-fault the buffer arena at startup |
| [0010](0010-benchmark-methodology.md) | Benchmark methodology: our own load generator, medians over repetitions |
| [0011](0011-no-userspace-micro-optimisation.md) | Do not micro-optimise userspace; the cost is the kernel's packet path |
| [0012](0012-reject-direct-descriptors.md) | Reject io_uring direct descriptors (fixed files) |
| [0013](0013-tuning-knobs-with-no-effect.md) | Tuning knobs measured and found inert |
| [0014](0014-reject-bpf-sockmap-splicing.md) | Reject BPF sockmap splicing |
| [0015](0015-terminate-tcp-xdp-is-a-different-product.md) | zl4 terminates TCP; XDP forwarding is a different product |
| [0016](0016-defer-reuseport-cbpf-steering.md) | `SO_ATTACH_REUSEPORT_CBPF` steering: built, measured on a NIC, off by default |
| [0017](0017-zero-copy-accounting-and-enomem-backoff.md) | Zero-copy pins count against `recv_high`; ENOMEM means back off, not close |
| [0018](0018-partial-zero-copy-prefix-pins-its-buffer.md) | Zero-copy corruption: pin the partial prefix; a slot is busy until its notification |
| [0019](0019-reject-min-timeout-two-stage-wait.md) | Reject the 6.12 two-stage wait: a 19x syscall cut that buys zero CPU |
| [0020](0020-adopt-recv-bundles-off-by-default.md) | Adopt recv bundles behind `recv_bundle`, default off: a 13x CQE cut that buys real bulk CPU |
| [0021](0021-reject-registered-wait-regions.md) | Reject 6.13 registered wait regions on paper: they optimise an enter path zl4 does not have |
| [0022](0022-presize-fd-table-before-threads.md) | Pre-size the fd table before the first thread exists: each later doubling is an RCU grace period on the data path |
| [0023](0023-zero-copy-transmit-measured-default-stays-off.md) | Zero-copy transmit measured on a NIC: +13% per core on bulk at 64 KiB with half the bytes still copying; the default stays 0 |
| [0024](0024-zerocopy-threshold-below-64k-buys-nothing.md) | `zerocopy_min` below 64 KiB buys nothing per core; four slots cause the 32 KiB share loss, but the README keeps 64k |
| [0025](0025-physical-occupancy-census-at-batch-intake.md) | Physical arena occupancy is a census sampled at batch intake, not a count of ownership events |
| [0026](0026-retain-four-zero-copy-notification-slots.md) | Retain four zero-copy notification slots: eight relieved the NIC slot pressure but missed the +5% per-core payoff at both thresholds |
| [0027](0027-kernel-support-policy.md) | Kernel support policy: floor 6.12, recommended kernel 6.18.60+, capability probes instead of `uname` |
| [0028](0028-one-send-pipeline-per-relay-direction.md) | One send pipeline per direction owns send state, BufRing bookkeeping and evidence; the worker reserves before preparation and owns submission references |
| [0029](0029-cells-removed.md) | Cells are removed: UDP does not wait for room, and a listener limits its own source ports |
| [0030](0030-a-lap-takes-in-four-connections.md) | A lap takes in at most four new connections, over all listeners |

## Reading the numbers

Measurements in these ADRs come from the development environment unless the
ADR says otherwise: 1 vCPU, 4 GB RAM, Linux 6.18, loopback, with the load
generator and echo backend sharing the core with the proxy. Absolute figures
are therefore low; the comparison under identical conditions is the meaningful
part. The proxy ran with `bench/conf/zl4.conf` — one worker, `buffers 2048`,
`buffer_size 32k` — which is *not* the shipped default; ADR-0004 explains where
that matters.

The headline benchmark results and their caveats live in the
[README](../../README.md), not here.

## Adding one

Take the next number, write the decision in a sentence or three, and add a row
above. An ADR earns its place when the decision is hard to reverse, surprising
without context, and the result of a real trade-off. If it fails any of those,
a code comment is the better home.
