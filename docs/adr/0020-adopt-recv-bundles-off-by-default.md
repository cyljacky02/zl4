# Adopt recv bundles behind `recv_bundle`, default off: a 13x CQE cut that buys real bulk CPU

`IORING_RECVSEND_BUNDLE` (Linux 6.10) on the TCP multishot receives lets one
completion span several provided buffers, consumed strictly FIFO from the
ring head — one `recvmsg` call and one CQE where the default path pays one
per `buffer_size` of arriving data. The CQE names only the first buffer, so
`bufring.zig` shadows the kernel's ring head and attributes a bundle by
walking its own ring entries with `min(entry.len, remaining)` per buffer —
the kernel's own `io_bundle_nbufs` arithmetic, and never `ceil(res/bsize)`,
because kernels through 6.17.y write truncated lengths back into the shared
ring. Semantics verified against kernel source before any code:
`docs/research/2026-09-02-recvsend-bundle-semantics.md`.

**Decision: adopted, off by default.** The criterion, committed on issue #43
before the first run: merge only if bulk CPU per GiB drops ≥5% with rr
within 3% and every correctness counter clean. Three CI runs (kernel 6.17,
one worker, off/on same-job): bulk CPU/GiB −7.8/−15.3/−13.8%, rr
+0.6/+1.0/+1.3% req/s with CPU per request inside ±1%, churn inside ±1.2%,
`zl4_bundle_desync`/`zl4_stale_*` zero throughout, `bufs_held` home after
every phase. All three gates pass. The default stays off because loopback
CI cannot price the virtio receive path the fleet actually runs — flipping
it is the next rental's decision, made against the three-way baseline.

## The measurement

Issue #43 carries the predictions, the full three-run tally, and the two
deviations from the plan as committed (bulk sized 4×1 GiB rather than
4×512 MiB, for jiffies resolution; "3 rotations" as three workflow runs of
one off/on rotation each — the #36 population structure). Implementation
and rig: branch `bench/bundle`, runs 33622442371 / 33622761675 /
33622778658, raw logs in each run's artifact. Medians of the three same-job
deltas:

| | off (median) | on (median) | delta |
|---|---|---|---|
| bulk MB/s | 1782 | 2369 | **+16.5 / +25.4 / +32.9%** |
| bulk jiffies/GiB | 105.9 | 89.7 | **−7.8 / −13.8 / −15.3%** |
| bulk CQEs (12 GiB echoed) | ~864k | ~66.6k | **12.7–13.1x fewer** |
| mean bundle span (buffers) | — | 87.9 | 75.9–89.6 |
| rr req/s | 42,921 | 43,355 | +0.6 / +1.0 / +1.3% |
| rr CPU / 1k requests | 2.00 | 2.01 | −0.5 / +0.5 / +0.9% |
| churn conn/s | 8658 | 8659 | −1.2 / −0.8 / +0.5% |

## What the numbers say

- **The batching is enormous and, this time, worth something.** A ~88-buffer
  mean span is ~2.8 MiB per completion; the CQE count under bulk collapses
  13x and CPU per byte follows it down double digits. Contrast ADR-0019,
  where a 19x *enter* cut moved CPU by −0.4%: the wait syscall was already
  free, but the per-buffer receive machinery — one `sock_recvmsg` call, one
  CQE, one dispatch per 32 KiB — was not. Per-call receive overhead was a
  real ~8–15% of bulk CPU, sitting inside the ~44% receive-path share the
  2026-08-31 profile measured.
- **One prediction failed — P3, both halves, on the upside — stated as
  such.** P3 predicted CPU/GiB down 0–8% (measured to −15.3%) and MB/s up
  0–10% (measured to +32.9%). Throughput moved more than CPU-per-byte because
  bulk at one worker is event-loop-serialized, not CPU-saturated: 32
  KiB-grained completions paced the relay, and a wide span also hands the
  send side full 16-iov coalesced writes instead of arrival-paced ones.
  The size was re-checked before being believed, per the issue's own
  clause: the CQE cut and the CPU cut are independent counters, and the
  bundle-buffer count closes against the bytes relayed to 0.2%.
- **Where bundling cannot engage, the flag costs nothing measurable.** rr
  (64 B messages, `bundles=0` in every run) and churn sit inside ±1.5%,
  which also prices the always-on shadow-head accounting at nil.
- **The copy cost is untouched, exactly as framed.** Bundles remove
  per-buffer machinery, not the ~37% of bulk CPU that is
  `_copy_to_iter`/`_copy_from_iter`/page clearing (ADR-0005's 2026-08-31
  nuance). The three-way write-up's "the io_uring-native answer to exactly
  this copy cost" was loose and is corrected in place.
- **One honest limitation.** `bench bulk` verifies byte counts and
  completion, not payload ordering. Multi-buffer ordering rests on the
  kernel-pinning unit test in `bufring.zig` (byte-exact span verification
  against a real 6.17 kernel) and on the accounting invariants — a
  mis-attributed buffer would drift `bufs_held`, which stayed at zero.

## Scope deliberately not taken

Send bundles: costed out on #43 without building. They would need a buffer
group per direction to replicate what the existing 16-iov `sendmsg`
coalescing already does in one op, commit buffers at selection with no
return on failure (breaking the backlog-intact retry logic), post `F_MORE`
CQE sequences, and forfeit `SEND_ZC` (bundle+zc is `-EINVAL` on every
kernel). Reopen only if a rental shows the recv-side numbers translating
and the send path measurably behind.

## What flips the default

A rental three-way with a bundle-on zl4 row. The specific number to watch:
haproxy's splice holds an 8.4% per-core lead on link-bound bulk
(2026-09-02 three-way); these CI numbers are the right order of magnitude
to cover it, but only a real-NIC measurement counts. Kernel caveat for that
rental, from the semantics research doc: current 6.12.y carries every
bundle fix (better-patched than CI's EOL 6.17.13), but a 6.12.x image older
than ~July 2025 has vanilla-6.10 bundle behavior — pin `uname -r` in the
data README before comparing.
