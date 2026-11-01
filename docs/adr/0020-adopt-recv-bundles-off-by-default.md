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

## The rental row (2026-09-03): the default stays off

The three-way was rerun with a bundle-on zl4 row (`zl4b`) inside the same
rotation as zl4, nginx and haproxy, on the fleet kernel (6.12.88+deb13,
virtio-net, W=8), with zl4 also run last in every round as a drift bracket.
Issue #50 holds the predictions, committed before the instance existed, and
the tally; raw logs in `docs/research/data/2026-09-03-linode/`. Per-core
medians (min–max over three rounds):

| point | zl4 | zl4b | haproxy | zl4b vs zl4 |
|---|---|---|---|---|
| bulk MB/s per core (link-bound, 879–890 MB/s every row) | 639 (624–655) | 680 (646–690) | 791 (774–821) | **+6.4%** (per round +10.6 / −1.4 / +6.4) |
| rr c48 req/s per core | 46,773 (43,166–47,480) | 44,972 (44,458–47,506) | 32,049 (30,297–33,140) | −3.9% |
| rr c256 req/s per core | 34,990 (34,426–35,767) | 34,761 (34,483–34,769) | 15,295 (14,874–15,387) | −0.7% |
| churn conn/s per core | 5,180 (4,827–5,227) | 4,823 (4,670–4,940) | 3,646 (3,592–3,698) | −6.9% (zl4's own end-of-round drift: −11.6%) |

- **The mechanism translates to the NIC.** Mean span 25–27 buffers per
  completion on virtio (CI's 88 was a loopback figure), ~133k bundles per
  16 GiB run, `bundle_desync`/`stale_*` zero throughout. Bulk per-core
  +6.4% clears the ADR's +5% floor, under the +8–18% predicted, with one
  round of three inverted — at the edge of what three rounds resolve.
- **It does not close the splice gap.** haproxy is +16.3% per core over
  `zl4b` this sitting (+23.8% over zl4; the 2026-09-02 figure was +8.4%,
  a different boot). Bundles remove per-buffer machinery; splice removes
  the copy, and the copy is the larger term.
- **rr and churn show no bundling (`recv_bundles = 0`) and no clean
  "within 3%"**: c256 −0.7%, c48 −3.9% inside a 9% zl4 spread, churn −6.9%
  inside an 11.6% zl4-to-zl4last drift. No measured cost; no measured
  equivalence either.
- **Bulk parks receivers on this rig**, bundles or not: `backpressure`
  ≈ 40k per run at `buffers 2048` on plain zl4, ≈ 28k with bundles, and
  `buf_exhausted` 187–469 per run only with bundles (a 26-buffer span
  drains the arena faster per completion). rr never parks. Relevant to
  #45's H2 for bulk shapes, not for rr.
- **Decision, by the rule committed on #50 before the run: the default
  stays `off`.** The floor held and the invariants held; the rr/churn
  parity gate did not hold within 3%. `recv_bundle on` is a documented,
  measured choice for bulk-heavy deployments (+6% per core on the NIC; the
  13x CQE cut is CI's figure above — the rental scraped spans, not CQE
  counts); it is not the default until a rotation with more rounds puts
  the rr/churn parity inside 3% or shows the bulk gain with a margin.

Kernel caveat, now measured rather than dated: the recv-bundle retry chain
entered linux-6.12.y in **6.12.36** (kernel.org ChangeLog-6.12.36; the
semantics doc's "~July 2025"), and the fleet image boots 6.12.88 — the span
above is the behavioural proof. A 6.12.y below .36 would show a span of
exactly 1.0 and the numbers above would not apply.

*(Annotated 2026-09-04, ADR-0023: the row reproduced on a second boot
inside the zero-copy rotation — `zl4b` +4.3% per core over zl4 on medians
of four rounds, one round under the +3 floor #59's P10 set, span 25–28,
invariants zero; ADR-0023 has the rounds — and the splice gap it could
not close alone closed with the send copy removed: `zerocopy_min 65536` +
`recv_bundle on` is +20.5% per core over haproxy. The default stays off
by this ADR's rule; the measured-choice wording stands.)*

**Revalidated 2026-11-01 (#99).** Two corrections, from `docs/research/2026-11-01-kernel-floor-candidates.md` §4.
- **The write-back lasts longer than this ADR said.** The kernel writes truncated bundle lengths back into the shared ring through v7.0, not "through 6.17.y". `70f4886bcbb9` removed it in 7.1 and was backported to 6.12.94, 6.18.36 and 7.0.13. Ubuntu 26.04's GA 7.0.0-14.14 still writes back; 7.0.0-42.42 does not. The shadow head and walk in `src/bufring.zig` are correct on every version and stay.
- **A second bundle fix.** `6e773b516150` fixes a 16-bit wrap in the last-buffer check that ends a bundle multishot with `-ENOBUFS` after data was received. It is in 6.12.115, 6.18.60 and 7.2.14, but not in 7.3.1 or Ubuntu's 7.0.0-42.42. The research infers that zl4 rarely reaches it, because the path needs io-wq.

The default stays off: that rests on the measurement above, which ADR-0027 does not reopen.
