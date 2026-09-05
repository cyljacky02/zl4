# Zero-copy transmit measured on a NIC: +13% per core on bulk at 64 KiB with half the bytes still copying; the default stays 0

`zerocopy_min` has shipped since the beginning and, until this ADR, had
never been priced anywhere it could deliver: every loopback number ever
taken with it set was a copy at delivery (ADR-0017's and ADR-0005's
2026-09-03 notes). Issue #59 committed the program, ten predictions and the
decision rule before the instance existed (P1–P10 below are its numbering,
as are "check 1", "deviation 5" and "lever 3");
`docs/research/data/2026-09-04-linode/` holds the logs; the tally is a
comment on #59.

**Decision: the default stays 0, as committed on #59 before the run.**
`zerocopy_min 65536` is now a *measured* option for bulk relays — the
README's tuning paragraph carries the NIC figure — and not yet the
"documented, measured choice" the plan's second clause named, because that
clause required the engagement and copy predictions clean and neither was:
the knob carried half the relayed bytes, and the copy counter is non-zero
for a reason that is not a copy. Both are stated below rather than folded.

## The measurement

Linode sg-sin-2, `g6-dedicated-16` proxy + `g6-dedicated-32` load host,
both 6.12.88+deb13 (the fleet kernel), virtio-net over VPC, W=8, 12
backends + 16 generators pinned; bulk at 4 connections per generator, 1 GiB
per connection each way (64 GiB per run, link-bound at ~880 MB/s, ~158 s);
one rotation of four rounds, `zl4 <rotation of zl4zc zl4zcb zl4b haproxy>
zl4last`, each contender leading once. `zl4zc` is the generated zl4 config
plus `zerocopy_min 65536`; `zl4zcb` that plus `recv_bundle on`. Check 1 held:
`scatter-gather: on`, root with `CAP_IPC_LOCK`, `init_on_alloc` on by
kernel config. Two of 24 runs were dropped on generator errors (round 2's
`zl4zc` and `zl4last`; the tally has what the record holds about them), so
`zl4zc` and `zl4last` have n=3.

| per core (MB/s per core of proxy CPU) | n | median | min–max | vs zl4 |
|---|---|---|---|---|
| zl4 | 4 | 601 | 551–635 | — |
| zl4zc | 3 | 680 | 676–692 | **+13.1%** (rounds +23.4 / +9.0 / +15.8) |
| zl4zcb | 4 | 769 | 727–791 | **+28.0%** (+43.6 / +22.7 / +22.8 / +24.5) |
| zl4b | 4 | 627 | 615–655 | +4.3% (+11.6 / +2.3 / +3.1 / +6.7) |
| haproxy (`splice-auto`) | 4 | 638 | 620–648 | +6.2% |
| zl4last (drift bracket) | 3 | 610 | 609–613 | +1.5% (+11.3 / — / −4.1 / +4.5) |

Against haproxy's splice on the same rotation: `zl4zc` +6.6% per core,
`zl4zcb` +20.5%. Round 1's bracket was outside ±10% and its gaps are read
against that; the medians are not.

## What the numbers say

- **The send copy was the larger term of the splice gap.** haproxy led zl4
  by 8–24% per core on bulk over the two previous sittings because
  `splice` skips both copies. Removing the send copy alone puts zl4 ahead
  of splice; with the receive-side lever (ADR-0020) on top it is ahead by a
  fifth. zcrx and a physical NIC (#38) are what remain for the receive
  copy.
- **The threshold is the wrong knob for this shape (P1 failed).** Zero-copy
  bytes were 0.49–0.51 of the relayed bytes on `zl4zc` and 0.41–0.44 on
  `zl4zcb`, against predicted floors of 0.80 and 0.90: half the bytes went
  through sends below 64 KiB. The floor's mechanism — `backpressure` ≈ 40k
  per run says the backlog reaches 16 buffers routinely — was true and did
  not imply the share: the pauses are the receive side filling, and the
  sends *between* pauses carry whatever arrived since the last completion,
  which at ~14 MB/s per connection is under 64 KiB more often than not.
  (2026-09-04, the second rental: that arrival-size account cannot be the
  whole of it — lowering the threshold to 32 KiB *lowered* the share to
  0.40, which no static distribution of arrival sizes can do. ADR-0024
  reads the four-slot send cap in `kick` as what those bytes meet instead.
  Issue #72 instrumented the case; its first NIC reading found substantial
  slot pressure but only a 3.5-point median slot-loss separation between
  32 and 64 KiB against the committed 10-point prediction. That rule had no
  branch for the mixed N2 combination. A later precommitted four-versus-eight
  intervention at 32 KiB cut median slot loss from 0.452 to 0.046 and raised
  median share from 0.402 to 0.795, establishing the four-slot cap as a
  material cause without changing the production recommendation; ADR-0024
  carries the result.)
  `zc_partial` was 13–21% of zero-copy sends on top. The +13.1% is what half
  a share bought; per zero-copied byte it is about twice the plan's centre,
  which assumed the whole send-side copy removed (#59's reading of the
  2026-08-31 profile, `docs/research/data/2026-08-31-kernel-profile/`: the
  send copy plus its page-frag refill ≈ 24.5% of zl4's loopback bulk CPU).
  A threshold below 64 KiB
  (16–32 KiB) or a different coalescing rule is the next program's question;
  this program measured one value, the README's. (2026-09-04, the second
  rental: 32 KiB and 16 KiB measured, ADR-0024 — neither moved the per-core
  figure and both carried *fewer* zero-copy bytes; the four-slot cap in
  `kick` was then instrumented. Its first NIC reading found the cap binding
  at all three thresholds and large denied sends at 32 KiB, but missed the
  predicted 32-to-64 KiB separation. The amended 32 KiB four-versus-eight
  intervention subsequently established the four-slot cap as a material
  cause of the lost share; it did not authorize changing the default or the
  64 KiB recommendation.)
- **`zl4_zc_copied` on a NIC counts linked notifications, not copies (P2
  failed as written).** It read 0.5–1.8% of sends in every zero-copy row.
  A bpftrace probe on the proxy (deviation 5 on #59, `zcprobe.log`) through
  one 64 MB `zl4zc` invocation counted zero calls to `skb_copy_ubufs` and
  zero `io_tx_ubuf_complete` calls with `success == false` while zl4
  counted 91 of 10,210 sends copied — and 10,301 null-skb completions,
  10,210 flushes plus 91 recursive head releases: one per linked
  notification. Those are sends whose pages went wholly into the previous
  send's still-unsent tail skb: io_uring links their notification behind
  the previous one, nothing ever marks it used, and its completion reports
  `IORING_NOTIF_USAGE_ZC_COPIED` (io_uring/notif.c at v6.12; the same
  logic at v6.17 and at master on 2026-09-04). `zc_copied`'s doc in
  `src/metrics.zig` is the home of that reading and the README row cites
  it; the loopback reading (every send copied at delivery) is unchanged.
- **The two levers are close to independent, not exactly.** `(zl4zcb −
  zl4zc)` against `(zl4b − zl4)` per round: 16.3 vs 11.6, 12.7 vs 3.1, 7.5
  vs 6.7 points — two of three inside the predicted ±5, one not; bundles
  buy more on top of zero-copy than on top of the copying send in that
  round, consistent with the receive side being a larger share of what
  remains once the send copy is gone.
- **Costs that did not appear.** No zero-copy row below 870 MB/s (the
  pins-throttle-the-receive risk, P7 — which as written, "every row
  870–890", still missed once, on round 3's plain `zl4last` at 857);
  `backpressure` 0.96–0.99× plain zl4's; `bufs_held`, `zc_held`,
  `zc_enomem`, `stale_*`, `bundle_desync`, `cq_overflow`, `sq_full` zero in
  every row; on 64 B rr the knob issued no zero-copy send and cost +0.2%
  per core (P9). Registered-buffer sends (lever 3) stay unopened by the
  rule as committed, on post-hoc arithmetic stated as such: the plan's own
  centre (+20% for the full share) implies ≈ +10% for half of it, which
  the measured +13.1% exceeds, and against the loopback profile's 24.5%
  share the shortfall is about one point — under the rule's five either
  way.

## Scope deliberately not taken

A threshold sweep (one value was measured, the README's); registered-buffer
sends (`SEND_ZC`-only at 6.12, a send-shape change with a one-point
shortfall to recover); zcrx and anything needing a physical NIC (#38); the
churn shape; a loud startup check for the unprivileged memlock case, which
is the precondition the committed rule set for ever changing the default.

**Revalidated on writing (2026-09-04):** the notification mechanism was
read at io_uring/notif.c v6.12 (`io_notif_tw_complete`'s `zc_report &&
(zc_copied || !zc_used)` clause, `io_tx_ubuf_complete` setting `zc_used`
only with a non-null skb, `io_link_skb`'s head/next insertion and the
recursive head release) and diffed against v6.17 and master: the same
logic in all three. Every figure in the table and the bullets is quoted
from `tw-bulk.log`'s `AGG RESULTEFF` lines, `tw-bulk-full.log`'s
per-round `RESULT`, `RESULTEFF` and `ops` lines, `tw-rr256.log` and
`zcprobe.log` in the data directory; the tally on #59 quotes the same
lines.
