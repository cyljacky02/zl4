# The 2026-09-04 rental: the send copy priced, the cohort split, and a tail that is neither (2026-09-04)

One sitting on the Linode rig of 2026-09-02, ~1 h 28 min, two programs
queued by two sessions: issue #59's bulk zero-copy rows (the send copy
against haproxy's splice) and issue #45's split rr c256 program (the
first-exchange cohort with the presized fd table). Predictions for both
were committed before the first instance existed (#59's body and its
deviations comments; #45's last comment before the sitting); each tally is a
comment on its issue, and every number below is quoted from
`docs/research/data/2026-09-04-linode/`. This note is the cross-program
reading; the tallies and ADR-0023 are the record.

## What the rotation was

`threeway-rounds.sh` with the drift bracket (`zl4` first and `zl4last`
last in every round) and PR #60's zero-copy contenders: `zl4zc` (the
generated zl4 config plus `zerocopy_min 65536`) and `zl4zcb` (that plus
`recv_bundle on`). One 6.12.88 boot on both hosts. rr c256 first (`zl4zc
nginx haproxy`, three rounds, 15 s, three `ss` samples per run), then bulk
(`zl4zc zl4zcb zl4b haproxy`, four rounds, 1 GiB per connection). Two
probes after the rows, each stated on its issue before it ran: bpftrace on
the proxy through one zero-copy bulk invocation, and rr c256 once without
and once with the mid-run `ss` sampler.

## The findings, in the order they matter

1. **Removing the send copy puts zl4 ahead of splice on bulk.** Per core
   of proxy CPU, medians of the rotation: zl4 601, `zl4zc` 680 (+13.1%),
   `zl4zcb` 769 (+28.0%), `zl4b` 627, haproxy 638. `zl4zc` is +6.6% over
   haproxy's `splice-auto`, `zl4zcb` +20.5%. Two sittings had put haproxy
   8–24% ahead because splice skips both copies; the send copy was the
   larger term, and the receive copy is what remains (zcrx, a physical NIC).
   The default stays 0 by the rule committed on #59 (ADR-0023).
2. **The 64 KiB threshold carried half the bytes.** `zc_bytes` ÷ relayed
   bytes 0.49–0.51 on `zl4zc`, 0.41–0.44 with bundles, against predicted
   floors of 0.80 and 0.90: at ~14 MB/s per connection, what arrives between
   one send's completion and the next is under 64 KiB more often than not,
   and the receive-side `backpressure` count the floor was built on says
   nothing about it. The gain per zero-copied byte is about twice the
   plan's centre. A lower threshold is the next question and was outside
   this program. (2026-09-04, the second rental: 16 KiB and 32 KiB
   measured — neither moved the per-core figure, and both carried a
   *lower* share, 0.40–0.43, which the arrival-size account above cannot
   produce. ADR-0024 reads the four-slot send cap in `kick` instead. Issue
   #72 instrumented that path. Its first NIC reading found substantial slot
   pressure and large denied sends at 32 KiB, but only a 3.5-point median
   slot-loss separation between 32 and 64 KiB against the committed
   10-point prediction. The committed rule defines no branch for that mixed
   combination, so no causal or mechanism verdict was taken.)
3. **`zl4_zc_copied` on a NIC is not a copy count.** Every zero-copy row
   read 0.5–1.8% of sends copied. The probe counted zero calls to
   `skb_copy_ubufs` and zero notifications completed as copied while zl4
   counted 91 of 10,210 — and exactly 91 extra null-skb completions, the
   recursive head release of a *linked* notification: a send whose pages
   went wholly into the previous send's unsent tail skb (ADR-0023;
   `zc_copied`'s doc in `src/metrics.zig` has the kernel reading). The
   loopback reading — every send copied at delivery — is unchanged.
4. **The first-exchange cohort, split out, is zl4's best column** (#45).
   Per generator at c256, first-exchange p50 10–64 ms for zl4 with the
   presized table, 78–98 ms for nginx, 108–425 ms for haproxy (haproxy's
   cohort p99 up to 1.3 s with `ListenDrops` 0: its own accept-and-connect
   path under a 4,096-connection burst). The prediction that zl4's
   whole-run p99.9 would fall with the cohort failed, because the whole-run
   figure was never the cohort.
5. **The rr c256 p99.9 is a 230–243 ms steady-state mode that the rig does
   not explain.** Present in all sixteen generators of every nginx and
   haproxy row and in 0–9 of sixteen in the zl4-family rows, with the other
   generators between 38 and 196 ms (38–116 in most rows; 74–153 ms in
   round 1's zl4 row, 152–196 ms in round 3's zl4last row). Not RTO (proxy
   `TCPTimeouts` 0–32 in fourteen of fifteen rows and 403 in one, where
   thousands of samples would be needed), not the `ss` sampler (both probe
   invocations, with and without it, had no generator in the mode 70
   minutes later on the same boot). One 240 ms stall of the whole proxy is
   4,096 samples, 256 per generator — over the 0.1% line for nginx and
   haproxy and only just for zl4's larger sample counts, which fits the
   per-row pattern. Open: the generator should timestamp its slow samples.
6. **ADR-0020's bundle row reproduced on a second boot**: `zl4b` +4.3% per
   core on medians, one round under P10's +3 floor (ADR-0023 has the
   rounds), span 25–28, invariants zero; the default stays off by its own
   rule.
7. **The knob is inert and free on rr**: `zl4zc` +0.2% per core at c256 with
   no zero-copy send issued (#59 P9).
8. **Drift**: zl4 → zl4last per core −2.1% at rr, +11.3 / −4.1 / +4.5% over
   the bulk rounds (round 2's bracket dropped). Round 1's bulk gaps carry
   its drift; the medians do not.

## Rig lessons, paid for on the meter

- Two bulk runs were dropped on generator errors (a connection reset or
  closed before its echo completed): one on `zl4zc`, one on `zl4last`, the
  plain binary. Why
  is not in the record, because `nic-proxy.sh start` overwrites zl4's log
  at every start. Archive it per run, as the `ss` samples are.
- `BULK_MB` is per connection: a "1 GiB" run relays 64 GiB each way.
- `bpftrace -d` is not a dry run in 0.23.2; have the counts-only script
  ready. Install bpftrace only after the last row.
- A probe stated on the issue before it runs, with a prediction for both
  outcomes, is cheap on the meter and settles a mechanism the rows alone
  cannot: three minutes each here.

## Predictions, failed ones first

Failed: #59 P1 (share ≥ 0.80 / 0.90; measured ~0.5 / ~0.43), P2 as written
(`zc_copied = 0`; non-zero, mechanism not a copy), P6's `zl4zcb` band
(−5…+15% of haproxy; +20.5%), P7 on one plain-zl4 row (857 MB/s), P5's
±5-point independence clause in one round, P10's floor in one round; #45's
whole-run p99.9 clause and its premise; both branches of #45's sampler
prediction (the mode was absent from both invocations). Confirmed: #59 P3,
P4, P8, P9, P5's and P10's bands on medians, P6's `zl4zc` band on medians;
#45's cohort clause. Failed predictions are stated on their issues, not
folded.
