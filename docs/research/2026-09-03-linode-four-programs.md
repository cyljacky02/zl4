# The 2026-09-03 rental: four programs in one rotation (2026-09-03)

One sitting on the Linode rig of 2026-09-02, ~1 h 26 min, four programs
queued by three sessions: issue #45's step 2, ADR-0020's `recv_bundle on`
three-way row, the fleet-kernel-sublevel check from the bundle semantics
research, and issue #47's P3–P5 on the 7.1.8 box. Predictions for every
program were committed before the first instance existed (#50 for the two
that had none; #45 and #47 for theirs); each tally is a comment on its
issue and every number below is quoted from
`docs/research/data/2026-09-03-linode/`. This note is the cross-program
reading; the tallies are the record.

## What the rotation was

`threeway-rounds.sh` gained a drift bracket (`BRACKET=zl4`: zl4 runs first
and again last, as `zl4last`, in every round) and a bundle-on contender
(`zl4b`); every run now prints `nstat` deltas for both hosts, three mid-run
`ss -tin` summaries of the proxy's relay sockets, and zl4's own counters.
Four points on the 6.12.88 boot — rr c256, bulk, rr c48, churn — then the
proxy rebooted into 7.1.8 for `nic-load.sh` with `stock` / `napi` /
`napistatic` at 200 µs, loads 48 and 256. Three rounds everywhere.

## The findings, in the order they matter

1. **The 2026-09-02 past-knee phenomenon did not reproduce.** At c256 zl4's
   worst-p99 median was 35.6 ms (23.8–38.2) against nginx 42.0 and haproxy
   49.9, at 79–88% proxy CPU — best of three, not worst by 2.5x, and not
   idling. Same rig shape, same binary's `src/`, different boot. The
   2026-09-02 write-up's tail row is one boot's number.
2. **Where p99 did spike, it was retransmits, every time.** Three of nine
   zl4-family rows spiked to 35–40 ms; each carried 1,351–2,715 proxy-side
   retransmits and a matching load-side count (bidirectional path loss);
   the other twelve rows — the six zl4-family rows under 25 ms and all six
   nginx/haproxy rows — carried ≤ 100; nginx and haproxy never burst. H1 holds at p99 for the bursts that occur, and only the
   highest-throughput contender (~240k req/s against 145k/117k) triggers
   them — offered packet rate is the simplest reading, and a throughput
   cap on zl4 would test it.
3. **H1 does not explain p99.9.** Retransmit-free zl4 rows with zero
   TCP timeouts still put the last 0.1% at 170–230 ms; nginx's p99.9 on the
   same rig is 76–83 ms, haproxy's 319–397. This is the open item on #45,
   and the loopback rig's loss-free c1024 signal has the same shape.
   *(Reread the same day, H5 on #45: on the CI rig it is not a tail. Each
   generator's 256 first exchanges here — timed from the handshake, so
   carrying the proxy's accept and upstream connect — are 0.11–0.24% of
   its samples at c256 × 15 s, the region p99.9 is read from; the c48
   rows at 0.02–0.03% cannot be. Split out on the CI rig, zl4's c1024
   steady p99.9 is 39–51 ms per rep (medians 40.8 and 42.6) against
   haproxy's 32–38 (median 35.7): 1.14–1.19× on medians where the
   whole-run figures were 2–3× apart. The 170–230 ms figure is therefore
   predicted, not measured, to be zl4's connection setup under a
   4096-connection burst — on loopback its cohort median is 3.9–5.2× (4.6×
   on medians) haproxy's, while haproxy's slowest 1% of first exchanges
   is 5× slower than zl4's worst; filed as #52. *(#52's burst rig then
   found two thirds of that cohort to be fd-table growth — an RCU grace
   period per doubling of the table, ADR-0022; presized, zl4's burst
   cohort median is 1.0–1.3× haproxy's on that runner class (1.8× at
   c1024, 1.55× at c4096 and 0.8× at c512 on a faster one, later the
   same day: `docs/research/data/2026-09-03-burst/findings-run4.log`).
   The 170–230 ms here is now
   predicted to be eight such doublings shared by all eight workers plus
   the batch, and the binary from 7c91656 pre-sizes the table.)* ADR-0010's 2026-09-03
   note has the rule, and the share is necessary, not sufficient:
   haproxy's whole-run p99.9 on loopback stays within 0–6% of its steady
   one in eleven of twelve reps, 13% in the twelfth.)*
4. **Bundles translate to the NIC at +6.4% per core on bulk and change
   nothing elsewhere** — a 25–27-buffer mean span (loopback CI's 88 was
   never going to survive a NIC), every invariant zero, one of three
   rounds inverted. haproxy's splice stays ahead, +16.3% over the bundle
   row. rr and churn sit −0.7 / −3.9 / −6.9%, each inside its point's own
   spread (zl4's c256 spread 3.7%, c48 9.1%, churn's zl4-to-zl4last drift
   11.6%). By the rule committed before the run, the default stays off
   (ADR-0020's rental section). One clause of Pb5 missed quietly:
   `bufs_held` was predicted "tens" on rr and read 0 — the scrape runs
   after the generators finish, when the arena is home, so the prediction
   was unobservable as rigged, not wrong.
5. **The fleet kernel is post-6.15 for bundles.** The retry chain entered
   stable in 6.12.36; the image boots 6.12.88; the span above is the
   behavioural proof.
6. **Static NAPI tracking is dynamic's equal**, and the fleet's queue count
   is 16, not 1–2: c256 p99 26.1 vs 25.2 ms, CPU per request within 0.3%,
   `napi_ids_tracked` 128 = 16 queues × 8 workers because RSS spreads each
   worker's connections over every queue (126–128 over the six static
   rows; the id *values* were not captured — `ops` prints a count — so
   #47's "ids in the 8193–8215 range" clause rests on the 2026-09-02 probe,
   not on this run). Static becomes the documented recommendation under
   `napi_busy_poll` (README). The 2026-09-02 "napi halves the tail"
   premise did not reproduce either: stock's burst-free c256 p99 on this
   boot is 24–31 ms, and the 112 ms it was halved from carried the loss
   episodes of finding 2. Two departures from #47's rig section, stated:
   program (d) ran plain three-case rotations without the zl4 bracket
   (`nic-rounds.sh` has no bracket; the sweep's drift is bounded only by
   its rotation), and `nic.sh` printed no boot id at the time — the 7.1.8
   boot id in the data README comes from the session's verify step over
   ssh, not from a committed log (the rig prints it now).
7. **Drift is real and the bracket sees it.** zl4 → zl4last per core:
   +0.9% (c256), −0.7% (c48), −1.9% (bulk), **−11.6% (churn)**. Every gap
   quoted here is within-round; the churn bundle gap (−6.9%) is smaller
   than the drift it sits in.
8. **Bulk on this rig is lossy at the ceiling for everyone**: ~8 million
   proxy-side fast retransmits and 43–50k RTO timeouts per 16 GiB run, every
   contender alike, and zl4 parks receivers there (`backpressure` ≈ 40k
   per run at `buffers 2048`; ≈ 28k with bundles plus `buf_exhausted`
   187–469). rr never parks. #45's H2 is a bulk-shape concern, not an rr
   one.

## Rig lessons, paid for on the meter

- Read the data README's preconditions before launching, not after the
  first failed round: churn without `tcp_tw_reuse=1` drowned (documented on
  2026-09-02), and the fix's wide port range then handed the proxy's
  upstream connects zl4's stats port (`bind: ADDRINUSE`, fatal). The range
  has to exclude every port the harness listens on: `10000 65001` works.
- `pkill -f <script>` over ssh matches the ssh session's own command line
  and kills it (the handoffs said so; it cost one round of fixes).
- Bulk at `BULK_MB=1024` × 16 generators is 158 s per run at the link
  ceiling — 41 minutes for three rounds of five rows, not 11.
- `ss -tin state established` prints no State column; count by `rto:`.

## Predictions, failed ones first

Failed: Pa1 (the phenomenon reproduces), half of Pa2 (`ss` catches RTO
backoff mid-run — three samples per 15 s do not), Pa4 at churn (drift
≤ 10%), Pb1's band (+8–18%; measured +6.4%), Pb2 (bundles close the splice
gap), Pb4 on two of three points (within 3%), #47 P5's "1–2 queues" figure.
Confirmed: Pa3, Pa5, Pb3, Pb5, Pc1, Pc2, #47 P3 and P4, and P5's corrected
form. Failed predictions are stated on their issues, not folded.
