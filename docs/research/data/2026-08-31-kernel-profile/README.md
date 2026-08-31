# Raw reports — first kernel-side profile (A2, 2026-08-31)

The capture behind the 2026-08-31 amendments to ADR-0011 and ADR-0005. The
research handoff's A2 observed that no kernel-side profile existed anywhere
in the repo while "87% system time" bounds every optimisation argument, and
asked where that time actually goes: `tcp_sendmsg`, skb allocation, io_uring
dispatch, or softirq — four different and mutually exclusive optimisation
strategies.

Captured in CI (`.github/workflows/profile.yml` on the
`research/a2-kernel-profile` branch, not meant to merge): `ubuntu-24.04`
GitHub runner, 4 shared vCPUs, kernel `6.17.0-1022-azure`, Zig 0.16.0, zl4
at one worker (`bench/conf/zl4.conf`), `perf record -a -g -F 997` for 10 s
inside a longer load window. Run 33384006287 produced everything here; run
33383278098 was the first attempt — its `rr` numbers agree (42.8k req/s,
98.1% system, zl4 at 40.8% of the box) but its bulk capture recorded an idle
box (the whole bulk load fit inside the recorder's warmup sleep) and is kept
only in that run's artifact. The raw `perf.data` files (~5 MB each) live in
the runs' `kernel-profile` artifacts, not in the tree; everything quoted is
derivable from the text reports here.

Two caveats the numbers must be read with:

- **Shared box.** The generator (`bench`, 52% of samples) and the echo
  backend share the runner's cores with zl4 (41%), like the original 87/13
  measurement. Shares *within* zl4's samples are the meaningful figures;
  shares of the whole box are not.
- **The runner carries Docker's nftables/conntrack rules.** `nf_*`/`nft_*`
  self-time sums to roughly 8% of zl4's share under rr. A rental box without
  those rules loaded will not pay it.
- **Loopback.** Receive processing runs inline inside the sender's
  `__dev_queue_xmit` → softirq, in zl4's own `io_uring_enter`. Over a NIC
  that work moves to interrupt/NAPI context and a virtio tx path appears;
  the syscall-side distribution here is the part zl4's op shape controls.

| file | what it is |
|---|---|
| `rr-bench.txt`, `rr-cpusplit.txt` | the rr load's own result (50 conns × 64 B, 30 s: 45.3k req/s) and zl4's utime/stime over it: 52/2493 jiffies — 98.0% system |
| `rr-flat.txt` | whole-box flat profile (self time, `--no-children`, ≥0.2%) under rr |
| `rr-flat-zl4.txt` | the same restricted to zl4's threads |
| `rr-graph-zl4.txt` | cumulative call-graph rollup (`--children`, ≥1%), zl4 only — the file the quoted percentages come from |
| `rr-comms.txt` | who was on CPU at all, for the shared-box caveat |
| `bulk-*.txt` | the same five views under repeated `bulk 4 × 128 MiB` transfers (~1.9 GB/s sustained; the load loops past the record window) |

## What the reports say

Percentages below are cumulative shares of *zl4's own* samples (its comm
share is 41.0% of the box under rr, 49.1% under bulk; divide the
`*-graph-zl4.txt` figures by it).

**rr (small messages):** ~98% of zl4's CPU is inside `io_uring_enter`, and
the send path is most of it — `io_send` → `tcp_sendmsg` ≈ 78%, with
`tcp_write_xmit`/`__tcp_transmit_skb` ≈ 56–62% and the *inline loopback
receive* (softirq → `tcp_v4_rcv`) ≈ 33% nested inside it. The receive
syscall side (`io_recv` + poll task work) is ~12%. io_uring's own machinery
(`io_submit_sqes`/`io_issue_sqe` dispatch, `fget`) is low single digits —
`fget` alone ~0.8%. Copies (`_copy_to_iter`/`_copy_from_iter`) are fractions
of a percent at 64-byte payloads.

**bulk (4 × 128 MiB):** the copies dominate — `_copy_to_iter` +
`_copy_from_iter` + `clear_page_erms` ≈ 37% of zl4's CPU (8.05 + 7.20 +
2.89 points of the box against zl4's 49.1). Send path ≈ 54%, receive path
≈ 44%, io_uring machinery still negligible.

The two loads point at different dominant costs, which is the
discriminating result A2 asked for; ADR-0011 and ADR-0005 carry the
consequences.
