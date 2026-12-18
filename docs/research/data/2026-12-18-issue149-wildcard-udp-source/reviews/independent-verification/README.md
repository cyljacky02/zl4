# Independent post-implementation verification (`77d1c36` vs `f942a8b`)

This directory archives the independent review and empirical verification run after `f942a8b` on Linux arm64 (`6.12.115` in `floor/` and `6.18.68` in `next/`), compiled fresh from `git archive` with Zig 0.17.0 `ReleaseFast` rather than reusing the author's binaries. Source archives (`*.tar`) were omitted to keep the repository small; all scripts, raw logs, traces, JSONL records, and `SHA256SUMS` are preserved verbatim.

The reviewer's original report (in Traditional Chinese) is [`REVIEW.md`](REVIEW.md).

## Recompute every figure from the repository root

```sh
D=docs/research/data/2026-12-18-issue149-wildcard-udp-source/reviews/independent-verification
(cd "$D" && shasum -a 256 -c SHA256SUMS)
python3 "$D/summarise.py"
python3 "$D/analyse_balanced.py"
python3 "$D/ab_check.py"
```

## Summary of verified findings

- **Wildcard unicast matrix (`independent.py matrix`)**: 4 workers, 4 wildcard paths (`0.0.0.0`, `[::]` IPv4, `[::]` IPv6, `[::ffff:0.0.0.0]`), 48 rounds × 4 destinations, reverse-order backend replies. Baseline `77d1c36`: `720/768` wrong reply sources per kernel (1 upstream port). Candidate `f942a8b`: `0/768` wrong sources per kernel (4 independent upstream ports). Bound listener: `0/48` wrong on both builds.
- **Exact payload bounds (`buffer_size 4097`)**: Bound `4053 B`, IPv4 wildcard `4025 B`, IPv6 wildcard `3985 B`; `+1 B` dropped with `zl4_udp_dropped = zl4_udp_oversized = 1`, `zl4_io_errors = 0`.
- **Startup option fault injection (`independent.py startcheck`, `strace -e inject=setsockopt:error=ENOPROTOOPT`)**: Across both kernels, refusing `IP_PKTINFO` (IPv4 / dual-stack), `IPV6_RECVPKTINFO`, or `IP_FREEBIND` on worker 0 exited 1 (`8/8`); refusing on worker 1 logged `1/1 workers running`, served correct VIP replies from worker 0, and exited 0 on `SIGTERM` (`8/8`). No live listener ran without `pktinfo`.
- **Mapped TCP PROXY & `transparent` (`extra.py`)**: On `6.12.115`, `[::ffff:0.0.0.0]` TCP PROXY v1/v2 destination changed from `0.0.0.0` to `10.9.0.100`. Unprivileged `transparent on` got `EPERM` on `IP_TRANSPARENT` on both builds and still served plain UDP.
- **Groups (`independent.py groups`, `extra.py`)**: One IPv4 broadcast produced 1 or 4 upstream requests/replies for 1 or 4 workers on both builds. On `6.12.115`, `[::]` received neither `224.0.0.1` nor `239.1.2.3`, matching plain sockets (and matching 18/90 `nothing` group rows in the author's `e2e-*.md` logs).
- **Probe safety & oracle checks (`canary.sh`, `zig-skip.log`)**: Confirmed the pre-fix `probes/netlab.py` clobbered an existing `z149h` namespace (`4026532506 -> 4026532566`) and the pre-fix `probes/mutations.py` parser treated Zig 0.17 `SKIP` as `failed` (all 15 recorded runs in `logs/mutations.log` had `0 skipped` and genuine failures). Both probes were fixed afterwards.
- **Independent CPU check (`measure.c`, `cost.py`, `6.18.68`, 20 pairs per case)**: Median replies/CPU-s deltas were `-0.13%` (self), `-0.45%` (bound), `+0.87%` (IPv4 wildcard), and `-3.50%` (dual-stack), with both wildcard IQRs spanning zero. Also recomputed the author's 18×60 loopback pairs: `-0.64%` to `-3.45%` replies/CPU-s equals `+0.65%` to `+3.57%` (`0.6–3.6%`) CPU/reply.
- **Pre-existing post-exit UDP listener capture (`restart.py`, `handover.py`, `shutdown.py`, `balanced.py` — tracked under #142, not a #149 regression)**:
  - On `6.12.115` same-port restart (`restart.py`): `137/288` baseline vs `133/288` branch first-batch misses (`0/576` with 80 ms delay or fresh port); `30/31` batches with a visible old inode missed vs `0/65` without.
  - On `6.18.68` balanced handover (`balanced.py`, 24 blocks, 192 pairs, idle old proxy → plain `SO_REUSEPORT` successor ~0.25 ms after `wait()`): `144/192` baseline (`1551/2304` packets) vs `139/192` branch (`1495/2304` packets); paired diff `-2.43` pp, 95% block bootstrap CI `[-11.37, +6.68]` pp; plain→plain `0/48`; 125 ms second batch `0/2304` misses. `271/283` affected handovers showed old-inode RX queue growth (`269` at exact `960 B` kernel accounting per missing packet). `shutdown(SHUT_RDWR)` returned `ENOTCONN` on `8/8` UDP listeners. Exact final kernel reference holder and any memory-safety fault remain unproven.
