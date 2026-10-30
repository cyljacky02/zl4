# Issue #77: retain four notification slots (product decision)

Date: 2026-10-30. Status: **draft for review. It is not a decision until it
is reviewed and merged.** It changes no code, default, guidance or README,
and no state of Issue 77. Closing the issue, or anything below that touches
other PRs, is a separate maintainer action after review.

## Decision proposed

1. **Four notification slots per direction remain zl4's production layout.**
   Eight slots are not promoted, as default or as a supported option.
2. **Nothing else changes.** `zerocopy_min` stays off by default,
   `recv_bundle` stays off, and the README's 64 KiB starting guidance is
   unchanged (ADR-0023, ADR-0024).
3. **The rest of the validation work does not run for Issue 77.** That is
   the rest of the
   [validation contract](2026-09-05-zero-copy-validation-contract.md)'s §9
   step 2, plus steps 3-4: the Step 2B tooling and the local safety, memory,
   unprivileged, teardown, rollback and non-bulk rows. They priced eight's
   costs, and with no payoff they decide nothing (payoff-first amendment,
   decision 2).

## Evidence

The one sitting under the precommitted
[NIC payoff contract](2026-10-29-zero-copy-nic-payoff-contract.md) took **§8
branch 5, payoff failed**. Record:
[`data/2026-10-30-linode/`](data/2026-10-30-linode/README.md). It ran at
`main` `c3881ff` on Linode `g6-dedicated-16`/`-32` hosts, Debian 13
`6.12.113`, virtio-net over VPC, uid 0 with `CAP_IPC_LOCK`. This is eight's
best case.

| | 64 KiB / four (`zl4zc`) | 64 KiB / eight (`zl4zcs8`) | 32 KiB / eight (`zl4zc32s8`) |
|---|---:|---:|---:|
| median slot loss | 0.347 | 0.006 | 0.045 |
| median zero-copy share | 0.535 | 0.786 | 0.800 |
| slot-use mask, every row | `0x0f` | `0xff` | `0xff` |
| per-core ratio against `zl4zc`, rounds 1-3 | | 0.992, 1.064, 1.016 | 1.013, 1.052, 0.977 |
| median per-core ratio (gate 1.05, every round above 1.00) | | **1.016**: fails | **1.013**: fails |
| median throughput ratio (gate 0.98) | | 0.994 | 0.992 |

All 15 rows were clean, and each comparison had three clean rounds. Both
candidates were armed (E4b, E4c): eight relieved nearly all of the four-slot
pressure (E4a held), and the masks prove higher-slot use in every row. The
engagement still bought no per-core efficiency at the predeclared 5% gate,
at either threshold.

This is the sufficiency condition from the payoff-first review's resolution
(2026-10-30, item 2): three clean matched rounds, both candidates armed and
both payoff gates failed. It is not the missing-evidence route the
precedence rule forbids. It is also the outcome D3 of the
[2026-09-10 review](2026-09-10-issue77-validation-contract-review.md) and
step 5 of the
[product-decision note](2026-09-05-zero-copy-product-decision.md) foresaw:
"a valid candidate that misses the agreed value/regression gates does not
earn promotion; retaining four is then a legitimate product choice with its
known costs."

## The known costs of four, accepted

- **At 64 KiB, four binds on this workload.** About a third of eligible sends
  found no free slot and were copied instead (median slot loss 0.347). The
  zero-copy share is about 0.25 lower than with eight. This sitting measured
  that relief and found no product payoff in MB/s per core.
- **Eight's own costs are avoided, not measured.** The connection object grows
  from 152 to 184 bytes: +2 MiB at the default 65,536-connection capacity, and
  +32 MiB at one million (2026-09-05 record). The extra pinned-buffer exposure
  stays unpriced, because the local safety and memory rows never ran.

## Scope this decision must carry

- **The conditions.** The result holds for NIC bulk relay on this rig, kernel
  and NIC class, at uid 0 with `CAP_IPC_LOCK`. Throughput was link-bound,
  about 880-890 MB/s, with the proxy at 10-14% of its cores. It does not cover
  other kernels, NIC classes or instance types, `recv_bundle on`, 16 slots, or
  coalescing (contract §9).
- **Not a safety verdict.** The failure is not evidence that eight is unsafe.
  Its safety was never measured.
- **No pressure reason for 16 slots.** Eight did not bind (median loss 0.006).
  A 16-slot question would need its own issue.
- **Coalescing is not the fallback.** Per D4 it is not admitted: "If #77 does
  not end in eight, the answer is 'retain four', not 'start coalescing'."
  Coalescing or adaptive TX would need its own research issue.
- **Reopening needs new evidence.** A later case for eight needs a new issue
  and a precommitted contract; this record is not reusable as a pass.

## Questions for the reviewer

1. **Parked Step 2B PRs #82-#87.** Under item 3 they no longer run for Issue
   77. Close them unmerged, keeping their branches as the review asked
   (decision 4), or keep them parked as drafts?
2. **The experimental `-Dexperimental-zc-slots=8` build option.** This draft
   proposes keeping it as an experimental, unsupported build option, default
   4. Both NIC records reproduce with it. The alternative is removing it.
   The evidence-only `-Dzc-slot-used-mask` option, default off and
   byte-identical when off, would stay either way.
3. **Form.** This is a research note. ADR numbering past ADR-0025 collides
   with parked PR #87's ADR-0026-0028. Should the accepted decision become an
   ADR, and under which number?
4. **Follow-ups once accepted:**
   - dated outcome annotations in the validation contract's §9 step N and the
     NIC payoff contract's status;
   - an `AGENTS.md` Issue 77 reading-list update;
   - closing Issue 77, by maintainer action, not by a closing keyword in a
     commit;
   - answers on Issues 89 (item 3) and 91.
