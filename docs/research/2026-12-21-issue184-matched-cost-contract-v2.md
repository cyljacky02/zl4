# #184 matched-cost contract v2: observer repair (lab only)

*(2026-12-25: the paths under `docs/research/data/` and the drivers in `test/wire/` that this contract names are no longer in the tree. The [evidence archive](2026-12-25-issue167-evidence-archive.md) says in which commit they are. The text below is unchanged.)*

New immutable version of the frozen
[ab9672d contract](2026-12-21-issue184-matched-cost-contract.md), committed
**before any v2 candidate row**. Authority: the 2026-12-21 standing decision
(one predeclared local comparison) as clarified by the lead on 2026-12-21:
replacing a faulty observer is a technical repair inside that scope when
every threshold, cost formula and limit, cohort and offer schedule, candidate
eligibility and stop rule stays as frozen. **Everything in the ab9672d
contract applies unchanged** except the observer described here. The ab9672d
text, its smoke row and the reverted amendment (`30e86f1`/`f8b7ac8`) are kept
as they are and are never relabelled or pooled.

## Why: the v1 observer invalidated its own rows

- v1 smoke `D` row (`smoke-D`, product, never counted): invalid, noise
  2.767 s > 1.5 s (`docs/research/data/2026-12-21-issue184-matched-cost/smoke.jsonl`).
- No-proxy diagnostic `338aee5`: the row's own load gave v1 noise 2.643 and
  2.325 s, with `lima-guestagent.service` at 3.19 and 2.71 s (idle 0.11 s).
- Independent non-candidate validation (private sampler report): the guest
  agent's CPU follows the `ss`/`tc` subprocesses the v1 sampler starts every
  50 ms. A single persistent netlink reader on the same 50 ms schedule gave v1
  noise of −0.31, −0.23, −0.26 and −0.26 s in four loaded windows (agent
  0.09 s), with the **unchanged** formula. Its counters equalled `ss -m`/`tc -s`
  on a static fixture (30/30 socket and 60/60 qdisc brackets). In flight, with
  1222 bracketed samples, there were 0 cumulative-counter violations and the
  same 7-socket set in every sample. It fails closed on 15 hand-built
  malformed dumps.

The noise bound (1.5 s), its formula (guest non-idle − scope − softirq −
irq) and the conservative CPU bound are **not** changed, and no guest-agent
cost is subtracted. The signed residuals stay signed and finite; counters
stay non-negative.

## What v2 changes (observer only)

- `test/wire/udp_matched_cost_v2.py` (DRIVER v2): a copy of the ab9672d
  driver whose socket and qdisc reads inside the row all go through one
  persistent reader, `udp_matched_cost_observer.py` (byte-identical to the
  validated reader). That covers the 50 ms sampler, the window's qdisc
  baselines, the per-cycle and recovery qdisc reads, and the socket reads
  before and after the window.
  - **Constant rate**: tick *n* is due at `W0 − 0.5 s + 50 ms × n` whatever
    the read took.
  - **Fail closed**: any reader error, malformed or incomplete dump, stats
    scrape failure, or missing manifest socket is recorded per sample and
    makes the row invalid (`observer: N failed samples`). Nothing is
    substituted. So does coverage: a gap over 250 ms in `[W0 − 0.5, W0 + 62]`
    s, or no sample at or before `W0` or at or after `W0 + 60`
    (`observer: coverage`). A main-thread read failure is also invalid.
  - **Precondition**: before the window, `ss -uamnpHO` and `tc -s -j` run
    around the reader on the proxies' actual pids. The (local, pid) socket
    set, every `rb`/`tb` and the `d` brackets must agree, and the qdisc's
    cumulative counters must lie between the two `tc` reads. Otherwise the
    row is invalid (`observer precondition`). The reader's inodes become the
    manifest every sample must still contain. The window starts 3 s after
    this check. Before the observer change it started 1 s after the qdisc
    was added; the window itself is unchanged.
  - **Series**: every sample, with its time, due time, read time, socket
    count, qdisc counters, sampled levels and any error, is written to
    `series/<label>.json`. The row records the file's SHA-256 and coverage
    statistics. **Sampled peaks are peaks over these samples, not true
    maxima.**
  - Rows record `driver_version: v2` and the SHA-256 of exactly the five
    runtime files.
- `test/wire/udp_matched_cost_lane_v2.sh`: the same calibration, schedule,
  four paired blocks of ten arms, stop rules and resume as ab9672d. It
  **copies** the three ab9672d-lane binaries of `0b4d138` and stops unless
  their hashes and `-V` lines equal the manifest. It does not rebuild.
- `test/wire/udp_matched_cost_verify_v2.py`: separately versioned offline
  verifier.
  - It pins `docs/research/data/2026-12-21-issue184-matched-cost-v2/manifest.txt`
    (SHA-256 `5bb259bb…f209c`).
  - It reuses the ab9672d verifier's `recompute` for every gate and validity
    rule, as hardened in `d1f5ba4` (read, not modified).
  - It adds the observer evidence: series hash, constant-rate schedule,
    monotone qdisc counters, coverage statistics, sampled peaks recomputed
    from the series, and the observer invalid reasons.
  - ab9672d rows fail its identity check, and v2 rows fail the ab9672d
    verifier's.
  - Like the ab9672d verifier, it checks recorded consistency, not provenance.

## Frozen inputs (SHA-256)

| Input | SHA-256 |
| --- | --- |
| manifest.txt | `5bb259bbe536fa7ffd81e013bb2eb06e9454189c1f4f6559fc471b2cc9ef209c` |
| udp_matched_cost_v2.py | `9d517e935bd36301b7a15acab292664a9a8b7317cd3f8162e3be2e1891df3e80` |
| udp_matched_cost_lib.py (unchanged) | `7a84da4e6423b256d469b85e4dd64228f1408cd9bd8233a1bb9c109ec02a174e` |
| udp_matched_cost_host.py (unchanged) | `093585af8e1283db9ddf0eb2f81f2acb2068c6e0db35e05fef30ce9aeda73078` |
| udp_matched_cost_probe.py (unchanged) | `4352961d050755ee2b5a6c7ac71725f211b1f512b999f701a0c91602226bacab` |
| udp_matched_cost_observer.py | `a5adb9cd3283785982e7c9c94f7891947419f9372a58faf20f1375c3244cded8` |
| udp_matched_cost.sh (unchanged) | `4bca23f96f37e3569598aae092c882c11fb071214efff7e5e26d120bd23a9dff` |
| udp_matched_cost_lane_v2.sh | `0d6cc882776a17932bce977de4241c96d5768c00e4c79d1eb12e45c50418bac4` |
| udp_matched_cost_calibrate.py (unchanged since ab9672d) | `26161eb2e176c7be5dfc9152ff0f7aea3f0c67fd90546b085666e79e152e69e6` |
| udp_matched_cost_verify_v2.py | `07d19f390cbfcf414ba9719923d6ddf77529dff1657bd829ae01830f9d010315` |
| udp_matched_cost_verify.py (`d1f5ba4`, unchanged) | `4297950d2d9bd5dd3f7e2e5ad79941e84d8e68d96c24e23aa753d280479e52c9` |
| zl4-product, 0b4d138 | `2d727284d9e4eacbe0aec1bfe38a9c610c14d234b86146495b16930a5d5e8426` |
| zl4-detach, 0b4d138 + detach patch | `7631dea28d57bf1946b070c1aa0883e811bcfcd531cc4a77d712cf0261e10ccd` |
| zl4-mutant, 0b4d138 + mutant patch | `93d728f730cacfa4b4320a579fb7ebd4a4c42ec20fd24ec0e658894a740f904f` |
| source tarball `git archive 0b4d138` | `6f8f355861523c65ac635ade9ed6859d8a0cb2c7acfeafef98df463ff7339f71` |

Offline checks at this commit:
- rules self-test 19/19;
- ab9672d verifier self-test (`d1f5ba4`) 12/12;
- observer negative controls: 2 positive and 15 negative, all passed;
- v2 verifier self-test 6/6.

## Order before counted rows

1. One v2 **smoke** row (`D`, label `smoke2-D`, own file, never counted). It
   only checks that the precondition and observer work with the real proxy.
   If it is invalid for an observer defect, the fix is a further immutable
   version (v3) and a new lane directory, with no gate change. If it is
   invalid for the noise bound, the lane does not start, and that is
   reported.
2. The counted lane in a new directory, on z149-next only, under one
   exclusive lock and `timeout 100m`, resumable on this exact driver and
   directory.
3. Verdict only from `udp_matched_cost_verify_v2.py` and an independent
   reading of the raw rows. A CLI verdict alone is not acceptance. No winner
   on missing data or contradictory witnesses.
