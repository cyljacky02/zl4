# #184 matched-cost contract v3: prober timing repair (lab only)

*(2026-12-25: the paths under `docs/research/data/` and the drivers in `test/wire/` that this contract names are no longer in the tree. The [evidence archive](2026-12-25-issue167-evidence-archive.md) says in which commit they are. The text below is unchanged.)*

New immutable version, committed **before any counted row**. It supersedes
the [v2 contract](2026-12-21-issue184-matched-cost-contract-v2.md) (`bcc0495`)
only in the protected prober's send timing. Everything in the
[ab9672d contract](2026-12-21-issue184-matched-cost-contract.md) and in v2
applies unchanged: every threshold, the cost formulas and limits (96 MiB,
6 s, 12 s, every-row 2x), the noise bound of 1.5 s with its v1 formula, the
probe-slip validity rule (any slip > 20 ms, or more than 1% of probes over
10 ms), the cohort and offer schedule, the four paired blocks of ten arms,
candidate eligibility, stop rules and the v2 observer. The v2 smoke row and
the earlier attempts are kept, never counted or relabelled.

## Why: the v2 smoke row was invalid by the prober's own timing

- v2 smoke `D` (`smoke2-D`, product, never counted). The observer repair
  worked:
  - noise −0.723 s;
  - 1254 samples, 0 failed;
  - the bracket agreed on 15 proxy sockets.

  The row was **invalid** by the frozen probe-slip rule: 38 UDP probes over
  10 ms (limit 12), maximum 10.306 ms; TCP 3, maximum 10.184 ms. Every gate
  was otherwise met.
- Non-candidate diagnostic (`probe-diag2`, no proxy and no load, 30 s per
  run, alternating):

  | Run | Prober | UDP slip p50 / p99 / max (ms) | UDP over 10 ms |
  | --- | --- | --- | ---: |
  | 1 | ab9672d | 3.60 / 5.30 / 10.92 | 1 |
  | 2 | v3 | 0.34 / 2.25 / 2.28 | 0 |
  | 3 | ab9672d | 3.54 / 5.30 / 5.32 | 0 |
  | 4 | v3 | 0.14 / 2.26 / 9.27 | 0 |

  TCP is similar. Probe CPU was 0.36 s per 30 s for the ab9672d prober and
  1.6–1.7 s for v3, which spins. The ab9672d prober's median slip of about
  3.6 ms and p99 of 5.3 ms on an idle guest match its threads waiting for
  the interpreter's 5 ms switch interval. Under the lighter v2 guest load the
  tail crossed 10 ms. This is a defect of the generator, not of a candidate.

## What v3 changes (prober only)

- `udp_matched_cost_probe_v3.py`: the same probes, schedule, matching and
  output. Each sender sleeps until 3 ms before its due time, then spins to
  it, with a 0.5 ms thread switch interval. Its spin CPU is charged to the
  scope's `probe` leaf. It is therefore excluded from the noise residual and
  from the conservative proxy bound, exactly as the ab9672d prober's CPU was.
- `udp_matched_cost_v3.py` = v2 driver with the prober reference,
  `RUNTIME` list and `driver_version: v3` changed (diff against v2: 5 lines).
- `udp_matched_cost_lane_v3.sh` = v2 lane calling the v3 driver.
- `udp_matched_cost_verify_v3.py` = v2 verifier pinned to the v3 manifest
  and `driver_version: v3`; its self-test is v2's, re-pinned (6/6).
- Calibration still uses `udp_matched_cost_calibrate.py` with the ab9672d
  prober for its tool-error check (unchanged; listed as a script in the
  manifest).

## Frozen inputs (SHA-256)

`docs/research/data/2026-12-21-issue184-matched-cost-v3/manifest.txt`:
`04a563511c8f8f5f6f907f24822bcc3a98d53d6f9b490ff7e048e2fbfa72ebf9`. It lists:

| Input | SHA-256 |
| --- | --- |
| udp_matched_cost_v3.py | `c65fcddadce731e31d2700c6fb655d04c5290f18da49e25b4ad55f88a5991055` |
| udp_matched_cost_probe_v3.py | `69e60af3a85440f9f60e86cd6ad951088593553be460a657047a89d747974153` |
| udp_matched_cost_observer.py (unchanged) | `a5adb9cd3283785982e7c9c94f7891947419f9372a58faf20f1375c3244cded8` |
| udp_matched_cost_lib.py, _host.py (unchanged) | `7a84da4e…a174e`, `093585af…3aeda73078` |
| udp_matched_cost_lane_v3.sh | `12b9b835f5a7f94f8dafbff652576c5410dcc88544fd90b33c83333c4c953fa2` |
| zl4-product / detach / mutant (0b4d138, unchanged) | `2d727284…5e8426` / `7631dea2…0ccd` / `93d728f7…904f` |

Verifier `udp_matched_cost_verify_v3.py`: SHA-256 as committed with this file,
recorded in the ready marker.

## Order

1. One v3 smoke row (`smoke3-D`, never counted). Observer or prober defect:
   a further version. Noise or slip invalid: the lane does not start, and
   that is reported.
2. The counted lane in a new directory, as in v2.
3. Verdict only from `udp_matched_cost_verify_v3.py` plus an independent raw
   reading. No winner on missing data or contradictory witnesses.
