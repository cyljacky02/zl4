# #184 matched-cost comparison: counted lane record (contract v3)

[Contract v3](../../2026-12-21-issue184-matched-cost-contract-v3.md) at
`1b4a924`, on [v2](../../2026-12-21-issue184-matched-cost-contract-v2.md) and the
frozen [ab9672d contract](../../2026-12-21-issue184-matched-cost-contract.md).
The thresholds are unchanged from ab9672d: noise 1.5 s, 96 MiB / 6 s / 12 s,
every-row 2x, 76,800 B per cycle, four paired blocks of ten arms. The
2026-12-20 record and verdict are unchanged. No product, default, CI or
policy change.

## Run identity

- One guest, kernel `6.18.68-061868-generic`, boot
  `ee87f85e-cbb3-4693-b763-9cfcd5366afc`, one exclusive lock,
  `timeout 100m`.
- The lane ran from 05:20:44 to 06:05:26 UTC: calibration, then 40 rows,
  ending `lane complete`. No stop rule fired and no row was retried.
- Binaries: the frozen `0b4d138` builds were copied and checked against the
  manifest (hash and `-V`), not rebuilt:
  - product `2d727284…5e8426`
  - detach `7631dea2…0ccd`
  - mutant `93d728f7…904f`
- 40/40 rows carry the v3 driver hashes, one binary per build, and series
  files whose SHA-256 matches the row.
- The lane's calibration passed with no violations.
- Raw rows SHA-256: `d4c6136b4dadfc408db8a9418a871083e0813c0f04eaaa93b72c2b03af1e85d1`
  (40 lines). The rows, series and identity are kept with the lab output and
  are not committed: they contain local paths.

Earlier attempts are kept and never counted:
- ab9672d smoke (invalid, v1 noise);
- v2 smoke (`bcc0495`, invalid, probe slip);
- v3 smoke (`1b4a924`, valid, all gates met, not counted).

## Verifier

`python3 -IB test/wire/udp_matched_cost_verify_v3.py rows.jsonl --kernel 6.18.68-061868-generic --boot ee87f85e-cbb3-4693-b763-9cfcd5366afc`
returned rc 0, `decided`:
- identity, contradiction, missing and attempts problems: none;
- raw controls: B witnessed 4/4, Xm integrity witnessed 4/4.

An independent reading of the raw rows (separate script, not the library)
agrees on every number below.

## Results (4 rows per arm; all 40 rows valid except the 4 `Xm` rows)

| Arm | Status | Proxy CPU ms | Memory charged, sampled peak MiB | Protected max ms UDP/TCP | Useful IP bytes | Useful / late / absent | Slow-path useful bytes | Lowest cycle gate B |
| --- | --- | --- | ---: | --- | ---: | --- | ---: | ---: |
| B | fails protected, integrity*, useful | 472–511 | 30.5 | 4700 / 3776 | 8,160,259 | 6,312 / 12,904 / 1,904 | 5,347,357 | 32,623 |
| T0 | fails protected, integrity*, useful | 455–502 | 30.3 | 4292 / 2827 | 8,119,756 | 6,273 / 12,943 / 1,904 | 5,384,731 | 10,721 |
| D | **qualifies** | 657–678 | 28.6 | 2.1 / 8.6 | 7,282,506 | 6,815 / 1,888 / 12,417 | 5,893,800 | 131,082 |
| Dd | **qualifies** | 629–676 | 28.8 | 4.4 / 8.6 | 6,732,627 | 7,555 / 1,206 / 12,359 | 5,346,695 | 104,060 |
| T | fails useful (stream cycles) | 575–629 | 28.9 | 1.3 / 3.4 | 8,024,856 | 7,267 / 1,877 / 11,976 | 5,999,126 | 40,698 |
| Td | fails useful (burst cycles) | 595–639 | 28.7 | 3.9 / 2.8 | 6,870,302 | 7,334 / 251 / 13,535 | 5,463,021 | 67,641 |
| X (test patch) | **qualifies** | 614–773 | 29.0 | 8.1 / 3.1 | 7,754,726 | 6,239 / 5,968 / 8,913 | 6,325,990 | 138,763 |
| Xm (integrity negative) | invalid (no budget shed), fails integrity 4/4 | 765–925 | 28.9 | 5.6 / 5.4 | — | — | — | — |
| P1 (1 process, 2 workers) | qualifies (topology block) | 657–709 | 55.1 | 3.4 / 3.3 | 7,520,368 | 6,912 / 2,050 / 12,158 | 6,159,779 | 131,379 |
| P2 (2 one-worker processes) | qualifies (topology block) | 779–835 | 42.8 | 3.6 / 1.6 | 7,462,268 | 6,999 / 1,859 / 12,262 | 5,996,456 | 124,922 |

Notes on the table:
- \* B/T0 integrity: no wrong, corrupt or duplicate delivery and no
  oversized arrival. The proxy counted 418 of 440 oversized offers; the rest
  were explained kernel receive drops when the arena was exhausted
  (unexplained 0). The frozen gate treats uncounted oversize as an integrity
  failure.
- Xm: 238–243 corrupt, 3,345–3,471 wrong-recipient and 98–107 duplicate
  deliveries per row. The control works.
- Noise (v1 formula) ranged −1.38 to −0.22 s in every row.
- Observer: 0 failed samples in 40 rows; largest gap 63.4 ms; the bracket
  agreed in every row.
- Probe slip at most 12.6 ms, below the 20 ms limit and within the 1% rule.
- Every-row 2x: largest proxy-CPU ratio 1.26 (main) and 1.27 (topology);
  conservative ratio 1.78 and 1.45. No arm failed.
- Memory and CPU are sampled or cgroup peaks. Sampled peaks are not true
  maxima.

## Verdict under the frozen rules

- Qualifying: `D`, `Dd`, `X`. Configuration-only qualifiers: `D`, `Dd`.
  Controls hold.
- **No single recommendation.** `D` has more useful IP bytes than `Dd` in all
  four blocks (+187,896, +151,863, +64,340, +145,780; 95% paired interval of
  the total lead [54,458, 220,482]). `Dd` has more useful datagrams in all
  four blocks (+133, +165, +255, +187). The contract reports both with no
  winner when bytes and datagrams disagree.
- `X` delivers more bytes than `D` in every block (+69,313 to +163,202) but
  fewer datagrams (−81 to −189) and 5,968 late. It is not selected: the
  configuration-only qualifiers win, and a copy strategy is not shipped on
  this evidence.
- Topology: `P1` and `P2` both qualify. `P2` used about 18% more proxy CPU
  (779–835 vs 657–709 ms). `P1` had the higher sampled memory peak (55.1 vs
  42.8 MiB). This is topology plus placement at matched aggregate
  resources, not process cost in isolation. No architecture is selected.

## Limits

- One arm64 guest, one kernel, one boot.
- Blocks are paired repeats, not independent environments.
- Loopback plus one veth with a TBF.
- Not release qualification and not a deadline guarantee.
- The verifier checks recorded consistency, not provenance.
