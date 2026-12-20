# #169 merged into integration: release build and focused wire controls

Guest `z149-next` (6.18.68-061868-generic, boot id
`ee87f85e-cbb3-4693-b763-9cfcd5366afc`), Zig 0.17.0, 2026-12-20 18:59-19:02 +08.
`run.sh` is the exact script: each build, unit suite and row took the guest's
timing lock once (`flock -x -w 1200`, never nested), Zig `-j1`, and every row
ran in a fresh netns (only `lo`, range 40000-40031) as uid 501 with
`no_new_privs` under `timeout 90s`, the same body as
`test/wire/run-health-evidence.sh`. Sources came from `git archive`.

| Build | Source | Binary sha256 | Rows |
|---|---|---|---|
| `234b38d` (merge of `72b5f65` over #175 `254decb`) | integration | `f21de1be...cf33b1` | evidence ABC, CBA, descriptors AB, sendres AB: PASS (26, 26, 14, 10 checks, 0 failed) |
| `695b76f` rebuilt from `91636a3` + `../../native-udp-162/695b76f-on-91636a3.patch` | lab only, not merged | `a5c1984d...5f17` | udp AB: PASS (19 checks, 0 failed) |

- `zig build test -j1` on `234b38d`: exit 0, 35/35 steps, 1285/1377 tests
  passed, 92 skipped (`m234b38d.unit.log`).
- The merged build reports `transport="tcp"` in every row; only the patched
  #162 build reports `udp`. Unissued checks are logged as "not issued: no
  source port / ..., backend state unchanged", and staleness as "stale ...
  bound 600 ms" then "fresh again".
- The patched tree's driver hashes to `bfb38387...`, the digest the earlier
  `on162` rows recorded for `2fb48ca`/`695b76f`: the patch reproduces the
  tested driver byte for byte.
- `run.log` ends with `$2: unbound variable`: a fault in `run.sh`'s own
  PASS/FAIL log line after the last row (one scenario left no `$2`). The
  `udp` row had already finished; its JSON is the result. The script did not
  reach its last two log lines (host range check, DONE).
- The `descriptors` row passed with #175's raise-before-claims in place: the
  driver sets both the soft and hard `RLIMIT_NOFILE` to 40.
