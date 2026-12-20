# #192 follow-up: local, not release qualification

Candidate `8adbc6ef4561f88e8725b4c98db87727f3ed19da` includes the original
receipt producer (`122fae8`) and the #168 integration base (`3b9f78d`).
This is a **local arm64 test of accounting**, not a GitHub Actions run, a
pinned x86_64 result or #193 qualification. The guest directories
`~/z167-lab/192b-0816` were retained. No release was created.

## Integrated retest, including #189

[Integrated results](integrated/) are for clean revision
`9cdda29de8eebc21eed89fcba14f8e74f74f2dd7` after merging `99b1b9d`.
Unlike the independent rebuilds below, the floor guest built **one** arm64
proxy (`10d53662df75f1b9e13dbe9ffe4432169aaa8f0693c3b8fac7b27b4a1db0fe86`)
and transferred it unchanged to the second guest. Same kernels, boots, locks
and isolation. `combined/` is the two unmodified lane directories; the lab
manifest accepted 14/14 attempts. The mutant again exited zero at the
producer and failed the gate. The real archive command again rejected these
receipts for the x86_64 build (`36e1a936…`), before `dist/` existed. See
`integrated/{build,combined,mutant,rejected}.log` and both `lab.log` files.

On the second guest the `test.yml` wire shell step and `lane.sh --wire` ran
with **only VM transport substituted**: `integrated/next/local-transport.txt`
stands in for `vng` by running the generated guest bootstrap in the
already-booted disposable Lima VM. The `virtme-ng guest` label in its log is
from `lane.sh`, not proof of KVM. `wire-step.txt` is the YAML command body
(without the extraction tool's extra newline). Actual Linux namespace setup,
peer processes, receipts and checks ran. `next/*.test` are separate synthetic
and captured-fixture self-tests. GitHub artifact transport, virtme-ng boot,
x86_64 execution and the required 6.18.60 guest remain untested here.

## Red before the changes

- `floor/red/wire-red.log`: the old gate accepted six resealed contradictions,
  including no observations, zero offered work and a proxy exit of -9.
- `floor/red/zig-red.log`: the old Zig accounting accepted a substituted suite
  with the same totals, a missing named case, duplicate tests and a reader
  exiting 2 after emitting the entire policy. Full files failed without a
  workflow annotation. `zig-red2.log` records the subsequent stream tests.
- `floor/archive-red/red.log`: the previous workflow's **Archive shell step
  alone**, executed locally in a disposable fixture checkout with `/bin/true`
  standing in for the build, made an archive with no evidence directory.
  This was not a bypass of its earlier CI steps. Now `archive-release-test.sh`
  invokes the actual packaging command on a synthetic two-lane fixture,
  requiring failure before `dist/` for missing, contradictory or stale inputs,
  and byte-for-byte equality after unpacking a good fixture.

## Live process results

| Guest | Kernel and boot ID | Evidence |
|---|---|---|
| z156-floor | `6.12.115+deb13.1-cloud-arm64` · `7d8c4f7b-e26b-4c53-a16b-7c985cfe129b` | `floor/lab`, `floor/mutant` |
| z149-next | `6.18.68-061868-generic` · `ee87f85e-cbb3-4693-b763-9cfcd5366afc` | `next/lab` |

Each guest independently built the clean revision with Zig 0.17.0. See both
`build.log` files for flags and full hashes. The arm64 baseline binaries
matched: `11022969f8cfbbae843b73b5959cd08371fb734ab951365799a2f7cbc045eef4`.
Each produced seven raw attempts, with a fresh namespace per case, uid 501,
no effective capabilities and no new privileges. Each pressure case retained
one upstream source port through all nine tagged exchanges while 31 other
ports were held and a separate socket's connect returned EAGAIN. All four
controls showed the intended fault. The two-lane **lab** gate accepted all
14 attempts (`floor/combined.log`). `floor/joined.log` records the earlier
rejection of a transfer with extra macOS `._` files; a direct guest-to-guest
tar transfer of the same sealed records, not another product run, avoided
adding these files. `floor/joined.tsv` is the actual input, generated from
the one-lane lab manifest with one additional lane.

- `floor/mutant.log`: building a source archive with the archived one-byte
  relay defect yielded a matching-identity mutant. The producer exited zero,
  but the gate rejected both UDP product cases and two controls whose raw
  peers also saw corruption. Only redundant context was trimmed from the
  original `.patch`; it still produces blob `60f985fe56dad393b3dfd3802f44ff0b19f2d875`
  when applied to `ad7362a`. No original attempt log was edited.
- `floor/rejected.log`: the real `archive-release.sh` rejected the joined
  lab evidence for the actual cross-built x86_64 baseline candidate. Wrong
  binary, architecture, options and second kernel; `dist/` was not created.

## Reproduce in trusted disposable guests

Check out the candidate above cleanly, put Zig 0.17.0 on PATH, and use a fresh
output directory outside the checkout. Confirm `uname -a` and
`/proc/sys/kernel/random/boot_id` before each run. In each guest:

```bash
rev=$(git rev-parse HEAD)
lock=/tmp/zl4-167-timing.lock
base=docs/research/data/2026-12-20-release-gate
flock -s -w 900 "$lock" timeout 480 zig build -j2 --release -Dtarget=aarch64-linux \
    -Dcpu=baseline -Dcommit="${rev:0:12}" --prefix "$out/build/lab"
# floor (for the mutant, use the patched build as below and a fresh output):
flock -x -w 900 "$lock" timeout 190 bash .github/wire-lane.sh "$base/lab-6.12.115.tsv" \
    "$out/build/lab/bin/zl4" "$rev" 6.12.115 "$out/lab"
# OR second guest: exercise the guest-root setup path, proxy still unprivileged:
mkdir -p "$out/lab/6.18.68"
flock -x -w 900 "$lock" sudo -n timeout 190 bash .github/wire-lane.sh \
    "$base/live/cross-6.18.68/lab-6.18.68.tsv" "$out/build/lab/bin/zl4" \
    "$rev" 6.18.68 "$out/lab" "$(id -u)" "$(id -g)"
```

For the mutant, extract `git archive HEAD` in a fresh directory, apply
`git apply docs/research/data/2026-12-20-release-gate/live/mutant-altered-payload.patch`
there and use the same build flags and the clean revision's explicit commit
prefix (`floor/build.log`). Keep all attempts separate. Combine the two
unchanged good lane directories under `$out/combined` and run:

```bash
python3 .github/release-gate.py "$base/followup/floor/joined.tsv" \
    "$out/build/lab/bin/zl4" "$rev" 1.0.0-beta.1 "$out/combined"
```

The follow-up manifest itself arrived in the later evidence commit; copy it
from there or add `lane<TAB>6.18.68` to the lab manifest. A recount only
checks consistency; release.yml obtains its own candidate and fresh attempts.
