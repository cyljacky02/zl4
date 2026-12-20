#!/usr/bin/env bash
# prepare.sh NEWDIR [REV...] : at the repository root, assemble the source trees the gate
# compares, plus the gate itself, into a new directory to copy into a disposable Linux guest.
# Default trees: dba2290 (integration baseline), 293dd2f (#164 head) and `trial`
# (293dd2f + the pinned wildcard-mode.patch, a diagnostic, not a shipping change).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
mkdir "${1:?new directory}"
out=$(cd "$1" && pwd)
shift
revs=("${@:-dba2290 293dd2f}")
for rev in ${revs[@]}; do
  mkdir "$out/$rev"
  git archive "$rev" src build.zig build.zig.zon 'bench/*.zig' | tar xf - -C "$out/$rev"
done
if [ -d "$out/293dd2f" ]; then
  cp -R "$out/293dd2f" "$out/trial"
  patch -s -d "$out/trial" -p1 < "$here/../../docs/research/data/2026-12-20-issue186-wire-gate/wildcard-mode.patch"
fi
cp "$here"/{udp_gate.py,reference_relay.py,selftest.py,summarize.py,gate.sh,full.sh,guest-build.sh} "$out/"
mkdir "$out/out" "$out/tmp"
echo "prepared $out: $(ls "$out" | tr '\n' ' ')"
