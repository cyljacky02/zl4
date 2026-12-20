#!/usr/bin/env bash
# prepare.sh NEWDIR [REV...] : at the repository root (git archive needs it), assemble the source trees the gate
# compares, plus the gate itself, into a new directory to copy into a disposable Linux guest.
# Default trees: dfde24a (integration tip), dba2290 (integration start), 293dd2f (#164 head) and `trial`
# (293dd2f + the pinned wildcard-mode.patch, a diagnostic, not a shipping change).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
mkdir "${1:?new directory}"
out=$(cd "$1" && pwd)
shift
revs=("${@:-dfde24a dba2290 293dd2f}")
for rev in ${revs[@]}; do
  mkdir "$out/$rev"
  git archive "$rev" src build.zig build.zig.zon 'bench/*.zig' | tar xf - -C "$out/$rev"
done
if [ -d "$out/293dd2f" ]; then
  cp -R "$out/293dd2f" "$out/trial"
  patch -s -d "$out/trial" -p1 < "$here/../wildcard-mode.patch"
fi
mkdir "$out/wire" "$out/lab"
cp "$here"/../../../../../test/wire/udp_reply_identity* "$out/wire/"
cp "$here"/{summarize.py,full.sh,guest-build.sh} "$out/lab/"
mkdir "$out/out" "$out/tmp"
echo "prepared $out: $(ls "$out" | tr '\n' ' ')"
