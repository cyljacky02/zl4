#!/usr/bin/env bash
# The live acceptance run for #192, on a Linux guest, from a clean checkout at
# <revision> with Zig 0.17.0 on PATH:
#
#   bash docs/research/data/2026-12-20-release-gate/live.sh <out-dir>
#
# Builds three candidates of this revision (the aarch64 lab candidate, the
# x86_64 release candidate exactly as release.yml builds it, and a Debug
# build), runs the lab manifest's Process / Wire cases twice against the lab
# candidate into one lane (two retained attempts per case), and then asks the
# real gate five questions. It prints each gate's exit status and output; the
# gate decides, this script only records.
set -uo pipefail
out=$(readlink -f "${1:?usage: live.sh <out-dir>}")
here=docs/research/data/2026-12-20-release-gate
rev=$(git rev-parse HEAD) c=$(git rev-parse --short=12 HEAD)
version=$(sed -nE 's/^[[:space:]]*\.version = "([^"]+)",[[:space:]]*$/\1/p' build.zig.zon)
mkdir -p "$out"
{
  echo "revision $rev  dirty: $(git status --porcelain | wc -l) paths"
  echo "zig $(zig version)  $(uname -a)"
  echo "boot-id $(cat /proc/sys/kernel/random/boot_id)"
} | tee "$out/identity.txt"
zig build -j2 --release -Dtarget=aarch64-linux -Dcpu=baseline -Dcommit="$c" --prefix "$out/lab" &&
zig build -j2 --release -Dtarget=x86_64-linux -Dcpu=baseline -Dcommit="$c" --prefix "$out/release" &&
zig build -j2 -Drelease=false -Dtarget=aarch64-linux -Dcpu=baseline -Dcommit="$c" --prefix "$out/debug" || exit 1
(cd "$out" && sha256sum lab/bin/zl4 release/bin/zl4 debug/bin/zl4 | tee candidates.sha256)
for n in 1 2; do
  bash .github/wire-lane.sh "$here/lab-6.12.115.tsv" "$out/lab/bin/zl4" "$rev" 6.12.115 "$out/evidence"
  echo "wire-lane run $n exit=$?"
done 2>&1 | tee "$out/wire-lane.txt"
gate() { # label, manifest, candidate, revision
  echo "## $1"
  python3 .github/release-gate.py "$2" "$3" "$4" "$version" "$out/evidence"
  echo "## $1: exit=$?"
}
{
  gate 'known good: lab manifest, lab candidate, this revision' "$here/lab-6.12.115.tsv" "$out/lab/bin/zl4" "$rev"
  gate 'release manifest, x86_64 release candidate, this revision' .github/release-evidence.tsv "$out/release/bin/zl4" "$rev"
  gate 'lab manifest, x86_64 release candidate, this revision' "$here/lab-6.12.115.tsv" "$out/release/bin/zl4" "$rev"
  gate 'lab manifest, Debug build of this revision' "$here/lab-6.12.115.tsv" "$out/debug/bin/zl4" "$rev"
  gate 'lab manifest, lab candidate, the parent revision' "$here/lab-6.12.115.tsv" "$out/lab/bin/zl4" "$(git rev-parse HEAD~1)"
} 2>&1 | tee "$out/gates.txt"
