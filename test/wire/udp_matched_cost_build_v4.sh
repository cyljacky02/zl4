#!/usr/bin/env bash
# The three binaries of one #184 matched-cost v4 lane, for one commit, and
# the lane's manifest (docs/research/2026-12-22-issue184-matched-cost-contract-v4.md).
#
#   udp_matched_cost_build_v4.sh ZIG SOURCE.tar.gz COMMIT OUT_DIR
#
# SOURCE.tar.gz is `git archive COMMIT` without a prefix. OUT_DIR gets
# zl4-product, zl4-detach, zl4-mutant and, last, manifest.txt; with a
# manifest there the builds are whole and nothing is rebuilt. Run it in the
# guest the lane will use, under that guest's exclusive timing lock (not taken
# here). udp_matched_cost_lane_v3.sh then takes OUT_DIR and the manifest.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
zig=$1 tarball=$(realpath "$2") commit=$3 out=$4
[[ $commit =~ ^[0-9a-f]{40}$ ]] || { echo "STOP commit '$commit' is not a full hash" >&2; exit 2; }
mkdir -p "$out"
out=$(cd "$out" && pwd)
cd "$out"
[ ! -e manifest.txt ] || { echo "manifest.txt is there: builds kept" >&2; exit 0; }
sha() { sha256sum "$1" | cut -d' ' -f1; }

build() {  # build NAME [PATCH]: one private Zig cache for the three
  local src=$out/src-$1 before
  rm -rf "$src"
  mkdir "$src"
  tar -xzf "$tarball" -C "$src"
  if [ -n "${2:-}" ]; then
    before=$(sha "$src/src/udp.zig")
    # Not in a repository: git would silently skip a patch above its own root.
    GIT_CEILING_DIRECTORIES=$out git -C "$src" apply --verbose "$2" > "patch-$1.log" 2>&1 ||
      { echo "STOP patch $1" >&2; exit 2; }
    [ "$(sha "$src/src/udp.zig")" != "$before" ] || { echo "STOP patch $1 changed nothing" >&2; exit 2; }
  fi
  (cd "$src" && ZIG_GLOBAL_CACHE_DIR="$out/gcache" timeout 1200 "$zig" build -j1 --release \
    -Dcommit="$commit${2:+-detach-$1}") > "build-$1.log" 2>&1 || { echo "STOP build $1" >&2; exit 2; }
  cp "$src/zig-out/bin/zl4" "zl4-$1"
  rm -rf "$src"
}
build product
build detach "$here/udp_retention_detach.patch"
build mutant "$here/udp_retention_mutant.patch"
rm -rf gcache

{
  echo "# #184 matched-cost v4: the inputs of one counted lane, on one kernel and boot"
  echo "kernel $(uname -r)"
  echo "boot $(cat /proc/sys/kernel/random/boot_id)"
  for f in v3 lib host probe_v3 observer; do
    echo "driver udp_matched_cost_$f.py $(sha "$here/udp_matched_cost_$f.py")"
  done
  for f in .sh _lane_v3.sh _calibrate.py _probe.py _build_v4.sh; do
    echo "script udp_matched_cost$f $(sha "$here/udp_matched_cost$f")"
  done
  for b in product detach mutant; do echo "build zl4-$b $(sha "zl4-$b") $("./zl4-$b" -V)"; done
  for p in detach mutant; do echo "patch udp_retention_$p.patch $(sha "$here/udp_retention_$p.patch")"; done
  echo "source $commit $(sha "$tarball")"
  echo "zig $("$zig" version)"
} > manifest.txt.tmp
mv manifest.txt.tmp manifest.txt
