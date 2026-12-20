#!/usr/bin/env bash
# The #184 Process / Wire lane: build the product tree and the test-only
# detachment arm from one source archive, then run every predeclared arm
# (docs/research/2026-12-20-issue184-retention-contract.md) under ONE
# exclusive timing lock taken by the caller (rows run with
# ZL4_TIMING_LOCK=none: no nested locks).
#
#   flock -x -w 1200 /tmp/zl4-167-timing.lock \
#     bash udp_retention_lane.sh ZIG SRC_TARBALL COMMIT RUN_DIR EXPECT_KERNEL EXPECT_BOOT [TRIALS] [ARMS]
#
# RUN_DIR must not exist; it is kept. The driver and patch are the ones
# beside this script, so an older tree runs the same rows.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
zig=$1 tarball=$2 commit=$3 run=$4 want_kernel=$5 want_boot=$6 trials=${7:-2} arms=${8:-"B T0 D Dd T Td X"}
[ "$(uname -r)" = "$want_kernel" ] || { echo "kernel $(uname -r) != $want_kernel" >&2; exit 2; }
[ "$(cat /proc/sys/kernel/random/boot_id)" = "$want_boot" ] || { echo "boot id changed" >&2; exit 2; }
mkdir "$run"
cd "$run"
{
  date -u +%FT%TZ
  uname -a
  cat /proc/sys/kernel/random/boot_id
  python3 --version
  "$zig" version
  ss -V
  tc -V
  df -h / | tail -1
  free -m | sed -n 2p
  nproc
  cat /proc/loadavg
  cat /proc/sys/net/core/wmem_max /proc/sys/net/core/wmem_default /proc/sys/net/core/rmem_default
  sha256sum "$tarball"
} > identity.txt
build() {  # build NAME [PATCH]
  mkdir "src-$1"
  tar -xzf "$tarball" -C "src-$1"
  if [ -n "${2:-}" ]; then (cd "src-$1" && patch -p1 < "$2") || { echo "patch failed" >&2; exit 2; }; fi
  ( cd "src-$1" && ZIG_GLOBAL_CACHE_DIR="$run/gcache" "$zig" build -j1 --release -Dcommit="$commit${2:+-detach}" ) > "build-$1.log" 2>&1
  cp "src-$1/zig-out/bin/zl4" "zl4-$1"
  rm -rf "src-$1/.zig-cache" "src-$1/zig-out"
  sha256sum "src-$1/src/udp.zig" "zl4-$1" >> identity.txt
  "./zl4-$1" -V >> identity.txt
}
build product
case " $arms " in *" X "*) build detach "$here/udp_retention_detach.patch" ;; esac
rm -rf gcache
sha256sum "$here/udp_retention.py" "$here/udp_retention.sh" "$here/udp_retention_lane.sh" "$here/udp_retention_detach.patch" >> identity.txt
export ZL4_TIMING_LOCK=none
out="$run/rows.jsonl"
row() { bash "$here/udp_retention.sh" "$out" "$@" || true; }
for t in $(seq 1 "$trials"); do
  order=$arms
  [ $((t % 2)) = 1 ] || order=$(printf '%s\n' $arms | tac | tr '\n' ' ')
  for sc in burst stream; do
    for a in $order; do
      bin="$run/zl4-product"
      [ "$a" != X ] || bin="$run/zl4-detach"
      row "$bin" "$a" "$sc" --label "$a-$sc-$t"
    done
  done
done
python3 "$here/udp_retention_summary.py" "$out"
