#!/usr/bin/env bash
# #184 smoke: build product + detach once (kept), then a few rows. Run under one exclusive lock.
set -euo pipefail
S=$1 rev=$2
Z=/home/bread.guest/w/zig-aarch64-linux-0.17.0/zig
cd "$S"
mkdir -p smoke && cd smoke
rm -rf tree; mkdir tree; tar -xzf "$S/zl4-184-$rev.tar.gz" -C tree; sha256sum tree/src/udp.zig tree/test/wire/udp_retention.py
build() {
  local name=$1 patch=${2:-}
  [ -x "$S/smoke/zl4-$name" ] && return 0
  rm -rf "b-$name"; mkdir "b-$name"; tar -xzf "$S/zl4-184-$rev.tar.gz" -C "b-$name"
  if [ -n "$patch" ]; then (cd "b-$name" && patch -p1 < "$patch"); fi
  ( cd "b-$name" && ZIG_GLOBAL_CACHE_DIR="$S/smoke/gcache" "$Z" build -j1 --release -Dcommit="$rev${patch:+-detach}" ) > "build-$name.log" 2>&1
  cp "b-$name/zig-out/bin/zl4" "zl4-$name"
  rm -rf "b-$name/.zig-cache" "b-$name/zig-out"
  sha256sum "zl4-$name"; "./zl4-$name" -V
}
date; uname -r; cat /proc/sys/kernel/random/boot_id
build product
build detach "$S/smoke/tree/test/wire/udp_retention_detach.patch"
export ZL4_TIMING_LOCK=none
shift 2
for spec in "$@"; do
  IFS=: read -r arm sc <<< "$spec"
  bin="$S/smoke/zl4-product"; [ "$arm" != X ] || bin="$S/smoke/zl4-detach"
  bash tree/test/wire/udp_retention.sh "$S/smoke/rows.jsonl" "$bin" "$arm" "$sc" --label "smoke-$arm-$sc" || true
done
python3 tree/test/wire/udp_retention_summary.py "$S/smoke/rows.jsonl"
date
