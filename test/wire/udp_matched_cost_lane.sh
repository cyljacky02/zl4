#!/usr/bin/env bash
# The #184 matched-cost lane (docs/research/2026-12-21-issue184-matched-cost-contract.md):
# no-candidate calibration, then the product, detach and mutant test builds
# from one source archive, then every predeclared row in rotated paired
# blocks. The caller holds ONE exclusive timing lock for the whole lane:
#
#   flock -x -w 1200 /tmp/zl4-167-timing.lock timeout 100m \
#     bash udp_matched_cost_lane.sh ZIG SRC_TARBALL COMMIT RUN_DIR EXPECT_KERNEL EXPECT_BOOT [BLOCKS]
#
# Resume: rerun the same command with the same RUN_DIR. Builds and rows
# already recorded (any outcome) are kept and skipped; nothing is rerun or
# deleted. The driver and patches are the ones beside this script.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
zig=$1 tarball=$2 commit=$3 run=$4 want_kernel=$5 want_boot=$6 blocks=${7:-4}
ARMS=(B T0 D Dd T Td X Xm P1 P2)
ident() {
  [ "$(uname -r)" = "$want_kernel" ] || { echo "STOP kernel $(uname -r) != $want_kernel" >&2; exit 2; }
  [ "$(cat /proc/sys/kernel/random/boot_id)" = "$want_boot" ] || { echo "STOP boot id changed" >&2; exit 2; }
}
ident
mkdir -p "$run"
cd "$run"
{
  date -u +%FT%TZ; uname -a; cat /proc/sys/kernel/random/boot_id; python3 --version; "$zig" version
  ss -V; tc -V; systemctl --version | head -1; df -h / | tail -1; free -m | sed -n 2p; nproc; cat /proc/loadavg
  cat /proc/sys/net/core/wmem_max /proc/sys/net/core/wmem_default /proc/sys/net/core/rmem_default
  sha256sum "$tarball" "$here"/udp_matched_cost* "$here"/udp_retention_detach.patch "$here"/udp_retention_mutant.patch
} >> identity.txt
step() { bash "$here/udp_matched_cost.sh" "$@"; }
# 1. no-candidate calibration: a failure stops the lane before any candidate row
if ! grep -q '"step": "calibration"' calibration.jsonl 2>/dev/null; then
  step "$run/calibration.jsonl" cal-lane 150 "$here/udp_matched_cost_calibrate.py" || { echo "STOP calibration rc=$?" >&2; exit 2; }
fi
# 2. builds (one private Zig cache for the three, removed afterwards; reproducible)
build() {  # build NAME [PATCH]
  [ -x "zl4-$1" ] && return 0
  rm -rf "src-$1"; mkdir "src-$1"
  tar -xzf "$tarball" -C "src-$1"
  if [ -n "${2:-}" ]; then (cd "src-$1" && patch -p1 < "$2") > "patch-$1.log" 2>&1 || { echo "STOP patch $1" >&2; exit 2; }; fi
  ( cd "src-$1" && ZIG_GLOBAL_CACHE_DIR="$run/gcache" timeout 1200 "$zig" build -j1 --release -Dcommit="$commit${2:+-detach-$1}" ) > "build-$1.log" 2>&1
  cp "src-$1/zig-out/bin/zl4" "zl4-$1.tmp"
  rm -rf "src-$1/.zig-cache" "src-$1/zig-out"
  sha256sum "src-$1/src/udp.zig" "zl4-$1.tmp" >> identity.txt
  "./zl4-$1.tmp" -V >> identity.txt
  mv "zl4-$1.tmp" "zl4-$1"
}
build product
build detach "$here/udp_retention_detach.patch"
build mutant "$here/udp_retention_mutant.patch"
rm -rf gcache
sha256sum zl4-product zl4-detach zl4-mutant >> identity.txt
# 3. rows: block b runs every arm once; odd blocks forward, even reversed,
# blocks 3-4 rotated by five (paired blocks, balanced order).
out="$run/rows.jsonl"
bad_run=0
for b in $(seq 1 "$blocks"); do
  ident
  avail=$(df -Pk / | awk 'NR==2{print $4}'); mem=$(awk '/MemAvailable/{print $2}' /proc/meminfo)
  echo "block $b $(date -u +%T) df_kib=$avail memavail_kib=$mem load=$(cut -d' ' -f1-3 /proc/loadavg)" | tee -a blocks.log >&2
  [ "$avail" -gt 1000000 ] && [ "$mem" -gt 600000 ] || { echo "STOP resources before block $b" >&2; exit 2; }
  order=("${ARMS[@]}")
  if [ "$b" -ge 3 ]; then order=("${order[@]:5}" "${order[@]:0:5}"); fi
  if [ $((b % 2)) = 0 ]; then mapfile -t order < <(printf '%s\n' "${order[@]}" | tac); fi
  for a in "${order[@]}"; do
    label="$a-b$b"
    grep -Eq "\"label\": ?\"$label\"" "$out" 2>/dev/null && continue
    case $a in X) bin=zl4-detach ;; Xm) bin=zl4-mutant ;; *) bin=zl4-product ;; esac
    set +e
    step "$out" "$label" 120 "$here/udp_matched_cost.py" "$run/$bin" "$a" "$b" --label "$label"
    rc=$?
    set -e
    if [ "$rc" = 2 ]; then bad_run=$((bad_run + 1)); else bad_run=0; fi
    [ "$bad_run" -lt 3 ] || { echo "STOP three consecutive invalid rows: instrument issue, keep and version" >&2; exit 2; }
  done
done
python3 -IB "$here/udp_matched_cost_summary.py" "$out" || true
