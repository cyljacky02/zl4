#!/usr/bin/env bash
# The #184 matched-cost lane, DRIVER v2 (contract
# docs/research/2026-12-21-issue184-matched-cost-contract-v2.md): no-candidate
# calibration, then the three frozen 0b4d138 binaries COPIED from the earlier
# build directory and checked against the v2 manifest (never rebuilt), then
# four paired blocks of all ten arms with udp_matched_cost_v2.py. The caller
# holds ONE exclusive timing lock for the whole lane:
#
#   flock -x -w 1200 /tmp/zl4-167-timing.lock timeout 100m \
#     bash udp_matched_cost_lane_v2.sh BIN_DIR RUN_DIR MANIFEST
#
# Resume: rerun the same command with the same RUN_DIR; rows already recorded
# (any outcome) are kept and skipped, nothing is rerun or deleted.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
bindir=$1 run=$2 manifest=$3
want_kernel=$(awk '$1=="kernel"{print $2}' "$manifest")
want_boot=$(awk '$1=="boot"{print $2}' "$manifest")
ARMS=(B T0 D Dd T Td X Xm P1 P2)
ident() {
  [ "$(uname -r)" = "$want_kernel" ] || { echo "STOP kernel $(uname -r) != $want_kernel" >&2; exit 2; }
  [ "$(cat /proc/sys/kernel/random/boot_id)" = "$want_boot" ] || { echo "STOP boot id changed" >&2; exit 2; }
}
ident
# every runtime file and script must be the manifest's
while read -r kind name sha rest; do
  [ "$kind" = driver ] || [ "$kind" = script ] || continue
  [ "$(sha256sum "$here/$name" | cut -d' ' -f1)" = "$sha" ] || { echo "STOP $name hash" >&2; exit 2; }
done < "$manifest"
mkdir -p "$run" "$run/series"
cd "$run"
{
  date -u +%FT%TZ; uname -a; cat /proc/sys/kernel/random/boot_id; python3 --version
  ss -V; tc -V; systemctl --version | head -1; df -h / | tail -1; free -m | sed -n 2p; nproc; cat /proc/loadavg
  cat /proc/sys/net/core/wmem_max /proc/sys/net/core/wmem_default /proc/sys/net/core/rmem_default
  sha256sum "$manifest" "$here"/udp_matched_cost*
} >> identity.txt
for b in product detach mutant; do
  if [ ! -x "zl4-$b" ]; then cp "$bindir/zl4-$b" "zl4-$b.tmp" && mv "zl4-$b.tmp" "zl4-$b"; fi
  want=$(awk -v n="zl4-$b" '$1=="build" && $2==n{print $3}' "$manifest")
  wantv=$(awk -v n="zl4-$b" '$1=="build" && $2==n{$1=$2=$3=""; sub(/^ +/,""); print}' "$manifest")
  got=$(sha256sum "zl4-$b" | cut -d' ' -f1); gotv=$(./zl4-$b -V)
  echo "$got  zl4-$b" >> identity.txt; echo "$gotv" >> identity.txt
  [ "$got" = "$want" ] && [ "$gotv" = "$wantv" ] || { echo "STOP binary zl4-$b: $got / $gotv" >&2; exit 2; }
done
step() { bash "$here/udp_matched_cost.sh" "$@"; }
if ! grep -q '"step": "calibration"' calibration.jsonl 2>/dev/null; then
  step "$run/calibration.jsonl" cal-lane 150 "$here/udp_matched_cost_calibrate.py" || { echo "STOP calibration rc=$?" >&2; exit 2; }
fi
out="$run/rows.jsonl"
bad_run=0
for b in 1 2 3 4; do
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
    step "$out" "$label" 120 "$here/udp_matched_cost_v2.py" "$run/$bin" "$a" "$b" --label "$label" --series "$run/series"
    rc=$?
    set -e
    echo "$(date -u +%T) $label rc=$rc" >> blocks.log
    if [ "$rc" = 2 ]; then bad_run=$((bad_run + 1)); else bad_run=0; fi
    [ "$bad_run" -lt 3 ] || { echo "STOP three consecutive invalid rows: instrument issue, keep and version" >&2; exit 2; }
  done
done
echo "lane complete $(date -u +%T)" >> blocks.log
