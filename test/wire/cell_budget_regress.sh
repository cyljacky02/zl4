#!/usr/bin/env bash
# #182 regression lane: the unit suite and the existing Process / Wire suites
# that read cells, UDP admission or its series, against one built tree. The
# caller holds ONE exclusive timing lock; every suite runs with
# ZL4_TIMING_LOCK=none (no nested locks).
#
#   flock -x -w 1200 /tmp/zl4-167-timing.lock \
#     bash cell_budget_regress.sh ZIG RUN_DIR EXPECT_KERNEL EXPECT_BOOT
#
# RUN_DIR is a cell_budget_lane.sh run directory (src/ and zl4-<commit>).
set -uo pipefail
zig=$1 run=$2 want_kernel=$3 want_boot=$4
[ "$(uname -r)" = "$want_kernel" ] || { echo "kernel $(uname -r) != $want_kernel" >&2; exit 2; }
[ "$(cat /proc/sys/kernel/random/boot_id)" = "$want_boot" ] || { echo "boot id changed" >&2; exit 2; }
cd "$run"
bin=$(ls "$run"/zl4-* | head -1)
w=src/test/wire
reg=$run/regress
mkdir -p "$reg"
export ZL4_TIMING_LOCK=none
echo "== unit $(date -u +%T)"
sudo -n timeout -k 10 1500 unshare -n --fork bash -ec '
  [[ $(readlink /proc/self/ns/net) != $(readlink /proc/1/ns/net) ]]
  ip link set lo up
  cd "$1"
  exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
    env HOME=/home/bread.guest ZIG_GLOBAL_CACHE_DIR="$2" "$3" build test -j1 --summary all
' _ "$run/src" "$run/zcache" "$zig" > "$reg/unit.log" 2>&1
echo "unit exit=$?"; grep -E 'Build Summary' "$reg/unit.log" | tail -1
rm -rf "$run/src/.zig-cache" "$run/zcache"
echo "== fmt"; (cd src && "$zig" fmt --check src build.zig); echo "fmt exit=$?"
echo "== cell_wire (#181)"; bash $w/cell_wire.sh "$bin" "$reg/cell_wire" regress182 > "$reg/cell_wire.out" 2>&1; echo "exit=$?"
python3 - "$reg/cell_wire/rows.jsonl" <<'EOF'
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1])]
print(sum(r.get('verdict') == 'pass' for r in rows), '/', len(rows), 'pass;', [r.get('case') for r in rows if r.get('verdict') != 'pass'])
EOF
echo "== plan_wire (#174)"; bash $w/plan_wire.sh "$bin" "$reg/plan_wire" regress182 > "$reg/plan_wire.out" 2>&1; echo "exit=$?"
echo "== staged_start (#176)"; bash $w/staged_start.sh "$bin" "$reg/staged_start" regress182 > "$reg/staged_start.out" 2>&1; echo "exit=$?"
echo "== udp_local_refusals (#188)"; bash $w/udp_local_refusals.sh "$bin" "$reg/refusals.jsonl" > "$reg/refusals.out" 2>&1; echo "exit=$?"
for c in cohort fail_up fail_down unreachable delayed local_connect kernel unknown; do
  bash $w/udp_accounting.sh "$bin" "$reg/accounting.jsonl" "$c" > /dev/null 2>> "$reg/accounting.err"; echo "udp_accounting $c exit=$?"
done
echo "== udp_source_exhaustion (#168)"; bash $w/udp_source_exhaustion.sh "$bin" "$reg/source.jsonl" small > "$reg/source.out" 2>&1; echo "exit=$?"
# The product has no move caller, so on a product binary the #172 driver runs
# its pinned mode (no movement); its move cases need the #172 adapter, which
# applies to the pinned cc64c05 tree only (merge-checkpoint README).
echo "== udp_move_transactional (#172, pinned)"; bash $w/udp_move_transactional.sh "$bin" "$reg/pin.jsonl" --wildcard --pinned > "$reg/pin.out" 2>&1; echo "exit=$?"
echo "== credit (#183)"
# 1f48e6f fails the refusals under a 2 s tick: each lap of one spent a waiter's
# turn, and the tick was what brought it back.
for a in "credit --burst stop" "fair --waiters 8 --first short" "zero --window 1.1" \
    "strand --cause none" "strand --cause retire" "strand --cause retire --pressure off" \
    "strand --cause reset" "strand --cause reset --pressure off" "strand --cause reuse" "strand --cause reuse --pressure off" \
    "strand --cause refuse" "strand --cause refuse --pressure off" "strand --cause refuse_long" \
    "strand --cause refuse_long --refuse-ms 20" "strand --cause refuse_long --refuse-ms 300 --tick 250ms --bound 100" \
    "strand --cause refuse_long --refusal submit --refuse-ms 2500"; do
  # shellcheck disable=SC2086
  bash src/bench/wire/credit.sh "$reg/credit.jsonl" "$bin" $a 2>> "$reg/credit.err"; echo "credit $a exit=$?"
done
echo "done $(date -u +%T)"
