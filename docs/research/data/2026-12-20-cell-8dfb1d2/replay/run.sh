#!/usr/bin/env bash
# Guest z149-next only. One phase of the 8dfb1d2 recheck. The caller holds
# /tmp/zl4-167-timing.lock exclusively; nothing here takes it again.
# Usage: bash run.sh <run dir> <phase>
set -uo pipefail
R=$1; phase=$2; cd "$R/tree"
B=$R/build/lab/bin/zl4
rev=8dfb1d20ee5b20cb7aab4a92bc64242b7d6afd81
exec > >(tee -a "$R/$phase.console") 2>&1
echo "== $phase start $(date -Is) $(uname -r) $(cat /proc/sys/kernel/random/boot_id)"
[[ $(uname -r) == 6.18.68-061868-generic && $(cat /proc/sys/kernel/random/boot_id) == ee87f85e-cbb3-4693-b763-9cfcd5366afc ]] || { echo IDENTITY-CHANGED; exit 9; }
a=$(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo); echo "MemAvailable=${a}MiB"
(( a >= 1200 )) || { echo "PRESSURE: stop"; exit 8; }
sha256sum "$B" | grep -q '^52a344b88f0fc7505f688aaebfb99d5a665b908dde79f1b6c33e176e25f3323c ' || { echo BINARY-CHANGED; exit 7; }
sha256sum test/wire/* .github/wire-lane.sh .github/wire_case.py .github/release-gate.py
rc=0
case $phase in
  p174) ZL4_TIMING_LOCK=none timeout -k 10 900 bash test/wire/plan_wire.sh "$B" "$R/p174" 8dfb1d2 || rc=$? ;;
  p168) timeout -k 10 300 bash test/wire/udp_source_exhaustion.sh "$B" "$R/p168-small.jsonl" small || rc=$? ;;
  p168a) timeout -k 10 1300 bash test/wire/udp_source_exhaustion.sh "$B" "$R/p168-actual.jsonl" actual || rc=$? ;;
  p188)
    for c in cohort fail_up fail_down unreachable local_connect delayed kernel unknown; do
      r=0; timeout -k 10 120 bash test/wire/udp_accounting.sh "$B" "$R/p188-accounting.jsonl" "$c" || r=$?
      echo "case=$c rc=$r"; [[ $r == 0 ]] || rc=1
    done
    r=0; timeout -k 10 200 bash test/wire/udp_local_refusals.sh "$B" "$R/p188-refusals.jsonl" || r=$?
    echo "case=udp_local_refusals rc=$r"; [[ $r == 0 ]] || rc=1 ;;
  p189) WATCHDOG=600 timeout -k 10 660 bash test/wire/control_retirement.sh "$B" --rounds 3 > "$R/p189-r3.jsonl" || rc=$? ;;
  p189b) WATCHDOG=600 timeout -k 10 660 bash test/wire/control_retirement.sh "$B" --rounds 10 > "$R/p189-r10.jsonl" || rc=$? ;;
  p192)
    m=docs/research/data/2026-12-20-release-gate/live/cross-6.18.68/lab-6.18.68.tsv
    timeout -k 10 300 bash .github/wire-lane.sh "$m" "$B" "$rev" 6.18.68 "$R/p192" || rc=$?
    echo "wire-lane rc=$rc"
    g=0; python3 .github/release-gate.py "$m" "$B" "$rev" 1.0.0-beta.1 "$R/p192" > "$R/p192-gate.txt" 2>&1 || g=$?
    echo "gate rc=$g"; cat "$R/p192-gate.txt"; [[ $g == 0 ]] || rc=1
    # negative control (no new product runs): the parent revision must be refused
    n=0; python3 .github/release-gate.py "$m" "$B" c58cb7ab423a2717e06d568c910e5ab6107e4d8a 1.0.0-beta.1 "$R/p192" > "$R/p192-gate-neg-rev.txt" 2>&1 || n=$?
    echo "neg-rev gate rc=$n (expect 1)"; head -3 "$R/p192-gate-neg-rev.txt" ;;
  *) echo "unknown phase"; exit 2 ;;
esac
echo "== $phase end $(date -Is) rc=$rc MemAvailable=$(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo)MiB"
exit $rc
