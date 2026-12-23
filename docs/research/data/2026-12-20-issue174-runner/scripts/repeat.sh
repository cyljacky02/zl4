#!/usr/bin/env bash
# Consumer repeat (PIN=<cpu>|any, default 3) under ONE exclusive lock: plan_wire.sh
# disjoint_tcp N times with the old (ec2db20) and the new driver, all CPU 3.
set -u
R=$1 N=${2:-10}
case $(cat /proc/sys/kernel/random/boot_id) in 7d8c4f7b-e26b-4c53-a16b-7c985cfe129b|ee87f85e-cbb3-4693-b763-9cfcd5366afc) ;; *) echo "new boot"; exit 2 ;; esac
PIN=${PIN:-3}; pin=(taskset -c "$PIN"); [[ $PIN == any ]] && pin=()
export ZL4_TIMING_LOCK=none
(
  flock -x -w 1200 9 || { echo "lock timeout"; exit 3; }
  echo "lock acquired $(date)"
  for who in old new; do
    W=$R/wire; [[ $who == old ]] && W=$R/old/test/wire
    for i in $(seq 1 "$N"); do
      "${pin[@]}" bash "$W/plan_wire.sh" "$R/72ce168/out/bin/zl4" "$R/rep-$who-$PIN-$i" "rep-$who-$PIN" disjoint_tcp > "$R/rep-$who-$PIN-$i.summary" 2>&1
      echo "$who $i exit=$? $(tr -s ' ' < "$R/rep-$who-$PIN-$i.summary" | head -1)"
    done
  done
  echo "done $(date)"
) 9>/tmp/zl4-167-timing.lock
