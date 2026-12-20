#!/usr/bin/env bash
# Rerun on existing builds under ONE exclusive timing lock: full endpoint_claim
# on green, and disjoint_tcp x N on green and red (flake vs regression).
set -u
G=$1 RD=$2 N=${3:-8}
[[ $(cat /proc/sys/kernel/random/boot_id) == ee87f85e-cbb3-4693-b763-9cfcd5366afc ]] || { echo "boot changed"; exit 2; }
R=/home/bread.guest/z167-lab/175merge-rerun-$(date +%s)-$$
mkdir -p "$R"; echo "run=$R"; date
(
  flock -x -w 1200 9 || { echo "lock timeout"; exit 3; }
  echo "lock acquired $(date)"
  cd "$G/src"
  echo "== endpoint_claim green $(date)"
  ZL4_TIMING_LOCK=none bash test/wire/endpoint_claim.sh "$G/out/bin/zl4" "$R/claim" green; echo "claim exit=$?"
  for who in green red; do
    case $who in green) B=$G ;; red) B=$RD ;; esac
    for i in $(seq 1 "$N"); do
      ZL4_TIMING_LOCK=none bash test/wire/plan_wire.sh "$B/out/bin/zl4" "$R/plan-$who-$i" "$who" disjoint_tcp > "$R/plan-$who-$i.summary" 2>&1
      echo "$who $i exit=$? $(cat "$R/plan-$who-$i.summary" | tr -s ' ' | head -1)"
    done
  done
  echo "done $(date)"
) 9>/tmp/zl4-167-timing.lock
