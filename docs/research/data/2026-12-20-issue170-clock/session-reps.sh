#!/usr/bin/env bash
# Repeats the clock rows against several binaries, in one hold of the guest
# lock taken by the caller (rows get ZL4_TIMING_LOCK=none):
#   flock -x -w 1200 /tmp/zl4-167-timing.lock bash session-reps.sh <tree dir> <reps> <label>=<binary>...
set -u
tree=$1 n=$2; shift 2
R=$HOME/z167-lab/170clock-reps-$(date +%s)-$$; mkdir -p "$R"
{ date -u +%FT%TZ; uname -a; cat /proc/sys/kernel/random/boot_id; for b in "$@"; do sha256sum "${b#*=}"; done; } > "$R/identity.txt"
for i in $(seq 1 "$n"); do
  for b in "$@"; do
    label=${b%%=*} exe=${b#*=}
    ZL4_TIMING_LOCK=none bash "$tree/test/wire/run-health-turns.sh" "$exe" "$R/$label-r$i" late:fwd:BQ cutoff:fwd:BQ paused:fwd:BQ \
      | sed "s/^/$label r$i /" | tee -a "$R/summary.txt"
  done
done
echo "RUN_DIR $R"
