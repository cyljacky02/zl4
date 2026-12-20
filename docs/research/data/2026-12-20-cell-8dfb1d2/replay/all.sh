#!/usr/bin/env bash
# Sequential phases, each under its own exclusive lock (no nesting). Stops on pressure/identity change.
R=$1; shift
for p in "$@"; do
  flock -x -w 300 /tmp/zl4-167-timing.lock bash "$R/run.sh" "$R" "$p"; rc=$?
  echo "$p $rc" >> "$R/phases.rc"
  [[ $rc == 7 || $rc == 8 || $rc == 9 ]] && { echo "STOP $p rc=$rc" >> "$R/phases.rc"; break; }
done
echo done >> "$R/phases.rc"
