#!/usr/bin/env bash
# #170 honesty guest runner (derived from ../2026-12-20-issue170-clock/clock-run.sh).
# The CALLER holds the guest's exclusive timing lock for the whole build and
# every row; the launchers inside get ZL4_TIMING_LOCK=none, so the lock is
# never taken twice.
#
#   flock -x -w 1200 /tmp/zl4-167-timing.lock \
#     timeout --kill-after=10 2400 bash h-run.sh <label> <commit> <tarball> <zig> <suites> [turns rows...]
#
# suites: comma list of turns, evidence, unit (or none: build only).
# With BASELINE=<binary>, the same turns rows also run against it first.
# REPS=<n> repeats the turns rows n times (default 1).
set -uo pipefail
self=$(readlink -f "$0")
label=$1 commit=$2 tgz=$3 Z=$4 suites=$5; shift 5
R=$HOME/z167-lab/170h-$label-$(date +%s)-$$
export ZIG_GLOBAL_CACHE_DIR=$HOME/z167-lab/170clock-gcache
mkdir -p "$R/src" && tar -xzf "$tgz" -C "$R/src" && cd "$R/src" || exit 2
{ date -u +%FT%TZ; uname -a; cat /proc/sys/kernel/random/boot_id; "$Z" version; sha256sum "$tgz" "$self"; echo "commit=$commit"; } > "$R/identity.txt"
t0=$(date +%s)
if ! timeout 1500 "$Z" build --release -Dcommit="$commit" -j1 > "$R/build.log" 2>&1; then
  echo "BUILD FAILED $R"; tail -30 "$R/build.log"; exit 3
fi
echo "build_s=$(( $(date +%s) - t0 ))" >> "$R/identity.txt"
sha256sum zig-out/bin/zl4 >> "$R/identity.txt"
cp zig-out/bin/zl4 "$R/zl4-$commit"
has() { [[ ,$suites, == *,$1,* ]]; }
st=0
if [[ -n ${BASELINE:-} ]]; then
  sha256sum "$BASELINE" >> "$R/identity.txt"
  ZL4_TIMING_LOCK=none bash test/wire/run-health-turns.sh "$BASELINE" "$R/out-base-turns" "$@" | sed 's/^/base /' | tee "$R/base-turns-summary.txt"
fi
if has turns; then
  for i in $(seq 1 "${REPS:-1}"); do
    ZL4_TIMING_LOCK=none bash test/wire/run-health-turns.sh "$R/zl4-$commit" "$R/out-turns-r$i" "$@" \
      | sed "s/^/r$i /" | tee -a "$R/turns-summary.txt"
    [[ ${PIPESTATUS[0]} == 0 ]] || st=1
  done
fi
if has evidence; then
  read -r -a ev <<< "${EVROWS:-evidence:ABC evidence:CBA descriptors:AB sendres:AB}"
  ZL4_TIMING_LOCK=none bash test/wire/run-health-evidence.sh "$R/zl4-$commit" "$R/out-evidence" "${ev[@]}" \
    | tee -a "$R/evidence-summary.txt"
  [[ ${PIPESTATUS[0]} == 0 ]] || st=1
fi
if has unit; then
  timeout 1500 "$Z" build test -j1 --summary all > "$R/unit-tests.txt" 2>&1
  u=$?; echo "unit exit $u" | tee -a "$R/unit-tests.txt"; [[ $u == 0 ]] || st=1
fi
# Build intermediates only (rows, logs, binary and tarball are kept).
rm -rf "$R/src/.zig-cache"
echo "RUN_DIR $R status $st"
