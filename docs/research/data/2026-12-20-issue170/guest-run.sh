#!/usr/bin/env bash
# #170 guest runner. Caller holds the guest's exclusive timing lock for the
# whole build and every row (no nested lock: rows get ZL4_TIMING_LOCK=none).
#   guest-run.sh <label> <commit> <tarball> <zig> [suite] [rows...]
# suite: turns (default) | evidence (the #169 rows) | unit | all
set -uo pipefail
label=$1 commit=$2 tgz=$3 Z=$4 suite=${5:-turns}; shift 5 || shift $#
R=$HOME/z167-lab/170-$label-$(date +%s)-$$
export ZIG_GLOBAL_CACHE_DIR=$HOME/z167-lab/170-gcache
mkdir -p "$R/src" && tar -xzf "$tgz" -C "$R/src" && cd "$R/src" || exit 2
{ date -u +%FT%TZ; uname -a; cat /proc/sys/kernel/random/boot_id; "$Z" version; sha256sum "$tgz"; echo "commit=$commit"; } > "$R/identity.txt"
if ! timeout 1500 "$Z" build --release -Dcommit="$commit" -j1 > "$R/build.log" 2>&1; then
  echo "BUILD FAILED $R"; tail -30 "$R/build.log"; exit 3
fi
sha256sum zig-out/bin/zl4 >> "$R/identity.txt"
cp zig-out/bin/zl4 "$R/zl4-$commit"
st=0
if [[ -n ${BASELINE:-} ]]; then
  # The same driver (this tree's test/wire) against the baseline binary.
  sha256sum "$BASELINE" >> "$R/identity.txt"
  ZL4_TIMING_LOCK=none bash test/wire/run-health-turns.sh "$BASELINE" "$R/out-red-turns" "$@" | tee "$R/red-turns-summary.txt"
fi
if [[ $suite == turns || $suite == all ]]; then
  ZL4_TIMING_LOCK=none bash test/wire/run-health-turns.sh "$R/zl4-$commit" "$R/out-turns" "$@" | tee "$R/turns-summary.txt" || st=1
fi
if [[ $suite == evidence || $suite == all ]]; then
  : > "$R/inner.lock"   # private dummy: the real lock is held by the caller
  ZL4_TIMING_LOCK="$R/inner.lock" bash test/wire/run-health-evidence.sh "$R/zl4-$commit" "$R/out-evidence" | tee "$R/evidence-summary.txt" || st=1
fi
if [[ $suite == unit || $suite == all ]]; then
  "$Z" build test -j1 > "$R/unit-tests.txt" 2>&1; echo "unit exit $?" | tee -a "$R/unit-tests.txt"
fi
# Build intermediates only (rows, logs, binary and tarball are kept).
rm -rf "$R/src/.zig-cache"
echo "RUN_DIR $R status $st"
