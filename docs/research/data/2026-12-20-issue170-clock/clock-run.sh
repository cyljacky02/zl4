#!/usr/bin/env bash
# #170 clock-correctness guest runner. The CALLER holds the guest's exclusive
# timing lock for the whole build and every row; the launchers inside get
# ZL4_TIMING_LOCK=none, so the lock is never taken twice.
#
#   flock -x -w 1200 /tmp/zl4-167-timing.lock \
#     timeout --kill-after=10 2400 bash clock-run.sh <label> <commit> <tarball> <zig> <suite> [rows...]
#
# suite: turns | evidence | unit | all | none (build only).
# turns rows are scenario:servers:listeners (default: every row);
# evidence rows go in EVROWS (default: every row), repeated EVREPS times.
# With BASELINE=<binary>, the same turns rows also run against it first.
set -uo pipefail
label=$1 commit=$2 tgz=$3 Z=$4 suite=$5; shift 5
R=$HOME/z167-lab/170clock-$label-$(date +%s)-$$
export ZIG_GLOBAL_CACHE_DIR=$HOME/z167-lab/170clock-gcache
mkdir -p "$R/src" && tar -xzf "$tgz" -C "$R/src" && cd "$R/src" || exit 2
{ date -u +%FT%TZ; uname -a; cat /proc/sys/kernel/random/boot_id; "$Z" version; sha256sum "$tgz"; echo "commit=$commit"; } > "$R/identity.txt"
t0=$(date +%s)
if ! timeout 1500 "$Z" build --release -Dcommit="$commit" -j1 > "$R/build.log" 2>&1; then
  echo "BUILD FAILED $R"; tail -30 "$R/build.log"; exit 3
fi
echo "build_s=$(( $(date +%s) - t0 ))" >> "$R/identity.txt"
sha256sum zig-out/bin/zl4 >> "$R/identity.txt"
cp zig-out/bin/zl4 "$R/zl4-$commit"
st=0
if [[ -n ${BASELINE:-} ]]; then
  sha256sum "$BASELINE" >> "$R/identity.txt"
  ZL4_TIMING_LOCK=none bash test/wire/run-health-turns.sh "$BASELINE" "$R/out-red-turns" "$@" | tee "$R/red-turns-summary.txt"
fi
if [[ $suite == turns || $suite == all ]]; then
  ZL4_TIMING_LOCK=none bash test/wire/run-health-turns.sh "$R/zl4-$commit" "$R/out-turns" "$@" | tee "$R/turns-summary.txt" || st=1
fi
if [[ $suite == evidence || $suite == all ]]; then
  read -r -a ev <<< "${EVROWS:-evidence:ABC evidence:CBA descriptors:AB sendres:AB}"
  for i in $(seq 1 "${EVREPS:-1}"); do
    ZL4_TIMING_LOCK=none bash test/wire/run-health-evidence.sh "$R/zl4-$commit" "$R/out-evidence-r$i" "${ev[@]}" \
      | sed "s/^/r$i /" | tee -a "$R/evidence-summary.txt"
    [[ ${PIPESTATUS[0]} == 0 ]] || st=1
  done
fi
if [[ $suite == unit || $suite == all ]]; then
  timeout 1500 "$Z" build test -j1 > "$R/unit-tests.txt" 2>&1; echo "unit exit $?" | tee -a "$R/unit-tests.txt"
fi
# Build intermediates only (rows, logs, binary and tarball are kept).
rm -rf "$R/src/.zig-cache"
echo "RUN_DIR $R status $st"
