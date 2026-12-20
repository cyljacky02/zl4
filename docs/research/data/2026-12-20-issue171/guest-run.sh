#!/usr/bin/env bash
# #171 guest runner. The CALLER holds the guest's exclusive timing lock for
# the whole build and every row; the launchers inside get
# ZL4_TIMING_LOCK=none, so the lock is never taken twice.
#
#   flock -x -w 1200 /tmp/zl4-167-timing.lock \
#     timeout --kill-after=10 3000 bash guest-run.sh <label> <commit> <tarball> <zig> <suites> [rows...]
#
# suites: comma list of control (control_capacity rows), adapter
# (control_capacity_udp rows, an adapter tree only; given rows are its own
# unless control runs too), turns (#170 rows),
# evidence (#169 rows), budget and regress (#182's lanes), unit; or none
# (build only). With BASELINE=<binary>
# the same control rows run against it first (the driver is this tree's).
set -uo pipefail
self=$(readlink -f "$0")
label=$1 commit=$2 tgz=$3 Z=$4 suites=$5; shift 5
R=$HOME/z167-lab/171-$label-$(date +%s)-$$
export ZIG_GLOBAL_CACHE_DIR=$HOME/z167-lab/171-gcache
mkdir -p "$R/src" && tar -xzf "$tgz" -C "$R/src" && cd "$R/src" || exit 2
{ date -u +%FT%TZ; uname -a; cat /proc/sys/kernel/random/boot_id; "$Z" version; sha256sum "$tgz" "$self";
  echo "commit=$commit"; df -h / | tail -1; free -m | sed -n 2p; } > "$R/identity.txt"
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
  ZL4_TIMING_LOCK=none bash test/wire/control_capacity.sh "$BASELINE" "$R/out-base-control" "$@" | sed 's/^/base /' | tee "$R/base-control-summary.txt"
fi
if has control; then
  for i in $(seq 1 "${REPS:-1}"); do
    ZL4_TIMING_LOCK=none bash test/wire/control_capacity.sh "$R/zl4-$commit" "$R/out-control-r$i" "$@" \
      | sed "s/^/r$i /" | tee -a "$R/control-summary.txt"
    [[ ${PIPESTATUS[0]} == 0 ]] || st=1
  done
fi
if has adapter; then
  # The rows given are the adapter's when control is not also run.
  if has control; then ad=(); else ad=("$@"); fi
  ZL4_TIMING_LOCK=none bash test/wire/control_capacity_udp.sh "$R/zl4-$commit" "$R/out-adapter" "${ad[@]}" \
    | tee -a "$R/adapter-summary.txt"
  [[ ${PIPESTATUS[0]} == 0 ]] || st=1
fi
if has turns; then
  ZL4_TIMING_LOCK=none bash test/wire/run-health-turns.sh "$R/zl4-$commit" "$R/out-turns" | tee -a "$R/turns-summary.txt"
  [[ ${PIPESTATUS[0]} == 0 ]] || st=1
fi
if has evidence; then
  : > "$R/inner.lock"   # private dummy: the real lock is held by the caller
  ZL4_TIMING_LOCK="$R/inner.lock" bash test/wire/run-health-evidence.sh "$R/zl4-$commit" "$R/out-evidence" \
    | tee -a "$R/evidence-summary.txt"
  [[ ${PIPESTATUS[0]} == 0 ]] || st=1
fi
if has budget || has regress; then
  # #182's own lane and regression lane on this tree (composition after the
  # merge); they build their own copy. Same lock hold, no nested lock.
  kern=$(uname -r); boot=$(cat /proc/sys/kernel/random/boot_id)
  if has budget; then
    ZL4_TIMING_LOCK=none bash test/wire/cell_budget_lane.sh "$Z" "$tgz" "$commit" "$R/budget" "$kern" "$boot" all > "$R/budget-lane.txt" 2>&1
    b=$?; echo "budget lane exit $b" | tee -a "$R/budget-lane.txt"; [[ $b == 0 ]] || st=1
  fi
  if has regress && [[ -d $R/budget ]]; then
    ZL4_TIMING_LOCK=none bash test/wire/cell_budget_regress.sh "$Z" "$R/budget" "$kern" "$boot" > "$R/budget-regress.txt" 2>&1
    b=$?; echo "budget regress exit $b" | tee -a "$R/budget-regress.txt"; [[ $b == 0 ]] || st=1
  fi
  rm -rf "$R/budget/src/.zig-cache"
fi
if has unit; then
  timeout 1500 "$Z" build test -j1 --summary all > "$R/unit-tests.txt" 2>&1
  u=$?; echo "unit exit $u" | tee -a "$R/unit-tests.txt"; [[ $u == 0 ]] || st=1
fi
# Build intermediates only (rows, logs, binaries and tarball are kept).
rm -rf "$R/src/.zig-cache"
echo "RUN_DIR $R status $st"
