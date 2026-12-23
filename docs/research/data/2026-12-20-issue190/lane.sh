#!/usr/bin/env bash
# #190 lane on one guest: build, the #190 wire suite, regressions and the unit
# suite, all under ONE exclusive /tmp/zl4-167-timing.lock (no nested lock),
# Zig 0.17.0 -j1, a fresh persistent scratch directory, every proxy run in a
# fresh network namespace as the calling user without capabilities.
#   bash lane.sh <label> <commit id> <tree.tgz> <steps: build,w190,claim,plan,regress,unit> [w190 cases...]
set -u
label=$1 id=$2 tgz=$3 steps=$4
shift 4
case $(uname -r) in
  6.12.115+deb13.1-cloud-arm64) Z=/home/bread.guest/z167-lab/zig-aarch64-linux-0.17.0/zig; boot=7d8c4f7b-e26b-4c53-a16b-7c985cfe129b ;;
  6.18.68-061868-generic) Z=/home/bread.guest/w/zig-aarch64-linux-0.17.0/zig; boot=ee87f85e-cbb3-4693-b763-9cfcd5366afc ;;
  *) echo "unexpected kernel"; exit 2 ;;
esac
[[ $(cat /proc/sys/kernel/random/boot_id) == "$boot" ]] || { echo "boot changed"; exit 2; }
R=/home/bread.guest/z167-lab/190-$label-$(date +%s)-$$
mkdir -p "$R/src" && cd "$R/src" && tar -xzf "$tgz"
echo "run=$R"; uname -a; cat /proc/sys/kernel/random/boot_id; date
sha256sum "$tgz"
export ZIG_GLOBAL_CACHE_DIR=$R/zcache
lock=/tmp/zl4-167-timing.lock
(
  flock -x -w 1200 9 || { echo "lock timeout"; exit 3; }
  echo "lock acquired $(date)"
  [[ $("$Z" version) == 0.17.0 ]] || exit 4
  if [[ $steps == *build* ]]; then
    "$Z" fmt --check src build.zig; echo "fmt exit=$?"
    timeout 900 "$Z" build -j1 --release -Dcommit="$id" --prefix "$R/out" > "$R/build.log" 2>&1; echo "build exit=$?"
    tail -5 "$R/build.log"
    [ -x "$R/out/bin/zl4" ] || { grep -A6 'error:' "$R/build.log" | head -40; exit 5; }
    sha256sum "$R/out/bin/zl4"; "$R/out/bin/zl4" -V
  fi
  if [[ $steps == *w190* ]]; then
    echo "== wire listener_withdrawal $(date)"
    ZL4_TIMING_LOCK=none bash test/wire/listener_withdrawal.sh "$R/out/bin/zl4" "$R/w190" "$label" "$@"; echo "w190 exit=$?"
  fi
  if [[ $steps == *claim* ]]; then
    echo "== wire endpoint_claim $(date)"
    ZL4_TIMING_LOCK=none bash test/wire/endpoint_claim.sh "$R/out/bin/zl4" "$R/claim" "$label" > "$R/claim.summary" 2>&1; echo "claim exit=$?"
    grep -v ' pass' "$R/claim.summary" | head -20; grep -c ' pass' "$R/claim.summary"
  fi
  if [[ $steps == *plan* ]]; then
    echo "== wire plan $(date)"
    ZL4_TIMING_LOCK=none bash test/wire/plan_wire.sh "$R/out/bin/zl4" "$R/plan" "$label" > "$R/plan.summary" 2>&1; echo "plan exit=$?"
    grep -v ' pass ' "$R/plan.summary" | head -20; grep -c ' pass ' "$R/plan.summary"
  fi
  if [[ $steps == *regress* ]]; then
    echo "== regress other wire suites $(date)"
    mkdir -p "$R/regress"
    WATCHDOG=900 bash test/wire/control_retirement.sh "$R/out/bin/zl4" --rounds 3 > "$R/regress/p189-r3.jsonl" 2> "$R/regress/p189.err"; echo "p189 exit=$?"
    tail -1 "$R/regress/p189-r3.jsonl"
    bash test/wire/udp_source_exhaustion.sh "$R/out/bin/zl4" "$R/regress/p168-small.jsonl" small > "$R/regress/p168.out" 2>&1; echo "p168 small exit=$?"
    bash test/wire/udp_local_refusals.sh "$R/out/bin/zl4" "$R/regress/p188-refusals.jsonl" > "$R/regress/p188r.out" 2>&1; echo "p188 refusals exit=$?"
    for c in cohort local_connect delayed; do
      bash test/wire/udp_accounting.sh "$R/out/bin/zl4" "$R/regress/p188-accounting.jsonl" $c > /dev/null 2>> "$R/regress/p188a.err"; echo "p188 accounting $c exit=$?"
    done
    if [ -f test/wire/run-health-evidence.sh ]; then
      # Its per-row flock takes a scratch file, not the timing lock this lane holds.
      (cd "$R" && ZL4_TIMING_LOCK="$R/regress/no-nested-lock" bash "$R/src/test/wire/run-health-evidence.sh" "$R/out/bin/zl4" "$R/regress/p169" > "$R/regress/p169.out" 2>&1); echo "p169 health exit=$?"
    fi
  fi
  if [[ $steps == *unit* ]]; then
    echo "== full unit suite $(date)"
    sudo -n timeout -k 10 1800 unshare -n --fork bash -ec '
      [[ $(readlink /proc/self/ns/net) != $(readlink /proc/1/ns/net) ]]
      ip link set lo up
      cd "$1"
      exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
        env HOME=/home/bread.guest ZIG_GLOBAL_CACHE_DIR="$2" "$3" build test -j1 --release --summary line
    ' _ "$R/src" "$R/zcache" "$Z" > "$R/unit.log" 2>&1; echo "unit exit=$?"
    grep -E 'Build Summary|error:|FAIL|failed|passed|skipped' "$R/unit.log" | tail -30
  fi
  echo "done $(date)"
) 9>"$lock"
