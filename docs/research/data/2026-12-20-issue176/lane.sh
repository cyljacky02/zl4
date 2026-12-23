#!/usr/bin/env bash
# #176 lane on one guest. Each build and each test step takes the guest's
# timing lock exclusively on its own (no nested locks); Zig 0.17.0 -j1; fresh
# unique scratch under ~/z167-lab, kept.
#   bash lane.sh <run dir> <label> <commit id> <tree.tgz> <steps: build,unit,staged,plan,p189> [staged cases...]
set -u
R=$1 label=$2 id=$3 tgz=$4 steps=$5
shift 5
case $(uname -r) in
  6.12.115+deb13.1-cloud-arm64) Z=/home/bread.guest/z167-lab/zig-aarch64-linux-0.17.0/zig; boot=7d8c4f7b-e26b-4c53-a16b-7c985cfe129b ;;
  6.18.68-061868-generic) Z=/home/bread.guest/w/zig-aarch64-linux-0.17.0/zig; boot=ee87f85e-cbb3-4693-b763-9cfcd5366afc ;;
  *) echo "unexpected kernel"; exit 2 ;;
esac
[[ $(cat /proc/sys/kernel/random/boot_id) == "$boot" ]] || { echo "boot changed"; exit 2; }
lock=/tmp/zl4-167-timing.lock
B=$R/$label
if [ ! -d "$B/src" ]; then
  mkdir -p "$B/src" && tar -xzf "$tgz" -C "$B/src"
fi
cd "$B/src"
echo "run=$B"; uname -a; cat /proc/sys/kernel/random/boot_id; date; sha256sum "$tgz"
export ZIG_GLOBAL_CACHE_DIR=$R/zcache
nsrun() {  # fresh netns, unprivileged, watchdog
  local t=$1; shift
  sudo -n timeout -k 5 "$t" unshare -n --fork bash -ec '
    [[ $(readlink /proc/self/ns/net) != $(readlink /proc/1/ns/net) ]]
    ip link set lo up
    exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs "$@"
  ' _ "$@"
}
[[ $("$Z" version) == 0.17.0 ]] || exit 4
if [[ $steps == *build* ]]; then
  flock -x -w 1200 "$lock" bash -c '
    "$1" fmt --check src build.zig; echo "fmt exit=$?"
    timeout 900 "$1" build -j1 --release -Dcommit="$2" --prefix "$3/out" > "$3/build.log" 2>&1; echo "build exit=$?"
  ' _ "$Z" "$id" "$B"
  tail -3 "$B/build.log"
  [ -x "$B/out/bin/zl4" ] || { grep -A6 'error:' "$B/build.log" | head -40; exit 5; }
  sha256sum "$B/out/bin/zl4"; "$B/out/bin/zl4" -V
fi
if [[ $steps == *staged* ]]; then
  echo "== wire staged_start $(date)"
  n=0; while [ -e "$B/staged-$n" ]; do n=$((n+1)); done
  bash test/wire/staged_start.sh "$B/out/bin/zl4" "$B/staged-$n" "$label" "$@"; echo "staged exit=$?"
fi
if [[ $steps == *plan* ]]; then
  echo "== plan_wire disjoint_tcp x${PLAN_N:-8} $(date)"
  for i in $(seq 1 "${PLAN_N:-8}"); do
    bash test/wire/plan_wire.sh "$B/out/bin/zl4" "$B/plan-$i-$(date +%s)" "$label" disjoint_tcp 2>&1 | tail -1
  done
fi
if [[ $steps == *claim* ]]; then
  echo "== wire endpoint_claim $(date)"
  bash test/wire/endpoint_claim.sh "$B/out/bin/zl4" "$B/claim-$(date +%s)" "$label" > "$B/claim.summary" 2>&1; echo "claim exit=$?"
  grep -v ' pass' "$B/claim.summary" | head; grep -c ' pass' "$B/claim.summary"
fi
if [[ $steps == *planall* ]]; then
  echo "== wire plan_wire all $(date)"
  bash test/wire/plan_wire.sh "$B/out/bin/zl4" "$B/planall-$(date +%s)" "$label" > "$B/planall.summary" 2>&1; echo "planall exit=$?"
  grep -v ' pass' "$B/planall.summary" | head; grep -c ' pass' "$B/planall.summary"
fi
if [[ $steps == *aux* ]] && [ -f test/wire/aux_startup.sh ]; then
  echo "== wire aux_startup $(date)"
  bash test/wire/aux_startup.sh "$B/out/bin/zl4" "$B/aux-$(date +%s)" "$label"; echo "aux exit=$?"
fi
if [[ $steps == *p189* ]]; then
  echo "== p189 $(date)"
  mkdir -p "$B/regress"
  flock -x -w 1200 "$lock" env WATCHDOG=900 bash test/wire/control_retirement.sh "$B/out/bin/zl4" --rounds 1 > "$B/regress/p189-r1.jsonl" 2> "$B/regress/p189.err"; echo "p189 exit=$?"
  tail -1 "$B/regress/p189-r1.jsonl"
fi
if [[ $steps == *unit* ]]; then
  echo "== full unit suite $(date)"
  flock -x -w 1200 "$lock" sudo -n timeout -k 5 1800 unshare -n --fork bash -ec '
    [[ $(readlink /proc/self/ns/net) != $(readlink /proc/1/ns/net) ]]
    ip link set lo up
    cd "$2"
    exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
      env HOME=/home/bread.guest ZIG_GLOBAL_CACHE_DIR="$1" "$3" build test -j1 --release --summary line
  ' _ "$R/zcache" "$B/src" "$Z" > "$B/unit.log" 2>&1; echo "unit exit=$?"
  grep -E 'Build Summary|error:|FAIL|failed|passed|skipped' "$B/unit.log" | grep -v 'io_uring\|worker 0 failed\|mmap(\|NAPI\|failed command' | tail -30
fi
echo "done $(date)"
