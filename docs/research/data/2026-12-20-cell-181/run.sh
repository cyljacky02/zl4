#!/usr/bin/env bash
# #181 lane on z156-floor: build, -t compatibility, wire, unit under ONE exclusive lock.
#   bash run.sh <label> <commit id> <tree.tgz> <unit:yes|no> [wire cases...]
# The wire driver always comes from the tree's test/wire (for the baseline
# tree, the caller packs the candidate's test/wire into it).
set -u
label=$1 id=$2 tgz=$3 unit=$4
shift 4
Z=/home/bread.guest/z167-lab/zig-aarch64-linux-0.17.0/zig
[[ $(uname -r) == 6.12.115+deb13.1-cloud-arm64 ]] || { echo "wrong kernel"; exit 2; }
[[ $(cat /proc/sys/kernel/random/boot_id) == 7d8c4f7b-e26b-4c53-a16b-7c985cfe129b ]] || { echo "new boot"; exit 2; }
R=/home/bread.guest/z167-lab/181-$label-$(date +%s)-$$
mkdir -p "$R/src" && cd "$R/src" && tar -xzf "$tgz"
echo "run=$R"; uname -a; cat /proc/sys/kernel/random/boot_id; date
sha256sum "$tgz"
export ZIG_GLOBAL_CACHE_DIR=$R/zcache
lock=/tmp/zl4-167-timing.lock
(
  flock -x -w 1200 9 || { echo "lock timeout"; exit 3; }
  echo "lock acquired $(date)"
  [[ $("$Z" version) == 0.17.0 ]] || exit 4
  "$Z" fmt --check src build.zig; echo "fmt exit=$?"
  timeout 900 "$Z" build -j1 --release -Dcommit="$id" --prefix "$R/out"; echo "build exit=$?"
  sha256sum "$R/out/bin/zl4"; "$R/out/bin/zl4" -V
  echo "== -t compatibility $(date)"
  for f in zl4.conf.example bench/conf/*.conf; do
    [ -f "$f" ] || continue
    "$R/out/bin/zl4" -t -c "$f" > "$R/conf-$(basename "$f").txt" 2>&1; echo "conf $f exit=$?"
  done
  echo "== wire cells $(date)"
  ZL4_TIMING_LOCK=none bash test/wire/cell_wire.sh "$R/out/bin/zl4" "$R/wire" "181-$label" "$@"; echo "wire exit=$?"
  if [ "${REGRESS:-no}" = yes ]; then
    echo "== regression: #174 plan wire $(date)"
    ZL4_TIMING_LOCK=none bash test/wire/plan_wire.sh "$R/out/bin/zl4" "$R/regress-plan" "181-$label"; echo "plan wire exit=$?"
    if [ -f test/wire/endpoint_claim.sh ]; then
      echo "== regression: #175 endpoint claim $(date)"
      ZL4_TIMING_LOCK=none bash test/wire/endpoint_claim.sh "$R/out/bin/zl4" "$R/regress-claim" "181-$label"; echo "claim wire exit=$?"
    fi
  fi
  if [ "$unit" = yes ]; then
    echo "== full unit suite $(date)"
    sudo -n timeout -k 10 1500 unshare -n --fork bash -ec '
      [[ $(readlink /proc/self/ns/net) != $(readlink /proc/1/ns/net) ]]
      ip link set lo up
      cd "$1"
      exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
        env HOME=/home/bread.guest ZIG_GLOBAL_CACHE_DIR="$2" "$3" build test -j1 --release --summary all
    ' _ "$R/src" "$R/zcache" "$Z" > "$R/unit.log" 2>&1; echo "unit exit=$?"
    grep -E 'Build Summary|error:|FAIL|^\+- run test' "$R/unit.log" | head -40
  fi
  echo "done $(date)"
) 9>"$lock"
