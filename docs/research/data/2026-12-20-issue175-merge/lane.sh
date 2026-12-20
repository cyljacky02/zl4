#!/usr/bin/env bash
# #175 merge verification lane on one guest: everything under ONE exclusive
# /tmp/zl4-167-timing.lock (no nested lock), Zig 0.17.0 -j1, fresh scratch.
#   bash lane.sh <label> <commit id> <tree.tgz> <steps: build,unit,nofile,claim,plan,p189> [claim cases...]
set -u
label=$1 id=$2 tgz=$3 steps=$4
shift 4
case $(uname -r) in
  6.12.115+deb13.1-cloud-arm64) Z=/home/bread.guest/z167-lab/zig-aarch64-linux-0.17.0/zig; boot=7d8c4f7b-e26b-4c53-a16b-7c985cfe129b ;;
  6.18.68-061868-generic) Z=/home/bread.guest/w/zig-aarch64-linux-0.17.0/zig; boot=ee87f85e-cbb3-4693-b763-9cfcd5366afc ;;
  *) echo "unexpected kernel"; exit 2 ;;
esac
[[ $(cat /proc/sys/kernel/random/boot_id) == "$boot" ]] || { echo "boot changed"; exit 2; }
R=/home/bread.guest/z167-lab/175merge-$label-$(date +%s)-$$
mkdir -p "$R/src" && cd "$R/src" && tar -xzf "$tgz"
echo "run=$R"; uname -a; cat /proc/sys/kernel/random/boot_id; date; ulimit -Sn; ulimit -Hn
sha256sum "$tgz"
export ZIG_GLOBAL_CACHE_DIR=$R/zcache
lock=/tmp/zl4-167-timing.lock
nsrun() {  # fresh netns, unprivileged, watchdog
  local t=$1; shift
  sudo -n timeout -k 5 "$t" unshare -n --fork bash -ec '
    [[ $(readlink /proc/self/ns/net) != $(readlink /proc/1/ns/net) ]]
    ip link set lo up
    exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs "$@"
  ' _ "$@"
}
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
  if [[ $steps == *nofile* ]]; then
    echo "== nofile live $(date)"
    for spec in "32 max 48" "32 32 48"; do
      read -r s h n <<< "$spec"
      nsrun 60s python3 -IuB /home/bread.guest/z167-lab/175merge-inputs/nofile_live.py "$R/out/bin/zl4" "$R/nofile-$s-$h-$n" "$s" "$h" "$n" >> "$R/nofile.jsonl" 2>> "$R/nofile.err"; echo "nofile $spec exit=$?"
    done
    cat "$R/nofile.jsonl"
  fi
  if [[ $steps == *claim* ]]; then
    echo "== wire endpoint_claim $(date)"
    ZL4_TIMING_LOCK=none bash test/wire/endpoint_claim.sh "$R/out/bin/zl4" "$R/claim" "$label" "$@"; echo "claim exit=$?"
  fi
  if [[ $steps == *plan* ]]; then
    echo "== wire plan $(date)"
    ZL4_TIMING_LOCK=none bash test/wire/plan_wire.sh "$R/out/bin/zl4" "$R/plan" "$label" > "$R/plan.summary" 2>&1; echo "plan exit=$?"
    grep -v ' pass ' "$R/plan.summary" | head -20; grep -c ' pass ' "$R/plan.summary"
  fi
  if [[ $steps == *p189* ]]; then
    echo "== p189 $(date)"
    mkdir -p "$R/regress"
    WATCHDOG=900 bash test/wire/control_retirement.sh "$R/out/bin/zl4" --rounds 1 > "$R/regress/p189-r1.jsonl" 2> "$R/regress/p189.err"; echo "p189 exit=$?"
    tail -1 "$R/regress/p189-r1.jsonl"
  fi
  if [[ $steps == *unit* ]]; then
    echo "== full unit suite $(date)"
    nsrun 1800 env HOME=/home/bread.guest ZIG_GLOBAL_CACHE_DIR="$R/zcache" bash -c 'cd "$1" && exec "$2" build test -j1 --release --summary line' _ "$R/src" "$Z" > "$R/unit.log" 2>&1; echo "unit exit=$?"
    grep -E 'Build Summary|error:|FAIL|failed|passed|skipped|ClaimUnavailable|claim' "$R/unit.log" | grep -v 'io_uring\|worker 0 failed\|mmap(\|NAPI\|failed command' | tail -30
  fi
  echo "done $(date)"
) 9>"$lock"
