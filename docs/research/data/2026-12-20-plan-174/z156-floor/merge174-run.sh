#!/usr/bin/env bash
# merge174 lane on z156-floor: build, unit, wire, scope probe under ONE exclusive lock.
#   bash run.sh <phase: red|green> <commit id label> <tree.tgz> [wire cases...]
set -u
phase=$1 id=$2 tgz=$3
shift 3
Z=/home/bread.guest/z167-lab/zig-aarch64-linux-0.17.0/zig
[[ $(uname -r) == 6.12.115+deb13.1-cloud-arm64 ]] || exit 2
[[ $(cat /proc/sys/kernel/random/boot_id) == 7d8c4f7b-e26b-4c53-a16b-7c985cfe129b ]] || exit 2
R=/home/bread.guest/z167-lab/merge174-$phase-$(date +%s)-$$
mkdir -p "$R/src" && cd "$R/src" && tar -xzf "$tgz"
cp /home/bread.guest/z167-lab/merge174-scope_probe.py "$R/scope_probe.py"
echo "run=$R"; uname -a; cat /proc/sys/kernel/random/boot_id; date
sha256sum "$tgz" "$R/scope_probe.py"
export ZIG_GLOBAL_CACHE_DIR=$R/zcache
lock=/tmp/zl4-167-timing.lock
(
  flock -x -w 1200 9 || { echo "lock timeout"; exit 3; }
  echo "lock acquired $(date)"
  [[ $("$Z" version) == 0.17.0 ]] || exit 4
  "$Z" fmt --check src build.zig; echo "fmt exit=$?"
  timeout 900 "$Z" build -j1 --release -Dcommit="$id" --prefix "$R/out"; echo "build exit=$?"
  sha256sum "$R/out/bin/zl4"; "$R/out/bin/zl4" -V
  echo "== scope probe $(date)"
  sudo -n timeout -k 5 60 unshare -n --fork bash -ec '
    [[ $(readlink /proc/self/ns/net) != $(readlink /proc/1/ns/net) ]]
    ip link set lo up
    ip link add d0 type dummy; ip link add d1 type dummy
    ip link set d0 up; ip link set d1 up
    ip -6 addr add fe80::1/64 dev d0 nodad
    ip -6 addr add fec0::1/64 dev d0 nodad
    ip -6 addr add 2001:db8::1/64 dev d0 nodad
    ip -6 addr add fe80::1/64 dev d1 nodad
    exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
      python3 -IuB "$1" "$2"
  ' _ "$R/scope_probe.py" "$R/out/bin/zl4" > "$R/scope_probe.json" 2> "$R/scope_probe.err"; echo "probe exit=$?"
  cat "$R/scope_probe.json"; cat "$R/scope_probe.err"
  echo "== wire plan $(date)"
  ZL4_TIMING_LOCK=none bash test/wire/plan_wire.sh "$R/out/bin/zl4" "$R/wire" "merge174-$phase" "$@"; echo "wire exit=$?"
  echo "== full unit suite $(date)"
  sudo -n timeout -k 10 1500 unshare -n --fork bash -ec '
    [[ $(readlink /proc/self/ns/net) != $(readlink /proc/1/ns/net) ]]
    ip link set lo up
    cd "$1"
    exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
      env HOME=/home/bread.guest ZIG_GLOBAL_CACHE_DIR="$2" "$3" build test -j1 --release --summary all
  ' _ "$R/src" "$R/zcache" "$Z" > "$R/unit.log" 2>&1; echo "unit exit=$?"
  grep -E 'Build Summary|error:|FAIL|not refused|refused:|^\+- run test' "$R/unit.log" | head -40
  echo "done $(date)"
) 9>"$lock"
