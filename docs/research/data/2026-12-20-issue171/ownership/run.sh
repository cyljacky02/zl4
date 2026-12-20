#!/usr/bin/env bash
# From repo root: bash .../run.sh <vm> <revision> <label> <scenario>...
# Each invocation archives only build and test inputs into a new private dir.
set -euo pipefail
vm=$1 rev=$(git rev-parse "$2") label=$3; shift 3
case $vm in
  z149-next) Z=/home/bread.guest/w/zig-aarch64-linux-0.17.0/zig;;
  z156-floor) Z=/home/bread.guest/z167-lab/zig-aarch64-linux-0.17.0/zig;;
  *) exit 2;;
esac
lab=docs/research/data/2026-12-20-issue171/ownership
lsh() { limactl shell --workdir / "$vm" "$@"; }
r=$(lsh bash -ec 'df -h "$HOME" >&2; mktemp -d "$HOME/z167-lab/171-own-$1-XXXXXXXX"' _ "$label")
out=$lab/$vm/$(basename "$r")
mkdir -p "$out"
git archive --format=tar.gz "$rev" src bench test build.zig build.zig.zon "$lab/run.sh" | lsh bash -ec 'cd "$1"; mkdir raw; tee input.tgz | tar -xzf -' _ "$r"
status=0
lsh flock -x -w 1200 /tmp/zl4-167-timing.lock timeout -k 10 1200 bash -ec '
  cd "$1"; Z=$2; rev=$3; shift 3
  { date -u; uname -a; read b </proc/sys/kernel/random/boot_id; printf "%s\n" "$b" "$rev" "$PWD"; df -h .; "$Z" version; sha256sum input.tgz; } > raw/identity.txt
  export ZIG_GLOBAL_CACHE_DIR=$HOME/z167-lab/171-gcache
  timeout 500 "$Z" build --release -Dcommit="${rev:0:7}" -j1 >raw/build.log 2>&1
  exe=$PWD/zig-out/bin/zl4
  sha256sum "$exe" test/wire/control_ownership.py >>raw/identity.txt
  failed=0
  for row in "$@"; do
    case $row in
    unit) timeout 400 sudo -n unshare -n bash -ec '\''ip link set lo up; exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs env HOME="$1" ZIG_GLOBAL_CACHE_DIR="$2" "$3" build test -j1 --summary all'\'' _ "$HOME" "$ZIG_GLOBAL_CACHE_DIR" "$Z" >raw/unit.log 2>&1;;
    control|turns|adapter)
      case $row in control) runner=control_capacity;; turns) runner=run-health-turns;; adapter) runner=control_capacity_udp;; esac
      ZL4_TIMING_LOCK=none bash "test/wire/$runner.sh" "$exe" "$PWD/raw/$row" >"raw/$row.log" 2>&1;;
    *) sudo -n timeout -k 3 15 unshare -n bash -ec '\''
         n=$(readlink /proc/self/ns/net); [[ $n != $(readlink /proc/1/ns/net) ]]
         ip link set lo up
         sysctl -q -w net.ipv4.ip_local_port_range="40000 40031"
         exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs python3 -IuB test/wire/control_ownership.py "$n" "$1" "$2" "$PWD/raw"
       '\'' _ "$exe" "$row" >"raw/$row.json" 2>"raw/$row.err";;
    esac && rc=0 || rc=$?
    printf "%s %s\n" "$row" "$rc" | tee -a raw/status.txt
    if (( rc )); then failed=1; fi
  done
  rm -rf .zig-cache
  exit "$failed"
' _ "$r" "$Z" "$rev" "$@" || status=$?
lsh tar -C "$r/raw" -czf - . | tar -C "$out" -xzf -
printf '%s: %s\n' "$out" "$status"
exit "$status"
