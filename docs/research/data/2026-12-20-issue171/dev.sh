#!/usr/bin/env bash
# Development iteration on a guest (not a receipt): the working tree,
# uncommitted changes included, built and unit-filtered under ONE hold of the
# guest's exclusive timing lock. Run from the repository root.
#   dev.sh <vm> <filter|-> [release]
set -euo pipefail
vm=$1 filter=$2 rel=${3:-}
case $vm in
  z149-next) Z=/home/bread.guest/w/zig-aarch64-linux-0.17.0/zig ;;
  z156-floor) Z=/home/bread.guest/z167-lab/zig-aarch64-linux-0.17.0/zig ;;
esac
d=/home/bread.guest/z167-lab/171-dev
lsh() { limactl shell --workdir / "$vm" "$@"; }
lsh bash -ec 'mkdir -p "$1/src" && chmod 700 "$1" && rm -rf "$1/src/src" "$1/src/test"' _ "$d"
COPYFILE_DISABLE=1 tar --no-xattrs --no-mac-metadata -czf - src build.zig build.zig.zon bench test -C docs/research/data/2026-12-20-issue172/lab mini-build.zig | lsh tar xzf - -C "$d/src"
lsh flock -x -w 1200 /tmp/zl4-167-timing.lock timeout --kill-after=10 1500 bash -c '
  cd "$1/src"; export ZIG_GLOBAL_CACHE_DIR=$1/../171-gcache ZIG_LOCAL_CACHE_DIR=$1/cache
  if [[ $3 == release ]]; then "$2" build --release -Dcommit=dev -j1 2>&1 | tail -40; echo "build exit ${PIPESTATUS[0]}"; fi
  if [[ $4 != - ]]; then
    sudo -n timeout -k 5 600 unshare -n bash -ec "ip link set lo up; exec setpriv --reuid=\$SUDO_UID --regid=\$SUDO_GID --clear-groups --no-new-privs env HOME=$HOME ZIG_GLOBAL_CACHE_DIR=\$0 ZIG_LOCAL_CACHE_DIR=\$1 \$2 build --build-file mini-build.zig unit -j1 --summary all \"-Dfilter=\$3\"" "$ZIG_GLOBAL_CACHE_DIR" "$ZIG_LOCAL_CACHE_DIR" "$2" "$4" 2>&1 | tail -60
    echo "unit exit ${PIPESTATUS[0]}"
  fi
' _ "$d" "$Z" "$rel" "$filter"
