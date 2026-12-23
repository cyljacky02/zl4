#!/usr/bin/env bash
# #181 dev iteration on z156-floor under ONE exclusive lock: fmt (rewrites), build, optional unit.
#   bash dev.sh <tree.tgz> <unit:yes|no>
set -u
tgz=$1 unit=$2
Z=/home/bread.guest/z167-lab/zig-aarch64-linux-0.17.0/zig
R=/home/bread.guest/z167-lab/181-dev
mkdir -p "$R"
rm -rf "$R/src"; mkdir -p "$R/src" && cd "$R/src" && tar -xzf "$tgz" 2>/dev/null
export ZIG_GLOBAL_CACHE_DIR=$R/zcache
(
  flock -x -w 1200 9 || { echo "lock timeout"; exit 3; }
  echo "lock acquired $(date)"
  "$Z" fmt src build.zig test 2>&1 | head; echo "fmt done"
  tar -czf "$R/fmt.tgz" src
  timeout 900 "$Z" build -j1 --release -Dcommit=dev --prefix "$R/out" 2>&1 | head -60; echo "build exit=${PIPESTATUS[0]}"
  if [ "$unit" = yes ]; then
    sudo -n timeout -k 10 1500 unshare -n --fork bash -ec '
      ip link set lo up
      cd "$1"
      exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
        env HOME=/home/bread.guest ZIG_GLOBAL_CACHE_DIR="$2" "$3" build test -j1 --summary all
    ' _ "$R/src" "$R/zcache" "$Z" > "$R/unit.log" 2>&1; echo "unit exit=$?"
    grep -E 'Build Summary|error|FAIL|not refused|refused:|parsed:' "$R/unit.log" | head -60
  fi
  echo "done $(date)"
) 9>/tmp/zl4-167-timing.lock
