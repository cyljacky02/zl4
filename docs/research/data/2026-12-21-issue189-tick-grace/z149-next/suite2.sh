#!/usr/bin/env bash
# Debug and ReleaseFast suites in one private netns each, unprivileged. Under the caller's lock.
set -uo pipefail
S=$1 TB=$2 ZIG=$3
cd "$S"; [[ $(cat /proc/sys/kernel/random/boot_id) == ee87f85e-cbb3-4693-b763-9cfcd5366afc ]] || exit 3
avail=$(df --output=avail -k "$S" | tail -1); (( avail > 2000000 )) || { echo "preflight: $avail KiB"; exit 3; }
for mode in debug release; do
  d=$S/suite-full-$mode; rm -rf "$d"; mkdir -p "$d"; tar -xzf "$S/$TB" -C "$d"
  extra=(); [[ $mode == release ]] && extra=(--release)
  echo "== $(date -Is) suite $mode"
  sudo -n timeout -k 10 1400 unshare -n --fork bash -ec '
    [[ $(readlink /proc/self/ns/net) != $(readlink /proc/1/ns/net) ]]; ip link set lo up; cd "$1"; zgc=$2; shift 2
    exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs env HOME=/home/bread.guest ZIG_GLOBAL_CACHE_DIR="$zgc" "$@"' \
    _ "$d" "$S/zcache" "$ZIG" build test -j1 --summary all "${extra[@]}" > "$S/suite-full-$mode.log" 2>&1
  echo "suite $mode rc=$?"; grep -E "Build Summary" "$S/suite-full-$mode.log"; grep -E "run test .* (pass|fail)" "$S/suite-full-$mode.log" | sed 's/MaxRSS.*//' 
  rm -rf "$d/.zig-cache"
done
