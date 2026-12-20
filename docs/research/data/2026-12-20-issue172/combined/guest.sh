#!/usr/bin/env bash
# Inside a disposable lab guest, as the ordinary user, in a unique input directory.
# Invoke under flock -x -w 1200 /tmp/zl4-167-timing.lock; no nested locks.
set -euox pipefail
mode=$1 label=$2
case $(hostname) in
  lima-z149-next) Z=$HOME/w/zig-aarch64-linux-0.17.0/zig ;;
  lima-z156-floor) Z=$HOME/z167-lab/zig-aarch64-linux-0.17.0/zig ;;
  *) exit 2 ;;
esac
[[ $(id -u) -ne 0 ]]
uname -a
date -u
read -r boot </proc/sys/kernel/random/boot_id
printf '%s\n' "$boot"
export ZIG_GLOBAL_CACHE_DIR=$PWD/../gcache ZIG_LOCAL_CACHE_DIR=$PWD/../cache
"$Z" version
sha256sum "$Z" src/*.zig build.zig* test/wire/udp_move_transactional.* mini-build.zig
case $mode in
  fifo|udp)
    filter='a move refused for want'
    [[ $mode == fifo ]] || filter='udp.test.'
    sudo -n timeout -k 5 300 unshare -n bash -ec '
      [[ $(readlink /proc/self/ns/net) != $(readlink /proc/1/ns/net) ]]
      ip link set lo up
      exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
        env HOME="$1" ZIG_GLOBAL_CACHE_DIR="$2" ZIG_LOCAL_CACHE_DIR="$3" \
        "$4" build --build-file mini-build.zig unit -j1 --summary all -Dfilter="$5"
    ' _ "$HOME" "$ZIG_GLOBAL_CACHE_DIR" "$ZIG_LOCAL_CACHE_DIR" "$Z" "$filter" ;;
  wire|pin)
    timeout -k 5 360 "$Z" build --release -Dtarget=aarch64-linux -Dcommit="$label" -j1 --summary all
    sha256sum zig-out/bin/zl4
    flags=(--wildcard)
    if [[ $mode == pin ]]; then
      flags+=(--pinned)
    else
      flags+=(full-first nonfull-first connect-failure)
    fi
    timeout -k 5 280 bash test/wire/udp_move_transactional.sh zig-out/bin/zl4 out.jsonl "${flags[@]}" ;;
  *) exit 2 ;;
esac
