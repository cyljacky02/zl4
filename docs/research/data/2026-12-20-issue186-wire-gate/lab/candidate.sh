#!/usr/bin/env bash
# In a fresh guest directory after extracting git archive REV src build.zig build.zig.zon test/wire
# Invoke once per stage, under flock -x -w 1200 /tmp/zl4-167-timing.lock.
set -euo pipefail
rev=$1; stage=$2
case $(hostname) in
  lima-z156-floor) k=6.12.115+deb13.1-cloud-arm64; b=7d8c4f7b-e26b-4c53-a16b-7c985cfe129b; base=z167-lab;;
  lima-z149-next) k=6.18.68-061868-generic; b=ee87f85e-cbb3-4693-b763-9cfcd5366afc; base=w;;
  *) exit 2;;
esac
uname -a; id; free -m; printf 'boot=%s commit=%s stage=%s\n' "$(</proc/sys/kernel/random/boot_id)" "$rev" "$stage"
[[ $(uname -r) = "$k" && $(</proc/sys/kernel/random/boot_id) = "$b" && $UID != 0 ]]
mem=$(python3 -c 'print(open("/proc/meminfo").read().split("MemAvailable:")[1].split()[0])')
((mem > 1100000))
Z=$HOME/$base/zig-aarch64-linux-0.17.0/zig
export ZIG_GLOBAL_CACHE_DIR=$PWD/zig-cache GATE_TMP=$PWD/tmp
mkdir -p tmp
exe=$PWD/zig-out/bin/zl4
case $stage in
  build)
    "$Z" version; sha256sum build.zig build.zig.zon src/*.zig test/wire/udp_reply_identity.{py,sh}
    timeout 480 "$Z" build --release -Dcommit="$rev" -j1
    sha256sum zig-out/bin/zl4 | tee binary.sha256;;
  gate)
    sha256sum -c binary.sha256
    bash test/wire/udp_reply_identity.sh "$exe" "$PWD/rows.jsonl" --expect-sha256 "$(cut -d' ' -f1 binary.sha256)" --expect-kernel "$k" --expect-boot-id "$b" --expect-version "($rev)" --label "$rev";;
  options*)
    sha256sum -c binary.sha256
    sha256sum test/wire/udp_pktinfo_required.py
    sudo -n timeout -k 5 90 unshare -n bash -ec '
      export ISOLATED_NET=$(readlink /proc/self/ns/net)
      [[ $ISOLATED_NET != $(readlink /proc/1/ns/net) ]]
      ip link set lo up
      exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
        python3 -IuB test/wire/udp_pktinfo_required.py "$1"
    ' _ "$exe";;
  blocked*)
    sha256sum -c binary.sha256
    sha256sum test/wire/udp_blocked.py
    sudo -n timeout -k 5 45 unshare -n python3 -IuB test/wire/udp_blocked.py "$exe" "$PWD/tmp";;
  unit|compact-red)
    "$Z" fmt --check src/{main,sys,plan,pktinfo,udp,worker}.zig
    opts=$(find .zig-cache -name options.zig -print -quit)
    [[ -n $opts ]]
    sudo -n timeout -k 10 240 unshare -n bash -ec '
      ip link set lo up
      exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
        env HOME="$1" ZIG_GLOBAL_CACHE_DIR="$2" "$3" test -j1 --dep build_options \
        -Mroot=src/main.zig -Mbuild_options="$4" --test-filter udp --test-filter plan. \
        --test-filter "UDP cancellation" --test-filter "a session" \
        --test-filter "during drain" --test-filter "withheld past"
    ' _ "$HOME" "$ZIG_GLOBAL_CACHE_DIR" "$Z" "$opts";;
  *) exit 2;;
esac
