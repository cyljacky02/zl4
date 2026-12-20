#!/bin/bash
set -euo pipefail
r=$PWD
rev=$1; shift
Z=/home/bread.guest/z167-lab/zig-aarch64-linux-0.17.0/zig
export ZIG_GLOBAL_CACHE_DIR=$r/global-cache
cd "$rev"
[[ $(uname -r) == 6.12.115+deb13.1-cloud-arm64 && $(</proc/sys/kernel/random/boot_id) == 7d8c4f7b-e26b-4c53-a16b-7c985cfe129b ]]
[[ $(readlink /proc/self/ns/net) != $(readlink /proc/1/ns/net) && $(id -u) != 0 ]]
uname -a; id; date -u; readlink /proc/self/ns/net; printf '%s\n' "$(</proc/sys/kernel/random/boot_id)"; "$Z" version; sha256sum "$Z" src/{worker,rearm,udp}.zig
set -x
case $1 in
  red|green) "$Z" test -j1 --dep build_options -Mroot=src/main.zig -Mbuild_options="$r/options.zig" --test-filter 'bulk credit batches';;
  regression) "$Z" fmt --check src/{worker,rearm,udp}.zig; "$Z" test -j1 --dep build_options -Mroot=src/main.zig -Mbuild_options="$r/options.zig";;
  release) "$Z" build -j1 --release -Dcommit="$rev"; sha256sum zig-out/bin/zl4; zig-out/bin/zl4 -V;;
esac
