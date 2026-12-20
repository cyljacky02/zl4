#!/usr/bin/env bash
# guest-build.sh ZIG RUNDIR : in the guest, build every prepared tree with -j1 under the exclusive
# lab lock, and print the boot, the source digests and the executable digests.
set -euo pipefail
Z=$1; R=$2
cd "$R"
export ZIG_GLOBAL_CACHE_DIR=$R/zig-cache
echo "# $(uname -a)"; echo "# boot_id $(cat /proc/sys/kernel/random/boot_id)"; echo "# zig $($Z version)"
for x in ${BUILDS:-dfde24a dba2290 293dd2f trial}; do
  ( cd "$x" && flock -x -w 1200 /tmp/zl4-167-timing.lock "$Z" build --release -Dcommit="$x" -j1 2>&1 | tail -3 )
  sha256sum "$x/zig-out/bin/zl4" "$x/src/udp.zig" "$x/src/sys.zig"
  "$x/zig-out/bin/zl4" -V
done
