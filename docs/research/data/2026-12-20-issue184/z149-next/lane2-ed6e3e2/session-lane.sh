#!/usr/bin/env bash
# run one #184 lane under the caller's exclusive lock: S REV RUN ZIG [TRIALS] [ARMS]
set -euo pipefail
S=$1 rev=$2 run=$3 zig=$4 trials=${5:-2}; shift 4; [ $# -gt 0 ] && shift || true
cd "$S"; rm -rf "lane-in-$rev"; mkdir "lane-in-$rev"; tar -xzf "zl4-184-$rev.tar.gz" -C "lane-in-$rev" test
date; free -m | sed -n 2p; df -h / | tail -1; cat /proc/loadavg
bash "lane-in-$rev/test/wire/udp_retention_lane.sh" "$zig" "$S/zl4-184-$rev.tar.gz" "$rev" "$S/$run" "$WANT_KERNEL" "$WANT_BOOT" "$trials" ${ARMS:+"$ARMS"}
