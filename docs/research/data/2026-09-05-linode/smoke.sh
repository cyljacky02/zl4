#!/bin/bash
# Issue #65 amended 4-vs-8-slot NIC smoke, issuecomment-5547175225.
set -uo pipefail
cd /root/zl4-bench
PROXY=$(cat /root/proxy)
export PROXY BACKENDS=12 LOADGENS=16 REPEATS=1
export SOURCE_REV=593000f8401e5f3b81c713359f3f59eaece91644
export ZL4_S4=/root/zl4-bench/zl4-s4 ZL4_S8=/root/zl4-bench/zl4-s8
echo "=== smoke start $(date -u +%FT%TZ) commit=$SOURCE_REV boot=$(cat /proc/sys/kernel/random/boot_id) kernel=$(uname -r)"
WORKLOAD=bulk CONNS=4 BULK_MB=64 SECS=15 SS_SAMPLES=0 ORDER="zl4zc zl4zc32 zl4zc32s8" bash threeway.sh 8 2>&1 \
  | tee /root/logs/smoke-full.log \
  | grep -E '^RESULT|!!|ops|tcp_|boot|kernel|scatter|cmdline|memlock|source|artifacts|zero-copy|recv bundles|rep 1'
status=${PIPESTATUS[0]}
echo "=== smoke done $(date -u +%FT%TZ) status=$status"
[ "$status" = 0 ] && echo SMOKE-DONE
exit "$status"
