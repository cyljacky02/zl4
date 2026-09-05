#!/bin/bash
# Issue #65 amended 4-vs-8-slot NIC sitting, issuecomment-5547175225.
set -u
cd /root/zl4-bench
PROXY=$(cat /root/proxy)
export PROXY BACKENDS=12 LOADGENS=16 REPEATS=1 BRACKET=zl4
export SOURCE_REV=593000f8401e5f3b81c713359f3f59eaece91644
export ZL4_S4=/root/zl4-bench/zl4-s4 ZL4_S8=/root/zl4-bench/zl4-s8
echo "=== sitting start $(date -u +%FT%TZ) commit=$SOURCE_REV boot=$(cat /proc/sys/kernel/random/boot_id) kernel=$(uname -r)"
WORKLOAD=bulk CONTENDERS="zl4zc zl4zc32 zl4zc32s8" ROUNDS=3 CONNS=4 BULK_MB=1024 SECS=15 SS_SAMPLES=0 FULL=/root/logs/tw-bulk-full.log bash threeway-rounds.sh 8 > /root/logs/tw-bulk.log 2>&1
status=$?
echo "=== bulk done $(date -u +%FT%TZ) status=$status"
[ "$status" = 0 ] && echo SIT-ALL-DONE
exit "$status"
