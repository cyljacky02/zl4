#!/bin/bash
# Issue #65 first NIC reading of the slot counter, per issuecomment-5545952108.
set -u
cd /root/zl4-bench
PROXY=$(cat /root/proxy)
export PROXY BACKENDS=12 LOADGENS=16 REPEATS=1 BRACKET=zl4
echo "=== sitting start $(date -u +%FT%TZ) commit=5295ad8575ad3a88aa0b3c161d6ce72da39458de boot=$(cat /proc/sys/kernel/random/boot_id) kernel=$(uname -r)"
WORKLOAD=bulk CONTENDERS="zl4zc16 zl4zc32 zl4zc" ROUNDS=3 CONNS=4 BULK_MB=1024 SECS=15 FULL=/root/logs/tw-bulk-full.log bash threeway-rounds.sh 8 > /root/logs/tw-bulk.log 2>&1
echo "=== bulk done $(date -u +%FT%TZ)"
echo SIT-ALL-DONE
