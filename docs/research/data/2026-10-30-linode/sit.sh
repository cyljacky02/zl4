#!/bin/bash
# Issue 77 NIC payoff sitting, contract docs/research/2026-10-29-zero-copy-nic-payoff-contract.md section 4 step 3.
set -u
cd /root/zl4-bench
PROXY=$(cat /root/proxy)
export PROXY BACKENDS=12 LOADGENS=16 REPEATS=1 BRACKET=zl4
export SOURCE_REV=c3881fffb5f08ee12eca715fba16e018d9e7cb70
export ZL4_S4=/root/zl4-bench/zl4-s4 ZL4_S8=/root/zl4-bench/zl4-s8
export BOOT_LOAD=$(cat /root/boot-load) BOOT_PROXY=$(cat /root/boot-proxy)
echo "=== sitting start $(date -u +%FT%TZ) commit=$SOURCE_REV boot=$(cat /proc/sys/kernel/random/boot_id) kernel=$(uname -r)"
WORKLOAD=bulk CONTENDERS="zl4zc zl4zcs8 zl4zc32s8" PAIRS="zl4zc:zl4zcs8 zl4zc:zl4zc32s8" ROUNDS=3 CONNS=4 BULK_MB=1024 SECS=15 SS_SAMPLES=0 FULL=/root/logs/tw-bulk-full.log bash threeway-rounds.sh 8 > /root/logs/tw-bulk.log 2>&1
status=$?
echo "=== bulk done $(date -u +%FT%TZ) status=$status"
[ "$status" = 0 ] && echo SIT-ALL-DONE
exit "$status"
