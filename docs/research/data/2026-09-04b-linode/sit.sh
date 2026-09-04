#!/bin/bash
# The sitting, per issue #65's program comment (2026-09-04), on one 6.12 boot:
# (1) bulk — the threshold rows, zl4zc16 / zl4zc32 against the zl4zc reference;
# (2) rr c256 — #64's first rr-slow rows and #65 P6's inertness check for
# zl4zc32. zl4 first and last in every round as the drift bracket (P7). Runs
# on the load host under setsid.
set -u
cd /root/zl4-bench
PROXY=$(cat /root/proxy)
export PROXY BACKENDS=12 LOADGENS=16 REPEATS=1 BRACKET=zl4
echo "=== sitting start $(date -u +%FT%TZ) boot=$(cat /proc/sys/kernel/random/boot_id) kernel=$(uname -r)"
WORKLOAD=bulk CONTENDERS="zl4zc16 zl4zc32 zl4zc" ROUNDS=3 CONNS=4 BULK_MB=1024 SECS=15 FULL=/root/logs/tw-bulk-full.log bash threeway-rounds.sh 8 > /root/logs/tw-bulk.log 2>&1
echo "=== bulk done $(date -u +%FT%TZ)"
WORKLOAD=rr CONTENDERS="zl4zc32 nginx haproxy" ROUNDS=3 CONNS=256 SECS=15 SS_SAMPLES=3 FULL=/root/logs/tw-rr256-full.log bash threeway-rounds.sh 8 > /root/logs/tw-rr256.log 2>&1
echo "=== rr256 done $(date -u +%FT%TZ)"
echo SIT-ALL-DONE
