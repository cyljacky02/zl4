#!/bin/bash
# The sitting, per issue #59's body and its deviations comment, on one 6.12
# boot: (2) rr c256 — #45's split program with zl4zc as one contender (and
# #59's P9 guardrail); (3) bulk — #59's rows. zl4 first and last in every
# round as the drift bracket. Runs on the load host under setsid.
set -u
cd /root/zl4-bench
PROXY=$(cat /root/proxy)
export PROXY BACKENDS=12 LOADGENS=16 REPEATS=1 BRACKET=zl4
echo "=== sitting start $(date -u +%FT%TZ) boot=$(cat /proc/sys/kernel/random/boot_id) kernel=$(uname -r)"
WORKLOAD=rr   CONTENDERS="zl4zc nginx haproxy"          ROUNDS=3 CONNS=256 SECS=15 SS_SAMPLES=3 FULL=/root/logs/tw-rr256-full.log bash threeway-rounds.sh 8 > /root/logs/tw-rr256.log 2>&1
echo "=== rr256 done $(date -u +%FT%TZ)"
WORKLOAD=bulk CONTENDERS="zl4zc zl4zcb zl4b haproxy"    ROUNDS=4 CONNS=4 BULK_MB=1024 SECS=15  FULL=/root/logs/tw-bulk-full.log  bash threeway-rounds.sh 8 > /root/logs/tw-bulk.log 2>&1
echo "=== bulk done $(date -u +%FT%TZ)"
echo SIT-ALL-DONE
