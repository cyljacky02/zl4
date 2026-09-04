#!/bin/bash
# One short invocation of every contender before the long runs: rr c48 for 4 s
# through all seven names (both zero-copy names must print their log line and
# stay zc-inert on rr), then a 64 MB bulk on zl4zc and zl4zcb — the first NIC
# reading of zerocopy_sends / zc_share / zc_copied / zc_enomem (#59 P1–P3).
set -u
cd /root/zl4-bench
PROXY=$(cat /root/proxy)
export PROXY BACKENDS=12 LOADGENS=16 REPEATS=1
echo "=== smoke start $(date -u +%FT%TZ) boot=$(cat /proc/sys/kernel/random/boot_id)"
echo "--- threeway smoke (rr c48, 4s) ---"
WORKLOAD=rr CONNS=48 SECS=4 SS_SAMPLES=2 ORDER="zl4 zl4zc zl4zcb zl4b nginx haproxy zl4last" bash threeway.sh 8 2>&1 | grep -E '^RESULT|!!|ops|tcp_|ss\[|boot|kernel|scatter|cmdline|memlock|recv bundles|zero-copy|rep 1'
echo "--- bulk smoke (zl4zc zl4zcb, 64MB) ---"
WORKLOAD=bulk CONNS=4 BULK_MB=64 SECS=15 ORDER="zl4zc zl4zcb" bash threeway.sh 8 2>&1 | grep -E '^RESULT|!!|ops|tcp_|zero-copy|recv bundles|rep 1'
echo "=== smoke done $(date -u +%FT%TZ)"
echo SMOKE-DONE
