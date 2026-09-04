#!/bin/bash
# Issue #65 first-NIC counter smoke, per issuecomment-5545952108.
set -uo pipefail
cd /root/zl4-bench
PROXY=$(cat /root/proxy)
export PROXY BACKENDS=12 LOADGENS=16 REPEATS=1
echo "=== smoke start $(date -u +%FT%TZ) commit=5295ad8575ad3a88aa0b3c161d6ce72da39458de boot=$(cat /proc/sys/kernel/random/boot_id) kernel=$(uname -r)"
WORKLOAD=bulk CONNS=4 BULK_MB=64 SECS=15 ORDER="zl4zc16 zl4zc32 zl4zc" bash threeway.sh 8 2>&1 \
  | tee /root/logs/smoke-full.log \
  | grep -E '^RESULT|!!|ops|tcp_|boot|kernel|scatter|cmdline|memlock|zero-copy|recv bundles|rep 1'
echo "=== smoke done $(date -u +%FT%TZ)"
echo SMOKE-DONE
