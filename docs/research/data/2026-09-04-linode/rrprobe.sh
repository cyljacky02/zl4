#!/bin/bash
# #45 probe, stated on the issue before it ran: the same rr c256 point, one
# invocation WITHOUT the mid-run ss sampler and one WITH it, zl4 nginx
# haproxy each, to test whether the 235-240 ms steady p99.9 is the rig's own
# sampler. Not rows of the rotation; the numbers are read only for that.
set -u
cd /root/zl4-bench
PROXY=$(cat /root/proxy)
export PROXY BACKENDS=12 LOADGENS=16 REPEATS=1
echo "=== rrprobe start $(date -u +%FT%TZ) boot=$(cat /proc/sys/kernel/random/boot_id)"
echo "--- A: SS_SAMPLES=0 ---"
WORKLOAD=rr CONNS=256 SECS=15 SS_SAMPLES=0 ORDER="zl4 nginx haproxy" bash threeway.sh 8 2>&1 | tee /root/logs/rrprobe-A-full.log | grep -E '^RESULT|!!|tcp_proxy|rr-split|boot'
echo "--- B: SS_SAMPLES=3 ---"
WORKLOAD=rr CONNS=256 SECS=15 SS_SAMPLES=3 ORDER="zl4 nginx haproxy" bash threeway.sh 8 2>&1 | tee /root/logs/rrprobe-B-full.log | grep -E '^RESULT|!!|tcp_proxy|rr-split|ss\[|boot'
echo "=== rrprobe done $(date -u +%FT%TZ)"
echo RRPROBE-DONE
