#!/bin/bash
# Runs in the z156-floor VM, from the worktree (read-only mount): everything the fix is judged on, on the kernel floor.
# Release build, the loopback matrix, established flows over a rate-limited veth link, a real DNS server, then
# floor_lane.sh: the repository's own lane accounting.
set -u
L=$LAB/logs; P=$LAB/probes
echo "# kernel=$(uname -r) zig=$(zig version) tree=$(git -C . rev-parse --short HEAD 2>/dev/null || echo worktree)+working-changes"
zig build --release -Dcommit=${COMMIT:-fix} -p ~/o/fix 2>&1 | tail -5
sudo python3 $P/udp_health_matrix.py ~/o/fix/bin/zl4 > $L/floor-6.12.115-fix-matrix.log 2>&1; echo "matrix exit=$?"
for how in closed silent; do sudo python3 $P/udp_flows_veth.py ~/o/fix/bin/zl4 $how --no-tcp --health-send; done > $L/floor-6.12.115-fix-flows-veth.log 2>&1; echo "flows exit=$?"
sudo python3 $P/dns_probe.py ~/o/fix/bin/zl4 > $L/floor-6.12.115-fix-dns.log 2>&1; echo "dns exit=$?"
bash $LAB/floor_lane.sh
