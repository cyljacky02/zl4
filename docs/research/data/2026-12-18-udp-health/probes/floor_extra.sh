#!/bin/bash
# Runs in the z156-floor VM after floor_fix.sh: two checks that do not reuse its cases.
#  1. A TCP listener's health check on the build before the change and the build with it: it should not differ.
#  2. The established-flow case over veth with four workers instead of one.
set -u
L=$LAB/logs; P=$LAB/probes; X=${LOGPFX:-floor-6.12.115}
for b in base fix; do python3 $P/tcp_health_probe.py ~/o/$b/bin/zl4; done > $L/$X-tcp-health.log 2>&1; echo "tcp exit=$?"
for how in closed silent; do sudo python3 $P/udp_flows_veth.py ~/o/fix/bin/zl4 $how --no-tcp --health-send --workers 4; done > $L/$X-fix-flows-veth-4workers.log 2>&1; echo "flows4 exit=$?"
# 3. The checker's 256-probe cutoff, with a reviewer's probe: 255 and then 256 check targets that never answer
#    ahead of one that does. How many connections does the last one get?
(cd $P && sudo python3 -c "import checker_cap_probe as probes; [probes.cap_trial('$HOME/o/fix/bin/zl4', n) for n in (255, 256)]") > $L/$X-fix-probe-cap.log 2>&1; echo "cap exit=$?"
