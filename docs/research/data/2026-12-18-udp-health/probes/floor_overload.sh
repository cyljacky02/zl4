#!/bin/bash
# Runs in the VM, from the worktree: a wrong DOWN under overload (udp_overload.py), on the build with the change
# (`fix`) and on a throwaway variant in which sessions do not move (`nomove`: mutate.py move on a copy of
# src/udp.zig), then the UDP relay rate of the build before the change and the build with it (udp_rate.sh of the
# 2026-12-18 review validation), because the change adds a check to every relayed client datagram.
set -u
L=$LAB/logs; P=$LAB/probes; X=${LOGPFX:-floor-6.12.115}
rm -rf ~/o/nmsrc; mkdir -p ~/o/nmsrc; cp -r src bench build.zig build.zig.zon ~/o/nmsrc/
python3 $P/mutate.py ~/o/nmsrc/src/udp.zig move
(cd ~/o/nmsrc && zig build --release -Dcommit=${COMMIT:-fix}-NOMOVE -p ~/o/nomove 2>&1 | tail -5)
for shape in one all; do for b in fix nomove; do python3 $P/udp_overload.py ~/o/$b/bin/zl4 $shape; echo; done; done > $L/$X-overload.log 2>&1; echo "overload exit=$?"
command -v cc >/dev/null || sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends gcc libc6-dev >/dev/null 2>&1
bash docs/research/data/2026-12-18-review-validation/probes/udp_rate.sh ~/o/base/bin/zl4 ~/o/fix/bin/zl4 > $L/$X-udp-rate.log 2>&1; echo "rate exit=$?"
