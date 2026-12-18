#!/bin/bash
# Runs in the z156-floor VM, from the worktree: the check form (TCP check= on every server) at default health
# timings, with three builds. `fix` and `base` are the release builds floor_fix.sh uses. `np` is a throwaway
# variant of the tree in which refused datagrams do not count towards ejection under the check form
# (nopassive_patch.py), built only to compare the two rules.
set -u
P=$LAB/probes
rm -rf ~/o/npsrc; mkdir -p ~/o/npsrc; cp -r src bench build.zig build.zig.zon ~/o/npsrc/
python3 $P/nopassive_patch.py ~/o/npsrc/src/udp.zig
(cd ~/o/npsrc && zig build --release -Dcommit=${COMMIT:-fix}-NOPASSIVE -p ~/o/np 2>&1 | tail -5)
for mode in "" both; do for b in fix np base; do python3 $P/check_default_timings.py ~/o/$b/bin/zl4 0.3 $mode 2>&1 | cut -c1-260; done; done
for b in fix np base; do python3 $P/check_default_timings.py ~/o/$b/bin/zl4 2.0 2>&1 | cut -c1-260; done
