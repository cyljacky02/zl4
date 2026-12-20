#!/usr/bin/env bash
# full.sh RUNDIR : the whole matrix on this guest. Selftest first (the gate's own controls),
# then every build: wire+refusal, then pressure, each under the exclusive lab lock (both use
# wall-clock windows).
set -uo pipefail
R=$1; cd "$R"
echo "# $(uname -a)"; echo "# boot_id $(cat /proc/sys/kernel/random/boot_id)"; echo "# python $(python3 --version)"
sha256sum udp_gate.py reference_relay.py selftest.py summarize.py gate.sh full.sh
for b in ${BUILDS:-dba2290 293dd2f trial}; do sha256sum "$b/zig-out/bin/zl4"; done
rm -rf selftest; mkdir -p selftest out
flock -w 900 /tmp/zl4-167-timing.lock python3 selftest.py "$R/selftest" 2>&1 | grep -v '^\s*$' | cut -c1-400
for b in ${BUILDS:-dba2290 293dd2f trial}; do
  bash gate.sh "$R" "$b" exclusive --phases wire,refusal --budget 500 > "out/wire-$b.log" 2>&1; tail -1 "out/wire-$b.log"
  bash gate.sh "$R" "$b" exclusive --phases pressure --budget 600 > "out/pressure-$b.log" 2>&1; tail -1 "out/pressure-$b.log"
done
