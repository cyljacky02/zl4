#!/usr/bin/env bash
# gate.sh RUNDIR BUILD MODE [gate args...] : run udp_gate.py on RUNDIR/BUILD/zig-out/bin/zl4.
# MODE shared: functional phases under the shared lab lock; exclusive: timing/pressure phases.
set -uo pipefail
R=$1; B=$2; MODE=$3; shift 3
cd "$R"
mkdir -p out
out=out/$B-$(uname -r)-$(date +%s).jsonl
lockflag=-s; [ "$MODE" = exclusive ] && lockflag=
flock $lockflag -w 900 /tmp/zl4-167-timing.lock \
  sudo -n GATE_TMP="$R/tmp" timeout 900 unshare -n python3 -IB "$R/udp_gate.py" \
    --binary "$R/$B/zig-out/bin/zl4" --label "$B" --out "$out" \
    --expect-kernel "$(uname -r)" --expect-boot-id "$(cat /proc/sys/kernel/random/boot_id)" \
    --expect-version "($B)" "$@"
rc=$?
echo "gate rc=$rc out=$out"
exit $rc
