#!/bin/bash
# zl4 multi-core scaling sweep — the measurement behind ADR-0002.
#
# Needs a host with noticeably more cores than the proxy will use. Every role
# gets its own dedicated core, because `bench` is single-threaded: one generator
# process applies exactly one core of load, so a single generator measures the
# harness rather than the proxy. That mistake is what made the first CI numbers
# uninterpretable.
#
#   cores 0..W-1     zl4 workers (affinity on pins worker i to cpu i)
#   cores 4-7        echo backends
#   cores 8-11       load generators, throughput summed
#   cores 12+        left to the OS
#
# The offered load is held constant across cases; only the worker count moves.
# Read the proxy's jiffies against the ceiling printed for each case: the
# comparison only measures proxy capacity if the proxy is saturated throughout.
#
# Usage: bench/scale.sh [workers ...]     (default: 1 2 4)
#   ZL4=/path/to/zl4  BENCH=/path/to/bench  to override binary locations.
set -u

B=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ZL4=${ZL4:-$B/../zig-out/bin/zl4}
BENCH=${BENCH:-$B/bench}
CONF=${CONF:-$B/conf/zl4-scale.conf}

for f in "$ZL4" "$BENCH" "$CONF"; do
  [ -e "$f" ] || { echo "missing: $f" >&2; exit 1; }
done

CASES=${@:-1 2 4}
LOADGENS=4
SECS=15
CONNS=50
SIZE=64

echo "=== environment ==="
uname -r
echo "cores: $(nproc)"
echo

sysctl -w net.core.somaxconn=16384 >/dev/null 2>&1
ulimit -n 65535 2>/dev/null

BE=()
for i in 0 1 2 3; do
  taskset -c $((4 + i)) "$BENCH" server $((9500 + i)) >/dev/null 2>&1 &
  BE+=($!)
done
sleep 1

cleanup() { kill ${BE[@]} 2>/dev/null; pkill -x zl4 2>/dev/null; }
trap cleanup EXIT INT TERM

run_case() {
  local W=$1
  sed "s/^workers .*/workers $W/" "$CONF" > /tmp/zl4-scale-$W.conf

  "$ZL4" -c /tmp/zl4-scale-$W.conf >/tmp/zl4-$W.log 2>&1 &
  local ZP=$!
  sleep 2
  kill -0 $ZP 2>/dev/null || { echo "workers=$W: zl4 failed to start"; cat /tmp/zl4-$W.log; return 1; }

  read U0 S0 < <(awk '{print $14, $15}' /proc/$ZP/stat)

  local P=()
  rm -f /tmp/rr-$W-*.txt
  for i in $(seq 0 $((LOADGENS - 1))); do
    taskset -c $((8 + i)) "$BENCH" rr 8400 $CONNS $SIZE $SECS >/tmp/rr-$W-$i.txt 2>&1 &
    P+=($!)
  done
  wait ${P[@]}

  read U1 S1 < <(awk '{print $14, $15}' /proc/$ZP/stat)

  local TOTAL P99 USED CEIL
  TOTAL=$(cat /tmp/rr-$W-*.txt | awk '{for (i = 1; i < NF; i++) if ($(i+1) == "req/s") s += $i} END {printf "%.0f", s}')
  P99=$(cat /tmp/rr-$W-*.txt | sed 's/.*p99=\([0-9]*\)us.*/\1/' | sort -n | tail -1)
  USED=$(( (U1 - U0) + (S1 - S0) ))
  CEIL=$(( W * SECS * 100 ))

  echo "workers=$W  total=$TOTAL req/s  worst_p99=${P99}us  cpu=${USED}/${CEIL} jiffies ($((100 * USED / CEIL))% of its cores)"
  cat /tmp/rr-$W-*.txt | sed 's/^/    /'

  kill $ZP 2>/dev/null
  wait $ZP 2>/dev/null
  sleep 1
  echo
}

echo "=== sweep: ${LOADGENS} generators x ${CONNS} conns x ${SIZE}B, ${SECS}s per case ==="
for W in $CASES; do run_case $W; done
echo "=== done ==="
