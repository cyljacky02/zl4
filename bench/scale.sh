#!/bin/bash
# zl4 multi-core scaling sweep — the measurement behind ADR-0002.
#
# Needs a host with noticeably more cores than the proxy will use. Every role
# gets its own dedicated core, because `bench` is single-threaded: one generator
# process applies exactly one core of load, so a single generator measures the
# harness rather than the proxy. That mistake is what made the first CI numbers
# uninterpretable.
#
# The layout is derived from `nproc`, and is held CONSTANT across every case in
# the sweep so that only the worker count moves:
#
#   cores 0 .. W-1               zl4 workers  (`affinity on` pins worker i to cpu i)
#   cores WMAX .. +BACKENDS-1    echo backends
#   next LOADGENS cores          load generators, throughput summed
#   whatever is left             the OS
#
# WMAX is the largest power of two that leaves room for one backend and one
# generator per worker plus headroom, i.e. the largest W with 3*W <= nproc. On
# the 16-vCPU host of the original ADR-0002 run that reproduces its exact
# layout (4/4/4 + 4 spare); on a 32-vCPU host it gives 8/8/8 + 8 spare.
#
# The backend and generator counts scale with WMAX rather than staying at four,
# because four single-threaded echo servers become the bottleneck well before
# eight workers saturate. Each case prints the utilisation of all three core
# groups: the sweep only measures *proxy* capacity if the proxy is saturated
# and the backends and generators are not.
#
# Note when comparing against an older sweep: offered load is held constant
# across cases *within* a run, so a run with WMAX=8 offers 8 generators of load
# even to the 1-worker case. Its absolute numbers are therefore not comparable
# to a WMAX=4 run's; the scaling ratios within one run are.
#
# Usage: bench/scale.sh [workers ...]     (default: powers of two up to WMAX)
#   ZL4=/path/to/zl4  BENCH=/path/to/bench  to override binary locations.
#   BACKENDS=n  LOADGENS=n  CONNS=n  SIZE=n  SECS=n  to override the load.
set -u

B=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ZL4=${ZL4:-$B/../zig-out/bin/zl4}
BENCH=${BENCH:-$B/bench}
CONF=${CONF:-$B/conf/zl4-scale.conf}

for f in "$ZL4" "$BENCH" "$CONF"; do
  [ -e "$f" ] || { echo "missing: $f" >&2; exit 1; }
done

NPROC=$(nproc)

# Largest power of two W with 3*W <= nproc.
WMAX=1
while [ $(( WMAX * 2 * 3 )) -le "$NPROC" ]; do WMAX=$(( WMAX * 2 )); done

BACKENDS=${BACKENDS:-$WMAX}
LOADGENS=${LOADGENS:-$WMAX}
SECS=${SECS:-15}
CONNS=${CONNS:-50}
SIZE=${SIZE:-64}

BE_CORE0=$WMAX
GEN_CORE0=$(( BE_CORE0 + BACKENDS ))
NEEDED=$(( GEN_CORE0 + LOADGENS ))

# Default sweep: powers of two up to WMAX.
if [ $# -gt 0 ]; then
  CASES="$*"
else
  CASES=""
  W=1
  while [ "$W" -le "$WMAX" ]; do CASES="$CASES $W"; W=$(( W * 2 )); done
fi

echo "=== environment ==="
uname -r
echo "cores: $NPROC"
echo "layout: workers 0-$(( WMAX - 1 ))  backends ${BE_CORE0}-$(( GEN_CORE0 - 1 ))  generators ${GEN_CORE0}-$(( NEEDED - 1 ))  spare $(( NPROC - NEEDED ))"
echo "cases:${CASES}"

if [ "$NEEDED" -gt "$NPROC" ]; then
  echo
  echo "!! $NEEDED cores of roles on a $NPROC-core host: roles will share cores and the" >&2
  echo "!! result will not be interpretable. Use a bigger host, or lower BACKENDS/LOADGENS." >&2
fi
for W in $CASES; do
  [ "$W" -le "$WMAX" ] || echo "!! workers=$W exceeds WMAX=$WMAX; its workers will land on backend cores" >&2
done
echo

sysctl -w net.core.somaxconn=16384 >/dev/null 2>&1
ulimit -n 65535 2>/dev/null

# Busy jiffies summed over cores [$1, $1+$2), from /proc/stat. Used instead of
# per-process accounting for the backends and generators because they come and
# go: what matters is whether those cores were pegged, not which pid did it.
cpu_busy() {
  local first=$1 n=$2
  awk -v first="$first" -v n="$n" '
    /^cpu[0-9]/ {
      c = substr($1, 4) + 0
      if (c >= first && c < first + n) {
        s = 0; for (j = 2; j <= NF; j++) s += $j
        total += s - $5 - $6          # minus idle and iowait
      }
    }
    END { print total + 0 }
  ' /proc/stat
}

# Write a scale config with $1 workers, $2 backends and max_conns scaled so that
# every case gives each worker the same per-worker connection capacity (the
# `max_conns` directive is a whole-process budget, divided across workers).
gen_conf() {
  local w=$1 nb=$2 out=$3
  awk -v w="$w" -v nb="$nb" '
    /^workers /   { print "workers " w; next }
    /^max_conns / { print "max_conns " ($2 * w); next }
    /^[[:space:]]*server 127\.0\.0\.1:/ {
      if (!seen) {
        for (i = 0; i < nb; i++) printf "    server 127.0.0.1:%d\n", 9500 + i
        seen = 1
      }
      next
    }
    { print }
  ' "$CONF" > "$out"
}

BE=()
for i in $(seq 0 $(( BACKENDS - 1 ))); do
  taskset -c $(( BE_CORE0 + i )) "$BENCH" server $(( 9500 + i )) >/dev/null 2>&1 &
  BE+=($!)
done
sleep 1

cleanup() { kill ${BE[@]} 2>/dev/null; pkill -x zl4 2>/dev/null; }
trap cleanup EXIT INT TERM

run_case() {
  local W=$1
  gen_conf "$W" "$BACKENDS" /tmp/zl4-scale-$W.conf

  "$ZL4" -c /tmp/zl4-scale-$W.conf >/tmp/zl4-$W.log 2>&1 &
  local ZP=$!
  sleep 2
  kill -0 $ZP 2>/dev/null || { echo "workers=$W: zl4 failed to start"; cat /tmp/zl4-$W.log; return 1; }

  read U0 S0 < <(awk '{print $14, $15}' /proc/$ZP/stat)
  local BE0 GEN0
  BE0=$(cpu_busy $BE_CORE0 $BACKENDS)
  GEN0=$(cpu_busy $GEN_CORE0 $LOADGENS)

  local P=()
  rm -f /tmp/rr-$W-*.txt
  for i in $(seq 0 $(( LOADGENS - 1 ))); do
    taskset -c $(( GEN_CORE0 + i )) "$BENCH" rr 8400 $CONNS $SIZE $SECS >/tmp/rr-$W-$i.txt 2>&1 &
    P+=($!)
  done
  wait ${P[@]}

  read U1 S1 < <(awk '{print $14, $15}' /proc/$ZP/stat)
  local BE1 GEN1
  BE1=$(cpu_busy $BE_CORE0 $BACKENDS)
  GEN1=$(cpu_busy $GEN_CORE0 $LOADGENS)

  local TOTAL P99 USED CEIL BEPCT GENPCT
  TOTAL=$(cat /tmp/rr-$W-*.txt | awk '{for (i = 1; i < NF; i++) if ($(i+1) == "req/s") s += $i} END {printf "%.0f", s}')
  P99=$(cat /tmp/rr-$W-*.txt | sed 's/.*p99=\([0-9]*\)us.*/\1/' | sort -n | tail -1)
  USED=$(( (U1 - U0) + (S1 - S0) ))
  CEIL=$(( W * SECS * 100 ))
  BEPCT=$(( 100 * (BE1 - BE0) / (BACKENDS * SECS * 100) ))
  GENPCT=$(( 100 * (GEN1 - GEN0) / (LOADGENS * SECS * 100) ))

  echo "workers=$W  total=$TOTAL req/s  worst_p99=${P99}us"
  echo "    proxy    ${USED}/${CEIL} jiffies ($(( 100 * USED / CEIL ))% of its cores)"
  echo "    backends ${BEPCT}% of ${BACKENDS} cores"
  echo "    gens     ${GENPCT}% of ${LOADGENS} cores"
  [ "$BEPCT" -ge 90 ] && echo "    !! backends saturated: this is a backend measurement, not a proxy one"
  [ "$GENPCT" -ge 90 ] && echo "    !! generators saturated: offered load may be harness-bound"
  cat /tmp/rr-$W-*.txt | sed 's/^/    /'

  kill $ZP 2>/dev/null
  wait $ZP 2>/dev/null
  sleep 1
  echo
}

echo "=== sweep: ${LOADGENS} generators x ${CONNS} conns x ${SIZE}B, ${SECS}s per case ==="
for W in $CASES; do run_case $W; done
echo "=== done ==="
