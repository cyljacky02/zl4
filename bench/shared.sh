#!/bin/bash
# Where does ADR-0002's missing 8% go? — the shared-state discriminator.
#
# The scaling sweep (bench/scale.sh) leaves ~8% of per-core throughput
# unaccounted for between one worker and four. The shared `upstream.ServerState`
# atomics are the obvious suspect but cannot obviously account for it: the
# workload is persistent connections, so those counters fire once per
# connection, not once per request. This script asks whether ANY shared state
# is responsible, before anyone spends time in `perf`.
#
# It runs the same offered load four ways at the same worker count. Each case
# puts exactly one proxy thread on each of cores 0..W-1, so the only thing that
# moves is what those threads share and how flows reach them:
#
#   joint      one zl4, W workers.       shared userspace state + one reuseport
#                                        group on one port.
#   reuseport  W zl4s, 1 worker each,    NO shared userspace state; still one
#              all on port 8400.         reuseport group on one port.
#              Since #175 a zl4 run claims its ports before binding, so
#              runs 2..W of this case are refused: it needs a binary from
#              before that change.
#   ports      W zl4s, 1 worker each,    NO shared userspace state, NO shared
#              on ports 8400..8400+W-1.  group. Generator i talks only to
#                                        worker i — a fixed, dedicated pair.
#   scatter    same W zl4s on W ports,   NO shared state, NO group, but flows
#              every generator spread     scattered across workers as the
#              across every port.         reuseport hash would scatter them.
#
# Read it as three comparisons, each isolating one thing:
#
#   joint vs reuseport   zl4's own shared state (ServerState atomics, and
#                        anything else workers in one process touch).
#   reuseport vs ports   the kernel's shared listener, CONFOUNDED with flow
#                        locality — splitting the port also gives every
#                        generator its own dedicated worker.
#   ports vs scatter     unpicks that confound. Same ports, same absence of a
#                        group, only the locality removed. If scatter falls
#                        back to reuseport, the cost was locality and not the
#                        group — which is the difference between ADR-0016's
#                        CBPF steering being able to recover it and not, since
#                        CBPF steers *within* a group and cannot remove one.
#
# If everything lands within noise, no shared state of either kind explains the
# 8% and it is environmental (loopback stack, LLC, softirq placement) — the
# cheap outcome, and the one worth ruling out first: it would mean the 8% is
# not zl4's to fix, and `perf record` would be chasing the host, not the proxy.
#
# `scatter` divides CONNS across W ports, so CONNS must be divisible by W or that
# one case silently gets less load than the others. The default 48 covers every
# power-of-two worker count up to 16, and an indivisible CONNS is refused.
#
# The split cases use `affinity off` plus `taskset` because zl4 pins worker i to
# cpu i — with one worker per process, every process would otherwise pin itself
# to cpu 0. The end state is the same: one proxy thread per dedicated core.
#
# Usage: bench/shared.sh [workers]        (default: WMAX, as in scale.sh)
#   ZL4=... BENCH=... CONF=... to override locations.
#   BACKENDS=n LOADGENS=n CONNS=n SIZE=n SECS=n REPEATS=n to override the load.
set -u

B=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$B/lib.sh"
ZL4=${ZL4:-$B/../zig-out/bin/zl4}
BENCH=${BENCH:-$B/bench}
CONF=${CONF:-$B/conf/zl4-scale.conf}

for f in "$ZL4" "$BENCH" "$CONF"; do
  [ -e "$f" ] || { echo "missing: $f" >&2; exit 1; }
done

NPROC=$(nproc)
WMAX=$(wmax_for "$NPROC")

W=${1:-$WMAX}
BACKENDS=${BACKENDS:-$WMAX}
LOADGENS=${LOADGENS:-$W}
SECS=${SECS:-15}
# 48, not 50, because `scatter` splits CONNS across W ports and an indivisible
# CONNS would quietly offer that one case less load than the others. 48 divides
# every power-of-two worker count up to 16.
CONNS=${CONNS:-48}
SIZE=${SIZE:-64}
REPEATS=${REPEATS:-3}

layout_init "$WMAX" "$BACKENDS" "$LOADGENS"

echo "=== environment ==="
uname -r
echo "cores: $NPROC"
echo "workers under test: $W"
echo "layout: proxy 0-$(( W - 1 ))  backends ${BE_CORE0}-$(( GEN_CORE0 - 1 ))  generators ${GEN_CORE0}-$(( NEEDED - 1 ))  spare $(( NPROC - NEEDED ))"
echo "load: ${LOADGENS} generators x ${CONNS} conns x ${SIZE}B, ${SECS}s, ${REPEATS} repeats per case"
[ "$NEEDED" -le "$NPROC" ] || echo "!! $NEEDED cores of roles on a $NPROC-core host: results will not be interpretable" >&2
[ "$W" -le "$WMAX" ] || echo "!! workers=$W exceeds WMAX=$WMAX; proxy threads will land on backend cores" >&2
case " ${ORDER:-joint reuseport ports scatter} " in
  *" scatter "*)
    [ $(( CONNS % W )) -eq 0 ] || {
      echo "!! CONNS=$CONNS is not divisible by W=$W: scatter would offer $(( (CONNS / W) * W ))" >&2
      echo "!! connections against $CONNS for every other case. Pick a divisible CONNS." >&2
      exit 1
    } ;;
esac
echo

sysctl -w net.core.somaxconn=16384 >/dev/null 2>&1
ulimit -n 65535 2>/dev/null

pids_jiffies() {
  local t=0 u s p
  for p in "$@"; do
    read -r u s < <(awk '{print $14, $15}' /proc/$p/stat 2>/dev/null)
    t=$(( t + ${u:-0} + ${s:-0} ))
  done
  echo $t
}

BE=()
for i in $(seq 0 $(( BACKENDS - 1 ))); do
  taskset -c $(( BE_CORE0 + i )) "$BENCH" server $(( 9500 + i )) >/dev/null 2>&1 &
  BE+=($!)
done
sleep 1

cleanup() { kill ${BE[@]} 2>/dev/null; pkill -x zl4 2>/dev/null; }
trap cleanup EXIT INT TERM

ZP=()

# Start the proxies for a case. $1 = joint|reuseport|ports|scatter
start_case() {
  local mode=$1 i port
  ZP=()
  case $mode in
    joint)
      # Confined to the same W cores the split cases get in total. zl4 runs a
      # main thread, a stats listener and a health checker besides its workers;
      # `taskset` in the split cases pins each process ENTIRELY to one core, so
      # those helpers land on the worker's own core. Without the same mask here,
      # joint's helpers would float across every idle core on the box and the
      # comparison would be W cores of proxy against W cores plus change.
      gen_conf "$CONF" "$W" "$BACKENDS" 8400 9700 on /tmp/zl4-sh-joint.conf
      taskset -c 0-$(( W - 1 )) "$ZL4" -c /tmp/zl4-sh-joint.conf >/tmp/zl4-sh-joint.log 2>&1 &
      ZP+=($!)
      ;;
    reuseport|ports|scatter)
      for i in $(seq 0 $(( W - 1 ))); do
        port=8400
        case $mode in ports|scatter) port=$(( 8400 + i ));; esac
        gen_conf "$CONF" 1 "$BACKENDS" "$port" $(( 9700 + i )) off /tmp/zl4-sh-$mode-$i.conf
        taskset -c "$i" "$ZL4" -c /tmp/zl4-sh-$mode-$i.conf >/tmp/zl4-sh-$mode-$i.log 2>&1 &
        ZP+=($!)
      done
      ;;
    *)
      # Without this an unrecognised ORDER word starts no proxy at all, and the
      # run that follows reports a number produced by nothing.
      echo "unknown case '$mode' (want joint|reuseport|ports|scatter)" >&2
      return 1
      ;;
  esac
  sleep 2
  for i in "${ZP[@]}"; do
    kill -0 "$i" 2>/dev/null || { echo "$mode: a zl4 failed to start"; cat /tmp/zl4-sh-$mode*.log; return 1; }
  done
}

# One measured run of an already-started case. Echoes "total p99 jiffies be gen".
measure() {
  local mode=$1 i port P=() U0 U1 BE0 BE1 GEN0 GEN1
  U0=$(pids_jiffies "${ZP[@]}")
  BE0=$(cpu_busy $BE_CORE0 $BACKENDS)
  GEN0=$(cpu_busy $GEN_CORE0 $LOADGENS)
  thread_snapshot "${ZP[@]}" > /tmp/sh-thr-$mode.0

  rm -f /tmp/sh-$mode-*.txt
  if [ "$mode" = scatter ]; then
    # Every generator spreads its connections over every port, so flows land on
    # workers as scattered as the reuseport hash makes them — but with no shared
    # reuseport group. This is what separates "the group costs something" from
    # "a fixed generator-to-worker pairing is what was really being measured".
    local p
    for i in $(seq 0 $(( LOADGENS - 1 ))); do
      for p in $(seq 0 $(( W - 1 ))); do
        taskset -c $(( GEN_CORE0 + i )) "$BENCH" rr $(( 8400 + p )) $(( CONNS / W )) $SIZE $SECS \
          >/tmp/sh-$mode-$i-$p.txt 2>&1 &
        P+=($!)
      done
    done
  else
    for i in $(seq 0 $(( LOADGENS - 1 ))); do
      port=8400
      [ "$mode" = ports ] && port=$(( 8400 + (i % W) ))
      taskset -c $(( GEN_CORE0 + i )) "$BENCH" rr "$port" $CONNS $SIZE $SECS >/tmp/sh-$mode-$i.txt 2>&1 &
      P+=($!)
    done
  fi
  wait ${P[@]}

  U1=$(pids_jiffies "${ZP[@]}")
  BE1=$(cpu_busy $BE_CORE0 $BACKENDS)
  GEN1=$(cpu_busy $GEN_CORE0 $LOADGENS)
  thread_snapshot "${ZP[@]}" > /tmp/sh-thr-$mode.1

  local TOTAL P99
  TOTAL=$(cat /tmp/sh-$mode-*.txt | awk '{for (i = 1; i < NF; i++) if ($(i+1) == "req/s") s += $i} END {printf "%.0f", s}')
  P99=$(cat /tmp/sh-$mode-*.txt | sed 's/.*p99=\([0-9]*\)us.*/\1/' | sort -n | tail -1)
  # Keep the field count fixed: a generator that produced no output would
  # otherwise shift every field the caller reads by one.
  echo "$TOTAL ${P99:-0} $(( U1 - U0 ))" \
       "$(( 100 * (BE1 - BE0) / (BACKENDS * SECS * 100) ))" \
       "$(( 100 * (GEN1 - GEN0) / (LOADGENS * SECS * 100) ))"
}

declare -A MEDIAN

run_case() {
  local mode=$1 r line totals=() best
  echo "--- $mode ---"
  start_case "$mode" || return 1

  for r in $(seq 1 $REPEATS); do
    line=$(measure "$mode")
    set -- $line
    echo "    run $r: total=$1 req/s  worst_p99=$2us  proxy=$3/$(( W * SECS * 100 )) jiffies ($(( 100 * $3 / (W * SECS * 100) ))%)  backends=$4%  gens=$5%"
    [ "$4" -ge 90 ] && echo "        !! backends saturated: not a proxy measurement"
    [ "$5" -ge 90 ] && echo "        !! generators saturated: offered load may be harness-bound"

    # The load reaches the workers differently in each case, so an uneven
    # spread here is the one artefact that could pass for a real result.
    local sp
    sp=$(thread_spread /tmp/sh-thr-$mode.0 /tmp/sh-thr-$mode.1 "$W")
    echo "        workers $sp"
    spread_is_uneven "$sp"
    case $? in
      0) echo "        !! uneven: this run is measuring the connection hash, not the proxy" ;;
      2) echo "        !! worker CPU snapshot failed: evenness unknown, do not trust this run" ;;
    esac

    totals+=("$1")
  done

  best=$(printf '%s\n' "${totals[@]}" | sort -n | awk '{a[NR]=$1} END {print a[int((NR+1)/2)]}')
  MEDIAN[$mode]=$best
  echo "    median total: $best req/s"
  # Machine-readable, for the round driver that averages out between-invocation
  # drift. Repeats inside one invocation share a process, a set of buffer
  # arenas and one NUMA placement, so their spread understates the real error
  # bar; only fresh invocations sample it.
  echo "RESULT $mode $best"

  kill ${ZP[@]} 2>/dev/null
  wait ${ZP[@]} 2>/dev/null
  sleep 1
  echo
}

echo "=== discriminator at $W workers ==="
# ORDER lets a driver rotate the cases between invocations. Anything that
# drifts over the life of the box — thermal state, page placement, a noisy
# neighbour — otherwise lands on whichever case always runs first and is
# indistinguishable from a property of that case.
for c in ${ORDER:-joint reuseport ports scatter}; do run_case "$c"; done

echo "=== verdict ==="
J=${MEDIAN[joint]:-0}
R=${MEDIAN[reuseport]:-0}
P=${MEDIAN[ports]:-0}
S=${MEDIAN[scatter]:-0}
printf 'joint      %8s req/s   (shared userspace state, shared reuseport group)\n' "$J"
printf 'reuseport  %8s req/s   %+.1f%% vs joint      <- zl4 shared state\n' "$R" "$(awk -v a="$J" -v b="$R" 'BEGIN {print (a ? (b - a) * 100 / a : 0)}')"
printf 'ports      %8s req/s   %+.1f%% vs reuseport  <- kernel shared listener\n' "$P" "$(awk -v a="$R" -v b="$P" 'BEGIN {print (a ? (b - a) * 100 / a : 0)}')"
[ "$S" != 0 ] && printf 'scatter    %8s req/s   %+.1f%% vs ports      <- cost of scattering flows, group removed\n' "$S" "$(awk -v a="$P" -v b="$S" 'BEGIN {print (a ? (b - a) * 100 / a : 0)}')"
echo
echo "A gap has to clear run-to-run spread to mean anything — compare it against"
echo "the spread of the individual runs above, not against zero. If neither gap"
echo "does, no shared state explains ADR-0002's 8% and the next suspect is the"
echo "environment, not zl4."
