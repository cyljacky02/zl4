#!/bin/bash
# zl4 over a real NIC — ADR-0002's third open question, and the measurement
# ADR-0016 has been deferring for.
#
# Runs ON the load host. The proxy is a second machine in the same datacentre on
# a VPC private network, driven over ssh through `bench/nic-proxy.sh`:
#
#   load host   backends + generators + this script
#   proxy host  zl4, and nothing else
#
# Why two hosts at all. Every sweep in this directory so far ran over loopback,
# which has no interrupt, no RSS hash and no driver. Three things follow, and
# they are the three this script exists to settle:
#
#   1. Whether the scaling result survives a NIC at all. Loopback delivers
#      packets on the sending core; a NIC delivers them wherever the hash and
#      the IRQ affinity say. That is a different machine from the proxy's point
#      of view, and ADR-0002 lists it as untested.
#
#   2. Where ADR-0002's per-core loss lives. That sweep showed the loss does not
#      track anything zl4's workers share, but does track the listening port:
#      W processes on W ports beat W processes in one reuseport group by 11.3%.
#      Removing the port removes the group AND gives each generator its own
#      dedicated worker, and loopback has no way to separate those. A NIC does:
#      pinning queue i's interrupt to CPU i makes flow locality something you
#      can switch on and off without touching the group.
#
#   3. What `SO_ATTACH_REUSEPORT_CBPF` is worth. Its program returns
#      `raw_smp_processor_id()`, so on loopback it steers by the sender's core
#      and measures nothing. Here it steers by the core that took the NIC
#      interrupt, which is the mechanism as designed.
#
# The four cases, at one worker count, same offered load, only the path from
# wire to worker moving:
#
#   baseline   one zl4, W workers, one reuseport group. NIC untuned: default
#              queue count, receive IRQs spread over every CPU. Reproducible
#              rather than realistic — irqbalance is stopped throughout, so
#              this is where the kernel leaves things, not where irqbalance
#              would drift them during a run.
#   affinity   same zl4, same group. RSS queues cut to W, queue i's interrupt
#              pinned to CPU i, XPS to match, RPS off. No zl4 change at all.
#   steer      same as `affinity`, plus the CBPF program: the kernel hands each
#              connection to the worker on the CPU that took its interrupt.
#   ports      W single-worker zl4s on W ports, generator i to port i. No group
#              and perfect locality — the loopback `ports` case, over a NIC.
#              NIC tuned exactly as `affinity` and `steer`, so the only thing
#              that changes between it and them is the group, not the hardware.
#
# Read as three comparisons:
#
#   baseline -> affinity   what free NIC tuning is worth. ADR-0016 calls this
#                          the largest free win on real hardware and lists it
#                          as untested. It needs no code, so it is the bar any
#                          code has to clear.
#   affinity -> steer      what CBPF steering buys ON TOP of the interrupts
#                          already being in the right place. This is the whole
#                          ADR-0016 question, and it is deliberately not
#                          measured against `baseline`: steering plus tuning
#                          beating an untuned box would credit steering with
#                          the tuning's win.
#   steer -> ports         whether the group itself still costs anything once
#                          locality is fixed. If they meet, the 11.3% was
#                          locality and steering recovers it inside a group.
#                          If `ports` still leads, the group mechanism costs
#                          something steering cannot reach.
#
# What this script cannot tell you. It reports one worker count per invocation,
# and the numbers from a single invocation understate the error bar: repeats
# inside one invocation share a process, pre-faulted arenas and one page
# placement. Loopback measured 8.2% within an invocation against −2.3% across
# six fresh ones. Drive it with `bench/nic-rounds.sh`, which resamples across
# fresh invocations and rotates the case order, and quote that spread.
#
# Usage: bench/nic.sh [workers]
#   PROXY=<vpc-ip>    required, the proxy host's VPC address
#   PROXY_SSH=<user@host>  ssh target for control traffic (default root@$PROXY)
#   SELF=<vpc-ip>     this host's VPC address (default: autodetected)
#   ORDER="..."       case order, for the rotation
#   BACKENDS=n LOADGENS=n CONNS=n SIZE=n SECS=n REPEATS=n
set -u

B=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$B/lib.sh"
BENCH=${BENCH:-$B/bench}
CONF=${CONF:-$B/conf/zl4-scale.conf}
SSH="ssh -o BatchMode=yes -o StrictHostKeyChecking=no"

: "${PROXY:?set PROXY to the VPC address of the proxy host}"
PROXY_SSH=${PROXY_SSH:-root@$PROXY}
RPROXY=${RPROXY:-/root/zl4-bench/nic-proxy.sh}

for f in "$BENCH" "$CONF"; do
  [ -e "$f" ] || { echo "missing: $f" >&2; exit 1; }
done

NPROC=$(nproc)
W=${1:-4}
# On the load host every core runs a backend or a generator, so the ceiling is
# half what a single-host sweep allows: the proxy's workers are on the other
# machine and cost nothing here.
BACKENDS=${BACKENDS:-$W}
LOADGENS=${LOADGENS:-$W}
SECS=${SECS:-15}
CONNS=${CONNS:-48}
SIZE=${SIZE:-64}
REPEATS=${REPEATS:-3}
ORDER=${ORDER:-"baseline affinity steer ports"}

# This host's VPC address: what the proxy's `server` lines must point at. Taken
# from the route to the proxy rather than guessed, because these hosts also have
# a public interface and pointing the backends at that one would send every
# relayed byte out through the internet-facing path and quietly measure it.
SELF=${SELF:-$(ip -o -4 route get "$PROXY" 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i+1)}')}
[ -n "${SELF:-}" ] || { echo "could not determine this host's address toward $PROXY; set SELF" >&2; exit 1; }

# Roles on THIS host: backends first, then generators. Nothing here is the
# proxy, so the layout starts at core 0.
layout_init 0 "$BACKENDS" "$LOADGENS"

echo "=== environment ==="
echo "load host  $(uname -r), $NPROC cores, vpc $SELF"
echo "proxy host $PROXY (control: $PROXY_SSH)"
IFACE=$($SSH "$PROXY_SSH" "bash $RPROXY iface $PROXY" 2>/dev/null | tr -d '\r')
[ -n "$IFACE" ] || { echo "could not determine the proxy's VPC interface" >&2; exit 1; }
$SSH "$PROXY_SSH" "bash $RPROXY info $IFACE" 2>&1 | sed 's/^/  /'
echo "workers under test: $W"
echo "layout (load host): backends ${BE_CORE0}-$(( GEN_CORE0 - 1 ))  generators ${GEN_CORE0}-$(( NEEDED - 1 ))  spare $(( NPROC - NEEDED ))"
echo "load: ${LOADGENS} generators x ${CONNS} conns x ${SIZE}B, ${SECS}s, ${REPEATS} repeats per case"
echo "order: $ORDER"
[ "$NEEDED" -le "$NPROC" ] || echo "!! $NEEDED cores of roles on a $NPROC-core host: results will not be interpretable" >&2
# Every case offers the same load — LOADGENS generators of CONNS connections —
# and only the path from wire to worker moves. `ports` is the one case that
# spreads those generators over W proxies rather than one, so an indivisible
# generator count would leave some proxies with more generators than others and
# make that case's number a property of the remainder.
[ $(( LOADGENS % W )) -eq 0 ] || { echo "!! LOADGENS=$LOADGENS is not divisible by W=$W: the ports case would load its proxies unevenly" >&2; exit 1; }
echo

ulimit -n 65535 2>/dev/null

# --- backends ---------------------------------------------------------------
# Bound to 0.0.0.0, not loopback: the proxy reaches them across the VPC.
BE=()
for i in $(seq 0 $(( BACKENDS - 1 ))); do
  taskset -c $(( BE_CORE0 + i )) "$BENCH" server "0.0.0.0:$(( 9500 + i ))" >/dev/null 2>&1 &
  BE+=($!)
done
sleep 1

cleanup() {
  kill ${BE[@]} 2>/dev/null
  $SSH "$PROXY_SSH" "bash $RPROXY stop nic" >/dev/null 2>&1
}
trap cleanup EXIT INT TERM

# Configs are generated here and copied over, so the proxy host holds no state
# this script did not put there this run.
gen_case_confs() {
  local mode=$1 tmp
  tmp=$(mktemp -d)
  if [ "$mode" = ports ]; then
    for i in $(seq 0 $(( W - 1 ))); do
      BE_HOST=$SELF gen_conf "$CONF" 1 "$BACKENDS" $(( 8400 + i )) $(( 9700 + i )) off "$tmp/nic-$i.conf"
    done
  else
    # `steer` is the same configuration as `affinity` plus one directive, so
    # that the only difference between those two cases is the BPF program.
    BE_HOST=$SELF gen_conf "$CONF" "$W" "$BACKENDS" 8400 9700 on "$tmp/nic.conf"
    [ "$mode" = steer ] && echo "reuseport_steer cpu" >> "$tmp/nic.conf"
  fi
  scp -q -o BatchMode=yes -o StrictHostKeyChecking=no "$tmp"/*.conf "$PROXY_SSH:/tmp/" 2>/dev/null
  rm -rf "$tmp"
}

# --- one measurement --------------------------------------------------------
run_once() {
  local mode=$1 rep=$2
  gen_case_confs "$mode"

  case "$mode" in
    baseline) $SSH "$PROXY_SSH" "bash $RPROXY untune $IFACE" >/dev/null 2>&1 ;;
    *)        $SSH "$PROXY_SSH" "bash $RPROXY tune $IFACE $W" >/dev/null 2>&1 ;;
  esac

  if [ "$mode" = ports ]; then
    $SSH "$PROXY_SSH" "bash $RPROXY startsplit nic $W /tmp/nic" >/dev/null || return 1
  else
    $SSH "$PROXY_SSH" "bash $RPROXY start nic /tmp/nic.conf $W" >/dev/null || return 1
  fi

  local BE0 GEN0 BE1 GEN1
  BE0=$(cpu_busy $BE_CORE0 $BACKENDS)
  GEN0=$(cpu_busy $GEN_CORE0 $LOADGENS)
  $SSH "$PROXY_SSH" "bash $RPROXY snap nic 0" >/dev/null

  local P=()
  rm -f /tmp/nic-rr-*.txt
  for i in $(seq 0 $(( LOADGENS - 1 ))); do
    # In `ports` each generator talks to its own proxy process, which is what
    # gives that case its locality; in the other three they all share one port
    # and the kernel decides which worker each connection reaches.
    local port=8400
    if [ "$mode" = ports ]; then port=$(( 8400 + (i % W) )); fi
    taskset -c $(( GEN_CORE0 + i )) "$BENCH" rr "$PROXY:$port" "$CONNS" "$SIZE" "$SECS" \
      >/tmp/nic-rr-$i.txt 2>&1 &
    P+=($!)
  done
  wait ${P[@]}

  $SSH "$PROXY_SSH" "bash $RPROXY snap nic 1" >/dev/null
  BE1=$(cpu_busy $BE_CORE0 $BACKENDS)
  GEN1=$(cpu_busy $GEN_CORE0 $LOADGENS)

  local REP
  REP=$($SSH "$PROXY_SSH" "bash $RPROXY report nic $W" 2>/dev/null)
  $SSH "$PROXY_SSH" "bash $RPROXY stop nic" >/dev/null 2>&1

  local TOTAL P99 ERRS BEPCT GENPCT
  TOTAL=$(cat /tmp/nic-rr-*.txt | awk '{for (i = 1; i < NF; i++) if ($(i+1) == "req/s") s += $i} END {printf "%.0f", s}')
  P99=$(cat /tmp/nic-rr-*.txt | sed -n 's/.*p99=\([0-9]*\)us.*/\1/p' | sort -n | tail -1)
  P99=${P99:-0}
  ERRS=$(cat /tmp/nic-rr-*.txt | sed -n 's/.*errors=\([0-9]*\).*/\1/p' | awk '{s += $1} END {print s + 0}')
  BEPCT=$(( 100 * (BE1 - BE0) / (BACKENDS * SECS * 100) ))
  GENPCT=$(( 100 * (GEN1 - GEN0) / (LOADGENS * SECS * 100) ))

  echo "RESULT $mode $TOTAL"
  echo "    rep $rep  total=$TOTAL req/s  worst_p99=${P99}us  errors=$ERRS"
  echo "$REP" | grep -E '^PROXYCPU' | awk '{printf "    proxy    %s/%s jiffies (%s%% of its cores) over %ss\n", $2, $3, $4, $5}'
  echo "$REP" | grep -E '^PROXYSPREAD' | sed 's/^PROXYSPREAD/    workers /'
  echo "$REP" | grep -E '^PROXYRX' | sed 's/^PROXYRX/    net_rx  /'
  echo "    backends ${BEPCT}% of ${BACKENDS} cores"
  echo "    gens     ${GENPCT}% of ${LOADGENS} cores"

  # The guards. Each one describes a run that produced a number meaning
  # something other than what the case name says.
  [ "$ERRS" -gt 0 ] && echo "        !! $ERRS errors: the run is not clean, do not aggregate it"
  [ "$BEPCT" -ge 90 ] && echo "        !! backends saturated: this is a backend measurement, not a proxy one"
  [ "$GENPCT" -ge 90 ] && echo "        !! generators saturated: offered load may be harness-bound"
  local SPREAD
  SPREAD=$(echo "$REP" | sed -n 's/^PROXYSPREAD //p')
  spread_is_uneven "$SPREAD"
  case $? in
    0) echo "        !! uneven: this run is measuring the connection hash, not the proxy" ;;
    2) echo "        !! worker CPU snapshot failed: evenness unknown, do not trust this run" ;;
  esac
  # On a NIC the bytes have to fit through the link, which loopback never had to
  # do. At 64B round trips this is far from the cap; the check exists so that a
  # larger SIZE cannot quietly turn this into a measurement of the wire.
  awk -v t="$TOTAL" -v s="$SIZE" 'BEGIN {
    gbps = t * s * 2 * 8 / 1e9
    if (gbps > 3) printf "        !! %.1f Gbps offered: approaching the link cap, not the proxy\n", gbps
  }'
  echo
}

for mode in $ORDER; do
  for r in $(seq 1 "$REPEATS"); do
    # A case that fails to start must not look like a case that scored nothing:
    # skip it loudly rather than emitting a RESULT line the aggregator averages.
    run_once "$mode" "$r" || echo "!! $mode rep $r failed to start; no RESULT emitted" >&2
  done
done
echo "=== done ==="
