#!/bin/bash
# The three-way: zl4 vs nginx (stream) vs haproxy (mode tcp), over a NIC.
# Runs on the LOAD host, like bench/nic.sh, and reuses its proxy-side control
# script; the contender is the case. Issue #40 holds the ground rules and the
# predictions; drive it through bench/threeway-rounds.sh, not directly, for
# the same fresh-invocation reason nic.sh is driven through nic-rounds.sh.
#
# Fairness is construction, not intent:
#   - same proxy box, same core budget: every contender is masked to cores
#     0..W-1 by nic-proxy.sh (`start` for zl4, `startproc` for the others),
#     with per-worker pinning inside the mask (zl4 `affinity on`, nginx
#     `worker_cpu_affinity auto`, haproxy `cpu-map`)
#   - same NIC state: swreset + driverdefault before EVERY run, so no
#     contender inherits another's leftovers and none is hand-tuned
#   - same backends, same generator layout, same knob parity — the config
#     templates (bench/conf/*-threeway.*) document the mapping knob by knob
#   - one contender at a time, rotated by the caller across invocations
#
# Usage: threeway.sh [workers]     PROXY=<vpc-ip> required.
#   WORKLOAD=rr|churn|bulk   what the generators run (default rr)
#   ORDER="zl4 nginx haproxy"  contenders, in the order run this invocation
#   CONNS=n     connections per generator (rr, churn, bulk alike)
#   SIZE=n      rr payload bytes
#   BULK_MB=n   bulk bytes per generator, in MB — size it so a run lasts
#               about SECS at the throughput you expect
#   SECS=n REPEATS=n BACKENDS=n LOADGENS=n   as in nic.sh
set -u

B=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$B/lib.sh"
BENCH=${BENCH:-$B/bench}
CONF=${CONF:-$B/conf/zl4-scale.conf}
NGXT=${NGXT:-$B/conf/nginx-threeway.conf}
HAPT=${HAPT:-$B/conf/haproxy-threeway.cfg}
SSH="ssh -o BatchMode=yes -o StrictHostKeyChecking=no"

: "${PROXY:?set PROXY to the VPC address of the proxy host}"
PROXY_SSH=${PROXY_SSH:-root@$PROXY}
RPROXY=${RPROXY:-/root/zl4-bench/nic-proxy.sh}
RPROBE=${RPROBE:-/root/zl4-bench/nic-probe.sh}

for f in "$BENCH" "$CONF" "$NGXT" "$HAPT"; do
  [ -e "$f" ] || { echo "missing: $f" >&2; exit 1; }
done

NPROC=$(nproc)
W=${1:-8}
case "$W" in ''|*[!0-9]*) echo "workers must be a positive integer, got '$W'" >&2; exit 1 ;; esac
[ "$W" -ge 1 ] || { echo "workers must be at least 1, got $W" >&2; exit 1; }
BACKENDS=${BACKENDS:-$W}
LOADGENS=${LOADGENS:-$W}
for v in BACKENDS LOADGENS; do
  eval "n=\$$v"
  case "$n" in ''|*[!0-9]*) echo "$v must be a positive integer, got '$n'" >&2; exit 1 ;; esac
  [ "$n" -ge 1 ] || { echo "$v must be at least 1, got $n" >&2; exit 1; }
done
WORKLOAD=${WORKLOAD:-rr}
case "$WORKLOAD" in rr|churn|bulk) ;; *) echo "WORKLOAD must be rr, churn or bulk, got '$WORKLOAD'" >&2; exit 1 ;; esac
SECS=${SECS:-15}
CONNS=${CONNS:-48}
SIZE=${SIZE:-64}
BULK_MB=${BULK_MB:-256}
REPEATS=${REPEATS:-3}
ORDER=${ORDER:-"zl4 nginx haproxy"}
for m in $ORDER; do
  case "$m" in zl4|nginx|haproxy) ;; *) echo "unknown contender '$m' in ORDER" >&2; exit 1 ;; esac
done

SELF=${SELF:-$(ip -o -4 route get "$PROXY" 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i+1)}')}
[ -n "${SELF:-}" ] || { echo "could not determine this host's address toward $PROXY; set SELF" >&2; exit 1; }

layout_init 0 "$BACKENDS" "$LOADGENS"

echo "=== environment ==="
echo "load host  $(uname -r), $NPROC cores, vpc $SELF"
IFACE=$($SSH "$PROXY_SSH" "bash $RPROXY iface $PROXY") || { echo "cannot resolve proxy iface" >&2; exit 1; }
$SSH "$PROXY_SSH" "bash $RPROXY info $IFACE" | sed 's/^/proxy      /'
# The versions beside every number they produce. `nginx -v` and `haproxy -v`
# print to stderr and stdout respectively; capture both.
$SSH "$PROXY_SSH" "nginx -v 2>&1 | head -1; haproxy -v 2>&1 | head -1" | sed 's/^/contender  /'
echo "layout (load host): backends ${BE_CORE0}-$(( GEN_CORE0 - 1 ))  generators ${GEN_CORE0}-$(( NEEDED - 1 ))  spare $(( NPROC - NEEDED ))"
echo "load: $WORKLOAD, ${LOADGENS} generators x ${CONNS} conns, ${SECS}s, ${REPEATS} repeats per contender"
layout_check "$NPROC" "$W" "$W"
echo

ulimit -n 65535 2>/dev/null
sysctl -w net.core.somaxconn=16384 >/dev/null 2>&1

# --- backends ----------------------------------------------------------------
BE=()
for i in $(seq 0 $(( BACKENDS - 1 ))); do
  taskset -c $(( BE_CORE0 + i )) "$BENCH" server "0.0.0.0:$(( 9500 + i ))" >/dev/null 2>&1 &
  BE+=($!)
done
sleep 1

cleanup() {
  kill "${BE[@]}" 2>/dev/null
  $SSH "$PROXY_SSH" "bash $RPROXY stop tw" >/dev/null 2>&1
}
trap cleanup EXIT INT TERM

# --- configs, generated here and copied over ---------------------------------
# The zl4 config goes through gen_conf like every other sweep. The nginx and
# haproxy templates get the same treatment in miniature: the parallelism knob
# and the server list are rewritten, nothing else — the templates stay the
# description of what runs.
gen_nginx() { # W OUT
  awk -v w="$1" -v nb="$BACKENDS" -v be="$SELF" '
    /^worker_processes / { print "worker_processes " w ";"; next }
    /^[[:space:]]*server 127\.0\.0\.1:9500;/ {
      for (i = 0; i < nb; i++) printf "        server %s:%d;\n", be, 9500 + i
      next
    }
    { print }
  ' "$NGXT" > "$2"
}
gen_haproxy() { # W OUT
  awk -v w="$1" -v nb="$BACKENDS" -v be="$SELF" '
    /^[[:space:]]*nbthread / { print "    nbthread " w; next }
    /^[[:space:]]*cpu-map /  { printf "    cpu-map auto:1/1-%d 0-%d\n", w, w - 1; next }
    /^[[:space:]]*maxconn /  { print "    maxconn " (20000 * w); next }
    /^[[:space:]]*server s0 / {
      for (i = 0; i < nb; i++) printf "    server s%d %s:%d\n", i, be, 9500 + i
      next
    }
    { print }
  ' "$HAPT" > "$2"
}

TMP=$(mktemp -d)
BE_HOST=$SELF gen_conf "$CONF" "$W" "$BACKENDS" 8400 9700 on "$TMP/threeway-zl4.conf"
gen_nginx "$W" "$TMP/threeway-nginx.conf"
gen_haproxy "$W" "$TMP/threeway-haproxy.cfg"
scp -q -o BatchMode=yes -o StrictHostKeyChecking=no "$TMP"/threeway-* "$PROXY_SSH:/tmp/" || { echo "scp of configs failed" >&2; exit 1; }
rm -rf "$TMP"

stop_proxy() { $SSH "$PROXY_SSH" "bash $RPROXY stop tw" >/dev/null 2>&1; }

# --- one measurement ---------------------------------------------------------
run_once() {
  local mode=$1 rep=$2

  # Every run starts from the same NIC state, whoever ran before it.
  $SSH "$PROXY_SSH" "bash $RPROXY swreset $IFACE" >/dev/null 2>&1 \
    || { echo "    !! $mode: swreset failed on $IFACE — dropping this run" >&2; return 1; }
  $SSH "$PROXY_SSH" "bash $RPROBE driverdefault $IFACE" >/dev/null 2>&1 \
    || { echo "    !! $mode: driverdefault failed on $IFACE — dropping this run" >&2; return 1; }

  case "$mode" in
    zl4)     $SSH "$PROXY_SSH" "bash $RPROXY start tw /tmp/threeway-zl4.conf $W" >/dev/null || return 1 ;;
    nginx)   $SSH "$PROXY_SSH" "bash $RPROXY startproc tw $W nginx -c /tmp/threeway-nginx.conf" >/dev/null || return 1 ;;
    haproxy) $SSH "$PROXY_SSH" "bash $RPROXY startproc tw $W haproxy -f /tmp/threeway-haproxy.cfg -db" >/dev/null || return 1 ;;
  esac

  # One tiny end-to-end exchange before the clock starts: a contender that is
  # up but not relaying would otherwise spend a whole measurement producing
  # zeros and a plausible-looking CPU line.
  if ! timeout 10 "$BENCH" rr "$PROXY:8400" 1 64 1 >/dev/null 2>&1; then
    echo "    !! $mode: smoke test failed — dropping this run" >&2
    stop_proxy; return 1
  fi

  local BE0 GEN0 BE1 GEN1
  BE0=$(cpu_busy $BE_CORE0 $BACKENDS)
  GEN0=$(cpu_busy $GEN_CORE0 $LOADGENS)
  $SSH "$PROXY_SSH" "bash $RPROXY snap tw 0 $W $IFACE" >/dev/null || { stop_proxy; return 1; }

  # Bounded, all of them: rr and churn end themselves after SECS and bulk ends
  # at its byte count, but the bound is on the process under test and a hung
  # generator would otherwise hang the harness (the workflow-hang lesson).
  # An overrun is a FINDING, reported by the missing-output guard below.
  local BOUND=$(( SECS * 10 + 60 ))
  local P=()
  rm -f /tmp/tw-gen-*.txt
  for i in $(seq 0 $(( LOADGENS - 1 ))); do
    case "$WORKLOAD" in
      rr)    timeout "$BOUND" taskset -c $(( GEN_CORE0 + i )) "$BENCH" rr "$PROXY:8400" "$CONNS" "$SIZE" "$SECS" >/tmp/tw-gen-$i.txt 2>&1 & ;;
      churn) timeout "$BOUND" taskset -c $(( GEN_CORE0 + i )) "$BENCH" churn "$PROXY:8400" "$CONNS" "$SECS" >/tmp/tw-gen-$i.txt 2>&1 & ;;
      bulk)  timeout "$BOUND" taskset -c $(( GEN_CORE0 + i )) "$BENCH" bulk "$PROXY:8400" "$CONNS" $(( BULK_MB * 1024 * 1024 )) >/tmp/tw-gen-$i.txt 2>&1 & ;;
    esac
    P+=($!)
  done
  wait "${P[@]}"

  $SSH "$PROXY_SSH" "bash $RPROXY snap tw 1 $W $IFACE" >/dev/null || { stop_proxy; return 1; }
  BE1=$(cpu_busy $BE_CORE0 $BACKENDS)
  GEN1=$(cpu_busy $GEN_CORE0 $LOADGENS)

  local REP
  REP=$($SSH "$PROXY_SSH" "bash $RPROXY report tw $W" 2>/dev/null) || { stop_proxy; return 1; }
  stop_proxy

  # Every generator must have produced its result line; a timed-out or crashed
  # one is missing evidence, not a zero, and the run is dropped as a FINDING.
  local UNIT DONE VALUE P99 ERRS
  case "$WORKLOAD" in
    rr)    UNIT="req/s" ;;
    churn) UNIT="conn/s" ;;
    bulk)  UNIT="MB/s" ;;
  esac
  DONE=$(grep -l " $UNIT" /tmp/tw-gen-*.txt 2>/dev/null | wc -l)
  if [ "$DONE" -ne "$LOADGENS" ]; then
    echo "    !! FINDING $mode/$WORKLOAD: only $DONE of $LOADGENS generators finished inside ${BOUND}s — run dropped" >&2
    return 1
  fi
  VALUE=$(cat /tmp/tw-gen-*.txt | awk -v u="$UNIT" '{for (i = 1; i < NF; i++) if ($(i+1) == u) s += $i} END {printf "%.0f", s}')
  P99=$(cat /tmp/tw-gen-*.txt | sed -n 's/.*p99=\([0-9]*\)us.*/\1/p' | sort -n | tail -1)
  P99=${P99:-0}
  ERRS=$(cat /tmp/tw-gen-*.txt | sed -n 's/.*errors=\([0-9]*\).*/\1/p' | awk '{s += $1} END {print s + 0}')

  local BEPCT GENPCT ELS
  # bulk's window is however long the transfer took, not SECS; the load-side
  # percentages use the proxy's measured window for every workload so a slow
  # bulk run does not overstate its own load-host business.
  ELS=$(echo "$REP" | awk '/^PROXYCPU/ { printf "%d", $5 }')
  [ "${ELS:-0}" -ge 1 ] || ELS=$SECS
  BEPCT=$(( 100 * (BE1 - BE0) / (BACKENDS * ELS * 100) ))
  GENPCT=$(( 100 * (GEN1 - GEN0) / (LOADGENS * ELS * 100) ))

  echo "    rep $rep  total=$VALUE $UNIT  worst_p99=${P99}us  errors=$ERRS"
  echo "$REP" | grep -E '^PROXYCPU' | awk '{printf "    proxy    %s/%s jiffies (%s%% of its cores) over %ss\n", $2, $3, $4, $5}'
  echo "$REP" | grep -E '^PROXYSPREAD' | sed 's/^PROXYSPREAD/    workers /'
  echo "$REP" | grep -E '^PROXYHOST' | sed 's/^PROXYHOST/    hostcpu /'
  echo "$REP" | grep -E '^PROXYRX' | sed 's/^PROXYRX/    net_rx  /'
  echo "    backends ${BEPCT}% of ${BACKENDS} cores"
  echo "    gens     ${GENPCT}% of ${LOADGENS} cores"

  # Work per core-second of proxy CPU: the primary comparison (ADR-0016), for
  # the same reason as nic.sh — at a fixed concurrency, throughput ranks
  # contenders by latency at this load point, while this ranks them by how
  # much work they get from a core.
  local EFF
  EFF=$(echo "$REP" | awk -v t="$VALUE" '
    /^PROXYCPU/ { used = $2; el = $5 }
    END { printf "%.0f", (used > 0 && el > 0 ? t * el * 100 / used : 0) }')
  echo "    per_core ${EFF} ${UNIT} per core of proxy cpu"

  local DEFECT=0
  if [ "$ERRS" -gt 0 ]; then
    echo "        !! $ERRS errors: run dropped, not aggregated"
    DEFECT=1
  fi
  [ "$BEPCT" -ge 90 ] && echo "        !! backends saturated: this is a backend measurement, not a proxy one"
  [ "$GENPCT" -ge 90 ] && echo "        !! generators saturated: offered load may be harness-bound"
  local PCPU
  PCPU=$(echo "$REP" | sed -n 's/^PROXYCPU [0-9]* [0-9]* \([0-9]*\).*/\1/p')
  PCPU=${PCPU:-0}
  [ "$PCPU" -lt 85 ] && echo "        !! proxy at ${PCPU}% of its cores: compare per_core, not throughput"

  if [ "$DEFECT" = 0 ]; then
    echo "RESULT $mode $VALUE"
    echo "RESULTEFF $mode $EFF"
    [ "$WORKLOAD" != bulk ] && echo "RESULTP99 $mode $P99"
    echo "RESULTCPU $mode $PCPU"
  fi
  return 0
}

# --- the rotation ------------------------------------------------------------
for rep in $(seq 1 "$REPEATS"); do
  for mode in $ORDER; do
    echo "--- $mode ($WORKLOAD) rep $rep/$REPEATS ---"
    run_once "$mode" "$rep" || echo "    (run dropped)"
  done
done
