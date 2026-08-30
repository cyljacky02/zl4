#!/bin/bash
# Runs ON the load host. Drives the receive-steering experiments from
# docs/research/2026-08-30-virtio-net-receive-steering-without-rss.md — the ones
# `bench/nic.sh` cannot ask, because nic.sh varies the tuning and this varies
# the SENDER while holding the tuning fixed.
#
# What each experiment can and cannot distinguish is written next to it. That
# matters more than the commands: this benchmark has three times produced a
# number that was read as a result when the run could not have distinguished it
# from its opposite.
#
# The observable throughout is the PER-QUEUE receive interrupt share, from
# bench/nic-probe.sh. Not the per-CPU softirq counts nic.sh reports: those sum
# whatever queues share a core, and the pinning puts two on each.
#
# Shares, never counts. Every experiment here changes how much CPU the proxy
# has, so absolute packet and interrupt counts move for reasons that have
# nothing to do with steering. Only the distribution across queues is
# comparable between runs.
#
# Usage: bench/nic-steer-probe.sh    PROXY=<vpc-ip> required.
#   W=8 BACKENDS=8 LOADGENS=16 CONNS=48 SIZE=64 SECS=20
set -u

B=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$B/lib.sh"
BENCH=${BENCH:-$B/bench}
CONF=${CONF:-$B/conf/zl4-scale.conf}
SSH="ssh -o BatchMode=yes -o StrictHostKeyChecking=no"

: "${PROXY:?set PROXY to the VPC address of the proxy host}"
PROXY_SSH=${PROXY_SSH:-root@$PROXY}
RPROXY=${RPROXY:-/root/zl4-bench/nic-proxy.sh}
RPROBE=${RPROBE:-/root/zl4-bench/nic-probe.sh}

W=${W:-8}
BACKENDS=${BACKENDS:-8}
LOADGENS=${LOADGENS:-16}
CONNS=${CONNS:-48}
SIZE=${SIZE:-64}
SECS=${SECS:-20}

for f in "$BENCH" "$CONF"; do
  [ -e "$f" ] || { echo "missing: $f" >&2; exit 1; }
done

SELF=${SELF:-$(ip -o -4 route get "$PROXY" 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i+1)}')}
[ -n "${SELF:-}" ] || { echo "could not determine this host's address toward $PROXY; set SELF" >&2; exit 1; }

IFACE=$($SSH "$PROXY_SSH" "bash $RPROXY iface $PROXY" 2>/dev/null | tr -d '\r')
[ -n "$IFACE" ] || { echo "could not determine the proxy's VPC interface" >&2; exit 1; }

echo "=== environment ==="
echo "load host  $(uname -r), $(nproc) cores, vpc $SELF"
echo "proxy host $PROXY, iface $IFACE"
echo "load: $LOADGENS generators x $CONNS conns x ${SIZE}B for ${SECS}s; proxy runs $W workers, affinity off"
echo

# Backends stay up across every experiment. They are on the load host and their
# placement is not under test.
BE=()
for i in $(seq 0 $(( BACKENDS - 1 ))); do
  taskset -c "$i" "$BENCH" server "0.0.0.0:$(( 9500 + i ))" >/dev/null 2>&1 &
  BE+=($!)
done
sleep 1
cleanup() {
  kill "${BE[@]}" 2>/dev/null
  $SSH "$PROXY_SSH" "bash $RPROXY stop probe" >/dev/null 2>&1
}
trap cleanup EXIT INT TERM

# One config for every experiment: W workers, `affinity off`. Affinity off is
# not incidental — with it on, zl4 pins worker i to cpu i, which would fight the
# taskset mask that IS the experiment, and D1's whole point is to move the
# senders with nothing else moving.
TMP=$(mktemp -d)
BE_HOST=$SELF gen_conf "$CONF" "$W" "$BACKENDS" 8400 9700 off "$TMP/probe.conf"
scp -q -o BatchMode=yes -o StrictHostKeyChecking=no "$TMP/probe.conf" "$PROXY_SSH:/tmp/probe.conf"
rm -rf "$TMP"

# Runs that failed outright. Counted rather than ignored, because a `run_load`
# that returns non-zero still leaves the surrounding block printing its heading,
# and a reader skimming for tables would see a missing one as a formatting
# quirk rather than as a dropped experiment.
FAILED=0

# run_load <label> <core-mask>
#
# The NIC state is set by the caller BEFORE this runs, and deliberately not
# reset here: several experiments differ only in that state and re-deriving it
# per run would make the run its own confound.
run_load() {
  local label=$1 mask=$2
  echo "--- $label: proxy masked to cpus [$mask] ---"
  $SSH "$PROXY_SSH" "bash $RPROXY startmask probe /tmp/probe.conf $mask" || return 1
  $SSH "$PROXY_SSH" "bash $RPROBE qsnap probe 0 $IFACE" >/dev/null || { $SSH "$PROXY_SSH" "bash $RPROXY stop probe" >/dev/null 2>&1; return 1; }

  local P=()
  rm -f /tmp/probe-rr-*.txt
  for i in $(seq 0 $(( LOADGENS - 1 ))); do
    # Generators start at core BACKENDS, above the backends, so neither role
    # shares a core with the other and the load offered is the same every run.
    taskset -c $(( BACKENDS + i )) "$BENCH" rr "$PROXY:8400" "$CONNS" "$SIZE" "$SECS" \
      >/tmp/probe-rr-$i.txt 2>&1 &
    P+=($!)
  done
  wait "${P[@]}"

  $SSH "$PROXY_SSH" "bash $RPROBE qsnap probe 1 $IFACE" >/dev/null || { $SSH "$PROXY_SSH" "bash $RPROXY stop probe" >/dev/null 2>&1; return 1; }
  local REP
  REP=$($SSH "$PROXY_SSH" "bash $RPROBE qreport probe $IFACE" 2>&1)
  $SSH "$PROXY_SSH" "bash $RPROXY stop probe" >/dev/null 2>&1

  local TOTAL ERRS
  TOTAL=$(cat /tmp/probe-rr-*.txt | awk '{for (i = 1; i < NF; i++) if ($(i+1) == "req/s") s += $i} END {printf "%.0f", s}')
  ERRS=$(cat /tmp/probe-rr-*.txt | sed -n 's/.*errors=\([0-9]*\).*/\1/p' | awk '{s += $1} END {print s + 0}')
  echo "  throughput $TOTAL req/s, errors=$ERRS  (NOT comparable across these runs — the proxy's core budget changes)"
  echo "$REP" | sed 's/^/  /'
  echo
}

# Which blocks to run. Each is independent and each restates the NIC state it
# needs, so a re-run of one is not a re-run of the one before it.
PHASES=${PHASES:-"A xps B-D1a D1b D2 D1b-control D1a-xps D1b-xps"}
want() { case " $PHASES " in *" $1 "*) return 0 ;; *) return 1 ;; esac; }


if want A; then
echo "############ A. is RSS negotiated on this host? ############"
$SSH "$PROXY_SSH" "bash $RPROBE feat" 2>&1 | sed 's/^/  /'
echo
fi

if want xps; then
echo "############ XPS: what the driver's own default actually is ############"
echo "-- after nic-proxy.sh untune (what bench/nic.sh's \`baseline\` case runs) --"
$SSH "$PROXY_SSH" "bash $RPROXY untune $IFACE" 2>&1 | sed 's/^/  /'
$SSH "$PROXY_SSH" "bash $RPROBE state $IFACE" 2>&1 | sed 's/^/  /'
echo
echo "-- after nic-probe.sh driverdefault (ethtool -L only) --"
$SSH "$PROXY_SSH" "bash $RPROBE driverdefault $IFACE" 2>&1 | sed 's/^/  /'
$SSH "$PROXY_SSH" "bash $RPROBE state $IFACE" 2>&1 | sed 's/^/  /'
echo
fi

# --- the four runs with XPS at whatever the preceding phase left -------------
#
# READ THE TX DISTRIBUTION IN THESE BEFORE READING THE RX DISTRIBUTION.
#
# Whether these runs can answer anything depends on a state they do not set
# themselves. If XPS is off — which is what the `xps` phase above leaves behind
# whenever `driverdefault` fails to restore it — then `netdev_pick_tx` falls
# through to `skb_tx_hash`, the transmit queue comes from the socket's random
# `sk_txhash` rather than from the sending CPU, and every run below transmits
# across all 16 queues no matter which cores the workers sit on. Under those
# conditions these runs CANNOT test whether receive follows transmit, and their
# RX tables read as a confident refutation of exactly the hypothesis they failed
# to test.
#
# That is not hypothetical: it is what the first recorded pass did, and
# docs/research/data/2026-08-30-steering/ keeps that log as the worked example.
# The TX table is the check — if transmit did not move when the senders moved,
# stop reading. The D1a-xps/D1b-xps pair below states its own map rather than
# inheriting one, and is the pair to trust.

if want B-D1a; then
echo "############ B + D1a. XPS as found, senders spread over $W cores ############"
$SSH "$PROXY_SSH" "bash $RPROBE driverdefault $IFACE" >/dev/null 2>&1
run_load "B/D1a xps-as-found, cpus 0-$(( W - 1 ))" "0-$(( W - 1 ))" || { FAILED=$(( FAILED + 1 )); echo "  !! ${LINENO}: run_load failed, no table below" >&2; }
fi

if want D1b; then
echo "############ D1b. XPS as found, ALL senders collapsed onto cpu0 ############"
$SSH "$PROXY_SSH" "bash $RPROBE driverdefault $IFACE" >/dev/null 2>&1
run_load "D1b xps-as-found, cpu0 only" "0" || { FAILED=$(( FAILED + 1 )); echo "  !! ${LINENO}: run_load failed, no table below" >&2; }
fi

if want D2; then
echo "############ D2. XPS explicitly cleared, senders over $W cores ############"
$SSH "$PROXY_SSH" "bash $RPROBE driverdefault $IFACE" >/dev/null 2>&1
$SSH "$PROXY_SSH" "bash $RPROBE xpsoff $IFACE" 2>&1 | sed 's/^/  /'
run_load "D2 xps-off, cpus 0-$(( W - 1 ))" "0-$(( W - 1 ))" || { FAILED=$(( FAILED + 1 )); echo "  !! ${LINENO}: run_load failed, no table below" >&2; }
fi

if want D1b-control; then
echo "############ D1b-control. XPS explicitly cleared, senders on cpu0 ############"
$SSH "$PROXY_SSH" "bash $RPROBE driverdefault $IFACE" >/dev/null 2>&1
$SSH "$PROXY_SSH" "bash $RPROBE xpsoff $IFACE" >/dev/null 2>&1
run_load "D1b-control xps-off, cpu0 only" "0" || { FAILED=$(( FAILED + 1 )); echo "  !! ${LINENO}: run_load failed, no table below" >&2; }
fi

# --- D1 done properly, with XPS actually installed --------------------------
#
# This pair is the discriminator the one above only looked like. With a 1:1 XPS
# map the sending CPU DOES select the transmit queue, so moving the senders
# moves transmit — which is the precondition for asking whether receive
# follows it.
#
# Read the TX table first in both runs. If transmit does not concentrate when
# the senders collapse onto cpu0, the precondition failed again and the RX
# table says nothing.
#
#   TX concentrates on queue 0 AND RX follows  -> receive mirrors transmit
#   TX concentrates on queue 0, RX stays flat  -> receive is chosen by the host,
#                                                 independently of the guest's
#                                                 transmit queue

if want D1a-xps; then
echo "############ D1a-xps. XPS 1:1, senders spread over $W cores ############"
$SSH "$PROXY_SSH" "bash $RPROBE driverdefault $IFACE" >/dev/null 2>&1
$SSH "$PROXY_SSH" "bash $RPROBE xpson $IFACE" 2>&1 | sed 's/^/  /'
$SSH "$PROXY_SSH" "bash $RPROBE state $IFACE" 2>&1 | grep -E 'tx-[0-9]+ xps' | sed 's/^/  /'
run_load "D1a-xps xps-1:1, cpus 0-$(( W - 1 ))" "0-$(( W - 1 ))" || { FAILED=$(( FAILED + 1 )); echo "  !! ${LINENO}: run_load failed, no table below" >&2; }
fi

if want D1b-xps; then
echo "############ D1b-xps. XPS 1:1, ALL senders collapsed onto cpu0 ############"
$SSH "$PROXY_SSH" "bash $RPROBE driverdefault $IFACE" >/dev/null 2>&1
$SSH "$PROXY_SSH" "bash $RPROBE xpson $IFACE" 2>&1 | sed 's/^/  /'
run_load "D1b-xps xps-1:1, cpu0 only" "0" || { FAILED=$(( FAILED + 1 )); echo "  !! ${LINENO}: run_load failed, no table below" >&2; }
fi

echo "############ restoring the driver default ############"
$SSH "$PROXY_SSH" "bash $RPROBE driverdefault $IFACE" 2>&1 | sed 's/^/  /'
if [ "$FAILED" -gt 0 ]; then
  echo "!! $FAILED of the load runs above FAILED and printed no table. The blocks"
  echo "!! they belong to are incomplete; do not read the surviving tables as a"
  echo "!! comparison against a run that did not happen."
  exit 1
fi
echo "done"
