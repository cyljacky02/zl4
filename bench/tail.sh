#!/usr/bin/env bash
# tail.sh — the past-knee tail rig (issue #45).
#
# Three variants over the same loopback rr sweep, one job so every
# comparison is same-population:
#
#   zl4-2048   conf/zl4-tail.conf as written (the three-way's per-worker
#              buffer arena: buffers 2048)
#   zl4-8192   the same with `buffers 8192` appended — the H2 A/B: if
#              arena exhaustion drives the tail, this variant flattens it
#   haproxy    conf/haproxy-tail.cfg, nbthread 1 — the flat-tail
#              comparator from the NIC rig
#   zl4-nopre  zl4-2048 with `presize_fds off` (VARIANTS=..., not in the
#              default set): the fd-table A/B of issue #52 / ADR-0022 on
#              this rig, same job so it is same-population
#
# The proxy lifecycle (start_proxy with every variant, stop_proxy, the
# backends, the scrape helpers and invariants) and the per-rep rotation
# (rotate_words) are tail-lib.sh, shared with burst.sh.
#
# Sweep: 64 B rr at CONNS_SWEEP (default 32 128 512 1024) x REPS fresh
# proxy invocations x SECS each. W=1, so c512 is the rental's ~512
# conns/worker past-knee point seen by one worker.
#
# Order (ORDER, default rep): the reps are the outer loop and the variants
# the inner one, so every variant's rep r at point c runs within seconds
# of the others' — a pair differs by one proxy restart, not by the
# minutes between variant blocks, which is the span runner drift works on
# (it moved one A/B's req/s by more than the effect looked for, ADR-0022).
# Each rep rotates the variant list one place, so every variant leads in
# turn (with two variants, they swap on even reps). ORDER=variant is the
# order every log before this option was taken in (all of one variant's
# reps, then the next's); a throughput A/B read from one of those carries
# that caveat.
#
# Captured per rep, all as FINDING lines (issue #45's predictions):
#   point  the generator's own line: req/s, p50/p99/p99.9, errors  (P1, P5)
#   split  the same samples by cohort: each connection's first     (P6-P9)
#          exchange (n = conns; carries the proxy's accept and
#          upstream connect) versus every later one. A run's N
#          first exchanges are 0.1-0.3% of its samples at c1024 x 10 s,
#          which is exactly where a whole-run p99.9 is read.
#   slow   the generator's slow-sample header (issue #64): how many
#          exchanges took >= 200 ms and how many clusters in time they
#          form; the cluster lines themselves are in the rep's gen.txt
#   cpu    proxy utime/stime jiffies over the rep                  (P1)
#   ops    zl4 counter deltas: buf_exhausted backpressure          (P2, P3)
#          cq_overflow sq_full cqes sqes enters loop_iterations
#          conns_accepted
#   peak   max bufs_held / conns_active from a 0.5 s sampler       (P2)
#   tcp    nstat deltas: TcpRetransSegs TCPTimeouts TCPLossProbes  (P1)
#          ListenOverflows ListenDrops — host-global, so read them
#          as deltas over a quiet runner, not as absolutes
#
# P4 everywhere (rig health): zl4_bundle_desync, zl4_stale_gen,
# zl4_stale_free stay zero; zl4_bufs_held returns to zero after each rep;
# a rep whose generator reports errors>0 is discarded with a FINDING —
# its histogram counted failed exchanges' absences.
#
# Output contract: FINDING lines are experimental results either way; the
# script exits nonzero only when the rig itself broke (a proxy died, a
# must-stay-zero counter fired, a variant refused to start).
set -u
cd "$(dirname "$0")"

ZL4=../zig-out/bin/zl4
BENCH=./bench
STATS=http://127.0.0.1:9706/metrics
PORT=8406
BACKS="9506 9507"
SIZE=64
SECS=${SECS:-10}
REPS=${REPS:-3}
CONNS_SWEEP=${CONNS_SWEEP:-"32 128 512 1024"}
VARIANTS=${VARIANTS:-"zl4-2048 zl4-8192 haproxy"}
ORDER=${ORDER:-rep}
LOGS=${LOGS:-/tmp/tail-rig}
mkdir -p "$LOGS"
source ./tail-lib.sh

# Core layout on a 4-core runner: proxy on cpu 0 (zl4 `affinity on` pins
# worker 0 there; haproxy's cpu-map does the same), backends on 1 and 2,
# the generator on 3. Below 4 cores everything runs unpinned — stated,
# because unpinned numbers carry scheduler noise the pinned ones do not.
NPROC=$(nproc)
if [ "$NPROC" -ge 4 ]; then
    PIN_PROXY="taskset -c 0"; PIN_BE=("taskset -c 1" "taskset -c 2"); PIN_GEN="taskset -c 3"
else
    echo "FINDING layout: only $NPROC cores — running unpinned"
    PIN_PROXY=""; PIN_BE=("" ""); PIN_GEN=""
fi

SRV_PIDS=() PROXY= SAMPLER=
cleanup() {
    # The sampler first: its loop never exits on its own, and the trap's
    # bare `wait` below would otherwise block on it forever — a RIG-BROKEN
    # exit must not burn the job timeout (review of f7b9c98).
    [ -n "$SAMPLER" ] && kill "$SAMPLER" 2>/dev/null
    [ -n "$PROXY" ] && kill "$PROXY" 2>/dev/null
    [ "${#SRV_PIDS[@]}" -gt 0 ] && kill "${SRV_PIDS[@]}" 2>/dev/null
    wait 2>/dev/null
}
trap cleanup EXIT INT TERM

# One snapshot line of every counter the deltas need, in a fixed order.
snap() {
    scrape | awk '
        $1=="zl4_buf_exhausted"   {a=$2}
        $1=="zl4_backpressure"    {b=$2}
        $1=="zl4_cq_overflow"     {c=$2}
        $1=="zl4_sq_full"         {d=$2}
        $1=="zl4_cqes"            {e=$2}
        $1=="zl4_sqes"            {f=$2}
        $1=="zl4_enters"          {g=$2}
        $1=="zl4_loop_iterations" {h=$2}
        $1=="zl4_conns_accepted"  {i=$2}
        END {print a, b, c, d, e, f, g, h, i}'
}

# nstat is host-global; -az prints absolute counters, diffed per rep.
NSTAT_KEYS='TcpRetransSegs|TcpExtTCPTimeouts|TcpExtTCPLossProbes|TcpExtListenOverflows|TcpExtListenDrops'
tcpsnap() {
    nstat -az 2>/dev/null | awk -v keys="$NSTAT_KEYS" '$1 ~ "^(" keys ")$" {print $1, $2}'
}
tcpdelta() { # beforefile afterfile
    awk 'NR==FNR {b[$1]=$2; next} {printf "%s=%d ", $1, $2-b[$1]}' "$1" "$2"
}

command -v haproxy > /dev/null || fail "haproxy not installed"
command -v nstat > /dev/null || fail "nstat not installed (iproute2)"
case "$ORDER" in rep|variant) ;; *) fail "ORDER must be rep or variant, not '$ORDER'" ;; esac

# --- backends, up for the whole rig ------------------------------------------
start_backends

echo "FINDING env: $(uname -r), $NPROC cores, sweep [$CONNS_SWEEP] x $REPS reps x ${SECS}s, variants [$VARIANTS], order=$ORDER"

# One rep: a fresh proxy, the sweep point, every FINDING for the tag.
run_rep() { # variant conns rep
    local V=$1 C=$2 R=$3 TAG IS_ZL4
    TAG="$V-c$C-r$R"
    echo "=== $TAG ==="
    start_proxy "$V" "$TAG"

    IS_ZL4=; case "$V" in zl4-*) IS_ZL4=1 ;; esac
    tcpsnap > "$LOGS/$TAG-tcp0.txt"
    require_proxy "$TAG start"
    read U0 SY0 < <(awk '{print $14, $15}' /proc/$PROXY/stat)
    if [ -n "$IS_ZL4" ]; then
        require_stats "$TAG start"
        read A0 B0 C0 D0 E0 F0 G0 H0 I0 < <(snap)
        # 0.5 s sampler: peak arena occupancy and live conns. The
        # gauge updates once per worker loop, so the peak is a floor
        # on the true peak, not an exact one.
        ( while :; do
              scrape | awk '$1=="zl4_bufs_held" {h=$2} $1=="zl4_conns_active" {c=$2} END {print h, c}'
              sleep 0.5
          done ) > "$LOGS/$TAG-samples.txt" 2>/dev/null &
        SAMPLER=$!
    fi

    # The generator prints the whole-run summary, the `rr-split` cohort
    # line and the `rr-slow` header (with its cluster lines under it).
    # They are kept apart here so that every FINDING stays one line and
    # the summary's fields keep the positions the earlier runs' logs have.
    GEN_OUT=$($PIN_GEN timeout $((SECS * 10 + 60)) $BENCH rr $PORT "$C" $SIZE "$SECS" | tee "$LOGS/$TAG-gen.txt")
    if [ -n "$IS_ZL4" ]; then
        kill "$SAMPLER" 2>/dev/null; wait "$SAMPLER" 2>/dev/null; SAMPLER=
    fi
    LINE=$(grep '^rr conns=' <<< "$GEN_OUT")
    SPLIT=$(grep '^rr-split conns=' <<< "$GEN_OUT")
    SLOW=$(grep '^rr-slow conns=' <<< "$GEN_OUT")
    [ -n "$LINE" ] || { stop_proxy "$TAG"; fail "generator produced no output ($TAG)"; }
    [ -n "$SPLIT" ] || { stop_proxy "$TAG"; fail "generator produced no rr-split line ($TAG)"; }
    [ -n "$SLOW" ] || { stop_proxy "$TAG"; fail "generator produced no rr-slow line ($TAG)"; }

    require_proxy "$TAG end"
    if [ -n "$IS_ZL4" ]; then
        require_stats "$TAG end"
        read A1 B1 C1 D1 E1 F1 G1 H1 I1 < <(snap)
    fi
    read U1 SY1 < <(awk '{print $14, $15}' /proc/$PROXY/stat)
    tcpsnap > "$LOGS/$TAG-tcp1.txt"

    # P4: a rep whose generator saw errors is discarded, loudly —
    # its latency histogram counted failed exchanges' absences.
    ERRS=$(sed -n 's/.*errors=\([0-9]*\).*/\1/p' <<< "$LINE")
    [ "${ERRS:-1}" -eq 0 ] || echo "FINDING discard($TAG): generator errors=$ERRS — rep discarded per P4, its lines below are not comparable"

    echo "FINDING point($TAG): $LINE"
    echo "FINDING split($TAG): $SPLIT"
    echo "FINDING slow($TAG): $SLOW"
    echo "FINDING cpu($TAG): utime=$((U1-U0)) stime=$((SY1-SY0)) jiffies over ${SECS}s"
    echo "FINDING tcp($TAG): $(tcpdelta "$LOGS/$TAG-tcp0.txt" "$LOGS/$TAG-tcp1.txt")"
    if [ -n "$IS_ZL4" ]; then
        echo "FINDING ops($TAG): buf_exhausted=$((A1-A0)) backpressure=$((B1-B0)) cq_overflow=$((C1-C0)) sq_full=$((D1-D0)) cqes=$((E1-E0)) sqes=$((F1-F0)) enters=$((G1-G0)) loop_iterations=$((H1-H0)) conns_accepted=$((I1-I0))"
        echo "FINDING peak($TAG): $(awk 'NF==2 {if ($1>h) h=$1; if ($2>c) c=$2} END {print "bufs_held_max=" h+0, "conns_active_max=" c+0}' "$LOGS/$TAG-samples.txt")"
        check_invariants
        check_bufs_home "$TAG"
    fi
    stop_proxy "$TAG"
}

case "$ORDER" in
    rep)
        for R in $(seq 1 "$REPS"); do
            REP_VARIANTS=$(rotate_words $((R - 1)) $VARIANTS)
            for C in $CONNS_SWEEP; do
                for V in $REP_VARIANTS; do run_rep "$V" "$C" "$R"; done
            done
        done
        ;;
    variant)
        for V in $VARIANTS; do
            for C in $CONNS_SWEEP; do
                for R in $(seq 1 "$REPS"); do run_rep "$V" "$C" "$R"; done
            done
        done
        ;;
esac

echo "tail rig complete; logs in $LOGS"
