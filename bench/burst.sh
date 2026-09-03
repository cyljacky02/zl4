#!/usr/bin/env bash
# burst.sh — the connection-setup burst rig (issue #52).
#
# bench/tail.sh's rr sweep showed zl4 completing every connection's first
# exchange together, ~80 µs per connection on loopback and none before
# the batch, 4-5x haproxy's cohort median. This rig isolates that shape
# with `bench burst`: N connections, one 64 B exchange each, then held
# silent, so a target's CPU over the window is its setup work and nothing
# else. Three targets, one job, same population:
#
#   direct     generator -> echo backend, no proxy: the rig's own floor
#              (the generator's connect loop, the backend's accept loop,
#              the core contention below), which every proxy number
#              stands on top of
#   zl4-2048   conf/zl4-tail.conf as written (W=1, affinity on, tick 250ms)
#   haproxy    conf/haproxy-tail.cfg, nbthread 1
#
# and, for the pipelined-regime tail the first run found (zl4's first
# exchange p99 at 1000 us stagger is 2-12 ms against haproxy's <= 1.4),
# the discriminating variants (VARIANTS=...; the confs are built in
# tail-lib.sh's start_proxy):
#
#   zl4-nopin      `affinity off`: the worker floats like the generator
#                  and backends do, instead of being pinned to cpu 0
#                  against them on a 2-core runner
#   zl4-tick25     `tick 25ms` / `tick 2500ms`: ten times more or ten
#   zl4-tick2500   times fewer timer-wheel passes per run
#   zl4-noct       `connect_timeout 0`: no linked timeout on the upstream
#                  connect — one SQE and one CQE fewer per connection
#   zl4-nopre      `presize_fds off`: the fd table grows by doubling under
#                  load, each doubling a synchronize_rcu() in a
#                  multi-threaded process (the third run's subject)
#   haproxy-nopin  haproxy-tail.cfg without its cpu-map, for symmetry
#
# WARM=1 runs every rep's burst twice on the same target invocation and
# records both, tagged -cold and -warm: a tail that only the cold burst
# shows is first-touch work (pages, pool slots), not a steady mechanism.
#
# Sweep: CONNS_SWEEP (default 128 512 1024 4096) x STAGGERS (default
# 0 100 1000 µs between connects) x REPS fresh target invocations.
# Stagger 0 is the burst `rr` opens with; 1000 µs is the pipelined regime
# (one connection at a time, no queue behind it); 100 µs sits between the
# two, above the per-connection wall cost only if that cost is mostly wait.
#
# Order (ORDER, default rep), as tail.sh: the reps are the outer loop and
# the variants the inner one, so every variant's rep r at a point runs
# within seconds of the others' — a pair differs by one target restart,
# not by the minutes between variant blocks, which is the span runner
# drift works on (ADR-0010). Each rep rotates the variant list one place,
# so every variant leads in turn. ORDER=variant is the order every burst
# log before this option was taken in (all of one variant's reps, then
# the next's); a throughput read from one of those carries that caveat.
#
# Captured per rep, all as FINDING lines (issue #52's predictions):
#   burst  the generator's line: n, wall from the first connect() call
#          to the last completion, first completion, last connect,
#          cohort min/p50/p99/max timed from each connection's writable
#          event (rr-split's first-cohort clock), the generator's own CPU
#   cpu    target and backend on-CPU ns over the burst window, every
#          thread, from /proc/<pid>/task/*/schedstat — the apportionment
#          of the wall between work and wait
#   ops    zl4 counter deltas over the same window: loop_iterations
#          enters sqes cqes conns_accepted cq_overflow sq_full
#   tcp    nstat deltas: retransmits, listen overflows/drops (host-global)
#
# Rig health: zl4_bundle_desync, zl4_stale_gen, zl4_stale_free stay zero,
# zl4_bufs_held returns to zero after each rep; a rep whose generator
# reports errors>0 or incomplete>0 is discarded with a FINDING.
#
# Output contract: FINDING lines are experimental results either way; the
# script exits nonzero only when the rig itself broke.
#
# The proxy lifecycle (start_proxy with every variant, stop_proxy, the
# backends, the scrape helpers and invariants) and the per-rep rotation
# (rotate_words) are tail-lib.sh, shared with tail.sh: the two rigs share
# a conf, a comparator and an order, and must start and interleave them
# the same way.
set -u
cd "$(dirname "$0")"

ZL4=../zig-out/bin/zl4
BENCH=./bench
STATS=http://127.0.0.1:9706/metrics
PORT=8406
BACKS="9506 9507"
SIZE=64
HOLD=${HOLD:-1}
REPS=${REPS:-3}
CONNS_SWEEP=${CONNS_SWEEP:-"128 512 1024 4096"}
STAGGERS=${STAGGERS:-"0 100 1000"}
VARIANTS=${VARIANTS:-"direct zl4-2048 haproxy"}
WARM=${WARM:-0}
ORDER=${ORDER:-rep}
LOGS=${LOGS:-/tmp/burst-rig}
mkdir -p "$LOGS"
source ./tail-lib.sh

# Core layout as in tail.sh: proxy on cpu 0, backends on 1 and 2, the
# generator on 3; below 4 cores everything runs unpinned, stated.
NPROC=$(nproc)
if [ "$NPROC" -ge 4 ]; then
    PIN_PROXY="taskset -c 0"; PIN_BE=("taskset -c 1" "taskset -c 2"); PIN_GEN="taskset -c 3"
else
    echo "FINDING layout: only $NPROC cores — running unpinned"
    PIN_PROXY=""; PIN_BE=("" ""); PIN_GEN=""
fi

SRV_PIDS=() PROXY= GEN=
cleanup() {
    [ -n "$GEN" ] && kill "$GEN" 2>/dev/null
    [ -n "$PROXY" ] && kill "$PROXY" 2>/dev/null
    [ "${#SRV_PIDS[@]}" -gt 0 ] && kill "${SRV_PIDS[@]}" 2>/dev/null
    wait 2>/dev/null
}
trap cleanup EXIT INT TERM

# On-CPU ns of a process over every thread. /proc/<pid>/schedstat alone
# is the main thread, and zl4's worker is not that thread.
cpu_ns() {
    local t v total=0
    for t in /proc/"$1"/task/*/schedstat; do
        read -r v _ < "$t" 2>/dev/null || continue
        total=$((total + v))
    done
    echo "$total"
}
ns_to_ms() { awk -v n="$1" 'BEGIN {printf "%.1f", n / 1e6}'; }

snap() {
    scrape | awk '
        $1=="zl4_loop_iterations" {a=$2}
        $1=="zl4_enters"          {b=$2}
        $1=="zl4_sqes"            {c=$2}
        $1=="zl4_cqes"            {d=$2}
        $1=="zl4_conns_accepted"  {e=$2}
        $1=="zl4_cq_overflow"     {f=$2}
        $1=="zl4_sq_full"         {g=$2}
        END {print a, b, c, d, e, f, g}'
}

NSTAT_KEYS='TcpRetransSegs|TcpExtTCPTimeouts|TcpExtTCPLossProbes|TcpExtListenOverflows|TcpExtListenDrops|TcpExtSyncookiesSent'
tcpsnap() {
    nstat -az 2>/dev/null | awk -v keys="$NSTAT_KEYS" '$1 ~ "^(" keys ")$" {print $1, $2}'
}
tcpdelta() { awk 'NR==FNR {b[$1]=$2; next} {printf "%s=%d ", $1, $2-b[$1]}' "$1" "$2"; }

command -v haproxy > /dev/null || fail "haproxy not installed"
command -v nstat > /dev/null || fail "nstat not installed (iproute2)"
[ -r /proc/self/schedstat ] || fail "/proc/self/schedstat unreadable: no per-thread CPU accounting on this kernel"
case "$ORDER" in rep|variant) ;; *) fail "ORDER must be rep or variant, not '$ORDER'" ;; esac

# One recorded burst against the running target. Globals, set by
# run_rep: TPORT TARGET IS_ZL4 C ST; $1 is the tag its FINDING lines carry.
measure_burst() {
    local TAG=$1 i
    tcpsnap > "$LOGS/$TAG-tcp0.txt"
    [ -n "$IS_ZL4" ] && { require_stats "$TAG start"; read A0 B0 C0 D0 E0 F0 G0 < <(snap); }
    kill -0 "$TARGET" 2>/dev/null || fail "target died before the burst ($TAG)"
    T0=$(cpu_ns "$TARGET"); BE0=$(backends_cpu)

    # The generator runs in the background and its line is
    # polled for: the CPU reads must land after the last first
    # exchange and before the hold ends, while the target is
    # idle — not after the generator's exit closes N sockets.
    : > "$LOGS/$TAG-gen.txt"
    $PIN_GEN timeout 120 $BENCH burst "$TPORT" "$C" $SIZE "$ST" "$HOLD" > "$LOGS/$TAG-gen.txt" 2>&1 &
    GEN=$!
    for i in $(seq 1 2000); do
        grep -q '^burst ' "$LOGS/$TAG-gen.txt" && break
        kill -0 "$GEN" 2>/dev/null || break
        sleep 0.05
    done
    T1=$(cpu_ns "$TARGET"); BE1=$(backends_cpu)
    [ -n "$IS_ZL4" ] && { require_stats "$TAG end"; read A1 B1 C1 D1 E1 F1 G1 < <(snap); }
    wait "$GEN" 2>/dev/null; GEN=
    tcpsnap > "$LOGS/$TAG-tcp1.txt"
    kill -0 "$TARGET" 2>/dev/null || fail "target died during the burst ($TAG)"

    LINE=$(grep '^burst ' "$LOGS/$TAG-gen.txt")
    [ -n "$LINE" ] || { cat "$LOGS/$TAG-gen.txt"; fail "generator produced no burst line ($TAG)"; }
    ERRS=$(sed -n 's/.*errors=\([0-9]*\).*/\1/p' <<< "$LINE")
    INC=$(sed -n 's/.*incomplete=\([0-9]*\).*/\1/p' <<< "$LINE")
    [ "${ERRS:-1}" -eq 0 ] && [ "${INC:-1}" -eq 0 ] || echo "FINDING discard($TAG): errors=$ERRS incomplete=$INC — rep discarded, its lines below are not comparable"

    echo "FINDING burst($TAG): $LINE"
    echo "FINDING cpu($TAG): target=$(ns_to_ms $((T1 - T0)))ms backends=$(ns_to_ms $((BE1 - BE0)))ms per-conn-target=$(awk -v n=$((T1 - T0)) -v c="$C" 'BEGIN {printf "%.1f", n / c / 1e3}')us (schedstat, all threads; direct's target is backend ${BACKS%% *}, counted in both)"
    echo "FINDING tcp($TAG): $(tcpdelta "$LOGS/$TAG-tcp0.txt" "$LOGS/$TAG-tcp1.txt")"
    if [ -n "$IS_ZL4" ]; then
        echo "FINDING ops($TAG): loop_iterations=$((A1-A0)) enters=$((B1-B0)) sqes=$((C1-C0)) cqes=$((D1-D0)) conns_accepted=$((E1-E0)) cq_overflow=$((F1-F0)) sq_full=$((G1-G0))"
        check_invariants
        check_bufs_home "$TAG"
    fi
}

# --- backends, up for the whole rig ------------------------------------------
start_backends
backends_cpu() { local s=0 p; for p in "${SRV_PIDS[@]}"; do s=$((s + $(cpu_ns "$p"))); done; echo "$s"; }

echo "FINDING env: $(uname -r), $NPROC cores, nofile $(ulimit -n), sweep [$CONNS_SWEEP] x stagger [$STAGGERS]us x $REPS reps, hold ${HOLD}s, warm=$WARM, variants [$VARIANTS], order=$ORDER"

# One rep: a fresh target (direct reuses the backend), one burst — or a
# cold and a warm one — and every FINDING for the tag.
run_rep() { # variant conns stagger rep
    local V=$1 R=$4 TAG
    C=$2; ST=$3
    TAG="$V-c$C-s$ST-r$R"
    echo "=== $TAG ==="
    IS_ZL4=; TPORT=$PORT; TARGET=
    case "$V" in
        direct) TPORT=${BACKS%% *}; TARGET=${SRV_PIDS[0]} ;;
        zl4-*)  IS_ZL4=1; start_proxy "$V" "$TAG"; TARGET=$PROXY ;;
        haproxy|haproxy-nopin) start_proxy "$V" "$TAG"; TARGET=$PROXY ;;
        *)      fail "unknown variant $V" ;;
    esac

    if [ "$WARM" = 1 ]; then
        measure_burst "$TAG-cold"
        [ -n "$IS_ZL4" ] || sleep 2
        measure_burst "$TAG-warm"
    else
        measure_burst "$TAG"
    fi
    [ -n "$PROXY" ] && stop_proxy "$TAG"
    # direct reuses the backend; give it the same settle the
    # proxies get so the previous rep's closes are reaped.
    [ "$V" = direct ] && sleep 1
    return 0
}

case "$ORDER" in
    rep)
        for R in $(seq 1 "$REPS"); do
            REP_VARIANTS=$(rotate_words $((R - 1)) $VARIANTS)
            for C in $CONNS_SWEEP; do
                for ST in $STAGGERS; do
                    for V in $REP_VARIANTS; do run_rep "$V" "$C" "$ST" "$R"; done
                done
            done
        done
        ;;
    variant)
        for V in $VARIANTS; do
            for C in $CONNS_SWEEP; do
                for ST in $STAGGERS; do
                    for R in $(seq 1 "$REPS"); do run_rep "$V" "$C" "$ST" "$R"; done
                done
            done
        done
        ;;
esac

echo "burst rig complete; logs in $LOGS"
