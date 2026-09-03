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
# the discriminating variants (VARIANTS=...):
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
# Captured per rep, all as FINDING lines (issue #52's predictions):
#   burst  the generator's line: n, wall from the first connect() call
#          to the last completion, first completion, last connect,
#          cohort min/p50/p99/max timed from each handshake, the
#          generator's own CPU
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
# The proxy start/stop and scrape helpers are tail.sh's, copied: the two
# rigs share a conf and a comparator and must start them the same way.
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
LOGS=${LOGS:-/tmp/burst-rig}
mkdir -p "$LOGS"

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

fail() { echo "RIG-BROKEN: $*"; exit 1; }

scrape() { curl -sf "$STATS" 2>/dev/null; }
metric() { scrape | awk -v k="zl4_$1" '$1==k {print $2}'; }
require_stats() { scrape > /dev/null || fail "stats endpoint unreachable ($1)"; }
require_proxy() { kill -0 "$PROXY" 2>/dev/null || fail "proxy died mid-rep ($1)"; }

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

check_invariants() {
    local m sg sf bd
    m=$(scrape) || true
    [ -n "$m" ] || fail "stats endpoint unreachable (check_invariants)"
    sg=$(echo "$m" | awk '$1=="zl4_stale_gen" {print $2}')
    sf=$(echo "$m" | awk '$1=="zl4_stale_free" {print $2}')
    bd=$(echo "$m" | awk '$1=="zl4_bundle_desync" {print $2}')
    [ "${sg:-1}" -eq 0 ] && [ "${sf:-1}" -eq 0 ] || fail "stale completions fired (gen=$sg free=$sf) — capture $LOGS and report"
    [ "${bd:-1}" -eq 0 ] || fail "bundle_desync=$bd — capture $LOGS and report"
}

check_bufs_home() {
    local tag=$1 held
    sleep 2
    held=$(metric bufs_held)
    [ "${held:-0}" -eq 0 ] || fail "bufs_held=$held after $tag: buffers leaked out of the ring"
}

start_proxy() { # variant tag
    local variant=$1 tag=$2
    case "$variant" in
        zl4-*)
            cp conf/zl4-tail.conf "$LOGS/$variant.conf"
            case "$variant" in
                zl4-nopin)    echo "affinity off" >> "$LOGS/$variant.conf" ;;
                zl4-tick25)   echo "tick 25ms" >> "$LOGS/$variant.conf" ;;
                zl4-tick2500) echo "tick 2500ms" >> "$LOGS/$variant.conf" ;;
                zl4-nopre)    echo "presize_fds off" >> "$LOGS/$variant.conf" ;;
                zl4-noct)     sed -i 's/connect_timeout 2s/connect_timeout 0/' "$LOGS/$variant.conf"
                              grep -q 'connect_timeout 0' "$LOGS/$variant.conf" || fail "zl4-noct: conf rewrite missed" ;;
            esac
            $PIN_PROXY $ZL4 -c "$LOGS/$variant.conf" > "$LOGS/proxy-$tag.log" 2>&1 &
            PROXY=$!
            local i
            for i in $(seq 1 50); do
                scrape > /dev/null && break
                kill -0 $PROXY 2>/dev/null || { cat "$LOGS/proxy-$tag.log"; fail "zl4 exited at startup ($tag)"; }
                sleep 0.2
            done
            scrape > /dev/null || fail "stats endpoint never came up ($tag)"
            ;;
        haproxy|haproxy-nopin)
            local cfg=conf/haproxy-tail.cfg
            if [ "$variant" = haproxy-nopin ]; then
                cfg="$LOGS/haproxy-nopin.cfg"
                grep -v '^ *cpu-map' conf/haproxy-tail.cfg > "$cfg"
            fi
            $PIN_PROXY haproxy -f "$cfg" -db > "$LOGS/proxy-$tag.log" 2>&1 &
            PROXY=$!
            local i up=
            for i in $(seq 1 25); do
                (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null && { up=1; break; }
                kill -0 $PROXY 2>/dev/null || { cat "$LOGS/proxy-$tag.log"; fail "haproxy exited at startup ($tag)"; }
                sleep 0.2
            done
            [ -n "$up" ] || { cat "$LOGS/proxy-$tag.log"; fail "haproxy never came up on :$PORT ($tag)"; }
            ;;
    esac
    # One end-to-end exchange before the clock starts. It leaves the proxy
    # warm by one connection, the same for every variant.
    timeout 10 $BENCH rr $PORT 1 $SIZE 1 > /dev/null 2>&1 || { cat "$LOGS/proxy-$tag.log"; fail "smoke test failed ($tag)"; }
}

stop_proxy() {
    local tag=$1 i
    [ -n "$PROXY" ] || return 0
    kill "$PROXY" 2>/dev/null
    for i in $(seq 1 20); do
        kill -0 "$PROXY" 2>/dev/null || { wait "$PROXY" 2>/dev/null; PROXY=; return 0; }
        sleep 0.5
    done
    echo "FINDING drain($tag): proxy did not exit within 10 s of SIGTERM; killing it"
    kill -9 "$PROXY" 2>/dev/null
    wait "$PROXY" 2>/dev/null
    PROXY=
}

command -v haproxy > /dev/null || fail "haproxy not installed"
command -v nstat > /dev/null || fail "nstat not installed (iproute2)"
[ -r /proc/self/schedstat ] || fail "/proc/self/schedstat unreadable: no per-thread CPU accounting on this kernel"

# One recorded burst against the running target. Globals: TPORT TARGET
# IS_ZL4 C ST; $1 is the tag its FINDING lines carry.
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
    T1=$(cpu_ns "$TARGET" 2>/dev/null || echo "$T0"); BE1=$(backends_cpu)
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
bi=0
for p in $BACKS; do
    ${PIN_BE[$bi]} $BENCH server $p > "$LOGS/server-$p.log" 2>&1 &
    SRV_PIDS+=($!)
    bi=$((bi + 1))
done
for p in $BACKS; do
    UP=
    for i in $(seq 1 25); do
        (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null && { UP=1; break; }
        sleep 0.2
    done
    [ -n "$UP" ] || { cat "$LOGS/server-$p.log"; fail "echo backend never came up on :$p"; }
done
backends_cpu() { local s=0 p; for p in "${SRV_PIDS[@]}"; do s=$((s + $(cpu_ns "$p"))); done; echo "$s"; }

echo "FINDING env: $(uname -r), $NPROC cores, nofile $(ulimit -n), sweep [$CONNS_SWEEP] x stagger [$STAGGERS]us x $REPS reps, hold ${HOLD}s, warm=$WARM, variants [$VARIANTS]"

for V in $VARIANTS; do
    for C in $CONNS_SWEEP; do
        for ST in $STAGGERS; do
            for R in $(seq 1 "$REPS"); do
                TAG="$V-c$C-s$ST-r$R"
                echo "=== $TAG ==="
                IS_ZL4=; TPORT=$PORT; TARGET=
                case "$V" in
                    direct) TPORT=${BACKS%% *}; TARGET=${SRV_PIDS[0]} ;;
                    zl4-*)  IS_ZL4=1; start_proxy "$V" "$TAG"; TARGET=$PROXY ;;
                    haproxy*) start_proxy "$V" "$TAG"; TARGET=$PROXY ;;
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
            done
        done
    done
done

echo "burst rig complete; logs in $LOGS"
