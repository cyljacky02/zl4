#!/usr/bin/env bash
# minwait.sh — the two-stage wait rig (issue #36).
#
# Three variants of the same binary on conf/zl4-minwait.conf (one worker,
# tick 250 ms, 5 s idle timeout), all in one job so every comparison is
# same-population — the cross-run trap from the zc rig does not apply to
# same-job deltas:
#
#   off    the armed-tick baseline (min_wait absent)
#   200us  min_wait 200us
#   50us   min_wait 50us
#
# Four phases per variant, each phase's counters read as deltas so the
# variants stay comparable:
#
#   idle   10 s, no traffic. P1: off pays ~4 sqes+cqes/s for the tick round
#          trip; on turns those into wait_timeouts with cqes ~ 0 and enters
#          unchanged.
#   rr     50 conns x 64 B x 10 s. P2: cqes/enters up >= 2x at 200us.
#          P3: the price — p50/p99 and closed-loop req/s. utime/stime
#          deltas around the phase for P4.
#   bulk   3 x 128 MiB x 4 conns, median of medians is not needed — one
#          median per variant. P5.
#   reap   one silent connection. The 5 s idle_timeout must still fire
#          with no tick op armed — the P1 housekeeping falsifier.
#
# Output contract: lines beginning FINDING are experimental results either
# way; the script exits nonzero only when the rig itself broke (zl4 died,
# a stale counter fired, a variant refused to start).
set -u
cd "$(dirname "$0")"

ZL4=../zig-out/bin/zl4
BENCH=./bench
STATS=http://127.0.0.1:9703/metrics
PORT=8404
BACK=9504
LOGS=${LOGS:-/tmp/minwait-rig}
mkdir -p "$LOGS"

SRV= ZLP=
cleanup() {
    [ -n "$ZLP" ] && kill "$ZLP" 2>/dev/null
    [ -n "$SRV" ] && kill "$SRV" 2>/dev/null
    wait 2>/dev/null
}
trap cleanup EXIT

fail() { echo "RIG-BROKEN: $*"; exit 1; }

scrape() { curl -sf "$STATS" 2>/dev/null; }
metric() { scrape | awk -v k="zl4_$1" '$1==k {print $2}'; }

# One snapshot line: the counters every phase differences.
snap() {
    scrape | awk '
        $1=="zl4_enters"        {e=$2}
        $1=="zl4_cqes"          {c=$2}
        $1=="zl4_sqes"          {s=$2}
        $1=="zl4_wait_timeouts" {w=$2}
        $1=="zl4_timeouts"      {t=$2}
        END {print e, c, s, w, t}'
}

start_zl4() {
    local variant=$1
    cp conf/zl4-minwait.conf "$LOGS/$variant.conf"
    [ "$variant" != off ] && echo "min_wait $variant" >> "$LOGS/$variant.conf"
    $ZL4 -c "$LOGS/$variant.conf" > "$LOGS/zl4-$variant-$2.log" 2>&1 &
    ZLP=$!
    local i
    for i in $(seq 1 50); do
        scrape > /dev/null && return 0
        kill -0 $ZLP 2>/dev/null || { cat "$LOGS/zl4-$variant-$2.log"; fail "zl4 exited at startup ($variant/$2)"; }
        sleep 0.2
    done
    fail "stats endpoint never came up ($variant/$2)"
}

# Never trust the process under test to exit: bounded, and an overrun is a
# FINDING naming the phase.
stop_zl4() {
    local phase=$1 i
    kill "$ZLP" 2>/dev/null
    for i in $(seq 1 20); do
        kill -0 "$ZLP" 2>/dev/null || { wait "$ZLP" 2>/dev/null; ZLP=; return 0; }
        sleep 0.5
    done
    echo "FINDING drain($phase): zl4 did not exit within 10 s of SIGTERM with no peers left; killing it"
    kill -9 "$ZLP" 2>/dev/null
    wait "$ZLP" 2>/dev/null
    ZLP=
}

check_stale() {
    local sg sf
    sg=$(metric stale_gen); sf=$(metric stale_free)
    [ "${sg:-0}" -eq 0 ] && [ "${sf:-0}" -eq 0 ] || fail "stale completions fired (gen=$sg free=$sf): the lifetime invariant broke — capture $LOGS and report"
}

$BENCH server $BACK > "$LOGS/server.log" 2>&1 &
SRV=$!
for i in $(seq 1 25); do
    (exec 3<>"/dev/tcp/127.0.0.1/$BACK") 2>/dev/null && break
    sleep 0.2
done

for V in off 200us 50us; do
    # --- idle ---------------------------------------------------------------
    echo "=== $V: idle 10 s ==="
    start_zl4 $V idle
    read E0 C0 S0 W0 T0 < <(snap)
    sleep 10
    read E1 C1 S1 W1 T1 < <(snap)
    echo "FINDING P1($V): idle 10s deltas: enters=$((E1-E0)) cqes=$((C1-C0)) sqes=$((S1-S0)) wait_timeouts=$((W1-W0))"
    check_stale

    # --- reap: housekeeping must survive losing the tick op ------------------
    echo "=== $V: silent conn, idle_timeout 5 s ==="
    ( exec 3<>"/dev/tcp/127.0.0.1/$PORT"; sleep 9 ) &
    HOLD=$!
    sleep 8   # idle_timeout 5 s + tick slack
    ACT=$(metric conns_active); TMO=$(metric timeouts)
    kill $HOLD 2>/dev/null; wait $HOLD 2>/dev/null
    echo "FINDING P1-housekeeping($V): 8 s after a silent connect: conns_active=$ACT timeouts=$TMO (reap needs conns_active=0, timeouts>=1)"
    stop_zl4 "$V-idle"

    # --- rr ------------------------------------------------------------------
    echo "=== $V: rr 50 x 64 B x 10 s ==="
    start_zl4 $V rr
    read U0 SY0 < <(awk '{print $14, $15}' /proc/$ZLP/stat)
    read E0 C0 S0 W0 T0 < <(snap)
    RRLINE=$($BENCH rr $PORT 50 64 10 | tee "$LOGS/$V-rr.log")
    read E1 C1 S1 W1 T1 < <(snap)
    read U1 SY1 < <(awk '{print $14, $15}' /proc/$ZLP/stat)
    RATIO=$(awk -v c=$((C1-C0)) -v e=$((E1-E0)) 'BEGIN {printf "%.2f", e ? c/e : 0}')
    echo "FINDING P2($V): rr deltas: enters=$((E1-E0)) cqes=$((C1-C0)) sqes=$((S1-S0)) wait_timeouts=$((W1-W0)) cqes/enters=$RATIO"
    echo "FINDING P3($V): $RRLINE"
    echo "FINDING P4($V): utime=$((U1-U0)) stime=$((SY1-SY0)) jiffies over the rr phase"
    check_stale
    stop_zl4 "$V-rr"

    # --- bulk ----------------------------------------------------------------
    echo "=== $V: bulk x3 ==="
    start_zl4 $V bulk
    for i in 1 2 3; do $BENCH bulk $PORT 4 134217728; done | tee "$LOGS/$V-bulk.log"
    MED=$(awk '{for (i = 1; i < NF; i++) if ($(i + 1) == "MB/s") print $i}' "$LOGS/$V-bulk.log" \
          | sort -n | awk '{v[NR] = $0} END {print v[int((NR + 1) / 2)]}')
    [ -n "$MED" ] || fail "bulk produced no rate ($V)"
    echo "FINDING P5($V): bulk median of 3 = ${MED} MB/s"
    check_stale
    stop_zl4 "$V-bulk"
done

echo "minwait rig complete; logs in $LOGS"
