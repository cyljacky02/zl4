#!/usr/bin/env bash
# bundle.sh — the recv-bundle rig (issue #43).
#
# Two variants of the same binary on conf/zl4-bundle.conf (one worker,
# 5 s idle timeout), in one job so every comparison is same-population:
#
#   off  today's single-buffer multishot receive (recv_bundle absent)
#   on   recv_bundle on: one completion may span several provided buffers
#
# Phases per variant, counters read as deltas around each phase:
#
#   idle   5 s, no traffic — startup sanity; every bundle counter stays 0.
#   reap   one silent connection; the 5 s idle_timeout must still fire.
#   rr     50 conns x 64 B x 10 s. P1: a 64 B message never spans buffers,
#          so on/off must agree within noise — req/s, p50/p99, CPU.
#   bulk   3 x (4 conns x 1 GiB). P2: bundles engage — mean span >= 4
#          buffers, CQEs per MiB down >= 3x. P3: the payoff — MB/s and
#          utime+stime per GiB.
#   churn  50 parallel x 10 s. P4: setup/teardown untouched, parity.
#
# P5 everywhere: zl4_bundle_desync, zl4_stale_gen, zl4_stale_free zero;
# zl4_bufs_held returns to zero once traffic stops.
#
# Output contract: lines beginning FINDING are experimental results either
# way; the script exits nonzero only when the rig itself broke (zl4 died,
# a must-stay-zero counter fired, a variant refused to start).
set -u
cd "$(dirname "$0")"

ZL4=../zig-out/bin/zl4
BENCH=./bench
STATS=http://127.0.0.1:9704/metrics
PORT=8405
BACK=9505
BULK_BYTES=1073741824
LOGS=${LOGS:-/tmp/bundle-rig}
mkdir -p "$LOGS"

SRV= ZLP=
cleanup() {
    [ -n "$ZLP" ] && kill "$ZLP" 2>/dev/null
    [ -n "$SRV" ] && kill "$SRV" 2>/dev/null
    wait 2>/dev/null
}
trap cleanup EXIT INT TERM

fail() { echo "RIG-BROKEN: $*"; exit 1; }

scrape() { curl -sf "$STATS" 2>/dev/null; }
metric() { scrape | awk -v k="zl4_$1" '$1==k {print $2}'; }

# One snapshot line: the counters every phase differences.
snap() {
    scrape | awk '
        $1=="zl4_enters"           {e=$2}
        $1=="zl4_cqes"             {c=$2}
        $1=="zl4_sqes"             {s=$2}
        $1=="zl4_recv_bundles"     {b=$2}
        $1=="zl4_recv_bundle_bufs" {f=$2}
        END {print e, c, s, b, f}'
}

start_zl4() {
    local variant=$1
    cp conf/zl4-bundle.conf "$LOGS/$variant.conf"
    [ "$variant" = on ] && echo "recv_bundle on" >> "$LOGS/$variant.conf"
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

# A phase that cannot scrape has nothing to difference: RIG-BROKEN, never
# a silent zero (a dead endpoint must not pass a must-stay-zero check).
require_stats() {
    scrape > /dev/null || fail "stats endpoint unreachable ($1)"
}

# The must-stay-zero counters, all three: stale_* is the lifetime invariant,
# bundle_desync is the FIFO-attribution invariant (issue #43 P5).
check_invariants() {
    local m sg sf bd
    m=$(scrape) || true
    [ -n "$m" ] || fail "stats endpoint unreachable (check_invariants)"
    sg=$(echo "$m" | awk '$1=="zl4_stale_gen" {print $2}')
    sf=$(echo "$m" | awk '$1=="zl4_stale_free" {print $2}')
    bd=$(echo "$m" | awk '$1=="zl4_bundle_desync" {print $2}')
    [ "${sg:-1}" -eq 0 ] && [ "${sf:-1}" -eq 0 ] || fail "stale completions fired (gen=$sg free=$sf): the lifetime invariant broke — capture $LOGS and report"
    [ "${bd:-1}" -eq 0 ] || fail "bundle_desync=$bd: buffer attribution lost FIFO sync — capture $LOGS and report"
}

# All relay buffers must come home once traffic stops (settle covers the
# once-per-loop gauge update and any zero-copy stragglers).
check_bufs_home() {
    local phase=$1 held
    sleep 1
    held=$(metric bufs_held)
    [ "${held:-0}" -eq 0 ] || fail "bufs_held=$held after $phase: buffers leaked out of the ring"
}

$BENCH server $BACK > "$LOGS/server.log" 2>&1 &
SRV=$!
UP=
for i in $(seq 1 25); do
    (exec 3<>"/dev/tcp/127.0.0.1/$BACK") 2>/dev/null && { UP=1; break; }
    sleep 0.2
done
[ -n "$UP" ] || { cat "$LOGS/server.log"; fail "echo backend never came up on :$BACK"; }

for V in off on; do
    # --- idle + reap ---------------------------------------------------------
    echo "=== $V: idle 5 s ==="
    start_zl4 $V idle
    require_stats "phase start"
    read E0 C0 S0 B0 F0 < <(snap)
    sleep 5
    require_stats "phase end"
    read E1 C1 S1 B1 F1 < <(snap)
    echo "FINDING idle($V): 5s deltas: enters=$((E1-E0)) cqes=$((C1-C0)) sqes=$((S1-S0)) bundles=$((B1-B0)) bundle_bufs=$((F1-F0))"
    check_invariants

    echo "=== $V: silent conn, idle_timeout 5 s ==="
    ( exec 3<>"/dev/tcp/127.0.0.1/$PORT"; sleep 9 ) &
    HOLD=$!
    sleep 8   # idle_timeout 5 s + tick slack
    ACT=$(metric conns_active); TMO=$(metric timeouts)
    kill $HOLD 2>/dev/null; wait $HOLD 2>/dev/null
    echo "FINDING reap($V): 8 s after a silent connect: conns_active=$ACT timeouts=$TMO (reap needs conns_active=0, timeouts>=1)"
    stop_zl4 "$V-idle"

    # --- rr: P1 --------------------------------------------------------------
    echo "=== $V: rr 50 x 64 B x 10 s ==="
    start_zl4 $V rr
    read U0 SY0 < <(awk '{print $14, $15}' /proc/$ZLP/stat)
    require_stats "phase start"
    read E0 C0 S0 B0 F0 < <(snap)
    RRLINE=$($BENCH rr $PORT 50 64 10 | tee "$LOGS/$V-rr.log")
    require_stats "phase end"
    read E1 C1 S1 B1 F1 < <(snap)
    read U1 SY1 < <(awk '{print $14, $15}' /proc/$ZLP/stat)
    echo "FINDING P1($V): $RRLINE"
    echo "FINDING P1-cpu($V): utime=$((U1-U0)) stime=$((SY1-SY0)) jiffies over the rr phase"
    echo "FINDING P1-ops($V): rr deltas: enters=$((E1-E0)) cqes=$((C1-C0)) sqes=$((S1-S0)) bundles=$((B1-B0)) bundle_bufs=$((F1-F0))"
    check_invariants
    check_bufs_home "$V-rr"
    stop_zl4 "$V-rr"

    # --- bulk: P2 + P3 -------------------------------------------------------
    echo "=== $V: bulk 3 x (4 x 1 GiB) ==="
    start_zl4 $V bulk
    read U0 SY0 < <(awk '{print $14, $15}' /proc/$ZLP/stat)
    require_stats "phase start"
    read E0 C0 S0 B0 F0 < <(snap)
    for i in 1 2 3; do $BENCH bulk $PORT 4 $BULK_BYTES; done | tee "$LOGS/$V-bulk.log"
    require_stats "phase end"
    read E1 C1 S1 B1 F1 < <(snap)
    read U1 SY1 < <(awk '{print $14, $15}' /proc/$ZLP/stat)
    MED=$(awk '{for (i = 1; i < NF; i++) if ($(i + 1) == "MB/s") print $i}' "$LOGS/$V-bulk.log" \
          | sort -n | awk '{v[NR] = $0} END {print v[int((NR + 1) / 2)]}')
    [ -n "$MED" ] || fail "bulk produced no rate ($V)"
    # 3 reps x 4 conns x BULK_BYTES, relayed once each way through the proxy.
    GIB=$(awk -v b=$BULK_BYTES 'BEGIN {printf "%.1f", 3 * 4 * b / 1073741824}')
    JPG=$(awk -v u=$((U1-U0)) -v s=$((SY1-SY0)) -v g="$GIB" 'BEGIN {printf "%.1f", (u + s) / g}')
    SPAN=$(awk -v b=$((B1-B0)) -v f=$((F1-F0)) 'BEGIN {printf "%.2f", b ? f/b : 0}')
    echo "FINDING P3($V): bulk median of 3 = ${MED} MB/s; utime=$((U1-U0)) stime=$((SY1-SY0)) jiffies over ${GIB} GiB = ${JPG} jiffies/GiB"
    echo "FINDING P2($V): bulk deltas: cqes=$((C1-C0)) enters=$((E1-E0)) bundles=$((B1-B0)) bundle_bufs=$((F1-F0)) mean_span=$SPAN"
    check_invariants
    check_bufs_home "$V-bulk"
    stop_zl4 "$V-bulk"

    # --- churn: P4 -----------------------------------------------------------
    echo "=== $V: churn 50 x 10 s ==="
    start_zl4 $V churn
    CHLINE=$($BENCH churn $PORT 50 10 | tee "$LOGS/$V-churn.log")
    echo "FINDING P4($V): $CHLINE"
    check_invariants
    check_bufs_home "$V-churn"
    stop_zl4 "$V-churn"
done

echo "bundle rig complete; logs in $LOGS"
