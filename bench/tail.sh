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
# Sweep: 64 B rr at CONNS_SWEEP (default 32 128 512 1024) x REPS fresh
# proxy invocations x SECS each. W=1, so c512 is the rental's ~512
# conns/worker past-knee point seen by one worker.
#
# Captured per rep, all as FINDING lines (issue #45's predictions):
#   point  the generator's own line: req/s, p50/p99/p99.9, errors  (P1, P5)
#   split  the same samples by cohort: each connection's first     (P6-P9)
#          exchange (n = conns; carries the proxy's accept and
#          upstream connect) versus every later one. A run's N
#          first exchanges are 0.1-0.3% of its samples at c1024 x 10 s,
#          which is exactly where a whole-run p99.9 is read.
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
LOGS=${LOGS:-/tmp/tail-rig}
mkdir -p "$LOGS"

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

fail() { echo "RIG-BROKEN: $*"; exit 1; }

scrape() { curl -sf "$STATS" 2>/dev/null; }
metric() { scrape | awk -v k="zl4_$1" '$1==k {print $2}'; }

# A phase that cannot scrape has nothing to difference: RIG-BROKEN, never
# a silent zero or a negative delta (bundle.sh's rule).
require_stats() {
    scrape > /dev/null || fail "stats endpoint unreachable ($1)"
}

# The proxy must be alive at both ends of a rep, or its /proc CPU read
# comes back empty and biases the cpu FINDING.
require_proxy() {
    kill -0 "$PROXY" 2>/dev/null || fail "proxy died mid-rep ($1)"
}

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
    # 2 s settle: c1024 tears down ~2k sockets after the generator exits,
    # and the gauge updates once per worker loop.
    local tag=$1 held
    sleep 2
    held=$(metric bufs_held)
    [ "${held:-0}" -eq 0 ] || fail "bufs_held=$held after $tag: buffers leaked out of the ring"
}

start_proxy() { # variant tag
    local variant=$1 tag=$2
    case "$variant" in
        zl4-2048|zl4-8192|zl4-nopre)
            cp conf/zl4-tail.conf "$LOGS/$variant.conf"
            [ "$variant" = zl4-8192 ] && echo "buffers 8192" >> "$LOGS/$variant.conf"
            [ "$variant" = zl4-nopre ] && echo "presize_fds off" >> "$LOGS/$variant.conf"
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
        haproxy)
            $PIN_PROXY haproxy -f conf/haproxy-tail.cfg -db > "$LOGS/proxy-$tag.log" 2>&1 &
            PROXY=$!
            # Bounded poll on the listen port, like the backend loop — a
            # slow bind must not be reported as a failed smoke test.
            local i up=
            for i in $(seq 1 25); do
                (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null && { up=1; break; }
                kill -0 $PROXY 2>/dev/null || { cat "$LOGS/proxy-$tag.log"; fail "haproxy exited at startup ($tag)"; }
                sleep 0.2
            done
            [ -n "$up" ] || { cat "$LOGS/proxy-$tag.log"; fail "haproxy never came up on :$PORT ($tag)"; }
            ;;
    esac
    # A proxy that is up but not relaying would spend the rep producing a
    # plausible zero; one end-to-end exchange before the clock starts.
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

echo "FINDING env: $(uname -r), $NPROC cores, sweep [$CONNS_SWEEP] x $REPS reps x ${SECS}s, variants [$VARIANTS]"

for V in $VARIANTS; do
    for C in $CONNS_SWEEP; do
        for R in $(seq 1 "$REPS"); do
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

            # The generator prints two lines: the whole-run summary and the
            # `rr-split` cohort line. They are kept apart here so that every
            # FINDING stays one line and the summary's fields keep the
            # positions the earlier runs' logs have.
            GEN_OUT=$($PIN_GEN timeout $((SECS * 10 + 60)) $BENCH rr $PORT "$C" $SIZE "$SECS" | tee "$LOGS/$TAG-gen.txt")
            if [ -n "$IS_ZL4" ]; then
                kill "$SAMPLER" 2>/dev/null; wait "$SAMPLER" 2>/dev/null; SAMPLER=
            fi
            LINE=$(grep '^rr conns=' <<< "$GEN_OUT")
            SPLIT=$(grep '^rr-split conns=' <<< "$GEN_OUT")
            [ -n "$LINE" ] || { stop_proxy "$TAG"; fail "generator produced no output ($TAG)"; }
            [ -n "$SPLIT" ] || { stop_proxy "$TAG"; fail "generator produced no rr-split line ($TAG)"; }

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
            echo "FINDING cpu($TAG): utime=$((U1-U0)) stime=$((SY1-SY0)) jiffies over ${SECS}s"
            echo "FINDING tcp($TAG): $(tcpdelta "$LOGS/$TAG-tcp0.txt" "$LOGS/$TAG-tcp1.txt")"
            if [ -n "$IS_ZL4" ]; then
                echo "FINDING ops($TAG): buf_exhausted=$((A1-A0)) backpressure=$((B1-B0)) cq_overflow=$((C1-C0)) sq_full=$((D1-D0)) cqes=$((E1-E0)) sqes=$((F1-F0)) enters=$((G1-G0)) loop_iterations=$((H1-H0)) conns_accepted=$((I1-I0))"
                echo "FINDING peak($TAG): $(awk 'NF==2 {if ($1>h) h=$1; if ($2>c) c=$2} END {print "bufs_held_max=" h+0, "conns_active_max=" c+0}' "$LOGS/$TAG-samples.txt")"
                check_invariants
                check_bufs_home "$TAG"
            fi
            stop_proxy "$TAG"
        done
    done
done

echo "tail rig complete; logs in $LOGS"
