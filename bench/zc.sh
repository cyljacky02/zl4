#!/usr/bin/env bash
# zc.sh — the zero-copy defect rig (issues #20, #21, #24, #61, #72).
#
# Seven phases against conf/zl4-zc.conf (one worker, 16 MiB arena, 6 s idle
# timeout, 3 s drain timeout), each on a fresh zl4 so counters
# read from zero:
#
#   A  isolation (#20) and corruption (#24): ten byte-verifying slow readers
#      pin the arena through stalled ZC notifications while rr victims run
#      beside them. The metrics tell the #20 story (zc_held_down climbing
#      while backpressure understates it, victims parking on buf_exhausted);
#      the slowread verifier is the #24 corruption detector; zc_partial says
#      whether #24's precondition armed at all.
#   B  abortive teardown (#21, rst arm): slow readers RST mid-stall; the
#      pool must drain back to zero.
#   C  silent peer (#21, hold arm): slow readers stop reading and never
#      close. idle_timeout reaps them; an uncancellable ZC send would leave
#      conns_live pinned above zero (conns_active cannot see this — it is
#      decremented when close begins). Killing the clients releases whatever
#      was stuck, which separates "leaked forever" from "hostage to the
#      peer".
#   D  graceful shutdown (#21, drain arm): SIGTERM while silent peers hold.
#      The stats endpoint dies with the signal, so the observables are the
#      process itself — drain_timeout's forced close re-runs beginClose,
#      which returns early on .closing, so a stuck ZC send should hold the
#      whole process past its drain deadline — and the "final counters"
#      block zl4 logs on exit.
#   E  the throughput gauge: bulk x3 through the ZC listener on the
#      runner's own memlock limit, the number any accounting change is
#      priced against; since #59 it also reads zc_bytes and zc_copied.
#   F  the ENOMEM backoff (#61): a bulk pass under a memlock hard limit
#      tight enough that the kernel refuses pins on purpose, since phase E
#      met the refusal 61, 3 and 0 times on three consecutive runs. It reads
#      the arithmetic identity behind #61 and requires #72's no-slot counter
#      and histogram to stay zero while thousands of backoff copies run.
#   G  slot exhaustion (#72): one client closes its advertised receive
#      window, then paces eligible echoes into zl4's send buffer while their
#      notifications remain owed. A 64 B request/response control first
#      proves sub-threshold sends count in neither outcome. The fixture runs
#      against both supported slot layouts; four-slot loopback exhaustion is
#      strict plumbing evidence, while an eight-slot non-hit is recorded as
#      not reached on loopback rather than treated as a causal result.
#
# Output contract: lines beginning FINDING are experimental results either
# way (confirmations and clean passes both); the script exits nonzero only
# when the rig itself is broken (zl4 died, zero-copy never engaged, a stale
# counter fired — the last means the lifetime invariant broke, which is
# bigger news than anything this rig was looking for).
set -u
cd "$(dirname "$0")"

ZL4=${ZL4:-../zig-out/bin/zl4}
ZC_SLOTS=${ZC_SLOTS:-4}
case "$ZC_SLOTS" in 4|8) ;; *) echo "ZC_SLOTS must be 4 or 8, got '$ZC_SLOTS'" >&2; exit 1 ;; esac
ZCSLOT_BURSTS=$(( ZC_SLOTS * 8 ))
BENCH=./bench
STATS=http://127.0.0.1:9702/metrics
PORT=8402
VPORT=8403     # the victims' listener: no zerocopy, its own backend
SLOTPORT=8404  # #72's isolated 16 KiB listener
BACK=9502
VBACK=9503
LOGS=${LOGS:-/tmp/zc-rig}
mkdir -p "$LOGS"

SRV= VSRV= ZLP=
cleanup() {
    [ -n "${HOLDPID:-}" ] && kill -9 "$HOLDPID" 2>/dev/null
    [ -n "$ZLP" ] && kill "$ZLP" 2>/dev/null
    [ -n "$SRV" ] && kill "$SRV" 2>/dev/null
    [ -n "$VSRV" ] && kill "$VSRV" 2>/dev/null
    wait 2>/dev/null
}
trap cleanup EXIT

fail() { echo "RIG-BROKEN: $*"; exit 1; }

scrape() { curl -sf "$STATS" 2>/dev/null; }
metric() { scrape | awk -v k="zl4_$1" '$1==k {print $2}'; }
hist_count() {
    scrape | awk -v p="$1" '$1 == "zl4_zc_send_size_bytes_count{path=\"" p "\"}" {print $2}'
}

# identity_line PHASE ZEROCOPY_SENDS ZC_COPIED ZC_ENOMEM — #61's arithmetic
# on loopback, where every delivered zero-copy send reports copied: the
# excess of zc_copied over (zerocopy_sends - zc_enomem) is the number of
# refused sends whose notification was counted as a copy. It reads
# zc_enomem while refusals count (before the fix) and 0 once they do not;
# with zc_enomem=0 it says nothing about #61 either way, and it also reads
# 0 on a kernel that never flushes a refused send's notification (no F_MORE
# on the failure CQE; 6.12 and 6.17 both do), so a lone 0 is read against a
# before row on the same kernel — 174,797 on run 33861019106.
identity_line() {
    local excess=$(( ${3:-0} - (${2:-0} - ${4:-0}) ))
    echo "FINDING #61-identity($1): zc_copied - (zerocopy_sends - zc_enomem) = $excess (zerocopy_sends=${2:-?} zc_copied=${3:-?} zc_enomem=${4:-?}; 0 = a refused send's notification no longer counts as a copy, zc_enomem = it still does)"
}

# start_zl4 PHASE [MEMLOCK-KIB]: with a limit, zl4 starts under that
# RLIMIT_MEMLOCK, soft and hard both (bash's ulimit sets both when given
# neither -H nor -S; -H alone left the soft limit above the new hard one,
# which setrlimit refuses with EINVAL, so bash's builtin failed and zl4
# was never started — run 33860727017). Lowering needs no privilege, and
# zl4's startup raise of soft to hard is then a no-op. A failed ulimit
# ends the subshell before the exec, and the startup wait reports it.
start_zl4() {
    (
        if [ -n "${2:-}" ]; then ulimit -l "$2" || exit 1; fi
        exec $ZL4 -c conf/zl4-zc.conf
    ) > "$LOGS/zl4-$1.log" 2>&1 &
    ZLP=$!
    local i
    for i in $(seq 1 50); do
        if scrape > /dev/null; then
            grep -q "zero-copy transmit: $ZC_SLOTS notification slots per direction" "$LOGS/zl4-$1.log" \
                || fail "zl4 did not report the expected $ZC_SLOTS-slot layout ($1)"
            return 0
        fi
        kill -0 $ZLP 2>/dev/null || { cat "$LOGS/zl4-$1.log"; fail "zl4 exited at startup ($1)"; }
        sleep 0.2
    done
    fail "stats endpoint never came up ($1)"
}

# Never trust the thing under test to exit: SIGTERM starts ADR-0008's drain,
# and a connection stuck in .closing (#21) can hold the drain open forever.
# A zl4 that outlives its drain deadline here is a FINDING, not a hang.
stop_zl4() {
    local phase=$1 i
    kill "$ZLP" 2>/dev/null
    for i in $(seq 1 20); do
        kill -0 "$ZLP" 2>/dev/null || { wait "$ZLP" 2>/dev/null; ZLP=; return 0; }
        sleep 0.5
    done
    echo "FINDING #21-drain($phase): zl4 did not exit within 10 s of SIGTERM (drain_timeout 3 s) with no peers left — forced close cannot free something; killing it"
    kill -9 "$ZLP" 2>/dev/null
    wait "$ZLP" 2>/dev/null
    ZLP=
}

$BENCH server $BACK > "$LOGS/server.log" 2>&1 &
SRV=$!
$BENCH server $VBACK > "$LOGS/vserver.log" 2>&1 &
VSRV=$!
for p in $BACK $VBACK; do
    for i in $(seq 1 25); do
        (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null && break
        sleep 0.2
    done
done

# --- Phase A: isolation and corruption -------------------------------------
# At the four-slot floor ten slow connections can pin up to 20 MiB of a
# 16 MiB arena, so exhaustion is guaranteed rather than marginal; eight
# slots only strengthens that precondition.
echo "=== phase A: 10 slowread(fin) x 8 MiB, stall 6 s, 16 rr victims ==="
start_zl4 a
$BENCH slowread $PORT 10 8388608 6000 fin > "$LOGS/a-slow.log" 2>&1 &
SLOW=$!
# Victims on their own listener and backend: they share only the worker and
# its arena with the slow readers — the coupling #20 is actually about.
$BENCH rr $VPORT 16 64 14 > "$LOGS/a-rr.log" 2>&1 &
RR=$!

: > "$LOGS/a-metrics.log"
PEAK_HELD=0
for t in $(seq 1 15); do
    sleep 1
    line=$(scrape | awk '
        $1=="zl4_zc_held_down"  {h=$2}
        $1=="zl4_zc_held_up"    {u=$2}
        $1=="zl4_backpressure"  {b=$2}
        $1=="zl4_buf_exhausted" {x=$2}
        $1=="zl4_bufs_held"     {f=$2}
        $1=="zl4_zc_partial"    {p=$2}
        END {printf "held_down=%d held_up=%d backpressure=%d buf_exhausted=%d bufs_held=%d zc_partial=%d", h, u, b, x, f, p}')
    echo "t+${t}s $line" >> "$LOGS/a-metrics.log"
    v=${line#held_down=}; v=${v%% *}; v=${v:-0}
    [ "$v" -gt "$PEAK_HELD" ] && PEAK_HELD=$v
done
wait $SLOW; wait $RR

ZCS=$(metric zerocopy_sends);  PART=$(metric zc_partial)
BP=$(metric backpressure);     BX=$(metric buf_exhausted)
SG=$(metric stale_gen);        SF=$(metric stale_free)
cat "$LOGS/a-slow.log" "$LOGS/a-rr.log"
[ "${ZCS:-0}" -gt 0 ] || fail "zerocopy never engaged (zerocopy_sends=0) — the rig is not testing what it claims"
[ "${SG:-0}" -eq 0 ] && [ "${SF:-0}" -eq 0 ] || fail "stale completions fired (gen=$SG free=$SF): the lifetime invariant broke — capture $LOGS and report"
CORRUPT=$(awk '/^slowread/ {for (i=1;i<=NF;i++) if ($i ~ /^corrupt=/) {sub("corrupt=","",$i); print $i}}' "$LOGS/a-slow.log")
echo "FINDING #20: peak zc_held_down=${PEAK_HELD} bytes pinned outside recv_high accounting (backpressure=$BP, victims parked buf_exhausted=$BX; timeline in a-metrics.log)"
echo "FINDING #24-precondition: zc_partial=$PART partial zero-copy completions"
if [ "${CORRUPT:-0}" -gt 0 ]; then
    echo "FINDING #24-CORRUPTION: $CORRUPT corrupted bytes read back through the proxy — see a-slow.log for first_bad offsets"
else
    echo "FINDING #24: no corruption observed this run (corrupt=0; the window needs the partial's remainder released before its notification)"
fi
stop_zl4 a

# --- Phase B: abortive teardown --------------------------------------------
echo "=== phase B: 4 slowread(rst) x 4 MiB, stall 3 s ==="
start_zl4 b
$BENCH slowread $PORT 4 4194304 3000 rst > "$LOGS/b-slow.log" 2>&1
sleep 8
LIVE=$(metric conns_live); ACT=$(metric conns_active); HELD=$(metric bufs_held)
cat "$LOGS/b-slow.log"
echo "FINDING #21-rst: conns_live=$LIVE conns_active=$ACT bufs_held=$HELD after RST teardown and 8 s idle (all should be 0)"
stop_zl4 b

# --- Phase C: silent peer ---------------------------------------------------
echo "=== phase C: 4 slowread(hold) x 4 MiB, idle_timeout must reap ==="
start_zl4 c
$BENCH slowread $PORT 4 4194304 3000 hold > "$LOGS/c-slow.log" 2>&1 &
HOLDPID=$!
for i in $(seq 1 60); do
    grep -q "slowread holding" "$LOGS/c-slow.log" && break
    sleep 0.5
done
grep -q "slowread holding" "$LOGS/c-slow.log" || fail "hold phase never reached the holding state"
sleep 12   # idle_timeout is 6 s; give the reap and its cancels time to land
T1=$(metric timeouts); LIVE1=$(metric conns_live); ACT1=$(metric conns_active); HELD1=$(metric bufs_held)
kill -9 $HOLDPID 2>/dev/null; wait $HOLDPID 2>/dev/null; HOLDPID=
sleep 5
LIVE2=$(metric conns_live); HELD2=$(metric bufs_held)
echo "FINDING #21-hold: after reap (timeouts=$T1) with peers still silent: conns_live=$LIVE1 conns_active=$ACT1 bufs_held=$HELD1; after killing the peers: conns_live=$LIVE2 bufs_held=$HELD2"
if [ "${LIVE1:-0}" -gt 0 ] && [ "${LIVE2:-0}" -eq 0 ]; then
    echo "FINDING #21-hold: CONFIRMED — connections were hostage to the silent peer (stuck at $LIVE1, released only by the peer's RST)"
elif [ "${LIVE1:-0}" -gt 0 ]; then
    echo "FINDING #21-hold: conns_live still $LIVE2 after peer death — worse than predicted, capture $LOGS"
else
    echo "FINDING #21-hold: not reproduced — teardown drained despite the silent peer"
fi
stop_zl4 c

# --- Phase D: graceful shutdown under a stuck ZC send -----------------------
echo "=== phase D: 4 slowread(hold), SIGTERM mid-hold, drain_timeout 3 s ==="
start_zl4 d
$BENCH slowread $PORT 4 4194304 3000 hold > "$LOGS/d-slow.log" 2>&1 &
HOLDPID=$!
for i in $(seq 1 60); do
    grep -q "slowread holding" "$LOGS/d-slow.log" && break
    sleep 0.5
done
grep -q "slowread holding" "$LOGS/d-slow.log" || fail "drain phase never reached the holding state"
sleep 2   # let the reap begin so connections are already .closing at SIGTERM
kill -TERM "$ZLP"
sleep 8   # drain_timeout is 3 s; a clean drain exits well inside this
if kill -0 "$ZLP" 2>/dev/null; then
    echo "FINDING #21-drain: CONFIRMED — zl4 still alive 8 s after SIGTERM (drain_timeout 3 s): the forced close cannot unstick the ZC send"
    STUCK=1
else
    echo "FINDING #21-drain: zl4 exited within the drain window despite silent peers"
    STUCK=0
fi
kill -9 $HOLDPID 2>/dev/null; wait $HOLDPID 2>/dev/null; HOLDPID=
RELEASED=timeout
for i in $(seq 1 30); do
    kill -0 "$ZLP" 2>/dev/null || { RELEASED=${i}; break; }
    sleep 0.5
done
if [ "$RELEASED" = timeout ]; then
    echo "FINDING #21-drain: zl4 STILL alive 15 s after the peers died — worse than predicted, capture $LOGS"
    kill -9 "$ZLP" 2>/dev/null
elif [ "$STUCK" = 1 ]; then
    echo "FINDING #21-drain: peer death released the drain (~$((RELEASED / 2)) s) — shutdown was hostage to the silent peer"
fi
wait "$ZLP" 2>/dev/null; ZLP=
grep -A 40 "final counters" "$LOGS/zl4-d.log" | head -12 || true

# --- Phase E: the zero-copy throughput gauge --------------------------------
# Three well-behaved bulk transfers through the ZC listener, so the price of
# any accounting change (#20's fix pauses receives earlier) is a number on
# the same conf, comparable across commits.
echo "=== phase E: bulk x3 through the ZC listener ==="
start_zl4 e
for i in 1 2 3; do $BENCH bulk $PORT 4 134217728; done | tee "$LOGS/e-bulk.log"
MED=$(awk '{for (i = 1; i < NF; i++) if ($(i + 1) == "MB/s") print $i}' "$LOGS/e-bulk.log" \
      | sort -n | awk '{v[NR] = $0} END {print v[int((NR + 1) / 2)]}')
[ -n "$MED" ] || fail "bulk produced no rate"
ZCS=$(metric zerocopy_sends); ZEN=$(metric zc_enomem)
# Issue #59's two counters, read here first. zc_copied equals
# zerocopy_sends on this rig, and that is the kernel, not a defect: a
# packet looped to a local socket is copied at delivery
# (__netif_receive_skb_core -> skb_orphan_frags_rx -> skb_copy_ubufs,
# msg_zerocopy.rst's "deferred copy"), so loopback never delivers
# zero-copy — run 33751404727 read 24775 of 24775. zc_bytes is what the
# threshold carried; the NIC row is where zc_copied can be zero.
ZCB=$(metric zc_bytes); ZCC=$(metric zc_copied)
echo "FINDING #20-price: bulk median of 3 = ${MED} MB/s through the zerocopy listener (zerocopy_sends=$ZCS zc_bytes=${ZCB:-n/a} zc_copied=${ZCC:-n/a} zc_enomem=${ZEN:-n/a})"
identity_line E "$ZCS" "$ZCC" "$ZEN"
stop_zl4 e

# --- Phase F: the ENOMEM backoff under a tight memlock limit (#61) ---------
# One bulk pass on the same conf with zl4's RLIMIT_MEMLOCK hard limit
# lowered to MEMLOCK_KIB. On this runner's kernel (6.17: io_send_zc_prep
# charges (len >> 12) + 2 pages per in-flight zero-copy send, both opcodes,
# see zc_enomem's doc in src/metrics.zig) four connections with four slots
# each and sends of up to a quarter-megabyte (recv_high) can hold about
# 4 MiB, so 2 MiB refuses a good share of them without starving the knob;
# the runner's default limit is printed beside it so the two can be read
# together. zc_enomem here is a count of refusals the backoff let through:
# before #61's fix every refused send's own notification lifted the backoff
# (and kick lifted it whenever no whole buffer was parked), so it counts
# attempts, about one per send while the limit is full; after it, the
# backoff holds while any notification is owed on the direction and a
# refused send's own notification does not lift it.
MEMLOCK_KIB=${MEMLOCK_KIB:-2048}
echo "=== phase F: bulk x1 through the ZC listener under a ${MEMLOCK_KIB} KiB memlock hard limit ==="
DEF_KIB=$(ulimit -H -l)
start_zl4 f "$MEMLOCK_KIB"
$BENCH bulk $PORT 4 134217728 | tee "$LOGS/f-bulk.log"
FRATE=$(awk '{for (i = 1; i < NF; i++) if ($(i + 1) == "MB/s") print $i}' "$LOGS/f-bulk.log")
[ -n "$FRATE" ] || fail "phase F bulk produced no rate"
# The last sends' notifications land after the client's close; give them a
# moment so the identity is read on a settled counter set.
sleep 1
ZCS=$(metric zerocopy_sends); ZEN=$(metric zc_enomem); ZCC=$(metric zc_copied); ZCB=$(metric zc_bytes)
ZNS=$(metric zc_no_slot); ZC_HIST=$(hist_count zerocopy); NS_HIST=$(hist_count no_slot)
[ "${ZCS:-0}" -gt 0 ] || fail "zero-copy never engaged under the ${MEMLOCK_KIB} KiB limit (zerocopy_sends=0): the limit starves the knob, raise MEMLOCK_KIB"
[ "${ZEN:-0}" -gt 0 ] || fail "no refusal under ${MEMLOCK_KIB} KiB: phase F did not exercise ENOMEM backoff"
[ "${ZNS:-0}" -eq 0 ] && [ "${NS_HIST:-0}" -eq 0 ] || fail "ENOMEM-backoff copying leaked into #72 metrics (zc_no_slot=${ZNS:-missing} no_slot_hist=${NS_HIST:-missing})"
[ "${ZC_HIST:-missing}" = "$ZCS" ] || fail "backoff phase's zerocopy histogram count $ZC_HIST disagrees with zerocopy_sends $ZCS"
echo "FINDING #61-limit: bulk x1 = ${FRATE} MB/s under memlock hard ${MEMLOCK_KIB} KiB (runner default ${DEF_KIB} KiB): zerocopy_sends=$ZCS zc_bytes=${ZCB:-n/a} zc_copied=${ZCC:-n/a} zc_enomem=$ZEN"
identity_line F "$ZCS" "$ZCC" "$ZEN"
echo "FINDING #72-backoff-control: zc_enomem=$ZEN with zc_no_slot=0 and no_slot histogram=0 under ${MEMLOCK_KIB} KiB"
stop_zl4 f

# --- Phase G: eligible send with every zero-copy slot occupied (#72) -------
# zcslots closes one client's receive window with a sub-threshold prefill,
# then sends eight times the compiled slot count in paced 32 KiB bursts. TCP
# may segment or coalesce those into a different number of relay decisions;
# the extra attempts leave margin for that variation while the closed window
# keeps notifications owed until an eligible decision observes every slot
# occupied.
echo "=== phase G: 64 B control, then one closed-window slot fixture on the 16 KiB listener ==="
start_zl4 g
if ! $BENCH rr $SLOTPORT 4 64 2 > "$LOGS/g-small.log" 2>&1; then
    cat "$LOGS/g-small.log"
    fail "64 B eligibility control failed"
fi
SMALL_ZCS=$(metric zerocopy_sends); SMALL_ZNS=$(metric zc_no_slot)
SMALL_ZC_HIST=$(hist_count zerocopy); SMALL_NS_HIST=$(hist_count no_slot)
[ "${SMALL_ZCS:-0}" -eq 0 ] && [ "${SMALL_ZNS:-0}" -eq 0 ] && \
    [ "${SMALL_ZC_HIST:-0}" -eq 0 ] && [ "${SMALL_NS_HIST:-0}" -eq 0 ] || \
    fail "64 B request/response crossed the zero-copy eligibility gate (zerocopy_sends=${SMALL_ZCS:-missing} zc_no_slot=${SMALL_ZNS:-missing} zc_hist=${SMALL_ZC_HIST:-missing} no_slot_hist=${SMALL_NS_HIST:-missing})"
if ! $BENCH zcslots $SLOTPORT "$ZCSLOT_BURSTS" > "$LOGS/g-slots.log" 2>&1; then
    cat "$LOGS/g-slots.log"
    fail "closed-window slot fixture failed"
fi
ZCS=$(metric zerocopy_sends); ZNS=$(metric zc_no_slot); ZEN=$(metric zc_enomem)
ZC_HIST=$(hist_count zerocopy); NS_HIST=$(hist_count no_slot)
cat "$LOGS/g-small.log" "$LOGS/g-slots.log"
[ "${ZEN:-0}" -eq 0 ] || fail "isolated slot test hit ENOMEM backoff (zc_enomem=$ZEN), so it cannot distinguish #72's no-slot path"
[ "${ZCS:-0}" -ge "$ZC_SLOTS" ] || fail "slot-layout fixture made fewer than $ZC_SLOTS eligible sends (zerocopy_sends=${ZCS:-missing})"
[ "${ZC_HIST:-missing}" = "$ZCS" ] || fail "zerocopy histogram count $ZC_HIST disagrees with zerocopy_sends $ZCS"
[ "${NS_HIST:-missing}" = "$ZNS" ] || fail "no-slot histogram count $NS_HIST disagrees with zc_no_slot $ZNS"
if [ "$ZNS" -gt 0 ]; then
    echo "FINDING #72-plumbing(${ZC_SLOTS}-slot): zc_no_slot=$ZNS eligible sends copied after all $ZC_SLOTS slots filled behind a closed loopback receive window (bursts=$ZCSLOT_BURSTS; histogram counts: zerocopy=$ZC_HIST no_slot=$NS_HIST; zc_enomem=0; 64 B precheck: both 0)"
elif [ "$ZC_SLOTS" = 4 ]; then
    fail "stalled eligible stream never counted four-slot exhaustion (zc_no_slot=0)"
else
    echo "FINDING #72-plumbing(8-slot): closed-window loopback did not reach no-slot fallback (zerocopy_sends=$ZCS, zc_no_slot=0, bursts=$ZCSLOT_BURSTS); eight-slot artifact and eligible path exercised, no causal result"
fi
stop_zl4 g

echo "zc rig complete; logs in $LOGS"
