#!/bin/bash
# Drive threeway.sh across several fresh invocations and aggregate — the same
# correction nic-rounds.sh applies to nic.sh, for the same reason: repeats
# inside one invocation share process state and page placement, and their
# spread understates the real error bar. Each round is a fresh invocation with
# the contender order rotated, so drift over the life of the box does not land
# on whichever contender always runs first.
#
# A gap is only real if it is large against the min-max spread reported here.
#
# Usage: bench/threeway-rounds.sh [workers]   PROXY=<ip> required.
#   WORKLOAD=rr|churn|bulk, ROUNDS=n, REPEATS=n, CONNS/SIZE/BULK_MB/SECS
#   pass through to threeway.sh.
#   CONTENDERS="zl4 nginx haproxy"   the rotated set (zl4b joins it for
#                                    ADR-0020's rental row; zl4zc and zl4zcb
#                                    for issue #59's zero-copy rows; zl4zc16
#                                    and zl4zc32 for issue #65's thresholds;
#                                    zl4zc32s8 for its slot intervention;
#                                    zl4zcs8 for issue #77's NIC payoff)
#   BRACKET=zl4    run this contender FIRST in every round and again LAST
#                  under the name `<it>last`, around the rotated set. The two
#                  RESULTs bound the drift over each invocation (issue #45
#                  step 2, item e); the rotation still cancels position bias
#                  among the contenders inside the bracket, and the bracketed
#                  contender's own position bias is the price — it is there
#                  to be the drift gauge, not to be compared from that seat.
#   PAIRS="a:b ..."  the matched <four-slot>:<eight-slot> pairs of a bulk
#                  slot sitting, one that runs an eight-slot contender
#                  (zl4zc32s8, zl4zcs8). Each pair is gated on its own: its
#                  two rows enter the aggregates from a round only when both
#                  passed every row gate, and a row shared by two pairs (a
#                  four-slot baseline) still enters through whichever pair
#                  survived. Every eight-slot contender must be in a pair, and
#                  the aggregate is withheld unless each pair has three
#                  matched rounds; the full log keeps every row either way.
#                  Default: issue #65's "zl4zc32:zl4zc32s8".
set -u

B=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
W=${1:-8}
REPEATS=${REPEATS:-1}
WORKLOAD=${WORKLOAD:-rr}
OUT=$(mktemp)

: "${PROXY:?set PROXY to the VPC address of the proxy host}"

CONTENDERS=${CONTENDERS:-"zl4 nginx haproxy"}
read -r -a CARR <<< "$CONTENDERS"
NC=${#CARR[@]}
[ "$NC" -ge 1 ] || { echo "CONTENDERS is empty" >&2; exit 1; }
BRACKET=${BRACKET:-}
case "$BRACKET" in
  ''|zl4) ;;
  *) echo "BRACKET must be zl4 or empty: only zl4 has a <it>last alias in threeway.sh" >&2; exit 1 ;;
esac
# The bracket wraps the rotated set; a contender in both would run twice per
# round and be counted twice in the table under one name.
if [ -n "$BRACKET" ]; then
  case " $CONTENDERS " in
    *" $BRACKET "*) echo "BRACKET=$BRACKET is also in CONTENDERS=\"$CONTENDERS\"; remove it from CONTENDERS" >&2; exit 1 ;;
  esac
fi
ORDERS=()
for (( i = 0; i < NC; i++ )); do
  rot=""
  for (( j = 0; j < NC; j++ )); do rot="$rot ${CARR[(i + j) % NC]}"; done
  [ -n "$BRACKET" ] && rot="$BRACKET$rot ${BRACKET}last"
  ORDERS+=("${rot# }")
done
NORDERS=${#ORDERS[@]}
# The table lists everything that ran, bracket included, in run order.
TABLE=$CONTENDERS
[ -n "$BRACKET" ] && TABLE="$BRACKET $CONTENDERS ${BRACKET}last"
S8_MODES="zl4zc32s8 zl4zcs8"
S4_MODES="zl4 zl4b zl4zc zl4zcb zl4zc16 zl4zc32 zl4last"
SLOT_INTERVENTION=0
for m in "${CARR[@]}"; do
  case " $S8_MODES " in *" $m "*) SLOT_INTERVENTION=1 ;; esac
done
PAIRS=${PAIRS:-}
# Pairs are checked before anything runs: a malformed or incomplete
# declaration would otherwise surface only after the meter has run.
if [ "$SLOT_INTERVENTION" = 1 ] && [ "$WORKLOAD" = bulk ]; then
  [ "$BRACKET" = zl4 ] || { echo "bulk slot sittings require BRACKET=zl4 before any round runs" >&2; exit 1; }
  # Issue #65's pair is the default, so its program runs unchanged.
  PAIRS=${PAIRS:-"zl4zc32:zl4zc32s8"}
  SEEN=" "
  for p in $PAIRS; do
    a=${p%%:*}; b=${p#*:}
    if [ "$a" = "$p" ] || [ -z "$a" ] || [ -z "$b" ] || [ "${b#*:}" != "$b" ]; then
      echo "PAIRS entry '$p' is not <four-slot>:<eight-slot>" >&2; exit 1
    fi
    case "$SEEN" in *" $p "*) echo "PAIRS lists '$p' twice" >&2; exit 1 ;; esac
    SEEN="$SEEN$p "
    case " $CONTENDERS " in *" $a "*) ;; *) echo "PAIRS entry '$p': $a is not in CONTENDERS; declare PAIRS for this sitting" >&2; exit 1 ;; esac
    case " $CONTENDERS " in *" $b "*) ;; *) echo "PAIRS entry '$p': $b is not in CONTENDERS; declare PAIRS for this sitting" >&2; exit 1 ;; esac
    case " $S4_MODES " in *" $a "*) ;; *) echo "PAIRS entry '$p': $a is not a four-slot zl4 contender ($S4_MODES)" >&2; exit 1 ;; esac
    case " $S8_MODES " in *" $b "*) ;; *) echo "PAIRS entry '$p': $b is not an eight-slot contender ($S8_MODES)" >&2; exit 1 ;; esac
  done
  for m in $CONTENDERS; do
    case " $S8_MODES " in
      *" $m "*) case "$SEEN" in *":$m "*) ;; *) echo "eight-slot contender $m is in no PAIRS entry, so its rows would enter unmatched" >&2; exit 1 ;; esac ;;
    esac
  done
elif [ -n "$PAIRS" ]; then
  echo "PAIRS applies only to a bulk sitting with an eight-slot contender ($S8_MODES)" >&2; exit 1
fi

ROUNDS=${ROUNDS:-$NORDERS}
if [ $(( ROUNDS % NORDERS )) -ne 0 ]; then
  echo "!! ROUNDS=$ROUNDS is not a multiple of the $NORDERS contender orders: the first" >&2
  echo "!! $(( ROUNDS % NORDERS )) contender(s) lead more often than the rest, which is the" >&2
  echo "!! bias the rotation exists to remove. Use a multiple of $NORDERS." >&2
fi

# Full output preserved for diagnosis, filtered view to the terminal — the
# same split nic-rounds.sh makes, for the same reason. Named per workload
# because one sitting runs rr, churn and bulk back to back, and a shared name
# would truncate each predecessor. This file IS the raw log #40 requires
# under docs/research/data/<date>-threeway/ — threeway.sh echoes every
# generator's own output line into it — so fetch it (and, from the proxy,
# the generated /tmp/threeway-* configs, the contenders' own logs one per
# run — /tmp/log-archive/ and the live /tmp/nic-tw.log, issue #63 — and the
# raw ss samples, /tmp/ss-archive/ and the live /tmp/nic-tw.ss*) BEFORE
# teardown, not after.
FULL=${FULL:-/tmp/threeway-rounds-$WORKLOAD-full.log}
: > "$FULL"

for r in $(seq 1 "$ROUNDS"); do
  O=${ORDERS[$(( (r - 1) % NORDERS ))]}
  ROUND=$(mktemp)
  VALID=$(mktemp)
  echo "--- round $r/$ROUNDS   order: $O ---"
  echo "--- round $r/$ROUNDS   order: $O ---" >> "$FULL"
  ORDER="$O" REPEATS="$REPEATS" WORKLOAD="$WORKLOAD" bash "$B/threeway.sh" "$W" 2>&1 \
    | tee -a "$FULL" > "$ROUND"
  ROUND_STATUS=${PIPESTATUS[0]}
  if [ "$ROUND_STATUS" -ne 0 ]; then
    echo "!! round $r: threeway.sh exited $ROUND_STATUS; stopping without aggregates (full detail in $FULL)" >&2
    rm -f "$OUT" "$ROUND" "$VALID"
    exit 1
  fi
  if [ "$SLOT_INTERVENTION" = 1 ] && [ "$WORKLOAD" = bulk ]; then
    awk -v contenders="$CONTENDERS" -v pairs="$PAIRS" -v round="$r" '
      /^RESULT /   { throughput[$2] = $3 }
      /^RESULTBP / { bp[$2] = $3 }
      { line[NR] = $0 }
      END {
        bad_round = 0
        if (!("zl4" in throughput) || !("zl4last" in throughput)) {
          printf "!! round %d: opening/closing bracket missing; entire round discarded\n", round
          bad_round = 1
        } else if (throughput["zl4last"] * 10 < throughput["zl4"] * 9 ||
                   throughput["zl4last"] * 10 > throughput["zl4"] * 11) {
          printf "!! round %d: closing zl4 throughput %d is outside 0.9-1.1x opening %d; entire round discarded\n", \
            round, throughput["zl4last"], throughput["zl4"]
          bad_round = 1
        }
        n = split(contenders, contender, " ")
        for (j = 1; j <= n; j++) {
          m = contender[j]
          if (!(m in throughput)) continue
          if (!(m in bp) || !("zl4" in bp)) {
            printf "!! round %d: %s/opening backpressure missing; %s discarded\n", round, m, m
            bad[m] = 1
          } else if (bp[m] * 10 < bp["zl4"] * 9 || bp[m] * 10 > bp["zl4"] * 11) {
            printf "!! round %d: %s backpressure %d is outside 0.9-1.1x opening %d; %s discarded\n", \
              round, m, bp[m], bp["zl4"], m
            bad[m] = 1
          }
        }
        # Each declared slot pair is a matched comparison, gated on its own.
        # If either member is absent or failed its row gate, neither row
        # enters through that pair; otherwise the two medians could be built
        # from different physical rounds and acquire a false sign. A row two
        # pairs share (the four-slot baseline) still enters through a pair
        # that survived, so one pair failing never costs another its round.
        np = split(pairs, pair, " ")
        for (k = 1; k <= np; k++) {
          split(pair[k], member, ":")
          a = member[1]; b = member[2]
          paired[a] = 1; paired[b] = 1
          if (!(a in throughput) || !(b in throughput)) {
            printf "!! round %d: slot pair %s incomplete; neither row enters through it\n", round, pair[k]
          } else if ((a in bad) || (b in bad)) {
            printf "!! round %d: slot pair %s failed a validity gate; neither row enters through it\n", round, pair[k]
          } else if (!bad_round) {
            matched[a] = 1; matched[b] = 1
            printf "PAIRMATCH %s\n", pair[k]
          }
        }
        for (i = 1; i <= NR; i++) {
          if (line[i] ~ /^!!/ || line[i] ~ /^        !!/) print line[i]
          if (line[i] !~ /^RESULT/) continue
          split(line[i], field, " "); m = field[2]
          if (!bad_round && !(m in bad) && (!(m in paired) || (m in matched))) print line[i]
        }
      }
    ' "$ROUND" > "$VALID"
  else
    grep -E '^RESULT|^        !!|^!!' "$ROUND" > "$VALID" || true
  fi
  tee -a "$OUT" < "$VALID" | grep -v '^RESULTBP ' | sed -e 's/^RESULT /    /' -e 's/^PAIRMATCH /    matched pair /'
  rm -f "$ROUND" "$VALID"
done
echo "(full per-run detail in $FULL)"

case "$WORKLOAD" in
  rr)    UNIT="req/s" ;;
  churn) UNIT="conn/s" ;;
  bulk)  UNIT="MB/s" ;;
esac

echo
if [ "$SLOT_INTERVENTION" = 1 ] && [ "$WORKLOAD" = bulk ]; then
  WITHHELD=0
  for p in $PAIRS; do
    NM=$(awk -v p="$p" '$1 == "PAIRMATCH" && $2 == p { n++ } END { print n + 0 }' "$OUT")
    if [ "$NM" -lt 3 ]; then
      echo "!! slot aggregate withheld: pair $p has $NM matched rounds, needs at least 3" >&2
      WITHHELD=1
    fi
  done
  if [ "$WITHHELD" = 1 ]; then
    rm -f "$OUT"
    exit 1
  fi
fi

echo "=== $ROUNDS fresh invocations, $WORKLOAD at $W workers, over a NIC ==="
echo "contenders: $TABLE"
for METRIC in RESULT RESULTEFF RESULTP50 RESULTP99 RESULTP999 RESULTCPU; do
case $METRIC in
  RESULT)    echo "--- throughput ($UNIT) at this load point ---" ;;
  RESULTEFF) echo; echo "--- per-core efficiency ($UNIT per core of proxy cpu): the primary figure ---" ;;
  RESULTP50) [ "$WORKLOAD" = bulk ] && continue
             echo; echo "--- worst p50 (us) at this load point: lower is better ---" ;;
  RESULTP99) [ "$WORKLOAD" = bulk ] && continue
             echo; echo "--- worst p99 (us) at this load point: lower is better ---" ;;
  RESULTP999) [ "$WORKLOAD" = rr ] || continue
             echo; echo "--- worst p99.9 (us) at this load point: lower is better (whole-run: at or above a 0.1% share of conns / samples this can be reading each generator's first-exchange cohort, ADR-0010) ---" ;;
  RESULTCPU) echo; echo "--- proxy cpu (% of its cores) at this load point: under 85% is not saturated ---" ;;
esac
grep "^$METRIC " "$OUT" | awk -v metric="$METRIC" -v cases="$TABLE" '
  # Same rules as nic-rounds.sh: a gap between contenders not asked for is not
  # printed; a gap whose two sides were asked for but did not both run is NOT
  # zero and says so.
  function gap(a, b, note) {
    if (!(a in R) && !(b in R)) return
    if (!(a in M) || !(b in M)) {
      printf "%-8s -> %-9s   n/a     !! %s did not run; this gap was NOT measured\n", \
        a, b, (a in M) ? b : a
      return
    }
    printf "%-8s -> %-9s %+.1f%%   <- %s\n", a, b, (M[b] - M[a]) * 100 / M[a], note
  }
  { k = $2; c = ++n[k]; v[k SUBSEP c] = $3 }
  END {
    nc = split(cases, order, " ")
    for (o = 1; o <= nc; o++) {
      m = order[o]; R[m] = 1; c = n[m]
      if (!c) continue
      for (i = 1; i <= c; i++)
        for (j = i + 1; j <= c; j++)
          if (v[m SUBSEP j] < v[m SUBSEP i]) {
            t = v[m SUBSEP i]; v[m SUBSEP i] = v[m SUBSEP j]; v[m SUBSEP j] = t
          }
      med = (c % 2) ? v[m SUBSEP (c + 1) / 2] : int((v[m SUBSEP c / 2] + v[m SUBSEP c / 2 + 1]) / 2 + 0.5)
      M[m] = med
      printf "%-10s n=%d  median %8d  min %8d  max %8d  spread %.1f%%\n", \
        m, c, med, v[m SUBSEP 1], v[m SUBSEP c], \
        (v[m SUBSEP c] ? (v[m SUBSEP c] - v[m SUBSEP 1]) * 100 / v[m SUBSEP c] : 0)
      agg[++na] = sprintf("AGG %s %s %d %d %d %d", metric, m, c, med, v[m SUBSEP 1], v[m SUBSEP c])
    }
    printf "\n"
    gap("zl4",   "nginx",   "nginx against zl4")
    gap("zl4",   "haproxy", "haproxy against zl4")
    gap("nginx", "haproxy", "haproxy against nginx")
    gap("zl4",   "zl4b",    "recv_bundle on, against zl4 as shipped (ADR-0020)")
    gap("zl4b",  "haproxy", "haproxy against bundle-on zl4: the bulk gap ADR-0020 named")
    gap("zl4",   "zl4zc",   "zerocopy_min 64k, against zl4 as shipped: the send copy (#59 P4)")
    gap("zl4",   "zl4zcb",  "zero-copy + recv_bundle, against zl4 as shipped (#59 P5)")
    gap("zl4zc", "zl4zcb",  "bundles on top of zero-copy: P5 reads this beside zl4 -> zl4b")
    gap("zl4zc", "haproxy", "haproxy against zero-copy zl4 (#59 P6)")
    gap("zl4zcb", "haproxy", "haproxy against zero-copy + bundle zl4 (#59 P6)")
    gap("zl4",   "zl4zc32", "zerocopy_min 32k, against zl4 as shipped (#65 P2)")
    gap("zl4",   "zl4zc16", "zerocopy_min 16k, against zl4 as shipped (#65 P2)")
    gap("zl4zc", "zl4zc32", "32k against 64k (#65 P2; ADR-0024 measured no gain)")
    gap("zl4zc32", "zl4zc32s8", "eight slots against four at zerocopy_min 32k (table metric only; I2/I3 use ops)")
    gap("zl4zc32", "zl4zc16", "16k against 32k: the small-send tax (#65 P2)")
    gap("zl4zc", "zl4zc16", "16k against 64k: P2 outcome two, a 16k row below the 64k one (ADR-0024)")
    gap("zl4",   "zl4last", "zl4 at the END of each invocation against its START: drift bound (#45 H4), not a contender gap")
    for (i = 1; i <= na; i++) print agg[i]
  }
'
done

cat <<'NOTES'

Read the per-core table, not the throughput one, as the verdict (ADR-0016).
rr and churn hold a fixed concurrency, so throughput is concurrency over
latency: a contender that does the same work on less CPU shows up as spare
capacity, not as more requests, and the throughput column ranks contenders by
latency at this one load point. For p99 the sign flips: lower is better, and a
positive gap in the p99 table is a latency COST, not a win.

The spread caveat carries: cross-rental and cross-hour gaps are not
comparable. Every gap quoted from this table came from one interleaved set of
rounds on one box within one sitting, or it is not quoted.
NOTES
rm -f "$OUT"
