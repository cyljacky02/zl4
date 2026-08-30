#!/bin/bash
# The saturation sweep: the same cases at several offered loads, so a verdict
# reached at one load point can be checked where the proxy's cores are full.
#
# Why. Every case comparison over a NIC in this directory was made at one load
# — 8 generators x 48 connections, with `stock` at about 54% of its cores — and
# the primary metric, requests per core-second, is deliberately independent of
# that point. But the mechanism behind the `stock` result is batching, and
# batching is a function of load: a queue that drains more packets per poll at
# 54% may gain nothing at 100%, and a configuration that loses on polls per
# packet with headroom to spare may hold up better once the cores are full. The
# tuning guides this repo is arguing with are written for a saturated receive
# path. So: the same cases, the same rotation discipline, at several loads.
#
# It drives bench/nic-rounds.sh once per load point and reads its AGG lines
# back, so every guard there — dropped repeats, saturation warnings, rotation —
# applies here unchanged. Load is varied by connections per generator with the
# generator count fixed, so the layout on the load host never moves and the
# generators' own saturation shows up in their CPU line rather than in the
# result.
#
# What the table cannot say. `rr` holds a fixed number of connections open, so
# raising the load raises concurrency, not request rate directly; past the
# knee every case degrades together (measured on the first rental: 223k at 128
# connections per generator against 187k at 256, p99 18 ms to 58 ms). Read the
# cpu column first: two cases are only comparable on throughput where both are
# near 100%, and only comparable on p99 at equal throughput.
#
# Usage: bench/nic-load.sh [workers]    PROXY=<vpc-ip> required, as for nic.sh
#   CASES="stock affinity q8"   which cases (default: these three)
#   LOADS="24 48 96 192"        CONNS per generator, one nic-rounds run each
#   LOADGENS=16 ROUNDS=n REPEATS=1 SECS=12
#                               passed through; ROUNDS defaults to one full
#                               rotation of CASES
#   FULLDIR=<dir>               per-load logs (default /tmp/nic-load)
set -u

B=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
: "${PROXY:?set PROXY to the VPC address of the proxy host}"
W=${1:-8}
CASES=${CASES:-"stock affinity q8"}
LOADS=${LOADS:-"24 48 96 192"}
LOADGENS=${LOADGENS:-16}
ROUNDS=${ROUNDS:-$(echo "$CASES" | wc -w)}
REPEATS=${REPEATS:-1}
SECS=${SECS:-12}
FULLDIR=${FULLDIR:-/tmp/nic-load}
mkdir -p "$FULLDIR"
AGG="$FULLDIR/agg.txt"
: > "$AGG"

echo "=== load sweep at $W workers: $LOADGENS generators x {$LOADS} conns, ${SECS}s, $ROUNDS fresh invocations x $REPEATS repeats per point ==="
echo "cases: $CASES"
echo

for c in $LOADS; do
  echo "--- load: $LOADGENS x $c conns ---"
  CASES="$CASES" ROUNDS="$ROUNDS" REPEATS="$REPEATS" SECS="$SECS" LOADGENS="$LOADGENS" CONNS="$c" \
    FULL="$FULLDIR/conns-$c-full.log" bash "$B/nic-rounds.sh" "$W" > "$FULLDIR/conns-$c-rounds.log" 2>&1
  # The guards fired at this load, counted. A load point where every repeat of
  # a case was dropped shows up here rather than as a silently missing row.
  grep -E '^        !!|^!!' "$FULLDIR/conns-$c-rounds.log" | sed 's/^ *//' | sort | uniq -c | sed 's/^/  /'
  # AGG <conns> <metric> <case> <n> <median> <min> <max>
  sed -n "s/^AGG /AGG $c /p" "$FULLDIR/conns-$c-rounds.log" | tee -a "$AGG" \
    | awk '{ printf "  %-10s %-9s n=%d  median %8d  min %8d  max %8d\n", $3, $4, $5, $6, $7, $8 }'
  echo
done

echo "=== summary: medians over $ROUNDS fresh invocations per point (per-load detail in $FULLDIR) ==="
# `n` travels with every row. A point where three of four invocations were
# dropped is a one-sample "median", and without the count beside it that row
# would read exactly like a full one — the single untrustworthy number ADR-0010
# was written against, printed under a label that says otherwise. Min-max per
# point is in the per-load rounds logs.
printf '%-6s %-10s %2s %10s %10s %9s %5s\n' conns case n req/s per_core p99_us cpu%
awk -v loads="$LOADS" -v cases="$CASES" -v rounds="$ROUNDS" '
  { v[$2, $4, $3] = $6; n[$2, $4] = $5 }
  function cell(l, c, m) { return ((l, c, m) in v) ? v[l, c, m] : "n/a" }
  END {
    nl = split(loads, L, " "); nc = split(cases, C, " ")
    for (i = 1; i <= nl; i++)
      for (j = 1; j <= nc; j++) {
        k = L[i] SUBSEP C[j]
        printf "%-6s %-10s %2s %10s %10s %9s %5s\n", L[i], C[j], ((k in n) ? n[k] : 0), \
          cell(L[i], C[j], "RESULT"), cell(L[i], C[j], "RESULTEFF"), \
          cell(L[i], C[j], "RESULTP99"), cell(L[i], C[j], "RESULTCPU")
        if (!(k in n) || n[k] < rounds)
          short = short sprintf("!! %s conns, %s: %d of %d invocations produced a result; that row is not a median of %d\n", \
            L[i], C[j], ((k in n) ? n[k] : 0), rounds, rounds)
      }
    if (short != "") printf "\n%s", short
  }
' "$AGG"

cat <<'NOTES'

Read cpu% first. Below about 85% a case is not saturated and its req/s is a
statement about latency at that concurrency, not about capacity; the per_core
column is the one that compares across such points. Where two cases both sit
near 100%, their req/s compare directly and their p99 compares at the same
throughput only. A case whose per_core lead shrinks as cpu% rises is one whose
advantage was headroom, not efficiency.
NOTES
