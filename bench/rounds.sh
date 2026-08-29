#!/bin/bash
# Drive shared.sh across several fresh invocations and aggregate.
#
# shared.sh repeats each case within one invocation, but those repeats share a
# process, a set of pre-faulted buffer arenas and one NUMA page placement, so
# their spread understates the real error bar. Measured on a 32-vCPU host, the
# `ports` case moved 7% between two invocations of identical code while its
# within-invocation spread was 1.2% — drift larger than the effects the script
# exists to detect.
#
# So: sample the drift instead of ignoring it. Each round is a fresh set of
# processes, and the case order rotates, because anything that drifts over the
# life of the box — thermal state, page placement, a noisy neighbour — otherwise
# lands on whichever case always runs first and looks like a property of it.
#
# A gap is only real if it is large against the min-max spread reported here,
# which is the one that includes startup-to-startup variation.
#
# Usage: bench/rounds.sh [workers]     ROUNDS=n REPEATS=n to override.
set -u

B=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
W=${1:-4}
REPEATS=${REPEATS:-1}
OUT=$(mktemp)

ORDERS=("joint reuseport ports scatter" "reuseport ports scatter joint" "ports scatter joint reuseport" "scatter joint reuseport ports")
NORDERS=${#ORDERS[@]}

# The rotation only cancels position bias if every case leads the same number of
# times, so the default is one full cycle and a partial cycle is called out
# rather than quietly leaving the first case over-represented.
ROUNDS=${ROUNDS:-$NORDERS}
if [ $(( ROUNDS % NORDERS )) -ne 0 ]; then
  echo "!! ROUNDS=$ROUNDS is not a multiple of the $NORDERS case orders: the first" >&2
  echo "!! $(( ROUNDS % NORDERS )) case(s) lead more often than the rest, which is the" >&2
  echo "!! bias the rotation exists to remove. Use a multiple of $NORDERS." >&2
fi

for r in $(seq 1 "$ROUNDS"); do
  O=${ORDERS[$(( (r - 1) % NORDERS ))]}
  echo "--- round $r/$ROUNDS   order: $O ---"
  ORDER="$O" REPEATS="$REPEATS" bash "$B/shared.sh" "$W" 2>&1 \
    | grep -E '^RESULT|^        !!' | tee -a "$OUT" | sed 's/^RESULT /    /'
done

echo
echo "=== $ROUNDS fresh invocations at $W workers ==="
grep '^RESULT' "$OUT" | awk '
  { k = $2; c = ++n[k]; v[k SUBSEP c] = $3 }
  END {
    split("joint reuseport ports scatter", order, " ")
    for (o = 1; o <= 4; o++) {
      m = order[o]; c = n[m]
      if (!c) continue
      for (i = 1; i <= c; i++)
        for (j = i + 1; j <= c; j++)
          if (v[m SUBSEP j] < v[m SUBSEP i]) {
            t = v[m SUBSEP i]; v[m SUBSEP i] = v[m SUBSEP j]; v[m SUBSEP j] = t
          }
      med = v[m SUBSEP int((c + 1) / 2)]
      M[m] = med
      printf "%-10s n=%d  median %8d  min %8d  max %8d  spread %.1f%%\n", \
        m, c, med, v[m SUBSEP 1], v[m SUBSEP c], \
        (v[m SUBSEP c] ? (v[m SUBSEP c] - v[m SUBSEP 1]) * 100 / v[m SUBSEP c] : 0)
    }
    printf "\njoint -> reuseport  %+.1f%%   <- zl4 shared state\n", \
      (M["joint"] ? (M["reuseport"] - M["joint"]) * 100 / M["joint"] : 0)
    printf "reuseport -> ports  %+.1f%%   <- kernel shared listener\n", \
      (M["reuseport"] ? (M["ports"] - M["reuseport"]) * 100 / M["reuseport"] : 0)
    printf "joint -> ports      %+.1f%%   <- both together\n", \
      (M["joint"] ? (M["ports"] - M["joint"]) * 100 / M["joint"] : 0)
    if (M["scatter"]) {
      printf "ports -> scatter    %+.1f%%   <- flows scattered, group still gone\n", \
        (M["ports"] ? (M["scatter"] - M["ports"]) * 100 / M["ports"] : 0)
      printf "scatter vs reuseport %+.1f%%  <- if ~0, the group costs nothing and\n", \
        (M["reuseport"] ? (M["scatter"] - M["reuseport"]) * 100 / M["reuseport"] : 0)
      printf "                              the gap above is flow locality\n"
    }
  }
'
rm -f "$OUT"
