#!/bin/bash
# Drive nic.sh across several fresh invocations and aggregate — the same
# correction rounds.sh applies to shared.sh, for the same reason.
#
# nic.sh repeats each case within one invocation, but those repeats share a zl4
# process, its pre-faulted arenas, one page placement and one NIC tuning state.
# On loopback that understatement was large enough to invert a verdict: five
# repeats inside one invocation put a gap at 8.2%, while six fresh invocations
# put the same gap at -2.3%, inside noise. There is no reason to expect a NIC to
# be kinder, and at least one reason to expect worse — the tuning cases stop
# irqbalance and rewrite the indirection table, so the box does not return to
# where it started between cases.
#
# A gap is only real if it is large against the min-max spread reported here.
#
# Usage: bench/nic-rounds.sh [workers]    ROUNDS=n REPEATS=n, PROXY=<ip> required.
set -u

B=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
W=${1:-4}
REPEATS=${REPEATS:-1}
OUT=$(mktemp)

: "${PROXY:?set PROXY to the VPC address of the proxy host}"

# One rotation per case, so every case leads exactly once per cycle. Adding a
# case without adding its rotation would leave the new case never leading and
# one old case leading twice — a position bias in the shape of a result.
ORDERS=("stock baseline affinity steer ports" \
        "baseline affinity steer ports stock" \
        "affinity steer ports stock baseline" \
        "steer ports stock baseline affinity" \
        "ports stock baseline affinity steer")
NORDERS=${#ORDERS[@]}

# One full cycle by default. The rotation only cancels position bias if every
# case leads equally often, and on this bench the first case of an invocation is
# the one that runs on a box that has just been reconfigured.
ROUNDS=${ROUNDS:-$NORDERS}
if [ $(( ROUNDS % NORDERS )) -ne 0 ]; then
  echo "!! ROUNDS=$ROUNDS is not a multiple of the $NORDERS case orders: the first" >&2
  echo "!! $(( ROUNDS % NORDERS )) case(s) lead more often than the rest, which is the" >&2
  echo "!! bias the rotation exists to remove. Use a multiple of $NORDERS." >&2
fi

# The filtered view goes to the terminal; the FULL output of every round goes to
# this file. Filtering in the pipeline alone was a mistake worth not repeating:
# when a run is dropped by a guard, the numbers that would say why — proxy CPU,
# per-worker spread, per-CPU softirqs — are exactly what the filter removes, and
# a round that drops every case leaves nothing to diagnose it with.
FULL=${FULL:-/tmp/nic-rounds-full.log}
: > "$FULL"

for r in $(seq 1 "$ROUNDS"); do
  O=${ORDERS[$(( (r - 1) % NORDERS ))]}
  echo "--- round $r/$ROUNDS   order: $O ---"
  echo "--- round $r/$ROUNDS   order: $O ---" >> "$FULL"
  ORDER="$O" REPEATS="$REPEATS" bash "$B/nic.sh" "$W" 2>&1 \
    | tee -a "$FULL" \
    | grep -E '^RESULT|^RESULTEFF|^        !!|^!!' | tee -a "$OUT" | sed 's/^RESULT /    /'
done
echo "(full per-run detail in $FULL)"

echo
echo "=== $ROUNDS fresh invocations at $W workers, over a NIC ==="
for METRIC in RESULT RESULTEFF; do
case $METRIC in
  RESULT)    echo "--- throughput (req/s) at this load point ---" ;;
  RESULTEFF) echo; echo "--- per-core efficiency (req/s per core of proxy cpu) ---" ;;
esac
grep "^$METRIC " "$OUT" | awk -v metric="$METRIC" '
  # A gap whose two sides did not both run is NOT zero, and printing it as
  # "+0.0%" next to the label "WHAT TUNING IS WORTH" would be this harness
  # reporting an empty result as a measurement — the failure ADR-0010 was
  # written against ("fails loudly rather than reporting an empty median").
  function gap(a, b, note) {
    if (!(a in M) || !(b in M)) {
      printf "%-8s -> %-9s   n/a     !! %s did not run; this gap was NOT measured\n", \
        a, b, (a in M) ? b : a
      return
    }
    printf "%-8s -> %-9s %+.1f%%   <- %s\n", a, b, (M[b] - M[a]) * 100 / M[a], note
  }
  { k = $2; c = ++n[k]; v[k SUBSEP c] = $3 }
  END {
    split("stock baseline affinity steer ports", order, " ")
    for (o = 1; o <= 5; o++) {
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
    printf "\n"
    gap("stock",    "affinity", "WHAT TUNING IS WORTH to an operator")
    gap("baseline", "affinity", "same, against XPS-off; OVERSTATES the win")
    gap("stock",    "baseline", "cost of `untune` clearing XPS; not a tuning result")
    gap("affinity", "steer",    "what the CBPF program adds on top  [CLEAN]")
    gap("steer",    "ports",    "CONFOUNDED, see below")
    gap("baseline", "ports",    "everything together")
  }
'
done

cat <<'NOTES'

Read the per-core table, not the throughput one, when comparing cases that
differ in efficiency. `rr` holds a fixed number of connections open, so
throughput is concurrency over latency: a configuration that does the same work
on less CPU shows up as spare capacity, not as more requests, and the throughput
column ranks configurations by latency at one load point.

Only affinity -> steer isolates one thing. Same processes, same group, same NIC
configuration and the same cores; the only difference is which worker the kernel
hands each connection to. That gap, against the spread above, is what ADR-0016
has been waiting for.

baseline -> affinity also moves the CPU budget: untuned, receive softirq runs on
cores the proxy is masked out of, and tuning moves that work onto the worker
cores. Check the hostcpu lines before reading this gap.

It is also the WRONG gap to quote as the value of tuning, and every number this
benchmark recorded before 2026-08-30 quoted it. `baseline` runs `untune`, which
clears XPS and — measured — never puts it back, because its `ethtool -L combined
$MAXQ` runs on an interface already at $MAXQ and an unchanged channel count does
not re-run virtnet_set_affinity. No operator's machine is in that state; a stock
box boots with the driver's 1:1 XPS map already installed. `stock -> affinity`
is the gap an operator would actually see, and `stock -> baseline` measures how
much of the old number was tuning merely undoing the harness's own damage.

steer -> ports does NOT isolate the reuseport group. Removing the port also
removes interrupt locality, since a flow reaches proxy i by port while its
packets interrupt whichever CPU the RSS hash chose. Two things move in opposite
directions, so this gap bounds nothing on its own. It is kept as the comparator
against the loopback ports result, the way scatter is kept in shared.sh: quote
it with the caveat or not at all.
NOTES
rm -f "$OUT"
