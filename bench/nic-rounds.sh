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
#   CASES="..."   which nic.sh cases to rotate (default: the original five)
set -u

B=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
W=${1:-4}
REPEATS=${REPEATS:-1}
OUT=$(mktemp)

: "${PROXY:?set PROXY to the VPC address of the proxy host}"

# One rotation per case, so every case leads exactly once per cycle. The
# rotations are derived from the list rather than written out: adding a case
# without adding its rotation would leave the new case never leading and one
# old case leading twice — a position bias in the shape of a result — and the
# aggregation below reads the same list, so a case cannot be run and then
# silently left out of the table. The default is the five cases every number
# before the third 2026-08-30 rental was recorded against; `q8`, `rps`, `rfs`,
# `rpsrfs`, `defer`, `napi`, `napidefer` and `napistatic` are opt-in: a cycle is NCASES
# rounds of every case, 338 runs for all thirteen at two repeats — over two
# hours at the ~22 s a run took on the third rental (72 runs in 27 min).
CASES=${CASES:-"stock baseline affinity steer ports"}
read -r -a CASEARR <<< "$CASES"
NCASES=${#CASEARR[@]}
[ "$NCASES" -ge 1 ] || { echo "CASES is empty" >&2; exit 1; }
ORDERS=()
for (( i = 0; i < NCASES; i++ )); do
  rot=""
  for (( j = 0; j < NCASES; j++ )); do rot="$rot ${CASEARR[(i + j) % NCASES]}"; done
  ORDERS+=("${rot# }")
done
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
echo "cases: $CASES"
for METRIC in RESULT RESULTEFF RESULTP99 RESULTCPU; do
case $METRIC in
  RESULT)    echo "--- throughput (req/s) at this load point ---" ;;
  RESULTEFF) echo; echo "--- per-core efficiency (req/s per core of proxy cpu) ---" ;;
  RESULTP99) echo; echo "--- worst p99 (us) at this load point: lower is better, a positive gap is a latency COST ---" ;;
  RESULTCPU) echo; echo "--- proxy cpu (% of its cores) at this load point: under 85% is not saturated ---" ;;
esac
grep "^$METRIC " "$OUT" | awk -v metric="$METRIC" -v cases="$CASES" '
  # A gap between two cases that were not asked for is not printed. A gap whose
  # two sides were asked for but did not both run is NOT zero, and printing it
  # as "+0.0%" next to the label "WHAT TUNING IS WORTH" would be this harness
  # reporting an empty result as a measurement — the failure ADR-0010 was
  # written against ("fails loudly rather than reporting an empty median").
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
      # The median proper: mean of the two middle values for an even count.
      # Before 2026-08-30 this took the lower middle, so a six-invocation
      # "median" in an older log is its third-lowest value.
      med = (c % 2) ? v[m SUBSEP (c + 1) / 2] : int((v[m SUBSEP c / 2] + v[m SUBSEP c / 2 + 1]) / 2 + 0.5)
      M[m] = med
      printf "%-10s n=%d  median %8d  min %8d  max %8d  spread %.1f%%\n", \
        m, c, med, v[m SUBSEP 1], v[m SUBSEP c], \
        (v[m SUBSEP c] ? (v[m SUBSEP c] - v[m SUBSEP 1]) * 100 / v[m SUBSEP c] : 0)
      # The same row, machine-readable, for bench/nic-load.sh to collect across
      # load points. Printed after the gaps so the table reads as a table.
      agg[++na] = sprintf("AGG %s %s %d %d %d %d", metric, m, c, med, v[m SUBSEP 1], v[m SUBSEP c])
    }
    printf "\n"
    gap("stock",    "affinity", "WHAT TUNING IS WORTH to an operator")
    gap("baseline", "affinity", "same, against XPS-off; OVERSTATES the win")
    gap("stock",    "baseline", "cost of `untune` clearing XPS; not a tuning result")
    gap("affinity", "steer",    "what the CBPF program adds on top  [CLEAN]")
    gap("steer",    "ports",    "CONFOUNDED, see below")
    gap("baseline", "ports",    "everything together")
    gap("stock",    "q8",       "THE TEXTBOOK ITSELF: queues = worker cores, 1:1")
    gap("q8",       "affinity", "one queue per core -> two, same locality  [CLEAN]")
    gap("stock",    "rps",      "RPS on top of stock: hash-spread over the worker cores")
    gap("stock",    "rfs",      "RFS on top of stock: steer to the recvmsg CPU")
    gap("rfs",      "rpsrfs",   "the RPS mask beside the flow tables: zero by construction, see below  [CLEAN]")
    gap("rps",      "rpsrfs",   "the flow tables on top of RPS: an engaged RFS overrides the map  [CLEAN]")
    gap("stock",    "defer",    "deferred IRQs on top of stock: more batching, more latency")
    gap("stock",    "napi",     "io_uring busy-poll on top of stock: CPU for latency")
    gap("defer",    "napidefer", "busy-poll with the interrupt kept masked, on top of defer")
    gap("napi",     "napistatic", "the same busy-poll over a self-registered queue list (issue #47)  [CLEAN]")
    for (i = 1; i <= na; i++) print agg[i]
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

q8 is the textbook configuration — as many queues as cores that service them,
each queue's interrupt on its own core — and affinity is NOT: affinity keeps all
sixteen queues and maps them two per worker core. stock -> q8 is therefore the
question "does the textbook beat doing nothing", and stock -> affinity never was.
If q8 lands at stock, stock IS the textbook configuration reached without a
command: the proxy transmits on W queues, receive mirrors onto them, and the
driver's own hints put them on the worker cores. q8 -> affinity then isolates
the queue count at equal locality.

rps, rfs and defer are each stock plus one software knob, so each gap against
stock isolates that knob. RPS and RFS are the steering the guides add on top of
RSS; on this device receive already lands on the owning worker's core, so RPS
can only move packets away from it and RFS can only agree with where they are.
defer is the batching lever without the queue count: if stock wins on polls per
packet, deferring the interrupt should win more, and the p99 table shows what
that costs.

rpsrfs is rfs with the rps mask beside it — the flow tables AND rps_cpus, where
the guides enable RFS with the tables alone. A known flow overrides the map,
and under rr's held-open connections only the handshake packets (and the odd
flow sharing a socket-table slot) are unknown, so rfs -> rpsrfs should be zero
by construction; rps -> rpsrfs is the useful one.
It shows whether RFS engaged at all, which stock -> rfs cannot: on this device
an RFS that agrees with where packets already are and one that never engaged
both measure as stock. An engaged RFS recovers what rps lost; an unengaged one
leaves rpsrfs at rps. One knob apart in each direction. Measured 2026-08-31:
-2.1% (inside spread) and +33.7% — RFS engages, and the mask is inert.

napi and napidefer are zl4's io_uring busy-poll knob, measured 2026-08-31
(docs/research/2026-08-31-software-knobs-on-virtio-net.md). napi is stock plus
one zl4 directive; napidefer is defer plus two, so its clean comparator is
defer. Measured: per_core falls 23-29% at every window tried; p99 is bought
only near the ~140 µs interrupt turnaround (−25% at NAPI_USECS=100, nothing at
50); napidefer removes the interrupts as designed and still lands at or just
below napi's per_core — the spin replaces the cost it saved — earning its CPU only past the
per-queue delivery ceiling, where it posted the load sweep's best throughput.
NOTES
rm -f "$OUT"
