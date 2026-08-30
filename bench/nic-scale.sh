#!/bin/bash
# The scaling sweep over a real NIC — ADR-0002's third open question itself.
#
# bench/scale.sh measured 1.92x at two workers, 3.67x at four and 5.58x at eight
# on loopback, and ADR-0002 records that none of it has been seen over a NIC.
# This is that curve: same shape of measurement, same PER_WORKER=1 load model
# the eight-worker table used, with a wire in the path.
#
# It drives bench/nic.sh once per worker count and reads the RESULT lines back,
# so every guard there — dropped repeats, saturation warnings, per-worker spread,
# softirq placement — applies here unchanged and does not need repeating.
#
# The layout on the load host is held CONSTANT across the sweep, which is the
# whole reason this is a script and not a for-loop in a shell:
#
#   cores 0 .. BACKENDS-1              echo backends
#   cores BACKENDS .. +W-1             load generators, one per worker
#
# BACKENDS is fixed at the largest worker count in the sweep rather than
# tracking W, so the generators start on the same core in every case and only
# the worker count moves. Letting it track W would slide the generator cores
# case by case and fold a layout change into the scaling number — the mistake
# bench/scale.sh documents in its own header.
#
# Generators scale with W (one each), which is `PER_WORKER=1` in scale.sh's
# terms: it holds per-worker queue depth constant rather than offered load.
# That is what ADR-0002's eight-worker table was measured with, so it is what a
# NIC number has to be compared against. The two models disagree by about two
# points of efficiency at eight workers, which is larger than some of the gaps
# here, so this is not a free choice.
#
# Usage: bench/nic-scale.sh [workers ...]     (default: powers of two to WMAX)
#   PROXY=<vpc-ip>   required, as for nic.sh
#   CASE=affinity    which nic.sh case to sweep (affinity | baseline | steer)
#   WMAX=n           largest worker count; also fixes BACKENDS
#   REPEATS=n SECS=n CONNS=n SIZE=n
set -u

B=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$B/lib.sh"
: "${PROXY:?set PROXY to the VPC address of the proxy host}"

CASE=${CASE:-affinity}
REPEATS=${REPEATS:-3}
NPROC=$(nproc)

# Default sweep: powers of two. WMAX is bounded by the LOAD host, which needs a
# backend and a generator core for every worker under test; the proxy host's own
# limit is its core count and is checked there.
if [ $# -gt 0 ]; then
  CASES="$*"
  WMAX=${WMAX:-$(printf '%s\n' "$@" | sort -n | tail -1)}
else
  # `wmax_for` leaves a backend and a generator core per worker plus headroom on
  # the load host, and the worker count it yields also leaves the PROXY host
  # room for the softirq the NIC now generates — a 32-core load host gives 8,
  # which is 8 workers on a 16-core proxy with 8 cores left for receive
  # processing. Filling the proxy with workers would leave the interrupts
  # nowhere to go but the worker cores, which is a different experiment.
  WMAX=${WMAX:-$(wmax_for "$NPROC")}
  CASES=""
  W=1
  while [ "$W" -le "$WMAX" ]; do CASES="$CASES $W"; W=$(( W * 2 )); done
fi

BACKENDS=${BACKENDS:-$WMAX}
NEEDED=$(( BACKENDS + WMAX ))

echo "=== nic scaling sweep, case '$CASE' ==="
echo "load host: $NPROC cores, layout backends 0-$(( BACKENDS - 1 )) generators $BACKENDS-$(( NEEDED - 1 ))"
echo "cases:$CASES   (one generator per worker, ${REPEATS} repeats each)"
[ "$NEEDED" -le "$NPROC" ] || {
  echo "!! $NEEDED cores of roles on a $NPROC-core load host: roles will share cores" >&2
  echo "!! and the scaling ratios will measure the harness. Lower WMAX." >&2
}
echo

OUT=$(mktemp)
for W in $CASES; do
  echo "--- workers=$W ---"
  PROXY="$PROXY" ORDER="$CASE" BACKENDS="$BACKENDS" LOADGENS="$W" REPEATS="$REPEATS" \
    bash "$B/nic.sh" "$W" 2>&1 | tee /dev/stderr | grep '^RESULT' | awk -v w="$W" '{print w, $3}' >> "$OUT"
done

echo
echo "=== scaling over a NIC, case '$CASE' ==="
awk '
  { w[++n] = $1; v[n] = $2 }
  END {
    if (!n) { print "no clean results"; exit }
    base = v[1]
    printf "%-9s %12s %10s %12s %8s\n", "workers", "req/s", "vs 1", "per core", "eff"
    for (i = 1; i <= n; i++) {
      ratio = (base ? v[i] / base : 0)
      per = v[i] / w[i]
      eff = (base ? per / base * 100 : 0)
      printf "%-9d %12d %9.2fx %12.0f %7.0f%%\n", w[i], v[i], ratio, per, eff
    }
    print ""
    print "eff is per-core throughput as a percentage of the one-worker figure."
    print "ADR-0002 measured, on loopback: 1.92x at 2, 3.67x at 4, 5.58x at 8,"
    print "with per-core efficiency down 19% by four workers and 30% by eight on"
    print "a 32-vCPU host. A NIC number is only comparable to those if it was"
    print "taken one-generator-per-worker, which this sweep is."
  }
' "$OUT"
rm -f "$OUT"
