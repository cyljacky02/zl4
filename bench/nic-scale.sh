#!/bin/bash
# The scaling sweep over a real NIC — ADR-0002's third open question itself.
#
# bench/scale.sh measured 1.92x at two workers, 3.67x at four and 5.58x at eight
# on loopback, and ADR-0002 records that none of it has been seen over a NIC.
# This is that curve: same shape of measurement, same load MODEL the eight-worker
# table used -- offered load per worker held constant rather than offered load in
# total -- with a wire in the path.
#
# It drives bench/nic.sh once per worker count and reads the RESULT lines back,
# so every guard there — dropped repeats, saturation warnings, per-worker spread,
# softirq placement — applies here unchanged and does not need repeating.
#
# The layout on the load host is held CONSTANT across the sweep, which is the
# whole reason this is a script and not a for-loop in a shell:
#
#   cores 0 .. BACKENDS-1              echo backends
#   cores BACKENDS .. +W*GPW-1         load generators, GPW per worker
#
# BACKENDS is fixed at the largest worker count in the sweep rather than
# tracking W, so the generators start on the same core in every case and only
# the worker count moves. Letting it track W would slide the generator cores
# case by case and fold a layout change into the scaling number — the mistake
# bench/scale.sh documents in its own header.
#
# Generators scale with W, GPW of them per worker, which is scale.sh's
# `PER_WORKER=1` model with a different constant: it holds per-worker queue
# depth fixed rather than total offered load. That is the model ADR-0002's
# eight-worker table used, and the two models disagree by about two points of
# efficiency at eight workers, so it is not a free choice.
#
# The RATIOS are what compares to that table. The absolute req/s do not, and
# were never going to: GPW is 2 here rather than 1, the host is different, and
# there is now a wire in the path.
#
# CASE defaults to `baseline`, and that is the point rather than laziness. The
# tuned cases pin queue k's interrupt to cpu k%W, so the NIC's configuration
# CHANGES WITH W: at one worker all sixteen queues collapse onto the single
# core the worker is on, and that case is measuring a core doing the proxy's
# work and the whole NIC's at once. Measured, it made the curve superlinear --
# 11.4x at eight workers -- which is not zl4 scaling, it is the one-worker case
# being crippled. `baseline` leaves the interrupts spread across every CPU
# whatever W is, so the only thing moving across the sweep is the worker count.
#
# Usage: bench/nic-scale.sh [workers ...]     (default: powers of two to WMAX)
#   PROXY=<vpc-ip>   required, as for nic.sh
#   CASE=baseline    which nic.sh case to sweep (baseline | affinity | steer)
#   WMAX=n           largest worker count; also fixes BACKENDS
#   GPW=n            generators per worker, constant across the sweep (default 2)
#   FULL=<path>      full per-run detail (default /tmp/nic-scale-full.log)
#   REPEATS=n SECS=n CONNS=n SIZE=n
set -u

B=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$B/lib.sh"
: "${PROXY:?set PROXY to the VPC address of the proxy host}"

CASE=${CASE:-baseline}
REPEATS=${REPEATS:-3}
NPROC=$(nproc)

# Generators per worker. Constant across the sweep, so per-worker offered load
# does not vary with W — scale.sh's PER_WORKER=1 model, which is what ADR-0002's
# eight-worker table used.
#
# The default is 2 rather than 1 because one `bench rr` process is one core of
# load and saturates at roughly 36k req/s here, which is close to what a single
# zl4 worker can absorb. At one generator per worker the W=1 case would be
# partly generator-bound, and understating the one-worker figure inflates every
# ratio measured against it — the precise flaw ADR-0002 records from the first
# CI runs. Two keeps the generators near half-loaded at both ends.
GPW=${GPW:-2}
case "$GPW" in ''|*[!0-9]*) echo "GPW must be a positive integer, got '$GPW'" >&2; exit 1 ;; esac
[ "$GPW" -ge 1 ] || { echo "GPW must be at least 1, got $GPW" >&2; exit 1; }

# Same argument nic-rounds.sh makes: when a worker count drops every repeat, the
# filtered view keeps nothing that says why. Both call sites now keep a log.
FULL=${FULL:-/tmp/nic-scale-full.log}
: > "$FULL"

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
NEEDED=$(( BACKENDS + WMAX * GPW ))

echo "=== nic scaling sweep, case '$CASE' ==="
echo "load host: $NPROC cores, layout backends 0-$(( BACKENDS - 1 )) generators $BACKENDS-$(( NEEDED - 1 ))"
echo "cases:$CASES   (${GPW} generator(s) per worker, ${REPEATS} repeats each)"
[ "$NEEDED" -le "$NPROC" ] || {
  echo "!! $NEEDED cores of roles on a $NPROC-core load host: roles will share cores" >&2
  echo "!! and the scaling ratios will measure the harness. Lower WMAX." >&2
}
echo

OUT=$(mktemp)
for W in $CASES; do
  echo "--- workers=$W ---"
  PROXY="$PROXY" ORDER="$CASE" BACKENDS="$BACKENDS" LOADGENS="$(( W * GPW ))" REPEATS="$REPEATS" \
    bash "$B/nic.sh" "$W" 2>&1 | tee -a "$FULL" | tee /dev/stderr \
      | grep '^RESULT ' | awk -v w="$W" '{print w, $3}' >> "$OUT"
done

echo
echo "=== scaling over a NIC, case '$CASE' ==="
awk '
  { w[++n] = $1; v[n] = $2 }
  END {
    if (!n) { print "no clean results"; exit }
    # The ratio column is against the SMALLEST worker count that produced a
    # clean result, and the header names it rather than assuming it is 1. It is
    # not always 1: the sweep takes an explicit worker list, and a case whose
    # every repeat was dropped emits nothing at all. Printing those ratios under
    # a "vs 1" heading would be a harness fault reading as a result.
    bi = 1
    for (i = 2; i <= n; i++) if (w[i] < w[bi]) bi = i
    base = v[bi]; bw = w[bi]
    perbase = base / bw
    printf "%-9s %12s %10s %12s %8s\n", "workers", "req/s", "vs " bw, "per worker", "eff"
    if (bw != 1) print "!! no clean 1-worker result: ratios are against " bw " workers"
    for (i = 1; i <= n; i++) {
      ratio = (base ? v[i] / base : 0)
      per = v[i] / w[i]
      eff = (perbase ? per / perbase * 100 : 0)
      printf "%-9d %12d %9.2fx %12.0f %7.0f%%\n", w[i], v[i], ratio, per, eff
    }
    print ""
    print "eff is per-worker throughput as a percentage of the base row above."
    print "ADR-0002 measured, on loopback: 1.92x at 2, 3.67x at 4, 5.58x at 8,"
    print "with per-core efficiency down 19% by four workers and 30% by eight on"
    print "a 32-vCPU host. Compare the RATIOS to those, not the absolute req/s:"
    print "different host, different generator count, and a wire in the path."
  }
' "$OUT"
echo "(full per-run detail in $FULL)"
rm -f "$OUT"
