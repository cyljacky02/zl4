#!/bin/bash
# Measurement helpers shared by scale.sh and shared.sh.
#
# The theme is the same in all of them: a throughput number only means what you
# think it means if you can show which core group was the constraint. These
# read that off /proc rather than trusting the harness.

# Busy jiffies summed over cores [$1, $1+$2), from /proc/stat.
#
# Used instead of per-process accounting for the backends and the generators
# because those come and go across a sweep: the question is whether those cores
# were pegged, not which pid happened to peg them. Busy is everything except
# idle and iowait.
cpu_busy() {
  awk -v first="$1" -v n="$2" '
    /^cpu[0-9]/ {
      c = substr($1, 4) + 0
      if (c >= first && c < first + n) {
        s = 0; for (j = 2; j <= NF; j++) s += $j
        total += s - $5 - $6
      }
    }
    END { print total + 0 }
  ' /proc/stat
}

# Per-thread cumulative jiffies for every thread of the given pids, as
# "path jiffies" lines. Snapshot before and after a run and hand both files to
# `thread_spread`.
#
# zl4 runs one worker per thread, so this is per-worker CPU — which the stats
# endpoint cannot give, since `metrics.render` sums its counters across workers
# before exposing them.
thread_snapshot() {
  local p t u s
  for p in "$@"; do
    for t in /proc/$p/task/*; do
      [ -r "$t/stat" ] || continue
      read -r u s < <(awk '{print $14, $15}' "$t/stat" 2>/dev/null)
      echo "$t $(( ${u:-0} + ${s:-0} ))"
    done
  done
}

# thread_spread BEFORE AFTER WORKERS — how evenly the load landed.
#
# Reports the busiest and least-busy of the top WORKERS threads (the rest are
# the main thread and the stats listener, which are idle by construction).
#
# This is the guard on every comparison that changes how connections reach the
# workers. The kernel hashes a reuseport group by 4-tuple, so a few hundred
# connections do not land exactly evenly; if they land badly, aggregate
# throughput drops for a reason that has nothing to do with what is being
# tested. A single-digit spread means the comparison is honest. A large one
# means the run is measuring the hash, and should be repeated or discarded.
thread_spread() {
  awk -v w="$3" '
    NR == FNR { a[$1] = $2; next }
    { d = $2 - a[$1]; if (d > 0) v[++n] = d }
    END {
      if (n == 0) { print "n/a"; exit }
      for (i = 1; i <= n; i++)
        for (j = i + 1; j <= n; j++)
          if (v[j] > v[i]) { t = v[i]; v[i] = v[j]; v[j] = t }
      m = (n < w ? n : w)
      printf "%d-%d jiffies over %d threads, spread %.1f%%", v[m], v[1], m, (v[1] ? (v[1] - v[m]) * 100 / v[1] : 0)
    }
  ' "$1" "$2"
}

# Largest power of two W with 3*W <= $1, i.e. the most workers a host can run
# with a dedicated backend and generator core for each, plus headroom.
wmax_for() {
  local n=$1 w=1
  while [ $(( w * 2 * 3 )) -le "$n" ]; do w=$(( w * 2 )); done
  echo $w
}
