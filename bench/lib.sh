#!/bin/bash
# Measurement helpers shared by scale.sh, shared.sh and memsweep.sh.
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
# Reports the busiest and least-busy of the top WORKERS threads. zl4 also runs a
# main thread, a stats listener and a health checker; those idle threads sort
# below the workers and fall outside the window on a healthy run.
#
# Zero-delta threads are deliberately KEPT in the ranking. They are what total
# unevenness looks like: a worker that received no connections at all has a
# delta of zero, and dropping it would shrink the window to the workers that did
# get load and report an excellent spread for the worst possible outcome. Kept
# in, such a worker sorts to the bottom of the window and the spread goes to
# ~100%, which is the answer.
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
    { if ($1 in a) v[++n] = $2 - a[$1] }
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

# spread_is_uneven SPREAD_TEXT — true when the spread crosses the 15% bar.
#
# "n/a" means the snapshot failed, not that the load was even, so it is reported
# separately rather than parsing to zero and passing the check silently.
spread_is_uneven() {
  case "$1" in
    *n/a*) return 2 ;;
  esac
  awk -v s="$1" 'BEGIN { sub(/.*spread /, "", s); sub(/%.*/, "", s); exit !(s + 0 >= 15) }'
}

# Largest power of two W with 3*W <= $1, i.e. the most workers a host can run
# with a dedicated backend and generator core for each, plus headroom.
wmax_for() {
  local n=$1 w=1
  while [ $(( w * 2 * 3 )) -le "$n" ]; do w=$(( w * 2 )); done
  echo $w
}

# layout_init WMAX BACKENDS LOADGENS — set BE_CORE0, GEN_CORE0 and NEEDED.
#
# Backends start at WMAX rather than at the current case's worker count, so the
# layout is identical for every case in a sweep and only the worker count moves.
layout_init() {
  BE_CORE0=$1
  GEN_CORE0=$(( BE_CORE0 + $2 ))
  NEEDED=$(( GEN_CORE0 + $3 ))
}

# layout_check NPROC WMAX WORKERS... — warn when roles will not fit on the host.
layout_check() {
  local nproc=$1 wmax=$2 w
  shift 2
  if [ "$NEEDED" -gt "$nproc" ]; then
    echo "!! $NEEDED cores of roles on a $nproc-core host: roles will share cores and the" >&2
    echo "!! result will not be interpretable. Use a bigger host, or lower BACKENDS/LOADGENS." >&2
  fi
  for w in "$@"; do
    [ "$w" -le "$wmax" ] || echo "!! workers=$w exceeds WMAX=$wmax; its workers will land on backend cores" >&2
  done
}

# gen_conf TEMPLATE WORKERS BACKENDS PORT STATS AFFINITY OUT
#
# Rewrite the benchmark config template for one case. Everything not listed here
# passes through untouched, so the template stays the single description of the
# settings under test.
#
#   workers     the case's worker count
#   affinity    on lets zl4 pin worker i to cpu i; off leaves placement to a
#               `taskset` on the whole process, which is the only way to put one
#               worker per core when each process has just one worker
#   max_conns   multiplied by the worker count, so the template's number reads
#               as a PER-WORKER capacity. It is a whole-process budget divided
#               across workers, and leaving it fixed would give a 1-worker case
#               a connection table 8x the size of each worker's in an 8-worker
#               case — a per-worker footprint difference across exactly the
#               cases a sweep exists to compare
#   stats       per-process, so split cases do not fight over one port
#   listen      the TCP listener's port, likewise
#   server      replaced by one entry per backend actually started
#
# BE_HOST is the address those `server` lines point at, default 127.0.0.1 —
# every single-host sweep here. `bench/nic.sh` sets it to the load host's VPC
# address so the proxy reaches its backends over the NIC. It is an environment
# variable rather than an eighth positional because the three existing callers
# pass seven and none of them needs it.
gen_conf() {
  awk -v w="$2" -v nb="$3" -v port="$4" -v stats="$5" -v aff="$6" -v be="${BE_HOST:-127.0.0.1}" '
    /^workers /   { print "workers " w; next }
    /^affinity /  { print "affinity " aff; next }
    /^max_conns / { print "max_conns " ($2 * w); next }
    /^stats /     { print "stats 127.0.0.1:" stats; next }
    /^listen tcp/ { print "listen tcp 0.0.0.0:" port " {"; next }
    /^[[:space:]]*server 127\.0\.0\.1:/ {
      if (!seen) {
        for (i = 0; i < nb; i++) printf "    server %s:%d\n", be, 9500 + i
        seen = 1
      }
      next
    }
    { print }
  ' "$1" > "$7"
}

# --- host-global TCP counters, for the past-knee tail (issue #45) ------------
# `nstat -az` prints every counter as an absolute. Snapshot before and after a
# run on BOTH hosts and print the deltas beside the number: the set is the
# loss-and-RTO story issue #45's H1 needs to convict or acquit — retransmits
# and the timeouts behind them, tail-loss probes, spurious RTOs, listen-queue
# drops. Read them as deltas over a host that runs nothing else that talks
# TCP, never as absolutes: nothing here is per socket. nstat names /proc/net/
# snmp counters by section (`TcpRetransSegs`) and /proc/net/netstat ones with
# a `TcpExt` prefix (`TcpExtTCPTimeouts`); a key written without the prefix
# matches nothing and prints nothing, which is why the list is spelled out.
NSTAT_KEYS=${NSTAT_KEYS:-'TcpRetransSegs|TcpExtTCPTimeouts|TcpExtTCPLossProbes|TcpExtTCPLossProbeRecovery|TcpExtTCPSpuriousRTOs|TcpExtTCPFastRetrans|TcpExtTCPSlowStartRetrans|TcpExtTCPDSACKRecv|TcpExtTCPOFOQueue|TcpExtListenOverflows|TcpExtListenDrops|TcpExtTCPBacklogDrop|TcpExtTCPAbortOnTimeout'}
tcpsnap() {
  nstat -az 2>/dev/null | awk -v keys="$NSTAT_KEYS" '$1 ~ "^(" keys ")$" { print $1, $2 }'
}
# tcpdelta BEFORE AFTER — one line of key=delta, the TcpExt prefix dropped. A
# key present on only one side prints `?`, not 0, whichever side is missing:
# absent evidence, never a zero.
tcpdelta() {
  awk 'NR == FNR { b[$1] = $2; next }
    { seen[$1] = 1; k = $1; sub(/^TcpExt/, "", k); printf "%s=%s ", k, (($1 in b) ? $2 - b[$1] : "?") }
    END { for (key in b) if (!(key in seen)) { k = key; sub(/^TcpExt/, "", k); printf "%s=? ", k } }' "$1" "$2"
}

# --- Issue 77 NIC payoff contract, section 3 part 4 ---------------------------
# Pure checks, so bench/test/payoff-rig.sh can drive them without a host;
# threeway.sh applies them to every run of a payoff sitting.

# slot_mask_check MODE VALUE — a row's `zc_slot_used_mask` (contract section
# 5) against MODE's compiled layout. Prints the mask (0xNN) and succeeds, or
# prints why and fails: missing or malformed evidence is invalid, never a
# zero. Zero-copy-off rows must be zero, four-slot rows may set bits 0-3 only,
# eight-slot rows any of bits 0-7.
slot_mask_check() {
  local mode=$1 value=$2 layout
  case "$mode" in
    zl4|zl4last|zl4b) layout=0 ;;
    zl4zc|zl4zcb|zl4zc16|zl4zc32) layout=15 ;;
    zl4zc32s8|zl4zcs8) layout=255 ;;
    *) echo "no slot layout is known for $mode"; return 1 ;;
  esac
  case "$value" in
    0x[0-9a-f][0-9a-f]) ;;
    ''|missing) echo "zc_slot_used_mask missing"; return 1 ;;
    *) echo "zc_slot_used_mask malformed ($value)"; return 1 ;;
  esac
  if (( value & ~layout )); then
    echo "zc_slot_used_mask $value sets a bit outside the $mode layout"
    return 1
  fi
  echo "$value"
}

# slot_mask_high MASK — an added slot (4-7) carried a send (contract E4).
slot_mask_high() { (( ($1) & 0xf0 )); }

# boot_check EXPECT_LOAD EXPECT_PROXY OBSERVED_LOAD OBSERVED_PROXY — both
# observed boot IDs well-formed and equal to the preconditions'. Otherwise
# BOOT_REASON says why and the check fails. The expectation never moves, so
# after a reboot every later check fails too: there is no rebaseline.
boot_check() {
  local re='^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
  BOOT_REASON=
  if ! [[ "${3:-}" =~ $re ]]; then BOOT_REASON="load boot ID '${3:-}' is missing or malformed"; return 1; fi
  if ! [[ "${4:-}" =~ $re ]]; then BOOT_REASON="proxy boot ID '${4:-}' is missing or malformed"; return 1; fi
  if [ "$3" != "$1" ]; then BOOT_REASON="load boot ID changed from $1 to $3"; return 1; fi
  if [ "$4" != "$2" ]; then BOOT_REASON="proxy boot ID changed from $2 to $4"; return 1; fi
  return 0
}
