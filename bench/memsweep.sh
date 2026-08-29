#!/bin/bash
# ADR-0004's memory crossover against HAProxy, measured rather than extrapolated.
#
# ADR-0004 measured 8000 idle connections and extrapolated a crossover at ~23k:
# zl4's cost is almost entirely fixed, HAProxy's grows ~3.2 kB per connection,
# so above some point zl4 uses less. That point was never measured, and the ADR
# blames a 20000-descriptor environment cap.
#
# The cap was not the only thing in the way. `bench/conf/zl4.conf` sets
# `max_conns 9000` and `bench/conf/haproxy.cfg` sets `maxconn 9000`, so neither
# proxy would have accepted 23k connections however many descriptors were going
# spare. This script uses -mem variants of both configs, sized to 60000, and
# sweeps N across the predicted crossover.
#
# One thing to keep in mind reading the result: zl4's fixed cost is a function
# of `max_conns`, since the connection table and the UDP session table are
# preallocated and pre-faulted. Sizing the config for 60000 raises the floor
# above the 91.6 MB ADR-0004 measured at `max_conns 9000`, and so moves the
# crossover out. Both proxies are sized for the same ceiling here, which is the
# comparison an operator provisioning for a given load would actually face.
#
# The zl4 config keeps the UDP listener the ADR-0004 run had, which costs it a
# second preallocated table that HAProxy has no equivalent of. Dropping it would
# flatter zl4; leaving it keeps this continuous with the number already recorded.
#
# Usage: bench/memsweep.sh          NS="2000 8000 ..." to override the sweep.
set -u

B=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ZL4=${ZL4:-$B/../zig-out/bin/zl4}
BENCH=${BENCH:-$B/bench}
NS=${NS:-"2000 8000 12000 16000 20000 24000 28000"}
SETTLE=${SETTLE:-25}

command -v haproxy >/dev/null || { echo "haproxy not installed" >&2; exit 1; }
ulimit -n 200000 2>/dev/null

# The binding constraint here is NOT descriptors, which is what ADR-0004 blamed.
# Every connection costs two ephemeral ports on loopback - one for the client's
# socket to the proxy, one for the proxy's socket to the backend - and both come
# from the same range. The default 32768-60999 is 28231 ports, so the sweep
# stalls around 14k connections however high the fd limit goes. Widening the
# range to 1024-65535 buys ~64.5k ports, i.e. ~32k connections.
sysctl -w net.ipv4.ip_local_port_range="1024 65535" >/dev/null 2>&1
sysctl -w net.core.somaxconn=65535 >/dev/null 2>&1
sysctl -w net.ipv4.tcp_max_syn_backlog=65535 >/dev/null 2>&1

rss_of() {
  local t=0 v p
  for p in $(pgrep -x "$1"); do
    v=$(awk '/VmRSS/{print $2}' /proc/$p/status 2>/dev/null)
    t=$(( t + ${v:-0} ))
  done
  echo $t
}

stopall() {
  pkill -9 -x zl4 2>/dev/null; pkill -9 -x haproxy 2>/dev/null
  pkill -9 -f "bench idle" 2>/dev/null; pkill -9 -f "bench server" 2>/dev/null
  sleep 0.6
}
trap stopall EXIT INT TERM

# $1 proxy name  $2 listen port  $3 connections
measure() {
  stopall
  "$BENCH" server 9500 >/dev/null 2>&1 &
  sleep 0.6
  case $1 in
    zl4)     "$ZL4" -c "$B/conf/zl4-mem.conf" >/tmp/pmem.log 2>&1 & ;;
    haproxy) haproxy -f "$B/conf/haproxy-mem.cfg" >/tmp/pmem.log 2>&1 & ;;
  esac
  sleep 2
  local base held after
  base=$(rss_of "$1")
  [ "$base" -gt 0 ] || { echo "$1: did not start"; cat /tmp/pmem.log; return 1; }

  "$BENCH" idle "$2" "$3" >/tmp/idle.log 2>&1 &
  sleep "$SETTLE"
  held=$(grep -o '[0-9]* connections held' /tmp/idle.log | head -1 | cut -d' ' -f1)
  after=$(rss_of "$1")

  printf '%-8s n=%-6s held=%-6s base=%-9s after=%-9s delta=%-9s per_conn=%s\n' \
    "$1" "$3" "${held:-?}" "${base} kB" "${after} kB" "$(( after - base )) kB" \
    "$(awk -v d="$(( after - base ))" -v h="${held:-0}" 'BEGIN { if (h) printf "%.2f kB", d / h; else printf "n/a" }')"
  # A short hold is not a smaller data point, it is a different experiment:
  # the two proxies must be carrying the same number of connections for their
  # RSS to be comparable at all.
  [ "${held:-0}" = "$3" ] || echo "    !! only ${held:-0} of $3 connections established - not comparable"
  echo "$1 $3 ${held:-0} $after" >> /tmp/memsweep.dat
  stopall
}

rm -f /tmp/memsweep.dat
echo "=== idle-connection memory, zl4 vs haproxy (both sized for 60000) ==="
uname -r; echo "ulimit -n: $(ulimit -n)"; echo
for n in $NS; do
  measure zl4 8400 "$n"
  measure haproxy 8300 "$n"
  echo
done

echo "=== crossover ==="
awk '
  # Keyed by requested N, never zipped by arrival order: one failed `measure`
  # appends no row, and index-pairing would then compare zl4 at one N against
  # HAProxy at the next and report a crossover that never happened.
  {
    n = $2
    if (!(n in seen)) { seen[n] = 1; ns[++k] = n }
    if ($1 == "zl4") { zh[n] = $3; zr[n] = $4 } else { hh[n] = $3; hr[n] = $4 }
  }
  END {
    print "requested  held zl4/hap   zl4 RSS       haproxy RSS   winner"
    for (i = 1; i <= k; i++) {
      n = ns[i]
      if (!(n in zr) || !(n in hr)) {
        printf "%-10s (one side missing - skipped)\n", n
        continue
      }
      w = (zr[n] < hr[n]) ? "zl4" : "haproxy"
      short = (zh[n] != n || hh[n] != n) ? "   (short hold - not comparable)" : ""
      printf "%-10s %-14s %-13s %-13s %s%s\n", n, zh[n] "/" hh[n], zr[n] " kB", hr[n] " kB", w, short
      if (prev != "" && prev != w)
        printf "\n  >>> crossover between %d and %d connections\n\n", prevn, n
      prev = w; prevn = n
    }
  }
' /tmp/memsweep.dat
