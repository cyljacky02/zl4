#!/bin/bash
# What does one reply cost the proxy? Two variants, each a zl4 binary and the
# address its UDP listener binds, under a closed-loop request/reply load that
# keeps one worker saturated. Reports replies per second of zl4 CPU.
#
#   rate.sh <label-a> <zl4-a> <listen-a> <label-b> <zl4-b> <listen-b> [reply-bytes] [pairs] [seconds]
#   rate.sh base ./zl4-base 0.0.0.0  fix ./zl4-fix 0.0.0.0
#
# Both proxies run for the whole measurement, each with one worker, and the
# load moves between them every <seconds> (default 1): A B, B A, A B, ... One
# pair is two bursts back to back, and the figure is the median of the pairs'
# ratios. The machine this ran on was shared, and what else ran on it moved
# the rate by tens of percent from one minute to the next; a pair two seconds
# long sees one state of the machine, where two five-second rounds started a
# quarter of a minute apart did not.
#
# CPU is read per burst from /proc/<pid>/task/*/schedstat, in nanoseconds. The
# idle proxy waits in its ring and uses none. The load generator is
# udp_rate.c of the 2026-12-18 review validation. The client sends to
# 127.0.0.1, which a wildcard listener answers from with or without the fix,
# so both variants deliver every reply. A sanity check on loopback in a
# virtual machine, not a benchmark (ADR-0010).
set -u
LA=$1; ZA=$(readlink -f "$2"); AA=$3; LB=$4; ZB=$(readlink -f "$5"); AB=$6
REPLY=${7:-1200}; PAIRS=${8:-60}; SECS=${9:-1}
HERE=$(dirname "$(readlink -f "$0")")
D=$(mktemp -d /tmp/zl4rate-XXXX); cd "$D"
cc -O2 "$HERE/../../2026-12-18-review-validation/probes/udp_rate.c" -o udp_rate || exit 1
./udp_rate backend 24961 "$REPLY" & BP=$!
start() { # name binary listen port
  printf 'workers 1\naffinity off\nlisten udp %s:%s {\n  server 127.0.0.1:24961\n}\n' "$3" "$4" > "conf-$1"
  "$2" -c "conf-$1" > "log-$1" 2>&1 &
}
start a "$ZA" "$AA" 24962; PA=$!
start b "$ZB" "$AB" 24963; PB=$!
trap 'kill $BP $PA $PB 2>/dev/null' EXIT
sleep 0.8
for p in $PA $PB; do kill -0 $p 2>/dev/null || { echo "a proxy did not start:"; cat log-a log-b; exit 1; }; done
# Another process on these ports would join the listeners' SO_REUSEPORT group and take part of the load.
[ "$(ss -Hlun 'sport = :24962 or sport = :24963' | wc -l)" = 2 ] || { echo "the two listener ports are not held by exactly these two proxies:"; ss -lunp 'sport = :24962 or sport = :24963'; exit 1; }
cpu() { cat /proc/"$1"/task/*/schedstat | awk '{ s += $1 } END { printf "%.0f", s }'; }
burst() { # pid port -> replies per cpu-second
  local c0 c1 out
  c0=$(cpu "$1"); out=$(./udp_rate client 127.0.0.1 "$2" 4 16 "$SECS"); c1=$(cpu "$1")
  # "<rate> replies/s  <MB/s> MB/s  (<count> replies, <refills> refill sends)"
  echo "$out" | awk -v ns="$(( c1 - c0 ))" '{ n = $(NF - 4); gsub(/\(/, "", n); printf "%.0f", n / (ns / 1e9) }'
}
echo "# kernel=$(uname -r) reply=$REPLY bytes, 4 flows x window 16, one worker each, $PAIRS pairs of ${SECS} s bursts"
echo "# $LA = $("$ZA" --version | sed 's/ -D.*//') listening on $AA; $LB = $("$ZB" --version | sed 's/ -D.*//') listening on $AB"
burst $PA 24962 > /dev/null; burst $PB 24963 > /dev/null
for pair in $(seq 1 "$PAIRS"); do
  if [ $((pair % 2)) = 1 ]; then a=$(burst $PA 24962); b=$(burst $PB 24963); else b=$(burst $PB 24963); a=$(burst $PA 24962); fi
  echo "pair $pair $a $b"
done | tee pairs | awk -v a="$LA" -v b="$LB" '{ printf "pair %s  %s %s  %s %s  %+.1f%%\n", $2, a, $3, b, $4, ($4 / $3 - 1) * 100 }'
awk -v a="$LA" -v b="$LB" '
  function sort(v, n,   i, j, t) { for (i = 1; i <= n; i++) for (j = i + 1; j <= n; j++) if (v[j] < v[i]) { t = v[i]; v[i] = v[j]; v[j] = t } }
  function q(v, n, p,   k) { k = 1 + (n - 1) * p; return v[int(k)] + (k - int(k)) * (v[int(k) + (int(k) < n)] - v[int(k)]) }
  { n++; va[n] = $3; vb[n] = $4; r[n] = ($4 / $3 - 1) * 100; if ($4 < $3) lower++ }
  END {
    sort(va, n); sort(vb, n); sort(r, n)
    printf "median replies per cpu-second: %s %.0f, %s %.0f\n", a, q(va, n, 0.5), b, q(vb, n, 0.5)
    printf "%s against %s, per pair: median %+.1f%%, quartiles %+.1f%% and %+.1f%%; lower in %d of %d pairs\n", b, a, q(r, n, 0.5), q(r, n, 0.25), q(r, n, 0.75), lower, n
  }' pairs
