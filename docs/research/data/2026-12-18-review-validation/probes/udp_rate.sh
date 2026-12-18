#!/bin/bash
# udp_rate.sh <zl4-base> <zl4-fix> [reply-bytes] : alternate the two builds, 6 rounds of 5 s each.
set -u
BASE=$(readlink -f "$1"); FIX=$(readlink -f "$2"); REPLY=${3:-1200}
HERE=$(dirname "$(readlink -f "$0")")
D=$(mktemp -d /tmp/zl4rate-XXXX); cd "$D"
cc -O2 "$HERE/udp_rate.c" -o udp_rate || exit 1
./udp_rate backend 24961 "$REPLY" & BP=$!
printf 'workers 1\naffinity off\nlisten udp 127.0.0.1:24962 {\n  server 127.0.0.1:24961\n}\n' > c
trap 'kill $BP 2>/dev/null' EXIT
echo "# kernel=$(uname -r) reply=$REPLY bytes, 4 flows x window 16, one worker, default buffers"
echo "# cpu = seconds of CPU the whole zl4 process used during the 5 s; the last column is replies per zl4 CPU-second"
ticks=$(getconf CLK_TCK)
run() { # which
  local which=$1 Z out c0 c1
  [ $which = base ] && Z=$BASE || Z=$FIX
  "$Z" -c c > log-$which 2>&1 & ZP=$!
  sleep 0.6
  c0=$(awk '{print $14+$15}' /proc/$ZP/stat)
  out=$(./udp_rate client 127.0.0.1 24962 4 16 5)
  c1=$(awk '{print $14+$15}' /proc/$ZP/stat)
  kill -TERM $ZP; wait $ZP 2>/dev/null
  echo "$out" | awk -v w="$which" -v r="$2" -v cpu="$(( c1 - c0 ))" -v t="$ticks" '{ n=$(NF-4); gsub(/\(/,"",n); printf "round %s %-4s %s replies/s  zl4 cpu %.2fs  %.0f replies per cpu-second\n", r, w, $1, cpu/t, n/(cpu/t) }'
}
echo "warm-up (discarded): $(./udp_rate client 127.0.0.1 24961 4 16 2 | cut -d' ' -f1-2) direct"
run base warmup > /dev/null; run fix warmup > /dev/null
for round in 1 2 3 4 5 6; do
  if [ $((round % 2)) = 1 ]; then run base $round; run fix $round; else run fix $round; run base $round; fi
done
