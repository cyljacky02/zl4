#!/bin/bash
# As root, in a network namespace of its own (sudo unshare -n bash run.sh ...):
#   run.sh plain|qdisc|steered SECONDS CLIENTS DELAY_US [ZL4]
# With ZL4 the clients reach the same echo server through it.
set -eu
here=$(cd "$(dirname "$0")" && pwd) mode=$1 secs=$2 clients=$3 delay=$4 zl4=${5:-}
[[ $(readlink /proc/self/ns/net) != "$(readlink /proc/1/ns/net)" ]]
ip link set lo up
[ "$mode" != steered ] || bash "$here/../../../../test/wire/lo_steer.sh"
[ "$mode" = plain ] || tc qdisc add dev lo root handle 1: prio bands 4 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
if [ -z "$zl4" ]; then
  echo "$mode $(python3 "$here/race.py" "$secs" "$clients" "$delay")"
  exit
fi
ulimit -n 100000
w=$(mktemp -d); trap 'kill $z; wait $z || true; rm -r "$w"' EXIT
{
  printf 'workers 2\naffinity off\nbuffers 256\nbuffer_size 4096\nmax_conns 32000\ntick 50ms\ndrain_timeout 300ms\nstop_timeout 1000ms\nstats 127.0.0.1:23190\nlisten tcp 127.0.0.1:23000 {\n'
  for i in $(seq 12); do echo "server 127.0.3.$i:23200"; done
  echo '}'
} > "$w/c"
"$zl4" -c "$w/c" 2> "$w/log" & z=$!
sleep 0.7
echo "$mode via zl4 $(python3 "$here/race.py" "$secs" "$clients" "$delay" 23000 23200)"
python3 - <<'P'
import urllib.request
d = {}
for l in urllib.request.urlopen('http://127.0.0.1:23190/metrics').read().decode().splitlines():
    if l and l[0] != '#':
        k, v = l.rsplit(' ', 1)
        if float(v) and any(w in k for w in ('conns_', 'connect', 'reset', 'error', 'timeout', 'fail')):
            d[k] = int(float(v))
print('   ', d)
P
