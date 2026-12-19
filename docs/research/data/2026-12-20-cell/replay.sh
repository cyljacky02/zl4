#!/usr/bin/env bash
# Run only in a disposable Linux VM after preparing source per README.
set -euo pipefail
out=${1:?new output directory}
mkdir "$out"
lo() { sudo -n timeout 65s unshare -n bash -ec '
  ip link set lo up
  exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs python3 -IuB "$@"
' _ "$@"; }
probe() { sudo -n timeout 20s unshare -n python3 -IuB isolation.py "$@"; }
lo inherit.py > "$out/inherit.jsonl"
lo reference.py > "$out/reference.jsonl"
bash ports.sh plain 77d1c36 91636a3 > "$out/ports.jsonl"
bash ports.sh checked > "$out/checked.jsonl"
bash ports.sh 77d1c36 checked > "$out/order.jsonl"
ORDER=--fresh-first bash ports.sh 77d1c36 checked >> "$out/order.jsonl"
for kind in connected pool; do
  for shape in one four skew; do
    sudo -n timeout 15s unshare -n bash -ec '
      export ISOLATED_NET=$(readlink /proc/self/ns/net)
      [[ $ISOLATED_NET != $(readlink /proc/1/ns/net) ]]
      ip link set lo up; sysctl -q -w net.ipv4.ip_local_port_range="40000 40063"
      exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs python3 -IuB packing.py "$@"
    ' _ "$kind" "$shape"
  done
done > "$out/packing.jsonl"
for i in 1 2; do sudo -n timeout 20s unshare -n python3 -IuB nat.py; done > "$out/nat.jsonl"
for dose in 67:500 51:500 33:500 67:5000; do
  for x in 77d1c36 groups groups 77d1c36; do probe "$x" "${dose%:*}" "${dose#*:}"; done >> "$out/isolation.jsonl"
  for i in 1 2; do probe budget "${dose%:*}" "${dose#*:}"; done >> "$out/budget.jsonl"
done
for x in budget total total budget; do probe "$x" 99 5000 --two; done > "$out/two.jsonl"
{
  probe compact 99 5000 --two; probe compact 67 500; probe compact 99 5000 --two
  probe compact 131 5000 --two; probe compact 51 5000 --two --large
} > "$out/compact.jsonl"
{
  for x in 77d1c36 packed packed 77d1c36; do probe "$x" 99 5000 --two; done
  for x in 77d1c36 packed packed 77d1c36; do probe "$x" 51 5000 --two --large; done
  probe packed 131 5000 --two
} > "$out/packed.jsonl"
for x in nginx packed packed nginx; do probe "$x" 99 5000 --two; done > "$out/compare.jsonl"
for n in 99 275 323; do
  file=deeper
  if [[ $n == 99 ]]; then file=default-send; fi
  for x in nginx 77d1c36 packed packed 77d1c36 nginx; do probe "$x" "$n" 5000 --two --stock-send; done >> "$out/$file.jsonl"
done
for opt in --tune --stock-send; do
  for x in 77d1c36 packed nginx nginx packed 77d1c36; do probe "$x" 323 5000 --two "$opt"; done
done > "$out/timing.jsonl"
for size in 64 1200; do
  for x in nginx 77d1c36 packed 77d1c36 packed nginx packed nginx 77d1c36; do
    lo cost.py "$x" "$size"
  done
done > "$out/cost.jsonl"
(cd 91636a3 && bash freshness.sh 1) > "$out/freshness.jsonl"
(cd rotating && bash freshness.sh 1) > "$out/rotating.jsonl"
for free in 2 3; do
  (cd 91636a3 && bash freshness.sh "$free") > "$out/free-$free.jsonl"
done
